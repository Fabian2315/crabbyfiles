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

/// One ISOBMFF box at `at`, bounded by `end`: its type,
/// payload start, and end offset. Sizes are the 32-bit
/// form, the 64-bit largesize form (`size == 1`), or
/// to-the-end (`size == 0`); a box that overruns its
/// parent or is smaller than its own header is refused,
/// not clamped.
fn isobmff_box(data: &[u8], at: usize, end: usize) -> Option<(&[u8], usize, usize)> {
    let size32 = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
    let kind = data.get(at + 4..at + 8)?;
    let (header, box_end) = if size32 == 1 {
        let large = u64::from_be_bytes(data.get(at + 8..at + 16)?.try_into().ok()?);
        (16usize, at.checked_add(usize::try_from(large).ok()?)?)
    } else if size32 == 0 {
        (8usize, end)
    } else {
        (8usize, at.checked_add(size32)?)
    };
    if box_end > end || box_end < at + header {
        return None;
    }
    Some((kind, at + header, box_end))
}

/// Image type of an ISOBMFF still-image `ftyp`, or
/// `None`: AVIF (`avif`/`avis` major, or a HEIF image
/// brand carrying them as compatible), HEIC (a HEVC
/// image brand, or a generic HEIF brand carrying one as
/// compatible), or generic HEIF (`mif1`/`mif2`/`msf1`
/// with neither). The major brand decides first: a HEIC
/// claiming AVIF compatibility is still HEIC. A video
/// brand (`isom`, ...) claiming image compatibility is
/// not a still image. The brand list must be whole
/// 4-byte brands.
fn isobmff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    let (kind, payload, box_end) = isobmff_box(bytes, 0, bytes.len())?;
    if kind != b"ftyp" || box_end - payload < 8 || (box_end - payload - 8) % 4 != 0 {
        return None;
    }
    let major = &bytes[payload..payload + 4];
    let compat = &bytes[payload + 8..box_end];
    let has = |brands: &[&[u8; 4]]| {
        compat
            .chunks_exact(4)
            .any(|brand| brands.iter().any(|b| brand == *b))
    };
    const HEIC_BRANDS: &[&[u8; 4]] = &[
        b"heic", b"heix", b"hevc", b"heim", b"heis", b"hevm", b"hevs",
    ];
    if major == b"avif" || major == b"avis" {
        Some("image/avif")
    } else if HEIC_BRANDS.iter().any(|b| major == *b) {
        Some("image/heic")
    } else if major == b"mif1" || major == b"mif2" || major == b"msf1" {
        if has(&[b"avif", b"avis"]) {
            Some("image/avif")
        } else if has(HEIC_BRANDS) {
            Some("image/heic")
        } else {
            Some("image/heif")
        }
    } else {
        None
    }
}

/// One `iloc` item location: construction method,
/// data-reference index, and its extents as
/// (extent_index, offset, length) triples. The index
/// is `None` when the box carries no index field.
type IlocItem = (u32, u16, u16, Vec<(Option<u64>, u64, u64)>);

/// Parse a `meta` > `iloc` box (versions 0-2) exactly:
/// field sizes are 0/4/8, counts are bounded, and the box
/// must be consumed whole — a location table read
/// differently by a decoder is where a derived item's
/// real payload hides.
fn parse_iloc(bytes: &[u8], payload: usize, end: usize) -> Option<Vec<IlocItem>> {
    let version = *bytes.get(payload)?;
    if version > 2 || end - payload < 6 || bytes[payload + 1..payload + 4] != [0, 0, 0] {
        return None; // reserved flags are zero in every version
    }
    let mut at = payload + 4; // version/flags
    let read = |bytes: &[u8], at: &mut usize, n: usize| -> Option<u64> {
        if n > 8 || *at + n > end {
            return None;
        }
        let mut value = 0u64;
        for i in 0..n {
            value = (value << 8) | bytes[*at + i] as u64;
        }
        *at += n;
        Some(value)
    };
    let sizes = *bytes.get(at)?;
    at += 1;
    let (offset_size, length_size) = ((sizes >> 4) as usize, (sizes & 0xF) as usize);
    let sizes2 = *bytes.get(at)?;
    at += 1;
    let base_offset_size = (sizes2 >> 4) as usize;
    let index_size = if version == 0 {
        if sizes2 & 0xF != 0 {
            return None; // reserved in version 0
        }
        0
    } else {
        (sizes2 & 0xF) as usize
    };
    if [offset_size, length_size, base_offset_size, index_size]
        .iter()
        .any(|n| !matches!(n, 0 | 4 | 8))
    {
        return None;
    }
    let item_count = if version == 2 {
        read(bytes, &mut at, 4)?
    } else {
        read(bytes, &mut at, 2)?
    };
    if item_count > 4096 {
        return None;
    }
    let mut items: Vec<IlocItem> = Vec::new();
    for _ in 0..item_count {
        let item_id = if version == 2 {
            read(bytes, &mut at, 4)? as u32
        } else {
            read(bytes, &mut at, 2)? as u32
        };
        if items.iter().any(|(id, ..)| *id == item_id) {
            return None; // duplicate location for one item
        }
        let construction = if version == 0 {
            0
        } else {
            read(bytes, &mut at, 2)? as u16
        };
        if construction > 2 {
            // Two defined bits (0 file, 1 idat, 2 item);
            // reserved values name no construction a
            // decoder can agree on, extents or none.
            return None;
        }
        let data_reference = read(bytes, &mut at, 2)? as u16;
        let base_offset = read(bytes, &mut at, base_offset_size)?;
        let extent_count = read(bytes, &mut at, 2)?;
        if extent_count > 256 {
            return None;
        }
        let mut extents = Vec::new();
        for _ in 0..extent_count {
            let index = if index_size > 0 {
                let index = read(bytes, &mut at, index_size)?;
                if index == 0 {
                    // extent_index is only used by
                    // item-offset construction (1-based
                    // into the item's 'iloc' references,
                    // resolved below) and the value 0 is
                    // reserved: a present index field
                    // carrying it is a form no reader
                    // agrees on. A nonzero index on a
                    // file/idat item is unused.
                    return None;
                }
                Some(index)
            } else {
                None
            };
            let offset = base_offset.checked_add(read(bytes, &mut at, offset_size)?)?;
            let length = read(bytes, &mut at, length_size)?;
            extents.push((index, offset, length));
        }
        items.push((item_id, construction, data_reference, extents));
    }
    if at != end {
        return None; // trailing bytes are not locations
    }
    Some(items)
}

/// Derived-item (`grid`/`iovl`) output geometry from its
/// payload header, located through `iloc` and already
/// resolved to file byte ranges (file, `idat`, or
/// item-offset construction alike). The output canvas —
/// not the tile `ispe`s — is what a decoder allocates,
/// so a derived item whose payload cannot be read
/// exactly, or whose canvas breaks the cover caps,
/// fails closed.
fn derived_output_dimensions(
    bytes: &[u8],
    item_type: &[u8; 4],
    ranges: &[(usize, u64)],
) -> Option<(u32, u32, u64, u64, u64, u64, (u64, u64))> {
    if ranges.is_empty() {
        return None; // no payload
    }
    // Gather the payload header across ranges (bounded:
    // the header is at most 18 bytes; ranges past it are
    // still bounds-checked by the resolver).
    let mut header = Vec::new();
    let mut total = 0u64;
    for &(start, length) in ranges {
        total = total.checked_add(length)?;
        if header.len() < 18 {
            let take = (18 - header.len()).min(length as usize);
            header.extend_from_slice(bytes.get(start..start + take)?);
        }
    }
    let be16 = |at: usize| -> Option<u32> {
        Some(u16::from_be_bytes(header.get(at..at + 2)?.try_into().ok()?) as u32)
    };
    let be32 = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(header.get(at..at + 4)?.try_into().ok()?))
    };
    // version(1) flags(1); flag bit 0 selects 32-bit
    // output dimensions, the rest are reserved.
    if header.first() != Some(&0) || header.get(1).is_none_or(|f| f & !1 != 0) {
        return None;
    }
    let wide = header[1] & 1 != 0;
    let (dims_at, needed) = if item_type == b"grid" {
        // rows_minus_one(1) columns_minus_one(1) follow.
        (4usize, if wide { 12 } else { 8 })
    } else {
        // iovl: overlay fill RGBA as four u16s follow.
        (10usize, if wide { 18 } else { 14 })
    };
    if total < needed as u64 || header.len() < needed {
        return None;
    }
    let (w, h) = if wide {
        (be32(dims_at)?, be32(dims_at + 4)?)
    } else {
        (be16(dims_at)?, be16(dims_at + 2)?)
    };
    if w == 0
        || h == 0
        || w > MAX_COVER_DIMENSION
        || h > MAX_COVER_DIMENSION
        || w as u64 * h as u64 > MAX_COVER_PIXELS
    {
        return None;
    }
    // Grid tile count from rows/columns-minus-one; an
    // overlay states no tile grid (0).
    let grid_rows_cols = if item_type == b"grid" {
        (*header.get(2)? as u64 + 1, *header.get(3)? as u64 + 1)
    } else {
        (0, 0)
    };
    let tiles = grid_rows_cols.0 * grid_rows_cols.1;
    // Payload exactness is judged by the caller once the
    // iref walk has counted the dimg inputs: a grid
    // payload is exactly its header, an iovl payload its
    // header plus one signed offset pair (stride bytes)
    // per input, in reference order. Return the total
    // located length, the header length, and the stride.
    let stride = if item_type == b"grid" {
        0
    } else if wide {
        8
    } else {
        4
    };
    Some((w, h, tiles, total, needed as u64, stride, grid_rows_cols))
}

/// Resolve one item's `iloc` extents to file byte ranges
/// (start, length), following item-offset construction
/// (method 2) through the item's `iloc` references:
/// `extent_index` is 1-based into that reference list
/// (implied 1 when `index_size` is 0) and the extent
/// slices the referenced item's located
/// payload, however that payload is itself constructed.
/// A missing index field, an index naming no reference,
/// a slice past the carrier, a carrier with no located
/// payload, a reference cycle, a zero-length extent, an
/// external data reference, and a file/idat extent
/// outside the payload boxes all fail closed, as does
/// an item whose resolved ranges overlap (its extents
/// partition its payload). `visited` is the resolution
/// chain, so a cycle cannot recurse.
#[allow(clippy::too_many_arguments)]
fn resolve_iloc_ranges(
    iloc_items: &[IlocItem],
    references: &[([u8; 4], u32, Vec<u32>)],
    idat: Option<(usize, usize)>,
    payload_ranges: &[(usize, usize)],
    file_len: usize,
    item_id: u32,
    visited: &mut Vec<u32>,
) -> Option<Vec<(usize, u64)>> {
    if visited.contains(&item_id) || visited.len() > 4096 {
        return None; // item-offset reference cycle
    }
    let (_, construction, data_reference, extents) =
        iloc_items.iter().find(|(id, ..)| *id == item_id)?;
    if *data_reference != 0 {
        return None; // external file: unverifiable here
    }
    visited.push(item_id);
    let mut ranges: Vec<(usize, u64)> = Vec::new();
    for &(index, offset, length) in extents {
        if length == 0 {
            return None;
        }
        let end = offset.checked_add(length)?;
        match construction {
            0 => {
                if end > file_len as u64 {
                    return None;
                }
                let in_payload = idat.is_some_and(|(start, idat_end)| {
                    offset >= start as u64 && end <= idat_end as u64
                }) || payload_ranges
                    .iter()
                    .any(|&(start, stop)| offset >= start as u64 && end <= stop as u64);
                if !in_payload {
                    return None;
                }
                ranges.push((usize::try_from(offset).ok()?, length));
            }
            1 => {
                let (idat_start, idat_end) = idat?;
                if end > (idat_end - idat_start) as u64 {
                    return None;
                }
                ranges.push((idat_start + usize::try_from(offset).ok()?, length));
            }
            2 => {
                let targets = &references
                    .iter()
                    .find(|(kind, from, _)| kind == b"iloc" && *from == item_id)?
                    .2;
                // index_size 0 implies extent_index 1:
                // the first 'iloc' reference is the carrier.
                let index = index.unwrap_or(1);
                let carrier = *targets.get(usize::try_from(index).ok()? - 1)?;
                let carrier_ranges = resolve_iloc_ranges(
                    iloc_items,
                    references,
                    idat,
                    payload_ranges,
                    file_len,
                    carrier,
                    visited,
                )?;
                if carrier_ranges.is_empty() {
                    return None; // carrier locates no payload
                }
                // Slice [offset, end) out of the carrier's
                // concatenated payload, splitting across
                // its ranges where the slice spans them.
                let mut at = 0u64;
                let mut remaining = length;
                let mut cursor = offset;
                for &(start, range_len) in &carrier_ranges {
                    let range_end = at + range_len;
                    if cursor < range_end && remaining > 0 {
                        let skip = cursor.saturating_sub(at);
                        let take = (range_len - skip).min(remaining);
                        ranges.push((start + usize::try_from(skip).ok()?, take));
                        cursor += take;
                        remaining -= take;
                    }
                    at = range_end;
                }
                if remaining > 0 {
                    return None; // slice past the carrier
                }
            }
            _ => return None,
        }
    }
    visited.pop();
    let mut sorted = ranges.clone();
    sorted.sort_unstable();
    if sorted
        .windows(2)
        .any(|pair| (pair[1].0 as u64) < pair[0].0 as u64 + pair[0].1)
    {
        return None; // overlapping extents within one item
    }
    Some(ranges)
}

/// One `ipco` property, in box order (its 1-based position
/// is what `ipma` associations name). Only the geometry
/// properties carry data here; the rest are placeholders so
/// indices stay aligned with the file.
enum IpcoProp {
    Ispe(u32, u32),
    /// Crop width/height fractions, then signed horizontal
    /// and vertical centre-offset fractions.
    Clap(u32, u32, u32, u32, i32, u32, i32, u32),
    /// Colour type, normalised: `nclx` or `icc ` (the
    /// `prof`/`rICC` ICC forms share one slot per item),
    /// with the colour-component channel count an
    /// associated `pixi` must agree with (plus alpha).
    Colr([u8; 4], u8),
    /// Pixel info channel count.
    Pixi(u8),
    Other,
}

/// Parse a `meta` > `iprp` > `ipma` box exactly: version
/// 0 (u16 item_IDs) or 1 (u32), flag bit 0 selects 15-bit
/// property indices over 7-bit, reserved flag bits zero,
/// counts bounded, box consumed whole. Returns
/// (item_ID, 1-based property_index, essential) triples.
/// Index 0 names no property and an entry with no
/// associations names nothing; both fail closed. The
/// essential flag is parsed (it shares the index byte)
/// but not acted on: codec-config properties such as
/// `hvcC` are legitimately essential, and this walk only
/// bounds geometry, it does not decode the item.
fn parse_ipma(bytes: &[u8], payload: usize, end: usize) -> Option<Vec<(u32, usize, bool)>> {
    if end - payload < 8 {
        return None;
    }
    let version = bytes[payload];
    let flags = bytes[payload + 3];
    if version > 1 || flags & !1 != 0 || bytes[payload + 1..payload + 3] != [0, 0] {
        return None;
    }
    let entry_count = u32::from_be_bytes(bytes[payload + 4..payload + 8].try_into().ok()?);
    if entry_count > 4096 {
        return None;
    }
    let wide_index = flags & 1 != 0;
    let mut at = payload + 8;
    let mut associations = Vec::new();
    let mut seen_items: Vec<u32> = Vec::new();
    for _ in 0..entry_count {
        let item_id = if version == 0 {
            let id = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as u32;
            at += 2;
            id
        } else {
            let id = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
            at += 4;
            id
        };
        if seen_items.contains(&item_id) {
            return None; // one entry per item per box
        }
        seen_items.push(item_id);
        let association_count = *bytes.get(at)? as usize;
        at += 1;
        if association_count == 0 {
            return None;
        }
        for _ in 0..association_count {
            let (essential, index) = if wide_index {
                let v = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
                at += 2;
                (v & 0x8000 != 0, (v & 0x7FFF) as usize)
            } else {
                let v = *bytes.get(at)?;
                at += 1;
                (v & 0x80 != 0, (v & 0x7F) as usize)
            };
            if index == 0 {
                return None;
            }
            associations.push((item_id, index, essential));
        }
    }
    if at != end {
        return None; // trailing bytes are not associations
    }
    Some(associations)
}

/// Parse a `meta` > `iref` box exactly: version 0 (u16
/// item_IDs) or 1 (u32), flags zero, each child a
/// single-item-type reference (from_item_ID,
/// reference_count, to_item_IDs) consumed whole. Returns
/// (reference type, from_item_ID, to_item_IDs). An empty
/// reference and a count past the item cap fail closed;
/// target existence is checked by the caller, which owns
/// the `iinf` item set.
fn parse_iref(bytes: &[u8], payload: usize, end: usize) -> Option<Vec<([u8; 4], u32, Vec<u32>)>> {
    if end - payload < 4 || bytes[payload] > 1 || bytes[payload + 1..payload + 4] != [0, 0, 0] {
        return None;
    }
    let id_size = if bytes[payload] == 0 { 2 } else { 4 };
    let read_id = |at: usize| -> Option<u32> {
        if id_size == 2 {
            Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as u32)
        } else {
            Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        }
    };
    let mut references = Vec::new();
    let mut at = payload + 4;
    while at < end {
        let (kind, ref_payload, ref_end) = isobmff_box(bytes, at, end)?;
        let from_item = read_id(ref_payload)?;
        let count_at = ref_payload + id_size;
        let count =
            u16::from_be_bytes(bytes.get(count_at..count_at + 2)?.try_into().ok()?) as usize;
        if count == 0 || count > 4096 {
            return None;
        }
        if count_at + 2 + count * id_size != ref_end {
            return None; // truncated or trailing reference IDs
        }
        let mut to_items = Vec::with_capacity(count);
        for i in 0..count {
            to_items.push(read_id(count_at + 2 + i * id_size)?);
        }
        references.push((kind.try_into().ok()?, from_item, to_items));
        at = ref_end;
    }
    Some(references)
}

/// Whether a `clap` crop, offset from the canvas centre
/// by its signed offset fractions, stays inside a
/// `canvas`: `2*|offset| + crop <= canvas` per axis,
/// compared as exact rationals in `u128`, never rounded.
/// The swapped orientation counts only when `rotated` —
/// an `irot` actually applies to the item — since without
/// one a crop hanging off the short axis is outside the
/// canvas however well it would fit turned sideways.
#[allow(clippy::too_many_arguments)]
fn clap_fits_canvas(
    wn: u32,
    wd: u32,
    hn: u32,
    hd: u32,
    hon: i32,
    hod: u32,
    von: i32,
    vod: u32,
    canvas: (u32, u32),
    rotated: bool,
) -> bool {
    let axis = |crop_n: u32, crop_d: u32, off_n: i32, off_d: u32, extent: u32| -> bool {
        let lhs = 2 * (off_n as i64).unsigned_abs() as u128 * crop_d as u128
            + crop_n as u128 * off_d as u128;
        let rhs = extent as u128 * crop_d as u128 * off_d as u128;
        lhs <= rhs
    };
    (axis(wn, wd, hon, hod, canvas.0) && axis(hn, hd, von, vod, canvas.1))
        || (rotated && axis(wn, wd, hon, hod, canvas.1) && axis(hn, hd, von, vod, canvas.0))
}

/// Parse a `meta` > `dinf` box exactly: it contains one
/// `dref` and nothing else; the `dref` is a version-0
/// full box whose entry_count matches its `url `/`urn `
/// children, each exactly formed (only flag bit 0,
/// self-contained, is defined; a self-contained entry
/// carries no location, any other location/name is a
/// non-empty NUL-terminated string consumed whole).
/// Whether an entry is ever named by an `iloc`
/// data_reference_index is the caller's check (nonzero
/// references are refused there as unverifiable); an
/// unused entry is inert, a malformed table is not.
fn parse_dinf(bytes: &[u8], payload: usize, end: usize) -> Option<()> {
    let string = |body: &[u8]| -> Option<usize> {
        let nul = body.iter().position(|b| *b == 0)?;
        (nul > 0).then_some(nul + 1)
    };
    let mut at = payload;
    let mut saw_dref = false;
    while at < end {
        let (kind, child_payload, child_end) = isobmff_box(bytes, at, end)?;
        if kind != b"dref" || saw_dref {
            return None; // one dref, and only a dref, in dinf
        }
        saw_dref = true;
        let body = &bytes[child_payload..child_end];
        if body.len() < 8 || body[..4] != [0, 0, 0, 0] {
            return None;
        }
        let entry_count = u32::from_be_bytes(body[4..8].try_into().ok()?);
        if entry_count > 4096 {
            return None;
        }
        let mut entry = child_payload + 8;
        let mut entries = 0u32;
        while entry < child_end {
            let (kind, entry_payload, entry_end) = isobmff_box(bytes, entry, child_end)?;
            let body = &bytes[entry_payload..entry_end];
            if body.len() < 4 || body[..3] != [0, 0, 0] || body[3] & !1 != 0 {
                return None; // version 0, only self-contained flag
            }
            let self_contained = body[3] & 1 != 0;
            let rest = &body[4..];
            match kind {
                b"url " => {
                    if self_contained {
                        if !rest.is_empty() {
                            return None;
                        }
                    } else if string(rest)? != rest.len() {
                        return None;
                    }
                }
                b"urn " => {
                    let name_len = string(rest)?;
                    let location = &rest[name_len..];
                    if self_contained {
                        if !location.is_empty() {
                            return None;
                        }
                    } else if string(location)? != location.len() {
                        return None;
                    }
                }
                _ => return None,
            }
            entries += 1;
            entry = entry_end;
        }
        if entries != entry_count {
            return None;
        }
        at = child_end;
    }
    saw_dref.then_some(())
}

/// Parse a `meta` > `grpl` box: each child is an
/// EntityToGroupBox — version/flags (grouping-type
/// specific, not pinned), group_id, entity count, that
/// many entity_ids, then optional grouping-type
/// extension bytes. Returns (grouping type, group_id,
/// entity_ids). An empty or truncated group fails
/// closed; group_id/entity collisions are the caller's
/// check, which owns the item set. An entity_id naming
/// no declared item is not refused: at file level it
/// may resolve to a track or another group, which this
/// still-image walk does not model.
fn parse_grpl(
    bytes: &[u8],
    payload: usize,
    end: usize,
) -> Option<Vec<([u8; 4], u32, u32, Vec<u32>, Vec<u8>)>> {
    let mut groups = Vec::new();
    let mut at = payload;
    while at < end {
        let (kind, child_payload, child_end) = isobmff_box(bytes, at, end)?;
        let body = &bytes[child_payload..child_end];
        if body.len() < 12 {
            return None;
        }
        let group_id = u32::from_be_bytes(body[4..8].try_into().ok()?);
        let count = u32::from_be_bytes(body[8..12].try_into().ok()?);
        if count == 0 || count > 4096 || body.len() < 12 + 4 * count as usize {
            return None;
        }
        let mut entities = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            entities.push(u32::from_be_bytes(
                body[12 + 4 * i..16 + 4 * i].try_into().ok()?,
            ));
        }
        let version_flags = u32::from_be_bytes(body[..4].try_into().ok()?);
        // Extension bytes after the entity list are
        // grouping-type-specific (a `pymd` layer table);
        // the caller exacts them for defined types.
        let tail = body[12 + 4 * count as usize..].to_vec();
        groups.push((
            kind.try_into().ok()?,
            version_flags,
            group_id,
            entities,
            tail,
        ));
        if groups.len() > 4096 {
            return None;
        }
        at = child_end;
    }
    // A groups list naming no group is not a groups list.
    (!groups.is_empty()).then_some(groups)
}

/// Parse a `meta` > `ipro` box exactly: a version-0
/// full box whose protection_count matches its `sinf`
/// children, each a protection scheme information box
/// carrying exactly one `frma` (the original format
/// fourcc) and at most one `schm` (version 0, only flag
/// bit 0 defined, scheme type/version, optional
/// NUL-terminated scheme URI) and one `schi` container,
/// consumed whole. Whether any item names a protection
/// entry is the caller's check (a nonzero protection
/// index is refused there: the located bytes are not
/// readable coded data); an unused table is inert, a
/// malformed one is not.
fn parse_ipro(bytes: &[u8], payload: usize, end: usize) -> Option<()> {
    if end - payload < 6 || bytes[payload..payload + 4] != [0, 0, 0, 0] {
        return None;
    }
    let count = u16::from_be_bytes(bytes[payload + 4..payload + 6].try_into().ok()?);
    if count == 0 || count > 4096 {
        return None;
    }
    let mut at = payload + 6;
    let mut entries = 0u16;
    while at < end {
        let (kind, sinf_payload, sinf_end) = isobmff_box(bytes, at, end)?;
        if kind != b"sinf" {
            return None;
        }
        let (mut frma, mut schm, mut schi) = (0u32, 0u32, 0u32);
        let mut scheme: Option<[u8; 4]> = None;
        let mut tenc_body: Option<Vec<u8>> = None;
        let mut child = sinf_payload;
        while child < sinf_end {
            let (kind, child_payload, child_end) = isobmff_box(bytes, child, sinf_end)?;
            let body = &bytes[child_payload..child_end];
            match kind {
                b"frma" => {
                    frma += 1;
                    if body.len() != 4 || body == [0, 0, 0, 0] {
                        return None;
                    }
                }
                b"schm" => {
                    schm += 1;
                    // Scheme type is a real fourcc, and a
                    // scheme URI, when present, is one
                    // NUL-terminated string consumed whole
                    // (no bytes after its NUL).
                    let uri = &body[12.min(body.len())..];
                    scheme = body.get(4..8).and_then(|v| v.try_into().ok());
                    if body.len() < 12
                        || body[..3] != [0, 0, 0]
                        || body[3] & !1 != 0
                        || body[4..8] == [0, 0, 0, 0]
                        || (!uri.is_empty()
                            && uri.iter().position(|b| *b == 0) != Some(uri.len() - 1))
                        || uri.first() == Some(&0)
                    {
                        return None;
                    }
                }
                b"schi" => {
                    schi += 1;
                    // Scheme information states something:
                    // at least one child box, no child
                    // type repeated (one tenc per scheme).
                    let mut inner = child_payload;
                    let mut child_types: Vec<[u8; 4]> = Vec::new();
                    while inner < child_end {
                        let (kind, inner_payload, inner_end) =
                            isobmff_box(bytes, inner, child_end)?;
                        let kind: [u8; 4] = kind.try_into().ok()?;
                        if &kind == b"tenc" {
                            tenc_body = Some(bytes[inner_payload..inner_end].to_vec());
                        }
                        if child_types.contains(&kind) {
                            return None;
                        }
                        child_types.push(kind);
                        inner = inner_end;
                    }
                    if child_types.is_empty() {
                        return None;
                    }
                }
                _ => return None, // sinf holds frma/schm/schi only
            }
            child = child_end;
        }
        if frma != 1 || schm > 1 || schi > 1 || (schi == 1 && schm == 0) {
            // A schi with no schm names information for
            // no stated scheme.
            return None;
        }
        // Common-encryption schemes state their defaults
        // in exactly one `tenc` (ISO/IEC 23001-7: version
        // 0 for cenc/cbc1, version 1 with pattern blocks
        // for cens/cbcs); a `tenc` under any other scheme
        // names defaults no scheme defines.
        let cenc_version = match scheme.as_ref() {
            Some(b"cenc" | b"cbc1") => Some(0u8),
            Some(b"cens" | b"cbcs") => Some(1u8),
            _ => None,
        };
        match (cenc_version, &tenc_body) {
            (Some(version), Some(body)) if tenc_exact(body, version) => {}
            (None, None) => {}
            _ => return None,
        }
        entries += 1;
        at = sinf_end;
    }
    (entries == count).then_some(())
}

/// Whether a `tenc` body is exactly the ISO/IEC
/// 23001-7 TrackEncryptionBox of the given version:
/// flags and reserved byte zero, version 1 carrying
/// the crypt/skip pattern byte, `default_isProtected`
/// 0 or 1, `default_Per_Sample_IV_Size` 0, 8, or 16,
/// the 16-byte `default_KID`, and — only when
/// protected with per-sample IV size 0 — a constant
/// IV of 8 or 16 bytes, consumed whole.
fn tenc_exact(body: &[u8], version: u8) -> bool {
    if body.len() < 5 || body[0] != version || body[1..5] != [0, 0, 0, 0] {
        return false;
    }
    let mut at = 5usize;
    if version == 1 {
        at += 1; // crypt/skip pattern byte
    }
    let (Some(&protected), Some(&iv_size)) = (body.get(at), body.get(at + 1)) else {
        return false;
    };
    if protected > 1 || !matches!(iv_size, 0 | 8 | 16) || (protected == 0 && iv_size != 0) {
        return false;
    }
    at += 2 + 16; // isProtected, IV size, KID
    if protected == 1 && iv_size == 0 {
        match body.get(at) {
            Some(&size @ (8 | 16)) => at += 1 + size as usize,
            _ => return false,
        }
    }
    at == body.len()
}

/// Parse a `meta` > `keys` box exactly: a version-0
/// full box whose entry_count matches its entries,
/// each (size, namespace fourcc, non-empty NUL-free
/// name) consumed whole. A malformed key table names
/// metadata keys no reader can agree on.
fn parse_keys(bytes: &[u8], payload: usize, end: usize) -> Option<u32> {
    if end - payload < 8 || bytes[payload..payload + 4] != [0, 0, 0, 0] {
        return None;
    }
    let count = u32::from_be_bytes(bytes[payload + 4..payload + 8].try_into().ok()?);
    if count > 4096 {
        return None;
    }
    let mut at = payload + 8;
    let mut seen: Vec<([u8; 4], Vec<u8>)> = Vec::new();
    for _ in 0..count {
        let size = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        if size < 9 || at + size > end {
            return None;
        }
        let entry = &bytes[at..at + size];
        // Only the 'mdta' (reverse-DNS name) and 'udta'
        // (fourcc name) namespaces are defined.
        let namespace_ok = match &entry[4..8] {
            b"mdta" => std::str::from_utf8(&entry[8..]).is_ok(),
            b"udta" => entry.len() == 12,
            _ => false,
        };
        if !namespace_ok || entry[8..].contains(&0) {
            return None; // namespace fourcc and a real name
        }
        // One entry per (namespace, name): a duplicate
        // makes two ilst indices name the same key.
        let key: ([u8; 4], Vec<u8>) = (entry[4..8].try_into().ok()?, entry[8..].to_vec());
        if seen.contains(&key) {
            return None;
        }
        seen.push(key);
        at += size;
    }
    (at == end).then_some(count)
}

/// Whether a packed ISO 639-2/T language code is well
/// formed: three 5-bit fields, each naming a letter
/// (1..=26), top bit zero.
fn packed_language_valid(code: u16) -> bool {
    code & 0x8000 == 0
        && [10, 5, 0]
            .iter()
            .all(|shift| (1..=26).contains(&((code >> shift) & 0x1F)))
}

/// PNG chunk CRC-32 (reflected polynomial 0xEDB88320).
fn png_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A PNG keyword / palette / profile name: 1..=79
/// Latin-1 printable bytes, no leading, trailing, or
/// consecutive spaces.
fn png_name_exact(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 79
        && name.first() != Some(&b' ')
        && name.last() != Some(&b' ')
        && !name.windows(2).any(|pair| pair == b"  ")
        && name.iter().all(|b| (0x20..=0x7E).contains(b) || *b >= 0xA1)
}

/// PNG Latin-1 text: printable bytes and newlines,
/// no NUL or other control bytes.
fn png_latin1_text_exact(text: &[u8]) -> bool {
    text.iter()
        .all(|b| (0x20..=0x7E).contains(b) || *b >= 0xA1 || *b == b'\n')
}

/// PNG UTF-8 text (iTXt): valid UTF-8, no NUL or
/// control characters other than newline.
fn png_utf8_text_exact(text: &[u8]) -> bool {
    std::str::from_utf8(text).is_ok_and(|t| t.chars().all(|c| !c.is_control() || c == '\n'))
}

/// A whole zlib stream inflating exactly (header
/// check bits, DEFLATE method, no preset dictionary,
/// Adler-32 matching, capped), returning the plain
/// bytes.
fn png_zlib_exact(stream: &[u8]) -> Option<Vec<u8>> {
    if stream.len() < 7 {
        return None;
    }
    let (cmf, flg) = (stream[0], stream[1]);
    if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
        || cmf & 0x0F != 8
        || cmf >> 4 > 7
        || flg & 0x20 != 0
    {
        return None;
    }
    let (plain, consumed) =
        crabby_core::archive::inflate_consumed_capped(&stream[2..], 64 * 1024 * 1024).ok()?;
    if stream.len() != 2 + consumed + 4
        || adler32(&plain) != u32::from_be_bytes(stream[stream.len() - 4..].try_into().unwrap())
    {
        return None;
    }
    Some(plain)
}

/// Whether an eXIf chunk is a whole TIFF/Exif
/// structure: byte order and 42, a first IFD after
/// the header, and every IFD reached from it — the
/// IFD0/IFD1 main chain (no third main IFD) and the
/// Exif (0x8769, in IFD0), GPS (0x8825, in IFD0),
/// Interoperability (0xA005, inside the Exif IFD
/// only), and SubIFDs (0x014A) sub-IFDs — tag-sorted
/// with entries of a TIFF type 1..=12 and a nonzero
/// count. External values lie word-aligned inside
/// the profile, outside the header and every IFD,
/// overlapping other values only as exact aliases;
/// ASCII values are NUL-terminated printable strings
/// and rational denominators are nonzero. Sub-IFD
/// pointers are LONG offsets (SubIFDs an array of
/// them) to IFDs not visited before, and a sub-IFD
/// states no next IFD. Known tags state their stated
/// form in their stated IFD (type, count, and value
/// range: dimensions positive, Compression 1/6,
/// DateTime a stated date, defined version values, GPS
/// references and coordinates in range). Thumbnail
/// data is a pair: JPEGInterchangeFormat with its
/// length in IFD1 under Compression 6 naming a JPEG
/// stream inside the profile, or StripOffsets with
/// matching StripByteCounts, never both; GPS
/// references pair with their values (latitude,
/// longitude, altitude, speed, track, image
/// direction, and destination latitude, longitude,
/// bearing, and distance), directions under 360
/// degrees. Tabular UNDEFINED tags (OECF,
/// SpatialFrequencyResponse, DeviceSetting-
/// Description) state their whole table/grid.
/// MakerNote is manufacturer-opaque UNDEFINED;
/// no vendor internal form is stated here.
fn png_exif_exact(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let little = match &data[..4] {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return false,
    };
    let u16_at = |at: usize| {
        let b = [data[at], data[at + 1]];
        if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_at = |at: usize| {
        let b: [u8; 4] = data[at..at + 4].try_into().unwrap();
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    #[derive(Clone, Copy, PartialEq)]
    enum Ifd {
        Main0,
        Main1, // thumbnail IFD
        Exif,
        Gps,
        Interop,
        SubIfd,
    }
    let first = u32_at(4) as usize;
    let mut work: Vec<(usize, Ifd)> = vec![(first, Ifd::Main0)];
    let mut visited: Vec<usize> = Vec::new();
    let mut ifd_ranges: Vec<(usize, usize)> = Vec::new();
    let mut value_ranges: Vec<(usize, usize)> = Vec::new();
    while let Some((at, kind)) = work.pop() {
        if at < 8 || at % 2 != 0 || at + 2 > data.len() || visited.contains(&at) {
            return false;
        }
        visited.push(at);
        let count = u16_at(at) as usize;
        let Some(end) = (at + 2)
            .checked_add(12 * count)
            .filter(|end| end + 4 <= data.len())
        else {
            return false;
        };
        ifd_ranges.push((at, end + 4));
        let next = u32_at(end) as usize;
        if next != 0 {
            if kind != Ifd::Main0 {
                return false; // only IFD0 chains, to IFD1
            }
            work.push((next, Ifd::Main1));
        }
        // Pair state for this IFD.
        let mut strip_offsets: Option<Vec<u32>> = None;
        let mut strip_counts: Option<Vec<u32>> = None;
        let mut jpeg_offset: Option<u32> = None;
        let mut jpeg_length: Option<u32> = None;
        let mut compression: Option<u16> = None;
        let (mut lat_ref, mut lat, mut lon_ref, mut lon) = (false, false, false, false);
        let (mut alt_ref, mut alt, mut speed_ref, mut speed) = (false, false, false, false);
        let (mut track_ref, mut track, mut img_ref, mut img) = (false, false, false, false);
        let (mut dlat_ref, mut dlat, mut dlon_ref, mut dlon) = (false, false, false, false);
        let (mut bear_ref, mut bear, mut dist_ref, mut dist) = (false, false, false, false);
        let (mut bps_count, mut spp_value) = (None::<u64>, None::<u16>);
        let (mut photometric, mut extra_count, mut transfer_count) =
            (None::<u16>, None::<u64>, None::<u64>);
        let (mut composite_state, mut source_number, mut source_times) =
            (None::<u16>, false, false);
        for i in 0..count {
            let entry = at + 2 + 12 * i;
            let tag = u16_at(entry);
            if i > 0 && tag <= u16_at(entry - 12) {
                return false; // tags strictly increase
            }
            let ty = u16_at(entry + 2);
            let n = u32_at(entry + 4) as u64;
            let type_size: u64 = match ty {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 => 4,
                5 | 10 | 12 => 8,
                _ => return false,
            };
            if n == 0 {
                return false;
            }
            let size = type_size * n;
            // Sub-IFD pointer tags state their target
            // IFD(s) in place of a value.
            let pointer = match (tag, kind) {
                (0x8769, Ifd::Main0) => Some(Ifd::Exif),
                (0x8825, Ifd::Main0) => Some(Ifd::Gps),
                (0xA005, Ifd::Exif) => Some(Ifd::Interop),
                (0x014A, Ifd::Main0 | Ifd::Main1 | Ifd::SubIfd) => Some(Ifd::SubIfd),
                (0x8769 | 0x8825 | 0xA005 | 0x014A, _) => return false,
                _ => None,
            };
            if let Some(sub) = pointer {
                if ty != 4 {
                    return false;
                }
                if tag == 0x014A {
                    // An array of LONG IFD offsets.
                    if size <= 4 {
                        work.push((u32_at(entry + 8) as usize, sub));
                    } else {
                        let offset = u32_at(entry + 8) as usize;
                        if offset < 8
                            || offset % 2 != 0
                            || (offset as u64)
                                .checked_add(size)
                                .is_none_or(|e| e > data.len() as u64)
                        {
                            return false;
                        }
                        value_ranges.push((offset, offset + size as usize));
                        for j in 0..n as usize {
                            work.push((u32_at(offset + 4 * j) as usize, sub));
                        }
                    }
                } else {
                    if n != 1 {
                        return false;
                    }
                    work.push((u32_at(entry + 8) as usize, sub));
                }
                continue;
            }
            let value: &[u8] = if size <= 4 {
                &data[entry + 8..entry + 8 + size as usize]
            } else {
                let offset = u32_at(entry + 8) as usize;
                if offset < 8
                    || offset % 2 != 0
                    || (offset as u64)
                        .checked_add(size)
                        .is_none_or(|e| e > data.len() as u64)
                {
                    return false;
                }
                value_ranges.push((offset, offset + size as usize));
                &data[offset..offset + size as usize]
            };
            let ok = match ty {
                // ASCII: printable, NUL-terminated, no
                // interior NUL.
                2 => {
                    value[value.len() - 1] == 0
                        && value[..value.len() - 1]
                            .iter()
                            .all(|b| (0x20..=0x7E).contains(b))
                }
                // RATIONAL / SRATIONAL denominators.
                5 | 10 => value.chunks_exact(8).all(|pair| pair[4..8] != [0, 0, 0, 0]),
                _ => true,
            };
            if !ok {
                return false;
            }
            // Known tags in their stated IFD only.
            let main_tag = matches!(
                tag,
                0x00FE
                    | 0x00FF
                    | 0x0100
                    | 0x0101
                    | 0x0102
                    | 0x0103
                    | 0x0106
                    | 0x010D
                    | 0x010E
                    | 0x010F
                    | 0x0110
                    | 0x0111
                    | 0x0112
                    | 0x0115
                    | 0x0116
                    | 0x0117
                    | 0x011A
                    | 0x011B
                    | 0x011C
                    | 0x011D
                    | 0x011E
                    | 0x011F
                    | 0x0122
                    | 0x0128
                    | 0x0129
                    | 0x012D
                    | 0x0131
                    | 0x0132
                    | 0x013B
                    | 0x013C
                    | 0x013E
                    | 0x013F
                    | 0x0152
                    | 0x0201
                    | 0x0202
                    | 0x0211
                    | 0x0212
                    | 0x0213
                    | 0x0214
                    | 0x8298
                    | 0x9C9B..=0x9C9F
            );
            let exif_tag = matches!(
                tag,
                0x829A
                    | 0x829D
                    | 0x8822
                    | 0x8824
                    | 0x8827
                    | 0x8828
                    | 0x8830
                    | 0x8831..=0x8835
                    | 0x9000
                    | 0x9003
                    | 0x9004
                    | 0x9010..=0x9012
                    | 0x9101
                    | 0x9102
                    | 0x9201..=0x920A
                    | 0x9214
                    | 0x927C
                    | 0x9286
                    | 0x9290
                    | 0x9291
                    | 0x9292
                    | 0xA000
                    | 0xA001
                    | 0xA002
                    | 0xA003
                    | 0xA20B
                    | 0xA20C
                    | 0xA20D
                    | 0xA20E
                    | 0xA20F
                    | 0xA210
                    | 0xA214
                    | 0xA215
                    | 0xA217
                    | 0xA300
                    | 0xA301
                    | 0xA302
                    | 0xA401..=0xA40C
                    | 0xA420
                    | 0xA430..=0xA435
                    | 0xA460..=0xA462
                    | 0xA500
            );
            let placed = match kind {
                Ifd::Main0 | Ifd::Main1 | Ifd::SubIfd => !exif_tag && tag >= 0x00FE,
                Ifd::Exif => !main_tag && tag >= 0x0100,
                Ifd::Gps => tag <= 0x001F,
                Ifd::Interop => matches!(tag, 0x0001 | 0x0002 | 0x1000..=0x1002),
            };
            if !placed {
                return false;
            }
            // Value readers for the stated forms.
            let shorts = |v: &[u8]| -> Vec<u16> {
                v.chunks_exact(2)
                    .map(|c| {
                        if little {
                            u16::from_le_bytes([c[0], c[1]])
                        } else {
                            u16::from_be_bytes([c[0], c[1]])
                        }
                    })
                    .collect()
            };
            let longs = |v: &[u8]| -> Vec<u32> {
                v.chunks_exact(4)
                    .map(|c| {
                        let b: [u8; 4] = c.try_into().unwrap();
                        if little {
                            u32::from_le_bytes(b)
                        } else {
                            u32::from_be_bytes(b)
                        }
                    })
                    .collect()
            };
            let rats = |v: &[u8]| -> Vec<(u32, u32)> {
                v.chunks_exact(8)
                    .map(|c| {
                        let read = |at: usize| {
                            let b: [u8; 4] = c[at..at + 4].try_into().unwrap();
                            if little {
                                u32::from_le_bytes(b)
                            } else {
                                u32::from_be_bytes(b)
                            }
                        };
                        (read(0), read(4))
                    })
                    .collect()
            };
            // A SHORT-or-LONG single positive value.
            let dim = |ty: u16, n: u64, v: &[u8]| {
                n == 1
                    && match ty {
                        3 => shorts(v)[0] > 0,
                        4 => longs(v)[0] > 0,
                        _ => false,
                    }
            };
            let short1 = |v: &[u8]| shorts(v).first().copied().unwrap_or(0);
            let datetime = |v: &[u8]| {
                if v.len() != 20
                    || v[4] != b':'
                    || v[7] != b':'
                    || v[10] != b' '
                    || v[13] != b':'
                    || v[16] != b':'
                    || v[19] != 0
                    || !v[..19]
                        .iter()
                        .enumerate()
                        .all(|(i, b)| matches!(i, 4 | 7 | 10 | 13 | 16) || b.is_ascii_digit())
                {
                    return false;
                }
                let field = |at: usize| u32::from(v[at] - b'0') * 10 + u32::from(v[at + 1] - b'0');
                let year = field(0) * 100 + field(2);
                let (month, day) = (field(5), field(8));
                let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                let days = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if leap => 29,
                    2 => 28,
                    _ => 0,
                };
                // A zeroed date states an unknown date.
                ((month == 0 && day == 0) || (1..=days).contains(&day))
                    && field(11) <= 23
                    && field(14) <= 59
                    && field(17) <= 60
            };
            let coord = |v: &[u8], max: u64| {
                let r = rats(v);
                r.len() == 3
                    && u64::from(r[0].0) <= max * u64::from(r[0].1)
                    && u64::from(r[1].0) < 60 * u64::from(r[1].1)
                    && u64::from(r[2].0) < 60 * u64::from(r[2].1)
                    && (u64::from(r[0].0) < max * u64::from(r[0].1) || (r[1].0 == 0 && r[2].0 == 0))
            };
            let form = match tag {
                0x00FE => ty == 4 && n == 1 && longs(value)[0] & !7 == 0,
                0x00FF => ty == 3 && n == 1 && (1..=3).contains(&short1(value)),
                0x0100 | 0x0101 | 0x0116 => dim(ty, n, value),
                0x0102 => {
                    bps_count = Some(n);
                    ty == 3 && shorts(value).iter().all(|v| (1..=32).contains(v))
                }
                0x0103 => {
                    compression = Some(short1(value));
                    ty == 3 && n == 1 && matches!(short1(value), 1 | 6)
                }
                0x0106 => {
                    photometric = Some(short1(value));
                    ty == 3 && n == 1 && matches!(short1(value), 0 | 1 | 2 | 3 | 6)
                }
                0x010D | 0x010E | 0x010F | 0x0110 | 0x011D | 0x0131 | 0x013B | 0x013C | 0x8298 => {
                    ty == 2
                }
                0x0111 => {
                    strip_offsets = Some(match ty {
                        3 => shorts(value).iter().map(|v| u32::from(*v)).collect(),
                        4 => longs(value),
                        _ => return false,
                    });
                    true
                }
                0x0112 => ty == 3 && n == 1 && (1..=8).contains(&short1(value)),
                0x0115 => {
                    spp_value = Some(short1(value));
                    ty == 3 && n == 1 && short1(value) > 0
                }
                0x0117 => {
                    strip_counts = Some(match ty {
                        3 => shorts(value).iter().map(|v| u32::from(*v)).collect(),
                        4 => longs(value),
                        _ => return false,
                    });
                    true
                }
                0x011A | 0x011B => ty == 5 && n == 1 && rats(value)[0].0 > 0,
                0x011E | 0x011F => ty == 5 && n == 1,
                0x0122 => ty == 3 && n == 1 && (1..=5).contains(&short1(value)),
                0x0129 => {
                    // PageNumber: page, then total pages
                    // (0 = total unknown).
                    let v = shorts(value);
                    ty == 3 && n == 2 && (v[1] == 0 || v[0] < v[1])
                }
                0x011C => ty == 3 && n == 1 && matches!(short1(value), 1 | 2),
                0x0128 => ty == 3 && n == 1 && (1..=3).contains(&short1(value)),
                0x012D => {
                    transfer_count = Some(n);
                    ty == 3 && matches!(n, 256 | 768)
                }
                0x0132 | 0x9003 | 0x9004 => ty == 2 && datetime(value),
                0x013E | 0x013F => {
                    // WhitePoint / PrimaryChromaticities:
                    // CIE xy pairs (x + y at most one,
                    // not the origin).
                    let r = rats(value);
                    ty == 5
                        && n == if tag == 0x013E { 2 } else { 6 }
                        && r.chunks_exact(2).all(|pair| {
                            let (x, y) = (pair[0], pair[1]);
                            (x.0 != 0 || y.0 != 0)
                                && u128::from(x.0) * u128::from(y.1)
                                    + u128::from(y.0) * u128::from(x.1)
                                    <= u128::from(x.1) * u128::from(y.1)
                        })
                }
                0x0211 => {
                    // YCbCrCoefficients: luma weights, each
                    // at most one.
                    ty == 5 && n == 3 && rats(value).iter().all(|r| r.0 <= r.1)
                }
                0x0214 => {
                    // ReferenceBlackWhite: black below
                    // white in each channel pair.
                    let r = rats(value);
                    ty == 5
                        && n == 6
                        && r.chunks_exact(2).all(|pair| {
                            u128::from(pair[0].0) * u128::from(pair[1].1)
                                < u128::from(pair[1].0) * u128::from(pair[0].1)
                        })
                }
                0x0152 => {
                    extra_count = Some(n);
                    ty == 3 && shorts(value).iter().all(|v| *v <= 2)
                }
                0x0201 => {
                    jpeg_offset = Some(longs(value).first().copied().unwrap_or(0));
                    ty == 4 && n == 1
                }
                0x0202 => {
                    jpeg_length = Some(longs(value).first().copied().unwrap_or(0));
                    ty == 4 && n == 1
                }
                0x0212 => {
                    ty == 3
                        && n == 2
                        && matches!(
                            shorts(value).as_slice(),
                            [1, 1] | [2, 1] | [2, 2] | [4, 1] | [4, 2]
                        )
                }
                0x0213 => ty == 3 && n == 1 && matches!(short1(value), 1 | 2),
                0x829A | 0x829D | 0x920A => ty == 5 && n == 1 && rats(value)[0].0 > 0,
                0x8822 => ty == 3 && n == 1 && short1(value) <= 8,
                0x8830 => ty == 3 && n == 1 && short1(value) <= 7,
                0x9201 | 0x9203 | 0x9204 => ty == 10 && n == 1,
                0x9202 | 0x9205 | 0x9206 => ty == 5 && n == 1,
                0x9208 => {
                    ty == 3
                        && n == 1
                        && matches!(
                            short1(value),
                            0 | 1
                                | 2
                                | 3
                                | 4
                                | 9
                                | 10
                                | 11
                                | 12
                                | 13
                                | 14
                                | 15
                                | 17
                                | 18
                                | 19
                                | 20
                                | 21
                                | 22
                                | 23
                                | 24
                                | 255
                        )
                }
                0x9209 => {
                    // Flash: bits 0..=6 stated (fired,
                    // return, mode, function, red-eye);
                    // return 1 and mode 3 are reserved.
                    let v = short1(value);
                    ty == 3 && n == 1 && v & !0x7F == 0 && (v >> 1) & 3 != 1 && (v >> 3) & 3 != 3
                }
                0x8824 => ty == 2,
                0x8827 => ty == 3 && shorts(value).iter().all(|v| *v > 0),
                0x8831..=0x8835 => ty == 4 && n == 1 && longs(value)[0] > 0,
                0x9010..=0x9012 => {
                    // OffsetTime: "+HH:MM" / "-HH:MM",
                    // at most +14:00 / -12:00.
                    ty == 2
                        && n == 7
                        && matches!(value[0], b'+' | b'-')
                        && value[3] == b':'
                        && [1, 2, 4, 5].iter().all(|i| value[*i].is_ascii_digit())
                        && {
                            let field = |at: usize| {
                                u32::from(value[at] - b'0') * 10 + u32::from(value[at + 1] - b'0')
                            };
                            let limit = if value[0] == b'+' { 14 } else { 12 };
                            field(1) < limit || (field(1) == limit && field(4) == 0)
                        }
                        && (value[4] - b'0') * 10 + (value[5] - b'0') <= 59
                }
                0x9102 => ty == 5 && n == 1 && rats(value)[0].0 > 0,
                0x9214 => {
                    // SubjectArea: location (2), circle
                    // diameter (3), or rectangle width and
                    // height (4); an extent is positive.
                    let v = shorts(value);
                    ty == 3 && (2..=4).contains(&n) && v[2..].iter().all(|e| *e > 0)
                }
                // ExifVersion: a defined Exif version
                // (2.0, 2.1, 2.2, 2.21, 2.3, 2.31, 2.32,
                // or 3.0), not any four digits.
                0x9000 => {
                    ty == 7
                        && n == 4
                        && matches!(
                            value,
                            b"0200"
                                | b"0210"
                                | b"0220"
                                | b"0221"
                                | b"0230"
                                | b"0231"
                                | b"0232"
                                | b"0300"
                        )
                }
                // FlashPixVersion: 0100 is the only
                // defined version.
                0xA000 => ty == 7 && n == 4 && value == b"0100",
                0x9101 => {
                    ty == 7
                        && n == 4
                        && value.iter().all(|b| *b <= 6)
                        && value
                            .iter()
                            .enumerate()
                            .all(|(i, b)| *b == 0 || !value[i + 1..].contains(b))
                }
                0x9207 => ty == 3 && n == 1 && (short1(value) <= 6 || short1(value) == 255),
                0x927C => ty == 7,
                0x9286 => {
                    // UserComment: an 8-byte character-code
                    // prefix, then a payload in that code
                    // (ASCII printable, UNICODE whole
                    // UTF-16 units; JIS/unstated opaque).
                    ty == 7
                        && n >= 8
                        && match &value[..8] {
                            b"ASCII\0\0\0" => value[8..]
                                .iter()
                                .all(|b| (0x20..=0x7E).contains(b) || *b == b'\n'),
                            b"UNICODE\0" => (value.len() - 8) % 2 == 0,
                            b"JIS\0\0\0\0\0" => true,
                            b"\0\0\0\0\0\0\0\0" => true,
                            _ => false,
                        }
                }
                0x9290 | 0x9291 | 0x9292 => {
                    ty == 2 && n >= 2 && value[..value.len() - 1].iter().all(|b| b.is_ascii_digit())
                }
                0xA001 => ty == 3 && n == 1 && matches!(short1(value), 1 | 2 | 0xFFFF),
                0xA002 | 0xA003 => dim(ty, n, value),
                // FocalPlane resolutions and
                // ExposureIndex are positive, as
                // XResolution is; FlashEnergy and
                // DigitalZoomRatio may state zero.
                0xA20E | 0xA20F | 0xA215 => ty == 5 && n == 1 && rats(value)[0].0 > 0,
                0xA20B | 0xA404 => ty == 5 && n == 1,
                0x8828 | 0xA20C => {
                    // OECF / SpatialFrequencyResponse
                    // table: columns and rows SHORTs,
                    // that many NUL-terminated ASCII
                    // column names, then rows*columns
                    // SRATIONAL values (nonzero
                    // denominators), nothing else.
                    ty == 7 && value.len() >= 4 && {
                        let grid = shorts(&value[..4]);
                        let (cols, rows) = (grid[0] as usize, grid[1] as usize);
                        let mut at = 4usize;
                        let mut names_ok = cols > 0 && rows > 0;
                        for _ in 0..cols {
                            let start = at;
                            while at < value.len() && value[at] != 0 {
                                if !(0x20..=0x7E).contains(&value[at]) {
                                    names_ok = false;
                                }
                                at += 1;
                            }
                            if at >= value.len() || at == start {
                                names_ok = false;
                                break;
                            }
                            at += 1;
                        }
                        names_ok
                            && value.len() - at == rows * cols * 8
                            && value[at..]
                                .chunks_exact(8)
                                .all(|pair| pair[4..8] != [0, 0, 0, 0])
                    }
                }
                0xA20D => ty == 7,
                0xA40B => {
                    // DeviceSettingDescription: columns
                    // and rows SHORTs, then UCS-2
                    // NUL-terminated setting strings,
                    // rows*columns of them (a leading
                    // signature string is also stated
                    // in some descriptions).
                    ty == 7 && value.len() >= 6 && value.len() % 2 == 0 && {
                        let grid = shorts(&value[..4]);
                        let cells = grid[0] as usize * grid[1] as usize;
                        let units = shorts(&value[4..]);
                        cells > 0
                            && units.last() == Some(&0)
                            && matches!(
                                units.iter().filter(|u| **u == 0).count(),
                                c if c == cells || c == cells + 1
                            )
                            && units.iter().all(|u| {
                                *u == 0
                                    || (*u >= 0x20 && *u != 0x7F && !(0xD800..=0xDFFF).contains(u))
                            })
                    }
                }
                0xA214 => ty == 3 && n == 2,
                0xA210 => {
                    // FocalPlaneResolutionUnit: none, inch,
                    // cm, mm, or um.
                    ty == 3 && n == 1 && (1..=5).contains(&short1(value))
                }
                // SensingMethod: 6 is unassigned (1 not
                // defined, 2/3/4 chip counts, 5/8 colour-
                // sequential, 7 trilinear).
                0xA217 => ty == 3 && n == 1 && matches!(short1(value), 1 | 2 | 3 | 4 | 5 | 7 | 8),
                0xA300 => ty == 7 && n == 1 && value[0] == 3,
                0xA301 => ty == 7 && n == 1 && value[0] == 1,
                0xA302 => {
                    // CFAPattern: repeat rows/columns as
                    // SHORTs, then that many colour codes
                    // 0..=6 (red, green, blue, cyan,
                    // magenta, yellow, white).
                    ty == 7 && n >= 5 && {
                        let grid = shorts(&value[..4]);
                        let (rows, cols) = (grid[0] as u64, grid[1] as u64);
                        rows > 0
                            && cols > 0
                            && n == 4 + rows * cols
                            && value[4..].iter().all(|b| *b <= 6)
                    }
                }
                0xA401 | 0xA403 => ty == 3 && n == 1 && short1(value) <= 1,
                0xA402 => ty == 3 && n == 1 && short1(value) <= 2,
                0xA405 => ty == 3 && n == 1,
                0xA406 => ty == 3 && n == 1 && short1(value) <= 3,
                0xA407 => ty == 3 && n == 1 && short1(value) <= 4,
                0xA408 | 0xA409 | 0xA40A => ty == 3 && n == 1 && short1(value) <= 2,
                0xA40C => ty == 3 && n == 1 && short1(value) <= 3,
                0xA420 => ty == 2 && n == 33 && value[..32].iter().all(|b| b.is_ascii_hexdigit()),
                0xA430 | 0xA431 | 0xA433 | 0xA434 | 0xA435 => ty == 2,
                0xA432 => {
                    // LensSpecification: minimum/maximum
                    // focal length, then minimum/maximum
                    // F-number (0 = unknown); a stated
                    // minimum does not exceed its maximum.
                    let r = rats(value);
                    let ordered = |lo: (u32, u32), hi: (u32, u32)| {
                        lo.0 == 0
                            || hi.0 == 0
                            || u128::from(lo.0) * u128::from(hi.1)
                                <= u128::from(hi.0) * u128::from(lo.1)
                    };
                    ty == 5 && n == 4 && ordered(r[0], r[1]) && ordered(r[2], r[3])
                }
                // CompositeImage: 1 unknown, 2 not a
                // composite, 3 composite capture;
                // SourceImageNumberOfCompositeImage two
                // nonzero SHORT counts;
                // SourceExposureTimes UNDEFINED (its
                // internal layout is not stated here).
                // Source tags contradict an explicit
                // not-a-composite state, checked below;
                // whether a composite requires them and
                // the order of the two counts are not
                // stated here.
                0xA460 => {
                    composite_state = Some(short1(value));
                    ty == 3 && n == 1 && (1..=3).contains(&short1(value))
                }
                0xA461 => {
                    source_number = true;
                    ty == 3 && n == 2 && shorts(value).iter().all(|v| *v > 0)
                }
                0xA462 => {
                    source_times = true;
                    ty == 7
                }
                0xA500 => ty == 5 && n == 1 && rats(value)[0].0 > 0,
                0x9C9B..=0x9C9F => {
                    // XP tags: a NUL-terminated UCS-2
                    // string stated as BYTEs.
                    ty == 1 && n >= 2 && n % 2 == 0 && {
                        let units: Vec<u16> = value
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        units.last() == Some(&0)
                            && units[..units.len() - 1]
                                .iter()
                                .all(|u| *u >= 0x20 && *u != 0x7F && !(0xD800..=0xDFFF).contains(u))
                    }
                }
                // GPS and Interop tags share low numbers;
                // placement has already stated the IFD.
                // GPSVersionID: a defined GPS version,
                // 2.0..=2.4 with trailing bytes zero.
                0x0000 => {
                    ty == 1 && n == 4 && value[0] == 2 && value[1] <= 4 && value[2..] == [0, 0]
                }
                0x0001 if kind == Ifd::Gps => {
                    lat_ref = true;
                    ty == 2 && n == 2 && matches!(value[0], b'N' | b'S')
                }
                0x0001 => ty == 2 && n == 4 && matches!(&value[..3], b"R98" | b"THM"),
                0x0002 if kind == Ifd::Gps => {
                    lat = true;
                    ty == 5 && coord(value, 90)
                }
                // InteropVersion: 0100 only, as above.
                0x0002 => ty == 7 && n == 4 && value == b"0100",
                0x0003 => {
                    lon_ref = true;
                    ty == 2 && n == 2 && matches!(value[0], b'E' | b'W')
                }
                0x0004 => {
                    lon = true;
                    ty == 5 && coord(value, 180)
                }
                0x0005 => {
                    alt_ref = true;
                    ty == 1 && n == 1 && value[0] <= 1
                }
                0x0006 | 0x000B | 0x000D | 0x001A | 0x001F => {
                    match tag {
                        0x0006 => alt = true,
                        0x000D => speed = true,
                        0x001A => dist = true,
                        _ => {}
                    }
                    ty == 5 && n == 1
                }
                0x0007 => {
                    let r = rats(value);
                    ty == 5
                        && n == 3
                        && u64::from(r[0].0) < 24 * u64::from(r[0].1)
                        && u64::from(r[1].0) < 60 * u64::from(r[1].1)
                        && u64::from(r[2].0) < 61 * u64::from(r[2].1)
                }
                0x0008 | 0x0012 => ty == 2,
                0x0009 => ty == 2 && n == 2 && matches!(value[0], b'A' | b'V'),
                0x000A => ty == 2 && n == 2 && matches!(value[0], b'2' | b'3'),
                0x000C | 0x0019 => {
                    if tag == 0x000C {
                        speed_ref = true;
                    } else {
                        dist_ref = true;
                    }
                    ty == 2 && n == 2 && matches!(value[0], b'K' | b'M' | b'N')
                }
                0x000E | 0x0010 | 0x0017 => {
                    match tag {
                        0x000E => track_ref = true,
                        0x0010 => img_ref = true,
                        _ => bear_ref = true,
                    }
                    ty == 2 && n == 2 && matches!(value[0], b'T' | b'M')
                }
                0x000F | 0x0011 | 0x0018 => {
                    match tag {
                        0x000F => track = true,
                        0x0011 => img = true,
                        _ => bear = true,
                    }
                    ty == 5
                        && n == 1
                        && u64::from(rats(value)[0].0) < 360 * u64::from(rats(value)[0].1)
                }
                0x0013 => {
                    dlat_ref = true;
                    ty == 2 && n == 2 && matches!(value[0], b'N' | b'S')
                }
                0x0014 => {
                    dlat = true;
                    ty == 5 && coord(value, 90)
                }
                0x0015 => {
                    dlon_ref = true;
                    ty == 2 && n == 2 && matches!(value[0], b'E' | b'W')
                }
                0x0016 => {
                    dlon = true;
                    ty == 5 && coord(value, 180)
                }
                0x001B | 0x001C => {
                    // As UserComment: the payload is
                    // stated in the prefix's code --
                    // ASCII printable text with one
                    // optional trailing NUL terminator,
                    // UNICODE whole UTF-16 units;
                    // JIS/unstated opaque.
                    ty == 7
                        && n >= 8
                        && match &value[..8] {
                            b"ASCII\0\0\0" => {
                                let payload = &value[8..];
                                let end = if payload.last() == Some(&0) {
                                    payload.len() - 1
                                } else {
                                    payload.len()
                                };
                                payload[..end]
                                    .iter()
                                    .all(|b| (0x20..=0x7E).contains(b) || *b == b'\n')
                            }
                            b"UNICODE\0" => (value.len() - 8) % 2 == 0,
                            b"JIS\0\0\0\0\0" => true,
                            b"\0\0\0\0\0\0\0\0" => true,
                            _ => false,
                        }
                }
                0x001D => {
                    ty == 2
                        && n == 11
                        && value[4] == b':'
                        && value[7] == b':'
                        && value[10] == 0
                        && value[..10]
                            .iter()
                            .enumerate()
                            .all(|(i, b)| matches!(i, 4 | 7) || b.is_ascii_digit())
                        && {
                            let field = |at: usize| {
                                u32::from(value[at] - b'0') * 10 + u32::from(value[at + 1] - b'0')
                            };
                            let year = field(0) * 100 + field(2);
                            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                            let days = match field(5) {
                                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                                4 | 6 | 9 | 11 => 30,
                                2 if leap => 29,
                                2 => 28,
                                _ => 0,
                            };
                            (1..=days).contains(&field(8))
                        }
                }
                0x001E => ty == 3 && n == 1 && short1(value) <= 1,
                0x1000 => ty == 2,
                0x1001 | 0x1002 => dim(ty, n, value),
                _ => true,
            };
            if !form {
                return false;
            }
        }
        // Thumbnail/GPS pairs stated whole.
        if lat_ref != lat
            || lon_ref != lon
            || alt_ref != alt
            || speed_ref != speed
            || track_ref != track
            || img_ref != img
            || dlat_ref != dlat
            || dlon_ref != dlon
            || bear_ref != bear
            || dist_ref != dist
        {
            return false;
        }
        // Source-image tags state a composite capture;
        // they contradict CompositeImage 2 (explicitly
        // not a composite).
        if composite_state == Some(2) && (source_number || source_times) {
            return false;
        }
        // BitsPerSample states one value per sample.
        if let (Some(bps), Some(spp)) = (bps_count, spp_value) {
            if bps != u64::from(spp) {
                return false;
            }
        }
        // SamplesPerPixel states at least the
        // photometric colour components (gray/palette
        // one, RGB/YCbCr three); ExtraSamples counts
        // exactly the samples past them, and in any
        // case fewer than every sample. A 768-entry
        // TransferFunction states three colour tables.
        let components = photometric.map(|photo| if matches!(photo, 2 | 6) { 3 } else { 1 });
        if let (Some(components), Some(spp)) = (components, spp_value) {
            if u64::from(spp) < components {
                return false;
            }
        }
        if let Some(extra) = extra_count {
            if spp_value.is_some_and(|spp| extra >= u64::from(spp)) {
                return false;
            }
            if let (Some(components), Some(spp)) = (components, spp_value) {
                if extra != u64::from(spp) - components {
                    return false;
                }
            }
        }
        if transfer_count == Some(768)
            && (spp_value.is_some_and(|spp| spp < 3)
                || components.is_some_and(|components| components != 3))
        {
            return false;
        }
        match (&strip_offsets, &strip_counts) {
            (None, None) => {}
            (Some(offsets), Some(counts)) => {
                if offsets.len() != counts.len()
                    || counts.iter().any(|c| *c == 0)
                    || compression == Some(6)
                {
                    return false;
                }
                if kind == Ifd::Main1 {
                    // Thumbnail strips lie in the profile.
                    for (offset, count) in offsets.iter().zip(counts) {
                        let (offset, count) = (*offset as usize, *count as usize);
                        if offset < 8
                            || offset % 2 != 0
                            || offset.checked_add(count).is_none_or(|e| e > data.len())
                        {
                            return false;
                        }
                        value_ranges.push((offset, offset + count));
                    }
                }
            }
            _ => return false,
        }
        match (jpeg_offset, jpeg_length) {
            (None, None) => {}
            (Some(offset), Some(length)) => {
                let (offset, length) = (offset as usize, length as usize);
                if kind != Ifd::Main1
                    || compression != Some(6)
                    || strip_offsets.is_some()
                    || length < 4
                    || offset < 8
                    || offset % 2 != 0
                    || offset.checked_add(length).is_none_or(|e| e > data.len())
                    || data[offset..offset + 2] != [0xFF, 0xD8]
                    || data[offset + length - 2..offset + length] != [0xFF, 0xD9]
                {
                    return false;
                }
                value_ranges.push((offset, offset + length));
            }
            _ => return false,
        }
    }
    // IFDs overlap neither each other nor external
    // values; values overlap only as exact aliases.
    let overlaps = |a: &(usize, usize), b: &(usize, usize)| a.0 < b.1 && b.0 < a.1;
    ifd_ranges.iter().enumerate().all(|(i, range)| {
        ifd_ranges[i + 1..]
            .iter()
            .all(|other| !overlaps(range, other))
            && value_ranges.iter().all(|value| !overlaps(range, value))
    }) && value_ranges.iter().enumerate().all(|(i, range)| {
        value_ranges[i + 1..]
            .iter()
            .all(|other| range == other || !overlaps(range, other))
    })
}

/// Whether a PNG value is a whole image: signature,
/// then whole chunks whose CRCs verify, one IHDR
/// first stating a legal bit-depth/colour-type pair
/// and positive dimensions, PLTE where the colour
/// type requires or allows it (before the data),
/// consecutive IDAT chunks carrying the pixels, and
/// an empty IEND exactly last. The IDATs concatenate
/// to one zlib stream inflating to exactly the
/// scanlines the IHDR states (a filter byte 0..=4
/// per row, Adam7 pass geometry when interlaced),
/// Adler-32 matching, inflated size bounded at
/// 64 MiB. Palette images are unfiltered (every
/// filter type, Adam7 passes when interlaced) and
/// every reconstructed index names a PLTE entry;
/// tRNS is exact for its colour type (after PLTE,
/// before IDAT, no longer than the palette; sample
/// values in range for gray/RGB; never with alpha).
/// The ancillary colour chunks bKGD, gAMA, cHRM,
/// sRGB, iCCP, and sBIT are singletons in their
/// stated position with their stated lengths and
/// value ranges, iCCP inflating to an exact ICC
/// profile of the image's colour space; an unknown
/// critical chunk is refused and an unknown
/// ancillary chunk ignored. hIST counts the PLTE
/// entries; pHYs, tIME, eXIf, cICP, mDCV, and cLLI
/// are singletons of their stated form (eXIf a whole
/// TIFF/Exif structure before IDAT; cICP with
/// assigned H.273 code points, RGB matrix, replacing
/// the legacy colour chunks); a text keyword is
/// stated once across tEXt/zTXt/iTXt (iTXt repeating
/// it only across languages) with exact text; sPLT
/// entries are
/// whole and frequency-sorted; text keywords and
/// sPLT names are case-sensitive. APNG acTL stands
/// before PLTE and IDAT, acTL/fcTL/fdAT sequence
/// numbers run consecutively from zero,
/// frame rectangles lie in the canvas, the pre-IDAT
/// fcTL names the whole default image, and each later
/// frame's fdAT data inflates to its exact scanlines.
fn png_value_exact(value: &[u8]) -> bool {
    if !value.starts_with(b"\x89PNG\r\n\x1a\n") {
        return false;
    }
    let mut at = 8usize;
    // (width, height, depth, colour, interlace)
    let mut ihdr: Option<(u32, u32, u8, u8, u8)> = None;
    let mut saw_plte = false;
    let mut plte_entries = 0u32;
    let mut saw_trns = false;
    let mut saw_bkgd = false;
    // bKGD/tRNS precede PLTE only when no PLTE follows:
    // both follow the PLTE chunk if one is present.
    let mut bkgd_or_trns_before_plte = false;
    let mut saw_colour_chunk = [false; 5]; // gAMA cHRM sRGB iCCP sBIT
    let mut saw_idat = false;
    let mut idat_done = false;
    let mut idat: Vec<u8> = Vec::new();
    // Singletons among the remaining named chunks.
    let mut saw_singleton = [false; 6]; // hIST pHYs tIME eXIf mDCV cLLI
    let mut saw_cicp = false;
    let mut text_keywords: Vec<Vec<u8>> = Vec::new();
    let mut itxt_keywords: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut splt_names: Vec<Vec<u8>> = Vec::new();
    // APNG: stated frame count, next sequence number,
    // fcTL count, and the current frame (width, height,
    // fdAT data, is the default image, fdAT finished).
    let mut apng_frames: Option<u32> = None;
    let mut apng_seq = 0u32;
    let mut apng_fctl = 0u32;
    let mut apng_frame: Option<(u32, u32, Vec<u8>, bool, bool)> = None;
    while at + 12 <= value.len() {
        let len = u32::from_be_bytes(value[at..at + 4].try_into().unwrap());
        let kind: [u8; 4] = value[at + 4..at + 8].try_into().unwrap();
        let Some(end) = (at + 12).checked_add(len as usize) else {
            return false;
        };
        if len > 0x7FFF_FFFF
            || end > value.len()
            || !kind.iter().all(|b| b.is_ascii_alphabetic())
            || !kind[2].is_ascii_uppercase() // reserved bit
            || png_crc32(&value[at + 4..end - 4])
                != u32::from_be_bytes(value[end - 4..end].try_into().unwrap())
        {
            return false;
        }
        let data = &value[at + 8..end - 4];
        match &kind {
            b"IHDR" => {
                if ihdr.is_some() || at != 8 || len != 13 {
                    return false;
                }
                let w = u32::from_be_bytes(data[..4].try_into().unwrap());
                let h = u32::from_be_bytes(data[4..8].try_into().unwrap());
                let (depth, colour) = (data[8], data[9]);
                let pair_ok = match colour {
                    0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                    2 | 4 | 6 => matches!(depth, 8 | 16),
                    3 => matches!(depth, 1 | 2 | 4 | 8),
                    _ => false,
                };
                if w == 0
                    || w > 0x7FFF_FFFF
                    || h == 0
                    || h > 0x7FFF_FFFF
                    || !pair_ok
                    || data[10] != 0 // compression
                    || data[11] != 0 // filter
                    || data[12] > 1
                // interlace
                {
                    return false;
                }
                ihdr = Some((w, h, depth, colour, data[12]));
            }
            b"PLTE" => {
                let Some((_, _, depth, colour, _)) = ihdr else {
                    return false;
                };
                if saw_plte
                    || saw_idat
                    || bkgd_or_trns_before_plte
                    || !matches!(colour, 2 | 3 | 6)
                    || len == 0
                    || len % 3 != 0
                    || len / 3 > 256
                    || (colour == 3 && len / 3 > 1u32 << depth)
                {
                    return false;
                }
                saw_plte = true;
                plte_entries = len / 3;
            }
            b"tRNS" => {
                let Some((_, _, depth, colour, _)) = ihdr else {
                    return false;
                };
                if saw_trns || saw_idat {
                    return false;
                }
                if !saw_plte {
                    bkgd_or_trns_before_plte = true;
                }
                let sample_ok = |at: usize| {
                    depth == 16
                        || u32::from(u16::from_be_bytes(data[at..at + 2].try_into().unwrap()))
                            < 1u32 << depth
                };
                let ok = match colour {
                    3 => saw_plte && len >= 1 && len <= plte_entries,
                    0 => len == 2 && sample_ok(0),
                    2 => len == 6 && sample_ok(0) && sample_ok(2) && sample_ok(4),
                    _ => false, // alpha colour types carry no tRNS
                };
                if !ok {
                    return false;
                }
                saw_trns = true;
            }
            b"gAMA" | b"cHRM" | b"sRGB" | b"iCCP" | b"sBIT" => {
                let Some((_, _, depth, colour, _)) = ihdr else {
                    return false;
                };
                let slot = match &kind {
                    b"gAMA" => 0,
                    b"cHRM" => 1,
                    b"sRGB" => 2,
                    b"iCCP" => 3,
                    _ => 4,
                };
                // Singletons before PLTE and IDAT; cICP
                // replaces gAMA/cHRM/sRGB/iCCP (sBIT is
                // not a colour-space statement).
                if saw_colour_chunk[slot] || saw_plte || saw_idat || (saw_cicp && slot != 4) {
                    return false;
                }
                saw_colour_chunk[slot] = true;
                let u32_at = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
                let ok = match &kind {
                    // Gamma times 100000, a positive PNG
                    // unsigned integer.
                    b"gAMA" => len == 4 && (1..=0x7FFF_FFFF).contains(&u32_at(0)),
                    // White and RGB primary chromaticities,
                    // x/y times 100000: each pair names a
                    // point of the CIE xy diagram (x, y in
                    // range, x + y at most one, not both
                    // zero).
                    b"cHRM" => {
                        len == 32
                            && (0..4).all(|i| {
                                let (x, y) = (u32_at(8 * i), u32_at(8 * i + 4));
                                x <= 100_000 && y <= 100_000 && x + y <= 100_000 && (x, y) != (0, 0)
                            })
                    }
                    // One rendering-intent byte, 0..=3.
                    b"sRGB" => len == 1 && data[0] <= 3,
                    // Significant bits per channel, each
                    // 1..=sample depth (8 for palette).
                    b"sBIT" => {
                        let channels = match colour {
                            0 => 1,
                            4 => 2,
                            2 | 3 => 3,
                            _ => 4,
                        };
                        let sample_depth = if colour == 3 { 8 } else { depth };
                        len as usize == channels
                            && data.iter().all(|b| (1..=sample_depth).contains(b))
                    }
                    // iCCP: a profile name (1..=79 Latin-1
                    // printable bytes, no leading, trailing,
                    // or consecutive spaces), a NUL, a zero
                    // compression method, and a zlib stream
                    // inflating exactly (Adler-32 matching,
                    // 64 MiB bound as for IDAT) to an ICC
                    // profile whose colour space is RGB for
                    // colour images and GRAY for greyscale.
                    _ => {
                        let Some(nul) = data.iter().position(|b| *b == 0) else {
                            return false;
                        };
                        let name = &data[..nul];
                        if name.is_empty()
                            || name.len() > 79
                            || name.first() == Some(&b' ')
                            || name.last() == Some(&b' ')
                            || name.windows(2).any(|pair| pair == b"  ")
                            || !name.iter().all(|b| (0x20..=0x7E).contains(b) || *b >= 0xA1)
                            || data.get(nul + 1) != Some(&0)
                        {
                            return false;
                        }
                        let stream = &data[nul + 2..];
                        if stream.len() < 7 {
                            return false;
                        }
                        let (cmf, flg) = (stream[0], stream[1]);
                        if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
                            || cmf & 0x0F != 8
                            || cmf >> 4 > 7
                            || flg & 0x20 != 0
                        {
                            return false;
                        }
                        let Ok((profile, consumed)) = crabby_core::archive::inflate_consumed_capped(
                            &stream[2..],
                            64 * 1024 * 1024,
                        ) else {
                            return false;
                        };
                        if stream.len() != 2 + consumed + 4
                            || adler32(&profile)
                                != u32::from_be_bytes(
                                    stream[stream.len() - 4..].try_into().unwrap(),
                                )
                            || icc_profile_exact(&profile).is_none()
                        {
                            return false;
                        }
                        let space = &profile[16..20];
                        if matches!(colour, 0 | 4) {
                            space == b"GRAY"
                        } else {
                            space == b"RGB "
                        }
                    }
                };
                if !ok {
                    return false;
                }
            }
            b"bKGD" => {
                let Some((_, _, depth, colour, _)) = ihdr else {
                    return false;
                };
                if saw_bkgd || saw_idat || (colour == 3 && !saw_plte) {
                    return false;
                }
                if !saw_plte {
                    bkgd_or_trns_before_plte = true;
                }
                let sample_ok = |at: usize| {
                    depth == 16
                        || u32::from(u16::from_be_bytes(data[at..at + 2].try_into().unwrap()))
                            < 1u32 << depth
                };
                let ok = match colour {
                    // A palette index naming a PLTE entry.
                    3 => len == 1 && u32::from(data[0]) < plte_entries,
                    0 | 4 => len == 2 && sample_ok(0),
                    _ => len == 6 && sample_ok(0) && sample_ok(2) && sample_ok(4),
                };
                if !ok {
                    return false;
                }
                saw_bkgd = true;
            }
            b"hIST" | b"pHYs" | b"tIME" | b"eXIf" | b"mDCV" | b"cLLI" => {
                let Some(_) = ihdr else {
                    return false;
                };
                let slot = match &kind {
                    b"hIST" => 0,
                    b"pHYs" => 1,
                    b"tIME" => 2,
                    b"eXIf" => 3,
                    b"mDCV" => 4,
                    _ => 5,
                };
                if saw_singleton[slot] {
                    return false;
                }
                saw_singleton[slot] = true;
                let u16_at = |at: usize| u16::from_be_bytes(data[at..at + 2].try_into().unwrap());
                let u32_at = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
                let ok = match &kind {
                    // One frequency per PLTE entry, after
                    // PLTE and before IDAT.
                    b"hIST" => saw_plte && !saw_idat && len == 2 * plte_entries,
                    // Pixels per unit on each axis (both
                    // stated) and a unit of 0 (aspect
                    // ratio) or 1 (metre), before IDAT.
                    b"pHYs" => {
                        !saw_idat && len == 9 && u32_at(0) > 0 && u32_at(4) > 0 && data[8] <= 1
                    }
                    // A real calendar date and time of
                    // day, leap second allowed; tIME may
                    // stand anywhere after IHDR.
                    b"tIME" => {
                        if len != 7 {
                            false
                        } else {
                            let (year, month, day) = (u32::from(u16_at(0)), data[2], data[3]);
                            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                            let days = match month {
                                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                                4 | 6 | 9 | 11 => 30,
                                2 if leap => 29,
                                2 => 28,
                                _ => 0,
                            };
                            year >= 1
                                && day >= 1
                                && day <= days
                                && data[4] < 24
                                && data[5] < 60
                                && data[6] <= 60
                        }
                    }
                    // An Exif TIFF profile, whole (see
                    // png_exif_exact), before IDAT.
                    b"eXIf" => !saw_idat && png_exif_exact(data),
                    // Mastering display colour volume:
                    // primaries and white point in the CIE
                    // xy diagram (coordinates in 1/50000),
                    // then max/min luminance, before PLTE
                    // and IDAT.
                    b"mDCV" => {
                        !saw_plte
                            && !saw_idat
                            && len == 24
                            && (0..4).all(|i| {
                                let (x, y) =
                                    (u32::from(u16_at(4 * i)), u32::from(u16_at(4 * i + 2)));
                                x <= 50_000 && y <= 50_000 && x + y <= 50_000 && (x, y) != (0, 0)
                            })
                            && u32_at(16) > 0
                            && u32_at(20) <= u32_at(16)
                    }
                    // Content light levels: frame-average
                    // never past the content maximum (zero
                    // states unknown), before PLTE/IDAT.
                    _ => {
                        !saw_plte
                            && !saw_idat
                            && len == 8
                            && (u32_at(0) == 0 || u32_at(4) <= u32_at(0))
                    }
                };
                if !ok {
                    return false;
                }
            }
            b"cICP" => {
                let Some(_) = ihdr else {
                    return false;
                };
                // Assigned H.273 code points, RGB matrix
                // coefficients (PNG is RGB/gray), a
                // full-range flag; before PLTE and IDAT,
                // replacing the legacy colour chunks.
                if saw_cicp
                    || saw_plte
                    || saw_idat
                    || len != 4
                    || !matches!(data[0], 1 | 4..=12 | 22)
                    || !matches!(data[1], 1 | 4..=18)
                    || data[2] != 0
                    || data[3] > 1
                    || saw_colour_chunk[..4].iter().any(|seen| *seen)
                {
                    return false;
                }
                saw_cicp = true;
            }
            b"tEXt" | b"zTXt" | b"iTXt" => {
                let Some(_) = ihdr else {
                    return false;
                };
                let Some(nul) = data.iter().position(|b| *b == 0) else {
                    return false;
                };
                let keyword = &data[..nul];
                if !png_name_exact(keyword) {
                    return false;
                }
                let ok = match &kind {
                    b"tEXt" => {
                        !text_keywords.iter().any(|k| k == keyword)
                            && !itxt_keywords.iter().any(|(k, _)| k == keyword)
                            && png_latin1_text_exact(&data[nul + 1..])
                    }
                    b"zTXt" => {
                        data.get(nul + 1) == Some(&0)
                            && !text_keywords.iter().any(|k| k == keyword)
                            && !itxt_keywords.iter().any(|(k, _)| k == keyword)
                            && png_zlib_exact(&data[nul + 2..])
                                .is_some_and(|plain| png_latin1_text_exact(&plain))
                    }
                    _ => {
                        // Compression flag/method, language
                        // tag, translated keyword, then
                        // UTF-8 text, compressed or not.
                        let (flag, method) = (data.get(nul + 1), data.get(nul + 2));
                        let rest = data.get(nul + 3..).unwrap_or(&[]);
                        let lang_end = rest.iter().position(|b| *b == 0);
                        match (flag, method, lang_end) {
                            (Some(flag), Some(0), Some(lang_end)) if *flag <= 1 => {
                                let language = &rest[..lang_end];
                                let after = &rest[lang_end + 1..];
                                let lang_ok = language.is_empty()
                                    || (language.split(|b| *b == b'-').all(|part| {
                                        !part.is_empty()
                                            && part.len() <= 8
                                            && part.iter().all(|b| b.is_ascii_alphanumeric())
                                    }) && language[0].is_ascii_alphabetic());
                                match after.iter().position(|b| *b == 0) {
                                    Some(translated_end) => {
                                        let translated = &after[..translated_end];
                                        let text = &after[translated_end + 1..];
                                        let plain = if *flag == 1 {
                                            png_zlib_exact(text)
                                        } else {
                                            Some(text.to_vec())
                                        };
                                        lang_ok
                                            && !text_keywords.iter().any(|k| k == keyword)
                                            && !itxt_keywords.iter().any(|(k, l)| {
                                                k == keyword && l.eq_ignore_ascii_case(language)
                                            })
                                            && png_utf8_text_exact(translated)
                                            && !translated.contains(&b'\n')
                                            && plain.is_some_and(|p| png_utf8_text_exact(&p))
                                    }
                                    None => false,
                                }
                            }
                            _ => false,
                        }
                    }
                };
                if !ok {
                    return false;
                }
                if &kind == b"iTXt" {
                    let rest = &data[nul + 3..];
                    let lang_end = rest.iter().position(|b| *b == 0).unwrap();
                    itxt_keywords.push((keyword.to_vec(), rest[..lang_end].to_vec()));
                } else {
                    text_keywords.push(keyword.to_vec());
                }
            }
            b"sPLT" => {
                let Some(_) = ihdr else {
                    return false;
                };
                let Some(nul) = data.iter().position(|b| *b == 0) else {
                    return false;
                };
                let name = &data[..nul];
                let depth = data.get(nul + 1).copied().unwrap_or(0);
                let entries = data.get(nul + 2..).unwrap_or(&[]);
                let entry = match depth {
                    8 => 6,
                    16 => 10,
                    _ => 0,
                };
                // Whole RGBA+frequency entries, sorted
                // in decreasing frequency, one palette
                // per name, before IDAT.
                if saw_idat
                    || !png_name_exact(name)
                    || splt_names.iter().any(|n| n == name)
                    || entry == 0
                    || entries.is_empty()
                    || entries.len() % entry != 0
                    || entries
                        .chunks_exact(entry)
                        .map(|e| u16::from_be_bytes(e[entry - 2..].try_into().unwrap()))
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|pair| pair[1] > pair[0])
                {
                    return false;
                }
                splt_names.push(name.to_vec());
            }
            b"acTL" => {
                let Some(_) = ihdr else {
                    return false;
                };
                // acTL stands before PLTE and IDAT.
                if apng_frames.is_some() || saw_plte || saw_idat || len != 8 {
                    return false;
                }
                let frames = u32::from_be_bytes(data[..4].try_into().unwrap());
                if frames == 0 {
                    return false;
                }
                apng_frames = Some(frames);
            }
            b"fcTL" => {
                let Some((w, h, depth, colour, interlace)) = ihdr else {
                    return false;
                };
                let Some(frames) = apng_frames else {
                    return false;
                };
                if len != 26 || apng_fctl >= frames {
                    return false;
                }
                let u32_at = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
                let (seq, fw, fh, fx, fy) =
                    (u32_at(0), u32_at(4), u32_at(8), u32_at(12), u32_at(16));
                // The prior frame is complete before the
                // next begins; a pre-IDAT fcTL is the
                // first frame and names the whole default
                // image. Delay denominator zero states
                // 100; dispose 0..=2, blend 0..=1.
                let prior_complete = match &apng_frame {
                    None => true,
                    Some((pw, ph, pdata, is_default, _)) => {
                        *is_default
                            || png_idat_exact(
                                pdata,
                                *pw,
                                *ph,
                                depth,
                                colour,
                                interlace,
                                plte_entries,
                            )
                    }
                };
                if seq != apng_seq
                    || fw == 0
                    || fh == 0
                    || fx.checked_add(fw).is_none_or(|end| end > w)
                    || fy.checked_add(fh).is_none_or(|end| end > h)
                    || data[24] > 2
                    || data[25] > 1
                    || !prior_complete
                    || (!saw_idat && (apng_fctl != 0 || fw != w || fh != h || fx != 0 || fy != 0))
                {
                    return false;
                }
                apng_seq += 1;
                apng_fctl += 1;
                apng_frame = Some((fw, fh, Vec::new(), !saw_idat, false));
            }
            b"fdAT" => {
                let Some(_) = ihdr else {
                    return false;
                };
                if apng_frames.is_none() || len < 4 {
                    return false;
                }
                let seq = u32::from_be_bytes(data[..4].try_into().unwrap());
                let Some((_, _, frame_data, is_default, finished)) = &mut apng_frame else {
                    return false;
                };
                if seq != apng_seq || *is_default || *finished {
                    return false;
                }
                apng_seq += 1;
                frame_data.extend_from_slice(&data[4..]);
            }
            b"IDAT" => {
                let Some((_, _, _, colour, _)) = ihdr else {
                    return false;
                };
                if idat_done || (colour == 3 && !saw_plte) {
                    return false;
                }
                saw_idat = true;
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                let Some((w, h, depth, colour, interlace)) = ihdr else {
                    return false;
                };
                let apng_complete = match apng_frames {
                    None => true,
                    Some(frames) => {
                        apng_fctl == frames
                            && match &apng_frame {
                                Some((fw, fh, frame_data, is_default, _)) => {
                                    *is_default
                                        || png_idat_exact(
                                            frame_data,
                                            *fw,
                                            *fh,
                                            depth,
                                            colour,
                                            interlace,
                                            plte_entries,
                                        )
                                }
                                None => false,
                            }
                    }
                };
                return len == 0
                    && saw_idat
                    && end == value.len()
                    && apng_complete
                    && png_idat_exact(&idat, w, h, depth, colour, interlace, plte_entries);
            }
            // An unknown ancillary chunk is ignored; an
            // unknown critical chunk (uppercase first
            // letter) names data a decoder cannot render
            // past, and no chunk precedes IHDR.
            _ => {
                if ihdr.is_none() || kind[0].is_ascii_uppercase() {
                    return false;
                }
            }
        }
        if saw_idat && &kind != b"IDAT" {
            idat_done = true;
        }
        if &kind != b"fdAT" {
            if let Some((_, _, frame_data, _, finished)) = &mut apng_frame {
                if !frame_data.is_empty() {
                    *finished = true;
                }
            }
        }
        at = end;
    }
    false
}

/// Whether concatenated IDAT data is exactly the zlib
/// stream of the scanlines an IHDR states: header
/// check bits, DEFLATE method, no preset dictionary,
/// the capped pure-Rust inflate ending exactly at a
/// matching Adler-32, inflated length equal to the
/// row geometry (Adam7 passes when interlaced), and
/// every row's filter byte in 0..=4. Palette rows are
/// unfiltered and every reconstructed index (packed
/// below depth 8, padding bits ignored) is below the
/// PLTE entry count.
fn png_idat_exact(
    idat: &[u8],
    w: u32,
    h: u32,
    depth: u8,
    colour: u8,
    interlace: u8,
    plte_entries: u32,
) -> bool {
    let channels: u64 = match colour {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return false,
    };
    let bits = channels * depth as u64;
    // (rows, pass width, row bytes) per pass, filter
    // byte included in the row bytes.
    let mut rows: Vec<(u64, u64, u64)> = Vec::new();
    if interlace == 0 {
        rows.push((h as u64, w as u64, 1 + (w as u64 * bits).div_ceil(8)));
    } else {
        for (x0, y0, dx, dy) in [
            (0u64, 0u64, 8u64, 8u64),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ] {
            let pass_w = (w as u64).saturating_sub(x0).div_ceil(dx);
            let pass_h = (h as u64).saturating_sub(y0).div_ceil(dy);
            if pass_w > 0 && pass_h > 0 {
                rows.push((pass_h, pass_w, 1 + (pass_w * bits).div_ceil(8)));
            }
        }
    }
    let Some(expected) = rows.iter().try_fold(0u64, |sum, (n, _, len)| {
        sum.checked_add(n.checked_mul(*len)?)
    }) else {
        return false;
    };
    if expected == 0 || expected > 64 * 1024 * 1024 || idat.len() < 7 {
        return false; // inflated bound, stated above
    }
    let (cmf, flg) = (idat[0], idat[1]);
    if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
        || cmf & 0x0F != 8
        || cmf >> 4 > 7
        || flg & 0x20 != 0
    {
        return false;
    }
    let Ok((plain, consumed)) = crabby_core::archive::inflate_consumed_capped(&idat[2..], expected)
    else {
        return false;
    };
    if plain.len() as u64 != expected || idat.len() != 2 + consumed + 4 {
        return false;
    }
    let stated_adler = u32::from_be_bytes(idat[idat.len() - 4..].try_into().unwrap());
    if adler32(&plain) != stated_adler {
        return false;
    }
    // Every row is unfiltered with the bytes-per-pixel
    // its colour type and depth state (one at palette
    // and packed-gray depths, up to eight for RGBA16);
    // the prior row is the previous row of the same
    // pass. Palette indices are then checked against
    // PLTE; non-palette sample values are in range by
    // construction at every depth.
    let bpp = ((channels * depth as u64).div_ceil(8)).max(1) as usize;
    let mut at = 0usize;
    for (n, pass_w, len) in rows {
        let mut prior = vec![0u8; len as usize - 1];
        for _ in 0..n {
            let filter = plain[at];
            if filter > 4 {
                return false;
            }
            {
                let filtered = &plain[at + 1..at + len as usize];
                let mut recon = vec![0u8; filtered.len()];
                for i in 0..filtered.len() {
                    let left = if i < bpp { 0 } else { recon[i - bpp] } as u32;
                    let up = prior[i] as u32;
                    let up_left = if i < bpp { 0 } else { prior[i - bpp] } as u32;
                    let predictor = match filter {
                        0 => 0,
                        1 => left,
                        2 => up,
                        3 => (left + up) / 2,
                        _ => {
                            let p = left as i32 + up as i32 - up_left as i32;
                            let (pa, pb, pc) = (
                                (p - left as i32).abs(),
                                (p - up as i32).abs(),
                                (p - up_left as i32).abs(),
                            );
                            if pa <= pb && pa <= pc {
                                left
                            } else if pb <= pc {
                                up
                            } else {
                                up_left
                            }
                        }
                    };
                    recon[i] = filtered[i].wrapping_add(predictor as u8);
                }
                for x in 0..pass_w {
                    if colour != 3 {
                        break;
                    }
                    let bit = x * depth as u64;
                    let byte = recon[(bit / 8) as usize];
                    let shift = 8 - depth as u64 - bit % 8;
                    let index = (byte >> shift) & ((1u16 << depth) - 1) as u8;
                    if u32::from(index) >= plte_entries {
                        return false;
                    }
                }
                prior = recon;
            }
            at += len as usize;
        }
    }
    at == plain.len()
}

/// Whether a BMP RLE8/RLE4 stream walks exactly the
/// stated geometry: encoded runs and absolute-mode
/// pixels stay inside the width on a live row, delta
/// escapes land inside the canvas, end-of-line moves
/// to a row that exists, and an end-of-bitmap marker
/// is exactly the last pair. Rows left unwritten at
/// the end marker are the format's own default.
fn bmp_rle_exact(stream: &[u8], width: u64, height: u64, bpp: u64) -> bool {
    let (mut x, mut y, mut at) = (0u64, 0u64, 0usize);
    loop {
        let Some(&[count, code]) = stream.get(at..at + 2) else {
            return false;
        };
        at += 2;
        if count > 0 {
            if y >= height || x + count as u64 > width {
                return false;
            }
            x += count as u64;
            continue;
        }
        match code {
            0 => {
                y += 1;
                if y > height {
                    return false;
                }
                x = 0;
            }
            1 => return at == stream.len(),
            2 => {
                let Some(&[dx, dy]) = stream.get(at..at + 2) else {
                    return false;
                };
                at += 2;
                x += dx as u64;
                y += dy as u64;
                if x > width || y > height {
                    return false;
                }
            }
            n => {
                let n = n as u64;
                if y >= height || x + n > width {
                    return false;
                }
                let bytes = if bpp == 8 { n } else { n.div_ceil(2) } as usize;
                let padded = bytes + bytes % 2;
                if at + padded > stream.len() {
                    return false;
                }
                at += padded;
                x += n;
            }
        }
    }
}

/// Whether a JPEG value is a whole segment stream:
/// SOI, length-prefixed segments that fit (DQT/DHT
/// tables exact, one SOF stating precision, positive
/// geometry — the DNL height-0 form is not accepted —
/// and component sampling), SOS scans naming SOF
/// components whose entropy data (stuffed FF, restart
/// markers) ends at a marker, and EOI exactly last.
/// Pixel data is walked, not decoded.
fn jpeg_value_exact(value: &[u8]) -> bool {
    if value.len() < 4 || !value.starts_with(&[0xFF, 0xD8]) {
        return false;
    }
    let mut at = 2usize;
    let mut components: Vec<u8> = Vec::new();
    let mut saw_scan = false;
    loop {
        if value.get(at) != Some(&0xFF) {
            return false;
        }
        while value.get(at + 1) == Some(&0xFF) {
            at += 1; // fill bytes before a marker
        }
        let Some(&marker) = value.get(at + 1) else {
            return false;
        };
        if marker == 0xD9 {
            return !components.is_empty() && saw_scan && at + 2 == value.len();
        }
        if matches!(marker, 0x00 | 0x01 | 0xD0..=0xD8) {
            return false; // stuffed/TEM/restart/SOI outside a scan
        }
        let Some(len_bytes) = value.get(at + 2..at + 4) else {
            return false;
        };
        let len = u16::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
        if len < 2 || at + 2 + len > value.len() {
            return false;
        }
        let payload = &value[at + 4..at + 2 + len];
        at += 2 + len;
        match marker {
            0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE
            | 0xCF => {
                if !components.is_empty() || payload.len() < 6 {
                    return false;
                }
                let precision = payload[0];
                let precision_ok = if marker == 0xC3 {
                    (2..=16).contains(&precision)
                } else {
                    matches!(precision, 8 | 12)
                };
                let h = u16::from_be_bytes(payload[1..3].try_into().unwrap());
                let w = u16::from_be_bytes(payload[3..5].try_into().unwrap());
                let n = payload[5] as usize;
                if !precision_ok
                    || w == 0
                    || h == 0
                    || n == 0
                    || n > 4
                    || payload.len() != 6 + 3 * n
                {
                    return false;
                }
                for i in 0..n {
                    let (id, sampling, quant) =
                        (payload[6 + 3 * i], payload[7 + 3 * i], payload[8 + 3 * i]);
                    if id == 0
                        || components.contains(&id)
                        || !(1..=4).contains(&(sampling >> 4))
                        || !(1..=4).contains(&(sampling & 0x0F))
                        || quant > 3
                    {
                        return false;
                    }
                    components.push(id);
                }
            }
            0xDA => {
                if components.is_empty() || payload.is_empty() {
                    return false;
                }
                let n = payload[0] as usize;
                if n == 0 || n > components.len() || payload.len() != 4 + 2 * n {
                    return false;
                }
                let mut seen: Vec<u8> = Vec::new();
                for i in 0..n {
                    let (id, tables) = (payload[1 + 2 * i], payload[2 + 2 * i]);
                    if !components.contains(&id)
                        || seen.contains(&id)
                        || tables >> 4 > 3
                        || tables & 0x0F > 3
                    {
                        return false;
                    }
                    seen.push(id);
                }
                if payload[1 + 2 * n + 2] & 0x0F > 13 || payload[1 + 2 * n + 2] >> 4 > 13 {
                    return false; // Ah/Al successive-approximation bits
                }
                // Entropy data until the next real marker.
                let start = at;
                loop {
                    let Some(&byte) = value.get(at) else {
                        return false;
                    };
                    if byte != 0xFF {
                        at += 1;
                        continue;
                    }
                    match value.get(at + 1) {
                        Some(0x00) | Some(0xD0..=0xD7) => at += 2,
                        Some(0xFF) => at += 1,
                        Some(_) => break,
                        None => return false,
                    }
                }
                if at == start {
                    return false; // a scan with no entropy data
                }
                saw_scan = true;
            }
            0xDB => {
                let mut rest = payload;
                if rest.is_empty() {
                    return false;
                }
                while !rest.is_empty() {
                    let (pq, tq) = (rest[0] >> 4, rest[0] & 0x0F);
                    let table = 1 + 64 * (pq as usize + 1);
                    if pq > 1 || tq > 3 || rest.len() < table {
                        return false;
                    }
                    rest = &rest[table..];
                }
            }
            0xC4 => {
                let mut rest = payload;
                if rest.is_empty() {
                    return false;
                }
                while !rest.is_empty() {
                    if rest.len() < 17 || rest[0] >> 4 > 1 || rest[0] & 0x0F > 3 {
                        return false;
                    }
                    let symbols: usize = rest[1..17].iter().map(|c| *c as usize).sum();
                    if symbols > 256 || rest.len() < 17 + symbols {
                        return false;
                    }
                    rest = &rest[17 + symbols..];
                }
            }
            0xDD | 0xDC => {
                if payload.len() != 2 {
                    return false;
                }
            }
            _ => {}
        }
    }
}

/// Whether a BMP value is a whole image: the
/// file-size field is the value length, reserved
/// bytes are zero, the DIB header (core or info
/// family) states one plane, a defined bit depth
/// and compression, and positive geometry whose
/// padded pixel rows (uncompressed forms) or RLE
/// row stream (bottom-up only, image size when
/// stated equal to the stream) lie whole after the
/// header and palette at the stated pixel offset.
fn bmp_value_exact(value: &[u8]) -> bool {
    if value.len() < 26 || !value.starts_with(b"BM") || value[6..10] != [0, 0, 0, 0] {
        return false;
    }
    let le16 = |at: usize| u16::from_le_bytes(value[at..at + 2].try_into().unwrap()) as u64;
    let le32 = |at: usize| u32::from_le_bytes(value[at..at + 4].try_into().unwrap()) as u64;
    if le32(2) != value.len() as u64 {
        return false;
    }
    let offset = le32(10);
    let dib = le32(14);
    // (width, height, bpp, palette bytes, pixel bytes
    // when the form states them, header end)
    // (width, height, bpp, palette, pixel bytes or RLE
    // flag, header end)
    let (width, height, bpp, palette, pixels, header_end, rle): (
        u64,
        u64,
        u64,
        u64,
        Option<u64>,
        u64,
        bool,
    ) = if dib == 12 {
        let (w, h, bpp) = (le16(18), le16(20), le16(24));
        if le16(22) != 1 || !matches!(bpp, 1 | 4 | 8 | 24) {
            return false;
        }
        let palette = if bpp <= 8 { 3 * (1u64 << bpp) } else { 0 };
        let stride = (w * bpp).div_ceil(32) * 4;
        (w, h, bpp, palette, Some(stride * h), 26, false)
    } else if matches!(dib, 40 | 52 | 56 | 108 | 124) {
        if value.len() as u64 <= 14 + dib {
            return false;
        }
        let w = i32::from_le_bytes(value[18..22].try_into().unwrap());
        let h = i32::from_le_bytes(value[22..26].try_into().unwrap());
        let bpp = le16(28);
        let compression = le32(30);
        let compression_ok = match compression {
            0 => true,
            1 => bpp == 8,               // RLE8
            2 => bpp == 4,               // RLE4
            3 => matches!(bpp, 16 | 32), // bitfields
            _ => false,
        };
        if w <= 0
            || h == 0
            || h == i32::MIN
            || le16(26) != 1
            || !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)
            || !compression_ok
        {
            return false;
        }
        let colours_used = le32(46);
        if bpp <= 8 && colours_used > 1u64 << bpp {
            return false;
        }
        let palette = if bpp <= 8 {
            4 * if colours_used == 0 {
                1u64 << bpp
            } else {
                colours_used
            }
        } else {
            0
        };
        // Bitfield masks follow a 40-byte header.
        let masks = u64::from(compression == 3 && dib == 40) * 12;
        let pixels = if matches!(compression, 0 | 3) {
            let stride = (w as u64 * bpp).div_ceil(32) * 4;
            let bytes = stride * h.unsigned_abs() as u64;
            let image_size = le32(34);
            if image_size != 0 && image_size < bytes {
                return false;
            }
            Some(bytes)
        } else {
            if h < 0 {
                return false; // RLE is bottom-up only
            }
            None
        };
        (
            w as u64,
            h.unsigned_abs() as u64,
            bpp,
            palette,
            pixels,
            14 + dib + masks,
            matches!(compression, 1 | 2),
        )
    } else {
        return false;
    };
    if width == 0 || height == 0 || bpp == 0 {
        return false;
    }
    if offset < header_end + palette || offset >= value.len() as u64 {
        return false;
    }
    if rle {
        let image_size = le32(34);
        (image_size == 0 || image_size == value.len() as u64 - offset)
            && bmp_rle_exact(&value[offset as usize..], width, height, bpp)
    } else {
        pixels.is_none_or(|bytes| offset + bytes <= value.len() as u64)
    }
}

/// Whether S/JIS text is structurally Shift_JIS:
/// single bytes 0x01..=0x7F, halfwidth katakana
/// 0xA1..=0xDF, and lead bytes 0x81..=0x9F /
/// 0xE0..=0xFC each followed by a trail byte
/// 0x40..=0x7E / 0x80..=0xFC. Anything else (0x80,
/// 0xA0, 0xFD..=0xFF, a truncated pair) names no
/// character a reader can agree on.
fn sjis_exact(value: &[u8]) -> bool {
    let mut at = 0usize;
    while at < value.len() {
        let byte = value[at];
        match byte {
            0x01..=0x7F | 0xA1..=0xDF => at += 1,
            0x81..=0x9F | 0xE0..=0xFC => {
                let Some(trail) = value.get(at + 1) else {
                    return false;
                };
                if !matches!(trail, 0x40..=0x7E | 0x80..=0xFC) {
                    return false;
                }
                at += 2;
            }
            _ => return false,
        }
    }
    !value.is_empty()
}

/// Whether an `ilst` `data` body is exactly a
/// well-known-type value: type-set 0, a defined type
/// code, a locale that is default, a `ctry`/`lang`
/// list index (existence is the caller's check), an
/// ISO 3166 country code, or a packed ISO 639-2/T
/// language, and a value of the size and form its
/// type states (valid UTF-8/UTF-16BE text, fixed-size
/// integers/floats/points, image magic matching the
/// claimed image type, finite floats). An undefined
/// type code names a value no reader can agree on.
fn ilst_data_exact(body: &[u8]) -> bool {
    if body.len() < 8 || body[0] != 0 {
        return false;
    }
    let type_code = u32::from_be_bytes([0, body[1], body[2], body[3]]);
    let country = u16::from_be_bytes(body[4..6].try_into().unwrap());
    let language = u16::from_be_bytes(body[6..8].try_into().unwrap());
    let country_ok = country <= 255 || country.to_be_bytes().iter().all(|b| b.is_ascii_uppercase());
    let language_ok = language <= 255 || packed_language_valid(language);
    if !country_ok || !language_ok {
        return false;
    }
    let value = &body[8..];
    let utf16_ok = |v: &[u8]| {
        if v.is_empty() || v.len() % 2 != 0 {
            return false;
        }
        let mut units = v.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
        while let Some(unit) = units.next() {
            match unit {
                0xD800..=0xDBFF => {
                    if !matches!(units.next(), Some(0xDC00..=0xDFFF)) {
                        return false;
                    }
                }
                0xDC00..=0xDFFF => return false,
                _ => {}
            }
        }
        true
    };
    let f32s_finite = |v: &[u8]| {
        v.chunks_exact(4)
            .all(|c| f32::from_be_bytes(c.try_into().unwrap()).is_finite())
    };
    // The enumeration is exactly the defined codes
    // below; text carries no NUL terminator or embedded
    // NUL, image values are whole files of the claimed
    // kind (JPEG segment stream with scans, PNG chunks
    // with verifying CRCs and IDAT scanlines, BMP
    // geometry whose pixel rows or RLE stream fit),
    // S/JIS text is structurally Shift_JIS,
    // and dimensions/rect sizes are positive. Pixel
    // data is measured, not decoded.
    match type_code {
        0 => true, // reserved: no type needed
        1 | 4 => !value.is_empty() && !value.contains(&0) && std::str::from_utf8(value).is_ok(),
        2 | 5 => utf16_ok(value) && !value.chunks_exact(2).any(|c| c == [0, 0]),
        3 => sjis_exact(value),        // S/JIS
        13 => jpeg_value_exact(value), // JPEG
        14 => png_value_exact(value),
        21 | 22 => (1..=4).contains(&value.len()),
        23 => value.len() == 4 && f32s_finite(value),
        24 => value.len() == 8 && f64::from_be_bytes(value.try_into().unwrap()).is_finite(),
        27 => bmp_value_exact(value),
        28 => {
            // A QuickTime metadata atom block: whole boxes.
            let mut at = 0usize;
            while at < value.len() {
                let Some((_, _, end)) = isobmff_box(value, at, value.len()) else {
                    return false;
                };
                at = end;
            }
            at > 0
        }
        65 | 75 => value.len() == 1,
        66 | 76 => value.len() == 2,
        67 | 77 => value.len() == 4,
        70 => value.len() == 8 && f32s_finite(value), // point
        71 => {
            value.len() == 8
                && value
                    .chunks_exact(4)
                    .all(|c| f32::from_be_bytes(c.try_into().unwrap()) > 0.0)
        } // dimensions
        72 => {
            value.len() == 16
                && f32s_finite(value)
                && value[8..]
                    .chunks_exact(4)
                    .all(|c| f32::from_be_bytes(c.try_into().unwrap()) > 0.0)
        } // rect: origin finite, size positive
        74 | 78 => value.len() == 8,
        79 => {
            value.len() == 72
                && value
                    .chunks_exact(8)
                    .all(|c| f64::from_be_bytes(c.try_into().unwrap()).is_finite())
        }
        _ => false,
    }
}

/// MD5 (RFC 1321), for the ICC profile ID: the one
/// digest the profile format itself names. Pure
/// Rust, no dependency for sixteen bytes.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let word = |i: usize| u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(word(g));
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in [a0, b0, c0, d0].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// Whether an ICC tag element is exactly the form
/// its tag states, for the tags whose form is fixed:
/// `desc`/`cprt` text forms (desc Macintosh
/// language/script codes in range, mluc assigned
/// ISO 639-1/3166-1 codes in canonical case) with
/// records inside the
/// element, one non-negative XYZ triple for the
/// primaries/white/black/luminance tags (white Y
/// positive), exact `curv`/`para` TRCs (para types
/// 1..=4 with positive exponent/scale, and for the
/// piecewise types a positive slope and a breakpoint
/// in (0, 1]), the Apple `vcgt` formula/table forms, a 3x3 `sf32`
/// chromatic adaptation matrix, and LUT transform
/// tags whose tables fit the element exactly and
/// whose channel counts agree with the profile
/// where the tag states them (`expected`: A2B data
/// channels in and PCS channels out, B2A and the
/// preview tags the reverse, gamt to one channel;
/// A2B/gamt carry an mAB element, B2A/preview an
/// mBA element, lut8/lut16 either). The clot output
/// colorant table is a clrt element, as clrt is.
/// mAB/mBA stage contents are exact:
/// B curves always, A curves iff CLUT, M curves iff
/// matrix, curve arrays of their stage's channel
/// count, a 48-byte matrix, and a CLUT whose grid,
/// precision, and data fit its extent. `pseq` entries
/// (signatures, attributes, technology, two mluc
/// descriptions) and `ncl2` named colours (vendor
/// flag, prefix/suffix, 32-byte names, PCS and device
/// coordinates for the profile's `channels`) are
/// exact and consumed whole. `calt` is a `dtim`
/// element stating a real calibration date/time.
/// `rig0` is a `sig`
/// element stating `prmg`, `vued`/`scrd` are `mluc`/
/// `desc` descriptions, and `resp`/`devs`/`scrn`/
/// `bfd ` state their own element types (`resp` an
/// `rcs2` set with its channel/measurement-count
/// header; the internals of those four, including
/// `resp` measurement signatures, are not
/// confirmable here and stay unpinned). Tags without
/// a fixed form here (private tags) are opaque and
/// need only a trailing-space-padded element type
/// signature; no form is claimed for them.
fn icc_tag_element_exact(
    sig: &[u8; 4],
    element: &[u8],
    expected: Option<(u8, u8)>,
    channels: u8,
) -> bool {
    let kind = &element[..4];
    let u32_at = |at: usize| u32::from_be_bytes(element[at..at + 4].try_into().unwrap());
    let mluc_exact = |e: &[u8]| {
        if e.len() < 16 {
            return false;
        }
        let count = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        let record_size = u32::from_be_bytes(e[12..16].try_into().unwrap());
        if count == 0 || record_size != 12 || 16 + 12 * count > e.len() {
            return false;
        }
        let mut seen: Vec<([u8; 2], [u8; 2])> = Vec::new();
        let mut strings: Vec<(usize, usize)> = Vec::new();
        for i in 0..count {
            let at = 16 + 12 * i;
            let language: [u8; 2] = e[at..at + 2].try_into().unwrap();
            let country: [u8; 2] = e[at + 2..at + 4].try_into().unwrap();
            let len = u32::from_be_bytes(e[at + 4..at + 8].try_into().unwrap()) as usize;
            let offset = u32::from_be_bytes(e[at + 8..at + 12].try_into().unwrap()) as usize;
            // Assigned ISO 639-1 language / ISO
            // 3166-1 alpha-2 country codes in
            // canonical case (deprecated language
            // synonyms and the exceptionally reserved
            // UK/EU country codes included).
            const LANGUAGES: &str = concat!(
                "aaabaeafakamanarasavayazbabebgbhbibmbnbobrbscacechcocrcscucvcyda",
                "dedvdzeeeleneoeseteufafffifjfofrfygagdglgngugvhahehihohrhthuhyhz",
                "iaidieigiiikioisitiujajvkakgkikjkkklkmknkokrkskukvkwkylalblgliln",
                "loltlulvmgmhmimkmlmnmrmsmtmynanbndnengnlnnnonrnvnyocojomorospapi",
                "plpsptqurmrnrorurwsascsdsesgsiskslsmsnsosqsrssstsusvswtatetgthti",
                "tktltntotrtstttyugukuruzvevivowawoxhyiyozazhzuiniwjijwmosh",
            );
            const COUNTRIES: &str = concat!(
                "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBS",
                "BTBVBWBYBZCACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZDEDJDKDMDODZECEE",
                "EGEHERESETFIFJFKFMFOFRGAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHM",
                "HNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJPKEKGKHKIKMKNKPKRKWKYKZLALBLC",
                "LILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNA",
                "NCNENFNGNINLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORSRURW",
                "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTKTLTMTNTO",
                "TRTTTVTWTZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTZAZMZWEUUK",
            );
            let assigned = |table: &str, code: [u8; 2]| {
                table.as_bytes().chunks_exact(2).any(|pair| pair == code)
            };
            if !assigned(LANGUAGES, language)
                || !assigned(COUNTRIES, country)
                || seen.iter().any(|(l, c)| {
                    l.eq_ignore_ascii_case(&language) && c.eq_ignore_ascii_case(&country)
                })
                || len == 0
                || len % 2 != 0
                || offset < 16 + 12 * count
                || offset.checked_add(len).is_none_or(|end| end > e.len())
                || e[offset..offset + len].chunks_exact(2).any(|c| {
                    let unit = u16::from_be_bytes([c[0], c[1]]);
                    unit == 0 || (unit < 0x20 && unit != 0x0A) || unit == 0x7F
                })
                || {
                    // UTF-16BE well-formed: surrogates in
                    // high/low pairs only.
                    let mut units = e[offset..offset + len]
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]));
                    let mut bad = false;
                    while let Some(unit) = units.next() {
                        match unit {
                            0xD800..=0xDBFF => {
                                if !matches!(units.next(), Some(0xDC00..=0xDFFF)) {
                                    bad = true;
                                    break;
                                }
                            }
                            0xDC00..=0xDFFF => {
                                bad = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    bad
                }
            {
                return false;
            }
            seen.push((language, country));
            strings.push((offset, offset + len));
        }
        // Records may alias one string exactly; a
        // partial overlap states two strings sharing
        // bytes neither owns.
        if strings.iter().enumerate().any(|(i, a)| {
            strings[i + 1..]
                .iter()
                .any(|b| a != b && a.0 < b.1 && b.0 < a.1)
        }) {
            return false;
        }
        // Bytes outside the header, records, and strings
        // are zero padding, and trailing padding past
        // the last string is under one four-byte
        // alignment step.
        let end = strings.iter().map(|(_, end)| *end).max().unwrap_or(0);
        e.len() - end < 4
            && (16 + 12 * count..e.len()).all(|at| {
                e[at] == 0
                    || strings
                        .iter()
                        .any(|(start, stop)| (*start..*stop).contains(&at))
            })
    };
    let desc_exact = |e: &[u8]| {
        // ASCII count including its NUL terminator, then
        // that non-empty string, then nothing or the
        // whole tail: Unicode language code and count,
        // that many UTF-16 units (a non-empty,
        // NUL-terminated, well-formed string with no
        // interior NUL or control units, or no string
        // and no language code), ScriptCode code, a
        // count of at most 67 including its NUL (a
        // non-empty string, or no string and no code),
        // and the fixed 67-byte ScriptCode field, zero
        // past its string.
        if e.len() < 12 {
            return false;
        }
        let count = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        if count < 2
            || 12 + count > e.len()
            || e[11 + count] != 0
            || !e[12..11 + count].iter().all(|b| (0x20..=0x7E).contains(b))
        {
            return false;
        }
        let tail = &e[12 + count..];
        if tail.is_empty() {
            return true;
        }
        if tail.len() < 8 {
            return false;
        }
        let unicode = u32::from_be_bytes(tail[4..8].try_into().unwrap()) as usize;
        let Some(script_at) = unicode
            .checked_mul(2)
            .and_then(|bytes| 8usize.checked_add(bytes))
        else {
            return false;
        };
        if tail.len() != script_at + 2 + 1 + 67 {
            return false;
        }
        let language = u32::from_be_bytes(tail[..4].try_into().unwrap());
        let units: Vec<u16> = tail[8..script_at]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let unicode_ok = if units.is_empty() {
            language == 0
        } else {
            units.len() >= 2
                && units[units.len() - 1] == 0
                && units[..units.len() - 1]
                    .iter()
                    .all(|unit| *unit >= 0x20 && *unit != 0x7F)
                && {
                    // UTF-16BE well-formed: surrogates
                    // in high/low pairs only.
                    let mut iter = units[..units.len() - 1].iter();
                    let mut bad = false;
                    while let Some(unit) = iter.next() {
                        match unit {
                            0xD800..=0xDBFF => {
                                if !matches!(iter.next(), Some(0xDC00..=0xDFFF)) {
                                    bad = true;
                                    break;
                                }
                            }
                            0xDC00..=0xDFFF => {
                                bad = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    !bad
                }
        };
        let script_code = u16::from_be_bytes(tail[script_at..script_at + 2].try_into().unwrap());
        // Macintosh codes: language 0..=151, script
        // 0..=32 or 0x7E (the Unicode script).
        if language > 151 || !(script_code <= 32 || script_code == 0x7E) {
            return false;
        }
        let script_count = tail[script_at + 2] as usize;
        let field = &tail[script_at + 3..];
        // One description three ways: a stated string
        // in the ASCII range is the ASCII string, not
        // a second description. A non-ASCII Unicode
        // string may transliterate differently and is
        // not compared byte-wise.
        let ascii = &e[12..11 + count];
        let unicode_agrees = units.is_empty()
            || units[..units.len() - 1].iter().any(|unit| *unit > 0x7E)
            || (units.len() - 1 == ascii.len()
                && units[..units.len() - 1]
                    .iter()
                    .zip(ascii)
                    .all(|(unit, byte)| *unit == u16::from(*byte)));
        let script_agrees =
            script_count == 0 || (script_count <= 67 && &field[..script_count - 1] == ascii);
        unicode_ok
            && unicode_agrees
            && script_agrees
            && script_count <= 67
            && script_count != 1
            && (script_count != 0 || script_code == 0)
            && (script_count == 0
                || (field[script_count - 1] == 0
                    && field[..script_count - 1]
                        .iter()
                        .all(|b| (0x20..=0x7E).contains(b))))
            && field[script_count..].iter().all(|b| *b == 0)
    };
    let text_exact = |e: &[u8]| {
        e.len() >= 10
            && e[e.len() - 1] == 0
            && e[8..e.len() - 1]
                .iter()
                .all(|b| (0x20..=0x7E).contains(b) || matches!(b, b'\r' | b'\n' | b'\t'))
    };
    // An assigned technology signature, or zero when
    // unstated (tech tag and pseq entries alike).
    let technology_exact = |field: &[u8]| {
        field == [0, 0, 0, 0]
            || matches!(
                field,
                b"fscn"
                    | b"dcam"
                    | b"rscn"
                    | b"ijet"
                    | b"twax"
                    | b"epho"
                    | b"esta"
                    | b"dsub"
                    | b"rpho"
                    | b"fprn"
                    | b"vidm"
                    | b"vidc"
                    | b"pjtv"
                    | b"CRT "
                    | b"PMD "
                    | b"AMD "
                    | b"KPCD"
                    | b"imgs"
                    | b"grav"
                    | b"offs"
                    | b"silk"
                    | b"flex"
                    | b"mpfs"
                    | b"mpfr"
                    | b"dmpc"
                    | b"dcpj"
            )
    };
    // A para curve's stated size, when its parameters
    // state a TRC: function types 0..=4 with their
    // parameter counts, a positive exponent g, a
    // positive scale a (types 1..=4), and for the
    // piecewise types 3/4 a positive linear slope c
    // and a breakpoint d in (0, 1]. The offsets b,
    // type-2 c, and type-4 e/f keep either sign, and
    // continuity at d is not stated.
    let para_size = |e: &[u8]| -> Option<usize> {
        if e.len() < 12 || e[10..12] != [0, 0] {
            return None;
        }
        let func = u16::from_be_bytes(e[8..10].try_into().unwrap());
        let params = match func {
            0 => 1,
            1 => 3,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => return None,
        };
        let size = 12 + 4 * params;
        if e.len() < size {
            return None;
        }
        let param = |i: usize| i32::from_be_bytes(e[12 + 4 * i..16 + 4 * i].try_into().unwrap());
        if param(0) <= 0
            || (func >= 1 && param(1) <= 0)
            || (func >= 3 && (param(3) <= 0 || !(1..=0x1_0000).contains(&param(4))))
        {
            return None;
        }
        Some(size)
    };
    match sig {
        b"desc" => match kind {
            b"mluc" => mluc_exact(element),
            b"desc" => desc_exact(element),
            _ => false,
        },
        b"cprt" => match kind {
            b"mluc" => mluc_exact(element),
            b"desc" => desc_exact(element),
            b"text" => text_exact(element),
            _ => false,
        },
        b"wtpt" | b"bkpt" | b"rXYZ" | b"gXYZ" | b"bXYZ" | b"lumi" => {
            // One XYZ triple; the white point Y and the
            // luminance Y are positive, and lumi states
            // Y only (X and Z zero).
            kind == b"XYZ "
                && element.len() == 20
                && [8, 12, 16]
                    .iter()
                    .all(|at| i32::from_be_bytes(element[*at..*at + 4].try_into().unwrap()) >= 0)
                && (sig != b"wtpt" || u32_at(12) != 0)
                && (sig != b"lumi" || (u32_at(8) == 0 && u32_at(12) != 0 && u32_at(16) == 0))
        }
        b"tech" | b"ciis" => {
            // signatureType stating an assigned value:
            // tech an assigned technology signature
            // (zero = unstated), ciis a colorimetric
            // intent image state.
            kind == b"sig "
                && element.len() == 12
                && if sig == b"tech" {
                    technology_exact(&element[8..12])
                } else {
                    matches!(
                        &element[8..12],
                        b"scoe" | b"sape" | b"fpce" | b"rhoc" | b"rpoc"
                    )
                }
        }
        b"targ" => kind == b"text" && text_exact(element),
        b"dmdd" | b"dmnd" => kind == b"mluc" && mluc_exact(element),
        b"meas" => {
            // measurementType: observer (0 unknown, 1
            // 1931, 2 1964), measured XYZ, geometry
            // (0 unknown, 1 0/45, 2 0/d), flare, and the
            // standard illuminant (0..=8).
            kind == b"meas"
                && element.len() == 36
                && u32_at(8) <= 2
                && [12, 16, 20]
                    .iter()
                    .all(|at| i32::from_be_bytes(element[*at..*at + 4].try_into().unwrap()) >= 0)
                && u32_at(24) <= 2
                && u32_at(32) <= 8
        }
        b"view" => {
            // viewingConditionsType: illuminant XYZ,
            // surround XYZ, standard illuminant 0..=8.
            kind == b"view"
                && element.len() == 36
                && [8, 12, 16, 20, 24, 28]
                    .iter()
                    .all(|at| i32::from_be_bytes(element[*at..*at + 4].try_into().unwrap()) >= 0)
                && u32_at(32) <= 8
        }
        b"chrm" => {
            // chromaticityType: the profile's channel
            // count, a phosphor type (0 unknown, 1
            // BT.709, 2 SMPTE RP145, 3 EBU, 4 P22), and
            // one CIE xy pair (u16Fixed16) per channel.
            if kind != b"chrm" || element.len() < 12 {
                return false;
            }
            let count = u16::from_be_bytes(element[8..10].try_into().unwrap());
            let phosphor = u16::from_be_bytes(element[10..12].try_into().unwrap());
            count == u16::from(channels)
                && phosphor <= 4
                && element.len() == 12 + 8 * count as usize
                && (0..count as usize).all(|i| {
                    let x = u32_at(12 + 8 * i) as u64;
                    let y = u32_at(16 + 8 * i) as u64;
                    (x != 0 || y != 0) && x + y <= 0x1_0000
                })
        }
        b"clro" => {
            // colorantOrderType: a count, then that many
            // channel indices, each stated once.
            if kind != b"clro" || element.len() < 12 {
                return false;
            }
            let count = u32_at(8) as usize;
            count > 0
                && element.len() == 12 + count
                && element[12..].iter().all(|c| *c < channels)
                && element[12..]
                    .iter()
                    .enumerate()
                    .all(|(i, c)| !element[12 + i + 1..].contains(c))
        }
        b"clrt" | b"clot" => {
            // colorantTableType (the clrt input table
            // and the clot output table alike): a count,
            // then entries
            // of a distinct non-empty 32-byte name and
            // three PCS values.
            if kind != b"clrt" || element.len() < 12 {
                return false;
            }
            let count = u32_at(8) as usize;
            if count == 0 || element.len() != 12 + 38 * count {
                return false;
            }
            let mut names: Vec<&[u8]> = Vec::new();
            for i in 0..count {
                let field = &element[12 + 38 * i..12 + 38 * i + 32];
                let text_len = field.iter().position(|b| *b == 0).unwrap_or(32);
                if text_len == 0
                    || !field[..text_len].iter().all(|b| (0x20..=0x7E).contains(b))
                    || !field[text_len..].iter().all(|b| *b == 0)
                    || names.contains(&&field[..text_len])
                {
                    return false;
                }
                names.push(&field[..text_len]);
            }
            true
        }
        b"rTRC" | b"gTRC" | b"bTRC" | b"kTRC" => match kind {
            b"curv" => {
                // Count 0 is identity, count 1 a positive
                // u8Fixed8 gamma, else a table.
                element.len() >= 12
                    && u32_at(8) as usize == (element.len() - 12) / 2
                    && (element.len() - 12) % 2 == 0
                    && (u32_at(8) != 1 || element[12..14] != [0, 0])
            }
            b"para" => para_size(element) == Some(element.len()),
            _ => false,
        },
        b"chad" => {
            // A 3x3 s15Fixed16 chromatic adaptation
            // matrix; an adaptation is invertible, so a
            // zero or singular matrix states none.
            if kind != b"sf32" || element.len() != 44 {
                return false;
            }
            let m: Vec<i128> = (0..9)
                .map(|i| {
                    i32::from_be_bytes(element[8 + 4 * i..12 + 4 * i].try_into().unwrap()) as i128
                })
                .collect();
            m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6])
                + m[2] * (m[3] * m[7] - m[4] * m[6])
                != 0
        }
        b"A2B0" | b"A2B1" | b"A2B2" | b"B2A0" | b"B2A1" | b"B2A2" | b"gamt" | b"pre0" | b"pre1"
        | b"pre2" => match kind {
            // The element type states the direction:
            // AToB/gamut carry lutAtoB (mAB), BToA/
            // preview carry lutBtoA (mBA); lut8/lut16
            // state either by channel counts alone.
            b"mAB "
                if matches!(
                    sig,
                    b"B2A0" | b"B2A1" | b"B2A2" | b"pre0" | b"pre1" | b"pre2"
                ) =>
            {
                false
            }
            b"mBA " if matches!(sig, b"A2B0" | b"A2B1" | b"A2B2" | b"gamt") => false,
            b"mft1" | b"mft2" => {
                // lut8/lut16: channel counts, grid
                // points, a 3x3 matrix, then input
                // tables, CLUT, and output tables of
                // exactly the stated size.
                if element.len() < 48 || element[11] != 0 {
                    return false;
                }
                let (inputs, outputs, grid) =
                    (element[8] as u64, element[9] as u64, element[10] as u64);
                if inputs == 0 || inputs > 15 || outputs == 0 || outputs > 15 || grid < 2 {
                    return false;
                }
                if let Some((want_in, want_out)) = expected {
                    if inputs != want_in as u64 || outputs != want_out as u64 {
                        return false;
                    }
                }
                let Some(clut) = grid
                    .checked_pow(inputs as u32)
                    .and_then(|cells| cells.checked_mul(outputs))
                else {
                    return false;
                };
                let total = if kind == b"mft1" {
                    48 + 256 * inputs + clut + 256 * outputs
                } else {
                    if element.len() < 52 {
                        return false;
                    }
                    let in_entries = u16::from_be_bytes(element[48..50].try_into().unwrap()) as u64;
                    let out_entries =
                        u16::from_be_bytes(element[50..52].try_into().unwrap()) as u64;
                    if in_entries == 0 || out_entries == 0 {
                        return false;
                    }
                    52 + 2 * in_entries * inputs + 2 * clut + 2 * out_entries * outputs
                };
                total == element.len() as u64
            }
            b"mAB " | b"mBA " => {
                let to_pcs = kind == b"mAB ";
                let (inputs, outputs) = (element[8], element[9]);
                if element.len() < 32
                    || inputs == 0
                    || inputs > 15
                    || outputs == 0
                    || outputs > 15
                    || element[10..12] != [0, 0]
                    || expected.is_some_and(|want| want != (inputs, outputs))
                {
                    return false;
                }
                // Stage offsets: B curves, matrix, M
                // curves, CLUT, A curves.
                let offsets: Vec<usize> = (0..5).map(|i| u32_at(12 + 4 * i) as usize).collect();
                let (b_off, matrix_off, m_off, clut_off, a_off) =
                    (offsets[0], offsets[1], offsets[2], offsets[3], offsets[4]);
                // The four legal stage combinations: B;
                // M+matrix+B; A+CLUT+B; all five.
                if b_off == 0
                    || (a_off == 0) != (clut_off == 0)
                    || (m_off == 0) != (matrix_off == 0)
                {
                    return false;
                }
                let mut present: Vec<usize> = offsets.iter().copied().filter(|o| *o != 0).collect();
                present.sort_unstable();
                if present
                    .iter()
                    .any(|o| *o < 32 || o % 4 != 0 || *o >= element.len())
                    || present.windows(2).any(|pair| pair[0] == pair[1])
                    || element[32..present[0]].iter().any(|b| *b != 0)
                {
                    return false;
                }
                // Each stage lies in its extent (to the
                // next stage or the element end), with
                // only zero padding past its content.
                let extent = |offset: usize| {
                    let end = present
                        .iter()
                        .copied()
                        .filter(|o| *o > offset)
                        .min()
                        .unwrap_or(element.len());
                    &element[offset..end]
                };
                let curves_exact = |offset: usize, count: u8| {
                    let stage = extent(offset);
                    let mut at = 0usize;
                    for _ in 0..count {
                        let Some(head) = stage.get(at..at + 12) else {
                            return false;
                        };
                        if head[4..8] != [0, 0, 0, 0] {
                            return false;
                        }
                        let size = match &head[..4] {
                            b"curv" => {
                                let n =
                                    u32::from_be_bytes(head[8..12].try_into().unwrap()) as usize;
                                match n.checked_mul(2).and_then(|b| b.checked_add(12)) {
                                    Some(size) => size,
                                    None => return false,
                                }
                            }
                            b"para" => match para_size(&stage[at..]) {
                                Some(size) => size,
                                None => return false,
                            },
                            _ => return false,
                        };
                        let aligned = (size + 3) & !3;
                        if at + aligned > stage.len()
                            || stage[at + size..at + aligned].iter().any(|b| *b != 0)
                        {
                            return false;
                        }
                        // A curv gamma form (count 1)
                        // states a positive gamma, as in a
                        // TRC; a para curve is already
                        // exact by para_size above.
                        let gamma_ok = &head[..4] != b"curv"
                            || u32::from_be_bytes(head[8..12].try_into().unwrap()) != 1
                            || stage[at + 12..at + 14] != [0, 0];
                        if !gamma_ok {
                            return false;
                        }
                        at += aligned;
                    }
                    stage[at..].iter().all(|b| *b == 0)
                };
                if !curves_exact(b_off, if to_pcs { outputs } else { inputs }) {
                    return false;
                }
                if matrix_off != 0 {
                    let stage = extent(matrix_off);
                    if stage.len() < 48 || stage[48..].iter().any(|b| *b != 0) {
                        return false;
                    }
                    if !curves_exact(m_off, 3) {
                        return false;
                    }
                }
                if clut_off != 0 {
                    if !curves_exact(a_off, if to_pcs { inputs } else { outputs }) {
                        return false;
                    }
                    let stage = extent(clut_off);
                    if stage.len() < 20 {
                        return false;
                    }
                    let dims = if to_pcs { inputs } else { 3 } as usize;
                    if stage[..dims].iter().any(|d| *d < 2)
                        || stage[dims..16].iter().any(|d| *d != 0)
                        || !matches!(stage[16], 1 | 2)
                        || stage[17..20] != [0, 0, 0]
                    {
                        return false;
                    }
                    // CLUT output feeds the M/matrix/B
                    // stage (3 channels) when present,
                    // else the tag's output channels.
                    let values = if to_pcs && matrix_off != 0 {
                        3
                    } else {
                        outputs
                    } as u64;
                    let nodes = stage[..dims]
                        .iter()
                        .try_fold(1u64, |acc, d| acc.checked_mul(*d as u64));
                    let Some(data) = nodes
                        .and_then(|n| n.checked_mul(values))
                        .and_then(|n| n.checked_mul(stage[16] as u64))
                    else {
                        return false;
                    };
                    let used = 20 + data as usize;
                    if used > stage.len() || stage[used..].iter().any(|b| *b != 0) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        },
        b"pseq" => {
            if kind != b"pseq" || element.len() < 12 {
                return false;
            }
            // Manufacturer/model signatures: zero when
            // unstated, else trailing-space padded,
            // as in the header.
            let sig_ok = |field: &[u8]| {
                field == [0, 0, 0, 0]
                    || (field[0] != b' '
                        && field.iter().all(|b| (0x20..=0x7E).contains(b))
                        && !field.iter().skip_while(|b| **b != b' ').any(|b| *b != b' '))
            };
            // An embedded mluc description: its records
            // state where its strings end, which is where
            // the next field starts.
            let mluc_len = |at: usize| -> Option<usize> {
                let e = element.get(at..)?;
                if e.len() < 16 || &e[..4] != b"mluc" || e[4..8] != [0, 0, 0, 0] {
                    return None;
                }
                let count = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
                if count == 0 || count > (e.len() - 16) / 12 {
                    return None;
                }
                let mut end = 16 + 12 * count;
                for i in 0..count {
                    let rec = 16 + 12 * i;
                    let len = u32::from_be_bytes(e[rec + 4..rec + 8].try_into().unwrap()) as usize;
                    let offset =
                        u32::from_be_bytes(e[rec + 8..rec + 12].try_into().unwrap()) as usize;
                    end = end.max(offset.checked_add(len)?);
                }
                if end > e.len() || !mluc_exact(&e[..end]) {
                    return None;
                }
                // Zero padding to the four-byte boundary
                // before the next field; the element may
                // end at the unpadded description.
                let aligned = (end + 3) & !3;
                if end == e.len() {
                    Some(end)
                } else if aligned <= e.len() && e[end..aligned].iter().all(|b| *b == 0) {
                    Some(aligned)
                } else {
                    None
                }
            };
            let count = u32_at(8) as usize;
            if count == 0 {
                return false;
            }
            let mut at = 12usize;
            for _ in 0..count {
                // Manufacturer, model, attributes (8),
                // technology, then two descriptions.
                let Some(head) = element.get(at..at + 20) else {
                    return false;
                };
                // Attributes state bits 0..=3 only,
                // reserved bits zero, as in the header;
                // technology is an assigned signature.
                if !sig_ok(&head[..4])
                    || !sig_ok(&head[4..8])
                    || head[8..15].iter().any(|b| *b != 0)
                    || head[15] & !0x0F != 0
                    || !technology_exact(&head[16..20])
                {
                    return false;
                }
                at += 20;
                for _ in 0..2 {
                    let Some(len) = mluc_len(at) else {
                        return false;
                    };
                    at += len;
                }
            }
            at == element.len()
        }
        b"ncl2" => {
            if kind != b"ncl2" || element.len() < 80 || u32_at(8) > 1 {
                return false; // vendor-specific flag is 0 or 1
            }
            // A 32-byte field: printable text, then NUL
            // padding only.
            let field32 = |field: &[u8]| -> Option<usize> {
                let text_len = field.iter().position(|b| *b == 0).unwrap_or(32);
                (field[..text_len].iter().all(|b| (0x20..=0x7E).contains(b))
                    && field[text_len..].iter().all(|b| *b == 0))
                .then_some(text_len)
            };
            let count = u32_at(12) as usize;
            let entry = 32 + 6 + 2 * channels as usize;
            if count == 0
                || element.len() != 80 + count * entry
                || field32(&element[16..48]).is_none()
                || field32(&element[48..80]).is_none()
            {
                return false;
            }
            let mut names: Vec<&[u8]> = Vec::new();
            for i in 0..count {
                let at = 80 + i * entry;
                let Some(name_len) = field32(&element[at..at + 32]) else {
                    return false;
                };
                let name = &element[at..at + name_len];
                if name.is_empty() || names.contains(&name) {
                    return false;
                }
                names.push(name);
            }
            true
        }
        b"vcgt" => {
            // The Apple video-card gamma tag states its
            // own element: gammaType 0 a formula
            // (u16Fixed16 gamma, min, max with gamma
            // positive and 0 <= min < max <= 1), 1 a
            // table (one channel or the profile's
            // channel count, nonzero entries of one or
            // two bytes, consumed whole).
            if kind != b"vcgt" || element.len() < 12 {
                return false;
            }
            match u32_at(8) {
                0 => {
                    element.len() == 24
                        && u32_at(12) > 0
                        && u32_at(16) < u32_at(20)
                        && u32_at(20) <= 0x1_0000
                }
                1 => {
                    if element.len() < 18 {
                        return false;
                    }
                    let count = u16::from_be_bytes(element[12..14].try_into().unwrap());
                    let entries = u16::from_be_bytes(element[14..16].try_into().unwrap());
                    let size = u16::from_be_bytes(element[16..18].try_into().unwrap());
                    (count == 1 || count == u16::from(channels))
                        && entries > 0
                        && matches!(size, 1 | 2)
                        && element.len() == 18 + count as usize * entries as usize * size as usize
                }
                _ => false,
            }
        }
        b"calt" => {
            // calibrationDateTimeTag: a dtim element
            // stating a real calendar date and time of
            // day, as the header creation date does.
            if kind != b"dtim" || element.len() != 20 {
                return false;
            }
            let field =
                |i: usize| u16::from_be_bytes(element[8 + 2 * i..10 + 2 * i].try_into().unwrap());
            let (year, month, day) = (field(0), field(1), field(2));
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let days = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            year >= 1900
                && (1..=days).contains(&day)
                && field(3) < 24
                && field(4) < 60
                && field(5) < 60
        }
        b"rig0" => {
            // perceptualRenderingIntentGamutTag: a sig
            // element stating prmg, the perceptual
            // reference medium gamut.
            kind == b"sig " && element.len() == 12 && &element[8..12] == b"prmg"
        }
        b"vued" | b"scrd" => match kind {
            // Viewing-conditions / screening
            // descriptions, in the description forms.
            b"mluc" => mluc_exact(element),
            b"desc" => desc_exact(element),
            _ => false,
        },
        b"resp" => {
            // Output response: an rcs2 response-curve
            // set carrying at least its channel and
            // measurement-count header. Its measurement
            // signatures and curve layout are not
            // confirmable here and stay unpinned.
            kind == b"rcs2" && element.len() >= 12
        }
        b"devs" | b"scrn" | b"bfd " => {
            // Device settings, screening, and UCR/BG
            // tags state their own element types; their
            // internals are not confirmable here and
            // stay unpinned.
            kind == sig
        }
        // Any other tag (private tags included) is
        // opaque beyond a trailing-space-padded
        // element type signature; no fixed form is
        // claimed for it.
        _ => {
            kind[0] != b' '
                && kind.iter().all(|b| (0x20..=0x7E).contains(b))
                && !kind.iter().skip_while(|b| **b != b' ').any(|b| *b != b' ')
        }
    }
}

/// Whether an ICC profile (the `prof`/`rICC` `colr`
/// forms) is structurally exact, returning its data
/// colour-space channel count. The 128-byte header
/// states a size equal to the profile length (a
/// multiple of four), a defined profile class and
/// colour space, an XYZ/Lab PCS (a device link
/// states its output colour space there instead; an
/// abstract profile's data space is its PCS, and a
/// matrix/TRC model states PCSXYZ), a known major
/// version
/// with reserved bytes zero, a plausible creation date
/// (or none), the `acsp` signature, a rendering intent
/// in 0..=3, the D50 PCS illuminant, and zero reserved
/// bytes. A tag table follows: a bounded count of
/// distinct tag signatures naming the required `desc`
/// and `cprt` tags (and `wtpt`, except device-link; a
/// v4-or-later non-D50 `wtpt` also requires `chad`),
/// each element
/// lying whole after the table at a four-byte offset,
/// its type signature matching the tag where the type
/// is fixed (transform tags carry their exact LUT/
/// curve/matrix forms), reserved element bytes zero,
/// elements overlapping only as exact aliases, and no
/// non-zero bytes outside the elements. The header
/// primary platform is an assigned signature or
/// zero, the other header signature fields are
/// trailing-space-padded signatures or zero, the
/// version minor/bugfix byte is BCD, the creation
/// date is a real calendar date, and a non-zero
/// profile ID is the MD5 of the profile with flags,
/// rendering intent, and the ID itself zeroed, and
/// link/abst/nmcl profiles carry their required
/// transform/sequence/colour-list and copyright
/// tags. A zeroed header with only size and `acsp`
/// is not a profile a decoder can agree on. The
/// mntr/scnr/prtr/spac classes state a transform a
/// decoder can apply: RGB input/display profiles the
/// whole matrix model (r/g/b XYZ and TRC tags) or a
/// LUT model, gray profiles a `kTRC` or LUT, other
/// spaces a LUT; output profiles also carry `gamt`,
/// the gamut and preview tags state an output
/// profile only, and only input profiles may omit
/// the B2A direction. A partial matrix, matrix tags in a
/// non-RGB space, or a `kTRC` in a non-gray space is
/// inconsistent. No size cap applies beyond the tag
/// count: a legitimate large LUT element (a grid-17
/// mft1 A2B0 is 6497 bytes) is exact, and an element
/// sized as if its CLUT omitted the output channels
/// is truncated, not capped.
fn icc_profile_exact(profile: &[u8]) -> Option<u8> {
    if profile.len() < 132 || profile.len() % 4 != 0 {
        return None;
    }
    let u32_at = |at: usize| u32::from_be_bytes(profile[at..at + 4].try_into().unwrap());
    if u32_at(0) as usize != profile.len() || &profile[36..40] != b"acsp" {
        return None;
    }
    if !matches!(profile[8], 2 | 4 | 5)
        || profile[9] >> 4 > 9
        || profile[9] & 0x0F > 9
        || profile[10..12] != [0, 0]
    {
        return None; // version minor/bugfix are BCD
    }
    // The primary platform signature states an
    // assigned platform, or zero when unstated. The
    // CMM, manufacturer, model, and creator fields
    // are signatures: zero when unstated, else text
    // padded with trailing spaces only (their
    // registry membership is not confirmable here).
    let platform = &profile[40..44];
    if platform != [0, 0, 0, 0]
        && !matches!(platform, b"APPL" | b"MSFT" | b"SGI " | b"SUNW" | b"TGNT")
    {
        return None;
    }
    for at in [4usize, 48, 52, 80] {
        let field = &profile[at..at + 4];
        let signature = field[0] != b' '
            && field.iter().all(|b| (0x20..=0x7E).contains(b))
            && !field.iter().skip_while(|b| **b != b' ').any(|b| *b != b' ');
        if field != [0, 0, 0, 0] && !signature {
            return None;
        }
    }
    let class = &profile[12..16];
    if !matches!(
        class,
        b"mntr" | b"prtr" | b"scnr" | b"link" | b"spac" | b"abst" | b"nmcl"
    ) {
        return None;
    }
    let channels_of = |sig: &[u8]| -> Option<u8> {
        Some(match sig {
            b"GRAY" => 1,
            b"RGB " | b"XYZ " | b"Lab " | b"Luv " | b"YCbr" | b"Yxy " | b"HSV " | b"HLS "
            | b"CMY " => 3,
            b"CMYK" => 4,
            [digit, b'C', b'L', b'R'] if (b'2'..=b'9').contains(digit) => digit - b'0',
            [letter, b'C', b'L', b'R'] if (b'A'..=b'F').contains(letter) => 10 + (letter - b'A'),
            _ => return None,
        })
    };
    let Some(channels) = channels_of(&profile[16..20]) else {
        return None;
    };
    // The PCS is XYZ or Lab, except a device link,
    // whose PCS field states the output device's
    // colour space (any defined signature). An
    // abstract profile transforms PCS to PCS, so
    // its data colour space is its PCS (both XYZ
    // or both Lab), not the other PCS.
    let pcs = &profile[20..24];
    let Some(pcs_channels) = channels_of(pcs) else {
        return None;
    };
    if (class != b"link" && !matches!(pcs, b"XYZ " | b"Lab "))
        || (class == b"abst" && &profile[16..20] != pcs)
    {
        return None;
    }
    let date: Vec<u16> = (0..6)
        .map(|i| u16::from_be_bytes(profile[24 + 2 * i..26 + 2 * i].try_into().unwrap()))
        .collect();
    let leap = date[0] % 4 == 0 && (date[0] % 100 != 0 || date[0] % 400 == 0);
    let days_in_month = match date[1] {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if date.iter().any(|v| *v != 0)
        && !(date[0] >= 1900
            && date[2] >= 1
            && date[2] <= days_in_month
            && date[3] < 24
            && date[4] < 60
            && date[5] < 60)
    {
        return None;
    }
    // Profile flags state bits 0..=1 (embedded, cannot
    // be used independently) and device attributes
    // bits 0..=3; every reserved bit is zero.
    if u32_at(44) & !3 != 0
        || profile[56..63].iter().any(|b| *b != 0)
        || profile[63] & !0x0F != 0
        || u32_at(64) > 3
        || u32_at(68) != 0x0000_F6D6
        || u32_at(72) != 0x0001_0000
        || u32_at(76) != 0x0000_D32D
        || profile[100..128].iter().any(|b| *b != 0)
    {
        return None;
    }
    if profile[84..100].iter().any(|b| *b != 0) {
        // A stated profile ID is the MD5 fingerprint
        // of the whole profile with the profile flags,
        // rendering intent, and the ID itself zeroed;
        // zero means the ID was not calculated.
        let mut zeroed = profile.to_vec();
        zeroed[44..48].fill(0);
        zeroed[64..68].fill(0);
        zeroed[84..100].fill(0);
        if md5(&zeroed) != profile[84..100] {
            return None;
        }
    }
    let count = u32_at(128) as usize;
    if count == 0 || count > 256 {
        return None;
    }
    let data_start = 132usize.checked_add(12 * count)?;
    if data_start > profile.len() {
        return None;
    }
    let mut tags: Vec<([u8; 4], usize, usize)> = Vec::new();
    for i in 0..count {
        let at = 132 + 12 * i;
        let sig: [u8; 4] = profile[at..at + 4].try_into().ok()?;
        let offset = u32_at(at + 4) as usize;
        let size = u32_at(at + 8) as usize;
        // A tag signature is text padded with
        // trailing spaces only, as in the header.
        if sig[0] == b' '
            || sig.iter().any(|b| !(0x20..=0x7E).contains(b))
            || sig.iter().skip_while(|b| **b != b' ').any(|b| *b != b' ')
            || tags.iter().any(|(s, ..)| *s == sig)
            || offset < data_start
            || offset % 4 != 0
            || size < 8
            || offset
                .checked_add(size)
                .is_none_or(|end| end > profile.len())
            || profile[offset + 4..offset + 8] != [0, 0, 0, 0]
        {
            return None;
        }
        let expected = match &sig {
            b"A2B0" | b"A2B1" | b"A2B2" => Some((channels, pcs_channels)),
            b"B2A0" | b"B2A1" | b"B2A2" => Some((pcs_channels, channels)),
            b"gamt" => Some((channels, 1)),
            // A preview transform runs PCS to device.
            b"pre0" | b"pre1" | b"pre2" => Some((pcs_channels, channels)),
            _ => None,
        };
        if !icc_tag_element_exact(&sig, &profile[offset..offset + size], expected, channels) {
            return None;
        }
        tags.push((sig, offset, size));
    }
    let has = |sig: &[u8; 4]| tags.iter().any(|(s, ..)| s == sig);
    // desc and cprt are required for every class, and
    // wtpt for every class but device link. A v4-or-
    // later profile whose media white point is not
    // D50 carries chad, the chromatic adaptation from
    // that white to the D50 PCS.
    if !has(b"desc") || !has(b"cprt") || (class != b"link" && !has(b"wtpt")) {
        return None;
    }
    if profile[8] >= 4 {
        if let Some((_, offset, _)) = tags.iter().find(|(s, ..)| s == b"wtpt") {
            let d50: Vec<u8> = [0x0000_F6D6u32, 0x0001_0000, 0x0000_D32D]
                .iter()
                .flat_map(|v| v.to_be_bytes())
                .collect();
            if profile[offset + 8..offset + 20] != d50[..] && !has(b"chad") {
                return None;
            }
        }
    }
    // A stated chad maps the media white point onto
    // the D50 PCS white (within s15Fixed16 rounding);
    // a matrix taking it elsewhere states no such
    // adaptation. Without a wtpt (device link) there
    // is no white to check against.
    if let (Some((_, wtpt_at, _)), Some((_, chad_at, _))) = (
        tags.iter().find(|(s, ..)| s == b"wtpt"),
        tags.iter().find(|(s, ..)| s == b"chad"),
    ) {
        let white: Vec<i128> = (0..3)
            .map(|i| {
                i32::from_be_bytes(
                    profile[wtpt_at + 8 + 4 * i..wtpt_at + 12 + 4 * i]
                        .try_into()
                        .unwrap(),
                ) as i128
            })
            .collect();
        let d50 = [0x0000_F6D6i128, 0x0001_0000, 0x0000_D32D];
        for row in 0..3 {
            let mapped: i128 = (0..3)
                .map(|col| {
                    i32::from_be_bytes(
                        profile
                            [chad_at + 8 + 4 * (3 * row + col)..chad_at + 12 + 4 * (3 * row + col)]
                            .try_into()
                            .unwrap(),
                    ) as i128
                        * white[col]
                })
                .sum();
            // Both sides at 2^32 scale; tolerance 1/256
            // of a unit for matrix rounding.
            if (mapped - d50[row] * 65_536).abs() > 256 * 65_536 {
                return None;
            }
        }
    }
    // Required tags per class: a device link states
    // its transform and profile sequence, an abstract
    // profile its transform, a named-colour profile
    // its colour list, each with copyright; the
    // device/space classes state a matrix, gray, or
    // LUT transform as documented above.
    let space = &profile[16..20];
    let matrix_tags: [&[u8; 4]; 6] = [b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC"];
    let matrix_present = matrix_tags.iter().filter(|sig| has(sig)).count();
    let matrix_complete = matrix_present == matrix_tags.len();
    let lut_complete = match class {
        b"scnr" => has(b"A2B0"),
        b"prtr" => has(b"A2B0") && has(b"B2A0") && has(b"gamt"),
        _ => has(b"A2B0") && has(b"B2A0"),
    };
    let model_ok = (matrix_present == 0 || (space == b"RGB " && matrix_complete))
        && (!has(b"kTRC") || space == b"GRAY")
        && (lut_complete
            || (space == b"RGB " && matrix_complete && matches!(class, b"mntr" | b"scnr"))
            || (space == b"GRAY" && has(b"kTRC") && class != b"spac"));
    let class_ok = match class {
        b"link" => has(b"cprt") && has(b"A2B0") && has(b"pseq"),
        b"abst" => has(b"cprt") && has(b"A2B0"),
        b"nmcl" => has(b"cprt") && has(b"ncl2"),
        _ => model_ok,
    };
    if !class_ok {
        return None;
    }
    // The gamut and preview tags are output-profile
    // tags: they state the output gamut and a preview
    // of the output device, so no other class carries
    // them.
    if class != b"prtr" && (has(b"gamt") || has(b"pre0") || has(b"pre1") || has(b"pre2")) {
        return None;
    }
    // A matrix/TRC model states PCSXYZ: the matrix
    // columns and tone curves map into XYZ, not Lab.
    // A complete LUT model may state PCSLAB (a
    // profile carrying both is not pinned here).
    if pcs == b"Lab "
        && !lut_complete
        && ((space == b"RGB " && matrix_complete) || (space == b"GRAY" && has(b"kTRC")))
    {
        return None;
    }
    // Elements overlap only as exact aliases, and every
    // non-zero byte after the table is inside an element.
    let mut ranges: Vec<(usize, usize)> = tags.iter().map(|(_, o, s)| (*o, *o + *s)).collect();
    ranges.sort_unstable();
    ranges.dedup();
    if ranges.windows(2).any(|pair| pair[1].0 < pair[0].1) {
        return None;
    }
    let mut at = data_start;
    for (start, end) in ranges {
        if profile[at..start].iter().any(|b| *b != 0) {
            return None;
        }
        at = at.max(end);
    }
    if profile[at..].iter().any(|b| *b != 0) {
        return None;
    }
    Some(channels)
}

/// Parse a `ctry`/`lang` locale-list box exactly: a
/// version-0 full box, a list count, then each list a
/// code count (1..=255) and that many codes — ISO
/// 3166 two-letter codes for `ctry`, packed ISO
/// 639-2/T for `lang` — consumed whole. Returns the
/// number of lists (data locales index them 1-based).
fn parse_locale_lists(bytes: &[u8], payload: usize, end: usize, country: bool) -> Option<usize> {
    if end - payload < 8 || bytes[payload..payload + 4] != [0, 0, 0, 0] {
        return None;
    }
    let lists = u32::from_be_bytes(bytes[payload + 4..payload + 8].try_into().ok()?);
    if lists == 0 || lists > 255 {
        return None;
    }
    let mut at = payload + 8;
    for _ in 0..lists {
        let count = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
        if count == 0 || count > 255 {
            return None;
        }
        at += 2;
        for _ in 0..count {
            let code = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
            let ok = if country {
                code.to_be_bytes().iter().all(|b| b.is_ascii_uppercase())
            } else {
                packed_language_valid(code)
            };
            if !ok {
                return None;
            }
            at += 2;
        }
    }
    (at == end).then_some(lists as usize)
}

/// Whether a `tmap` item body is exactly a version-0
/// ToneMapImage wrapping an ISO 21496-1
/// GainMapMetadata: minimum_version 0, reserved flag
/// bits zero, base/alternate headroom rationals
/// (nonzero denominators, unequal values — the weight
/// formula divides by their difference), then one or
/// three channel sets by the multi-channel flag, each
/// gain_map_min/max, gamma, and base/alternate offset
/// rationals with nonzero denominators, min <= max,
/// gamma > 0, and nonnegative offsets (a negative
/// offset puts the singularity inside the signal
/// range). Consumed whole: 62 or 142 bytes.
fn tmap_body_exact(body: &[u8]) -> bool {
    if body.len() != 62 && body.len() != 142 {
        return false;
    }
    let u32_at = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().unwrap());
    let i32_at = |at: usize| i32::from_be_bytes(body[at..at + 4].try_into().unwrap());
    let flags = body[5];
    let channels = if flags & 0x80 != 0 { 3 } else { 1 };
    if body[0] != 0
        || body[1..3] != [0, 0] // minimum_version
        || flags & 0x3F != 0 // reserved flag bits
        || body.len() != 22 + channels * 40
    {
        return false;
    }
    // Headrooms at 6 and 14: unsigned rationals.
    let (base_num, base_den) = (u32_at(6) as u128, u32_at(10) as u128);
    let (alt_num, alt_den) = (u32_at(14) as u128, u32_at(18) as u128);
    if base_den == 0 || alt_den == 0 || base_num * alt_den == alt_num * base_den {
        return false;
    }
    for channel in 0..channels {
        let at = 22 + channel * 40;
        // min, max, gamma, base_offset, alternate_offset:
        // signed numerators (gamma's read unsigned, so a
        // set top bit is a large gamma, not a negative
        // one), unsigned denominators.
        let denominators = [
            u32_at(at + 4),
            u32_at(at + 12),
            u32_at(at + 20),
            u32_at(at + 28),
            u32_at(at + 36),
        ];
        if denominators.contains(&0)
            || i32_at(at) as i128 * denominators[1] as i128
                > i32_at(at + 8) as i128 * denominators[0] as i128
            || u32_at(at + 16) == 0 // gamma numerator
            || i32_at(at + 24) < 0 // base_offset
            || i32_at(at + 32) < 0
        // alternate_offset
        {
            return false;
        }
    }
    true
}

/// Whether a `sato` item body is exactly a
/// SampleTransform over `inputs` dimg items: version
/// and reserved bits zero, a nonzero token_count,
/// token 0 a constant of 1<<(bit_depth+3) bits,
/// tokens 1..=32 naming an input (at most the dimg
/// reference count), 64..=67 unary and 128..=137
/// binary operators, every other token reserved; the
/// postfix stack never underflows, ends with exactly
/// one value, and no byte trails the tokens.
fn sato_body_exact(body: &[u8], inputs: usize) -> bool {
    // Input tokens name at most 32 dimg inputs, and
    // every named input must be used by the expression:
    // an unused input is a derivation input the output
    // does not derive from.
    if body.len() < 2 || body[0] & 0xFC != 0 || body[1] == 0 || inputs > 32 {
        return false;
    }
    let mut used = [false; 32];
    let constant_bytes = 1usize << (body[0] & 0x03);
    let mut at = 2usize;
    let mut stack = 0usize;
    for _ in 0..body[1] {
        let Some(&token) = body.get(at) else {
            return false;
        };
        at += 1;
        match token {
            0 => {
                at += constant_bytes;
                if at > body.len() {
                    return false;
                }
                stack += 1;
            }
            1..=32 => {
                if token as usize > inputs {
                    return false;
                }
                used[token as usize - 1] = true;
                stack += 1;
            }
            64..=67 => {
                if stack < 1 {
                    return false;
                }
            }
            128..=137 => {
                if stack < 2 {
                    return false;
                }
                stack -= 1;
            }
            _ => return false, // reserved token
        }
    }
    at == body.len() && stack == 1 && used[..inputs].iter().all(|u| *u)
}

/// ISOBMFF image (AVIF/HEIC/HEIF) dimensions from the
/// `meta` > `iprp` > `ipco` > `ispe` property path (the
/// only place the format puts them; an `ispe` planted in
/// a `free` box counts for nothing). Several `ispe`
/// properties can exist (thumbnail + main, grid tiles):
/// the largest geometry is returned, and EVERY `ispe`
/// must fit the cover caps — a skinny over-cap or
/// zero-dimension `ispe` must not hide behind a larger
/// area one, since a decoder may allocate for any of
/// them. Transformative properties are bounded too:
/// `irot`/`imir` must be their exact one-byte forms, and
/// every `clap` crop (ceiling of its fractions) must fit
/// the caps and the largest `ispe` envelope — a crop
/// claiming a canvas past every `ispe` is a bomb the
/// `ispe` alone does not bound. Derived `grid`/`iovl`
/// items (named in `iinf`/`infe`, located via `iloc`)
/// must state an output canvas inside the caps, however
/// small their tile `ispe`s are. When present, `ipma`
/// associations and `iref` references are exact: indices
/// inside the `ipco` property count, no duplicates, every
/// named item declared in `iinf`, no self-references or
/// reference cycles, `thmb`/`auxl`/`cdsc`/`prem` naming
/// exactly one item in a role its item type can fill, a
/// grid/overlay item naming its `dimg` inputs (a grid's
/// count equal to its rows x columns, its tiles coded
/// image items, no derivation input a metadata item), an
/// `auxC` exactly formed, singleton per item, and only
/// associated to an auxiliary (`auxl` source) item, an
/// `ispe` associated to a derived item equal to its
/// output canvas, and a `clap`'s signed centre offsets
/// keeping its crop inside its own item's canvas (the
/// largest `ispe` when no association ties it to an
/// item). Every `iloc` entry names a declared item and
/// locates its payload inside an `mdat` payload (or
/// `idat`): an extent into any other box — container
/// structure (`ftyp`/`meta` and its nested children, box
/// headers) or a non-payload box's contents (`free`,
/// `moov`, `uuid`, `styp`, ...) — claims bytes no
/// decoder reads as that item's data. One `meta`, one
/// `iinf`, and one `hdlr` (the `pict` handler, exactly
/// formed) describe the image; duplicates, a `meta`
/// nested in `meta`, and reserved full-box flags in
/// `meta`/`iinf`/`iloc` fail closed rather than merge
/// partial descriptions. Item_ID 0 and a nonzero infe
/// protection index name no readable item; a present
/// `extent_index` carrying the reserved value 0, a
/// duplicate or malformed `dinf`/`dref` table, and a
/// duplicate `grpl` or a group whose ID collides with
/// an item/another group (an entity in two `altr` or
/// `ster` groups, a `ster` group that is not a pair of
/// displayed images, a one-entity `altr`/`pymd`/`brst`,
/// a metadata entity in a defined group, a 0 or
/// self/cyclic group entity), a duplicate or malformed
/// `ipro` protection table (empty or scheme-less
/// `schi`, unknown `sinf` children), duplicate or
/// malformed `xml `/`bxml`/`keys`/`ilst` meta boxes
/// (ilst indices naming keys, duplicate keys refused,
/// data values exact by well-known type and locale,
/// locale indices naming `ctry`/`lang` lists),
/// malformed or duplicate-per-item `colr`/`pixi`
/// (assigned H.273 code points, structurally exact ICC
/// profiles, capped pixi channels/bits agreeing with
/// the item's colr), a
/// `pymd` whose flag-gated layer fields (binning,
/// tile rows/columns) do not match its flags exactly
/// or disagree with a layer's grid/canvas,
/// extension bytes on other defined groups, `brst`/`eqiv`/
/// `stem` groups contradicting their semantics, an
/// `altr` group holding a `tmap` without its base (or
/// with its gain map), a `sato` leaving a `dimg` input
/// unused or naming over 32, a common-encryption
/// `sinf` without an exact scheme-versioned `tenc`, and a
/// second `ftyp`
/// likewise fail closed. A grid payload is exactly its
/// header and an overlay payload its header plus one
/// offset pair per `dimg` input. Extents have no
/// zero-length or within-item overlapping forms and no
/// external data references; item-offset construction
/// resolves through the item's `iloc` references into
/// a carrier item's located payload. Only an identity
/// derivation may state no extents (and it may locate
/// no payload); a `tmap` (exactly two `dimg` inputs)
/// must locate an exact GainMapMetadata body and a
/// `sato` an exact SampleTransform token stack over
/// its inputs; item-offset construction with
/// `index_size` 0 implies `extent_index` 1. A `pitm` primary item, when present, is
/// exact and displayable: one box, a declared item that
/// is neither hidden (the `infe` flag bit tiles and
/// metadata carry), metadata, auxiliary, nor thumbnail,
/// with a located payload for a coded item and, when
/// `ipma` associations exist, an associated `ispe` of
/// its own rather than another item's geometry. Its
/// absence is not refused: the minimal covers this walk
/// accepts have never carried one. A malformed box
/// anywhere on the walk fails closed.
fn isobmff_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    isobmff_image_mime(bytes)?;
    let mut largest: Option<(u32, u32)> = None;
    let mut claps: Vec<(u64, u64)> = Vec::new();
    let mut derived: Vec<(u32, [u8; 4])> = Vec::new();
    let mut props: Vec<([u8; 4], IpcoProp)> = Vec::new();
    let mut associations: Vec<(u32, usize, bool)> = Vec::new();
    let mut references: Vec<([u8; 4], u32, Vec<u32>)> = Vec::new();
    // Declared items: ID, item type, hidden flag.
    let mut items: Vec<(u32, [u8; 4], bool)> = Vec::new();
    let mut primary: Option<u32> = None;
    let mut saw_iprp = false;
    let mut saw_ipco = false;
    let mut saw_iref = false;
    let mut iloc_items: Vec<IlocItem> = Vec::new();
    let mut saw_iloc = false;
    let mut saw_meta = false;
    let mut saw_dinf = false;
    let mut saw_grpl = false;
    let mut groups: Vec<([u8; 4], u32, u32, Vec<u32>, Vec<u8>)> = Vec::new();
    let mut saw_ipro = false;
    let mut saw_xml = false;
    let mut saw_bxml = false;
    let mut saw_keys = false;
    let mut keys_count: Option<u32> = None;
    let mut saw_ilst = false;
    let mut ilst_indices: Vec<u32> = Vec::new();
    let mut ilst_locales: Vec<(u16, u16)> = Vec::new();
    let mut ilst_names: Vec<Vec<u8>> = Vec::new();
    let mut ilst_itif_ids: Vec<u32> = Vec::new();
    let mut ctry_lists: Option<usize> = None;
    let mut lang_lists: Option<usize> = None;
    let mut saw_iinf = false;
    let mut saw_hdlr = false;
    let mut idat: Option<(usize, usize)> = None;
    // Byte ranges that are item payload: each top-level
    // mdat box's payload (the idat payload inside meta is
    // the other one, however addressed). A file-offset
    // iloc extent outside every one of them claims
    // container structure or a non-payload box's contents
    // as coded data.
    let mut payload_ranges: Vec<(usize, usize)> = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let (kind, payload, box_end) = isobmff_box(bytes, at, bytes.len())?;
        if kind == b"mdat" {
            payload_ranges.push((payload, box_end));
        }
        if kind == b"ftyp" && at != 0 {
            return None; // one file type box, at the head
        }
        if kind == b"meta" {
            if saw_meta {
                return None; // one meta describes the image
            }
            saw_meta = true;
            // Full box: version/flags precede the children,
            // both reserved-zero.
            if bytes.get(payload..payload + 4) != Some(&[0, 0, 0, 0][..]) {
                return None;
            }
            let mut child = payload + 4;
            while child < box_end {
                let (kind, payload, child_end) = isobmff_box(bytes, child, box_end)?;
                match kind {
                    b"iprp" => {
                        if saw_iprp {
                            return None; // one property set per meta
                        }
                        saw_iprp = true;
                        let mut grandchild = payload;
                        while grandchild < child_end {
                            let (kind, payload, gc_end) =
                                isobmff_box(bytes, grandchild, child_end)?;
                            if kind == b"ipma" {
                                associations.extend(parse_ipma(bytes, payload, gc_end)?);
                                if associations.len() > 16384 {
                                    return None;
                                }
                            } else if kind == b"ipco" {
                                if saw_ipco {
                                    return None; // indices would be ambiguous
                                }
                                saw_ipco = true;
                                let mut prop = payload;
                                while prop < gc_end {
                                    let (kind, payload, prop_end) =
                                        isobmff_box(bytes, prop, gc_end)?;
                                    let prop_bytes = &bytes[payload..prop_end];
                                    match kind {
                                        b"ispe" => {
                                            if prop_bytes.len() != 12
                                                || prop_bytes[..4] != [0, 0, 0, 0]
                                            {
                                                return None;
                                            }
                                            let w = u32::from_be_bytes(
                                                prop_bytes[4..8].try_into().ok()?,
                                            );
                                            let h = u32::from_be_bytes(
                                                prop_bytes[8..12].try_into().ok()?,
                                            );
                                            if w == 0
                                                || h == 0
                                                || w > MAX_COVER_DIMENSION
                                                || h > MAX_COVER_DIMENSION
                                                || w as u64 * h as u64 > MAX_COVER_PIXELS
                                            {
                                                return None;
                                            }
                                            if largest.is_none_or(|(lw, lh)| {
                                                w as u64 * h as u64 > lw as u64 * lh as u64
                                            }) {
                                                largest = Some((w, h));
                                            }
                                            props.push((*b"ispe", IpcoProp::Ispe(w, h)));
                                        }
                                        // Rotation/mirror: one byte,
                                        // reserved bits zero. They
                                        // only swap/flip axes, so
                                        // the ispe caps still bound
                                        // the result; a malformed
                                        // form is not that transform.
                                        b"irot" => {
                                            if prop_bytes.len() != 1 || prop_bytes[0] & 0xFC != 0 {
                                                return None;
                                            }
                                            props.push((*b"irot", IpcoProp::Other));
                                        }
                                        b"imir" => {
                                            if prop_bytes.len() != 1 || prop_bytes[0] & 0xFE != 0 {
                                                return None;
                                            }
                                            props.push((*b"imir", IpcoProp::Other));
                                        }
                                        b"clap" => {
                                            if prop_bytes.len() != 32 {
                                                return None;
                                            }
                                            let field = |i: usize| -> u32 {
                                                u32::from_be_bytes(
                                                    prop_bytes[i * 4..i * 4 + 4]
                                                        .try_into()
                                                        .unwrap(),
                                                )
                                            };
                                            // Width/height fractions,
                                            // then offset fractions
                                            // whose denominators must
                                            // also be non-zero.
                                            let (wn, wd, hn, hd) =
                                                (field(0), field(1), field(2), field(3));
                                            if wn == 0
                                                || hn == 0
                                                || wd == 0
                                                || hd == 0
                                                || field(5) == 0
                                                || field(7) == 0
                                            {
                                                return None;
                                            }
                                            claps.push((
                                                (wn as u64).div_ceil(wd as u64),
                                                (hn as u64).div_ceil(hd as u64),
                                            ));
                                            props.push((
                                                *b"clap",
                                                IpcoProp::Clap(
                                                    wn,
                                                    wd,
                                                    hn,
                                                    hd,
                                                    field(4) as i32,
                                                    field(5),
                                                    field(6) as i32,
                                                    field(7),
                                                ),
                                            ));
                                        }
                                        // Auxiliary type: full box
                                        // version/flags zero, then a
                                        // NUL-terminated aux_type URN
                                        // and optional subtype bytes.
                                        // An unterminated or empty
                                        // URN names no auxiliary type
                                        // a decoder can agree on.
                                        b"auxC" => {
                                            if prop_bytes.len() < 6
                                                || prop_bytes[..4] != [0, 0, 0, 0]
                                            {
                                                return None;
                                            }
                                            let aux_type = &prop_bytes[4..];
                                            let Some(nul) = aux_type.iter().position(|b| *b == 0)
                                            else {
                                                return None;
                                            };
                                            let urn = &aux_type[..nul];
                                            if urn.is_empty()
                                                || std::str::from_utf8(urn).is_err()
                                                || urn.iter().any(|b| *b < 0x20 || *b == 0x7F)
                                            {
                                                return None;
                                            }
                                            props.push((*b"auxC", IpcoProp::Other));
                                        }
                                        // Colour: nclx CICP (u16 code points
                                        // + full-range flag byte, reserved
                                        // bits zero) or an ICC profile
                                        // (prof/rICC). Code points are the
                                        // assigned H.273 values only:
                                        // reserved/unassigned primaries,
                                        // transfer, or matrix values name
                                        // no colour a decoder can agree
                                        // on (2 = unspecified in each).
                                        // An ICC profile is exact as a
                                        // profile (header class/space/
                                        // intent/illuminant, tag table),
                                        // not just size + 'acsp'.
                                        b"colr" => {
                                            let u16_at = |at: usize| {
                                                u16::from_be_bytes(
                                                    prop_bytes[at..at + 2].try_into().unwrap(),
                                                )
                                            };
                                            let (colour_type, channels): ([u8; 4], u8) =
                                                match prop_bytes.get(..4) {
                                                    Some(b"nclx")
                                                        if prop_bytes.len() == 11
                                                            && prop_bytes[10] & 0x7F == 0
                                                            && matches!(
                                                                u16_at(4),
                                                                1 | 2 | 4..=12 | 22
                                                            )
                                                            && matches!(
                                                                u16_at(6),
                                                                1 | 2 | 4..=18
                                                            )
                                                            && matches!(u16_at(8), 0..=2 | 4..=14) =>
                                                    {
                                                        (*b"nclx", 3)
                                                    }
                                                    Some(b"prof" | b"rICC") => (
                                                        *b"icc ",
                                                        icc_profile_exact(&prop_bytes[4..])?,
                                                    ),
                                                    _ => return None,
                                                };
                                            props.push((
                                                *b"colr",
                                                IpcoProp::Colr(colour_type, channels),
                                            ));
                                        }
                                        // Pixel info: v0, channel count, one
                                        // bits byte per channel, whole.
                                        // Channels and bits are capped
                                        // (16 / 32): beyond that no
                                        // coded image this walk accepts
                                        // carries the stated pixels.
                                        b"pixi" => {
                                            if prop_bytes.len() < 6
                                                || prop_bytes[..4] != [0, 0, 0, 0]
                                                || prop_bytes[4] == 0
                                                || prop_bytes[4] > 16
                                                || prop_bytes.len() != 5 + prop_bytes[4] as usize
                                                || prop_bytes[5..]
                                                    .iter()
                                                    .any(|bits| *bits == 0 || *bits > 32)
                                            {
                                                return None;
                                            }
                                            props.push((*b"pixi", IpcoProp::Pixi(prop_bytes[4])));
                                        }
                                        _ => props.push((kind.try_into().ok()?, IpcoProp::Other)),
                                    }
                                    if props.len() > 4096 {
                                        return None;
                                    }
                                    prop = prop_end;
                                }
                            }
                            grandchild = gc_end;
                        }
                    }
                    b"iinf" => {
                        if saw_iinf {
                            return None; // one item list per meta
                        }
                        saw_iinf = true;
                        let version = *bytes.get(payload)?;
                        if bytes.get(payload + 1..payload + 4) != Some(&[0, 0, 0][..]) {
                            return None; // reserved flags
                        }
                        let (count, mut entry) = match version {
                            0 => (
                                u16::from_be_bytes(
                                    bytes.get(payload + 4..payload + 6)?.try_into().ok()?,
                                ) as u32,
                                payload + 6,
                            ),
                            1 => (
                                u32::from_be_bytes(
                                    bytes.get(payload + 4..payload + 8)?.try_into().ok()?,
                                ),
                                payload + 8,
                            ),
                            _ => return None,
                        };
                        if count > 4096 {
                            return None;
                        }
                        for _ in 0..count {
                            let (kind, payload, entry_end) = isobmff_box(bytes, entry, child_end)?;
                            if kind == b"infe" {
                                let body = &bytes[payload..entry_end];
                                // Full-box flags: only bit 0
                                // (hidden item — grid tiles
                                // and metadata carry it) is
                                // defined; reserved bits set
                                // is a form no two readers
                                // agree on.
                                if body.len() < 4
                                    || body[1] != 0
                                    || body[2] != 0
                                    || body[3] & !1 != 0
                                {
                                    return None;
                                }
                                let hidden = body[3] & 1 != 0;
                                // v2: item_ID u16, protection
                                // u16, item_type; v3: item_ID
                                // u32. Older versions carry an
                                // item_ID but no item type, so
                                // no derived item can hide in
                                // one, yet ipma/iref can still
                                // name the item.
                                let (item_id, item_type, protection) = match body.first() {
                                    Some(2) if body.len() >= 12 => (
                                        u16::from_be_bytes(body[4..6].try_into().ok()?) as u32,
                                        &body[8..12],
                                        u16::from_be_bytes(body[6..8].try_into().ok()?),
                                    ),
                                    Some(3) if body.len() >= 14 => (
                                        u32::from_be_bytes(body[4..8].try_into().ok()?),
                                        &body[10..14],
                                        u16::from_be_bytes(body[8..10].try_into().ok()?),
                                    ),
                                    Some(0..=1) if body.len() >= 8 => (
                                        u16::from_be_bytes(body[4..6].try_into().ok()?) as u32,
                                        &[][..],
                                        u16::from_be_bytes(body[6..8].try_into().ok()?),
                                    ),
                                    _ => return None,
                                };
                                if item_id == 0 || protection != 0 {
                                    // Item_ID 0 is the no-item
                                    // sentinel, not a displayable
                                    // item however consistently
                                    // pitm/ipma/iloc name it; a
                                    // nonzero protection index
                                    // names an encrypted item
                                    // whose located bytes are not
                                    // the coded data a decoder
                                    // would read.
                                    return None;
                                }
                                if items.iter().any(|(id, ..)| *id == item_id)
                                    || items.len() >= 4096
                                {
                                    return None; // duplicate item_ID
                                }
                                let item_type: [u8; 4] = item_type.try_into().unwrap_or([0; 4]);
                                items.push((item_id, item_type, hidden));
                                if &item_type == b"grid" || &item_type == b"iovl" {
                                    derived.push((item_id, item_type));
                                }
                            }
                            entry = entry_end;
                        }
                        if entry != child_end {
                            return None;
                        }
                    }
                    b"iref" => {
                        if saw_iref {
                            return None;
                        }
                        saw_iref = true;
                        references = parse_iref(bytes, payload, child_end)?;
                        let total: usize = references.iter().map(|(_, _, to)| to.len()).sum();
                        if references.len() > 4096 || total > 16384 {
                            return None;
                        }
                    }
                    b"iloc" => {
                        if saw_iloc {
                            return None;
                        }
                        saw_iloc = true;
                        iloc_items = parse_iloc(bytes, payload, child_end)?;
                    }
                    b"pitm" => {
                        if primary.is_some() {
                            return None; // one primary item
                        }
                        // Full box, flags zero: version 0
                        // names a u16 item_ID, version 1 a
                        // u32, and nothing trails either.
                        primary = Some(match &bytes[payload..child_end] {
                            [0, 0, 0, 0, hi, lo] => u16::from_be_bytes([*hi, *lo]) as u32,
                            [1, 0, 0, 0, a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                            _ => return None,
                        });
                    }
                    b"idat" => {
                        if idat.is_some() {
                            return None;
                        }
                        idat = Some((payload, child_end));
                    }
                    b"hdlr" => {
                        if saw_hdlr {
                            return None; // one handler per meta
                        }
                        saw_hdlr = true;
                        // Full box, flags zero, pre_defined
                        // zero, the picture handler, reserved
                        // words zero, then a NUL-terminated
                        // name. A handler naming another
                        // medium (or a truncated form) is a
                        // meta no picture decoder agrees on.
                        let body = &bytes[payload..child_end];
                        if body.len() < 25
                            || body[..8] != [0; 8]
                            || &body[8..12] != b"pict"
                            || body[12..24] != [0; 12]
                            || body[body.len() - 1] != 0
                        {
                            return None;
                        }
                    }
                    b"dinf" => {
                        if saw_dinf {
                            return None; // one data-information table
                        }
                        saw_dinf = true;
                        parse_dinf(bytes, payload, child_end)?;
                    }
                    b"grpl" => {
                        if saw_grpl {
                            return None; // one groups list
                        }
                        saw_grpl = true;
                        groups = parse_grpl(bytes, payload, child_end)?;
                    }
                    b"ipro" => {
                        if saw_ipro {
                            return None; // one protection table
                        }
                        saw_ipro = true;
                        parse_ipro(bytes, payload, child_end)?;
                    }
                    b"xml " | b"bxml" => {
                        // MPEG-7 metadata: one xml and one
                        // bxml, each a version-0 full box
                        // with a non-empty body.
                        let seen = if kind == b"xml " {
                            &mut saw_xml
                        } else {
                            &mut saw_bxml
                        };
                        if *seen {
                            return None;
                        }
                        *seen = true;
                        let body = &bytes[payload..child_end];
                        if body.len() <= 4 || body[..4] != [0, 0, 0, 0] {
                            return None;
                        }
                    }
                    b"keys" => {
                        if saw_keys {
                            return None; // one metadata key table
                        }
                        saw_keys = true;
                        keys_count = Some(parse_keys(bytes, payload, child_end)?);
                    }
                    b"ctry" | b"lang" => {
                        let slot = if kind == b"ctry" {
                            &mut ctry_lists
                        } else {
                            &mut lang_lists
                        };
                        if slot.is_some() {
                            return None; // one locale-list box each
                        }
                        *slot = Some(parse_locale_lists(
                            bytes,
                            payload,
                            child_end,
                            kind == b"ctry",
                        )?);
                    }
                    b"ilst" => {
                        if saw_ilst {
                            return None;
                        }
                        saw_ilst = true;
                        // Item box type is its 1-based keys index;
                        // each carries at least one exact `data`
                        // value (well-known type, locale, value
                        // form), at most one `name` (unique in
                        // the list) and one `itif` (unique
                        // nonzero item ID), and nothing else.
                        // Index/locale existence is checked
                        // after the walk (box order may vary).
                        let mut item = payload;
                        while item < child_end {
                            let (kind, item_payload, item_end) =
                                isobmff_box(bytes, item, child_end)?;
                            let index = u32::from_be_bytes(kind.try_into().ok()?);
                            if index == 0 || ilst_indices.contains(&index) {
                                return None;
                            }
                            ilst_indices.push(index);
                            if ilst_indices.len() > 4096 {
                                return None;
                            }
                            let mut data = 0u32;
                            let mut seen_data: Vec<(u32, u16, u16)> = Vec::new();
                            let (mut saw_name, mut saw_itif) = (false, false);
                            let mut inner = item_payload;
                            while inner < item_end {
                                let (kind, inner_payload, inner_end) =
                                    isobmff_box(bytes, inner, item_end)?;
                                let body = &bytes[inner_payload..inner_end];
                                match kind {
                                    b"data" => {
                                        data += 1;
                                        if !ilst_data_exact(body) {
                                            return None;
                                        }
                                        let key = (
                                            u32::from_be_bytes(body[..4].try_into().ok()?),
                                            u16::from_be_bytes(body[4..6].try_into().ok()?),
                                            u16::from_be_bytes(body[6..8].try_into().ok()?),
                                        );
                                        // One value per type+locale:
                                        // a second is ambiguous.
                                        if seen_data.contains(&key) {
                                            return None;
                                        }
                                        seen_data.push(key);
                                        ilst_locales.push((key.1, key.2));
                                    }
                                    b"name" => {
                                        if saw_name
                                            || body.len() <= 4
                                            || body[..4] != [0, 0, 0, 0]
                                            || body[4..].contains(&0)
                                            || std::str::from_utf8(&body[4..]).is_err()
                                            || ilst_names.iter().any(|n| n == &body[4..])
                                        {
                                            return None;
                                        }
                                        saw_name = true;
                                        ilst_names.push(body[4..].to_vec());
                                    }
                                    b"itif" => {
                                        if saw_itif || body.len() != 8 || body[..4] != [0, 0, 0, 0]
                                        {
                                            return None;
                                        }
                                        saw_itif = true;
                                        let id = u32::from_be_bytes(body[4..8].try_into().ok()?);
                                        if id == 0 || ilst_itif_ids.contains(&id) {
                                            return None;
                                        }
                                        ilst_itif_ids.push(id);
                                    }
                                    _ => return None,
                                }
                                inner = inner_end;
                            }
                            if data == 0 {
                                return None;
                            }
                            item = item_end;
                        }
                        if ilst_indices.is_empty() {
                            return None;
                        }
                    }
                    b"meta" => {
                        return None; // meta does not nest in meta
                    }
                    _ => {}
                }
                child = child_end;
            }
        }
        at = box_end;
    }
    if saw_ilst && !keys_count.is_some_and(|c| ilst_indices.iter().all(|i| *i <= c)) {
        return None; // ilst indices name keys that exist
    }
    // Locale indices name ctry/lang lists that exist.
    if ilst_locales.iter().any(|(country, language)| {
        (*country >= 1 && *country <= 255 && !ctry_lists.is_some_and(|n| *country as usize <= n))
            || (*language >= 1
                && *language <= 255
                && !lang_lists.is_some_and(|n| *language as usize <= n))
    }) {
        return None;
    }
    let mut largest = largest?;
    // Every clap crop fits the caps and the largest-ispe
    // envelope (either axis: a rotation may precede it).
    let envelope = largest.0.max(largest.1) as u64;
    for (w, h) in claps {
        if w > MAX_COVER_DIMENSION as u64
            || h > MAX_COVER_DIMENSION as u64
            || w * h > MAX_COVER_PIXELS
            || w > envelope
            || h > envelope
        {
            return None;
        }
    }
    // Every iloc entry resolves to file byte ranges,
    // following item-offset construction through 'iloc'
    // references; an entry that cannot be resolved to
    // payload bytes a decoder would read fails closed
    // here, wherever it sits.
    let mut resolved_items: Vec<(u32, Vec<(usize, u64)>)> = Vec::new();
    for (item_id, ..) in &iloc_items {
        let ranges = resolve_iloc_ranges(
            &iloc_items,
            &references,
            idat,
            &payload_ranges,
            bytes.len(),
            *item_id,
            &mut Vec::new(),
        )?;
        resolved_items.push((*item_id, ranges));
    }
    let resolved_of = |item_id: u32| -> Option<&Vec<(usize, u64)>> {
        resolved_items
            .iter()
            .find(|(id, _)| *id == item_id)
            .map(|(_, ranges)| ranges)
    };
    // An 'iloc' reference is the carrier list for
    // item-offset construction: its source must actually
    // locate payload that way, or the reference names a
    // construction no extent uses.
    for (kind, from_item, _) in &references {
        if kind == b"iloc"
            && !iloc_items.iter().any(|(id, construction, _, extents)| {
                id == from_item && *construction == 2 && !extents.is_empty()
            })
        {
            return None;
        }
    }
    // Every derived item's output canvas is bounded, and
    // counts toward the reported geometry.
    // (item, type, canvas, grid tiles, payload total,
    // header length, iovl offset-pair stride, grid
    // rows/columns)
    let mut derived_dims: Vec<(u32, [u8; 4], (u32, u32), u64, u64, u64, u64, (u64, u64))> =
        Vec::new();
    for (item_id, item_type) in &derived {
        let ranges = resolved_of(*item_id)?;
        let (w, h, tiles, total, header_len, stride, grid_rows_cols) =
            derived_output_dimensions(bytes, item_type, ranges)?;
        if w as u64 * h as u64 > largest.0 as u64 * largest.1 as u64 {
            largest = (w, h);
        }
        derived_dims.push((
            *item_id,
            *item_type,
            (w, h),
            tiles,
            total,
            header_len,
            stride,
            grid_rows_cols,
        ));
    }
    // Item lookup by ID (sorted positions; IDs are unique
    // by the iinf walk above).
    let mut item_positions: Vec<(u32, usize)> = items
        .iter()
        .enumerate()
        .map(|(at, (id, ..))| (*id, at))
        .collect();
    item_positions.sort_unstable();
    let item_at = |item_id: u32| -> Option<usize> {
        item_positions
            .binary_search_by_key(&item_id, |(id, _)| *id)
            .ok()
            .map(|at| item_positions[at].1)
    };
    // Entity groups are exact: a group_id is not the 0
    // sentinel and collides with no other group and no
    // item_ID, no entity is 0, repeats within a group,
    // or contains its own group (containment between
    // groups is acyclic), an entity is mapped to only
    // one 'altr' group and only one 'ster' group, an
    // 'altr' group names at least two alternatives, a
    // 'ster' group is a pair of displayed image items,
    // neither role is filled by a metadata item, and
    // the defined grouping types carry version/flags
    // zero. An entity naming no declared item may still
    // resolve to a track or another group, which this
    // still-image walk does not model; an unknown
    // grouping type is inert beyond its structure.
    let mut group_ids: Vec<u32> = groups.iter().map(|(_, _, id, ..)| *id).collect();
    group_ids.sort_unstable();
    if group_ids.windows(2).any(|pair| pair[0] == pair[1])
        || group_ids
            .iter()
            .any(|id| *id == 0 || item_at(*id).is_some())
    {
        return None;
    }
    let mut altr_entities: Vec<u32> = Vec::new();
    let mut ster_entities: Vec<u32> = Vec::new();
    let mut eqiv_entities: Vec<u32> = Vec::new();
    let mut stem_entities: Vec<u32> = Vec::new();
    let mut pymd_entities: Vec<u32> = Vec::new();
    // Per pymd group, its layers in entity order:
    // (entity, tile rows/columns when the tile flag
    // states them). Canvas/grid agreement is judged
    // after ipma associations are gathered.
    let mut pymd_layers: Vec<Vec<(u32, Option<(u32, u32)>)>> = Vec::new();
    let mut brst_entities: Vec<u32> = Vec::new();
    for (kind, version_flags, group_id, entities, tail) in &groups {
        let mut sorted = entities.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1])
            || entities
                .iter()
                .any(|entity| *entity == 0 || entity == group_id)
        {
            return None;
        }
        // Defined grouping types are version 0; only
        // pymd defines flag bits (below).
        if matches!(kind, b"altr" | b"ster" | b"brst" | b"eqiv" | b"stem") && *version_flags != 0 {
            return None;
        }
        if kind == b"pymd" && version_flags & !3 != 0 {
            return None;
        }
        // Defined groups other than pymd define no
        // extension bytes.
        if matches!(kind, b"altr" | b"ster" | b"brst" | b"eqiv" | b"stem") && !tail.is_empty() {
            return None;
        }
        if matches!(kind, b"altr" | b"pymd" | b"eqiv") && entities.len() < 2 {
            return None; // alternatives/layers/equivalents are plural
        }
        if kind == b"stem" && entities.len() != 3 {
            return None; // stereo pair plus monoscopic fallback
        }
        if kind == b"brst" {
            // Burst image items, or the single image-sequence
            // track form (sole entity names no declared item);
            // a mixture is neither form.
            let declared = entities.iter().filter(|e| item_at(**e).is_some()).count();
            if (entities.len() == 1 && declared == 1)
                || (entities.len() > 1 && declared != entities.len())
            {
                return None;
            }
        }
        if kind == b"pymd" {
            // Layer fields are flag-gated, interleaved
            // per entity: bit 0 a u16 binning factor,
            // bit 1 u32 tile rows/columns. The tail is
            // exactly one gated record per entity —
            // fields without their flag, or a flag
            // without its fields, fail closed. Entities
            // are ordered lowest to highest resolution,
            // so binning strictly falls to the base
            // layer's 1. (Which flag bit gates which
            // field is taken from proof232's assignment;
            // no source in this tree confirms it, so the
            // gating is exact under that assignment and
            // the assignment itself remains owed.)
            let binning = version_flags & 1 != 0;
            let tiles = version_flags & 2 != 0;
            let stride = usize::from(binning) * 2 + usize::from(tiles) * 8;
            if tail.len() != entities.len() * stride {
                return None;
            }
            let mut previous = u16::MAX;
            let mut layers: Vec<(u32, Option<(u32, u32)>)> = Vec::new();
            for i in 0..entities.len() {
                let record = &tail[i * stride..(i + 1) * stride];
                let mut at = 0usize;
                if binning {
                    let factor = u16::from_be_bytes(record[..2].try_into().ok()?);
                    if factor == 0
                        || factor as u32 > MAX_COVER_DIMENSION
                        || factor >= previous
                        || (i + 1 == entities.len() && factor != 1)
                    {
                        // Binning past the cover dimension
                        // cap bins even the largest accepted
                        // canvas below one pixel.
                        return None;
                    }
                    previous = factor;
                    at += 2;
                }
                let tile_rows_cols = if tiles {
                    let rows = u32::from_be_bytes(record[at..at + 4].try_into().ok()?);
                    let cols = u32::from_be_bytes(record[at + 4..at + 8].try_into().ok()?);
                    if rows == 0
                        || cols == 0
                        || rows > MAX_COVER_DIMENSION
                        || cols > MAX_COVER_DIMENSION
                        || rows as u64 * cols as u64 > MAX_COVER_PIXELS
                    {
                        // A tile is at least one pixel of a
                        // canvas inside the cover caps.
                        return None;
                    }
                    Some((rows, cols))
                } else {
                    None
                };
                layers.push((entities[i], tile_rows_cols));
            }
            pymd_layers.push(layers);
        }
        if kind == b"altr" {
            // An altr group containing a tmap contains its
            // base image (the alternatives), never its gain map.
            for entity in entities {
                if let Some(at) = item_at(*entity) {
                    if &items[at].1 == b"tmap" {
                        let inputs = references
                            .iter()
                            .find(|(k, from, _)| k == b"dimg" && from == entity)
                            .map(|(_, _, to)| to);
                        match inputs {
                            Some(to)
                                if to.len() == 2
                                    && entities.contains(&to[0])
                                    && !entities.contains(&to[1]) => {}
                            _ => return None,
                        }
                    }
                }
            }
        }
        if kind == b"altr" {
            altr_entities.extend_from_slice(entities);
        }
        if kind == b"ster" {
            if entities.len() != 2 {
                return None;
            }
            ster_entities.extend_from_slice(entities);
        }
        if kind == b"eqiv" {
            eqiv_entities.extend_from_slice(entities);
        }
        if kind == b"stem" {
            stem_entities.extend_from_slice(entities);
        }
        if kind == b"pymd" {
            pymd_entities.extend_from_slice(entities);
        }
        if kind == b"brst" {
            brst_entities.extend_from_slice(entities);
        }
        if matches!(
            kind,
            b"altr" | b"ster" | b"pymd" | b"brst" | b"eqiv" | b"stem"
        ) {
            for entity in entities {
                if let Some(at) = item_at(*entity) {
                    let (_, item_type, hidden) = &items[at];
                    if matches!(item_type, b"Exif" | b"mime")
                        || (matches!(kind, b"ster" | b"eqiv" | b"stem") && *hidden)
                    {
                        return None;
                    }
                }
            }
        }
    }
    for mapped in [
        &mut altr_entities,
        &mut ster_entities,
        &mut eqiv_entities,
        &mut stem_entities,
        &mut pymd_entities,
        &mut brst_entities,
    ] {
        mapped.sort_unstable();
        if mapped.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
    }
    // Group containment is acyclic: following entity
    // edges that name other groups must terminate
    // (three-colour walk, as for item references).
    let mut group_colour = vec![0u8; groups.len()];
    for start in 0..groups.len() {
        if group_colour[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        group_colour[start] = 1;
        while let Some((node, next)) = stack.last_mut() {
            let entities = &groups[*node].3;
            if *next < entities.len() {
                let entity = entities[*next];
                *next += 1;
                if let Some(target) = groups.iter().position(|(_, _, id, ..)| *id == entity) {
                    match group_colour[target] {
                        1 => return None, // containment cycle
                        0 => {
                            group_colour[target] = 1;
                            stack.push((target, 0));
                        }
                        _ => {}
                    }
                }
            } else {
                group_colour[*node] = 2;
                stack.pop();
            }
        }
    }
    // ipma associations are exact: the item is declared,
    // the index names a real ipco property, no association
    // repeats (across ipma boxes either), and an item
    // carries at most one of each singleton geometry
    // property. Per-item canvas (associated ispe, or a
    // derived item's output) and per-clap item lists are
    // gathered in the same pass.
    let mut sorted_associations: Vec<(u32, usize)> = associations
        .iter()
        .map(|(item, index, _)| (*item, *index))
        .collect();
    sorted_associations.sort_unstable();
    if sorted_associations
        .windows(2)
        .any(|pair| pair[0] == pair[1])
    {
        return None;
    }
    let mut singletons: Vec<(u32, [u8; 4])> = Vec::new();
    let mut item_canvas: Vec<Option<(u32, u32)>> = vec![None; items.len()];
    for (item_id, _, dims, ..) in &derived_dims {
        item_canvas[item_at(*item_id)?] = Some(*dims);
    }
    let mut clap_items: Vec<Vec<usize>> = vec![Vec::new(); props.len()];
    let mut item_pixi: Vec<Option<u8>> = vec![None; items.len()];
    let mut item_colr_channels: Vec<Vec<u8>> = vec![Vec::new(); items.len()];
    let mut item_rotated: Vec<bool> = vec![false; items.len()];
    let mut auxc_items: Vec<u32> = Vec::new();
    for (item_id, index, _) in &associations {
        let at = item_at(*item_id)?;
        let (kind, prop) = props.get(index - 1)?;
        if matches!(
            kind,
            b"ispe" | b"clap" | b"irot" | b"imir" | b"auxC" | b"pixi"
        ) {
            singletons.push((*item_id, *kind));
        }
        if let IpcoProp::Colr(colour_type, channels) = prop {
            singletons.push((*item_id, *colour_type));
            item_colr_channels[at].push(*channels);
        }
        if let IpcoProp::Pixi(channels) = prop {
            item_pixi[at] = Some(*channels);
        }
        if kind == b"irot" {
            item_rotated[at] = true;
        }
        if kind == b"auxC" {
            auxc_items.push(*item_id);
        }
        match prop {
            IpcoProp::Ispe(w, h) => {
                // An ispe associated to a derived item
                // states that item's own geometry, so it
                // must equal the grid/overlay output
                // canvas, not a tile size.
                if let Some((_, _, canvas, ..)) = derived_dims.iter().find(|(id, ..)| id == item_id)
                {
                    if canvas != &(*w, *h) {
                        return None;
                    }
                }
                item_canvas[at] = Some((*w, *h));
            }
            IpcoProp::Clap(..) => clap_items[index - 1].push(at),
            IpcoProp::Colr(..) | IpcoProp::Pixi(_) | IpcoProp::Other => {}
        }
    }
    // An item's pixi channel count is its colr colour
    // components, plus at most one alpha channel; a
    // pixi naming fewer or more channels than the
    // colour description states is a pixel layout no
    // decoder can agree on.
    for (pixi, colrs) in item_pixi.iter().zip(&item_colr_channels) {
        if let Some(channels) = pixi {
            if colrs
                .iter()
                .any(|base| *channels != *base && *channels != base + 1)
            {
                return None;
            }
        }
    }
    // pymd layers agree with the items they name, where
    // this walk knows the item: tile rows/columns are a
    // grid layer's own grid, and fit a coded layer's
    // canvas (one tile row/column per pixel row/column
    // at most); known layer canvases grow (never shrink
    // on either axis) with the entity order, lowest to
    // highest resolution. A layer naming no declared
    // item, or one with no known canvas, is judged only
    // by the caps above.
    for layers in &pymd_layers {
        let mut previous_canvas: Option<(u32, u32)> = None;
        for (entity, tile_rows_cols) in layers {
            let canvas = item_at(*entity).and_then(|at| item_canvas[at]);
            if let (Some((rows, cols)), Some((w, h))) = (tile_rows_cols, canvas) {
                if *rows > h || *cols > w {
                    return None;
                }
            }
            if let Some((rows, cols)) = tile_rows_cols {
                if let Some((.., (grid_rows, grid_cols))) =
                    derived_dims.iter().find(|(id, ..)| id == entity)
                {
                    if *grid_rows != 0 && (*rows as u64 != *grid_rows || *cols as u64 != *grid_cols)
                    {
                        return None;
                    }
                }
            }
            if let Some(canvas) = canvas {
                if previous_canvas.is_some_and(|(pw, ph)| canvas.0 < pw || canvas.1 < ph) {
                    return None;
                }
                previous_canvas = Some(canvas);
            }
        }
    }
    singletons.sort_unstable();
    if singletons.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    // iref references are exact: both ends declared, no
    // self or duplicate targets, one reference box per
    // (item, type), a thumbnail/auxiliary/describing/
    // premultiplied item names exactly one item, a
    // grid's dimg list is exactly its tile grid, an
    // identity derivation has exactly one input, known
    // item types match the role the reference assigns
    // them, no item is both thumbnail and auxiliary,
    // and the known reference graph is acyclic — a cycle
    // has no decodable base item. Item types this walk
    // does not know (including typeless legacy infe
    // entries) pass the role checks: only a known type
    // contradicting its role fails closed.
    let mut reference_keys: Vec<(u32, [u8; 4])> = references
        .iter()
        .map(|(kind, from, _)| (*from, *kind))
        .collect();
    reference_keys.sort_unstable();
    if reference_keys.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    let is_metadata = |item_type: &[u8; 4]| matches!(item_type, b"Exif" | b"mime");
    let is_coded = |item_type: &[u8; 4]| {
        matches!(
            item_type,
            b"hvc1" | b"hev1" | b"av01" | b"vvc1" | b"avc1" | b"jpeg" | b"j2k1" | b"unci"
        )
    };
    let is_derived =
        |item_type: &[u8; 4]| matches!(item_type, b"grid" | b"iovl" | b"iden" | b"tmap" | b"sato");
    let mut thumbnail_items: Vec<u32> = Vec::new();
    let mut auxiliary_items: Vec<u32> = Vec::new();
    // Acyclicity graph over item positions, for the
    // reference kinds whose target must exist before
    // the source can be decoded or interpreted. `prem`
    // is excluded: it legitimately points from a master
    // back at the auxiliary item whose `auxl` names
    // that master.
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); items.len()];
    for (kind, from_item, to_items) in &references {
        let from_at = item_at(*from_item)?;
        let from_type = &items[from_at].1;
        let mut targets = to_items.clone();
        targets.sort_unstable();
        if targets.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
        for to_item in to_items {
            if to_item == from_item {
                return None;
            }
            let to_at = item_at(*to_item)?;
            let to_type = &items[to_at].1;
            match kind {
                // An auxiliary, thumbnail, or premultiplied
                // image and its master/alpha are images,
                // not metadata items.
                b"auxl" | b"thmb" | b"prem" => {
                    if is_metadata(from_type) || is_metadata(to_type) {
                        return None;
                    }
                }
                // A describing item is not itself a coded
                // or derived image, and what it describes
                // is not a metadata item.
                b"cdsc" => {
                    if is_coded(from_type) || is_derived(from_type) || is_metadata(to_type) {
                        return None;
                    }
                }
                // A derivation input is an image item, not
                // metadata. Grid tiles are coded image
                // items, not nested derivations; identity
                // and overlay inputs may legitimately be
                // derived (an iden wrapping a grid, an
                // overlay layer that is itself derived),
                // with cycles refused by the graph below.
                b"dimg" => {
                    if is_metadata(to_type) || (from_type == b"grid" && is_derived(to_type)) {
                        return None;
                    }
                }
                _ => {}
            }
            if matches!(kind, b"auxl" | b"thmb" | b"dimg" | b"cdsc" | b"iloc") {
                edges[from_at].push(to_at);
            }
        }
        if matches!(kind, b"thmb" | b"auxl" | b"cdsc" | b"prem") && to_items.len() != 1 {
            return None;
        }
        match kind {
            b"thmb" => thumbnail_items.push(*from_item),
            b"auxl" => auxiliary_items.push(*from_item),
            b"dimg" => {
                // A derivation's source is a derived item,
                // not a coded image or a metadata item;
                // identity derivation takes one input, a
                // grid exactly its tile grid.
                if is_coded(from_type) || is_metadata(from_type) {
                    return None;
                }
                if from_type == b"iden" && to_items.len() != 1 {
                    return None;
                }
                // A tone-map derivation combines exactly
                // its base image and its gain map, in
                // that order.
                if from_type == b"tmap" && to_items.len() != 2 {
                    return None;
                }
                if let Some((_, _, _, tiles, ..)) = derived_dims
                    .iter()
                    .find(|(id, ty, ..)| id == from_item && ty == b"grid")
                {
                    if to_items.len() as u64 != *tiles {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    if thumbnail_items
        .iter()
        .any(|id| auxiliary_items.contains(id))
    {
        return None; // auxiliary images are not thumbnails
    }
    // Every derived item must name its input items: a
    // grid/overlay canvas with no dimg reference has no
    // tiles or layers a decoder could compose it from,
    // however bounded the canvas is, and an identity/
    // tone-map/sample-transform item with no dimg has
    // no input to derive from at all. (An empty dimg
    // target list is already refused by parse_iref;
    // iden/tmap arity is checked above, grid tile count
    // above — sato input count is not pinned beyond
    // naming at least one input.)
    for (item_id, item_type, _) in &items {
        if is_derived(item_type)
            && !references
                .iter()
                .any(|(kind, from, _)| kind == b"dimg" && from == item_id)
        {
            return None;
        }
    }
    // Derived payloads are exact once the dimg inputs are
    // counted (the derived read itself runs before the
    // iref walk): a grid payload is exactly its header,
    // an iovl payload its header plus one offset pair
    // per input. Trailing grid bytes, or an overlay
    // missing/extra layer offsets, state a composition
    // no decoder reads that way.
    for (item_id, item_type, _, _, total, header_len, stride, _) in &derived_dims {
        let inputs = references
            .iter()
            .find(|(kind, from, _)| kind == b"dimg" && from == item_id)
            .map_or(0, |(_, _, to)| to.len()) as u64;
        let expected = if item_type == b"grid" {
            *header_len
        } else {
            header_len + inputs * stride
        };
        if *total != expected {
            return None;
        }
    }
    // An auxC association claims an auxiliary type for
    // its item, so that item must actually be an
    // auxiliary image: the source of an auxl reference.
    // An unassociated auxC names no item and is inert.
    if auxc_items.iter().any(|id| !auxiliary_items.contains(id)) {
        return None;
    }
    // Iterative three-colour cycle check (the graph is
    // bounded by the item/reference caps above; a deep
    // chain must not recurse).
    let mut colour = vec![0u8; items.len()]; // 0 new, 1 open, 2 done
    for start in 0..items.len() {
        if colour[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        colour[start] = 1;
        while let Some((node, next)) = stack.last_mut() {
            if *next < edges[*node].len() {
                let target = edges[*node][*next];
                *next += 1;
                match colour[target] {
                    1 => return None, // reference cycle
                    0 => {
                        colour[target] = 1;
                        stack.push((target, 0));
                    }
                    _ => {}
                }
            } else {
                colour[*node] = 2;
                stack.pop();
            }
        }
    }
    // Every clap's signed centre offsets keep the crop
    // inside its canvas: its own item's canvas when ipma
    // ties it to item(s) — an associated clap whose item
    // states no canvas is unverifiable — else the largest
    // ispe, matching the crop-size envelope above.
    for (at, (_, prop)) in props.iter().enumerate() {
        if let IpcoProp::Clap(wn, wd, hn, hd, hon, hod, von, vod) = prop {
            let fits = |canvas: (u32, u32), rotated: bool| {
                clap_fits_canvas(*wn, *wd, *hn, *hd, *hon, *hod, *von, *vod, canvas, rotated)
            };
            if clap_items[at].is_empty() {
                let any_irot = props.iter().any(|(kind, _)| kind == b"irot");
                if !fits(largest, any_irot) {
                    return None;
                }
            } else {
                for item in &clap_items[at] {
                    if !fits(item_canvas[*item]?, item_rotated[*item]) {
                        return None;
                    }
                }
            }
        }
    }
    // Every iloc entry names a declared item; its
    // extents were resolved to payload ranges above
    // (file extents inside an mdat/idat payload, idat
    // extents inside a present idat, item-offset
    // extents slicing a carrier item's payload, no
    // zero-length or overlapping extents, no external
    // data reference). What remains is payload
    // exactness by item type: an entry stating no
    // extents locates nothing, which only an identity
    // derivation may do — and an identity derivation
    // may locate nothing, since its data is its dimg
    // input. A tone-map/sample-transform derivation's
    // parameters are its item data, so it must locate a
    // payload, and that payload must be the defined
    // form whole: tmap a version-0 ToneMapImage
    // wrapping an exact GainMapMetadata, sato an exact
    // SampleTransform token stack over its dimg inputs.
    // (Distinct items sharing
    // extents is legitimate — shared tiles/metadata —
    // and is not refused.)
    for (item_id, item_type, _) in &items {
        if matches!(item_type, b"tmap" | b"sato")
            && resolved_of(*item_id).is_none_or(|ranges| ranges.is_empty())
        {
            return None;
        }
    }
    for (item_id, _, _, extents) in &iloc_items {
        let item_type = &items[item_at(*item_id)?].1;
        if extents.is_empty() && item_type != b"iden" {
            return None;
        }
        if item_type == b"iden" && !extents.is_empty() {
            return None;
        }
        if matches!(item_type, b"tmap" | b"sato") {
            let ranges = resolved_of(*item_id)?;
            let total: u64 = ranges.iter().map(|(_, length)| *length).sum();
            // Both bodies are small and exact (tmap 62/
            // 142 bytes; sato at most 255 tokens of at
            // most 9 bytes), so gather whole and parse.
            if total > 2297 {
                return None;
            }
            let mut body = Vec::with_capacity(total as usize);
            for &(start, length) in ranges {
                body.extend_from_slice(bytes.get(start..start + length as usize)?);
            }
            let exact = if item_type == b"tmap" {
                tmap_body_exact(&body)
            } else {
                let inputs = references
                    .iter()
                    .find(|(kind, from, _)| kind == b"dimg" && from == item_id)
                    .map_or(0, |(_, _, to)| to.len());
                sato_body_exact(&body, inputs)
            };
            if !exact {
                return None;
            }
        }
    }
    // The pitm primary item, when present, is the item a
    // decoder displays: declared in iinf, not hidden,
    // not a metadata/auxiliary/thumbnail item. A coded
    // (or typeless legacy) primary must have a located,
    // non-empty payload — a grid/overlay primary's
    // payload is already read above, and an iden/tmap/
    // sato primary derives from its dimg input with no
    // payload of its own (a tmap/sato primary locates
    // its parameter payload, checked above). When ipma
    // associations exist,
    // a non-derived primary must carry its own associated
    // ispe: geometry stated only for another item does
    // not bound the item being displayed.
    if let Some(primary_id) = primary {
        let at = item_at(primary_id)?;
        let (_, item_type, hidden) = &items[at];
        if *hidden
            || is_metadata(item_type)
            || auxiliary_items.contains(&primary_id)
            || thumbnail_items.contains(&primary_id)
        {
            return None;
        }
        if !is_derived(item_type) {
            let located = iloc_items
                .iter()
                .find(|(id, ..)| *id == primary_id)
                .is_some_and(|(_, _, _, extents)| {
                    extents.iter().map(|(_, _, length)| *length).sum::<u64>() > 0
                });
            if !located {
                return None;
            }
            if !associations.is_empty() && item_canvas[at].is_none() {
                return None;
            }
        }
    }
    Some(largest)
}

/// JPEG XL dimensions from the codestream SizeHeader
/// (the only place the format puts them). Accepts a bare
/// codestream (`FF 0A` signature) or the container form
/// (signature box, then the first `jxlc` box, or a
/// `jxlp` partial box with index 0 — later partials do
/// not carry the header). A codestream planted in any
/// other box counts for nothing, and a malformed box on
/// the walk fails closed. Widths past `u32` (a maximal
/// height at ratio 2:1) report as `u32::MAX` so the
/// cover caps refuse them.
fn jxl_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    const SIGNATURE_BOX: [u8; 12] = [
        0, 0, 0, 0x0C, b'J', b'X', b'L', b' ', 0x0D, 0x0A, 0x87, 0x0A,
    ];
    let codestream: &[u8] = if bytes.starts_with(&[0xFF, 0x0A]) {
        bytes
    } else if bytes.starts_with(&SIGNATURE_BOX) {
        let mut at = SIGNATURE_BOX.len();
        loop {
            let (kind, payload, box_end) = isobmff_box(bytes, at, bytes.len())?;
            if kind == b"jxlc" {
                break &bytes[payload..box_end];
            }
            if kind == b"jxlp" {
                // 4-byte index; the top bit marks the last
                // partial, so index 0 may carry it.
                let index = u32::from_be_bytes(bytes.get(payload..payload + 4)?.try_into().ok()?);
                if index & 0x7FFF_FFFF != 0 {
                    return None;
                }
                break &bytes[payload + 4..box_end];
            }
            at = box_end;
        }
    } else {
        return None;
    };
    if !codestream.starts_with(&[0xFF, 0x0A]) {
        return None;
    }
    // LSB-first bit reader over the SizeHeader fields.
    let mut bit_at = 16usize; // past the FF 0A signature
    let mut read = |bits: u32| -> Option<u32> {
        let mut value = 0u64;
        for i in 0..bits {
            let byte = *codestream.get((bit_at + i as usize) / 8)?;
            value |= (((byte >> ((bit_at + i as usize) % 8)) & 1) as u64) << i;
        }
        bit_at += bits as usize;
        Some(value as u32)
    };
    // Height/width minus one, in 9/13/18/30 bits by the
    // 2-bit selector.
    fn selected(read: &mut impl FnMut(u32) -> Option<u32>) -> Option<u32> {
        let bits = [9, 13, 18, 30][read(2)? as usize];
        Some(read(bits)? + 1)
    }
    let small = read(1)? == 1;
    let height = if small {
        (read(5)? + 1) * 8
    } else {
        selected(&mut read)?
    };
    let ratio = read(3)?;
    let width: u64 = if ratio == 0 {
        if small {
            ((read(5)? + 1) * 8) as u64
        } else {
            selected(&mut read)? as u64
        }
    } else {
        // Width = ceil(height * ratio); ratios 1..=7 are
        // 1:1, 12:10, 4:3, 3:2, 16:9, 5:4, 2:1.
        let (num, den) = [
            (1u64, 1u64),
            (12, 10),
            (4, 3),
            (3, 2),
            (16, 9),
            (5, 4),
            (2, 1),
        ][(ratio - 1) as usize];
        (height as u64 * num).div_ceil(den)
    };
    Some((width.min(u32::MAX as u64) as u32, height))
}

/// TIFF dimensions from the IFD chain (classic TIFF and
/// BigTIFF, both byte orders), including SubIFDs (tag
/// 330): a reduced-resolution or main image page can live
/// only in a SubIFD, and a bomb page can hide in one
/// behind a small main page. Every image IFD reached —
/// chain or SubIFD — must state exactly one width (tag
/// 256) and one height (tag 257), each a single
/// BYTE/SHORT/LONG (LONG8 in BigTIFF) value fitting the
/// cover caps, and the largest page geometry is returned.
/// An IFD stating neither dimension is a container only
/// when it points at SubIFDs; exactly one dimension is a
/// partial page. Duplicate dimension/SubIFD tags, a
/// SubIFD entry that is not LONG/IFD (LONG8/IFD8 in
/// BigTIFF) with a bounded count and in-bounds array, a
/// cyclic or out-of-bounds or odd-aligned IFD offset, and
/// a table that overruns the file all fail closed:
/// another decoder reading any of those differently is
/// exactly what the caps must bound. EXIF/GPS/interop
/// IFDs are not image pages and are not traversed.
fn tiff_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let le = match bytes.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let b: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64_at = |at: usize| -> Option<u64> {
        let b: [u8; 8] = bytes.get(at..at + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    // (header length, first IFD offset, count field bytes,
    // entry bytes, next-offset field bytes)
    let (header, first_ifd, count_len, entry_len, next_len, big) = match u16_at(2)? {
        42 => (8usize, u32_at(4)? as u64, 2usize, 12usize, 4usize, false),
        43 => {
            if u16_at(4)? != 8 || u16_at(6)? != 0 {
                return None; // not the BigTIFF layout
            }
            (16usize, u64_at(8)?, 8usize, 20usize, 8usize, true)
        }
        _ => return None,
    };
    let mut largest: Option<(u32, u32)> = None;
    let mut visited: Vec<u64> = Vec::new();
    // Worklist of IFD offsets: the next-IFD chain plus
    // every SubIFD, sharing one visited set so a cycle
    // through either path fails closed.
    let mut pending: Vec<u64> = vec![first_ifd];
    while let Some(ifd) = pending.pop() {
        if ifd == 0 {
            // Only the chain terminator may be zero, and it
            // is never queued; a queued zero is a SubIFD
            // pointing nowhere (or a missing first IFD).
            return None;
        }
        if visited.len() >= 64 || visited.contains(&ifd) || ifd % 2 != 0 {
            return None;
        }
        visited.push(ifd);
        let at = usize::try_from(ifd).ok()?;
        if at < header {
            return None;
        }
        let count = if big { u64_at(at)? } else { u16_at(at)? as u64 };
        let entries_at = at.checked_add(count_len)?;
        let table_len = usize::try_from(count).ok()?.checked_mul(entry_len)?;
        let next_at = entries_at.checked_add(table_len)?;
        if next_at.checked_add(next_len)? > bytes.len() {
            return None;
        }
        let (mut width, mut height) = (None, None);
        let mut subifds: Option<Vec<u64>> = None;
        for i in 0..count as usize {
            let entry = entries_at + i * entry_len;
            let tag = u16_at(entry)?;
            if tag != 256 && tag != 257 && tag != 330 {
                continue;
            }
            let ty = u16_at(entry + 2)?;
            let values = if big {
                u64_at(entry + 4)?
            } else {
                u32_at(entry + 4)? as u64
            };
            // The value field (4 bytes classic, 8 BigTIFF):
            // small values are inline, left-justified.
            let field = entry + if big { 12 } else { 8 };
            if tag == 330 {
                if subifds.is_some() {
                    return None; // duplicate SubIFD tag
                }
                // LONG/IFD offsets, LONG8/IFD8 in BigTIFF.
                let value_len = match ty {
                    4 | 13 => 4usize,
                    16 | 18 if big => 8usize,
                    _ => return None,
                };
                if values == 0 || values > 64 {
                    return None;
                }
                let count = values as usize;
                let array_len = count.checked_mul(value_len)?;
                let array_at = if array_len <= if big { 8 } else { 4 } {
                    field
                } else {
                    let offset = if big {
                        u64_at(field)?
                    } else {
                        u32_at(field)? as u64
                    };
                    if offset % 2 != 0 {
                        return None;
                    }
                    usize::try_from(offset).ok()?
                };
                if array_at.checked_add(array_len)? > bytes.len() {
                    return None;
                }
                let mut offsets = Vec::new();
                for j in 0..count {
                    let at = array_at + j * value_len;
                    offsets.push(if value_len == 8 {
                        u64_at(at)?
                    } else {
                        u32_at(at)? as u64
                    });
                }
                subifds = Some(offsets);
                continue;
            }
            let slot = if tag == 256 { &mut width } else { &mut height };
            if slot.is_some() {
                return None; // duplicate dimension tag
            }
            if values != 1 {
                return None;
            }
            let value: u64 = match ty {
                1 => *bytes.get(field)? as u64, // BYTE
                3 => u16_at(field)? as u64,     // SHORT
                4 => u32_at(field)? as u64,     // LONG
                16 if big => u64_at(field)?,    // LONG8
                _ => return None,
            };
            *slot = Some(u32::try_from(value).unwrap_or(u32::MAX));
        }
        match (width, height) {
            (Some(w), Some(h)) => {
                if w == 0
                    || h == 0
                    || w > MAX_COVER_DIMENSION
                    || h > MAX_COVER_DIMENSION
                    || w as u64 * h as u64 > MAX_COVER_PIXELS
                {
                    return None;
                }
                if largest.is_none_or(|(lw, lh)| w as u64 * h as u64 > lw as u64 * lh as u64) {
                    largest = Some((w, h));
                }
            }
            (None, None) if subifds.is_some() => {} // container IFD
            _ => return None,                       // partial / dimension-less page
        }
        if let Some(offsets) = subifds {
            pending.extend(offsets);
        }
        let next = if big {
            u64_at(next_at)?
        } else {
            u32_at(next_at)? as u64
        };
        if next != 0 {
            pending.push(next);
        }
    }
    largest
}

/// Image format from magic bytes (JPEG/PNG/GIF/WebP/BMP/
/// AVIF/HEIC/HEIF/JPEG XL/TIFF), or `None` for anything
/// else.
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
    } else if bytes.starts_with(&[0xFF, 0x0A])
        || bytes.starts_with(&[
            0, 0, 0, 0x0C, b'J', b'X', b'L', b' ', 0x0D, 0x0A, 0x87, 0x0A,
        ])
    {
        Some("image/jxl")
    } else if bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*")
        || bytes.starts_with(b"II+\0")
        || bytes.starts_with(b"MM\0+")
    {
        Some("image/tiff")
    } else if let Some(mime) = isobmff_image_mime(bytes) {
        Some(mime)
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
        "image/avif" | "image/heic" | "image/heif" => isobmff_image_dimensions(bytes),
        "image/jxl" => jxl_dimensions(bytes),
        "image/tiff" => tiff_dimensions(bytes),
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
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "avif" | "heic" | "heif" | "jxl"
        | "tif" | "tiff" => {}
        m if m.starts_with("image/") => {}
        _ => return None,
    }
    validated_cover_art(bytes)
}

/// Cover art from bytes alone, with no claimed type: the
/// sniffed format and its bounded dimensions decide. The
/// declared mime/extension/indicator is attacker-controlled
/// (embedded tag, planted folder file): only accept bytes
/// whose magic matches a real image format, and report
/// the sniffed type, never the claimed one.
pub(crate) fn validated_cover_art(bytes: &[u8]) -> Option<CoverArt> {
    if bytes.is_empty() || bytes.len() > MAX_COVER_BYTES {
        return None;
    }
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

/// Decompressed frame bodies are bounded well past the
/// largest consumer (cover art caps at 4 MiB): a stated
/// length past this is a decompression bomb claim, refused
/// before any allocation.
const MAX_ID3_DECOMPRESSED_FRAME: usize = 16 * 1024 * 1024;

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Decode a zlib stream (RFC 1950) whose plain length is
/// stated by the frame prefix, exactly: header check bits,
/// DEFLATE method, window size, and no preset dictionary
/// (we hold none, so an FDICT stream is refused, not
/// decoded against a guessed dictionary); the tree's
/// capped pure-Rust inflate bounds output at the stated
/// length while decoding; the stream must end exactly at
/// its Adler-32, which must match. Anything else is not
/// the compressed body the flags claim.
fn id3_zlib_decompress(stream: &[u8], stated: usize) -> Option<Vec<u8>> {
    if stated > MAX_ID3_DECOMPRESSED_FRAME || stream.len() < 7 {
        return None;
    }
    let (cmf, flg) = (stream[0], stream[1]);
    if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
        || cmf & 0x0F != 8
        || cmf >> 4 > 7
        || flg & 0x20 != 0
    {
        return None;
    }
    let (plain, consumed) =
        crabby_core::archive::inflate_consumed_capped(&stream[2..], stated as u64).ok()?;
    if plain.len() != stated || stream.len() != 2 + consumed + 4 {
        return None;
    }
    let stated_adler = u32::from_be_bytes(stream[stream.len() - 4..].try_into().ok()?);
    if adler32(&plain) != stated_adler {
        return None;
    }
    Some(plain)
}

/// Reduce a frame body to the plain layout when its format
/// flags describe prefixes/transforms we can undo exactly,
/// returning format 0 and the plain body. Additional
/// fields precede the body in flag order: v2.3 decompressed
/// size (compression), encryption method, group byte;
/// v2.4 group byte, encryption method, syncsafe
/// data-length indicator. Grouping and a lone DLI strip
/// when they validate; compression decodes as zlib against
/// the stated length (v2.4 compression without the
/// mandatory DLI has no stated length and is refused).
/// Encryption is never decoded (no key, no method registry
/// here), reserved bits are undefined layout, and any
/// prefix that does not validate leaves the frame flagged
/// with its original body, so the plain-body walks skip it
/// without losing later frames.
fn id3_normalize_frame_body<'a>(version: u8, format: u8, body: &'a [u8]) -> (u8, Cow<'a, [u8]>) {
    let unchanged = (format, Cow::Borrowed(body));
    if version >= 4 {
        // Defined bits: grouping, compression, encryption,
        // unsynchronisation (cleared by the caller when it
        // decoded that layer), data-length indicator.
        if format & !0x4F != 0 || format & 0x06 != 0 {
            return unchanged; // reserved, encryption, or leftover unsync
        }
        if format & 0x08 != 0 && format & 0x01 == 0 {
            return unchanged; // compression must carry a DLI
        }
        let mut rest = body;
        if format & 0x40 != 0 {
            let Some((_, after_group)) = rest.split_first() else {
                return unchanged;
            };
            rest = after_group;
        }
        if format & 0x01 != 0 {
            let Some(stated) = rest.get(0..4).and_then(|b| id3_frame_size(4, b)) else {
                return unchanged;
            };
            rest = &rest[4..];
            if format & 0x08 != 0 {
                return match id3_zlib_decompress(rest, stated) {
                    Some(plain) => (0, Cow::Owned(plain)),
                    None => unchanged,
                };
            }
            if stated != rest.len() {
                return unchanged;
            }
        }
        (0, Cow::Borrowed(rest))
    } else {
        // Defined bits: compression, encryption, grouping.
        if format & !0xE0 != 0 || format & 0x40 != 0 {
            return unchanged; // reserved bits or encryption
        }
        if format & 0x80 != 0 {
            let Some(stated) = body
                .get(0..4)
                .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize)
            else {
                return unchanged;
            };
            let mut rest = &body[4..];
            if format & 0x20 != 0 {
                let Some((_, after_group)) = rest.split_first() else {
                    return unchanged;
                };
                rest = after_group;
            }
            return match id3_zlib_decompress(rest, stated) {
                Some(plain) => (0, Cow::Owned(plain)),
                None => unchanged,
            };
        }
        if format & 0x20 != 0 {
            return match body.split_first() {
                Some((_, rest)) => (0, Cow::Borrowed(rest)),
                None => unchanged,
            };
        }
        (0, Cow::Borrowed(body))
    }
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

/// Rebuild a v2.3 frame area with grouping prefixes
/// stripped and compressed bodies decoded. Other flagged
/// frames (encrypted, reserved bits, prefixes that do not
/// validate) are copied still-flagged so the walks skip
/// them without losing later frames.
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
        let (format, body) = id3_normalize_frame_body(3, tag[at + 9], body);
        id3_push_frame(&mut out, 3, id, tag[at + 8], format, &body);
        at += 10 + size;
    }
    out
}

/// Rebuild a v2.4 frame area with unsynchronised frame
/// bodies decoded. Frame sizes state the decoded size,
/// so an encoded body is scanned until that many decoded
/// bytes are produced; the rebuilt frame clears the
/// unsync bit, and grouping/DLI prefixes strip and
/// compressed bodies decode on the decoded bytes. A frame
/// combining unsync with encryption or reserved bits is
/// still step-over-able this way: the unsync layer is
/// decoded, the other bits stay set, and the plain-body
/// walks skip the body instead of the whole tag truncating
/// at that frame.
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
            let (format, plain) = id3_normalize_frame_body(4, format & !0x02, &body);
            id3_push_frame(&mut out, 4, id, tag[at + 8], format, &plain);
            at = i;
        } else {
            let Some(body) = tag.get(at + 10..at + 10 + size) else {
                break;
            };
            let (format, body) = id3_normalize_frame_body(4, format, body);
            id3_push_frame(&mut out, 4, id, tag[at + 8], format, &body);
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
/// whose body layout is unchanged are carried over; the
/// rest (CRM encrypted meta with no equivalent, LNK whose
/// linked-frame identifier changes width, nonstandard TCP,
/// unknown frames) are stepped over by size, never
/// guessed. PIC becomes APIC (3-char format named as a
/// mime type; linked "-->" and unknown formats are
/// dropped). v2.2 text encodings are only 0 (Latin-1) and
/// 1 (UTF-16 with BOM); a text-bearing frame claiming
/// another is dropped rather than reinterpreted. URL and
/// binary frames have no encoding byte, so their first
/// byte is data and is not checked as one.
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
        // (v2.3 equivalent, body starts with a text
        // encoding byte)
        let (mapped, encoding_checked): (&[u8; 4], bool) = match id {
            b"TT1" => (b"TIT1", true),
            b"TT2" => (b"TIT2", true),
            b"TT3" => (b"TIT3", true),
            b"TAL" => (b"TALB", true),
            b"TOT" => (b"TOAL", true),
            b"TP1" => (b"TPE1", true),
            b"TP2" => (b"TPE2", true),
            b"TP3" => (b"TPE3", true),
            b"TP4" => (b"TPE4", true),
            b"TPA" => (b"TPOS", true),
            b"TRK" => (b"TRCK", true),
            b"TYE" => (b"TYER", true),
            b"TDA" => (b"TDAT", true),
            b"TIM" => (b"TIME", true),
            b"TRD" => (b"TRDA", true),
            b"TOR" => (b"TORY", true),
            b"TCO" => (b"TCON", true),
            b"TCM" => (b"TCOM", true),
            b"TBP" => (b"TBPM", true),
            b"TCR" => (b"TCOP", true),
            b"TDY" => (b"TDLY", true),
            b"TEN" => (b"TENC", true),
            b"TFT" => (b"TFLT", true),
            b"TKE" => (b"TKEY", true),
            b"TLA" => (b"TLAN", true),
            b"TLE" => (b"TLEN", true),
            b"TMT" => (b"TMED", true),
            b"TOA" => (b"TOPE", true),
            b"TOF" => (b"TOFN", true),
            b"TOL" => (b"TOLY", true),
            b"TPB" => (b"TPUB", true),
            b"TRC" => (b"TSRC", true),
            b"TSI" => (b"TSIZ", true),
            b"TSS" => (b"TSSE", true),
            b"TXT" => (b"TEXT", true),
            b"TXX" => (b"TXXX", true),
            b"WXX" => (b"WXXX", true),
            b"COM" => (b"COMM", true),
            b"IPL" => (b"IPLS", true),
            b"GEO" => (b"GEOB", true),
            b"ULT" => (b"USLT", true),
            b"SLT" => (b"SYLT", true),
            b"WAF" => (b"WOAF", false),
            b"WAR" => (b"WOAR", false),
            b"WAS" => (b"WOAS", false),
            b"WCM" => (b"WCOM", false),
            b"WCP" => (b"WCOP", false),
            b"WPB" => (b"WPUB", false),
            b"UFI" => (b"UFID", false),
            b"MCI" => (b"MCDI", false),
            b"CNT" => (b"PCNT", false),
            b"POP" => (b"POPM", false),
            b"BUF" => (b"RBUF", false),
            b"ETC" => (b"ETCO", false),
            b"MLL" => (b"MLLT", false),
            b"STC" => (b"SYTC", false),
            b"RVA" => (b"RVAD", false),
            b"EQU" => (b"EQUA", false),
            b"REV" => (b"RVRB", false),
            b"CRA" => (b"AENC", false),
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
        if body.is_empty() || (encoding_checked && body[0] > 1) {
            continue;
        }
        id3_push_frame(&mut out, 3, mapped, 0, 0, body);
    }
    out
}

/// ID3v2 tag frame area in plain layout, or `None` when
/// the tag layout cannot be read exactly: unknown majors
/// have no defined layout, reserved header flags are
/// undefined, v2.2 whole-tag compression was never
/// defined and is not decoded on a guessed layout,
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

/// Whether the render crate can decode this cover format
/// today. AVIF/HEIC/HEIF/JPEG XL/TIFF covers are accepted
/// with bounded dimensions, but no decoder exists for
/// them yet, so they must never shadow decodable art
/// (the UI would show its generated tile instead of real
/// art); alone, each is still the cover, for when
/// decoding lands.
pub(crate) fn cover_decodable(mime: &str) -> bool {
    matches!(
        mime,
        "image/jpeg" | "image/png" | "image/gif" | "image/bmp" | "image/webp"
    )
}

/// Fold one picture candidate into the running fallback,
/// returning it immediately when it wins outright. Front
/// cover (picture type 3) wins over other pictures, with
/// one exception: a not-yet-decodable format (see
/// [`cover_decodable`]) never shadows a decodable one.
fn cover_candidate(
    fallback: &mut Option<CoverArt>,
    pic_type: u32,
    art: CoverArt,
) -> Option<CoverArt> {
    if pic_type == 3 && cover_decodable(&art.mime) {
        return Some(art);
    }
    match fallback {
        None => *fallback = Some(art),
        Some(prev) if !cover_decodable(&prev.mime) && cover_decodable(&art.mime) => {
            *fallback = Some(art);
        }
        Some(_) => {}
    }
    None
}

/// Extract embedded cover art from a file head: ID3v2 APIC,
/// FLAC PICTURE metadata block, Ogg METADATA_BLOCK_PICTURE,
/// or MP4/M4A `covr`.
/// Front cover (picture type 3) wins over other pictures
/// (see [`cover_candidate`] for the undecodable-format
/// exception).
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
                            if let Some(winner) =
                                cover_candidate(&mut fallback, pic_type as u32, art)
                            {
                                return Some(winner);
                            }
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
                    if let Some(winner) = cover_candidate(&mut fallback, pic_type, art) {
                        return Some(winner);
                    }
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
            // Last: decodable formats win over the
            // not-yet-decodable ones (see cover_candidate).
            ("avif", "image/avif"),
            ("heic", "image/heic"),
            ("heif", "image/heif"),
            ("jxl", "image/jxl"),
            ("tif", "image/tiff"),
            ("tiff", "image/tiff"),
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
    fn frame_encoded(id: &[u8; 4], format: u8, decoded: &[u8], encoded: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        out.extend_from_slice(&syncsafe(decoded.len()));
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
    fn apic_mime(mime: &[u8], pic_type: u8, image: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(mime);
        body.push(0);
        body.push(pic_type);
        body.extend_from_slice(b"cover\0");
        body.extend_from_slice(image);
        body
    }
    fn apic(image: &[u8]) -> Vec<u8> {
        apic_mime(b"image/jpeg", 3, image)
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
    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    /// A real zlib stream (RFC 1950) around the tree's own
    /// pure-Rust DEFLATE encoder.
    fn zlib(plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x9C];
        out.extend_from_slice(&crabby_core::archive::deflate(plain));
        out.extend_from_slice(&adler32(plain).to_be_bytes());
        out
    }
    fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }
    fn ispe(w: u32, h: u32) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0]; // version/flags
        payload.extend_from_slice(&w.to_be_bytes());
        payload.extend_from_slice(&h.to_be_bytes());
        bx(b"ispe", &payload)
    }
    fn avif(major: &[u8; 4], compat: &[&[u8; 4]], ipco_children: &[u8]) -> Vec<u8> {
        let mut ftyp = major.to_vec();
        ftyp.extend_from_slice(&0u32.to_be_bytes());
        for brand in compat {
            ftyp.extend_from_slice(*brand);
        }
        let mut out = bx(b"ftyp", &ftyp);
        let iprp = bx(b"iprp", &bx(b"ipco", ipco_children));
        let mut meta_payload = vec![0, 0, 0, 0]; // full-box header
        meta_payload.extend_from_slice(&iprp);
        out.extend_from_slice(&bx(b"meta", &meta_payload));
        out.extend_from_slice(&bx(b"mdat", b"av1-data"));
        out
    }

    #[test]
    fn proof223b_id3_grouping_dli_combined() {
        let image = jpeg(8, 8);
        // v2.4 grouping + data-length indicator together:
        // additional fields in flag order (group byte, then
        // the syncsafe DLI stating the plain body length).
        let plain = b"\x03187000";
        let mut body = vec![7u8];
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TLEN", 0x41, &body));
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        let plain = b"\x03Grouped DLI Title";
        let mut body = vec![7u8];
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TIT2", 0x41, &body));
        assert_eq!(title_of(&head), "Grouped DLI Title");
        let plain = apic(&image);
        let mut body = vec![7u8];
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(&plain);
        let head = tag(4, 0, &frame(4, b"APIC", 0x41, &body));
        assert_eq!(
            extract_cover_art(&head).expect("grouped DLI APIC").bytes,
            image
        );
        // Grouping + DLI + frame unsynchronisation: the
        // unsync layer decodes first, then both prefixes.
        let plain = b"\x00A\xff\xe0B";
        let mut decoded = vec![7u8];
        decoded.extend_from_slice(&syncsafe(plain.len()));
        decoded.extend_from_slice(plain);
        let head = tag(
            4,
            0,
            &frame_encoded(b"TIT2", 0x43, &decoded, &unsync_encode(&decoded)),
        );
        assert_eq!(title_of(&head), "A\u{ff}\u{e0}B");
        // A DLI that also counts the group byte, a
        // non-syncsafe DLI, and truncated prefixes do not
        // validate: skipped, never guessed, later frames win.
        let plain = b"\x03187000";
        for bad in [
            {
                let mut b = vec![7u8];
                b.extend_from_slice(&syncsafe(plain.len() + 1));
                b.extend_from_slice(plain);
                b
            },
            {
                let mut b = vec![7u8, 0, 0, 0, 0x87];
                b.extend_from_slice(plain);
                b
            },
            vec![7u8],
            vec![7u8, 0, 0],
        ] {
            let mut body = frame(4, b"TIT2", 0x41, &bad);
            body.extend_from_slice(&frame(4, b"TLEN", 0, plain));
            let head = tag(4, 0, &body);
            assert_eq!(title_of(&head), "Filename Title", "{bad:?}");
            assert_eq!(id3_tlen_duration(&head), Some(187.0), "{bad:?}");
        }
        // Encryption combined with grouping/DLI: the body is
        // not plain however well-formed the prefixes look.
        let plain = b"\x03Forged";
        let mut body = vec![7u8, 1]; // group, encryption method
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TIT2", 0x45, &body));
        assert_eq!(title_of(&head), "Filename Title");
        let mut body = vec![1u8]; // encryption method
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(plain);
        let head = tag(4, 0, &frame(4, b"TIT2", 0x05, &body));
        assert_eq!(title_of(&head), "Filename Title");
    }

    #[test]
    fn proof223b_id3_compressed_frames_decoded() {
        let image = jpeg(8, 8);
        // v2.3 compression: 4-byte decompressed size, then a
        // zlib stream of the plain body.
        let plain = b"\x03Compressed Title";
        let mut body = (plain.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&zlib(plain));
        let head = tag(3, 0, &frame(3, b"TIT2", 0x80, &body));
        assert_eq!(title_of(&head), "Compressed Title");
        let plain = apic(&image);
        let mut body = (plain.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&zlib(&plain));
        let head = tag(3, 0, &frame(3, b"APIC", 0x80, &body));
        assert_eq!(
            extract_cover_art(&head).expect("compressed APIC").bytes,
            image
        );
        // v2.3 compression + grouping: size, then group byte
        // (flag order), then the stream. The reversed prefix
        // order is not the layout and must not decode.
        let plain = b"\x03187000";
        let mut body = (plain.len() as u32).to_be_bytes().to_vec();
        body.push(7);
        body.extend_from_slice(&zlib(plain));
        let head = tag(3, 0, &frame(3, b"TLEN", 0xA0, &body));
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        let mut body = vec![7u8];
        body.extend_from_slice(&(plain.len() as u32).to_be_bytes());
        body.extend_from_slice(&zlib(plain));
        let head = tag(3, 0, &frame(3, b"TLEN", 0xA0, &body));
        assert_eq!(id3_tlen_duration(&head), None);
        // v2.4 compression requires the DLI (syncsafe
        // decompressed length); grouping precedes it.
        let plain = b"\x03187000";
        let mut body = syncsafe(plain.len()).to_vec();
        body.extend_from_slice(&zlib(plain));
        let head = tag(4, 0, &frame(4, b"TLEN", 0x09, &body));
        assert_eq!(id3_tlen_duration(&head), Some(187.0));
        let plain = b"\x03Grouped Compressed";
        let mut body = vec![7u8];
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(&zlib(plain));
        let head = tag(4, 0, &frame(4, b"TIT2", 0x49, &body));
        assert_eq!(title_of(&head), "Grouped Compressed");
        // Compression without a DLI in v2.4 has no stated
        // length to validate against: refused, not guessed.
        let head = tag(4, 0, &frame(4, b"TIT2", 0x08, &zlib(plain)));
        assert_eq!(title_of(&head), "Filename Title");
        // v2.4 compression + DLI + frame unsynchronisation.
        // The compressed bytes must actually carry an escape
        // (a no-escape unsync claim stays refused, proof222b
        // pin), so pad the description until the zlib stream
        // contains an FF sync pattern.
        let mut plain = apic(&image);
        let mut decoded = Vec::new();
        for seed in 0..512u32 {
            let mut body = vec![0u8];
            body.extend_from_slice(b"image/jpeg\0");
            body.push(3);
            // Deterministic pseudo-random description (no
            // NUL, so the terminator stays unambiguous).
            let mut state = seed.wrapping_mul(2654435761).wrapping_add(1);
            for _ in 0..64 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                body.push((state >> 24) as u8 | 1);
            }
            body.push(0);
            body.extend_from_slice(&image);
            plain = body;
            decoded = syncsafe(plain.len()).to_vec();
            decoded.extend_from_slice(&zlib(&plain));
            if unsync_encode(&decoded).len() > decoded.len() {
                break;
            }
        }
        assert!(
            unsync_encode(&decoded).len() > decoded.len(),
            "escape fixture"
        );
        let head = tag(
            4,
            0,
            &frame_encoded(b"APIC", 0x0B, &decoded, &unsync_encode(&decoded)),
        );
        assert_eq!(
            extract_cover_art(&head)
                .expect("unsync compressed APIC")
                .bytes,
            image
        );
        // v2.3 whole-tag unsynchronisation over a compressed
        // frame (the APIC after it evidences the escapes).
        let plain = b"\x00A\xff\xe0B";
        let mut body = (plain.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&zlib(plain));
        let mut frames = frame(3, b"TIT2", 0x80, &body);
        frames.extend_from_slice(&frame(3, b"APIC", 0, &apic(&image)));
        let head = tag(3, 0x80, &unsync_encode(&frames));
        assert_eq!(title_of(&head), "A\u{ff}\u{e0}B");
        assert_eq!(extract_cover_art(&head).expect("APIC").bytes, image);
        // Encrypted + compressed is never decoded, however
        // valid the zlib stream inside claims to be; a later
        // plain frame still wins.
        let plain = b"\x03Forged";
        let mut body = (plain.len() as u32).to_be_bytes().to_vec();
        body.push(1); // encryption method
        body.extend_from_slice(&zlib(plain));
        let mut frames = frame(3, b"TIT2", 0xC0, &body);
        frames.extend_from_slice(&frame(3, b"TIT2", 0, b"\x03Real Title"));
        assert_eq!(title_of(&tag(3, 0, &frames)), "Real Title");
        let mut body = vec![7u8, 1]; // group, encryption method
        body.extend_from_slice(&syncsafe(plain.len()));
        body.extend_from_slice(&zlib(plain));
        let head = tag(4, 0, &frame(4, b"TIT2", 0x4D, &body));
        assert_eq!(title_of(&head), "Filename Title");
    }

    #[test]
    fn proof223b_id3_compressed_hostile_refused() {
        // Every malformed/hostile compressed shape is
        // skipped without leaking a title and without
        // poisoning the plain frame after it.
        let plain = b"\x03Forged";
        let good = zlib(plain);
        let mut cases: Vec<Vec<u8>> = Vec::new();
        let mut with_stated = |stated: u32, stream: &[u8]| {
            let mut body = stated.to_be_bytes().to_vec();
            body.extend_from_slice(stream);
            cases.push(body);
        };
        with_stated(plain.len() as u32 + 1, &good); // stated too long
        with_stated(plain.len() as u32 - 1, &good); // stated too short
        with_stated(100_000_000, &good); // decompression-bomb claim
        with_stated(4, &good); // stream expands past the stated cap
        let mut bad_adler = good.clone();
        *bad_adler.last_mut().unwrap() ^= 0xFF;
        with_stated(plain.len() as u32, &bad_adler);
        let mut bad_check = good.clone();
        bad_check[1] = 0x9D; // zlib header check bits fail
        with_stated(plain.len() as u32, &bad_check);
        let mut fdict = vec![0x78, 0x20]; // preset dictionary claimed
        fdict.extend_from_slice(&[0, 0, 0, 1]); // dictionary id
        fdict.extend_from_slice(&good[2..]);
        with_stated(plain.len() as u32, &fdict);
        let mut big_window = vec![0x88, 0x1C]; // CINFO past the zlib maximum
        big_window.extend_from_slice(&good[2..]);
        with_stated(plain.len() as u32, &big_window);
        let mut trailing = good.clone();
        trailing.push(0x42); // garbage after the Adler-32
        with_stated(plain.len() as u32, &trailing);
        with_stated(plain.len() as u32, &good[..good.len() - 3]); // truncated
        with_stated(plain.len() as u32, &good[2..]); // raw DEFLATE, no zlib wrapper
        with_stated(plain.len() as u32, b"not a zlib stream at all");
        for body in &cases {
            let mut frames = frame(3, b"TIT2", 0x80, body);
            frames.extend_from_slice(&frame(3, b"TIT2", 0, b"\x03Real Title"));
            assert_eq!(title_of(&tag(3, 0, &frames)), "Real Title", "{body:?}");
        }
        // v2.4: a non-syncsafe DLI on a compressed frame.
        let mut body = vec![0, 0, 0, 0x87];
        body.extend_from_slice(&good);
        let mut frames = frame(4, b"TIT2", 0x09, &body);
        frames.extend_from_slice(&frame(4, b"TIT2", 0, b"\x03Real Title"));
        assert_eq!(title_of(&tag(4, 0, &frames)), "Real Title");
    }

    #[test]
    fn proof223b_id3v22_unmapped_frames_translated() {
        let frames_of = |head: &[u8]| -> Vec<([u8; 4], Vec<u8>)> {
            let (version, tag) = id3_tag_frames(head).expect("tag frames");
            assert_eq!(version, 3);
            let mut out = Vec::new();
            let mut at = 0usize;
            while at + 10 <= tag.len() {
                let id: [u8; 4] = tag[at..at + 4].try_into().unwrap();
                if id[0] == 0 {
                    break;
                }
                let size = id3_frame_size(3, &tag[at + 4..at + 8]).unwrap();
                out.push((id, tag[at + 10..at + 10 + size].to_vec()));
                at += 10 + size;
            }
            out
        };
        // Every v2.2 text frame with a defined v2.3
        // equivalent translates, body preserved.
        let text_map: &[(&[u8; 3], &[u8; 4])] = &[
            (b"TT1", b"TIT1"),
            (b"TT3", b"TIT3"),
            (b"TOT", b"TOAL"),
            (b"TP2", b"TPE2"),
            (b"TP3", b"TPE3"),
            (b"TP4", b"TPE4"),
            (b"TPA", b"TPOS"),
            (b"TBP", b"TBPM"),
            (b"TCR", b"TCOP"),
            (b"TDA", b"TDAT"),
            (b"TDY", b"TDLY"),
            (b"TEN", b"TENC"),
            (b"TFT", b"TFLT"),
            (b"TIM", b"TIME"),
            (b"TKE", b"TKEY"),
            (b"TLA", b"TLAN"),
            (b"TMT", b"TMED"),
            (b"TOA", b"TOPE"),
            (b"TOF", b"TOFN"),
            (b"TOL", b"TOLY"),
            (b"TOR", b"TORY"),
            (b"TPB", b"TPUB"),
            (b"TRC", b"TSRC"),
            (b"TRD", b"TRDA"),
            (b"TSI", b"TSIZ"),
            (b"TSS", b"TSSE"),
            (b"TXT", b"TEXT"),
            (b"TXX", b"TXXX"),
        ];
        let mut body = Vec::new();
        for (id22, _) in text_map {
            body.extend_from_slice(&frame22(id22, b"\x00value"));
        }
        let frames = frames_of(&tag(2, 0, &body));
        assert_eq!(frames.len(), text_map.len());
        for ((_, want), (got, got_body)) in text_map.iter().zip(&frames) {
            assert_eq!(&got, want);
            assert_eq!(got_body, b"\x00value");
        }
        // URL frames (no encoding byte, except WXX) and the
        // same-layout non-text frames.
        let other_map: &[(&[u8; 3], &[u8; 4], &[u8])] = &[
            (b"WAF", b"WOAF", b"http://example.invalid/"),
            (b"WAR", b"WOAR", b"http://example.invalid/"),
            (b"WAS", b"WOAS", b"http://example.invalid/"),
            (b"WCM", b"WCOM", b"http://example.invalid/"),
            (b"WCP", b"WCOP", b"http://example.invalid/"),
            (b"WPB", b"WPUB", b"http://example.invalid/"),
            (b"WXX", b"WXXX", b"\x00desc\0http://example.invalid/"),
            (b"COM", b"COMM", b"\x00eng\0a comment"),
            (b"IPL", b"IPLS", b"\x00Producer\0Name"),
            (b"GEO", b"GEOB", b"\x00application/octet-stream\0f\0d\0data"),
            // No encoding byte in these layouts: a first
            // byte past 1 is data, not an encoding claim.
            (b"UFI", b"UFID", b"owner\0\x09\x08id"),
            (b"MCI", b"MCDI", b"\x09\x08toc"),
            (b"CNT", b"PCNT", b"\x09\x08\x07\x06"),
            (b"POP", b"POPM", b"a@b.invalid\0\x80\x09"),
            (b"BUF", b"RBUF", b"\x09\x08\x07\x01"),
            (b"ETC", b"ETCO", b"\x02\x09\x08"),
            (b"MLL", b"MLLT", b"\x09\x08\x07\x06"),
            (b"STC", b"SYTC", b"\x02\x09\x08"),
            (b"RVA", b"RVAD", b"\x03\x10\x09\x08"),
            (b"EQU", b"EQUA", b"\x10\x09\x08"),
            (b"REV", b"RVRB", b"\x09\x08\x07\x06\x05"),
            (b"CRA", b"AENC", b"owner\0\x09\x08"),
        ];
        let mut body = Vec::new();
        for (id22, _, frame_body) in other_map {
            body.extend_from_slice(&frame22(id22, frame_body));
        }
        let frames = frames_of(&tag(2, 0, &body));
        assert_eq!(frames.len(), other_map.len());
        for ((_, want, want_body), (got, got_body)) in other_map.iter().zip(&frames) {
            assert_eq!(&got, want);
            assert_eq!(got_body, want_body);
        }
        // No defined equivalent (CRM encrypted meta, LNK
        // whose linked-frame identifier changes width, the
        // nonstandard TCP) and unknown frames are stepped
        // over, never guessed; later frames survive.
        let mut body = Vec::new();
        for id22 in [b"CRM", b"LNK", b"TCP", b"XYZ"] {
            body.extend_from_slice(&frame22(id22, b"\x00junk"));
        }
        body.extend_from_slice(&frame22(b"TT2", b"\x00Real Title"));
        assert_eq!(title_of(&tag(2, 0, &body)), "Real Title");
        // v2.2 text encodings are only 0/1, in the newly
        // mapped frames too.
        let body = frame22(b"TT1", b"\x03utf8 claim");
        assert!(frames_of(&tag(2, 0, &body)).is_empty());
        let body = frame22(b"COM", b"\x03eng\0comment");
        assert!(frames_of(&tag(2, 0, &body)).is_empty());
        // Whole-tag compression (v2.2 header flag 0x40) was
        // never defined: even a valid zlib payload is
        // refused rather than decoded on a guessed layout.
        let head = tag(2, 0x40, &zlib(&frame22(b"TT2", b"\x00Forged")));
        assert_eq!(title_of(&head), "Filename Title");
    }

    #[test]
    fn proof223b_avif_cover_dimensions() {
        // AVIF cover art: ftyp brand plus meta>iprp>ipco>ispe
        // dimensions under the same caps as every format.
        let small = avif(b"avif", &[b"avif", b"mif1"], &ispe(8, 8));
        let art = cover_from("image/avif", &small).expect("small AVIF");
        assert_eq!(art.mime, "image/avif");
        assert_eq!(art.bytes, small);
        assert!(cover_from("image/avif", &avif(b"avis", &[b"avis"], &ispe(8, 8))).is_some());
        // A HEIF image brand carrying avif as a compatible
        // brand is an AVIF; a video brand is not, whatever
        // its compatible list claims.
        assert!(cover_from(
            "image/avif",
            &avif(b"mif1", &[b"mif1", b"avif"], &ispe(8, 8))
        )
        .is_some());
        assert!(cover_from(
            "image/avif",
            &avif(b"isom", &[b"isom", b"avif"], &ispe(8, 8))
        )
        .is_none());
        // Dimension bombs and zero geometry are refused.
        for (w, h) in [
            (100_000, 100_000),
            (8193, 8),
            (8, 8193),
            (8000, 8000),
            (0, 8),
            (8, 0),
        ] {
            let bomb = avif(b"avif", &[b"avif"], &ispe(w, h));
            assert!(cover_from("image/avif", &bomb).is_none(), "{w}x{h}");
        }
        // No ispe on the meta>iprp>ipco path: unparseable
        // dimensions are refused, and a planted small ispe
        // in a free box neither counts nor hides the real
        // (huge) one.
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], b"")).is_none());
        let mut planted = bx(b"ftyp", b"avif\0\0\0\0avif");
        planted.extend_from_slice(&bx(b"free", &ispe(8, 8)));
        assert!(cover_from("image/avif", &planted).is_none());
        let mut planted = bx(b"ftyp", b"avif\0\0\0\0avif");
        planted.extend_from_slice(&bx(b"free", &ispe(8, 8)));
        let iprp = bx(b"iprp", &bx(b"ipco", &ispe(100_000, 100_000)));
        let mut meta_payload = vec![0, 0, 0, 0];
        meta_payload.extend_from_slice(&iprp);
        planted.extend_from_slice(&bx(b"meta", &meta_payload));
        assert!(cover_from("image/avif", &planted).is_none());
        // Multiple ispe properties (thumbnail + main): the
        // largest geometry is what the cap must bound.
        let mut children = ispe(8, 8);
        children.extend_from_slice(&ispe(100_000, 100_000));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_none());
        let mut children = ispe(8, 8);
        children.extend_from_slice(&ispe(16, 16));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_some());
        // Malformed ispe: too short to hold both dimensions,
        // nonzero version, truncated by its parent.
        let mut short = vec![0, 0, 0, 0];
        short.extend_from_slice(&8u32.to_be_bytes());
        assert!(cover_from(
            "image/avif",
            &avif(b"avif", &[b"avif"], &bx(b"ispe", &short))
        )
        .is_none());
        let mut versioned = vec![1, 0, 0, 0];
        versioned.extend_from_slice(&8u32.to_be_bytes());
        versioned.extend_from_slice(&8u32.to_be_bytes());
        assert!(cover_from(
            "image/avif",
            &avif(b"avif", &[b"avif"], &bx(b"ispe", &versioned))
        )
        .is_none());
        let mut truncated = ispe(8, 8);
        truncated.truncate(14);
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &truncated)).is_none());
        // A meta box without its full-box header shifts the
        // children: not the layout, refused.
        let mut no_full = bx(b"ftyp", b"avif\0\0\0\0avif");
        no_full.extend_from_slice(&bx(b"meta", &bx(b"iprp", &bx(b"ipco", &ispe(8, 8)))));
        assert!(cover_from("image/avif", &no_full).is_none());
        // Largesize (64-bit) meta box is a defined layout.
        let iprp = bx(b"iprp", &bx(b"ipco", &ispe(8, 8)));
        let mut meta_payload = vec![0, 0, 0, 0];
        meta_payload.extend_from_slice(&iprp);
        let mut large = bx(b"ftyp", b"avif\0\0\0\0avif");
        large.extend_from_slice(&1u32.to_be_bytes());
        large.extend_from_slice(b"meta");
        large.extend_from_slice(&((meta_payload.len() + 16) as u64).to_be_bytes());
        large.extend_from_slice(&meta_payload);
        assert!(cover_from("image/avif", &large).is_some());
        // ftyp that is not the first box, or whose size does
        // not hold whole brands, is not an AVIF claim.
        let mut late = bx(b"free", b"junk");
        late.extend_from_slice(&small);
        assert!(cover_from("image/avif", &late).is_none());
        let mut odd_brands = bx(b"ftyp", b"avif\0\0\0\0avi");
        let iprp = bx(b"iprp", &bx(b"ipco", &ispe(8, 8)));
        let mut meta_payload = vec![0, 0, 0, 0];
        meta_payload.extend_from_slice(&iprp);
        odd_brands.extend_from_slice(&bx(b"meta", &meta_payload));
        assert!(cover_from("image/avif", &odd_brands).is_none());
        // Through APIC: AVIF alone is the cover; a decodable
        // JPEG is preferred over AVIF (the render crate has
        // no AV1 decoder yet), whichever order they appear.
        let head = tag(
            3,
            0,
            &frame(3, b"APIC", 0, &apic_mime(b"image/avif", 3, &small)),
        );
        assert_eq!(
            extract_cover_art(&head).expect("AVIF APIC").mime,
            "image/avif"
        );
        let image = jpeg(8, 8);
        let mut body = frame(3, b"APIC", 0, &apic_mime(b"image/avif", 3, &small));
        body.extend_from_slice(&frame(3, b"APIC", 0, &apic_mime(b"image/jpeg", 0, &image)));
        assert_eq!(
            extract_cover_art(&tag(3, 0, &body))
                .expect("JPEG preferred")
                .bytes,
            image
        );
        let mut body = frame(3, b"APIC", 0, &apic_mime(b"image/jpeg", 0, &image));
        body.extend_from_slice(&frame(3, b"APIC", 0, &apic_mime(b"image/avif", 3, &small)));
        assert_eq!(
            extract_cover_art(&tag(3, 0, &body))
                .expect("JPEG kept")
                .bytes,
            image
        );
    }
    // ---- proof223c seeded helpers ----
    fn tiff(le: bool, pages: &[Vec<(u16, u16, u32, u32)>]) -> Vec<u8> {
        // Classic TIFF: header, then IFDs laid out back to
        // back, chained in order. Entry = (tag, type, count,
        // value); SHORT values are stored left-justified in
        // the 4-byte value field, as the format requires.
        let u16b = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let u32b = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut out = Vec::new();
        out.extend_from_slice(if le { b"II" } else { b"MM" });
        out.extend_from_slice(&u16b(42));
        out.extend_from_slice(&u32b(8));
        let mut offset = 8usize;
        for (i, page) in pages.iter().enumerate() {
            let ifd_len = 2 + page.len() * 12 + 4;
            out.extend_from_slice(&u16b(page.len() as u16));
            for &(tag, ty, count, value) in page {
                out.extend_from_slice(&u16b(tag));
                out.extend_from_slice(&u16b(ty));
                out.extend_from_slice(&u32b(count));
                let field = if ty == 3 && !le { value << 16 } else { value };
                out.extend_from_slice(&u32b(field));
            }
            let next = if i + 1 < pages.len() {
                (offset + ifd_len) as u32
            } else {
                0
            };
            out.extend_from_slice(&u32b(next));
            offset += ifd_len;
        }
        out
    }
    fn jxl_bits(fields: &[(u32, u32)]) -> Vec<u8> {
        // LSB-first bit packing, as the JXL codestream uses.
        let mut out = vec![0xFF, 0x0A];
        let (mut acc, mut nbits) = (0u64, 0u32);
        for &(value, bits) in fields {
            acc |= (value as u64) << nbits;
            nbits += bits;
            while nbits >= 8 {
                out.push(acc as u8);
                acc >>= 8;
                nbits -= 8;
            }
        }
        if nbits > 0 {
            out.push(acc as u8);
        }
        out
    }
    fn jxl_small(height_div8_minus1: u32, ratio: u32) -> Vec<u8> {
        jxl_bits(&[(1, 1), (height_div8_minus1, 5), (ratio, 3)])
    }
    fn jxl_explicit(height: u32, width: u32) -> Vec<u8> {
        let sel = |v: u32| {
            if v - 1 < 512 {
                (0, 9)
            } else if v - 1 < 8192 {
                (1, 13)
            } else if v - 1 < 262144 {
                (2, 18)
            } else {
                (3, 30)
            }
        };
        let (hs, hb) = sel(height);
        let (ws, wb) = sel(width);
        jxl_bits(&[
            (0, 1),
            (hs, 2),
            (height - 1, hb),
            (0, 3),
            (ws, 2),
            (width - 1, wb),
        ])
    }

    #[test]
    fn proof223c_heic_heif_cover_dimensions() {
        // HEIC brands, and a generic HEIF brand carrying a
        // HEIC compatible brand, are image/heic; a bare
        // generic HEIF brand is image/heif. Dimensions come
        // from the same meta>iprp>ipco>ispe path as AVIF.
        for (major, compat) in [
            (b"heic" as &[u8; 4], &[b"heic" as &[u8; 4], b"mif1"][..]),
            (b"heix", &[b"heix", b"mif1"][..]),
            (b"heim", &[b"heim"][..]),
            (b"mif1", &[b"mif1", b"heic"][..]),
        ] {
            let art = cover_from("image/heic", &avif(major, compat, &ispe(64, 48)))
                .unwrap_or_else(|| panic!("{major:?} HEIC refused"));
            assert_eq!(art.mime, "image/heic", "{major:?}");
        }
        for major in [b"mif1" as &[u8; 4], b"mif2", b"msf1"] {
            let art = cover_from("image/heif", &avif(major, &[major], &ispe(64, 48)))
                .unwrap_or_else(|| panic!("{major:?} HEIF refused"));
            assert_eq!(art.mime, "image/heif", "{major:?}");
        }
        // The major brand decides: a HEIC claiming AVIF
        // compatibility is still HEIC, and the sniffed type
        // wins over a lying claimed mime.
        let heic = avif(b"heic", &[b"heic", b"avif"], &ispe(8, 8));
        assert_eq!(
            cover_from("image/jpeg", &heic).expect("HEIC").mime,
            "image/heic"
        );
        // Dimension bombs and a missing/planted ispe fail
        // closed, exactly as for AVIF.
        assert!(cover_from("image/heic", &avif(b"heic", &[b"heic"], &ispe(8193, 8))).is_none());
        assert!(cover_from("image/heic", &avif(b"heic", &[b"heic"], &ispe(6000, 6000))).is_none());
        assert!(cover_from("image/heic", &avif(b"heic", &[b"heic"], b"")).is_none());
        let mut planted = bx(b"ftyp", b"heic\0\0\0\0heic");
        planted.extend_from_slice(&bx(b"free", &ispe(8, 8)));
        assert!(cover_from("image/heic", &planted).is_none());
        // A video brand claiming HEIC compatibility is not
        // a HEIC image.
        assert!(cover_from(
            "image/heic",
            &avif(b"isom", &[b"isom", b"heic"], &ispe(8, 8))
        )
        .is_none());
    }

    #[test]
    fn proof223c_jxl_cover_dimensions() {
        // Bare codestream, small size header: height
        // (7+1)*8 = 64, ratio 4 (3:2) -> width 96.
        let small = jxl_small(7, 4);
        let art = cover_from("image/jxl", &small).expect("small JXL");
        assert_eq!(art.mime, "image/jxl");
        // Ratio width rounds up: 64 * 12/10 = 76.8 -> 77,
        // still inside the caps; a ratio that pushes the
        // width past the dimension cap is refused.
        assert!(cover_from("image/jxl", &jxl_small(7, 2)).is_some());
        // Explicit dimensions, both selector widths.
        assert!(cover_from("image/jxl", &jxl_explicit(1000, 500)).is_some());
        assert!(cover_from("image/jxl", &jxl_explicit(8192, 4096)).is_some());
        // Dimension bombs: explicit, and via ratio on a
        // tall explicit height (ratio 7 = 2:1).
        assert!(cover_from("image/jxl", &jxl_explicit(100000, 100000)).is_none());
        assert!(cover_from("image/jxl", &jxl_explicit(8193, 8)).is_none());
        assert!(cover_from("image/jxl", &jxl_explicit(6000, 6000)).is_none());
        let tall = jxl_bits(&[(0, 1), (1, 2), (4999, 13), (7, 3)]);
        assert!(cover_from("image/jxl", &tall).is_none(), "5000x10000");
        // Container form: signature box, then jxlc carrying
        // the codestream; an ftyp box may intervene.
        let sig = bx(b"JXL ", &[0x0D, 0x0A, 0x87, 0x0A]);
        let mut container = sig.clone();
        container.extend_from_slice(&bx(b"jxlc", &small));
        assert_eq!(
            cover_from("image/jxl", &container)
                .expect("JXL container")
                .mime,
            "image/jxl"
        );
        let mut container = sig.clone();
        container.extend_from_slice(&bx(b"ftyp", b"jxl \0\0\0\0jxl "));
        container.extend_from_slice(&bx(b"jxlc", &small));
        assert!(cover_from("image/jxl", &container).is_some());
        // Partial codestream boxes: only index 0 carries
        // the size header.
        let mut jxlp = 0u32.to_be_bytes().to_vec();
        jxlp.extend_from_slice(&small);
        let mut container = sig.clone();
        container.extend_from_slice(&bx(b"jxlp", &jxlp));
        assert!(cover_from("image/jxl", &container).is_some());
        let mut jxlp = 1u32.to_be_bytes().to_vec();
        jxlp.extend_from_slice(&small);
        let mut container = sig;
        container.extend_from_slice(&bx(b"jxlp", &jxlp));
        assert!(cover_from("image/jxl", &container).is_none());
    }

    #[test]
    fn proof223c_tiff_cover_dimensions() {
        // Classic TIFF, both byte orders, LONG and SHORT
        // dimension tags.
        let le = tiff(true, &[vec![(256, 4, 1, 640), (257, 4, 1, 480)]]);
        let art = cover_from("image/tiff", &le).expect("LE TIFF");
        assert_eq!(art.mime, "image/tiff");
        let be = tiff(false, &[vec![(256, 3, 1, 640), (257, 3, 1, 480)]]);
        assert!(cover_from("image/tiff", &be).is_some(), "BE SHORT TIFF");
        let le_short = tiff(true, &[vec![(256, 3, 1, 32), (257, 3, 1, 32)]]);
        assert!(cover_from("image/tiff", &le_short).is_some());
        // Multi-page: thumbnail IFD first, main IFD second;
        // every page is bounded, the largest is the cover.
        let multi = tiff(
            true,
            &[
                vec![(254, 4, 1, 1), (256, 4, 1, 160), (257, 4, 1, 120)],
                vec![(256, 4, 1, 800), (257, 4, 1, 600)],
            ],
        );
        assert!(cover_from("image/tiff", &multi).is_some());
        // A bomb on any page refuses the whole cover.
        let bomb_page = tiff(
            true,
            &[
                vec![(256, 4, 1, 160), (257, 4, 1, 120)],
                vec![(256, 4, 1, 100000), (257, 4, 1, 100000)],
            ],
        );
        assert!(cover_from("image/tiff", &bomb_page).is_none());
        assert!(cover_from(
            "image/tiff",
            &tiff(true, &[vec![(256, 4, 1, 8193), (257, 4, 1, 8)]])
        )
        .is_none());
        assert!(cover_from(
            "image/tiff",
            &tiff(true, &[vec![(256, 4, 1, 0), (257, 4, 1, 8)]])
        )
        .is_none());
        // BigTIFF (magic 43, 8-byte offsets, LONG8 tags).
        let mut big = Vec::new();
        big.extend_from_slice(b"II");
        big.extend_from_slice(&43u16.to_le_bytes());
        big.extend_from_slice(&8u16.to_le_bytes()); // offset size
        big.extend_from_slice(&0u16.to_le_bytes()); // reserved
        big.extend_from_slice(&16u64.to_le_bytes()); // IFD0 at 16
        big.extend_from_slice(&2u64.to_le_bytes()); // entry count
        for (tag, value) in [(256u16, 320u64), (257, 240)] {
            big.extend_from_slice(&tag.to_le_bytes());
            big.extend_from_slice(&16u16.to_le_bytes()); // LONG8
            big.extend_from_slice(&1u64.to_le_bytes());
            big.extend_from_slice(&value.to_le_bytes());
        }
        big.extend_from_slice(&0u64.to_le_bytes()); // no next IFD
        assert_eq!(
            cover_from("image/tiff", &big).expect("BigTIFF").mime,
            "image/tiff"
        );
    }

    #[test]
    fn proof223c_ispe_skinny_and_zero_not_hidden() {
        // The largest-area ispe must not hide a skinny
        // over-cap ispe (8193x1 has less area than 100x100
        // but breaks the dimension cap) or a zero-dimension
        // ispe: every ispe is bounded, not just the largest.
        let mut children = ispe(100, 100);
        children.extend_from_slice(&ispe(8193, 1));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_none());
        let mut children = ispe(8193, 1);
        children.extend_from_slice(&ispe(100, 100));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_none());
        let mut children = ispe(8, 8);
        children.extend_from_slice(&ispe(0, 8));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_none());
        // Same for HEIC, and a valid thumbnail+main pair
        // still passes.
        let mut children = ispe(100, 100);
        children.extend_from_slice(&ispe(1, 8193));
        assert!(cover_from("image/heic", &avif(b"heic", &[b"heic"], &children)).is_none());
        let mut children = ispe(160, 120);
        children.extend_from_slice(&ispe(800, 600));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &children)).is_some());
    }

    #[test]
    fn proof223c_cover_hostile_formats_refused() {
        // Honest pins: hostile/truncated variants of the new
        // formats (and their neighbours) stay refused.
        // TIFF: IFD cycle, duplicate conflicting width,
        // count != 1, float-typed width, missing height,
        // out-of-bounds / odd IFD offset, truncated table.
        let mut cycle = tiff(true, &[vec![(256, 4, 1, 8), (257, 4, 1, 8)]]);
        let n = cycle.len();
        cycle[n - 4..].copy_from_slice(&8u32.to_le_bytes());
        assert!(cover_from("image/tiff", &cycle).is_none(), "IFD cycle");
        assert!(
            cover_from(
                "image/tiff",
                &tiff(
                    true,
                    &[vec![(256, 4, 1, 8), (256, 4, 1, 99999), (257, 4, 1, 8)]]
                )
            )
            .is_none(),
            "duplicate width"
        );
        assert!(
            cover_from(
                "image/tiff",
                &tiff(true, &[vec![(256, 4, 2, 8), (257, 4, 1, 8)]])
            )
            .is_none(),
            "width count 2"
        );
        assert!(
            cover_from(
                "image/tiff",
                &tiff(true, &[vec![(256, 11, 1, 8), (257, 4, 1, 8)]])
            )
            .is_none(),
            "float width"
        );
        assert!(cover_from("image/tiff", &tiff(true, &[vec![(256, 4, 1, 8)]])).is_none());
        let mut oob = tiff(true, &[vec![(256, 4, 1, 8), (257, 4, 1, 8)]]);
        oob[4..8].copy_from_slice(&99999u32.to_le_bytes());
        assert!(cover_from("image/tiff", &oob).is_none(), "IFD OOB");
        let mut odd = tiff(true, &[vec![(256, 4, 1, 8), (257, 4, 1, 8)]]);
        odd[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert!(cover_from("image/tiff", &odd).is_none(), "odd IFD offset");
        let full = tiff(true, &[vec![(256, 4, 1, 8), (257, 4, 1, 8)]]);
        for cut in 0..full.len() {
            assert!(
                cover_from("image/tiff", &full[..cut]).is_none(),
                "TIFF truncated at {cut}"
            );
        }
        // BigTIFF with a non-8 offset size is not BigTIFF.
        let mut bad_big = b"II".to_vec();
        bad_big.extend_from_slice(&43u16.to_le_bytes());
        bad_big.extend_from_slice(&4u16.to_le_bytes());
        bad_big.extend_from_slice(&0u16.to_le_bytes());
        bad_big.extend_from_slice(&16u64.to_le_bytes());
        assert!(cover_from("image/tiff", &bad_big).is_none());
        // JXL: signature alone, planted codestream in a
        // free box, container without jxlc, wrong signature
        // box payload.
        assert!(cover_from("image/jxl", &[0xFF, 0x0A]).is_none());
        let sig = bx(b"JXL ", &[0x0D, 0x0A, 0x87, 0x0A]);
        let mut planted = sig.clone();
        planted.extend_from_slice(&bx(b"free", &jxl_small(7, 4)));
        assert!(cover_from("image/jxl", &planted).is_none(), "planted JXL");
        assert!(cover_from("image/jxl", &sig).is_none(), "no jxlc");
        let mut wrong_sig = bx(b"JXL ", &[0, 0, 0, 0]);
        wrong_sig.extend_from_slice(&bx(b"jxlc", &jxl_small(7, 4)));
        assert!(cover_from("image/jxl", &wrong_sig).is_none());
        // HEIC/HEIF neighbours that are not still images.
        assert!(cover_from(
            "image/heic",
            &avif(b"mp42", &[b"mp42", b"heic"], &ispe(8, 8))
        )
        .is_none());
    }

    #[test]
    fn proof223c_undecodable_never_shadows_decodable() {
        // HEIC/JXL/TIFF are accepted with bounded dimensions
        // but render has no decoder for them yet (same as
        // AVIF): alone each is the cover, but none shadows a
        // decodable JPEG, whichever order APIC frames come.
        let image = jpeg(8, 8);
        for (mime, bytes) in [
            ("image/heic", avif(b"heic", &[b"heic"], &ispe(64, 48))),
            ("image/jxl", jxl_small(7, 4)),
            (
                "image/tiff",
                tiff(true, &[vec![(256, 4, 1, 64), (257, 4, 1, 48)]]),
            ),
        ] {
            let head = tag(
                3,
                0,
                &frame(3, b"APIC", 0, &apic_mime(mime.as_bytes(), 3, &bytes)),
            );
            assert_eq!(
                extract_cover_art(&head)
                    .unwrap_or_else(|| panic!("{mime} alone refused"))
                    .mime,
                mime
            );
            let mut body = frame(3, b"APIC", 0, &apic_mime(mime.as_bytes(), 3, &bytes));
            body.extend_from_slice(&frame(3, b"APIC", 0, &apic_mime(b"image/jpeg", 0, &image)));
            assert_eq!(
                extract_cover_art(&tag(3, 0, &body))
                    .expect("JPEG preferred")
                    .bytes,
                image,
                "{mime} front must not shadow JPEG"
            );
            let mut body = frame(3, b"APIC", 0, &apic_mime(b"image/jpeg", 0, &image));
            body.extend_from_slice(&frame(
                3,
                b"APIC",
                0,
                &apic_mime(mime.as_bytes(), 3, &bytes),
            ));
            assert_eq!(
                extract_cover_art(&tag(3, 0, &body))
                    .expect("JPEG kept")
                    .bytes,
                image,
                "{mime} must not replace JPEG"
            );
        }
        // Bare format names (ID3 sometimes stores them) work
        // for the new formats too.
        assert!(cover_from("heic", &avif(b"heic", &[b"heic"], &ispe(8, 8))).is_some());
        assert!(cover_from("jxl", &jxl_small(7, 4)).is_some());
        assert!(cover_from("tif", &tiff(true, &[vec![(256, 4, 1, 8), (257, 4, 1, 8)]])).is_some());
    }

    // ---- proof223d seeded helpers ----
    fn clap(wn: u32, wd: u32, hn: u32, hd: u32) -> Vec<u8> {
        let mut payload = Vec::new();
        for v in [wn, wd, hn, hd] {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        // horizOffN/D, vertOffN/D: centred, denominators 1.
        for v in [0u32, 1, 0, 1] {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        bx(b"clap", &payload)
    }
    fn heic_props(props: &[u8]) -> Vec<u8> {
        avif(b"heic", &[b"heic", b"mif1"], props)
    }
    fn grid_payload(flags: u8, rows: u8, cols: u8, w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0u8, flags, rows - 1, cols - 1];
        if flags & 1 != 0 {
            out.extend_from_slice(&w.to_be_bytes());
            out.extend_from_slice(&h.to_be_bytes());
        } else {
            out.extend_from_slice(&(w as u16).to_be_bytes());
            out.extend_from_slice(&(h as u16).to_be_bytes());
        }
        out
    }
    /// HEIC whose primary item is a derived (`grid`/`iovl`)
    /// item: iinf/infe v2 names it, iloc v0 points at its
    /// payload in `mdat`, ipco carries only a small tile
    /// `ispe`. `iloc_mode`: 0 = correct extent, 1 = no iloc,
    /// 2 = extent past EOF, 3 = extent length truncated.
    fn heic_derived(item_type: &[u8; 4], payload: &[u8], iloc_mode: u8) -> Vec<u8> {
        // Coded tile/constituent items the derived item
        // names via dimg (proof223g: a grid/overlay canvas
        // with no named inputs is not a valid cover).
        let inputs: u16 = if item_type == b"grid" {
            (payload[2] as u16 + 1) * (payload[3] as u16 + 1)
        } else {
            1
        };
        let build = |extent_offset: u32, extent_len: u32| -> Vec<u8> {
            let mut items: Vec<(u16, &[u8; 4])> = vec![(1, item_type)];
            for id in 2..=inputs + 1 {
                items.push((id, b"hvc1"));
            }
            let mut meta_children = e_iinf(&items);
            let tile_ids: Vec<u32> = (2..=inputs as u32 + 1).collect();
            meta_children.extend_from_slice(&e_iref(0, &[(b"dimg", 1, &tile_ids)]));
            if iloc_mode != 1 {
                let mut iloc_body = vec![0u8, 0, 0, 0]; // version 0
                iloc_body.push(0x44); // offset_size=4, length_size=4
                iloc_body.push(0x00); // base_offset_size=0
                iloc_body.extend_from_slice(&1u16.to_be_bytes()); // item_count
                iloc_body.extend_from_slice(&1u16.to_be_bytes()); // item_ID
                iloc_body.extend_from_slice(&0u16.to_be_bytes()); // data_ref
                iloc_body.extend_from_slice(&1u16.to_be_bytes()); // extent_count
                iloc_body.extend_from_slice(&extent_offset.to_be_bytes());
                iloc_body.extend_from_slice(&extent_len.to_be_bytes());
                meta_children.extend_from_slice(&bx(b"iloc", &iloc_body));
            }
            let iprp = bx(b"iprp", &bx(b"ipco", &ispe(512, 512)));
            meta_children.extend_from_slice(&iprp);
            let mut meta_payload = vec![0u8, 0, 0, 0];
            meta_payload.extend_from_slice(&meta_children);
            let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
            out.extend_from_slice(&bx(b"meta", &meta_payload));
            out
        };
        let prefix_len = build(0, 0).len();
        let extent_offset = (prefix_len + 8) as u32; // mdat header
        let (off, len) = match iloc_mode {
            2 => (extent_offset + 99999, payload.len() as u32),
            3 => (extent_offset, 2),
            _ => (extent_offset, payload.len() as u32),
        };
        let mut out = build(off, len);
        out.extend_from_slice(&bx(b"mdat", payload));
        out
    }
    /// Classic LE TIFF: IFD0 with optional dims plus a
    /// SubIFD (330) entry pointing at `subs` (inline for
    /// one, offset array for several).
    fn tiff_subifds(main: Option<(u32, u32)>, subs: &[Vec<(u16, u16, u32, u32)>]) -> Vec<u8> {
        let main_entries = if main.is_some() { 3 } else { 1 };
        let ifd0_len = 2 + main_entries * 12 + 4;
        let mut sub_offsets = Vec::new();
        let mut at = 8 + ifd0_len;
        for sub in subs {
            sub_offsets.push(at as u32);
            at += 2 + sub.len() * 12 + 4;
        }
        let array_at = at as u32;
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(main_entries as u16).to_le_bytes());
        if let Some((w, h)) = main {
            for (tag, value) in [(256u16, w), (257, h)] {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&4u16.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        out.extend_from_slice(&330u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes()); // LONG
        out.extend_from_slice(&(subs.len() as u32).to_le_bytes());
        let field = if subs.len() == 1 {
            sub_offsets[0]
        } else {
            array_at
        };
        out.extend_from_slice(&field.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
        for sub in subs {
            out.extend_from_slice(&(sub.len() as u16).to_le_bytes());
            for &(tag, ty, count, value) in sub {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&ty.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        if subs.len() > 1 {
            for off in &sub_offsets {
                out.extend_from_slice(&off.to_le_bytes());
            }
        }
        out
    }

    #[test]
    fn proof223d_heif_transform_properties_bounded() {
        // Valid transforms on a bounded ispe still pass:
        // irot 90 degrees (angle 1), imir either axis, and a
        // clap crop inside the ispe (fractions included).
        for extra in [
            bx(b"irot", &[1]),
            bx(b"irot", &[3]),
            bx(b"imir", &[0]),
            bx(b"imir", &[1]),
            clap(400, 1, 300, 1),
            clap(1281, 2, 961, 2), // ceil 641x481 > ispe? no: see below
        ] {
            let mut props = ispe(640, 480);
            // The fractional clap above is 641x481 after
            // ceil, one pixel past the ispe: it must refuse,
            // so only the first five are accept cases.
            let expect_some = extra != clap(1281, 2, 961, 2);
            props.extend_from_slice(&extra);
            assert_eq!(
                cover_from("image/heic", &heic_props(&props)).is_some(),
                expect_some,
                "{extra:?}"
            );
        }
        // A clap claiming a canvas far past every ispe is a
        // dimension bomb the ispe alone does not bound: a
        // decoder applying the crop allocates the clap size.
        let mut props = ispe(100, 100);
        props.extend_from_slice(&clap(8000, 1, 100, 1));
        assert!(
            cover_from("image/heic", &heic_props(&props)).is_none(),
            "clap bomb"
        );
        let mut props = ispe(100, 100);
        props.extend_from_slice(&clap(6000, 1, 6000, 1));
        assert!(
            cover_from("image/heic", &heic_props(&props)).is_none(),
            "clap area"
        );
        // Zero denominators / zero crop / truncated clap:
        // not a geometry any decoder reads the same way.
        for bad in [
            clap(100, 0, 100, 1),
            clap(0, 1, 100, 1),
            bx(b"clap", &[0; 16]),
        ] {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&bad);
            assert!(
                cover_from("image/heic", &heic_props(&props)).is_none(),
                "{bad:?}"
            );
        }
        // irot/imir are exactly one byte with reserved bits
        // zero; anything else is not the transform it claims.
        for bad in [
            bx(b"irot", &[0x40]), // reserved bits set
            bx(b"irot", &[1, 0]), // two bytes
            bx(b"irot", &[]),     // empty
            bx(b"imir", &[0x02]), // reserved bits set
            bx(b"imir", &[0, 1]), // two bytes
        ] {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&bad);
            assert!(
                cover_from("image/heic", &heic_props(&props)).is_none(),
                "{bad:?}"
            );
        }
        // Same rules on AVIF (shared ipco walk).
        let mut props = ispe(100, 100);
        props.extend_from_slice(&clap(8000, 1, 100, 1));
        assert!(cover_from("image/avif", &avif(b"avif", &[b"avif"], &props)).is_none());
    }

    #[test]
    fn proof223d_heif_grid_overlay_output_bounded() {
        // A grid whose output canvas fits the caps passes
        // even though the only ispe is a 512 tile.
        let ok = heic_derived(b"grid", &grid_payload(1, 2, 2, 1024, 768), 0);
        assert!(cover_from("image/heic", &ok).is_some(), "valid grid");
        let ok16 = heic_derived(b"grid", &grid_payload(0, 1, 1, 512, 512), 0);
        assert!(cover_from("image/heic", &ok16).is_some(), "16-bit grid");
        // Grid output past the caps hiding behind small tile
        // ispes: the canvas is the allocation, not the tile.
        for (w, h) in [(20000, 20000), (6000, 6000), (8193, 8), (0, 512)] {
            let bomb = heic_derived(b"grid", &grid_payload(1, 4, 4, w, h), 0);
            assert!(
                cover_from("image/heic", &bomb).is_none(),
                "grid {w}x{h} behind tile ispe"
            );
        }
        // A grid item whose payload cannot be located/read
        // exactly (no iloc, extent past EOF, truncated
        // extent, bad version) fails closed: its output
        // geometry is unverifiable, not small.
        for mode in [1u8, 2, 3] {
            let bad = heic_derived(b"grid", &grid_payload(1, 2, 2, 1024, 768), mode);
            assert!(cover_from("image/heic", &bad).is_none(), "iloc mode {mode}");
        }
        let mut bad_version = grid_payload(1, 2, 2, 1024, 768);
        bad_version[0] = 1;
        assert!(cover_from("image/heic", &heic_derived(b"grid", &bad_version, 0)).is_none());
        // Overlay (iovl) derived items state an output canvas
        // the same way, after the fill values.
        let mut iovl = vec![0u8, 1]; // version, 32-bit dims
        iovl.extend_from_slice(&[0; 8]); // fill RGBA u16s
        iovl.extend_from_slice(&20000u32.to_be_bytes());
        iovl.extend_from_slice(&20000u32.to_be_bytes());
        assert!(
            cover_from("image/heic", &heic_derived(b"iovl", &iovl, 0)).is_none(),
            "iovl bomb behind tile ispe"
        );
        let mut iovl_ok = vec![0u8, 1];
        iovl_ok.extend_from_slice(&[0; 8]);
        iovl_ok.extend_from_slice(&800u32.to_be_bytes());
        iovl_ok.extend_from_slice(&600u32.to_be_bytes());
        iovl_ok.extend_from_slice(&[0; 8]); // one input's offset pair (proof228)
        assert!(cover_from("image/heic", &heic_derived(b"iovl", &iovl_ok, 0)).is_some());
    }

    #[test]
    fn proof223d_tiff_subifd_dimensions_bounded() {
        let dims = |w: u32, h: u32| vec![(256u16, 4u16, 1u32, w), (257, 4, 1, h)];
        // Valid SubIFD thumbnail under a bounded main page.
        let ok = tiff_subifds(Some((800, 600)), &[dims(160, 120)]);
        assert!(cover_from("image/tiff", &ok).is_some(), "valid SubIFD");
        // Main image only in a SubIFD (IFD0 is a container):
        // the cover is the SubIFD geometry, not missing.
        let only = tiff_subifds(None, &[dims(640, 480)]);
        assert_eq!(
            cover_from("image/tiff", &only)
                .expect("SubIFD-only cover")
                .mime,
            "image/tiff"
        );
        // A bomb page in a SubIFD behind a small main page
        // refuses the whole cover, single and array forms.
        let bomb = tiff_subifds(Some((160, 120)), &[dims(100000, 100000)]);
        assert!(cover_from("image/tiff", &bomb).is_none(), "SubIFD bomb");
        let bomb_array = tiff_subifds(Some((160, 120)), &[dims(80, 60), dims(8193, 8)]);
        assert!(
            cover_from("image/tiff", &bomb_array).is_none(),
            "SubIFD array bomb"
        );
        let ok_array = tiff_subifds(Some((160, 120)), &[dims(80, 60), dims(64, 48)]);
        assert!(
            cover_from("image/tiff", &ok_array).is_some(),
            "SubIFD array ok"
        );
        // SubIFD cycle back to IFD0, and a SubIFD pointing at
        // itself, fail closed instead of looping/ignoring.
        let mut cycle = tiff_subifds(Some((160, 120)), &[dims(80, 60)]);
        // IFD0: header 8 + count 2 + 2 dim entries; the 330
        // value field is at 8+2+24+8 = 42.
        cycle[42..46].copy_from_slice(&8u32.to_le_bytes());
        assert!(
            cover_from("image/tiff", &cycle).is_none(),
            "SubIFD cycle to IFD0"
        );
        // Hostile 330 forms: SHORT type, count 0, duplicate
        // tag, array offset past EOF.
        let page2_at = 8 + (2 + 3 * 12 + 4);
        let short_typed = tiff(
            true,
            &[
                vec![
                    (256, 4, 1, 160),
                    (257, 4, 1, 120),
                    (330, 3, 1, page2_at as u32),
                ],
                dims(80, 60),
            ],
        );
        assert!(
            cover_from("image/tiff", &short_typed).is_none(),
            "SHORT SubIFD"
        );
        let zero_count = tiff(
            true,
            &[vec![(256, 4, 1, 160), (257, 4, 1, 120), (330, 4, 0, 0)]],
        );
        assert!(
            cover_from("image/tiff", &zero_count).is_none(),
            "SubIFD count 0"
        );
        let dup = tiff(
            true,
            &[
                vec![
                    (256, 4, 1, 160),
                    (257, 4, 1, 120),
                    (330, 4, 1, page2_at as u32 + 12),
                    (330, 4, 1, page2_at as u32 + 12),
                ],
                dims(80, 60),
            ],
        );
        assert!(cover_from("image/tiff", &dup).is_none(), "duplicate SubIFD");
        let array_oob = tiff(
            true,
            &[vec![(256, 4, 1, 160), (257, 4, 1, 120), (330, 4, 2, 99999)]],
        );
        assert!(
            cover_from("image/tiff", &array_oob).is_none(),
            "SubIFD array OOB"
        );
        // A SubIFD with only one dimension is a partial page.
        let partial = tiff_subifds(Some((160, 120)), &[vec![(256, 4, 1, 80)]]);
        assert!(
            cover_from("image/tiff", &partial).is_none(),
            "partial SubIFD"
        );
    }

    // ---- proof223e seeded helpers ----
    fn e_clap(
        wn: u32,
        wd: u32,
        hn: u32,
        hd: u32,
        hon: i32,
        hod: u32,
        von: i32,
        vod: u32,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        for v in [wn, wd, hn, hd] {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        payload.extend_from_slice(&hon.to_be_bytes());
        payload.extend_from_slice(&hod.to_be_bytes());
        payload.extend_from_slice(&von.to_be_bytes());
        payload.extend_from_slice(&vod.to_be_bytes());
        bx(b"clap", &payload)
    }
    fn e_infe(id: u16, item_type: &[u8; 4]) -> Vec<u8> {
        let mut body = vec![2u8, 0, 0, 0];
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(item_type);
        body.push(0);
        bx(b"infe", &body)
    }
    fn e_iinf(items: &[(u16, &[u8; 4])]) -> Vec<u8> {
        let mut body = vec![0u8, 0, 0, 0];
        body.extend_from_slice(&(items.len() as u16).to_be_bytes());
        for (id, ty) in items {
            body.extend_from_slice(&e_infe(*id, ty));
        }
        bx(b"iinf", &body)
    }
    /// ipma: version 0 = u16 item_IDs, 1 = u32; flags bit 0
    /// = 15-bit property_index, else 7-bit. Associations are
    /// (essential, 1-based property_index).
    fn e_ipma(version: u8, flags: u8, entries: &[(u32, &[(bool, u16)])]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, flags];
        body.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (item, assocs) in entries {
            if version == 0 {
                body.extend_from_slice(&(*item as u16).to_be_bytes());
            } else {
                body.extend_from_slice(&item.to_be_bytes());
            }
            body.push(assocs.len() as u8);
            for (essential, index) in *assocs {
                if flags & 1 != 0 {
                    let v = ((*essential as u16) << 15) | index;
                    body.extend_from_slice(&v.to_be_bytes());
                } else {
                    body.push(((*essential as u8) << 7) | (*index as u8));
                }
            }
        }
        bx(b"ipma", &body)
    }
    fn e_iref(version: u8, refs: &[(&[u8; 4], u32, &[u32])]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, 0];
        for (kind, from, to) in refs {
            let mut payload = Vec::new();
            if version == 0 {
                payload.extend_from_slice(&(*from as u16).to_be_bytes());
            } else {
                payload.extend_from_slice(&from.to_be_bytes());
            }
            payload.extend_from_slice(&(to.len() as u16).to_be_bytes());
            for id in *to {
                if version == 0 {
                    payload.extend_from_slice(&(*id as u16).to_be_bytes());
                } else {
                    payload.extend_from_slice(&id.to_be_bytes());
                }
            }
            body.extend_from_slice(&bx(kind, &payload));
        }
        bx(b"iref", &body)
    }
    /// HEIC from raw meta children (full-box header added).
    fn e_heic(meta_children: &[u8]) -> Vec<u8> {
        let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
        let mut meta_payload = vec![0u8, 0, 0, 0];
        meta_payload.extend_from_slice(meta_children);
        out.extend_from_slice(&bx(b"meta", &meta_payload));
        out.extend_from_slice(&bx(b"mdat", b"hevc-data"));
        out
    }
    fn e_iprp(props: &[u8], ipmas: &[u8]) -> Vec<u8> {
        let mut iprp = bx(b"ipco", props);
        iprp.extend_from_slice(ipmas);
        bx(b"iprp", &iprp)
    }

    #[test]
    fn proof223e_heif_ipma_associations_exact() {
        let items = [(1u16, b"hvc1" as &[u8; 4])];
        let mut props = ispe(640, 480);
        props.extend_from_slice(&clap(400, 1, 300, 1));
        let build = |ipma: &[u8], with_iinf: bool| {
            let mut meta = Vec::new();
            if with_iinf {
                meta.extend_from_slice(&e_iinf(&items));
            }
            meta.extend_from_slice(&e_iprp(&props, ipma));
            e_heic(&meta)
        };
        // Valid: essential ispe (index 1) + clap (index 2),
        // in both the 7-bit and 15-bit association forms.
        let ok = e_ipma(0, 0, &[(1, &[(true, 1), (false, 2)])]);
        assert!(
            cover_from("image/heic", &build(&ok, true)).is_some(),
            "valid ipma"
        );
        let ok15 = e_ipma(1, 1, &[(1, &[(true, 1), (true, 2)])]);
        assert!(
            cover_from("image/heic", &build(&ok15, true)).is_some(),
            "15-bit ipma"
        );
        // Two ipma boxes with disjoint associations merge.
        let mut two = e_ipma(0, 0, &[(1, &[(true, 1)])]);
        two.extend_from_slice(&e_ipma(0, 0, &[(1, &[(false, 2)])]));
        assert!(
            cover_from("image/heic", &build(&two, true)).is_some(),
            "two ipma"
        );
        // Index 0 names no property (1-based), essential or
        // not; an index past the ipco property count names
        // a property that does not exist.
        for bad in [
            e_ipma(0, 0, &[(1, &[(false, 0)])]),
            e_ipma(0, 0, &[(1, &[(true, 0)])]),
            e_ipma(0, 0, &[(1, &[(true, 3)])]),
            e_ipma(1, 1, &[(1, &[(true, 0x7FFF)])]),
            // Duplicate association, even with the essential
            // flag flipped between the two copies.
            e_ipma(0, 0, &[(1, &[(true, 1), (false, 1)])]),
            // Duplicate item entry in one ipma.
            e_ipma(0, 0, &[(1, &[(true, 1)]), (1, &[(false, 2)])]),
            // Association for an item iinf never declares.
            e_ipma(0, 0, &[(99, &[(true, 1)])]),
            // Entry with no associations at all.
            e_ipma(0, 0, &[(1, &[])]),
            // Bad version / reserved flag bits.
            e_ipma(2, 0, &[(1, &[(true, 1)])]),
            e_ipma(0, 2, &[(1, &[(true, 1)])]),
        ] {
            assert!(
                cover_from("image/heic", &build(&bad, true)).is_none(),
                "bad ipma {bad:?}"
            );
        }
        // Duplicate association split across two ipma boxes.
        let mut dup = e_ipma(0, 0, &[(1, &[(true, 1)])]);
        dup.extend_from_slice(&e_ipma(0, 0, &[(1, &[(false, 1)])]));
        assert!(
            cover_from("image/heic", &build(&dup, true)).is_none(),
            "cross-box dup"
        );
        // ipma with no iinf: every association target is
        // unverifiable, not implicitly item 1.
        assert!(
            cover_from("image/heic", &build(&ok, false)).is_none(),
            "ipma w/o iinf"
        );
        // Entry-count bomb and truncated association list.
        let mut bomb = vec![0u8, 0, 0, 0];
        bomb.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        assert!(cover_from("image/heic", &build(&bx(b"ipma", &bomb), true)).is_none());
        let mut trunc = vec![0u8, 0, 0, 0];
        trunc.extend_from_slice(&1u32.to_be_bytes());
        trunc.extend_from_slice(&1u16.to_be_bytes());
        trunc.push(5); // claims 5 associations, carries 1
        trunc.push(0x81);
        assert!(cover_from("image/heic", &build(&bx(b"ipma", &trunc), true)).is_none());
        // Trailing bytes after the last entry are not an
        // association a decoder may read differently.
        let mut trail = ok.clone();
        let n = trail.len();
        trail[3] += 1; // box size
        trail.push(0x81);
        assert_eq!(trail.len(), n + 1);
        assert!(
            cover_from("image/heic", &build(&trail, true)).is_none(),
            "ipma trailing"
        );
        // One item, two ispe properties associated: the
        // item's geometry is ambiguous, not the larger one.
        let mut props2 = ispe(640, 480);
        props2.extend_from_slice(&ispe(320, 240));
        let mut meta = e_iinf(&items);
        meta.extend_from_slice(&e_iprp(
            &props2,
            &e_ipma(0, 0, &[(1, &[(true, 1), (true, 2)])]),
        ));
        assert!(
            cover_from("image/heic", &e_heic(&meta)).is_none(),
            "two ispe one item"
        );
    }

    #[test]
    fn proof223e_heif_iref_references_exact() {
        // Grid item 1 (1 row x 2 cols, 1024x512 canvas)
        // over tiles 2,3; item 4 is its thumbnail.
        let items = [
            (1u16, b"grid" as &[u8; 4]),
            (2, b"hvc1"),
            (3, b"hvc1"),
            (4, b"hvc1"),
        ];
        let payload = grid_payload(1, 1, 2, 1024, 512);
        let build = |iref: Option<&[u8]>, with_iinf: bool| -> Vec<u8> {
            let make = |extent_offset: u32| -> Vec<u8> {
                let mut meta = Vec::new();
                if with_iinf {
                    meta.extend_from_slice(&e_iinf(&items));
                }
                let mut iloc_body = vec![0u8, 0, 0, 0];
                iloc_body.push(0x44);
                iloc_body.push(0x00);
                iloc_body.extend_from_slice(&1u16.to_be_bytes());
                iloc_body.extend_from_slice(&1u16.to_be_bytes());
                iloc_body.extend_from_slice(&0u16.to_be_bytes());
                iloc_body.extend_from_slice(&1u16.to_be_bytes());
                iloc_body.extend_from_slice(&extent_offset.to_be_bytes());
                iloc_body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                meta.extend_from_slice(&bx(b"iloc", &iloc_body));
                if let Some(iref) = iref {
                    meta.extend_from_slice(iref);
                }
                meta.extend_from_slice(&e_iprp(&ispe(512, 512), &[]));
                let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
                let mut meta_payload = vec![0u8, 0, 0, 0];
                meta_payload.extend_from_slice(&meta);
                out.extend_from_slice(&bx(b"meta", &meta_payload));
                out
            };
            let offset = (make(0).len() + 8) as u32;
            let mut out = make(offset);
            out.extend_from_slice(&bx(b"mdat", &payload));
            out
        };
        let ok = e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"thmb", 4, &[1])]);
        assert!(
            cover_from("image/heic", &build(Some(&ok), true)).is_some(),
            "valid iref"
        );
        let ok_v1 = e_iref(1, &[(b"dimg", 1, &[2, 3])]);
        assert!(
            cover_from("image/heic", &build(Some(&ok_v1), true)).is_some(),
            "iref v1"
        );
        for bad in [
            e_iref(0, &[(b"dimg", 1, &[2, 99])]),   // missing tile
            e_iref(0, &[(b"dimg", 1, &[1, 2])]),    // self reference
            e_iref(0, &[(b"dimg", 1, &[2, 2])]),    // duplicate tile
            e_iref(0, &[(b"dimg", 1, &[2])]),       // fewer than rows*cols
            e_iref(0, &[(b"dimg", 1, &[2, 3, 4])]), // more than rows*cols
            e_iref(0, &[(b"dimg", 99, &[2, 3])]),   // unknown source
            e_iref(0, &[(b"dimg", 1, &[])]),        // empty reference
            e_iref(0, &[(b"thmb", 4, &[1, 2])]),    // thumbnail of two masters
            e_iref(0, &[(b"thmb", 4, &[4])]),       // thumbnail of itself
            e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 1, &[3, 2])]), // dup dimg
            e_iref(2, &[(b"dimg", 1, &[2, 3])]),    // bad version
        ] {
            assert!(
                cover_from("image/heic", &build(Some(&bad), true)).is_none(),
                "bad iref {bad:?}"
            );
        }
        // iref with no iinf: no reference target is known.
        assert!(
            cover_from("image/heic", &build(Some(&ok), false)).is_none(),
            "iref w/o iinf"
        );
        // Reference-count bomb: claims 65535 tiles, carries 2.
        let mut bomb_payload = Vec::new();
        bomb_payload.extend_from_slice(&1u16.to_be_bytes());
        bomb_payload.extend_from_slice(&0xFFFFu16.to_be_bytes());
        bomb_payload.extend_from_slice(&2u16.to_be_bytes());
        bomb_payload.extend_from_slice(&3u16.to_be_bytes());
        let bomb = bx(
            b"iref",
            &[&[0u8, 0, 0, 0][..], &bx(b"dimg", &bomb_payload)].concat(),
        );
        assert!(
            cover_from("image/heic", &build(Some(&bomb), true)).is_none(),
            "count bomb"
        );
        // Trailing bytes inside a reference box.
        let mut trail_payload = Vec::new();
        trail_payload.extend_from_slice(&1u16.to_be_bytes());
        trail_payload.extend_from_slice(&2u16.to_be_bytes());
        trail_payload.extend_from_slice(&2u16.to_be_bytes());
        trail_payload.extend_from_slice(&3u16.to_be_bytes());
        trail_payload.push(0);
        let trail = bx(
            b"iref",
            &[&[0u8, 0, 0, 0][..], &bx(b"dimg", &trail_payload)].concat(),
        );
        assert!(
            cover_from("image/heic", &build(Some(&trail), true)).is_none(),
            "iref trailing"
        );
    }

    #[test]
    fn proof223e_heif_clap_offset_geometry() {
        // 640x480 canvas, 400x300 crop: horizontal offset
        // may reach (640-400)/2 = 120, vertical (480-300)/2
        // = 90, exactly; one pixel further pushes the crop
        // outside the canvas a decoder allocates from.
        let build = |clap_box: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(clap_box);
            heic_props(&props)
        };
        for (hon, von) in [(0, 0), (120, 90), (-120, -90), (120, -90)] {
            let ok = e_clap(400, 1, 300, 1, hon, 1, von, 1);
            assert!(
                cover_from("image/heic", &build(&ok)).is_some(),
                "offset {hon},{von} at edge"
            );
        }
        for (hon, von) in [
            (121, 0),
            (-121, 0),
            (0, 91),
            (0, -91),
            (i32::MAX, 0),
            (0, i32::MIN),
        ] {
            let bad = e_clap(400, 1, 300, 1, hon, 1, von, 1);
            assert!(
                cover_from("image/heic", &build(&bad)).is_none(),
                "offset {hon},{von} outside"
            );
        }
        // The vertical offset that hangs off the 480 axis
        // fits once an irot turns the canvas sideways.
        let mut props = ispe(640, 480);
        props.extend_from_slice(&bx(b"irot", &[1]));
        props.extend_from_slice(&e_clap(400, 1, 300, 1, 0, 1, 91, 1));
        assert!(
            cover_from("image/heic", &heic_props(&props)).is_some(),
            "offset inside rotated canvas"
        );
        // Fractional offsets are exact rationals, not
        // rounded toward the canvas: 241/2 = 120.5 is out,
        // and a fractional crop plus offset landing exactly
        // on the edge (399.5 + 2*120.25 = 640) is in.
        let out = e_clap(400, 1, 300, 1, 241, 2, 0, 1);
        assert!(
            cover_from("image/heic", &build(&out)).is_none(),
            "120.5 offset"
        );
        let edge = e_clap(799, 2, 300, 1, 481, 4, 0, 1);
        assert!(
            cover_from("image/heic", &build(&edge)).is_some(),
            "fractional edge"
        );
        // clap vs its own item's ispe, via ipma: the crop
        // fits the largest ispe (640x480, item 2) but is
        // associated to item 1 whose ispe is 320x240, so
        // the offset crop hangs off item 1's canvas.
        let items = [(1u16, b"hvc1" as &[u8; 4]), (2, b"hvc1")];
        let mut props = ispe(320, 240);
        props.extend_from_slice(&ispe(640, 480));
        props.extend_from_slice(&e_clap(300, 1, 200, 1, 100, 1, 0, 1));
        let mut meta = e_iinf(&items);
        meta.extend_from_slice(&e_iprp(
            &props,
            &e_ipma(0, 0, &[(1, &[(true, 1), (false, 3)]), (2, &[(true, 2)])]),
        ));
        assert!(
            cover_from("image/heic", &e_heic(&meta)).is_none(),
            "clap offset past own ispe"
        );
        // The same clap associated to the large item fits.
        let mut meta = e_iinf(&items);
        meta.extend_from_slice(&e_iprp(
            &props,
            &e_ipma(0, 0, &[(1, &[(true, 1)]), (2, &[(true, 2), (false, 3)])]),
        ));
        assert!(
            cover_from("image/heic", &e_heic(&meta)).is_some(),
            "clap offset inside own ispe"
        );
        // A clap associated to an item with no associated
        // ispe has no verifiable canvas, however large an
        // unassociated ispe elsewhere in ipco is.
        let mut meta = e_iinf(&items);
        meta.extend_from_slice(&e_iprp(
            &props,
            &e_ipma(0, 0, &[(1, &[(false, 3)]), (2, &[(true, 2)])]),
        ));
        assert!(
            cover_from("image/heic", &e_heic(&meta)).is_none(),
            "clap without own ispe"
        );
    }

    #[test]
    fn proof223f_heif_auxl_cdsc_arity_and_roles() {
        // 1,5 coded masters; 2,7 coded auxiliary/thumbnail
        // candidates; 3 Exif and 4 mime metadata; 6,8
        // identity-derived items.
        let items = [
            (1u16, b"hvc1" as &[u8; 4]),
            (2, b"hvc1"),
            (3, b"Exif"),
            (4, b"mime"),
            (5, b"hvc1"),
            (6, b"iden"),
            (7, b"hvc1"),
            (8, b"iden"),
        ];
        let build = |iref: &[u8]| -> Vec<u8> {
            let mut meta = e_iinf(&items);
            meta.extend_from_slice(iref);
            meta.extend_from_slice(&e_iprp(&ispe(640, 480), &[]));
            e_heic(&meta)
        };
        // Valid: one auxiliary (alpha) and a second
        // auxiliary for the same master, Exif and XMP
        // metadata each describing that master, the
        // master premultiplied by its alpha auxiliary
        // (prem points back at the auxl source), and an
        // identity derivation of exactly one input.
        let ok = e_iref(
            0,
            &[
                (b"auxl", 2, &[1]),
                (b"auxl", 7, &[1]),
                (b"cdsc", 3, &[1]),
                (b"cdsc", 4, &[1]),
                (b"prem", 1, &[2]),
                (b"dimg", 6, &[5]),
                (b"dimg", 8, &[1]),
            ],
        );
        assert!(
            cover_from("image/heic", &build(&ok)).is_some(),
            "valid auxl/cdsc/prem"
        );
        let ok_v1 = e_iref(
            1,
            &[
                (b"auxl", 2, &[1]),
                (b"cdsc", 3, &[1]),
                (b"dimg", 6, &[5]),
                (b"dimg", 8, &[1]),
            ],
        );
        assert!(
            cover_from("image/heic", &build(&ok_v1)).is_some(),
            "auxl/cdsc v1"
        );
        for bad in [
            // Arity: an auxiliary image, a describing
            // metadata item, and a premultiplied image
            // each name exactly one item, like a thumbnail.
            e_iref(0, &[(b"auxl", 2, &[1, 5])]),
            e_iref(0, &[(b"cdsc", 3, &[1, 5])]),
            e_iref(0, &[(b"prem", 1, &[2, 7])]),
            e_iref(0, &[(b"auxl", 2, &[])]),
            e_iref(0, &[(b"cdsc", 3, &[])]),
            // Self, duplicate, and unknown ends.
            e_iref(0, &[(b"auxl", 2, &[2])]),
            e_iref(0, &[(b"cdsc", 3, &[3])]),
            e_iref(0, &[(b"auxl", 2, &[1, 1])]),
            e_iref(0, &[(b"auxl", 2, &[99])]),
            e_iref(0, &[(b"cdsc", 99, &[1])]),
            e_iref(0, &[(b"auxl", 2, &[1]), (b"auxl", 2, &[5])]),
            e_iref(0, &[(b"cdsc", 3, &[1]), (b"cdsc", 3, &[5])]),
            // Roles vs item type: metadata is neither an
            // auxiliary/thumbnail/premultiplied image nor
            // a master; a coded image does not describe
            // another item, and metadata does not describe
            // metadata.
            e_iref(0, &[(b"auxl", 3, &[1])]),
            e_iref(0, &[(b"auxl", 2, &[3])]),
            e_iref(0, &[(b"thmb", 3, &[1])]),
            e_iref(0, &[(b"thmb", 2, &[4])]),
            e_iref(0, &[(b"prem", 3, &[2])]),
            e_iref(0, &[(b"prem", 1, &[3])]),
            e_iref(0, &[(b"cdsc", 1, &[5])]),
            e_iref(0, &[(b"cdsc", 6, &[1])]),
            e_iref(0, &[(b"cdsc", 3, &[4])]),
            // A derived reference from a coded or metadata
            // item, and an identity derivation of two
            // inputs (its reference_count is exactly one).
            e_iref(0, &[(b"dimg", 1, &[2])]),
            e_iref(0, &[(b"dimg", 3, &[1])]),
            e_iref(0, &[(b"dimg", 6, &[1, 5])]),
            // One item is not both thumbnail and auxiliary
            // (auxiliary images are not thumbnail images).
            e_iref(0, &[(b"thmb", 2, &[1]), (b"auxl", 2, &[1])]),
            // Reference cycles: each item is the other's
            // master / derivation input, so no item in the
            // cycle has a decodable base.
            e_iref(0, &[(b"auxl", 2, &[1]), (b"auxl", 1, &[2])]),
            e_iref(0, &[(b"thmb", 2, &[1]), (b"thmb", 1, &[2])]),
            e_iref(0, &[(b"dimg", 6, &[8]), (b"dimg", 8, &[6])]),
            e_iref(
                0,
                &[(b"auxl", 2, &[6]), (b"dimg", 6, &[8]), (b"dimg", 8, &[2])],
            ),
        ] {
            assert!(
                cover_from("image/heic", &build(&bad)).is_none(),
                "bad auxl/cdsc {bad:?}"
            );
        }
        // Reference-count bomb inside an auxl box: claims
        // 4097 masters, carries one.
        let mut bomb_payload = Vec::new();
        bomb_payload.extend_from_slice(&2u16.to_be_bytes());
        bomb_payload.extend_from_slice(&4097u16.to_be_bytes());
        bomb_payload.extend_from_slice(&1u16.to_be_bytes());
        let bomb = bx(
            b"iref",
            &[&[0u8, 0, 0, 0][..], &bx(b"auxl", &bomb_payload)].concat(),
        );
        assert!(
            cover_from("image/heic", &build(&bomb)).is_none(),
            "auxl count bomb"
        );
    }

    // ---- proof223g seeded helpers ----
    /// HEIC whose item 1 is a derived item with `payload`
    /// located via iloc; `iref`/`ipma` optional, `props`
    /// is the raw ipco content.
    fn g_heic(
        items: &[(u16, &[u8; 4])],
        payload: &[u8],
        iref: Option<&[u8]>,
        props: &[u8],
        ipma: &[u8],
    ) -> Vec<u8> {
        let make = |extent_offset: u32| -> Vec<u8> {
            let mut meta = e_iinf(items);
            let mut iloc_body = vec![0u8, 0, 0, 0];
            iloc_body.push(0x44);
            iloc_body.push(0x00);
            iloc_body.extend_from_slice(&1u16.to_be_bytes());
            iloc_body.extend_from_slice(&1u16.to_be_bytes());
            iloc_body.extend_from_slice(&0u16.to_be_bytes());
            iloc_body.extend_from_slice(&1u16.to_be_bytes());
            iloc_body.extend_from_slice(&extent_offset.to_be_bytes());
            iloc_body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            meta.extend_from_slice(&bx(b"iloc", &iloc_body));
            if let Some(iref) = iref {
                meta.extend_from_slice(iref);
            }
            meta.extend_from_slice(&e_iprp(props, ipma));
            let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
            let mut meta_payload = vec![0u8, 0, 0, 0];
            meta_payload.extend_from_slice(&meta);
            out.extend_from_slice(&bx(b"meta", &meta_payload));
            out
        };
        let offset = (make(0).len() + 8) as u32;
        let mut out = make(offset);
        out.extend_from_slice(&bx(b"mdat", payload));
        out
    }
    fn g_auxc(version: u8, flags: u8, aux_type: &[u8], subtype: &[u8]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, flags];
        body.extend_from_slice(aux_type);
        body.extend_from_slice(subtype);
        bx(b"auxC", &body)
    }

    #[test]
    fn proof223g_heif_derived_dimg_completeness() {
        // Grid item 1: 1 row x 2 cols, 1024x512 canvas.
        // 2,3 coded tiles; 4 Exif; 5 identity-derived;
        // 6 coded; 7 thumbnail candidate.
        let items = [
            (1u16, b"grid" as &[u8; 4]),
            (2, b"hvc1"),
            (3, b"hvc1"),
            (4, b"Exif"),
            (5, b"iden"),
            (6, b"hvc1"),
            (7, b"hvc1"),
        ];
        let payload = grid_payload(1, 1, 2, 1024, 512);
        let grid = |iref: Option<&[u8]>| g_heic(&items, &payload, iref, &ispe(512, 512), &[]);
        // Valid: dimg names exactly the two coded tiles;
        // an identity item may also wrap the whole grid
        // (derived input to iden is legitimate nesting).
        let ok = e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 5, &[6])]);
        assert!(
            cover_from("image/heic", &grid(Some(&ok))).is_some(),
            "grid with tiles"
        );
        let ok_iden = e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 5, &[1])]);
        assert!(
            cover_from("image/heic", &grid(Some(&ok_iden))).is_some(),
            "iden wrapping grid"
        );
        for bad in [
            // A grid canvas with no dimg at all is not a
            // decodable cover, however bounded the canvas:
            // no tile items are named as its inputs. An
            // iref carrying only other references (here a
            // thumbnail of the grid) does not supply them.
            None,
            Some(e_iref(0, &[(b"thmb", 7, &[1])])),
            // Tile count exact but a tile is a metadata
            // item, or another derivation (iden of a coded
            // item, acyclic): grid tiles are coded image
            // items, not metadata or nested derivations.
            Some(e_iref(0, &[(b"dimg", 1, &[2, 4])])),
            Some(e_iref(0, &[(b"dimg", 1, &[2, 5]), (b"dimg", 5, &[6])])),
            // Identity derivation whose one input is Exif.
            Some(e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 5, &[4])])),
        ] {
            assert!(
                cover_from("image/heic", &grid(bad.as_deref())).is_none(),
                "bad grid dimg {bad:?}"
            );
        }
        // Overlay item 1, 800x600: constituents may be a
        // coded item and an identity derivation, but the
        // overlay must name at least its dimg inputs, and
        // a metadata constituent is not an image layer.
        let iovl_items = [
            (1u16, b"iovl" as &[u8; 4]),
            (2, b"hvc1"),
            (3, b"iden"),
            (4, b"hvc1"),
            (5, b"mime"),
        ];
        let mut iovl = vec![0u8, 1];
        iovl.extend_from_slice(&[0; 8]);
        iovl.extend_from_slice(&800u32.to_be_bytes());
        iovl.extend_from_slice(&600u32.to_be_bytes());
        iovl.extend_from_slice(&[0; 16]); // two inputs' offset pairs (proof228)
        let overlay = |iref: Option<&[u8]>| g_heic(&iovl_items, &iovl, iref, &ispe(800, 600), &[]);
        let ok = e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 3, &[4])]);
        assert!(
            cover_from("image/heic", &overlay(Some(&ok))).is_some(),
            "iovl with constituents"
        );
        for bad in [None, Some(e_iref(0, &[(b"dimg", 1, &[2, 5])]))] {
            assert!(
                cover_from("image/heic", &overlay(bad.as_deref())).is_none(),
                "bad iovl dimg {bad:?}"
            );
        }
        // An ispe associated to the grid item states the
        // grid's own geometry: it must equal the output
        // canvas, not a tile size. Matching ispe passes.
        let ok_ipma = e_ipma(0, 0, &[(1, &[(true, 1)])]);
        let matching = g_heic(
            &items,
            &payload,
            Some(&e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 5, &[6])])),
            &ispe(1024, 512),
            &ok_ipma,
        );
        assert!(
            cover_from("image/heic", &matching).is_some(),
            "grid ispe equals canvas"
        );
        let mismatched = g_heic(
            &items,
            &payload,
            Some(&e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"dimg", 5, &[6])])),
            &ispe(512, 512),
            &ok_ipma,
        );
        assert!(
            cover_from("image/heic", &mismatched).is_none(),
            "grid ispe is a tile size, not the canvas"
        );
    }

    #[test]
    fn proof223g_heif_auxc_association_exact() {
        // 1 coded master, 2 coded auxiliary (alpha), 3
        // coded thumbnail candidate. props: ispe, auxC.
        let items = [(1u16, b"hvc1" as &[u8; 4]), (2, b"hvc1"), (3, b"hvc1")];
        let alpha = b"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha\0";
        let build = |props: &[u8], ipma: &[u8], iref: &[u8]| -> Vec<u8> {
            let mut meta = e_iinf(&items);
            meta.extend_from_slice(iref);
            meta.extend_from_slice(&e_iprp(props, ipma));
            e_heic(&meta)
        };
        let auxl = e_iref(0, &[(b"auxl", 2, &[1])]);
        let mut props = ispe(640, 480);
        props.extend_from_slice(&g_auxc(0, 0, alpha, &[]));
        // Valid: auxC associated to the auxiliary item
        // (the auxl source), with or without a subtype;
        // an unassociated auxC in ipco names no item and
        // is inert, like an unassociated clap.
        let on_aux = e_ipma(0, 0, &[(2, &[(false, 2)])]);
        assert!(
            cover_from("image/heic", &build(&props, &on_aux, &auxl)).is_some(),
            "auxC on auxiliary item"
        );
        let mut props_sub = ispe(640, 480);
        props_sub.extend_from_slice(&g_auxc(0, 0, alpha, &[1, 2, 3]));
        assert!(
            cover_from("image/heic", &build(&props_sub, &on_aux, &auxl)).is_some(),
            "auxC with subtype"
        );
        assert!(
            cover_from("image/heic", &build(&props, &[], &auxl)).is_some(),
            "unassociated auxC"
        );
        // auxC on the master, or on an item with no auxl
        // reference at all, claims an auxiliary type for
        // an item that is not an auxiliary image.
        let on_master = e_ipma(0, 0, &[(1, &[(false, 2)])]);
        assert!(
            cover_from("image/heic", &build(&props, &on_master, &auxl)).is_none(),
            "auxC on master"
        );
        assert!(
            cover_from("image/heic", &build(&props, &on_aux, &[])).is_none(),
            "auxC without auxl"
        );
        // Two auxC properties on one auxiliary item: its
        // auxiliary type is ambiguous, not either URN.
        let mut props_two = props.clone();
        props_two.extend_from_slice(&g_auxc(0, 0, b"urn:example:depth\0", &[]));
        let two_on_aux = e_ipma(0, 0, &[(2, &[(false, 2), (false, 3)])]);
        assert!(
            cover_from("image/heic", &build(&props_two, &two_on_aux, &auxl)).is_none(),
            "two auxC one item"
        );
        // Malformed auxC payloads fail closed wherever
        // they sit: bad version/flags, aux_type with no
        // NUL terminator, empty aux_type, non-UTF-8
        // aux_type.
        for bad_auxc in [
            g_auxc(1, 0, alpha, &[]),
            g_auxc(0, 1, alpha, &[]),
            g_auxc(0, 0, b"urn:example:alpha", &[]),
            g_auxc(0, 0, b"\0", &[]),
            g_auxc(0, 0, b"urn:\xff\0", &[]),
            bx(b"auxC", &[0, 0, 0]),
        ] {
            let mut bad_props = ispe(640, 480);
            bad_props.extend_from_slice(&bad_auxc);
            assert!(
                cover_from("image/heic", &build(&bad_props, &on_aux, &auxl)).is_none(),
                "bad auxC {bad_auxc:?}"
            );
        }
    }

    #[test]
    fn proof224_heif_orphan_derived_items_refused() {
        // proof224: grid/iovl orphans were refused in
        // proof223g, but iden/tmap/sato items declared in
        // infe with no dimg reference passed: a derived
        // item with no named input has nothing a decoder
        // could derive it from. (An empty dimg target
        // list is already refused by parse_iref.
        // Fixtures corrected in proof229/230 to the
        // defined payload forms: iden locates no
        // payload, tmap locates an exact GainMapMetadata
        // body over exactly two inputs, sato locates an
        // exact SampleTransform over its inputs.)
        for derived_type in [b"iden" as &[u8; 4], b"tmap", b"sato"] {
            // 1 coded master, 2 derived, 3 coded.
            let items = [
                (1u16, b"hvc1" as &[u8; 4], 0u8),
                (2, derived_type, 0),
                (3, b"hvc1", 1),
            ];
            let payload: Vec<u8> = match derived_type {
                b"tmap" => p230_tmap_payload(false),
                b"sato" => p230_sato_payload(),
                _ => vec![0; 9],
            };
            let iloc_owned: Vec<(u16, u16, u16, Vec<(u32, u32)>)> = if derived_type == b"iden" {
                vec![(1, 0, 0, vec![(u32::MAX, 9)])]
            } else {
                vec![
                    (1, 0, 0, vec![(u32::MAX, 9)]),
                    (2, 0, 0, vec![(u32::MAX, payload.len() as u32)]),
                ]
            };
            let iloc: Vec<(u16, u16, u16, &[(u32, u32)])> = iloc_owned
                .iter()
                .map(|(id, c, d, extents)| (*id, *c, *d, &extents[..]))
                .collect();
            let build = |iref: Option<&[u8]>| -> Vec<u8> {
                p_heic(
                    &items,
                    None,
                    iref,
                    &[],
                    &ispe(640, 480),
                    &[],
                    Some(&iloc),
                    &payload,
                )
            };
            // Valid derivation still passes (tmap names
            // its base and gain map; sato's expression
            // names both inputs).
            let ok = if derived_type == b"iden" {
                e_iref(0, &[(b"dimg", 2, &[1])])
            } else {
                e_iref(0, &[(b"dimg", 2, &[1, 3])])
            };
            assert!(
                cover_from("image/heic", &build(Some(&ok))).is_some(),
                "valid {derived_type:?} with dimg input"
            );
            for bad in [
                // Orphan: no iref at all.
                None,
                // Orphan: iref present but carries only an
                // unrelated thumbnail reference.
                Some(e_iref(0, &[(b"thmb", 3, &[1])])),
                // dimg present but with an empty target list.
                Some(e_iref(0, &[(b"dimg", 2, &[])])),
            ] {
                assert!(
                    cover_from("image/heic", &build(bad.as_deref())).is_none(),
                    "orphan {derived_type:?} {bad:?}"
                );
            }
        }
        // A chain is only as sound as its base: iden
        // wrapping a tmap that names its coded inputs
        // passes; the same chain over an orphan tmap is
        // refused.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"tmap", 0),
            (3, b"iden", 0),
            (4, b"hvc1", 1),
        ];
        let payload = p230_tmap_payload(false);
        let iloc: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (2, 0, 0, &[(u32::MAX, 62)])];
        let build = |iref: &[u8]| -> Vec<u8> {
            p_heic(
                &items,
                None,
                Some(iref),
                &[],
                &ispe(640, 480),
                &[],
                Some(iloc),
                &payload,
            )
        };
        let ok = e_iref(0, &[(b"dimg", 3, &[2]), (b"dimg", 2, &[1, 4])]);
        assert!(
            cover_from("image/heic", &build(&ok)).is_some(),
            "iden over tmap over coded"
        );
        let orphan_base = e_iref(0, &[(b"dimg", 3, &[2])]);
        assert!(
            cover_from("image/heic", &build(&orphan_base)).is_none(),
            "iden over orphan tmap"
        );
    }

    // ---- proof225 seeded helpers ----
    fn p_pitm(version: u8, flags: u8, item_id: u32) -> Vec<u8> {
        let mut body = vec![version, 0, 0, flags];
        if version == 0 {
            body.extend_from_slice(&(item_id as u16).to_be_bytes());
        } else {
            body.extend_from_slice(&item_id.to_be_bytes());
        }
        bx(b"pitm", &body)
    }
    /// HEIC with a primary-item box and an `iloc` table.
    /// Items are (id, type, infe flags); an empty item list
    /// omits `iinf` entirely. `pitm`/`extra` are raw meta
    /// children. Iloc entries are (item, construction,
    /// data_reference, extents); an extent offset of
    /// `u32::MAX` means the start of the `mdat` payload.
    #[allow(clippy::too_many_arguments)]
    fn p_heic(
        items: &[(u16, &[u8; 4], u8)],
        pitm: Option<&[u8]>,
        iref: Option<&[u8]>,
        extra: &[u8],
        props: &[u8],
        ipma: &[u8],
        iloc: Option<&[(u16, u16, u16, &[(u32, u32)])]>,
        mdat: &[u8],
    ) -> Vec<u8> {
        let make = |mdat_at: u32| -> Vec<u8> {
            let mut meta = Vec::new();
            if !items.is_empty() {
                let mut iinf_body = vec![0u8, 0, 0, 0];
                iinf_body.extend_from_slice(&(items.len() as u16).to_be_bytes());
                for (id, ty, flags) in items {
                    let mut infe = vec![2u8, 0, 0, *flags];
                    infe.extend_from_slice(&id.to_be_bytes());
                    infe.extend_from_slice(&0u16.to_be_bytes());
                    infe.extend_from_slice(*ty);
                    infe.push(0);
                    iinf_body.extend_from_slice(&bx(b"infe", &infe));
                }
                meta.extend_from_slice(&bx(b"iinf", &iinf_body));
            }
            if let Some(pitm) = pitm {
                meta.extend_from_slice(pitm);
            }
            if let Some(entries) = iloc {
                let mut body = vec![1u8, 0, 0, 0]; // iloc v1
                body.push(0x44); // offset_size=4, length_size=4
                body.push(0x00); // base_offset_size=0, index_size=0
                body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                for (id, construction, data_ref, extents) in entries {
                    body.extend_from_slice(&id.to_be_bytes());
                    body.extend_from_slice(&construction.to_be_bytes());
                    body.extend_from_slice(&data_ref.to_be_bytes());
                    body.extend_from_slice(&(extents.len() as u16).to_be_bytes());
                    for (offset, length) in *extents {
                        let offset = if *offset == u32::MAX {
                            mdat_at
                        } else {
                            *offset
                        };
                        body.extend_from_slice(&offset.to_be_bytes());
                        body.extend_from_slice(&length.to_be_bytes());
                    }
                }
                meta.extend_from_slice(&bx(b"iloc", &body));
            }
            if let Some(iref) = iref {
                meta.extend_from_slice(iref);
            }
            meta.extend_from_slice(extra);
            meta.extend_from_slice(&e_iprp(props, ipma));
            let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
            let mut meta_payload = vec![0u8, 0, 0, 0];
            meta_payload.extend_from_slice(&meta);
            out.extend_from_slice(&bx(b"meta", &meta_payload));
            out
        };
        let mdat_at = (make(0).len() + 8) as u32; // mdat header
        let mut out = make(mdat_at);
        out.extend_from_slice(&bx(b"mdat", mdat));
        out
    }

    #[test]
    fn proof225_heif_primary_item_exact() {
        // 1 coded master, 2 coded second image, 3 Exif,
        // 4 mime. The valid cover: pitm names item 1, its
        // ispe is associated to it, and iloc locates its
        // payload in mdat.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
            (4, b"mime", 1),
        ];
        let props = ispe(640, 480);
        let ipma1 = e_ipma(0, 0, &[(1, &[(true, 1)])]);
        let iloc1: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let build = |pitm: Option<&[u8]>,
                     iref: Option<&[u8]>,
                     ipma: &[u8],
                     iloc: Option<&[(u16, u16, u16, &[(u32, u32)])]>| {
            p_heic(&items, pitm, iref, &[], &props, ipma, iloc, b"hevc-data")
        };
        let pitm1 = p_pitm(0, 0, 1);
        assert!(
            cover_from(
                "image/heic",
                &build(Some(&pitm1), None, &ipma1, Some(iloc1))
            )
            .is_some(),
            "valid pitm v0"
        );
        // pitm version 1 carries a u32 item_ID.
        let pitm1_v1 = p_pitm(1, 0, 1);
        assert!(
            cover_from(
                "image/heic",
                &build(Some(&pitm1_v1), None, &ipma1, Some(iloc1))
            )
            .is_some(),
            "valid pitm v1"
        );
        // No ipma at all: the unassociated ispe is the
        // geometry, as in the minimal covers of earlier
        // proofs. No pitm either is likewise still accepted
        // (those minimal covers carry none); a pitm that is
        // present, however, must be exact — see below.
        assert!(
            cover_from("image/heic", &build(Some(&pitm1), None, &[], Some(iloc1))).is_some(),
            "pitm without ipma"
        );
        assert!(
            cover_from("image/heic", &build(None, None, &ipma1, Some(iloc1))).is_some(),
            "no pitm (earlier minimal covers)"
        );
        // A hidden non-primary item (grid tiles and metadata
        // are hidden in real files) is fine.
        let hidden_tile = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"Exif", 1),
            (4, b"mime", 1),
        ];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &hidden_tile,
                    Some(&pitm1),
                    None,
                    &[],
                    &props,
                    &ipma1,
                    Some(iloc1),
                    b"hevc-data",
                )
            )
            .is_some(),
            "hidden non-primary item"
        );
        // Primary item is a derived grid (the canonical
        // HEIC shape) or an identity derivation over a
        // coded item: both displayable primaries. The iden
        // item itself carries no payload extent.
        let grid_items = [
            (1u16, b"grid" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"hvc1", 1),
        ];
        let grid_payload = grid_payload(1, 1, 2, 1024, 512);
        let grid_iref = e_iref(0, &[(b"dimg", 1, &[2, 3])]);
        let grid_iloc: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, grid_payload.len() as u32)])];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &grid_items,
                    Some(&pitm1),
                    Some(&grid_iref),
                    &[],
                    &ispe(512, 512),
                    &[],
                    Some(grid_iloc),
                    &grid_payload,
                )
            )
            .is_some(),
            "grid primary item"
        );
        let iden_items = [(1u16, b"hvc1" as &[u8; 4], 0u8), (2, b"iden", 0)];
        let iden_iref = e_iref(0, &[(b"dimg", 2, &[1])]);
        let pitm2 = p_pitm(0, 0, 2);
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &iden_items,
                    Some(&pitm2),
                    Some(&iden_iref),
                    &[],
                    &props,
                    &[],
                    Some(iloc1),
                    b"hevc-data",
                )
            )
            .is_some(),
            "iden primary item with no own extent"
        );
        // Malformed or ambiguous pitm: duplicate (agreeing
        // or not), bad version, reserved flags, truncated
        // or trailing item_ID, empty box.
        let mut dup_same = pitm1.clone();
        dup_same.extend_from_slice(&pitm1);
        let mut dup_conflict = pitm1.clone();
        dup_conflict.extend_from_slice(&pitm2);
        let mut trailing = pitm1.clone();
        let n = trailing.len();
        trailing[3] += 1;
        trailing.push(0);
        assert_eq!(trailing.len(), n + 1);
        for bad_pitm in [
            dup_same,
            dup_conflict,
            p_pitm(2, 0, 1),
            p_pitm(0, 1, 1),
            bx(b"pitm", &[0, 0, 0, 0, 0]),    // v0, one ID byte
            bx(b"pitm", &[1, 0, 0, 0, 0, 1]), // v1, two ID bytes
            bx(b"pitm", &[]),
            bx(b"pitm", &[0, 0, 0, 0]), // no item_ID at all
            trailing,
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &build(Some(&bad_pitm), None, &ipma1, Some(iloc1))
                )
                .is_none(),
                "bad pitm {bad_pitm:?}"
            );
        }
        // pitm naming an item iinf never declares (or item
        // 0), and pitm with no iinf to declare anything.
        for bad_id in [0u32, 99] {
            let bad = p_pitm(0, 0, bad_id);
            assert!(
                cover_from("image/heic", &build(Some(&bad), None, &ipma1, Some(iloc1))).is_none(),
                "pitm undeclared item {bad_id}"
            );
        }
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &[],
                    Some(&pitm1),
                    None,
                    &[],
                    &props,
                    &[],
                    Some(iloc1),
                    b"hevc-data",
                )
            )
            .is_none(),
            "pitm without iinf"
        );
        // The primary item is what a decoder displays: not
        // a metadata item, not an auxiliary or thumbnail
        // image (each naming item 1 as its master), and not
        // a hidden item. The ispe is associated to the
        // named item too, so only the role refuses it.
        let ipma_both = e_ipma(0, 0, &[(1, &[(true, 1)]), (2, &[(true, 1)])]);
        let iloc2: &[(u16, u16, u16, &[(u32, u32)])] = &[(2, 0, 0, &[(u32::MAX, 9)])];
        for (iref, pitm, iloc, ipma, label) in [
            (None, p_pitm(0, 0, 3), iloc1, &ipma1, "Exif primary"),
            (None, p_pitm(0, 0, 4), iloc1, &ipma1, "mime primary"),
            (
                Some(e_iref(0, &[(b"auxl", 2, &[1])])),
                pitm2.clone(),
                iloc2,
                &ipma_both,
                "auxiliary primary",
            ),
            (
                Some(e_iref(0, &[(b"thmb", 2, &[1])])),
                pitm2.clone(),
                iloc2,
                &ipma_both,
                "thumbnail primary",
            ),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &build(Some(&pitm), iref.as_deref(), ipma, Some(iloc))
                )
                .is_none(),
                "{label}"
            );
        }
        let hidden_primary = [
            (1u16, b"hvc1" as &[u8; 4], 1u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
            (4, b"mime", 1),
        ];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &hidden_primary,
                    Some(&pitm1),
                    None,
                    &[],
                    &props,
                    &ipma1,
                    Some(iloc1),
                    b"hevc-data",
                )
            )
            .is_none(),
            "hidden primary item"
        );
        // A coded primary item with no located payload: no
        // iloc box, an iloc naming only another item, an
        // entry with no extents, extents totalling zero
        // bytes, an extent past EOF or at offset 0 (the
        // ftyp), an external data reference, item-offset
        // construction, or idat construction with no idat.
        let iloc_only2: &[(u16, u16, u16, &[(u32, u32)])] = &[(2, 0, 0, &[(u32::MAX, 9)])];
        for (iloc, label) in [
            (None, "no iloc"),
            (Some(iloc_only2), "iloc only for other item"),
            (
                Some(&[(1u16, 0u16, 0u16, &[][..])][..]),
                "primary extent_count 0",
            ),
            (
                Some(&[(1u16, 0u16, 0u16, &[(u32::MAX, 0)][..])][..]),
                "primary zero-length extent",
            ),
            (
                Some(&[(1u16, 0u16, 0u16, &[(99999, 9)][..])][..]),
                "primary extent past EOF",
            ),
            (
                Some(&[(1u16, 0u16, 0u16, &[(u32::MAX, 9999)][..])][..]),
                "primary extent overruns EOF",
            ),
            (
                Some(&[(1u16, 0u16, 0u16, &[(0, 9)][..])][..]),
                "primary extent at offset 0",
            ),
            (
                Some(&[(1u16, 0u16, 1u16, &[(u32::MAX, 9)][..])][..]),
                "primary external data reference",
            ),
            (
                Some(&[(1u16, 2u16, 0u16, &[(0, 9)][..])][..]),
                "primary item-offset construction",
            ),
            (
                Some(&[(1u16, 1u16, 0u16, &[(0, 4)][..])][..]),
                "primary idat construction, no idat",
            ),
        ] {
            assert!(
                cover_from("image/heic", &build(Some(&pitm1), None, &ipma1, iloc)).is_none(),
                "{label}"
            );
        }
        // ipma present but the only ispe is associated to
        // item 2: the primary item's canvas is unverifiable,
        // and the reported geometry would be item 2's.
        let ipma2 = e_ipma(0, 0, &[(2, &[(true, 1)])]);
        assert!(
            cover_from(
                "image/heic",
                &build(Some(&pitm1), None, &ipma2, Some(iloc1))
            )
            .is_none(),
            "primary without associated ispe"
        );
    }

    #[test]
    fn proof225_heif_iloc_items_declared_and_bounded() {
        // Adjacent completeness: an iloc entry is a claim
        // about an item's payload wherever it sits, not
        // only for derived/primary items. 1 coded master,
        // 2 coded, 3 Exif, 4 identity-derived.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
            (4, b"iden", 0),
        ];
        let props = ispe(640, 480);
        let iref = e_iref(0, &[(b"dimg", 4, &[1]), (b"cdsc", 3, &[1])]);
        let build = |extra: &[u8], iloc: Option<&[(u16, u16, u16, &[(u32, u32)])]>| {
            p_heic(
                &items,
                None,
                Some(&iref),
                extra,
                &props,
                &[],
                iloc,
                b"hevc-data",
            )
        };
        // Valid: coded and Exif extents in mdat, and an
        // iden entry with no extents (a derivation with no
        // payload of its own).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[
            (1, 0, 0, &[(u32::MAX, 9)]),
            (3, 0, 0, &[(u32::MAX, 4)]),
            (4, 0, 0, &[]),
        ];
        assert!(
            cover_from("image/heic", &build(&[], Some(ok))).is_some(),
            "valid iloc table"
        );
        // idat construction inside a present idat passes.
        let idat = bx(b"idat", b"exif");
        let ok_idat: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (3, 1, 0, &[(0, 4)])];
        assert!(
            cover_from("image/heic", &build(&idat, Some(ok_idat))).is_some(),
            "iloc idat extent inside idat"
        );
        for (extra, iloc, label) in [
            (
                &[][..],
                &[(99u16, 0u16, 0u16, &[(u32::MAX, 9)][..])][..],
                "iloc for undeclared item",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 0u16, &[(99999, 9)][..])][..],
                "non-primary extent past EOF",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 0u16, &[(u32::MAX, 9999)][..])][..],
                "non-primary extent overruns EOF",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 0u16, &[(0, 9)][..])][..],
                "non-primary extent at offset 0",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 1u16, &[(u32::MAX, 9)][..])][..],
                "non-primary external data reference",
            ),
            (
                &[][..],
                &[(2u16, 2u16, 0u16, &[(0, 9)][..])][..],
                "non-primary item-offset construction",
            ),
            (
                &[][..],
                &[(2u16, 3u16, 0u16, &[(0, 9)][..])][..],
                "reserved construction method",
            ),
            (
                &[][..],
                &[(3u16, 1u16, 0u16, &[(0, 4)][..])][..],
                "idat construction, no idat",
            ),
            (
                &idat[..],
                &[(3u16, 1u16, 0u16, &[(0, 9)][..])][..],
                "idat extent overruns idat",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 0u16, &[][..])][..],
                "coded item extent_count 0",
            ),
            (
                &[][..],
                &[(3u16, 0u16, 0u16, &[][..])][..],
                "Exif item extent_count 0",
            ),
        ] {
            assert!(
                cover_from("image/heic", &build(extra, Some(iloc))).is_none(),
                "{label}"
            );
        }
        // iloc with no iinf: no entry's item is declared,
        // like ipma/iref without iinf.
        let iloc1: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(&[], None, None, &[], &props, &[], Some(iloc1), b"hevc-data")
            )
            .is_none(),
            "iloc without iinf"
        );
        // Reserved infe flag bits (only bit 0, hidden, is
        // defined) fail closed wherever they sit.
        for flags in [2u8, 0x80] {
            let bad_items = [
                (1u16, b"hvc1" as &[u8; 4], 0u8),
                (2, b"hvc1", flags),
                (3, b"Exif", 1),
                (4, b"iden", 0),
            ];
            assert!(
                cover_from(
                    "image/heic",
                    &p_heic(
                        &bad_items,
                        None,
                        Some(&iref),
                        &[],
                        &props,
                        &[],
                        Some(ok),
                        b"hevc-data",
                    )
                )
                .is_none(),
                "reserved infe flags {flags:#x}"
            );
        }
    }

    // ---- proof226 seeded helpers ----
    /// 1 coded master, 2 coded, 3 Exif. `extra` is raw
    /// meta children (e.g. an `idat`); mdat is 9 bytes.
    fn p226_heic(extra: &[u8], iloc: &[(u16, u16, u16, &[(u32, u32)])]) -> Vec<u8> {
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        p_heic(
            &items,
            None,
            None,
            extra,
            &ispe(640, 480),
            &[],
            Some(iloc),
            b"hevc-data",
        )
    }
    fn p226_find(bytes: &[u8], needle: &[u8]) -> u32 {
        bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle present") as u32
    }

    #[test]
    fn proof226_heif_iloc_extents_not_in_box_structure() {
        // A file-offset extent locates item payload, not
        // container structure: bytes inside ftyp/meta (or
        // a top-level box header) read as coded data are
        // where a decoder and this walk disagree about
        // what the item is. ftyp is 24 bytes, meta follows.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let valid = p226_heic(&[], ok);
        assert!(
            cover_from("image/heic", &valid).is_some(),
            "valid mdat extent"
        );
        let mdat_at = p226_find(&valid, b"mdat") + 4; // payload start
        for (offset, length, label) in [
            (8, 9, "extent inside ftyp payload"),
            (16, 9, "extent spanning ftyp into meta header"),
            (24, 9, "extent at meta box header"),
            (40, 9, "extent inside meta structure"),
            (mdat_at - 8, 8, "extent over mdat box header"),
            (mdat_at - 4, 9, "extent spanning mdat header into payload"),
        ] {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(offset, length)])];
            assert!(
                cover_from("image/heic", &p226_heic(&[], iloc)).is_none(),
                "{label}"
            );
        }
        // The idat payload inside meta is real item data,
        // however it is addressed: a file-offset extent
        // wholly inside it reads the same bytes a decoder
        // reads, so it stays accepted; one spanning out of
        // idat into meta structure does not.
        let idat = bx(b"idat", b"exif-data");
        let with_idat = p226_heic(&idat, ok);
        let idat_at = p226_find(&with_idat, b"exif-data");
        let in_idat: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(idat_at, 9)])];
        assert!(
            cover_from("image/heic", &p226_heic(&idat, in_idat)).is_some(),
            "file-offset extent wholly inside idat payload"
        );
        let spanning: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(idat_at + 5, 9)])];
        assert!(
            cover_from("image/heic", &p226_heic(&idat, spanning)).is_none(),
            "extent spanning idat payload into meta structure"
        );
    }

    #[test]
    fn proof226_heif_iloc_zero_length_extents_refused() {
        // A zero-length extent locates no payload: mixed
        // with real extents it is a degenerate claim no
        // encoder emits (and some readers give length 0 a
        // rest-of-file meaning this walk does not), and
        // alone it is an item claiming data it does not
        // locate, like extent_count 0. Splitting one
        // payload across two real extents stays valid.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        assert!(
            cover_from("image/heic", &p226_heic(&[], ok)).is_some(),
            "valid"
        );
        let idat = bx(b"idat", b"exif-data");
        for (extra, iloc, label) in [
            (
                &[][..],
                &[(1u16, 0u16, 0u16, &[(u32::MAX, 9), (u32::MAX, 0)][..])][..],
                "zero-length extent after real extent",
            ),
            (
                &[][..],
                &[(1u16, 0u16, 0u16, &[(u32::MAX, 0), (u32::MAX, 9)][..])][..],
                "zero-length extent before real extent",
            ),
            (
                &[][..],
                &[(2u16, 0u16, 0u16, &[(u32::MAX, 0)][..])][..],
                "non-primary single zero-length extent",
            ),
            (
                &idat[..],
                &[(3u16, 1u16, 0u16, &[(0, 4), (4, 0)][..])][..],
                "idat zero-length extent mixed with real",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(extra, iloc)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof226_heif_iloc_within_item_overlap_refused() {
        // One item's extents partition its payload:
        // overlapping extents state the same bytes twice
        // (a small file claiming a payload many times its
        // size), which no encoder emits. Adjacent and
        // out-of-order disjoint extents stay valid.
        // Probe with two extents so meta (and so mdat) sits
        // where it will in the two-extent files below.
        let probe: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 4), (u32::MAX, 5)])];
        let mdat_at = p226_find(&p226_heic(&[], probe), b"mdat") + 4;
        for (extents, label) in [
            (&[(mdat_at, 4), (mdat_at + 4, 5)][..], "adjacent extents"),
            (
                &[(mdat_at + 4, 5), (mdat_at, 4)][..],
                "out-of-order disjoint extents",
            ),
        ] {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, extents)];
            assert!(
                cover_from("image/heic", &p226_heic(&[], iloc)).is_some(),
                "{label}"
            );
        }
        for (extents, label) in [
            (
                &[(mdat_at, 9), (mdat_at, 9)][..],
                "duplicated extent within item",
            ),
            (
                &[(mdat_at, 9), (mdat_at + 4, 5)][..],
                "contained extent within item",
            ),
            (
                &[(mdat_at, 6), (mdat_at + 4, 5)][..],
                "partially overlapping extents within item",
            ),
        ] {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, extents)];
            assert!(
                cover_from("image/heic", &p226_heic(&[], iloc)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof226_heif_iloc_cross_item_sharing_and_duplicate_entries() {
        // Deliberately NOT pinned: distinct items sharing
        // extents. Shared tiles/metadata are legitimate
        // HEIF (proof225's valid table already overlaps a
        // coded item and Exif), and both items read the
        // same bytes a decoder reads. A duplicate iloc
        // entry for one item, agreeing or not, is already
        // refused by parse_iloc; pin that here.
        let shared: &[(u16, u16, u16, &[(u32, u32)])] = &[
            (1, 0, 0, &[(u32::MAX, 9)]),
            (2, 0, 0, &[(u32::MAX, 9)]),
            (3, 0, 0, &[(u32::MAX, 4)]),
        ];
        assert!(
            cover_from("image/heic", &p226_heic(&[], shared)).is_some(),
            "cross-item shared extents stay accepted"
        );
        for (iloc, label) in [
            (
                &[
                    (1u16, 0u16, 0u16, &[(u32::MAX, 9)][..]),
                    (1, 0, 0, &[(u32::MAX, 9)][..]),
                ][..],
                "duplicate iloc entry, agreeing",
            ),
            (
                &[
                    (1u16, 0u16, 0u16, &[(u32::MAX, 9)][..]),
                    (1, 0, 0, &[(u32::MAX, 4)][..]),
                ][..],
                "duplicate iloc entry, conflicting",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&[], iloc)).is_none(),
                "{label}"
            );
        }
    }
    // ---- proof227 seeded helpers ----
    fn p227_hdlr(handler: &[u8; 4]) -> Vec<u8> {
        let mut body = vec![0u8, 0, 0, 0]; // version/flags
        body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
        body.extend_from_slice(handler);
        body.extend_from_slice(&[0u8; 12]); // reserved
        body.push(0); // empty name
        bx(b"hdlr", &body)
    }
    /// Raw iloc, offset/length sizes 4, one entry for
    /// item 1 with the given version/flags/construction/
    /// extents.
    fn p227_iloc_raw(version: u8, flags: u8, construction: u16, extents: &[(u32, u32)]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, flags];
        body.push(0x44);
        body.push(0x00);
        if version == 2 {
            body.extend_from_slice(&1u32.to_be_bytes());
            body.extend_from_slice(&1u32.to_be_bytes());
        } else {
            body.extend_from_slice(&1u16.to_be_bytes());
            body.extend_from_slice(&1u16.to_be_bytes());
        }
        if version != 0 {
            body.extend_from_slice(&construction.to_be_bytes());
        }
        body.extend_from_slice(&0u16.to_be_bytes()); // data_reference
        body.extend_from_slice(&(extents.len() as u16).to_be_bytes());
        for (offset, length) in extents {
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&length.to_be_bytes());
        }
        bx(b"iloc", &body)
    }
    /// p226 shape but the iloc is a raw meta child (extra)
    /// instead of the table p_heic builds.
    fn p227_heic_raw_iloc(iloc: &[u8]) -> Vec<u8> {
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        p_heic(
            &items,
            None,
            None,
            iloc,
            &ispe(640, 480),
            &[],
            None,
            b"hevc-data",
        )
    }

    #[test]
    fn proof227_heif_extents_only_in_payload_boxes() {
        // proof226 refused extents into ftyp/meta and
        // top-level headers, but a file-offset extent into
        // the payload of any other top-level box (free,
        // moov with nested structure, uuid, styp, skip)
        // still claimed non-payload bytes as coded data.
        // Item payload lives in mdat (or idat); an extent
        // wholly inside one of those is the only located
        // payload this walk can agree on with a decoder.
        let probe_iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(0, 9)])];
        let probe = p226_heic(&[], probe_iloc);
        let mdat_hdr = (p226_find(&probe, b"mdat") - 4) as usize;
        for (kind, payload, label) in [
            (
                b"free" as &[u8; 4],
                b"planted-data".to_vec(),
                "extent into free payload",
            ),
            (
                b"skip",
                b"planted-data".to_vec(),
                "extent into skip payload",
            ),
            (
                b"uuid",
                b"planted-data".to_vec(),
                "extent into uuid payload",
            ),
            (
                b"styp",
                b"heic\0\0\0\0heic".to_vec(),
                "extent into styp payload",
            ),
            (
                b"moov",
                bx(b"trak", b"planted-data"),
                "extent into moov>trak nested structure",
            ),
            (
                b"free",
                bx(b"meta", &[0, 0, 0, 0, 9, 9, 9, 9]),
                "extent into meta nested in free",
            ),
        ] {
            let inserted = bx(kind, &payload);
            // Rebuild with the extent aimed at the inserted
            // box's payload (same prefix length: the iloc
            // entry is fixed-width), then splice it in
            // before mdat.
            let at = (mdat_hdr + 8) as u32;
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(at, 9)])];
            let mut file = p226_heic(&[], iloc);
            let tail = file.split_off(mdat_hdr);
            file.extend_from_slice(&inserted);
            file.extend_from_slice(&tail);
            assert!(cover_from("image/heic", &file).is_none(), "{label}");
            // Control: the same inserted box present, extent
            // in the (shifted) mdat payload, stays accepted.
            let at = (mdat_hdr + inserted.len() + 8) as u32;
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(at, 9)])];
            let mut file = p226_heic(&[], iloc);
            let tail = file.split_off(mdat_hdr);
            file.extend_from_slice(&inserted);
            file.extend_from_slice(&tail);
            assert!(
                cover_from("image/heic", &file).is_some(),
                "control with {label} box present"
            );
        }
        // Already refused on base (proof226 whole-meta
        // structure), pinned here by name: extents into
        // nested meta children.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let hdlr = p227_hdlr(b"pict");
        let valid = p226_heic(&hdlr, ok);
        assert!(
            cover_from("image/heic", &valid).is_some(),
            "valid with hdlr"
        );
        for needle in [b"iinf" as &[u8], b"iloc", b"hdlr", b"iprp"] {
            let at = p226_find(&valid, needle) + 4;
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(at, 9)])];
            assert!(
                cover_from("image/heic", &p226_heic(&hdlr, iloc)).is_none(),
                "extent into nested {} structure",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn proof227_heif_single_meta_iinf_hdlr() {
        // One meta, one iinf, one hdlr: a second meta (or
        // iinf) whose children complement the first was
        // merged by the walk, so two partial descriptions
        // neither decoder nor walk reads alone combined
        // into an accepted cover. A nested meta inside
        // meta was silently ignored, and hdlr was not
        // read at all (duplicate, or a handler that is
        // not the picture handler).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        assert!(
            cover_from("image/heic", &p226_heic(&p227_hdlr(b"pict"), ok)).is_some(),
            "single pict hdlr"
        );
        // Duplicate iinf with a disjoint item, nested meta,
        // duplicate hdlr, wrong handler: raw meta children.
        let mut iinf_body = vec![0u8, 0, 0, 0];
        iinf_body.extend_from_slice(&1u16.to_be_bytes());
        let mut infe = vec![2u8, 0, 0, 0];
        infe.extend_from_slice(&9u16.to_be_bytes());
        infe.extend_from_slice(&0u16.to_be_bytes());
        infe.extend_from_slice(b"hvc1");
        infe.push(0);
        iinf_body.extend_from_slice(&bx(b"infe", &infe));
        let dup_iinf = bx(b"iinf", &iinf_body);
        let mut nested_meta_payload = vec![0u8, 0, 0, 0];
        nested_meta_payload.extend_from_slice(&dup_iinf);
        let nested_meta = bx(b"meta", &nested_meta_payload);
        let mut dup_hdlr = p227_hdlr(b"pict");
        dup_hdlr.extend_from_slice(&p227_hdlr(b"pict"));
        for (extra, label) in [
            (dup_iinf, "duplicate iinf, disjoint item"),
            (nested_meta, "meta nested inside meta"),
            (dup_hdlr, "duplicate hdlr"),
            (p227_hdlr(b"vide"), "hdlr handler is not pict"),
            (bx(b"hdlr", &[0, 0, 0, 0, 0, 0]), "truncated hdlr"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
        // Split meta: iinf in the first meta, iloc+iprp in
        // the second. Neither meta alone describes the
        // cover; merged, the walk accepted it.
        let make = |mdat_at: u32| -> Vec<u8> {
            let mut iinf_body = vec![0u8, 0, 0, 0];
            iinf_body.extend_from_slice(&1u16.to_be_bytes());
            let mut infe = vec![2u8, 0, 0, 0];
            infe.extend_from_slice(&1u16.to_be_bytes());
            infe.extend_from_slice(&0u16.to_be_bytes());
            infe.extend_from_slice(b"hvc1");
            infe.push(0);
            iinf_body.extend_from_slice(&bx(b"infe", &infe));
            let mut meta1 = vec![0u8, 0, 0, 0];
            meta1.extend_from_slice(&bx(b"iinf", &iinf_body));
            let mut meta2 = vec![0u8, 0, 0, 0];
            meta2.extend_from_slice(&p227_iloc_raw(1, 0, 0, &[(mdat_at, 9)]));
            meta2.extend_from_slice(&e_iprp(&ispe(640, 480), &[]));
            let mut out = bx(b"ftyp", b"heic\0\0\0\0heicmif1");
            out.extend_from_slice(&bx(b"meta", &meta1));
            out.extend_from_slice(&bx(b"meta", &meta2));
            out
        };
        let mdat_at = (make(0).len() + 8) as u32;
        let mut split = make(mdat_at);
        split.extend_from_slice(&bx(b"mdat", b"hevc-data"));
        assert!(
            cover_from("image/heic", &split).is_none(),
            "split duplicate meta boxes"
        );
        // Meta/iinf full-box flags are reserved-zero; only
        // the version byte was checked. Mutate a valid file.
        let valid = p226_heic(&[], ok);
        for needle in [b"meta" as &[u8], b"iinf", b"iloc"] {
            let mut bad = valid.clone();
            let flags_at = (p226_find(&bad, needle) + 4 + 3) as usize;
            bad[flags_at] = 1;
            assert!(
                cover_from("image/heic", &bad).is_none(),
                "reserved flags set in {}",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn proof227_heif_iloc_construction_and_versions() {
        // Construction method is two defined bits (0 file,
        // 1 idat, 2 item); reserved values were refused
        // only when extents existed to check them against,
        // so a payload-less derivation carrying a reserved
        // construction passed. Iloc versions 0 and 2 are
        // defined layouts and stay accepted.
        let items = [(1u16, b"hvc1" as &[u8; 4], 0u8), (4, b"iden", 0)];
        let iref = e_iref(0, &[(b"dimg", 4, &[1])]);
        for (construction, label) in [
            (3u16, "reserved construction 3, no extents"),
            (0x4000, "reserved construction bits, no extents"),
            (0xFFFF, "reserved construction 0xffff, no extents"),
        ] {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] =
                &[(1, 0, 0, &[(u32::MAX, 9)]), (4, construction, 0, &[])];
            assert!(
                cover_from(
                    "image/heic",
                    &p_heic(
                        &items,
                        None,
                        Some(&iref),
                        &[],
                        &ispe(640, 480),
                        &[],
                        Some(iloc),
                        b"hevc-data",
                    )
                )
                .is_none(),
                "{label}"
            );
        }
        // Defined constructions with no extents on a
        // derivation stay accepted (no payload to locate).
        for construction in [0u16, 1, 2] {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] =
                &[(1, 0, 0, &[(u32::MAX, 9)]), (4, construction, 0, &[])];
            assert!(
                cover_from(
                    "image/heic",
                    &p_heic(
                        &items,
                        None,
                        Some(&iref),
                        &[],
                        &ispe(640, 480),
                        &[],
                        Some(iloc),
                        b"hevc-data",
                    )
                )
                .is_some(),
                "defined construction {construction}, no extents"
            );
        }
        // Version 0 (no construction field) and version 2
        // (u32 counts/IDs) raw iloc aimed at mdat: probe
        // the mdat offset with a same-size table first.
        for version in [0u8, 2] {
            let probe = p227_heic_raw_iloc(&p227_iloc_raw(version, 0, 0, &[(0, 9)]));
            let mdat_at = p226_find(&probe, b"mdat") + 4;
            let file = p227_heic_raw_iloc(&p227_iloc_raw(version, 0, 0, &[(mdat_at, 9)]));
            assert!(
                cover_from("image/heic", &file).is_some(),
                "iloc version {version} valid"
            );
            let bad = p227_heic_raw_iloc(&p227_iloc_raw(version, 1, 0, &[(mdat_at, 9)]));
            assert!(
                cover_from("image/heic", &bad).is_none(),
                "iloc version {version} reserved flags"
            );
        }
        // Already refused on base, pinned: duplicate idat,
        // idat construction with a nonzero data reference.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut dup_idat = bx(b"idat", b"exif");
        dup_idat.extend_from_slice(&bx(b"idat", b"exif"));
        assert!(
            cover_from("image/heic", &p226_heic(&dup_idat, ok)).is_none(),
            "duplicate idat"
        );
        let idat = bx(b"idat", b"exif-data");
        let bad_ref: &[(u16, u16, u16, &[(u32, u32)])] = &[(3, 1, 1, &[(0, 4)])];
        assert!(
            cover_from("image/heic", &p226_heic(&idat, bad_ref)).is_none(),
            "idat construction, external data reference"
        );
    }
    // ---- proof228 seeded helpers ----
    /// Raw iloc v1, offset/length/index sizes 4, one entry
    /// for item 1: given construction and (extent_index,
    /// offset, length) extents.
    fn p228_iloc_indexed(construction: u16, extents: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut body = vec![1u8, 0, 0, 0];
        body.push(0x44); // offset_size=4, length_size=4
        body.push(0x04); // base_offset_size=0, index_size=4
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&construction.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // data_reference
        body.extend_from_slice(&(extents.len() as u16).to_be_bytes());
        for (index, offset, length) in extents {
            body.extend_from_slice(&index.to_be_bytes());
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&length.to_be_bytes());
        }
        bx(b"iloc", &body)
    }
    fn p228_dinf(entries: &[Vec<u8>], dref_version: u8, count: u32) -> Vec<u8> {
        let mut dref_body = vec![dref_version, 0, 0, 0];
        dref_body.extend_from_slice(&count.to_be_bytes());
        for entry in entries {
            dref_body.extend_from_slice(entry);
        }
        bx(b"dinf", &bx(b"dref", &dref_body))
    }
    fn p228_url(flags: u8, location: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8, 0, 0, flags];
        body.extend_from_slice(location);
        bx(b"url ", &body)
    }
    fn p228_group(kind: &[u8; 4], group_id: u32, entities: &[u32], tail: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8, 0, 0, 0]; // version/flags
        body.extend_from_slice(&group_id.to_be_bytes());
        body.extend_from_slice(&(entities.len() as u32).to_be_bytes());
        for entity in entities {
            body.extend_from_slice(&entity.to_be_bytes());
        }
        body.extend_from_slice(tail);
        bx(kind, &body)
    }

    #[test]
    fn proof228_heif_item_id_zero_and_protection_refused() {
        // Item_ID 0 is the no-item sentinel (pitm naming it
        // was already refused as undeclared); declaring it
        // in infe and aligning pitm/ipma/iloc on it must
        // not resurrect it as a displayable item. Likewise
        // a nonzero infe protection index names an
        // encrypted item whose payload this walk cannot
        // read as coded data, however well located.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        assert!(
            cover_from("image/heic", &p226_heic(&[], ok)).is_some(),
            "valid"
        );
        let zero_items = [(0u16, b"hvc1" as &[u8; 4], 0u8), (2, b"hvc1", 0)];
        let pitm0 = p_pitm(0, 0, 0);
        let ipma0 = e_ipma(0, 0, &[(0, &[(true, 1)])]);
        let iloc0: &[(u16, u16, u16, &[(u32, u32)])] = &[(0, 0, 0, &[(u32::MAX, 9)])];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &zero_items,
                    Some(&pitm0),
                    None,
                    &[],
                    &ispe(640, 480),
                    &ipma0,
                    Some(iloc0),
                    b"hevc-data",
                )
            )
            .is_none(),
            "item_ID 0 declared and primary"
        );
        // A non-primary item 0 beside a valid primary.
        let zero_extra = [(1u16, b"hvc1" as &[u8; 4], 0u8), (0, b"Exif", 1)];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &zero_extra,
                    None,
                    None,
                    &[],
                    &ispe(640, 480),
                    &[],
                    Some(ok),
                    b"hevc-data",
                )
            )
            .is_none(),
            "item_ID 0 declared, non-primary"
        );
        // Protection index on the primary (mutate the infe
        // protection field of a valid file: infe v2 body is
        // version/flags, item_ID, protection, type).
        let valid = p226_heic(&[], ok);
        let infe_at = p226_find(&valid, b"infe") as usize;
        let mut protected = valid.clone();
        protected[infe_at + 4 + 4 + 2 + 1] = 1; // protection low byte
        assert!(
            cover_from("image/heic", &protected).is_none(),
            "primary item protection index 1"
        );
        // Protection on a non-primary item too.
        let second_infe = valid[infe_at + 4..]
            .windows(4)
            .position(|w| w == b"infe")
            .expect("second infe")
            + infe_at
            + 4;
        let mut protected2 = valid.clone();
        protected2[second_infe + 4 + 4 + 2 + 1] = 1;
        assert!(
            cover_from("image/heic", &protected2).is_none(),
            "non-primary item protection index 1"
        );
    }

    #[test]
    fn proof228_heif_extent_index_reserved_zero() {
        // extent_index is only used by item-offset
        // construction (where it 1-based-indexes the
        // item's 'iloc' references) and the value 0 is
        // reserved. A present index field carrying the
        // reserved value is a form no reader agrees on,
        // whatever the construction; a nonzero index on a
        // file/idat item is unused and stays accepted, and
        // item-offset construction stays refused outright
        // (already pinned, restated with an index field).
        let probe = p227_heic_raw_iloc(&p228_iloc_indexed(0, &[(1, 0, 9)]));
        let mdat_at = p226_find(&probe, b"mdat") + 4;
        for (index, label, accepted) in [
            (1u32, "extent_index 1, file offset", true),
            (7, "extent_index 7 unused, file offset", true),
            (0, "extent_index 0 reserved, file offset", false),
        ] {
            let file = p227_heic_raw_iloc(&p228_iloc_indexed(0, &[(index, mdat_at, 9)]));
            assert_eq!(
                cover_from("image/heic", &file).is_some(),
                accepted,
                "{label}"
            );
        }
        // Idat construction with an index field: same rule.
        let idat = bx(b"idat", b"exif-data");
        let build_idat = |index: u32| -> Vec<u8> {
            let items = [
                (1u16, b"hvc1" as &[u8; 4], 0u8),
                (2, b"hvc1", 0),
                (3, b"Exif", 1),
            ];
            let mut extra = idat.clone();
            extra.extend_from_slice(&p228_iloc_indexed(1, &[(index, 0, 9)]));
            p_heic(
                &items,
                None,
                None,
                &extra,
                &ispe(640, 480),
                &[],
                None,
                b"hevc-data",
            )
        };
        assert!(
            cover_from("image/heic", &build_idat(1)).is_some(),
            "extent_index 1, idat offset"
        );
        assert!(
            cover_from("image/heic", &build_idat(0)).is_none(),
            "extent_index 0 reserved, idat offset"
        );
        // Item-offset construction with a well-formed
        // index and an 'iloc' reference naming item 2,
        // which locates no payload to slice: refused
        // (proof229 resolves the located-carrier form).
        let items = [(1u16, b"hvc1" as &[u8; 4], 0u8), (2, b"hvc1", 0)];
        let iref = e_iref(0, &[(b"iloc", 1, &[2])]);
        let mut extra = iref.clone();
        extra.extend_from_slice(&p228_iloc_indexed(2, &[(1, 0, 9)]));
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &items,
                    None,
                    None,
                    &extra,
                    &ispe(640, 480),
                    &[],
                    None,
                    b"hevc-data",
                )
            )
            .is_none(),
            "item-offset construction with extent_index 1"
        );
    }

    #[test]
    fn proof228_heif_dinf_dref_exact() {
        // dinf/dref is how a data_reference_index resolves;
        // it was ignored entirely, so a duplicate dinf, a
        // dref whose entry_count disagrees with its
        // children, or a malformed url entry rode along
        // beside an otherwise valid cover. A single exact
        // dinf (self-contained url entry, the form real
        // HEIC files carry) stays accepted.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let self_contained = p228_dinf(&[p228_url(1, &[])], 0, 1);
        assert!(
            cover_from("image/heic", &p226_heic(&self_contained, ok)).is_some(),
            "single dinf, self-contained url"
        );
        let external = p228_dinf(&[p228_url(0, b"file:///elsewhere.heic\0")], 0, 1);
        assert!(
            cover_from("image/heic", &p226_heic(&external, ok)).is_some(),
            "unused external url entry, data_reference 0"
        );
        let mut dup_dinf = self_contained.clone();
        dup_dinf.extend_from_slice(&self_contained);
        let dup_dref = bx(b"dinf", &{
            let mut inner = bx(b"dref", &[0, 0, 0, 0, 0, 0, 0, 0]);
            inner.extend_from_slice(&bx(b"dref", &[0, 0, 0, 0, 0, 0, 0, 0]));
            inner
        });
        for (extra, label) in [
            (dup_dinf, "duplicate dinf"),
            (dup_dref, "duplicate dref inside dinf"),
            (bx(b"dinf", &[]), "dinf with no dref"),
            (
                bx(b"dinf", &bx(b"free", b"planted!")),
                "dinf child is not dref",
            ),
            (
                p228_dinf(&[p228_url(1, &[])], 0, 2),
                "dref entry_count past children",
            ),
            (
                p228_dinf(&[p228_url(1, &[]), p228_url(1, &[])], 0, 1),
                "dref entry_count short of children",
            ),
            (p228_dinf(&[p228_url(1, &[])], 1, 1), "dref version 1"),
            (
                p228_dinf(&[p228_url(3, &[])], 0, 1),
                "url reserved flag bits",
            ),
            (
                p228_dinf(&[p228_url(1, b"file:///x\0")], 0, 1),
                "self-contained url with a location",
            ),
            (
                p228_dinf(&[p228_url(0, b"file:///x")], 0, 1),
                "url location not NUL-terminated",
            ),
            (p228_dinf(&[p228_url(0, b"\0")], 0, 1), "empty url location"),
            (
                p228_dinf(&[bx(b"free", b"planted!")], 0, 1),
                "dref entry is not url/urn",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof228_heif_grpl_groups_exact() {
        // grpl entity groups were ignored entirely: a
        // duplicate grpl, a group_id colliding with an
        // item_ID or another group, an entity in two
        // 'altr' groups, a 'ster' group that is not a
        // pair, or a truncated entity list all rode along.
        // A well-formed altr group over declared items
        // stays accepted; grouping-type extension bytes
        // after the entity list are allowed.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let altr = bx(b"grpl", &p228_group(b"altr", 100, &[1, 2], &[]));
        assert!(
            cover_from("image/heic", &p226_heic(&altr, ok)).is_some(),
            "single altr group"
        );
        // proof232: altr defines no extension bytes.
        let altr_ext = bx(b"grpl", &p228_group(b"altr", 100, &[1, 2], &[0, 0, 0, 1]));
        assert!(
            cover_from("image/heic", &p226_heic(&altr_ext, ok)).is_none(),
            "altr group with extension tail"
        );
        let ster = bx(b"grpl", &p228_group(b"ster", 100, &[1, 2], &[]));
        assert!(
            cover_from("image/heic", &p226_heic(&ster, ok)).is_some(),
            "ster pair"
        );
        let mut dup_grpl = altr.clone();
        dup_grpl.extend_from_slice(&altr);
        let mut two_altr_same_entity = p228_group(b"altr", 100, &[1, 2], &[]);
        two_altr_same_entity.extend_from_slice(&p228_group(b"altr", 101, &[2, 3], &[]));
        let mut dup_group_id = p228_group(b"altr", 100, &[1], &[]);
        dup_group_id.extend_from_slice(&p228_group(b"ster", 100, &[2, 3], &[]));
        // Truncated entity list: count says 2, one present.
        let mut truncated = vec![0u8, 0, 0, 0];
        truncated.extend_from_slice(&100u32.to_be_bytes());
        truncated.extend_from_slice(&2u32.to_be_bytes());
        truncated.extend_from_slice(&1u32.to_be_bytes());
        for (extra, label) in [
            (dup_grpl, "duplicate grpl"),
            (
                bx(b"grpl", &two_altr_same_entity),
                "entity in two altr groups",
            ),
            (bx(b"grpl", &dup_group_id), "duplicate group_id"),
            (
                bx(b"grpl", &p228_group(b"altr", 1, &[2], &[])),
                "group_id collides with item_ID",
            ),
            (
                bx(b"grpl", &p228_group(b"altr", 100, &[1, 1], &[])),
                "duplicate entity in one group",
            ),
            (
                bx(b"grpl", &p228_group(b"altr", 100, &[], &[])),
                "empty entity group",
            ),
            (
                bx(b"grpl", &p228_group(b"ster", 100, &[1], &[])),
                "ster group of one",
            ),
            (
                bx(b"grpl", &p228_group(b"ster", 100, &[1, 2, 3], &[])),
                "ster group of three",
            ),
            (
                bx(b"grpl", &bx(b"altr", &truncated)),
                "truncated entity list",
            ),
            (
                bx(b"grpl", &bx(b"altr", &[0, 0, 0])),
                "truncated group header",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof228_heif_derived_payload_exact_length() {
        // A grid payload is exactly its header; an iovl
        // payload is its header plus one signed offset
        // pair per dimg input, in reference order. The
        // derived read ran before the iref walk and only
        // required the header, so trailing grid bytes and
        // an overlay missing its layer offsets (or
        // carrying extra ones) were accepted as bounded
        // canvases no decoder composes that way.
        let grid_items = [
            (1u16, b"grid" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"hvc1", 1),
        ];
        let grid_iref = e_iref(0, &[(b"dimg", 1, &[2, 3])]);
        let build_grid = |payload: &[u8]| -> Vec<u8> {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] =
                &[(1, 0, 0, &[(u32::MAX, payload.len() as u32)])];
            p_heic(
                &grid_items,
                None,
                Some(&grid_iref),
                &[],
                &ispe(512, 512),
                &[],
                Some(iloc),
                payload,
            )
        };
        let grid = grid_payload(1, 1, 2, 1024, 512);
        assert!(
            cover_from("image/heic", &build_grid(&grid)).is_some(),
            "exact grid payload"
        );
        let mut grid_trailing = grid.clone();
        grid_trailing.extend_from_slice(b"trailing");
        assert!(
            cover_from("image/heic", &build_grid(&grid_trailing)).is_none(),
            "grid payload with trailing bytes"
        );
        // Overlay over two inputs, 32-bit fields: header
        // 18 bytes + two offset pairs of 8 bytes.
        let iovl_items = [
            (1u16, b"iovl" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"hvc1", 1),
        ];
        let iovl_iref = e_iref(0, &[(b"dimg", 1, &[2, 3])]);
        let mut iovl = vec![0u8, 1];
        iovl.extend_from_slice(&[0; 8]);
        iovl.extend_from_slice(&800u32.to_be_bytes());
        iovl.extend_from_slice(&600u32.to_be_bytes());
        let build_iovl = |payload: &[u8]| -> Vec<u8> {
            let iloc: &[(u16, u16, u16, &[(u32, u32)])] =
                &[(1, 0, 0, &[(u32::MAX, payload.len() as u32)])];
            p_heic(
                &iovl_items,
                None,
                Some(&iovl_iref),
                &[],
                &ispe(800, 600),
                &[],
                Some(iloc),
                payload,
            )
        };
        let mut iovl_exact = iovl.clone();
        iovl_exact.extend_from_slice(&[0; 16]); // two offset pairs
        assert!(
            cover_from("image/heic", &build_iovl(&iovl_exact)).is_some(),
            "exact iovl payload"
        );
        assert!(
            cover_from("image/heic", &build_iovl(&iovl)).is_none(),
            "iovl payload missing layer offsets"
        );
        let mut iovl_one_pair = iovl.clone();
        iovl_one_pair.extend_from_slice(&[0; 8]);
        assert!(
            cover_from("image/heic", &build_iovl(&iovl_one_pair)).is_none(),
            "iovl payload with one of two offset pairs"
        );
        let mut iovl_extra = iovl_exact.clone();
        iovl_extra.extend_from_slice(&[0; 8]);
        assert!(
            cover_from("image/heic", &build_iovl(&iovl_extra)).is_none(),
            "iovl payload with an extra offset pair"
        );
        // 16-bit fields: header 14 + two pairs of 4.
        let mut iovl16 = vec![0u8, 0];
        iovl16.extend_from_slice(&[0; 8]);
        iovl16.extend_from_slice(&800u16.to_be_bytes());
        iovl16.extend_from_slice(&600u16.to_be_bytes());
        iovl16.extend_from_slice(&[0; 8]);
        assert!(
            cover_from("image/heic", &build_iovl(&iovl16)).is_some(),
            "exact 16-bit iovl payload"
        );
    }
    // ---- proof229 seeded helpers ----
    /// Raw iloc v1 with an index field: entries are
    /// (item, construction, (extent_index, offset, length)
    /// extents). An offset of `u32::MAX - n` means
    /// mdat_payload + n.
    fn p229_iloc(entries: &[(u16, u16, &[(u32, u32, u32)])], mdat_at: u32) -> Vec<u8> {
        let mut body = vec![1u8, 0, 0, 0];
        body.push(0x44);
        body.push(0x04); // index_size=4
        body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for (id, construction, extents) in entries {
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&construction.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&(extents.len() as u16).to_be_bytes());
            for (index, offset, length) in *extents {
                let offset = if *offset > u32::MAX - 1024 {
                    mdat_at + (u32::MAX - offset)
                } else {
                    *offset
                };
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&offset.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
            }
        }
        bx(b"iloc", &body)
    }
    fn p229_heic(
        items: &[(u16, &[u8; 4], u8)],
        iref: Option<&[u8]>,
        extra: &[u8],
        entries: &[(u16, u16, &[(u32, u32, u32)])],
        mdat: &[u8],
    ) -> Vec<u8> {
        let make = |mdat_at: u32| -> Vec<u8> {
            let mut all_extra = extra.to_vec();
            all_extra.extend_from_slice(&p229_iloc(entries, mdat_at));
            p_heic(
                items,
                None,
                iref,
                &all_extra,
                &ispe(640, 480),
                &[],
                None,
                mdat,
            )
        };
        let probe = make(0);
        let mdat_at = p226_find(&probe, b"mdat") + 4;
        make(mdat_at)
    }

    #[test]
    fn proof229_heif_construction2_resolved() {
        // Construction method 2 (item offset) was refused
        // outright. It is resolvable: extent_index is
        // 1-based into the item's 'iloc' item references,
        // and extent_offset/length slice the referenced
        // item's located payload. A slice inside a located
        // carrier is the same bytes a decoder reads; a
        // slice past the carrier, an index naming no
        // reference, a reference cycle, or a reference on
        // a non-item-offset item is not.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let iref = e_iref(0, &[(b"iloc", 1, &[2])]);
        let ok: &[(u16, u16, &[(u32, u32, u32)])] =
            &[(2, 0, &[(1, u32::MAX, 9)]), (1, 2, &[(1, 2, 4)])];
        assert!(
            cover_from(
                "image/heic",
                &p229_heic(&items, Some(&iref), &[], ok, b"hevc-data")
            )
            .is_some(),
            "construction 2 slice of located carrier"
        );
        // A grid payload carried by another item, read
        // through construction 2, bounds the canvas.
        let grid_items = [
            (1u16, b"grid" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"hvc1", 1),
            (4, b"hvc1", 1),
        ];
        let grid = grid_payload(0, 1, 2, 1024, 512);
        let grid_iref = e_iref(0, &[(b"dimg", 1, &[2, 3]), (b"iloc", 1, &[4])]);
        let grid_entries: &[(u16, u16, &[(u32, u32, u32)])] =
            &[(4, 0, &[(1, u32::MAX, 8)]), (1, 2, &[(1, 0, 8)])];
        assert!(
            cover_from(
                "image/heic",
                &p229_heic(&grid_items, Some(&grid_iref), &[], grid_entries, &grid)
            )
            .is_some(),
            "grid payload via construction 2"
        );
        // Chained item offsets resolve to the file payload.
        let chain_iref = e_iref(0, &[(b"iloc", 1, &[2]), (b"iloc", 2, &[3])]);
        let chain_items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"hvc1", 0),
        ];
        let chain: &[(u16, u16, &[(u32, u32, u32)])] = &[
            (3, 0, &[(1, u32::MAX, 9)]),
            (2, 2, &[(1, 0, 9)]),
            (1, 2, &[(1, 1, 4)]),
        ];
        assert!(
            cover_from(
                "image/heic",
                &p229_heic(&chain_items, Some(&chain_iref), &[], chain, b"hevc-data")
            )
            .is_some(),
            "chained construction 2"
        );
        // A slice spanning the carrier's two extents, and a
        // carrier located in idat, both resolve.
        let spanning: &[(u16, u16, &[(u32, u32, u32)])] = &[
            (2, 0, &[(1, u32::MAX, 4), (1, u32::MAX - 4, 5)]),
            (1, 2, &[(1, 2, 5)]),
        ];
        assert!(
            cover_from(
                "image/heic",
                &p229_heic(&items, Some(&iref), &[], spanning, b"hevc-data")
            )
            .is_some(),
            "construction 2 spanning carrier extents"
        );
        let idat = bx(b"idat", b"hevc-data");
        let idat_carrier: &[(u16, u16, &[(u32, u32, u32)])] =
            &[(2, 1, &[(1, 0, 9)]), (1, 2, &[(1, 0, 9)])];
        assert!(
            cover_from(
                "image/heic",
                &p229_heic(&items, Some(&iref), &idat, idat_carrier, b"hevc-data")
            )
            .is_some(),
            "construction 2 into idat carrier"
        );
        // Refused forms.
        let cycle_iref = e_iref(0, &[(b"iloc", 1, &[2]), (b"iloc", 2, &[1])]);
        for (iref_opt, entries, label) in [
            (
                Some(&iref),
                &[
                    (2u16, 0u16, &[(1u32, u32::MAX, 9)][..]),
                    (1, 2, &[(2, 0, 4)][..]),
                ][..],
                "extent_index past iloc references",
            ),
            (
                None,
                &[
                    (2u16, 0u16, &[(1u32, u32::MAX, 9)][..]),
                    (1, 2, &[(1, 0, 4)][..]),
                ][..],
                "construction 2 with no iloc reference",
            ),
            (
                Some(&iref),
                &[
                    (2u16, 0u16, &[(1u32, u32::MAX, 9)][..]),
                    (1, 2, &[(1, 5, 9)][..]),
                ][..],
                "slice past carrier payload",
            ),
            (
                Some(&iref),
                &[(1u16, 2u16, &[(1u32, 0, 4)][..])][..],
                "carrier has no located payload",
            ),
            (
                Some(&iref),
                &[
                    (2u16, 0u16, &[(1u32, u32::MAX, 9)][..]),
                    (1, 0, &[(1, u32::MAX, 9)][..]),
                ][..],
                "iloc reference on file-offset item",
            ),
            (
                Some(&cycle_iref),
                &[(1u16, 2u16, &[(1u32, 0, 4)][..]), (2, 2, &[(1, 0, 4)][..])][..],
                "iloc reference cycle",
            ),
            (
                Some(&iref),
                &[
                    (2u16, 0u16, &[(1u32, u32::MAX, 9)][..]),
                    (1, 2, &[(1, 0, 6), (1, 4, 5)][..]),
                ][..],
                "overlapping construction 2 extents",
            ),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p229_heic(&items, iref_opt.map(|v| &v[..]), &[], entries, b"hevc-data")
                )
                .is_none(),
                "{label}"
            );
        }
        // No index field at all (index_size 0, the p_heic
        // table): extent_index 1 is implied, naming the
        // first 'iloc' reference as carrier (corrected
        // in proof230; this once refused the form).
        let no_index: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(2, 0, 0, &[(u32::MAX, 9)]), (1, 2, 0, &[(0, 4)])];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &items,
                    None,
                    Some(&iref),
                    &[],
                    &ispe(640, 480),
                    &[],
                    Some(no_index),
                    b"hevc-data",
                )
            )
            .is_some(),
            "construction 2 with implied extent_index 1"
        );
    }

    #[test]
    fn proof229_heif_grpl_entity_and_per_type() {
        // proof228 pinned group_id collisions, altr reuse
        // and the ster pair count. Still open: the 0
        // sentinel as group/entity, a group containing
        // itself or a containment cycle, a one-entity
        // 'altr' (alternatives to nothing), metadata or
        // hidden entities in roles that display them, an
        // entity in two 'ster' pairs, an empty grpl, and
        // nonzero version/flags on the defined grouping
        // types. An unknown grouping type stays inert
        // (decoders ignore it) and a group may contain a
        // group acyclically.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let group = |kind: &[u8; 4], vf: u32, id: u32, entities: &[u32]| -> Vec<u8> {
            let mut body = vf.to_be_bytes().to_vec();
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&(entities.len() as u32).to_be_bytes());
            for entity in entities {
                body.extend_from_slice(&entity.to_be_bytes());
            }
            bx(kind, &body)
        };
        let unknown = bx(b"grpl", &group(b"zzzz", 0x0102_0304, 100, &[1, 2]));
        assert!(
            cover_from("image/heic", &p226_heic(&unknown, ok)).is_some(),
            "unknown grouping type inert"
        );
        let four = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"hvc1", 0),
            (4, b"hvc1", 0),
        ];
        let mut nested = group(b"ster", 0, 100, &[1, 2]);
        nested.extend_from_slice(&group(b"altr", 0, 101, &[100, 4]));
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &four,
                    None,
                    None,
                    &bx(b"grpl", &nested),
                    &ispe(640, 480),
                    &[],
                    Some(ok),
                    b"hevc-data",
                )
            )
            .is_some(),
            "altr group containing a ster group"
        );
        let mut cycle = group(b"altr", 0, 100, &[101, 1]);
        cycle.extend_from_slice(&group(b"altr", 0, 101, &[100, 2]));
        let mut ster_reuse = group(b"ster", 0, 100, &[1, 2]);
        ster_reuse.extend_from_slice(&group(b"ster", 0, 101, &[1, 3]));
        for (extra, label) in [
            (bx(b"grpl", &group(b"altr", 0, 0, &[1, 2])), "group_id 0"),
            (bx(b"grpl", &group(b"altr", 0, 100, &[1, 0])), "entity_id 0"),
            (
                bx(b"grpl", &group(b"altr", 0, 100, &[100, 1])),
                "group contains itself",
            ),
            (bx(b"grpl", &cycle), "group containment cycle"),
            (
                bx(b"grpl", &group(b"altr", 0, 100, &[1])),
                "altr group of one",
            ),
            (
                bx(b"grpl", &group(b"altr", 0, 100, &[1, 3])),
                "altr entity is Exif metadata",
            ),
            (
                bx(b"grpl", &group(b"ster", 0, 100, &[1, 3])),
                "ster entity is Exif metadata",
            ),
            (bx(b"grpl", &[]), "empty grpl"),
            (
                bx(b"grpl", &group(b"altr", 0x0100_0000, 100, &[1, 2])),
                "altr version nonzero",
            ),
            (
                bx(b"grpl", &group(b"ster", 1, 100, &[1, 2])),
                "ster flags nonzero",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
        for (extra, label) in [(bx(b"grpl", &ster_reuse), "entity in two ster groups")] {
            assert!(
                cover_from(
                    "image/heic",
                    &p_heic(
                        &four,
                        None,
                        None,
                        &extra,
                        &ispe(640, 480),
                        &[],
                        Some(ok),
                        b"hevc-data",
                    )
                )
                .is_none(),
                "{label}"
            );
        }
        // A hidden entity is not a displayed stereo view.
        let hidden = [(1u16, b"hvc1" as &[u8; 4], 0u8), (2, b"hvc1", 1)];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &hidden,
                    None,
                    None,
                    &bx(b"grpl", &group(b"ster", 0, 100, &[1, 2])),
                    &ispe(640, 480),
                    &[],
                    Some(ok),
                    b"hevc-data",
                )
            )
            .is_none(),
            "ster entity hidden"
        );
    }

    #[test]
    fn proof229_heif_ipro_and_meta_singletons() {
        // 'ipro' (item protection) was ignored entirely:
        // a duplicate, a protection_count disagreeing with
        // its 'sinf' children, or a sinf with no/duplicate
        // 'frma'/'schm' rode along. One exact ipro stays
        // accepted (a nonzero infe protection index is
        // still refused, proof228: the payload is not
        // readable coded data). A second top-level 'ftyp'
        // likewise describes a second file, not this one.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let frma = bx(b"frma", b"hvc1");
        let schm = |flags: u8| -> Vec<u8> {
            let mut body = vec![0u8, 0, 0, flags];
            body.extend_from_slice(b"cenc");
            body.extend_from_slice(&0x0001_0000u32.to_be_bytes());
            bx(b"schm", &body)
        };
        let sinf = |children: &[u8]| bx(b"sinf", children);
        let ipro = |vf: u32, count: u16, children: &[u8]| -> Vec<u8> {
            let mut body = vf.to_be_bytes().to_vec();
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(children);
            bx(b"ipro", &body)
        };
        let mut good_sinf_children = frma.clone();
        good_sinf_children.extend_from_slice(&schm(0));
        // proof231: a cenc scheme states its defaults in
        // an exact schi/tenc, so the good form carries one.
        good_sinf_children.extend_from_slice(&bx(
            b"schi",
            &bx(
                b"tenc",
                &[
                    0, 0, 0, 0, 0, 1, 8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                ],
            ),
        ));
        let good = ipro(0, 1, &sinf(&good_sinf_children));
        assert!(
            cover_from("image/heic", &p226_heic(&good, ok)).is_some(),
            "single exact ipro"
        );
        let mut dup_ipro = good.clone();
        dup_ipro.extend_from_slice(&good);
        let mut dup_frma = frma.clone();
        dup_frma.extend_from_slice(&frma);
        let mut dup_schm_children = frma.clone();
        dup_schm_children.extend_from_slice(&schm(0));
        dup_schm_children.extend_from_slice(&schm(0));
        let mut bad_schm_children = frma.clone();
        bad_schm_children.extend_from_slice(&schm(2));
        for (extra, label) in [
            (dup_ipro, "duplicate ipro"),
            (ipro(0x0100_0000, 1, &sinf(&frma)), "ipro version nonzero"),
            (ipro(1, 1, &sinf(&frma)), "ipro flags nonzero"),
            (ipro(0, 0, &[]), "ipro protection_count 0"),
            (ipro(0, 2, &sinf(&frma)), "ipro count past sinf children"),
            (
                ipro(0, 1, &{
                    let mut two = sinf(&frma);
                    two.extend_from_slice(&sinf(&frma));
                    two
                }),
                "ipro count short of sinf children",
            ),
            (
                ipro(0, 1, &bx(b"free", b"planted!")),
                "ipro child is not sinf",
            ),
            (ipro(0, 1, &sinf(&schm(0))), "sinf with no frma"),
            (ipro(0, 1, &sinf(&dup_frma)), "sinf with duplicate frma"),
            (ipro(0, 1, &sinf(&bx(b"frma", b"hvc"))), "frma not a fourcc"),
            (
                ipro(0, 1, &sinf(&dup_schm_children)),
                "sinf with duplicate schm",
            ),
            (
                ipro(0, 1, &sinf(&bad_schm_children)),
                "schm reserved flag bits",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
        let mut second_ftyp = p226_heic(&[], ok);
        second_ftyp.extend_from_slice(&bx(b"ftyp", b"heic\0\0\0\0heic"));
        assert!(
            cover_from("image/heic", &second_ftyp).is_none(),
            "second top-level ftyp"
        );
    }

    #[test]
    fn proof229_heif_iden_tmap_sato_payload_exact() {
        // 'iden' has no item data of its own (its data is
        // its one dimg input), so a located payload for it
        // is a form no decoder reads. 'tmap'/'sato' are
        // the opposite: their derivation parameters are
        // the item data (tmap: a version-0 ToneMapImage
        // body over exactly two dimg inputs, base then
        // gain map; sato: version/reserved/bit-depth
        // byte, token_count, then that many tokens), so a
        // payload-less tmap/sato, a wrong tmap input
        // count, or a malformed header fails closed.
        // (proof224's payload-less tmap/sato fixtures are
        // corrected to this form there.)
        let build = |derived_type: &[u8; 4],
                     dimg: &[u32],
                     iloc: Option<&[(u16, u16, u16, &[(u32, u32)])]>,
                     mdat: &[u8]|
         -> Vec<u8> {
            let items = [
                (1u16, b"hvc1" as &[u8; 4], 0u8),
                (2, derived_type, 0),
                (3, b"hvc1", 1),
                (4, b"hvc1", 1),
            ];
            let iref = e_iref(0, &[(b"dimg", 2, dimg)]);
            p_heic(
                &items,
                None,
                Some(&iref),
                &[],
                &ispe(640, 480),
                &[],
                iloc,
                mdat,
            )
        };
        // Exact bodies (proof230 helpers): a 62-byte
        // GainMapMetadata tmap and a 9-byte sato.
        let payload: &[u8] = &[0, 1, 0, 0, 0, 0, 0, 0, 0];
        let tmap_payload = p230_tmap_payload(false);
        let sato_payload = p230_sato_payload();
        let mut bad_tmap_version = tmap_payload.clone();
        bad_tmap_version[0] = 1;
        let with_payload: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (2, 0, 0, &[(u32::MAX, 8)])];
        let with_tmap: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (2, 0, 0, &[(u32::MAX, 62)])];
        let with_sato: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (2, 0, 0, &[(u32::MAX, 9)])];
        let no_payload: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let empty_entry: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, 9)]), (2, 0, 0, &[])];
        assert!(
            cover_from(
                "image/heic",
                &build(b"iden", &[1], Some(no_payload), payload)
            )
            .is_some(),
            "iden with no payload"
        );
        assert!(
            cover_from(
                "image/heic",
                &build(b"tmap", &[1, 3], Some(with_tmap), &tmap_payload)
            )
            .is_some(),
            "tmap version-0 payload, two inputs"
        );
        assert!(
            cover_from(
                "image/heic",
                &build(b"sato", &[1, 3], Some(with_sato), &sato_payload)
            )
            .is_some(),
            "sato header plus tokens"
        );
        for (derived_type, dimg, iloc, mdat, label) in [
            (
                b"iden" as &[u8; 4],
                &[1u32][..],
                Some(with_payload),
                payload,
                "iden with a located payload",
            ),
            (
                b"tmap",
                &[1, 3][..],
                Some(no_payload),
                &tmap_payload[..],
                "tmap with no payload entry",
            ),
            (
                b"tmap",
                &[1, 3][..],
                Some(empty_entry),
                &tmap_payload[..],
                "tmap with an empty payload entry",
            ),
            (
                b"tmap",
                &[1][..],
                Some(with_tmap),
                &tmap_payload[..],
                "tmap with one dimg input",
            ),
            (
                b"tmap",
                &[1, 3, 4][..],
                Some(with_tmap),
                &tmap_payload[..],
                "tmap with three dimg inputs",
            ),
            (
                b"tmap",
                &[1, 3][..],
                Some(with_tmap),
                &bad_tmap_version[..],
                "tmap version byte nonzero",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(no_payload),
                &sato_payload[..],
                "sato with no payload entry",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(empty_entry),
                &sato_payload[..],
                "sato with an empty payload entry",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(with_sato),
                &[1u8, 0, 0, 0, 0, 0, 0, 0, 0][..],
                "sato token_count 0",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(with_sato),
                &[1u8, 9, 0, 0, 0, 0, 0, 0, 0][..],
                "sato payload shorter than its tokens",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(with_sato),
                &[0x41u8, 5, 0, 0, 0, 0, 0, 0, 0][..],
                "sato version bits nonzero",
            ),
            (
                b"sato",
                &[1, 3][..],
                Some(with_sato),
                &[0x05u8, 5, 0, 0, 0, 0, 0, 0, 0][..],
                "sato reserved bits nonzero",
            ),
        ] {
            assert!(
                cover_from("image/heic", &build(derived_type, dimg, iloc, mdat)).is_none(),
                "{label}"
            );
        }
    }
    // ---- proof230 seeded helpers ----
    /// A defined single-channel `tmap` body: version byte
    /// 0, then ISO 21496-1 GainMapMetadata (minimum/
    /// writer version, flags, base/alternate headroom
    /// rationals, one channel of min/max/gamma/base-
    /// offset/alternate-offset rationals). 62 bytes;
    /// multi-channel (flags bit 7) carries three channel
    /// sets, 142 bytes.
    fn p230_tmap_payload(multi: bool) -> Vec<u8> {
        let mut body = vec![0u8]; // ToneMapImage version
        body.extend_from_slice(&0u16.to_be_bytes()); // minimum_version
        body.extend_from_slice(&0u16.to_be_bytes()); // writer_version
        body.push(if multi { 0xC0 } else { 0x40 }); // flags
        let uq = |body: &mut Vec<u8>, num: u32, den: u32| {
            body.extend_from_slice(&num.to_be_bytes());
            body.extend_from_slice(&den.to_be_bytes());
        };
        let sq = |body: &mut Vec<u8>, num: i32, den: u32| {
            body.extend_from_slice(&num.to_be_bytes());
            body.extend_from_slice(&den.to_be_bytes());
        };
        uq(&mut body, 0, 1); // base_hdr_headroom
        uq(&mut body, 1, 1); // alternate_hdr_headroom
        for _ in 0..if multi { 3 } else { 1 } {
            sq(&mut body, -1, 1); // gain_map_min
            sq(&mut body, 2, 1); // gain_map_max
            uq(&mut body, 1, 1); // gamma
            sq(&mut body, 1, 64); // base_offset
            sq(&mut body, 1, 64); // alternate_offset
        }
        body
    }
    /// The canonical 8b+8b `sato` expression at 16-bit
    /// intermediate precision: 256 * in1 + in2.
    fn p230_sato_payload() -> Vec<u8> {
        vec![1, 5, 1, 0, 1, 0, 130, 2, 128]
    }
    /// HEIC whose item 2 is a derived item of the given
    /// type over the given dimg inputs, locating exactly
    /// `payload` at the mdat start (item 1 coded there
    /// too; shared extents are legitimate).
    fn p230_derived(derived_type: &[u8; 4], dimg: &[u32], payload: &[u8]) -> Vec<u8> {
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, derived_type, 0),
            (3, b"hvc1", 1),
            (4, b"hvc1", 1),
        ];
        let iref = e_iref(0, &[(b"dimg", 2, dimg)]);
        let mut mdat = payload.to_vec();
        mdat.resize(mdat.len().max(9), 0);
        let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[
            (1, 0, 0, &[(u32::MAX, 9)]),
            (2, 0, 0, &[(u32::MAX, payload.len() as u32)]),
        ];
        p_heic(
            &items,
            None,
            Some(&iref),
            &[],
            &ispe(640, 480),
            &[],
            Some(iloc),
            &mdat,
        )
    }

    #[test]
    fn proof230_heif_tmap_gainmap_body_exact() {
        // proof229 pinned only the version byte: a tmap
        // body of any length/content passed. The body is
        // exactly a version-0 ToneMapImage wrapping an
        // ISO 21496-1 GainMapMetadata: minimum_version 0,
        // reserved flag bits zero, headroom rationals
        // with nonzero denominators and unequal values,
        // and 1 or 3 channel sets (by the multi-channel
        // flag) of min/max/gamma/offsets with nonzero
        // denominators, min <= max, gamma > 0, offsets
        // nonnegative, consumed whole.
        for multi in [false, true] {
            assert!(
                cover_from(
                    "image/heic",
                    &p230_derived(b"tmap", &[1, 3], &p230_tmap_payload(multi))
                )
                .is_some(),
                "exact tmap body multi={multi}"
            );
        }
        let good = p230_tmap_payload(false);
        let mut cases: Vec<(Vec<u8>, &str)> = vec![
            (good[..61].to_vec(), "tmap body truncated"),
            (
                {
                    let mut v = good.clone();
                    v.push(0);
                    v
                },
                "tmap body trailing byte",
            ),
            (
                p230_tmap_payload(true)[..62].to_vec(),
                "multi flag, one channel",
            ),
            (
                {
                    let mut v = p230_tmap_payload(true);
                    v[5] = 0x40;
                    v
                },
                "single flag, three channels",
            ),
        ];
        // (offset, replacement bytes, label)
        for (at, bytes, label) in [
            (1usize, &[0u8, 1][..], "minimum_version nonzero"),
            (5, &[0x41][..], "reserved flag bit set"),
            (10, &[0, 0, 0, 0][..], "base headroom denominator 0"),
            (14, &[0, 0, 0, 0][..], "headrooms equal"),
            (18, &[0, 0, 0, 0][..], "alternate headroom denominator 0"),
            (22, &[0, 0, 0, 3][..], "gain_map_min above max"),
            (26, &[0, 0, 0, 0][..], "gain_map_min denominator 0"),
            (38, &[0, 0, 0, 0][..], "gamma numerator 0"),
            (42, &[0, 0, 0, 0][..], "gamma denominator 0"),
            (46, &[0xFF, 0xFF, 0xFF, 0xFF][..], "base_offset negative"),
            (50, &[0, 0, 0, 0][..], "base_offset denominator 0"),
            (
                54,
                &[0xFF, 0xFF, 0xFF, 0xFF][..],
                "alternate_offset negative",
            ),
        ] {
            let mut v = good.clone();
            v[at..at + bytes.len()].copy_from_slice(bytes);
            cases.push((v, label));
        }
        for (payload, label) in cases {
            assert!(
                cover_from("image/heic", &p230_derived(b"tmap", &[1, 3], &payload)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof230_heif_sato_token_stack_exact() {
        // proof229 pinned only header/token_count and a
        // minimum length. The payload is exactly a
        // SampleTransform: token 0 is a constant of
        // 1<<(bit_depth+3) bits, tokens 1..=32 name a
        // dimg input (at most reference_count), 64..=67
        // are unary and 128..=137 binary operators, all
        // other tokens are reserved; the postfix stack
        // never underflows and ends with exactly one
        // value, and no byte trails the tokens.
        assert!(
            cover_from(
                "image/heic",
                &p230_derived(b"sato", &[1, 3], &p230_sato_payload())
            )
            .is_some(),
            "256*in1+in2 sato"
        );
        // proof231: every dimg input must be used, so
        // these single-input expressions name one input
        // (the constant names none, over one input it
        // would leave that input unused).
        for (inputs, payload, label) in [
            (&[1u32][..], &[0u8, 2, 1, 64][..], "unary negation of in1"),
            (
                &[1u32][..],
                &[3u8, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 7, 128][..],
                "64-bit constant plus in1",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p230_derived(b"sato", inputs, payload)).is_some(),
                "{label}"
            );
        }
        for (payload, label) in [
            (&[0u8, 1, 33][..], "reserved token 33"),
            (&[0u8, 2, 1, 68][..], "reserved token 68"),
            (&[0u8, 3, 1, 2, 138][..], "reserved token 138"),
            (&[0u8, 1, 3][..], "sample token past dimg inputs"),
            (&[0u8, 1, 128][..], "binary operator stack underflow"),
            (&[0u8, 2, 1, 128][..], "binary operator one operand"),
            (&[0u8, 1, 64][..], "unary operator stack underflow"),
            (&[0u8, 2, 1, 2][..], "final stack holds two values"),
            (&[0u8, 1, 1, 0][..], "trailing byte after tokens"),
            (&[1u8, 1, 0, 7][..], "16-bit constant truncated"),
            (&[0u8, 3, 1, 2][..], "token_count past payload"),
        ] {
            assert!(
                cover_from("image/heic", &p230_derived(b"sato", &[1, 3], payload)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof230_heif_construction2_index_size_zero_default() {
        // ISOBMFF: extent_index is 1-based into the
        // item's 'iloc' references, and "if index_size
        // is 0, then the value 1 is implied" — proof229
        // refused that form as unverifiable; it names
        // the first (here only needed) carrier exactly.
        // No 'iloc' reference at all, or a slice past
        // the implied carrier, still fails closed.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"hvc1", 0),
        ];
        let iref = e_iref(0, &[(b"iloc", 1, &[2, 3])]);
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[
            (2, 0, 0, &[(u32::MAX, 9)]),
            (3, 0, 0, &[(u32::MAX, 9)]),
            (1, 2, 0, &[(0, 4)]),
        ];
        assert!(
            cover_from(
                "image/heic",
                &p_heic(
                    &items,
                    None,
                    Some(&iref),
                    &[],
                    &ispe(640, 480),
                    &[],
                    Some(ok),
                    b"hevc-data",
                )
            )
            .is_some(),
            "index_size 0 implies extent_index 1"
        );
        let past: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(2, 0, 0, &[(u32::MAX, 9)]), (1, 2, 0, &[(5, 9)])];
        for (iref_opt, entries, label) in [
            (None, ok, "index_size 0, no iloc reference"),
            (Some(&iref), past, "index_size 0, slice past carrier"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p_heic(
                        &items,
                        None,
                        iref_opt.map(|v| &v[..]),
                        &[],
                        &ispe(640, 480),
                        &[],
                        Some(entries),
                        b"hevc-data",
                    )
                )
                .is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof230_heif_grpl_pymd_brst_entity_types() {
        // 'pymd' (image pyramid) and 'brst' (burst) are
        // defined grouping types like altr/ster, not
        // unknown inert ones: version/flags zero, at
        // least two entities (pyramid layers / burst
        // captures), and no metadata entity filling a
        // displayed-image role.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let group = |kind: &[u8; 4], vf: u32, entities: &[u32]| -> Vec<u8> {
            let mut body = vf.to_be_bytes().to_vec();
            body.extend_from_slice(&100u32.to_be_bytes());
            body.extend_from_slice(&(entities.len() as u32).to_be_bytes());
            for entity in entities {
                body.extend_from_slice(&entity.to_be_bytes());
            }
            bx(b"grpl", &bx(kind, &body))
        };
        for kind in [b"pymd" as &[u8; 4], b"brst"] {
            assert!(
                cover_from("image/heic", &p226_heic(&group(kind, 0, &[1, 2]), ok)).is_some(),
                "{kind:?} group of two images"
            );
            for (extra, label) in [
                (group(kind, 0x0100_0000, &[1, 2]), "version nonzero"),
                (group(kind, 1, &[1, 2]), "flags nonzero"),
                (group(kind, 0, &[1]), "group of one"),
                (group(kind, 0, &[1, 3]), "Exif metadata entity"),
            ] {
                assert!(
                    cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                    "{kind:?} {label}"
                );
            }
        }
    }

    #[test]
    fn proof230_heif_ipro_schi_exact() {
        // proof229 exacted ipro/sinf/frma/schm counts,
        // but a 'schi' was any box soup: empty, present
        // with no 'schm' naming its scheme, or holding
        // duplicate child types, and unknown 'sinf'
        // children rode along. A schm scheme_type of
        // zero and a scheme URI with bytes after its
        // NUL likewise name no scheme a reader agrees on.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let frma = bx(b"frma", b"hvc1");
        let schm = |scheme: &[u8; 4], uri: &[u8]| -> Vec<u8> {
            let mut body = vec![0u8, 0, 0, if uri.is_empty() { 0 } else { 1 }];
            body.extend_from_slice(scheme);
            body.extend_from_slice(&0x0001_0000u32.to_be_bytes());
            body.extend_from_slice(uri);
            bx(b"schm", &body)
        };
        let ipro = |sinf_children: &[u8]| -> Vec<u8> {
            let mut body = 0u32.to_be_bytes().to_vec();
            body.extend_from_slice(&1u16.to_be_bytes());
            body.extend_from_slice(&bx(b"sinf", sinf_children));
            bx(b"ipro", &body)
        };
        let schi = bx(
            b"schi",
            &bx(
                b"tenc",
                &[
                    0, 0, 0, 0, 0, 1, 8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                ],
            ),
        );
        let mut good = frma.clone();
        good.extend_from_slice(&schm(b"cenc", b""));
        good.extend_from_slice(&schi);
        assert!(
            cover_from("image/heic", &p226_heic(&ipro(&good), ok)).is_some(),
            "sinf with frma/schm/schi"
        );
        let mut empty_schi = frma.clone();
        empty_schi.extend_from_slice(&schm(b"cenc", b""));
        empty_schi.extend_from_slice(&bx(b"schi", &[]));
        let mut schi_no_schm = frma.clone();
        schi_no_schm.extend_from_slice(&schi);
        let mut unknown_child = good.clone();
        unknown_child.extend_from_slice(&bx(b"free", b"planted!"));
        let mut dup_schi_child = frma.clone();
        dup_schi_child.extend_from_slice(&schm(b"cenc", b""));
        let mut two_tenc = bx(
            b"tenc",
            &[
                0, 0, 0, 0, 0, 1, 8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            ],
        );
        two_tenc.extend_from_slice(&bx(
            b"tenc",
            &[
                0, 0, 0, 0, 0, 1, 8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            ],
        ));
        dup_schi_child.extend_from_slice(&bx(b"schi", &two_tenc));
        let mut bad_uri = frma.clone();
        bad_uri.extend_from_slice(&schm(b"cenc", b"a\0b\0"));
        let mut zero_scheme = frma.clone();
        zero_scheme.extend_from_slice(&schm(&[0, 0, 0, 0], b""));
        for (children, label) in [
            (empty_schi, "empty schi"),
            (schi_no_schm, "schi with no schm"),
            (unknown_child, "unknown sinf child"),
            (dup_schi_child, "duplicate schi child type"),
            (bad_uri, "schm URI bytes after NUL"),
            (zero_scheme, "schm scheme_type zero"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&ipro(&children), ok)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof230_heif_meta_xml_bxml_keys_singletons() {
        // 'xml '/'bxml' (MPEG-7 metadata) and 'keys'
        // (metadata key table) in meta were ignored
        // entirely: duplicates, nonzero version/flags,
        // and empty/malformed bodies rode along. Each
        // is a singleton full box; xml/bxml carry a
        // non-empty body, and a keys entry_count matches
        // its exact (size, namespace, name) entries.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let keys = |vf: u32, count: u32, entries: &[u8]| -> Vec<u8> {
            let mut body = vf.to_be_bytes().to_vec();
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(entries);
            bx(b"keys", &body)
        };
        let entry = |namespace: &[u8; 4], name: &[u8]| -> Vec<u8> {
            let mut entry = ((8 + name.len()) as u32).to_be_bytes().to_vec();
            entry.extend_from_slice(namespace);
            entry.extend_from_slice(name);
            entry
        };
        let good_keys = keys(0, 1, &entry(b"mdta", b"com.example.key"));
        for (extra, label) in [
            (
                bx(b"xml ", &[0, 0, 0, 0, b'<', b'x', b'/', b'>']),
                "single xml",
            ),
            (bx(b"bxml", &[0, 0, 0, 0, 1, 2]), "single bxml"),
            (good_keys.clone(), "single exact keys"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_some(),
                "{label}"
            );
        }
        let dup = |one: &[u8]| -> Vec<u8> {
            let mut v = one.to_vec();
            v.extend_from_slice(one);
            v
        };
        let mut keys_trailing = entry(b"mdta", b"name");
        keys_trailing.extend_from_slice(&[1, 2, 3]);
        for (extra, label) in [
            (
                dup(&bx(b"xml ", &[0, 0, 0, 0, b'<', b'x', b'/', b'>'])),
                "duplicate xml",
            ),
            (dup(&bx(b"bxml", &[0, 0, 0, 0, 1, 2])), "duplicate bxml"),
            (dup(&good_keys), "duplicate keys"),
            (
                bx(b"xml ", &[1, 0, 0, 0, b'<', b'x', b'/', b'>']),
                "xml version nonzero",
            ),
            (bx(b"bxml", &[0, 0, 0, 1, 1, 2]), "bxml flags nonzero"),
            (bx(b"xml ", &[0, 0, 0, 0]), "empty xml body"),
            (bx(b"bxml", &[0, 0, 0, 0]), "empty bxml body"),
            (keys(1, 1, &entry(b"mdta", b"name")), "keys flags nonzero"),
            (
                keys(0, 2, &entry(b"mdta", b"name")),
                "keys count past entries",
            ),
            (
                keys(0, 0, &entry(b"mdta", b"name")),
                "keys count short of entries",
            ),
            (
                keys(0, 1, &entry(&[0, 0, 0, 0], b"name")),
                "keys namespace zero",
            ),
            (keys(0, 1, &entry(b"mdta", b"")), "keys name empty"),
            (keys(0, 1, &keys_trailing), "keys trailing bytes"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }
    // ---- proof231 seeded helpers ----
    fn p231_group(kind: &[u8; 4], gid: u32, entities: &[u32], tail: &[u8]) -> Vec<u8> {
        let mut body = 0u32.to_be_bytes().to_vec();
        body.extend_from_slice(&gid.to_be_bytes());
        body.extend_from_slice(&(entities.len() as u32).to_be_bytes());
        for e in entities {
            body.extend_from_slice(&e.to_be_bytes());
        }
        body.extend_from_slice(tail);
        bx(b"grpl", &bx(kind, &body))
    }
    fn p231_layer(binning: u16, rows: u32, cols: u32) -> Vec<u8> {
        let mut v = binning.to_be_bytes().to_vec();
        v.extend_from_slice(&rows.to_be_bytes());
        v.extend_from_slice(&cols.to_be_bytes());
        v
    }

    #[test]
    fn proof231_heif_pymd_layer_extension_exact() {
        // A pymd extension, when present, is one layer
        // record per entity (binning, tile rows, tile
        // columns), entities ordered lowest to highest
        // resolution so binning strictly falls to 1.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut tail = p231_layer(2, 1, 1);
        tail.extend_from_slice(&p231_layer(1, 2, 2));
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p232_group(b"pymd", 3, 100, &[1, 2], &tail), ok)
            )
            .is_some(),
            "exact pymd layers"
        );
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p231_group(b"pymd", 100, &[1, 2], &[]), ok)
            )
            .is_some(),
            "pymd no extension"
        );
        let mut zero_binning = p231_layer(0, 1, 1);
        zero_binning.extend_from_slice(&p231_layer(1, 1, 1));
        let mut zero_rows = p231_layer(2, 0, 1);
        zero_rows.extend_from_slice(&p231_layer(1, 1, 1));
        let mut flat = p231_layer(1, 1, 1);
        flat.extend_from_slice(&p231_layer(1, 1, 1));
        let mut rising = p231_layer(1, 1, 1);
        rising.extend_from_slice(&p231_layer(2, 1, 1));
        let mut not_base = p231_layer(4, 1, 1);
        not_base.extend_from_slice(&p231_layer(2, 1, 1));
        for (tail, label) in [
            (vec![0u8; 4], "pymd tail not per-layer"),
            (p231_layer(2, 1, 1), "pymd one record two layers"),
            (
                {
                    let mut t = tail.clone();
                    t.push(0);
                    t
                },
                "pymd tail trailing byte",
            ),
            (zero_binning, "pymd binning zero"),
            (zero_rows, "pymd tile rows zero"),
            (flat, "pymd binning not falling"),
            (rising, "pymd binning rising"),
            (not_base, "pymd highest layer binning not 1"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p231_group(b"pymd", 100, &[1, 2], &tail), ok)
                )
                .is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof231_heif_brst_eqiv_stem_semantics() {
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        // brst: a set of burst items, or the single
        // image-sequence track form (entity naming no
        // declared item). Mixing a track entity with
        // items is neither form.
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p231_group(b"brst", 100, &[99], &[]), ok)
            )
            .is_some(),
            "brst single track"
        );
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p231_group(b"brst", 100, &[1, 2], &[]), ok)
            )
            .is_some(),
            "brst items"
        );
        // eqiv: equivalent displayed images (item and/or
        // track entities), at least two, no metadata or
        // hidden entity, an entity in only one eqiv.
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p231_group(b"eqiv", 100, &[1, 99], &[]), ok)
            )
            .is_some(),
            "eqiv item+track"
        );
        // stem: stereo pair plus monoscopic fallback:
        // exactly three displayed images.
        let items4 = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
            (4, b"hvc1", 0),
        ];
        let stem_ok = p_heic(
            &items4,
            None,
            None,
            &p231_group(b"stem", 100, &[1, 2, 4], &[]),
            &ispe(640, 480),
            &[],
            Some(ok),
            b"hevc-data",
        );
        assert!(
            cover_from("image/heic", &stem_ok).is_some(),
            "stem three images"
        );
        let two_eqiv;
        // second group inside same grpl: rebuild manually
        let mut g = Vec::new();
        for (gid, ents) in [(100u32, [1u32, 2]), (101, [2, 99])] {
            let mut body = 0u32.to_be_bytes().to_vec();
            body.extend_from_slice(&gid.to_be_bytes());
            body.extend_from_slice(&2u32.to_be_bytes());
            for e in ents {
                body.extend_from_slice(&e.to_be_bytes());
            }
            g.extend_from_slice(&bx(b"eqiv", &body));
        }
        two_eqiv = bx(b"grpl", &g);
        for (extra, label) in [
            (
                p231_group(b"brst", 100, &[1, 99], &[]),
                "brst item+track mixed",
            ),
            (p231_group(b"brst", 100, &[1], &[]), "brst single item"),
            (p231_group(b"eqiv", 100, &[1], &[]), "eqiv one entity"),
            (p231_group(b"eqiv", 100, &[1, 3], &[]), "eqiv Exif entity"),
            (two_eqiv, "entity in two eqiv groups"),
            (
                p231_group(b"stem", 100, &[1, 2], &[]),
                "stem pair without fallback",
            ),
            (
                p231_group(b"stem", 100, &[1, 2, 3], &[]),
                "stem Exif entity",
            ),
            (
                p231_group(b"stem", 100, &[1, 2, 99, 98], &[]),
                "stem four entities",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof231_heif_colr_pixi_exact_and_singleton() {
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let nclx = bx(b"colr", b"nclx\0\x01\0\x0d\0\x06\x80");
        let icc = |kind: &[u8; 4]| p233_colr(kind, &p233_icc_profile());
        let prof = icc(b"prof");
        let pixi = bx(b"pixi", &[0, 0, 0, 0, 3, 8, 8, 8]);
        let build = |props: &[u8], ipma: &[u8]| {
            p_heic(&items, None, None, &[], props, ipma, Some(ok), b"hevc-data")
        };
        let mut props = ispe(640, 480);
        props.extend_from_slice(&nclx);
        props.extend_from_slice(&prof);
        props.extend_from_slice(&pixi);
        assert!(
            cover_from(
                "image/heic",
                &build(
                    &props,
                    &e_ipma(
                        0,
                        0,
                        &[(1, &[(true, 1), (false, 2), (false, 3), (false, 4)])]
                    )
                )
            )
            .is_some(),
            "nclx+prof+pixi"
        );
        for (bad, label) in [
            (bx(b"colr", b"nclx\0\x01\0\x0d\0\x06"), "nclx truncated"),
            (
                bx(b"colr", b"nclx\0\x01\0\x0d\0\x06\x81"),
                "nclx reserved range bits",
            ),
            (
                bx(b"colr", b"nclx\0\x01\0\x0d\0\x06\x80\0"),
                "nclx trailing",
            ),
            (bx(b"colr", b"prof"), "prof empty profile"),
            (bx(b"colr", b"profICCxxxx"), "prof not an ICC profile"),
            (bx(b"colr", b"xxxx1234"), "colr unknown colour_type"),
            (bx(b"pixi", &[0, 0, 0, 0, 0]), "pixi zero channels"),
            (bx(b"pixi", &[0, 0, 0, 0, 3, 8, 8]), "pixi short channels"),
            (bx(b"pixi", &[0, 0, 0, 0, 2, 8, 0]), "pixi zero bits"),
            (bx(b"pixi", &[1, 0, 0, 0, 1, 8]), "pixi version nonzero"),
            (bx(b"pixi", &[0, 0, 0, 0, 1, 8, 8]), "pixi trailing"),
        ] {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&bad);
            assert!(
                cover_from("image/heic", &build(&props, &[])).is_none(),
                "{label}"
            );
        }
        // Two nclx (or two pixi) on one item: ambiguous.
        let mut props = ispe(640, 480);
        props.extend_from_slice(&nclx);
        props.extend_from_slice(&nclx);
        assert!(
            cover_from(
                "image/heic",
                &build(
                    &props,
                    &e_ipma(0, 0, &[(1, &[(true, 1), (false, 2), (false, 3)])])
                )
            )
            .is_none(),
            "two nclx one item"
        );
        let mut props = ispe(640, 480);
        props.extend_from_slice(&pixi);
        props.extend_from_slice(&pixi);
        assert!(
            cover_from(
                "image/heic",
                &build(
                    &props,
                    &e_ipma(0, 0, &[(1, &[(true, 1), (false, 2), (false, 3)])])
                )
            )
            .is_none(),
            "two pixi one item"
        );
        // prof + rICC are both ICC forms: one ICC per item.
        let mut props = ispe(640, 480);
        props.extend_from_slice(&prof);
        props.extend_from_slice(&icc(b"rICC"));
        assert!(
            cover_from(
                "image/heic",
                &build(
                    &props,
                    &e_ipma(0, 0, &[(1, &[(true, 1), (false, 2), (false, 3)])])
                )
            )
            .is_none(),
            "prof+rICC one item"
        );
    }

    #[test]
    fn proof231_heif_tmap_altr_and_sato_input_use() {
        // An altr group containing a tmap must contain
        // its base input (alternatives), not its gain
        // map (a hidden component, not an alternative).
        let payload = p230_tmap_payload(false);
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"tmap", 0),
            (3, b"hvc1", 1),
            (4, b"hvc1", 1),
        ];
        let iref = e_iref(0, &[(b"dimg", 2, &[1, 3])]);
        let iloc: &[(u16, u16, u16, &[(u32, u32)])] = &[
            (1, 0, 0, &[(u32::MAX, 9)]),
            (2, 0, 0, &[(u32::MAX, payload.len() as u32)]),
        ];
        let mut mdat = payload.clone();
        mdat.resize(mdat.len().max(9), 0);
        for (entities, expect, label) in [
            (&[1u32, 2][..], true, "altr base+tmap"),
            (&[2, 3][..], false, "altr tmap+gainmap"),
            (&[2, 4][..], false, "altr tmap without base"),
        ] {
            let extra = p231_group(b"altr", 100, entities, &[]);
            let file = p_heic(
                &items,
                None,
                Some(&iref),
                &extra,
                &ispe(640, 480),
                &[],
                Some(iloc),
                &mdat,
            );
            assert_eq!(cover_from("image/heic", &file).is_some(), expect, "{label}");
        }
        // sato: every dimg input must be named by a
        // token, and at most 32 inputs can be named.
        assert!(
            cover_from("image/heic", &p230_derived(b"sato", &[1, 3], &[0, 1, 1])).is_none(),
            "sato unused input"
        );
        assert!(
            cover_from(
                "image/heic",
                &p230_derived(b"sato", &[1, 3], &[0, 5, 1, 2, 128, 1, 128])
            )
            .is_some(),
            "sato input reused by tokens"
        );
    }

    #[test]
    fn proof231_heif_keys_ilst_exact() {
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let entry = |ns: &[u8; 4], name: &[u8]| {
            let mut e = ((8 + name.len()) as u32).to_be_bytes().to_vec();
            e.extend_from_slice(ns);
            e.extend_from_slice(name);
            e
        };
        let keys = |entries: &[u8], count: u32| {
            let mut b = 0u32.to_be_bytes().to_vec();
            b.extend_from_slice(&count.to_be_bytes());
            b.extend_from_slice(entries);
            bx(b"keys", &b)
        };
        let mut two = entry(b"mdta", b"com.example.a");
        two.extend_from_slice(&entry(b"mdta", b"com.example.b"));
        let good_keys = keys(&two, 2);
        let data = bx(b"data", &[0, 0, 0, 1, 0, 0, 0, 0, b'v']);
        let item = |index: u32, children: &[u8]| bx(&index.to_be_bytes(), children);
        let ilst = bx(b"ilst", &item(2, &data));
        let mut extra = good_keys.clone();
        extra.extend_from_slice(&ilst);
        assert!(
            cover_from("image/heic", &p226_heic(&extra, ok)).is_some(),
            "keys+ilst index 2"
        );
        let mut dup_keys_entries = entry(b"mdta", b"com.example.a");
        dup_keys_entries.extend_from_slice(&entry(b"mdta", b"com.example.a"));
        let mut dup_item = item(1, &data);
        dup_item.extend_from_slice(&item(1, &data));
        for (extra, label) in [
            (ilst.clone(), "ilst without keys"),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(b"ilst", &item(3, &data)));
                    e
                },
                "ilst index past keys",
            ),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(b"ilst", &item(0, &data)));
                    e
                },
                "ilst index zero",
            ),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(b"ilst", &dup_item));
                    e
                },
                "ilst duplicate index",
            ),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(b"ilst", &item(1, &[])));
                    e
                },
                "ilst item no data",
            ),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(
                        b"ilst",
                        &item(1, &bx(b"data", &[1, 0, 0, 1, 0, 0, 0, 0, b'v'])),
                    ));
                    e
                },
                "data type-set nonzero",
            ),
            (
                {
                    let mut e = good_keys.clone();
                    e.extend_from_slice(&bx(b"ilst", &item(1, &bx(b"data", &[0, 0, 0, 1]))));
                    e
                },
                "data truncated header",
            ),
            (
                {
                    let mut e = extra.clone();
                    e.extend_from_slice(&ilst);
                    e
                },
                "duplicate ilst",
            ),
            (keys(&dup_keys_entries, 2), "duplicate keys entry"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn proof231_heif_schi_tenc_exact() {
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let frma = bx(b"frma", b"hvc1");
        let schm = |scheme: &[u8; 4]| {
            let mut b = vec![0u8, 0, 0, 0];
            b.extend_from_slice(scheme);
            b.extend_from_slice(&0x0001_0000u32.to_be_bytes());
            bx(b"schm", &b)
        };
        let tenc = |version: u8, pattern: Option<u8>, protected: u8, iv: u8, tail: &[u8]| {
            let mut b = vec![version, 0, 0, 0, 0];
            if let Some(p) = pattern {
                b.push(p);
            }
            b.push(protected);
            b.push(iv);
            b.extend_from_slice(&[7u8; 16]);
            b.extend_from_slice(tail);
            bx(b"tenc", &b)
        };
        let ipro = |scheme: &[u8; 4], schi_children: Option<&[u8]>| {
            let mut sinf = frma.clone();
            sinf.extend_from_slice(&schm(scheme));
            if let Some(c) = schi_children {
                sinf.extend_from_slice(&bx(b"schi", c));
            }
            let mut b = 0u32.to_be_bytes().to_vec();
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&bx(b"sinf", &sinf));
            bx(b"ipro", &b)
        };
        let good_v0 = tenc(0, None, 1, 8, &[]);
        let mut const_iv = vec![16u8];
        const_iv.extend_from_slice(&[9u8; 16]);
        let good_v1 = tenc(1, Some(0x19), 1, 0, &const_iv);
        for (extra, label) in [
            (ipro(b"cenc", Some(&good_v0)), "cenc tenc v0"),
            (ipro(b"cbcs", Some(&good_v1)), "cbcs tenc v1 constant IV"),
            (
                ipro(b"cenc", Some(&tenc(0, None, 0, 0, &[]))),
                "tenc not protected",
            ),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_some(),
                "{label}"
            );
        }
        for (extra, label) in [
            (ipro(b"cenc", None), "cenc schi missing"),
            (
                ipro(b"cenc", Some(&bx(b"free", b"x"))),
                "cenc schi without tenc",
            ),
            (
                ipro(b"cenc", Some(&bx(b"tenc", &[0, 0, 0, 0]))),
                "tenc truncated",
            ),
            (
                ipro(b"cenc", Some(&tenc(1, Some(0), 1, 8, &[]))),
                "cenc tenc version 1",
            ),
            (ipro(b"cbcs", Some(&good_v0)), "cbcs tenc version 0"),
            (
                ipro(b"cenc", Some(&tenc(0, None, 2, 8, &[]))),
                "tenc isProtected 2",
            ),
            (
                ipro(b"cenc", Some(&tenc(0, None, 1, 7, &[]))),
                "tenc IV size 7",
            ),
            (
                ipro(b"cenc", Some(&tenc(0, None, 1, 0, &[]))),
                "tenc protected IV0 no constant IV",
            ),
            (
                ipro(b"cenc", Some(&tenc(0, None, 1, 8, &[0]))),
                "tenc trailing byte",
            ),
            (ipro(b"xxxx", Some(&good_v0)), "tenc under unknown scheme"),
        ] {
            assert!(
                cover_from("image/heic", &p226_heic(&extra, ok)).is_none(),
                "{label}"
            );
        }
    }
    // ---- proof232 seeded helpers ----
    fn p232_group(kind: &[u8; 4], vf: u32, gid: u32, entities: &[u32], tail: &[u8]) -> Vec<u8> {
        let mut body = vf.to_be_bytes().to_vec();
        body.extend_from_slice(&gid.to_be_bytes());
        body.extend_from_slice(&(entities.len() as u32).to_be_bytes());
        for e in entities {
            body.extend_from_slice(&e.to_be_bytes());
        }
        body.extend_from_slice(tail);
        bx(b"grpl", &bx(kind, &body))
    }
    fn p232_data(type_code: u32, country: u16, language: u16, value: &[u8]) -> Vec<u8> {
        let mut b = type_code.to_be_bytes().to_vec();
        b.extend_from_slice(&country.to_be_bytes());
        b.extend_from_slice(&language.to_be_bytes());
        b.extend_from_slice(value);
        bx(b"data", &b)
    }
    fn p232_packed_lang(a: u8, b: u8, c: u8) -> u16 {
        (((a - b'a' + 1) as u16) << 10) | (((b - b'a' + 1) as u16) << 5) | (c - b'a' + 1) as u16
    }
    /// keys (2 mdta entries) + ilst item 1 holding
    /// `children`, preceded by raw meta children `pre`.
    fn p232_keys_ilst(pre: &[u8], children: &[u8]) -> Vec<u8> {
        let entry = |name: &[u8]| {
            let mut e = ((8 + name.len()) as u32).to_be_bytes().to_vec();
            e.extend_from_slice(b"mdta");
            e.extend_from_slice(name);
            e
        };
        let mut entries = entry(b"com.example.a");
        entries.extend_from_slice(&entry(b"com.example.b"));
        let mut keys = 0u32.to_be_bytes().to_vec();
        keys.extend_from_slice(&2u32.to_be_bytes());
        keys.extend_from_slice(&entries);
        let mut extra = pre.to_vec();
        extra.extend_from_slice(&bx(b"keys", &keys));
        extra.extend_from_slice(&bx(b"ilst", &bx(&1u32.to_be_bytes(), children)));
        extra
    }
    fn p232_locale_list(kind: &[u8; 4], lists: &[&[u16]]) -> Vec<u8> {
        let mut b = 0u32.to_be_bytes().to_vec();
        b.extend_from_slice(&(lists.len() as u32).to_be_bytes());
        for list in lists {
            b.extend_from_slice(&(list.len() as u16).to_be_bytes());
            for code in *list {
                b.extend_from_slice(&code.to_be_bytes());
            }
        }
        bx(kind, &b)
    }

    #[test]
    fn proof232_heif_pymd_flag_gating() {
        // pymd version 0; flag bit 0 gates a u16 binning
        // factor per layer, bit 1 gates u32 tile
        // rows/columns per layer, interleaved per entity.
        // Fields present without their flag (or absent
        // with it) are a form no reader can agree on.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let binning = [0u8, 2, 0, 1];
        let mut tiles = Vec::new();
        for (r, c) in [(1u32, 1u32), (2, 2)] {
            tiles.extend_from_slice(&r.to_be_bytes());
            tiles.extend_from_slice(&c.to_be_bytes());
        }
        let mut full = p231_layer(2, 1, 1);
        full.extend_from_slice(&p231_layer(1, 2, 2));
        for (vf, tail, label) in [
            (0u32, &[][..], "pymd flags0 no fields"),
            (1, &binning[..], "pymd binning only"),
            (2, &tiles[..], "pymd tiles only"),
            (3, &full[..], "pymd binning+tiles"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_group(b"pymd", vf, 100, &[1, 2], tail), ok)
                )
                .is_some(),
                "{label}"
            );
        }
        let zero_rows = {
            let mut t = Vec::new();
            t.extend_from_slice(&0u32.to_be_bytes());
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&1u32.to_be_bytes());
            t
        };
        let zero_cols = {
            let mut t = Vec::new();
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes());
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&1u32.to_be_bytes());
            t
        };
        for (vf, tail, label) in [
            (0u32, full.clone(), "pymd fields without flags"),
            (1, full.clone(), "pymd tiles without tile flag"),
            (1, Vec::new(), "pymd binning flag no fields"),
            (2, binning.to_vec(), "pymd binning without binning flag"),
            (3, tiles.clone(), "pymd both flags tiles only"),
            (4, Vec::new(), "pymd reserved flag bit"),
            (0x0100_0003, full.clone(), "pymd version 1"),
            (1, vec![0, 1, 0, 1], "pymd binning flat"),
            (1, vec![0, 2, 0, 2], "pymd binning base not 1"),
            (1, vec![0, 0, 0, 1], "pymd binning zero"),
            (2, zero_rows, "pymd tile rows zero"),
            (2, zero_cols, "pymd tile cols zero"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_group(b"pymd", vf, 100, &[1, 2], &tail), ok)
                )
                .is_none(),
                "{label}"
            );
        }
        // Defined groups other than pymd define no
        // extension: trailing bytes are not inert.
        for (kind, entities, label) in [
            (b"altr" as &[u8; 4], &[1u32, 2][..], "altr tail"),
            (b"brst", &[1, 2][..], "brst tail"),
            (b"ster", &[1, 2][..], "ster tail"),
            (b"eqiv", &[1, 2][..], "eqiv tail"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_group(kind, 0, 100, entities, &[0]), ok)
                )
                .is_none(),
                "{label}"
            );
        }
        // A layer/burst entity belongs to one pyramid /
        // one burst, as with altr/ster/eqiv/stem.
        for kind in [b"pymd" as &[u8; 4], b"brst"] {
            let mut groups = Vec::new();
            for gid in [100u32, 101] {
                let mut body = 0u32.to_be_bytes().to_vec();
                body.extend_from_slice(&gid.to_be_bytes());
                body.extend_from_slice(&2u32.to_be_bytes());
                for e in [1u32, 2] {
                    body.extend_from_slice(&e.to_be_bytes());
                }
                groups.extend_from_slice(&bx(kind, &body));
            }
            assert!(
                cover_from("image/heic", &p226_heic(&bx(b"grpl", &groups), ok)).is_none(),
                "entity in two {} groups",
                String::from_utf8_lossy(kind)
            );
        }
    }

    #[test]
    fn proof232_heif_ilst_data_types_and_locales() {
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let eng = p232_packed_lang(b'e', b'n', b'g');
        let us = u16::from_be_bytes(*b"US");
        let mut ctry_lang = p232_locale_list(b"ctry", &[&[us]]);
        ctry_lang.extend_from_slice(&p232_locale_list(b"lang", &[&[eng]]));
        let mut two_locales = p232_data(1, us, eng, b"hi");
        two_locales.extend_from_slice(&p232_data(1, 0, 0, b"hello"));
        let mut named = bx(b"itif", &[0, 0, 0, 0, 0, 0, 0, 7]);
        let mut name_body = 0u32.to_be_bytes().to_vec();
        name_body.extend_from_slice(b"title");
        named.extend_from_slice(&bx(b"name", &name_body));
        named.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        let mut transform = Vec::new();
        for _ in 0..9 {
            transform.extend_from_slice(&1f64.to_be_bytes());
        }
        for (pre, children, label) in [
            (&[][..], p232_data(1, us, eng, b"hi"), "utf8 US/eng"),
            (&[][..], p232_data(2, 0, 0, &[0, b'h', 0, b'i']), "utf16be"),
            (&[][..], p232_data(21, 0, 0, &[0xFF, 0xFE]), "signed int"),
            (
                &[][..],
                p232_data(23, 0, 0, &1.5f32.to_be_bytes()),
                "float32",
            ),
            (
                &[][..],
                p232_data(
                    13,
                    0,
                    0,
                    &vec![
                        0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0,
                        8, 1, 1, 0, 0, 63, 0, 0x12, 0xFF, 0xD9,
                    ],
                ),
                "jpeg",
            ),
            (&ctry_lang[..], p232_data(1, 1, 1, b"hi"), "locale indices"),
            (&[][..], two_locales, "two locales"),
            (&[][..], named, "itif+name+data"),
            (&[][..], p232_data(0, 0, 0, &[9]), "reserved type value"),
            (&[][..], p232_data(65, 0, 0, &[9]), "int8"),
            (&[][..], p232_data(79, 0, 0, &transform), "affine transform"),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(pre, &children), ok)
                )
                .is_some(),
                "{label}"
            );
        }
        let mut dup_locale = p232_data(1, us, eng, b"a");
        dup_locale.extend_from_slice(&p232_data(1, us, eng, b"b"));
        let mut dup_name = bx(b"name", &name_body);
        dup_name.extend_from_slice(&bx(b"name", &name_body));
        dup_name.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        let mut unknown_child = bx(b"free", b"x");
        unknown_child.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        let mut bad_name_body = 0u32.to_be_bytes().to_vec();
        bad_name_body.extend_from_slice(&[0xFF]);
        let mut bad_name = bx(b"name", &bad_name_body);
        bad_name.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        let mut bad_itif = bx(b"itif", &[0, 0, 0, 0, 0, 0, 0]);
        bad_itif.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        let mut zero_itif = bx(b"itif", &[0, 0, 0, 0, 0, 0, 0, 0]);
        zero_itif.extend_from_slice(&p232_data(1, 0, 0, b"v"));
        for (pre, children, label) in [
            (&[][..], p232_data(6, 0, 0, b"v"), "unknown type 6"),
            (&[][..], p232_data(999, 0, 0, b"v"), "unknown type 999"),
            (&[][..], p232_data(1, 0, 0, &[0xFF]), "utf8 invalid"),
            (&[][..], p232_data(1, 0, 0, &[]), "utf8 empty"),
            (&[][..], p232_data(2, 0, 0, &[0, b'h', 0]), "utf16 odd"),
            (
                &[][..],
                p232_data(2, 0, 0, &[0xD8, 0x00]),
                "utf16 unpaired surrogate",
            ),
            (&[][..], p232_data(21, 0, 0, &[0; 5]), "int 5 bytes"),
            (&[][..], p232_data(21, 0, 0, &[]), "int empty"),
            (&[][..], p232_data(23, 0, 0, &[0; 8]), "float32 8 bytes"),
            (&[][..], p232_data(24, 0, 0, &[0; 4]), "float64 4 bytes"),
            (
                &[][..],
                p232_data(23, 0, 0, &f32::NAN.to_be_bytes()),
                "float32 NaN",
            ),
            (&[][..], p232_data(65, 0, 0, &[0; 2]), "int8 2 bytes"),
            (&[][..], p232_data(70, 0, 0, &[0; 4]), "point 4 bytes"),
            (&[][..], p232_data(79, 0, 0, &[0; 71]), "transform 71 bytes"),
            (
                &[][..],
                p232_data(13, 0, 0, b"\x89PNG\r\n\x1a\n"),
                "jpeg type png bytes",
            ),
            (
                &[][..],
                p232_data(14, 0, 0, &[0xFF, 0xD8, 0xFF]),
                "png type jpeg bytes",
            ),
            (
                &[][..],
                p232_data(1, u16::from_be_bytes(*b"U\0"), 0, b"v"),
                "country half code",
            ),
            (
                &[][..],
                p232_data(1, u16::from_be_bytes(*b"us"), 0, b"v"),
                "country lowercase",
            ),
            (&[][..], p232_data(1, 1, 0, b"v"), "country index no ctry"),
            (&[][..], p232_data(1, 0, 1, b"v"), "language index no lang"),
            (
                &[][..],
                p232_data(1, 0, 0xFFFF, b"v"),
                "language packed invalid",
            ),
            (
                &[][..],
                p232_data(1, 0, u16::from_be_bytes(*b"zz"), b"v"),
                "language ascii not packed",
            ),
            (&[][..], dup_locale, "duplicate type+locale data"),
            (&[][..], dup_name, "duplicate name child"),
            (&[][..], unknown_child, "unknown ilst item child"),
            (&[][..], bad_name, "name invalid utf8"),
            (&[][..], bad_itif, "itif truncated"),
            (&[][..], zero_itif, "itif id zero"),
            (
                &p232_locale_list(b"ctry", &[&[u16::from_be_bytes(*b"u1")]])[..],
                p232_data(1, 1, 0, b"v"),
                "ctry code not letters",
            ),
            (
                &p232_locale_list(b"lang", &[&[0xFFFF]])[..],
                p232_data(1, 0, 1, b"v"),
                "lang code packed invalid",
            ),
        ] {
            assert!(
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(pre, &children), ok)
                )
                .is_none(),
                "{label}"
            );
        }
        // Duplicate ctry box, and two items sharing an
        // itif id / a name, are ambiguous metadata.
        let mut dup_ctry = p232_locale_list(b"ctry", &[&[us]]);
        dup_ctry.extend_from_slice(&p232_locale_list(b"ctry", &[&[us]]));
        assert!(
            cover_from(
                "image/heic",
                &p226_heic(&p232_keys_ilst(&dup_ctry, &p232_data(1, 1, 0, b"v")), ok)
            )
            .is_none(),
            "duplicate ctry"
        );
    }

    #[test]
    fn proof232_heif_colr_code_point_ranges() {
        // nclx fields are H.273 code points: reserved /
        // unassigned values name no colour a decoder can
        // agree on. prof/rICC carry a real ICC profile
        // (128-byte header, size field, 'acsp').
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let nclx = |p: u16, t: u16, m: u16| {
            let mut b = b"nclx".to_vec();
            b.extend_from_slice(&p.to_be_bytes());
            b.extend_from_slice(&t.to_be_bytes());
            b.extend_from_slice(&m.to_be_bytes());
            b.push(0x80);
            bx(b"colr", &b)
        };
        let icc = |kind: &[u8; 4]| p233_colr(kind, &p233_icc_profile());
        let build = |prop: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(prop);
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        for (prop, label) in [
            (nclx(9, 16, 9), "BT2020 PQ"),
            (nclx(12, 13, 0), "Display P3 identity matrix"),
            (nclx(2, 2, 2), "unspecified"),
            (nclx(22, 18, 14), "EBU3213 HLG ICTCP"),
            (icc(b"prof"), "prof ICC"),
            (icc(b"rICC"), "rICC ICC"),
        ] {
            assert!(cover_from("image/heic", &build(&prop)).is_some(), "{label}");
        }
        let mut bad_size = vec![0u8; 128];
        bad_size[..4].copy_from_slice(&64u32.to_be_bytes());
        bad_size[36..40].copy_from_slice(b"acsp");
        let mut bad_acsp = vec![0u8; 128];
        bad_acsp[..4].copy_from_slice(&128u32.to_be_bytes());
        for (prop, label) in [
            (nclx(0, 13, 0), "primaries reserved 0"),
            (nclx(3, 13, 0), "primaries reserved 3"),
            (nclx(13, 13, 0), "primaries unassigned 13"),
            (nclx(21, 13, 0), "primaries unassigned 21"),
            (nclx(23, 13, 0), "primaries unassigned 23"),
            (nclx(256, 13, 0), "primaries 256"),
            (nclx(1, 0, 1), "transfer reserved 0"),
            (nclx(1, 3, 1), "transfer reserved 3"),
            (nclx(1, 19, 1), "transfer unassigned 19"),
            (nclx(1, 255, 1), "transfer 255"),
            (nclx(1, 13, 3), "matrix reserved 3"),
            (nclx(1, 13, 15), "matrix unassigned 15"),
            (nclx(1, 13, 255), "matrix 255"),
            (bx(b"colr", b"profICCxxxx"), "prof not an ICC profile"),
            (
                bx(b"colr", &[b"prof".as_slice(), &bad_size].concat()),
                "ICC size field mismatch",
            ),
            (
                bx(b"colr", &[b"rICC".as_slice(), &bad_acsp].concat()),
                "ICC missing acsp",
            ),
            (
                bx(b"colr", &[b"prof".as_slice(), &[0u8; 127]].concat()),
                "ICC truncated header",
            ),
        ] {
            assert!(cover_from("image/heic", &build(&prop)).is_none(), "{label}");
        }
    }

    // ---- proof233 seeded helpers ----
    /// A structurally exact ICC profile: 128-byte header
    /// (v4.3, `mntr`, RGB, XYZ PCS, D50 illuminant,
    /// intent 1), a nine-entry tag table (`desc`,
    /// `cprt`, `wtpt`, and the whole matrix model), and
    /// the tag elements after it.
    fn p233_icc_profile() -> Vec<u8> {
        let curv0 = {
            let mut e = b"curv".to_vec();
            e.extend_from_slice(&[0; 8]);
            e
        };
        p234_icc(&[
            (b"desc", p234_mluc()),
            (b"cprt", p234_mluc()),
            (b"wtpt", p234_d50()),
            (b"rXYZ", p234_xyz(0x6FA2, 0x38F5, 0x0390)),
            (b"gXYZ", p234_xyz(0x6299, 0xB785, 0x18DA)),
            (b"bXYZ", p234_xyz(0x24A0, 0x0F84, 0xB6CF)),
            (b"rTRC", curv0.clone()),
            (b"gTRC", curv0.clone()),
            (b"bTRC", curv0),
        ])
    }
    fn p233_colr(kind: &[u8; 4], profile: &[u8]) -> Vec<u8> {
        let mut b = kind.to_vec();
        b.extend_from_slice(profile);
        bx(b"colr", &b)
    }

    #[test]
    fn proof233_heif_icc_profile_exact() {
        // An ICC profile is more than size + 'acsp': the
        // header states a defined class, colour space,
        // PCS, version, rendering intent 0..=3 and the
        // D50 PCS illuminant, reserved bytes are zero,
        // and a tag table names required tags whose
        // elements lie whole after the table.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |prop: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(prop);
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let good = p233_icc_profile();
        let mutated = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = good.clone();
            f(&mut p);
            p233_colr(b"prof", &p)
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new(); // (is_some, want_some, label)
        let mut add = |prop: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(prop)).is_some(),
                want,
                label,
            ));
        };
        add(&p233_colr(b"prof", &good), true, "prof exact ICC");
        add(&p233_colr(b"rICC", &good), true, "rICC exact ICC");
        for (at, sig, label) in [(12usize, b"scnr" as &[u8; 4], "class scnr matrix")] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(sig)),
                true,
                label,
            );
        }
        // Classes/spaces whose transform model differs
        // from the fixture's matrix model carry theirs.
        add(
            &p233_colr(
                b"prof",
                &p236_profile(
                    b"spac",
                    b"RGB ",
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"A2B0", p236_mft2(3, 3)),
                        (b"B2A0", p236_mft2(3, 3)),
                    ],
                ),
            ),
            true,
            "class spac LUT",
        );
        add(
            &p233_colr(
                b"prof",
                &p236_profile(
                    b"prtr",
                    b"RGB ",
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"A2B0", p236_mft2(3, 3)),
                        (b"B2A0", p236_mft2(3, 3)),
                        (b"gamt", p236_mft2(3, 1)),
                    ],
                ),
            ),
            true,
            "class prtr LUT",
        );
        add(
            &p233_colr(
                b"prof",
                &p236_profile(
                    b"mntr",
                    b"GRAY",
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"kTRC", p236_curv0()),
                    ],
                ),
            ),
            true,
            "space GRAY kTRC",
        );
        add(
            &p233_colr(
                b"prof",
                &p236_profile(
                    b"mntr",
                    b"CMYK",
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"A2B0", p236_mft2(4, 3)),
                        (b"B2A0", p236_mft2(3, 4)),
                    ],
                ),
            ),
            true,
            "space CMYK LUT",
        );
        for intent in [0u32, 2, 3] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[64..68].copy_from_slice(&intent.to_be_bytes())),
                true,
                "intent in 0..=3",
            );
        }
        // The old proof231/232 fixture: a zeroed header
        // with only size + 'acsp' is not a profile.
        let mut zero = vec![0u8; 128];
        zero[..4].copy_from_slice(&128u32.to_be_bytes());
        zero[36..40].copy_from_slice(b"acsp");
        add(&p233_colr(b"prof", &zero), false, "zeroed ICC header");
        for (at, sig, label) in [
            (12usize, b"xxxx" as &[u8; 4], "class undefined"),
            (12, b"\0\0\0\0", "class zero"),
            (16, b"xxxx", "colour space undefined"),
            (20, b"RGB ", "PCS not XYZ/Lab"),
            (156, b"bkpt", "wtpt tag missing"),
            (132, b"bkpt", "desc tag missing"),
            (144, b"bkpt", "cprt tag missing"),
            (156, b"desc", "duplicate tag signature"),
            (240, b"text", "desc element type text"),
            (304, b"mluc", "wtpt element type not XYZ"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(sig)),
                false,
                label,
            );
        }
        for (at, v, label) in [
            (64usize, 4u32, "intent 4"),
            (64, u32::MAX, "intent max"),
            (128, 0, "tag count zero"),
            (128, 1000, "tag count past profile"),
            (136, 128, "desc offset into tag table"),
            (136, 157, "desc offset unaligned"),
            (140, 4, "desc size under element header"),
            (140, 1000, "desc size past profile"),
            (160, 240, "wtpt overlaps desc element"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(&v.to_be_bytes())),
                false,
                label,
            );
        }
        add(
            &mutated(&|p: &mut Vec<u8>| p[8] = 3),
            false,
            "version major 3",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[10] = 1),
            false,
            "version reserved byte",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[100] = 1),
            false,
            "header reserved byte",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[68..72].copy_from_slice(&[0; 4])),
            false,
            "illuminant not D50",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[26..28].copy_from_slice(&13u16.to_be_bytes())),
            false,
            "date month 13",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[244] = 1),
            false,
            "tag element reserved byte",
        );
        // Header alone, no tag table; trailing junk after
        // the last element; size not a multiple of four.
        let mut header_only = good[..128].to_vec();
        header_only[..4].copy_from_slice(&128u32.to_be_bytes());
        add(&p233_colr(b"prof", &header_only), false, "no tag table");
        let mut trailing = good.clone();
        trailing.extend_from_slice(&[1, 2, 3, 4]);
        let trailing_len = trailing.len() as u32;
        trailing[..4].copy_from_slice(&trailing_len.to_be_bytes());
        add(&p233_colr(b"prof", &trailing), false, "trailing junk");
        let mut odd = good.clone();
        odd.push(0);
        let odd_len = odd.len() as u32;
        odd[..4].copy_from_slice(&odd_len.to_be_bytes());
        add(&p233_colr(b"prof", &odd), false, "size not multiple of 4");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC cases wrong: {bad:?}");
    }

    #[test]
    fn proof233_heif_pixi_cap_and_colr_channels() {
        // pixi channels/bits are bounded (no coded image
        // here carries 255 channels of 255 bits), and an
        // item's pixi channel count agrees with its colr:
        // the colour components, plus at most one alpha.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let pixi = |channels: u8, bits: u8| {
            let mut b = vec![0u8, 0, 0, 0, channels];
            b.extend(std::iter::repeat_n(bits, channels as usize));
            bx(b"pixi", &b)
        };
        let nclx = bx(b"colr", b"nclx\0\x01\0\x0d\0\x06\x80");
        let build = |props: &[u8], ipma: &[u8]| {
            p_heic(&items, None, None, &[], props, ipma, Some(ok), b"hevc-data")
        };
        let with = |colr: &[u8], channels: u8, bits: u8| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(colr);
            props.extend_from_slice(&pixi(channels, bits));
            build(
                &props,
                &e_ipma(0, 0, &[(1, &[(true, 1), (false, 2), (false, 3)])]),
            )
        };
        let gray = p236_profile(
            b"mntr",
            b"GRAY",
            &[
                (b"desc", p234_mluc()),
                (b"cprt", p234_mluc()),
                (b"wtpt", p234_d50()),
                (b"kTRC", p236_curv0()),
            ],
        );
        let rgb_icc = p233_colr(b"prof", &p233_icc_profile());
        let gray_icc = p233_colr(b"prof", &gray);
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |file: &[u8], want: bool, label: &'static str| {
            cases.push((cover_from("image/heic", file).is_some(), want, label));
        };
        add(&with(&nclx, 3, 8), true, "nclx pixi 3ch");
        add(&with(&nclx, 4, 10), true, "nclx pixi 3+alpha");
        add(&with(&rgb_icc, 4, 8), true, "ICC RGB pixi 3+alpha");
        add(&with(&gray_icc, 1, 8), true, "ICC GRAY pixi 1ch");
        add(&with(&gray_icc, 2, 8), true, "ICC GRAY pixi 1+alpha");
        add(&with(&nclx, 1, 8), false, "nclx pixi 1ch");
        add(&with(&nclx, 2, 8), false, "nclx pixi 2ch");
        add(&with(&nclx, 5, 8), false, "nclx pixi 5ch");
        add(&with(&rgb_icc, 2, 8), false, "ICC RGB pixi 2ch");
        add(&with(&gray_icc, 3, 8), false, "ICC GRAY pixi 3ch");
        // Caps hold even unassociated.
        for (channels, bits, want, label) in [
            (16u8, 32u8, true, "pixi at cap 16ch 32bit"),
            (17, 8, false, "pixi 17 channels"),
            (255, 8, false, "pixi 255 channels"),
            (3, 33, false, "pixi 33 bits"),
            (3, 255, false, "pixi 255 bits"),
        ] {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&pixi(channels, bits));
            add(&build(&props, &[]), want, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "pixi cases wrong: {bad:?}");
    }

    #[test]
    fn proof233_heif_pymd_tile_ispe_grid_consistency() {
        // pymd tile rows/columns describe the layer item:
        // a grid layer's tiles are its grid, a coded
        // layer has at most one tile row/column per pixel
        // row/column of its ispe, layers grow with the
        // entity order, and binning/tile counts stay
        // inside the cover caps even unassociated.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |file: &[u8], want: bool, label: &'static str| {
            cases.push((cover_from("image/heic", file).is_some(), want, label));
        };
        // Coded layers with associated ispes.
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let coded = |layers: &[(u16, u32, u32)], swap_ispe: bool| {
            let mut props = ispe(320, 240);
            props.extend_from_slice(&ispe(640, 480));
            let ipma = if swap_ispe {
                e_ipma(0, 0, &[(1, &[(true, 2)]), (2, &[(true, 1)])])
            } else {
                e_ipma(0, 0, &[(1, &[(true, 1)]), (2, &[(true, 2)])])
            };
            let mut tail = Vec::new();
            for (binning, rows, cols) in layers {
                tail.extend_from_slice(&p231_layer(*binning, *rows, *cols));
            }
            p_heic(
                &items,
                None,
                None,
                &p232_group(b"pymd", 3, 100, &[1, 2], &tail),
                &props,
                &ipma,
                Some(ok),
                b"hevc-data",
            )
        };
        add(
            &coded(&[(2, 1, 1), (1, 2, 2)], false),
            true,
            "pymd tiles fit ispe",
        );
        add(
            &coded(&[(2, 240, 320), (1, 480, 640)], false),
            true,
            "pymd tile per pixel",
        );
        add(
            &coded(&[(2, 241, 1), (1, 2, 2)], false),
            false,
            "pymd rows past ispe height",
        );
        add(
            &coded(&[(2, 1, 321), (1, 2, 2)], false),
            false,
            "pymd cols past ispe width",
        );
        add(
            &coded(&[(2, 1, 1), (1, 481, 1)], false),
            false,
            "pymd base rows past ispe",
        );
        add(
            &coded(&[(2, 1, 1), (1, 2, 2)], true),
            false,
            "pymd layers shrink in order",
        );
        // Unassociated caps (p226 items carry no ipma).
        let mut huge_tiles = p231_layer(2, 8193, 1);
        huge_tiles.extend_from_slice(&p231_layer(1, 1, 1));
        add(
            &p226_heic(&p232_group(b"pymd", 3, 100, &[1, 2], &huge_tiles), ok),
            false,
            "pymd tile rows past cover cap",
        );
        let mut huge_binning = p231_layer(8193, 1, 1);
        huge_binning.extend_from_slice(&p231_layer(1, 1, 1));
        add(
            &p226_heic(&p232_group(b"pymd", 3, 100, &[1, 2], &huge_binning), ok),
            false,
            "pymd binning past cover cap",
        );
        // Grid base layer: tiles are the grid's rows/cols.
        let grid_items = [
            (1u16, b"grid" as &[u8; 4], 0u8),
            (2, b"hvc1", 1),
            (3, b"hvc1", 1),
            (4, b"hvc1", 0),
        ];
        let grid_payload = grid_payload(0, 1, 2, 1024, 512);
        let grid_iref = e_iref(0, &[(b"dimg", 1, &[2, 3])]);
        let grid_iloc: &[(u16, u16, u16, &[(u32, u32)])] =
            &[(1, 0, 0, &[(u32::MAX, grid_payload.len() as u32)])];
        let gridded = |base_tiles: (u32, u32)| {
            let mut tail = Vec::new();
            tail.extend_from_slice(&1u32.to_be_bytes());
            tail.extend_from_slice(&1u32.to_be_bytes());
            tail.extend_from_slice(&base_tiles.0.to_be_bytes());
            tail.extend_from_slice(&base_tiles.1.to_be_bytes());
            p_heic(
                &grid_items,
                None,
                Some(&grid_iref),
                &p232_group(b"pymd", 2, 100, &[4, 1], &tail),
                &ispe(512, 512),
                &[],
                Some(grid_iloc),
                &grid_payload,
            )
        };
        add(&gridded((1, 2)), true, "pymd tiles equal grid");
        add(&gridded((2, 2)), false, "pymd rows not grid rows");
        add(&gridded((1, 1)), false, "pymd cols not grid cols");
        add(&gridded((1, 3)), false, "pymd cols past grid cols");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "pymd cases wrong: {bad:?}");
    }

    #[test]
    fn proof233_heif_ilst_type_enumeration_and_value_forms() {
        // The well-known type enumeration is exactly
        // 0-5, 13, 14, 21-24, 27, 28, 65-67, 70-72,
        // 74-79; every other code is undefined. Text
        // carries no NUL, dimensions/rect sizes are
        // positive, and JPEG/PNG/BMP values are whole
        // files of the claimed kind, not just magic.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let png = p234_png(&[
            (b"IHDR", p234_ihdr(1, 1, 8, 6)),
            (b"IDAT", vec![0x78, 0x9C, 0x63, 0x60, 0, 2, 0, 0, 5, 0, 1]),
            (b"IEND", Vec::new()),
        ]);
        let mut bmp = vec![0u8; 58];
        bmp[..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&1i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        bmp[34..38].copy_from_slice(&4u32.to_le_bytes());
        let f32s = |vals: &[f32]| {
            let mut v = Vec::new();
            for f in vals {
                v.extend_from_slice(&f.to_be_bytes());
            }
            v
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |children: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &p226_heic(&p232_keys_ilst(&[], children), ok)).is_some(),
                want,
                label,
            ));
        };
        for (code, value, label) in [
            (4u32, b"sort".to_vec(), "utf8 sort"),
            (5, vec![0, b's'], "utf16 sort"),
            (
                13,
                vec![
                    0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8,
                    1, 1, 0, 0, 63, 0, 0x12, 0xFF, 0xD9,
                ],
                "jpeg whole",
            ),
            (14, png.clone(), "png whole"),
            (27, bmp.clone(), "bmp whole"),
            (71, f32s(&[640.0, 480.0]), "dimensions positive"),
            (72, f32s(&[0.0, 0.0, 640.0, 480.0]), "rect positive size"),
        ] {
            add(&p232_data(code, 0, 0, &value), true, label);
        }
        for code in [
            6u32, 7, 8, 9, 10, 11, 12, 15, 16, 17, 18, 19, 20, 25, 26, 29, 64, 68, 69, 73, 80,
        ] {
            add(&p232_data(code, 0, 0, b"v"), false, "undefined type code");
        }
        for (code, value, label) in [
            (1u32, b"a\0b".to_vec(), "utf8 embedded NUL"),
            (4, b"a\0".to_vec(), "utf8 sort NUL"),
            (2, vec![0, b'a', 0, 0], "utf16 NUL unit"),
            (13, vec![0xFF, 0xD8, 0xFF], "jpeg magic only"),
            (13, vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2], "jpeg no EOI"),
            (14, b"\x89PNG\r\n\x1a\n".to_vec(), "png magic only"),
            (27, b"BM".to_vec(), "bmp magic only"),
            (71, f32s(&[-640.0, 480.0]), "dimensions negative"),
            (71, f32s(&[0.0, 480.0]), "dimensions zero"),
            (72, f32s(&[0.0, 0.0, -1.0, 480.0]), "rect negative width"),
        ] {
            add(&p232_data(code, 0, 0, &value), false, label);
        }
        let mut bad_bmp = bmp.clone();
        bad_bmp[2..6].copy_from_slice(&999u32.to_le_bytes());
        add(
            &p232_data(27, 0, 0, &bad_bmp),
            false,
            "bmp size field mismatch",
        );
        let mut bad_png = png.clone();
        let n = bad_png.len();
        bad_png[n - 8..n - 4].copy_from_slice(b"XXXX");
        add(&p232_data(14, 0, 0, &bad_png), false, "png no IEND");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ilst cases wrong: {bad:?}");
    }

    // ---- proof234 seeded helpers ----
    fn p234_crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for byte in data {
            crc ^= *byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn p234_png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = p234_crc32(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }
    fn p234_png(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, data) in chunks {
            out.extend_from_slice(&p234_png_chunk(kind, data));
        }
        out
    }
    fn p234_ihdr(w: u32, h: u32, depth: u8, colour: u8) -> Vec<u8> {
        let mut d = w.to_be_bytes().to_vec();
        d.extend_from_slice(&h.to_be_bytes());
        d.extend_from_slice(&[depth, colour, 0, 0, 0]);
        d
    }
    /// An ICC profile carrying exactly `tags`, in order,
    /// elements four-byte aligned after the tag table.
    fn p234_icc(tags: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let data_start = 132 + 12 * tags.len();
        let mut offsets = Vec::new();
        let mut at = data_start;
        for (_, element) in tags {
            offsets.push(at);
            at += (element.len() + 3) & !3;
        }
        let mut p = vec![0u8; at];
        p[..4].copy_from_slice(&(at as u32).to_be_bytes());
        p[8..12].copy_from_slice(&[4, 0x30, 0, 0]);
        p[12..16].copy_from_slice(b"mntr");
        p[16..20].copy_from_slice(b"RGB ");
        p[20..24].copy_from_slice(b"XYZ ");
        for (i, v) in [2024u16, 1, 1, 0, 0, 0].iter().enumerate() {
            p[24 + 2 * i..26 + 2 * i].copy_from_slice(&v.to_be_bytes());
        }
        p[36..40].copy_from_slice(b"acsp");
        p[64..68].copy_from_slice(&1u32.to_be_bytes());
        p[68..72].copy_from_slice(&0x0000_F6D6u32.to_be_bytes());
        p[72..76].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        p[76..80].copy_from_slice(&0x0000_D32Du32.to_be_bytes());
        p[128..132].copy_from_slice(&(tags.len() as u32).to_be_bytes());
        for (i, ((sig, element), offset)) in tags.iter().zip(&offsets).enumerate() {
            let entry = 132 + 12 * i;
            p[entry..entry + 4].copy_from_slice(*sig);
            p[entry + 4..entry + 8].copy_from_slice(&(*offset as u32).to_be_bytes());
            p[entry + 8..entry + 12].copy_from_slice(&(element.len() as u32).to_be_bytes());
            p[*offset..*offset + element.len()].copy_from_slice(element);
        }
        p
    }
    fn p234_mluc() -> Vec<u8> {
        let mut e = b"mluc".to_vec();
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(&1u32.to_be_bytes());
        e.extend_from_slice(&12u32.to_be_bytes());
        e.extend_from_slice(b"enUS");
        e.extend_from_slice(&4u32.to_be_bytes());
        e.extend_from_slice(&28u32.to_be_bytes());
        e.extend_from_slice(&[0, b'e', 0, b'n']);
        e
    }
    fn p234_xyz(x: i32, y: i32, z: i32) -> Vec<u8> {
        let mut e = b"XYZ ".to_vec();
        e.extend_from_slice(&[0; 4]);
        for v in [x, y, z] {
            e.extend_from_slice(&v.to_be_bytes());
        }
        e
    }
    fn p234_d50() -> Vec<u8> {
        p234_xyz(0xF6D6, 0x1_0000, 0xD32D)
    }

    #[test]
    fn proof234_heif_icc_profile_id_and_header_signatures() {
        // A non-zero profile ID (header bytes 84..100) is
        // the MD5 of the whole profile with the profile
        // flags, rendering intent, and the ID itself
        // zeroed; an ID naming some other profile is not
        // this profile. Header signature fields (CMM,
        // platform, manufacturer, model, creator) are
        // printable signatures or zero, the version
        // minor/bugfix byte is BCD, and the creation
        // date is a real calendar date.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        // MD5 of the p233 fixture under the zeroing rule,
        // computed independently of this crate.
        let id: [u8; 16] = [
            0x3A, 0xD4, 0x03, 0xF1, 0x86, 0x7C, 0x1C, 0xBA, 0x78, 0xC4, 0x65, 0xBA, 0xB3, 0xB3,
            0xA7, 0x05,
        ];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let mutated = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = p233_icc_profile();
            f(&mut p);
            p
        };
        add(
            &mutated(&|p: &mut Vec<u8>| p[84..100].copy_from_slice(&id)),
            true,
            "pin: correct profile ID",
        );
        // Flags and intent are zeroed for the ID, so
        // changing either keeps the same ID valid.
        add(
            &mutated(&|p: &mut Vec<u8>| {
                p[84..100].copy_from_slice(&id);
                p[64..68].copy_from_slice(&2u32.to_be_bytes());
                p[44..48].copy_from_slice(&1u32.to_be_bytes());
            }),
            true,
            "pin: ID survives flags/intent change",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| {
                p[84..100].copy_from_slice(&id);
                p[99] ^= 1;
            }),
            false,
            "profile ID one byte off",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[84..100].copy_from_slice(&[7; 16])),
            false,
            "profile ID invented",
        );
        for (at, sig, label) in [
            (4usize, b"lcms" as &[u8; 4], "pin: CMM signature"),
            (40, b"APPL", "pin: platform signature"),
            (48, b"mnfr", "pin: manufacturer signature"),
            (52, b"modl", "pin: model signature"),
            (80, b"crea", "pin: creator signature"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(sig)),
                true,
                label,
            );
        }
        for (at, label) in [
            (4usize, "CMM signature control byte"),
            (40, "platform signature control byte"),
            (48, "manufacturer signature control byte"),
            (52, "model signature control byte"),
            (80, "creator signature control byte"),
        ] {
            add(&mutated(&move |p: &mut Vec<u8>| p[at] = 1), false, label);
        }
        add(
            &mutated(&|p: &mut Vec<u8>| p[9] = 0x3A),
            false,
            "version minor not BCD",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[9] = 0xA3),
            false,
            "version bugfix not BCD",
        );
        for (date, want, label) in [
            ([2024u16, 2, 29], true, "pin: leap day"),
            ([2023, 2, 29], false, "Feb 29 non-leap year"),
            ([2024, 2, 30], false, "Feb 30"),
            ([2024, 4, 31], false, "Apr 31"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| {
                    for (i, v) in date.iter().enumerate() {
                        p[24 + 2 * i..26 + 2 * i].copy_from_slice(&v.to_be_bytes());
                    }
                }),
                want,
                label,
            );
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC ID/header cases wrong: {bad:?}");
    }

    #[test]
    fn proof234_heif_icc_transform_tag_forms() {
        // Transform tags present in a profile carry the
        // element type and exact size their tag states:
        // XYZ primaries/white/black/luminance are one
        // XYZ triple with non-negative components (white
        // Y positive), TRCs are exact curv/para forms,
        // chad is a 3x3 sf32 matrix, A2B/B2A/gamt are
        // LUT forms whose tables fit exactly, cprt is
        // text-like, and desc's mluc records lie inside
        // the element.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let curv = |count: u32, values: &[u16]| {
            let mut e = b"curv".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&count.to_be_bytes());
            for v in values {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        let para = |func: u16, params: &[i32]| {
            let mut e = b"para".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&func.to_be_bytes());
            e.extend_from_slice(&[0; 2]);
            for v in params {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        let sf32 = |values: usize| {
            let mut e = b"sf32".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.resize(8 + 4 * values, 0);
            e
        };
        // lut16 (mft2): 3 in, 3 out, 2 grid points,
        // 2-entry in/out tables: 52 + 12 + 48 + 12.
        let mft1 = |size: usize, inputs: u8| {
            let mut e = vec![0u8; size];
            e[..4].copy_from_slice(b"mft2");
            e[8] = inputs;
            e[9] = 3;
            e[10] = 2;
            if size >= 52 {
                e[48..50].copy_from_slice(&2u16.to_be_bytes());
                e[50..52].copy_from_slice(&2u16.to_be_bytes());
            }
            e
        };
        let base: Vec<(&[u8; 4], Vec<u8>)> = p236_joined(&[p236_base(), p236_matrix()]);
        let with = |extra: &[(&[u8; 4], Vec<u8>)]| {
            let mut tags = base.clone();
            for (sig, element) in extra {
                tags.retain(|(s, _)| s != sig);
                tags.push((sig, element.clone()));
            }
            p234_icc(&tags)
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        add(
            &with(&[
                (b"bkpt", p234_xyz(0, 0, 0)),
                (b"lumi", p234_xyz(0, 0x50_0000, 0)),
                (b"rTRC", para(0, &[0x2_3333])),
                (b"gTRC", curv(1, &[0x0200])),
                (b"chad", p237_sf32_identity()),
                (b"A2B0", mft1(124, 3)),
                (b"cprt", p234_mluc()),
            ]),
            true,
            "pin: exact transform tags",
        );
        for (tag, element, label) in [
            (b"rXYZ" as &[u8; 4], curv(0, &[]), "rXYZ element curv"),
            (
                b"rXYZ",
                {
                    let mut e = p234_d50();
                    e.extend_from_slice(&[0; 12]);
                    e
                },
                "rXYZ two XYZ triples",
            ),
            (b"rXYZ", p234_xyz(-1, 0x1000, 0), "rXYZ negative X"),
            (b"bkpt", p234_xyz(0, -1, 0), "bkpt negative Y"),
            (
                b"lumi",
                {
                    let mut e = p234_xyz(0, 1, 0);
                    e.extend_from_slice(&[0; 12]);
                    e
                },
                "lumi two XYZ triples",
            ),
            (b"rTRC", para(5, &[0; 7]), "para function 5"),
            (b"rTRC", para(0, &[0, 0]), "para size past function"),
            (b"rTRC", para(3, &[0]), "para size under function"),
            (b"gTRC", curv(4, &[0, 0]), "curv count past size"),
            (b"gTRC", curv(1, &[0, 0]), "curv size past count"),
            (b"chad", sf32(8), "chad eight values"),
            (b"chad", p234_d50(), "chad element XYZ"),
            (b"A2B0", p234_d50(), "A2B0 element XYZ"),
            (b"A2B0", mft1(123, 3), "mft2 tables truncated"),
            (b"A2B0", mft1(125, 3), "mft2 trailing byte"),
            (b"A2B0", mft1(124, 0), "mft2 zero input channels"),
            (b"cprt", p234_d50(), "cprt element XYZ"),
        ] {
            add(&with(&[(tag, element)]), false, label);
        }
        // White point Y zero, and desc mluc records that
        // do not lie inside the element.
        add(
            &with(&[(b"wtpt", p234_xyz(0xF6D6, 0, 0xD32D))]),
            false,
            "wtpt Y zero",
        );
        let mut mluc_count0 = p234_mluc();
        mluc_count0[8..12].copy_from_slice(&0u32.to_be_bytes());
        let mut mluc_recsize = p234_mluc();
        mluc_recsize[12..16].copy_from_slice(&8u32.to_be_bytes());
        let mut mluc_offset = p234_mluc();
        mluc_offset[24..28].copy_from_slice(&100u32.to_be_bytes());
        let mut mluc_odd = p234_mluc();
        mluc_odd[20..24].copy_from_slice(&3u32.to_be_bytes());
        for (desc, label) in [
            (mluc_count0, "desc mluc count zero"),
            (mluc_recsize, "desc mluc record size 8"),
            (mluc_offset, "desc mluc string past element"),
            (mluc_odd, "desc mluc string odd length"),
        ] {
            add(&with(&[(b"desc", desc)]), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC transform cases wrong: {bad:?}");
    }

    #[test]
    fn proof234_heif_ilst_png_crc_bmp_pixels_sjis() {
        // Image/text ilst values are whole values, not
        // magic: PNG chunk CRCs verify, IHDR states a
        // legal depth/colour pair, palette images carry
        // PLTE before consecutive IDATs; BMP states
        // planes/bpp/geometry whose pixel rows fit the
        // value; S/JIS text is structurally Shift_JIS
        // (single bytes, halfwidth katakana, and
        // lead/trail pairs), not arbitrary bytes.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |code: u32, value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(code, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let idat = vec![0x78, 0x9C, 0x63, 0x60, 0, 2, 0, 0, 5, 0, 1];
        // Palette 1x1: filter byte plus one index byte.
        let idat_pal = vec![0x78, 0x9C, 0x63, 0x60, 0, 0, 0, 2, 0, 1];
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let good_png = png(p234_ihdr(1, 1, 8, 6), &[(b"IDAT", idat.clone())]);
        add(14, &good_png, true, "pin: png CRC/IHDR/IDAT exact");
        add(
            14,
            &png(
                p234_ihdr(1, 1, 8, 3),
                &[(b"PLTE", vec![0, 0, 0]), (b"IDAT", idat_pal.clone())],
            ),
            true,
            "pin: palette png with PLTE",
        );
        let mut bad_crc = good_png.clone();
        let n = bad_crc.len();
        bad_crc[n - 1] ^= 1; // IEND CRC
        add(14, &bad_crc, false, "png chunk CRC wrong");
        let mut bad_ihdr_crc = good_png.clone();
        bad_ihdr_crc[20] ^= 1; // inside IHDR data
        add(14, &bad_ihdr_crc, false, "png IHDR CRC wrong");
        for (ihdr, label) in [
            (p234_ihdr(0, 1, 8, 6), "png width zero"),
            (p234_ihdr(1, 0, 8, 6), "png height zero"),
            (p234_ihdr(1, 1, 3, 6), "png bit depth 3"),
            (p234_ihdr(1, 1, 8, 1), "png colour type 1"),
            (p234_ihdr(1, 1, 16, 3), "png palette depth 16"),
            (p234_ihdr(1, 1, 1, 2), "png RGB depth 1"),
        ] {
            add(14, &png(ihdr, &[(b"IDAT", idat.clone())]), false, label);
        }
        let mut interlace = p234_ihdr(1, 1, 8, 6);
        interlace[12] = 2;
        add(
            14,
            &png(interlace, &[(b"IDAT", idat.clone())]),
            false,
            "png interlace 2",
        );
        add(14, &png(p234_ihdr(1, 1, 8, 6), &[]), false, "png no IDAT");
        add(
            14,
            &png(p234_ihdr(1, 1, 8, 3), &[(b"IDAT", idat.clone())]),
            false,
            "palette png no PLTE",
        );
        add(
            14,
            &png(
                p234_ihdr(1, 1, 8, 3),
                &[(b"PLTE", vec![0, 0, 0, 0]), (b"IDAT", idat.clone())],
            ),
            false,
            "PLTE length not multiple of 3",
        );
        add(
            14,
            &png(
                p234_ihdr(1, 1, 8, 6),
                &[
                    (b"IDAT", idat.clone()),
                    (b"tEXt", b"k\0v".to_vec()),
                    (b"IDAT", idat.clone()),
                ],
            ),
            false,
            "png IDAT not consecutive",
        );
        add(
            14,
            &png(
                p234_ihdr(1, 1, 8, 6),
                &[(b"IHDR", p234_ihdr(1, 1, 8, 6)), (b"IDAT", idat.clone())],
            ),
            false,
            "png second IHDR",
        );
        // BMP: 1x1, 24bpp, one padded pixel row.
        let bmp = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = vec![0u8; 58];
            b[..2].copy_from_slice(b"BM");
            b[2..6].copy_from_slice(&58u32.to_le_bytes());
            b[10..14].copy_from_slice(&54u32.to_le_bytes());
            b[14..18].copy_from_slice(&40u32.to_le_bytes());
            b[18..22].copy_from_slice(&1i32.to_le_bytes());
            b[22..26].copy_from_slice(&1i32.to_le_bytes());
            b[26..28].copy_from_slice(&1u16.to_le_bytes());
            b[28..30].copy_from_slice(&24u16.to_le_bytes());
            b[34..38].copy_from_slice(&4u32.to_le_bytes());
            f(&mut b);
            b
        };
        add(27, &bmp(&|_| {}), true, "pin: bmp pixels fit");
        let bmp_bad: &[(&dyn Fn(&mut Vec<u8>), &str)] = &[
            (&|b: &mut Vec<u8>| b[6] = 1, "bmp reserved byte"),
            (
                &|b: &mut Vec<u8>| b[26..28].copy_from_slice(&2u16.to_le_bytes()),
                "bmp planes 2",
            ),
            (
                &|b: &mut Vec<u8>| b[28..30].copy_from_slice(&3u16.to_le_bytes()),
                "bmp bpp 3",
            ),
            (
                &|b: &mut Vec<u8>| b[18..22].copy_from_slice(&0i32.to_le_bytes()),
                "bmp width zero",
            ),
            (
                &|b: &mut Vec<u8>| b[22..26].copy_from_slice(&0i32.to_le_bytes()),
                "bmp height zero",
            ),
            (
                &|b: &mut Vec<u8>| b[30..34].copy_from_slice(&99u32.to_le_bytes()),
                "bmp compression 99",
            ),
            (
                &|b: &mut Vec<u8>| b[18..22].copy_from_slice(&100i32.to_le_bytes()),
                "bmp pixel rows past value",
            ),
            (
                &|b: &mut Vec<u8>| b[10..14].copy_from_slice(&20u32.to_le_bytes()),
                "bmp pixel offset inside header",
            ),
            (
                &|b: &mut Vec<u8>| b[34..38].copy_from_slice(&2u32.to_le_bytes()),
                "bmp image size under pixel rows",
            ),
        ];
        for (f, label) in bmp_bad {
            add(27, &bmp(f), false, label);
        }
        // S/JIS: ASCII, halfwidth katakana, double-byte.
        add(3, b"abc", true, "pin: sjis ascii");
        add(3, &[0xB6, 0xC0], true, "pin: sjis halfwidth katakana");
        add(3, &[0x82, 0xA0, 0x82, 0xA2], true, "pin: sjis double-byte");
        for (value, label) in [
            (vec![0x82], "sjis lead byte alone"),
            (vec![0x82, 0x20], "sjis trail space"),
            (vec![0x82, 0x7F], "sjis trail DEL"),
            (vec![0xFF], "sjis FF"),
            (vec![0xFD], "sjis FD"),
            (vec![0x80], "sjis 80"),
            (vec![0xA0], "sjis A0"),
            (vec![b'a', 0xE0], "sjis truncated pair"),
        ] {
            add(3, &value, false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ilst image/sjis cases wrong: {bad:?}");
    }

    // ---- proof235 seeded helpers ----
    fn p235_curves(n: usize) -> Vec<u8> {
        let mut e = Vec::new();
        for _ in 0..n {
            e.extend_from_slice(b"curv");
            e.extend_from_slice(&[0; 8]); // reserved + count 0
        }
        e
    }
    /// An mAB/mBA element: header plus the given stage
    /// slots (0 B curves, 1 matrix, 2 M curves, 3 CLUT,
    /// 4 A curves) laid out in slot order given.
    fn p235_lut(kind: &[u8; 4], inputs: u8, outputs: u8, stages: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut offsets = [0u32; 5];
        let mut at = 32usize;
        for (slot, body) in stages {
            offsets[*slot] = at as u32;
            at += (body.len() + 3) & !3;
        }
        let mut e = vec![0u8; at];
        e[..4].copy_from_slice(kind);
        e[8] = inputs;
        e[9] = outputs;
        for (i, offset) in offsets.iter().enumerate() {
            e[12 + 4 * i..16 + 4 * i].copy_from_slice(&offset.to_be_bytes());
        }
        for (slot, body) in stages {
            let at = offsets[*slot] as usize;
            e[at..at + body.len()].copy_from_slice(body);
        }
        e
    }
    fn p235_clut(dims: &[u8], precision: u8, values: usize) -> Vec<u8> {
        let mut e = vec![0u8; 20];
        e[..dims.len()].copy_from_slice(dims);
        e[16] = precision;
        let nodes: usize = dims.iter().map(|d| *d as usize).product();
        e.resize(20 + nodes * values * precision as usize, 0);
        e
    }

    #[test]
    fn proof235_heif_icc_mab_mba_contents_and_class_tags() {
        // mAB/mBA stage contents are exact, not just
        // offsets inside the element: B curves always,
        // A curves iff CLUT, M curves iff matrix (the
        // four legal stage combinations), curve arrays
        // of the channel count their stage states,
        // a 48-byte matrix, and a CLUT whose grid,
        // precision, and data fit exactly. Transform
        // channel counts agree with the profile (A2B:
        // data channels in, 3 out; B2A the reverse).
        // Classes whose required tags are unambiguous
        // carry them: link A2B0+pseq, abst A2B0, nmcl
        // ncl2 (each with cprt).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let base: Vec<(&[u8; 4], Vec<u8>)> = p236_joined(&[p236_base(), p236_matrix()]);
        let with = |extra: &[(&[u8; 4], Vec<u8>)]| {
            let mut tags = base.clone();
            for (sig, element) in extra {
                tags.retain(|(s, _)| s != sig);
                tags.push((sig, element.clone()));
            }
            p234_icc(&tags)
        };
        let classed = |class: &[u8; 4], tags: &[(&[u8; 4], Vec<u8>)]| {
            let mut p = p234_icc(tags);
            p[12..16].copy_from_slice(class);
            p
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let b_only = p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(3))]);
        let full = p235_lut(
            b"mAB ",
            3,
            3,
            &[
                (0, p235_curves(3)),
                (1, vec![0u8; 48]),
                (2, p235_curves(3)),
                (3, p235_clut(&[2, 2, 2], 1, 3)),
                (4, p235_curves(3)),
            ],
        );
        add(&with(&[(b"A2B0", b_only.clone())]), true, "pin: mAB B only");
        add(
            &with(&[(b"A2B0", full.clone())]),
            true,
            "pin: mAB all stages",
        );
        add(
            &with(&[(
                b"B2A0",
                p235_lut(
                    b"mBA ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (1, vec![0u8; 48]),
                        (2, p235_curves(3)),
                        (3, p235_clut(&[2, 2, 2], 2, 3)),
                        (4, p235_curves(3)),
                    ],
                ),
            )]),
            true,
            "pin: mBA all stages",
        );
        add(
            &with(&[(
                b"A2B0",
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[(0, p235_curves(3)), (2, p235_curves(3)), (1, vec![0u8; 48])],
                ),
            )]),
            true,
            "pin: mAB M+matrix+B",
        );

        // Class-required tags.
        add(
            &classed(
                b"link",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", b_only.clone()),
                    (b"pseq", p236_pseq()),
                ],
            ),
            true,
            "pin: link desc+cprt+A2B0+pseq, no wtpt",
        );
        add(
            &classed(b"link", &base),
            false,
            "link without A2B0/pseq/cprt",
        );
        add(
            &classed(
                b"link",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", b_only.clone()),
                ],
            ),
            false,
            "link without pseq",
        );
        add(
            &{
                let mut p = classed(
                    b"abst",
                    &[
                        (b"desc", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"cprt", p234_mluc()),
                        (b"A2B0", b_only.clone()),
                    ],
                );
                p[16..20].copy_from_slice(b"Lab ");
                p[20..24].copy_from_slice(b"Lab ");
                p
            },
            true,
            "pin: abst with A2B0",
        );
        add(&classed(b"abst", &base), false, "abst without A2B0/cprt");
        add(
            &classed(
                b"nmcl",
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"cprt", p234_mluc()),
                    (b"ncl2", p236_ncl2()),
                ],
            ),
            true,
            "pin: nmcl with ncl2",
        );
        add(&classed(b"nmcl", &base), false, "nmcl without ncl2/cprt");
        // Stage-combination and content failures.
        let lut_cases: Vec<(Vec<u8>, &str)> = vec![
            (p235_lut(b"mAB ", 3, 3, &[]), "mAB no stages"),
            (
                p235_lut(b"mAB ", 3, 3, &[(4, p235_curves(3))]),
                "mAB A curves only",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(3)), (4, p235_curves(3))]),
                "mAB A curves without CLUT",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[(0, p235_curves(3)), (3, p235_clut(&[2, 2, 2], 1, 3))],
                ),
                "mAB CLUT without A curves",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(3)), (1, vec![0u8; 48])]),
                "mAB matrix without M curves",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(3)), (2, p235_curves(3))]),
                "mAB M curves without matrix",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(2))]),
                "mAB two B curves for 3 outputs",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(4))]),
                "mAB four B curves for 3 outputs",
            ),
            (
                p235_lut(b"mAB ", 1, 3, &[(0, p235_curves(3))]),
                "mAB A2B input channels not data space",
            ),
            (
                p235_lut(b"mAB ", 3, 1, &[(0, p235_curves(1))]),
                "mAB A2B output channels not PCS",
            ),
            (
                p235_lut(b"mAB ", 16, 3, &[(0, p235_curves(3))]),
                "mAB input channels 16",
            ),
            (
                p235_lut(b"mAB ", 3, 3, &[(0, p234_d50())]),
                "mAB B stage is XYZ element",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[(0, p235_curves(3)), (1, vec![0u8; 44]), (2, p235_curves(3))],
                ),
                "mAB matrix 44 bytes",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (3, p235_clut(&[2, 0, 2], 1, 3)),
                        (4, p235_curves(3)),
                    ],
                ),
                "mAB CLUT grid dim zero",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (3, p235_clut(&[2, 2, 2, 2], 1, 3)),
                        (4, p235_curves(3)),
                    ],
                ),
                "mAB CLUT grid past input channels",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (3, p235_clut(&[2, 2, 2], 3, 3)),
                        (4, p235_curves(3)),
                    ],
                ),
                "mAB CLUT precision 3",
            ),
            (
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (3, {
                            let mut c = p235_clut(&[2, 2, 2], 1, 3);
                            c.truncate(30);
                            c
                        }),
                        (4, p235_curves(3)),
                    ],
                ),
                "mAB CLUT data truncated",
            ),
            (
                p235_lut(b"mBA ", 3, 1, &[(0, p235_curves(3))]),
                "mBA B2A output channels not data space",
            ),
        ];
        for (element, label) in lut_cases {
            let tag: &[u8; 4] = if label.starts_with("mBA") {
                b"B2A0"
            } else {
                b"A2B0"
            };
            add(&with(&[(tag, element)]), false, label);
        }
        // Header-level mutations of the exact full form:
        // duplicate stage offset, unaligned offset,
        // trailing non-zero garbage, CLUT pad byte.
        let mut dup = full.clone();
        let a_off = dup[28..32].to_vec();
        dup[12..16].copy_from_slice(&a_off);
        add(&with(&[(b"A2B0", dup)]), false, "mAB B offset aliases A");
        let mut unaligned = b_only.clone();
        unaligned[12..16].copy_from_slice(&34u32.to_be_bytes());
        add(
            &with(&[(b"A2B0", unaligned)]),
            false,
            "mAB stage offset unaligned",
        );
        let mut garbage = b_only.clone();
        garbage.extend_from_slice(&[9, 0, 0, 0]);
        add(
            &with(&[(b"A2B0", garbage)]),
            false,
            "mAB trailing garbage past stages",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC mAB/class cases wrong: {bad:?}");
    }

    #[test]
    fn proof235_heif_ilst_png_inflate_bmp_rle_jpeg_segments() {
        // PNG IDATs concatenate to one zlib stream that
        // inflates to exactly the scanlines the IHDR
        // states (filter byte 0..=4 per row, Adam7 pass
        // geometry when interlaced) with a matching
        // Adler-32. BMP RLE streams walk their rows:
        // runs/absolute/delta stay inside the geometry
        // and an end-of-bitmap marker ends the value
        // exactly. JPEG values are whole segment
        // streams: length-prefixed segments fit, a SOF
        // precedes SOS, scans end at a marker, and EOI
        // is exactly last.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |code: u32, value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(code, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgba = zlib(&[0, 10, 20, 30, 255]);
        add(
            14,
            &png(p234_ihdr(1, 1, 8, 6), &[(b"IDAT", rgba.clone())]),
            true,
            "pin: png IDAT inflates to scanline",
        );
        let (head, tail) = rgba.split_at(4);
        add(
            14,
            &png(
                p234_ihdr(1, 1, 8, 6),
                &[(b"IDAT", head.to_vec()), (b"IDAT", tail.to_vec())],
            ),
            true,
            "pin: png IDAT split stream",
        );
        add(
            14,
            &png(p234_ihdr(8, 1, 1, 0), &[(b"IDAT", zlib(&[0, 0xAA]))]),
            true,
            "pin: png grayscale depth1 row",
        );
        // Interlaced 8x8 RGBA8: Adam7 passes give rows
        // of 1,1,2,2,4,4,8 pixels over 1,1,1,2,2,4,8
        // rows: raw = sum rows*(1+4*pass_w).
        let mut raw = Vec::new();
        for (rows, pass_w) in [
            (1usize, 1usize),
            (1, 1),
            (1, 2),
            (2, 2),
            (2, 4),
            (4, 4),
            (4, 8),
        ] {
            for _ in 0..rows {
                raw.resize(raw.len() + 1 + 4 * pass_w, 0);
            }
        }
        let mut ihdr = p234_ihdr(8, 8, 8, 6);
        ihdr[12] = 1;
        add(
            14,
            &png(ihdr.clone(), &[(b"IDAT", zlib(&raw))]),
            true,
            "pin: png interlaced Adam7 rows",
        );
        add(
            14,
            &png(ihdr, &[(b"IDAT", zlib(&vec![0u8; 8 * 33]))]),
            false,
            "png interlaced raw sized as plain",
        );
        let mut bad_adler = rgba.clone();
        let n = bad_adler.len();
        bad_adler[n - 1] ^= 1;
        let mut fdict = rgba.clone();
        fdict[1] = 0xBB; // FDICT set, check bits kept valid-ish
        for (idat, label) in [
            (
                vec![0x78, 0x9C, 0x63, 0, 0, 0, 2, 0, 1],
                "png IDAT adler/raw wrong",
            ),
            (b"not-zlib!".to_vec(), "png IDAT not zlib"),
            (Vec::new(), "png IDAT empty"),
            (zlib(&[0]), "png raw under scanline"),
            (zlib(&[0, 1, 2, 3, 4, 5]), "png raw past scanline"),
            (zlib(&[5, 1, 2, 3, 4]), "png filter byte 5"),
            (bad_adler, "png adler mismatch"),
            (fdict, "png zlib FDICT"),
            (
                {
                    let mut v = rgba.clone();
                    v.push(0);
                    v
                },
                "png trailing byte after zlib",
            ),
        ] {
            add(
                14,
                &png(p234_ihdr(1, 1, 8, 6), &[(b"IDAT", idat)]),
                false,
                label,
            );
        }
        add(
            14,
            &png(p234_ihdr(2, 1, 8, 6), &[(b"IDAT", rgba.clone())]),
            false,
            "png raw sized for narrower IHDR",
        );
        // BMP RLE.
        let bmp_rle = |bpp: u16, w: i32, h: i32, stream: &[u8], image_size: u32| {
            let offset = 62usize; // header + 2 palette entries
            let mut b = vec![0u8; offset + stream.len()];
            b[..2].copy_from_slice(b"BM");
            let total = b.len() as u32;
            b[2..6].copy_from_slice(&total.to_le_bytes());
            b[10..14].copy_from_slice(&(offset as u32).to_le_bytes());
            b[14..18].copy_from_slice(&40u32.to_le_bytes());
            b[18..22].copy_from_slice(&w.to_le_bytes());
            b[22..26].copy_from_slice(&h.to_le_bytes());
            b[26..28].copy_from_slice(&1u16.to_le_bytes());
            b[28..30].copy_from_slice(&bpp.to_le_bytes());
            let compression: u32 = if bpp == 8 { 1 } else { 2 };
            b[30..34].copy_from_slice(&compression.to_le_bytes());
            b[34..38].copy_from_slice(&image_size.to_le_bytes());
            b[46..50].copy_from_slice(&2u32.to_le_bytes());
            b[offset..].copy_from_slice(stream);
            b
        };
        let rle8 = |stream: &[u8]| bmp_rle(8, 4, 2, stream, stream.len() as u32);
        add(
            27,
            &rle8(&[4, 7, 0, 0, 4, 9, 0, 1]),
            true,
            "pin: bmp RLE8 rows",
        );
        add(
            27,
            &rle8(&[4, 7, 0, 0, 4, 9, 0, 0, 0, 1]),
            true,
            "pin: bmp RLE EOL after last row",
        );
        add(
            27,
            &bmp_rle(8, 4, 1, &[0, 3, 1, 2, 3, 0, 1, 4, 0, 1], 10),
            true,
            "pin: bmp RLE8 absolute",
        );
        add(
            27,
            &rle8(&[0, 2, 1, 1, 3, 5, 0, 1]),
            true,
            "pin: bmp RLE8 delta",
        );
        add(
            27,
            &bmp_rle(4, 4, 1, &[4, 0x12, 0, 1], 4),
            true,
            "pin: bmp RLE4 run",
        );
        add(
            27,
            &bmp_rle(4, 5, 1, &[0, 5, 0x12, 0x34, 0x50, 0, 0, 1], 8),
            true,
            "pin: bmp RLE4 absolute padded",
        );
        add(
            27,
            &bmp_rle(8, 4, 2, &[4, 7, 0, 1], 0),
            true,
            "pin: bmp RLE early end, image size zero",
        );
        for (value, label) in [
            (rle8(&[4, 7, 0, 0, 4, 9]), "bmp RLE no end marker"),
            (rle8(&[4, 7, 0]), "bmp RLE truncated pair"),
            (rle8(&[5, 7, 0, 1]), "bmp RLE run past width"),
            (rle8(&[3, 7, 2, 7, 0, 1]), "bmp RLE second run past width"),
            (
                bmp_rle(8, 4, 1, &[0, 5, 1, 2, 3, 4, 5, 0, 0, 1], 10),
                "bmp RLE absolute past width",
            ),
            (
                bmp_rle(8, 4, 1, &[0, 3, 1, 2], 4),
                "bmp RLE absolute data truncated",
            ),
            (rle8(&[0, 2, 5, 0, 0, 1]), "bmp RLE delta past width"),
            (rle8(&[0, 2, 0, 3, 0, 1]), "bmp RLE delta past height"),
            (rle8(&[0, 2, 1]), "bmp RLE delta truncated"),
            (
                rle8(&[4, 7, 0, 0, 4, 9, 0, 0, 0, 0, 0, 1]),
                "bmp RLE rows past height",
            ),
            (
                rle8(&[4, 7, 0, 0, 4, 9, 0, 1, 0, 0]),
                "bmp RLE bytes after end marker",
            ),
            (
                bmp_rle(8, 4, 2, &[4, 7, 0, 1], 99),
                "bmp RLE image size not stream",
            ),
            (
                bmp_rle(8, 4, -2, &[4, 7, 0, 0, 4, 9, 0, 1], 8),
                "bmp RLE top-down",
            ),
            (rle8(&[]), "bmp RLE empty stream"),
            (rle8(&[0, 1]), "pin: bmp RLE end only"),
        ] {
            let want = label.starts_with("pin:");
            add(27, &value, want, label);
        }
        // JPEG segments.
        let seg = |marker: u8, payload: &[u8]| {
            let mut s = vec![0xFF, marker];
            s.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            s.extend_from_slice(payload);
            s
        };
        let sof = |marker: u8, precision: u8, w: u16, h: u16, comps: &[(u8, u8, u8)]| {
            let mut p = vec![precision];
            p.extend_from_slice(&h.to_be_bytes());
            p.extend_from_slice(&w.to_be_bytes());
            p.push(comps.len() as u8);
            for (id, sampling, quant) in comps {
                p.extend_from_slice(&[*id, *sampling, *quant]);
            }
            seg(marker, &p)
        };
        let sos = |comps: &[(u8, u8)]| {
            let mut p = vec![comps.len() as u8];
            for (id, tables) in comps {
                p.extend_from_slice(&[*id, *tables]);
            }
            p.extend_from_slice(&[0, 63, 0]);
            seg(0xDA, &p)
        };
        let dqt = seg(0xDB, &[&[0u8][..], &[0u8; 64][..]].concat());
        let dht = {
            let mut p = vec![0u8, 1];
            p.extend_from_slice(&[0; 15]);
            p.push(0);
            seg(0xC4, &p)
        };
        let scan: &[u8] = &[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56];
        let jpeg = |parts: &[&[u8]]| {
            let mut v = vec![0xFF, 0xD8];
            for part in parts {
                v.extend_from_slice(part);
            }
            v.extend_from_slice(&[0xFF, 0xD9]);
            v
        };
        let app0 = seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let sof0 = sof(0xC0, 8, 1, 1, &[(1, 0x11, 0)]);
        let sos1 = sos(&[(1, 0x00)]);
        add(
            13,
            &jpeg(&[&app0, &dqt, &sof0, &dht, &sos1, scan]),
            true,
            "pin: jpeg whole segments and scan",
        );
        add(
            13,
            &jpeg(&[
                &sof(0xC2, 8, 8, 8, &[(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)]),
                &sos(&[(1, 0x00)]),
                scan,
                &sos(&[(2, 0x11), (3, 0x11)]),
                scan,
            ]),
            true,
            "pin: jpeg progressive two scans",
        );
        let mut trailing = jpeg(&[&sof0, &sos1, scan]);
        trailing.push(0);
        for (value, label) in [
            (jpeg(&[]), "jpeg SOI EOI only"),
            (
                vec![0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xD9],
                "jpeg APP0 no length",
            ),
            (
                jpeg(&[&[0xFF, 0xE0, 0, 100, 1, 2], &sof0, &sos1, scan]),
                "jpeg segment length past value",
            ),
            (
                jpeg(&[&[0xFF, 0xE0, 0, 1], &sof0, &sos1, scan]),
                "jpeg segment length 1",
            ),
            (jpeg(&[&sos1, scan]), "jpeg SOS before SOF"),
            (
                jpeg(&[&sof(0xC0, 8, 1, 0, &[(1, 0x11, 0)]), &sos1, scan]),
                "jpeg SOF height zero",
            ),
            (
                jpeg(&[&sof(0xC0, 9, 1, 1, &[(1, 0x11, 0)]), &sos1, scan]),
                "jpeg SOF precision 9",
            ),
            (
                jpeg(&[&sof(0xC0, 8, 1, 1, &[]), &sos1, scan]),
                "jpeg SOF no components",
            ),
            (
                jpeg(&[&sof(0xC0, 8, 1, 1, &[(1, 0x51, 0)]), &sos1, scan]),
                "jpeg SOF sampling factor 5",
            ),
            (jpeg(&[&sof0, &sof0, &sos1, scan]), "jpeg duplicate SOF"),
            (
                jpeg(&[&sof0, &sos(&[(2, 0x00)]), scan]),
                "jpeg SOS component not in SOF",
            ),
            (
                jpeg(&[&seg(0xDB, &[0, 1, 2, 3]), &sof0, &sos1, scan]),
                "jpeg DQT size not table",
            ),
            (
                jpeg(&[&seg(0xC4, &[0, 2, 0, 0]), &sof0, &sos1, scan]),
                "jpeg DHT counts past segment",
            ),
            (
                jpeg(&[&[0xFF, 0x00], &sof0, &sos1, scan]),
                "jpeg stuffed FF outside scan",
            ),
            (
                jpeg(&[&[0xFF, 0xD0], &sof0, &sos1, scan]),
                "jpeg restart marker outside scan",
            ),
            (jpeg(&[&sof0]), "jpeg SOF no scan"),
            (trailing, "jpeg trailing byte after EOI"),
            (
                {
                    let mut v = jpeg(&[&sof0, &sos1, scan]);
                    v.truncate(v.len() - 2);
                    v
                },
                "jpeg scan no EOI",
            ),
        ] {
            add(13, &value, false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ilst png/bmp/jpeg cases wrong: {bad:?}");
    }

    // ---- proof236 seeded helpers ----
    fn p236_curv0() -> Vec<u8> {
        let mut e = b"curv".to_vec();
        e.extend_from_slice(&[0; 8]);
        e
    }
    fn p236_mft2(inputs: u8, outputs: u8) -> Vec<u8> {
        // lut16, grid 2, 2-entry in/out tables.
        let size = 52
            + 4 * inputs as usize
            + 2 * (2usize.pow(inputs as u32)) * outputs as usize
            + 4 * outputs as usize;
        let mut e = vec![0u8; size];
        e[..4].copy_from_slice(b"mft2");
        e[8] = inputs;
        e[9] = outputs;
        e[10] = 2;
        e[48..50].copy_from_slice(&2u16.to_be_bytes());
        e[50..52].copy_from_slice(&2u16.to_be_bytes());
        e
    }
    fn p236_mft1(inputs: u8, outputs: u8, grid: u8) -> Vec<u8> {
        // lut8: 48 + 256*in + grid^in*out + 256*out.
        let size = 48
            + 256 * inputs as usize
            + (grid as usize).pow(inputs as u32) * outputs as usize
            + 256 * outputs as usize;
        let mut e = vec![0u8; size];
        e[..4].copy_from_slice(b"mft1");
        e[8] = inputs;
        e[9] = outputs;
        e[10] = grid;
        e
    }
    fn p236_matrix() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![
            (b"rXYZ", p234_xyz(0x6FA2, 0x38F5, 0x0390)),
            (b"gXYZ", p234_xyz(0x6299, 0xB785, 0x18DA)),
            (b"bXYZ", p234_xyz(0x24A0, 0x0F84, 0xB6CF)),
            (b"rTRC", p236_curv0()),
            (b"gTRC", p236_curv0()),
            (b"bTRC", p236_curv0()),
        ]
    }
    fn p236_base() -> Vec<(&'static [u8; 4], Vec<u8>)> {
        vec![
            (b"desc", p234_mluc()),
            (b"cprt", p234_mluc()),
            (b"wtpt", p234_d50()),
        ]
    }
    fn p236_profile(class: &[u8; 4], space: &[u8; 4], tags: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut p = p234_icc(tags);
        p[12..16].copy_from_slice(class);
        p[16..20].copy_from_slice(space);
        p
    }
    fn p236_joined(parts: &[Vec<(&'static [u8; 4], Vec<u8>)>]) -> Vec<(&'static [u8; 4], Vec<u8>)> {
        parts.concat()
    }

    /// One exact pseq element: one profile entry.
    fn p236_pseq() -> Vec<u8> {
        let mut e = b"pseq".to_vec();
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(&1u32.to_be_bytes());
        e.extend_from_slice(b"mnfr");
        e.extend_from_slice(b"modl");
        e.extend_from_slice(&[0; 8]);
        e.extend_from_slice(b"CRT ");
        e.extend_from_slice(&p234_mluc());
        e.extend_from_slice(&p234_mluc());
        e
    }
    /// One exact ncl2 element: one named colour, three
    /// device coordinates.
    fn p236_ncl2() -> Vec<u8> {
        let mut e = b"ncl2".to_vec();
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(&0u32.to_be_bytes());
        e.extend_from_slice(&1u32.to_be_bytes());
        e.resize(80, 0);
        e.extend_from_slice(b"red");
        e.resize(80 + 32 + 6 + 6, 0);
        e
    }

    #[test]
    fn proof236_heif_icc_matrix_lut_class_tags() {
        // mntr/scnr/prtr/spac profiles state a transform
        // a decoder can apply: RGB input/display profiles
        // carry the whole matrix model (r/g/b XYZ + TRC)
        // or a LUT model, gray profiles a kTRC or LUT,
        // other spaces a LUT; output profiles also carry
        // the gamut tag, and only input profiles may omit
        // the B2A direction. A partial matrix, matrix
        // tags in a non-RGB space, or a kTRC in a non-gray
        // space is inconsistent, not an alternative model.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let lut33 = || {
            vec![
                (b"A2B0" as &[u8; 4], p236_mft2(3, 3)),
                (b"B2A0", p236_mft2(3, 3)),
            ]
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let base = p236_base();
        let matrix = p236_matrix();
        for (class, tags, label) in [
            (
                b"mntr" as &[u8; 4],
                p236_joined(&[base.clone(), matrix.clone()]),
                "pin: mntr matrix model",
            ),
            (
                b"scnr",
                p236_joined(&[base.clone(), matrix.clone()]),
                "pin: scnr matrix model",
            ),
            (
                b"mntr",
                p236_joined(&[base.clone(), lut33()]),
                "pin: mntr LUT model",
            ),
            (
                b"scnr",
                p236_joined(&[base.clone(), vec![(b"A2B0", p236_mft2(3, 3))]]),
                "pin: scnr LUT A2B only",
            ),
            (
                b"spac",
                p236_joined(&[base.clone(), lut33()]),
                "pin: spac LUT model",
            ),
            (
                b"prtr",
                p236_joined(&[base.clone(), lut33(), vec![(b"gamt", p236_mft2(3, 1))]]),
                "pin: prtr LUT plus gamut",
            ),
            (
                b"mntr",
                p236_joined(&[base.clone(), matrix.clone(), lut33()]),
                "pin: mntr matrix and LUT",
            ),
        ] {
            add(&p236_profile(class, b"RGB ", &tags), true, label);
        }
        add(
            &p236_profile(
                b"mntr",
                b"GRAY",
                &p236_joined(&[base.clone(), vec![(b"kTRC", p236_curv0())]]),
            ),
            true,
            "pin: gray mntr kTRC",
        );
        add(
            &p236_profile(
                b"scnr",
                b"GRAY",
                &p236_joined(&[base.clone(), vec![(b"A2B0", p236_mft2(1, 3))]]),
            ),
            true,
            "pin: gray scnr LUT",
        );
        add(
            &p236_profile(
                b"prtr",
                b"CMYK",
                &p236_joined(&[
                    base.clone(),
                    vec![
                        (b"A2B0", p236_mft2(4, 3)),
                        (b"B2A0", p236_mft2(3, 4)),
                        (b"gamt", p236_mft2(4, 1)),
                    ],
                ]),
            ),
            true,
            "pin: cmyk prtr LUT plus gamut",
        );
        // No transform at all, per class.
        for class in [b"mntr" as &[u8; 4], b"scnr", b"prtr", b"spac"] {
            add(
                &p236_profile(class, b"RGB ", &base),
                false,
                "class profile desc+wtpt only",
            );
        }
        // Partial matrix: one tag, and five of six.
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[base.clone(), matrix[..1].to_vec()]),
            ),
            false,
            "mntr rXYZ only",
        );
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[base.clone(), matrix[..5].to_vec()]),
            ),
            false,
            "mntr matrix missing bTRC",
        );
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[base.clone(), matrix[..1].to_vec(), lut33()]),
            ),
            false,
            "mntr partial matrix plus LUT",
        );
        // LUT direction/gamut completeness per class.
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[base.clone(), vec![(b"A2B0", p236_mft2(3, 3))]]),
            ),
            false,
            "mntr LUT without B2A0",
        );
        add(
            &p236_profile(
                b"spac",
                b"RGB ",
                &p236_joined(&[base.clone(), vec![(b"A2B0", p236_mft2(3, 3))]]),
            ),
            false,
            "spac LUT without B2A0",
        );
        add(
            &p236_profile(b"prtr", b"RGB ", &p236_joined(&[base.clone(), lut33()])),
            false,
            "prtr LUT without gamut",
        );
        add(
            &p236_profile(
                b"prtr",
                b"RGB ",
                &p236_joined(&[base.clone(), matrix.clone()]),
            ),
            false,
            "prtr matrix model only",
        );
        add(
            &p236_profile(
                b"spac",
                b"RGB ",
                &p236_joined(&[base.clone(), matrix.clone()]),
            ),
            false,
            "spac matrix model only",
        );
        // Space/model consistency.
        add(
            &p236_profile(b"mntr", b"GRAY", &base),
            false,
            "gray mntr no kTRC or LUT",
        );
        add(
            &p236_profile(
                b"mntr",
                b"GRAY",
                &p236_joined(&[base.clone(), matrix.clone()]),
            ),
            false,
            "gray mntr matrix tags",
        );
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[base.clone(), vec![(b"kTRC", p236_curv0())]]),
            ),
            false,
            "rgb mntr kTRC only",
        );
        add(
            &p236_profile(
                b"mntr",
                b"CMYK",
                &p236_joined(&[base.clone(), vec![(b"A2B0", p236_mft2(4, 3))]]),
            ),
            false,
            "cmyk mntr LUT without B2A0",
        );
        add(
            &p236_profile(
                b"mntr",
                b"CMYK",
                &p236_joined(&[base.clone(), matrix.clone()]),
            ),
            false,
            "cmyk mntr matrix tags",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC matrix/LUT cases wrong: {bad:?}");
    }

    #[test]
    fn proof236_heif_icc_pseq_ncl2_internals_and_colr_size() {
        // pseq/ncl2 elements are structured, not opaque:
        // pseq states a count of profile entries (signa-
        // tures, attributes, technology, two mluc descrip-
        // tions) consumed exactly; ncl2 states a vendor
        // flag, a count, prefix/suffix, and that many
        // named colours (32-byte name, PCS and device
        // coordinates for the profile's channels) con-
        // sumed exactly. No colr size cap rejects a
        // legitimate large LUT profile: a 1611-byte mft1
        // A2B0 (grid 3, 3->3) and larger grids are exact.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let pseq_entry = |manuf: &[u8; 4]| {
            let mut e = manuf.to_vec();
            e.extend_from_slice(b"modl");
            e.extend_from_slice(&[0; 8]); // attributes
            e.extend_from_slice(b"CRT "); // technology
            e.extend_from_slice(&p234_mluc());
            e.extend_from_slice(&p234_mluc());
            e
        };
        let pseq = |entries: &[Vec<u8>]| {
            let mut e = b"pseq".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for entry in entries {
                e.extend_from_slice(entry);
            }
            e
        };
        let field32 = |text: &[u8]| {
            let mut f = vec![0u8; 32];
            f[..text.len()].copy_from_slice(text);
            f
        };
        let ncl2 = |channels: usize, names: &[&[u8]]| {
            let mut e = b"ncl2".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&0u32.to_be_bytes()); // vendor flag
            e.extend_from_slice(&(names.len() as u32).to_be_bytes());
            e.extend_from_slice(&field32(b"pre"));
            e.extend_from_slice(&field32(b"suf"));
            for name in names {
                e.extend_from_slice(&field32(name));
                e.extend_from_slice(&[0; 6]); // PCS coordinates
                e.resize(e.len() + 2 * channels, 0);
            }
            e
        };
        let link = |pseq_element: Vec<u8>| {
            p236_profile(
                b"link",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"pseq", pseq_element),
                ],
            )
        };
        let nmcl = |ncl2_element: Vec<u8>| {
            p236_profile(
                b"nmcl",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"cprt", p234_mluc()),
                    (b"ncl2", ncl2_element),
                ],
            )
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        add(
            &link(pseq(&[pseq_entry(b"mnfr"), pseq_entry(b"othr")])),
            true,
            "pin: link pseq two entries",
        );
        add(
            &nmcl(ncl2(3, &[b"red", b"green"])),
            true,
            "pin: nmcl ncl2 two colours",
        );
        let opaque = |sig: &[u8; 4]| {
            let mut e = sig.to_vec();
            e.extend_from_slice(&[0; 12]);
            e
        };
        add(&link(opaque(b"pseq")), false, "pseq opaque blob");
        add(&nmcl(opaque(b"ncl2")), false, "ncl2 opaque blob");
        add(&link(pseq(&[])), false, "pseq count zero");
        add(&nmcl(ncl2(3, &[])), false, "ncl2 count zero");
        let mut pseq_count2 = pseq(&[pseq_entry(b"mnfr")]);
        pseq_count2[8..12].copy_from_slice(&2u32.to_be_bytes());
        add(&link(pseq_count2), false, "pseq count past entries");
        let mut pseq_trailing = pseq(&[pseq_entry(b"mnfr")]);
        pseq_trailing.extend_from_slice(&[0; 4]);
        add(&link(pseq_trailing), false, "pseq trailing bytes");
        let mut pseq_truncated = pseq(&[pseq_entry(b"mnfr")]);
        pseq_truncated.truncate(pseq_truncated.len() - 4);
        add(&link(pseq_truncated), false, "pseq entry truncated");
        add(
            &link(pseq(&[pseq_entry(b"\x01nfr")])),
            false,
            "pseq manufacturer control byte",
        );
        let mut bad_mluc = pseq_entry(b"mnfr");
        bad_mluc[20..24].copy_from_slice(b"text"); // first description type
        add(&link(pseq(&[bad_mluc])), false, "pseq description not mluc");
        let mut mluc_count0 = pseq_entry(b"mnfr");
        mluc_count0[28..32].copy_from_slice(&0u32.to_be_bytes());
        add(&link(pseq(&[mluc_count0])), false, "pseq mluc count zero");
        let mut ncl2_count3 = ncl2(3, &[b"red"]);
        ncl2_count3[12..16].copy_from_slice(&3u32.to_be_bytes());
        add(&nmcl(ncl2_count3), false, "ncl2 count past colours");
        let mut ncl2_trailing = ncl2(3, &[b"red"]);
        ncl2_trailing.extend_from_slice(&[0; 4]);
        add(&nmcl(ncl2_trailing), false, "ncl2 trailing bytes");
        add(
            &nmcl(ncl2(2, &[b"red"])),
            false,
            "ncl2 device coords under channels",
        );
        add(
            &nmcl(ncl2(4, &[b"red"])),
            false,
            "ncl2 device coords past channels",
        );
        add(
            &nmcl(ncl2(3, &[b"red", b"red"])),
            false,
            "ncl2 duplicate colour name",
        );
        add(&nmcl(ncl2(3, &[b""])), false, "ncl2 empty colour name");
        let mut ncl2_vendor = ncl2(3, &[b"red"]);
        ncl2_vendor[8..12].copy_from_slice(&2u32.to_be_bytes());
        add(&nmcl(ncl2_vendor), false, "ncl2 vendor flag 2");
        let mut ncl2_prefix = ncl2(3, &[b"red"]);
        ncl2_prefix[16] = b'a';
        ncl2_prefix[17] = 0;
        ncl2_prefix[18] = b'b'; // text after the NUL padding starts
        add(&nmcl(ncl2_prefix), false, "ncl2 prefix text after NUL");
        let mut ncl2_name = ncl2(3, &[b"red"]);
        ncl2_name[80] = 1; // first colour name byte
        add(&nmcl(ncl2_name), false, "ncl2 colour name control byte");
        // Bad internals are rejected wherever the tag sits.
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[p236_base(), p236_matrix(), vec![(b"pseq", opaque(b"pseq"))]]),
            ),
            false,
            "mntr opaque pseq",
        );
        // colr size: legitimate large mft1 LUTs are exact.
        // A grid-3 3->3 mft1 element is 1665 bytes
        // (48 + 768 + 27*3 + 768); a 1611-byte element
        // undercounts the CLUT by its output channels
        // and is truncated, not capped.
        for (grid, label) in [
            (3u8, "pin: colr mft1 grid 3 A2B0"),
            (9, "pin: colr mft1 grid 9 A2B0"),
            (17, "pin: colr mft1 grid 17 A2B0"),
        ] {
            let element = p236_mft1(3, 3, grid);
            if grid == 3 {
                assert_eq!(element.len(), 1665);
            }
            add(
                &p236_profile(
                    b"mntr",
                    b"RGB ",
                    &p236_joined(&[
                        p236_base(),
                        vec![(b"A2B0", element), (b"B2A0", p236_mft2(3, 3))],
                    ]),
                ),
                true,
                label,
            );
        }
        let mut mft1_short = p236_mft1(3, 3, 3);
        mft1_short.truncate(1611);
        add(
            &p236_profile(
                b"mntr",
                b"RGB ",
                &p236_joined(&[
                    p236_base(),
                    vec![(b"A2B0", mft1_short), (b"B2A0", p236_mft2(3, 3))],
                ]),
            ),
            false,
            "colr mft1 1611-byte element CLUT truncated",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC pseq/ncl2/colr cases wrong: {bad:?}");
    }

    #[test]
    fn proof236_heif_ilst_png_palette_unfilter_trns() {
        // Palette PNGs are unfiltered, not just inflated:
        // every reconstructed index (packed at depths
        // 1/2/4, one byte at depth 8, Adam7 passes when
        // interlaced) names a PLTE entry, under every
        // filter type. tRNS is exact for its colour type:
        // after PLTE and before IDAT for palette images,
        // no longer than the palette; two/six sample bytes
        // in range for gray/RGB; never with an alpha
        // channel or twice.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let pal = |w: u32, h: u32, depth: u8, entries: usize, raw: &[u8]| {
            png(
                p234_ihdr(w, h, depth, 3),
                &[(b"PLTE", vec![0u8; 3 * entries]), (b"IDAT", zlib(raw))],
            )
        };
        add(
            &pal(2, 1, 8, 2, &[0, 0, 1]),
            true,
            "pin: palette indices in range",
        );
        add(&pal(1, 1, 8, 2, &[0, 2]), false, "palette index past PLTE");
        add(&pal(1, 1, 8, 2, &[0, 255]), false, "palette index 255 of 2");
        add(
            &pal(2, 1, 4, 2, &[0, 0x01]),
            true,
            "pin: palette depth4 packed",
        );
        add(
            &pal(2, 1, 4, 2, &[0, 0x02]),
            false,
            "palette depth4 second index",
        );
        add(
            &pal(2, 1, 4, 2, &[0, 0x20]),
            false,
            "palette depth4 first index",
        );
        add(
            &pal(1, 1, 4, 2, &[0, 0x0F]),
            true,
            "pin: palette depth4 padding nibble ignored",
        );
        add(
            &pal(4, 1, 2, 3, &[0, 0b00_01_10_00]),
            true,
            "pin: palette depth2 packed",
        );
        add(
            &pal(4, 1, 2, 3, &[0, 0b00_01_10_11]),
            false,
            "palette depth2 index 3 of 3",
        );
        add(
            &pal(8, 1, 1, 1, &[0, 0x00]),
            true,
            "pin: palette depth1 zero",
        );
        add(
            &pal(8, 1, 1, 1, &[0, 0x80]),
            false,
            "palette depth1 index 1 of 1",
        );
        // Filters reconstruct before the index check:
        // raw filtered bytes alone are all in range.
        add(
            &pal(3, 1, 8, 4, &[1, 1, 1, 1]),
            true,
            "pin: palette Sub reconstructs 1,2,3",
        );
        add(
            &pal(3, 1, 8, 4, &[1, 1, 2, 1]),
            false,
            "palette Sub reconstructs index 4 of 4",
        );
        add(
            &pal(2, 2, 8, 2, &[0, 1, 0, 2, 0, 1]),
            true,
            "pin: palette Up reconstructs in range",
        );
        add(
            &pal(2, 2, 8, 2, &[0, 1, 0, 2, 0, 2]),
            false,
            "palette Up reconstructs index 2 of 2",
        );
        add(
            &pal(2, 1, 8, 2, &[3, 1, 1]),
            true,
            "pin: palette Average reconstructs in range",
        );
        add(
            &pal(2, 1, 8, 2, &[3, 1, 2]),
            false,
            "palette Average reconstructs index 2 of 2",
        );
        add(
            &pal(2, 2, 8, 2, &[0, 1, 1, 4, 0, 0]),
            true,
            "pin: palette Paeth reconstructs in range",
        );
        add(
            &pal(2, 2, 8, 2, &[0, 1, 1, 4, 0, 1]),
            false,
            "palette Paeth reconstructs index 2 of 2",
        );
        // Interlaced palette: Adam7 pass rows of
        // 1,1,2,2,4,4,8 pixels over 1,1,1,2,2,4,4 rows.
        let interlaced = |bad: bool| {
            let mut raw = Vec::new();
            for (rows, pass_w) in [
                (1usize, 1usize),
                (1, 1),
                (1, 2),
                (2, 2),
                (2, 4),
                (4, 4),
                (4, 8),
            ] {
                for _ in 0..rows {
                    raw.resize(raw.len() + 1 + pass_w, 0);
                }
            }
            if bad {
                let n = raw.len();
                raw[n - 1] = 2;
            }
            let mut ihdr = p234_ihdr(8, 8, 8, 3);
            ihdr[12] = 1;
            png(ihdr, &[(b"PLTE", vec![0u8; 6]), (b"IDAT", zlib(&raw))])
        };
        add(&interlaced(false), true, "pin: palette interlaced in range");
        add(
            &interlaced(true),
            false,
            "palette interlaced last pass index past PLTE",
        );
        // tRNS interaction.
        let pal_trns = |chunks: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 3), chunks);
        let plte2 = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let idat0 = (b"IDAT" as &[u8; 4], zlib(&[0, 0]));
        add(
            &pal_trns(&[plte2.clone(), (b"tRNS", vec![128]), idat0.clone()]),
            true,
            "pin: palette tRNS shorter than PLTE",
        );
        add(
            &pal_trns(&[plte2.clone(), (b"tRNS", vec![0, 255]), idat0.clone()]),
            true,
            "pin: palette tRNS whole PLTE",
        );
        add(
            &pal_trns(&[plte2.clone(), (b"tRNS", vec![0, 0, 0]), idat0.clone()]),
            false,
            "palette tRNS past PLTE",
        );
        add(
            &pal_trns(&[(b"tRNS", vec![0]), plte2.clone(), idat0.clone()]),
            false,
            "palette tRNS before PLTE",
        );
        add(
            &pal_trns(&[
                plte2.clone(),
                (b"tRNS", vec![0]),
                (b"tRNS", vec![0]),
                idat0.clone(),
            ]),
            false,
            "palette tRNS twice",
        );
        add(
            &pal_trns(&[plte2.clone(), idat0.clone(), (b"tRNS", vec![0])]),
            false,
            "palette tRNS after IDAT",
        );
        add(
            &pal_trns(&[plte2.clone(), (b"tRNS", Vec::new()), idat0.clone()]),
            false,
            "palette tRNS empty",
        );
        let typed = |depth: u8, colour: u8, trns: Vec<u8>, raw: &[u8]| {
            png(
                p234_ihdr(1, 1, depth, colour),
                &[(b"tRNS", trns), (b"IDAT", zlib(raw))],
            )
        };
        add(
            &typed(8, 0, vec![0, 7], &[0, 7]),
            true,
            "pin: gray tRNS sample",
        );
        add(
            &typed(8, 0, vec![0, 7, 0], &[0, 7]),
            false,
            "gray tRNS three bytes",
        );
        add(
            &typed(8, 0, vec![1, 0], &[0, 7]),
            false,
            "gray tRNS sample past depth",
        );
        add(
            &typed(8, 2, vec![0, 1, 0, 2, 0, 3], &[0, 1, 2, 3]),
            true,
            "pin: rgb tRNS samples",
        );
        add(
            &typed(8, 2, vec![0, 1, 0, 2, 0], &[0, 1, 2, 3]),
            false,
            "rgb tRNS five bytes",
        );
        add(
            &typed(8, 6, vec![0, 1], &[0, 1, 2, 3, 4]),
            false,
            "rgba tRNS",
        );
        add(
            &typed(8, 4, vec![0, 1], &[0, 1, 2]),
            false,
            "gray-alpha tRNS",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG palette/tRNS cases wrong: {bad:?}");
    }

    // ---- proof237 seeded helpers ----
    fn p237_sf32_identity() -> Vec<u8> {
        let mut e = b"sf32".to_vec();
        e.extend_from_slice(&[0; 4]);
        for v in [0x1_0000i32, 0, 0, 0, 0x1_0000, 0, 0, 0, 0x1_0000] {
            e.extend_from_slice(&v.to_be_bytes());
        }
        e
    }
    /// An mluc whose one string is `chars` UTF-16 units,
    /// followed by `pad` zero bytes inside the element.
    fn p237_mluc_padded(chars: usize, pad: usize) -> Vec<u8> {
        let mut e = b"mluc".to_vec();
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(&1u32.to_be_bytes());
        e.extend_from_slice(&12u32.to_be_bytes());
        e.extend_from_slice(b"enUS");
        e.extend_from_slice(&((2 * chars) as u32).to_be_bytes());
        e.extend_from_slice(&28u32.to_be_bytes());
        for _ in 0..chars {
            e.extend_from_slice(&[0, b'x']);
        }
        e.resize(e.len() + pad, 0);
        e
    }

    #[test]
    fn proof237_heif_icc_cprt_chad_pseq_padded_mluc() {
        // cprt is a required tag for every profile class,
        // not only link/abst/nmcl. A v4 profile whose
        // media white point is not D50 carries chad (the
        // chromatic adaptation to the D50 PCS), and the
        // chad matrix is invertible. pseq descriptions
        // are mluc elements padded with zero bytes to a
        // four-byte boundary before the next field; an
        // mluc element's own trailing bytes are only
        // that zero padding.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let no_cprt = p236_joined(&[
            vec![(b"desc" as &[u8; 4], p234_mluc()), (b"wtpt", p234_d50())],
            p236_matrix(),
        ]);
        let with_cprt = p236_joined(&[
            vec![
                (b"desc" as &[u8; 4], p234_mluc()),
                (b"cprt", p234_mluc()),
                (b"wtpt", p234_d50()),
            ],
            p236_matrix(),
        ]);
        add(
            &p236_profile(b"mntr", b"RGB ", &with_cprt),
            true,
            "pin: mntr matrix with cprt, D50 wtpt, no chad",
        );
        for class in [b"mntr" as &[u8; 4], b"scnr"] {
            add(
                &p236_profile(class, b"RGB ", &no_cprt),
                false,
                "matrix profile without cprt",
            );
        }
        add(
            &p236_profile(
                b"prtr",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"B2A0", p236_mft2(3, 3)),
                    (b"gamt", p236_mft2(3, 1)),
                ],
            ),
            false,
            "prtr LUT without cprt",
        );
        add(
            &p236_profile(
                b"spac",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"B2A0", p236_mft2(3, 3)),
                ],
            ),
            false,
            "spac LUT without cprt",
        );
        add(
            &p236_profile(
                b"mntr",
                b"GRAY",
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"kTRC", p236_curv0()),
                ],
            ),
            false,
            "gray mntr without cprt",
        );
        // Non-D50 media white (D65 XYZ) requires chad.
        let d65 = p234_xyz(0xF351, 0x1_0000, 0x1_16CC);
        let d65_tags = |extra: &[(&[u8; 4], Vec<u8>)]| {
            let mut tags = vec![
                (b"desc" as &[u8; 4], p234_mluc()),
                (b"cprt", p234_mluc()),
                (b"wtpt", d65.clone()),
            ];
            tags.extend_from_slice(&p236_matrix());
            tags.extend_from_slice(extra);
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        add(&d65_tags(&[]), false, "non-D50 wtpt without chad");
        add(
            &d65_tags(&[(b"chad", {
                // Diagonal XYZ scaling taking the D65
                // white onto D50 (proof238 checks the
                // agreement; identity would not).
                let mut e = b"sf32".to_vec();
                e.extend_from_slice(&[0; 4]);
                for v in [66515i32, 0, 0, 0, 65536, 0, 0, 0, 49637] {
                    e.extend_from_slice(&v.to_be_bytes());
                }
                e
            })]),
            true,
            "pin: non-D50 wtpt with chad mapping it to D50",
        );
        let zero_chad = {
            let mut e = b"sf32".to_vec();
            e.resize(44, 0);
            e
        };
        add(
            &d65_tags(&[(b"chad", zero_chad)]),
            false,
            "chad zero matrix",
        );
        let singular_chad = {
            // Rows 1 and 2 identical: determinant zero.
            let mut e = b"sf32".to_vec();
            e.extend_from_slice(&[0; 4]);
            for v in [0x1_0000i32, 0, 0, 0x1_0000, 0, 0, 0, 0, 0x1_0000] {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        add(
            &d65_tags(&[(b"chad", singular_chad)]),
            false,
            "chad singular matrix",
        );
        // pseq with padded mluc descriptions: a 3-char
        // string makes a 34-byte mluc, padded by two
        // zero bytes to the four-byte boundary.
        let pseq_entry = |first: Vec<u8>, second: Vec<u8>| {
            let mut e = b"mnfr".to_vec();
            e.extend_from_slice(b"modl");
            e.extend_from_slice(&[0; 8]);
            e.extend_from_slice(b"CRT ");
            e.extend_from_slice(&first);
            e.extend_from_slice(&second);
            e
        };
        let link = |entries: &[Vec<u8>]| {
            let mut pseq = b"pseq".to_vec();
            pseq.extend_from_slice(&[0; 4]);
            pseq.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for entry in entries {
                pseq.extend_from_slice(entry);
            }
            p236_profile(
                b"link",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"pseq", pseq),
                ],
            )
        };
        add(
            &link(&[pseq_entry(p237_mluc_padded(3, 2), p237_mluc_padded(3, 2))]),
            true,
            "pseq mluc descriptions zero-padded to 4",
        );
        add(
            &link(&[
                pseq_entry(p237_mluc_padded(3, 2), p237_mluc_padded(1, 2)),
                pseq_entry(p237_mluc_padded(5, 2), p237_mluc_padded(2, 0)),
            ]),
            true,
            "pseq two entries, padded mlucs",
        );
        let mut nonzero_pad = p237_mluc_padded(3, 2);
        let n = nonzero_pad.len();
        nonzero_pad[n - 1] = 1;
        add(
            &link(&[pseq_entry(nonzero_pad, p237_mluc_padded(1, 0))]),
            false,
            "pseq mluc nonzero padding",
        );
        add(
            &link(&[pseq_entry(p237_mluc_padded(3, 6), p237_mluc_padded(1, 0))]),
            false,
            "pseq mluc padding past alignment",
        );
        add(
            &link(&[pseq_entry(p237_mluc_padded(3, 1), p237_mluc_padded(1, 0))]),
            false,
            "pseq mluc padding short of alignment",
        );
        // Standalone mluc element trailing bytes.
        let desc_with = |desc: Vec<u8>| {
            let mut tags = with_cprt.clone();
            tags.retain(|(s, _)| *s != b"desc");
            tags.push((b"desc", desc));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        add(
            &desc_with(p237_mluc_padded(3, 2)),
            true,
            "pin: desc mluc zero pad to alignment",
        );
        let mut desc_garbage = p234_mluc();
        desc_garbage.extend_from_slice(&[1, 0, 0, 0]);
        add(
            &desc_with(desc_garbage),
            false,
            "desc mluc trailing garbage",
        );
        let mut desc_long_pad = p234_mluc();
        desc_long_pad.extend_from_slice(&[0; 4]);
        add(
            &desc_with(desc_long_pad),
            false,
            "desc mluc trailing zero block past alignment",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC cprt/chad/pseq cases wrong: {bad:?}");
    }

    #[test]
    fn proof237_heif_ilst_png_ancillary_chunks() {
        // Ancillary colour chunks are exact, not opaque:
        // bKGD/gAMA/cHRM/sRGB/iCCP/sBIT are singletons in
        // their stated position (colour chunks before
        // PLTE and IDAT, bKGD after PLTE if any and
        // before IDAT) with their stated length and
        // value ranges; iCCP carries a named, zlib-
        // compressed ICC profile whose colour space
        // matches the image. An unknown critical chunk
        // is refused; an unknown ancillary chunk is
        // ignored as the format states.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        // 1x1 RGB8, gray8, palette8 (2 entries) images.
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let gray_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 7]));
        let pal_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1]));
        let plte2 = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        let gray = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 0), rest);
        let pal = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 3), rest);
        let u32s = |values: &[u32]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d
        };
        // gAMA
        add(
            &rgb(&[(b"gAMA", u32s(&[45455])), rgb_idat.clone()]),
            true,
            "pin: gAMA 45455",
        );
        add(
            &rgb(&[(b"gAMA", u32s(&[0])), rgb_idat.clone()]),
            false,
            "gAMA zero",
        );
        add(
            &rgb(&[(b"gAMA", vec![0, 0, 1]), rgb_idat.clone()]),
            false,
            "gAMA three bytes",
        );
        add(
            &rgb(&[
                (b"gAMA", u32s(&[45455])),
                (b"gAMA", u32s(&[45455])),
                rgb_idat.clone(),
            ]),
            false,
            "gAMA twice",
        );
        add(
            &pal(&[plte2.clone(), (b"gAMA", u32s(&[45455])), pal_idat.clone()]),
            false,
            "gAMA after PLTE",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"gAMA", u32s(&[45455]))]),
            false,
            "gAMA after IDAT",
        );
        // cHRM: sRGB primaries and D65 white.
        let chrm = u32s(&[31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000]);
        add(
            &rgb(&[(b"cHRM", chrm.clone()), rgb_idat.clone()]),
            true,
            "pin: cHRM sRGB",
        );
        let mut chrm_big = chrm.clone();
        chrm_big[..4].copy_from_slice(&100001u32.to_be_bytes());
        add(
            &rgb(&[(b"cHRM", chrm_big), rgb_idat.clone()]),
            false,
            "cHRM x past 1.0",
        );
        let mut chrm_sum = chrm.clone();
        chrm_sum[..4].copy_from_slice(&80000u32.to_be_bytes());
        add(
            &rgb(&[(b"cHRM", chrm_sum), rgb_idat.clone()]),
            false,
            "cHRM x+y past 1.0",
        );
        add(
            &rgb(&[(b"cHRM", vec![0u8; 32]), rgb_idat.clone()]),
            false,
            "cHRM all zero",
        );
        add(
            &rgb(&[(b"cHRM", chrm[..31].to_vec()), rgb_idat.clone()]),
            false,
            "cHRM 31 bytes",
        );
        add(
            &pal(&[plte2.clone(), (b"cHRM", chrm.clone()), pal_idat.clone()]),
            false,
            "cHRM after PLTE",
        );
        add(
            &rgb(&[
                (b"cHRM", chrm.clone()),
                (b"cHRM", chrm.clone()),
                rgb_idat.clone(),
            ]),
            false,
            "cHRM twice",
        );
        // sRGB
        for intent in 0..=3u8 {
            add(
                &rgb(&[(b"sRGB", vec![intent]), rgb_idat.clone()]),
                true,
                "pin: sRGB intent 0..=3",
            );
        }
        add(
            &rgb(&[(b"sRGB", vec![4]), rgb_idat.clone()]),
            false,
            "sRGB intent 4",
        );
        add(
            &rgb(&[(b"sRGB", vec![0, 0]), rgb_idat.clone()]),
            false,
            "sRGB two bytes",
        );
        add(
            &pal(&[plte2.clone(), (b"sRGB", vec![0]), pal_idat.clone()]),
            false,
            "sRGB after PLTE",
        );
        add(
            &rgb(&[(b"sRGB", vec![0]), (b"sRGB", vec![0]), rgb_idat.clone()]),
            false,
            "sRGB twice",
        );
        // bKGD
        add(
            &pal(&[plte2.clone(), (b"bKGD", vec![1]), pal_idat.clone()]),
            true,
            "pin: palette bKGD index",
        );
        add(
            &pal(&[plte2.clone(), (b"bKGD", vec![2]), pal_idat.clone()]),
            false,
            "palette bKGD index past PLTE",
        );
        add(
            &pal(&[(b"bKGD", vec![0]), plte2.clone(), pal_idat.clone()]),
            false,
            "palette bKGD before PLTE",
        );
        add(
            &gray(&[(b"bKGD", vec![0, 255]), gray_idat.clone()]),
            true,
            "pin: gray bKGD sample",
        );
        add(
            &gray(&[(b"bKGD", vec![1, 0]), gray_idat.clone()]),
            false,
            "gray bKGD sample past depth",
        );
        add(
            &gray(&[(b"bKGD", vec![0, 1, 0, 2, 0, 3]), gray_idat.clone()]),
            false,
            "gray bKGD six bytes",
        );
        add(
            &rgb(&[(b"bKGD", vec![0, 1, 0, 2, 0, 3]), rgb_idat.clone()]),
            true,
            "pin: rgb bKGD samples",
        );
        add(
            &rgb(&[(b"bKGD", vec![0, 1, 0, 2, 1, 0]), rgb_idat.clone()]),
            false,
            "rgb bKGD sample past depth",
        );
        add(
            &rgb(&[(b"bKGD", vec![0]), rgb_idat.clone()]),
            false,
            "rgb bKGD one byte",
        );
        add(
            &rgb(&[
                (b"bKGD", vec![0, 1, 0, 2, 0, 3]),
                (b"bKGD", vec![0, 1, 0, 2, 0, 3]),
                rgb_idat.clone(),
            ]),
            false,
            "bKGD twice",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"bKGD", vec![0, 1, 0, 2, 0, 3])]),
            false,
            "bKGD after IDAT",
        );
        // Suggested palette in RGB: bKGD follows PLTE.
        add(
            &rgb(&[
                (b"bKGD", vec![0, 1, 0, 2, 0, 3]),
                plte2.clone(),
                rgb_idat.clone(),
            ]),
            false,
            "rgb bKGD before suggested PLTE",
        );
        add(
            &rgb(&[
                plte2.clone(),
                (b"bKGD", vec![0, 1, 0, 2, 0, 3]),
                rgb_idat.clone(),
            ]),
            true,
            "pin: rgb bKGD after suggested PLTE",
        );
        // sBIT
        add(
            &rgb(&[(b"sBIT", vec![5, 6, 5]), rgb_idat.clone()]),
            true,
            "pin: rgb sBIT",
        );
        add(
            &rgb(&[(b"sBIT", vec![5, 6]), rgb_idat.clone()]),
            false,
            "rgb sBIT two bytes",
        );
        add(
            &rgb(&[(b"sBIT", vec![5, 6, 9]), rgb_idat.clone()]),
            false,
            "rgb sBIT past depth",
        );
        add(
            &rgb(&[(b"sBIT", vec![5, 0, 5]), rgb_idat.clone()]),
            false,
            "rgb sBIT zero",
        );
        add(
            &pal(&[(b"sBIT", vec![8, 8, 8]), plte2.clone(), pal_idat.clone()]),
            true,
            "pin: palette sBIT at sample depth 8",
        );
        add(
            &pal(&[plte2.clone(), (b"sBIT", vec![8, 8, 8]), pal_idat.clone()]),
            false,
            "sBIT after PLTE",
        );
        // iCCP
        let iccp = |name: &[u8], method: u8, profile: &[u8]| {
            let mut d = name.to_vec();
            d.push(0);
            d.push(method);
            d.extend_from_slice(&zlib(profile));
            d
        };
        let rgb_profile = p233_icc_profile();
        let gray_profile = p236_profile(
            b"mntr",
            b"GRAY",
            &[
                (b"desc", p234_mluc()),
                (b"cprt", p234_mluc()),
                (b"wtpt", p234_d50()),
                (b"kTRC", p236_curv0()),
            ],
        );
        add(
            &rgb(&[
                (b"iCCP", iccp(b"test profile", 0, &rgb_profile)),
                rgb_idat.clone(),
            ]),
            true,
            "pin: rgb iCCP RGB profile",
        );
        add(
            &gray(&[
                (b"iCCP", iccp(b"gray", 0, &gray_profile)),
                gray_idat.clone(),
            ]),
            true,
            "pin: gray iCCP GRAY profile",
        );
        add(
            &gray(&[(b"iCCP", iccp(b"rgb", 0, &rgb_profile)), gray_idat.clone()]),
            false,
            "gray iCCP RGB profile",
        );
        add(
            &rgb(&[(b"iCCP", iccp(b"gray", 0, &gray_profile)), rgb_idat.clone()]),
            false,
            "rgb iCCP GRAY profile",
        );
        add(
            &rgb(&[(b"iCCP", iccp(b"", 0, &rgb_profile)), rgb_idat.clone()]),
            false,
            "iCCP empty name",
        );
        add(
            &rgb(&[
                (b"iCCP", iccp(b" leading", 0, &rgb_profile)),
                rgb_idat.clone(),
            ]),
            false,
            "iCCP name leading space",
        );
        add(
            &rgb(&[
                (b"iCCP", iccp(b"two  spaces", 0, &rgb_profile)),
                rgb_idat.clone(),
            ]),
            false,
            "iCCP name consecutive spaces",
        );
        add(
            &rgb(&[
                (b"iCCP", iccp(&[b'x'; 80], 0, &rgb_profile)),
                rgb_idat.clone(),
            ]),
            false,
            "iCCP name 80 bytes",
        );
        add(
            &rgb(&[(b"iCCP", iccp(b"test", 1, &rgb_profile)), rgb_idat.clone()]),
            false,
            "iCCP compression method 1",
        );
        add(
            &rgb(&[(b"iCCP", iccp(b"test", 0, &[0u8; 200])), rgb_idat.clone()]),
            false,
            "iCCP profile not ICC",
        );
        let mut iccp_truncated = iccp(b"test", 0, &rgb_profile);
        iccp_truncated.truncate(iccp_truncated.len() - 6);
        add(
            &rgb(&[(b"iCCP", iccp_truncated), rgb_idat.clone()]),
            false,
            "iCCP zlib truncated",
        );
        let mut iccp_adler = iccp(b"test", 0, &rgb_profile);
        let n = iccp_adler.len();
        iccp_adler[n - 1] ^= 1;
        add(
            &rgb(&[(b"iCCP", iccp_adler), rgb_idat.clone()]),
            false,
            "iCCP adler mismatch",
        );
        add(
            &pal(&[
                plte2.clone(),
                (b"iCCP", iccp(b"test", 0, &rgb_profile)),
                pal_idat.clone(),
            ]),
            false,
            "iCCP after PLTE",
        );
        add(
            &rgb(&[
                (b"iCCP", iccp(b"one", 0, &rgb_profile)),
                (b"iCCP", iccp(b"two", 0, &rgb_profile)),
                rgb_idat.clone(),
            ]),
            false,
            "iCCP twice",
        );
        // Unknown chunks: ancillary ignored, critical refused.
        add(
            &rgb(&[(b"vpAg", vec![1, 2, 3]), rgb_idat.clone()]),
            true,
            "pin: unknown ancillary chunk ignored",
        );
        add(
            &rgb(&[(b"ABCD", vec![1, 2, 3]), rgb_idat.clone()]),
            false,
            "unknown critical chunk",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG ancillary cases wrong: {bad:?}");
    }

    #[test]
    fn proof237_heif_ilst_png_nonpalette_unfilter() {
        // Non-palette rows are unfiltered with the
        // bytes-per-pixel their colour type and depth
        // state (packed gray below depth 8, 16-bit
        // samples, alpha channels, Adam7 passes). Every
        // reconstructed sample value is in range by
        // construction, so these pin acceptance under
        // every filter type rather than a rejection.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, raw: &[u8]| {
            p234_png(&[(b"IHDR", ihdr), (b"IDAT", zlib(raw)), (b"IEND", Vec::new())])
        };
        // RGB8 2x2 under Sub/Up/Average/Paeth.
        add(
            &png(
                p234_ihdr(2, 2, 8, 2),
                &[1, 10, 20, 30, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1],
            ),
            true,
            "pin: rgb8 Sub then Up",
        );
        add(
            &png(
                p234_ihdr(2, 2, 8, 2),
                &[3, 10, 20, 30, 5, 5, 5, 4, 1, 1, 1, 1, 1, 1],
            ),
            true,
            "pin: rgb8 Average then Paeth",
        );
        // RGBA16 2x1 Sub (bpp 8), gray-alpha16, gray depth2 packed.
        add(
            &png(
                p234_ihdr(2, 1, 16, 6),
                &[1, 0, 1, 0, 2, 0, 3, 0, 4, 0, 1, 0, 1, 0, 1, 0, 1],
            ),
            true,
            "pin: rgba16 Sub",
        );
        add(
            &png(
                p234_ihdr(1, 2, 16, 4),
                &[0, 0x12, 0x34, 0xFF, 0xFF, 2, 1, 1, 0, 0],
            ),
            true,
            "pin: gray-alpha16 Up",
        );
        add(
            &png(p234_ihdr(4, 2, 2, 0), &[1, 0b00_01_10_11, 2, 0b01_01_01_01]),
            true,
            "pin: gray depth2 packed Sub/Up",
        );
        add(
            &png(p234_ihdr(8, 1, 1, 0), &[0, 0xA5]),
            true,
            "pin: gray depth1 packed",
        );
        // Interlaced RGB8 8x8: Adam7 pass rows as in
        // proof236, three bytes per pixel.
        let mut raw = Vec::new();
        for (rows, pass_w) in [
            (1usize, 1usize),
            (1, 1),
            (1, 2),
            (2, 2),
            (2, 4),
            (4, 4),
            (4, 8),
        ] {
            for _ in 0..rows {
                raw.push(4); // Paeth every row
                raw.resize(raw.len() + 3 * pass_w, 0x7F);
            }
        }
        let mut ihdr = p234_ihdr(8, 8, 8, 2);
        ihdr[12] = 1;
        add(&png(ihdr, &raw), true, "pin: rgb8 interlaced Paeth");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG non-palette unfilter cases wrong: {bad:?}"
        );
    }
    #[test]
    fn proof238_heif_ilst_png_text_time_phys_hist_splt_exif() {
        // The remaining named ancillary chunks are exact,
        // not opaque: hIST counts the PLTE entries after
        // PLTE and before IDAT; pHYs/tIME are singletons
        // of their stated length and value ranges (tIME a
        // real date, leap second allowed, anywhere);
        // tEXt/zTXt/iTXt carry a stated keyword (one per
        // keyword, iTXt one per keyword+language) and
        // Latin-1/UTF-8 text, compressed forms inflating
        // exactly; sPLT entries are whole, frequency-
        // sorted, one per palette name, before IDAT;
        // eXIf is one TIFF-headed profile whose first
        // IFD fits and is tag-sorted.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let pal_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1]));
        let plte2 = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        let pal = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 3), rest);
        let u32s = |values: &[u32]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d
        };
        // hIST
        add(
            &pal(&[plte2.clone(), (b"hIST", vec![0, 1, 0, 2]), pal_idat.clone()]),
            true,
            "pin: hIST counts PLTE",
        );
        add(
            &rgb(&[plte2.clone(), (b"hIST", vec![0, 1, 0, 2]), rgb_idat.clone()]),
            true,
            "pin: hIST suggested PLTE",
        );
        add(
            &pal(&[(b"hIST", vec![0, 1, 0, 2]), plte2.clone(), pal_idat.clone()]),
            false,
            "hIST before PLTE",
        );
        add(
            &rgb(&[(b"hIST", vec![0, 1]), rgb_idat.clone()]),
            false,
            "hIST without PLTE",
        );
        add(
            &pal(&[plte2.clone(), (b"hIST", vec![0, 1]), pal_idat.clone()]),
            false,
            "hIST short of PLTE",
        );
        add(
            &pal(&[
                plte2.clone(),
                (b"hIST", vec![0, 1, 0, 2, 0, 3]),
                pal_idat.clone(),
            ]),
            false,
            "hIST past PLTE",
        );
        add(
            &pal(&[plte2.clone(), pal_idat.clone(), (b"hIST", vec![0, 1, 0, 2])]),
            false,
            "hIST after IDAT",
        );
        add(
            &pal(&[
                plte2.clone(),
                (b"hIST", vec![0, 1, 0, 2]),
                (b"hIST", vec![0, 1, 0, 2]),
                pal_idat.clone(),
            ]),
            false,
            "hIST twice",
        );
        // pHYs
        let phys = |x: u32, y: u32, unit: u8| {
            let mut d = u32s(&[x, y]);
            d.push(unit);
            d
        };
        add(
            &rgb(&[(b"pHYs", phys(2835, 2835, 1)), rgb_idat.clone()]),
            true,
            "pin: pHYs metre",
        );
        add(
            &rgb(&[(b"pHYs", phys(4, 3, 0)), rgb_idat.clone()]),
            true,
            "pin: pHYs aspect",
        );
        add(
            &rgb(&[(b"pHYs", phys(2835, 2835, 2)), rgb_idat.clone()]),
            false,
            "pHYs unit 2",
        );
        add(
            &rgb(&[(b"pHYs", phys(0, 2835, 1)), rgb_idat.clone()]),
            false,
            "pHYs zero x",
        );
        add(
            &rgb(&[(b"pHYs", phys(2835, 0, 0)), rgb_idat.clone()]),
            false,
            "pHYs zero y",
        );
        add(
            &rgb(&[(b"pHYs", phys(1, 1, 1)[..8].to_vec()), rgb_idat.clone()]),
            false,
            "pHYs eight bytes",
        );
        add(
            &rgb(&[
                (b"pHYs", phys(1, 1, 1)),
                (b"pHYs", phys(1, 1, 1)),
                rgb_idat.clone(),
            ]),
            false,
            "pHYs twice",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"pHYs", phys(1, 1, 1))]),
            false,
            "pHYs after IDAT",
        );
        // tIME
        let time = |y: u16, mo: u8, d: u8, h: u8, mi: u8, s: u8| {
            let mut v = y.to_be_bytes().to_vec();
            v.extend_from_slice(&[mo, d, h, mi, s]);
            v
        };
        add(
            &rgb(&[(b"tIME", time(2024, 2, 29, 23, 59, 60)), rgb_idat.clone()]),
            true,
            "pin: tIME leap day and second",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"tIME", time(2024, 1, 1, 0, 0, 0))]),
            true,
            "pin: tIME after IDAT",
        );
        add(
            &rgb(&[(b"tIME", time(2023, 2, 29, 0, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME Feb 29 non-leap",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 13, 1, 0, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME month 13",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 1, 0, 0, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME day zero",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 4, 31, 0, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME April 31",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 1, 1, 24, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME hour 24",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 1, 1, 0, 60, 0)), rgb_idat.clone()]),
            false,
            "tIME minute 60",
        );
        add(
            &rgb(&[(b"tIME", time(2024, 1, 1, 0, 0, 61)), rgb_idat.clone()]),
            false,
            "tIME second 61",
        );
        add(
            &rgb(&[(b"tIME", time(0, 1, 1, 0, 0, 0)), rgb_idat.clone()]),
            false,
            "tIME year zero",
        );
        add(
            &rgb(&[
                (b"tIME", time(2024, 1, 1, 0, 0, 0)[..6].to_vec()),
                rgb_idat.clone(),
            ]),
            false,
            "tIME six bytes",
        );
        add(
            &rgb(&[
                (b"tIME", time(2024, 1, 1, 0, 0, 0)),
                (b"tIME", time(2024, 1, 1, 0, 0, 0)),
                rgb_idat.clone(),
            ]),
            false,
            "tIME twice",
        );
        // tEXt
        add(
            &rgb(&[(b"tEXt", b"Title\0Hello\nWorld".to_vec()), rgb_idat.clone()]),
            true,
            "pin: tEXt",
        );
        add(
            &rgb(&[(b"tEXt", b"Title\0".to_vec()), rgb_idat.clone()]),
            true,
            "pin: tEXt empty value",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"tEXt", b"Title\0x".to_vec())]),
            true,
            "pin: tEXt after IDAT",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                (b"tEXt", b"Author\0b".to_vec()),
                rgb_idat.clone(),
            ]),
            true,
            "pin: tEXt two keywords",
        );
        add(
            &rgb(&[(b"tEXt", b"\0value".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt empty keyword",
        );
        add(
            &rgb(&[
                (b"tEXt", [vec![b'x'; 80], b"\0v".to_vec()].concat()),
                rgb_idat.clone(),
            ]),
            false,
            "tEXt keyword 80",
        );
        add(
            &rgb(&[(b"tEXt", b" Title\0v".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt keyword leading space",
        );
        add(
            &rgb(&[(b"tEXt", b"Title \0v".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt keyword trailing space",
        );
        add(
            &rgb(&[(b"tEXt", b"Ti  tle\0v".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt keyword double space",
        );
        add(
            &rgb(&[(b"tEXt", b"Title".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt no NUL",
        );
        add(
            &rgb(&[(b"tEXt", b"Title\0a\x01b".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt control in value",
        );
        add(
            &rgb(&[(b"tEXt", b"Title\0a\0b".to_vec()), rgb_idat.clone()]),
            false,
            "tEXt NUL in value",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                (b"tEXt", b"Title\0b".to_vec()),
                rgb_idat.clone(),
            ]),
            false,
            "tEXt keyword twice",
        );
        // zTXt
        let ztxt = |keyword: &[u8], method: u8, plain: &[u8]| {
            let mut d = keyword.to_vec();
            d.push(0);
            d.push(method);
            d.extend_from_slice(&zlib(plain));
            d
        };
        add(
            &rgb(&[
                (b"zTXt", ztxt(b"Title", 0, b"Hello\nWorld")),
                rgb_idat.clone(),
            ]),
            true,
            "pin: zTXt",
        );
        add(
            &rgb(&[(b"zTXt", ztxt(b"Title", 1, b"Hello")), rgb_idat.clone()]),
            false,
            "zTXt method 1",
        );
        let mut ztxt_trunc = ztxt(b"Title", 0, b"Hello");
        ztxt_trunc.truncate(ztxt_trunc.len() - 4);
        add(
            &rgb(&[(b"zTXt", ztxt_trunc), rgb_idat.clone()]),
            false,
            "zTXt zlib truncated",
        );
        let mut ztxt_adler = ztxt(b"Title", 0, b"Hello");
        let n = ztxt_adler.len();
        ztxt_adler[n - 1] ^= 1;
        add(
            &rgb(&[(b"zTXt", ztxt_adler), rgb_idat.clone()]),
            false,
            "zTXt adler mismatch",
        );
        add(
            &rgb(&[(b"zTXt", ztxt(b"Title", 0, b"a\x01b")), rgb_idat.clone()]),
            false,
            "zTXt control in value",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                (b"zTXt", ztxt(b"Title", 0, b"b")),
                rgb_idat.clone(),
            ]),
            false,
            "tEXt and zTXt same keyword",
        );
        // iTXt
        let itxt =
            |keyword: &[u8], flag: u8, method: u8, lang: &[u8], translated: &[u8], text: &[u8]| {
                let mut d = keyword.to_vec();
                d.push(0);
                d.push(flag);
                d.push(method);
                d.extend_from_slice(lang);
                d.push(0);
                d.extend_from_slice(translated);
                d.push(0);
                if flag == 1 {
                    d.extend_from_slice(&zlib(text));
                } else {
                    d.extend_from_slice(text);
                }
                d
            };
        add(
            &rgb(&[
                (
                    b"iTXt",
                    itxt(b"Title", 0, 0, b"en", b"Title", "Hello".as_bytes()),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: iTXt plain",
        );
        add(
            &rgb(&[
                (
                    b"iTXt",
                    itxt(b"Title", 1, 0, b"en-US", b"", "Hello".as_bytes()),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: iTXt compressed",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en", b"T", b"a")),
                (b"iTXt", itxt(b"Title", 0, 0, b"fr", b"T", b"b")),
                rgb_idat.clone(),
            ]),
            true,
            "pin: iTXt keyword two languages",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 2, 0, b"en", b"T", b"a")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt flag 2",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 1, b"en", b"T", b"a")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt method 1",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en_US", b"T", b"a")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt language underscore",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en-", b"T", b"a")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt language trailing hyphen",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en", &[0xFF], b"a")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt translated not UTF-8",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en", b"T", &[0xFF])),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt text not UTF-8",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 1, 0, b"en", b"T", &[0xFF])),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt compressed text not UTF-8",
        );
        add(
            &rgb(&[
                (b"iTXt", b"Title\0\0\0en\0NoSecondNul".to_vec()),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt missing translated NUL",
        );
        add(
            &rgb(&[
                (b"iTXt", itxt(b"Title", 0, 0, b"en", b"T", b"a")),
                (b"iTXt", itxt(b"Title", 0, 0, b"en", b"T", b"b")),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt keyword+language twice",
        );
        // sPLT
        let splt = |name: &[u8], depth: u8, entries: &[u8]| {
            let mut d = name.to_vec();
            d.push(0);
            d.push(depth);
            d.extend_from_slice(entries);
            d
        };
        add(
            &rgb(&[
                (
                    b"sPLT",
                    splt(b"web", 8, &[255, 0, 0, 255, 0, 10, 0, 255, 0, 255, 0, 5]),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: sPLT depth 8 sorted",
        );
        add(
            &rgb(&[
                (
                    b"sPLT",
                    splt(b"web", 16, &[0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0, 10]),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: sPLT depth 16",
        );
        add(
            &rgb(&[(b"sPLT", splt(b"web", 7, &[0; 6])), rgb_idat.clone()]),
            false,
            "sPLT depth 7",
        );
        add(
            &rgb(&[(b"sPLT", splt(b"web", 8, &[0; 5])), rgb_idat.clone()]),
            false,
            "sPLT truncated entry",
        );
        add(
            &rgb(&[(b"sPLT", splt(b"web", 8, &[])), rgb_idat.clone()]),
            false,
            "sPLT no entries",
        );
        add(
            &rgb(&[
                (
                    b"sPLT",
                    splt(b"web", 8, &[255, 0, 0, 255, 0, 5, 0, 255, 0, 255, 0, 10]),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "sPLT frequency ascending",
        );
        add(
            &rgb(&[
                (b"sPLT", splt(b"web", 8, &[0, 0, 0, 255, 0, 1])),
                (b"sPLT", splt(b"web", 8, &[0, 0, 0, 255, 0, 1])),
                rgb_idat.clone(),
            ]),
            false,
            "sPLT name twice",
        );
        add(
            &rgb(&[
                rgb_idat.clone(),
                (b"sPLT", splt(b"web", 8, &[0, 0, 0, 255, 0, 1])),
            ]),
            false,
            "sPLT after IDAT",
        );
        add(
            &rgb(&[
                (b"sPLT", splt(b" web", 8, &[0, 0, 0, 255, 0, 1])),
                rgb_idat.clone(),
            ]),
            false,
            "sPLT name leading space",
        );
        // eXIf
        let exif = |tags: &[u16]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&(tags.len() as u16).to_le_bytes());
            for tag in tags {
                d.extend_from_slice(&tag.to_le_bytes());
                d.extend_from_slice(&2u16.to_le_bytes());
                // ASCII count includes the NUL (proof239).
                d.extend_from_slice(&3u32.to_le_bytes());
                d.extend_from_slice(b"AB\0\0");
            }
            d.extend_from_slice(&0u32.to_le_bytes());
            d
        };
        add(
            &rgb(&[(b"eXIf", exif(&[0x010F])), rgb_idat.clone()]),
            true,
            "pin: eXIf little-endian IFD",
        );
        add(
            &rgb(&[(b"eXIf", exif(&[0x010F, 0x0110])), rgb_idat.clone()]),
            true,
            "pin: eXIf sorted tags",
        );
        let mut exif_mm = b"MM\0*".to_vec();
        exif_mm.extend_from_slice(&8u32.to_be_bytes());
        exif_mm.extend_from_slice(&0u16.to_be_bytes());
        exif_mm.extend_from_slice(&0u32.to_be_bytes());
        add(
            &rgb(&[(b"eXIf", exif_mm), rgb_idat.clone()]),
            true,
            "pin: eXIf big-endian empty IFD",
        );
        let mut exif_bad = exif(&[0x010F]);
        exif_bad[2] = 43;
        add(
            &rgb(&[(b"eXIf", exif_bad), rgb_idat.clone()]),
            false,
            "eXIf TIFF magic 43",
        );
        add(
            &rgb(&[
                (b"eXIf", exif(&[0x010F])),
                (b"eXIf", exif(&[0x010F])),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf twice",
        );
        let mut exif_off = exif(&[0x010F]);
        exif_off[4..8].copy_from_slice(&4u32.to_le_bytes());
        add(
            &rgb(&[(b"eXIf", exif_off), rgb_idat.clone()]),
            false,
            "eXIf IFD offset into header",
        );
        let mut exif_trunc = exif(&[0x010F]);
        exif_trunc[8..10].copy_from_slice(&2u16.to_le_bytes());
        add(
            &rgb(&[(b"eXIf", exif_trunc), rgb_idat.clone()]),
            false,
            "eXIf IFD entries truncated",
        );
        add(
            &rgb(&[(b"eXIf", exif(&[0x0110, 0x010F])), rgb_idat.clone()]),
            false,
            "eXIf tags unsorted",
        );
        add(
            &rgb(&[(b"eXIf", exif(&[0x010F, 0x010F])), rgb_idat.clone()]),
            false,
            "eXIf tag twice",
        );
        add(
            &rgb(&[(b"eXIf", b"II*\0\x08\0\0".to_vec()), rgb_idat.clone()]),
            false,
            "eXIf seven bytes",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG text/time/phys/hist/splt/exif cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof238_heif_ilst_png_cicp_mdcv_clli_apng() {
        // HDR chunks are exact: cICP states assigned
        // H.273 code points with RGB matrix coefficients
        // and a full-range flag, before PLTE/IDAT, and
        // replaces (never accompanies) gAMA/cHRM/sRGB/
        // iCCP; mDCV/cLLI are singletons before PLTE/IDAT
        // with in-diagram coordinates and ordered
        // luminances. APNG: one acTL before IDAT stating
        // the frame count, fcTL/fdAT sequence numbers
        // consecutive from zero, frame rectangles inside
        // the canvas with stated dispose/blend ops, the
        // pre-IDAT fcTL naming the whole default image,
        // and every later frame's fdAT data inflating to
        // exactly its scanlines.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let pal_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1]));
        let plte2 = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        let pal = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 3), rest);
        // cICP
        add(
            &rgb(&[(b"cICP", vec![9, 16, 0, 1]), rgb_idat.clone()]),
            true,
            "pin: cICP BT2020 PQ full",
        );
        add(
            &rgb(&[(b"cICP", vec![1, 13, 0, 1]), rgb_idat.clone()]),
            true,
            "pin: cICP sRGB",
        );
        add(
            &rgb(&[
                (b"cICP", vec![9, 16, 0, 1]),
                (b"sBIT", vec![8, 8, 8]),
                rgb_idat.clone(),
            ]),
            true,
            "pin: cICP with sBIT",
        );
        add(
            &rgb(&[(b"cICP", vec![9, 16, 1, 1]), rgb_idat.clone()]),
            false,
            "cICP matrix coefficients 1",
        );
        add(
            &rgb(&[(b"cICP", vec![9, 16, 0, 2]), rgb_idat.clone()]),
            false,
            "cICP full-range flag 2",
        );
        add(
            &rgb(&[(b"cICP", vec![2, 16, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP primaries unspecified",
        );
        add(
            &rgb(&[(b"cICP", vec![3, 16, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP primaries reserved",
        );
        add(
            &rgb(&[(b"cICP", vec![23, 16, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP primaries 23",
        );
        add(
            &rgb(&[(b"cICP", vec![9, 2, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP transfer unspecified",
        );
        add(
            &rgb(&[(b"cICP", vec![9, 19, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP transfer 19",
        );
        add(
            &rgb(&[(b"cICP", vec![9, 16, 0]), rgb_idat.clone()]),
            false,
            "cICP three bytes",
        );
        add(
            &rgb(&[
                (b"cICP", vec![9, 16, 0, 1]),
                (b"cICP", vec![9, 16, 0, 1]),
                rgb_idat.clone(),
            ]),
            false,
            "cICP twice",
        );
        add(
            &pal(&[
                plte2.clone(),
                (b"cICP", vec![9, 16, 0, 1]),
                pal_idat.clone(),
            ]),
            false,
            "cICP after PLTE",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"cICP", vec![9, 16, 0, 1])]),
            false,
            "cICP after IDAT",
        );
        add(
            &rgb(&[
                (b"gAMA", 45455u32.to_be_bytes().to_vec()),
                (b"cICP", vec![9, 16, 0, 1]),
                rgb_idat.clone(),
            ]),
            false,
            "gAMA with cICP",
        );
        add(
            &rgb(&[
                (b"cICP", vec![9, 16, 0, 1]),
                (b"sRGB", vec![0]),
                rgb_idat.clone(),
            ]),
            false,
            "cICP with sRGB",
        );
        // mDCV
        let mdcv = |coords: &[(u16, u16); 4], max: u32, min: u32| {
            let mut d = Vec::new();
            for (x, y) in coords {
                d.extend_from_slice(&x.to_be_bytes());
                d.extend_from_slice(&y.to_be_bytes());
            }
            d.extend_from_slice(&max.to_be_bytes());
            d.extend_from_slice(&min.to_be_bytes());
            d
        };
        let bt2020 = [(35400, 14600), (8500, 39850), (6550, 2300), (15635, 16450)];
        add(
            &rgb(&[
                (b"cICP", vec![9, 16, 0, 1]),
                (b"mDCV", mdcv(&bt2020, 10_000_000, 50)),
                rgb_idat.clone(),
            ]),
            true,
            "pin: mDCV BT2020",
        );
        let mut bad_coord = bt2020;
        bad_coord[0].0 = 50001;
        add(
            &rgb(&[
                (b"mDCV", mdcv(&bad_coord, 10_000_000, 50)),
                rgb_idat.clone(),
            ]),
            false,
            "mDCV coordinate past 1.0",
        );
        let mut bad_sum = bt2020;
        bad_sum[0] = (40000, 20000);
        add(
            &rgb(&[(b"mDCV", mdcv(&bad_sum, 10_000_000, 50)), rgb_idat.clone()]),
            false,
            "mDCV x+y past 1.0",
        );
        let mut zero_coord = bt2020;
        zero_coord[3] = (0, 0);
        add(
            &rgb(&[
                (b"mDCV", mdcv(&zero_coord, 10_000_000, 50)),
                rgb_idat.clone(),
            ]),
            false,
            "mDCV white point zero",
        );
        add(
            &rgb(&[(b"mDCV", mdcv(&bt2020, 0, 0)), rgb_idat.clone()]),
            false,
            "mDCV max luminance zero",
        );
        add(
            &rgb(&[(b"mDCV", mdcv(&bt2020, 100, 200)), rgb_idat.clone()]),
            false,
            "mDCV min past max luminance",
        );
        add(
            &rgb(&[
                (b"mDCV", mdcv(&bt2020, 100, 50)[..23].to_vec()),
                rgb_idat.clone(),
            ]),
            false,
            "mDCV 23 bytes",
        );
        add(
            &rgb(&[
                (b"mDCV", mdcv(&bt2020, 100, 50)),
                (b"mDCV", mdcv(&bt2020, 100, 50)),
                rgb_idat.clone(),
            ]),
            false,
            "mDCV twice",
        );
        add(
            &pal(&[
                plte2.clone(),
                (b"mDCV", mdcv(&bt2020, 100, 50)),
                pal_idat.clone(),
            ]),
            false,
            "mDCV after PLTE",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"mDCV", mdcv(&bt2020, 100, 50))]),
            false,
            "mDCV after IDAT",
        );
        // cLLI
        let clli = |cll: u32, fall: u32| [cll.to_be_bytes(), fall.to_be_bytes()].concat();
        add(
            &rgb(&[(b"cLLI", clli(10_000_000, 4_000_000)), rgb_idat.clone()]),
            true,
            "pin: cLLI",
        );
        add(
            &rgb(&[(b"cLLI", clli(0, 0)), rgb_idat.clone()]),
            true,
            "pin: cLLI unknown zeros",
        );
        add(
            &rgb(&[(b"cLLI", clli(100, 200)), rgb_idat.clone()]),
            false,
            "cLLI FALL past CLL",
        );
        add(
            &rgb(&[(b"cLLI", clli(100, 50)[..7].to_vec()), rgb_idat.clone()]),
            false,
            "cLLI seven bytes",
        );
        add(
            &rgb(&[
                (b"cLLI", clli(100, 50)),
                (b"cLLI", clli(100, 50)),
                rgb_idat.clone(),
            ]),
            false,
            "cLLI twice",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"cLLI", clli(100, 50))]),
            false,
            "cLLI after IDAT",
        );
        // APNG on a 2x1 RGB8 canvas.
        let canvas_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3, 4, 5, 6]));
        let apng = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(2, 1, 8, 2), rest);
        let actl = |frames: u32, plays: u32| {
            (
                b"acTL" as &[u8; 4],
                [frames.to_be_bytes(), plays.to_be_bytes()].concat(),
            )
        };
        let fctl = |seq: u32, w: u32, h: u32, x: u32, y: u32, dispose: u8, blend: u8| {
            let mut d = Vec::new();
            for v in [seq, w, h, x, y] {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d.extend_from_slice(&1u16.to_be_bytes());
            d.extend_from_slice(&30u16.to_be_bytes());
            d.push(dispose);
            d.push(blend);
            (b"fcTL" as &[u8; 4], d)
        };
        let fdat = |seq: u32, plain: &[u8]| {
            let mut d = seq.to_be_bytes().to_vec();
            d.extend_from_slice(&zlib(plain));
            (b"fdAT" as &[u8; 4], d)
        };
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 1, 0, 2, 1),
                fdat(2, &[0, 9, 9, 9]),
            ]),
            true,
            "pin: APNG default image first frame",
        );
        add(
            &apng(&[
                actl(1, 3),
                canvas_idat.clone(),
                fctl(0, 2, 1, 0, 0, 1, 0),
                fdat(1, &[0, 9, 9, 9, 8, 8, 8]),
            ]),
            true,
            "pin: APNG default image not a frame",
        );
        let frame_zlib = zlib(&[0, 9, 9, 9]);
        let (half_a, half_b) = frame_zlib.split_at(frame_zlib.len() / 2);
        let fdat_raw = |seq: u32, data: &[u8]| {
            let mut d = seq.to_be_bytes().to_vec();
            d.extend_from_slice(data);
            (b"fdAT" as &[u8; 4], d)
        };
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat_raw(2, half_a),
                fdat_raw(3, half_b),
            ]),
            true,
            "pin: APNG fdAT split",
        );
        add(
            &apng(&[actl(0, 0), canvas_idat.clone()]),
            false,
            "acTL zero frames",
        );
        add(
            &apng(&[(b"acTL", vec![0; 7]), canvas_idat.clone()]),
            false,
            "acTL seven bytes",
        );
        add(
            &apng(&[canvas_idat.clone(), actl(1, 0)]),
            false,
            "acTL after IDAT",
        );
        add(
            &apng(&[
                actl(1, 0),
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 2, 1, 0, 0, 0, 0),
                fdat(1, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "acTL twice",
        );
        add(
            &apng(&[fctl(0, 2, 1, 0, 0, 0, 0), canvas_idat.clone()]),
            false,
            "fcTL without acTL",
        );
        add(
            &apng(&[canvas_idat.clone(), fdat(0, &[0, 1, 2, 3, 4, 5, 6])]),
            false,
            "fdAT without acTL",
        );
        add(
            &apng(&[actl(1, 0), fctl(1, 2, 1, 0, 0, 0, 0), canvas_idat.clone()]),
            false,
            "APNG sequence starts at 1",
        );
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat(3, &[0, 9, 9, 9]),
            ]),
            false,
            "APNG sequence skips",
        );
        add(
            &apng(&[
                actl(3, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat(2, &[0, 9, 9, 9]),
            ]),
            false,
            "acTL frames past fcTL count",
        );
        add(
            &apng(&[
                actl(1, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat(2, &[0, 9, 9, 9]),
            ]),
            false,
            "fcTL count past acTL frames",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 0, 1, 0, 0, 0, 0),
                fdat(1, &[0]),
            ]),
            false,
            "fcTL width zero",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 2, 1, 1, 0, 0, 0),
                fdat(1, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fcTL past canvas width",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 1, 1, 0, 1, 0, 0),
                fdat(1, &[0, 1, 2, 3]),
            ]),
            false,
            "fcTL past canvas height",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 2, 1, 0, 0, 3, 0),
                fdat(1, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fcTL dispose op 3",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl(0, 2, 1, 0, 0, 0, 2),
                fdat(1, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fcTL blend op 2",
        );
        let mut fctl_short = fctl(0, 2, 1, 0, 0, 0, 0);
        fctl_short.1.truncate(25);
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fctl_short,
                fdat(1, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fcTL 25 bytes",
        );
        add(
            &apng(&[actl(1, 0), fctl(0, 1, 1, 0, 0, 0, 0), canvas_idat.clone()]),
            false,
            "pre-IDAT fcTL sub-rectangle",
        );
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat(2, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fdAT scanlines past frame",
        );
        let mut fdat_adler = fdat(2, &[0, 9, 9, 9]);
        let n = fdat_adler.1.len();
        fdat_adler.1[n - 1] ^= 1;
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fdat_adler,
            ]),
            false,
            "fdAT adler mismatch",
        );
        add(
            &apng(&[
                actl(3, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
                fctl(2, 1, 1, 0, 0, 0, 0),
                fdat(3, &[0, 9, 9, 9]),
            ]),
            false,
            "fcTL before prior frame fdAT",
        );
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(1, 1, 1, 0, 0, 0, 0),
            ]),
            false,
            "last frame without fdAT",
        );
        add(
            &apng(&[
                actl(1, 0),
                canvas_idat.clone(),
                fdat(0, &[0, 1, 2, 3, 4, 5, 6]),
            ]),
            false,
            "fdAT before any fcTL",
        );
        add(
            &apng(&[
                actl(2, 0),
                fctl(0, 2, 1, 0, 0, 0, 0),
                canvas_idat.clone(),
                fctl(0, 1, 1, 0, 0, 0, 0),
                fdat(1, &[0, 9, 9, 9]),
            ]),
            false,
            "APNG sequence repeats",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG cICP/mDCV/cLLI/APNG cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof238_heif_icc_desc_text_mluc_chad_wtpt() {
        // desc/text elements end where their strings end:
        // a desc ASCII string is non-empty and is followed
        // by nothing or by the whole Unicode/ScriptCode
        // tail of the stated sizes; a text string is
        // non-empty. mluc records may alias one string
        // exactly but never overlap partially, and their
        // UTF-16 is well-formed. A chad matrix maps the
        // media white point onto the D50 PCS white; an
        // identity matrix beside a D65 white (or a D65
        // adaptation beside a D50 white) states no such
        // adaptation.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_tag = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        // desc elements.
        let desc = |ascii: &[u8], tail: &[u8]| {
            let mut e = b"desc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&((ascii.len() + 1) as u32).to_be_bytes());
            e.extend_from_slice(ascii);
            e.push(0);
            e.extend_from_slice(tail);
            e
        };
        let desc_tail = |unicode: &[u16], script_count: u8, script: &[u8]| {
            let mut t = 0u32.to_be_bytes().to_vec();
            t.extend_from_slice(&(unicode.len() as u32).to_be_bytes());
            for unit in unicode {
                t.extend_from_slice(&unit.to_be_bytes());
            }
            t.extend_from_slice(&0u16.to_be_bytes());
            t.push(script_count);
            let mut field = script.to_vec();
            field.resize(67, 0);
            t.extend_from_slice(&field);
            t
        };
        add(
            &with_tag(b"desc", desc(b"test", &[])),
            true,
            "pin: desc ASCII only",
        );
        add(
            &with_tag(
                b"desc",
                desc(
                    b"test",
                    &desc_tail(
                        &[b't' as u16, b'e' as u16, b's' as u16, b't' as u16, 0],
                        5,
                        b"test\0",
                    ),
                ),
            ),
            true,
            "pin: desc full tail",
        );
        add(
            &with_tag(b"desc", desc(b"test", &desc_tail(&[], 0, &[]))),
            true,
            "pin: desc empty tail fields",
        );
        add(
            &with_tag(b"desc", desc(b"", &[])),
            false,
            "desc ASCII empty",
        );
        add(
            &with_tag(b"desc", desc(b"test", &[1, 2, 3, 4])),
            false,
            "desc trailing garbage",
        );
        add(
            &with_tag(
                b"desc",
                desc(b"test", &desc_tail(&[b'a' as u16], 0, &[])[..10]),
            ),
            false,
            "desc tail truncated",
        );
        let mut tail_over = desc_tail(&[], 0, &[]);
        tail_over[4..8].copy_from_slice(&100u32.to_be_bytes());
        add(
            &with_tag(b"desc", desc(b"test", &tail_over)),
            false,
            "desc Unicode count past element",
        );
        add(
            &with_tag(b"desc", desc(b"test", &desc_tail(&[], 68, b"ab\0"))),
            false,
            "desc ScriptCode count 68",
        );
        add(
            &with_tag(b"desc", desc(b"test", &desc_tail(&[], 3, b"ab\0\x01"))),
            false,
            "desc ScriptCode nonzero padding",
        );
        add(
            &with_tag(b"desc", desc(b"test", &desc_tail(&[], 3, b"abc"))),
            false,
            "desc ScriptCode not NUL-terminated",
        );
        // text elements (cprt).
        let text = |s: &[u8]| {
            let mut e = b"text".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(s);
            e.push(0);
            e
        };
        add(
            &with_tag(b"cprt", text(b"Copyright")),
            true,
            "pin: cprt text",
        );
        add(&with_tag(b"cprt", text(b"")), false, "cprt text empty");
        // mluc records: (language, country, offset, len)
        // over a strings area starting after the records.
        let mluc = |records: &[(&[u8; 2], &[u8; 2], u32, u32)], strings: &[u8]| {
            let mut e = b"mluc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&(records.len() as u32).to_be_bytes());
            e.extend_from_slice(&12u32.to_be_bytes());
            for (lang, country, offset, len) in records {
                e.extend_from_slice(*lang);
                e.extend_from_slice(*country);
                e.extend_from_slice(&len.to_be_bytes());
                e.extend_from_slice(&offset.to_be_bytes());
            }
            e.extend_from_slice(strings);
            e
        };
        // Two records start strings at 40; one at 28.
        add(
            &with_tag(
                b"desc",
                mluc(
                    &[(b"en", b"US", 40, 4), (b"fr", b"FR", 40, 4)],
                    &[0, b'a', 0, b'b'],
                ),
            ),
            true,
            "pin: mluc exact alias",
        );
        add(
            &with_tag(
                b"desc",
                mluc(
                    &[(b"en", b"US", 40, 4), (b"fr", b"FR", 44, 4)],
                    &[0, b'a', 0, b'b', 0, b'c', 0, b'd'],
                ),
            ),
            true,
            "pin: mluc disjoint strings",
        );
        add(
            &with_tag(
                b"desc",
                mluc(&[(b"en", b"US", 28, 4)], &[0xD8, 0x3D, 0xDE, 0x00]),
            ),
            true,
            "pin: mluc surrogate pair",
        );
        add(
            &with_tag(
                b"desc",
                mluc(
                    &[(b"en", b"US", 40, 4), (b"fr", b"FR", 42, 4)],
                    &[0, b'a', 0, b'b', 0, b'c'],
                ),
            ),
            false,
            "mluc partial overlap",
        );
        add(
            &with_tag(
                b"desc",
                mluc(
                    &[(b"en", b"US", 40, 6), (b"fr", b"FR", 42, 2)],
                    &[0, b'a', 0, b'b', 0, b'c'],
                ),
            ),
            false,
            "mluc contained string",
        );
        add(
            &with_tag(b"desc", mluc(&[(b"en", b"US", 28, 2)], &[0xD8, 0x00])),
            false,
            "mluc lone high surrogate",
        );
        add(
            &with_tag(b"desc", mluc(&[(b"en", b"US", 28, 2)], &[0xDC, 0x00])),
            false,
            "mluc lone low surrogate",
        );
        // chad against wtpt.
        let sf32 = |values: [i32; 9]| {
            let mut e = b"sf32".to_vec();
            e.extend_from_slice(&[0; 4]);
            for v in values {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        // Diagonal XYZ scaling taking D65 white onto D50.
        let d65_to_d50 = sf32([66515, 0, 0, 0, 65536, 0, 0, 0, 49637]);
        let d65 = p234_xyz(0xF351, 0x1_0000, 0x1_16CC);
        let white_tags = |wtpt: Vec<u8>, chad: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != b"wtpt");
            tags.push((b"wtpt", wtpt));
            tags.push((b"chad", chad));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        add(
            &white_tags(d65.clone(), d65_to_d50.clone()),
            true,
            "pin: chad maps D65 white to D50",
        );
        add(
            &white_tags(p234_d50(), p237_sf32_identity()),
            true,
            "pin: chad identity at D50 white",
        );
        add(
            &white_tags(d65.clone(), p237_sf32_identity()),
            false,
            "chad identity at D65 white",
        );
        add(
            &white_tags(p234_d50(), d65_to_d50),
            false,
            "chad D65 adaptation at D50 white",
        );
        let link = p236_profile(
            b"link",
            b"RGB ",
            &[
                (b"desc", p234_mluc()),
                (b"cprt", p234_mluc()),
                (b"A2B0", p236_mft2(3, 3)),
                (b"pseq", p236_pseq()),
                (b"chad", p237_sf32_identity()),
            ],
        );
        add(&link, true, "pin: link chad without wtpt");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC desc/text/mluc/chad cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof239_heif_ilst_png_exif_structure() {
        // eXIf is a whole TIFF structure, not just a
        // first IFD header: every entry states a TIFF
        // type 1..=12 and a nonzero count, external
        // values lie word-aligned inside the profile
        // outside the header and every IFD, ASCII values
        // are NUL-terminated printable strings, rational
        // denominators are nonzero, the next-IFD chain
        // is validated whole without cycles or overlap,
        // and Exif/GPS/Interop/SubIFD pointers are LONG
        // offsets to validated sub-IFDs in their stated
        // places with no next IFD. eXIf stands before
        // IDAT (before or after PLTE).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let pal_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1]));
        let plte2 = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        let pal = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 3), rest);
        // Little-endian TIFF builders. IFD0 stands at
        // offset 8; `extra` follows it.
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let simple = exif(ifd(&[entry(0x010F, 2, 3, *b"AB\0\0")], 0), &[]);
        add(
            &rgb(&[(b"eXIf", simple.clone()), rgb_idat.clone()]),
            true,
            "pin: eXIf inline ASCII",
        );
        add(
            &pal(&[(b"eXIf", simple.clone()), plte2.clone(), pal_idat.clone()]),
            true,
            "pin: eXIf before PLTE",
        );
        add(
            &pal(&[plte2.clone(), (b"eXIf", simple.clone()), pal_idat.clone()]),
            true,
            "pin: eXIf after PLTE",
        );
        add(
            &rgb(&[rgb_idat.clone(), (b"eXIf", simple.clone())]),
            false,
            "eXIf after IDAT",
        );
        // External values: one entry, IFD0 is 18 bytes,
        // so extra data starts at offset 26.
        let external = |tag: u16, ty: u16, count: u32, offset: u32, extra: &[u8]| {
            exif(
                ifd(&[entry(tag, ty, count, offset.to_le_bytes())], 0),
                extra,
            )
        };
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 26, b"Hello\0")),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf external ASCII",
        );
        let rational = [72u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
        add(
            &rgb(&[
                (b"eXIf", external(0x011A, 5, 1, 26, &rational)),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf rational",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x010F, 0, 1, [1, 0, 0, 0])], 0), &[]),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf entry type 0",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x010F, 13, 1, [1, 0, 0, 0])], 0), &[]),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf entry type 13",
        );
        add(
            &rgb(&[
                (b"eXIf", exif(ifd(&[entry(0x010F, 2, 0, [0; 4])], 0), &[])),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf entry count zero",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 100, b"Hello\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf value offset past end",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 27, b"\0Hello\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf value offset odd",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 4, b"Hello\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf value offset into header",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 10, b"Hello\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf value overlaps IFD",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 26, b"Hello!")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf ASCII not NUL-terminated",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 6, 26, b"He\0lo\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf ASCII interior NUL",
        );
        add(
            &rgb(&[
                (b"eXIf", external(0x010F, 2, 4, 26, b"A\x01B\0")),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf ASCII control byte",
        );
        let rational0 = [72u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
        add(
            &rgb(&[
                (b"eXIf", external(0x011A, 5, 1, 26, &rational0)),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf rational denominator zero",
        );
        let srational0 = [(-1i32).to_le_bytes(), 0i32.to_le_bytes()].concat();
        add(
            &rgb(&[
                (b"eXIf", external(0x9204, 10, 1, 26, &srational0)),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf srational denominator zero",
        );
        // Next-IFD chain: IFD0 (one entry) ends at 26.
        let chained =
            |next: u32, extra: &[u8]| exif(ifd(&[entry(0x010F, 2, 3, *b"AB\0\0")], next), extra);
        add(
            &rgb(&[
                (
                    b"eXIf",
                    chained(26, &ifd(&[entry(0x0100, 4, 1, 1u32.to_le_bytes())], 0)),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf IFD1 chain",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    chained(
                        26,
                        &ifd(
                            &[
                                entry(0x0110, 2, 3, *b"AB\0\0"),
                                entry(0x010F, 2, 3, *b"AB\0\0"),
                            ],
                            0,
                        ),
                    ),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf IFD1 tags unsorted",
        );
        let mut truncated = 2u16.to_le_bytes().to_vec();
        truncated.extend_from_slice(&entry(0x0100, 4, 1, 1u32.to_le_bytes()));
        truncated.extend_from_slice(&0u32.to_le_bytes());
        add(
            &rgb(&[(b"eXIf", chained(26, &truncated)), rgb_idat.clone()]),
            false,
            "eXIf IFD1 entries truncated",
        );
        add(
            &rgb(&[(b"eXIf", chained(8, &[])), rgb_idat.clone()]),
            false,
            "eXIf next IFD cycle",
        );
        // Next IFD pointing into an external UNDEFINED
        // value whose bytes parse as an empty IFD.
        let into_value = exif(
            ifd(&[entry(0x02BC, 7, 6, 26u32.to_le_bytes())], 26),
            &[0; 6],
        );
        add(
            &rgb(&[(b"eXIf", into_value), rgb_idat.clone()]),
            false,
            "eXIf next IFD overlaps value",
        );
        // Sub-IFD pointers. Two entries: IFD0 ends at 38.
        let exif_sub = ifd(&[entry(0x9000, 7, 4, *b"0232")], 0);
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(
                            &[
                                entry(0x010F, 2, 3, *b"AB\0\0"),
                                entry(0x8769, 4, 1, 38u32.to_le_bytes()),
                            ],
                            0,
                        ),
                        &exif_sub,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf Exif sub-IFD",
        );
        let gps_sub = ifd(&[entry(0x0000, 1, 4, [2, 3, 0, 0])], 0);
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x8825, 4, 1, 26u32.to_le_bytes())], 0),
                        &gps_sub,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf GPS sub-IFD",
        );
        // Interop inside the Exif sub-IFD: Exif IFD at
        // 26 (18 bytes), Interop IFD at 44.
        let interop = [
            ifd(&[entry(0xA005, 4, 1, 44u32.to_le_bytes())], 0),
            ifd(&[entry(0x0001, 2, 4, *b"R98\0")], 0),
        ]
        .concat();
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x8769, 4, 1, 26u32.to_le_bytes())], 0),
                        &interop,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf Interop sub-IFD",
        );
        // SubIFDs array: IFD0 ends at 26, the two-offset
        // array stands there, empty sub-IFDs at 34/40.
        let subifds = [
            34u32.to_le_bytes(),
            40u32.to_le_bytes(),
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
        ]
        .concat();
        let mut subifds_extra = subifds[..8].to_vec();
        subifds_extra.extend_from_slice(&ifd(&[], 0));
        subifds_extra.extend_from_slice(&ifd(&[], 0));
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x014A, 4, 2, 26u32.to_le_bytes())], 0),
                        &subifds_extra,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            true,
            "pin: eXIf SubIFDs array",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x8769, 3, 1, [26, 0, 0, 0])], 0), &exif_sub),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Exif pointer type SHORT",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x8769, 4, 2, 26u32.to_le_bytes())], 0),
                        &[26u32.to_le_bytes(), 26u32.to_le_bytes()].concat(),
                    ),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Exif pointer count two",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x8769, 4, 1, 999u32.to_le_bytes())], 0), &[]),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Exif pointer past end",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x8769, 4, 1, 8u32.to_le_bytes())], 0), &[]),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Exif pointer cycle",
        );
        let unsorted_sub = ifd(
            &[
                entry(0xA002, 4, 1, 1u32.to_le_bytes()),
                entry(0x9000, 7, 4, *b"0232"),
            ],
            0,
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x8769, 4, 1, 26u32.to_le_bytes())], 0),
                        &unsorted_sub,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Exif sub-IFD unsorted",
        );
        // Nested Exif pointer inside the Exif sub-IFD.
        let nested = [
            ifd(&[entry(0x8769, 4, 1, 44u32.to_le_bytes())], 0),
            ifd(&[entry(0x9000, 7, 4, *b"0232")], 0),
        ]
        .concat();
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(ifd(&[entry(0x8769, 4, 1, 26u32.to_le_bytes())], 0), &nested),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf nested Exif pointer",
        );
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0xA005, 4, 1, 26u32.to_le_bytes())], 0),
                        &ifd(&[entry(0x0001, 2, 4, *b"R98\0")], 0),
                    ),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf Interop pointer in IFD0",
        );
        // GPS sub-IFD with a next IFD.
        let gps_next = [ifd(&[entry(0x0000, 1, 4, [2, 3, 0, 0])], 44), ifd(&[], 0)].concat();
        add(
            &rgb(&[
                (
                    b"eXIf",
                    exif(
                        ifd(&[entry(0x8825, 4, 1, 26u32.to_le_bytes())], 0),
                        &gps_next,
                    ),
                ),
                rgb_idat.clone(),
            ]),
            false,
            "eXIf GPS sub-IFD next nonzero",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG eXIf structure cases wrong: {bad:?}");
    }

    #[test]
    fn proof239_heif_ilst_png_cicp_text_apng() {
        // cICP code point 0 is reserved for both
        // primaries and transfer (as in the nclx form);
        // matrix 0 (RGB) and full-range 0 stay legal.
        // A text keyword is stated once across tEXt,
        // zTXt, and iTXt (iTXt may repeat a keyword
        // only across languages, and language tags
        // compare case-insensitively). APNG delay
        // numerator/denominator zero are the stated
        // as-fast-as-possible / 100 forms, and palette
        // frames at sub-byte depths name PLTE entries
        // exactly as the default image does.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        // cICP
        add(
            &rgb(&[(b"cICP", vec![0, 13, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP primaries reserved 0",
        );
        add(
            &rgb(&[(b"cICP", vec![1, 0, 0, 1]), rgb_idat.clone()]),
            false,
            "cICP transfer reserved 0",
        );
        add(
            &rgb(&[(b"cICP", vec![22, 18, 0, 0]), rgb_idat.clone()]),
            true,
            "pin: cICP EBU3213 HLG narrow",
        );
        add(
            &png(
                p234_ihdr(1, 1, 8, 0),
                &[(b"cICP", vec![1, 13, 0, 1]), (b"IDAT", zlib(&[0, 128]))],
            ),
            true,
            "pin: cICP grayscale",
        );
        // Text keyword uniqueness across chunk types.
        let itxt = |keyword: &[u8], lang: &[u8]| {
            let mut d = keyword.to_vec();
            d.extend_from_slice(&[0, 0, 0]);
            d.extend_from_slice(lang);
            d.extend_from_slice(b"\0T\0a");
            (b"iTXt" as &[u8; 4], d)
        };
        let ztxt = |keyword: &[u8]| {
            let mut d = keyword.to_vec();
            d.extend_from_slice(&[0, 0]);
            d.extend_from_slice(&zlib(b"b"));
            (b"zTXt" as &[u8; 4], d)
        };
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                itxt(b"Title", b"en"),
                rgb_idat.clone(),
            ]),
            false,
            "tEXt and iTXt same keyword",
        );
        add(
            &rgb(&[
                itxt(b"Title", b"en"),
                (b"tEXt", b"Title\0a".to_vec()),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt and tEXt same keyword",
        );
        add(
            &rgb(&[ztxt(b"Title"), itxt(b"Title", b"en"), rgb_idat.clone()]),
            false,
            "zTXt and iTXt same keyword",
        );
        add(
            &rgb(&[
                itxt(b"Title", b"en"),
                itxt(b"Title", b"EN"),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt language case duplicate",
        );
        add(
            &rgb(&[
                itxt(b"Title", b"en-US"),
                itxt(b"Title", b"en-us"),
                rgb_idat.clone(),
            ]),
            false,
            "iTXt language region case duplicate",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                itxt(b"Author", b"en"),
                rgb_idat.clone(),
            ]),
            true,
            "pin: tEXt and iTXt distinct keywords",
        );
        // APNG delay forms on a 2x1 RGB8 canvas.
        let canvas_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3, 4, 5, 6]));
        let apng = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(2, 1, 8, 2), rest);
        let actl = |frames: u32| {
            (
                b"acTL" as &[u8; 4],
                [frames.to_be_bytes(), 0u32.to_be_bytes()].concat(),
            )
        };
        let fctl = |seq: u32, w: u32, num: u16, den: u16| {
            let mut d = Vec::new();
            for v in [seq, w, 1, 0, 0] {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d.extend_from_slice(&num.to_be_bytes());
            d.extend_from_slice(&den.to_be_bytes());
            d.extend_from_slice(&[0, 0]);
            (b"fcTL" as &[u8; 4], d)
        };
        let fdat = |seq: u32, plain: &[u8]| {
            let mut d = seq.to_be_bytes().to_vec();
            d.extend_from_slice(&zlib(plain));
            (b"fdAT" as &[u8; 4], d)
        };
        for (num, den, label) in [
            (0u16, 0u16, "pin: APNG delay 0/0"),
            (0, 100, "pin: APNG delay 0/100"),
            (1, 0, "pin: APNG delay 1/0 is 1/100"),
            (65535, 1, "pin: APNG delay max numerator"),
        ] {
            add(
                &apng(&[
                    actl(2),
                    fctl(0, 2, num, den),
                    canvas_idat.clone(),
                    fctl(1, 1, num, den),
                    fdat(2, &[0, 9, 9, 9]),
                ]),
                true,
                label,
            );
        }
        // Palette APNG at depth 2: three PLTE entries,
        // 4x1 canvas, packed indices 0,1,2,2.
        let pal_apng = |plte: Vec<u8>, frame: &[u8]| {
            png(
                p234_ihdr(4, 1, 2, 3),
                &[
                    actl(2),
                    fctl(0, 4, 1, 30),
                    (b"PLTE", plte),
                    (b"IDAT", zlib(&[0, 0b0001_1010])),
                    fctl(1, 4, 1, 30),
                    fdat(2, frame),
                ],
            )
        };
        add(
            &pal_apng(vec![0u8; 9], &[0, 0b0001_1010]),
            true,
            "pin: APNG palette depth 2 frame",
        );
        add(
            &pal_apng(vec![0u8; 9], &[0, 0b1111_1111]),
            false,
            "APNG palette frame index past PLTE",
        );
        add(
            &pal_apng(vec![0u8; 15], &[0, 0b0001_1010]),
            false,
            "APNG PLTE past depth 2",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG cICP/text/APNG cases wrong: {bad:?}");
    }

    #[test]
    fn proof239_heif_icc_desc_unicode() {
        // A desc Unicode string is a stated string like
        // its ASCII one: non-empty, NUL-terminated with
        // no interior NUL or control units, and
        // well-formed UTF-16; an absent Unicode or
        // ScriptCode string states no language/script
        // code, and an empty ScriptCode string is not
        // stated. mluc locales compare
        // case-insensitively and their strings carry no
        // control units.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_tag = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let desc_tail =
            |language: u32, unicode: &[u16], script_code: u16, script_count: u8, script: &[u8]| {
                let mut t = language.to_be_bytes().to_vec();
                t.extend_from_slice(&(unicode.len() as u32).to_be_bytes());
                for unit in unicode {
                    t.extend_from_slice(&unit.to_be_bytes());
                }
                t.extend_from_slice(&script_code.to_be_bytes());
                t.push(script_count);
                let mut field = script.to_vec();
                field.resize(67, 0);
                t.extend_from_slice(&field);
                t
            };
        let desc = |tail: &[u8]| {
            let mut e = b"desc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&5u32.to_be_bytes());
            e.extend_from_slice(b"test\0");
            e.extend_from_slice(tail);
            e
        };
        add(
            &with_tag(
                b"desc",
                desc(&desc_tail(0, &[0xD83D, 0xDE00, 0], 0, 5, b"test\0")),
            ),
            true,
            "pin: desc Unicode surrogate pair",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[b'a' as u16], 0, 0, &[]))),
            false,
            "desc Unicode not NUL-terminated",
        );
        add(
            &with_tag(
                b"desc",
                desc(&desc_tail(0, &[b'a' as u16, 0, b'b' as u16, 0], 0, 0, &[])),
            ),
            false,
            "desc Unicode interior NUL",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[0], 0, 0, &[]))),
            false,
            "desc Unicode empty",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[0xD800, 0], 0, 0, &[]))),
            false,
            "desc Unicode lone high surrogate",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[0xDC00, 0], 0, 0, &[]))),
            false,
            "desc Unicode lone low surrogate",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[1, 0], 0, 0, &[]))),
            false,
            "desc Unicode control unit",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(1, &[], 0, 0, &[]))),
            false,
            "desc Unicode language without string",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[], 1, 0, &[]))),
            false,
            "desc ScriptCode code without string",
        );
        add(
            &with_tag(b"desc", desc(&desc_tail(0, &[], 0, 1, b"\0"))),
            false,
            "desc ScriptCode empty",
        );
        // mluc duplicate locale differing only in case,
        // and a control unit in an mluc string.
        let mluc = |records: &[(&[u8; 2], &[u8; 2], u32, u32)], strings: &[u8]| {
            let mut e = b"mluc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&(records.len() as u32).to_be_bytes());
            e.extend_from_slice(&12u32.to_be_bytes());
            for (lang, country, offset, len) in records {
                e.extend_from_slice(*lang);
                e.extend_from_slice(*country);
                e.extend_from_slice(&len.to_be_bytes());
                e.extend_from_slice(&offset.to_be_bytes());
            }
            e.extend_from_slice(strings);
            e
        };
        add(
            &with_tag(
                b"desc",
                mluc(
                    &[(b"en", b"US", 40, 4), (b"EN", b"us", 44, 4)],
                    &[0, b'a', 0, b'b', 0, b'c', 0, b'd'],
                ),
            ),
            false,
            "mluc locale case duplicate",
        );
        add(
            &with_tag(b"desc", mluc(&[(b"en", b"US", 28, 4)], &[0, 1, 0, b'b'])),
            false,
            "mluc control unit",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC desc Unicode cases wrong: {bad:?}");
    }

    #[test]
    fn proof240_heif_ilst_png_text_case_apng_plte() {
        // PNG keywords are case-sensitive: Title and
        // title are different keywords, so the stated-
        // once rule (proof239) does not merge case
        // variants across tEXt/zTXt/iTXt, and sPLT
        // palette names are likewise case-sensitive.
        // The chunk-order table puts acTL before PLTE
        // and IDAT (fcTL has no PLTE constraint: one
        // may occur before IDAT, the rest after), and
        // fdAT after IDAT.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let png = |ihdr: Vec<u8>, rest: &[(&[u8; 4], Vec<u8>)]| {
            let mut chunks: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", ihdr)];
            chunks.extend_from_slice(rest);
            chunks.push((b"IEND", Vec::new()));
            p234_png(&chunks)
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(1, 1, 8, 2), rest);
        let itxt = |keyword: &[u8], lang: &[u8]| {
            let mut d = keyword.to_vec();
            d.extend_from_slice(&[0, 0, 0]);
            d.extend_from_slice(lang);
            d.extend_from_slice(b"\0T\0a");
            (b"iTXt" as &[u8; 4], d)
        };
        let ztxt = |keyword: &[u8]| {
            let mut d = keyword.to_vec();
            d.extend_from_slice(&[0, 0]);
            d.extend_from_slice(&zlib(b"b"));
            (b"zTXt" as &[u8; 4], d)
        };
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                (b"tEXt", b"title\0b".to_vec()),
                rgb_idat.clone(),
            ]),
            true,
            "pin: tEXt keyword case variants",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                ztxt(b"TITLE"),
                rgb_idat.clone(),
            ]),
            true,
            "pin: tEXt/zTXt keyword case variants",
        );
        add(
            &rgb(&[
                (b"tEXt", b"Title\0a".to_vec()),
                itxt(b"title", b"en"),
                rgb_idat.clone(),
            ]),
            true,
            "pin: tEXt/iTXt keyword case variants",
        );
        add(
            &rgb(&[
                itxt(b"Title", b"en"),
                itxt(b"title", b"en"),
                rgb_idat.clone(),
            ]),
            true,
            "pin: iTXt keyword case variants same language",
        );
        let splt = |name: &[u8]| {
            let mut d = name.to_vec();
            d.extend_from_slice(&[0, 8, 1, 2, 3, 255, 0, 1]);
            (b"sPLT" as &[u8; 4], d)
        };
        add(
            &rgb(&[splt(b"Pal"), splt(b"pal"), rgb_idat.clone()]),
            true,
            "pin: sPLT name case variants",
        );
        // APNG on a 2x1 canvas, palette and RGB.
        let actl = |frames: u32| {
            (
                b"acTL" as &[u8; 4],
                [frames.to_be_bytes(), 0u32.to_be_bytes()].concat(),
            )
        };
        let fctl = |seq: u32, w: u32| {
            let mut d = Vec::new();
            for v in [seq, w, 1, 0, 0] {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d.extend_from_slice(&[0, 30, 0, 30, 0, 0]);
            (b"fcTL" as &[u8; 4], d)
        };
        let fdat = |seq: u32, plain: &[u8]| {
            let mut d = seq.to_be_bytes().to_vec();
            d.extend_from_slice(&zlib(plain));
            (b"fdAT" as &[u8; 4], d)
        };
        let plte = (b"PLTE" as &[u8; 4], vec![0u8; 6]);
        let pal_png = |rest: &[(&[u8; 4], Vec<u8>)]| png(p234_ihdr(2, 1, 8, 3), rest);
        let pal_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 0, 1]));
        add(
            &pal_png(&[
                plte.clone(),
                actl(2),
                fctl(0, 2),
                pal_idat.clone(),
                fctl(1, 1),
                fdat(2, &[0, 1]),
            ]),
            false,
            "acTL after PLTE (palette)",
        );
        add(
            &png(
                p234_ihdr(2, 1, 8, 2),
                &[
                    plte.clone(),
                    actl(2),
                    fctl(0, 2),
                    (b"IDAT", zlib(&[0, 1, 2, 3, 4, 5, 6])),
                    fctl(1, 1),
                    fdat(2, &[0, 9, 9, 9]),
                ],
            ),
            false,
            "acTL after suggested PLTE (RGB)",
        );
        add(
            &pal_png(&[
                actl(2),
                plte.clone(),
                fctl(0, 2),
                pal_idat.clone(),
                fctl(1, 1),
                fdat(2, &[0, 1]),
            ]),
            true,
            "pin: acTL before PLTE, fcTL after PLTE",
        );
        add(
            &pal_png(&[
                actl(2),
                fctl(0, 2),
                fdat(1, &[0, 0, 1]),
                plte.clone(),
                pal_idat.clone(),
            ]),
            false,
            "fdAT before IDAT",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG text-case/APNG-PLTE cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof240_heif_ilst_png_exif_tag_forms() {
        // Known TIFF/Exif tags state their stated form
        // in their stated IFD: type, count, and value
        // range (dimensions positive, Compression 1/6,
        // DateTime a stated date, versions digits,
        // GPS references and coordinates in range, and
        // so on). Thumbnail data is stated as a pair:
        // JPEGInterchangeFormat with its length in
        // IFD1 under Compression 6 naming a JPEG
        // stream inside the profile, or StripOffsets
        // with matching StripByteCounts, never both.
        // The main chain is IFD0 then IFD1 only, and
        // Exif/GPS pointers stand in IFD0. GPS
        // latitude/longitude references pair with
        // their coordinates.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let sh = |v: u16| {
            let mut f = [0u8; 4];
            f[..2].copy_from_slice(&v.to_le_bytes());
            f
        };
        let lg = |v: u32| v.to_le_bytes();
        let rats = |pairs: &[(u32, u32)]| {
            let mut d = Vec::new();
            for (n, den) in pairs {
                d.extend_from_slice(&n.to_le_bytes());
                d.extend_from_slice(&den.to_le_bytes());
            }
            d
        };
        // One IFD0 entry; extra data stands at offset 26.
        let one = |e: Vec<u8>, extra: &[u8]| rgb(exif(ifd(&[e], 0), extra));
        let main = |entries: &[Vec<u8>], extra: &[u8]| rgb(exif(ifd(entries, 0), extra));
        // A sub-IFD at offset 26 through `ptr`; its
        // extra data follows it.
        let sub = |ptr: u16, entries: &[Vec<u8>], extra: &[u8]| {
            let mut d = ifd(entries, 0);
            d.extend_from_slice(extra);
            rgb(exif(ifd(&[entry(ptr, 4, 1, lg(26))], 0), &d))
        };
        // Pins: stated forms.
        add(
            &main(
                &[
                    entry(0x0100, 4, 1, lg(640)),
                    entry(0x0101, 3, 1, sh(480)),
                    entry(0x0103, 3, 1, sh(1)),
                    entry(0x0106, 3, 1, sh(2)),
                    entry(0x0112, 3, 1, sh(1)),
                    entry(0x0115, 3, 1, sh(3)),
                    entry(0x011C, 3, 1, sh(1)),
                    entry(0x0128, 3, 1, sh(2)),
                ],
                &[],
            ),
            true,
            "pin: eXIf IFD0 image tags",
        );
        add(
            &one(entry(0x0132, 2, 20, lg(26)), b"2026:12:23 14:00:00\0"),
            true,
            "pin: eXIf DateTime",
        );
        add(
            &sub(
                0x8769,
                &[
                    entry(0x9000, 7, 4, *b"0232"),
                    entry(0xA001, 3, 1, sh(1)),
                    entry(0xA002, 4, 1, lg(640)),
                    entry(0xA003, 3, 1, sh(480)),
                ],
                &[],
            ),
            true,
            "pin: eXIf Exif tags",
        );
        // GPS: sub-IFD 3 entries ends at 68, rationals there.
        add(
            &sub(
                0x8825,
                &[
                    entry(0x0000, 1, 4, [2, 3, 0, 0]),
                    entry(0x0001, 2, 2, *b"N\0\0\0"),
                    entry(0x0002, 5, 3, lg(68)),
                ],
                &rats(&[(37, 1), (30, 1), (0, 1)]),
            ),
            true,
            "pin: eXIf GPS latitude",
        );
        // Interop inside Exif: Exif IFD at 26, Interop at 44.
        let interop = [
            ifd(&[entry(0xA005, 4, 1, lg(44))], 0),
            ifd(
                &[
                    entry(0x0001, 2, 4, *b"R98\0"),
                    entry(0x0002, 7, 4, *b"0100"),
                ],
                0,
            ),
        ]
        .concat();
        add(
            &rgb(exif(ifd(&[entry(0x8769, 4, 1, lg(26))], 0), &interop)),
            true,
            "pin: eXIf Interop tags",
        );
        // Thumbnail JPEG pair: IFD0 (Make) ends at 26,
        // IFD1 (3 entries) at 26 ends at 68, JPEG there.
        let thumb = |ifd1: Vec<u8>, extra: &[u8]| {
            let mut d = ifd1;
            d.extend_from_slice(extra);
            rgb(exif(ifd(&[entry(0x010F, 2, 3, *b"AB\0\0")], 26), &d))
        };
        add(
            &thumb(
                ifd(
                    &[
                        entry(0x0103, 3, 1, sh(6)),
                        entry(0x0201, 4, 1, lg(68)),
                        entry(0x0202, 4, 1, lg(4)),
                    ],
                    0,
                ),
                &[0xFF, 0xD8, 0xFF, 0xD9],
            ),
            true,
            "pin: eXIf thumbnail JPEG pair",
        );
        // Thumbnail strips: IFD1 (2 entries) ends at 56.
        add(
            &thumb(
                ifd(
                    &[entry(0x0111, 4, 1, lg(56)), entry(0x0117, 4, 1, lg(4))],
                    0,
                ),
                &[1, 2, 3, 4],
            ),
            true,
            "pin: eXIf thumbnail strip pair",
        );
        // Main-tag form rejects.
        for (e, extra, label) in [
            (
                entry(0x0100, 2, 2, *b"AB\0\0"),
                &[][..],
                "eXIf ImageWidth ASCII",
            ),
            (
                entry(0x0100, 4, 2, lg(26)),
                &[1, 0, 0, 0, 2, 0, 0, 0][..],
                "eXIf ImageWidth count two",
            ),
            (entry(0x0100, 4, 1, lg(0)), &[][..], "eXIf ImageWidth zero"),
            (entry(0x0101, 3, 1, sh(0)), &[][..], "eXIf ImageLength zero"),
            (
                entry(0x0102, 4, 1, lg(8)),
                &[][..],
                "eXIf BitsPerSample LONG",
            ),
            (entry(0x0103, 3, 1, sh(5)), &[][..], "eXIf Compression 5"),
            (entry(0x0103, 4, 1, lg(1)), &[][..], "eXIf Compression LONG"),
            (entry(0x0106, 3, 1, sh(5)), &[][..], "eXIf Photometric 5"),
            (entry(0x010F, 3, 1, sh(1)), &[][..], "eXIf Make SHORT"),
            (entry(0x0112, 3, 1, sh(9)), &[][..], "eXIf Orientation 9"),
            (
                entry(0x0115, 3, 1, sh(0)),
                &[][..],
                "eXIf SamplesPerPixel zero",
            ),
            (
                entry(0x0116, 3, 1, sh(0)),
                &[][..],
                "eXIf RowsPerStrip zero",
            ),
            (
                entry(0x011A, 5, 1, lg(26)),
                &rats(&[(0, 1)])[..],
                "eXIf XResolution zero",
            ),
            (
                entry(0x011C, 3, 1, sh(3)),
                &[][..],
                "eXIf PlanarConfiguration 3",
            ),
            (entry(0x0128, 3, 1, sh(4)), &[][..], "eXIf ResolutionUnit 4"),
            (
                entry(0x012D, 3, 3, lg(26)),
                &[0u8; 6][..],
                "eXIf TransferFunction count 3",
            ),
            (
                entry(0x0132, 2, 19, lg(26)),
                &b"2026:12:23 14:00:0\0"[..],
                "eXIf DateTime count 19",
            ),
            (
                entry(0x0132, 2, 20, lg(26)),
                &b"2026-12-23 14:00:00\0"[..],
                "eXIf DateTime dashes",
            ),
            (
                entry(0x0132, 2, 20, lg(26)),
                &b"2026:13:23 14:00:00\0"[..],
                "eXIf DateTime month 13",
            ),
            (
                entry(0x013E, 5, 3, lg(26)),
                &rats(&[(1, 1), (1, 1), (1, 1)])[..],
                "eXIf WhitePoint count 3",
            ),
            (
                entry(0x0212, 3, 1, sh(2)),
                &[][..],
                "eXIf YCbCrSubSampling count 1",
            ),
            (
                entry(0x0212, 3, 2, [3, 0, 1, 0]),
                &[][..],
                "eXIf YCbCrSubSampling 3,1",
            ),
            (
                entry(0x0213, 3, 1, sh(3)),
                &[][..],
                "eXIf YCbCrPositioning 3",
            ),
        ] {
            add(&one(e, extra), false, label);
        }
        // Strip/JPEG pair rejects.
        add(
            &one(entry(0x0111, 4, 1, lg(56)), &[]),
            false,
            "eXIf StripOffsets without counts",
        );
        add(
            &one(entry(0x0117, 4, 1, lg(4)), &[]),
            false,
            "eXIf StripByteCounts without offsets",
        );
        // Two strip offsets (external at 50: IFD0 2
        // entries ends at 38, offset array there is
        // wrong; build explicitly below instead).
        add(
            &main(
                &[entry(0x0111, 4, 2, lg(38)), entry(0x0117, 4, 1, lg(4))],
                &[56u32.to_le_bytes(), 60u32.to_le_bytes()].concat(),
            ),
            false,
            "eXIf strip pair count mismatch",
        );
        add(
            &main(
                &[entry(0x0111, 4, 1, lg(56)), entry(0x0117, 4, 1, lg(0))],
                &[],
            ),
            false,
            "eXIf strip byte count zero",
        );
        add(
            &thumb(
                ifd(&[entry(0x0201, 4, 1, lg(44))], 0),
                &[0xFF, 0xD8, 0xFF, 0xD9],
            ),
            false,
            "eXIf JPEG offset without length",
        );
        add(
            &thumb(ifd(&[entry(0x0202, 4, 1, lg(4))], 0), &[]),
            false,
            "eXIf JPEG length without offset",
        );
        add(
            &main(
                &[
                    entry(0x0103, 3, 1, sh(6)),
                    entry(0x0201, 4, 1, lg(50)),
                    entry(0x0202, 4, 1, lg(4)),
                ],
                &[0xFF, 0xD8, 0xFF, 0xD9],
            ),
            false,
            "eXIf JPEG pair in IFD0",
        );
        add(
            &thumb(
                ifd(
                    &[
                        entry(0x0103, 3, 1, sh(6)),
                        entry(0x0201, 4, 1, lg(68)),
                        entry(0x0202, 4, 1, lg(99)),
                    ],
                    0,
                ),
                &[0xFF, 0xD8, 0xFF, 0xD9],
            ),
            false,
            "eXIf JPEG pair past profile end",
        );
        add(
            &thumb(
                ifd(
                    &[
                        entry(0x0103, 3, 1, sh(6)),
                        entry(0x0201, 4, 1, lg(68)),
                        entry(0x0202, 4, 1, lg(4)),
                    ],
                    0,
                ),
                &[0xFF, 0xD8, 0x00, 0x00],
            ),
            false,
            "eXIf thumbnail not JPEG SOI..EOI",
        );
        add(
            &thumb(
                ifd(
                    &[
                        entry(0x0103, 3, 1, sh(1)),
                        entry(0x0201, 4, 1, lg(68)),
                        entry(0x0202, 4, 1, lg(4)),
                    ],
                    0,
                ),
                &[0xFF, 0xD8, 0xFF, 0xD9],
            ),
            false,
            "eXIf JPEG pair Compression 1",
        );
        // IFD1 with both pairs: 5 entries ends at 92.
        add(
            &thumb(
                ifd(
                    &[
                        entry(0x0103, 3, 1, sh(6)),
                        entry(0x0111, 4, 1, lg(96)),
                        entry(0x0117, 4, 1, lg(4)),
                        entry(0x0201, 4, 1, lg(92)),
                        entry(0x0202, 4, 1, lg(4)),
                    ],
                    0,
                ),
                &[0xFF, 0xD8, 0xFF, 0xD9, 1, 2, 3, 4],
            ),
            false,
            "eXIf thumbnail both strip and JPEG pairs",
        );
        // Third main IFD: IFD0 ends 26, IFD1 empty at
        // 26 ends 32, IFD2 empty at 32.
        let third = [ifd(&[], 32), ifd(&[], 0)].concat();
        add(
            &rgb(exif(ifd(&[entry(0x010F, 2, 3, *b"AB\0\0")], 26), &third)),
            false,
            "eXIf third main IFD",
        );
        // Exif pointer in IFD1: IFD1 at 26 points to 44.
        let ptr_in_ifd1 = [
            ifd(&[entry(0x8769, 4, 1, lg(44))], 0),
            ifd(&[entry(0x9000, 7, 4, *b"0232")], 0),
        ]
        .concat();
        add(
            &rgb(exif(
                ifd(&[entry(0x010F, 2, 3, *b"AB\0\0")], 26),
                &ptr_in_ifd1,
            )),
            false,
            "eXIf Exif pointer in IFD1",
        );
        // Exif-tag form and placement rejects. Sub-IFD
        // extra data: 1 entry ends at 44.
        for (e, extra, label) in [
            (
                entry(0x9000, 2, 5, lg(44)),
                &b"0232\0"[..],
                "eXIf ExifVersion ASCII",
            ),
            (
                entry(0x9000, 7, 4, *b"abcd"),
                &[][..],
                "eXIf ExifVersion non-digits",
            ),
            (
                entry(0x9000, 7, 3, *b"023\0"),
                &[][..],
                "eXIf ExifVersion count 3",
            ),
            (
                entry(0x9101, 7, 4, [1, 2, 3, 7]),
                &[][..],
                "eXIf ComponentsConfiguration 7",
            ),
            (entry(0xA001, 3, 1, sh(3)), &[][..], "eXIf ColorSpace 3"),
            (
                entry(0xA002, 4, 1, lg(0)),
                &[][..],
                "eXIf PixelXDimension zero",
            ),
            (
                entry(0x8822, 3, 1, sh(9)),
                &[][..],
                "eXIf ExposureProgram 9",
            ),
            (entry(0x8827, 3, 1, sh(0)), &[][..], "eXIf ISOSpeed zero"),
            (entry(0x9207, 3, 1, sh(7)), &[][..], "eXIf MeteringMode 7"),
            (
                entry(0x920A, 5, 1, lg(44)),
                &rats(&[(0, 1)])[..],
                "eXIf FocalLength zero",
            ),
            (
                entry(0x9286, 7, 10, lg(44)),
                &b"XXXX\0\0\0\0hi"[..],
                "eXIf UserComment charset",
            ),
            (entry(0xA217, 3, 1, sh(9)), &[][..], "eXIf SensingMethod 9"),
            (
                entry(0xA300, 7, 1, [2, 0, 0, 0]),
                &[][..],
                "eXIf FileSource 2",
            ),
            (
                entry(0xA301, 7, 1, [2, 0, 0, 0]),
                &[][..],
                "eXIf SceneType 2",
            ),
            (
                entry(0x0100, 4, 1, lg(640)),
                &[][..],
                "eXIf ImageWidth in Exif IFD",
            ),
        ] {
            add(&sub(0x8769, &[e], extra), false, label);
        }
        add(
            &one(entry(0x9000, 7, 4, *b"0232"), &[]),
            false,
            "eXIf ExifVersion in IFD0",
        );
        // GPS form/pair rejects.
        add(
            &sub(0x8825, &[entry(0x0000, 3, 2, [2, 0, 3, 0])], &[]),
            false,
            "eXIf GPSVersionID SHORT",
        );
        add(
            &sub(0x8825, &[entry(0x0001, 2, 2, *b"X\0\0\0")], &[]),
            false,
            "eXIf GPSLatitudeRef X",
        );
        add(
            &sub(0x8825, &[entry(0x0001, 2, 2, *b"N\0\0\0")], &[]),
            false,
            "eXIf GPSLatitudeRef without latitude",
        );
        // Latitude alone: sub-IFD 1 entry, extra at 44.
        add(
            &sub(
                0x8825,
                &[entry(0x0002, 5, 3, lg(44))],
                &rats(&[(37, 1), (0, 1), (0, 1)]),
            ),
            false,
            "eXIf GPSLatitude without ref",
        );
        add(
            &sub(
                0x8825,
                &[
                    entry(0x0001, 2, 2, *b"N\0\0\0"),
                    entry(0x0002, 5, 3, lg(56)),
                ],
                &rats(&[(91, 1), (0, 1), (0, 1)]),
            ),
            false,
            "eXIf GPSLatitude degrees 91",
        );
        add(
            &sub(
                0x8825,
                &[
                    entry(0x0001, 2, 2, *b"N\0\0\0"),
                    entry(0x0002, 5, 3, lg(56)),
                ],
                &rats(&[(37, 1), (60, 1), (0, 1)]),
            ),
            false,
            "eXIf GPSLatitude minutes 60",
        );
        add(
            &sub(
                0x8825,
                &[
                    entry(0x0003, 2, 2, *b"W\0\0\0"),
                    entry(0x0004, 5, 3, lg(56)),
                ],
                &rats(&[(181, 1), (0, 1), (0, 1)]),
            ),
            false,
            "eXIf GPSLongitude degrees 181",
        );
        add(
            &sub(0x8825, &[entry(0x0005, 1, 1, [2, 0, 0, 0])], &[]),
            false,
            "eXIf GPSAltitudeRef 2",
        );
        add(
            &sub(0x8825, &[entry(0x001D, 2, 11, lg(44))], b"2026-12-23\0"),
            false,
            "eXIf GPSDateStamp dashes",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG eXIf tag-form cases wrong: {bad:?}");
    }

    #[test]
    fn proof240_heif_icc_desc_codes_mluc_case() {
        // A desc tail's codes are Macintosh codes: a
        // Unicode language code in 0..=151 and a
        // ScriptCode code in 0..=32 (or 0x7E, the
        // Unicode script). An mluc record states its
        // ISO 639 language and ISO 3166 country codes
        // in canonical case: language lowercase,
        // country uppercase.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_tag = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let desc = |language: u32, script_code: u16| {
            let mut e = b"desc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&5u32.to_be_bytes());
            e.extend_from_slice(b"test\0");
            e.extend_from_slice(&language.to_be_bytes());
            e.extend_from_slice(&5u32.to_be_bytes());
            e.extend_from_slice(&[0, b't', 0, b'e', 0, b's', 0, b't', 0, 0]);
            e.extend_from_slice(&script_code.to_be_bytes());
            e.push(5);
            let mut field = b"test\0".to_vec();
            field.resize(67, 0);
            e.extend_from_slice(&field);
            e
        };
        add(&with_tag(b"desc", desc(0, 0)), true, "pin: desc codes zero");
        add(
            &with_tag(b"desc", desc(151, 32)),
            true,
            "pin: desc language 151 script 32",
        );
        add(
            &with_tag(b"desc", desc(11, 0x7E)),
            true,
            "pin: desc script Unicode 0x7E",
        );
        add(
            &with_tag(b"desc", desc(152, 0)),
            false,
            "desc language code 152",
        );
        add(
            &with_tag(b"desc", desc(u32::MAX, 0)),
            false,
            "desc language code max",
        );
        add(
            &with_tag(b"desc", desc(0, 33)),
            false,
            "desc ScriptCode code 33",
        );
        add(
            &with_tag(b"desc", desc(0, 0x7F)),
            false,
            "desc ScriptCode code 0x7F",
        );
        add(
            &with_tag(b"desc", desc(0, u16::MAX)),
            false,
            "desc ScriptCode code max",
        );
        let mluc = |language: &[u8; 2], country: &[u8; 2]| {
            let mut e = b"mluc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&1u32.to_be_bytes());
            e.extend_from_slice(&12u32.to_be_bytes());
            e.extend_from_slice(language);
            e.extend_from_slice(country);
            e.extend_from_slice(&4u32.to_be_bytes());
            e.extend_from_slice(&28u32.to_be_bytes());
            e.extend_from_slice(&[0, b'a', 0, b'b']);
            e
        };
        add(
            &with_tag(b"desc", mluc(b"en", b"US")),
            true,
            "pin: mluc en/US canonical",
        );
        add(
            &with_tag(b"desc", mluc(b"fr", b"FR")),
            true,
            "pin: mluc fr/FR canonical",
        );
        for (language, country, label) in [
            (
                b"EN" as &[u8; 2],
                b"US" as &[u8; 2],
                "mluc language uppercase",
            ),
            (b"en", b"us", "mluc country lowercase"),
            (b"En", b"Us", "mluc mixed case"),
            (b"eN", b"uS", "mluc mixed case reversed"),
        ] {
            add(&with_tag(b"desc", mluc(language, country)), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC desc-code/mluc-case cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof241_png_exif_gps_pairs_enums() {
        // GPS reference/value pairs are stated whole:
        // altitude, speed, track, image direction, and
        // destination latitude/longitude/bearing/
        // distance each pair a reference with its value
        // (destination bearing/distance references are
        // 0x0017/0x0019, their values 0x0018/0x001A),
        // directions are under 360 degrees, and a GPS
        // date stamp is a real calendar date. Remaining
        // Exif enums state only their assigned values
        // (SensitivityType, LightSource, Flash reserved
        // bits/fields), rational Exif tags state their
        // signed/unsigned form, SubSecTime is digits,
        // CFAPattern is a rows/columns grid of colour
        // codes 0..=6, ImageUniqueID is 32 hex digits,
        // and MakerNote is manufacturer-opaque UNDEFINED
        // (its internals are not a stated form here).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let sh = |v: u16| {
            let mut f = [0u8; 4];
            f[..2].copy_from_slice(&v.to_le_bytes());
            f
        };
        let lg = |v: u32| v.to_le_bytes();
        let rats = |pairs: &[(u32, u32)]| {
            let mut d = Vec::new();
            for (n, den) in pairs {
                d.extend_from_slice(&n.to_le_bytes());
                d.extend_from_slice(&den.to_le_bytes());
            }
            d
        };
        let one = |e: Vec<u8>, extra: &[u8]| rgb(exif(ifd(&[e], 0), extra));
        let sub = |ptr: u16, entries: &[Vec<u8>], extra: &[u8]| {
            let mut d = ifd(entries, 0);
            d.extend_from_slice(extra);
            rgb(exif(ifd(&[entry(ptr, 4, 1, lg(26))], 0), &d))
        };
        // A GPS ref/value pair: 2 entries, value at 56.
        let gps_pair =
            |ref_tag: u16, ref_field: [u8; 4], ref_ty: u16, val_tag: u16, rat: (u32, u32)| {
                sub(
                    0x8825,
                    &[
                        entry(ref_tag, ref_ty, if ref_ty == 1 { 1 } else { 2 }, ref_field),
                        entry(val_tag, 5, 1, lg(56)),
                    ],
                    &rats(&[rat]),
                )
            };
        // Pins: whole GPS pairs.
        add(
            &gps_pair(0x0005, [1, 0, 0, 0], 1, 0x0006, (10, 1)),
            true,
            "pin: GPS altitude pair",
        );
        add(
            &gps_pair(0x000C, *b"K\0\0\0", 2, 0x000D, (25, 2)),
            true,
            "pin: GPS speed pair",
        );
        add(
            &gps_pair(0x000E, *b"T\0\0\0", 2, 0x000F, (359, 1)),
            true,
            "pin: GPS track pair",
        );
        add(
            &gps_pair(0x0010, *b"M\0\0\0", 2, 0x0011, (0, 1)),
            true,
            "pin: GPS image direction pair",
        );
        add(
            &gps_pair(0x0017, *b"T\0\0\0", 2, 0x0018, (45, 1)),
            true,
            "pin: GPS dest bearing pair",
        );
        add(
            &gps_pair(0x0019, *b"K\0\0\0", 2, 0x001A, (3, 1)),
            true,
            "pin: GPS dest distance pair",
        );
        // Destination lat/lon pairs: 4 entries end at
        // 80, coordinates there and at 104.
        add(
            &sub(
                0x8825,
                &[
                    entry(0x0013, 2, 2, *b"N\0\0\0"),
                    entry(0x0014, 5, 3, lg(80)),
                    entry(0x0015, 2, 2, *b"E\0\0\0"),
                    entry(0x0016, 5, 3, lg(104)),
                ],
                &[
                    rats(&[(37, 1), (0, 1), (0, 1)]),
                    rats(&[(122, 1), (0, 1), (0, 1)]),
                ]
                .concat(),
            ),
            true,
            "pin: GPS dest lat/lon pairs",
        );
        // Unpaired GPS refs and values.
        for (tag, ty, field, label) in [
            (
                0x0005u16,
                1u16,
                [0, 0, 0, 0],
                "GPSAltitudeRef without altitude",
            ),
            (0x000C, 2, *b"K\0\0\0", "GPSSpeedRef without speed"),
            (0x000E, 2, *b"T\0\0\0", "GPSTrackRef without track"),
            (
                0x0010,
                2,
                *b"T\0\0\0",
                "GPSImgDirectionRef without direction",
            ),
            (
                0x0013,
                2,
                *b"N\0\0\0",
                "GPSDestLatitudeRef without latitude",
            ),
            (
                0x0015,
                2,
                *b"E\0\0\0",
                "GPSDestLongitudeRef without longitude",
            ),
            (0x0017, 2, *b"T\0\0\0", "GPSDestBearingRef without bearing"),
            (
                0x0019,
                2,
                *b"K\0\0\0",
                "GPSDestDistanceRef without distance",
            ),
        ] {
            let count = if ty == 1 { 1 } else { 2 };
            add(
                &sub(0x8825, &[entry(tag, ty, count, field)], &[]),
                false,
                label,
            );
        }
        for (tag, label) in [
            (0x0006u16, "GPSAltitude without ref"),
            (0x000D, "GPSSpeed without ref"),
            (0x000F, "GPSTrack without ref"),
            (0x0011, "GPSImgDirection without ref"),
            (0x0018, "GPSDestBearing without ref"),
            (0x001A, "GPSDestDistance without ref"),
        ] {
            add(
                &sub(0x8825, &[entry(tag, 5, 1, lg(44))], &rats(&[(1, 1)])),
                false,
                label,
            );
        }
        add(
            &sub(
                0x8825,
                &[entry(0x0014, 5, 3, lg(44))],
                &rats(&[(37, 1), (0, 1), (0, 1)]),
            ),
            false,
            "GPSDestLatitude without ref",
        );
        add(
            &sub(
                0x8825,
                &[entry(0x0016, 5, 3, lg(44))],
                &rats(&[(122, 1), (0, 1), (0, 1)]),
            ),
            false,
            "GPSDestLongitude without ref",
        );
        // Wrong ref alphabets and direction range.
        add(
            &gps_pair(0x000C, *b"X\0\0\0", 2, 0x000D, (1, 1)),
            false,
            "GPSSpeedRef X",
        );
        add(
            &gps_pair(0x000E, *b"K\0\0\0", 2, 0x000F, (1, 1)),
            false,
            "GPSTrackRef K",
        );
        add(
            &gps_pair(0x0010, *b"K\0\0\0", 2, 0x0011, (1, 1)),
            false,
            "GPSImgDirectionRef K",
        );
        add(
            &gps_pair(0x0017, *b"K\0\0\0", 2, 0x0018, (1, 1)),
            false,
            "GPSDestBearingRef K",
        );
        add(
            &gps_pair(0x0019, *b"T\0\0\0", 2, 0x001A, (1, 1)),
            false,
            "GPSDestDistanceRef T",
        );
        add(
            &gps_pair(0x000E, *b"T\0\0\0", 2, 0x000F, (360, 1)),
            false,
            "GPSTrack 360",
        );
        add(
            &gps_pair(0x0017, *b"T\0\0\0", 2, 0x0018, (360, 1)),
            false,
            "GPSDestBearing 360",
        );
        add(
            &sub(0x8825, &[entry(0x001D, 2, 11, lg(44))], b"2023:02:29\0"),
            false,
            "GPSDateStamp Feb 29 non-leap",
        );
        add(
            &sub(0x8825, &[entry(0x001D, 2, 11, lg(44))], b"2024:02:29\0"),
            true,
            "pin: GPSDateStamp Feb 29 leap",
        );
        // Exif enum pins and rejects.
        add(
            &sub(
                0x8769,
                &[
                    entry(0x8830, 3, 1, sh(3)),
                    entry(0x9208, 3, 1, sh(17)),
                    entry(0x9209, 3, 1, sh(0x57)),
                ],
                &[],
            ),
            true,
            "pin: Exif SensitivityType/LightSource/Flash",
        );
        for (tag, value, label) in [
            (0x8830, 8, "SensitivityType 8"),
            (0x9208, 5, "LightSource 5"),
            (0x9208, 16, "LightSource 16"),
            (0x9208, 25, "LightSource 25"),
            (0x9209, 0x0080, "Flash reserved bit"),
            (0x9209, 0x0003, "Flash return reserved"),
            (0x9209, 0x0019, "Flash mode reserved"),
        ] {
            add(
                &sub(0x8769, &[entry(tag, 3, 1, sh(value))], &[]),
                false,
                label,
            );
        }
        // Rational-form Exif tags: pin signed/unsigned,
        // reject the opposite or a SHORT.
        add(
            &sub(
                0x8769,
                &[entry(0x9201, 10, 1, lg(44))],
                &rats(&[(u32::MAX, 2)]),
            ),
            true,
            "pin: ShutterSpeedValue SRATIONAL",
        );
        for (tag, ty, label) in [
            (0x9201u16, 5u16, "ShutterSpeedValue RATIONAL"),
            (0x9202, 10, "ApertureValue SRATIONAL"),
            (0x9203, 5, "BrightnessValue RATIONAL"),
            (0x9204, 5, "ExposureBiasValue RATIONAL"),
            (0x9205, 10, "MaxApertureValue SRATIONAL"),
            (0x9206, 3, "SubjectDistance SHORT"),
            (0xA20B, 3, "FlashEnergy SHORT"),
            (0xA215, 3, "ExposureIndex SHORT"),
            (0xA404, 3, "DigitalZoomRatio SHORT"),
        ] {
            let (field, extra): ([u8; 4], &[u8]) = if ty == 3 {
                (sh(1), &[])
            } else {
                (lg(44), &rats(&[(1, 1)]))
            };
            let extra_owned = extra.to_vec();
            add(
                &sub(0x8769, &[entry(tag, ty, 1, field)], &extra_owned),
                false,
                label,
            );
        }
        add(
            &sub(0x8769, &[entry(0xA214, 3, 2, [10, 0, 20, 0])], &[]),
            true,
            "pin: SubjectLocation pair",
        );
        add(
            &sub(0x8769, &[entry(0xA214, 3, 1, sh(10))], &[]),
            false,
            "SubjectLocation count 1",
        );
        // SubSecTime digits.
        add(
            &sub(0x8769, &[entry(0x9290, 2, 4, *b"123\0")], &[]),
            true,
            "pin: SubSecTime digits",
        );
        add(
            &sub(0x8769, &[entry(0x9290, 2, 4, *b"12a\0")], &[]),
            false,
            "SubSecTime non-digit",
        );
        add(
            &sub(0x8769, &[entry(0x9291, 2, 1, [0, 0, 0, 0])], &[]),
            false,
            "SubSecTimeOriginal empty",
        );
        add(
            &sub(0x8769, &[entry(0x9292, 3, 1, sh(1))], &[]),
            false,
            "SubSecTimeDigitized SHORT",
        );
        // CFAPattern grid.
        add(
            &sub(
                0x8769,
                &[entry(0xA302, 7, 8, lg(44))],
                &[2, 0, 2, 0, 0, 1, 1, 2],
            ),
            true,
            "pin: CFAPattern 2x2",
        );
        add(
            &sub(
                0x8769,
                &[entry(0xA302, 7, 7, lg(44))],
                &[2, 0, 2, 0, 0, 1, 1],
            ),
            false,
            "CFAPattern short grid",
        );
        add(
            &sub(
                0x8769,
                &[entry(0xA302, 7, 8, lg(44))],
                &[2, 0, 2, 0, 0, 1, 1, 7],
            ),
            false,
            "CFAPattern colour 7",
        );
        add(
            &sub(0x8769, &[entry(0xA302, 7, 5, lg(44))], &[0, 0, 1, 0, 0]),
            false,
            "CFAPattern zero rows",
        );
        // ImageUniqueID hex, MakerNote opaque.
        let hex_id = b"0123456789abcdef0123456789ABCDEF\0";
        add(
            &sub(0x8769, &[entry(0xA420, 2, 33, lg(44))], hex_id),
            true,
            "pin: ImageUniqueID hex",
        );
        let bad_id = b"0123456789abcdef0123456789abcdeg\0";
        add(
            &sub(0x8769, &[entry(0xA420, 2, 33, lg(44))], bad_id),
            false,
            "ImageUniqueID non-hex",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x927C, 7, 6, lg(44))],
                &[1, 2, 3, 250, 0, 9],
            ),
            true,
            "pin: MakerNote opaque UNDEFINED",
        );
        add(
            &sub(0x8769, &[entry(0x927C, 2, 4, *b"abcd")], &[]),
            false,
            "MakerNote ASCII",
        );
        // Adjacent main enums.
        add(
            &one(entry(0x00FE, 4, 1, lg(1)), &[]),
            true,
            "pin: NewSubfileType reduced",
        );
        add(
            &one(entry(0x00FE, 4, 1, lg(8)), &[]),
            false,
            "NewSubfileType reserved bit",
        );
        add(
            &one(entry(0x00FF, 3, 1, sh(4)), &[]),
            false,
            "SubfileType 4",
        );
        add(
            &one(entry(0x0122, 3, 1, sh(6)), &[]),
            false,
            "GrayResponseUnit 6",
        );
        add(
            &one(entry(0x0129, 3, 1, sh(1)), &[]),
            false,
            "PageNumber count 1",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf GPS-pair/enum cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof241_heif_icc_desc_agreement_codes() {
        // A desc element states one description three
        // ways: an ASCII string, a Unicode string, and
        // a ScriptCode string. Where a stated string is
        // in the ASCII range it is the same text as the
        // ASCII string, not a second description; a
        // non-ASCII Unicode string may transliterate
        // differently and is not compared byte-wise.
        // Colour-space signatures include the assigned
        // 10..=15-channel codes ACLR..FCLR beside
        // 2CLR..9CLR. (Full ISO 639/3166 assigned-code
        // tables for mluc are not confirmable offline;
        // canonical case stays the stated rule.)
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_tag = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let desc = |unicode: &[u16], script: &[u8]| {
            let mut e = b"desc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&5u32.to_be_bytes());
            e.extend_from_slice(b"test\0");
            e.extend_from_slice(&0u32.to_be_bytes());
            let units: Vec<u16> = if unicode.is_empty() {
                Vec::new()
            } else {
                unicode.iter().copied().chain([0]).collect()
            };
            e.extend_from_slice(&(units.len() as u32).to_be_bytes());
            for unit in &units {
                e.extend_from_slice(&unit.to_be_bytes());
            }
            e.extend_from_slice(&0u16.to_be_bytes());
            if script.is_empty() {
                e.push(0);
                e.extend_from_slice(&[0; 67]);
            } else {
                e.push((script.len() + 1) as u8);
                let mut field = script.to_vec();
                field.push(0);
                field.resize(67, 0);
                e.extend_from_slice(&field);
            }
            e
        };
        let test_units: Vec<u16> = "test".encode_utf16().collect();
        add(
            &with_tag(b"desc", desc(&test_units, b"test")),
            true,
            "pin: desc strings agree",
        );
        add(
            &with_tag(b"desc", desc(&[0x00E9], b"test")),
            true,
            "pin: desc Unicode non-ASCII",
        );
        add(
            &with_tag(b"desc", desc(&[], b"test")),
            true,
            "pin: desc ScriptCode agrees",
        );
        add(
            &with_tag(b"desc", desc(&test_units, &[])),
            true,
            "pin: desc Unicode agrees",
        );
        let tast_units: Vec<u16> = "tast".encode_utf16().collect();
        add(
            &with_tag(b"desc", desc(&tast_units, b"test")),
            false,
            "desc Unicode disagrees",
        );
        add(
            &with_tag(b"desc", desc(&test_units, b"tast")),
            false,
            "desc ScriptCode disagrees",
        );
        let longer_units: Vec<u16> = "testx".encode_utf16().collect();
        add(
            &with_tag(b"desc", desc(&longer_units, b"test")),
            false,
            "desc Unicode longer",
        );
        add(
            &with_tag(b"desc", desc(&test_units, b"tes")),
            false,
            "desc ScriptCode shorter",
        );
        add(
            &with_tag(b"cprt", desc(&tast_units, b"test")),
            false,
            "cprt desc Unicode disagrees",
        );
        // Assigned multi-channel colour-space codes.
        let lut_tags = |inputs: u8| {
            let mut tags = p236_base();
            tags.push((b"A2B0", p236_mft2(inputs, 3)));
            tags.push((b"B2A0", p236_mft2(3, inputs)));
            tags
        };
        add(
            &p236_profile(b"spac", b"ACLR", &lut_tags(10)),
            true,
            "pin: ICC ACLR 10-channel space",
        );
        add(
            &p236_profile(b"spac", b"9CLR", &lut_tags(9)),
            true,
            "pin: ICC 9CLR space",
        );
        add(
            &p236_profile(b"spac", b"GCLR", &lut_tags(10)),
            false,
            "ICC GCLR unassigned space",
        );
        add(
            &p236_profile(b"spac", b"1CLR", &lut_tags(10)),
            false,
            "ICC 1CLR unassigned space",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC desc-agreement/code cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof242_png_exif_table_internals() {
        // Tabular UNDEFINED tags state their table:
        // OECF (0x8828) and SpatialFrequencyResponse
        // (0xA20C) are columns/rows SHORTs, that many
        // NUL-terminated ASCII column names, then
        // rows*columns SRATIONAL values with nonzero
        // denominators. DeviceSettingDescription
        // (0xA40B) is columns/rows SHORTs then
        // rows*columns NUL-terminated UCS-2 setting
        // strings (a leading signature string is also
        // stated in some descriptions). Adjacent known
        // Exif tags state their forms (Spectral-
        // Sensitivity ASCII, CompressedBitsPerPixel
        // RATIONAL, SubjectArea 2..=4 SHORTs, Offset-
        // Time "+HH:MM", ISOSpeed LONGs, Noise
        // UNDEFINED), and GPS processing-method/area
        // values carry the 8-byte character-code
        // prefix. MakerNote stays manufacturer-opaque:
        // no vendor header table is confirmable from
        // in-repo evidence, so none is invented.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let sh = |v: u16| {
            let mut f = [0u8; 4];
            f[..2].copy_from_slice(&v.to_le_bytes());
            f
        };
        let lg = |v: u32| v.to_le_bytes();
        let sub = |ptr: u16, entries: &[Vec<u8>], extra: &[u8]| {
            let mut d = ifd(entries, 0);
            d.extend_from_slice(extra);
            rgb(exif(ifd(&[entry(ptr, 4, 1, lg(26))], 0), &d))
        };
        // One Exif-IFD entry whose value sits at 44.
        let one = |tag: u16, ty: u16, value: &[u8]| {
            if value.len() <= 4 {
                let mut field = [0u8; 4];
                field[..value.len()].copy_from_slice(value);
                sub(
                    0x8769,
                    &[entry(
                        tag,
                        ty,
                        value.len() as u32
                            / match ty {
                                3 => 2,
                                4 => 4,
                                5 | 10 => 8,
                                _ => 1,
                            },
                        field,
                    )],
                    &[],
                )
            } else {
                sub(
                    0x8769,
                    &[entry(
                        tag,
                        ty,
                        value.len() as u32
                            / match ty {
                                3 => 2,
                                4 => 4,
                                5 | 10 => 8,
                                _ => 1,
                            },
                        lg(44),
                    )],
                    value,
                )
            }
        };
        // A 2x2 SFR/OECF table: names "x","y", 4 values.
        let table = |names: &[u8], values: &[(i32, i32)]| {
            let mut d = vec![2, 0, 2, 0];
            d.extend_from_slice(names);
            for (n, den) in values {
                d.extend_from_slice(&n.to_le_bytes());
                d.extend_from_slice(&den.to_le_bytes());
            }
            d
        };
        let good_table = table(b"x\0y\0", &[(1, 2), (3, 4), (5, 6), (7, 8)]);
        add(&one(0xA20C, 7, &good_table), true, "pin: SFR 2x2 table");
        add(&one(0x8828, 7, &good_table), true, "pin: OECF 2x2 table");
        add(
            &one(0xA20C, 7, &table(b"x\0y\0", &[(1, 2), (3, 4), (5, 6)])),
            false,
            "SFR short values",
        );
        add(
            &one(0xA20C, 7, &table(b"x\0", &[(1, 2), (3, 4), (5, 6), (7, 8)])),
            false,
            "SFR one column name",
        );
        add(
            &one(
                0x8828,
                7,
                &table(b"x\0y\0", &[(1, 0), (3, 4), (5, 6), (7, 8)]),
            ),
            false,
            "OECF zero denominator",
        );
        add(&one(0xA20C, 7, &[0, 0, 2, 0, 0]), false, "SFR zero columns");
        add(&one(0xA20C, 7, &[2, 0]), false, "SFR truncated header");
        add(&one(0x8828, 2, b"abcd\0"), false, "OECF ASCII type");
        // DeviceSettingDescription 2x2 UCS-2 strings.
        let settings = |strings: &[&str]| {
            let mut d = vec![2, 0, 2, 0];
            for s in strings {
                for unit in s.encode_utf16().chain([0]) {
                    d.extend_from_slice(&unit.to_le_bytes());
                }
            }
            d
        };
        add(
            &one(0xA40B, 7, &settings(&["a", "b", "c", "d"])),
            true,
            "pin: DeviceSettings 2x2",
        );
        add(
            &one(0xA40B, 7, &settings(&["a"])),
            false,
            "DeviceSettings one string for 2x2",
        );
        add(
            &one(0xA40B, 7, &settings(&["a", "b", "c", "d", "e", "f"])),
            false,
            "DeviceSettings six strings for 2x2",
        );
        let mut unterminated = settings(&["a", "b", "c", "d"]);
        unterminated.truncate(unterminated.len() - 2);
        add(
            &one(0xA40B, 7, &unterminated),
            false,
            "DeviceSettings unterminated",
        );
        add(
            &one(0xA40B, 7, &[2, 0, 0, 0, 97, 0, 0, 0]),
            false,
            "DeviceSettings zero rows",
        );
        add(
            &one(0xA40B, 7, &[2, 0, 2, 0, 97]),
            false,
            "DeviceSettings odd bytes",
        );
        // Adjacent known Exif tags.
        add(
            &one(0x8824, 2, b"RGB\0"),
            true,
            "pin: SpectralSensitivity ASCII",
        );
        add(&one(0x8824, 3, &[1, 0]), false, "SpectralSensitivity SHORT");
        let rat = [4u8, 0, 0, 0, 1, 0, 0, 0];
        add(
            &one(0x9102, 5, &rat),
            true,
            "pin: CompressedBitsPerPixel RATIONAL",
        );
        add(
            &one(0x9102, 10, &rat),
            false,
            "CompressedBitsPerPixel SRATIONAL",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 3, lg(44))],
                &[10, 0, 20, 0, 5, 0],
            ),
            true,
            "pin: SubjectArea 3 SHORTs",
        );
        add(
            &sub(0x8769, &[entry(0x9214, 3, 1, sh(10))], &[]),
            false,
            "SubjectArea count 1",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 5, lg(44))],
                &[1, 0, 2, 0, 3, 0, 4, 0, 5, 0],
            ),
            false,
            "SubjectArea count 5",
        );
        add(&one(0x9010, 2, b"+05:30\0"), true, "pin: OffsetTime +05:30");
        add(
            &one(0x9011, 2, b"-12:00\0"),
            true,
            "pin: OffsetTimeOriginal -12:00",
        );
        add(
            &one(0x9012, 2, b"05:30\0\0"),
            false,
            "OffsetTimeDigitized no sign",
        );
        add(&one(0x9010, 2, b"+15:00\0"), false, "OffsetTime +15:00");
        add(&one(0x9010, 2, b"+05:60\0"), false, "OffsetTime minutes 60");
        add(
            &sub(0x8769, &[entry(0x8831, 4, 1, lg(200))], &[]),
            true,
            "pin: ISOSpeed LONG",
        );
        add(
            &sub(0x8769, &[entry(0x8831, 3, 1, sh(200))], &[]),
            false,
            "ISOSpeed SHORT",
        );
        add(
            &sub(0x8769, &[entry(0x8832, 4, 1, lg(0))], &[]),
            false,
            "ISOSpeedLatitudeyyy zero",
        );
        add(&one(0xA20D, 7, &[9, 8, 7]), true, "pin: Noise UNDEFINED");
        add(&one(0xA20D, 2, b"abc\0"), false, "Noise ASCII");
        // GPS character-code prefixes.
        let gps_one = |tag: u16, value: &[u8]| {
            sub(0x8825, &[entry(tag, 7, value.len() as u32, lg(44))], value)
        };
        add(
            &gps_one(0x001B, b"ASCII\0\0\0GPS\0"),
            true,
            "pin: GPSProcessingMethod ASCII prefix",
        );
        add(
            &gps_one(0x001C, b"JIS\0\0\0\0\0area"),
            true,
            "pin: GPSAreaInformation JIS prefix",
        );
        add(
            &gps_one(0x001B, b"GPS\0"),
            false,
            "GPSProcessingMethod no prefix",
        );
        add(
            &gps_one(0x001C, b"BOGUS\0\0\0area"),
            false,
            "GPSAreaInformation bogus prefix",
        );
        // MakerNote remains opaque (pin only).
        add(
            &one(0x927C, 7, &[1, 2, 3, 250, 0, 9]),
            true,
            "pin: MakerNote opaque",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG eXIf table cases wrong: {bad:?}");
    }

    #[test]
    fn proof242_heif_icc_mluc_assigned_fclr() {
        // An mluc record states an assigned ISO 639-1
        // language code and an assigned ISO 3166-1
        // alpha-2 country code (the exceptionally
        // reserved UK/EU and deprecated language
        // synonyms iw/in/ji/sh are not false-ready),
        // in canonical case. The 15-channel colour
        // space FCLR completes ACLR..FCLR.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_tag = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let mluc = |language: &[u8; 2], country: &[u8; 2]| {
            let mut e = b"mluc".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&1u32.to_be_bytes());
            e.extend_from_slice(&12u32.to_be_bytes());
            e.extend_from_slice(language);
            e.extend_from_slice(country);
            e.extend_from_slice(&4u32.to_be_bytes());
            e.extend_from_slice(&28u32.to_be_bytes());
            e.extend_from_slice(&[0, b'e', 0, b'n']);
            e
        };
        for (language, country, label) in [
            (b"en" as &[u8; 2], b"US" as &[u8; 2], "pin: mluc en/US"),
            (b"la", b"VA", "pin: mluc la/VA assigned"),
            (b"zh", b"CN", "pin: mluc zh/CN"),
            (b"iw", b"IL", "pin: mluc iw deprecated synonym"),
            (b"en", b"UK", "pin: mluc en/UK reserved"),
            (b"de", b"EU", "pin: mluc de/EU reserved"),
        ] {
            add(&with_tag(b"desc", mluc(language, country)), true, label);
        }
        for (language, country, label) in [
            (
                b"xx" as &[u8; 2],
                b"US" as &[u8; 2],
                "mluc language xx unassigned",
            ),
            (b"zz", b"US", "mluc language zz unassigned"),
            (b"qq", b"US", "mluc language qq unassigned"),
            (b"en", b"AB", "mluc country AB unassigned"),
            (b"en", b"EN", "mluc country EN unassigned"),
            (b"fr", b"XX", "mluc country XX unassigned"),
        ] {
            add(&with_tag(b"desc", mluc(language, country)), false, label);
        }
        // FCLR: 15-channel space with matching LUTs.
        let lut_tags = |inputs: u8| {
            let mut tags = p236_base();
            tags.push((b"A2B0", p236_mft2(inputs, 3)));
            tags.push((b"B2A0", p236_mft2(3, inputs)));
            tags
        };
        add(
            &p236_profile(b"spac", b"FCLR", &lut_tags(15)),
            true,
            "pin: ICC FCLR 15-channel space",
        );
        add(
            &p236_profile(b"spac", b"ECLR", &lut_tags(14)),
            true,
            "pin: ICC ECLR 14-channel space",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC mluc/FCLR cases wrong: {bad:?}");
    }
    #[test]
    fn proof243_png_exif_bounds_pairs_forms() {
        // OffsetTime states at most +14:00 / -12:00.
        // LensSpecification minima do not exceed their
        // maxima, a SubjectArea extent is positive, a
        // PageNumber page lies inside its stated total,
        // chromaticity pairs name CIE xy points,
        // ReferenceBlackWhite black lies below white,
        // YCbCr coefficients are at most one, and
        // BitsPerSample counts the SamplesPerPixel.
        // The XP tags are UCS-2 BYTE strings in IFD0,
        // Gamma is a positive RATIONAL in the Exif IFD,
        // FocalPlaneResolutionUnit also states mm/um
        // (4/5), and a UserComment payload matches its
        // character-code prefix. MakerNote stays opaque
        // and a DeviceSettingDescription signature
        // string (cells+1 strings) stays accepted: no
        // vendor/signature layout is confirmable here.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let sh = |v: u16| {
            let mut f = [0u8; 4];
            f[..2].copy_from_slice(&v.to_le_bytes());
            f
        };
        let lg = |v: u32| v.to_le_bytes();
        let sub = |ptr: u16, entries: &[Vec<u8>], extra: &[u8]| {
            let mut d = ifd(entries, 0);
            d.extend_from_slice(extra);
            rgb(exif(ifd(&[entry(ptr, 4, 1, lg(26))], 0), &d))
        };
        let unit = |ty: u16| match ty {
            3 => 2,
            4 => 4,
            5 | 10 => 8,
            _ => 1,
        };
        // One Exif-IFD entry, value external at 44.
        let one = |tag: u16, ty: u16, value: &[u8]| {
            if value.len() <= 4 {
                let mut field = [0u8; 4];
                field[..value.len()].copy_from_slice(value);
                sub(
                    0x8769,
                    &[entry(tag, ty, value.len() as u32 / unit(ty), field)],
                    &[],
                )
            } else {
                sub(
                    0x8769,
                    &[entry(tag, ty, value.len() as u32 / unit(ty), lg(44))],
                    value,
                )
            }
        };
        // One IFD0 entry, value external at 26.
        let main_one = |tag: u16, ty: u16, value: &[u8]| {
            if value.len() <= 4 {
                let mut field = [0u8; 4];
                field[..value.len()].copy_from_slice(value);
                rgb(exif(
                    ifd(&[entry(tag, ty, value.len() as u32 / unit(ty), field)], 0),
                    &[],
                ))
            } else {
                rgb(exif(
                    ifd(&[entry(tag, ty, value.len() as u32 / unit(ty), lg(26))], 0),
                    value,
                ))
            }
        };
        let rats = |pairs: &[(u32, u32)]| {
            let mut d = Vec::new();
            for (n, den) in pairs {
                d.extend_from_slice(&n.to_le_bytes());
                d.extend_from_slice(&den.to_le_bytes());
            }
            d
        };
        let shorts = |values: &[u16]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d
        };
        // OffsetTime bounds, both signs.
        add(&one(0x9010, 2, b"+14:00\0"), true, "pin: OffsetTime +14:00");
        add(&one(0x9010, 2, b"-12:00\0"), true, "pin: OffsetTime -12:00");
        add(&one(0x9010, 2, b"+14:01\0"), false, "OffsetTime +14:01");
        add(&one(0x9010, 2, b"-12:01\0"), false, "OffsetTime -12:01");
        add(
            &one(0x9011, 2, b"-13:00\0"),
            false,
            "OffsetTimeOriginal -13:00",
        );
        add(
            &one(0x9012, 2, b"-14:00\0"),
            false,
            "OffsetTimeDigitized -14:00",
        );
        // MakerNote opaque / DeviceSettings signature pin.
        add(
            &one(0x927C, 7, b"Vendor\0\x01\x02\xff"),
            true,
            "pin: MakerNote opaque vendor bytes",
        );
        let mut settings = vec![2u8, 0, 2, 0];
        for s in ["sig", "a", "b", "c", "d"] {
            for u in s.encode_utf16().chain([0]) {
                settings.extend_from_slice(&u.to_le_bytes());
            }
        }
        add(
            &one(0xA40B, 7, &settings),
            true,
            "pin: DeviceSettings signature plus 2x2",
        );
        // LensSpecification ordering.
        add(
            &one(0xA432, 5, &rats(&[(18, 1), (55, 1), (28, 10), (56, 10)])),
            true,
            "pin: LensSpecification ordered",
        );
        add(
            &one(0xA432, 5, &rats(&[(55, 1), (18, 1), (28, 10), (56, 10)])),
            false,
            "LensSpecification focal reversed",
        );
        add(
            &one(0xA432, 5, &rats(&[(18, 1), (55, 1), (56, 10), (28, 10)])),
            false,
            "LensSpecification aperture reversed",
        );
        add(
            &one(0xA432, 5, &rats(&[(0, 1), (55, 1), (0, 1), (56, 10)])),
            true,
            "pin: LensSpecification zero minima unknown",
        );
        // SubjectArea extents.
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 3, lg(44))],
                &shorts(&[10, 20, 5]),
            ),
            true,
            "pin: SubjectArea circle",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 3, lg(44))],
                &shorts(&[10, 20, 0]),
            ),
            false,
            "SubjectArea zero diameter",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 4, lg(44))],
                &shorts(&[10, 20, 0, 5]),
            ),
            false,
            "SubjectArea zero width",
        );
        add(
            &sub(
                0x8769,
                &[entry(0x9214, 3, 4, lg(44))],
                &shorts(&[10, 20, 5, 0]),
            ),
            false,
            "SubjectArea zero height",
        );
        // PageNumber inside its total (0 = unknown).
        add(
            &main_one(0x0129, 3, &shorts(&[0, 3])),
            true,
            "pin: PageNumber 0 of 3",
        );
        add(
            &main_one(0x0129, 3, &shorts(&[2, 0])),
            true,
            "pin: PageNumber total unknown",
        );
        add(
            &main_one(0x0129, 3, &shorts(&[3, 3])),
            false,
            "PageNumber page equals total",
        );
        add(
            &main_one(0x0129, 3, &shorts(&[4, 3])),
            false,
            "PageNumber page past total",
        );
        // Chromaticity pairs and ReferenceBlackWhite.
        add(
            &main_one(0x013E, 5, &rats(&[(3127, 10000), (3290, 10000)])),
            true,
            "pin: WhitePoint D65",
        );
        add(
            &main_one(0x013E, 5, &rats(&[(15000, 10000), (0, 1)])),
            false,
            "WhitePoint x past one",
        );
        add(
            &main_one(0x013E, 5, &rats(&[(6000, 10000), (6000, 10000)])),
            false,
            "WhitePoint x+y past one",
        );
        add(
            &main_one(0x013E, 5, &rats(&[(0, 1), (0, 1)])),
            false,
            "WhitePoint origin",
        );
        let primaries = rats(&[
            (64, 100),
            (33, 100),
            (30, 100),
            (60, 100),
            (15, 100),
            (6, 100),
        ]);
        add(
            &main_one(0x013F, 5, &primaries),
            true,
            "pin: PrimaryChromaticities sRGB",
        );
        let mut bad_primaries = primaries.clone();
        bad_primaries[..8].copy_from_slice(&rats(&[(80, 100)]));
        add(
            &main_one(0x013F, 5, &bad_primaries),
            false,
            "PrimaryChromaticities red x+y past one",
        );
        add(
            &main_one(
                0x0214,
                5,
                &rats(&[(0, 1), (255, 1), (0, 1), (255, 1), (0, 1), (255, 1)]),
            ),
            true,
            "pin: ReferenceBlackWhite full range",
        );
        add(
            &main_one(
                0x0214,
                5,
                &rats(&[(255, 1), (0, 1), (0, 1), (255, 1), (0, 1), (255, 1)]),
            ),
            false,
            "ReferenceBlackWhite black past white",
        );
        add(
            &main_one(
                0x0214,
                5,
                &rats(&[(16, 1), (16, 1), (0, 1), (255, 1), (0, 1), (255, 1)]),
            ),
            false,
            "ReferenceBlackWhite black equals white",
        );
        add(
            &main_one(0x0211, 5, &rats(&[(299, 1000), (587, 1000), (114, 1000)])),
            true,
            "pin: YCbCrCoefficients BT.601",
        );
        add(
            &main_one(0x0211, 5, &rats(&[(2, 1), (0, 1), (0, 1)])),
            false,
            "YCbCrCoefficients past one",
        );
        // BitsPerSample counts SamplesPerPixel.
        let bps_spp = |bps: &[u16], spp: u16| {
            let field = if bps.len() <= 2 {
                let mut f = [0u8; 4];
                f[..2 * bps.len()].copy_from_slice(&shorts(bps));
                f
            } else {
                lg(38)
            };
            rgb(exif(
                ifd(
                    &[
                        entry(0x0102, 3, bps.len() as u32, field),
                        entry(0x0115, 3, 1, sh(spp)),
                    ],
                    0,
                ),
                &if bps.len() <= 2 {
                    Vec::new()
                } else {
                    shorts(bps)
                },
            ))
        };
        add(
            &bps_spp(&[8, 8, 8], 3),
            true,
            "pin: BitsPerSample 3 for SPP 3",
        );
        add(&bps_spp(&[8, 8], 3), false, "BitsPerSample 2 for SPP 3");
        add(
            &bps_spp(&[8, 8, 8, 8], 3),
            false,
            "BitsPerSample 4 for SPP 3",
        );
        add(
            &main_one(0x0102, 3, &shorts(&[8, 8, 8])),
            true,
            "pin: BitsPerSample without SPP",
        );
        // XP tags: UCS-2 BYTE in IFD0 only.
        let xp = shorts(&[72, 105, 0]);
        add(&main_one(0x9C9B, 1, &xp), true, "pin: XPTitle UCS-2");
        add(&main_one(0x9C9F, 1, &xp), true, "pin: XPSubject UCS-2");
        add(&main_one(0x9C9B, 2, b"Hi\0"), false, "XPTitle ASCII type");
        add(
            &main_one(0x9C9B, 1, &[72, 0, 105]),
            false,
            "XPTitle odd bytes",
        );
        add(
            &main_one(0x9C9B, 1, &shorts(&[72, 105])),
            false,
            "XPTitle unterminated",
        );
        add(
            &main_one(0x9C9B, 1, &shorts(&[72, 0, 105, 0])),
            false,
            "XPTitle interior NUL",
        );
        add(&one(0x9C9B, 1, &xp), false, "XPTitle in Exif IFD");
        // Gamma: positive RATIONAL in the Exif IFD.
        add(&one(0xA500, 5, &rats(&[(22, 10)])), true, "pin: Gamma 2.2");
        add(&one(0xA500, 5, &rats(&[(0, 1)])), false, "Gamma zero");
        add(
            &sub(0x8769, &[entry(0xA500, 3, 1, sh(2))], &[]),
            false,
            "Gamma SHORT",
        );
        add(
            &main_one(0xA500, 5, &rats(&[(22, 10)])),
            false,
            "Gamma in IFD0",
        );
        // FocalPlaneResolutionUnit mm/um.
        add(
            &sub(0x8769, &[entry(0xA210, 3, 1, sh(2))], &[]),
            true,
            "pin: FocalPlaneUnit inch",
        );
        add(
            &sub(0x8769, &[entry(0xA210, 3, 1, sh(4))], &[]),
            true,
            "FocalPlaneUnit mm",
        );
        add(
            &sub(0x8769, &[entry(0xA210, 3, 1, sh(5))], &[]),
            true,
            "FocalPlaneUnit um",
        );
        add(
            &sub(0x8769, &[entry(0xA210, 3, 1, sh(6))], &[]),
            false,
            "FocalPlaneUnit 6",
        );
        // UserComment payload matches its prefix.
        add(
            &one(0x9286, 7, b"ASCII\0\0\0hi"),
            true,
            "pin: UserComment ASCII",
        );
        add(
            &one(0x9286, 7, b"ASCII\0\0\0\x01\x02"),
            false,
            "UserComment ASCII controls",
        );
        add(
            &one(0x9286, 7, b"UNICODE\0\0h\0i"),
            true,
            "pin: UserComment UNICODE",
        );
        add(
            &one(0x9286, 7, b"UNICODE\0abc"),
            false,
            "UserComment UNICODE odd",
        );
        add(
            &one(0x9286, 7, b"JIS\0\0\0\0\0\x1b$B"),
            true,
            "pin: UserComment JIS",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "PNG eXIf bounds/pairs cases wrong: {bad:?}");
    }

    #[test]
    fn proof243_heif_icc_fixed_tag_forms() {
        // Fixed-form ICC tags state their form: lumi is
        // a Y-only XYZ, targ is text, dmdd/dmnd are
        // mluc, meas/view state their observer/geometry/
        // illuminant enums over non-negative XYZ, chrm
        // states one CIE xy pair per channel with a
        // stated phosphor type, clro names each channel
        // once, clrt entries carry distinct non-empty
        // names, and a TRC gamma (para type 0, curv
        // count 1) is positive.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let extra = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let elem = |kind: &[u8; 4], body: &[u8]| {
            let mut e = kind.to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(body);
            e
        };
        let words = |values: &[u32]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_be_bytes());
            }
            d
        };
        // lumi: Y only, positive.
        add(
            &extra(b"lumi", p234_xyz(0, 0x5_0000, 0)),
            true,
            "pin: lumi Y only",
        );
        add(
            &extra(b"lumi", p234_xyz(1, 0x5_0000, 0)),
            false,
            "lumi X stated",
        );
        add(
            &extra(b"lumi", p234_xyz(0, 0x5_0000, 1)),
            false,
            "lumi Z stated",
        );
        add(&extra(b"lumi", p234_xyz(0, 0, 0)), false, "lumi zero");
        // targ text, dmdd/dmnd mluc.
        add(
            &extra(b"targ", elem(b"text", b"target\0")),
            true,
            "pin: targ text",
        );
        add(
            &extra(b"targ", elem(b"text", b"target")),
            false,
            "targ unterminated",
        );
        add(&extra(b"targ", p234_mluc()), false, "targ mluc");
        add(&extra(b"dmdd", p234_mluc()), true, "pin: dmdd mluc");
        add(&extra(b"dmnd", p234_mluc()), true, "pin: dmnd mluc");
        add(
            &extra(b"dmdd", elem(b"text", b"maker\0")),
            false,
            "dmdd text",
        );
        // meas: observer, XYZ, geometry, flare, illuminant.
        let meas = |observer: u32, geometry: u32, illuminant: u32| {
            elem(
                b"meas",
                &words(&[observer, 0xF6D6, 0x1_0000, 0xD32D, geometry, 0, illuminant]),
            )
        };
        add(
            &extra(b"meas", meas(1, 1, 1)),
            true,
            "pin: meas stated enums",
        );
        add(&extra(b"meas", meas(3, 1, 1)), false, "meas observer 3");
        add(&extra(b"meas", meas(1, 3, 1)), false, "meas geometry 3");
        add(&extra(b"meas", meas(1, 1, 9)), false, "meas illuminant 9");
        add(
            &extra(
                b"meas",
                elem(b"meas", &words(&[1, 0xF6D6, 0x1_0000, 0xD32D, 1, 0])),
            ),
            false,
            "meas truncated",
        );
        // view: illuminant XYZ, surround XYZ, type.
        let view = |kind: u32| {
            elem(
                b"view",
                &words(&[0xF6D6, 0x1_0000, 0xD32D, 0xF6D6, 0x1_0000, 0xD32D, kind]),
            )
        };
        add(&extra(b"view", view(2)), true, "pin: view D65");
        add(&extra(b"view", view(8)), true, "pin: view F8");
        add(&extra(b"view", view(9)), false, "view illuminant 9");
        // chrm: channels, phosphor, xy per channel.
        let chrm = |channels: u16, phosphor: u16, pairs: &[(u32, u32)]| {
            let mut body = channels.to_be_bytes().to_vec();
            body.extend_from_slice(&phosphor.to_be_bytes());
            for (x, y) in pairs {
                body.extend_from_slice(&x.to_be_bytes());
                body.extend_from_slice(&y.to_be_bytes());
            }
            elem(b"chrm", &body)
        };
        let xy = [(0xA3D7, 0x547A), (0x4CCD, 0x999A), (0x2666, 0x0F5C)];
        add(&extra(b"chrm", chrm(3, 1, &xy)), true, "pin: chrm BT.709");
        add(
            &extra(b"chrm", chrm(2, 1, &xy[..2])),
            false,
            "chrm two channels for RGB",
        );
        add(&extra(b"chrm", chrm(3, 5, &xy)), false, "chrm phosphor 5");
        let mut bad_xy = xy;
        bad_xy[0] = (0xCCCD, 0x547A);
        add(
            &extra(b"chrm", chrm(3, 1, &bad_xy)),
            false,
            "chrm red x+y past one",
        );
        // clro: each channel once.
        let clro = |order: &[u8]| {
            let mut body = (order.len() as u32).to_be_bytes().to_vec();
            body.extend_from_slice(order);
            elem(b"clro", &body)
        };
        add(
            &extra(b"clro", clro(&[0, 1, 2])),
            true,
            "pin: clro RGB order",
        );
        add(
            &extra(b"clro", clro(&[2, 0, 1])),
            true,
            "pin: clro permuted",
        );
        add(
            &extra(b"clro", clro(&[0, 1, 1])),
            false,
            "clro duplicate channel",
        );
        add(
            &extra(b"clro", clro(&[0, 1, 3])),
            false,
            "clro channel past RGB",
        );
        add(&extra(b"clro", clro(&[])), false, "clro empty");
        // clrt: distinct non-empty 32-byte names + PCS.
        let clrt = |names: &[&[u8]]| {
            let mut body = (names.len() as u32).to_be_bytes().to_vec();
            for name in names {
                let mut field = [0u8; 32];
                field[..name.len()].copy_from_slice(name);
                body.extend_from_slice(&field);
                body.extend_from_slice(&[0; 6]);
            }
            elem(b"clrt", &body)
        };
        add(
            &extra(b"clrt", clrt(&[b"red", b"green"])),
            true,
            "pin: clrt two colours",
        );
        add(
            &extra(b"clrt", clrt(&[b"red", b"red"])),
            false,
            "clrt duplicate name",
        );
        add(&extra(b"clrt", clrt(&[b""])), false, "clrt empty name");
        // TRC gamma positive (para type 0 / curv count 1).
        let para0 = |gamma: u32| {
            let mut e = elem(b"para", &[0, 0, 0, 0]);
            e.extend_from_slice(&gamma.to_be_bytes());
            e
        };
        add(
            &extra(b"rTRC", para0(0x2_3333)),
            true,
            "pin: para gamma 2.2",
        );
        add(&extra(b"rTRC", para0(0)), false, "para gamma zero");
        add(
            &extra(b"rTRC", para0(0xFFFF_0000)),
            false,
            "para gamma negative",
        );
        let curv1 = |gamma: u16| {
            let mut e = elem(b"curv", &1u32.to_be_bytes());
            e.extend_from_slice(&gamma.to_be_bytes());
            e
        };
        add(&extra(b"rTRC", curv1(0x0233)), true, "pin: curv gamma 2.2");
        add(&extra(b"rTRC", curv1(0)), false, "curv gamma zero");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC fixed-tag cases wrong: {bad:?}");
    }

    #[test]
    fn proof244_png_exif_gps_composite_samples() {
        // GPSVersionID states a defined GPS version
        // (2.0..=2.4, trailing bytes zero). CompositeImage
        // (A460) is 1 unknown / 2 not composite / 3
        // composite, A461 two SHORTs, A462 UNDEFINED, all
        // in the Exif IFD only. ExtraSamples counts the
        // samples past the photometric colour components
        // (and fewer than SamplesPerPixel, which states
        // at least the colour components); a 768-entry
        // TransferFunction states three colour tables.
        // FlashPix/Interop versions state 0100, the only
        // defined version. MakerNote stays opaque: no
        // vendor header form is confirmable here.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let lg = |v: u32| v.to_le_bytes();
        let unit = |ty: u16| match ty {
            3 => 2,
            4 => 4,
            5 | 10 => 8,
            _ => 1,
        };
        let shorts = |values: &[u16]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d
        };
        // IFD0 entries (tag-sorted by the caller), external
        // values laid out after the IFD.
        let main_entries = |entries: &[(u16, u16, Vec<u8>)]| {
            let mut at = 8 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            rgb(exif(ifd(&built, 0), &extra))
        };
        // One sub-IFD (Exif/GPS) with the given entries.
        let sub_entries = |ptr: u16, entries: &[(u16, u16, Vec<u8>)]| {
            let mut at = 26 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            let mut d = ifd(&built, 0);
            d.extend_from_slice(&extra);
            rgb(exif(ifd(&[entry(ptr, 4, 1, lg(26))], 0), &d))
        };
        let one =
            |tag: u16, ty: u16, value: &[u8]| sub_entries(0x8769, &[(tag, ty, value.to_vec())]);
        let main_one = |tag: u16, ty: u16, value: &[u8]| main_entries(&[(tag, ty, value.to_vec())]);
        // GPSVersionID defined versions only.
        for (version, want, label) in [
            ([2u8, 0, 0, 0], true, "pin: GPSVersionID 2.0.0.0"),
            ([2, 2, 0, 0], true, "pin: GPSVersionID 2.2.0.0"),
            ([2, 3, 0, 0], true, "pin: GPSVersionID 2.3.0.0"),
            ([2, 4, 0, 0], true, "pin: GPSVersionID 2.4.0.0"),
            ([2, 5, 0, 0], false, "GPSVersionID 2.5.0.0 undefined"),
            ([2, 3, 1, 0], false, "GPSVersionID third byte"),
            ([2, 3, 0, 1], false, "GPSVersionID fourth byte"),
            ([3, 0, 0, 0], false, "GPSVersionID major 3"),
            ([1, 0, 0, 0], false, "GPSVersionID major 1"),
            ([0, 0, 0, 0], false, "GPSVersionID zero"),
        ] {
            add(
                &sub_entries(0x8825, &[(0x0000, 1, version.to_vec())]),
                want,
                label,
            );
        }
        // CompositeImage forms, Exif IFD only.
        for (value, want, label) in [
            (1u16, true, "pin: CompositeImage unknown"),
            (2, true, "pin: CompositeImage not composite"),
            (3, true, "pin: CompositeImage composite"),
            (0, false, "CompositeImage zero"),
            (4, false, "CompositeImage 4"),
        ] {
            add(&one(0xA460, 3, &shorts(&[value])), want, label);
        }
        add(
            &sub_entries(0x8769, &[(0xA460, 4, 3u32.to_le_bytes().to_vec())]),
            false,
            "CompositeImage LONG",
        );
        add(
            &one(0xA460, 3, &shorts(&[3, 3])),
            false,
            "CompositeImage count 2",
        );
        add(
            &one(0xA461, 3, &shorts(&[1, 4])),
            true,
            "pin: SourceImageNumber two SHORTs",
        );
        add(
            &one(0xA461, 3, &shorts(&[4])),
            false,
            "SourceImageNumber count 1",
        );
        add(
            &one(0xA461, 3, &shorts(&[1, 2, 4])),
            false,
            "SourceImageNumber count 3",
        );
        add(
            &one(0xA462, 7, &[0, 0, 0, 1, 0, 0, 0, 2]),
            true,
            "pin: SourceExposureTimes UNDEFINED",
        );
        add(
            &one(0xA462, 3, &shorts(&[1, 2, 3, 4])),
            false,
            "SourceExposureTimes SHORT",
        );
        add(
            &main_one(0xA460, 3, &shorts(&[3])),
            false,
            "CompositeImage in IFD0",
        );
        add(
            &main_one(0xA461, 3, &shorts(&[1, 4])),
            false,
            "SourceImageNumber in IFD0",
        );
        // ExtraSamples / SamplesPerPixel / Photometric.
        let samples = |photo: Option<u16>, spp: Option<u16>, extra: Option<&[u16]>| {
            let mut entries: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            if let Some(photo) = photo {
                entries.push((0x0106, 3, shorts(&[photo])));
            }
            if let Some(spp) = spp {
                entries.push((0x0115, 3, shorts(&[spp])));
            }
            if let Some(extra) = extra {
                entries.push((0x0152, 3, shorts(extra)));
            }
            main_entries(&entries)
        };
        add(
            &samples(Some(2), Some(4), Some(&[1])),
            true,
            "pin: RGB SPP4 one extra",
        );
        add(
            &samples(Some(2), Some(5), Some(&[1, 0])),
            true,
            "pin: RGB SPP5 two extra",
        );
        add(
            &samples(Some(0), Some(2), Some(&[1])),
            true,
            "pin: gray SPP2 one extra",
        );
        add(
            &samples(Some(3), Some(2), Some(&[2])),
            true,
            "pin: palette SPP2 one extra",
        );
        add(
            &samples(None, Some(3), Some(&[1])),
            true,
            "pin: SPP3 one extra, no photometric",
        );
        add(
            &samples(Some(2), Some(3), Some(&[1])),
            false,
            "RGB SPP3 states an extra sample",
        );
        add(
            &samples(Some(2), Some(5), Some(&[1])),
            false,
            "RGB SPP5 extra count short",
        );
        add(
            &samples(Some(0), Some(1), Some(&[1])),
            false,
            "gray SPP1 states an extra sample",
        );
        add(
            &samples(None, Some(2), Some(&[1, 1])),
            false,
            "extra samples are every sample",
        );
        add(
            &samples(None, Some(1), Some(&[1])),
            false,
            "SPP1 states an extra sample",
        );
        add(
            &samples(Some(2), Some(2), None),
            false,
            "RGB SPP2 below colour components",
        );
        add(
            &samples(Some(6), Some(2), None),
            false,
            "YCbCr SPP2 below colour components",
        );
        add(
            &samples(Some(2), Some(3), None),
            true,
            "pin: RGB SPP3 no extra stated",
        );
        add(&samples(Some(0), Some(1), None), true, "pin: gray SPP1");
        // TransferFunction table count vs samples.
        let transfer = |photo: Option<u16>, spp: Option<u16>, count: usize| {
            let mut entries: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            if let Some(photo) = photo {
                entries.push((0x0106, 3, shorts(&[photo])));
            }
            if let Some(spp) = spp {
                entries.push((0x0115, 3, shorts(&[spp])));
            }
            entries.push((0x012D, 3, vec![0u8; 2 * count]));
            main_entries(&entries)
        };
        add(
            &transfer(None, None, 256),
            true,
            "pin: TransferFunction 256",
        );
        add(
            &transfer(None, None, 768),
            true,
            "pin: TransferFunction 768",
        );
        add(
            &transfer(Some(2), Some(3), 768),
            true,
            "pin: RGB TransferFunction 768",
        );
        add(
            &transfer(Some(2), Some(4), 256),
            true,
            "pin: RGBA TransferFunction 256 shared",
        );
        add(
            &transfer(None, Some(1), 768),
            false,
            "SPP1 TransferFunction 768",
        );
        add(
            &transfer(Some(0), Some(2), 768),
            false,
            "gray TransferFunction 768",
        );
        add(
            &transfer(Some(3), None, 768),
            false,
            "palette TransferFunction 768",
        );
        // FlashPix / Interop versions state 0100 only.
        add(&one(0xA000, 7, b"0100"), true, "pin: FlashPixVersion 0100");
        add(&one(0xA000, 7, b"0200"), false, "FlashPixVersion 0200");
        add(&one(0xA000, 7, b"0101"), false, "FlashPixVersion 0101");
        let interop = |version: &[u8; 4]| {
            // IFD0 -> Exif (26) -> Interop (44).
            let mut d = ifd(&[entry(0xA005, 4, 1, lg(44))], 0);
            d.extend_from_slice(&ifd(&[entry(0x0002, 7, 4, *version)], 0));
            rgb(exif(ifd(&[entry(0x8769, 4, 1, lg(26))], 0), &d))
        };
        add(&interop(b"0100"), true, "pin: InteropVersion 0100");
        add(&interop(b"0200"), false, "InteropVersion 0200");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf GPS/composite cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof244_heif_icc_tech_ciis_header_mab_gamma() {
        // tech states an assigned technology signature
        // (zero = unstated), ciis an assigned colorimetric
        // intent image state (scoe/sape/fpce/rhoc/rpoc),
        // both as sig elements. Header profile flags state
        // bits 0..=1 only and device attributes bits
        // 0..=3 only, reserved bits zero (likewise pseq
        // entry attributes and technology). An embedded
        // mAB/mBA gamma curve (curv count 1, para type 0)
        // is positive, as in a TRC. resp measurement-type
        // signatures are not confirmable here, so resp
        // stays unpinned.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let extra = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let sig_elem = |value: &[u8; 4]| {
            let mut e = b"sig ".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(value);
            e
        };
        for (value, label) in [
            (b"CRT " as &[u8; 4], "pin: tech CRT"),
            (b"dcam", "pin: tech digital camera"),
            (b"ijet", "pin: tech ink jet"),
            (b"AMD ", "pin: tech active matrix"),
            (b"KPCD", "pin: tech Photo CD"),
            (b"dcpj", "pin: tech cinema projector"),
            (b"\0\0\0\0", "pin: tech unstated zero"),
        ] {
            add(&extra(b"tech", sig_elem(value)), true, label);
        }
        add(&extra(b"tech", sig_elem(b"xxxx")), false, "tech unassigned");
        add(
            &extra(b"tech", sig_elem(b"crt ")),
            false,
            "tech lowercase CRT",
        );
        let mut tech_text = b"text".to_vec();
        tech_text.extend_from_slice(&[0; 4]);
        tech_text.extend_from_slice(b"CRT \0");
        add(&extra(b"tech", tech_text), false, "tech text element");
        let mut tech_long = sig_elem(b"CRT ");
        tech_long.extend_from_slice(&[0; 4]);
        add(&extra(b"tech", tech_long), false, "tech sig trailing bytes");
        for (value, label) in [
            (b"scoe" as &[u8; 4], "pin: ciis scoe"),
            (b"sape", "pin: ciis sape"),
            (b"fpce", "pin: ciis fpce"),
            (b"rhoc", "pin: ciis rhoc"),
            (b"rpoc", "pin: ciis rpoc"),
        ] {
            add(&extra(b"ciis", sig_elem(value)), true, label);
        }
        add(&extra(b"ciis", sig_elem(b"xxxx")), false, "ciis unassigned");
        add(
            &extra(b"ciis", sig_elem(b"\0\0\0\0")),
            false,
            "ciis zero states no state",
        );
        // resp stays unpinned (see above).
        let mut resp = b"rcs2".to_vec();
        resp.extend_from_slice(&[0; 12]);
        add(&extra(b"resp", resp), true, "pin: resp unpinned");
        // Header flags / attributes reserved bits.
        let mutated = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = p233_icc_profile();
            f(&mut p);
            p
        };
        for (flags, want, label) in [
            (0u32, true, "pin: header flags zero"),
            (1, true, "pin: header flags embedded"),
            (3, true, "pin: header flags both bits"),
            (4, false, "header flags reserved bit 2"),
            (0x8000_0000, false, "header flags reserved top bit"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[44..48].copy_from_slice(&flags.to_be_bytes())),
                want,
                label,
            );
        }
        add(
            &mutated(&|p: &mut Vec<u8>| p[63] = 0x0F),
            true,
            "pin: header attributes stated bits",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[63] = 0x10),
            false,
            "header attributes reserved bit 4",
        );
        add(
            &mutated(&|p: &mut Vec<u8>| p[56] = 1),
            false,
            "header attributes reserved high byte",
        );
        // pseq entry attributes / technology.
        let link = |pseq_element: Vec<u8>| {
            p236_profile(
                b"link",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"pseq", pseq_element),
                ],
            )
        };
        // pseq entry: attributes at 20..28, technology
        // at 28..32 of the element.
        let pseq_mutated = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut e = p236_pseq();
            f(&mut e);
            link(e)
        };
        add(&link(p236_pseq()), true, "pin: pseq CRT technology");
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[28..32].copy_from_slice(b"dcam")),
            true,
            "pin: pseq dcam technology",
        );
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[28..32].copy_from_slice(&[0; 4])),
            true,
            "pin: pseq technology unstated",
        );
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[28..32].copy_from_slice(b"xxxx")),
            false,
            "pseq technology unassigned",
        );
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[27] = 0x0F),
            true,
            "pin: pseq attributes stated bits",
        );
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[27] = 0x10),
            false,
            "pseq attributes reserved bit 4",
        );
        add(
            &pseq_mutated(&|e: &mut Vec<u8>| e[20] = 1),
            false,
            "pseq attributes reserved high byte",
        );
        // Embedded mAB/mBA gamma curves are positive.
        let curv1 = |gamma: u16| {
            let mut e = b"curv".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&1u32.to_be_bytes());
            e.extend_from_slice(&gamma.to_be_bytes());
            e.extend_from_slice(&[0; 2]); // alignment padding
            e
        };
        let para0 = |gamma: i32| {
            let mut e = b"para".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&[0, 0, 0, 0]);
            e.extend_from_slice(&gamma.to_be_bytes());
            e
        };
        let curves3 = |first: Vec<u8>| {
            let mut e = first;
            e.extend_from_slice(&p235_curves(2));
            e
        };
        let mab_b = |curves: Vec<u8>| extra(b"A2B0", p235_lut(b"mAB ", 3, 3, &[(0, curves)]));
        add(
            &mab_b(curves3(curv1(0x0233))),
            true,
            "pin: mAB curv gamma 2.2",
        );
        add(&mab_b(curves3(curv1(0))), false, "mAB curv gamma zero");
        add(
            &mab_b(curves3(para0(0x2_3333))),
            true,
            "pin: mAB para gamma 2.2",
        );
        add(&mab_b(curves3(para0(0))), false, "mAB para gamma zero");
        add(&mab_b(curves3(para0(-1))), false, "mAB para gamma negative");
        add(
            &extra(b"B2A0", p235_lut(b"mBA ", 3, 3, &[(0, curves3(curv1(0)))])),
            false,
            "mBA curv gamma zero",
        );
        add(
            &extra(
                b"A2B0",
                p235_lut(
                    b"mAB ",
                    3,
                    3,
                    &[
                        (0, p235_curves(3)),
                        (3, p235_clut(&[2, 2, 2], 1, 3)),
                        (4, curves3(para0(0))),
                    ],
                ),
            ),
            false,
            "mAB A-curve para gamma zero",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC tech/ciis/header cases wrong: {bad:?}");
    }
    #[test]
    fn proof245_png_exif_version_composite_pairing() {
        // ExifVersion states a defined Exif version
        // (2.0, 2.1, 2.2, 2.21, 2.3, 2.31, 2.32, or 3.0),
        // not any four digits. CompositeImage source
        // tags (A461/A462) contradict an explicit
        // not-a-composite A460=2, and a stated source
        // count is never zero; A460=1 (unknown) or an
        // absent A460 leaves them stated, as pinned in
        // proof244. Whether A460=3 requires A461/A462,
        // the order of the two A461 counts, and the
        // A462 internal layout are not confirmable
        // here and stay unpinned.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let lg = |v: u32| v.to_le_bytes();
        let unit = |ty: u16| match ty {
            3 => 2,
            4 => 4,
            5 | 10 => 8,
            _ => 1,
        };
        let shorts = |values: &[u16]| {
            let mut d = Vec::new();
            for v in values {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d
        };
        let main_entries = |entries: &[(u16, u16, Vec<u8>)]| {
            let mut at = 8 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            rgb(exif(ifd(&built, 0), &extra))
        };
        let sub_entries = |entries: &[(u16, u16, Vec<u8>)]| {
            let mut at = 26 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            let mut d = ifd(&built, 0);
            d.extend_from_slice(&extra);
            rgb(exif(ifd(&[entry(0x8769, 4, 1, lg(26))], 0), &d))
        };
        let one = |tag: u16, ty: u16, value: &[u8]| sub_entries(&[(tag, ty, value.to_vec())]);
        for version in [
            b"0200" as &[u8; 4],
            b"0210",
            b"0220",
            b"0221",
            b"0230",
            b"0231",
            b"0232",
            b"0300",
        ] {
            add(&one(0x9000, 7, version), true, "pin: ExifVersion defined");
        }
        for (version, label) in [
            (b"0201" as &[u8; 4], "ExifVersion 0201 undefined"),
            (b"0211", "ExifVersion 0211 undefined"),
            (b"0222", "ExifVersion 0222 undefined"),
            (b"0233", "ExifVersion 0233 undefined"),
            (b"0240", "ExifVersion 0240 undefined"),
            (b"0301", "ExifVersion 0301 undefined"),
            (b"0400", "ExifVersion 0400 undefined"),
            (b"0000", "ExifVersion zero"),
            (b"9999", "ExifVersion 9999"),
        ] {
            add(&one(0x9000, 7, version), false, label);
        }
        // Composite pairing: source tags with A460.
        let composite = |state: Option<u16>, number: Option<&[u16]>, times: bool| {
            let mut entries: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            if let Some(state) = state {
                entries.push((0xA460, 3, shorts(&[state])));
            }
            if let Some(number) = number {
                entries.push((0xA461, 3, shorts(number)));
            }
            if times {
                entries.push((0xA462, 7, vec![0, 0, 0, 1, 0, 0, 0, 2]));
            }
            sub_entries(&entries)
        };
        add(
            &composite(Some(3), Some(&[1, 4]), true),
            true,
            "pin: composite with source tags",
        );
        add(
            &composite(Some(3), Some(&[2, 2]), false),
            true,
            "pin: composite source count 2 2",
        );
        add(
            &composite(Some(1), Some(&[1, 4]), false),
            true,
            "pin: unknown composite with source number",
        );
        add(
            &composite(Some(2), Some(&[1, 4]), false),
            false,
            "not composite with source number",
        );
        add(
            &composite(Some(2), None, true),
            false,
            "not composite with source times",
        );
        add(
            &composite(Some(2), Some(&[1, 4]), true),
            false,
            "not composite with both source tags",
        );
        for (number, label) in [
            (&[0u16, 4][..], "source count first zero"),
            (&[1, 0][..], "source count second zero"),
            (&[0, 0][..], "source count both zero"),
        ] {
            add(&composite(None, Some(number), false), false, label);
        }
        add(
            &composite(Some(3), Some(&[0, 4]), false),
            false,
            "composite source count zero",
        );
        add(
            &main_entries(&[(0xA462, 7, vec![0, 0, 0, 1])]),
            false,
            "SourceExposureTimes in IFD0",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf version/composite cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof245_heif_icc_para_vcgt_private() {
        // para function types 1..=4 state a TRC curve:
        // the exponent g and the scale a are positive,
        // the linear slope c of types 3/4 is positive,
        // and the breakpoint d of types 3/4 lies in
        // (0, 1]. The offsets b (types 1..=4), c of
        // type 2, and e/f of type 4 keep either sign,
        // and continuity at d is not stated. The same
        // form binds an embedded mAB/mBA curve. vcgt
        // (the Apple video-card gamma tag) states its
        // own element form: gammaType 0 a formula
        // (positive gamma, 0 <= min < max <= 1), 1 a
        // table (1 or profile-many channels, nonzero
        // entries of 1 or 2 bytes, consumed whole).
        // Other private tags stay opaque beyond a
        // printable element type, and resp stays
        // unpinned: its rcs2 measurement signatures
        // are not confirmable from constants or
        // comments in this tree (proof244).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let extra = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let para = |func: u16, params: &[i32]| {
            let mut e = b"para".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&func.to_be_bytes());
            e.extend_from_slice(&[0; 2]);
            for v in params {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        // s15Fixed16 values: gamma 2.2 / 2.4, a 1 or
        // the sRGB 0.9479, b 0 / 0.0521, c 0.0774,
        // d 0.04045.
        let (g22, g24, one) = (0x2_3333i32, 0x2_6666, 0x1_0000);
        let srgb3 = [g24, 0xF2A7, 0x0D5C, 0x13D9, 0x0A5C];
        for (element, label) in [
            (para(1, &[g22, one, 0]), "pin: para type 1"),
            (para(1, &[g22, one, -0x199A]), "pin: para type 1 negative b"),
            (para(2, &[g22, one, 0, 0]), "pin: para type 2"),
            (
                para(2, &[g22, one, 0, -0x0CCC]),
                "pin: para type 2 negative c",
            ),
            (para(3, &srgb3), "pin: para type 3 sRGB"),
            (
                para(4, &[g24, 0xF2A7, 0x0D5C, 0x13D9, 0x0A5C, -0x1000, 0x1000]),
                "pin: para type 4 signed e f",
            ),
        ] {
            add(&extra(b"rTRC", element), true, label);
        }
        for (element, label) in [
            (para(1, &[0, one, 0]), "para type 1 gamma zero"),
            (para(1, &[-g22, one, 0]), "para type 1 gamma negative"),
            (para(1, &[g22, 0, 0]), "para type 1 scale zero"),
            (para(1, &[g22, -one, 0]), "para type 1 scale negative"),
            (para(2, &[0, one, 0, 0]), "para type 2 gamma zero"),
            (para(2, &[g22, 0, 0, 0]), "para type 2 scale zero"),
            (
                para(3, &[0, 0xF2A7, 0x0D5C, 0x13D9, 0x0A5C]),
                "para type 3 gamma zero",
            ),
            (
                para(3, &[g24, 0, 0x0D5C, 0x13D9, 0x0A5C]),
                "para type 3 scale zero",
            ),
            (
                para(3, &[g24, 0xF2A7, 0x0D5C, 0, 0x0A5C]),
                "para type 3 slope zero",
            ),
            (
                para(3, &[g24, 0xF2A7, 0x0D5C, -0x13D9, 0x0A5C]),
                "para type 3 slope negative",
            ),
            (
                para(3, &[g24, 0xF2A7, 0x0D5C, 0x13D9, 0]),
                "para type 3 breakpoint zero",
            ),
            (
                para(3, &[g24, 0xF2A7, 0x0D5C, 0x13D9, -0x0A5C]),
                "para type 3 breakpoint negative",
            ),
            (
                para(3, &[g24, 0xF2A7, 0x0D5C, 0x13D9, 0x1_0001]),
                "para type 3 breakpoint past one",
            ),
            (
                para(4, &[0, 0xF2A7, 0x0D5C, 0x13D9, 0x0A5C, 0, 0]),
                "para type 4 gamma zero",
            ),
            (
                para(4, &[g24, -0xF2A7, 0x0D5C, 0x13D9, 0x0A5C, 0, 0]),
                "para type 4 scale negative",
            ),
            (
                para(4, &[g24, 0xF2A7, 0x0D5C, 0, 0x0A5C, 0, 0]),
                "para type 4 slope zero",
            ),
            (
                para(4, &[g24, 0xF2A7, 0x0D5C, 0x13D9, 0, 0, 0]),
                "para type 4 breakpoint zero",
            ),
            (
                para(4, &[g24, 0xF2A7, 0x0D5C, 0x13D9, 0x2_0000, 0, 0]),
                "para type 4 breakpoint past one",
            ),
        ] {
            add(&extra(b"rTRC", element), false, label);
        }
        // The same para form inside an mAB B curve.
        let curves3 = |first: Vec<u8>| {
            let mut e = first;
            e.extend_from_slice(&p235_curves(2));
            e
        };
        let mab_b = |curves: Vec<u8>| extra(b"A2B0", p235_lut(b"mAB ", 3, 3, &[(0, curves)]));
        add(
            &mab_b(curves3(para(3, &srgb3))),
            true,
            "pin: mAB para type 3 sRGB",
        );
        add(
            &mab_b(curves3(para(3, &[0, 0xF2A7, 0x0D5C, 0x13D9, 0x0A5C]))),
            false,
            "mAB para type 3 gamma zero",
        );
        add(
            &mab_b(curves3(para(1, &[g22, 0, 0]))),
            false,
            "mAB para type 1 scale zero",
        );
        // vcgt formula and table forms.
        let vcgt_formula = |gamma: u32, min: u32, max: u32| {
            let mut e = b"vcgt".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&0u32.to_be_bytes());
            for v in [gamma, min, max] {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e
        };
        let vcgt_table = |channels: u16, entries: u16, size: u16, data: usize| {
            let mut e = b"vcgt".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&1u32.to_be_bytes());
            for v in [channels, entries, size] {
                e.extend_from_slice(&v.to_be_bytes());
            }
            e.resize(18 + data, 0);
            e
        };
        add(
            &extra(b"vcgt", vcgt_formula(0x2_3333, 0, 0x1_0000)),
            true,
            "pin: vcgt formula gamma 2.2",
        );
        add(
            &extra(b"vcgt", vcgt_table(3, 256, 2, 3 * 256 * 2)),
            true,
            "pin: vcgt table 3x256x2",
        );
        add(
            &extra(b"vcgt", vcgt_table(1, 4, 1, 4)),
            true,
            "pin: vcgt table one channel",
        );
        let mut vcgt_text = b"text".to_vec();
        vcgt_text.extend_from_slice(&[0; 4]);
        vcgt_text.extend_from_slice(b"gamma\0\0\0");
        let mut vcgt_type2 = vcgt_formula(0x2_3333, 0, 0x1_0000);
        vcgt_type2[11] = 2;
        let mut vcgt_truncated = vcgt_formula(0x2_3333, 0, 0x1_0000);
        vcgt_truncated.truncate(20);
        let mut vcgt_trailing = vcgt_formula(0x2_3333, 0, 0x1_0000);
        vcgt_trailing.extend_from_slice(&[0; 4]);
        for (element, label) in [
            (vcgt_text, "vcgt text element"),
            (vcgt_formula(0, 0, 0x1_0000), "vcgt formula gamma zero"),
            (
                vcgt_formula(0x2_3333, 0x8000, 0x8000),
                "vcgt formula min equals max",
            ),
            (
                vcgt_formula(0x2_3333, 0x1_0000, 0),
                "vcgt formula min past max",
            ),
            (
                vcgt_formula(0x2_3333, 0, 0x1_0001),
                "vcgt formula max past one",
            ),
            (vcgt_truncated, "vcgt formula truncated"),
            (vcgt_trailing, "vcgt formula trailing bytes"),
            (vcgt_type2, "vcgt gammaType 2"),
            (
                vcgt_table(3, 256, 2, 3 * 256 * 2 - 2),
                "vcgt table truncated",
            ),
            (
                vcgt_table(3, 256, 2, 3 * 256 * 2 + 2),
                "vcgt table trailing bytes",
            ),
            (vcgt_table(3, 4, 3, 36), "vcgt table entry size 3"),
            (vcgt_table(3, 0, 2, 0), "vcgt table zero entries"),
            (vcgt_table(0, 4, 2, 0), "vcgt table zero channels"),
            (vcgt_table(2, 4, 2, 16), "vcgt table two channels in RGB"),
            (vcgt_table(4, 4, 2, 32), "vcgt table four channels in RGB"),
        ] {
            add(&extra(b"vcgt", element), false, label);
        }
        // An unknown private tag stays opaque; a
        // non-printable element type states nothing.
        let mut private = b"zzzz".to_vec();
        private.extend_from_slice(&[0; 4]);
        private.extend_from_slice(&[1, 2, 3, 4]);
        add(&extra(b"zzzz", private), true, "pin: private tag opaque");
        let mut private_bad = vec![0u8; 12];
        private_bad[8] = 1;
        add(
            &extra(b"zzzz", private_bad),
            false,
            "private tag non-printable element type",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC para/vcgt cases wrong: {bad:?}");
    }

    #[test]
    fn proof246_heif_icc_header_platform_signatures() {
        // The header primary-platform signature states
        // an assigned platform (APPL/MSFT/SGI /SUNW/TGNT)
        // or zero when unstated, not any printable
        // signature. The other header signature fields
        // (CMM, manufacturer, model, creator) are
        // signatures: zero when unstated, else text
        // padded with trailing spaces only -- a leading
        // or internal space, or four spaces, states no
        // signature. Manufacturer/model/creator/CMM
        // registry membership itself is not confirmable
        // here and stays unpinned.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let mutated = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = p233_icc_profile();
            f(&mut p);
            p
        };
        for (sig, label) in [
            (b"APPL" as &[u8; 4], "pin: platform APPL"),
            (b"MSFT", "pin: platform MSFT"),
            (b"SGI ", "pin: platform SGI"),
            (b"SUNW", "pin: platform SUNW"),
            (b"TGNT", "pin: platform TGNT"),
            (b"\0\0\0\0", "pin: platform unstated zero"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[40..44].copy_from_slice(sig)),
                true,
                label,
            );
        }
        for (sig, label) in [
            (b"xxxx" as &[u8; 4], "platform unassigned"),
            (b"appl", "platform lowercase APPL"),
            (b"LNX ", "platform LNX unassigned"),
            (b"MSF ", "platform truncated MSFT"),
            (b"    ", "platform four spaces"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[40..44].copy_from_slice(sig)),
                false,
                label,
            );
        }
        for (at, sig, label) in [
            (
                4usize,
                b"WCS " as &[u8; 4],
                "pin: CMM trailing-space signature",
            ),
            (48, b"HP  ", "pin: manufacturer padded signature"),
            (52, b"P1  ", "pin: model padded signature"),
            (80, b"lcms", "pin: creator signature"),
            (48, b"\0\0\0\0", "pin: manufacturer unstated zero"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(sig)),
                true,
                label,
            );
        }
        for (at, sig, label) in [
            (4usize, b"    " as &[u8; 4], "CMM four spaces"),
            (4, b" WCS", "CMM leading space"),
            (4, b"W S ", "CMM internal space"),
            (48, b"    ", "manufacturer four spaces"),
            (48, b" HP ", "manufacturer leading space"),
            (48, b"H P ", "manufacturer internal space"),
            (52, b"    ", "model four spaces"),
            (52, b" P1 ", "model leading space"),
            (52, b"P 1 ", "model internal space"),
            (80, b"    ", "creator four spaces"),
            (80, b" lcm", "creator leading space"),
            (80, b"l ms", "creator internal space"),
        ] {
            add(
                &mutated(&move |p: &mut Vec<u8>| p[at..at + 4].copy_from_slice(sig)),
                false,
                label,
            );
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC header platform/signature cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof246_heif_icc_resp_rig0_known_tag_forms() {
        // Known tags state their element type even
        // where the element internals stay unpinned:
        // resp is an rcs2 response-curve set (its
        // measurement signatures and curve layout are
        // not confirmable here), devs/scrn/bfd state
        // their own element types, rig0 is a sig
        // element stating the perceptual reference
        // medium gamut (prmg, the only defined value),
        // and vued/scrd are description tags in mluc
        // or desc form, like desc itself.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let extra = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let elem = |kind: &[u8; 4], payload: &[u8]| {
            let mut e = kind.to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(payload);
            e
        };
        // resp: rcs2 element with at least its
        // channel/measurement-count header.
        add(
            &extra(b"resp", elem(b"rcs2", &[0; 8])),
            true,
            "pin: resp rcs2 element",
        );
        add(
            &extra(b"resp", elem(b"rcs2", &[0; 4])),
            true,
            "pin: resp rcs2 header only",
        );
        for (element, label) in [
            (elem(b"text", b"resp"), "resp text element"),
            (elem(b"zzzz", &[0; 4]), "resp unknown element type"),
            (elem(b"rcs2", &[]), "resp rcs2 no header"),
            (elem(b"rcs2", &[0; 3]), "resp rcs2 truncated header"),
        ] {
            add(&extra(b"resp", element), false, label);
        }
        // rig0: sig element stating prmg only.
        add(
            &extra(b"rig0", elem(b"sig ", b"prmg")),
            true,
            "pin: rig0 prmg",
        );
        for (element, label) in [
            (elem(b"sig ", b"xxxx"), "rig0 unassigned gamut"),
            (elem(b"sig ", b"PRMG"), "rig0 uppercase PRMG"),
            (elem(b"sig ", &[0; 4]), "rig0 zero gamut"),
            (elem(b"text", b"prmg"), "rig0 text element"),
            (elem(b"sig ", b"prmg\0\0\0\0"), "rig0 sig trailing bytes"),
            (elem(b"sig ", &[]), "rig0 sig no value"),
        ] {
            add(&extra(b"rig0", element), false, label);
        }
        // vued/scrd: mluc or desc descriptions.
        let desc = elem(b"desc", &[0, 0, 0, 5, b'v', b'i', b'e', b'w', 0]);
        for (sig, label) in [
            (b"vued" as &'static [u8; 4], "pin: vued mluc"),
            (b"scrd", "pin: scrd mluc"),
        ] {
            add(&extra(sig, p234_mluc()), true, label);
        }
        for (sig, label) in [
            (b"vued" as &'static [u8; 4], "pin: vued desc"),
            (b"scrd", "pin: scrd desc"),
        ] {
            add(&extra(sig, desc.clone()), true, label);
        }
        for (sig, element, label) in [
            (
                b"vued" as &'static [u8; 4],
                elem(b"text", b"view"),
                "vued text element",
            ),
            (b"vued", elem(b"sig ", b"view"), "vued sig element"),
            (b"vued", elem(b"zzzz", &[0; 4]), "vued unknown element type"),
            (b"scrd", elem(b"text", b"scrn"), "scrd text element"),
            (b"scrd", elem(b"sig ", b"scrn"), "scrd sig element"),
            (b"scrd", elem(b"zzzz", &[0; 4]), "scrd unknown element type"),
        ] {
            add(&extra(sig, element), false, label);
        }
        // devs/scrn/bfd: their own element types,
        // internals unpinned.
        for (sig, label) in [
            (b"devs" as &'static [u8; 4], "pin: devs element"),
            (b"scrn", "pin: scrn element"),
            (b"bfd ", "pin: bfd element"),
        ] {
            add(&extra(sig, elem(sig, &[0; 4])), true, label);
        }
        for (sig, element, label) in [
            (
                b"devs" as &'static [u8; 4],
                elem(b"text", b"devs"),
                "devs text element",
            ),
            (b"devs", elem(b"scrn", &[0; 4]), "devs scrn element"),
            (b"scrn", elem(b"text", b"scrn"), "scrn text element"),
            (b"scrn", elem(b"devs", &[0; 4]), "scrn devs element"),
            (b"bfd ", elem(b"text", b"bfd "), "bfd text element"),
            (b"bfd ", elem(b"bfdX", &[0; 4]), "bfd unknown element type"),
        ] {
            add(&extra(sig, element), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC resp/rig0/known-tag cases wrong: {bad:?}"
        );
    }
    #[test]
    fn proof247_heif_icc_calt_signature_forms() {
        // calt is a dtim element stating a real
        // calibration date/time, not an opaque tag.
        // Tag signatures, opaque element type
        // signatures, and pseq manufacturer/model
        // signatures are signatures like the header
        // fields of proof246: zero where unstated
        // (pseq only), else text padded with trailing
        // spaces only.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let extra = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[p236_base(), p236_matrix()]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"mntr", b"RGB ", &tags)
        };
        let elem = |kind: &[u8; 4], payload: &[u8]| {
            let mut e = kind.to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(payload);
            e
        };
        let dtim = |fields: [u16; 6]| {
            let mut payload = Vec::new();
            for v in fields {
                payload.extend_from_slice(&v.to_be_bytes());
            }
            elem(b"dtim", &payload)
        };
        add(
            &extra(b"calt", dtim([2024, 2, 29, 23, 59, 59])),
            true,
            "pin: calt dtim leap date",
        );
        add(
            &extra(b"calt", dtim([1900, 1, 1, 0, 0, 0])),
            true,
            "pin: calt dtim 1900",
        );
        for (element, label) in [
            (dtim([2023, 2, 29, 0, 0, 0]), "calt Feb 29 non-leap"),
            (dtim([2024, 13, 1, 0, 0, 0]), "calt month 13"),
            (dtim([2024, 1, 0, 0, 0, 0]), "calt day zero"),
            (dtim([2024, 4, 31, 0, 0, 0]), "calt April 31"),
            (dtim([2024, 1, 1, 24, 0, 0]), "calt hour 24"),
            (dtim([2024, 1, 1, 0, 60, 0]), "calt minute 60"),
            (dtim([2024, 1, 1, 0, 0, 60]), "calt second 60"),
            (dtim([1899, 12, 31, 0, 0, 0]), "calt year 1899"),
            (dtim([0, 0, 0, 0, 0, 0]), "calt zero date"),
            (elem(b"text", &[0; 12]), "calt text element"),
            (elem(b"zzzz", &[0; 12]), "calt unknown element type"),
            (
                elem(b"dtim", &[0x07, 0xE8, 0, 1, 0, 1, 0, 0]),
                "calt dtim truncated",
            ),
            (
                {
                    let mut e = dtim([2024, 1, 1, 0, 0, 0]);
                    e.extend_from_slice(&[0; 4]);
                    e
                },
                "calt dtim trailing bytes",
            ),
        ] {
            add(&extra(b"calt", element), false, label);
        }
        // Tag and element type signatures.
        for (sig, label) in [
            (b"ab  " as &'static [u8; 4], "pin: private tag padded sig"),
            (b"a   ", "pin: private tag one-letter sig"),
            (b"zzzz", "pin: private tag sig"),
        ] {
            add(&extra(sig, elem(b"zzzz", &[1, 2, 3, 4])), true, label);
        }
        for (sig, label) in [
            (b" ab " as &'static [u8; 4], "tag sig leading space"),
            (b"a b ", "tag sig internal space"),
            (b"    ", "tag sig four spaces"),
            (b" abc", "tag sig leading space full"),
        ] {
            add(&extra(sig, elem(b"zzzz", &[1, 2, 3, 4])), false, label);
        }
        add(
            &extra(b"zzzz", elem(b"abc ", &[1, 2, 3, 4])),
            true,
            "pin: private element padded type sig",
        );
        for (kind, label) in [
            (b" abc" as &[u8; 4], "element type leading space"),
            (b"a bc", "element type internal space"),
            (b"    ", "element type four spaces"),
        ] {
            add(&extra(b"zzzz", elem(kind, &[1, 2, 3, 4])), false, label);
        }
        // pseq manufacturer/model signatures.
        let pseq = |manuf: &[u8; 4], model: &[u8; 4]| {
            let mut e = b"pseq".to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&1u32.to_be_bytes());
            e.extend_from_slice(manuf);
            e.extend_from_slice(model);
            e.extend_from_slice(&[0; 8]);
            e.extend_from_slice(b"CRT ");
            e.extend_from_slice(&p234_mluc());
            e.extend_from_slice(&p234_mluc());
            e
        };
        let link = |manuf: &[u8; 4], model: &[u8; 4]| {
            p236_profile(
                b"link",
                b"RGB ",
                &[
                    (b"desc", p234_mluc()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", p236_mft2(3, 3)),
                    (b"pseq", pseq(manuf, model)),
                ],
            )
        };
        for (manuf, model, label) in [
            (
                b"HP  " as &[u8; 4],
                b"P1  " as &[u8; 4],
                "pin: pseq padded signatures",
            ),
            (b"\0\0\0\0", b"\0\0\0\0", "pin: pseq unstated signatures"),
        ] {
            add(&link(manuf, model), true, label);
        }
        for (manuf, model, label) in [
            (
                b" HP " as &[u8; 4],
                b"modl" as &[u8; 4],
                "pseq manuf leading",
            ),
            (b"H P ", b"modl", "pseq manuf internal"),
            (b"    ", b"modl", "pseq manuf four spaces"),
            (b"mnfr", b" mod", "pseq model leading"),
            (b"mnfr", b"m dl", "pseq model internal"),
            (b"mnfr", b"    ", "pseq model four spaces"),
        ] {
            add(&link(manuf, model), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(bad.is_empty(), "ICC calt/signature cases wrong: {bad:?}");
    }

    #[test]
    fn proof247_png_exif_gps_payload_resolutions() {
        // GPSProcessingMethod/GPSAreaInformation state
        // their payload in the character code their
        // prefix names, as UserComment does: ASCII
        // printable text (one trailing NUL terminator
        // allowed, as in "GPS\0"), UNICODE whole
        // UTF-16 units; JIS/unstated stay opaque.
        // FocalPlane X/Y resolution, ExposureIndex,
        // and CompressedBitsPerPixel state positive
        // rationals, as XResolution/Gamma do;
        // DigitalZoomRatio zero (zoom not used) stays
        // stated.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let lg = |v: u32| v.to_le_bytes();
        let unit = |ty: u16| match ty {
            3 => 2,
            4 => 4,
            5 | 10 => 8,
            _ => 1,
        };
        let sub_entries = |pointer: u16, entries: &[(u16, u16, Vec<u8>)]| {
            let mut at = 26 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            let mut d = ifd(&built, 0);
            d.extend_from_slice(&extra);
            rgb(exif(ifd(&[entry(pointer, 4, 1, lg(26))], 0), &d))
        };
        let gps = |tag: u16, value: &[u8]| sub_entries(0x8825, &[(tag, 7, value.to_vec())]);
        let one =
            |tag: u16, ty: u16, value: &[u8]| sub_entries(0x8769, &[(tag, ty, value.to_vec())]);
        let rat = |num: u32, den: u32| {
            let mut v = num.to_le_bytes().to_vec();
            v.extend_from_slice(&den.to_le_bytes());
            v
        };
        for (tag, value, label) in [
            (
                0x001Bu16,
                b"ASCII\0\0\0GPS\0" as &[u8],
                "pin: GPS method ASCII NUL",
            ),
            (0x001B, b"ASCII\0\0\0CELLID", "pin: GPS method ASCII bare"),
            (0x001C, b"ASCII\0\0\0area\0", "pin: GPS area ASCII NUL"),
            (0x001B, b"UNICODE\0G\0P\0", "pin: GPS method UNICODE even"),
            (0x001C, b"JIS\0\0\0\0\0\x82\xa0", "pin: GPS area JIS opaque"),
            (
                0x001B,
                b"\0\0\0\0\0\0\0\0\x01\x02",
                "pin: GPS method unstated opaque",
            ),
        ] {
            add(&gps(tag, value), true, label);
        }
        for (tag, value, label) in [
            (
                0x001Bu16,
                b"ASCII\0\0\0GP\x01S" as &[u8],
                "GPS method ASCII control",
            ),
            (0x001B, b"ASCII\0\0\0GP\0S", "GPS method ASCII interior NUL"),
            (0x001B, b"ASCII\0\0\0GPS\0\0", "GPS method ASCII double NUL"),
            (0x001B, b"ASCII\0\0\0GP\x7fS", "GPS method ASCII DEL"),
            (0x001C, b"ASCII\0\0\0ar\x01ea", "GPS area ASCII control"),
            (0x001C, b"ASCII\0\0\0ar\0ea", "GPS area ASCII interior NUL"),
            (0x001B, b"UNICODE\0G\0P", "GPS method UNICODE odd"),
            (0x001C, b"UNICODE\0a", "GPS area UNICODE odd"),
        ] {
            add(&gps(tag, value), false, label);
        }
        for (tag, value, label) in [
            (0xA20Eu16, rat(72, 1), "pin: FocalPlaneXResolution positive"),
            (0xA20F, rat(72, 1), "pin: FocalPlaneYResolution positive"),
            (0xA215, rat(100, 1), "pin: ExposureIndex positive"),
            (0x9102, rat(2, 1), "pin: CompressedBitsPerPixel positive"),
            (0xA404, rat(0, 1), "pin: DigitalZoomRatio zero not used"),
        ] {
            add(&one(tag, 5, &value), true, label);
        }
        for (tag, label) in [
            (0xA20Eu16, "FocalPlaneXResolution zero"),
            (0xA20F, "FocalPlaneYResolution zero"),
            (0xA215, "ExposureIndex zero"),
            (0x9102, "CompressedBitsPerPixel zero"),
        ] {
            add(&one(tag, 5, &rat(0, 1)), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf GPS payload/resolution cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof248_heif_icc_link_pcs_abstract_matrix() {
        // A device-link profile's PCS field states the
        // output device's colour space, any defined
        // colour-space signature, and its A2B0 output
        // channel count is that space's; every other
        // class states an XYZ/Lab PCS. An abstract
        // profile transforms PCS to PCS, so its data
        // colour space is XYZ or Lab. A matrix/TRC
        // model (RGB matrix tags, gray kTRC) states
        // PCSXYZ only; a LUT model may state PCSLAB.
        // Whether a profile carrying both matrix tags
        // and a complete LUT may state PCSLAB, and
        // whether an abstract profile's data space must
        // equal its PCS, are not pinned here.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let with_pcs = |mut p: Vec<u8>, pcs: &[u8; 4]| {
            p[20..24].copy_from_slice(pcs);
            p
        };
        let link = |space: &[u8; 4], pcs: &[u8; 4], inputs: u8, outputs: u8| {
            with_pcs(
                p236_profile(
                    b"link",
                    space,
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"A2B0", p236_mft2(inputs, outputs)),
                        (b"pseq", p236_pseq()),
                    ],
                ),
                pcs,
            )
        };
        for (space, pcs, inputs, outputs, label) in [
            (
                b"RGB " as &[u8; 4],
                b"CMYK" as &[u8; 4],
                3u8,
                4u8,
                "pin: link RGB to CMYK PCS",
            ),
            (b"CMYK", b"GRAY", 4, 1, "pin: link CMYK to GRAY PCS"),
            (b"GRAY", b"RGB ", 1, 3, "pin: link GRAY to RGB PCS"),
            (b"RGB ", b"XYZ ", 3, 3, "pin: link RGB to XYZ PCS"),
            (b"RGB ", b"Lab ", 3, 3, "pin: link RGB to Lab PCS"),
            (b"RGB ", b"6CLR", 3, 6, "pin: link RGB to 6CLR PCS"),
        ] {
            add(&link(space, pcs, inputs, outputs), true, label);
        }
        for (space, pcs, inputs, outputs, label) in [
            (
                b"RGB " as &[u8; 4],
                b"CMYK" as &[u8; 4],
                3u8,
                3u8,
                "link A2B0 outputs not PCS channels",
            ),
            (b"CMYK", b"GRAY", 4, 3, "link A2B0 gray PCS three outputs"),
            (b"RGB ", b"xxxx", 3, 3, "link PCS undefined"),
            (b"RGB ", b"1CLR", 3, 1, "link PCS 1CLR undefined"),
            (b"RGB ", b"rgb ", 3, 3, "link PCS lowercase rgb"),
            (b"RGB ", b"\0\0\0\0", 3, 3, "link PCS zero"),
        ] {
            add(&link(space, pcs, inputs, outputs), false, label);
        }
        // Non-link classes keep the XYZ/Lab PCS.
        add(
            &with_pcs(p233_icc_profile(), b"CMYK"),
            false,
            "pin: mntr PCS CMYK",
        );
        // Abstract: data space is a PCS space.
        let abst = |space: &[u8; 4], pcs: &[u8; 4]| {
            with_pcs(
                p236_profile(
                    b"abst",
                    space,
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"A2B0", p236_mft2(3, 3)),
                    ],
                ),
                pcs,
            )
        };
        add(&abst(b"Lab ", b"Lab "), true, "pin: abst Lab to Lab");
        add(&abst(b"XYZ ", b"XYZ "), true, "pin: abst XYZ to XYZ");
        for (space, label) in [
            (b"RGB " as &[u8; 4], "abst RGB data space"),
            (b"GRAY", "abst GRAY data space"),
            (b"CMYK", "abst CMYK data space"),
        ] {
            add(&abst(space, b"XYZ "), false, label);
        }
        // Matrix/TRC model states PCSXYZ; LUT may
        // state PCSLAB.
        add(
            &with_pcs(p233_icc_profile(), b"Lab "),
            false,
            "matrix model PCS Lab",
        );
        add(&p233_icc_profile(), true, "pin: matrix model PCS XYZ");
        let lut = |space: &[u8; 4], pcs: &[u8; 4], inputs: u8| {
            with_pcs(
                p236_profile(
                    b"mntr",
                    space,
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"A2B0", p236_mft2(inputs, 3)),
                        (b"B2A0", p236_mft2(3, inputs)),
                    ],
                ),
                pcs,
            )
        };
        add(&lut(b"RGB ", b"Lab ", 3), true, "pin: LUT model PCS Lab");
        add(&lut(b"GRAY", b"Lab ", 1), true, "pin: gray LUT PCS Lab");
        let gray_trc = |pcs: &[u8; 4]| {
            with_pcs(
                p236_profile(
                    b"mntr",
                    b"GRAY",
                    &[
                        (b"desc", p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"wtpt", p234_d50()),
                        (b"kTRC", p236_curv0()),
                    ],
                ),
                pcs,
            )
        };
        add(&gray_trc(b"XYZ "), true, "pin: gray kTRC PCS XYZ");
        add(&gray_trc(b"Lab "), false, "gray kTRC PCS Lab");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC link PCS/abstract/matrix cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof248_png_exif_sensitivity_latitude() {
        // SensitivityType states 0 (unknown) through 7,
        // the ISO 12232 parameter combinations.
        // ISOSpeedLatitudeyyy/zzz are single positive
        // LONGs, as the other 0x883x sensitivity tags.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>], next: u32| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&next.to_le_bytes());
            d
        };
        let exif = |ifd0: Vec<u8>, extra: &[u8]| {
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd0);
            d.extend_from_slice(extra);
            d
        };
        let lg = |v: u32| v.to_le_bytes();
        let unit = |ty: u16| match ty {
            3 => 2,
            4 => 4,
            5 | 10 => 8,
            _ => 1,
        };
        let one = |tag: u16, ty: u16, value: &[u8]| {
            let entries = [(tag, ty, value.to_vec())];
            let mut at = 26 + 2 + 12 * entries.len() + 4;
            let mut built = Vec::new();
            let mut extra = Vec::new();
            for (tag, ty, value) in &entries {
                let count = value.len() as u32 / unit(*ty);
                if value.len() <= 4 {
                    let mut field = [0u8; 4];
                    field[..value.len()].copy_from_slice(value);
                    built.push(entry(*tag, *ty, count, field));
                } else {
                    built.push(entry(*tag, *ty, count, lg(at as u32)));
                    extra.extend_from_slice(value);
                    at += value.len();
                    if at % 2 != 0 {
                        extra.push(0);
                        at += 1;
                    }
                }
            }
            let mut d = ifd(&built, 0);
            d.extend_from_slice(&extra);
            rgb(exif(ifd(&[entry(0x8769, 4, 1, lg(26))], 0), &d))
        };
        for (value, label) in [
            (0u16, "pin: SensitivityType 0 unknown"),
            (1, "pin: SensitivityType 1 SOS"),
            (7, "pin: SensitivityType 7 all"),
        ] {
            add(&one(0x8830, 3, &value.to_le_bytes()), true, label);
        }
        add(
            &one(0x8830, 3, &8u16.to_le_bytes()),
            false,
            "SensitivityType 8",
        );
        for (tag, label) in [
            (0x8834u16, "pin: ISOSpeedLatitudeyyy positive LONG"),
            (0x8835, "pin: ISOSpeedLatitudezzz positive LONG"),
        ] {
            add(&one(tag, 4, &100u32.to_le_bytes()), true, label);
        }
        for (tag, ty, value, label) in [
            (
                0x8834u16,
                4u16,
                0u32.to_le_bytes().to_vec(),
                "ISOSpeedLatitudeyyy zero",
            ),
            (
                0x8835,
                4,
                0u32.to_le_bytes().to_vec(),
                "ISOSpeedLatitudezzz zero",
            ),
            (
                0x8834,
                3,
                100u16.to_le_bytes().to_vec(),
                "ISOSpeedLatitudeyyy SHORT",
            ),
            (
                0x8835,
                3,
                100u16.to_le_bytes().to_vec(),
                "ISOSpeedLatitudezzz SHORT",
            ),
            (
                0x8834,
                4,
                [100u32.to_le_bytes(), 200u32.to_le_bytes()].concat(),
                "ISOSpeedLatitudeyyy count two",
            ),
        ] {
            add(&one(tag, ty, &value), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf sensitivity/latitude cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof249_heif_icc_transform_direction_clot() {
        // A transform tag states its direction in its
        // element type: AToB and gamut tags carry a
        // lutAtoB (mAB) element, BToA and preview tags
        // a lutBtoA (mBA) element; lut8/lut16 (mft1/
        // mft2) state either direction by their channel
        // counts alone. A preview transform runs from
        // the PCS to the device space, so its channel
        // counts are PCS channels in, device channels
        // out (the reverse of AToB), as a gamut tag is
        // device channels in, one out. The output
        // colorant table (clot) is a colorantTableType
        // (clrt) element, as the input table (clrt) is.
        // Preview/gamut tags on this display profile
        // are pinned by proof250 (output profiles
        // only); the pins below state direction and
        // channel counts, on an output profile where
        // the tag is a preview/gamut tag.
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let base: Vec<(&[u8; 4], Vec<u8>)> = p236_joined(&[p236_base(), p236_matrix()]);
        let with = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = base.clone();
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p234_icc(&tags)
        };
        // An mAB/mBA element with only its B curves:
        // outputs many for mAB, inputs many for mBA.
        let lut = |kind: &'static [u8; 4], inputs: u8, outputs: u8| {
            let curves = if kind == b"mAB " { outputs } else { inputs };
            p235_lut(kind, inputs, outputs, &[(0, p235_curves(curves as usize))])
        };
        for (sig, element, label) in [
            (
                b"A2B0" as &'static [u8; 4],
                lut(b"mAB ", 3, 3),
                "pin: A2B0 mAB",
            ),
            (b"A2B1", lut(b"mAB ", 3, 3), "pin: A2B1 mAB"),
            (b"B2A0", lut(b"mBA ", 3, 3), "pin: B2A0 mBA"),
            (b"B2A2", lut(b"mBA ", 3, 3), "pin: B2A2 mBA"),
            (b"A2B0", p236_mft2(3, 3), "pin: A2B0 mft2"),
            (b"B2A0", p236_mft2(3, 3), "pin: B2A0 mft2"),
        ] {
            add(&with(sig, element), true, label);
        }
        for (sig, element, label) in [
            (b"A2B0" as &'static [u8; 4], lut(b"mBA ", 3, 3), "A2B0 mBA"),
            (b"A2B1", lut(b"mBA ", 3, 3), "A2B1 mBA"),
            (b"A2B2", lut(b"mBA ", 3, 3), "A2B2 mBA"),
            (b"B2A0", lut(b"mAB ", 3, 3), "B2A0 mAB"),
            (b"B2A1", lut(b"mAB ", 3, 3), "B2A1 mAB"),
            (b"B2A2", lut(b"mAB ", 3, 3), "B2A2 mAB"),
            (b"gamt", lut(b"mBA ", 3, 1), "gamt mBA"),
            (b"pre0", lut(b"mAB ", 3, 3), "pre0 mAB"),
            (b"pre1", lut(b"mAB ", 3, 3), "pre1 mAB"),
            (b"pre2", lut(b"mAB ", 3, 3), "pre2 mAB"),
        ] {
            add(&with(sig, element), false, label);
        }
        // Preview/gamut channel counts on a CMYK output
        // profile, where the directions differ.
        let prtr = |sig: &'static [u8; 4], element: Vec<u8>| {
            let mut tags = p236_joined(&[
                p236_base(),
                vec![
                    (b"A2B0" as &'static [u8; 4], p236_mft2(4, 3)),
                    (b"B2A0", p236_mft2(3, 4)),
                    (b"gamt", p236_mft2(4, 1)),
                ],
            ]);
            tags.retain(|(s, _)| *s != sig);
            tags.push((sig, element));
            p236_profile(b"prtr", b"CMYK", &tags)
        };
        for (sig, element, label) in [
            (
                b"pre0" as &'static [u8; 4],
                p236_mft2(3, 4),
                "pin: CMYK pre0 PCS to device mft2",
            ),
            (b"pre0", lut(b"mBA ", 3, 4), "pin: CMYK pre0 mBA"),
            (b"gamt", lut(b"mAB ", 4, 1), "pin: CMYK gamt mAB"),
        ] {
            add(&prtr(sig, element), true, label);
        }
        for (sig, element, label) in [
            (
                b"pre0" as &'static [u8; 4],
                p236_mft2(4, 3),
                "CMYK pre0 device to PCS channels",
            ),
            (b"pre0", p236_mft2(3, 3), "CMYK pre0 three outputs"),
            (
                b"pre0",
                lut(b"mBA ", 4, 3),
                "CMYK pre0 mBA reversed channels",
            ),
            (b"gamt", lut(b"mBA ", 4, 1), "CMYK gamt mBA"),
        ] {
            add(&prtr(sig, element), false, label);
        }
        // clot: a clrt element, distinct non-empty
        // 32-byte names with PCS values, as clrt.
        let clrt = |kind: &[u8; 4], names: &[&[u8]]| {
            let mut e = kind.to_vec();
            e.extend_from_slice(&[0; 4]);
            e.extend_from_slice(&(names.len() as u32).to_be_bytes());
            for name in names {
                let mut field = [0u8; 32];
                field[..name.len()].copy_from_slice(name);
                e.extend_from_slice(&field);
                e.extend_from_slice(&[0; 6]);
            }
            e
        };
        add(
            &with(b"clot", clrt(b"clrt", &[b"cyan", b"magenta"])),
            true,
            "pin: clot clrt element",
        );
        add(
            &with(b"clot", clrt(b"clot", &[b"cyan"])),
            false,
            "clot element kind clot",
        );
        add(
            &with(b"clot", clrt(b"clrt", &[b"cyan", b"cyan"])),
            false,
            "clot duplicate name",
        );
        add(
            &with(b"clot", clrt(b"clrt", &[b""])),
            false,
            "clot empty name",
        );
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC transform-direction/clot cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof249_png_exif_sensing_method() {
        // SensingMethod states only its assigned
        // values: 1 not defined, 2 one-chip, 3 two-chip,
        // 4 three-chip, 5 colour-sequential area,
        // 7 trilinear, 8 colour-sequential linear.
        // Value 6 is unassigned, as the gaps already
        // pinned in LightSource. The ordering of
        // ISOSpeedLatitudeyyy/zzz and any required
        // pairing of SensitivityType with the parameter
        // tags it names stay unpinned: a stated type
        // alone is already pinned valid (proof241/248).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |value: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from(
                    "image/heic",
                    &p226_heic(&p232_keys_ilst(&[], &p232_data(14, 0, 0, value)), ok),
                )
                .is_some(),
                want,
                label,
            ));
        };
        let rgb_idat = (b"IDAT" as &[u8; 4], zlib(&[0, 1, 2, 3]));
        let rgb = |exif_data: Vec<u8>| {
            p234_png(&[
                (b"IHDR", p234_ihdr(1, 1, 8, 2)),
                (b"eXIf", exif_data),
                rgb_idat.clone(),
                (b"IEND", Vec::new()),
            ])
        };
        let entry = |tag: u16, ty: u16, count: u32, field: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&ty.to_le_bytes());
            e.extend_from_slice(&count.to_le_bytes());
            e.extend_from_slice(&field);
            e
        };
        let ifd = |entries: &[Vec<u8>]| {
            let mut d = (entries.len() as u16).to_le_bytes().to_vec();
            for e in entries {
                d.extend_from_slice(e);
            }
            d.extend_from_slice(&0u32.to_le_bytes());
            d
        };
        let one = |tag: u16, value: u16| {
            let mut field = [0u8; 4];
            field[..2].copy_from_slice(&value.to_le_bytes());
            let mut d = b"II*\0".to_vec();
            d.extend_from_slice(&8u32.to_le_bytes());
            d.extend_from_slice(&ifd(&[entry(0x8769, 4, 1, 26u32.to_le_bytes())]));
            d.extend_from_slice(&ifd(&[entry(tag, 3, 1, field)]));
            rgb(d)
        };
        for (value, label) in [
            (1u16, "pin: SensingMethod 1 not defined"),
            (2, "pin: SensingMethod 2 one-chip"),
            (5, "pin: SensingMethod 5 colour-sequential area"),
            (7, "pin: SensingMethod 7 trilinear"),
            (8, "pin: SensingMethod 8 colour-sequential linear"),
        ] {
            add(&one(0xA217, value), true, label);
        }
        for (value, label) in [
            (0u16, "SensingMethod 0"),
            (6, "SensingMethod 6 unassigned"),
            (9, "SensingMethod 9"),
        ] {
            add(&one(0xA217, value), false, label);
        }
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "PNG eXIf SensingMethod cases wrong: {bad:?}"
        );
    }

    #[test]
    fn proof250_heif_icc_preview_gamut_class_abstract_pcs() {
        // The gamut and preview tags are output-profile
        // tags: a gamut tag states whether a device
        // colour is in the output gamut, and a preview
        // transform previews the output device from the
        // PCS, so neither states anything on an input,
        // display, colour-space, device-link, abstract,
        // or named-colour profile. An abstract profile
        // transforms PCS to PCS, so its data colour
        // space is its PCS (both PCSXYZ or both PCSLAB),
        // not the other PCS. SensitivityType already
        // states exactly its assigned values 0..=7, and
        // any required pairing with the parameter tags
        // it names stays unpinned (proof249).
        let ok: &[(u16, u16, u16, &[(u32, u32)])] = &[(1, 0, 0, &[(u32::MAX, 9)])];
        let items = [
            (1u16, b"hvc1" as &[u8; 4], 0u8),
            (2, b"hvc1", 0),
            (3, b"Exif", 1),
        ];
        let build = |profile: &[u8]| {
            let mut props = ispe(640, 480);
            props.extend_from_slice(&p233_colr(b"prof", profile));
            p_heic(&items, None, None, &[], &props, &[], Some(ok), b"hevc-data")
        };
        let mut cases: Vec<(bool, bool, &str)> = Vec::new();
        let mut add = |profile: &[u8], want: bool, label: &'static str| {
            cases.push((
                cover_from("image/heic", &build(profile)).is_some(),
                want,
                label,
            ));
        };
        let base = p236_base();
        let lut = vec![
            (b"A2B0" as &[u8; 4], p236_mft2(3, 3)),
            (b"B2A0", p236_mft2(3, 3)),
        ];
        let gamt = (b"gamt" as &[u8; 4], p236_mft2(3, 1));
        let pre = |sig: &'static [u8; 4]| (sig, p236_mft2(3, 3));
        let classed = |class: &[u8; 4], parts: &[Vec<(&'static [u8; 4], Vec<u8>)>]| {
            p236_profile(class, b"RGB ", &p236_joined(parts))
        };
        // Pins: an output profile carries gamut and
        // preview tags; a display profile without them
        // and abstract profiles whose data space is
        // their PCS are exact.
        add(
            &classed(
                b"prtr",
                &[base.clone(), lut.clone(), vec![gamt.clone(), pre(b"pre0")]],
            ),
            true,
            "pin: prtr gamt+pre0",
        );
        add(
            &classed(
                b"prtr",
                &[
                    base.clone(),
                    lut.clone(),
                    vec![
                        gamt.clone(),
                        (b"pre1", p235_lut(b"mBA ", 3, 3, &[(0, p235_curves(3))])),
                    ],
                ],
            ),
            true,
            "pin: prtr pre1 mBA",
        );
        add(
            &classed(
                b"prtr",
                &[base.clone(), lut.clone(), vec![gamt.clone(), pre(b"pre2")]],
            ),
            true,
            "pin: prtr pre2",
        );
        add(
            &classed(b"mntr", &[base.clone(), p236_matrix()]),
            true,
            "pin: mntr matrix, no gamt/preview",
        );
        let abst = |space: &[u8; 4], pcs: &[u8; 4]| {
            let mut p = p236_profile(
                b"abst",
                space,
                &[
                    (b"desc", p234_mluc()),
                    (b"wtpt", p234_d50()),
                    (b"cprt", p234_mluc()),
                    (b"A2B0", p236_mft2(3, 3)),
                ],
            );
            p[20..24].copy_from_slice(pcs);
            p
        };
        add(&abst(b"XYZ ", b"XYZ "), true, "pin: abst XYZ data, XYZ PCS");
        add(&abst(b"Lab ", b"Lab "), true, "pin: abst Lab data, Lab PCS");
        // Gamut/preview tags on non-output classes.
        for (profile, label) in [
            (
                classed(b"mntr", &[base.clone(), p236_matrix(), vec![gamt.clone()]]),
                "mntr gamt",
            ),
            (
                classed(b"mntr", &[base.clone(), p236_matrix(), vec![pre(b"pre0")]]),
                "mntr pre0",
            ),
            (
                classed(b"scnr", &[base.clone(), vec![lut[0].clone(), gamt.clone()]]),
                "scnr gamt",
            ),
            (
                classed(b"scnr", &[base.clone(), vec![lut[0].clone(), pre(b"pre1")]]),
                "scnr pre1",
            ),
            (
                classed(b"spac", &[base.clone(), lut.clone(), vec![gamt.clone()]]),
                "spac gamt",
            ),
            (
                classed(b"spac", &[base.clone(), lut.clone(), vec![pre(b"pre2")]]),
                "spac pre2",
            ),
            (
                classed(
                    b"link",
                    &[vec![
                        (b"desc" as &[u8; 4], p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"A2B0", p236_mft2(3, 3)),
                        (b"pseq", p236_pseq()),
                        gamt.clone(),
                    ]],
                ),
                "link gamt",
            ),
            (
                classed(
                    b"link",
                    &[vec![
                        (b"desc" as &[u8; 4], p234_mluc()),
                        (b"cprt", p234_mluc()),
                        (b"A2B0", p236_mft2(3, 3)),
                        (b"pseq", p236_pseq()),
                        pre(b"pre0"),
                    ]],
                ),
                "link pre0",
            ),
            (
                classed(
                    b"nmcl",
                    &[
                        base.clone(),
                        vec![(b"ncl2" as &[u8; 4], p236_ncl2()), gamt.clone()],
                    ],
                ),
                "nmcl gamt",
            ),
            (
                classed(
                    b"nmcl",
                    &[base, vec![(b"ncl2" as &[u8; 4], p236_ncl2()), pre(b"pre0")]],
                ),
                "nmcl pre0",
            ),
        ] {
            add(&profile, false, label);
        }
        // Direction pins on an output profile, where
        // the class rule does not decide them.
        add(
            &classed(
                b"prtr",
                &[
                    p236_base(),
                    lut.clone(),
                    vec![
                        gamt.clone(),
                        (b"pre0", p235_lut(b"mAB ", 3, 3, &[(0, p235_curves(3))])),
                    ],
                ],
            ),
            false,
            "pin: prtr pre0 mAB direction",
        );
        add(
            &classed(
                b"prtr",
                &[
                    p236_base(),
                    lut,
                    vec![(b"gamt", p235_lut(b"mBA ", 3, 1, &[(0, p235_curves(3))]))],
                ],
            ),
            false,
            "pin: prtr gamt mBA direction",
        );
        // Abstract data space is the other PCS.
        add(&abst(b"Lab ", b"XYZ "), false, "abst Lab data, XYZ PCS");
        add(&abst(b"XYZ ", b"Lab "), false, "abst XYZ data, Lab PCS");
        let bad: Vec<&str> = cases
            .iter()
            .filter(|(got, want, _)| got != want)
            .map(|(_, _, label)| *label)
            .collect();
        assert!(
            bad.is_empty(),
            "ICC preview/gamut class + abstract PCS cases wrong: {bad:?}"
        );
    }
}
