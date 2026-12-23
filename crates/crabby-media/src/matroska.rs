//! Matroska/WebM (EBML) container probe, pure Rust.
//!
//! What is real here: a defensive EBML walk of the metadata
//! level of a Matroska (`.mkv`/`.mka`/`.mks`) or WebM (`.webm`)
//! file — the EBML header (`DocType` must be `matroska` or
//! `webm`), the Segment, an optional SeekHead (followed for
//! Info/Tracks/Chapters the linear scan did not reach), Info
//! (`TimestampScale`, `Duration`, `Title`, `MuxingApp`,
//! `WritingApp`), Tracks (per-track number/type/`CodecID`/
//! language/name/default/forced/hearing-impaired flags, video
//! pixel dimensions, audio sampling rate/channels/bit depth),
//! Chapters (the default/first-visible edition's count,
//! titles, start times), and the first
//! Cluster's `Timestamp` when present.
//! [`extract_subtitle_cues`] additionally walks every Cluster's
//! `SimpleBlock`/`BlockGroup` children and extracts timed cues
//! from embedded text subtitle tracks (`S_TEXT/UTF8`,
//! `S_TEXT/WEBVTT`, `S_TEXT/ASS`/`S_TEXT/SSA` and the legacy
//! `S_ASS`/`S_SSA`), including Xiph, fixed-size and EBML
//! lacing. Other subtitle codecs (bitmap PGS/VobSub/DVB,
//! Kate...) are reported as skipped with a reason, never
//! half-decoded. [`extract_frames`] demuxes video/audio block
//! payloads into a frame index (ranges into the buffer) for
//! the decoders in [`crate::video`]; codecs without a decoder
//! (VP8/VP9/AV1/HEVC inter-frame, Opus...) stay indexed-only
//! and are named as such there.
//!
//! Robustness rules, same spirit as the rest of the crate:
//! every read is bounds-checked, element sizes are capped,
//! unknown-size elements are accepted only where the Matroska
//! spec allows them (Segment and Cluster), a Segment/Cluster
//! that extends past the buffer is clamped (so a head-window
//! probe of a large file still yields its metadata, which
//! writers place before the first Cluster), and malformed
//! input returns an error — never a panic, never a giant
//! allocation. Metadata elements (Info/Tracks/Chapters/
//! SeekHead) that claim bytes past the buffer are an error,
//! not silently half-parsed.

use std::fmt;

/// EBML magic: the ID of the EBML header element.
pub const EBML_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];

/// Hard caps so a corrupt header cannot force unbounded work.
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: u64 = 64 * 1024;
const MAX_TRACKS: usize = 1024;
const MAX_CHAPTERS: usize = 10_000;
const MAX_SEEK_ENTRIES: usize = 64;
const MAX_ELEMENTS: usize = 100_000;
const MAX_CHAPTER_DEPTH: usize = 4;
/// Children scanned inside the first Cluster while looking for
/// its Timestamp (writers put it first; blocks end the search).
const MAX_CLUSTER_SCAN: usize = 128;
/// Element budget for a full cluster walk (a feature film has
/// hundreds of thousands of blocks; the probe budget above is
/// for the metadata head only).
const MAX_EXTRACTION_ELEMENTS: usize = 20_000_000;
/// Per-track CodecPrivate cap (ASS script headers and Vorbis
/// setup are the large legitimate cases).
const MAX_CODEC_PRIVATE_BYTES: usize = 1024 * 1024;
/// Aggregate retained CodecPrivate across all tracks, so a
/// thousand planted tracks cannot retain a gigabyte.
const MAX_CODEC_PRIVATE_TOTAL: usize = 8 * 1024 * 1024;
/// One subtitle frame's text; ASS lines are far below this.
const MAX_CUE_BYTES: usize = 64 * 1024;
const MAX_CUES: usize = 200_000;

// Element IDs (marker bits kept, as stored in the file).
mod id {
    pub const EBML: u32 = 0x1A45_DFA3;
    pub const DOC_TYPE: u32 = 0x4282;
    pub const DOC_TYPE_VERSION: u32 = 0x4287;
    pub const DOC_TYPE_READ_VERSION: u32 = 0x4285;
    pub const SEGMENT: u32 = 0x1853_8067;
    pub const SEEK_HEAD: u32 = 0x114D_9B74;
    pub const SEEK: u32 = 0x4DBB;
    pub const SEEK_ID: u32 = 0x53AB;
    pub const SEEK_POSITION: u32 = 0x53AC;
    pub const INFO: u32 = 0x1549_A966;
    pub const TIMESTAMP_SCALE: u32 = 0x2AD7_B1;
    pub const DURATION: u32 = 0x4489;
    pub const TITLE: u32 = 0x7BA9;
    pub const MUXING_APP: u32 = 0x4D80;
    pub const WRITING_APP: u32 = 0x5741;
    pub const TRACKS: u32 = 0x1654_AE6B;
    pub const TRACK_ENTRY: u32 = 0xAE;
    pub const TRACK_NUMBER: u32 = 0xD7;
    pub const TRACK_UID: u32 = 0x73C5;
    pub const TRACK_TYPE: u32 = 0x83;
    pub const FLAG_ENABLED: u32 = 0xB9;
    pub const FLAG_DEFAULT: u32 = 0x88;
    pub const FLAG_FORCED: u32 = 0x55AA;
    pub const FLAG_HEARING_IMPAIRED: u32 = 0x55AB;
    pub const NAME: u32 = 0x536E;
    pub const LANGUAGE: u32 = 0x22B5_9C;
    pub const LANGUAGE_BCP47: u32 = 0x22B5_9D;
    pub const CODEC_ID: u32 = 0x86;
    pub const CODEC_NAME: u32 = 0x2586_88;
    pub const DEFAULT_DURATION: u32 = 0x23E3_83;
    pub const VIDEO: u32 = 0xE0;
    pub const PIXEL_WIDTH: u32 = 0xB0;
    pub const PIXEL_HEIGHT: u32 = 0xBA;
    pub const DISPLAY_WIDTH: u32 = 0x54B0;
    pub const DISPLAY_HEIGHT: u32 = 0x54BA;
    pub const AUDIO: u32 = 0xE1;
    pub const SAMPLING_FREQUENCY: u32 = 0xB5;
    pub const CHANNELS: u32 = 0x9F;
    pub const BIT_DEPTH: u32 = 0x6264;
    pub const CHAPTERS: u32 = 0x1043_A770;
    pub const EDITION_ENTRY: u32 = 0x45B9;
    pub const EDITION_FLAG_HIDDEN: u32 = 0x45BD;
    pub const EDITION_FLAG_DEFAULT: u32 = 0x45DB;
    pub const CHAPTER_ATOM: u32 = 0xB6;
    pub const CHAPTER_TIME_START: u32 = 0x91;
    pub const CHAPTER_FLAG_HIDDEN: u32 = 0x98;
    pub const CHAPTER_FLAG_ENABLED: u32 = 0x4598;
    pub const CHAPTER_DISPLAY: u32 = 0x80;
    pub const CHAP_STRING: u32 = 0x85;
    pub const CLUSTER: u32 = 0x1F43_B675;
    pub const CLUSTER_TIMESTAMP: u32 = 0xE7;
    pub const SIMPLE_BLOCK: u32 = 0xA3;
    pub const BLOCK_GROUP: u32 = 0xA0;
    pub const BLOCK: u32 = 0xA1;
    pub const BLOCK_DURATION: u32 = 0x9B;
    pub const CODEC_PRIVATE: u32 = 0x63A2;
    pub const POSITION: u32 = 0xA7;
    pub const PREV_SIZE: u32 = 0xAB;
    pub const SILENT_TRACKS: u32 = 0x5854;
    pub const VOID: u32 = 0xEC;
    pub const CRC32: u32 = 0xBF;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatroskaError {
    /// Corrupt/truncated input.
    Invalid(String),
    /// Recognized EBML, but not a Matroska/WebM document.
    Unsupported(String),
}

impl fmt::Display for MatroskaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MatroskaError::Invalid(m) => write!(f, "invalid Matroska/WebM: {m}"),
            MatroskaError::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}
impl std::error::Error for MatroskaError {}

type Result<T> = std::result::Result<T, MatroskaError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(MatroskaError::Invalid(msg.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocType {
    Matroska,
    WebM,
}

impl DocType {
    pub fn label(self) -> &'static str {
        match self {
            DocType::Matroska => "Matroska",
            DocType::WebM => "WebM",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackKind {
    Video,
    Audio,
    Subtitle,
    Complex,
    Logo,
    Buttons,
    Control,
    Other(u64),
}

impl TrackKind {
    fn from_raw(raw: u64) -> Self {
        match raw {
            1 => TrackKind::Video,
            2 => TrackKind::Audio,
            17 => TrackKind::Subtitle,
            3 => TrackKind::Complex,
            16 => TrackKind::Logo,
            18 => TrackKind::Buttons,
            32 => TrackKind::Control,
            other => TrackKind::Other(other),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            TrackKind::Video => "video",
            TrackKind::Audio => "audio",
            TrackKind::Subtitle => "subtitle",
            TrackKind::Complex => "complex",
            TrackKind::Logo => "logo",
            TrackKind::Buttons => "buttons",
            TrackKind::Control => "control",
            TrackKind::Other(_) => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoTrackInfo {
    pub pixel_width: u64,
    pub pixel_height: u64,
    pub display_width: Option<u64>,
    pub display_height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AudioTrackInfo {
    pub sampling_rate: f64,
    /// Spec default is 1 when the element is absent.
    pub channels: u64,
    pub bit_depth: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaTrack {
    pub number: u64,
    pub uid: Option<u64>,
    pub kind: TrackKind,
    /// Raw `CodecID`, e.g. `V_MPEG4/ISO/AVC`, `A_AAC`,
    /// `S_TEXT/UTF8`. Empty when the element is absent.
    pub codec_id: String,
    pub codec_name: Option<String>,
    pub name: Option<String>,
    /// ISO 639-2 code; spec default `eng` when absent.
    pub language: String,
    pub language_bcp47: Option<String>,
    pub enabled: bool,
    pub default: bool,
    pub forced: bool,
    pub hearing_impaired: bool,
    /// Nanoseconds per frame/sample when the writer stored it.
    pub default_duration_ns: Option<u64>,
    /// Raw `CodecPrivate`: ASS/SSA script header, AAC
    /// AudioSpecificConfig, FLAC STREAMINFO, Vorbis headers,
    /// avcC for H.264... Retained under per-track and
    /// aggregate caps; `None` when absent or over cap (the
    /// decoder then names the missing configuration instead
    /// of guessing).
    pub codec_private: Option<Vec<u8>>,
    pub video: Option<VideoTrackInfo>,
    pub audio: Option<AudioTrackInfo>,
}

impl MatroskaTrack {
    /// Human codec label (`H.264`, `AAC`, ...), falling back to
    /// the raw `CodecID` for codecs without a friendly name.
    pub fn codec_label(&self) -> String {
        codec_label(&self.codec_id)
    }

    /// Frames per second implied by `DefaultDuration`, when
    /// present and plausible.
    pub fn fps(&self) -> Option<f64> {
        let ns = self.default_duration_ns?;
        if ns == 0 {
            return None;
        }
        let fps = 1_000_000_000.0 / ns as f64;
        (fps.is_finite() && fps > 0.0 && fps <= 1000.0).then_some(fps)
    }

    /// One-line description for probe output and the UI, e.g.
    /// `Track 3: subtitle SubRip text (S_TEXT/UTF8), eng, forced`.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "Track {}: {} {}",
            self.number,
            self.kind.label(),
            self.codec_label()
        );
        if !self.codec_id.is_empty() && self.codec_label() != self.codec_id {
            out.push_str(&format!(" ({})", self.codec_id));
        }
        match self.kind {
            TrackKind::Video => {
                if let Some(v) = &self.video {
                    out.push_str(&format!(", {}x{}", v.pixel_width, v.pixel_height));
                }
                if let Some(fps) = self.fps() {
                    out.push_str(&format!(", {fps:.2} fps"));
                }
            }
            TrackKind::Audio => {
                if let Some(a) = &self.audio {
                    out.push_str(&format!(
                        ", {} Hz, {} ch",
                        a.sampling_rate.round() as u64,
                        a.channels
                    ));
                    if let Some(bits) = a.bit_depth {
                        out.push_str(&format!(", {bits}-bit"));
                    }
                }
            }
            _ => {}
        }
        let lang = self
            .language_bcp47
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.language);
        if !lang.is_empty() && self.kind != TrackKind::Video {
            out.push_str(&format!(", {lang}"));
        }
        if let Some(name) = self.name.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!(", \"{name}\""));
        }
        if self.forced {
            out.push_str(", forced");
        }
        if self.hearing_impaired {
            out.push_str(", hearing impaired");
        }
        if self.default {
            out.push_str(", default");
        }
        if !self.enabled {
            out.push_str(", disabled");
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Chapter {
    pub title: Option<String>,
    pub start_ticks: u64,
    /// `start_ticks` converted with the file's TimestampScale.
    pub start_secs: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaInfo {
    pub doc_type: DocType,
    pub doc_type_version: Option<u64>,
    pub doc_type_read_version: Option<u64>,
    /// Nanoseconds per timestamp tick (spec default 1,000,000).
    pub timestamp_scale_ns: u64,
    /// Raw `Duration` element, in timestamp ticks.
    pub duration_ticks: Option<f64>,
    /// `duration_ticks * timestamp_scale_ns / 1e9`, when the
    /// writer stored a usable Duration.
    pub duration_secs: Option<f64>,
    pub title: Option<String>,
    pub muxing_app: Option<String>,
    pub writing_app: Option<String>,
    pub tracks: Vec<MatroskaTrack>,
    pub chapters: Vec<Chapter>,
    /// A SeekHead element was present (entries are followed
    /// for metadata the linear scan did not reach).
    pub seek_head_present: bool,
    /// First Cluster `Timestamp`, converted to seconds, when a
    /// Cluster with a Timestamp was found. `None` also when
    /// the buffer ends before any Cluster (head-window probe).
    pub first_cluster_timestamp_secs: Option<f64>,
}

impl MatroskaInfo {
    pub fn first_video_track(&self) -> Option<&MatroskaTrack> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Video)
    }
    pub fn first_audio_track(&self) -> Option<&MatroskaTrack> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Audio)
    }
    pub fn subtitle_tracks(&self) -> impl Iterator<Item = &MatroskaTrack> {
        self.tracks.iter().filter(|t| t.kind == TrackKind::Subtitle)
    }

    /// Probe/UI summary lines: container + duration, one line
    /// per track, chapter count. Formatting only; the caller
    /// adds the honest decode-status line.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut head = self.doc_type.label().to_string();
        if let Some(title) = self.title.as_deref().filter(|s| !s.is_empty()) {
            head.push_str(&format!(" \"{title}\""));
        }
        match self.duration_secs {
            Some(secs) => head.push_str(&format!(", duration {}", format_hms(secs))),
            None => head.push_str(", duration unknown"),
        }
        head.push_str(&format!(", {} track(s)", self.tracks.len()));
        lines.push(head);
        for track in &self.tracks {
            lines.push(track.describe());
        }
        if !self.chapters.is_empty() {
            let first = self.chapters[0]
                .title
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|t| format!(" (first: \"{t}\")"))
                .unwrap_or_default();
            lines.push(format!("{} chapter(s){first}", self.chapters.len()));
        }
        lines
    }
}

fn format_hms(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "--:--".to_string();
    }
    let total = secs.round() as u64;
    let (h, m, s) = (total / 3600, (total % 3600) / 60, total % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// Friendly label for a Matroska `CodecID`. Unknown IDs are
/// returned as-is; an empty ID reads `unknown codec`.
pub fn codec_label(codec_id: &str) -> String {
    let label = match codec_id {
        "" => "unknown codec",
        "V_MPEG4/ISO/AVC" => "H.264",
        "V_MPEGH/ISO/HEVC" => "HEVC/H.265",
        "V_MPEG4/ISO/SP" | "V_MPEG4/ISO/ASP" => "MPEG-4 Part 2",
        "V_MPEG1" => "MPEG-1 video",
        "V_MPEG2" => "MPEG-2 video",
        "V_VP8" => "VP8",
        "V_VP9" => "VP9",
        "V_AV1" => "AV1",
        "V_THEORA" => "Theora",
        "V_REAL/RV10" | "V_REAL/RV20" | "V_REAL/RV30" | "V_REAL/RV40" => "RealVideo",
        "V_MS/VFW/FOURCC" => "Video for Windows",
        "V_UNCOMPRESSED" => "Uncompressed video",
        "V_MJPEG" => "Motion JPEG",
        "V_FFV1" => "FFV1",
        "V_PRORES" => "Apple ProRes",
        "A_AAC" | "A_AAC/MPEG2/LC" | "A_AAC/MPEG4/LC" | "A_AAC/MPEG4/LC/SBR"
        | "A_AAC/MPEG4/LTP" | "A_AAC/MPEG4/MAIN" | "A_AAC/MPEG4/SSR" => "AAC",
        "A_MPEG/L3" => "MP3",
        "A_MPEG/L2" => "MP2",
        "A_MPEG/L1" => "MP1",
        "A_VORBIS" => "Vorbis",
        "A_OPUS" => "Opus",
        "A_FLAC" => "FLAC",
        "A_AC3" => "AC-3",
        "A_EAC3" => "E-AC-3",
        "A_DTS" => "DTS",
        "A_TRUEHD" => "Dolby TrueHD",
        "A_PCM/INT/LIT" | "A_PCM/INT/BIG" => "PCM",
        "A_PCM/FLOAT/IEEE" => "PCM float",
        "A_MS/ACM" => "ACM audio",
        "A_ALAC" => "ALAC",
        "S_TEXT/UTF8" => "SubRip text",
        "S_TEXT/ASS" | "S_ASS" => "ASS subtitles",
        "S_TEXT/SSA" | "S_SSA" => "SSA subtitles",
        "S_TEXT/WEBVTT" => "WebVTT subtitles",
        "S_VOBSUB" => "VobSub subtitles",
        "S_HDMV/PGS" => "PGS subtitles",
        "S_DVBSUB" => "DVB subtitles",
        "S_KATE" => "Kate subtitles",
        other => return other.to_string(),
    };
    label.to_string()
}

/// True when the leading bytes are the EBML magic. Note this
/// only proves EBML, not Matroska/WebM — [`parse_matroska`]
/// checks the DocType.
pub fn looks_like_ebml(head: &[u8]) -> bool {
    head.len() >= 4 && head[..4] == EBML_MAGIC
}

// ------------------------------------------------------------------
// EBML primitive readers
// ------------------------------------------------------------------

/// One element header: ID, payload size (`None` = unknown size,
/// all data bits set), and where the payload starts.
struct Header {
    id: u32,
    size: Option<u64>,
    body_start: usize,
}

struct Parser<'a> {
    data: &'a [u8],
    elements_seen: usize,
    max_elements: usize,
}

impl<'a> Parser<'a> {
    fn count_element(&mut self) -> Result<()> {
        self.elements_seen += 1;
        if self.elements_seen > self.max_elements {
            return invalid("too many EBML elements");
        }
        Ok(())
    }

    /// Read an element header at `pos`, not reading past `end`.
    fn header(&mut self, pos: usize, end: usize) -> Result<Header> {
        self.count_element()?;
        let first = *self
            .data
            .get(pos)
            .filter(|_| pos < end)
            .ok_or_else(|| MatroskaError::Invalid("truncated element ID".into()))?;
        if first == 0 {
            return invalid("element ID starts with a zero byte");
        }
        let id_width = first.leading_zeros() as usize + 1;
        if id_width > 4 {
            return invalid(format!("element ID width {id_width} exceeds 4 bytes"));
        }
        let id_end = pos
            .checked_add(id_width)
            .filter(|&e| e <= end && e <= self.data.len())
            .ok_or_else(|| MatroskaError::Invalid("truncated element ID".into()))?;
        let mut id_val: u32 = 0;
        for &b in &self.data[pos..id_end] {
            id_val = (id_val << 8) | b as u32;
        }
        let size_first = *self
            .data
            .get(id_end)
            .filter(|_| id_end < end)
            .ok_or_else(|| MatroskaError::Invalid("truncated element size".into()))?;
        if size_first == 0 {
            return invalid("element size starts with a zero byte");
        }
        let size_width = size_first.leading_zeros() as usize + 1;
        // size_first != 0, so width is 1..=8.
        let body_start = id_end
            .checked_add(size_width)
            .filter(|&e| e <= end && e <= self.data.len())
            .ok_or_else(|| MatroskaError::Invalid("truncated element size".into()))?;
        let mut value: u64 = (size_first as u64) & (0xFFu64 >> size_width);
        for &b in &self.data[id_end + 1..body_start] {
            value = (value << 8) | b as u64;
        }
        let unknown = value == (1u64 << (7 * size_width)) - 1;
        Ok(Header {
            id: id_val,
            size: if unknown { None } else { Some(value) },
            body_start,
        })
    }

    /// Payload end for a known-size element, checked against
    /// the parent's end and the buffer.
    fn body_end(&self, header: &Header, parent_end: usize) -> Result<usize> {
        let size = header.size.ok_or_else(|| {
            MatroskaError::Invalid("unknown-size element not allowed here".into())
        })?;
        let end = header
            .body_start
            .checked_add(size as usize)
            .filter(|&e| e <= parent_end && e <= self.data.len())
            .ok_or_else(|| {
                MatroskaError::Invalid(format!(
                    "element {:#x} size {size} extends past its parent or the buffer",
                    header.id
                ))
            })?;
        Ok(end)
    }

    fn uint(&self, start: usize, end: usize) -> Result<u64> {
        let len = end - start;
        if len > 8 {
            return invalid(format!("unsigned integer element is {len} bytes (max 8)"));
        }
        let mut value: u64 = 0;
        for &b in &self.data[start..end] {
            value = (value << 8) | b as u64;
        }
        Ok(value)
    }

    fn float(&self, start: usize, end: usize) -> Result<f64> {
        match end - start {
            0 => Ok(0.0),
            4 => Ok(f32::from_be_bytes([
                self.data[start],
                self.data[start + 1],
                self.data[start + 2],
                self.data[start + 3],
            ]) as f64),
            8 => {
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&self.data[start..end]);
                Ok(f64::from_be_bytes(bytes))
            }
            n => invalid(format!("float element is {n} bytes (must be 0, 4 or 8)")),
        }
    }

    fn string(&self, start: usize, end: usize) -> Result<String> {
        if (end - start) as u64 > MAX_STRING_BYTES {
            return invalid(format!(
                "string element is {} bytes (cap {MAX_STRING_BYTES})",
                end - start
            ));
        }
        let raw = &self.data[start..end];
        let raw = match raw.iter().rposition(|&b| b != 0) {
            Some(last) => &raw[..=last],
            None => &raw[..0],
        };
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    /// Iterate the children of a master element body
    /// `[start, end)`, calling `f` with each child header and
    /// its checked payload range. Unknown-size children are an
    /// error here (only Segment/Cluster may be unknown-size,
    /// and those are walked by the top-level scan).
    fn children(
        &mut self,
        start: usize,
        end: usize,
        mut f: impl FnMut(&mut Parser<'a>, u32, usize, usize) -> Result<()>,
    ) -> Result<()> {
        let mut pos = start;
        while pos < end {
            let header = self.header(pos, end)?;
            let child_end = self.body_end(&header, end)?;
            f(self, header.id, header.body_start, child_end)?;
            pos = child_end;
        }
        Ok(())
    }
}

// ------------------------------------------------------------------
// Document walk
// ------------------------------------------------------------------

/// Mutable accumulation while walking; converted to
/// [`MatroskaInfo`] once the TimestampScale is known.
#[derive(Default)]
struct Accum {
    doc_type: Option<DocType>,
    doc_type_version: Option<u64>,
    doc_type_read_version: Option<u64>,
    timestamp_scale_ns: Option<u64>,
    duration_ticks: Option<f64>,
    title: Option<String>,
    muxing_app: Option<String>,
    writing_app: Option<String>,
    tracks: Vec<MatroskaTrack>,
    codec_private_bytes: usize,
    chapters: Vec<(Option<String>, u64)>,
    seek_head_present: bool,
    seek_entries: Vec<(u32, u64)>,
    first_cluster_ticks: Option<u64>,
    saw_info: bool,
    saw_tracks: bool,
    saw_chapters: bool,
}

/// Parse the metadata level of a Matroska/WebM file (or a head
/// window of one). See the module docs for what is and is not
/// claimed.
pub fn parse_matroska(data: &[u8]) -> Result<MatroskaInfo> {
    if !looks_like_ebml(data) {
        return invalid("not an EBML file (missing 1A 45 DF A3 magic)");
    }
    let mut parser = Parser {
        data,
        elements_seen: 0,
        max_elements: MAX_ELEMENTS,
    };
    let mut acc = Accum::default();

    // EBML header element.
    let header = parser.header(0, data.len())?;
    if header.id != id::EBML {
        return invalid("first element is not the EBML header");
    }
    let header_size = header
        .size
        .ok_or_else(|| MatroskaError::Invalid("EBML header has unknown size".into()))?;
    if header_size > MAX_HEADER_BYTES {
        return invalid(format!(
            "EBML header is {header_size} bytes (cap {MAX_HEADER_BYTES})"
        ));
    }
    let header_end = parser.body_end(&header, data.len())?;
    parse_ebml_header(&mut parser, header.body_start, header_end, &mut acc)?;
    let doc_type = acc
        .doc_type
        .ok_or_else(|| MatroskaError::Invalid("EBML header has no DocType".into()))?;

    let (segment_start, segment_end, _segment_truncated, _segment_unknown) =
        find_segment(&mut parser, header_end)?;

    scan_segment(&mut parser, segment_start, segment_end, &mut acc)?;

    // Follow SeekHead entries for metadata the linear scan did
    // not reach (e.g. Tracks stored after the first Cluster).
    // A seek target that does not parse is ignored: the linear
    // scan is authoritative, and a stale SeekHead must not
    // fail an otherwise readable file.
    let entries = acc.seek_entries.clone();
    for (seek_id, seek_pos) in entries {
        let wanted = match seek_id {
            id::INFO => !acc.saw_info,
            id::TRACKS => !acc.saw_tracks,
            id::CHAPTERS => !acc.saw_chapters,
            _ => false,
        };
        if !wanted {
            continue;
        }
        let Some(abs) = segment_start.checked_add(seek_pos as usize) else {
            continue;
        };
        if abs >= data.len() {
            continue;
        }
        let Ok(element) = parser.header(abs, data.len()) else {
            continue;
        };
        if element.id != seek_id {
            continue;
        }
        let Ok(end) = parser.body_end(&element, data.len()) else {
            continue;
        };
        let _ = parse_metadata_element(&mut parser, seek_id, element.body_start, end, &mut acc);
    }

    let timestamp_scale_ns = acc.timestamp_scale_ns.unwrap_or(1_000_000);
    let ticks_to_secs = |ticks: f64| ticks * timestamp_scale_ns as f64 / 1_000_000_000.0;
    let duration_secs = acc
        .duration_ticks
        .filter(|t| t.is_finite() && *t >= 0.0)
        .map(ticks_to_secs);
    Ok(MatroskaInfo {
        doc_type,
        doc_type_version: acc.doc_type_version,
        doc_type_read_version: acc.doc_type_read_version,
        timestamp_scale_ns,
        duration_ticks: acc.duration_ticks,
        duration_secs,
        title: acc.title,
        muxing_app: acc.muxing_app,
        writing_app: acc.writing_app,
        tracks: acc.tracks,
        chapters: acc
            .chapters
            .into_iter()
            .map(|(title, start_ticks)| Chapter {
                title,
                start_ticks,
                start_secs: ticks_to_secs(start_ticks as f64),
            })
            .collect(),
        seek_head_present: acc.seek_head_present,
        first_cluster_timestamp_secs: acc.first_cluster_ticks.map(|t| ticks_to_secs(t as f64)),
    })
}

/// Locate the Segment after the EBML header at `pos` (skipping
/// Void/CRC). Returns `(body_start, body_end, truncated)`:
/// unknown size runs to the buffer end, and a known size past
/// the buffer (head window of a large file) is clamped with
/// `truncated` set. The fourth value reports an unknown-size
/// Segment (which legitimately runs to the buffer end).
fn find_segment(parser: &mut Parser, mut pos: usize) -> Result<(usize, usize, bool, bool)> {
    let data_len = parser.data.len();
    loop {
        if pos >= data_len {
            return invalid("no Segment element after the EBML header");
        }
        let element = parser.header(pos, data_len)?;
        match element.id {
            id::SEGMENT => {
                return Ok(match element.size {
                    Some(size) => {
                        let claimed = element.body_start.saturating_add(size as usize);
                        (
                            element.body_start,
                            claimed.min(data_len),
                            claimed > data_len,
                            false,
                        )
                    }
                    None => (element.body_start, data_len, false, true),
                });
            }
            id::VOID | id::CRC32 => {
                pos = parser.body_end(&element, data_len)?;
            }
            other => {
                return invalid(format!(
                    "expected Segment after EBML header, found element {other:#x}"
                ));
            }
        }
    }
}

fn parse_ebml_header(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    let mut doc_type_raw: Option<String> = None;
    parser.children(start, end, |p, elem_id, s, e| {
        match elem_id {
            id::DOC_TYPE => doc_type_raw = Some(p.string(s, e)?),
            id::DOC_TYPE_VERSION => acc.doc_type_version = Some(p.uint(s, e)?),
            id::DOC_TYPE_READ_VERSION => acc.doc_type_read_version = Some(p.uint(s, e)?),
            _ => {}
        }
        Ok(())
    })?;
    match doc_type_raw.as_deref() {
        Some("matroska") => acc.doc_type = Some(DocType::Matroska),
        Some("webm") => acc.doc_type = Some(DocType::WebM),
        Some(other) => {
            return Err(MatroskaError::Unsupported(format!(
                "EBML DocType {other:?} (only \"matroska\" and \"webm\" are demuxed)"
            )));
        }
        None => {}
    }
    Ok(())
}

/// Linear scan of Segment children. Stops at the first Cluster
/// (after reading its Timestamp): cluster payloads are not
/// demuxed, and metadata after them is reached via SeekHead.
fn scan_segment(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    let mut pos = start;
    while pos < end {
        let element = parser.header(pos, end)?;
        match element.id {
            id::CLUSTER => {
                // Unknown-size or buffer-clamped: either way we
                // only peek at the leading children.
                let cluster_end = match element.size {
                    Some(size) => element.body_start.saturating_add(size as usize).min(end),
                    None => end,
                };
                acc.first_cluster_ticks =
                    cluster_timestamp(parser, element.body_start, cluster_end);
                return Ok(());
            }
            id::INFO | id::TRACKS | id::CHAPTERS | id::SEEK_HEAD => {
                // Metadata must be fully inside the buffer; a
                // claim past it is malformed (or a head window
                // too small to trust), never half-parsed.
                let elem_end = parser.body_end(&element, end)?;
                parse_metadata_element(parser, element.id, element.body_start, elem_end, acc)?;
                pos = elem_end;
            }
            _ => {
                // Tags/Cues/Attachments/Void/CRC/unknown: skip
                // by size. Unknown size is only legal for
                // Segment/Cluster, so anything else stops the
                // scan as malformed; a known size past the
                // buffer means the buffer is a head window and
                // the metadata we needed is already behind us.
                let Some(size) = element.size else {
                    return invalid(format!(
                        "element {:#x} has unknown size (only Segment/Cluster may)",
                        element.id
                    ));
                };
                match element.body_start.checked_add(size as usize) {
                    Some(elem_end) if elem_end <= end => pos = elem_end,
                    _ => return Ok(()),
                }
            }
        }
    }
    Ok(())
}

fn parse_metadata_element(
    parser: &mut Parser,
    elem_id: u32,
    start: usize,
    end: usize,
    acc: &mut Accum,
) -> Result<()> {
    // Info/Tracks/Chapters occur at most once in a Segment;
    // a duplicate merged (tracks/chapters appended, info
    // last-wins) fabricates a document no muxer wrote.
    match elem_id {
        id::INFO => {
            if acc.saw_info {
                return invalid("duplicate Info element");
            }
            acc.saw_info = true;
            parse_info(parser, start, end, acc)
        }
        id::TRACKS => {
            if acc.saw_tracks {
                return invalid("duplicate Tracks element");
            }
            acc.saw_tracks = true;
            parse_tracks(parser, start, end, acc)
        }
        id::CHAPTERS => {
            if acc.saw_chapters {
                return invalid("duplicate Chapters element");
            }
            acc.saw_chapters = true;
            parse_chapters(parser, start, end, acc)
        }
        id::SEEK_HEAD => {
            acc.seek_head_present = true;
            parse_seek_head(parser, start, end, acc)
        }
        _ => Ok(()),
    }
}

fn parse_seek_head(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    parser.children(start, end, |p, elem_id, s, e| {
        if elem_id != id::SEEK || acc.seek_entries.len() >= MAX_SEEK_ENTRIES {
            return Ok(());
        }
        let mut seek_id: Option<u32> = None;
        let mut seek_pos: Option<u64> = None;
        p.children(s, e, |p2, child_id, cs, ce| {
            match child_id {
                id::SEEK_ID => {
                    let raw = &p2.data[cs..ce];
                    if !raw.is_empty() && raw.len() <= 4 {
                        let mut value: u32 = 0;
                        for &b in raw {
                            value = (value << 8) | b as u32;
                        }
                        seek_id = Some(value);
                    }
                }
                id::SEEK_POSITION => seek_pos = Some(p2.uint(cs, ce)?),
                _ => {}
            }
            Ok(())
        })?;
        if let (Some(seek_id), Some(seek_pos)) = (seek_id, seek_pos) {
            acc.seek_entries.push((seek_id, seek_pos));
        }
        Ok(())
    })
}

fn parse_info(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    parser.children(start, end, |p, elem_id, s, e| {
        match elem_id {
            id::TIMESTAMP_SCALE => {
                let scale = p.uint(s, e)?;
                if scale == 0 {
                    return invalid("TimestampScale is zero");
                }
                acc.timestamp_scale_ns = Some(scale);
            }
            id::DURATION => acc.duration_ticks = Some(p.float(s, e)?),
            id::TITLE => acc.title = Some(p.string(s, e)?),
            id::MUXING_APP => acc.muxing_app = Some(p.string(s, e)?),
            id::WRITING_APP => acc.writing_app = Some(p.string(s, e)?),
            _ => {}
        }
        Ok(())
    })
}

fn parse_tracks(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    parser.children(start, end, |p, elem_id, s, e| {
        if elem_id != id::TRACK_ENTRY {
            return Ok(());
        }
        if acc.tracks.len() >= MAX_TRACKS {
            return invalid(format!("more than {MAX_TRACKS} tracks"));
        }
        let fallback_number = acc.tracks.len() as u64 + 1;
        let track = parse_track_entry(p, s, e, fallback_number)?;
        let mut track = track;
        if let Some(private) = &track.codec_private {
            if acc.codec_private_bytes + private.len() > MAX_CODEC_PRIVATE_TOTAL {
                if track.kind == TrackKind::Subtitle {
                    return invalid("subtitle CodecPrivate exceeds the aggregate cap");
                }
                // Over budget: drop the configuration; the
                // decoder names it missing rather than the
                // probe retaining unbounded bytes.
                track.codec_private = None;
            } else {
                acc.codec_private_bytes += private.len();
            }
        }
        acc.tracks.push(track);
        Ok(())
    })
}

fn parse_track_entry(
    parser: &mut Parser,
    start: usize,
    end: usize,
    fallback_number: u64,
) -> Result<MatroskaTrack> {
    let mut track = MatroskaTrack {
        number: fallback_number,
        uid: None,
        kind: TrackKind::Other(0),
        codec_id: String::new(),
        codec_name: None,
        name: None,
        language: "eng".to_string(),
        language_bcp47: None,
        enabled: true,
        default: true,
        forced: false,
        hearing_impaired: false,
        default_duration_ns: None,
        codec_private: None,
        video: None,
        audio: None,
    };
    // Held aside until the track kind is known (element order
    // inside a TrackEntry is not guaranteed).
    let mut codec_private: Option<Vec<u8>> = None;
    let mut codec_private_oversized = false;
    parser.children(start, end, |p, elem_id, s, e| {
        match elem_id {
            id::TRACK_NUMBER => track.number = p.uint(s, e)?,
            id::TRACK_UID => track.uid = Some(p.uint(s, e)?),
            id::TRACK_TYPE => track.kind = TrackKind::from_raw(p.uint(s, e)?),
            id::FLAG_ENABLED => track.enabled = p.uint(s, e)? != 0,
            id::FLAG_DEFAULT => track.default = p.uint(s, e)? != 0,
            id::FLAG_FORCED => track.forced = p.uint(s, e)? != 0,
            id::FLAG_HEARING_IMPAIRED => track.hearing_impaired = p.uint(s, e)? != 0,
            id::NAME => track.name = Some(p.string(s, e)?),
            id::LANGUAGE => track.language = p.string(s, e)?,
            id::LANGUAGE_BCP47 => track.language_bcp47 = Some(p.string(s, e)?),
            id::CODEC_ID => track.codec_id = p.string(s, e)?,
            id::CODEC_NAME => track.codec_name = Some(p.string(s, e)?),
            id::DEFAULT_DURATION => track.default_duration_ns = Some(p.uint(s, e)?),
            id::CODEC_PRIVATE => {
                if e - s > MAX_CODEC_PRIVATE_BYTES {
                    codec_private_oversized = true;
                    codec_private = None;
                } else {
                    codec_private = Some(p.data[s..e].to_vec());
                }
            }
            id::VIDEO => {
                let mut video = VideoTrackInfo {
                    pixel_width: 0,
                    pixel_height: 0,
                    display_width: None,
                    display_height: None,
                };
                p.children(s, e, |p2, child_id, cs, ce| {
                    match child_id {
                        id::PIXEL_WIDTH => video.pixel_width = p2.uint(cs, ce)?,
                        id::PIXEL_HEIGHT => video.pixel_height = p2.uint(cs, ce)?,
                        id::DISPLAY_WIDTH => video.display_width = Some(p2.uint(cs, ce)?),
                        id::DISPLAY_HEIGHT => video.display_height = Some(p2.uint(cs, ce)?),
                        _ => {}
                    }
                    Ok(())
                })?;
                track.video = Some(video);
            }
            id::AUDIO => {
                let mut audio = AudioTrackInfo {
                    sampling_rate: 0.0,
                    channels: 1,
                    bit_depth: None,
                };
                p.children(s, e, |p2, child_id, cs, ce| {
                    match child_id {
                        id::SAMPLING_FREQUENCY => {
                            let rate = p2.float(cs, ce)?;
                            if rate.is_finite() && rate > 0.0 {
                                audio.sampling_rate = rate;
                            }
                        }
                        id::CHANNELS => audio.channels = p2.uint(cs, ce)?,
                        id::BIT_DEPTH => audio.bit_depth = Some(p2.uint(cs, ce)?),
                        _ => {}
                    }
                    Ok(())
                })?;
                track.audio = Some(audio);
            }
            _ => {}
        }
        Ok(())
    })?;
    if codec_private_oversized && track.kind == TrackKind::Subtitle {
        return invalid(format!(
            "subtitle CodecPrivate exceeds {MAX_CODEC_PRIVATE_BYTES} bytes"
        ));
    }
    // Oversized non-subtitle private data is dropped, not an
    // error: the track still probes, its decoder names the
    // missing configuration.
    track.codec_private = codec_private;
    Ok(track)
}

fn parse_chapters(parser: &mut Parser, start: usize, end: usize, acc: &mut Accum) -> Result<()> {
    // EditionEntry elements are alternative chapter sets,
    // not one list: merging them interleaves two timelines
    // (theatrical + director's cut) into chapters no player
    // shows. Select the EditionFlagDefault edition, else
    // the first non-hidden one; hidden editions are never
    // shown. Every edition is still parsed (a malformed
    // alternate is not silently ignored), but only the
    // selected set is retained.
    struct Edition {
        hidden: bool,
        default: bool,
        chapters: Vec<(Option<String>, u64)>,
    }
    let mut editions: Vec<Edition> = Vec::new();
    parser.children(start, end, |p, elem_id, s, e| {
        if elem_id == id::EDITION_ENTRY {
            let mut hidden: Option<bool> = None;
            let mut default: Option<bool> = None;
            let mut chapters: Vec<(Option<String>, u64)> = Vec::new();
            p.children(s, e, |p2, child_id, cs, ce| {
                match child_id {
                    id::EDITION_FLAG_HIDDEN => {
                        if hidden.is_some() {
                            return invalid("EditionEntry has duplicate EditionFlagHidden");
                        }
                        hidden = Some(p2.uint(cs, ce)? != 0);
                    }
                    id::EDITION_FLAG_DEFAULT => {
                        if default.is_some() {
                            return invalid("EditionEntry has duplicate EditionFlagDefault");
                        }
                        default = Some(p2.uint(cs, ce)? != 0);
                    }
                    id::CHAPTER_ATOM => {
                        parse_chapter_atom(p2, cs, ce, &mut chapters, 0)?;
                    }
                    _ => {}
                }
                Ok(())
            })?;
            editions.push(Edition {
                hidden: hidden.unwrap_or(false),
                default: default.unwrap_or(false),
                chapters,
            });
        }
        Ok(())
    })?;
    let defaults: Vec<&Edition> = editions.iter().filter(|e| e.default).collect();
    if defaults.len() > 1 {
        return invalid("multiple default chapter editions");
    }
    let selected = match defaults.first() {
        Some(edition) if edition.hidden => {
            return invalid("default chapter edition is hidden");
        }
        Some(edition) => Some(*edition),
        None => editions.iter().find(|e| !e.hidden),
    };
    if let Some(edition) = selected {
        acc.chapters = edition.chapters.clone();
    }
    Ok(())
}

fn parse_chapter_atom(
    parser: &mut Parser,
    start: usize,
    end: usize,
    chapters: &mut Vec<(Option<String>, u64)>,
    depth: usize,
) -> Result<()> {
    if chapters.len() >= MAX_CHAPTERS {
        return invalid(format!("more than {MAX_CHAPTERS} chapters"));
    }
    let mut title: Option<String> = None;
    let mut start_ticks: Option<u64> = None;
    let mut hidden: Option<bool> = None;
    let mut enabled: Option<bool> = None;
    let mut nested: Vec<(usize, usize)> = Vec::new();
    parser.children(start, end, |p, elem_id, s, e| {
        match elem_id {
            id::CHAPTER_TIME_START => {
                if start_ticks.is_some() {
                    return invalid("ChapterAtom has duplicate ChapterTimeStart");
                }
                start_ticks = Some(p.uint(s, e)?);
            }
            id::CHAPTER_FLAG_HIDDEN => {
                if hidden.is_some() {
                    return invalid("ChapterAtom has duplicate ChapterFlagHidden");
                }
                hidden = Some(p.uint(s, e)? != 0);
            }
            id::CHAPTER_FLAG_ENABLED => {
                if enabled.is_some() {
                    return invalid("ChapterAtom has duplicate ChapterFlagEnabled");
                }
                enabled = Some(p.uint(s, e)? != 0);
            }
            id::CHAPTER_DISPLAY => {
                // One display per language variant; the first
                // titled display wins, but a duplicate
                // ChapString inside one display is ambiguous.
                let mut display_title: Option<String> = None;
                p.children(s, e, |p2, child_id, cs, ce| {
                    if child_id == id::CHAP_STRING {
                        if display_title.is_some() {
                            return invalid("ChapterDisplay has duplicate ChapString");
                        }
                        display_title = Some(p2.string(cs, ce)?);
                    }
                    Ok(())
                })?;
                if title.is_none() {
                    title = display_title;
                }
            }
            id::CHAPTER_ATOM => nested.push((s, e)),
            _ => {}
        }
        Ok(())
    })?;
    // ChapterTimeStart is mandatory: defaulting a missing
    // one to 0 invents a chapter at the start of the file.
    let Some(start_ticks) = start_ticks else {
        return invalid("ChapterAtom has no ChapterTimeStart");
    };
    if hidden.unwrap_or(false) || !enabled.unwrap_or(true) {
        // Not shown by players, and neither is its subtree.
        return Ok(());
    }
    if depth >= MAX_CHAPTER_DEPTH && !nested.is_empty() {
        // Dropping the subtree silently would present the
        // retained chapters as the complete set.
        return invalid(format!(
            "chapter nesting exceeds {MAX_CHAPTER_DEPTH} levels"
        ));
    }
    chapters.push((title, start_ticks));
    for (s, e) in nested {
        parse_chapter_atom(parser, s, e, chapters, depth + 1)?;
    }
    Ok(())
}

/// Peek at the first Cluster's leading children for its
/// Timestamp. Any structural problem just yields `None`: the
/// cluster payload is not ours to validate at probe level.
fn cluster_timestamp(parser: &mut Parser, start: usize, end: usize) -> Option<u64> {
    let mut pos = start;
    for _ in 0..MAX_CLUSTER_SCAN {
        if pos >= end {
            return None;
        }
        let element = parser.header(pos, end).ok()?;
        match element.id {
            id::CLUSTER_TIMESTAMP => {
                let elem_end = parser.body_end(&element, end).ok()?;
                return parser.uint(element.body_start, elem_end).ok();
            }
            id::SIMPLE_BLOCK | id::BLOCK_GROUP => return None,
            _ => {
                let size = element.size?;
                pos = element.body_start.checked_add(size as usize)?;
                if pos > end {
                    return None;
                }
            }
        }
    }
    None
}

// ------------------------------------------------------------------
// Embedded subtitle cue extraction (Cluster walk)
// ------------------------------------------------------------------

/// One timed cue from an embedded text subtitle track.
///
/// `text` is the codec payload text: for `S_TEXT/UTF8` the raw
/// UTF-8 block text (SRT-style markup such as `<i>` is kept),
/// for ASS/SSA the event's `Text` field (override tags such as
/// `{\an8}` and `\N` breaks are kept). Display cleaning lives
/// in [`crate::subtitles::CueSheet::from_matroska`].
/// `end_secs` is present only when the muxer stored a
/// `BlockDuration`; a `SimpleBlock` carries no duration and
/// none is invented here.
#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaSubtitleCue {
    pub start_secs: f64,
    pub end_secs: Option<f64>,
    pub text: String,
}

/// Extracted cues for one embedded subtitle track, sorted by
/// start time.
#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaSubtitleCues {
    pub track_number: u64,
    pub codec_id: String,
    /// Track `DefaultDuration` (ns), when declared; a display
    /// layer may use it to bound cues that have no explicit end.
    pub default_duration_ns: Option<u64>,
    pub cues: Vec<MatroskaSubtitleCue>,
}

/// An embedded subtitle track whose cues were not extracted,
/// with the reason (unsupported codec, duplicate track number).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedSubtitleTrack {
    pub track_number: u64,
    pub codec_id: String,
    pub reason: String,
}

/// Result of [`extract_subtitle_cues`].
#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaSubtitleExtraction {
    /// One entry per supported subtitle track (possibly with
    /// zero cues), in track order.
    pub tracks: Vec<MatroskaSubtitleCues>,
    /// Subtitle tracks that were listed but not extracted.
    pub skipped_tracks: Vec<SkippedSubtitleTrack>,
    /// Blocks/frames dropped instead of shown: invisible-flag
    /// blocks, empty text, ASS `Comment:` events, and payloads
    /// that are not valid UTF-8 / do not carry enough ASS fields.
    pub dropped_cues: usize,
    /// The buffer ended inside the Segment/Cluster/element
    /// structure (head window or truncated file); cues found
    /// before that point are still returned. Structural
    /// corruption inside a fully-present known-size element is
    /// an error instead.
    pub truncated: bool,
    /// Container duration from the probe, when declared.
    pub duration_secs: Option<f64>,
}

impl MatroskaSubtitleExtraction {
    pub fn track(&self, track_number: u64) -> Option<&MatroskaSubtitleCues> {
        self.tracks.iter().find(|t| t.track_number == track_number)
    }
    pub fn total_cues(&self) -> usize {
        self.tracks.iter().map(|t| t.cues.len()).sum()
    }
}

/// True for the embedded subtitle codecs whose cues
/// [`extract_subtitle_cues`] extracts: `S_TEXT/UTF8`,
/// `S_TEXT/WEBVTT`, `S_TEXT/ASS`, `S_TEXT/SSA`, and the
/// legacy `S_ASS`/`S_SSA`.
pub fn embedded_subtitle_codec_supported(codec_id: &str) -> bool {
    matches!(
        codec_id,
        "S_TEXT/UTF8" | "S_TEXT/WEBVTT" | "S_TEXT/ASS" | "S_TEXT/SSA" | "S_ASS" | "S_SSA"
    )
}

fn skipped_reason(codec_id: &str) -> String {
    match codec_id {
        "" => "subtitle track declares no CodecID".to_string(),
        "S_HDMV/PGS" | "S_VOBSUB" | "S_DVBSUB" | "S_BMP" => {
            format!("{codec_id} is a bitmap subtitle codec; its images are not decoded")
        }
        other => format!("{other} embedded subtitles are not extracted yet"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubCodec {
    Utf8,
    WebVtt,
    /// ASS/SSA: comma-field index of `Text` in a block payload
    /// (`ReadOrder, Layer, Style, ...`) and in a legacy full
    /// `Dialogue:` payload (`Layer, Start, End, Style, ...`).
    Ass {
        block_text_idx: usize,
        dialogue_text_idx: usize,
    },
}

struct TrackPlan {
    /// Index into `MatroskaSubtitleExtraction::tracks`.
    index: usize,
    codec: SubCodec,
}

/// Derive the ASS/SSA `Text` field indices from the
/// CodecPrivate script header's `[Events]` `Format:` line.
/// Block payloads carry `ReadOrder` first, then the Format
/// fields with `Start`/`End` removed (timing comes from the
/// block). Without a usable Format line, the conventional
/// field order is assumed.
fn ass_text_indices(codec_private: Option<&[u8]>) -> (usize, usize) {
    // Conventional: block = ReadOrder,Layer,Style,Name,MarginL,
    // MarginR,MarginV,Effect,Text; dialogue = Layer,Start,End,
    // Style,Name,MarginL,MarginR,MarginV,Effect,Text.
    let default = (8, 9);
    let Some(private) = codec_private else {
        return default;
    };
    let text = String::from_utf8_lossy(private);
    let mut in_events = false;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') {
            in_events = line.eq_ignore_ascii_case("[events]");
            continue;
        }
        if !in_events {
            continue;
        }
        let Some(rest) = line
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("format:"))
            .map(|_| &line[7..])
        else {
            continue;
        };
        let fields: Vec<String> = rest
            .split(',')
            .map(|f| f.trim().to_ascii_lowercase())
            .collect();
        let Some(dialogue_text_idx) = fields.iter().position(|f| f == "text") else {
            return default;
        };
        // Block fields: ReadOrder + Format fields minus Start/End.
        let mut block_text_idx = 1usize;
        for field in &fields[..dialogue_text_idx] {
            if field != "start" && field != "end" {
                block_text_idx += 1;
            }
        }
        return (block_text_idx, dialogue_text_idx);
    }
    default
}

/// Extract timed cues from every embedded text subtitle track
/// in a Matroska/WebM buffer, walking all Clusters'
/// `SimpleBlock`/`BlockGroup` children. Video/audio blocks are
/// skipped by size; only subtitle payloads are read.
///
/// Track metadata comes from [`parse_matroska`], so tracks must
/// be discoverable by the probe (before the first Cluster, or
/// via SeekHead) — the layout every real muxer writes.
/// Unsupported subtitle codecs are reported in
/// `skipped_tracks`, not treated as errors. Lacing (Xiph,
/// fixed-size, EBML) is decoded; laced frames of one block
/// share the block timestamp and duration.
pub fn extract_subtitle_cues(data: &[u8]) -> Result<MatroskaSubtitleExtraction> {
    let info = parse_matroska(data)?;
    let mut extraction = MatroskaSubtitleExtraction {
        tracks: Vec::new(),
        skipped_tracks: Vec::new(),
        dropped_cues: 0,
        truncated: false,
        duration_secs: info.duration_secs,
    };
    let mut plans: std::collections::HashMap<u64, TrackPlan> = std::collections::HashMap::new();
    for track in info.subtitle_tracks() {
        if plans.contains_key(&track.number)
            || extraction
                .skipped_tracks
                .iter()
                .any(|t| t.track_number == track.number)
        {
            extraction.skipped_tracks.push(SkippedSubtitleTrack {
                track_number: track.number,
                codec_id: track.codec_id.clone(),
                reason: "duplicate subtitle track number; blocks are ambiguous".to_string(),
            });
            continue;
        }
        if !embedded_subtitle_codec_supported(&track.codec_id) {
            extraction.skipped_tracks.push(SkippedSubtitleTrack {
                track_number: track.number,
                codec_id: track.codec_id.clone(),
                reason: skipped_reason(&track.codec_id),
            });
            continue;
        }
        let codec = if track.codec_id == "S_TEXT/UTF8" {
            SubCodec::Utf8
        } else if track.codec_id == "S_TEXT/WEBVTT" {
            SubCodec::WebVtt
        } else {
            let (block_text_idx, dialogue_text_idx) =
                ass_text_indices(track.codec_private.as_deref());
            SubCodec::Ass {
                block_text_idx,
                dialogue_text_idx,
            }
        };
        plans.insert(
            track.number,
            TrackPlan {
                index: extraction.tracks.len(),
                codec,
            },
        );
        extraction.tracks.push(MatroskaSubtitleCues {
            track_number: track.number,
            codec_id: track.codec_id.clone(),
            default_duration_ns: track.default_duration_ns,
            cues: Vec::new(),
        });
    }
    if plans.is_empty() {
        return Ok(extraction);
    }
    let scale = info.timestamp_scale_ns;
    // Running count: extraction.total_cues() per cue is
    // quadratic in (tracks x cues) on a cue flood.
    let mut cues_seen = 0usize;
    let wanted = |track: u64| plans.contains_key(&track);
    let mut on_frame = |frame: &BlockFrame, pts_secs: f64, duration_secs: Option<f64>| {
        let plan = &plans[&frame.track_number];
        if frame.invisible {
            extraction.dropped_cues += 1;
            return Ok(());
        }
        if frame.end - frame.start > MAX_CUE_BYTES {
            return invalid(format!(
                "subtitle frame is {} bytes (cap {MAX_CUE_BYTES})",
                frame.end - frame.start
            ));
        }
        match cue_text(plan.codec, &data[frame.start..frame.end]) {
            Some(text) => {
                if cues_seen >= MAX_CUES {
                    return invalid(format!("more than {MAX_CUES} embedded subtitle cues"));
                }
                let end_secs = duration_secs.map(|d| pts_secs + d);
                if end_secs.is_some_and(|e| !e.is_finite()) {
                    return invalid("subtitle cue duration is out of range");
                }
                cues_seen += 1;
                extraction.tracks[plan.index]
                    .cues
                    .push(MatroskaSubtitleCue {
                        start_secs: pts_secs,
                        end_secs,
                        text,
                    });
            }
            None => extraction.dropped_cues += 1,
        }
        Ok(())
    };
    extraction.truncated = walk_clusters(data, scale, &wanted, &mut on_frame)?;
    for track in &mut extraction.tracks {
        track
            .cues
            .sort_by(|a, b| a.start_secs.total_cmp(&b.start_secs));
    }
    Ok(extraction)
}

/// One demuxed frame from a Cluster block (lacing already
/// split): payload is `data[offset..offset + len]` in the
/// buffer passed to [`extract_frames`], so extraction itself
/// copies nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MatroskaFrame {
    pub track_number: u64,
    pub pts_secs: f64,
    /// `BlockDuration` when the muxer stored one; a
    /// `SimpleBlock` carries no duration and none is invented.
    pub duration_secs: Option<f64>,
    pub keyframe: bool,
    pub invisible: bool,
    pub offset: usize,
    pub len: usize,
}

/// Result of [`extract_frames`].
#[derive(Clone, Debug, PartialEq)]
pub struct MatroskaFrameExtraction {
    pub frames: Vec<MatroskaFrame>,
    /// The buffer ended inside the Segment/Cluster structure;
    /// frames found before that point are still returned.
    pub truncated: bool,
    pub duration_secs: Option<f64>,
}

/// Frame-index cap: a 3-hour film at 60 fps plus audio is
/// ~1.2M frames; 4M bounds a hostile block flood.
const MAX_BLOCK_FRAMES: usize = 4_000_000;

/// Demux frames for one track (`track_number`), or every
/// track when `None`, walking all Clusters'
/// `SimpleBlock`/`BlockGroup` children with lacing split.
/// This is the frame index the video/audio decoders consume;
/// payloads are ranges into `data`, not copies. Blocks for
/// other tracks are skipped by size without validating their
/// payload structure.
pub fn extract_frames(data: &[u8], track_number: Option<u64>) -> Result<MatroskaFrameExtraction> {
    let info = parse_matroska(data)?;
    let mut frames: Vec<MatroskaFrame> = Vec::new();
    let wanted = |track: u64| track_number.is_none_or(|t| t == track);
    let mut on_frame = |frame: &BlockFrame, pts_secs: f64, duration_secs: Option<f64>| {
        frames.push(MatroskaFrame {
            track_number: frame.track_number,
            pts_secs,
            duration_secs,
            keyframe: frame.keyframe,
            invisible: frame.invisible,
            offset: frame.start,
            len: frame.end - frame.start,
        });
        Ok(())
    };
    let truncated = walk_clusters(data, info.timestamp_scale_ns, &wanted, &mut on_frame)?;
    Ok(MatroskaFrameExtraction {
        frames,
        truncated,
        duration_secs: info.duration_secs,
    })
}

/// A block frame whose Cluster `Timestamp` has not been
/// applied yet (the Timestamp element normally comes first,
/// but the spec order inside a Cluster is not something to
/// rely on).
struct BlockFrame {
    track_number: u64,
    rel_ticks: i64,
    duration_ticks: Option<u64>,
    keyframe: bool,
    invisible: bool,
    start: usize,
    end: usize,
}

/// Walk every Cluster, invoking `on_frame` for each laced
/// frame of a wanted track with its absolute timestamp.
/// Returns whether the buffer ended inside the container
/// structure (head window / truncated file); structural
/// corruption inside a fully-present known-size element is
/// an error instead.
fn walk_clusters(
    data: &[u8],
    scale_ns: u64,
    wanted: &dyn Fn(u64) -> bool,
    on_frame: &mut dyn FnMut(&BlockFrame, f64, Option<f64>) -> Result<()>,
) -> Result<bool> {
    let mut parser = Parser {
        data,
        elements_seen: 0,
        max_elements: MAX_EXTRACTION_ELEMENTS,
    };
    // Re-locate the Segment (the probe already validated the
    // EBML header and DocType).
    let header = parser.header(0, data.len())?;
    let header_end = parser.body_end(&header, data.len())?;
    let (segment_start, segment_end, segment_truncated, segment_unknown) =
        find_segment(&mut parser, header_end)?;
    // A known-size Segment fully inside the buffer makes any
    // structural overrun corruption; an unknown-size or clamped
    // Segment may simply be a truncated buffer.
    let may_truncate = segment_truncated || segment_unknown;
    let mut truncated = segment_truncated;
    let mut frames_seen = 0usize;

    let mut pos = segment_start;
    while pos < segment_end {
        let element = match parser.header(pos, segment_end) {
            Ok(element) => element,
            Err(e) => {
                if may_truncate {
                    truncated = true;
                    break;
                }
                return Err(e);
            }
        };
        if element.id == id::CLUSTER {
            let (cluster_end, cluster_truncated) = match element.size {
                Some(size) => {
                    let claimed = element.body_start.saturating_add(size as usize);
                    if claimed > segment_end && !may_truncate {
                        return invalid(format!("Cluster size {size} extends past the Segment"));
                    }
                    (claimed.min(segment_end), claimed > segment_end)
                }
                None => (segment_end, false),
            };
            let (next, cluster_hit_truncation) = walk_cluster(
                &mut parser,
                element.body_start,
                cluster_end,
                element.size.is_some(),
                cluster_truncated || may_truncate,
                scale_ns,
                wanted,
                &mut frames_seen,
                on_frame,
            )?;
            truncated |= cluster_hit_truncation;
            if cluster_hit_truncation {
                break;
            }
            // Unknown-size Cluster: `next` is the first
            // non-Cluster element, handled by this loop.
            pos = next;
            continue;
        }
        // Any other Segment child (Info/Tracks/Cues/Tags/...):
        // skip by size. Unknown size is legal only for
        // Segment/Cluster.
        let Some(size) = element.size else {
            return invalid(format!(
                "element {:#x} has unknown size (only Segment/Cluster may)",
                element.id
            ));
        };
        match element.body_start.checked_add(size as usize) {
            Some(elem_end) if elem_end <= segment_end => pos = elem_end,
            _ if may_truncate => {
                truncated = true;
                break;
            }
            _ => {
                return invalid(format!(
                    "element {:#x} size {size} extends past the Segment",
                    element.id
                ));
            }
        }
    }
    Ok(truncated)
}

/// Walk one Cluster body `[start, end)`. For a known-size
/// Cluster, children run to `end`; for unknown-size, the first
/// element that is not a Cluster child ends the Cluster and is
/// returned unconsumed. Returns `(next_pos, truncated)`.
#[allow(clippy::too_many_arguments)]
fn walk_cluster(
    parser: &mut Parser,
    start: usize,
    end: usize,
    known_size: bool,
    may_truncate: bool,
    scale_ns: u64,
    wanted: &dyn Fn(u64) -> bool,
    frames_seen: &mut usize,
    on_frame: &mut dyn FnMut(&BlockFrame, f64, Option<f64>) -> Result<()>,
) -> Result<(usize, bool)> {
    let mut timestamp_ticks: u64 = 0;
    let mut pending: Vec<BlockFrame> = Vec::new();
    let mut pos = start;
    let mut truncated = false;
    'children: while pos < end {
        let element = match parser.header(pos, end) {
            Ok(element) => element,
            Err(e) => {
                if may_truncate {
                    truncated = true;
                    break;
                }
                return Err(e);
            }
        };
        let is_cluster_child = matches!(
            element.id,
            id::CLUSTER_TIMESTAMP
                | id::SIMPLE_BLOCK
                | id::BLOCK_GROUP
                | id::POSITION
                | id::PREV_SIZE
                | id::SILENT_TRACKS
                | id::VOID
                | id::CRC32
        );
        if !is_cluster_child {
            if known_size {
                // Forward compatibility: skip unknown children
                // of a known-size Cluster by size (below).
            } else {
                // First non-Cluster element ends an
                // unknown-size Cluster; do not consume it.
                break 'children;
            }
        }
        let Some(size) = element.size else {
            return invalid(format!(
                "element {:#x} inside a Cluster has unknown size",
                element.id
            ));
        };
        let elem_end = match element.body_start.checked_add(size as usize) {
            Some(elem_end) if elem_end <= end => elem_end,
            _ if may_truncate => {
                truncated = true;
                break 'children;
            }
            _ => {
                return invalid(format!(
                    "element {:#x} size {size} extends past its Cluster",
                    element.id
                ));
            }
        };
        match element.id {
            id::CLUSTER_TIMESTAMP => {
                timestamp_ticks = parser.uint(element.body_start, elem_end)?;
            }
            id::SIMPLE_BLOCK => {
                collect_block(
                    parser.data,
                    element.body_start,
                    elem_end,
                    None,
                    wanted,
                    &mut pending,
                )?;
            }
            id::BLOCK_GROUP => {
                let mut blocks: Vec<(usize, usize)> = Vec::new();
                let mut duration_ticks: Option<u64> = None;
                parser.children(element.body_start, elem_end, |p, child_id, s, e| {
                    match child_id {
                        id::BLOCK => blocks.push((s, e)),
                        id::BLOCK_DURATION => duration_ticks = Some(p.uint(s, e)?),
                        _ => {}
                    }
                    Ok(())
                })?;
                for (s, e) in blocks {
                    collect_block(parser.data, s, e, duration_ticks, wanted, &mut pending)?;
                }
            }
            _ => {}
        }
        if frames_seen.saturating_add(pending.len()) > MAX_BLOCK_FRAMES {
            return invalid(format!("more than {MAX_BLOCK_FRAMES} block frames"));
        }
        pos = elem_end;
    }
    // Flush pending frames with the Cluster timestamp (0 when
    // the mandatory Timestamp element was absent, as players
    // assume).
    for frame in &pending {
        *frames_seen += 1;
        if *frames_seen > MAX_BLOCK_FRAMES {
            return invalid(format!("more than {MAX_BLOCK_FRAMES} block frames"));
        }
        let start_ticks = timestamp_ticks as i128 + frame.rel_ticks as i128;
        let pts_secs = start_ticks as f64 * scale_ns as f64 / 1_000_000_000.0;
        if !pts_secs.is_finite() {
            return invalid("block timestamp is out of range");
        }
        let duration_secs = frame
            .duration_ticks
            .map(|d| d as f64 * scale_ns as f64 / 1_000_000_000.0);
        on_frame(frame, pts_secs, duration_secs)?;
    }
    Ok((if known_size && !truncated { end } else { pos }, truncated))
}

/// Parse one SimpleBlock/Block payload into laced frames.
/// Blocks for unwanted tracks are skipped after the track
/// number, without validating their payload structure.
fn collect_block(
    data: &[u8],
    start: usize,
    end: usize,
    duration_ticks: Option<u64>,
    wanted: &dyn Fn(u64) -> bool,
    pending: &mut Vec<BlockFrame>,
) -> Result<()> {
    let (track_number, mut pos) = read_vint(data, start, end)?;
    if track_number == 0 {
        return invalid("block track number is zero");
    }
    if !wanted(track_number) {
        return Ok(());
    }
    if end - pos < 3 {
        return invalid("block is shorter than its 4-byte header");
    }
    let rel_ticks = i16::from_be_bytes([data[pos], data[pos + 1]]) as i64;
    let flags = data[pos + 2];
    pos += 3;
    for (frame_start, frame_end) in lace_frames(data, pos, end, flags)? {
        pending.push(BlockFrame {
            track_number,
            rel_ticks,
            duration_ticks,
            keyframe: flags & 0x80 != 0,
            invisible: flags & 0x08 != 0,
            start: frame_start,
            end: frame_end,
        });
    }
    Ok(())
}

/// Read an EBML variable-size integer (marker bit stripped),
/// returning `(value, next_pos)`.
fn read_vint(data: &[u8], pos: usize, end: usize) -> Result<(u64, usize)> {
    let first = *data
        .get(pos)
        .filter(|_| pos < end)
        .ok_or_else(|| MatroskaError::Invalid("truncated variable-size integer".into()))?;
    if first == 0 {
        return invalid("variable-size integer starts with a zero byte");
    }
    let width = first.leading_zeros() as usize + 1;
    let next = pos
        .checked_add(width)
        .filter(|&n| n <= end && n <= data.len())
        .ok_or_else(|| MatroskaError::Invalid("truncated variable-size integer".into()))?;
    let mut value: u64 = (first as u64) & (0xFFu64 >> width);
    for &b in &data[pos + 1..next] {
        value = (value << 8) | b as u64;
    }
    Ok((value, next))
}

/// Signed EBML lacing size difference: the unsigned vint value
/// minus the width's bias `2^(7*width - 1) - 1`.
fn read_signed_vint(data: &[u8], pos: usize, end: usize) -> Result<(i64, usize)> {
    let first = *data
        .get(pos)
        .filter(|_| pos < end)
        .ok_or_else(|| MatroskaError::Invalid("truncated lacing size".into()))?;
    if first == 0 {
        return invalid("lacing size starts with a zero byte");
    }
    let width = first.leading_zeros() as usize + 1;
    let (value, next) = read_vint(data, pos, end)?;
    let bias = (1i64 << (7 * width - 1)) - 1;
    Ok((value as i64 - bias, next))
}

/// Split a block payload into laced frame ranges. Lacing type
/// is flags bits 1-2: 0 none, 1 Xiph, 2 fixed-size, 3 EBML.
/// Malformed size tables are an error, never a guess.
fn lace_frames(data: &[u8], start: usize, end: usize, flags: u8) -> Result<Vec<(usize, usize)>> {
    let lacing = (flags >> 1) & 0x03;
    if lacing == 0 {
        return Ok(vec![(start, end)]);
    }
    if start >= end {
        return invalid("laced block has no frame-count byte");
    }
    let frame_count = data[start] as usize + 1;
    let mut pos = start + 1;
    let mut sizes: Vec<usize> = Vec::with_capacity(frame_count);
    match lacing {
        1 => {
            // Xiph: sizes of all but the last frame, each a run
            // of 255 bytes terminated by a byte below 255.
            for _ in 0..frame_count - 1 {
                let mut size: usize = 0;
                loop {
                    let byte = *data.get(pos).filter(|_| pos < end).ok_or_else(|| {
                        MatroskaError::Invalid("truncated Xiph lacing size".into())
                    })?;
                    pos += 1;
                    size += byte as usize;
                    if byte < 255 {
                        break;
                    }
                }
                sizes.push(size);
            }
        }
        2 => {
            // Fixed-size: the remaining payload splits evenly.
            let remaining = end - pos;
            if remaining % frame_count != 0 {
                return invalid(format!(
                    "fixed-size lacing: {remaining} payload bytes do not split into {frame_count} frames"
                ));
            }
            let size = remaining / frame_count;
            return Ok((0..frame_count)
                .map(|i| (pos + i * size, pos + (i + 1) * size))
                .collect());
        }
        _ => {
            // EBML: first size unsigned, then signed differences
            // for all but the first and last frames.
            if frame_count > 1 {
                let (first_size, next) = read_vint(data, pos, end)?;
                pos = next;
                let mut size = first_size as i128;
                sizes.push(usize::try_from(size).map_err(|_| {
                    MatroskaError::Invalid("EBML lacing size is out of range".into())
                })?);
                for _ in 0..frame_count - 2 {
                    let (diff, next) = read_signed_vint(data, pos, end)?;
                    pos = next;
                    size += diff as i128;
                    if size < 0 {
                        return invalid("EBML lacing size goes negative");
                    }
                    sizes.push(usize::try_from(size).map_err(|_| {
                        MatroskaError::Invalid("EBML lacing size is out of range".into())
                    })?);
                }
            }
        }
    }
    // Checked: EBML lacing sizes can each approach 2^63
    // after signed growth, so the sum itself can overflow
    // usize (debug panic / release wrap into fake ranges).
    let sized: usize = sizes
        .iter()
        .try_fold(0usize, |acc, &n| acc.checked_add(n))
        .ok_or_else(|| MatroskaError::Invalid("lacing sizes overflow".into()))?;
    let remaining = end - pos;
    if sized > remaining {
        return invalid(format!(
            "lacing sizes sum to {sized} bytes, past the {remaining}-byte block payload"
        ));
    }
    sizes.push(remaining - sized);
    let mut frames = Vec::with_capacity(frame_count);
    let mut frame_start = pos;
    for size in sizes {
        frames.push((frame_start, frame_start + size));
        frame_start += size;
    }
    Ok(frames)
}

/// WebVTT-in-Matroska cue payload -> display text. The block
/// carries the cue payload; muxers differ on whether an
/// identifier line, a `start --> end settings` timing line,
/// or a bare settings line precedes the text (timing itself
/// comes from the block, so any of those are stripped, never
/// shown). Markup (`<i>`, `<v Name>`) is kept, matching the
/// UTF8 path; display cleaning lives in subtitles.
fn webvtt_cue_text(raw: &str) -> String {
    let raw = raw.trim_start_matches('\u{feff}');
    let normalized = raw.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').map(|l| l.trim_end()).collect();
    // Timing preamble only: a timing line first, or an
    // identifier line then a timing line. A later text line
    // containing "-->" is cue text, not framing, and must
    // not strip the lines before it.
    let is_timing = |l: &str| {
        let mut parts = l.splitn(2, "-->");
        match (parts.next(), parts.next()) {
            (Some(start), Some(_)) => {
                let start = start.trim();
                start.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && start.contains(':')
                    && start
                        .chars()
                        .all(|c| c.is_ascii_digit() || matches!(c, ':' | '.'))
            }
            _ => false,
        }
    };
    if !lines.is_empty() && is_timing(lines[0]) {
        lines.drain(..1);
    } else if lines.len() > 1 && is_timing(lines[1]) {
        lines.drain(..2);
    } else if lines.len() > 1 && is_webvtt_settings_line(lines[0]) {
        lines.drain(..1);
    }
    lines.join("\n").trim().to_string()
}

/// A line of only WebVTT cue settings (`align:start
/// position:0% line:90%`): every token is `key:value` with a
/// known setting key.
fn is_webvtt_settings_line(line: &str) -> bool {
    let mut any = false;
    for token in line.split_whitespace() {
        any = true;
        let Some((key, _)) = token.split_once(':') else {
            return false;
        };
        if !matches!(
            key,
            "align" | "position" | "line" | "size" | "vertical" | "region"
        ) {
            return false;
        }
    }
    any
}

/// Decode one subtitle frame to its payload text, or `None`
/// when the frame carries no displayable cue (empty, ASS
/// `Comment:`, invalid UTF-8, too few ASS fields).
fn cue_text(codec: SubCodec, frame: &[u8]) -> Option<String> {
    let raw = std::str::from_utf8(frame).ok()?;
    let raw = raw.trim_end_matches('\0');
    let text = match codec {
        SubCodec::Utf8 => raw.replace("\r\n", "\n").trim().to_string(),
        SubCodec::WebVtt => webvtt_cue_text(raw),
        SubCodec::Ass {
            block_text_idx,
            dialogue_text_idx,
        } => {
            let line = raw.trim();
            let (fields, text_idx) = if let Some(rest) = strip_prefix_ci(line, "dialogue:") {
                (rest.trim_start(), dialogue_text_idx)
            } else if strip_prefix_ci(line, "comment:").is_some() {
                return None;
            } else {
                (line, block_text_idx)
            };
            // Text is the field at text_idx and keeps any commas.
            let mut rest = fields;
            for _ in 0..text_idx {
                rest = rest.split_once(',')?.1;
            }
            rest.trim().to_string()
        }
    };
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn strip_prefix_ci<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.get(..prefix.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix))
        .map(|_| &line[prefix.len()..])
}

// ------------------------------------------------------------------
// Tests: hand-encoded synthetic EBML fixtures (no binary blobs).
// ------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::id;

    pub fn id_bytes(id_val: u32) -> Vec<u8> {
        let width = if id_val > 0xFF_FFFF {
            4
        } else if id_val > 0xFFFF {
            3
        } else if id_val > 0xFF {
            2
        } else {
            1
        };
        id_val.to_be_bytes()[4 - width..].to_vec()
    }

    pub fn size_bytes(size: usize) -> Vec<u8> {
        for width in 1..=8usize {
            if (size as u64) < (1u64 << (7 * width)) - 1 {
                let value = (size as u64) | (1u64 << (7 * width));
                return value.to_be_bytes()[8 - width..].to_vec();
            }
        }
        panic!("size too large for fixture");
    }

    pub fn elem(id_val: u32, body: &[u8]) -> Vec<u8> {
        let mut out = id_bytes(id_val);
        out.extend(size_bytes(body.len()));
        out.extend_from_slice(body);
        out
    }

    /// Element with a caller-supplied (possibly lying) size field.
    pub fn elem_raw_size(id_val: u32, size_field: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = id_bytes(id_val);
        out.extend_from_slice(size_field);
        out.extend_from_slice(body);
        out
    }

    pub fn uint_elem(id_val: u32, value: u64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        elem(id_val, &bytes[first..])
    }

    pub fn uint_elem_fixed(id_val: u32, value: u64, width: usize) -> Vec<u8> {
        elem(id_val, &value.to_be_bytes()[8 - width..])
    }

    pub fn str_elem(id_val: u32, value: &str) -> Vec<u8> {
        elem(id_val, value.as_bytes())
    }

    pub fn f64_elem(id_val: u32, value: f64) -> Vec<u8> {
        elem(id_val, &value.to_be_bytes())
    }

    pub fn f32_elem(id_val: u32, value: f32) -> Vec<u8> {
        elem(id_val, &value.to_be_bytes())
    }

    pub fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    pub fn ebml_header(doc_type: &str) -> Vec<u8> {
        elem(
            id::EBML,
            &concat(&[
                uint_elem(0x4286, 1), // EBMLVersion
                uint_elem(0x42F7, 4), // EBMLMaxIDLength
                uint_elem(0x42F3, 8), // EBMLMaxSizeLength
                str_elem(id::DOC_TYPE, doc_type),
                uint_elem(id::DOC_TYPE_VERSION, 4),
                uint_elem(id::DOC_TYPE_READ_VERSION, 2),
            ]),
        )
    }

    pub fn track_entry(parts: &[Vec<u8>]) -> Vec<u8> {
        elem(id::TRACK_ENTRY, &concat(parts))
    }

    pub fn info_elem(scale_ns: u64, duration_ticks: Option<f64>) -> Vec<u8> {
        let mut parts = vec![uint_elem(id::TIMESTAMP_SCALE, scale_ns)];
        if let Some(duration) = duration_ticks {
            parts.push(f64_elem(id::DURATION, duration));
        }
        elem(id::INFO, &concat(&parts))
    }

    pub fn subtitle_track_entry(
        number: u64,
        codec_id: &str,
        language: &str,
        codec_private: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut parts = vec![
            uint_elem(id::TRACK_NUMBER, number),
            uint_elem(id::TRACK_TYPE, 17),
            str_elem(id::LANGUAGE, language),
            str_elem(id::CODEC_ID, codec_id),
        ];
        if let Some(private) = codec_private {
            parts.push(elem(id::CODEC_PRIVATE, private));
        }
        track_entry(&parts)
    }

    /// Block/SimpleBlock payload: track vint, int16 relative
    /// timecode, flags, frame bytes.
    pub fn block_payload(track: u64, rel_ticks: i16, flags: u8, payload: &[u8]) -> Vec<u8> {
        assert!(track < 127, "fixture tracks use a 1-byte vint");
        let mut out = vec![0x80 | track as u8];
        out.extend(rel_ticks.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(payload);
        out
    }

    pub fn simple_block(track: u64, rel_ticks: i16, flags: u8, payload: &[u8]) -> Vec<u8> {
        elem(
            id::SIMPLE_BLOCK,
            &block_payload(track, rel_ticks, flags, payload),
        )
    }

    pub fn block_group(
        track: u64,
        rel_ticks: i16,
        flags: u8,
        payload: &[u8],
        duration_ticks: Option<u64>,
    ) -> Vec<u8> {
        let mut parts = vec![elem(
            id::BLOCK,
            &block_payload(track, rel_ticks, flags, payload),
        )];
        if let Some(duration) = duration_ticks {
            parts.push(uint_elem(id::BLOCK_DURATION, duration));
        }
        elem(id::BLOCK_GROUP, &concat(&parts))
    }

    pub fn tracks_elem(entries: &[Vec<u8>]) -> Vec<u8> {
        elem(id::TRACKS, &concat(entries))
    }

    pub fn cluster(timestamp_ticks: u64, children: &[Vec<u8>]) -> Vec<u8> {
        let mut parts = vec![uint_elem(id::CLUSTER_TIMESTAMP, timestamp_ticks)];
        parts.extend(children.iter().cloned());
        elem(id::CLUSTER, &concat(&parts))
    }

    /// EBML header + Segment wrapping the given Segment children.
    pub fn mkv(segment_children: &[Vec<u8>]) -> Vec<u8> {
        concat(&[
            ebml_header("matroska"),
            elem(id::SEGMENT, &concat(segment_children)),
        ])
    }

    /// Multi-track Matroska sample: H.264 video, AAC + AC-3
    /// audio, forced English SRT + Japanese ASS subtitles,
    /// chapters, and a first Cluster. Duration 5,400 s at the
    /// default 1 ms TimestampScale.
    pub fn sample_mkv() -> Vec<u8> {
        let info = elem(
            id::INFO,
            &concat(&[
                uint_elem(id::TIMESTAMP_SCALE, 1_000_000),
                f64_elem(id::DURATION, 5_400_000.0),
                str_elem(id::TITLE, "The Quiet Harbor"),
                str_elem(id::MUXING_APP, "Crabby test muxer"),
                str_elem(id::WRITING_APP, "Crabby test writer"),
            ]),
        );
        let video_track = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 1),
            uint_elem(id::TRACK_UID, 101),
            uint_elem(id::TRACK_TYPE, 1),
            uint_elem(id::FLAG_DEFAULT, 1),
            str_elem(id::CODEC_ID, "V_MPEG4/ISO/AVC"),
            uint_elem(id::DEFAULT_DURATION, 41_708_333),
            elem(
                id::VIDEO,
                &concat(&[
                    uint_elem(id::PIXEL_WIDTH, 1920),
                    uint_elem(id::PIXEL_HEIGHT, 1080),
                ]),
            ),
        ]);
        let audio_en = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 2),
            uint_elem(id::TRACK_TYPE, 2),
            uint_elem(id::FLAG_DEFAULT, 1),
            str_elem(id::NAME, "English 5.1"),
            str_elem(id::LANGUAGE, "eng"),
            str_elem(id::CODEC_ID, "A_AAC"),
            elem(
                id::AUDIO,
                &concat(&[
                    f64_elem(id::SAMPLING_FREQUENCY, 48_000.0),
                    uint_elem(id::CHANNELS, 6),
                ]),
            ),
        ]);
        let audio_es = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 3),
            uint_elem(id::TRACK_TYPE, 2),
            uint_elem(id::FLAG_DEFAULT, 0),
            str_elem(id::LANGUAGE, "spa"),
            str_elem(id::CODEC_ID, "A_AC3"),
            elem(
                id::AUDIO,
                &concat(&[
                    f64_elem(id::SAMPLING_FREQUENCY, 48_000.0),
                    uint_elem(id::CHANNELS, 2),
                ]),
            ),
        ]);
        let sub_en = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 4),
            uint_elem(id::TRACK_TYPE, 17),
            uint_elem(id::FLAG_DEFAULT, 0),
            uint_elem(id::FLAG_FORCED, 1),
            str_elem(id::NAME, "English forced"),
            str_elem(id::LANGUAGE, "eng"),
            str_elem(id::CODEC_ID, "S_TEXT/UTF8"),
        ]);
        let sub_ja = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 5),
            uint_elem(id::TRACK_TYPE, 17),
            uint_elem(id::FLAG_DEFAULT, 0),
            uint_elem(id::FLAG_HEARING_IMPAIRED, 1),
            str_elem(id::LANGUAGE, "jpn"),
            str_elem(id::LANGUAGE_BCP47, "ja"),
            str_elem(id::CODEC_ID, "S_TEXT/ASS"),
        ]);
        let tracks = elem(
            id::TRACKS,
            &concat(&[video_track, audio_en, audio_es, sub_en, sub_ja]),
        );
        let chapter = |title: &str, start: u64| {
            elem(
                id::CHAPTER_ATOM,
                &concat(&[
                    uint_elem(id::CHAPTER_TIME_START, start),
                    elem(id::CHAPTER_DISPLAY, &str_elem(id::CHAP_STRING, title)),
                ]),
            )
        };
        let chapters = elem(
            id::CHAPTERS,
            &elem(
                id::EDITION_ENTRY,
                &concat(&[chapter("Opening", 0), chapter("The Harbor", 600_000)]),
            ),
        );
        let cluster = elem(
            id::CLUSTER,
            &concat(&[
                uint_elem(id::CLUSTER_TIMESTAMP, 0),
                elem(id::SIMPLE_BLOCK, &[0x81, 0, 0, 0x80, 0x00]),
            ]),
        );
        let segment = elem(id::SEGMENT, &concat(&[info, tracks, chapters, cluster]));
        concat(&[ebml_header("matroska"), segment])
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;

    #[test]
    fn sample_mkv_full_probe() {
        let info = parse_matroska(&sample_mkv()).unwrap();
        assert_eq!(info.doc_type, DocType::Matroska);
        assert_eq!(info.doc_type_version, Some(4));
        assert_eq!(info.timestamp_scale_ns, 1_000_000);
        assert_eq!(info.duration_secs, Some(5400.0));
        assert_eq!(info.title.as_deref(), Some("The Quiet Harbor"));
        assert_eq!(info.muxing_app.as_deref(), Some("Crabby test muxer"));
        assert_eq!(info.writing_app.as_deref(), Some("Crabby test writer"));
        assert_eq!(info.first_cluster_timestamp_secs, Some(0.0));
        assert_eq!(info.tracks.len(), 5);

        let video = &info.tracks[0];
        assert_eq!(video.kind, TrackKind::Video);
        assert_eq!(video.codec_label(), "H.264");
        assert_eq!(video.uid, Some(101));
        assert!(video.default && video.enabled && !video.forced);
        let dims = video.video.unwrap();
        assert_eq!((dims.pixel_width, dims.pixel_height), (1920, 1080));
        let fps = video.fps().unwrap();
        assert!((fps - 23.976).abs() < 0.01, "{fps}");

        let audio = &info.tracks[1];
        assert_eq!(audio.kind, TrackKind::Audio);
        assert_eq!(audio.codec_label(), "AAC");
        assert_eq!(audio.language, "eng");
        assert_eq!(audio.name.as_deref(), Some("English 5.1"));
        let a = audio.audio.unwrap();
        assert_eq!(a.sampling_rate, 48_000.0);
        assert_eq!(a.channels, 6);

        assert_eq!(info.tracks[2].codec_label(), "AC-3");
        assert_eq!(info.tracks[2].language, "spa");
        assert!(!info.tracks[2].default);

        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 2);
        assert!(subs[0].forced);
        assert_eq!(subs[0].codec_label(), "SubRip text");
        assert!(subs[1].hearing_impaired);
        assert_eq!(subs[1].language_bcp47.as_deref(), Some("ja"));

        assert_eq!(info.chapters.len(), 2);
        assert_eq!(info.chapters[0].title.as_deref(), Some("Opening"));
        assert_eq!(info.chapters[1].start_secs, 600.0);

        let lines = info.summary_lines();
        assert!(lines[0].contains("Matroska"), "{lines:?}");
        assert!(lines[0].contains("1:30:00"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("1920x1080")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("forced")), "{lines:?}");
    }

    #[test]
    fn webm_doctype_and_codecs() {
        let tracks = elem(
            id::TRACKS,
            &concat(&[
                track_entry(&[
                    uint_elem(id::TRACK_NUMBER, 1),
                    uint_elem(id::TRACK_TYPE, 1),
                    str_elem(id::CODEC_ID, "V_VP9"),
                    elem(
                        id::VIDEO,
                        &concat(&[
                            uint_elem(id::PIXEL_WIDTH, 1280),
                            uint_elem(id::PIXEL_HEIGHT, 720),
                        ]),
                    ),
                ]),
                track_entry(&[
                    uint_elem(id::TRACK_NUMBER, 2),
                    uint_elem(id::TRACK_TYPE, 2),
                    str_elem(id::CODEC_ID, "A_OPUS"),
                    elem(id::AUDIO, &f32_elem(id::SAMPLING_FREQUENCY, 48_000.0)),
                ]),
            ]),
        );
        let info_elem = elem(
            id::INFO,
            &concat(&[
                uint_elem(id::TIMESTAMP_SCALE, 1_000_000),
                f32_elem(id::DURATION, 12_500.0),
            ]),
        );
        let file = concat(&[
            ebml_header("webm"),
            elem(id::SEGMENT, &concat(&[info_elem, tracks])),
        ]);
        let info = parse_matroska(&file).unwrap();
        assert_eq!(info.doc_type, DocType::WebM);
        assert_eq!(info.duration_secs, Some(12.5));
        assert_eq!(info.tracks[0].codec_label(), "VP9");
        assert_eq!(info.tracks[1].codec_label(), "Opus");
        // Channels element absent: spec default 1.
        assert_eq!(info.tracks[1].audio.unwrap().channels, 1);
        assert_eq!(info.first_cluster_timestamp_secs, None);
    }

    #[test]
    fn duration_math_uses_timestamp_scale() {
        // Scale 500 us/tick, Duration 20,000 ticks = 10 s.
        let info_elem = elem(
            id::INFO,
            &concat(&[
                uint_elem(id::TIMESTAMP_SCALE, 500_000),
                f64_elem(id::DURATION, 20_000.0),
            ]),
        );
        let cluster = elem(id::CLUSTER, &uint_elem(id::CLUSTER_TIMESTAMP, 2_000));
        let file = concat(&[
            ebml_header("matroska"),
            elem(id::SEGMENT, &concat(&[info_elem, cluster])),
        ]);
        let info = parse_matroska(&file).unwrap();
        assert_eq!(info.duration_secs, Some(10.0));
        assert_eq!(info.first_cluster_timestamp_secs, Some(1.0));
        assert!(info.tracks.is_empty());
    }

    #[test]
    fn unknown_size_segment_and_cluster() {
        let info_elem = elem(id::INFO, &f64_elem(id::DURATION, 60_000.0));
        let tracks = elem(
            id::TRACKS,
            &track_entry(&[
                uint_elem(id::TRACK_NUMBER, 1),
                uint_elem(id::TRACK_TYPE, 1),
                str_elem(id::CODEC_ID, "V_AV1"),
            ]),
        );
        // Cluster with unknown size (0xFF), Segment unknown size.
        let cluster_body = concat(&[
            uint_elem(id::CLUSTER_TIMESTAMP, 5_000),
            elem(id::SIMPLE_BLOCK, &[0x81, 0, 0, 0x80, 1, 2, 3]),
        ]);
        let cluster = elem_raw_size(id::CLUSTER, &[0xFF], &cluster_body);
        let segment_body = concat(&[info_elem, tracks, cluster]);
        let segment = elem_raw_size(id::SEGMENT, &[0xFF], &segment_body);
        let file = concat(&[ebml_header("matroska"), segment]);
        let info = parse_matroska(&file).unwrap();
        assert_eq!(info.duration_secs, Some(60.0));
        assert_eq!(info.tracks.len(), 1);
        assert_eq!(info.tracks[0].codec_label(), "AV1");
        assert_eq!(info.first_cluster_timestamp_secs, Some(5.0));
    }

    #[test]
    fn seek_head_recovers_tracks_after_cluster() {
        let tracks = elem(
            id::TRACKS,
            &track_entry(&[
                uint_elem(id::TRACK_NUMBER, 1),
                uint_elem(id::TRACK_TYPE, 2),
                str_elem(id::CODEC_ID, "A_FLAC"),
                elem(
                    id::AUDIO,
                    &concat(&[
                        f64_elem(id::SAMPLING_FREQUENCY, 44_100.0),
                        uint_elem(id::CHANNELS, 2),
                        uint_elem(id::BIT_DEPTH, 16),
                    ]),
                ),
            ]),
        );
        let cluster = elem(
            id::CLUSTER,
            &concat(&[
                uint_elem(id::CLUSTER_TIMESTAMP, 1_000),
                elem(id::SIMPLE_BLOCK, &[0x81, 0, 0, 0x80, 9]),
            ]),
        );
        // Fixed-width SeekPosition keeps the SeekHead length
        // stable while we compute the Tracks offset.
        let seek_head = |tracks_pos: u64| {
            elem(
                id::SEEK_HEAD,
                &elem(
                    id::SEEK,
                    &concat(&[
                        elem(id::SEEK_ID, &id_bytes(id::TRACKS)),
                        uint_elem_fixed(id::SEEK_POSITION, tracks_pos, 8),
                    ]),
                ),
            )
        };
        let tracks_pos = (seek_head(0).len() + cluster.len()) as u64;
        let segment = elem(
            id::SEGMENT,
            &concat(&[seek_head(tracks_pos), cluster, tracks]),
        );
        let file = concat(&[ebml_header("matroska"), segment]);
        let info = parse_matroska(&file).unwrap();
        assert!(info.seek_head_present);
        assert_eq!(info.tracks.len(), 1);
        assert_eq!(info.tracks[0].codec_label(), "FLAC");
        assert_eq!(info.tracks[0].audio.unwrap().bit_depth, Some(16));
        assert_eq!(info.first_cluster_timestamp_secs, Some(1.0));
    }

    #[test]
    fn head_window_clamps_segment_and_cluster() {
        // A head window cut inside the Cluster payload still
        // yields the metadata in front of it.
        let file = sample_mkv();
        let cut = file.len() - 3;
        let info = parse_matroska(&file[..cut]).unwrap();
        assert_eq!(info.tracks.len(), 5);
        assert_eq!(info.duration_secs, Some(5400.0));
    }

    #[test]
    fn malformed_inputs_error_never_panic() {
        assert!(parse_matroska(b"").is_err());
        assert!(parse_matroska(b"not ebml at all").is_err());
        assert!(parse_matroska(&EBML_MAGIC).is_err());
        assert!(parse_matroska(b"\x1a\x45\xdf\xa3rest").is_err());

        // Wrong / missing DocType.
        let bad_doctype = concat(&[ebml_header("avi"), elem(id::SEGMENT, &[])]);
        match parse_matroska(&bad_doctype) {
            Err(MatroskaError::Unsupported(m)) => assert!(m.contains("avi"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        let no_doctype = concat(&[
            elem(id::EBML, &uint_elem(0x4286, 1)),
            elem(id::SEGMENT, &[]),
        ]);
        assert!(parse_matroska(&no_doctype).is_err());

        // TimestampScale zero.
        let zero_scale = concat(&[
            ebml_header("matroska"),
            elem(
                id::SEGMENT,
                &elem(id::INFO, &uint_elem(id::TIMESTAMP_SCALE, 0)),
            ),
        ]);
        assert!(parse_matroska(&zero_scale).is_err());

        // Info claiming far more bytes than the buffer holds.
        let oversized_info = concat(&[
            ebml_header("matroska"),
            elem(
                id::SEGMENT,
                &elem_raw_size(id::INFO, &size_bytes(1_000_000), &[0u8; 8]),
            ),
        ]);
        assert!(parse_matroska(&oversized_info).is_err());

        // Unknown-size Info is not legal EBML for Matroska.
        let unknown_info = concat(&[
            ebml_header("matroska"),
            elem(id::SEGMENT, &elem_raw_size(id::INFO, &[0xFF], &[0u8; 4])),
        ]);
        assert!(parse_matroska(&unknown_info).is_err());

        // Oversized string (past the cap) inside Info.
        let big_title = concat(&[
            ebml_header("matroska"),
            elem(
                id::SEGMENT,
                &elem(id::INFO, &elem(id::TITLE, &vec![b'x'; 70_000])),
            ),
        ]);
        assert!(parse_matroska(&big_title).is_err());

        // Uint wider than 8 bytes.
        let wide_uint = concat(&[
            ebml_header("matroska"),
            elem(
                id::SEGMENT,
                &elem(id::INFO, &elem(id::TIMESTAMP_SCALE, &[1u8; 9])),
            ),
        ]);
        assert!(parse_matroska(&wide_uint).is_err());

        // TrackEntry claiming past the Tracks parent.
        let lying_entry = concat(&[
            ebml_header("matroska"),
            elem(
                id::SEGMENT,
                &elem(
                    id::TRACKS,
                    &elem_raw_size(id::TRACK_ENTRY, &size_bytes(9999), &[0u8; 4]),
                ),
            ),
        ]);
        assert!(parse_matroska(&lying_entry).is_err());

        // Truncation inside Tracks (metadata) is an error.
        let file = sample_mkv();
        assert!(parse_matroska(&file[..file.len() / 2]).is_err());
        assert!(parse_matroska(&file[..10]).is_err());
    }

    #[test]
    fn every_prefix_and_garbage_buffer_is_safe() {
        let file = sample_mkv();
        for cut in 0..=file.len() {
            // Must return Ok or Err, never panic.
            let _ = parse_matroska(&file[..cut]);
        }
        // Deterministic pseudo-random garbage after the magic.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in [16usize, 64, 256, 4096] {
            for _ in 0..64 {
                let mut buf = EBML_MAGIC.to_vec();
                buf.extend((0..len).map(|_| next()));
                let _ = parse_matroska(&buf);
            }
        }
        // Single-byte corruption sweep over the valid file.
        for pos in 0..file.len() {
            let mut corrupted = file.clone();
            corrupted[pos] ^= 0xFF;
            let _ = parse_matroska(&corrupted);
        }
    }

    #[test]
    fn extract_utf8_cues_block_group_and_simple_block() {
        let tracks = elem(
            id::TRACKS,
            &concat(&[
                track_entry(&[
                    uint_elem(id::TRACK_NUMBER, 1),
                    uint_elem(id::TRACK_TYPE, 1),
                    str_elem(id::CODEC_ID, "V_MPEG4/ISO/AVC"),
                    // CodecPrivate (avcC) retained for decoders.
                    elem(id::CODEC_PRIVATE, &[1, 2, 3, 4]),
                ]),
                subtitle_track_entry(2, "S_TEXT/UTF8", "eng", None),
            ]),
        );
        let file = mkv(&[
            info_elem(1_000_000, Some(20_000.0)),
            tracks,
            cluster(
                1_000,
                &[
                    // Video block: skipped by track, payload unread.
                    simple_block(1, 0, 0x80, &[0xDE, 0xAD, 0xBE, 0xEF]),
                    block_group(2, 500, 0, b"Hello <i>harbor</i>", Some(1_500)),
                    simple_block(2, 3_000, 0, b"Second line\r\ntwo rows"),
                ],
            ),
            cluster(
                10_000,
                &[block_group(2, -500, 0, "Third cue".as_bytes(), Some(1_000))],
            ),
        ]);
        let info = parse_matroska(&file).unwrap();
        assert_eq!(
            info.tracks[0].codec_private.as_deref(),
            Some(&[1, 2, 3, 4][..])
        );
        let extraction = extract_subtitle_cues(&file).unwrap();
        assert!(!extraction.truncated);
        assert_eq!(extraction.dropped_cues, 0);
        assert!(extraction.skipped_tracks.is_empty());
        assert_eq!(extraction.duration_secs, Some(20.0));
        let cues = &extraction.track(2).unwrap().cues;
        assert_eq!(cues.len(), 3);
        // Raw payload text: markup kept at this layer.
        assert_eq!(cues[0].text, "Hello <i>harbor</i>");
        assert_eq!(cues[0].start_secs, 1.5);
        assert_eq!(cues[0].end_secs, Some(3.0));
        assert_eq!(cues[1].text, "Second line\ntwo rows");
        assert_eq!(cues[1].start_secs, 4.0);
        // SimpleBlock carries no duration; none is invented.
        assert_eq!(cues[1].end_secs, None);
        // Negative relative timecode against the Cluster time.
        assert_eq!(cues[2].start_secs, 9.5);
        assert_eq!(cues[2].end_secs, Some(10.5));
    }

    #[test]
    fn extract_ass_cues_use_codec_private_format() {
        // Non-default Format order (no Name/Margins/Effect):
        // block = ReadOrder,Layer,Style,Text.
        let private = b"[Script Info]\nTitle: T\n\n[Events]\n\
                        Format: Layer, Start, End, Style, Text\n";
        let tracks = elem(
            id::TRACKS,
            &concat(&[
                subtitle_track_entry(1, "S_TEXT/ASS", "jpn", Some(private)),
                subtitle_track_entry(2, "S_ASS", "eng", None),
            ]),
        );
        let file = mkv(&[
            info_elem(1_000_000, None),
            tracks,
            cluster(
                0,
                &[
                    block_group(
                        1,
                        1_000,
                        0,
                        b"0,0,Default,{\\an8}ASS hello, world\\Nsecond row",
                        Some(1_500),
                    ),
                    // Legacy full Dialogue line (default field order).
                    block_group(
                        2,
                        2_000,
                        0,
                        b"Dialogue: 0,0:00:02.00,0:00:03.00,Default,,0,0,0,,Legacy, line",
                        Some(1_000),
                    ),
                    block_group(
                        1,
                        4_000,
                        0,
                        b"Comment: 0,0:00:04.00,0:00:05.00,Default,not shown",
                        Some(1_000),
                    ),
                ],
            ),
        ]);
        let info = parse_matroska(&file).unwrap();
        assert_eq!(info.tracks[0].codec_private.as_deref(), Some(&private[..]));
        let extraction = extract_subtitle_cues(&file).unwrap();
        let ass = &extraction.track(1).unwrap().cues;
        assert_eq!(ass.len(), 1, "Comment event dropped: {ass:?}");
        assert_eq!(ass[0].text, "{\\an8}ASS hello, world\\Nsecond row");
        assert_eq!(ass[0].start_secs, 1.0);
        assert_eq!(ass[0].end_secs, Some(2.5));
        let legacy = &extraction.track(2).unwrap().cues;
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].text, "Legacy, line");
        assert_eq!(extraction.dropped_cues, 1);
    }

    #[test]
    fn extract_laced_subtitle_blocks() {
        let tracks = elem(
            id::TRACKS,
            &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
        );
        // Xiph lacing (flags 0x02): 2 frames, first size 3.
        let xiph = [1u8, 3, b'a', b'b', b'c', b'd', b'e'];
        // Fixed-size lacing (flags 0x04): 2 frames of 2 bytes.
        let fixed = [1u8, b'f', b'g', b'h', b'i'];
        // EBML lacing (flags 0x06): 3 frames sized 5, 3, rest;
        // first size vint 0x85, diff -2 as signed vint 0xBD
        // (bias 63: 0x80 | (63 - 2)).
        let ebml = [
            2u8, 0x85, 0xBD, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0',
        ];
        let file = mkv(&[
            info_elem(1_000_000, None),
            tracks,
            cluster(
                0,
                &[
                    block_group(1, 1_000, 0x02, &xiph, Some(500)),
                    block_group(1, 2_000, 0x04, &fixed, Some(500)),
                    block_group(1, 3_000, 0x06, &ebml, Some(500)),
                ],
            ),
        ]);
        let extraction = extract_subtitle_cues(&file).unwrap();
        let texts: Vec<&str> = extraction
            .track(1)
            .unwrap()
            .cues
            .iter()
            .map(|c| c.text.as_str())
            .collect();
        assert_eq!(texts, ["abc", "de", "fg", "hi", "12345", "678", "90"]);
        // Laced frames share the block timestamp and duration.
        let cues = &extraction.track(1).unwrap().cues;
        assert_eq!(cues[0].start_secs, cues[1].start_secs);
        assert_eq!(cues[4].end_secs, Some(3.5));

        // Lacing sizes past the payload are an error, not garbage.
        let bad_tracks = elem(
            id::TRACKS,
            &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
        );
        let bad = mkv(&[
            info_elem(1_000_000, None),
            bad_tracks,
            cluster(0, &[simple_block(1, 0, 0x02, &[1, 200, b'x'])]),
        ]);
        assert!(extract_subtitle_cues(&bad).is_err());
        // Fixed-size lacing that does not split evenly errors.
        let bad2 = mkv(&[
            info_elem(1_000_000, None),
            elem(
                id::TRACKS,
                &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
            ),
            cluster(0, &[simple_block(1, 0, 0x04, &[1, b'x', b'y', b'z'])]),
        ]);
        assert!(extract_subtitle_cues(&bad2).is_err());
    }

    #[test]
    fn extract_frames_indexes_video_audio_with_lacing_and_keyframes() {
        let video_entry = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 1),
            uint_elem(id::TRACK_TYPE, 1),
            str_elem(id::CODEC_ID, "V_MJPEG"),
            elem(
                id::VIDEO,
                &concat(&[
                    uint_elem(id::PIXEL_WIDTH, 64),
                    uint_elem(id::PIXEL_HEIGHT, 48),
                ]),
            ),
        ]);
        let audio_entry = track_entry(&[
            uint_elem(id::TRACK_NUMBER, 2),
            uint_elem(id::TRACK_TYPE, 2),
            str_elem(id::CODEC_ID, "A_PCM/INT/LIT"),
            elem(
                id::AUDIO,
                &concat(&[
                    f64_elem(id::SAMPLING_FREQUENCY, 48_000.0),
                    uint_elem(id::CHANNELS, 2),
                    uint_elem(id::BIT_DEPTH, 16),
                ]),
            ),
        ]);
        let file = mkv(&[
            info_elem(1_000_000, Some(2_000.0)),
            elem(id::TRACKS, &concat(&[video_entry, audio_entry])),
            cluster(
                1_000,
                &[
                    // Keyframe flag 0x80, rel 0.
                    simple_block(1, 0, 0x80, b"jpegframe1"),
                    // Xiph lacing (flags 0x02): 2 frames "ab","cde".
                    simple_block(2, 10, 0x02, &[1, 2, b'a', b'b', b'c', b'd', b'e']),
                    block_group(1, 40, 0, b"jpegframe2", Some(40)),
                ],
            ),
            cluster(2_000, &[simple_block(1, 0, 0x80, b"jpegframe3")]),
        ]);
        let all = extract_frames(&file, None).unwrap();
        assert_eq!(all.frames.len(), 5);
        assert!(!all.truncated);
        assert_eq!(all.duration_secs, Some(2.0));
        let v: Vec<_> = all.frames.iter().filter(|f| f.track_number == 1).collect();
        assert_eq!(v.len(), 3);
        assert!(v[0].keyframe && !v[1].keyframe && v[2].keyframe);
        assert_eq!(v[0].pts_secs, 1.0);
        assert_eq!(v[1].pts_secs, 1.04);
        assert_eq!(v[1].duration_secs, Some(0.04));
        assert_eq!(v[2].pts_secs, 2.0);
        assert_eq!(&file[v[0].offset..v[0].offset + v[0].len], b"jpegframe1");
        // Per-track extraction skips other tracks' payloads.
        let audio = extract_frames(&file, Some(2)).unwrap();
        assert_eq!(audio.frames.len(), 2);
        assert_eq!(
            &file[audio.frames[0].offset..audio.frames[0].offset + audio.frames[0].len],
            b"ab"
        );
        assert_eq!(
            &file[audio.frames[1].offset..audio.frames[1].offset + audio.frames[1].len],
            b"cde"
        );
        assert_eq!(audio.frames[0].pts_secs, 1.01);
    }

    #[test]
    fn webvtt_cue_payload_variants_strip_framing() {
        assert_eq!(webvtt_cue_text("Hello"), "Hello");
        assert_eq!(
            webvtt_cue_text("cue-1\n00:01.000 --> 00:02.000 align:start\nHello"),
            "Hello"
        );
        assert_eq!(
            webvtt_cue_text("align:start position:0%\nHello\nworld"),
            "Hello\nworld"
        );
        assert_eq!(webvtt_cue_text("\u{feff}<i>Hello</i>"), "<i>Hello</i>");
        // A text line that merely contains a colon is kept.
        assert_eq!(webvtt_cue_text("Note: hello\nworld"), "Note: hello\nworld");
    }

    #[test]
    fn proof_ebml_lacing_size_sum_overflow_refused() {
        // Many EBML-laced frames each claiming ~2^55 bytes:
        // the size sum must be checked, not wrap (release) /
        // panic (debug) into in-range-looking frame ranges.
        let mut payload = vec![255u8]; // 256 frames
                                       // First size: 8-byte vint, value near 2^56.
        payload.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE]);
        // Signed diffs at the 8-byte maximum (+2^55 each)
        // grow every following size further, so the size
        // sum itself overflows usize if unchecked.
        for _ in 0..254 {
            payload.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        }
        payload.extend_from_slice(b"data");
        let flags = 0x06; // EBML lacing (bits 1-2 = 3)
        assert!(lace_frames(&payload, 0, payload.len(), flags).is_err());
    }

    #[test]
    fn proof_webvtt_text_arrow_line_kept() {
        // Only an identifier/timing preamble is stripped; a
        // text line containing an arrow is cue text.
        assert_eq!(
            webvtt_cue_text("first line\nhe said a --> b\nthird"),
            "first line\nhe said a --> b\nthird"
        );
        assert_eq!(webvtt_cue_text("00:01.000 --> 00:02.000\nHello"), "Hello");
    }

    #[test]
    fn extract_skips_unsupported_codecs_and_drops_bad_cues() {
        let tracks = elem(
            id::TRACKS,
            &concat(&[
                subtitle_track_entry(1, "S_HDMV/PGS", "eng", None),
                subtitle_track_entry(2, "S_TEXT/WEBVTT", "eng", None),
                subtitle_track_entry(3, "S_TEXT/UTF8", "spa", None),
            ]),
        );
        let file = mkv(&[
            info_elem(1_000_000, None),
            tracks,
            cluster(
                0,
                &[
                    simple_block(1, 0, 0, &[0x16, 0x00, 0xFF]),
                    simple_block(2, 0, 0, b"WEBVTT cue payload"),
                    block_group(3, 1_000, 0, "Hola".as_bytes(), Some(1_000)),
                    // Invisible, empty, and invalid-UTF-8 cues drop.
                    simple_block(3, 2_000, 0x08, b"hidden"),
                    simple_block(3, 3_000, 0, b"   "),
                    simple_block(3, 4_000, 0, &[0xFF, 0xFE, 0x41]),
                ],
            ),
        ]);
        let extraction = extract_subtitle_cues(&file).unwrap();
        assert_eq!(extraction.tracks.len(), 2);
        assert_eq!(extraction.track(3).unwrap().cues.len(), 1);
        // S_TEXT/WEBVTT cues extract like the other text codecs.
        assert_eq!(
            extraction.track(2).unwrap().cues[0].text,
            "WEBVTT cue payload"
        );
        assert_eq!(extraction.dropped_cues, 3);
        assert_eq!(extraction.skipped_tracks.len(), 1);
        assert!(extraction.skipped_tracks[0].reason.contains("bitmap"));
        assert!(embedded_subtitle_codec_supported("S_TEXT/SSA"));
        assert!(embedded_subtitle_codec_supported("S_TEXT/WEBVTT"));
        assert!(!embedded_subtitle_codec_supported("S_VOBSUB"));
    }

    #[test]
    fn extract_unknown_size_cluster_then_next_cluster() {
        let tracks = elem(
            id::TRACKS,
            &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
        );
        let unknown_cluster = elem_raw_size(
            id::CLUSTER,
            &[0xFF],
            &concat(&[
                uint_elem(id::CLUSTER_TIMESTAMP, 0),
                block_group(1, 1_000, 0, b"first", Some(1_000)),
            ]),
        );
        let segment = elem_raw_size(
            id::SEGMENT,
            &[0xFF],
            &concat(&[
                info_elem(1_000_000, None),
                tracks,
                unknown_cluster,
                cluster(5_000, &[block_group(1, 0, 0, b"second", Some(1_000))]),
            ]),
        );
        let file = concat(&[ebml_header("matroska"), segment]);
        let extraction = extract_subtitle_cues(&file).unwrap();
        assert!(!extraction.truncated);
        let cues = &extraction.track(1).unwrap().cues;
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].text, "first");
        assert_eq!(cues[1].text, "second");
        assert_eq!(cues[1].start_secs, 5.0);
    }

    #[test]
    fn extract_truncated_buffer_returns_partial_cues() {
        let tracks = elem(
            id::TRACKS,
            &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
        );
        let file = mkv(&[
            info_elem(1_000_000, None),
            tracks,
            cluster(0, &[block_group(1, 1_000, 0, b"kept", Some(1_000))]),
            cluster(
                5_000,
                &[block_group(1, 0, 0, b"cut off mid-block", Some(1_000))],
            ),
        ]);
        let cut = &file[..file.len() - 5];
        let extraction = extract_subtitle_cues(cut).unwrap();
        assert!(extraction.truncated);
        let cues = &extraction.track(1).unwrap().cues;
        assert_eq!(cues.len(), 1);
        assert_eq!(cues[0].text, "kept");

        // Corruption inside a fully-present known-size Cluster
        // (block claiming past the Cluster) is an error.
        let lying_block = elem_raw_size(
            id::SIMPLE_BLOCK,
            &size_bytes(500),
            &block_payload(1, 0, 0, b"hi"),
        );
        let corrupt = mkv(&[
            info_elem(1_000_000, None),
            elem(
                id::TRACKS,
                &subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None),
            ),
            elem(
                id::CLUSTER,
                &concat(&[uint_elem(id::CLUSTER_TIMESTAMP, 0), lying_block]),
            ),
        ]);
        assert!(extract_subtitle_cues(&corrupt).is_err());
    }

    /// Real-muxer cross-check. Fixture provenance: generated
    /// 2026-12-16 with ffmpeg 8.1.2 from a 3-cue SRT and a
    /// 2-cue ASS (`ffmpeg -i subs.srt -i subs.ass -map 0:s
    /// -map 1:s -c:s copy subs-ffmpeg.mkv`); expected times
    /// below are ffprobe's packet pts/duration for that file.
    #[test]
    fn extract_ffmpeg_fixture_matches_ffprobe() {
        let data = include_bytes!("../tests/fixtures/subs-ffmpeg.mkv");
        let info = parse_matroska(data).unwrap();
        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[0].codec_id, "S_TEXT/UTF8");
        assert_eq!(subs[1].codec_id, "S_TEXT/ASS");
        assert!(subs[1].codec_private.is_some());

        let extraction = extract_subtitle_cues(data).unwrap();
        assert!(!extraction.truncated);
        assert_eq!(extraction.dropped_cues, 0);
        let srt = &extraction.track(subs[0].number).unwrap().cues;
        assert_eq!(srt.len(), 3);
        assert_eq!(
            (srt[0].start_secs, srt[0].end_secs),
            (0.5, Some(2.0)),
            "ffprobe pts 0.500 duration 1.500"
        );
        assert_eq!(srt[0].text, "Hello <i>harbor</i>");
        assert_eq!((srt[1].start_secs, srt[1].end_secs), (3.0, Some(4.25)));
        assert_eq!(srt[1].text, "Second line\ntwo rows");
        assert_eq!((srt[2].start_secs, srt[2].end_secs), (5.0, Some(6.0)));

        let ass = &extraction.track(subs[1].number).unwrap().cues;
        assert_eq!(ass.len(), 2);
        assert_eq!((ass[0].start_secs, ass[0].end_secs), (1.0, Some(2.5)));
        assert_eq!(ass[0].text, "{\\an8}ASS hello, world\\Nsecond row");
        assert_eq!((ass[1].start_secs, ass[1].end_secs), (4.0, Some(5.0)));
        assert_eq!(ass[1].text, "ASS second");

        // Every prefix is safe (Ok partial or Err, never panic).
        for cut in 0..=data.len() {
            let _ = extract_subtitle_cues(&data[..cut]);
        }
    }

    #[test]
    fn codec_labels() {
        assert_eq!(codec_label("V_MPEG4/ISO/AVC"), "H.264");
        assert_eq!(codec_label("A_MPEG/L3"), "MP3");
        assert_eq!(codec_label("S_HDMV/PGS"), "PGS subtitles");
        assert_eq!(codec_label("V_CUSTOM/XYZ"), "V_CUSTOM/XYZ");
        assert_eq!(codec_label(""), "unknown codec");
        assert!(looks_like_ebml(&sample_mkv()));
        assert!(!looks_like_ebml(b"RIFF....AVI "));
    }

    #[test]
    fn proof11_chapter_hidden_disabled_and_missing_start() {
        // ChapterFlagHidden (0x98) / ChapterFlagEnabled
        // (0x4598) chapters are not shown by players; listing
        // them as ordinary chapters misstates the file. A
        // ChapterAtom without the mandatory ChapterTimeStart
        // must not default to a chapter at 0.
        let atom = |title: &str, extra: &[Vec<u8>]| {
            let mut parts: Vec<Vec<u8>> = extra.to_vec();
            parts.push(elem(id::CHAPTER_DISPLAY, &str_elem(id::CHAP_STRING, title)));
            elem(id::CHAPTER_ATOM, &concat(&parts))
        };
        let chapters = elem(
            id::CHAPTERS,
            &elem(
                id::EDITION_ENTRY,
                &concat(&[
                    atom("Visible", &[uint_elem(id::CHAPTER_TIME_START, 0)]),
                    atom(
                        "Hidden",
                        &[
                            uint_elem(id::CHAPTER_TIME_START, 60_000),
                            uint_elem(0x98, 1),
                        ],
                    ),
                    atom(
                        "Disabled",
                        &[
                            uint_elem(id::CHAPTER_TIME_START, 120_000),
                            uint_elem(0x4598, 0),
                        ],
                    ),
                ]),
            ),
        );
        let info = parse_matroska(&mkv(&[chapters])).unwrap();
        assert_eq!(info.chapters.len(), 1, "{:?}", info.chapters);
        assert_eq!(info.chapters[0].title.as_deref(), Some("Visible"));

        let chapters = elem(
            id::CHAPTERS,
            &elem(id::EDITION_ENTRY, &atom("No start", &[])),
        );
        let err = parse_matroska(&mkv(&[chapters])).unwrap_err();
        assert!(format!("{err}").contains("ChapterTimeStart"), "{err}");
    }

    #[test]
    fn proof12_editions_are_alternatives_not_merged() {
        // EditionEntry elements are alternative chapter sets
        // (theatrical vs director's cut), not one list:
        // merging them interleaves two timelines. The
        // EditionFlagDefault (0x45DB) edition wins; a hidden
        // edition (0x45BD) is never shown; with no default the
        // first visible edition is the one players show.
        let atom = |title: &str, start: u64| {
            elem(
                id::CHAPTER_ATOM,
                &concat(&[
                    uint_elem(id::CHAPTER_TIME_START, start),
                    elem(id::CHAPTER_DISPLAY, &str_elem(id::CHAP_STRING, title)),
                ]),
            )
        };
        let edition = |flags: &[Vec<u8>], atoms: &[Vec<u8>]| {
            let mut parts: Vec<Vec<u8>> = flags.to_vec();
            parts.extend(atoms.iter().cloned());
            elem(id::EDITION_ENTRY, &concat(&parts))
        };
        let chapters = |eds: &[Vec<u8>]| elem(id::CHAPTERS, &concat(eds));
        // Default second edition wins over the first.
        let info = parse_matroska(&mkv(&[chapters(&[
            edition(&[], &[atom("Theatrical", 0)]),
            edition(
                &[uint_elem(0x45DB, 1)],
                &[atom("Director", 0), atom("Director 2", 60_000)],
            ),
        ])]))
        .unwrap();
        let titles: Vec<_> = info.chapters.iter().map(|c| c.title.as_deref()).collect();
        assert_eq!(
            titles,
            [Some("Director"), Some("Director 2")],
            "{:?}",
            info.chapters
        );
        // No default: first visible; hidden skipped.
        let info = parse_matroska(&mkv(&[chapters(&[
            edition(&[uint_elem(0x45BD, 1)], &[atom("Hidden cut", 0)]),
            edition(&[], &[atom("Shown", 0)]),
            edition(&[], &[atom("Alternate", 0)]),
        ])]))
        .unwrap();
        assert_eq!(info.chapters.len(), 1, "{:?}", info.chapters);
        assert_eq!(info.chapters[0].title.as_deref(), Some("Shown"));
        // All hidden: no chapters, not the hidden set.
        let info = parse_matroska(&mkv(&[chapters(&[edition(
            &[uint_elem(0x45BD, 1)],
            &[atom("Hidden cut", 0)],
        )])]))
        .unwrap();
        assert!(info.chapters.is_empty(), "{:?}", info.chapters);
        // Two defaults / hidden default: ambiguous, refused.
        for eds in [
            vec![
                edition(&[uint_elem(0x45DB, 1)], &[atom("A", 0)]),
                edition(&[uint_elem(0x45DB, 1)], &[atom("B", 0)]),
            ],
            vec![edition(
                &[uint_elem(0x45BD, 1), uint_elem(0x45DB, 1)],
                &[atom("A", 0)],
            )],
            // Duplicate edition flag is ambiguous too.
            vec![edition(
                &[uint_elem(0x45BD, 1), uint_elem(0x45BD, 0)],
                &[atom("A", 0)],
            )],
        ] {
            assert!(parse_matroska(&mkv(&[chapters(&eds)])).is_err(), "{eds:?}");
        }
    }

    #[test]
    fn proof12_chapter_nesting_and_duplicates_not_silent() {
        // Nesting past the depth cap was silently dropped:
        // the retained chapters read as the complete set.
        let mut atom = elem(id::CHAPTER_ATOM, &uint_elem(id::CHAPTER_TIME_START, 0));
        for _ in 0..6 {
            atom = elem(
                id::CHAPTER_ATOM,
                &concat(&[uint_elem(id::CHAPTER_TIME_START, 0), atom]),
            );
        }
        let chapters = elem(id::CHAPTERS, &elem(id::EDITION_ENTRY, &atom));
        let err = parse_matroska(&mkv(&[chapters])).unwrap_err();
        assert!(format!("{err}").contains("nest"), "{err}");
        // Duplicate ChapterFlagHidden (last-wins today) and
        // duplicate ChapString in one display (first-wins)
        // are ambiguous producer text, like duplicate
        // ChapterTimeStart already is.
        for parts in [
            vec![
                uint_elem(id::CHAPTER_TIME_START, 0),
                uint_elem(0x98, 1),
                uint_elem(0x98, 0),
            ],
            vec![
                uint_elem(id::CHAPTER_TIME_START, 0),
                elem(
                    id::CHAPTER_DISPLAY,
                    &concat(&[
                        str_elem(id::CHAP_STRING, "One"),
                        str_elem(id::CHAP_STRING, "Two"),
                    ]),
                ),
            ],
        ] {
            let chapters = elem(
                id::CHAPTERS,
                &elem(id::EDITION_ENTRY, &elem(id::CHAPTER_ATOM, &concat(&parts))),
            );
            assert!(parse_matroska(&mkv(&[chapters])).is_err());
        }
        // Duplicate Info/Tracks/Chapters top-level elements
        // (spec: at most one each) merged/last-won silently.
        let info = info_elem(1_000_000, None);
        assert!(parse_matroska(&mkv(&[info.clone(), info])).is_err());
        let tracks = tracks_elem(&[subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None)]);
        assert!(parse_matroska(&mkv(&[tracks.clone(), tracks])).is_err());
    }
}
