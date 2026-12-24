//! MP4/M4A (ISO-BMFF / QuickTime) container probe, pure Rust.
//!
//! What is real here: a defensive box walk of the metadata
//! level of an MP4/M4A/MOV file — `ftyp`/`styp` major/minor/
//! compatible brands, `moov/mvhd` timescale + duration,
//! per-track `trak/tkhd/mdia/mdhd/hdlr/minf/stbl/stsd`
//! (handler kind, track id, language, enabled/alternate-group,
//! display size, edit list, sample-table counts), sample
//! entries (`avc1`/`hvc1` dimensions + `avcC`/`hvcC` profile,
//! `mp4a` channels/sample-rate with the `esds` descriptor walk
//! resolving the real AAC object type / rate / channel count,
//! `alac` (full magic-cookie config, see [`crate::alac`]),
//! `fLaC`, `Opus`, text/subtitle entries such as
//! `tx3g`/`stpp`/`wvtt`), `udta/meta/ilst` iTunes-style
//! metadata (title/artist/album/genre/date/track/disc/cover
//! art and friends, plus `----` freeform atoms), Nero `chpl`
//! chapters, fragmented (`moof`/`mvex`) detection, and
//! faststart-vs-moov-at-end layout from the `moov`/`mdat`
//! offsets. [`probe_mp4_path`] seek-walks the top-level boxes
//! so a non-faststart file whose `moov` sits past any head
//! window still probes without reading the media payload.
//!
//! Embedded subtitle cues are extracted by
//! [`extract_subtitle_cues`] from the sample tables and
//! from fragmented-MP4 `moof`/`traf` samples alike
//! (`tx3g`/`text`/`wvtt`/`stpp` text, CEA-608 closed
//! captions from `c608`/`clcp` tracks via
//! [`crate::cea608`], and CEA-708 captions from `c708`
//! tracks via [`crate::cea708`]); other entries (generic
//! `sbtl`/`subt`, ...) are named skips, not silent gaps.
//!
//! [`index_alac_frames`] additionally expands an ALAC
//! track's sample tables into a per-frame index (file
//! offset/size/chunk, `stts` durations, exact coded-sample
//! count, seek cues) without touching frame payloads, and
//! [`index_aac_frames`] does the same for an `mp4a` AAC
//! track (resolving the `esds` AudioSpecificConfig).
//! [`Mp4AacDecoder`] synthesizes PCM for AAC-LC MP4/M4A
//! up to 8 channels through the same raw-data-block path
//! as ADTS playback ([`crate::aac_spectral`] +
//! [`crate::aac_synth`]); multichannel HE-AAC and
//! Main/SSR/LTP tracks stay indexed-only with the gap named.
//!
//! What is not: no enclosed video codec is decoded here
//! (H.264/HEVC stay honest stubs named by the probe);
//! [`crate::video`] indexes MP4 samples and decodes only
//! Motion JPEG / raw video and MP3-in-MP4 audio, so an
//! MP4 *video* file's AAC track is not played through
//! [`crate::decoder`] yet — audio-only M4A/MP4 is.
//! QuickTime chapter *tracks* are reported (via `tref/chap`)
//! but their title samples are not extracted; `chpl` titles
//! are.
//!
//! Robustness rules, same spirit as [`crate::matroska`]:
//! every read is bounds-checked, box sizes are validated
//! against their parent (a child claiming bytes past its
//! parent is refused, never half-parsed), counts in sample
//! tables must fit their box, descriptor lengths must fit
//! the `esds`, caps bound tracks/chapters/metadata/cover
//! art, and malformed input returns an error — never a
//! panic, never a giant allocation. The one clamp: a
//! top-level `mdat`/`moof`/`free` box extending past the
//! buffer is clamped and flagged `truncated`, so a
//! head-window probe of a faststart file still yields its
//! metadata; a truncated `moov` is an error, and a buffer
//! with no `moov` at all says so (it may sit past the
//! window in a non-faststart file).

use std::fmt;
use std::path::Path;

/// Hard caps so a corrupt header cannot force unbounded work.
const MAX_TRACKS: usize = 1024;
const MAX_CHAPTERS: usize = 10_000;
const MAX_METADATA_ITEMS: usize = 4096;
const MAX_CUSTOM_ITEMS: usize = 256;
const MAX_BRANDS: usize = 256;
const MAX_BOXES_PER_PARENT: usize = 100_000;
const MAX_TOP_LEVEL_BOXES: usize = 100_000;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// `moov` read cap for [`probe_mp4_path`]; sample tables for a
/// feature film are far below this.
const MAX_MOOV_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FTYP_BYTES: u64 = 1024 * 1024;
/// Caps for subtitle cue extraction ([`extract_subtitle_cues`]):
/// a feature film's subtitle track is a few thousand samples;
/// these bounds keep a corrupt sample table from forcing
/// unbounded expansion work or text allocation.
const MAX_SUBTITLE_SAMPLES: u64 = 1_000_000;
/// Aggregate retained subtitle/caption cues across all
/// tracks of one extraction (mirrors the Matroska cap).
/// The sample cap alone does not bound cues: one `stpp`
/// sample carries many cues, edit-list repeats multiply
/// them, CEA-608/708 flip-flop per frame, and many tracks
/// can point at the same sample bytes. Excess cues are
/// dropped (first wins), counted in `dropped_cues`, warned,
/// and flagged `cues_truncated` -- never silently retained
/// unbounded or presented as the complete track.
const MAX_SUBTITLE_CUES: usize = 200_000;
const MAX_SUBTITLE_CHUNKS: u64 = 1_000_000;
const MAX_SUBTITLE_TEXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXTRACTION_WARNINGS: usize = 32;
/// Edit-list segments retained for sample mapping. The
/// list is consulted per sample, so an unbounded elst is a
/// samples x segments amplifier (and one sample repeated
/// by every segment multiplies cues); real edit lists are
/// a handful of segments.
const MAX_EDIT_SEGMENTS: usize = 4096;
/// Caps for the ALAC frame index ([`index_alac_frames`]):
/// at 4096 samples/frame and 44.1 kHz, two million frames
/// is roughly 52 hours of audio.
const MAX_ALAC_SAMPLES: u64 = 2_000_000;
const MAX_ALAC_CHUNKS: u64 = 2_000_000;
/// Caps for the AAC frame index ([`index_aac_frames`]):
/// at 1024 samples/frame and 44.1 kHz, two million frames
/// is roughly 13 hours of audio. The `esds`
/// DecoderSpecificInfo copy is capped too; a real
/// AudioSpecificConfig (even with a program config
/// element) is far below this.
const MAX_AAC_SAMPLES: u64 = 2_000_000;
const MAX_AAC_CHUNKS: u64 = 2_000_000;
const MAX_DSI_BYTES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mp4Error {
    /// Corrupt/truncated input.
    Invalid(String),
    /// Recognized boxes, but not an MP4/M4A/MOV document.
    Unsupported(String),
    /// The file could not be read ([`probe_mp4_path`] only).
    Io(String),
}

impl fmt::Display for Mp4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mp4Error::Invalid(m) => write!(f, "invalid MP4/M4A: {m}"),
            Mp4Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Mp4Error::Io(m) => write!(f, "read error: {m}"),
        }
    }
}
impl std::error::Error for Mp4Error {}

type Result<T> = std::result::Result<T, Mp4Error>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Mp4Error::Invalid(msg.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackKind {
    Video,
    Audio,
    /// Timed text that may be subtitles or chapter titles.
    Text,
    Subtitle,
    Hint,
    Metadata,
    Chapter,
    Other,
}

impl TrackKind {
    pub fn label(self) -> &'static str {
        match self {
            TrackKind::Video => "video",
            TrackKind::Audio => "audio",
            TrackKind::Text => "text",
            TrackKind::Subtitle => "subtitle",
            TrackKind::Hint => "hint",
            TrackKind::Metadata => "metadata",
            TrackKind::Chapter => "chapter",
            TrackKind::Other => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VideoTrackInfo {
    pub width: u32,
    pub height: u32,
    pub depth_bits: u16,
    pub frame_count: u16,
    pub compressor_name: Option<String>,
    /// Pixel aspect ratio from `pasp`, when present and not 1:1.
    pub pixel_aspect: Option<(u32, u32)>,
    /// `colr` nclx (primaries, transfer, matrix, full-range).
    pub color: Option<(u16, u16, u16, bool)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AudioTrackInfo {
    /// Resolved channel count: `esds`/`alac`/`dOps` win over
    /// the sample-entry placeholder when present.
    pub channels: u16,
    /// Resolved sample rate in Hz (same precedence as above).
    pub sample_rate: u32,
    pub sample_size_bits: u16,
    /// Raw AudioSampleEntry fields, before `esds` resolution.
    pub entry_channels: u16,
    pub entry_sample_rate: u32,
    /// QuickTime sound description version (0 = ISO entry).
    pub entry_version: u16,
}

/// The `esds` elementary-stream descriptor, resolved.
#[derive(Clone, Debug, PartialEq)]
pub struct EsdsInfo {
    /// DecoderConfigDescriptor objectTypeIndication
    /// (0x40 = MPEG-4 Audio, 0x21 = AVC, 0xA5 = AC-3, ...).
    pub object_type: Option<u8>,
    /// DecoderConfigDescriptor streamType (5 = audio,
    /// 4 = visual), already shifted down.
    pub stream_type: Option<u8>,
    pub max_bitrate: Option<u32>,
    pub avg_bitrate: Option<u32>,
    /// AudioSpecificConfig audioObjectType (2 = AAC LC,
    /// 5 = SBR/HE-AAC, 29 = PS/HE-AAC v2, ...).
    pub audio_object_type: Option<u16>,
    /// Core object type behind an SBR/PS wrapper, when present.
    pub core_audio_object_type: Option<u16>,
    /// AudioSpecificConfig sampling frequency (the output
    /// rate for HE-AAC), when declared.
    pub sampling_frequency: Option<u32>,
    /// AudioSpecificConfig channel count (channelConfiguration
    /// 7 resolves to 8); `None` when configuration 0 leaves
    /// it to a program config element we do not parse.
    pub channels: Option<u16>,
    /// Raw DecoderSpecificInfo bytes (the
    /// AudioSpecificConfig for MPEG-4 Audio), retained so
    /// [`index_aac_frames`] can resolve the full config
    /// (GA frame-length flag, core-coder dependence) via
    /// [`crate::aac::parse_audio_specific_config`]. `None`
    /// when absent or larger than the retained-size cap.
    pub decoder_specific_info: Option<Vec<u8>>,
}

impl EsdsInfo {
    /// Friendly codec name from the object types, e.g.
    /// `AAC LC`, `HE-AAC`, `MP3`, `AC-3`.
    pub fn codec_label(&self) -> Option<String> {
        if let Some(aot) = self.audio_object_type {
            let label = match aot {
                1 => "AAC Main",
                2 => "AAC LC",
                3 => "AAC SSR",
                4 => "AAC LTP",
                5 => "HE-AAC",
                6 => "AAC Scalable",
                7 => "TwinVQ",
                17 => "ER AAC LC",
                19 => "ER AAC LTP",
                20 => "ER AAC Scalable",
                21 => "ER TwinVQ",
                22 => "ER BSAC",
                23 => "ER AAC LD",
                29 => "HE-AAC v2",
                32 => "MP3",
                33 => "MP2",
                34 => "MP1",
                _ => return Some(format!("MPEG-4 audio (object type {aot})")),
            };
            return Some(label.to_string());
        }
        let label = match self.object_type? {
            0x40 | 0x67 => "AAC",
            0x69 | 0x6B => "MP3",
            0x20 => "MPEG-4 Part 2",
            0x21 => "H.264",
            0x23 => "HEVC/H.265",
            0xA5 => "AC-3",
            0xA6 => "E-AC-3",
            0xA9 => "DTS",
            0xE1 => "WMA",
            other => return Some(format!("MPEG-4 stream (object type 0x{other:02X})")),
        };
        Some(label.to_string())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Mp4Track {
    pub id: u32,
    pub kind: TrackKind,
    /// Raw `hdlr` handler type, e.g. `vide`, `soun`, `tx3g`
    /// handlers aside this is usually `text`/`sbtl`.
    pub handler: String,
    /// Track name from `trak/udta/name` or a non-generic
    /// `hdlr` name; generic handler names are suppressed.
    pub name: Option<String>,
    /// ISO 639-2/T code from `mdhd` (`eng`, `und`, ...).
    pub language: String,
    /// BCP-47 tag from `elng`, when present.
    pub extended_language: Option<String>,
    pub enabled: bool,
    pub in_movie: bool,
    pub layer: i16,
    pub alternate_group: i16,
    /// `tkhd` display size (16.16 fixed point resolved).
    pub display_width: f64,
    pub display_height: f64,
    /// Media timescale (units per second) and duration.
    pub timescale: u32,
    pub duration_ticks: u64,
    pub duration_secs: Option<f64>,
    /// `tkhd` duration in movie-timescale units (presentation
    /// duration, edit list included).
    pub tkhd_duration_ticks: u64,
    /// First edit-list entry's media_time (start offset in
    /// media timescale units; -1 = empty edit), when present.
    pub edit_media_time: Option<i64>,
    /// First `stsd` sample-entry type, e.g. `avc1`, `mp4a`.
    pub sample_entry: String,
    pub sample_entry_count: u32,
    /// Human codec label (`H.264`, `AAC LC`, `ALAC`, ...),
    /// falling back to the raw entry type.
    pub codec_label: String,
    /// Codec profile detail from `avcC`/`hvcC`, e.g.
    /// `High profile, level 4.0`.
    pub codec_profile: Option<String>,
    pub video: Option<VideoTrackInfo>,
    pub audio: Option<AudioTrackInfo>,
    pub esds: Option<EsdsInfo>,
    /// Full ALAC magic-cookie config, for `alac` entries.
    pub alac: Option<crate::alac::AlacConfig>,
    pub max_bitrate: Option<u32>,
    pub avg_bitrate: Option<u32>,
    /// Sample-table summary (probe level; samples themselves
    /// are indexed by [`crate::video`] for video files).
    pub sample_count: u64,
    pub total_sample_bytes: u64,
    pub chunk_count: u64,
    /// `stss` sync-sample count; `None` = every sample is a
    /// sync sample (the box is absent).
    pub keyframe_count: Option<u64>,
    /// Track ids this track's `tref/chap` references (a
    /// QuickTime chapter track points at its movie track).
    pub chapter_track_ids: Vec<u32>,
}

impl Mp4Track {
    /// Frames per second implied by sample count over media
    /// duration, when both are known and plausible.
    pub fn fps(&self) -> Option<f64> {
        let secs = self.duration_secs?;
        if secs <= 0.0 || self.sample_count == 0 {
            return None;
        }
        let fps = self.sample_count as f64 / secs;
        (fps.is_finite() && fps > 0.0 && fps <= 1000.0).then_some(fps)
    }

    /// Average bitrate implied by the sample table.
    pub fn bitrate_bps(&self) -> Option<f64> {
        let secs = self.duration_secs?;
        if secs <= 0.0 || self.total_sample_bytes == 0 {
            return None;
        }
        Some(self.total_sample_bytes as f64 * 8.0 / secs)
    }

    /// True for text/subtitle tracks a player would list in
    /// a subtitle menu. Whether their cues extract depends on
    /// the sample entry ([`embedded_subtitle_codec_supported`]).
    pub fn is_subtitle(&self) -> bool {
        self.kind == TrackKind::Subtitle
            || (self.kind == TrackKind::Text
                && matches!(
                    self.sample_entry.as_str(),
                    "tx3g" | "text" | "stpp" | "wvtt" | "sbtl" | "subt" | "clcp" | "c608" | "c708"
                ))
    }

    /// One-line description for probe output and the UI, e.g.
    /// `Track 2: audio AAC LC (mp4a), 44100 Hz, 2 ch, eng`.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "Track {}: {} {}",
            self.id,
            self.kind.label(),
            self.codec_label
        );
        if !self.sample_entry.is_empty() && self.codec_label != self.sample_entry {
            out.push_str(&format!(" ({})", self.sample_entry));
        }
        match self.kind {
            TrackKind::Video => {
                if let Some(v) = &self.video {
                    if v.width > 0 && v.height > 0 {
                        out.push_str(&format!(", {}x{}", v.width, v.height));
                    }
                }
                if let Some(fps) = self.fps() {
                    out.push_str(&format!(", {fps:.2} fps"));
                }
            }
            TrackKind::Audio => {
                if let Some(a) = &self.audio {
                    if a.sample_rate > 0 {
                        out.push_str(&format!(", {} Hz", a.sample_rate));
                    }
                    if a.channels > 0 {
                        out.push_str(&format!(", {} ch", a.channels));
                    }
                }
            }
            _ => {}
        }
        if let Some(profile) = &self.codec_profile {
            out.push_str(&format!(", {profile}"));
        }
        if let Some(alac) = &self.alac {
            out.push_str(&format!(", {}", alac.describe()));
        }
        if let Some(bps) = self.bitrate_bps() {
            if bps >= 1_000_000.0 {
                out.push_str(&format!(", {:.1} Mb/s", bps / 1_000_000.0));
            } else if bps >= 1_000.0 {
                out.push_str(&format!(", {:.0} kb/s", bps / 1_000.0));
            }
        }
        let lang = self
            .extended_language
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.language);
        if !lang.is_empty() && lang != "und" && self.kind != TrackKind::Video {
            out.push_str(&format!(", {lang}"));
        }
        if let Some(name) = self.name.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!(", \"{name}\""));
        }
        if !self.enabled {
            out.push_str(", disabled");
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp4Cover {
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// iTunes-style `ilst` metadata (plus QuickTime `udta`
/// atoms). Empty/absent fields stay `None`, never invented.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mp4Metadata {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album_artist: Option<String>,
    pub album: Option<String>,
    pub genre: Option<String>,
    /// Raw `gnre` genre id (ID3v1 index + 1), when present.
    pub genre_id: Option<u16>,
    /// Raw `©day` date string, e.g. `1959-08-17`.
    pub date: Option<String>,
    pub track_number: Option<u32>,
    pub track_total: Option<u32>,
    pub disc_number: Option<u32>,
    pub disc_total: Option<u32>,
    pub composer: Option<String>,
    pub encoder: Option<String>,
    pub comment: Option<String>,
    pub description: Option<String>,
    pub lyrics: Option<String>,
    pub copyright: Option<String>,
    pub grouping: Option<String>,
    pub bpm: Option<u32>,
    pub compilation: Option<bool>,
    pub cover: Option<Mp4Cover>,
    /// `----` freeform atoms and unknown text atoms, as
    /// (key, value) in file order. Freeform keys read
    /// `mean/name`, e.g. `com.apple.iTunes/iTunSMPB`.
    pub custom: Vec<(String, String)>,
}

impl Mp4Metadata {
    /// Four-digit year parsed from the date string.
    pub fn year(&self) -> Option<u32> {
        let date = self.date.as_deref()?;
        date.get(..4)
            .filter(|y| y.chars().all(|c| c.is_ascii_digit()))
            .and_then(|y| y.parse().ok())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Mp4Chapter {
    pub title: Option<String>,
    /// Start time in seconds (`chpl` stores 100 ns units).
    pub start_secs: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Mp4Info {
    /// `ftyp` major brand (`isom`, `M4A `, `qt  `, ...);
    /// `None` for brand-less QuickTime files.
    pub major_brand: Option<String>,
    pub minor_version: Option<u32>,
    pub compatible_brands: Vec<String>,
    /// A `moof` box or `mvex` was present (fragmented MP4).
    pub fragmented: bool,
    /// `Some(true)` when `moov` precedes the first `mdat`
    /// (faststart / web-optimized), `Some(false)` when it
    /// follows it (moov at end), `None` without an `mdat`.
    pub faststart: Option<bool>,
    pub moov_offset: u64,
    pub mdat_offset: Option<u64>,
    /// Movie timescale (units per second) from `mvhd`.
    pub movie_timescale: u32,
    pub duration_ticks: u64,
    /// `mvhd` duration, or the longest track duration when
    /// the movie header carries none (fragmented files).
    pub duration_secs: Option<f64>,
    /// `mvhd` creation time, raw seconds since 1904-01-01.
    pub creation_time: Option<u64>,
    pub next_track_id: Option<u32>,
    pub tracks: Vec<Mp4Track>,
    pub metadata: Mp4Metadata,
    pub chapters: Vec<Mp4Chapter>,
    /// The buffer/file ended inside a top-level payload box
    /// (`mdat`/`moof`/...); metadata is complete, media
    /// payload may not be.
    pub truncated: bool,
    /// Non-fatal oddities worth surfacing (zero timescale,
    /// oversized cover skipped, multiple sample entries...).
    pub warnings: Vec<String>,
}

impl Mp4Info {
    pub fn first_video_track(&self) -> Option<&Mp4Track> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Video)
    }
    pub fn first_audio_track(&self) -> Option<&Mp4Track> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Audio)
    }
    pub fn subtitle_tracks(&self) -> impl Iterator<Item = &Mp4Track> {
        self.tracks.iter().filter(|t| t.is_subtitle())
    }
    pub fn is_audio_only(&self) -> bool {
        self.first_video_track().is_none() && self.first_audio_track().is_some()
    }

    /// Container label from the major brand, e.g. `M4A`,
    /// `MP4`, `QuickTime movie`.
    pub fn container_label(&self) -> String {
        match self.major_brand.as_deref().map(str::trim_end) {
            Some("M4A") => "M4A".to_string(),
            Some("M4B") => "M4B audiobook".to_string(),
            Some("M4P") => "M4P (protected)".to_string(),
            Some("M4V") => "M4V".to_string(),
            Some("qt") => "QuickTime movie".to_string(),
            Some("dash") => "DASH MP4".to_string(),
            Some("3gp4" | "3gp5" | "3gp6" | "3gpp") => "3GP".to_string(),
            Some(_) => "MP4".to_string(),
            None => "QuickTime movie".to_string(),
        }
    }

    /// Probe/UI summary lines: container + layout + duration,
    /// metadata, one line per track, chapter count. The
    /// caller adds the honest decode-status line.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut head = self.container_label();
        if let Some(brand) = &self.major_brand {
            head.push_str(&format!(" ({})", brand.trim_end()));
            if !self.compatible_brands.is_empty() {
                let compat: Vec<&str> = self
                    .compatible_brands
                    .iter()
                    .map(|b| b.trim_end())
                    .collect();
                head.push_str(&format!(" [{}]", compat.join(" ")));
            }
        }
        match self.duration_secs {
            Some(secs) => head.push_str(&format!(", duration {}", format_hms(secs))),
            None => head.push_str(", duration unknown"),
        }
        head.push_str(&format!(", {} track(s)", self.tracks.len()));
        match self.faststart {
            Some(true) => head.push_str(", faststart (moov before mdat)"),
            Some(false) => head.push_str(", moov at end"),
            None => {}
        }
        if self.fragmented {
            head.push_str(", fragmented");
        }
        if self.truncated {
            head.push_str(", truncated payload");
        }
        lines.push(head);
        let meta = &self.metadata;
        if meta.title.is_some() || meta.artist.is_some() || meta.album.is_some() {
            let mut line = String::new();
            if let Some(title) = &meta.title {
                line.push_str(&format!("\"{title}\""));
            }
            if let Some(artist) = meta.artist.as_ref().or(meta.album_artist.as_ref()) {
                if !line.is_empty() {
                    line.push_str(" - ");
                }
                line.push_str(artist);
            }
            if let Some(album) = &meta.album {
                line.push_str(&format!(" ({album})"));
            }
            if let Some(year) = meta.year() {
                line.push_str(&format!(", {year}"));
            }
            if let Some(genre) = &meta.genre {
                line.push_str(&format!(", {genre}"));
            }
            lines.push(line);
        }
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

/// Friendly label for a sample-entry type. `mp4a` resolves
/// through its `esds` when present; unknown entries are
/// returned as-is.
pub fn codec_label(entry: &str, esds: Option<&EsdsInfo>) -> String {
    if entry == "mp4a" {
        if let Some(label) = esds.and_then(|e| e.codec_label()) {
            return label;
        }
        return "MPEG-4 audio".to_string();
    }
    let label = match entry {
        "avc1" | "avc3" => "H.264",
        "hvc1" | "hev1" => "HEVC/H.265",
        "vp08" => "VP8",
        "vp09" => "VP9",
        "av01" => "AV1",
        "mp4v" => "MPEG-4 Part 2",
        "jpeg" | "mjpa" | "mjpb" | "AVRN" => "Motion JPEG",
        "png " => "PNG frames",
        "apch" | "apcn" | "apcs" | "apco" | "ap4h" => "Apple ProRes",
        "sowt" | "twos" | "in24" | "in32" | "fl32" | "fl64" | "lpcm" | "raw " => "PCM",
        "alac" => "ALAC",
        "fLaC" | "dfLa" => "FLAC",
        "Opus" => "Opus",
        "ac-3" => "AC-3",
        "ec-3" => "E-AC-3",
        "dtsh" | "dtsc" | "dtse" | "dtsl" => "DTS",
        ".mp3" | "mp3 " => "MP3",
        "samr" => "AMR-NB",
        "sawb" => "AMR-WB",
        "tx3g" => "3GPP timed text",
        "text" => "QuickTime text",
        "stpp" => "XML subtitles (TTML)",
        "wvtt" => "WebVTT subtitles",
        "sbtl" | "subt" => "Subtitles",
        "clcp" | "c608" => "CEA-608 closed captions",
        "c708" => "CEA-708 closed captions",
        "meta" => "Timed metadata",
        "tmcd" => "Timecode",
        "" => "unknown codec",
        other => return other.to_string(),
    };
    label.to_string()
}

/// True when the leading bytes carry an `ftyp`/`styp` box
/// (the ISOBMFF brand box). Brand-less QuickTime files
/// return false here but still parse via [`parse_mp4`].
pub fn looks_like_isobmff(head: &[u8]) -> bool {
    head.len() >= 8 && (&head[4..8] == b"ftyp" || &head[4..8] == b"styp")
}

// ------------------------------------------------------------------
// Box primitives
// ------------------------------------------------------------------

fn be16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn be32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn be64(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}
fn i16be(data: &[u8], off: usize) -> Option<i16> {
    be16(data, off).map(|v| v as i16)
}

/// Fourcc as text: printable ASCII kept, the iTunes `©`
/// (0xA9) rendered, anything else dotted.
fn fourcc_text(b: &[u8; 4]) -> String {
    b.iter()
        .map(|&c| match c {
            0xA9 => '©',
            0x20..=0x7E => c as char,
            _ => '.',
        })
        .collect()
}

/// One box header inside a parent payload slice.
struct BoxHeader {
    typ: [u8; 4],
    body_start: usize,
    body_end: usize,
}

/// Parse the header at `pos` in `data` (a parent payload).
/// `Ok(None)` at a clean end (including zero padding).
/// The claimed end is *not* checked against `data.len()`
/// here; callers decide clamp-vs-refuse.
fn read_header(data: &[u8], pos: usize, ctx: &str) -> Result<Option<(BoxHeader, u64)>> {
    let remaining = data.len().saturating_sub(pos);
    if remaining == 0 {
        return Ok(None);
    }
    if remaining < 8 {
        if data[pos..].iter().all(|b| *b == 0) {
            return Ok(None);
        }
        return invalid(format!(
            "{ctx}: {remaining} trailing byte(s), no box header"
        ));
    }
    let size32 = be32(data, pos).unwrap_or(0) as u64;
    let typ = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
    let mut header_len = 8usize;
    let size = if size32 == 1 {
        if remaining < 16 {
            return invalid(format!(
                "{ctx}: truncated largesize header for '{}'",
                fourcc_text(&typ)
            ));
        }
        header_len = 16;
        be64(data, pos + 8).unwrap_or(0)
    } else if size32 == 0 {
        // Extends to the end of the parent.
        remaining as u64
    } else {
        size32
    };
    if &typ == b"uuid" {
        header_len += 16;
    }
    if size < header_len as u64 {
        return invalid(format!(
            "{ctx}: box '{}' size {size} smaller than its {header_len}-byte header",
            fourcc_text(&typ)
        ));
    }
    let end = (pos as u64).checked_add(size).ok_or_else(|| {
        Mp4Error::Invalid(format!("{ctx}: box '{}' size overflows", fourcc_text(&typ)))
    })?;
    Ok(Some((
        BoxHeader {
            typ,
            body_start: pos + header_len,
            body_end: end.min(usize::MAX as u64) as usize,
        },
        end,
    )))
}

/// Iterate child boxes of a parent payload, refusing any
/// child that claims bytes past the parent.
fn for_each_child<'a>(
    data: &'a [u8],
    ctx: &str,
    f: &mut impl FnMut(&[u8; 4], &'a [u8]) -> Result<()>,
) -> Result<()> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some((header, end)) = read_header(data, pos, ctx)? {
        count += 1;
        if count > MAX_BOXES_PER_PARENT {
            return invalid(format!("{ctx}: more than {MAX_BOXES_PER_PARENT} boxes"));
        }
        if end > data.len() as u64 {
            return invalid(format!(
                "{ctx}: box '{}' at {pos} claims {} bytes, parent has {}",
                fourcc_text(&header.typ),
                end - pos as u64,
                data.len() - pos
            ));
        }
        let body = &data[header.body_start..header.body_end];
        f(&header.typ, body)?;
        pos = header.body_end;
    }
    Ok(())
}

fn need(body: &[u8], n: usize, ctx: &str) -> Result<()> {
    if body.len() < n {
        return invalid(format!(
            "{ctx}: box body {} byte(s), need at least {n}",
            body.len()
        ));
    }
    Ok(())
}

fn full_box_version(body: &[u8], ctx: &str) -> Result<u8> {
    need(body, 4, ctx)?;
    Ok(body[0])
}

// ------------------------------------------------------------------
// Top level
// ------------------------------------------------------------------

struct TopLevel<'a> {
    ftyp: Option<&'a [u8]>,
    moov: &'a [u8],
    moov_offset: u64,
    mdat_offset: Option<u64>,
    fragmented: bool,
    truncated: bool,
}

/// Parse a complete file image (or a head window whose
/// `moov` is complete, e.g. faststart).
pub fn parse_mp4(data: &[u8]) -> Result<Mp4Info> {
    if data.len() < 8 {
        return invalid("file too short for a box header");
    }
    let mut ftyp: Option<&[u8]> = None;
    let mut moov: Option<(&[u8], u64)> = None;
    let mut mdat_offset: Option<u64> = None;
    let mut fragmented = false;
    let mut truncated = false;
    let mut pos = 0usize;
    let mut first = true;
    let mut count = 0usize;
    while let Some((header, end)) = read_header(data, pos, "top level")? {
        count += 1;
        if count > MAX_TOP_LEVEL_BOXES {
            return invalid(format!("top level: more than {MAX_TOP_LEVEL_BOXES} boxes"));
        }
        if first
            && !matches!(
                &header.typ,
                b"ftyp" | b"styp" | b"moov" | b"mdat" | b"free" | b"skip" | b"wide" | b"pnot"
            )
        {
            return Err(Mp4Error::Unsupported(format!(
                "not an MP4/M4A/MOV file (first box '{}')",
                fourcc_text(&header.typ)
            )));
        }
        first = false;
        if end > data.len() as u64 {
            match &header.typ {
                // Payload boxes may run past a head window;
                // clamp and flag. Metadata boxes may not.
                b"mdat" | b"moof" | b"free" | b"skip" | b"wide" => {
                    truncated = true;
                    if &header.typ == b"mdat" && mdat_offset.is_none() {
                        mdat_offset = Some(pos as u64);
                    }
                    if &header.typ == b"moof" {
                        fragmented = true;
                    }
                    break;
                }
                other => {
                    return invalid(format!(
                        "top level: box '{}' at {pos} truncated (claims {} bytes, {} available)",
                        fourcc_text(other),
                        end - pos as u64,
                        data.len() - pos
                    ));
                }
            }
        }
        let body = &data[header.body_start..header.body_end];
        match &header.typ {
            b"ftyp" | b"styp" => {
                if ftyp.is_some() {
                    return invalid("top level: duplicate ftyp box");
                }
                ftyp = Some(body);
            }
            b"moov" => {
                if moov.is_some() {
                    return invalid("top level: duplicate moov box");
                }
                moov = Some((body, pos as u64));
            }
            b"mdat" => {
                if mdat_offset.is_none() {
                    mdat_offset = Some(pos as u64);
                }
            }
            b"moof" => fragmented = true,
            _ => {}
        }
        pos = header.body_end;
    }
    let (moov_body, moov_offset) = moov.ok_or_else(|| {
        Mp4Error::Invalid(
            "no moov box found (non-faststart file probed from a head window?)".to_string(),
        )
    })?;
    assemble(TopLevel {
        ftyp,
        moov: moov_body,
        moov_offset,
        mdat_offset,
        fragmented,
        truncated,
    })
}

/// Probe a file on disk, seek-walking top-level boxes so a
/// moov-at-end file probes without reading the `mdat`
/// payload. Only `ftyp` and `moov` bodies are read.
pub fn probe_mp4_path(path: &Path) -> Result<Mp4Info> {
    use std::io::{Read, Seek, SeekFrom};
    // Refuse non-regular files before opening (a FIFO would
    // block); only ftyp/moov bodies are read, both capped.
    let mut file = crate::bounded::open_regular_file(path)
        .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?;
    let file_len = file
        .metadata()
        .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?
        .len();
    if file_len < 8 {
        return invalid("file too short for a box header");
    }
    let mut ftyp: Option<Vec<u8>> = None;
    let mut moov: Option<(Vec<u8>, u64)> = None;
    let mut mdat_offset: Option<u64> = None;
    let mut fragmented = false;
    let mut truncated = false;
    let mut pos: u64 = 0;
    let mut first = true;
    let mut count = 0usize;
    while pos < file_len {
        count += 1;
        if count > MAX_TOP_LEVEL_BOXES {
            return invalid(format!("top level: more than {MAX_TOP_LEVEL_BOXES} boxes"));
        }
        if file_len - pos < 8 {
            // Zero padding at EOF is tolerated; anything else
            // is a truncated header.
            let mut tail = vec![0u8; (file_len - pos) as usize];
            file.seek(SeekFrom::Start(pos))
                .and_then(|_| file.read_exact(&mut tail))
                .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?;
            if tail.iter().all(|b| *b == 0) {
                break;
            }
            return invalid(format!(
                "top level: {} trailing byte(s), no box header",
                file_len - pos
            ));
        }
        let mut head = [0u8; 16];
        let head_len = ((file_len - pos).min(16)) as usize;
        file.seek(SeekFrom::Start(pos))
            .and_then(|_| file.read_exact(&mut head[..head_len]))
            .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?;
        let size32 = be32(&head, 0).unwrap_or(0) as u64;
        let typ = [head[4], head[5], head[6], head[7]];
        let mut header_len: u64 = 8;
        let size = if size32 == 1 {
            if head_len < 16 {
                return invalid(format!(
                    "top level: truncated largesize header for '{}'",
                    fourcc_text(&typ)
                ));
            }
            header_len = 16;
            be64(&head, 8).unwrap_or(0)
        } else if size32 == 0 {
            file_len - pos
        } else {
            size32
        };
        if &typ == b"uuid" {
            header_len += 16;
        }
        if size < header_len {
            return invalid(format!(
                "top level: box '{}' size {size} smaller than its {header_len}-byte header",
                fourcc_text(&typ)
            ));
        }
        if first
            && !matches!(
                &typ,
                b"ftyp" | b"styp" | b"moov" | b"mdat" | b"free" | b"skip" | b"wide" | b"pnot"
            )
        {
            return Err(Mp4Error::Unsupported(format!(
                "not an MP4/M4A/MOV file (first box '{}')",
                fourcc_text(&typ)
            )));
        }
        first = false;
        let end = pos.checked_add(size).ok_or_else(|| {
            Mp4Error::Invalid(format!(
                "top level: box '{}' size overflows",
                fourcc_text(&typ)
            ))
        })?;
        if end > file_len {
            match &typ {
                b"mdat" | b"moof" | b"free" | b"skip" | b"wide" => {
                    truncated = true;
                    if &typ == b"mdat" && mdat_offset.is_none() {
                        mdat_offset = Some(pos);
                    }
                    if &typ == b"moof" {
                        fragmented = true;
                    }
                    break;
                }
                other => {
                    return invalid(format!(
                        "top level: box '{}' at {pos} truncated (claims {size} bytes, {} available)",
                        fourcc_text(other),
                        file_len - pos
                    ));
                }
            }
        }
        match &typ {
            b"ftyp" | b"styp" => {
                if ftyp.is_some() {
                    return invalid("top level: duplicate ftyp box");
                }
                let body_len = size - header_len;
                if body_len > MAX_FTYP_BYTES {
                    return invalid(format!("ftyp box implausibly large ({body_len} bytes)"));
                }
                let mut body = vec![0u8; body_len as usize];
                file.seek(SeekFrom::Start(pos + header_len))
                    .and_then(|_| file.read_exact(&mut body))
                    .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?;
                ftyp = Some(body);
            }
            b"moov" => {
                if moov.is_some() {
                    return invalid("top level: duplicate moov box");
                }
                let body_len = size - header_len;
                if body_len > MAX_MOOV_BYTES {
                    return Err(Mp4Error::Unsupported(format!(
                        "moov box too large to probe ({body_len} bytes)"
                    )));
                }
                let mut body = vec![0u8; body_len as usize];
                file.seek(SeekFrom::Start(pos + header_len))
                    .and_then(|_| file.read_exact(&mut body))
                    .map_err(|e| Mp4Error::Io(format!("{}: {e}", path.display())))?;
                moov = Some((body, pos));
            }
            b"mdat" => {
                if mdat_offset.is_none() {
                    mdat_offset = Some(pos);
                }
            }
            b"moof" => fragmented = true,
            _ => {}
        }
        pos = end;
    }
    let (moov_body, moov_offset) =
        moov.ok_or_else(|| Mp4Error::Invalid("no moov box found in file".to_string()))?;
    assemble(TopLevel {
        ftyp: ftyp.as_deref(),
        moov: &moov_body,
        moov_offset,
        mdat_offset,
        fragmented,
        truncated,
    })
}

fn assemble(top: TopLevel) -> Result<Mp4Info> {
    let mut info = Mp4Info {
        major_brand: None,
        minor_version: None,
        compatible_brands: Vec::new(),
        fragmented: top.fragmented,
        faststart: top.mdat_offset.map(|mdat| top.moov_offset < mdat),
        moov_offset: top.moov_offset,
        mdat_offset: top.mdat_offset,
        movie_timescale: 0,
        duration_ticks: 0,
        duration_secs: None,
        creation_time: None,
        next_track_id: None,
        tracks: Vec::new(),
        metadata: Mp4Metadata::default(),
        chapters: Vec::new(),
        truncated: top.truncated,
        warnings: Vec::new(),
    };
    if let Some(ftyp) = top.ftyp {
        parse_ftyp(ftyp, &mut info)?;
    }
    parse_moov(top.moov, &mut info)?;
    if info.tracks.is_empty() {
        return invalid("moov declares no tracks");
    }
    // A track referenced by another track's tref/chap is a
    // QuickTime chapter track, not a subtitle track, even
    // though its handler/entry look like timed text.
    let chapter_ids: Vec<u32> = info
        .tracks
        .iter()
        .flat_map(|t| t.chapter_track_ids.iter().copied())
        .collect();
    for track in &mut info.tracks {
        if chapter_ids.contains(&track.id) {
            track.kind = TrackKind::Chapter;
        }
        if track.duration_secs.is_none()
            && info.movie_timescale > 0
            && track.tkhd_duration_ticks > 0
        {
            track.duration_secs =
                Some(track.tkhd_duration_ticks as f64 / info.movie_timescale as f64);
        }
    }
    // Playback duration is the longest track's presentation
    // duration; mvhd is the fallback (fragmented files) and
    // is cross-checked, since some muxers write a movie
    // duration that disagrees with every track.
    let track_max = info
        .tracks
        .iter()
        // Chapter tracks are metadata; their span must not
        // stretch the reported playback duration.
        .filter(|t| t.kind != TrackKind::Chapter)
        .filter_map(|t| {
            let presentation = if info.movie_timescale > 0 && t.tkhd_duration_ticks > 0 {
                Some(t.tkhd_duration_ticks as f64 / info.movie_timescale as f64)
            } else {
                None
            };
            presentation.or(t.duration_secs)
        })
        .fold(None, |acc: Option<f64>, d| {
            Some(acc.map_or(d, |a| a.max(d)))
        });
    let mvhd_secs = if info.movie_timescale > 0 && info.duration_ticks > 0 {
        Some(info.duration_ticks as f64 / info.movie_timescale as f64)
    } else {
        if info.movie_timescale == 0 && info.duration_ticks > 0 {
            info.warnings
                .push("mvhd timescale is zero; movie duration unknown".to_string());
        }
        None
    };
    match (track_max, mvhd_secs) {
        (Some(track), Some(mvhd)) => {
            if (track - mvhd).abs() > 1.0 {
                info.warnings.push(format!(
                    "mvhd duration {mvhd:.1}s differs from longest track {track:.1}s; using track duration"
                ));
            }
            info.duration_secs = Some(track);
        }
        (Some(track), None) => info.duration_secs = Some(track),
        (None, mvhd) => {
            info.duration_secs = mvhd;
            if info.duration_secs.is_none() && info.fragmented {
                info.warnings.push(
                    "fragmented file carries no movie/track duration; duration unknown".to_string(),
                );
            }
        }
    }
    Ok(info)
}

fn parse_ftyp(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    need(body, 8, "ftyp")?;
    if (body.len() - 8) % 4 != 0 {
        return invalid(format!(
            "ftyp: compatible brands not a multiple of 4 ({} trailing bytes)",
            body.len() - 8
        ));
    }
    let brand = |off: usize| fourcc_text(&[body[off], body[off + 1], body[off + 2], body[off + 3]]);
    info.major_brand = Some(brand(0));
    info.minor_version = be32(body, 4);
    let count = (body.len() - 8) / 4;
    if count > MAX_BRANDS {
        return invalid(format!("ftyp: {count} compatible brands"));
    }
    info.compatible_brands = (0..count).map(|i| brand(8 + i * 4)).collect();
    Ok(())
}

// ------------------------------------------------------------------
// moov and below
// ------------------------------------------------------------------

fn parse_moov(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    let mut saw_mvhd = false;
    for_each_child(body, "moov", &mut |typ, child| {
        match typ {
            b"mvhd" => {
                if saw_mvhd {
                    if info.warnings.len() < 64 {
                        info.warnings.push("duplicate mvhd; first wins".to_string());
                    }
                } else {
                    saw_mvhd = true;
                    parse_mvhd(child, info)?;
                }
            }
            b"trak" => {
                if info.tracks.len() >= MAX_TRACKS {
                    return invalid(format!("moov: more than {MAX_TRACKS} tracks"));
                }
                let track = parse_trak(child, &mut info.warnings)?;
                info.tracks.push(track);
            }
            b"udta" => parse_udta(child, info)?,
            b"meta" => parse_meta(child, info)?,
            b"mvex" => info.fragmented = true,
            b"chpl" => parse_chpl(child, info)?,
            _ => {}
        }
        Ok(())
    })?;
    if !saw_mvhd {
        info.warnings.push("moov has no mvhd".to_string());
    }
    Ok(())
}

fn parse_mvhd(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    let version = full_box_version(body, "mvhd")?;
    match version {
        0 => {
            need(body, 20, "mvhd")?;
            info.creation_time = be32(body, 4).map(|v| v as u64);
            info.movie_timescale = be32(body, 12).unwrap_or(0);
            info.duration_ticks = be32(body, 16).unwrap_or(0) as u64;
        }
        1 => {
            need(body, 32, "mvhd")?;
            info.creation_time = be64(body, 4);
            info.movie_timescale = be32(body, 20).unwrap_or(0);
            info.duration_ticks = be64(body, 24).unwrap_or(0);
        }
        other => return invalid(format!("mvhd: unsupported version {other}")),
    }
    // next_track_id is the final u32 of the full box.
    if body.len() >= 4 {
        info.next_track_id = be32(body, body.len() - 4);
    }
    Ok(())
}

fn blank_track() -> Mp4Track {
    Mp4Track {
        id: 0,
        kind: TrackKind::Other,
        handler: String::new(),
        name: None,
        language: String::new(),
        extended_language: None,
        enabled: true,
        in_movie: true,
        layer: 0,
        alternate_group: 0,
        display_width: 0.0,
        display_height: 0.0,
        timescale: 0,
        duration_ticks: 0,
        duration_secs: None,
        tkhd_duration_ticks: 0,
        edit_media_time: None,
        sample_entry: String::new(),
        sample_entry_count: 0,
        codec_label: String::new(),
        codec_profile: None,
        video: None,
        audio: None,
        esds: None,
        alac: None,
        max_bitrate: None,
        avg_bitrate: None,
        sample_count: 0,
        total_sample_bytes: 0,
        chunk_count: 0,
        keyframe_count: None,
        chapter_track_ids: Vec::new(),
    }
}

fn parse_trak(body: &[u8], warnings: &mut Vec<String>) -> Result<Mp4Track> {
    let mut track = blank_track();
    let mut handler_name: Option<String> = None;
    // Duplicate singleton boxes: first wins, warned (the
    // mvhd precedent), never a silent overwrite/merge.
    let mut saw_tkhd = false;
    let mut saw_mdia = false;
    let mut saw_elst = false;
    for_each_child(body, "trak", &mut |typ, child| {
        match typ {
            b"tkhd" => {
                if saw_tkhd {
                    if warnings.len() < 64 {
                        warnings.push("duplicate tkhd; first wins".to_string());
                    }
                } else {
                    saw_tkhd = true;
                    parse_tkhd(child, &mut track)?;
                }
            }
            b"edts" => {
                for_each_child(child, "edts", &mut |typ, child| {
                    if typ == b"elst" {
                        if saw_elst {
                            if warnings.len() < 64 {
                                warnings.push("duplicate elst; first wins".to_string());
                            }
                        } else {
                            saw_elst = true;
                            parse_elst(child, &mut track)?;
                        }
                    }
                    Ok(())
                })?;
            }
            b"mdia" => {
                if saw_mdia {
                    if warnings.len() < 64 {
                        warnings.push("duplicate mdia; first wins".to_string());
                    }
                } else {
                    saw_mdia = true;
                    parse_mdia(child, &mut track, &mut handler_name, warnings)?;
                }
            }
            b"tref" => {
                for_each_child(child, "tref", &mut |typ, child| {
                    if typ == b"chap" {
                        if child.len() % 4 != 0 {
                            return invalid("tref/chap: track ids not a multiple of 4");
                        }
                        for i in 0..child.len() / 4 {
                            if let Some(id) = be32(child, i * 4) {
                                track.chapter_track_ids.push(id);
                            }
                        }
                    }
                    Ok(())
                })?;
            }
            b"udta" => {
                for_each_child(child, "trak/udta", &mut |typ, child| {
                    if typ == b"name" {
                        track.name = qt_text(child).filter(|s| !s.is_empty());
                    }
                    Ok(())
                })?;
            }
            _ => {}
        }
        Ok(())
    })?;
    if track.name.is_none() {
        track.name = handler_name.filter(|n| !is_generic_handler_name(n));
    }
    track.kind = track_kind(&track.handler, &track.sample_entry);
    track.codec_label = codec_label(&track.sample_entry, track.esds.as_ref());
    if track.timescale > 0 && track.duration_ticks > 0 {
        track.duration_secs = Some(track.duration_ticks as f64 / track.timescale as f64);
    }
    Ok(track)
}

fn is_generic_handler_name(name: &str) -> bool {
    matches!(
        name,
        "VideoHandler"
            | "SoundHandler"
            | "SubtitleHandler"
            | "TextHandler"
            | "HintHandler"
            | "DataHandler"
            | "Alias Data Handler"
            | "Core Media Audio"
            | "Core Media Video"
            | "Core Media Text"
            | "Core Media Subtitle"
    ) || name.starts_with("ISO Media file produced by")
}

fn track_kind(handler: &str, entry: &str) -> TrackKind {
    match handler {
        "vide" => TrackKind::Video,
        "soun" => TrackKind::Audio,
        "sbtl" | "subt" | "clcp" => TrackKind::Subtitle,
        "text" => TrackKind::Text,
        "hint" => TrackKind::Hint,
        "meta" => TrackKind::Metadata,
        "chap" => TrackKind::Chapter,
        _ => match entry {
            "tx3g" | "text" | "stpp" | "wvtt" | "sbtl" | "subt" | "clcp" | "c608" | "c708" => {
                TrackKind::Subtitle
            }
            _ => TrackKind::Other,
        },
    }
}

fn parse_tkhd(body: &[u8], track: &mut Mp4Track) -> Result<()> {
    let version = full_box_version(body, "tkhd")?;
    let flags = be32(body, 0).unwrap_or(0) & 0x00FF_FFFF;
    track.enabled = flags & 0x1 != 0;
    track.in_movie = flags & 0x2 != 0;
    let (id_off, dur_off, tail_off) = match version {
        0 => (12, 20, 32),
        1 => (20, 28, 44),
        other => return invalid(format!("tkhd: unsupported version {other}")),
    };
    need(body, tail_off + 8, "tkhd")?;
    track.id = be32(body, id_off).unwrap_or(0);
    track.tkhd_duration_ticks = if version == 1 {
        be64(body, dur_off).unwrap_or(0)
    } else {
        be32(body, dur_off).unwrap_or(0) as u64
    };
    // Reserved(8) precedes layer/alternate_group/volume.
    track.layer = i16be(body, tail_off).unwrap_or(0);
    track.alternate_group = i16be(body, tail_off + 2).unwrap_or(0);
    // Width/height are the last 8 bytes (16.16 fixed).
    if body.len() >= 8 {
        track.display_width = be32(body, body.len() - 8).unwrap_or(0) as f64 / 65536.0;
        track.display_height = be32(body, body.len() - 4).unwrap_or(0) as f64 / 65536.0;
    }
    Ok(())
}

fn parse_elst(body: &[u8], track: &mut Mp4Track) -> Result<()> {
    let version = full_box_version(body, "elst")?;
    need(body, 8, "elst")?;
    let count = be32(body, 4).unwrap_or(0) as usize;
    let entry_len = if version == 1 { 20 } else { 12 };
    if version > 1 {
        return invalid(format!("elst: unsupported version {version}"));
    }
    if 8 + count.saturating_mul(entry_len) > body.len() {
        return invalid(format!(
            "elst: {count} entries claim {} bytes, box has {}",
            8 + count * entry_len,
            body.len()
        ));
    }
    if count > 0 {
        track.edit_media_time = Some(if version == 1 {
            be64(body, 16).unwrap_or(0) as i64
        } else {
            be32(body, 12).unwrap_or(0) as i32 as i64
        });
    }
    Ok(())
}

fn parse_mdia(
    body: &[u8],
    track: &mut Mp4Track,
    handler_name: &mut Option<String>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for_each_child(body, "mdia", &mut |typ, child| {
        match typ {
            b"mdhd" => parse_mdhd(child, track)?,
            b"hdlr" => {
                need(child, 12, "hdlr")?;
                track.handler = fourcc_text(&[child[8], child[9], child[10], child[11]]);
                if child.len() > 24 {
                    let raw = &child[24..];
                    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                    let name = String::from_utf8_lossy(&raw[..end]).trim().to_string();
                    if !name.is_empty() {
                        *handler_name = Some(name);
                    }
                }
            }
            b"elng" => {
                full_box_version(child, "elng")?;
                let raw = &child[4..];
                let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                let tag = String::from_utf8_lossy(&raw[..end]).trim().to_string();
                if !tag.is_empty() {
                    track.extended_language = Some(tag);
                }
            }
            b"minf" => {
                for_each_child(child, "minf", &mut |typ, child| {
                    if typ == b"stbl" {
                        parse_stbl(child, track, warnings)?;
                    }
                    Ok(())
                })?;
            }
            _ => {}
        }
        Ok(())
    })
}

fn parse_mdhd(body: &[u8], track: &mut Mp4Track) -> Result<()> {
    let version = full_box_version(body, "mdhd")?;
    let (ts_off, dur_off, lang_off) = match version {
        0 => (12, 16, 20),
        1 => (20, 24, 32),
        other => return invalid(format!("mdhd: unsupported version {other}")),
    };
    need(body, lang_off + 2, "mdhd")?;
    track.timescale = be32(body, ts_off).unwrap_or(0);
    track.duration_ticks = if version == 1 {
        be64(body, dur_off).unwrap_or(0)
    } else {
        be32(body, dur_off).unwrap_or(0) as u64
    };
    let packed = be16(body, lang_off).unwrap_or(0);
    if packed != 0 {
        let ch = |shift: u16| {
            let v = ((packed >> shift) & 0x1F) as u8;
            if v == 0 {
                '?'
            } else {
                (v + 0x60) as char
            }
        };
        track.language = [ch(10), ch(5), ch(0)].iter().collect();
    }
    Ok(())
}

/// Validate a counted table box: full-box header + count,
/// then `count` fixed-size entries must fit the body.
fn counted_entries(body: &[u8], entry_len: usize, ctx: &str) -> Result<u32> {
    full_box_version(body, ctx)?;
    need(body, 8, ctx)?;
    let count = be32(body, 4).unwrap_or(0);
    let claimed = 8u64 + count as u64 * entry_len as u64;
    if claimed > body.len() as u64 {
        return invalid(format!(
            "{ctx}: {count} entries claim {claimed} bytes, box has {}",
            body.len()
        ));
    }
    Ok(count)
}

fn parse_stbl(body: &[u8], track: &mut Mp4Track, warnings: &mut Vec<String>) -> Result<()> {
    for_each_child(body, "stbl", &mut |typ, child| {
        match typ {
            b"stsd" => parse_stsd(child, track, warnings)?,
            b"stts" => {
                counted_entries(child, 8, "stts")?;
            }
            b"ctts" => {
                counted_entries(child, 8, "ctts")?;
            }
            b"stsc" => {
                counted_entries(child, 12, "stsc")?;
            }
            b"stco" => {
                track.chunk_count = counted_entries(child, 4, "stco")? as u64;
            }
            b"co64" => {
                track.chunk_count = counted_entries(child, 8, "co64")? as u64;
            }
            b"stss" => {
                track.keyframe_count = Some(counted_entries(child, 4, "stss")? as u64);
            }
            b"stsz" => {
                full_box_version(child, "stsz")?;
                need(child, 12, "stsz")?;
                let sample_size = be32(child, 4).unwrap_or(0) as u64;
                let count = be32(child, 8).unwrap_or(0) as u64;
                track.sample_count = count;
                if sample_size > 0 {
                    track.total_sample_bytes = sample_size.checked_mul(count).ok_or_else(|| {
                        Mp4Error::Invalid("stsz: total sample bytes overflow".to_string())
                    })?;
                } else {
                    if 12 + count.saturating_mul(4) > child.len() as u64 {
                        return invalid(format!(
                            "stsz: {count} sizes claim {} bytes, box has {}",
                            12 + count * 4,
                            child.len()
                        ));
                    }
                    let mut total: u64 = 0;
                    for i in 0..count as usize {
                        total += be32(child, 12 + i * 4).unwrap_or(0) as u64;
                    }
                    track.total_sample_bytes = total;
                }
            }
            b"stz2" => {
                // Compact sample sizes: reserved(3) field_size(1)
                // count(4), then packed sizes.
                full_box_version(child, "stz2")?;
                need(child, 12, "stz2")?;
                let field_size = child[7];
                let count = be32(child, 8).unwrap_or(0) as u64;
                let bytes_needed = match field_size {
                    4 => count.div_ceil(2),
                    8 => count,
                    16 => count * 2,
                    other => return invalid(format!("stz2: bad field size {other}")),
                };
                if 12 + bytes_needed > child.len() as u64 {
                    return invalid(format!(
                        "stz2: {count} sizes claim {} bytes, box has {}",
                        12 + bytes_needed,
                        child.len()
                    ));
                }
                track.sample_count = count;
            }
            _ => {}
        }
        Ok(())
    })
}

// ------------------------------------------------------------------
// Sample entries
// ------------------------------------------------------------------

fn parse_stsd(body: &[u8], track: &mut Mp4Track, warnings: &mut Vec<String>) -> Result<()> {
    full_box_version(body, "stsd")?;
    need(body, 8, "stsd")?;
    let count = be32(body, 4).unwrap_or(0);
    track.sample_entry_count = count;
    if count == 0 {
        warnings.push(format!(
            "track {}: stsd declares no sample entries",
            track.id
        ));
        return Ok(());
    }
    if count > 1 {
        warnings.push(format!(
            "track {}: {count} sample entries; only the first is described",
            track.id
        ));
    }
    // Entries are boxes; validate every declared entry fits,
    // describe the first.
    let mut pos = 8usize;
    for i in 0..count {
        let Some((header, end)) = read_header(body, pos, "stsd")? else {
            return invalid(format!("stsd: declares {count} entries, found {i}"));
        };
        if end > body.len() as u64 {
            return invalid(format!(
                "stsd: entry '{}' claims {} bytes, box has {} left",
                fourcc_text(&header.typ),
                end - pos as u64,
                body.len() - pos
            ));
        }
        if i == 0 {
            track.sample_entry = fourcc_text(&header.typ);
            let entry_body = &body[header.body_start..header.body_end];
            parse_sample_entry(&header.typ, entry_body, track, warnings)?;
        }
        pos = header.body_end;
    }
    Ok(())
}

fn parse_sample_entry(
    typ: &[u8; 4],
    body: &[u8],
    track: &mut Mp4Track,
    warnings: &mut Vec<String>,
) -> Result<()> {
    // Every sample entry starts reserved(6) + data_reference(2).
    need(body, 8, "sample entry")?;
    let handler = track.handler.as_str();
    let is_visual = handler == "vide"
        || matches!(
            typ,
            b"avc1"
                | b"avc3"
                | b"hvc1"
                | b"hev1"
                | b"vp08"
                | b"vp09"
                | b"av01"
                | b"mp4v"
                | b"jpeg"
                | b"mjpa"
                | b"mjpb"
                | b"png "
        );
    let is_audio = handler == "soun"
        || matches!(
            typ,
            b"mp4a"
                | b"alac"
                | b"fLaC"
                | b"dfLa"
                | b"Opus"
                | b"ac-3"
                | b"ec-3"
                | b".mp3"
                | b"sowt"
                | b"twos"
                | b"in24"
                | b"in32"
                | b"fl32"
                | b"fl64"
        );
    if is_visual {
        parse_visual_entry(body, track)?;
    } else if is_audio {
        parse_audio_entry(typ, body, track, warnings)?;
    }
    // Text/subtitle/metadata entries carry codec-specific
    // structs we do not need beyond the entry type; their
    // child boxes (ftab etc.) are not validated further.
    Ok(())
}

fn parse_visual_entry(body: &[u8], track: &mut Mp4Track) -> Result<()> {
    // VisualSampleEntry fixed part is 78 bytes of body.
    need(body, 78, "visual sample entry")?;
    let width = be16(body, 24).unwrap_or(0) as u32;
    let height = be16(body, 26).unwrap_or(0) as u32;
    let frame_count = be16(body, 40).unwrap_or(0);
    let compressor_len = (body[42] as usize).min(31);
    let compressor = String::from_utf8_lossy(&body[43..43 + compressor_len])
        .trim()
        .to_string();
    let depth = be16(body, 74).unwrap_or(0);
    let mut video = VideoTrackInfo {
        width,
        height,
        depth_bits: depth,
        frame_count,
        compressor_name: (!compressor.is_empty()).then_some(compressor),
        pixel_aspect: None,
        color: None,
    };
    for_each_child(&body[78..], "visual sample entry", &mut |typ, child| {
        match typ {
            b"avcC" => {
                need(child, 4, "avcC")?;
                let profile = match child[1] {
                    66 => "Baseline",
                    77 => "Main",
                    88 => "Extended",
                    100 => "High",
                    110 => "High 10",
                    122 => "High 4:2:2",
                    244 => "High 4:4:4 Predictive",
                    44 => "CAVLC 4:4:4",
                    other => {
                        track.codec_profile = Some(format!(
                            "profile {other}, level {:.1}",
                            child[3] as f64 / 10.0
                        ));
                        return Ok(());
                    }
                };
                track.codec_profile = Some(format!(
                    "{profile} profile, level {:.1}",
                    child[3] as f64 / 10.0
                ));
            }
            b"hvcC" => {
                need(child, 13, "hvcC")?;
                let tier = if child[1] & 0x20 != 0 { "high" } else { "main" };
                let profile_idc = child[1] & 0x1F;
                let profile = match profile_idc {
                    1 => "Main".to_string(),
                    2 => "Main 10".to_string(),
                    3 => "Main Still Picture".to_string(),
                    other => format!("profile {other}"),
                };
                track.codec_profile = Some(format!(
                    "{profile} profile, {tier} tier, level {:.1}",
                    child[12] as f64 / 30.0
                ));
            }
            b"pasp" => {
                need(child, 8, "pasp")?;
                let h = be32(child, 0).unwrap_or(0);
                let v = be32(child, 4).unwrap_or(0);
                if h > 0 && v > 0 && h != v {
                    video.pixel_aspect = Some((h, v));
                }
            }
            b"colr" => {
                if child.len() >= 11 && &child[0..4] == b"nclx" {
                    video.color = Some((
                        be16(child, 4).unwrap_or(0),
                        be16(child, 6).unwrap_or(0),
                        be16(child, 8).unwrap_or(0),
                        child[10] & 0x80 != 0,
                    ));
                }
            }
            b"btrt" => parse_btrt(child, track)?,
            _ => {}
        }
        Ok(())
    })?;
    track.video = Some(video);
    Ok(())
}

fn parse_btrt(body: &[u8], track: &mut Mp4Track) -> Result<()> {
    need(body, 12, "btrt")?;
    let max = be32(body, 4).unwrap_or(0);
    let avg = be32(body, 8).unwrap_or(0);
    if max > 0 {
        track.max_bitrate = Some(max);
    }
    if avg > 0 {
        track.avg_bitrate = Some(avg);
    }
    Ok(())
}

fn parse_audio_entry(
    typ: &[u8; 4],
    body: &[u8],
    track: &mut Mp4Track,
    warnings: &mut Vec<String>,
) -> Result<()> {
    need(body, 28, "audio sample entry")?;
    let version = be16(body, 8).unwrap_or(0);
    let mut audio = AudioTrackInfo {
        channels: be16(body, 16).unwrap_or(0),
        sample_rate: be32(body, 24).unwrap_or(0) >> 16,
        sample_size_bits: be16(body, 18).unwrap_or(0),
        entry_channels: be16(body, 16).unwrap_or(0),
        entry_sample_rate: be32(body, 24).unwrap_or(0) >> 16,
        entry_version: version,
    };
    let children_at = match version {
        0 => 28,
        1 => {
            // QuickTime v1 adds samples/bytes-per-packet fields.
            need(body, 44, "audio sample entry v1")?;
            44
        }
        2 => {
            // QuickTime v2: f64 sample rate + channel count in
            // the extended struct; sizeOfStructOnly at 28.
            need(body, 64, "audio sample entry v2")?;
            let rate = f64::from_be_bytes([
                body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
            ]);
            if rate.is_finite() && rate > 0.0 && rate <= u32::MAX as f64 {
                audio.sample_rate = rate.round() as u32;
                audio.entry_sample_rate = audio.sample_rate;
            }
            let channels = be32(body, 40).unwrap_or(0);
            if channels > 0 && channels <= u16::MAX as u32 {
                audio.channels = channels as u16;
                audio.entry_channels = audio.channels;
            }
            audio.sample_size_bits = be32(body, 48).unwrap_or(0).min(u16::MAX as u32) as u16;
            let struct_only = be32(body, 28).unwrap_or(0) as usize;
            if struct_only >= 56 && 8 + struct_only <= body.len() {
                8 + struct_only
            } else {
                64
            }
        }
        other => {
            warnings.push(format!(
                "track {}: unknown audio sample entry version {other}; codec config not parsed",
                track.id
            ));
            track.audio = Some(audio);
            return Ok(());
        }
    };
    // PCM entry types carry their depth in the name.
    match typ {
        b"in24" => audio.sample_size_bits = 24,
        b"in32" | b"fl32" => audio.sample_size_bits = 32,
        b"fl64" => audio.sample_size_bits = 64,
        _ => {}
    }
    let children = &body[children_at.min(body.len())..];
    let mut chan_layout: Option<u32> = None;
    parse_audio_children(children, track, &mut audio, &mut chan_layout, warnings, 0)?;
    if let (Some(config), Some(tag)) = (&mut track.alac, chan_layout) {
        // Only claim a sibling layout that describes the
        // config's own channel count.
        if config.channel_layout_tag.is_none() && tag & 0xFFFF == config.channels as u32 {
            config.channel_layout_tag = Some(tag);
        }
    }
    // esds/alac/dOps resolution wins over entry placeholders.
    if let Some(esds) = &track.esds {
        if let Some(rate) = esds.sampling_frequency.filter(|r| *r > 0) {
            audio.sample_rate = rate;
        }
        if let Some(ch) = esds.channels.filter(|c| *c > 0) {
            audio.channels = ch;
        }
        if track.max_bitrate.is_none() {
            track.max_bitrate = esds.max_bitrate.filter(|b| *b > 0);
        }
        if track.avg_bitrate.is_none() {
            track.avg_bitrate = esds.avg_bitrate.filter(|b| *b > 0);
        }
    }
    track.audio = Some(audio);
    Ok(())
}

fn parse_audio_children(
    children: &[u8],
    track: &mut Mp4Track,
    audio: &mut AudioTrackInfo,
    chan_layout: &mut Option<u32>,
    warnings: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    // `wave` wrappers nest recursively; a hostile entry with
    // thousands of nested waves would overflow the stack
    // (abort, not a catchable error). Real files nest at most
    // a couple of levels.
    if depth > 4 {
        return invalid("audio sample entry: wave nesting too deep");
    }
    for_each_child(children, "audio sample entry", &mut |typ, child| {
        match typ {
            b"esds" => {
                track.esds = Some(parse_esds(child)?);
            }
            b"alac" => {
                // Magic cookie: version/flags word, then the
                // 24-byte ALACSpecificConfig and an optional
                // chan section (see crate::alac). The config
                // wins over the sample-entry placeholders.
                let version = full_box_version(child, "alac")?;
                if version != 0 {
                    return invalid(format!("alac: unsupported version {version}"));
                }
                let config = crate::alac::AlacConfig::parse_magic_cookie(child)
                    .map_err(Mp4Error::Invalid)?;
                audio.sample_size_bits = config.bit_depth as u16;
                audio.channels = config.channels as u16;
                audio.sample_rate = config.sample_rate;
                if config.avg_bit_rate > 0 {
                    track.avg_bitrate = Some(config.avg_bit_rate);
                }
                track.alac = Some(config);
            }
            b"chan" => {
                // QuickTime channel-layout atom beside the
                // config: version/flags, layout tag, then
                // reserved/bitmap/description data we do not
                // need beyond the tag. Kept aside and merged
                // into the ALAC config by the caller (a chan
                // atom on a non-ALAC entry is not an ALAC
                // config).
                need(child, 8, "chan")?;
                if chan_layout.is_none() {
                    *chan_layout = be32(child, 4);
                }
            }
            b"dOps" => {
                need(child, 11, "dOps")?;
                if child[1] > 0 {
                    audio.channels = child[1] as u16;
                }
                let rate = be32(child, 4).unwrap_or(0);
                if rate > 0 {
                    audio.sample_rate = rate;
                }
            }
            b"fLaC" | b"dfLa" => {
                // Full-box header, then FLAC metadata blocks;
                // STREAMINFO (first) carries rate/channels/bps.
                if child.len() >= 4 + 4 + 18 && child[4] & 0x7F == 0 {
                    let si = &child[8..];
                    let rate =
                        ((si[10] as u32) << 12) | ((si[11] as u32) << 4) | ((si[12] as u32) >> 4);
                    if rate > 0 {
                        audio.sample_rate = rate;
                    }
                    audio.channels = ((si[12] >> 1) & 0x7) as u16 + 1;
                    audio.sample_size_bits =
                        ((((si[12] & 0x1) as u16) << 4) | ((si[13] >> 4) as u16)) + 1;
                }
            }
            b"btrt" => parse_btrt(child, track)?,
            b"wave" => {
                // QuickTime wrapper around the real config boxes.
                parse_audio_children(child, track, audio, chan_layout, warnings, depth + 1)?;
            }
            _ => {}
        }
        Ok(())
    })
}

// ------------------------------------------------------------------
// esds descriptors
// ------------------------------------------------------------------

/// Read one descriptor header at `pos`: tag + variable-length
/// size (7 bits per byte, up to 4 bytes). Returns
/// (tag, payload_start, payload_end, next_pos).
fn read_descriptor(
    data: &[u8],
    pos: usize,
    end: usize,
    ctx: &str,
) -> Result<Option<(u8, usize, usize, usize)>> {
    if pos >= end {
        return Ok(None);
    }
    let tag = data[pos];
    let mut at = pos + 1;
    let mut len: u64 = 0;
    let mut bytes = 0;
    loop {
        if at >= end {
            return invalid(format!("{ctx}: truncated descriptor length"));
        }
        let b = data[at];
        at += 1;
        bytes += 1;
        len = (len << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            break;
        }
        if bytes >= 4 {
            return invalid(format!("{ctx}: descriptor length over 4 bytes"));
        }
    }
    let payload_end = at as u64 + len;
    if payload_end > end as u64 {
        return invalid(format!(
            "{ctx}: descriptor 0x{tag:02X} claims {len} bytes, {} available",
            end - at
        ));
    }
    Ok(Some((tag, at, payload_end as usize, payload_end as usize)))
}

fn parse_esds(body: &[u8]) -> Result<EsdsInfo> {
    full_box_version(body, "esds")?;
    let mut info = EsdsInfo {
        object_type: None,
        stream_type: None,
        max_bitrate: None,
        avg_bitrate: None,
        audio_object_type: None,
        core_audio_object_type: None,
        sampling_frequency: None,
        channels: None,
        decoder_specific_info: None,
    };
    let mut pos = 4usize;
    while let Some((tag, start, end, next)) = read_descriptor(body, pos, body.len(), "esds")? {
        match tag {
            0x03 => parse_es_descriptor(body, start, end, &mut info)?,
            0x04 => parse_decoder_config(body, start, end, &mut info)?,
            _ => {}
        }
        pos = next;
    }
    Ok(info)
}

fn parse_es_descriptor(data: &[u8], start: usize, end: usize, info: &mut EsdsInfo) -> Result<()> {
    // ES_ID(2) flags(1), then flag-dependent fields.
    if end - start < 3 {
        return invalid("esds: ES_Descriptor too short");
    }
    let flags = data[start + 2];
    let mut pos = start + 3;
    if flags & 0x80 != 0 {
        pos += 2; // dependsOn_ES_ID
    }
    if flags & 0x40 != 0 {
        if pos >= end {
            return invalid("esds: truncated URL length");
        }
        pos += 1 + data[pos] as usize;
    }
    if flags & 0x20 != 0 {
        pos += 2; // OCR_ES_ID
    }
    if pos > end {
        return invalid("esds: ES_Descriptor header overruns descriptor");
    }
    while let Some((tag, dstart, dend, next)) = read_descriptor(data, pos, end, "esds")? {
        if tag == 0x04 {
            parse_decoder_config(data, dstart, dend, info)?;
        }
        pos = next;
    }
    Ok(())
}

fn parse_decoder_config(data: &[u8], start: usize, end: usize, info: &mut EsdsInfo) -> Result<()> {
    // objectType(1) streamType(1) bufferSizeDB(3)
    // maxBitrate(4) avgBitrate(4), then sub-descriptors.
    if end - start < 13 {
        return invalid("esds: DecoderConfigDescriptor too short");
    }
    info.object_type = Some(data[start]);
    info.stream_type = Some(data[start + 1] >> 2);
    info.max_bitrate = be32(data, start + 5);
    info.avg_bitrate = be32(data, start + 9);
    let mut pos = start + 13;
    while let Some((tag, dstart, dend, next)) = read_descriptor(data, pos, end, "esds")? {
        if tag == 0x05 {
            if dend - dstart <= MAX_DSI_BYTES {
                info.decoder_specific_info = Some(data[dstart..dend].to_vec());
            }
            parse_audio_specific_config(&data[dstart..dend], info);
        }
        pos = next;
    }
    Ok(())
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn get(&mut self, bits: usize) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..bits {
            let byte = *self.data.get(self.pos / 8)?;
            let bit = (byte >> (7 - (self.pos % 8))) & 1;
            value = (value << 1) | bit as u32;
            self.pos += 1;
        }
        Some(value)
    }
}

const AAC_SAMPLE_RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

fn read_aac_frequency(reader: &mut BitReader) -> Option<u32> {
    let index = reader.get(4)? as usize;
    if index == 0xF {
        reader.get(24)
    } else {
        AAC_SAMPLE_RATES.get(index).copied()
    }
}

fn parse_audio_specific_config(data: &[u8], info: &mut EsdsInfo) {
    // Semantic oddities (short DSI, reserved indices) leave
    // fields unset rather than refusing the whole probe;
    // structural overruns were already refused above.
    let mut reader = BitReader { data, pos: 0 };
    let Some(mut aot) = reader.get(5) else { return };
    if aot == 31 {
        let Some(ext) = reader.get(6) else { return };
        aot = 32 + ext;
    }
    info.audio_object_type = Some(aot as u16);
    let Some(freq) = read_aac_frequency(&mut reader) else {
        return;
    };
    info.sampling_frequency = Some(freq);
    let Some(channel_config) = reader.get(4) else {
        return;
    };
    info.channels = match channel_config {
        0 => None,
        7 => Some(8),
        n => Some(n as u16),
    };
    if aot == 5 || aot == 29 {
        // SBR/PS wrapper: extension frequency is the output
        // rate, followed by the core object type.
        if let Some(ext_freq) = read_aac_frequency(&mut reader) {
            info.sampling_frequency = Some(ext_freq);
        }
        if let Some(core) = reader.get(5) {
            info.core_audio_object_type = Some(core as u16);
        }
    }
}

// ------------------------------------------------------------------
// Metadata: udta / meta / ilst / chpl
// ------------------------------------------------------------------

fn parse_udta(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    for_each_child(body, "udta", &mut |typ, child| {
        match typ {
            b"meta" => parse_meta(child, info)?,
            b"chpl" => parse_chpl(child, info)?,
            // QuickTime-style direct text atoms.
            b"\xA9nam" | b"\xA9ART" | b"\xA9alb" | b"\xA9day" | b"\xA9gen" | b"\xA9cmt"
            | b"\xA9too" | b"\xA9wrt" | b"\xA9cpy" => {
                if let Some(text) = qt_text(child).filter(|s| !s.is_empty()) {
                    apply_text_atom(typ, text, &mut info.metadata);
                }
            }
            _ => {}
        }
        Ok(())
    })
}

/// QuickTime text payload: either raw text, or
/// length(u16) + language(u16) + text.
fn qt_text(body: &[u8]) -> Option<String> {
    if body.len() >= 4 {
        let len = be16(body, 0)? as usize;
        if len > 0 && 4 + len <= body.len() {
            let text = String::from_utf8_lossy(&body[4..4 + len])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    let text = String::from_utf8_lossy(body)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

fn parse_meta(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    // meta is a full box: version/flags precede children.
    full_box_version(body, "meta")?;
    for_each_child(&body[4..], "meta", &mut |typ, child| {
        if typ == b"ilst" {
            parse_ilst(child, info)?;
        }
        Ok(())
    })
}

fn parse_ilst(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    let mut items = 0usize;
    for_each_child(body, "ilst", &mut |typ, child| {
        items += 1;
        if items > MAX_METADATA_ITEMS {
            return invalid(format!("ilst: more than {MAX_METADATA_ITEMS} items"));
        }
        parse_ilst_item(typ, child, info)
    })
}

fn parse_ilst_item(typ: &[u8; 4], body: &[u8], info: &mut Mp4Info) -> Result<()> {
    let mut data: Option<(u32, &[u8])> = None;
    let mut data_count = 0usize;
    let mut mean: Option<String> = None;
    let mut name: Option<String> = None;
    for_each_child(body, "ilst item", &mut |child_typ, child| {
        match child_typ {
            b"data" => {
                need(child, 8, "ilst data")?;
                data_count += 1;
                let type_indicator = be32(child, 0).unwrap_or(0);
                data = Some((type_indicator, &child[8..]));
            }
            b"mean" | b"name" => {
                full_box_version(child, "ilst mean/name")?;
                let text = String::from_utf8_lossy(&child[4..])
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if child_typ == b"mean" {
                    mean = Some(text);
                } else {
                    name = Some(text);
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    let Some((type_indicator, value)) = data else {
        info.warnings.push(format!(
            "ilst item '{}' has no data box; skipped",
            fourcc_text(typ)
        ));
        return Ok(());
    };
    let meta = &mut info.metadata;
    match typ {
        b"covr" => {
            // The data type indicator is a claim, not proof:
            // 13 = JPEG and 14 = PNG are the documented image
            // types, but real muxers also write reserved 0
            // and other codes for GIF/BMP/WebP/HEIC art. The
            // bytes decide — sniffed format, dimensions
            // inside the cover caps — and the sniffed mime
            // is reported, never the claimed one. A known
            // text/numeric indicator (1 UTF-8, 2 UTF-16,
            // 3 S/JIS, 21 integer, 22/23 float) is not image
            // data however image-shaped the bytes look, and
            // a covr item with several data boxes is
            // ambiguous, so it is skipped whole rather than
            // last-wins. Validation happens here, where the
            // choice between covr items is made, so a
            // dimension bomb or a not-yet-decodable format
            // never shadows a valid decodable later covr.
            if data_count != 1 {
                info.warnings.push(format!(
                    "covr cover art has {data_count} data boxes; skipped"
                ));
            } else if matches!(type_indicator, 1 | 2 | 3 | 21 | 22 | 23) {
                info.warnings.push(format!(
                    "covr cover art type {type_indicator} is not image data; skipped"
                ));
            } else if let Some(art) = crate::track::validated_cover_art(value) {
                let replace = match &meta.cover {
                    None => true,
                    Some(prev) => {
                        !crate::track::cover_decodable(&prev.mime)
                            && crate::track::cover_decodable(&art.mime)
                    }
                };
                if replace {
                    meta.cover = Some(Mp4Cover {
                        mime: art.mime,
                        bytes: art.bytes,
                    });
                }
            } else {
                info.warnings
                    .push("covr cover art is not a bounded image; skipped".to_string());
            }
        }
        b"trkn" | b"disk" => {
            // Reserved(2) number(2) total(2) ...
            if value.len() >= 6 {
                let number = be16(value, 2).unwrap_or(0) as u32;
                let total = be16(value, 4).unwrap_or(0) as u32;
                if typ == b"trkn" {
                    meta.track_number = (number > 0).then_some(number);
                    meta.track_total = (total > 0).then_some(total);
                } else {
                    meta.disc_number = (number > 0).then_some(number);
                    meta.disc_total = (total > 0).then_some(total);
                }
            }
        }
        b"gnre" => {
            if value.len() >= 2 {
                let id = be16(value, 0).unwrap_or(0);
                meta.genre_id = Some(id);
                if meta.genre.is_none() {
                    meta.genre = id3v1_genre(id).map(|s| s.to_string());
                }
            }
        }
        b"tmpo" => {
            if value.len() >= 2 {
                meta.bpm = Some(be16(value, 0).unwrap_or(0) as u32).filter(|b| *b > 0);
            }
        }
        b"cpil" | b"pgap" => {
            if typ == b"cpil" && !value.is_empty() {
                meta.compilation = Some(value[0] != 0);
            }
        }
        b"----" => {
            if let Some(text) = decode_data_text(type_indicator, value) {
                let key = match (mean, name) {
                    (Some(mean), Some(name)) => format!("{mean}/{name}"),
                    (_, Some(name)) => name,
                    _ => "----".to_string(),
                };
                push_custom(meta, key, text);
            }
        }
        _ => {
            if let Some(text) = decode_data_text(type_indicator, value) {
                if !apply_text_atom(typ, text.clone(), meta) {
                    push_custom(meta, fourcc_text(typ), text);
                }
            }
        }
    }
    Ok(())
}

fn push_custom(meta: &mut Mp4Metadata, key: String, value: String) {
    if meta.custom.len() < MAX_CUSTOM_ITEMS {
        meta.custom.push((key, value));
    }
}

/// Apply a known text atom; false when the atom is unknown
/// (caller files it under custom).
fn apply_text_atom(typ: &[u8; 4], text: String, meta: &mut Mp4Metadata) -> bool {
    let slot = match typ {
        b"\xA9nam" => &mut meta.title,
        b"\xA9ART" => &mut meta.artist,
        b"aART" => &mut meta.album_artist,
        b"\xA9alb" => &mut meta.album,
        b"\xA9gen" => &mut meta.genre,
        b"\xA9day" => &mut meta.date,
        b"\xA9wrt" => &mut meta.composer,
        b"\xA9too" => &mut meta.encoder,
        b"\xA9cmt" => &mut meta.comment,
        b"desc" | b"ldes" => &mut meta.description,
        b"\xA9lyr" => &mut meta.lyrics,
        b"\xA9cpy" => &mut meta.copyright,
        b"\xA9grp" => &mut meta.grouping,
        _ => return false,
    };
    if slot.is_none() && !text.is_empty() {
        *slot = Some(text);
    }
    true
}

/// Decode an ilst `data` payload by its type indicator:
/// 1 = UTF-8, 2 = UTF-16BE, 0 = reserved (treated as
/// UTF-8/latin-1 text, common in the wild). Other types
/// (integers, images) are handled by the caller.
fn decode_data_text(type_indicator: u32, value: &[u8]) -> Option<String> {
    if value.len() > MAX_TEXT_BYTES {
        return None;
    }
    let text = match type_indicator {
        1 | 0 => String::from_utf8_lossy(value).into_owned(),
        2 => decode_utf16be(value),
        _ => return None,
    };
    let text = text.trim_end_matches('\0').trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn decode_utf16be(value: &[u8]) -> String {
    let units: Vec<u16> = value
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    // Strip a BOM when present.
    let units = match units.first() {
        Some(0xFEFF) => &units[1..],
        _ => &units[..],
    };
    String::from_utf16_lossy(units)
}

/// ID3v1 genre by `gnre` id (stored value = index + 1).
fn id3v1_genre(id: u16) -> Option<&'static str> {
    const GENRES: [&str; 80] = [
        "Blues",
        "Classic Rock",
        "Country",
        "Dance",
        "Disco",
        "Funk",
        "Grunge",
        "Hip-Hop",
        "Jazz",
        "Metal",
        "New Age",
        "Oldies",
        "Other",
        "Pop",
        "R&B",
        "Rap",
        "Reggae",
        "Rock",
        "Techno",
        "Industrial",
        "Alternative",
        "Ska",
        "Death Metal",
        "Pranks",
        "Soundtrack",
        "Euro-Techno",
        "Ambient",
        "Trip-Hop",
        "Vocal",
        "Jazz+Funk",
        "Fusion",
        "Trance",
        "Classical",
        "Instrumental",
        "Acid",
        "House",
        "Game",
        "Sound Clip",
        "Gospel",
        "Noise",
        "AlternRock",
        "Bass",
        "Soul",
        "Punk",
        "Space",
        "Meditative",
        "Instrumental Pop",
        "Instrumental Rock",
        "Ethnic",
        "Gothic",
        "Darkwave",
        "Techno-Industrial",
        "Electronic",
        "Pop-Folk",
        "Eurodance",
        "Dream",
        "Southern Rock",
        "Comedy",
        "Cult",
        "Gangsta",
        "Top 40",
        "Christian Rap",
        "Pop/Funk",
        "Jungle",
        "Native American",
        "Cabaret",
        "New Wave",
        "Psychadelic",
        "Rave",
        "Showtunes",
        "Trailer",
        "Lo-Fi",
        "Tribal",
        "Acid Punk",
        "Acid Jazz",
        "Polka",
        "Retro",
        "Musical",
        "Rock & Roll",
        "Hard Rock",
    ];
    GENRES.get(id.checked_sub(1)? as usize).copied()
}

/// Nero `chpl` chapters: full box (version 1), reserved
/// byte, chapter count, then per chapter a 100 ns start
/// time and a length-prefixed UTF-8 title.
fn parse_chpl(body: &[u8], info: &mut Mp4Info) -> Result<()> {
    let version = full_box_version(body, "chpl")?;
    if version != 1 {
        info.warnings
            .push(format!("chpl version {version} not parsed"));
        return Ok(());
    }
    need(body, 9, "chpl")?;
    let count = be32(body, 5).unwrap_or(0) as usize;
    if count > MAX_CHAPTERS {
        return invalid(format!("chpl: {count} chapters"));
    }
    let mut pos = 9usize;
    for _ in 0..count {
        if pos + 9 > body.len() {
            return invalid("chpl: truncated chapter entry");
        }
        let start_100ns = be64(body, pos).unwrap_or(0);
        let title_len = body[pos + 8] as usize;
        pos += 9;
        if pos + title_len > body.len() {
            return invalid(format!(
                "chpl: chapter title claims {title_len} bytes, {} available",
                body.len() - pos
            ));
        }
        let title = String::from_utf8_lossy(&body[pos..pos + title_len])
            .trim()
            .to_string();
        pos += title_len;
        info.chapters.push(Mp4Chapter {
            title: (!title.is_empty()).then_some(title),
            start_secs: start_100ns as f64 / 10_000_000.0,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------
// ALAC frame index (sample-table walk, no payload decode)
// ------------------------------------------------------------------

/// One indexed ALAC frame (one MP4 sample) from the sample
/// tables. Payload bytes are located, never interpreted.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlacFrameEntry {
    /// Frame number in decode order, from 0.
    pub index: usize,
    /// Absolute file offset of the frame's first byte
    /// (`stco`/`co64` chunk offset plus preceding frames in
    /// the chunk).
    pub offset: u64,
    /// Coded size in bytes (`stsz`/`stz2`).
    pub size: u32,
    /// 1-based chunk the frame sits in.
    pub chunk: u32,
    /// Decode time in media timescale units (`stts` sum).
    pub decode_ticks: u64,
    /// Frame duration in media timescale units (`stts`
    /// delta; a full ALAC frame at timescale == sample rate
    /// is the config's `frame_length`).
    pub duration_ticks: u32,
    /// First coded sample of this frame, per channel:
    /// `decode_ticks` scaled by sample rate / timescale
    /// (exact when the two are equal, the usual ALAC mux).
    pub start_sample: u64,
    /// Coded samples in this frame, per channel (the final
    /// frame of a stream usually holds fewer than
    /// `frame_length`).
    pub duration_samples: u64,
    /// Presentation time of `start_sample` in seconds, in
    /// media time (the edit list is not applied; see
    /// [`index_alac_frames`]).
    pub start_secs: f64,
}

impl AlacFrameEntry {
    pub fn end_sample(&self) -> u64 {
        self.start_sample + self.duration_samples
    }
    /// Byte range of the coded frame in the file.
    pub fn byte_range(&self) -> std::ops::Range<u64> {
        self.offset..self.offset + self.size as u64
    }
}

/// A seek landing point: decoding (in a future synthesis
/// stage) would start at this frame to reach
/// `sample`/`secs`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlacCue {
    pub frame_index: usize,
    pub byte_offset: u64,
    pub sample: u64,
    pub secs: f64,
}

/// Whole-track ALAC frame index: exact coded-sample
/// accounting and a frame-accurate seek map, without PCM
/// synthesis. Built by [`index_alac_frames`].
#[derive(Clone, Debug)]
pub struct AlacFrameIndex {
    config: crate::alac::AlacConfig,
    track_id: u32,
    timescale: u32,
    frames: Vec<AlacFrameEntry>,
    total_samples: u64,
    total_bytes: u64,
    duration_secs: f64,
    /// Some frame bytes lie past the end of the buffer
    /// (truncated file or head window). The index still
    /// lists every frame the tables declare.
    pub truncated: bool,
    /// Frames whose bytes lie past the buffer.
    pub frames_past_buffer: usize,
    /// Non-fatal table/config inconsistencies (a frame
    /// longer than the config's frame length, a frame
    /// larger than the declared maximum, a zero-size
    /// frame, fragment samples not indexed), capped.
    pub warnings: Vec<String>,
}

impl AlacFrameIndex {
    pub fn config(&self) -> &crate::alac::AlacConfig {
        &self.config
    }
    /// MP4 track id (`tkhd`) of the indexed ALAC track.
    pub fn track_id(&self) -> u32 {
        self.track_id
    }
    /// Media timescale the `stts` deltas are stated in.
    pub fn timescale(&self) -> u32 {
        self.timescale
    }
    pub fn frames(&self) -> &[AlacFrameEntry] {
        &self.frames
    }
    /// Exact coded samples per channel, summed from the
    /// `stts` deltas. Encoder priming/padding and edit-list
    /// trimming are not subtracted, so this is the coded
    /// count, not a gapless-trimmed count.
    pub fn total_samples(&self) -> u64 {
        self.total_samples
    }
    /// Sum of coded frame sizes in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn duration_secs(&self) -> f64 {
        self.duration_secs
    }
    /// Average coded bitrate implied by the tables.
    pub fn average_bitrate_bps(&self) -> u32 {
        if self.duration_secs <= 0.0 {
            return 0;
        }
        (self.total_bytes as f64 * 8.0 / self.duration_secs) as u32
    }

    /// Cue for the frame containing `sample` (clamped to
    /// the last frame past the end; frame 0 for an empty
    /// index is not produced — an empty index cues sample 0
    /// at offset 0 with `frame_index` 0).
    pub fn cue_for_sample(&self, sample: u64) -> AlacCue {
        if self.frames.is_empty() {
            return AlacCue {
                frame_index: 0,
                byte_offset: 0,
                sample: 0,
                secs: 0.0,
            };
        }
        let idx = match self
            .frames
            .binary_search_by(|f| f.start_sample.cmp(&sample))
        {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let frame = self.frames[idx];
        AlacCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Cue for the frame containing time `secs` (clamped).
    pub fn cue_for_secs(&self, secs: f64) -> AlacCue {
        if !secs.is_finite() || secs <= 0.0 {
            return self.cue_for_sample(0);
        }
        let idx = match self.frames.binary_search_by(|f| {
            f.start_secs
                .partial_cmp(&secs)
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let frame = self.frames[idx];
        AlacCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Seek cues at roughly `every_secs` intervals, starting
    /// with the first frame. Empty when `every_secs` is not
    /// positive and finite, or the index is empty.
    pub fn cues_every(&self, every_secs: f64) -> Vec<AlacCue> {
        if !every_secs.is_finite() || every_secs <= 0.0 || self.frames.is_empty() {
            return Vec::new();
        }
        let mut cues = vec![self.cue_for_sample(0)];
        let mut next = every_secs;
        for (i, frame) in self.frames.iter().enumerate().skip(1) {
            if frame.start_secs >= next {
                cues.push(AlacCue {
                    frame_index: i,
                    byte_offset: frame.offset,
                    sample: frame.start_sample,
                    secs: frame.start_secs,
                });
                // Jump arithmetically (mirrors the AAC index):
                // stepping by a tiny interval loops
                // ~start_secs/every times.
                next = every_secs * (frame.start_secs / every_secs).floor() + every_secs;
                if next <= frame.start_secs {
                    next = frame.start_secs + every_secs;
                }
            }
        }
        cues
    }
}

/// Index the first ALAC track's frames from its sample
/// tables (`stts` durations, `stsz`/`stz2` sizes, `stsc`
/// chunk mapping, `stco`/`co64` chunk offsets) in an
/// MP4/M4A/MOV buffer, without decoding any frame payload.
///
/// Track metadata and the magic-cookie config come from
/// [`parse_mp4`], so the same defensive box validation
/// applies. Structurally corrupt tables (count mismatches
/// between `stts`/`stsz`/`stsc`, a missing or duplicated
/// table, a bad `stsc` run, samples referencing a non-ALAC
/// sample description) are refused with an error naming
/// the box. Frames whose bytes lie past the buffer are
/// still indexed and flagged `truncated`, so a head window
/// yields the full seek map. Table/config inconsistencies
/// that do not break the layout (frame longer than the
/// config's `frame_length`, frame larger than the declared
/// `max_frame_bytes`, zero-size frame) are warnings.
///
/// Limits: times are media time — the edit list and
/// gapless priming/padding (`iTunSMPB`) are not applied,
/// so `total_samples` is the coded count. Fragmented-MP4
/// (`moof`) ALAC samples are not indexed: a fragmented
/// file with an empty sample table is `Unsupported`, and
/// a hybrid file indexes its table frames with a warning
/// that fragment frames are missing.
pub fn index_alac_frames(data: &[u8]) -> Result<AlacFrameIndex> {
    let info = parse_mp4(data)?;
    let (track_index, track) = info
        .tracks
        .iter()
        .enumerate()
        .find(|(_, t)| t.sample_entry == "alac")
        .ok_or_else(|| {
            Mp4Error::Unsupported(format!(
                "no ALAC track in this {} file",
                info.container_label()
            ))
        })?;
    let config = track.alac.ok_or_else(|| {
        Mp4Error::Invalid(format!(
            "alac: track {} has an alac sample entry but no alac config box",
            track.id
        ))
    })?;
    if track.timescale == 0 {
        return invalid(format!(
            "mdhd: ALAC track {} timescale is zero; frame times cannot be computed",
            track.id
        ));
    }
    let trak_bodies = locate_trak_bodies(data)?;
    if trak_bodies.len() != info.tracks.len() {
        return invalid(format!(
            "moov: {} trak boxes but probe reported {} tracks",
            trak_bodies.len(),
            info.tracks.len()
        ));
    }
    let tables = parse_sample_tables(trak_bodies[track_index], "ALAC", MAX_ALAC_SAMPLES)?;
    if tables.entries.is_empty() {
        return invalid(format!(
            "stsd: ALAC track {} declares no sample entries",
            track.id
        ));
    }
    let (layout, _decode_end) = layout_table_samples(track, &tables, "ALAC", MAX_ALAC_CHUNKS)?;
    if layout.is_empty() && info.fragmented {
        return Err(Mp4Error::Unsupported(
            "fragmented MP4 ALAC samples (moof) are not indexed yet".to_string(),
        ));
    }
    let mut warnings: Vec<String> = Vec::new();
    if info.fragmented {
        push_warning(
            &mut warnings,
            "fragmented file: moof ALAC frames are not indexed; \
             only sample-table frames are listed"
                .to_string(),
        );
    }
    // Ticks -> coded samples, exact when timescale equals
    // the sample rate (the usual ALAC mux); otherwise
    // scaled with end-minus-start durations so rounding
    // does not drift across frames.
    let scale = |ticks: u64| -> u64 {
        ((ticks as u128 * config.sample_rate as u128) / track.timescale as u128) as u64
    };
    let mut frames: Vec<AlacFrameEntry> = Vec::with_capacity(layout.len());
    let mut total_bytes: u64 = 0;
    let mut frames_past_buffer = 0usize;
    for (index, placed) in layout.iter().enumerate() {
        let entry = &tables.entries[(placed.description - 1) as usize];
        if entry != "alac" {
            return invalid(format!(
                "stsc: ALAC track {} frame {index} references '{entry}' sample \
                 description, not 'alac'",
                track.id
            ));
        }
        let decode_ticks = placed.decode_ticks.max(0) as u64;
        let start_sample = scale(decode_ticks);
        let duration_samples = scale(decode_ticks + placed.delta_ticks as u64) - start_sample;
        if duration_samples > config.frame_length as u64 {
            push_warning(
                &mut warnings,
                format!(
                    "alac: frame {index} holds {duration_samples} samples, \
                     more than the config frame length {}",
                    config.frame_length
                ),
            );
        }
        if config.max_frame_bytes > 0 && placed.size > config.max_frame_bytes {
            push_warning(
                &mut warnings,
                format!(
                    "alac: frame {index} is {} bytes, more than the declared \
                     maximum frame size {}",
                    placed.size, config.max_frame_bytes
                ),
            );
        }
        if placed.size == 0 {
            push_warning(
                &mut warnings,
                format!("alac: frame {index} has zero coded size"),
            );
        }
        if placed
            .offset
            .checked_add(placed.size as u64)
            .is_none_or(|end| end > data.len() as u64)
        {
            frames_past_buffer += 1;
        }
        total_bytes += placed.size as u64;
        frames.push(AlacFrameEntry {
            index,
            offset: placed.offset,
            size: placed.size,
            chunk: placed.chunk,
            decode_ticks,
            duration_ticks: placed.delta_ticks,
            start_sample,
            duration_samples,
            start_secs: decode_ticks as f64 / track.timescale as f64,
        });
    }
    let total_ticks = frames
        .last()
        .map(|f| f.decode_ticks + f.duration_ticks as u64)
        .unwrap_or(0);
    Ok(AlacFrameIndex {
        config,
        track_id: track.id,
        timescale: track.timescale,
        total_samples: scale(total_ticks),
        total_bytes,
        duration_secs: total_ticks as f64 / track.timescale as f64,
        truncated: frames_past_buffer > 0,
        frames_past_buffer,
        warnings,
        frames,
    })
}

// ------------------------------------------------------------------
// AAC frame index + decoder (sample-table walk, raw access units)
// ------------------------------------------------------------------

/// One indexed AAC frame (one MP4 sample = one raw data
/// block / access unit) from the sample tables.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AacFrameEntry {
    /// Frame number in decode order, from 0.
    pub index: usize,
    /// Absolute file offset of the access unit's first byte
    /// (`stco`/`co64` chunk offset plus preceding samples in
    /// the chunk).
    pub offset: u64,
    /// Coded size in bytes (`stsz`/`stz2`).
    pub size: u32,
    /// 1-based chunk the sample sits in.
    pub chunk: u32,
    /// Decode time in media timescale units (`stts` sum).
    pub decode_ticks: u64,
    /// Frame duration in media timescale units (`stts`
    /// delta; 1024 at timescale == sample rate for AAC-LC).
    pub duration_ticks: u32,
    /// First coded sample of this frame, per channel
    /// (frame index × samples per frame; the edit list and
    /// encoder priming are not subtracted).
    pub start_sample: u64,
    /// Coded samples in this frame, per channel (1024, or
    /// 960 when the GA frame-length flag is set).
    pub duration_samples: u64,
    /// Presentation time of the frame start in seconds, in
    /// media time (the edit list is not applied; see
    /// [`index_aac_frames`]).
    pub start_secs: f64,
}

impl AacFrameEntry {
    pub fn end_sample(&self) -> u64 {
        self.start_sample + self.duration_samples
    }
    /// Byte range of the coded access unit in the file.
    pub fn byte_range(&self) -> std::ops::Range<u64> {
        self.offset..self.offset + self.size as u64
    }
}

/// A seek landing point: decoding would start at this
/// frame to reach `sample`/`secs`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AacCue {
    pub frame_index: usize,
    pub byte_offset: u64,
    pub sample: u64,
    pub secs: f64,
}

/// Whole-track AAC frame index: the resolved
/// AudioSpecificConfig plus exact coded-sample accounting
/// and a frame-accurate seek map. Built by
/// [`index_aac_frames`]; [`Mp4AacDecoder`] synthesizes PCM
/// from it for the AAC-LC subset (up to 8 channels).
#[derive(Clone, Debug)]
pub struct AacFrameIndex {
    config: crate::aac::AudioSpecificConfig,
    track_id: u32,
    timescale: u32,
    frames: Vec<AacFrameEntry>,
    total_samples: u64,
    total_bytes: u64,
    duration_secs: f64,
    /// Some frame bytes lie past the end of the buffer
    /// (truncated file or head window). The index still
    /// lists every frame the tables declare.
    pub truncated: bool,
    /// Frames whose bytes lie past the buffer.
    pub frames_past_buffer: usize,
    /// Non-fatal table/config inconsistencies (an `stts`
    /// delta that is not one frame of samples, a zero-size
    /// frame, fragment samples not indexed), capped.
    pub warnings: Vec<String>,
    /// PCE from first access unit when config is 0.
    pub program_config: Option<crate::aac_spectral::AacProgramConfig>,
}

impl AacFrameIndex {
    pub fn config(&self) -> &crate::aac::AudioSpecificConfig {
        &self.config
    }
    /// MP4 track id (`tkhd`) of the indexed AAC track.
    pub fn track_id(&self) -> u32 {
        self.track_id
    }
    /// Media timescale the `stts` deltas are stated in.
    pub fn timescale(&self) -> u32 {
        self.timescale
    }
    pub fn frames(&self) -> &[AacFrameEntry] {
        &self.frames
    }
    /// Exact coded samples per channel (frames × samples
    /// per frame). Encoder priming/padding and edit-list
    /// trimming are not subtracted, so this is the coded
    /// count, not a gapless-trimmed count.
    pub fn total_samples(&self) -> u64 {
        self.total_samples
    }
    /// Sum of coded access-unit sizes in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn duration_secs(&self) -> f64 {
        self.duration_secs
    }
    /// Average coded bitrate implied by the tables.
    pub fn average_bitrate_bps(&self) -> u32 {
        if self.duration_secs <= 0.0 {
            return 0;
        }
        (self.total_bytes as f64 * 8.0 / self.duration_secs) as u32
    }
    pub fn resolved_channels(&self) -> Option<u16> {
        self.config
            .channels
            .or_else(|| {
                self.program_config
                    .as_ref()
                    .map(|p| p.channel_count() as u16)
            })
            .filter(|&c| c > 0)
    }
    pub fn format(&self) -> crate::decoder::AudioFormat {
        crate::decoder::AudioFormat {
            sample_rate: self.config.output_sampling_frequency(),
            channels: self.resolved_channels().unwrap_or(0),
        }
    }

    /// Cue for the frame containing `sample` (clamped to
    /// the last frame past the end).
    pub fn cue_for_sample(&self, sample: u64) -> AacCue {
        if self.frames.is_empty() {
            return AacCue {
                frame_index: 0,
                byte_offset: 0,
                sample: 0,
                secs: 0.0,
            };
        }
        let idx = match self
            .frames
            .binary_search_by(|f| f.start_sample.cmp(&sample))
        {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let frame = self.frames[idx];
        AacCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Cue for the frame containing time `secs` (clamped).
    pub fn cue_for_secs(&self, secs: f64) -> AacCue {
        if !secs.is_finite() || secs <= 0.0 {
            return self.cue_for_sample(0);
        }
        let idx = match self.frames.binary_search_by(|f| {
            f.start_secs
                .partial_cmp(&secs)
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let frame = self.frames[idx];
        AacCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Seek cues at roughly `every_secs` intervals, starting
    /// with the first frame. Empty when `every_secs` is not
    /// positive and finite, or the index is empty.
    pub fn cues_every(&self, every_secs: f64) -> Vec<AacCue> {
        if !every_secs.is_finite() || every_secs <= 0.0 || self.frames.is_empty() {
            return Vec::new();
        }
        let mut cues = vec![self.cue_for_sample(0)];
        let mut next = every_secs;
        for (i, frame) in self.frames.iter().enumerate().skip(1) {
            if frame.start_secs >= next {
                cues.push(AacCue {
                    frame_index: i,
                    byte_offset: frame.offset,
                    sample: frame.start_sample,
                    secs: frame.start_secs,
                });
                // Jump arithmetically: stepping by a tiny
                // interval would loop ~start_secs/every times.
                next = every_secs * (frame.start_secs / every_secs).floor() + every_secs;
                if next <= frame.start_secs {
                    next = frame.start_secs + every_secs;
                }
            }
        }
        cues
    }
}

/// Index the first `mp4a` AAC track's access units from
/// its sample tables (`stts` durations, `stsz`/`stz2`
/// sizes, `stsc` chunk mapping, `stco`/`co64` chunk
/// offsets) in an MP4/M4A/MOV buffer, resolving the
/// AudioSpecificConfig from the `esds`
/// DecoderSpecificInfo. Payload bytes are located, never
/// interpreted here; [`Mp4AacDecoder`] decodes them.
///
/// Track metadata comes from [`parse_mp4`], so the same
/// defensive box validation applies. An `mp4a` track
/// carrying MP3 (object type 0x69/0x6B) or no usable
/// `esds` AudioSpecificConfig is `Unsupported` with the
/// reason named, never guessed at. Structurally corrupt
/// tables are refused with an error naming the box, as in
/// [`index_alac_frames`]. Frames whose bytes lie past the
/// buffer are still indexed and flagged `truncated`.
///
/// Limits: times are media time — the edit list and
/// gapless priming/padding (`iTunSMPB`, `sgpd` roll
/// groups) are not applied, so `total_samples` is the
/// coded count (an ffmpeg M4A's coded count is its
/// presentation count plus the priming frame). LATM/LOAS
/// framing inside samples is not unwrapped: each sample
/// must be one raw AAC access unit, as ISO-BMFF AAC
/// samples are. Fragmented-MP4 (`moof`) AAC samples are
/// not indexed: a fragmented file with an empty sample
/// table is `Unsupported`, and a hybrid file indexes its
/// table frames with a warning that fragment frames are
/// missing.
pub fn index_aac_frames(data: &[u8]) -> Result<AacFrameIndex> {
    let info = parse_mp4(data)?;
    let (track_index, track) = info
        .tracks
        .iter()
        .enumerate()
        .find(|(_, t)| t.sample_entry == "mp4a")
        .ok_or_else(|| {
            Mp4Error::Unsupported(format!(
                "no AAC (mp4a) track in this {} file",
                info.container_label()
            ))
        })?;
    let esds = track.esds.as_ref().ok_or_else(|| {
        Mp4Error::Unsupported(format!(
            "mp4a track {} has no esds descriptor; its AAC \
             configuration (object type/rate/channels) is unknown",
            track.id
        ))
    })?;
    if matches!(esds.object_type, Some(0x69 | 0x6B))
        || matches!(esds.audio_object_type, Some(32..=34))
    {
        return Err(Mp4Error::Unsupported(format!(
            "mp4a track {} carries MP3 audio, not AAC",
            track.id
        )));
    }
    let dsi = esds.decoder_specific_info.as_deref().ok_or_else(|| {
        Mp4Error::Unsupported(format!(
            "mp4a track {} esds carries no usable \
             DecoderSpecificInfo (AudioSpecificConfig)",
            track.id
        ))
    })?;
    let config = crate::aac::parse_audio_specific_config(dsi).ok_or_else(|| {
        Mp4Error::Invalid(format!(
            "esds: mp4a track {} AudioSpecificConfig does not parse",
            track.id
        ))
    })?;
    let samples_per_frame = config.samples_per_frame().ok_or_else(|| {
        Mp4Error::Unsupported(format!(
            "{} (audio object type {}) frame length is not \
             determined by its AudioSpecificConfig",
            config.codec_label(),
            config.audio_object_type
        ))
    })? as u64;
    if track.timescale == 0 {
        return invalid(format!(
            "mdhd: AAC track {} timescale is zero; frame times cannot be computed",
            track.id
        ));
    }
    let trak_bodies = locate_trak_bodies(data)?;
    if trak_bodies.len() != info.tracks.len() {
        return invalid(format!(
            "moov: {} trak boxes but probe reported {} tracks",
            trak_bodies.len(),
            info.tracks.len()
        ));
    }
    let tables = parse_sample_tables(trak_bodies[track_index], "AAC", MAX_AAC_SAMPLES)?;
    if tables.entries.is_empty() {
        return invalid(format!(
            "stsd: AAC track {} declares no sample entries",
            track.id
        ));
    }
    let (layout, _decode_end) = layout_table_samples(track, &tables, "AAC", MAX_AAC_CHUNKS)?;
    if layout.is_empty() && info.fragmented {
        return Err(Mp4Error::Unsupported(
            "fragmented MP4 AAC samples (moof) are not indexed or decoded yet".to_string(),
        ));
    }
    let mut warnings: Vec<String> = Vec::new();
    if info.fragmented {
        push_warning(
            &mut warnings,
            "fragmented file: moof AAC frames are not indexed; \
             only sample-table frames are listed"
                .to_string(),
        );
    }
    let mut frames: Vec<AacFrameEntry> = Vec::with_capacity(layout.len());
    let mut total_bytes: u64 = 0;
    let mut frames_past_buffer = 0usize;
    for (index, placed) in layout.iter().enumerate() {
        let entry = &tables.entries[(placed.description - 1) as usize];
        if entry != "mp4a" {
            return invalid(format!(
                "stsc: AAC track {} frame {index} references '{entry}' sample \
                 description, not 'mp4a'",
                track.id
            ));
        }
        // The stts delta should state one frame of samples
        // at the media timescale; a mismatch is a warning,
        // not a refusal — the coded count comes from the
        // config's samples-per-frame either way. A shorter
        // final delta is legitimate (ffmpeg trims encoder
        // padding there), so it does not warn.
        let delta_samples = (placed.delta_ticks as u128 * config.sampling_frequency as u128
            / track.timescale as u128) as u64;
        let trimmed_final = index + 1 == layout.len() && delta_samples < samples_per_frame;
        if delta_samples != samples_per_frame && !trimmed_final {
            push_warning(
                &mut warnings,
                format!(
                    "aac: frame {index} stts delta {} ticks is {delta_samples} \
                     samples at {} Hz, not one {samples_per_frame}-sample frame",
                    placed.delta_ticks, config.sampling_frequency
                ),
            );
        }
        if placed.size == 0 {
            push_warning(
                &mut warnings,
                format!("aac: frame {index} has zero coded size"),
            );
        }
        if placed
            .offset
            .checked_add(placed.size as u64)
            .is_none_or(|end| end > data.len() as u64)
        {
            frames_past_buffer += 1;
        }
        total_bytes += placed.size as u64;
        let decode_ticks = placed.decode_ticks.max(0) as u64;
        frames.push(AacFrameEntry {
            index,
            offset: placed.offset,
            size: placed.size,
            chunk: placed.chunk,
            decode_ticks,
            duration_ticks: placed.delta_ticks,
            start_sample: index as u64 * samples_per_frame,
            duration_samples: samples_per_frame,
            start_secs: decode_ticks as f64 / track.timescale as f64,
        });
    }
    let total_samples = frames.len() as u64 * samples_per_frame;
    let program_config = if config.channel_configuration == 0 {
        frames.first().and_then(|f| {
            let r = f.byte_range();
            data.get(r.start as usize..r.end as usize)
                .and_then(crate::aac_spectral::scan_program_config)
        })
    } else {
        None
    };
    Ok(AacFrameIndex {
        program_config,
        config,
        track_id: track.id,
        timescale: track.timescale,
        total_samples,
        total_bytes,
        // Coded duration, consistent with total_samples:
        // stts ticks may state a trimmed final delta and
        // the edit list may shift presentation, neither of
        // which changes the coded count reported here.
        duration_secs: if config.sampling_frequency > 0 {
            total_samples as f64 / config.sampling_frequency as f64
        } else {
            0.0
        },
        truncated: frames_past_buffer > 0,
        frames_past_buffer,
        warnings,
        frames,
    })
}

/// MP4/M4A AAC as a [`crate::decoder::Decoder`], over
/// [`index_aac_frames`]. AAC-LC tracks up to 8 channels
/// synthesize interleaved f32 PCM access unit by access
/// unit through the same raw-data-block path as ADTS
/// playback (Huffman spectral decoding, M/S + PNS +
/// intensity + TNS tools, IMDCT filterbank with overlap
/// state carried across frames). Explicit HE-AAC (audio
/// object type 5, LC core, extension rate exactly twice
/// the core rate, mono/stereo) routes through the same
/// SBR HF generator as implicit ADTS HE-AAC: 2048
/// output-rate samples per access unit, with malformed
/// or missing SBR payloads concealed exactly as in
/// [`crate::aac::AacDecoder`] and the failure recorded
/// in [`Mp4AacDecoder::sbr_error`]. Explicit HE-AAC v2
/// (object type 29, Parametric Stereo over a mono LC core
/// at half the extension rate) reconstructs stereo with
/// [`crate::aac_ps::PsSynthesizer`] over the SBR QMF
/// slots, exactly as implicit ADTS HE-AAC v2; malformed
/// or missing PS elements are concealed with the previous
/// parameters (dual-mono before the first valid element)
/// and recorded in `sbr_error`. Layouts over 8 channels,
/// multichannel HE-AAC,
/// and Main/SSR/LTP/ER tracks stay indexed-only: duration and
/// seek are real and `read_frames` names the missing
/// stage instead of emitting silence. Coded samples are
/// reported as-is; edit-list/gapless priming trimming is
/// not applied (see [`index_aac_frames`]).
pub struct Mp4AacDecoder {
    data: Vec<u8>,
    index: AacFrameIndex,
    /// Next access unit to decode.
    next_frame: usize,
    /// Decoded interleaved PCM not yet handed out.
    pending: Vec<f32>,
    pending_pos: usize,
    /// Sample position of the next frame `read_frames`
    /// will return (per channel).
    position_sample: u64,
    filterbanks: Vec<crate::aac_synth::AacFilterbank>,
    tools_state: crate::aac_spectral::AacToolsState,
    sbr_generators: Vec<crate::aac_sbr::SbrHfGenerator>,
    last_sbr: Option<crate::aac_sbr::SbrDecoded>,
    sbr_error: Option<String>,
    ps_synthesizer: crate::aac_ps::PsSynthesizer,
    last_ps: Option<crate::aac_ps::PsDecoded>,
}

impl Mp4AacDecoder {
    pub fn new(data: Vec<u8>) -> crate::decoder::DecodeResult<Self> {
        let index = index_aac_frames(&data).map_err(|e| match e {
            Mp4Error::Invalid(m) => crate::decoder::DecodeError::Invalid(m),
            Mp4Error::Unsupported(m) => crate::decoder::DecodeError::Unsupported(m),
            Mp4Error::Io(m) => crate::decoder::DecodeError::Invalid(m),
        })?;
        let channels = index.format().channels as usize;
        Ok(Self {
            data,
            index,
            next_frame: 0,
            pending: Vec::new(),
            pending_pos: 0,
            position_sample: 0,
            filterbanks: (0..channels)
                .map(|_| crate::aac_synth::AacFilterbank::new())
                .collect(),
            tools_state: crate::aac_spectral::AacToolsState::new(),
            sbr_generators: (0..channels)
                .map(|_| crate::aac_sbr::SbrHfGenerator::new())
                .collect(),
            last_sbr: None,
            sbr_error: None,
            ps_synthesizer: crate::aac_ps::PsSynthesizer::new(),
            last_ps: None,
        })
    }
    /// True for explicit HE-AAC (SBR wrapper over an LC
    /// core at exactly half the extension rate): output
    /// is 2048 samples per access unit at the extension
    /// rate. HE-AAC v2 (PS) routes via [`Self::is_ps`].
    pub fn is_sbr(&self) -> bool {
        let c = self.index.config();
        c.audio_object_type == 5
            && c.core_audio_object_type == Some(2)
            && c.extension_sampling_frequency == Some(c.sampling_frequency.saturating_mul(2))
            && matches!(self.index.resolved_channels(), Some(1) | Some(2))
    }
    /// True for explicit HE-AAC v2 (PS wrapper over a mono
    /// LC core at exactly half the extension rate): output
    /// is stereo, 2048 samples per access unit at the
    /// extension rate.
    pub fn is_ps(&self) -> bool {
        let c = self.index.config();
        c.audio_object_type == 29
            && c.core_audio_object_type == Some(2)
            && c.extension_sampling_frequency == Some(c.sampling_frequency.saturating_mul(2))
            && self.index.resolved_channels() == Some(1)
    }
    /// Most recent concealed SBR failure, when one occurred.
    pub fn sbr_error(&self) -> Option<&str> {
        self.sbr_error.as_deref()
    }
    fn rate_factor(&self) -> u64 {
        if self.is_sbr() || self.is_ps() {
            2
        } else {
            1
        }
    }
    pub fn index(&self) -> &AacFrameIndex {
        &self.index
    }
    pub fn config(&self) -> &crate::aac::AudioSpecificConfig {
        self.index.config()
    }
    /// Sampling-frequency index for the spectral decoder,
    /// when the config rate is a table rate.
    fn sampling_frequency_index(&self) -> Option<u8> {
        crate::aac::AAC_SAMPLE_RATES
            .iter()
            .position(|&r| r == self.index.config().sampling_frequency)
            .map(|i| i as u8)
    }
    /// Why this track does not synthesize, when it doesn't.
    fn synthesis_gap(&self) -> Option<String> {
        let config = self.index.config();
        if config.audio_object_type == 29 && !self.is_ps() {
            return Some(format!(
                "MP4/M4A HE-AAC v2 Parametric Stereo playback is not \
                 implemented for this configuration (access units are \
                 indexed for duration/seek; PS synthesis needs a mono \
                 LC core and an extension rate exactly twice the {} Hz \
                 core rate, got core type {:?}, channels {:?}, \
                 extension rate {:?})",
                config.sampling_frequency,
                config.core_audio_object_type,
                config.channels,
                config.extension_sampling_frequency
            ));
        }
        if config.audio_object_type == 5 && !self.is_sbr() {
            return Some(format!(
                "MP4/M4A HE-AAC playback is not implemented for this \
                 configuration (access units are indexed for \
                 duration/seek; explicit SBR synthesis needs an LC \
                 core, mono/stereo, and an extension rate exactly \
                 twice the {} Hz core rate, got core type {:?}, \
                 channels {:?}, extension rate {:?})",
                config.sampling_frequency,
                config.core_audio_object_type,
                config.channels,
                config.extension_sampling_frequency
            ));
        }
        if config.audio_object_type != 2 && !self.is_sbr() && !self.is_ps() {
            return Some(format!(
                "MP4/M4A {} playback is not implemented yet (access units are \
                 indexed for duration/seek; AAC-LC and explicit HE-AAC \
                 SBR synthesis are wired, Main/SSR/LTP stay indexed-only)",
                config.codec_label()
            ));
        }
        match self.index.resolved_channels() {
            Some(1..=8) => {}
            Some(ch) => {
                return Some(format!(
                    "MP4/M4A AAC-LC {ch}-channel playback is not implemented \
                     yet (access units are indexed for duration/seek; \
                     synthesis is wired up to 8 channels)"
                ));
            }
            None => {
                return Some(
                    "MP4/M4A AAC-LC channel_configuration 0 without a \
                     leading program config element: layout unknown \
                     (access units are indexed for duration/seek)"
                        .into(),
                );
            }
        }
        if let Some(ga) = config.ga_specific {
            if ga.frame_length_flag {
                return Some(
                    "MP4/M4A AAC-LC with 960-sample frames is not implemented \
                     yet (access units are indexed for duration/seek; \
                     1024-sample synthesis is wired)"
                        .into(),
                );
            }
            if ga.depends_on_core_coder {
                return Some(
                    "MP4/M4A AAC-LC depending on a core coder is not \
                     implemented yet (access units are indexed for \
                     duration/seek)"
                        .into(),
                );
            }
        }
        if self.sampling_frequency_index().is_none() {
            return Some(format!(
                "MP4/M4A AAC-LC at explicit sampling frequency {} Hz is not \
                 implemented yet (access units are indexed for \
                 duration/seek; table rates synthesize)",
                config.sampling_frequency
            ));
        }
        None
    }

    /// Decode the next access unit into `pending`. Returns
    /// false at end of stream.
    fn decode_next_frame(&mut self) -> crate::decoder::DecodeResult<bool> {
        use crate::decoder::DecodeError;
        let Some(entry) = self.index.frames().get(self.next_frame).copied() else {
            return Ok(false);
        };
        let range = entry.byte_range();
        let payload = self
            .data
            .get(range.start as usize..range.end as usize)
            .ok_or_else(|| {
                DecodeError::Invalid(format!(
                    "aac: frame {} bytes {}..{} lie past the {}-byte file \
                     (truncated)",
                    entry.index,
                    range.start,
                    range.end,
                    self.data.len()
                ))
            })?;
        let channels = self.index.format().channels as usize;
        let sf_index = self.sampling_frequency_index().ok_or_else(|| {
            DecodeError::Unsupported("AAC sampling frequency has no table index".into())
        })?;
        let block = crate::aac_spectral::decode_raw_data_block_with_state(
            payload,
            crate::aac::AacProfile::Lc,
            sf_index,
            &mut self.tools_state,
        )?;
        if block.channels.len() != channels {
            return Err(DecodeError::Invalid(format!(
                "AAC frame {} has {} channels, config says {channels}",
                entry.index,
                block.channels.len()
            )));
        }
        let mut frame_pcm: Vec<[f32; 1024]> = Vec::with_capacity(channels);
        for (c, ch) in block.channels.iter().enumerate() {
            let pcm = self.filterbanks[c]
                .process(ch.ics.window_sequence, ch.ics.window_shape, &ch.spectrum)
                .ok_or_else(|| DecodeError::Invalid("AAC filterbank rejected spectrum".into()))?;
            frame_pcm.push(pcm);
        }
        let mut interleaved: Vec<f32> = Vec::with_capacity(2048 * channels.max(2));
        if self.is_sbr() || self.is_ps() {
            if self.is_sbr() && block.sbr.iter().any(|d| d.extension_id == Some(2)) {
                // PS data inside an explicit-SBR (AOT 5)
                // stream: the reported format is the core
                // layout, so stereo reconstruction cannot be
                // switched on mid-stream honestly.
                return Err(DecodeError::Unsupported(
                    "MP4/M4A Parametric Stereo data inside an explicit \
                     HE-AAC (AOT 5) stream is not implemented yet \
                     (explicit HE-AAC v2 AOT 29 is wired)"
                        .into(),
                ));
            }
            if let Some(err) = &block.sbr_error {
                self.sbr_error = Some(err.clone());
            }
            for d in &block.sbr {
                if let Some(err) = &d.ps_error {
                    self.sbr_error = Some(err.clone());
                }
                if let Some(ps) = &d.ps {
                    self.last_ps = Some(ps.clone());
                }
            }
            let decoded = block.sbr.last().cloned().or_else(|| self.last_sbr.clone());
            if let Some(d) = block.sbr.last() {
                self.last_sbr = Some(d.clone());
            }
            if self.is_ps() {
                // HE-AAC v2: stereo from the mono SBR slots,
                // mirroring implicit ADTS PS concealment.
                let upsample = |core: &[f32; 1024]| {
                    let mut up = Vec::with_capacity(2048);
                    for i in 0..1024 {
                        up.push(core[i]);
                        let next = if i + 1 < 1024 { core[i + 1] } else { core[i] };
                        up.push(0.5 * (core[i] + next));
                    }
                    up
                };
                let generated = decoded.as_ref().and_then(|d| {
                    if d.channels.len() != 1 {
                        self.sbr_error = Some(format!(
                            "MP4 AAC SBR payload has {} channels, PS core has 1",
                            d.channels.len()
                        ));
                        return None;
                    }
                    match self.sbr_generators[0].process_frame(&frame_pcm[0], d, 0) {
                        Ok(frame) => Some(frame),
                        Err(e) => {
                            self.sbr_error = Some(e.to_string());
                            None
                        }
                    }
                });
                let (left, right) = match generated {
                    Some(frame) => {
                        let ps = decoded
                            .as_ref()
                            .and_then(|d| d.ps.clone())
                            .or_else(|| self.last_ps.clone());
                        match ps {
                            Some(ps) => {
                                match self.ps_synthesizer.process_frame(&frame.slots, &ps) {
                                    Ok(stereo) => (stereo.left, stereo.right),
                                    Err(e) => {
                                        self.sbr_error = Some(e.to_string());
                                        match self.ps_synthesizer.process_dual_mono(&frame.slots) {
                                            Ok(stereo) => (stereo.left, stereo.right),
                                            Err(_) => (frame.pcm.clone(), frame.pcm),
                                        }
                                    }
                                }
                            }
                            None => {
                                if self.sbr_error.is_none() {
                                    self.sbr_error = Some(
                                        "MP4 AAC PS element missing; dual-mono concealment".into(),
                                    );
                                }
                                match self.ps_synthesizer.process_dual_mono(&frame.slots) {
                                    Ok(stereo) => (stereo.left, stereo.right),
                                    Err(_) => (frame.pcm.clone(), frame.pcm),
                                }
                            }
                        }
                    }
                    None => {
                        let up = upsample(&frame_pcm[0]);
                        (up.clone(), up)
                    }
                };
                for i in 0..2048 {
                    interleaved.push(left[i]);
                    interleaved.push(right[i]);
                }
                self.pending = interleaved;
                self.pending_pos = 0;
                self.next_frame += 1;
                return Ok(true);
            }
            let mut out_pcm: Vec<Vec<f32>> = Vec::with_capacity(channels);
            for c in 0..channels {
                let generated = decoded.as_ref().and_then(|d| {
                    if d.channels.len() != channels {
                        self.sbr_error = Some(format!(
                            "MP4 AAC SBR payload has {} channels, core has {channels}",
                            d.channels.len()
                        ));
                        return None;
                    }
                    match self.sbr_generators[c].process_frame(&frame_pcm[c], d, c) {
                        Ok(frame) => Some(frame.pcm),
                        Err(e) => {
                            self.sbr_error = Some(e.to_string());
                            None
                        }
                    }
                });
                out_pcm.push(generated.unwrap_or_else(|| {
                    // Concealment, as in ADTS HE-AAC: linear
                    // interpolation keeps rate/duration exact.
                    if self.sbr_error.is_none() {
                        self.sbr_error = Some("MP4 AAC access unit carries no SBR payload".into());
                    }
                    let core = &frame_pcm[c];
                    let mut up = Vec::with_capacity(2048);
                    for i in 0..1024 {
                        up.push(core[i]);
                        let next = if i + 1 < 1024 { core[i + 1] } else { core[i] };
                        up.push(0.5 * (core[i] + next));
                    }
                    up
                }));
            }
            for i in 0..2048 {
                for c in 0..channels {
                    interleaved.push(out_pcm[c][i]);
                }
            }
        } else {
            for i in 0..1024 {
                for c in 0..channels {
                    interleaved.push(frame_pcm[c][i]);
                }
            }
        }
        self.pending = interleaved;
        self.pending_pos = 0;
        self.next_frame += 1;
        Ok(true)
    }
}

impl crate::decoder::Decoder for Mp4AacDecoder {
    fn codec_name(&self) -> &'static str {
        self.index.config().codec_label()
    }
    fn format(&self) -> crate::decoder::AudioFormat {
        let mut format = self.index.format();
        if self.is_ps() {
            // Mono core, stereo reconstruction.
            format.channels = 2;
        }
        format
    }
    fn total_frames(&self) -> Option<u64> {
        // Output-rate samples: explicit SBR/PS doubles the
        // coded core count, matching format()'s rate.
        Some(self.index.total_samples() * self.rate_factor())
    }
    fn position_frames(&self) -> u64 {
        self.position_sample
    }
    fn seek_frame(&mut self, frame: u64) -> crate::decoder::DecodeResult<()> {
        // `frame` is in output-rate samples; index cues
        // are in coded core samples.
        let factor = self.rate_factor();
        if frame >= self.index.total_samples() * factor {
            self.next_frame = self.index.frames().len();
            self.pending.clear();
            self.pending_pos = 0;
            self.position_sample = self.index.total_samples() * factor;
            return Ok(());
        }
        let cue = self.index.cue_for_sample(frame / factor);
        for fb in &mut self.filterbanks {
            fb.reset();
        }
        for gen in &mut self.sbr_generators {
            *gen = crate::aac_sbr::SbrHfGenerator::new();
        }
        self.last_sbr = None;
        self.last_ps = None;
        self.ps_synthesizer = crate::aac_ps::PsSynthesizer::new();
        self.tools_state.reset();
        self.pending.clear();
        self.pending_pos = 0;
        // Prime the overlap state with the previous frame so
        // the landing frame is not missing its overlap tail.
        // Its PCM is discarded; PNS noise after a seek still
        // differs from continuous playback (decoder-chosen
        // generator, reset here).
        self.next_frame = cue.frame_index.saturating_sub(1);
        if cue.frame_index > 0 && self.synthesis_gap().is_none() {
            // The priming frame's PCM is discarded, so a
            // priming failure (corrupt or unsupported element
            // in that one access unit) must not fail the seek
            // itself: reset the partially-updated state and
            // land unprimed. Reading the landing frame still
            // surfaces its own decode error honestly.
            if self.decode_next_frame().is_err() {
                for fb in &mut self.filterbanks {
                    fb.reset();
                }
                for gen in &mut self.sbr_generators {
                    *gen = crate::aac_sbr::SbrHfGenerator::new();
                }
                self.last_sbr = None;
                self.last_ps = None;
                self.ps_synthesizer = crate::aac_ps::PsSynthesizer::new();
                self.tools_state.reset();
                self.next_frame = cue.frame_index;
            }
            // Priming after a reset may conceal (no SBR
            // header/prev state); that is seek mechanics,
            // not a stream failure to report.
            self.sbr_error = None;
            self.pending.clear();
            self.pending_pos = 0;
        } else {
            self.next_frame = cue.frame_index;
        }
        self.position_sample = cue.sample * factor;
        Ok(())
    }
    fn read_frames(
        &mut self,
        out: &mut Vec<f32>,
        max_frames: usize,
    ) -> crate::decoder::DecodeResult<usize> {
        if let Some(gap) = self.synthesis_gap() {
            return Err(crate::decoder::DecodeError::Unsupported(gap));
        }
        let channels = self.format().channels as usize;
        let mut written = 0usize;
        while written < max_frames {
            if self.pending_pos >= self.pending.len() {
                if !self.decode_next_frame()? {
                    break;
                }
            }
            let available = (self.pending.len() - self.pending_pos) / channels;
            let take = available.min(max_frames - written);
            let start = self.pending_pos;
            out.extend_from_slice(&self.pending[start..start + take * channels]);
            self.pending_pos += take * channels;
            written += take;
        }
        self.position_sample += written as u64;
        Ok(written)
    }
    fn decodable(&self) -> bool {
        self.synthesis_gap().is_none()
    }
    fn unsupported_reason(&self) -> Option<String> {
        self.synthesis_gap()
    }
}

// ------------------------------------------------------------------
// Embedded subtitle cue extraction (sample-table walk)
// ------------------------------------------------------------------

/// One timed cue from an embedded MP4/M4A text subtitle track.
///
/// `text` is the codec payload text with the container framing
/// removed: for `tx3g`/`text` the length prefix and trailing
/// modifier boxes (`styl`, `hlit`, ...) are stripped and the
/// text itself is kept as stored (markup such as `<i>` that a
/// muxer embedded in the text is *not* removed here); for
/// `wvtt` the `vttc`/`payl` text; for `stpp` the TTML `<p>`
/// text with tags removed and entities decoded (see
/// [`extract_subtitle_cues`] for the TTML limits); for
/// `c608`/`clcp` the CEA-608 caption text as displayed
/// (rows joined by `\n`, attributes dropped), and for
/// `c708` the CEA-708 caption text as displayed (visible
/// windows in anchor order, attributes dropped). Display
/// cleaning lives in [`crate::subtitles::CueSheet::from_mp4`].
/// `end_secs` is the presentation end (sample start plus
/// its delta, mapped through composition offsets and the
/// edit list; for CEA-608/708, when the caption was erased,
/// hidden or replaced); it is `None` only when the
/// container states no end (zero/undeclared delta, caption
/// still displayed
/// at stream end).
#[derive(Clone, Debug, PartialEq)]
pub struct Mp4SubtitleCue {
    pub start_secs: f64,
    pub end_secs: Option<f64>,
    pub text: String,
}

/// Extracted cues for one embedded subtitle track, sorted by
/// start time.
#[derive(Clone, Debug, PartialEq)]
pub struct Mp4SubtitleCues {
    /// MP4 track id (`tkhd`).
    pub track_id: u32,
    /// First `stsd` sample-entry type (`tx3g`, `wvtt`, ...).
    pub sample_entry: String,
    pub cues: Vec<Mp4SubtitleCue>,
}

/// An embedded subtitle track whose cues were not extracted,
/// with the reason (unsupported sample entry, duplicate
/// track id, zero timescale).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp4SkippedSubtitleTrack {
    pub track_id: u32,
    pub sample_entry: String,
    pub reason: String,
}

/// Result of [`extract_subtitle_cues`].
#[derive(Clone, Debug, PartialEq)]
pub struct Mp4SubtitleExtraction {
    /// One entry per supported subtitle track (possibly with
    /// zero cues), in track order.
    pub tracks: Vec<Mp4SubtitleCues>,
    /// Subtitle tracks that were listed but not extracted.
    pub skipped_tracks: Vec<Mp4SkippedSubtitleTrack>,
    /// Samples dropped instead of shown: malformed payloads
    /// (bad length prefix, invalid UTF-8, oversized sample),
    /// samples referencing an unsupported sample entry, and
    /// samples whose bytes lie past the end of the buffer.
    /// Empty gap samples (zero-length text, the normal way
    /// muxers space cues) are not counted here.
    pub dropped_cues: usize,
    /// The aggregate cue cap dropped excess cues; the
    /// retained cues are a first-wins prefix, not the
    /// complete subtitle/caption track.
    pub cues_truncated: bool,
    /// Some sample bytes lie past the end of the buffer
    /// (truncated file or head window); cues whose samples
    /// are fully present are still returned.
    pub truncated: bool,
    /// Non-fatal oddities (malformed modifier tails ignored,
    /// unsupported edit-list segments skipped, ...), capped.
    pub warnings: Vec<String>,
    /// Container duration from the probe, when declared;
    /// in a fragmented file that declares none, the
    /// subtitle samples' own presentation end.
    pub duration_secs: Option<f64>,
}

impl Mp4SubtitleExtraction {
    pub fn track(&self, track_id: u32) -> Option<&Mp4SubtitleCues> {
        self.tracks.iter().find(|t| t.track_id == track_id)
    }
    pub fn total_cues(&self) -> usize {
        self.tracks.iter().map(|t| t.cues.len()).sum()
    }
}

/// True for the embedded subtitle sample entries whose cues
/// [`extract_subtitle_cues`] extracts: `tx3g` (3GPP timed
/// text / mov_text), `text` (QuickTime text), `wvtt`
/// (WebVTT-in-MP4), `stpp` (TTML-in-MP4), and CEA-608
/// closed captions (`c608`, the QuickTime caption-track
/// entry under a `clcp` handler, and `clcp` itself as some
/// muxers write it as the entry), and CEA-708 closed
/// captions (`c708`, whose samples carry `ccdp` Caption
/// Distribution Packets).
pub fn embedded_subtitle_codec_supported(sample_entry: &str) -> bool {
    matches!(
        sample_entry,
        "tx3g" | "text" | "wvtt" | "stpp" | "c608" | "clcp" | "c708"
    )
}

fn skipped_reason(sample_entry: &str) -> String {
    match sample_entry {
        "" => "subtitle track declares no sample entry".to_string(),
        "sbtl" | "subt" => format!(
            "generic '{sample_entry}' subtitle sample entry; the payload \
             format is not identified by the entry alone, cues not extracted"
        ),
        other => format!("'{other}' embedded subtitles are not extracted yet"),
    }
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_EXTRACTION_WARNINGS && !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

/// One subtitle sample located in the buffer, from either
/// the sample tables or a movie fragment, before payload
/// decoding and edit-list mapping.
struct RawSample<'a> {
    entry: String,
    /// Composition (presentation) time in media timescale
    /// units, before the edit list.
    composition_ticks: i64,
    delta_ticks: u32,
    payload: &'a [u8],
}

/// A supported subtitle track being extracted: its sample
/// tables' edit list and entries, plus every sample found
/// for it (sample-table samples first, then fragment
/// samples in file order).
struct PendingTrack<'a> {
    /// Index into `Mp4Info::tracks`.
    track_index: usize,
    entries: Vec<String>,
    edits: Vec<EditSegment>,
    samples: Vec<RawSample<'a>>,
    /// Decode time the sample tables end at; a first
    /// fragment without `tfdt` continues from here (zero
    /// for the usual empty fragmented sample table).
    table_delta_ticks: i64,
}

/// Extract timed cues from every embedded subtitle track
/// in an MP4/M4A/MOV buffer. Samples come from each
/// track's sample tables (`stts`/`ctts` timing,
/// `stsz`/`stz2` sizes, `stsc` chunk mapping, `stco`/`co64`
/// chunk offsets) and, in a fragmented file, from its
/// `moof`/`traf` fragments (`tfhd` defaults and base-data
/// offset, `tfdt` decode time, `trun` runs, `mvex`/`trex`
/// defaults; the implicit base-offset rule and
/// continue-after-previous-run `trun`s are honoured).
/// Presentation times apply composition offsets and the
/// `elst` edit list (empty edits shift, media-time offsets
/// and clipping are honoured, rate scaling is applied;
/// dwell rate-0 and reverse segments are skipped with a
/// warning). A hybrid file's table and fragment samples
/// merge in presentation order.
///
/// Track metadata comes from [`parse_mp4`], so the same
/// defensive box validation applies; QuickTime chapter tracks
/// (referenced by `tref/chap`) are not subtitle tracks and are
/// neither extracted nor reported as skipped. Unsupported
/// sample entries are reported in `skipped_tracks`, not
/// treated as errors. Structurally corrupt sample tables
/// or fragments (count mismatches between `stts`/`ctts`/
/// `stsz`/`stsc`, a missing or duplicated table, a bad
/// `stsc` run, a `trun` claiming samples past its box, a
/// first `trun` with no `data-offset` to locate its
/// samples, ...) are refused with an error naming the box;
/// corruption inside a fragment of a track that is not
/// being extracted is a warning and that fragment is
/// skipped. Samples whose bytes lie past the buffer are
/// dropped and flagged `truncated` instead, so a head
/// window still yields the cues it contains. A supported
/// track with no samples at all (an init segment) extracts
/// as a track with zero cues, not a skip.
///
/// Limits: `stpp` TTML support reads `<p>` elements with
/// `begin`/`end`/`dur` treated as offsets from the sample's
/// presentation start (clock and offset time expressions;
/// frame/tick expressions fall back to the sample interval)
/// and does not apply ancestor `<div>`/`<body>` timing or
/// styling; `tx3g`/`text` styling modifiers are stripped,
/// not rendered, and text must be UTF-8 or BOM-marked
/// UTF-16 (legacy MacRoman QuickTime text is dropped, not
/// guessed). CEA-608 (`c608`/`clcp`) decoding covers the
/// primary data channel of `cdat` (CC1), or of `cdt2`
/// (CC3) when a sample carries no `cdat`, in pop-on,
/// roll-up and paint-on modes with plain-text cues (see
/// [`crate::cea608`]); the second data channel, XDS and
/// text mode are skipped with a warning. CEA-708 (`c708`)
/// decoding covers DTVCC service blocks, windows and pen
/// basics in plain text (see [`crate::cea708`]); the
/// CEA-608 compatibility triplets inside a `ccdp` packet,
/// services other than the selected one, and unimplemented
/// extension commands are skipped with a warning.
/// Fragment samples whose duration no `trun`/`tfhd`/`trex`
/// declares get an
/// unknown cue end and do not advance the decode clock.
pub fn extract_subtitle_cues(data: &[u8]) -> Result<Mp4SubtitleExtraction> {
    let info = parse_mp4(data)?;
    let trak_bodies = locate_trak_bodies(data)?;
    if trak_bodies.len() != info.tracks.len() {
        return invalid(format!(
            "moov: {} trak boxes but probe reported {} tracks",
            trak_bodies.len(),
            info.tracks.len()
        ));
    }
    let mut extraction = Mp4SubtitleExtraction {
        tracks: Vec::new(),
        skipped_tracks: Vec::new(),
        dropped_cues: 0,
        cues_truncated: false,
        truncated: info.truncated,
        warnings: Vec::new(),
        duration_secs: info.duration_secs,
    };
    let mut seen_ids: Vec<u32> = Vec::new();
    let mut pending: Vec<PendingTrack> = Vec::new();
    for (track_index, (track, trak_body)) in info.tracks.iter().zip(trak_bodies.iter()).enumerate()
    {
        if !track.is_subtitle() {
            continue;
        }
        let skip = |extraction: &mut Mp4SubtitleExtraction, reason: String| {
            extraction.skipped_tracks.push(Mp4SkippedSubtitleTrack {
                track_id: track.id,
                sample_entry: track.sample_entry.clone(),
                reason,
            });
        };
        if seen_ids.contains(&track.id) {
            skip(
                &mut extraction,
                "duplicate subtitle track id; samples are ambiguous".to_string(),
            );
            continue;
        }
        seen_ids.push(track.id);
        if !embedded_subtitle_codec_supported(&track.sample_entry) {
            skip(&mut extraction, skipped_reason(&track.sample_entry));
            continue;
        }
        if track.timescale == 0 {
            skip(
                &mut extraction,
                "mdhd timescale is zero; cue times cannot be computed".to_string(),
            );
            continue;
        }
        let tables = parse_sample_tables(trak_body, "subtitle", MAX_SUBTITLE_SAMPLES)?;
        if tables.entries.is_empty() {
            return invalid(format!(
                "stsd: subtitle track {} declares no sample entries",
                track.id
            ));
        }
        let (samples, table_delta_ticks) =
            collect_table_samples(data, track, &tables, &mut extraction)?;
        pending.push(PendingTrack {
            track_index,
            entries: tables.entries,
            edits: tables.edits,
            samples,
            table_delta_ticks,
        });
    }
    if info.fragmented && !pending.is_empty() {
        collect_fragment_samples(data, &info, &mut pending, &mut extraction)?;
    }
    // A fragmented file often declares no movie/track
    // duration; the subtitle samples' own presentation end
    // (edit list aside) is a stated bound, not an invented
    // one, and lets an open-ended final caption close.
    if extraction.duration_secs.is_none() {
        let mut end: Option<f64> = None;
        for track_pending in &pending {
            if !track_pending.edits.is_empty() {
                continue;
            }
            let track = &info.tracks[track_pending.track_index];
            for sample in &track_pending.samples {
                let sample_end = (sample.composition_ticks + sample.delta_ticks as i64) as f64
                    / track.timescale as f64;
                end = Some(end.map_or(sample_end, |e: f64| e.max(sample_end)));
            }
        }
        extraction.duration_secs = end.filter(|e| *e > 0.0);
    }
    let mut cues_seen = 0usize;
    for track_pending in &mut pending {
        let track = &info.tracks[track_pending.track_index];
        let cues = cues_from_samples(
            &mut track_pending.samples,
            &info,
            track,
            &track_pending.edits,
            &mut extraction,
            &mut cues_seen,
        )?;
        extraction.tracks.push(Mp4SubtitleCues {
            track_id: track.id,
            sample_entry: track.sample_entry.clone(),
            cues,
        });
    }
    Ok(extraction)
}

/// Re-walk the top level (already validated by [`parse_mp4`])
/// and return the `trak` bodies inside `moov`, in order.
fn locate_trak_bodies(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut pos = 0usize;
    let mut moov: Option<&[u8]> = None;
    while let Some((header, end)) = read_header(data, pos, "top level")? {
        if end > data.len() as u64 {
            // Clamped payload box (truncated mdat/...); moov
            // was already found or parse_mp4 would have failed.
            break;
        }
        if &header.typ == b"moov" {
            moov = Some(&data[header.body_start..header.body_end]);
        }
        pos = header.body_end;
    }
    let moov = moov.ok_or_else(|| Mp4Error::Invalid("no moov box found".to_string()))?;
    let mut traks = Vec::new();
    for_each_child(moov, "moov", &mut |typ, child| {
        if typ == b"trak" {
            traks.push(child);
        }
        Ok(())
    })?;
    Ok(traks)
}

/// One edit-list segment: presentation duration in movie
/// timescale units, media start in media timescale units
/// (-1 = empty edit), playback rate.
struct EditSegment {
    segment_duration: u64,
    media_time: i64,
    rate: f64,
}

/// The raw sample tables of one track (subtitle extraction
/// and the ALAC frame index share this walk).
#[derive(Default)]
struct SampleTables {
    /// `stsd` entry types in order (index 0 = description 1).
    entries: Vec<String>,
    saw_stsd: bool,
    /// `stts` runs (sample count, delta).
    stts: Option<Vec<(u32, u32)>>,
    /// `ctts` runs (sample count, composition offset).
    ctts: Option<Vec<(u32, i64)>>,
    /// `stsc` runs (first chunk, samples per chunk, description).
    stsc: Option<Vec<(u32, u32, u32)>>,
    /// Chunk offsets from `stco` or `co64`.
    chunk_offsets: Option<Vec<u64>>,
    /// Per-sample sizes from `stsz` or `stz2`.
    sizes: Option<Vec<u32>>,
    edits: Vec<EditSegment>,
}

fn set_once<T>(slot: &mut Option<T>, value: T, ctx: &str, kind: &str) -> Result<()> {
    if slot.is_some() {
        return invalid(format!("{ctx}: duplicate box in {kind} track"));
    }
    *slot = Some(value);
    Ok(())
}

fn table_version(body: &[u8], ctx: &str, allowed: &[u8]) -> Result<u8> {
    let version = full_box_version(body, ctx)?;
    if !allowed.contains(&version) {
        return invalid(format!("{ctx}: unsupported version {version}"));
    }
    Ok(version)
}

/// Counted table entries as raw u32 tuples; `counted_entries`
/// has already validated that the entries fit the box.
fn counted_u32s(body: &[u8], per_entry: usize, ctx: &str) -> Result<Vec<Vec<u32>>> {
    let count = counted_entries(body, per_entry * 4, ctx)? as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut entry = Vec::with_capacity(per_entry);
        for j in 0..per_entry {
            entry.push(be32(body, 8 + (i * per_entry + j) * 4).unwrap_or(0));
        }
        out.push(entry);
    }
    Ok(out)
}

/// `kind` names the track in error messages ("subtitle",
/// "ALAC"); `max_samples` caps the size-table expansion.
fn parse_sample_tables(trak_body: &[u8], kind: &str, max_samples: u64) -> Result<SampleTables> {
    let mut tables = SampleTables::default();
    let mut saw_elst = false;
    // One edts/mdia/minf/stbl per track: tables split
    // across duplicate containers must not merge into a
    // Franken-track no player would read.
    let saw_edts = std::cell::Cell::new(false);
    let saw_mdia = std::cell::Cell::new(false);
    let saw_minf = std::cell::Cell::new(false);
    let saw_stbl = std::cell::Cell::new(false);
    for_each_child(trak_body, "trak", &mut |typ, child| {
        match typ {
            b"edts" => {
                if saw_edts.replace(true) {
                    return invalid(format!("edts: duplicate box in {kind} track"));
                }
                for_each_child(child, "edts", &mut |typ, child| {
                    if typ == b"elst" {
                        if saw_elst {
                            return invalid(format!("elst: duplicate box in {kind} track"));
                        }
                        saw_elst = true;
                        tables.edits = parse_elst_full(child)?;
                    }
                    Ok(())
                })?;
            }
            b"mdia" => {
                if saw_mdia.replace(true) {
                    return invalid(format!("mdia: duplicate box in {kind} track"));
                }
                for_each_child(child, "mdia", &mut |typ, child| {
                    if typ == b"minf" {
                        if saw_minf.replace(true) {
                            return invalid(format!("minf: duplicate box in {kind} track"));
                        }
                        for_each_child(child, "minf", &mut |typ, child| {
                            if typ == b"stbl" {
                                if saw_stbl.replace(true) {
                                    return invalid(format!("stbl: duplicate box in {kind} track"));
                                }
                                parse_stbl_tables(child, &mut tables, kind, max_samples)?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })?;
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(tables)
}

fn parse_elst_full(body: &[u8]) -> Result<Vec<EditSegment>> {
    let version = table_version(body, "elst", &[0, 1])?;
    need(body, 8, "elst")?;
    let count = be32(body, 4).unwrap_or(0) as usize;
    if count > MAX_EDIT_SEGMENTS {
        return invalid(format!("elst: {count} entries, cap is {MAX_EDIT_SEGMENTS}"));
    }
    let entry_len = if version == 1 { 20 } else { 12 };
    if 8 + count.saturating_mul(entry_len) > body.len() {
        return invalid(format!(
            "elst: {count} entries claim {} bytes, box has {}",
            8 + count * entry_len,
            body.len()
        ));
    }
    let mut edits = Vec::with_capacity(count);
    for i in 0..count {
        let off = 8 + i * entry_len;
        let (segment_duration, media_time, rate_off) = if version == 1 {
            (
                be64(body, off).unwrap_or(0),
                be64(body, off + 8).unwrap_or(0) as i64,
                off + 16,
            )
        } else {
            (
                be32(body, off).unwrap_or(0) as u64,
                be32(body, off + 4).unwrap_or(0) as i32 as i64,
                off + 8,
            )
        };
        if media_time < -1 {
            return invalid(format!("elst: entry {i} media_time {media_time}"));
        }
        let rate_integer = i16be(body, rate_off).unwrap_or(0) as f64;
        let rate_fraction = i16be(body, rate_off + 2).unwrap_or(0) as f64;
        edits.push(EditSegment {
            segment_duration,
            media_time,
            rate: rate_integer + rate_fraction / 65536.0,
        });
    }
    Ok(edits)
}

fn parse_stbl_tables(
    body: &[u8],
    tables: &mut SampleTables,
    kind: &str,
    max_samples: u64,
) -> Result<()> {
    for_each_child(body, "stbl", &mut |typ, child| {
        match typ {
            b"stsd" => {
                if tables.saw_stsd {
                    return invalid(format!("stsd: duplicate box in {kind} track"));
                }
                tables.saw_stsd = true;
                table_version(child, "stsd", &[0])?;
                need(child, 8, "stsd")?;
                let count = be32(child, 4).unwrap_or(0);
                let mut pos = 8usize;
                for i in 0..count {
                    let Some((header, end)) = read_header(child, pos, "stsd")? else {
                        return invalid(format!("stsd: declares {count} entries, found {i}"));
                    };
                    if end > child.len() as u64 {
                        return invalid(format!(
                            "stsd: entry '{}' claims {} bytes, box has {} left",
                            fourcc_text(&header.typ),
                            end - pos as u64,
                            child.len() - pos
                        ));
                    }
                    tables.entries.push(fourcc_text(&header.typ));
                    pos = header.body_end;
                }
            }
            b"stts" => {
                table_version(child, "stts", &[0])?;
                let runs = counted_u32s(child, 2, "stts")?
                    .into_iter()
                    .map(|e| (e[0], e[1]))
                    .collect();
                set_once(&mut tables.stts, runs, "stts", kind)?;
            }
            b"ctts" => {
                let version = table_version(child, "ctts", &[0, 1])?;
                let runs = counted_u32s(child, 2, "ctts")?
                    .into_iter()
                    .map(|e| {
                        let offset = if version == 1 {
                            e[1] as i32 as i64
                        } else {
                            e[1] as i64
                        };
                        (e[0], offset)
                    })
                    .collect();
                set_once(&mut tables.ctts, runs, "ctts", kind)?;
            }
            b"stsc" => {
                table_version(child, "stsc", &[0])?;
                let runs = counted_u32s(child, 3, "stsc")?
                    .into_iter()
                    .map(|e| (e[0], e[1], e[2]))
                    .collect();
                set_once(&mut tables.stsc, runs, "stsc", kind)?;
            }
            b"stco" => {
                table_version(child, "stco", &[0])?;
                let offsets = counted_u32s(child, 1, "stco")?
                    .into_iter()
                    .map(|e| e[0] as u64)
                    .collect();
                set_once(&mut tables.chunk_offsets, offsets, "stco/co64", kind)?;
            }
            b"co64" => {
                table_version(child, "co64", &[0])?;
                let count = counted_entries(child, 8, "co64")? as usize;
                let offsets = (0..count)
                    .map(|i| be64(child, 8 + i * 8).unwrap_or(0))
                    .collect();
                set_once(&mut tables.chunk_offsets, offsets, "stco/co64", kind)?;
            }
            b"stsz" => {
                table_version(child, "stsz", &[0])?;
                need(child, 12, "stsz")?;
                let sample_size = be32(child, 4).unwrap_or(0);
                let count = be32(child, 8).unwrap_or(0) as u64;
                if count > max_samples {
                    return invalid(format!(
                        "stsz: {count} {kind} samples, cap is {max_samples}"
                    ));
                }
                let sizes = if sample_size > 0 {
                    vec![sample_size; count as usize]
                } else {
                    if 12 + count.saturating_mul(4) > child.len() as u64 {
                        return invalid(format!(
                            "stsz: {count} sizes claim {} bytes, box has {}",
                            12 + count * 4,
                            child.len()
                        ));
                    }
                    (0..count as usize)
                        .map(|i| be32(child, 12 + i * 4).unwrap_or(0))
                        .collect()
                };
                set_once(&mut tables.sizes, sizes, "stsz/stz2", kind)?;
            }
            b"stz2" => {
                table_version(child, "stz2", &[0])?;
                need(child, 12, "stz2")?;
                let field_size = child[7];
                let count = be32(child, 8).unwrap_or(0) as u64;
                if count > max_samples {
                    return invalid(format!(
                        "stz2: {count} {kind} samples, cap is {max_samples}"
                    ));
                }
                let bytes_needed = match field_size {
                    4 => count.div_ceil(2),
                    8 => count,
                    16 => count * 2,
                    other => return invalid(format!("stz2: bad field size {other}")),
                };
                if 12 + bytes_needed > child.len() as u64 {
                    return invalid(format!(
                        "stz2: {count} sizes claim {} bytes, box has {}",
                        12 + bytes_needed,
                        child.len()
                    ));
                }
                let packed = &child[12..];
                let sizes = (0..count as usize)
                    .map(|i| match field_size {
                        4 => {
                            let byte = packed[i / 2];
                            if i % 2 == 0 {
                                (byte >> 4) as u32
                            } else {
                                (byte & 0x0F) as u32
                            }
                        }
                        8 => packed[i] as u32,
                        _ => be16(packed, i * 2).unwrap_or(0) as u32,
                    })
                    .collect();
                set_once(&mut tables.sizes, sizes, "stsz/stz2", kind)?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// Expand run-length timing runs to one value per sample,
/// refusing a total that disagrees with the sample count.
fn expand_runs<T: Copy>(runs: &[(u32, T)], sample_count: usize, ctx: &str) -> Result<Vec<T>> {
    let total: u64 = runs.iter().map(|(count, _)| *count as u64).sum();
    if total != sample_count as u64 {
        return invalid(format!(
            "{ctx}: runs cover {total} samples, stsz declares {sample_count}"
        ));
    }
    let mut out = Vec::with_capacity(sample_count);
    for (count, value) in runs {
        out.extend(std::iter::repeat_n(*value, *count as usize));
    }
    Ok(out)
}

/// Map a media-time interval (ticks, composition time) to
/// presentation intervals in seconds through the edit list.
/// Returns one `(start_secs, end_secs)` per edit segment the
/// interval intersects (an edit list may repeat media), with
/// `end == start` for a zero-delta sample. `end` is `None`
/// in the pair when the sample delta is zero.
fn map_through_edits(
    edits: &[EditSegment],
    movie_timescale: u32,
    media_timescale: u32,
    media_start_ticks: i64,
    delta_ticks: u32,
    track_id: u32,
    warnings: &mut Vec<String>,
) -> Result<Vec<(f64, Option<f64>)>> {
    let media_ts = media_timescale as f64;
    if edits.is_empty() {
        let start = media_start_ticks as f64 / media_ts;
        let end =
            (delta_ticks > 0).then(|| (media_start_ticks as f64 + delta_ticks as f64) / media_ts);
        return Ok(vec![(start, end)]);
    }
    if movie_timescale == 0 {
        return invalid("elst: movie timescale is zero, edit list cannot be mapped".to_string());
    }
    let movie_ts = movie_timescale as f64;
    let sample_start = media_start_ticks as f64;
    let sample_end = sample_start + delta_ticks as f64;
    let mut out = Vec::new();
    let mut presentation_cursor = 0.0f64; // seconds
    for edit in edits {
        let segment_secs = edit.segment_duration as f64 / movie_ts;
        if edit.media_time >= 0 && segment_secs > 0.0 {
            if edit.rate == 0.0 {
                // Guard before formatting: this runs per
                // sample per segment, and formatting a
                // deduped warning a million times is the
                // allocation the cap exists to prevent.
                if warnings.len() < MAX_EXTRACTION_WARNINGS
                    && !warnings.iter().any(|w| w.contains("dwell segment"))
                {
                    push_warning(
                        warnings,
                        format!(
                            "track {track_id}: elst dwell segment (rate 0) not modelled; \
                             cues frozen by it are skipped"
                        ),
                    );
                }
            } else if edit.rate < 0.0 {
                if warnings.len() < MAX_EXTRACTION_WARNINGS
                    && !warnings.iter().any(|w| w.contains("reverse segment"))
                {
                    push_warning(
                        warnings,
                        format!(
                            "track {track_id}: elst reverse segment (rate {}) not modelled; \
                             its cues are skipped",
                            edit.rate
                        ),
                    );
                }
            } else {
                // Media span this segment presents, in ticks.
                let media_lo = edit.media_time as f64;
                let media_hi = media_lo + segment_secs * edit.rate * media_ts;
                let lo = sample_start.max(media_lo);
                let hi = sample_end.min(media_hi);
                let intersects = if delta_ticks == 0 {
                    sample_start >= media_lo && sample_start < media_hi
                } else {
                    hi > lo
                };
                if intersects {
                    let start = presentation_cursor + (lo - media_lo) / media_ts / edit.rate;
                    let end = (delta_ticks > 0)
                        .then(|| presentation_cursor + (hi - media_lo) / media_ts / edit.rate);
                    out.push((start, end));
                }
            }
        }
        presentation_cursor += segment_secs;
    }
    Ok(out)
}

/// One sample-table sample laid out in the file: where its
/// bytes sit, which chunk and sample description it belongs
/// to, and its decode/composition timing in media ticks.
struct SampleLayout {
    offset: u64,
    size: u32,
    /// 1-based chunk number (`stco`/`co64` index + 1).
    chunk: u32,
    /// 1-based sample-description index (`stsc`).
    description: u32,
    decode_ticks: i64,
    composition_ticks: i64,
    delta_ticks: u32,
}

/// Lay out a track's sample-table samples: validate the
/// tables against each other (`stts`/`ctts` runs cover the
/// `stsz` count, `stsc` runs cover the chunks, descriptions
/// exist) and compute each sample's file offset and timing.
/// Returns the layout and the decode time (media ticks) the
/// table ends at. A track with no size table and no samples
/// (a fragmented file's init segment) lays out empty.
/// Payload bytes are not read here; callers decide what a
/// sample past the buffer means. `kind` names the track in
/// error messages; `max_chunks` caps the chunk table.
fn layout_table_samples(
    track: &Mp4Track,
    tables: &SampleTables,
    kind: &str,
    max_chunks: u64,
) -> Result<(Vec<SampleLayout>, i64)> {
    let Some(sizes) = &tables.sizes else {
        // No size table: only honest when the track also
        // declares no samples (the fragmented case; its
        // samples arrive via moof fragments).
        if track.sample_count == 0 {
            return Ok((Vec::new(), 0));
        }
        return invalid(format!(
            "stsz: {kind} track {} declares {} samples but has no stsz/stz2",
            track.id, track.sample_count
        ));
    };
    let sample_count = sizes.len();
    if sample_count == 0 {
        return Ok((Vec::new(), 0));
    }
    let stts = tables.stts.as_ref().ok_or_else(|| {
        Mp4Error::Invalid(format!(
            "stts: {kind} track {} has {sample_count} samples but no stts",
            track.id
        ))
    })?;
    let deltas = expand_runs(stts, sample_count, "stts")?;
    let offsets = match &tables.ctts {
        Some(runs) => expand_runs(runs, sample_count, "ctts")?,
        None => vec![0i64; sample_count],
    };
    let stsc = tables.stsc.as_ref().ok_or_else(|| {
        Mp4Error::Invalid(format!(
            "stsc: {kind} track {} has {sample_count} samples but no stsc",
            track.id
        ))
    })?;
    let chunk_offsets = tables.chunk_offsets.as_ref().ok_or_else(|| {
        Mp4Error::Invalid(format!(
            "stco/co64: {kind} track {} has {sample_count} samples but no chunk offsets",
            track.id
        ))
    })?;
    if chunk_offsets.len() as u64 > max_chunks {
        return invalid(format!(
            "stco/co64: {} chunks, cap is {max_chunks}",
            chunk_offsets.len()
        ));
    }
    // Validate stsc runs and lay samples out chunk by chunk.
    if stsc.is_empty() {
        return invalid("stsc: no entries for a track with samples".to_string());
    }
    // stsc ordering: first_chunk strictly increasing.
    for pair in stsc.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return invalid(format!(
                "stsc: first_chunk {} follows {}, runs must increase",
                pair[1].0, pair[0].0
            ));
        }
    }
    if let Some(last) = stsc.last() {
        if last.0 as usize > chunk_offsets.len() {
            return invalid(format!(
                "stsc: entry starts at chunk {} but stco/co64 declares {} chunks",
                last.0,
                chunk_offsets.len()
            ));
        }
    }

    if stsc[0].0 > 1 {
        return invalid(format!(
            "stsc: first entry starts at chunk {}, chunk 1 is uncovered",
            stsc[0].0
        ));
    }
    let mut placed: Vec<(u64, u32, u32, u32)> = Vec::with_capacity(sample_count);
    let mut sample_idx = 0usize;
    // Covering-run pointer: chunk numbers increase and
    // runs are ordered, so advance monotonically instead
    // of rescanning every run for every chunk (quadratic
    // on a run-per-chunk table).
    let mut run_idx = 0usize;
    for (chunk_idx, chunk_offset) in chunk_offsets.iter().enumerate() {
        let chunk_no = chunk_idx as u32 + 1;
        while run_idx + 1 < stsc.len() && stsc[run_idx + 1].0 <= chunk_no {
            run_idx += 1;
        }
        let &(_, per_chunk, description) = &stsc[run_idx];
        if per_chunk == 0 {
            return invalid(format!(
                "stsc: chunk {chunk_no} declares zero samples per chunk"
            ));
        }
        if description == 0 || description as usize > tables.entries.len() {
            return invalid(format!(
                "stsc: chunk {chunk_no} references sample description {description}, \
                 stsd declares {}",
                tables.entries.len()
            ));
        }
        if sample_idx >= sample_count {
            return invalid(format!(
                "stsc/stco: {sample_count} samples fill {} of {} chunks; \
                 trailing chunks would be empty",
                chunk_idx,
                chunk_offsets.len()
            ));
        }
        let in_chunk = (per_chunk as usize).min(sample_count - sample_idx);
        let mut offset = *chunk_offset;
        for _ in 0..in_chunk {
            let size = sizes[sample_idx];
            placed.push((offset, size, chunk_no, description));
            offset = offset.checked_add(size as u64).ok_or_else(|| {
                Mp4Error::Invalid(format!(
                    "stco/co64: chunk {chunk_no} sample offsets overflow"
                ))
            })?;
            sample_idx += 1;
        }
    }
    if sample_idx != sample_count {
        return invalid(format!(
            "stsc/stco: chunks hold {sample_idx} samples, stsz declares {sample_count}"
        ));
    }
    let mut layout: Vec<SampleLayout> = Vec::with_capacity(sample_count);
    let mut decode_time: i64 = 0;
    for (i, &(offset, size, chunk, description)) in placed.iter().enumerate() {
        let delta = deltas[i];
        layout.push(SampleLayout {
            offset,
            size,
            chunk,
            description,
            decode_ticks: decode_time,
            composition_ticks: decode_time.saturating_add(offsets[i]),
            delta_ticks: delta,
        });
        decode_time = decode_time.saturating_add(delta as i64);
    }
    Ok((layout, decode_time))
}

/// Locate a track's sample-table subtitle samples in the
/// buffer. Returns the samples and the decode time (media
/// ticks) the table ends at. Unsupported-entry, oversized
/// and past-the-buffer samples are dropped here (counted in
/// the extraction); zero-size samples are gaps.
fn collect_table_samples<'a>(
    data: &'a [u8],
    track: &Mp4Track,
    tables: &SampleTables,
    extraction: &mut Mp4SubtitleExtraction,
) -> Result<(Vec<RawSample<'a>>, i64)> {
    let (layout, decode_time) =
        layout_table_samples(track, tables, "subtitle", MAX_SUBTITLE_CHUNKS)?;
    let mut samples: Vec<RawSample> = Vec::new();
    for placed in &layout {
        if placed.size == 0 {
            continue; // gap sample
        }
        let entry = &tables.entries[(placed.description - 1) as usize];
        if let Some(payload) = locate_sample_payload(
            data,
            placed.offset,
            placed.size,
            entry,
            track.id,
            extraction,
        ) {
            samples.push(RawSample {
                entry: entry.clone(),
                composition_ticks: placed.composition_ticks,
                delta_ticks: placed.delta_ticks,
                payload,
            });
        }
    }
    Ok((samples, decode_time))
}

/// Shared sample gate for table and fragment samples:
/// unsupported entry, oversized sample and bytes past the
/// buffer are dropped (counted, warned, truncation
/// flagged); anything else returns its payload slice.
fn locate_sample_payload<'a>(
    data: &'a [u8],
    offset: u64,
    size: u32,
    entry: &str,
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) -> Option<&'a [u8]> {
    if !embedded_subtitle_codec_supported(entry) {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!("track {track_id}: samples with '{entry}' sample entry are not extracted"),
        );
        return None;
    }
    if size as usize > MAX_TEXT_BYTES {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: subtitle sample of {size} bytes exceeds the \
                 {MAX_TEXT_BYTES}-byte cue cap; dropped"
            ),
        );
        return None;
    }
    let start = usize::try_from(offset).ok()?;
    let payload = data.get(start..start.saturating_add(size as usize));
    if payload.is_none() {
        // Past the buffer: truncated file/head window.
        // (A corrupt offset lands here too; it is flagged,
        // never silently read as something else.)
        extraction.truncated = true;
        extraction.dropped_cues += 1;
    }
    payload
}

/// Decode one track's located samples (table and fragment
/// samples merged in presentation order) into cues.
/// Text samples decode independently; CEA-608 samples
/// feed one stateful decoder in media time and its cues
/// are then mapped through the edit list like the rest.
fn cues_from_samples(
    samples: &mut [RawSample],
    info: &Mp4Info,
    track: &Mp4Track,
    edits: &[EditSegment],
    extraction: &mut Mp4SubtitleExtraction,
    cues_seen: &mut usize,
) -> Result<Vec<Mp4SubtitleCue>> {
    samples.sort_by_key(|sample| sample.composition_ticks);
    let mut cues: Vec<Mp4SubtitleCue> = Vec::new();
    let mut text_bytes = 0usize;
    let check_text_cap = |text_bytes: &mut usize, len: usize| -> Result<()> {
        *text_bytes += len;
        if *text_bytes > MAX_SUBTITLE_TEXT_BYTES {
            return invalid(format!(
                "subtitle track {}: cue text exceeds the \
                 {MAX_SUBTITLE_TEXT_BYTES}-byte cap",
                track.id
            ));
        }
        Ok(())
    };
    let mut cea608: Option<crate::cea608::Cea608Decoder> = None;
    let mut cea708: Option<crate::cea708::Cea708Decoder> = None;
    for sample in samples.iter() {
        if sample.entry == "c708" {
            let decoder = cea708.get_or_insert_with(crate::cea708::Cea708Decoder::new);
            feed_c708_sample(
                sample.payload,
                sample.composition_ticks as f64 / track.timescale as f64,
                sample.delta_ticks as f64 / track.timescale as f64,
                decoder,
                track.id,
                extraction,
            );
            continue;
        }
        if sample.entry == "c608" || sample.entry == "clcp" {
            let decoder = cea608.get_or_insert_with(crate::cea608::Cea608Decoder::new);
            feed_clcp_sample(
                sample.payload,
                sample.composition_ticks as f64 / track.timescale as f64,
                sample.delta_ticks as f64 / track.timescale as f64,
                decoder,
                track.id,
                extraction,
            );
            continue;
        }
        let payload_cues =
            decode_sample_payload(&sample.entry, sample.payload, track.id, extraction);
        if payload_cues.is_empty() {
            continue;
        }
        let intervals = map_through_edits(
            edits,
            info.movie_timescale,
            track.timescale,
            sample.composition_ticks,
            sample.delta_ticks,
            track.id,
            &mut extraction.warnings,
        )?;
        if intervals.is_empty() {
            // Edited out of the presentation entirely.
            continue;
        }
        for payload_cue in payload_cues {
            for &(interval_start, interval_end) in &intervals {
                let start_secs = interval_start + payload_cue.start_offset.unwrap_or(0.0);
                let end_secs = match (payload_cue.end_offset, interval_end) {
                    (Some(end_offset), _) => Some(interval_start + end_offset),
                    (None, end) => end,
                };
                if let Some(end) = end_secs {
                    if end <= start_secs {
                        continue;
                    }
                }
                if !cue_cap_allows(extraction, cues_seen, track.id) {
                    continue;
                }
                check_text_cap(&mut text_bytes, payload_cue.text.len())?;
                cues.push(Mp4SubtitleCue {
                    start_secs,
                    end_secs,
                    text: payload_cue.text.clone(),
                });
            }
        }
    }
    if let Some(decoder) = cea608 {
        // Finish first: the flush itself can drop a cue
        // past the cap, and that drop must be warned.
        let result = decoder.finish();
        if result.skipped_channel2 > 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: {} CEA-608 second-channel (CC2/CC4) pair(s) skipped; \
                     only the primary channel is decoded",
                    track.id, result.skipped_channel2
                ),
            );
        }
        if result.skipped_other > 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: {} CEA-608 XDS/text-mode/unrecognised pair(s) skipped",
                    track.id, result.skipped_other
                ),
            );
        }
        if result.dropped_cues > 0 {
            extraction.dropped_cues += result.dropped_cues;
            extraction.cues_truncated = true;
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: CEA-608 caption cues past the \
                     {MAX_SUBTITLE_CUES}-cue cap were dropped",
                    track.id
                ),
            );
        }
        push_caption_cues(
            result.cues,
            info,
            track,
            edits,
            extraction,
            &mut cues,
            &mut text_bytes,
            cues_seen,
        )?;
    }
    if let Some(decoder) = cea708 {
        // Finish first: truncated packets/pending commands
        // and delayed-stream codes are only counted there.
        let result = decoder.finish();
        if result.skipped_608 > 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: {} CEA-608 compatibility triplet(s) inside c708 \
                     packets skipped; only the CEA-708 services are decoded",
                    track.id, result.skipped_608
                ),
            );
        }
        if result.unimplemented > 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: {} CEA-708 extension/reserved command(s) or \
                     character(s) skipped without rendering",
                    track.id, result.unimplemented
                ),
            );
        }
        if result.malformed > 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: {} malformed CEA-708 packet(s)/block(s) dropped",
                    track.id, result.malformed
                ),
            );
        }
        if !result.other_services.is_empty() {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: CEA-708 service(s) {:?} also carry captions; \
                     only service {} is decoded into this cue sheet",
                    track.id,
                    result.other_services,
                    result.service.unwrap_or(0)
                ),
            );
        }
        if result.dropped_cues > 0 {
            extraction.dropped_cues += result.dropped_cues;
            extraction.cues_truncated = true;
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: CEA-708 caption cues past the \
                     {MAX_SUBTITLE_CUES}-cue cap were dropped",
                    track.id
                ),
            );
        }
        push_caption_cues(
            result.cues,
            info,
            track,
            edits,
            extraction,
            &mut cues,
            &mut text_bytes,
            cues_seen,
        )?;
    }
    cues.sort_by(|a, b| {
        a.start_secs
            .partial_cmp(&b.start_secs)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(cues)
}

/// Feed one `c608`/`clcp` sample to the CEA-608 decoder:
/// a sequence of atoms, `cdat` carrying field-1 byte pairs
/// and `cdt2` field-2 pairs, one pair per video frame, so
/// pair times spread evenly across the sample interval.
/// `cdat` (CC1) wins when both are present; a `cdt2`-only
/// sample decodes CC3. Unknown atoms are skipped. A
/// sample with no caption atom, or a malformed atom walk,
/// is dropped and counted.
fn feed_clcp_sample(
    payload: &[u8],
    start_secs: f64,
    duration_secs: f64,
    decoder: &mut crate::cea608::Cea608Decoder,
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) {
    let mut cdat: Option<&[u8]> = None;
    let mut cdt2: Option<&[u8]> = None;
    let result = for_each_child(payload, "clcp sample", &mut |typ, body| {
        match typ {
            b"cdat" => cdat = Some(body),
            b"cdt2" => cdt2 = Some(body),
            _ => {}
        }
        Ok(())
    });
    if result.is_err() {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!("track {track_id}: malformed clcp sample atoms; dropped"),
        );
        return;
    }
    if cdat.is_some() && cdt2.is_some() {
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: clcp samples carry both cdat (field 1) and \
                 cdt2 (field 2); decoding field 1 only"
            ),
        );
    }
    let Some(pairs) = cdat.or(cdt2) else {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!("track {track_id}: clcp sample has no cdat/cdt2 caption atom; dropped"),
        );
        return;
    };
    if pairs.len() % 2 != 0 {
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: clcp caption atom has an odd byte count; \
                 trailing byte ignored"
            ),
        );
    }
    let pair_count = pairs.len() / 2;
    for (i, pair) in pairs.chunks_exact(2).enumerate() {
        let time = if pair_count > 0 && duration_secs > 0.0 {
            start_secs + duration_secs * i as f64 / pair_count as f64
        } else {
            start_secs
        };
        decoder.feed_pair(pair[0], pair[1], time);
    }
}

/// Map media-time caption cues (CEA-608 or CEA-708) through
/// the edit list into the track's cue list: empty edits
/// shift a caption, clipping trims it, and a repeated
/// segment repeats it. An unknown caption end stays
/// unknown rather than adopting the interval end.
/// Aggregate cue-cap gate: `true` (and counts the cue)
/// while under [`MAX_SUBTITLE_CUES`]; past it, counts the
/// drop, flags `cues_truncated`, warns once per track.
fn cue_cap_allows(
    extraction: &mut Mp4SubtitleExtraction,
    cues_seen: &mut usize,
    track_id: u32,
) -> bool {
    if *cues_seen >= MAX_SUBTITLE_CUES {
        extraction.dropped_cues += 1;
        extraction.cues_truncated = true;
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: subtitle/caption cues past the \
                 {MAX_SUBTITLE_CUES}-cue cap were dropped"
            ),
        );
        return false;
    }
    *cues_seen += 1;
    true
}

#[allow(clippy::too_many_arguments)]
fn push_caption_cues(
    caption_cues: Vec<(f64, Option<f64>, String)>,
    info: &Mp4Info,
    track: &Mp4Track,
    edits: &[EditSegment],
    extraction: &mut Mp4SubtitleExtraction,
    cues: &mut Vec<Mp4SubtitleCue>,
    text_bytes: &mut usize,
    cues_seen: &mut usize,
) -> Result<()> {
    for (start_secs, end_secs, text) in caption_cues {
        let start_ticks = (start_secs * track.timescale as f64).round() as i64;
        let delta_ticks = end_secs
            .map(|end| {
                ((end - start_secs) * track.timescale as f64)
                    .round()
                    .clamp(0.0, u32::MAX as f64) as u32
            })
            .unwrap_or(0);
        let intervals = map_through_edits(
            edits,
            info.movie_timescale,
            track.timescale,
            start_ticks,
            delta_ticks,
            track.id,
            &mut extraction.warnings,
        )?;
        for (interval_start, interval_end) in intervals {
            if !cue_cap_allows(extraction, cues_seen, track.id) {
                continue;
            }
            *text_bytes += text.len();
            if *text_bytes > MAX_SUBTITLE_TEXT_BYTES {
                return invalid(format!(
                    "subtitle track {}: cue text exceeds the \
                     {MAX_SUBTITLE_TEXT_BYTES}-byte cap",
                    track.id
                ));
            }
            cues.push(Mp4SubtitleCue {
                start_secs: interval_start,
                end_secs: if end_secs.is_some() {
                    interval_end
                } else {
                    None
                },
                text: text.clone(),
            });
        }
    }
    Ok(())
}

/// Feed one `c708` sample to the CEA-708 decoder. The
/// sample is normally a sequence of atoms carrying one
/// `ccdp` atom per picture, whose payload is a SMPTE 334-2
/// Caption Distribution Packet; multiple `ccdp` atoms
/// spread evenly across the sample interval. A bare sample
/// payload that is itself a CDP, an A/53 `cc_data`
/// structure, or raw `cc_data` triplets is also accepted
/// (see [`crate::cea708::Cea708Decoder::feed_ccdp_payload`]
/// for the validation). A sample with no caption data, or
/// whose payload does not validate, is dropped and counted.
fn feed_c708_sample(
    payload: &[u8],
    start_secs: f64,
    duration_secs: f64,
    decoder: &mut crate::cea708::Cea708Decoder,
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) {
    let mut ccdp_atoms: Vec<&[u8]> = Vec::new();
    let atom_walk = for_each_child(payload, "c708 sample", &mut |typ, body| {
        if typ == b"ccdp" {
            ccdp_atoms.push(body);
        }
        Ok(())
    });
    if atom_walk.is_ok() && !ccdp_atoms.is_empty() {
        let count = ccdp_atoms.len();
        for (i, atom) in ccdp_atoms.into_iter().enumerate() {
            let (atom_start, atom_duration) = if count > 1 && duration_secs > 0.0 {
                (
                    start_secs + duration_secs * i as f64 / count as f64,
                    duration_secs / count as f64,
                )
            } else {
                (start_secs, duration_secs)
            };
            if let Err(reason) = decoder.feed_ccdp_payload(atom, atom_start, atom_duration) {
                extraction.dropped_cues += 1;
                push_warning(
                    &mut extraction.warnings,
                    format!("track {track_id}: c708 ccdp atom dropped: {reason}"),
                );
            }
        }
        return;
    }
    // No ccdp atom: the whole payload may be bare caption
    // data. Only a payload that validates as such is fed;
    // an atom sequence without caption atoms is a drop.
    if decoder
        .feed_ccdp_payload(payload, start_secs, duration_secs)
        .is_err()
    {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: c708 sample has no ccdp caption atom \
                 and is not bare caption data; dropped"
            ),
        );
    }
}

// ------------------------------------------------------------------
// Fragmented MP4 (moof/traf) subtitle samples
// ------------------------------------------------------------------

/// Child boxes of a parent payload with their offsets
/// relative to the parent payload start, refusing any
/// child that claims bytes past the parent.
fn child_boxes<'a>(data: &'a [u8], ctx: &str) -> Result<Vec<([u8; 4], &'a [u8], usize)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some((header, end)) = read_header(data, pos, ctx)? {
        if out.len() >= MAX_BOXES_PER_PARENT {
            return invalid(format!("{ctx}: more than {MAX_BOXES_PER_PARENT} boxes"));
        }
        if end > data.len() as u64 {
            return invalid(format!(
                "{ctx}: box '{}' at {pos} claims {} bytes, parent has {}",
                fourcc_text(&header.typ),
                end - pos as u64,
                data.len() - pos
            ));
        }
        out.push((header.typ, &data[header.body_start..header.body_end], pos));
        pos = header.body_end;
    }
    Ok(out)
}

/// `mvex`/`trex` per-track sample defaults.
#[derive(Clone, Copy, Default)]
struct TrexDefaults {
    description: u32,
    duration: u32,
    size: u32,
}

fn parse_trex_defaults(
    moov: &[u8],
    extraction: &mut Mp4SubtitleExtraction,
) -> Vec<(u32, TrexDefaults)> {
    let mut defaults: Vec<(u32, TrexDefaults)> = Vec::new();
    let Ok(moov_children) = child_boxes(moov, "moov") else {
        return defaults;
    };
    for (typ, mvex, _) in moov_children {
        if &typ != b"mvex" {
            continue;
        }
        let Ok(mvex_children) = child_boxes(mvex, "mvex") else {
            push_warning(
                &mut extraction.warnings,
                "mvex: malformed child boxes; trex defaults ignored".to_string(),
            );
            continue;
        };
        for (typ, trex, _) in mvex_children {
            if &typ != b"trex" {
                continue;
            }
            let parsed = (|| -> Result<(u32, TrexDefaults)> {
                table_version(trex, "trex", &[0])?;
                need(trex, 24, "trex")?;
                Ok((
                    be32(trex, 4).unwrap_or(0),
                    TrexDefaults {
                        description: be32(trex, 8).unwrap_or(0),
                        duration: be32(trex, 12).unwrap_or(0),
                        size: be32(trex, 16).unwrap_or(0),
                    },
                ))
            })();
            match parsed {
                Ok((track_id, trex_defaults)) => {
                    if defaults.iter().any(|(id, _)| *id == track_id) {
                        push_warning(
                            &mut extraction.warnings,
                            format!("trex: duplicate defaults for track {track_id}; first wins"),
                        );
                    } else {
                        defaults.push((track_id, trex_defaults));
                    }
                }
                Err(e) => push_warning(&mut extraction.warnings, e.to_string()),
            }
        }
    }
    defaults
}

/// Parsed `tfhd`: track id, base-data-offset anchor and
/// per-fragment sample defaults.
struct Tfhd {
    track_id: u32,
    base_data_offset: Option<u64>,
    default_base_is_moof: bool,
    description: Option<u32>,
    duration: Option<u32>,
    size: Option<u32>,
}

fn parse_tfhd(body: &[u8]) -> Result<Tfhd> {
    let version = full_box_version(body, "tfhd")?;
    if version != 0 {
        return invalid(format!("tfhd: unsupported version {version}"));
    }
    let flags = be32(body, 0).unwrap_or(0) & 0x00FF_FFFF;
    need(body, 8, "tfhd")?;
    let mut pos = 8usize;
    let take32 = |pos: &mut usize, ctx: &str| -> Result<u32> {
        let value = be32(body, *pos)
            .ok_or_else(|| Mp4Error::Invalid(format!("tfhd: truncated {ctx} field")))?;
        *pos += 4;
        Ok(value)
    };
    let base_data_offset = if flags & 0x00_0001 != 0 {
        let value = be64(body, pos)
            .ok_or_else(|| Mp4Error::Invalid("tfhd: truncated base-data-offset".to_string()))?;
        pos += 8;
        Some(value)
    } else {
        None
    };
    let description = if flags & 0x00_0002 != 0 {
        Some(take32(&mut pos, "sample-description-index")?)
    } else {
        None
    };
    let duration = if flags & 0x00_0008 != 0 {
        Some(take32(&mut pos, "default-sample-duration")?)
    } else {
        None
    };
    let size = if flags & 0x00_0010 != 0 {
        Some(take32(&mut pos, "default-sample-size")?)
    } else {
        None
    };
    // default-sample-flags (0x20) carry sync/dependency
    // bits subtitle extraction does not need.
    Ok(Tfhd {
        track_id: be32(body, 4).unwrap_or(0),
        base_data_offset,
        default_base_is_moof: flags & 0x02_0000 != 0,
        description,
        duration,
        size,
    })
}

fn parse_tfdt(body: &[u8]) -> Result<i64> {
    let version = full_box_version(body, "tfdt")?;
    let ticks = match version {
        0 => {
            need(body, 8, "tfdt")?;
            be32(body, 4).unwrap_or(0) as u64
        }
        1 => {
            need(body, 12, "tfdt")?;
            be64(body, 4).unwrap_or(0)
        }
        other => return invalid(format!("tfdt: unsupported version {other}")),
    };
    i64::try_from(ticks)
        .map_err(|_| Mp4Error::Invalid("tfdt: base decode time overflows".to_string()))
}

/// Walk every `moof` in file order and append its subtitle
/// samples to the pending tracks. Fragments of tracks not
/// being extracted are still walked (their data end
/// anchors a following implicit-base `traf`), but their
/// samples are not materialised and their corruption is a
/// warning, not an error.
fn collect_fragment_samples<'a>(
    data: &'a [u8],
    info: &Mp4Info,
    pending: &mut [PendingTrack<'a>],
    extraction: &mut Mp4SubtitleExtraction,
) -> Result<()> {
    // Top-level walk with offsets (already validated by
    // parse_mp4; a clamped payload box ends the walk).
    let mut moov: Option<&[u8]> = None;
    let mut moofs: Vec<(u64, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while let Some((header, end)) = read_header(data, pos, "top level")? {
        if end > data.len() as u64 {
            extraction.truncated = true;
            break;
        }
        match &header.typ {
            b"moov" => moov = Some(&data[header.body_start..header.body_end]),
            b"moof" => moofs.push((pos as u64, &data[header.body_start..header.body_end])),
            _ => {}
        }
        pos = header.body_end;
    }
    let trex_defaults = moov
        .map(|moov| parse_trex_defaults(moov, extraction))
        .unwrap_or_default();
    // Next decode time per track, seeded from the sample
    // tables so a tfdt-less first fragment continues a
    // hybrid file's table samples.
    let mut cursors: Vec<(u32, i64)> = pending
        .iter()
        .map(|p| (info.tracks[p.track_index].id, p.table_delta_ticks))
        .collect();

    for (moof_offset, moof_body) in moofs {
        let traf_boxes = match child_boxes(moof_body, "moof") {
            Ok(boxes) => boxes,
            Err(e) => {
                // A moof whose children do not fit cannot be
                // attributed to a track; skip it whole.
                push_warning(
                    &mut extraction.warnings,
                    format!("moof at {moof_offset}: {e}; fragment skipped"),
                );
                continue;
            }
        };
        // Implicit base anchor: the first traf counts from
        // the moof start, later trafs from the end of the
        // preceding traf's data.
        let mut prev_data_end: u64 = moof_offset;
        let mut first_traf = true;
        for (typ, traf_body, _) in traf_boxes {
            if &typ != b"traf" {
                continue;
            }
            match process_traf(
                data,
                info,
                pending,
                &trex_defaults,
                &mut cursors,
                moof_offset,
                traf_body,
                first_traf,
                prev_data_end,
                extraction,
            ) {
                Ok(Some(data_end)) => prev_data_end = data_end,
                Ok(None) => {}
                Err((track_id, e)) => {
                    let extracted = pending
                        .iter()
                        .any(|p| info.tracks[p.track_index].id == track_id);
                    if extracted {
                        return Err(e);
                    }
                    push_warning(
                        &mut extraction.warnings,
                        format!("moof at {moof_offset}: {e}; fragment skipped"),
                    );
                }
            }
            first_traf = false;
        }
    }
    Ok(())
}

/// Process one `traf`: resolve its base data offset and
/// decode clock, walk its `trun` runs, and append samples
/// when the track is being extracted. Returns the end of
/// the fragment's sample data (the next implicit base),
/// or `None` when it defines no data. Errors carry the
/// track id when known (0 when the `tfhd` itself is
/// unusable) so the caller can refuse corruption in an
/// extracted track and merely skip it in others.
#[allow(clippy::too_many_arguments)]
fn process_traf<'a>(
    data: &'a [u8],
    info: &Mp4Info,
    pending: &mut [PendingTrack<'a>],
    trex_defaults: &[(u32, TrexDefaults)],
    cursors: &mut Vec<(u32, i64)>,
    moof_offset: u64,
    traf_body: &[u8],
    first_traf: bool,
    prev_data_end: u64,
    extraction: &mut Mp4SubtitleExtraction,
) -> std::result::Result<Option<u64>, (u32, Mp4Error)> {
    let children = child_boxes(traf_body, "traf").map_err(|e| (0, e))?;
    let mut tfhd: Option<Tfhd> = None;
    let mut tfdt: Option<i64> = None;
    let mut truns: Vec<&[u8]> = Vec::new();
    for (typ, body, _) in children {
        match &typ {
            b"tfhd" => {
                let parsed = parse_tfhd(body).map_err(|e| (0, e))?;
                if tfhd.is_some() {
                    return Err((
                        parsed.track_id,
                        Mp4Error::Invalid("tfhd: duplicate box in traf".to_string()),
                    ));
                }
                tfhd = Some(parsed);
            }
            b"tfdt" => {
                if tfdt.is_some() {
                    let track_id = tfhd.as_ref().map(|t| t.track_id).unwrap_or(0);
                    return Err((
                        track_id,
                        Mp4Error::Invalid("tfdt: duplicate box in traf".to_string()),
                    ));
                }
                tfdt = Some(
                    parse_tfdt(body)
                        .map_err(|e| (tfhd.as_ref().map(|t| t.track_id).unwrap_or(0), e))?,
                );
            }
            b"trun" => truns.push(body),
            _ => {}
        }
    }
    let Some(tfhd) = tfhd else {
        return Err((0, Mp4Error::Invalid("traf: no tfhd box".to_string())));
    };
    let track_id = tfhd.track_id;
    let fail = |e: Mp4Error| (track_id, e);
    let trex = trex_defaults
        .iter()
        .find(|(id, _)| *id == track_id)
        .map(|(_, defaults)| *defaults)
        .unwrap_or_default();
    let base = if let Some(explicit) = tfhd.base_data_offset {
        explicit
    } else if tfhd.default_base_is_moof || first_traf {
        moof_offset
    } else {
        prev_data_end
    };
    let pending_index = pending
        .iter()
        .position(|p| info.tracks[p.track_index].id == track_id);
    let mut decode_time = tfdt.unwrap_or_else(|| {
        cursors
            .iter()
            .find(|(id, _)| *id == track_id)
            .map(|(_, cursor)| *cursor)
            .unwrap_or(0)
    });
    let mut data_cursor: Option<u64> = None;
    let mut traf_data_end: Option<u64> = None;
    for trun_body in truns {
        process_trun(
            data,
            pending,
            pending_index,
            &tfhd,
            &trex,
            base,
            trun_body,
            &mut decode_time,
            &mut data_cursor,
            &mut traf_data_end,
            extraction,
        )
        .map_err(fail)?;
    }
    match cursors.iter_mut().find(|(id, _)| *id == track_id) {
        Some((_, cursor)) => *cursor = decode_time,
        None => cursors.push((track_id, decode_time)),
    }
    Ok(traf_data_end)
}

/// Process one `trun` run: locate its samples (explicit
/// `data-offset` from the traf base, or continuing after
/// the previous run), resolve duration/size/description
/// through trun -> tfhd -> trex, and append extracted
/// samples. Advances the decode clock and data cursor.
#[allow(clippy::too_many_arguments)]
fn process_trun<'a>(
    data: &'a [u8],
    pending: &mut [PendingTrack<'a>],
    pending_index: Option<usize>,
    tfhd: &Tfhd,
    trex: &TrexDefaults,
    base: u64,
    body: &[u8],
    decode_time: &mut i64,
    data_cursor: &mut Option<u64>,
    traf_data_end: &mut Option<u64>,
    extraction: &mut Mp4SubtitleExtraction,
) -> Result<()> {
    let version = full_box_version(body, "trun")?;
    if version > 1 {
        return invalid(format!("trun: unsupported version {version}"));
    }
    let flags = be32(body, 0).unwrap_or(0) & 0x00FF_FFFF;
    need(body, 8, "trun")?;
    let count = be32(body, 4).unwrap_or(0) as u64;
    let mut pos = 8usize;
    let data_offset = if flags & 0x00_0001 != 0 {
        let value = be32(body, pos)
            .ok_or_else(|| Mp4Error::Invalid("trun: truncated data-offset".to_string()))?
            as i32 as i64;
        pos += 4;
        Some(value)
    } else {
        None
    };
    if flags & 0x00_0004 != 0 {
        // first-sample-flags: sync/dependency bits only.
        if be32(body, pos).is_none() {
            return invalid("trun: truncated first-sample-flags");
        }
        pos += 4;
    }
    let has_duration = flags & 0x00_0100 != 0;
    let has_size = flags & 0x00_0200 != 0;
    let has_flags = flags & 0x00_0400 != 0;
    let has_composition = flags & 0x00_0800 != 0;
    let entry_len = 4 * [has_duration, has_size, has_flags, has_composition]
        .iter()
        .filter(|present| **present)
        .count() as u64;
    if pos as u64 + count.saturating_mul(entry_len) > body.len() as u64 {
        return invalid(format!(
            "trun: {count} samples claim {} bytes, box has {}",
            pos as u64 + count * entry_len,
            body.len()
        ));
    }
    let data_start = match data_offset {
        Some(offset) => {
            let start = base as i128 + offset as i128;
            u64::try_from(start).map_err(|_| {
                Mp4Error::Invalid(format!(
                    "trun: data-offset {offset} from base {base} is not a file offset"
                ))
            })?
        }
        None => data_cursor.ok_or_else(|| {
            Mp4Error::Invalid(
                "trun: no data-offset and no preceding run in the traf to \
                 continue from; samples cannot be located"
                    .to_string(),
            )
        })?,
    };
    let default_duration = tfhd.duration.unwrap_or(trex.duration);
    let default_size = tfhd.size.unwrap_or(trex.size);
    let Some(pending_index) = pending_index else {
        // Track not being extracted: only its data end and
        // decode clock matter (implicit-base anchoring).
        if !has_duration && !has_size {
            // Uniform defaults: arithmetic, never a
            // count-sized loop over a corrupt header.
            let total_duration = count
                .checked_mul(default_duration as u64)
                .ok_or_else(|| Mp4Error::Invalid("trun: sample durations overflow".to_string()))?;
            let total_size = count
                .checked_mul(default_size as u64)
                .ok_or_else(|| Mp4Error::Invalid("trun: sample sizes overflow".to_string()))?;
            *decode_time = decode_time
                .checked_add(i64::try_from(total_duration).map_err(|_| {
                    Mp4Error::Invalid("trun: sample durations overflow".to_string())
                })?)
                .ok_or_else(|| Mp4Error::Invalid("trun: decode time overflow".to_string()))?;
            let end = data_start.checked_add(total_size).ok_or_else(|| {
                Mp4Error::Invalid("trun: sample data offsets overflow".to_string())
            })?;
            *data_cursor = Some(end);
            *traf_data_end = Some(end);
            return Ok(());
        }
        // Per-sample fields present: the count is bounded
        // by the box size, so walking it is proportional
        // to the input.
        let mut offset = data_start;
        for i in 0..count {
            let mut field = pos + (i * entry_len) as usize;
            let mut read = |present: bool| -> u32 {
                if present {
                    let value = be32(body, field).unwrap_or(0);
                    field += 4;
                    value
                } else {
                    0
                }
            };
            let duration = if has_duration {
                read(true)
            } else {
                default_duration
            };
            let size = if has_size { read(true) } else { default_size };
            *decode_time = decode_time
                .checked_add(duration as i64)
                .ok_or_else(|| Mp4Error::Invalid("trun: decode time overflow".to_string()))?;
            offset = offset.checked_add(size as u64).ok_or_else(|| {
                Mp4Error::Invalid("trun: sample data offsets overflow".to_string())
            })?;
        }
        *data_cursor = Some(offset);
        *traf_data_end = Some(offset);
        return Ok(());
    };

    if pending[pending_index].samples.len() as u64 + count > MAX_SUBTITLE_SAMPLES {
        return invalid(format!(
            "trun: subtitle track {} exceeds the {MAX_SUBTITLE_SAMPLES}-sample cap",
            tfhd.track_id
        ));
    }
    let description = tfhd.description.unwrap_or(trex.description);
    let description = if description == 0 { 1 } else { description };
    let entries = pending[pending_index].entries.clone();
    if description as usize > entries.len() {
        return invalid(format!(
            "tfhd/trex: track {} references sample description {description}, \
             stsd declares {}",
            tfhd.track_id,
            entries.len()
        ));
    }
    let entry = entries[(description - 1) as usize].clone();
    let mut offset = data_start;
    for i in 0..count {
        let mut field = pos + (i * entry_len) as usize;
        let mut read = |present: bool| -> Option<u32> {
            if present {
                let value = be32(body, field).unwrap_or(0);
                field += 4;
                Some(value)
            } else {
                None
            }
        };
        let duration = read(has_duration);
        let size = read(has_size);
        let _sample_flags = read(has_flags);
        let composition_offset = match read(has_composition) {
            Some(raw) if version == 1 => raw as i32 as i64,
            Some(raw) => raw as i64,
            None => 0,
        };
        let duration_ticks = duration.unwrap_or(default_duration);
        if duration.is_none() && default_duration == 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: fragment sample duration is not declared by \
                     trun/tfhd/trex; cue end unknown",
                    tfhd.track_id
                ),
            );
        }
        if size.is_none() && default_size == 0 {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {}: fragment sample size is not declared by \
                     trun/tfhd/trex; treated as an empty gap sample",
                    tfhd.track_id
                ),
            );
        }
        let size = size.unwrap_or(default_size);
        if size > 0 {
            if let Some(payload) =
                locate_sample_payload(data, offset, size, &entry, tfhd.track_id, extraction)
            {
                pending[pending_index].samples.push(RawSample {
                    entry: entry.clone(),
                    composition_ticks: decode_time.saturating_add(composition_offset),
                    delta_ticks: duration_ticks,
                    payload,
                });
            }
        }
        *decode_time = decode_time
            .checked_add(duration_ticks as i64)
            .ok_or_else(|| Mp4Error::Invalid("trun: decode time overflow".to_string()))?;
        offset = offset
            .checked_add(size as u64)
            .ok_or_else(|| Mp4Error::Invalid("trun: sample data offsets overflow".to_string()))?;
    }
    *data_cursor = Some(offset);
    *traf_data_end = Some(offset);
    Ok(())
}

/// A cue decoded from one sample payload, before presentation
/// timing is applied. Offsets are seconds from the sample's
/// presentation start (`stpp` TTML `begin`/`end`/`dur`);
/// `None` means the sample interval itself.
struct PayloadCue {
    start_offset: Option<f64>,
    end_offset: Option<f64>,
    text: String,
}

fn decode_sample_payload(
    entry: &str,
    payload: &[u8],
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) -> Vec<PayloadCue> {
    let decoded = match entry {
        "tx3g" | "text" => {
            decode_length_prefixed_text(entry, payload, track_id, extraction).map(|text| {
                vec![PayloadCue {
                    start_offset: None,
                    end_offset: None,
                    text,
                }]
            })
        }
        "wvtt" => decode_wvtt_sample(payload, track_id, extraction),
        "stpp" => decode_stpp_sample(payload, track_id, extraction),
        _ => None,
    };
    decoded.unwrap_or_default()
}

/// `tx3g`/`text` sample: u16 text length, text bytes, then
/// modifier boxes (`styl`, `hlit`, `href`, ...). The text is
/// returned as stored (line breaks normalized to `\n`);
/// modifiers are validated as boxes and stripped, never
/// rendered. Empty text is a gap sample, not an error.
fn decode_length_prefixed_text(
    entry: &str,
    payload: &[u8],
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) -> Option<String> {
    if payload.len() < 2 {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: {entry} sample of {} byte(s) has no text length; dropped",
                payload.len()
            ),
        );
        return None;
    }
    let text_len = be16(payload, 0).unwrap_or(0) as usize;
    if 2 + text_len > payload.len() {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!(
                "track {track_id}: {entry} text length {text_len} exceeds the \
                 {}-byte sample; dropped",
                payload.len()
            ),
        );
        return None;
    }
    let text_bytes = &payload[2..2 + text_len];
    // Validate (and strip) the modifier-box tail. A malformed
    // tail does not invalidate the length-prefixed text, but
    // it is reported rather than silently ignored.
    let tail = &payload[2 + text_len..];
    if !tail.is_empty() {
        let mut pos = 0usize;
        let mut well_formed = true;
        while pos < tail.len() {
            match read_header(tail, pos, "tx3g modifier") {
                Ok(Some((header, end))) if end <= tail.len() as u64 => {
                    pos = header.body_end;
                }
                _ => {
                    well_formed = false;
                    break;
                }
            }
        }
        if !well_formed {
            push_warning(
                &mut extraction.warnings,
                format!(
                    "track {track_id}: {entry} sample has a malformed modifier-box \
                     tail; text kept, modifiers ignored"
                ),
            );
        }
    }
    let text = match decode_text_bytes(text_bytes) {
        Some(text) => text,
        None => {
            extraction.dropped_cues += 1;
            push_warning(
                &mut extraction.warnings,
                format!("track {track_id}: {entry} text is not valid UTF-8/UTF-16; dropped"),
            );
            return None;
        }
    };
    let text = normalize_cue_text(&text);
    if text.is_empty() {
        return None; // gap sample
    }
    Some(text)
}

/// UTF-8, or UTF-16 with a BOM (BE `FE FF`, LE `FF FE`).
/// Anything else is refused, not guessed.
fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, false);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if big_endian {
                u16::from_be_bytes([pair[0], pair[1]])
            } else {
                u16::from_le_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).ok()
}

/// Trim surrounding whitespace/NULs and normalize line
/// breaks to `\n` (muxers variously store `\r\n` or `\r`).
fn normalize_cue_text(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .to_string()
}

/// `wvtt` sample: a sequence of boxes — `vtte` (empty cue),
/// `vttc` (cue: optional `iden`/`sttg`, required `payl`
/// text), `vtta` (additional text, treated as a cue).
fn decode_wvtt_sample(
    payload: &[u8],
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) -> Option<Vec<PayloadCue>> {
    let mut cues = Vec::new();
    let mut saw_box = false;
    let mut malformed = false;
    let result = for_each_child(payload, "wvtt sample", &mut |typ, body| {
        saw_box = true;
        match typ {
            b"vtte" => {}
            b"vttc" => {
                let mut payl: Option<&[u8]> = None;
                for_each_child(body, "vttc", &mut |typ, body| {
                    if typ == b"payl" {
                        payl = Some(body);
                    }
                    Ok(())
                })?;
                match payl.and_then(decode_text_bytes) {
                    Some(text) => {
                        let text = normalize_cue_text(&text);
                        if !text.is_empty() {
                            cues.push(PayloadCue {
                                start_offset: None,
                                end_offset: None,
                                text,
                            });
                        }
                    }
                    None => malformed = true,
                }
            }
            b"vtta" => match decode_text_bytes(body) {
                Some(text) => {
                    let text = normalize_cue_text(&text);
                    if !text.is_empty() {
                        cues.push(PayloadCue {
                            start_offset: None,
                            end_offset: None,
                            text,
                        });
                    }
                }
                None => malformed = true,
            },
            _ => {}
        }
        Ok(())
    });
    if result.is_err() || !saw_box || malformed {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!("track {track_id}: malformed wvtt sample; dropped"),
        );
        return None;
    }
    Some(cues)
}

/// `stpp` sample: a TTML XML document. Each `<p>` becomes a
/// cue; `begin`/`end`/`dur` attributes are read as offsets
/// from the sample's presentation start. Inner markup is
/// stripped (`<br/>` becomes a line break, `<span>` text is
/// kept), XML entities are decoded, and whitespace runs
/// collapse the way TTML's default space handling does.
/// Ancestor timing/styling and non-`<p>` content are not
/// applied (documented limit).
fn decode_stpp_sample(
    payload: &[u8],
    track_id: u32,
    extraction: &mut Mp4SubtitleExtraction,
) -> Option<Vec<PayloadCue>> {
    let Some(xml) = decode_text_bytes(payload) else {
        extraction.dropped_cues += 1;
        push_warning(
            &mut extraction.warnings,
            format!("track {track_id}: stpp sample is not valid UTF-8/UTF-16; dropped"),
        );
        return None;
    };
    let mut cues = Vec::new();
    let mut rest = xml.as_str();
    loop {
        // Find the next <p ...> or <prefix:p ...> open tag,
        // skipping comments, processing instructions and
        // other elements.
        let Some(open) = find_ttml_paragraph(rest) else {
            break;
        };
        let after_open = &rest[open.tag_end..];
        if open.self_closing {
            rest = after_open;
            continue;
        }
        let Some(close_len) = find_ttml_close(after_open, &open.name) else {
            extraction.dropped_cues += 1;
            push_warning(
                &mut extraction.warnings,
                format!("track {track_id}: stpp <p> without a closing tag; dropped"),
            );
            break;
        };
        let inner = &after_open[..close_len];
        rest = &after_open[close_len..];
        let text = ttml_inner_text(inner);
        if text.is_empty() {
            continue;
        }
        let begin = open
            .attrs
            .iter()
            .find(|(name, _)| name == "begin")
            .and_then(|(_, value)| parse_ttml_time(value));
        let end = open
            .attrs
            .iter()
            .find(|(name, _)| name == "end")
            .and_then(|(_, value)| parse_ttml_time(value));
        let dur = open
            .attrs
            .iter()
            .find(|(name, _)| name == "dur")
            .and_then(|(_, value)| parse_ttml_time(value));
        let end_offset = match (begin, end, dur) {
            (_, Some(end), _) => Some(end),
            (Some(begin), None, Some(dur)) => Some(begin + dur),
            (None, None, Some(dur)) => Some(dur),
            _ => None,
        };
        cues.push(PayloadCue {
            start_offset: begin,
            end_offset,
            text,
        });
    }
    Some(cues)
}

struct TtmlParagraph {
    /// Full tag name as written (may carry a namespace prefix).
    name: String,
    attrs: Vec<(String, String)>,
    /// Byte offset just past the open tag's `>`.
    tag_end: usize,
    self_closing: bool,
}

/// Scan for the next `<p>`/`<prefix:p>` open tag. Returns
/// `None` at the end of the document. Malformed markup ends
/// the scan rather than guessing.
fn find_ttml_paragraph(xml: &str) -> Option<TtmlParagraph> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let lt = xml[pos..].find('<')? + pos;
        if xml[lt..].starts_with("<!--") {
            pos = xml[lt + 4..].find("-->")? + lt + 7;
            continue;
        }
        if xml[lt..].starts_with("<![CDATA[") {
            pos = xml[lt + 9..].find("]]>")? + lt + 12;
            continue;
        }
        let gt = find_tag_end(xml, lt)?;
        let tag = &xml[lt + 1..gt];
        pos = gt + 1;
        if tag.starts_with('/') || tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let self_closing = tag.trim_end().ends_with('/');
        let tag = tag.trim_end().trim_end_matches('/');
        let mut parts = tag.splitn(2, |c: char| c.is_whitespace());
        let name = parts.next().unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if local != "p" {
            continue;
        }
        let attrs = parse_xml_attrs(parts.next().unwrap_or(""));
        return Some(TtmlParagraph {
            name: name.to_string(),
            attrs,
            tag_end: gt + 1,
            self_closing,
        });
    }
    None
}

/// Byte offset of the `>` closing the tag that starts at
/// `lt`, honouring quoted attribute values.
fn find_tag_end(xml: &str, lt: usize) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, ch) in xml[lt..].char_indices() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '>') => return Some(lt + i),
            _ => {}
        }
    }
    None
}

/// Length of the inner content up to the matching
/// `</name>` close tag (nested same-name elements are not
/// valid TTML, so the first close wins).
fn find_ttml_close(xml: &str, name: &str) -> Option<usize> {
    let close = format!("</{name}");
    let at = xml.find(&close)?;
    // The close must be a tag, not a longer name sharing the
    // prefix (</para> does not close <p>).
    let after = xml[at + close.len()..].chars().next()?;
    if after != '>' && !after.is_whitespace() {
        return None;
    }
    Some(at)
}

/// `name="value"` / `name='value'` attributes, names reduced
/// to their local part, values entity-decoded.
fn parse_xml_attrs(text: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let name = rest[..eq].trim();
        let local = name.rsplit(':').next().unwrap_or(name).to_string();
        let after = rest[eq + 1..].trim_start();
        let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            break;
        };
        let Some(end) = after[1..].find(quote) else {
            break;
        };
        let value = decode_xml_entities(&after[1..1 + end]);
        if !local.is_empty() {
            attrs.push((local, value));
        }
        rest = after[1 + end + 1..].trim_start();
    }
    attrs
}

/// TTML time expression to seconds: clock form
/// (`HH:MM:SS.mmm`, `MM:SS.mmm`) and offset form
/// (`1.5s`, `500ms`, `2m`, `1h`). Frame/tick forms (`12f`,
/// `30t`) need a frame rate this layer does not model and
/// return `None` (the sample interval is used instead).
fn parse_ttml_time(value: &str) -> Option<f64> {
    let value = value.trim();
    if value.is_empty() || value.starts_with('-') {
        return None;
    }
    if value.contains(':') {
        let mut total = 0.0f64;
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() > 3 {
            return None;
        }
        for (i, part) in parts.iter().enumerate() {
            let number: f64 = part.parse().ok()?;
            if !number.is_finite() || number < 0.0 {
                return None;
            }
            // Only the last (seconds) part may be fractional.
            if i + 1 < parts.len() && part.contains('.') {
                return None;
            }
            total = total * 60.0 + number;
        }
        return Some(total);
    }
    for (suffix, scale) in [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)] {
        if let Some(number) = value.strip_suffix(suffix) {
            let number: f64 = number.parse().ok()?;
            return (number.is_finite() && number >= 0.0).then_some(number * scale);
        }
    }
    None
}

/// Text content of a TTML `<p>`: tags stripped, `<br/>` a
/// line break, CDATA kept verbatim, entities decoded,
/// whitespace runs collapsed per line.
fn ttml_inner_text(inner: &str) -> String {
    let mut raw = String::with_capacity(inner.len());
    let mut rest = inner;
    while let Some(lt) = rest.find('<') {
        raw.push_str(&decode_xml_entities(&rest[..lt]));
        let tail = &rest[lt..];
        if let Some(cdata) = tail.strip_prefix("<![CDATA[") {
            match cdata.find("]]>") {
                Some(end) => {
                    raw.push_str(&cdata[..end]);
                    rest = &cdata[end + 3..];
                }
                None => {
                    raw.push_str(cdata);
                    rest = "";
                }
            }
            continue;
        }
        if tail.starts_with("<!--") {
            match tail.find("-->") {
                Some(end) => rest = &tail[end + 3..],
                None => rest = "",
            }
            continue;
        }
        let Some(gt) = find_tag_end(tail, 0) else {
            break;
        };
        let tag = tail[1..gt].trim().trim_start_matches('/');
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if name.rsplit(':').next() == Some("br") {
            raw.push('\n');
        }
        rest = &tail[gt + 1..];
    }
    raw.push_str(&decode_xml_entities(rest));
    raw.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Decode the five predefined XML entities plus numeric
/// character references; unknown entities are kept as-is.
fn decode_xml_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.find(';').filter(|semi| *semi <= 12) else {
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
            "nbsp" => Some('\u{00A0}'),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|dec| dec.parse::<u32>().ok())
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    //! Spec-built synthetic MP4/M4A files (no encoder
    //! involved), shared by the track/library/video/
    //! subtitle tests.

    pub fn bx(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(body);
        out
    }

    pub fn full_bx(typ: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
        let mut inner = vec![version];
        inner.extend_from_slice(&flags.to_be_bytes()[1..]);
        inner.extend_from_slice(body);
        bx(typ, &inner)
    }

    pub(crate) fn mvhd(timescale: u32, duration: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_be_bytes()); // created
        body.extend_from_slice(&0u32.to_be_bytes()); // modified
        body.extend_from_slice(&timescale.to_be_bytes());
        body.extend_from_slice(&duration.to_be_bytes());
        body.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
        body.extend_from_slice(&0x0100u16.to_be_bytes()); // volume
        body.extend_from_slice(&[0; 10]);
        body.extend_from_slice(&[0; 36]); // matrix
        body.extend_from_slice(&[0; 24]); // predefined
        body.extend_from_slice(&3u32.to_be_bytes()); // next track id
        full_bx(b"mvhd", 0, 0, &body)
    }

    pub(crate) fn tkhd(id: u32, duration: u32, width: u32, height: u32) -> Vec<u8> {
        tkhd_flags(id, duration, width, height, 0x3)
    }

    pub(crate) fn tkhd_flags(
        id: u32,
        duration: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes()); // reserved
        body.extend_from_slice(&duration.to_be_bytes());
        body.extend_from_slice(&[0; 8]); // reserved
        body.extend_from_slice(&0i16.to_be_bytes()); // layer
        body.extend_from_slice(&0i16.to_be_bytes()); // alternate group
        body.extend_from_slice(&0x0100u16.to_be_bytes()); // volume
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&[0; 36]); // matrix
        body.extend_from_slice(&(width << 16).to_be_bytes());
        body.extend_from_slice(&(height << 16).to_be_bytes());
        full_bx(b"tkhd", 0, flags, &body)
    }

    pub(crate) fn mdhd(timescale: u32, duration: u32, lang: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&timescale.to_be_bytes());
        body.extend_from_slice(&duration.to_be_bytes());
        let packed = lang
            .bytes()
            .fold(0u16, |acc, c| (acc << 5) | (c - 0x60) as u16);
        body.extend_from_slice(&packed.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        full_bx(b"mdhd", 0, 0, &body)
    }

    pub(crate) fn hdlr(handler: &[u8; 4], name: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
        body.extend_from_slice(handler);
        body.extend_from_slice(&[0; 12]); // reserved
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        full_bx(b"hdlr", 0, 0, &body)
    }

    pub(crate) fn stts(entries: &[(u32, u32)]) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (count, delta) in entries {
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(&delta.to_be_bytes());
        }
        full_bx(b"stts", 0, 0, &body)
    }

    pub(crate) fn stsz_const(size: u32, count: u32) -> Vec<u8> {
        let mut body = size.to_be_bytes().to_vec();
        body.extend_from_slice(&count.to_be_bytes());
        full_bx(b"stsz", 0, 0, &body)
    }

    pub(crate) fn stco(offset: u32) -> Vec<u8> {
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&offset.to_be_bytes());
        full_bx(b"stco", 0, 0, &body)
    }

    pub(crate) fn stsc() -> Vec<u8> {
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&100_000u32.to_be_bytes()); // samples per chunk
        body.extend_from_slice(&1u32.to_be_bytes());
        full_bx(b"stsc", 0, 0, &body)
    }

    pub(crate) fn stsz_list(sizes: &[u32]) -> Vec<u8> {
        let mut body = 0u32.to_be_bytes().to_vec();
        body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        for size in sizes {
            body.extend_from_slice(&size.to_be_bytes());
        }
        full_bx(b"stsz", 0, 0, &body)
    }

    pub(crate) fn stsc_runs(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (first, per_chunk, description) in entries {
            body.extend_from_slice(&first.to_be_bytes());
            body.extend_from_slice(&per_chunk.to_be_bytes());
            body.extend_from_slice(&description.to_be_bytes());
        }
        full_bx(b"stsc", 0, 0, &body)
    }

    pub(crate) fn stco_list(offsets: &[u32]) -> Vec<u8> {
        let mut body = (offsets.len() as u32).to_be_bytes().to_vec();
        for offset in offsets {
            body.extend_from_slice(&offset.to_be_bytes());
        }
        full_bx(b"stco", 0, 0, &body)
    }

    pub(crate) fn co64_list(offsets: &[u64]) -> Vec<u8> {
        let mut body = (offsets.len() as u32).to_be_bytes().to_vec();
        for offset in offsets {
            body.extend_from_slice(&offset.to_be_bytes());
        }
        full_bx(b"co64", 0, 0, &body)
    }

    pub(crate) fn ctts(entries: &[(u32, i32)], version: u8) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (count, offset) in entries {
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(&offset.to_be_bytes());
        }
        full_bx(b"ctts", version, 0, &body)
    }

    /// Edit list v0: (segment_duration movie ticks, media_time, rate).
    pub(crate) fn elst(entries: &[(u32, i32, i16)]) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (duration, media_time, rate) in entries {
            body.extend_from_slice(&duration.to_be_bytes());
            body.extend_from_slice(&media_time.to_be_bytes());
            body.extend_from_slice(&rate.to_be_bytes());
            body.extend_from_slice(&0i16.to_be_bytes());
        }
        full_bx(b"elst", 0, 0, &body)
    }

    /// Length-prefixed tx3g/text sample payload.
    pub(crate) fn tx3g_sample(text: &str) -> Vec<u8> {
        let mut out = (text.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(text.as_bytes());
        out
    }

    /// Assemble ftyp + moov(one trak) + mdat, calling
    /// `build_trak` with the mdat payload's file offset so
    /// chunk offsets can point into it (two passes; box
    /// lengths do not depend on the offset values).
    pub(crate) fn assemble_with_mdat(
        mdat_payload: &[u8],
        build_trak: impl Fn(u32) -> Vec<u8>,
    ) -> Vec<u8> {
        let build = |offset: u32| {
            let mut ftyp_body = b"isom".to_vec();
            ftyp_body.extend_from_slice(&512u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"isomiso2mp41");
            let ftyp = bx(b"ftyp", &ftyp_body);
            let moov = bx(b"moov", &[mvhd(1000, 10_000), build_trak(offset)].concat());
            [ftyp, moov, bx(b"mdat", mdat_payload)].concat()
        };
        let first = build(0);
        let offset = (first.len() - mdat_payload.len()) as u32;
        build(offset)
    }

    /// One subtitle/text track (id 1) whose samples sit in a
    /// single chunk in mdat, in order, with the given
    /// (delta, payload) per sample.
    pub(crate) fn subtitle_mp4(
        entry: &[u8; 4],
        handler: &[u8; 4],
        timescale: u32,
        samples: &[(u32, Vec<u8>)],
    ) -> Vec<u8> {
        let payload: Vec<u8> = samples.iter().flat_map(|(_, p)| p.clone()).collect();
        let sizes: Vec<u32> = samples.iter().map(|(_, p)| p.len() as u32).collect();
        let deltas: Vec<(u32, u32)> = samples.iter().map(|(d, _)| (1, *d)).collect();
        let duration: u32 = samples.iter().map(|(d, _)| *d).sum();
        let count = samples.len() as u32;
        assemble_with_mdat(&payload, |offset| {
            trak(
                tkhd(1, duration * 1000 / timescale.max(1), 0, 0),
                mdhd(timescale, duration, "eng"),
                hdlr(handler, "Subtitles"),
                vec![
                    stsd(bx(entry, &[0u8; 40])),
                    stts(&deltas),
                    stsc_runs(&[(1, count, 1)]),
                    stsz_list(&sizes),
                    stco(offset),
                ],
            )
        })
    }

    pub(crate) fn stsd(entry: Vec<u8>) -> Vec<u8> {
        let mut body = 1u32.to_be_bytes().to_vec();
        body.extend_from_slice(&entry);
        full_bx(b"stsd", 0, 0, &body)
    }

    pub(crate) fn descriptor(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        // Single-byte length when it fits (fixtures stay small).
        assert!(payload.len() < 128);
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
        out
    }

    /// esds for AAC LC, 44.1 kHz, stereo.
    pub fn esds_aac_lc() -> Vec<u8> {
        // AudioSpecificConfig: AOT 2 (00010), freq index 4
        // (0100 = 44100), channels 2 (0010) -> 0x12 0x10.
        let dsi = descriptor(0x05, &[0x12, 0x10]);
        let mut decoder_config = vec![0x40, 0x15]; // MPEG-4 Audio, audio stream
        decoder_config.extend_from_slice(&[0, 0x10, 0]); // bufferSizeDB
        decoder_config.extend_from_slice(&256_000u32.to_be_bytes()); // max
        decoder_config.extend_from_slice(&192_000u32.to_be_bytes()); // avg
        decoder_config.extend_from_slice(&dsi);
        let mut es = vec![0, 1, 0]; // ES_ID 1, flags 0
        es.extend_from_slice(&descriptor(0x04, &decoder_config));
        es.extend_from_slice(&descriptor(0x06, &[0x02])); // SLConfig
        full_bx(b"esds", 0, 0, &descriptor(0x03, &es))
    }

    pub(crate) fn mp4a_entry() -> Vec<u8> {
        let mut body = vec![0u8; 28];
        body[16..18].copy_from_slice(&2u16.to_be_bytes()); // channels
        body[18..20].copy_from_slice(&16u16.to_be_bytes()); // sample size
        body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
        body.extend_from_slice(&esds_aac_lc());
        bx(b"mp4a", &body)
    }

    /// ALAC sample entry: placeholder entry fields (44.1 kHz)
    /// plus the `alac` config box (24-bit stereo 48 kHz,
    /// 4096 samples/frame, max frame 120 bytes, average
    /// bitrate unknown), so config resolution is observable.
    pub(crate) fn alac_entry() -> Vec<u8> {
        let mut body = vec![0u8; 28];
        body[16..18].copy_from_slice(&2u16.to_be_bytes()); // channels
        body[18..20].copy_from_slice(&16u16.to_be_bytes()); // placeholder size
        body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
        let config = crate::alac::test_fixtures::alac_config_bytes(4096, 24, 2, 120, 0, 48_000);
        body.extend_from_slice(&full_bx(b"alac", 0, 0, &config));
        bx(b"alac", &body)
    }

    /// M4A with one ALAC track: three frames (4096 + 4096 +
    /// 1000 samples at 48 kHz) in two chunks (frames 0-1,
    /// then frame 2), coded sizes 100/120/80 bytes. Frame
    /// payloads are opaque filler: the index locates them
    /// by the sample tables and never interprets them, and
    /// no synthesis exists to validate them against.
    pub fn sample_alac_m4a() -> Vec<u8> {
        let payload = vec![0xA5u8; 300];
        let build = |offset: u32| {
            let mut ftyp_body = b"M4A ".to_vec();
            ftyp_body.extend_from_slice(&0u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"M4A mp42isom");
            let ftyp = bx(b"ftyp", &ftyp_body);
            let audio_trak = trak(
                tkhd(1, 192, 0, 0),
                mdhd(48_000, 9192, "eng"),
                hdlr(b"soun", "SoundHandler"),
                vec![
                    stsd(alac_entry()),
                    stts(&[(2, 4096), (1, 1000)]),
                    stsc_runs(&[(1, 2, 1), (2, 1, 1)]),
                    stsz_list(&[100, 120, 80]),
                    stco_list(&[offset, offset + 220]),
                ],
            );
            let moov = bx(b"moov", &[mvhd(1000, 192), audio_trak].concat());
            [ftyp, moov, bx(b"mdat", &payload)].concat()
        };
        let first = build(0);
        let offset = (first.len() - payload.len()) as u32;
        build(offset)
    }

    pub(crate) fn avc1_entry(width: u16, height: u16) -> Vec<u8> {
        let mut body = vec![0u8; 78];
        body[24..26].copy_from_slice(&width.to_be_bytes());
        body[26..28].copy_from_slice(&height.to_be_bytes());
        body[28..32].copy_from_slice(&0x0048_0000u32.to_be_bytes()); // 72 dpi
        body[32..36].copy_from_slice(&0x0048_0000u32.to_be_bytes());
        body[40..42].copy_from_slice(&1u16.to_be_bytes()); // frame count
        let name = b"Harbor encoder";
        body[42] = name.len() as u8;
        body[43..43 + name.len()].copy_from_slice(name);
        body[74..76].copy_from_slice(&0x18u16.to_be_bytes()); // depth 24
        body[76..78].copy_from_slice(&(-1i16).to_be_bytes());
        // avcC: version, High profile (100), compat, level 4.0.
        body.extend_from_slice(&bx(b"avcC", &[1, 100, 0x00, 40, 0xFF, 0xE1, 0, 0, 1, 0, 0]));
        // colr nclx BT.709 limited range.
        let mut colr = b"nclx".to_vec();
        colr.extend_from_slice(&1u16.to_be_bytes());
        colr.extend_from_slice(&1u16.to_be_bytes());
        colr.extend_from_slice(&1u16.to_be_bytes());
        colr.push(0);
        body.extend_from_slice(&bx(b"colr", &colr));
        bx(b"avc1", &body)
    }

    pub(crate) fn tx3g_entry() -> Vec<u8> {
        let mut body = vec![0u8; 8];
        body.extend_from_slice(&[0; 32]); // display flags, justification, colors, textbox
        bx(b"tx3g", &body)
    }

    pub(crate) fn trak(
        tkhd: Vec<u8>,
        mdhd: Vec<u8>,
        hdlr: Vec<u8>,
        stbl_children: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        trak_extra(tkhd, mdhd, hdlr, stbl_children, Vec::new())
    }

    pub(crate) fn trak_extra(
        tkhd: Vec<u8>,
        mdhd: Vec<u8>,
        hdlr: Vec<u8>,
        stbl_children: Vec<Vec<u8>>,
        extra: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let stbl = bx(b"stbl", &stbl_children.concat());
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &[mdhd, hdlr, minf].concat());
        let mut children = vec![tkhd, mdia];
        children.extend(extra);
        bx(b"trak", &children.concat())
    }

    pub(crate) fn data_atom(type_indicator: u32, value: &[u8]) -> Vec<u8> {
        let mut body = type_indicator.to_be_bytes().to_vec();
        body.extend_from_slice(&0u32.to_be_bytes()); // locale
        body.extend_from_slice(value);
        bx(b"data", &body)
    }

    pub(crate) fn text_item(typ: &[u8; 4], text: &str) -> Vec<u8> {
        bx(typ, &data_atom(1, text.as_bytes()))
    }

    pub(crate) fn ilst() -> Vec<u8> {
        let mut items = Vec::new();
        items.extend(text_item(b"\xA9nam", "Blue in Green"));
        items.extend(text_item(b"\xA9ART", "Miles Davis"));
        items.extend(text_item(b"aART", "Miles Davis Quintet"));
        items.extend(text_item(b"\xA9alb", "Kind of Blue"));
        // gnre: Jazz is ID3v1 index 8, stored as 9.
        items.extend(bx(b"gnre", &data_atom(0, &9u16.to_be_bytes())));
        items.extend(text_item(b"\xA9day", "1959-08-17"));
        let mut trkn = vec![0u8; 8];
        trkn[2..4].copy_from_slice(&3u16.to_be_bytes());
        trkn[4..6].copy_from_slice(&5u16.to_be_bytes());
        items.extend(bx(b"trkn", &data_atom(0, &trkn)));
        let mut disk = vec![0u8; 6];
        disk[2..4].copy_from_slice(&1u16.to_be_bytes());
        disk[4..6].copy_from_slice(&1u16.to_be_bytes());
        items.extend(bx(b"disk", &data_atom(0, &disk)));
        items.extend(text_item(b"\xA9wrt", "Bill Evans"));
        items.extend(text_item(b"\xA9too", "Crabby test muxer"));
        items.extend(bx(
            b"covr",
            &data_atom(
                13,
                b"\xFF\xD8\xFF\xE0\0\x04JF\xFF\xC0\0\x0B\x08\0\x08\0\x08\x01\x01\x11\0",
            ),
        ));
        // ---- freeform atom.
        let mean = full_bx(b"mean", 0, 0, b"com.apple.iTunes");
        let name = full_bx(b"name", 0, 0, b"iTunSMPB");
        let freeform = [mean, name, data_atom(1, b" 00000000 00000840")].concat();
        items.extend(bx(b"----", &freeform));
        bx(b"ilst", &items)
    }

    pub(crate) fn chpl() -> Vec<u8> {
        let mut body = vec![0u8]; // reserved
        body.extend_from_slice(&2u32.to_be_bytes());
        for (secs, title) in [(0u64, "Intro"), (60, "Piano solo")] {
            body.extend_from_slice(&(secs * 10_000_000).to_be_bytes());
            body.push(title.len() as u8);
            body.extend_from_slice(title.as_bytes());
        }
        full_bx(b"chpl", 1, 0, &body)
    }

    pub(crate) fn udta_with_metadata() -> Vec<u8> {
        let meta = full_bx(b"meta", 0, 0, &ilst());
        bx(b"udta", &[meta, chpl()].concat())
    }

    /// `c608`/`clcp` sample: one `cdat` atom of CEA-608
    /// byte pairs.
    pub(crate) fn clcp_sample(pairs: &[(u8, u8)]) -> Vec<u8> {
        let body: Vec<u8> = pairs.iter().flat_map(|(a, b)| [*a, *b]).collect();
        bx(b"cdat", &body)
    }

    /// `c708` sample: one `ccdp` atom carrying a SMPTE
    /// 334-2 Caption Distribution Packet whose triplets
    /// carry one DTVCC packet for service 1.
    pub(crate) fn c708_sample(sequence: u8, stream: &[u8]) -> Vec<u8> {
        use crate::cea708::test_fixtures::{cdp, stream_triplets};
        bx(b"ccdp", &cdp(&stream_triplets(sequence, 1, stream)))
    }

    /// Subtitle track with an empty sample table, as in a
    /// fragmented file's init segment.
    pub(crate) fn subtitle_trak_empty(
        id: u32,
        entry: &[u8; 4],
        handler: &[u8; 4],
        timescale: u32,
    ) -> Vec<u8> {
        subtitle_trak_empty_extra(id, entry, handler, timescale, Vec::new())
    }

    pub(crate) fn subtitle_trak_empty_extra(
        id: u32,
        entry: &[u8; 4],
        handler: &[u8; 4],
        timescale: u32,
        extra: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        trak_extra(
            tkhd(id, 0, 0, 0),
            mdhd(timescale, 0, "eng"),
            hdlr(handler, "Subtitles"),
            vec![stsd(bx(entry, &[0u8; 40])), stts(&[]), stsz_list(&[])],
            extra,
        )
    }

    pub(crate) fn trex(track_id: u32, description: u32, duration: u32, size: u32) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [track_id, description, duration, size, 0] {
            body.extend_from_slice(&value.to_be_bytes());
        }
        full_bx(b"trex", 0, 0, &body)
    }

    pub(crate) fn mvex(trex_boxes: Vec<Vec<u8>>) -> Vec<u8> {
        bx(b"mvex", &trex_boxes.concat())
    }

    pub(crate) fn tfhd(
        track_id: u32,
        base_data_offset: Option<u64>,
        description: Option<u32>,
        duration: Option<u32>,
        size: Option<u32>,
        default_base_is_moof: bool,
    ) -> Vec<u8> {
        let mut flags = 0u32;
        let mut body = track_id.to_be_bytes().to_vec();
        if let Some(base) = base_data_offset {
            flags |= 0x00_0001;
            body.extend_from_slice(&base.to_be_bytes());
        }
        if let Some(description) = description {
            flags |= 0x00_0002;
            body.extend_from_slice(&description.to_be_bytes());
        }
        if let Some(duration) = duration {
            flags |= 0x00_0008;
            body.extend_from_slice(&duration.to_be_bytes());
        }
        if let Some(size) = size {
            flags |= 0x00_0010;
            body.extend_from_slice(&size.to_be_bytes());
        }
        if default_base_is_moof {
            flags |= 0x02_0000;
        }
        full_bx(b"tfhd", 0, flags, &body)
    }

    pub(crate) fn tfdt(ticks: u64, version: u8) -> Vec<u8> {
        if version == 1 {
            full_bx(b"tfdt", 1, 0, &ticks.to_be_bytes())
        } else {
            full_bx(b"tfdt", 0, 0, &(ticks as u32).to_be_bytes())
        }
    }

    /// `trun` run; per-sample `(duration, size,
    /// composition_offset)`, each present only when the
    /// first sample states it (fixtures keep runs uniform).
    pub(crate) fn trun(
        version: u8,
        data_offset: Option<i32>,
        samples: &[(Option<u32>, Option<u32>, Option<i32>)],
    ) -> Vec<u8> {
        let mut flags = 0u32;
        let mut body = (samples.len() as u32).to_be_bytes().to_vec();
        if let Some(offset) = data_offset {
            flags |= 0x00_0001;
            body.extend_from_slice(&offset.to_be_bytes());
        }
        let (has_duration, has_size, has_composition) = samples
            .first()
            .map(|(d, s, c)| (d.is_some(), s.is_some(), c.is_some()))
            .unwrap_or((false, false, false));
        if has_duration {
            flags |= 0x00_0100;
        }
        if has_size {
            flags |= 0x00_0200;
        }
        if has_composition {
            flags |= 0x00_0800;
        }
        for (duration, size, composition) in samples {
            if has_duration {
                body.extend_from_slice(&duration.unwrap_or(0).to_be_bytes());
            }
            if has_size {
                body.extend_from_slice(&size.unwrap_or(0).to_be_bytes());
            }
            if has_composition {
                body.extend_from_slice(&composition.unwrap_or(0).to_be_bytes());
            }
        }
        full_bx(b"trun", version, flags, &body)
    }

    pub(crate) fn traf(children: Vec<Vec<u8>>) -> Vec<u8> {
        bx(b"traf", &children.concat())
    }

    /// One `moof` + `mdat` segment. `build_trafs` receives
    /// the mdat payload's offset relative to the moof start
    /// (the `trun` data-offset a default-base-is-moof or
    /// first-traf-implicit fragment states for its first
    /// sample), measured in a first pass whose box lengths
    /// do not depend on the offset values.
    pub(crate) fn moof_mdat(payload: &[u8], build_trafs: impl Fn(u32) -> Vec<Vec<u8>>) -> Vec<u8> {
        let build = |data_offset: u32| {
            let mut moof_children = vec![full_bx(b"mfhd", 0, 0, &1u32.to_be_bytes())];
            moof_children.extend(build_trafs(data_offset));
            [bx(b"moof", &moof_children.concat()), bx(b"mdat", payload)].concat()
        };
        let first = build(0);
        let payload_offset = (first.len() - payload.len()) as u32;
        build(payload_offset)
    }

    /// Fragmented file: ftyp (iso6) + moov (mvhd with no
    /// stated duration, then the given children: traks and
    /// mvex) + the given moof/mdat segments.
    pub(crate) fn fragmented_file(moov_children: Vec<Vec<u8>>, segments: Vec<Vec<u8>>) -> Vec<u8> {
        let mut ftyp_body = b"isom".to_vec();
        ftyp_body.extend_from_slice(&512u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"isomiso6");
        let mut moov_children_all = vec![mvhd(1000, 0)];
        moov_children_all.extend(moov_children);
        [
            bx(b"ftyp", &ftyp_body),
            bx(b"moov", &moov_children_all.concat()),
            segments.concat(),
        ]
        .concat()
    }

    /// M4A: AAC LC stereo 44.1 kHz, 187 s, full ilst
    /// metadata + chapters, faststart (moov before mdat).
    pub fn sample_m4a() -> Vec<u8> {
        let mut ftyp_body = b"M4A ".to_vec();
        ftyp_body.extend_from_slice(&0u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"M4A mp42isom");
        let ftyp = bx(b"ftyp", &ftyp_body);
        let audio_trak = trak(
            tkhd(1, 187_000, 0, 0),
            mdhd(44_100, 44_100 * 187, "eng"),
            hdlr(b"soun", "SoundHandler"),
            vec![
                stsd(mp4a_entry()),
                stts(&[(8065, 1024)]),
                stsc(),
                stsz_const(128, 8065),
                stco(0),
            ],
        );
        let moov = bx(
            b"moov",
            &[mvhd(1000, 187_000), audio_trak, udta_with_metadata()].concat(),
        );
        let mdat = bx(b"mdat", &[0u8; 64]);
        [ftyp, moov, mdat].concat()
    }

    /// Same M4A with moov at the end (mdat first, optionally
    /// padded past a head window).
    pub fn sample_m4a_moov_at_end(mdat_payload: usize) -> Vec<u8> {
        let faststart = sample_m4a();
        // Rebuild by moving the moov box after a fresh mdat.
        let ftyp_len = 8 + 20;
        let moov_len = {
            let size = u32::from_be_bytes([
                faststart[ftyp_len],
                faststart[ftyp_len + 1],
                faststart[ftyp_len + 2],
                faststart[ftyp_len + 3],
            ]) as usize;
            size
        };
        let moov = &faststart[ftyp_len..ftyp_len + moov_len];
        let mut out = faststart[..ftyp_len].to_vec();
        out.extend(bx(b"mdat", &vec![0u8; mdat_payload]));
        out.extend_from_slice(moov);
        out
    }

    /// MP4: H.264 1920x1080 @24fps 10 s + AAC LC + Spanish
    /// tx3g subtitles + QuickTime chapter track, metadata +
    /// chpl chapters, faststart.
    /// Sample offsets point into the mdat payload so the
    /// video sample index expands too.
    pub fn sample_mp4() -> Vec<u8> {
        build_sample_mp4(0)
    }

    fn build_sample_mp4(mdat_payload_offset: u32) -> Vec<u8> {
        let mut ftyp_body = b"isom".to_vec();
        ftyp_body.extend_from_slice(&512u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"isomiso2avc1mp41");
        let ftyp = bx(b"ftyp", &ftyp_body);
        let chapter_ref = bx(b"tref", &bx(b"chap", &4u32.to_be_bytes()));
        let video_trak = trak_extra(
            tkhd(1, 10_000, 1920, 1080),
            mdhd(24_000, 240_000, "und"),
            hdlr(b"vide", "VideoHandler"),
            vec![
                stsd(avc1_entry(1920, 1080)),
                stts(&[(240, 1000)]),
                stsc(),
                stsz_const(16, 240),
                stco(mdat_payload_offset),
            ],
            vec![chapter_ref],
        );
        let audio_trak = trak(
            tkhd(2, 10_000, 0, 0),
            mdhd(44_100, 441_000, "eng"),
            hdlr(b"soun", "SoundHandler"),
            vec![
                stsd(mp4a_entry()),
                stts(&[(431, 1024)]),
                stsc(),
                stsz_const(16, 431),
                stco(mdat_payload_offset),
            ],
        );
        // tx3g samples: cue, gap, cue, gap (2.5 s each),
        // stored in mdat after the video/audio sample area.
        let text_samples: Vec<Vec<u8>> = ["Hola", "", "Segundo\nlinea", ""]
            .iter()
            .map(|text| tx3g_sample(text))
            .collect();
        let text_sizes: Vec<u32> = text_samples.iter().map(|p| p.len() as u32).collect();
        let text_trak = trak(
            tkhd(3, 10_000, 0, 0),
            mdhd(1000, 10_000, "spa"),
            hdlr(b"text", "Spanish subtitles"),
            vec![
                stsd(tx3g_entry()),
                stts(&[(4, 2500)]),
                stsc(),
                stsz_list(&text_sizes),
                stco(mdat_payload_offset + (240 * 16 + 431 * 16) as u32),
            ],
        );
        // QuickTime chapter track: disabled text track the
        // video track references via tref/chap.
        let mut text_entry_body = vec![0u8; 8];
        text_entry_body.extend_from_slice(&[0; 32]);
        let chapter_trak = trak(
            tkhd_flags(4, 10_000, 0, 0, 0),
            mdhd(1000, 10_000, "eng"),
            hdlr(b"text", "Chapter names"),
            vec![
                stsd(bx(b"text", &text_entry_body)),
                stts(&[(2, 5000)]),
                stsz_const(8, 2),
            ],
        );
        let moov = bx(
            b"moov",
            &[
                mvhd(1000, 10_000),
                video_trak,
                audio_trak,
                text_trak,
                chapter_trak,
                udta_with_metadata(),
            ]
            .concat(),
        );
        // Payload large enough for the indexed samples, with
        // the tx3g cue samples after the video/audio area.
        let mut payload = vec![0u8; 240 * 16 + 431 * 16];
        for sample in &text_samples {
            payload.extend_from_slice(sample);
        }
        let payload_len = payload.len();
        let mdat = bx(b"mdat", &payload);
        let file = [ftyp.clone(), moov, mdat].concat();
        if mdat_payload_offset == 0 {
            // Second pass with the real mdat payload offset
            // (box lengths are unchanged by the stco values).
            let offset = (file.len() - payload_len) as u32;
            return build_sample_mp4(offset);
        }
        file
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;

    #[test]
    fn m4a_probe_reads_brands_tracks_metadata_chapters() {
        let info = parse_mp4(&sample_m4a()).unwrap();
        assert_eq!(info.major_brand.as_deref(), Some("M4A "));
        assert_eq!(info.minor_version, Some(0));
        assert_eq!(info.compatible_brands, vec!["M4A ", "mp42", "isom"]);
        assert_eq!(info.container_label(), "M4A");
        assert_eq!(info.faststart, Some(true));
        assert!(!info.fragmented);
        assert!(!info.truncated);
        assert_eq!(info.movie_timescale, 1000);
        assert_eq!(info.duration_secs, Some(187.0));
        assert!(info.is_audio_only());

        assert_eq!(info.tracks.len(), 1);
        let track = &info.tracks[0];
        assert_eq!(track.id, 1);
        assert_eq!(track.kind, TrackKind::Audio);
        assert_eq!(track.handler, "soun");
        assert_eq!(track.language, "eng");
        assert!(track.enabled);
        assert_eq!(track.name, None, "generic handler name suppressed");
        assert_eq!(track.sample_entry, "mp4a");
        assert_eq!(track.codec_label, "AAC LC");
        let audio = track.audio.as_ref().unwrap();
        assert_eq!((audio.channels, audio.sample_rate), (2, 44_100));
        assert_eq!(audio.sample_size_bits, 16);
        let esds = track.esds.as_ref().unwrap();
        assert_eq!(esds.object_type, Some(0x40));
        assert_eq!(esds.audio_object_type, Some(2));
        assert_eq!(esds.sampling_frequency, Some(44_100));
        assert_eq!(esds.channels, Some(2));
        assert_eq!(esds.max_bitrate, Some(256_000));
        assert_eq!(track.sample_count, 8065);
        assert_eq!(track.total_sample_bytes, 8065 * 128);
        assert_eq!(track.duration_secs, Some(187.0));

        let meta = &info.metadata;
        assert_eq!(meta.title.as_deref(), Some("Blue in Green"));
        assert_eq!(meta.artist.as_deref(), Some("Miles Davis"));
        assert_eq!(meta.album_artist.as_deref(), Some("Miles Davis Quintet"));
        assert_eq!(meta.album.as_deref(), Some("Kind of Blue"));
        assert_eq!(meta.genre.as_deref(), Some("Jazz"));
        assert_eq!(meta.genre_id, Some(9));
        assert_eq!(meta.date.as_deref(), Some("1959-08-17"));
        assert_eq!(meta.year(), Some(1959));
        assert_eq!(meta.track_number, Some(3));
        assert_eq!(meta.track_total, Some(5));
        assert_eq!(meta.disc_number, Some(1));
        assert_eq!(meta.composer.as_deref(), Some("Bill Evans"));
        assert_eq!(meta.encoder.as_deref(), Some("Crabby test muxer"));
        let cover = meta.cover.as_ref().unwrap();
        assert_eq!(cover.mime, "image/jpeg");
        assert!(cover.bytes.starts_with(b"\xFF\xD8"));
        assert_eq!(
            meta.custom,
            vec![(
                "com.apple.iTunes/iTunSMPB".to_string(),
                "00000000 00000840".to_string()
            )]
        );

        assert_eq!(info.chapters.len(), 2);
        assert_eq!(info.chapters[0].title.as_deref(), Some("Intro"));
        assert_eq!(info.chapters[0].start_secs, 0.0);
        assert_eq!(info.chapters[1].title.as_deref(), Some("Piano solo"));
        assert_eq!(info.chapters[1].start_secs, 60.0);

        let lines = info.summary_lines();
        assert!(lines[0].contains("M4A"), "{lines:?}");
        assert!(lines[0].contains("faststart"), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("AAC LC (mp4a)")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("2 chapter(s)")),
            "{lines:?}"
        );
    }

    #[test]
    fn mp4_probe_reads_video_audio_subtitle_tracks() {
        let info = parse_mp4(&sample_mp4()).unwrap();
        assert_eq!(info.major_brand.as_deref(), Some("isom"));
        assert_eq!(info.duration_secs, Some(10.0));
        assert_eq!(info.tracks.len(), 4);

        let video = info.first_video_track().unwrap();
        assert_eq!(video.codec_label, "H.264");
        assert_eq!(video.sample_entry, "avc1");
        let dims = video.video.as_ref().unwrap();
        assert_eq!((dims.width, dims.height), (1920, 1080));
        assert_eq!(dims.compressor_name.as_deref(), Some("Harbor encoder"));
        assert_eq!(dims.color, Some((1, 1, 1, false)));
        assert_eq!(
            video.codec_profile.as_deref(),
            Some("High profile, level 4.0")
        );
        assert_eq!(video.fps(), Some(24.0));
        assert_eq!(
            (video.display_width, video.display_height),
            (1920.0, 1080.0)
        );

        let audio = info.first_audio_track().unwrap();
        assert_eq!(audio.codec_label, "AAC LC");

        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].id, 3);
        assert_eq!(subs[0].kind, TrackKind::Text);
        assert_eq!(subs[0].codec_label, "3GPP timed text");
        assert_eq!(subs[0].language, "spa");
        assert_eq!(subs[0].name.as_deref(), Some("Spanish subtitles"));
        assert!(subs[0].describe().contains("spa"), "{}", subs[0].describe());
        // The tref/chap-referenced text track is a chapter
        // track, not a second subtitle track.
        let chapter = &info.tracks[3];
        assert_eq!(chapter.kind, TrackKind::Chapter);
        assert!(!chapter.enabled);
        assert_eq!(info.tracks[0].chapter_track_ids, vec![4]);
    }

    #[test]
    fn moov_at_end_layout_and_path_probe() {
        let data = sample_m4a_moov_at_end(1024);
        let info = parse_mp4(&data).unwrap();
        assert_eq!(info.faststart, Some(false));
        assert_eq!(info.metadata.title.as_deref(), Some("Blue in Green"));
        assert!(info.moov_offset > info.mdat_offset.unwrap());

        // Head window that ends inside mdat: no moov, honest error.
        let head = &data[..512];
        match parse_mp4(head) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("no moov"), "{m}"),
            other => panic!("expected no-moov error, got {other:?}"),
        }

        // Path probe seek-walks past a 5 MiB mdat.
        let dir = std::env::temp_dir().join(format!("crabby-mp4-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("moov-at-end.m4a");
        std::fs::write(&path, sample_m4a_moov_at_end(5 * 1024 * 1024)).unwrap();
        let info = probe_mp4_path(&path).unwrap();
        assert_eq!(info.faststart, Some(false));
        assert_eq!(info.duration_secs, Some(187.0));
        assert_eq!(info.metadata.artist.as_deref(), Some("Miles Davis"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffmpeg_fixtures_cross_check() {
        // Same fixtures ffprobe reports as isom/avc1 64x48 1s
        // and qt/jpeg 64x48 1s.
        let info = parse_mp4(include_bytes!("../tests/fixtures/tone-h264.mp4")).unwrap();
        assert_eq!(info.major_brand.as_deref(), Some("isom"));
        assert_eq!(info.minor_version, Some(512));
        assert_eq!(info.compatible_brands, vec!["isom", "iso2", "avc1", "mp41"]);
        assert_eq!(info.duration_secs, Some(1.0));
        let video = info.first_video_track().unwrap();
        assert_eq!(video.codec_label, "H.264");
        let dims = video.video.as_ref().unwrap();
        assert_eq!((dims.width, dims.height), (64, 48));
        assert_eq!(video.sample_count, 5);
        assert!(
            info.metadata
                .encoder
                .as_deref()
                .unwrap_or("")
                .starts_with("Lavf"),
            "{:?}",
            info.metadata.encoder
        );

        let info = parse_mp4(include_bytes!("../tests/fixtures/tone-mjpeg.mov")).unwrap();
        assert_eq!(info.major_brand.as_deref(), Some("qt  "));
        assert_eq!(info.container_label(), "QuickTime movie");
        let video = info.first_video_track().unwrap();
        assert_eq!(video.codec_label, "Motion JPEG");
        assert_eq!(info.duration_secs, Some(1.0));
    }

    #[test]
    fn alac_and_he_aac_entries_resolve() {
        // ALAC entry: alac config overrides placeholder rate.
        // Config body after the full-box header: frameLength(4)
        // compat(1) bitDepth(1) pb/mb/kb(3) channels(1)
        // maxRun(2) maxFrameBytes(4) avgBitRate(4) sampleRate(4).
        let mut alac_body = vec![0u8; 28];
        alac_body[16..18].copy_from_slice(&2u16.to_be_bytes());
        alac_body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
        let config_body =
            crate::alac::test_fixtures::alac_config_bytes(4096, 16, 2, 0, 900_000, 48_000);
        alac_body.extend_from_slice(&full_bx(b"alac", 0, 0, &config_body));

        let file = wrap_single_audio_track(bx(b"alac", &alac_body));
        let info = parse_mp4(&file).unwrap();
        let track = &info.tracks[0];
        assert_eq!(track.codec_label, "ALAC");
        let audio = track.audio.as_ref().unwrap();
        assert_eq!((audio.channels, audio.sample_rate), (2, 48_000));
        assert_eq!(audio.sample_size_bits, 16);
        assert_eq!(track.avg_bitrate, Some(900_000));
        let config = track.alac.as_ref().unwrap();
        assert_eq!(config.frame_length, 4096);
        assert_eq!((config.pb, config.mb, config.kb), (40, 10, 14));
        assert_eq!(config.max_run, 255);
        assert!(
            track.describe().contains("16-bit, 4096 samples/frame"),
            "{}",
            track.describe()
        );

        // HE-AAC (SBR): AOT 5, core 22050 Hz, extension
        // (output) 44100 Hz, stereo, core AOT 2.
        let dsi = descriptor(0x05, &[0x2B, 0x92, 0x08]);
        let mut decoder_config = vec![0x40, 0x15];
        decoder_config.extend_from_slice(&[0, 0x10, 0]);
        decoder_config.extend_from_slice(&128_000u32.to_be_bytes());
        decoder_config.extend_from_slice(&64_000u32.to_be_bytes());
        decoder_config.extend_from_slice(&dsi);
        let mut es = vec![0, 1, 0];
        es.extend_from_slice(&descriptor(0x04, &decoder_config));
        let he_esds = full_bx(b"esds", 0, 0, &descriptor(0x03, &es));
        let mut entry_body = vec![0u8; 28];
        entry_body[16..18].copy_from_slice(&2u16.to_be_bytes());
        entry_body[24..28].copy_from_slice(&(22050u32 << 16).to_be_bytes());
        entry_body.extend_from_slice(&he_esds);
        let file = wrap_single_audio_track(bx(b"mp4a", &entry_body));
        let info = parse_mp4(&file).unwrap();
        let track = &info.tracks[0];
        assert_eq!(track.codec_label, "HE-AAC");
        let audio = track.audio.as_ref().unwrap();
        assert_eq!(audio.sample_rate, 44_100, "extension rate wins");
        assert_eq!(audio.entry_sample_rate, 22_050);
        let esds = track.esds.as_ref().unwrap();
        assert_eq!(esds.audio_object_type, Some(5));
        assert_eq!(esds.core_audio_object_type, Some(2));
    }

    #[test]
    fn alac_chan_sibling_and_bad_config() {
        // Sibling chan atom (QuickTime style) merges its
        // layout tag into the config, in either order.
        let config = crate::alac::test_fixtures::alac_config_bytes(4096, 16, 6, 0, 0, 44_100);
        let mut chan_body = vec![0u8; 4]; // version/flags
        chan_body.extend_from_slice(&(((124u32) << 16) | 6).to_be_bytes());
        chan_body.extend_from_slice(&[0; 8]); // reserved
        for chan_first in [false, true] {
            let mut body = vec![0u8; 28];
            body[16..18].copy_from_slice(&6u16.to_be_bytes());
            body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
            let alac_box = full_bx(b"alac", 0, 0, &config);
            let chan_box = bx(b"chan", &chan_body);
            if chan_first {
                body.extend_from_slice(&chan_box);
                body.extend_from_slice(&alac_box);
            } else {
                body.extend_from_slice(&alac_box);
                body.extend_from_slice(&chan_box);
            }
            let info = parse_mp4(&wrap_single_audio_track(bx(b"alac", &body))).unwrap();
            let config = info.tracks[0].alac.as_ref().unwrap();
            assert_eq!(config.channel_layout_tag, Some((124 << 16) | 6));
            assert_eq!(config.channel_layout_label(), Some("MPEG 5.1 D"));
            assert!(
                info.tracks[0].describe().contains("MPEG 5.1 D layout"),
                "{}",
                info.tracks[0].describe()
            );
        }
        // A semantically invalid config refuses the probe
        // with the alac reason, never a half-described track.
        let mut bad = crate::alac::test_fixtures::alac_config_bytes(4096, 16, 2, 0, 0, 44_100);
        bad[5] = 12; // bit depth
        let mut body = vec![0u8; 28];
        body.extend_from_slice(&full_bx(b"alac", 0, 0, &bad));
        match parse_mp4(&wrap_single_audio_track(bx(b"alac", &body))) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("bit depth"), "{m}"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn alac_frame_index_sizes_durations_and_seek_cues() {
        let data = sample_alac_m4a();
        let info = parse_mp4(&data).unwrap();
        let track = info.first_audio_track().unwrap();
        assert_eq!(track.codec_label, "ALAC");
        let audio = track.audio.as_ref().unwrap();
        assert_eq!((audio.channels, audio.sample_rate), (2, 48_000));
        assert_eq!(audio.sample_size_bits, 24);
        assert_eq!(track.sample_count, 3);
        assert_eq!(track.total_sample_bytes, 300);
        assert_eq!(track.chunk_count, 2);

        let index = index_alac_frames(&data).unwrap();
        assert_eq!(index.track_id(), 1);
        assert_eq!(index.timescale(), 48_000);
        assert_eq!(index.config().bit_depth, 24);
        assert_eq!(index.total_samples(), 9192);
        assert_eq!(index.total_bytes(), 300);
        assert!((index.duration_secs() - 9192.0 / 48_000.0).abs() < 1e-12);
        assert!(!index.truncated);
        assert_eq!(index.frames_past_buffer, 0);
        assert!(index.warnings.is_empty(), "{:?}", index.warnings);

        let frames = index.frames();
        assert_eq!(frames.len(), 3);
        let mdat_payload = data.len() - 300;
        assert_eq!(frames[0].offset as usize, mdat_payload);
        assert_eq!(frames[1].offset as usize, mdat_payload + 100);
        assert_eq!(frames[2].offset as usize, mdat_payload + 220);
        assert_eq!(
            frames.iter().map(|f| f.size).collect::<Vec<_>>(),
            vec![100, 120, 80]
        );
        assert_eq!(
            frames.iter().map(|f| f.chunk).collect::<Vec<_>>(),
            vec![1, 1, 2]
        );
        assert_eq!(
            frames.iter().map(|f| f.start_sample).collect::<Vec<_>>(),
            vec![0, 4096, 8192]
        );
        assert_eq!(
            frames
                .iter()
                .map(|f| f.duration_samples)
                .collect::<Vec<_>>(),
            vec![4096, 4096, 1000]
        );
        assert_eq!(frames[2].end_sample(), 9192);
        assert_eq!(
            frames[1].byte_range().end - frames[1].byte_range().start,
            120
        );

        // Seek cues land on the containing frame.
        assert_eq!(index.cue_for_sample(0).frame_index, 0);
        let cue = index.cue_for_sample(4096 + 17);
        assert_eq!(cue.frame_index, 1);
        assert_eq!(cue.sample, 4096);
        assert_eq!(cue.byte_offset, frames[1].offset);
        assert_eq!(index.cue_for_sample(u64::MAX).frame_index, 2);
        assert_eq!(index.cue_for_secs(0.1).frame_index, 1);
        assert_eq!(index.cue_for_secs(-1.0).frame_index, 0);
        let cues = index.cues_every(0.08);
        assert_eq!(
            cues.iter().map(|c| c.frame_index).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert!(index.cues_every(0.0).is_empty());
    }

    #[test]
    fn alac_frame_index_truncated_and_warnings() {
        let data = sample_alac_m4a();
        // Cut the payload: tables still index every frame,
        // flagged truncated instead of silently dropped.
        let cut = &data[..data.len() - 100];
        let index = index_alac_frames(cut).unwrap();
        assert_eq!(index.frames().len(), 3);
        assert!(index.truncated);
        assert_eq!(index.frames_past_buffer, 2);

        // No ALAC track: honest Unsupported, not an empty index.
        match index_alac_frames(&sample_m4a()) {
            Err(Mp4Error::Unsupported(m)) => assert!(m.contains("no ALAC track"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    /// Spec-built M4A with one mp4a track: three access
    /// units (sizes 40/50/60) in two chunks, `stts` delta
    /// 1024 at 44.1 kHz, payloads opaque filler. The ASC
    /// and esds object type are parameters so profile /
    /// layout gaps can be exercised without real payloads.
    fn m4a_aac_file(object_type: u8, asc: &[u8]) -> Vec<u8> {
        let payload = vec![0x5Au8; 150];
        let build = |offset: u32| {
            let dsi = descriptor(0x05, asc);
            let mut decoder_config = vec![object_type, 0x15];
            decoder_config.extend_from_slice(&[0, 0x10, 0]);
            decoder_config.extend_from_slice(&128_000u32.to_be_bytes());
            decoder_config.extend_from_slice(&64_000u32.to_be_bytes());
            decoder_config.extend_from_slice(&dsi);
            let mut es = vec![0, 1, 0];
            es.extend_from_slice(&descriptor(0x04, &decoder_config));
            let esds = full_bx(b"esds", 0, 0, &descriptor(0x03, &es));
            let mut entry_body = vec![0u8; 28];
            entry_body[16..18].copy_from_slice(&2u16.to_be_bytes());
            entry_body[18..20].copy_from_slice(&16u16.to_be_bytes());
            entry_body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
            entry_body.extend_from_slice(&esds);
            let mut ftyp_body = b"M4A ".to_vec();
            ftyp_body.extend_from_slice(&0u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"M4A mp42isom");
            let audio_trak = trak(
                tkhd(1, 70, 0, 0),
                mdhd(44_100, 3072, "eng"),
                hdlr(b"soun", "SoundHandler"),
                vec![
                    stsd(bx(b"mp4a", &entry_body)),
                    stts(&[(3, 1024)]),
                    stsc_runs(&[(1, 2, 1), (2, 1, 1)]),
                    stsz_list(&[40, 50, 60]),
                    stco_list(&[offset, offset + 90]),
                ],
            );
            let moov = bx(b"moov", &[mvhd(1000, 70), audio_trak].concat());
            [bx(b"ftyp", &ftyp_body), moov, bx(b"mdat", &payload)].concat()
        };
        let first = build(0);
        let offset = (first.len() - payload.len()) as u32;
        build(offset)
    }

    #[test]
    fn aac_frame_index_sizes_durations_and_seek_cues() {
        // AAC LC, 44.1 kHz, stereo: ASC 0x12 0x10.
        let data = m4a_aac_file(0x40, &[0x12, 0x10]);
        let info = parse_mp4(&data).unwrap();
        let esds = info.first_audio_track().unwrap().esds.as_ref().unwrap();
        assert_eq!(
            esds.decoder_specific_info.as_deref(),
            Some(&[0x12, 0x10][..])
        );

        let index = index_aac_frames(&data).unwrap();
        assert_eq!(index.track_id(), 1);
        assert_eq!(index.timescale(), 44_100);
        assert_eq!(index.config().audio_object_type, 2);
        assert_eq!(index.config().sampling_frequency, 44_100);
        assert_eq!(index.config().channels, Some(2));
        assert_eq!(index.total_samples(), 3072);
        assert_eq!(index.total_bytes(), 150);
        assert!((index.duration_secs() - 3072.0 / 44_100.0).abs() < 1e-12);
        assert!(!index.truncated);
        assert!(index.warnings.is_empty(), "{:?}", index.warnings);
        let frames = index.frames();
        assert_eq!(frames.len(), 3);
        let mdat_payload = data.len() - 150;
        assert_eq!(frames[0].offset as usize, mdat_payload);
        assert_eq!(frames[1].offset as usize, mdat_payload + 40);
        assert_eq!(frames[2].offset as usize, mdat_payload + 90);
        assert_eq!(
            frames.iter().map(|f| f.chunk).collect::<Vec<_>>(),
            vec![1, 1, 2]
        );
        assert_eq!(
            frames.iter().map(|f| f.start_sample).collect::<Vec<_>>(),
            vec![0, 1024, 2048]
        );
        assert_eq!(frames[2].end_sample(), 3072);
        let cue = index.cue_for_sample(1024 + 17);
        assert_eq!(cue.frame_index, 1);
        assert_eq!(cue.sample, 1024);
        assert_eq!(index.cue_for_sample(u64::MAX).frame_index, 2);
        assert_eq!(index.cue_for_secs(0.05).frame_index, 2);
        assert_eq!(
            index
                .cues_every(0.02)
                .iter()
                .map(|c| c.frame_index)
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert!(index.cues_every(0.0).is_empty());

        // Cut the payload: tables still index every frame,
        // flagged truncated instead of silently dropped.
        let cut = &data[..data.len() - 100];
        let index = index_aac_frames(cut).unwrap();
        assert_eq!(index.frames().len(), 3);
        assert!(index.truncated);
        assert_eq!(index.frames_past_buffer, 2);

        // No AAC track / MP3-in-mp4a: honest Unsupported.
        match index_aac_frames(&sample_alac_m4a()) {
            Err(Mp4Error::Unsupported(m)) => assert!(m.contains("no AAC"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        match index_aac_frames(&m4a_aac_file(0x69, &[0x12, 0x10])) {
            Err(Mp4Error::Unsupported(m)) => assert!(m.contains("MP3"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    /// Spec-built M4A carrying real access-unit payloads
    /// in one chunk at the core timescale (explicit-SBR
    /// routing test; payloads are the synthetic silent
    /// SCE + SBR fill form used by the ADTS HE-AAC test).
    fn m4a_aac_payloads(asc: &[u8], core_rate: u32, payloads: &[Vec<u8>]) -> Vec<u8> {
        let payload: Vec<u8> = payloads.concat();
        let sizes: Vec<u32> = payloads.iter().map(|f| f.len() as u32).collect();
        let build = |offset: u32| {
            let dsi = descriptor(0x05, asc);
            let mut decoder_config = vec![0x40, 0x15];
            decoder_config.extend_from_slice(&[0, 0x10, 0]);
            decoder_config.extend_from_slice(&128_000u32.to_be_bytes());
            decoder_config.extend_from_slice(&64_000u32.to_be_bytes());
            decoder_config.extend_from_slice(&dsi);
            let mut es = vec![0, 1, 0];
            es.extend_from_slice(&descriptor(0x04, &decoder_config));
            let esds = full_bx(b"esds", 0, 0, &descriptor(0x03, &es));
            let mut entry_body = vec![0u8; 28];
            entry_body[16..18].copy_from_slice(&1u16.to_be_bytes());
            entry_body[18..20].copy_from_slice(&16u16.to_be_bytes());
            entry_body[24..28].copy_from_slice(&(core_rate << 16).to_be_bytes());
            entry_body.extend_from_slice(&esds);
            let mut ftyp_body = b"M4A ".to_vec();
            ftyp_body.extend_from_slice(&0u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"M4A mp42isom");
            let audio_trak = trak(
                tkhd(1, 70, 0, 0),
                mdhd(core_rate, 1024 * payloads.len() as u32, "eng"),
                hdlr(b"soun", "SoundHandler"),
                vec![
                    stsd(bx(b"mp4a", &entry_body)),
                    stts(&[(payloads.len() as u32, 1024)]),
                    stsc_runs(&[(1, payloads.len() as u32, 1)]),
                    stsz_list(&sizes),
                    stco_list(&[offset]),
                ],
            );
            let moov = bx(b"moov", &[mvhd(1000, 70), audio_trak].concat());
            [bx(b"ftyp", &ftyp_body), moov, bx(b"mdat", &payload)].concat()
        };
        let first = build(0);
        let offset = (first.len() - payload.len()) as u32;
        build(offset)
    }

    #[derive(Default)]
    struct Mp4HeWriter {
        bits: Vec<bool>,
    }
    impl Mp4HeWriter {
        fn put(&mut self, value: u32, n: usize) {
            for i in (0..n).rev() {
                self.bits.push(value & (1 << i) != 0);
            }
        }
        fn flag(&mut self, b: bool) {
            self.put(b as u32, 1);
        }
        fn bytes(&self) -> Vec<u8> {
            let mut out = vec![0u8; self.bits.len().div_ceil(8)];
            for (i, &bit) in self.bits.iter().enumerate() {
                if bit {
                    out[i / 8] |= 1 << (7 - (i % 8));
                }
            }
            out
        }
        /// Silent mono SCE + SBR fill (header on frame 0,
        /// time-delta envelopes after), optionally with a
        /// PS extension container. Mirrors the ADTS
        /// synthetic HE-AAC fixture in `aac.rs`.
        fn access_unit(with_header: bool, ps: bool) -> Vec<u8> {
            let mut w = Mp4HeWriter::default();
            w.put(0, 3); // SCE
            w.put(0, 4);
            w.put(100, 8);
            w.flag(false);
            w.put(0, 2);
            w.flag(true);
            w.put(0, 6);
            w.flag(false);
            w.flag(false);
            w.flag(false);
            w.flag(false);
            let mut payload = Mp4HeWriter::default();
            payload.flag(with_header);
            if with_header {
                payload.flag(false);
                payload.put(4, 4);
                payload.put(8, 4);
                payload.put(0, 3);
                payload.put(0, 2);
                payload.flag(false);
                payload.flag(false);
            }
            payload.flag(false); // data_extra
            payload.put(0, 2); // FIXFIX
            payload.put(1, 2); // num_env=2
            payload.flag(true);
            payload.flag(!with_header);
            payload.flag(false);
            payload.flag(false);
            payload.flag(false);
            for _ in 0..3 {
                payload.put(2, 2);
            }
            for env in 0..2 {
                if env == 0 && !with_header {
                    for _ in 0..16 {
                        payload.put(0, 2);
                    }
                } else {
                    payload.put(0, 7);
                    for _ in 0..15 {
                        payload.put(0, 2);
                    }
                }
            }
            for _ in 0..2 {
                payload.put(0, 5);
                payload.put(0, 1);
                payload.put(0, 1);
            }
            payload.flag(true);
            payload.flag(true);
            for _ in 0..15 {
                payload.flag(false);
            }
            if ps {
                payload.flag(true);
                payload.put(1, 4);
                payload.put(2, 2);
                payload.put(0, 6);
            } else {
                payload.flag(false);
            }
            let count = (4 + payload.bits.len()).div_ceil(8);
            w.put(6, 3);
            if count < 15 {
                w.put(count as u32, 4);
            } else {
                w.put(15, 4);
                w.put((count - 14) as u32, 8);
            }
            w.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
            for &bit in &payload.bits {
                w.flag(bit);
            }
            for _ in 0..(count * 8 - 4 - payload.bits.len()) {
                w.flag(false);
            }
            w.put(7, 3);
            w.bytes()
        }
    }

    #[test]
    fn mp4_explicit_sbr_routes_and_ps_is_named() {
        use crate::decoder::Decoder as _;
        // Explicit HE-AAC mono: AOT 5, core 22050 Hz LC,
        // extension 44100 Hz. Synthetic access units only
        // (no HE-AAC encoder fixture); routing, rate,
        // totals, seek and generated HF are what is proven.
        let frames: Vec<Vec<u8>> = (0..6)
            .map(|i| Mp4HeWriter::access_unit(i == 0, false))
            .collect();
        let data = m4a_aac_payloads(&[0x2B, 0x8A, 0x08, 0x00], 22_050, &frames);
        let mut dec = Mp4AacDecoder::new(data).unwrap();
        assert!(dec.is_sbr());
        assert_eq!(dec.codec_name(), "HE-AAC");
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 1);
        assert_eq!(dec.total_frames(), Some(6 * 2048));
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 1000).unwrap() > 0 {}
        assert_eq!(pcm.len(), 6 * 2048);
        assert!(pcm.iter().all(|s| s.is_finite()));
        let rms =
            (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt();
        assert!(rms > 0.05, "explicit SBR HF RMS {rms}");
        assert!(dec.sbr_error().is_none(), "{:?}", dec.sbr_error());
        dec.seek_frame(3 * 2048 + 17).unwrap();
        assert_eq!(dec.position_frames(), 3 * 2048);
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 2048).unwrap(), 2048);
        dec.seek_frame(u64::MAX).unwrap();
        assert_eq!(dec.position_frames(), 6 * 2048);

        // Explicit HE-AAC v2 (AOT 29): mono core + PS
        // reconstructs stereo at the extension rate.
        // Synthetic access units only (no HE-AAC v2 encoder
        // fixture); routing, format, totals and finite
        // stereo PCM are what is proven.
        let ps_aot29_frames: Vec<Vec<u8>> = (0..6)
            .map(|i| Mp4HeWriter::access_unit(i == 0, true))
            .collect();
        let data = m4a_aac_payloads(&[0xEB, 0x8A, 0x08, 0x00], 22_050, &ps_aot29_frames);
        let mut dec = Mp4AacDecoder::new(data).unwrap();
        assert!(!dec.is_sbr());
        assert!(dec.is_ps());
        assert_eq!(dec.codec_name(), "HE-AAC v2");
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 2);
        assert_eq!(dec.total_frames(), Some(6 * 2048));
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 1000).unwrap() > 0 {}
        assert_eq!(pcm.len(), 6 * 2048 * 2);
        assert!(pcm.iter().all(|s| s.is_finite()));
        let rms =
            (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt();
        assert!(rms > 0.01, "explicit PS stereo RMS {rms}");
        dec.seek_frame(3 * 2048 + 17).unwrap();
        assert_eq!(dec.position_frames(), 3 * 2048);
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 2048).unwrap(), 2048);
        assert_eq!(tail.len(), 2048 * 2);

        // PS extension data inside an explicit-SBR stream
        // is likewise named at decode time.
        let ps_frames: Vec<Vec<u8>> = (0..2)
            .map(|i| Mp4HeWriter::access_unit(i == 0, true))
            .collect();
        let data = m4a_aac_payloads(&[0x2B, 0x8A, 0x08, 0x00], 22_050, &ps_frames);
        let mut dec = Mp4AacDecoder::new(data).unwrap();
        let mut out = Vec::new();
        match dec.read_frames(&mut out, 2048) {
            Err(crate::decoder::DecodeError::Unsupported(m)) => {
                assert!(m.contains("Parametric Stereo"), "{m}")
            }
            other => panic!("expected PS Unsupported, got {other:?}"),
        }

        // Stereo explicit SBR (22050 -> 44100) routes too:
        // output-rate totals from config alone (payloads
        // here are filler, so no read is attempted).
        let dec = Mp4AacDecoder::new(m4a_aac_file(0x40, &[0x2B, 0x92, 0x08])).unwrap();
        assert!(dec.is_sbr());
        assert_eq!(dec.format().channels, 2);
        assert_eq!(dec.total_frames(), Some(3 * 2048));
        assert!(dec.decodable());

        // SBR wrapper whose extension rate is not twice
        // the core rate (44100 -> 44100) stays indexed-only
        // with the configuration named.
        let mut dec = Mp4AacDecoder::new(m4a_aac_file(0x40, &[0x2A, 0x12, 0x08, 0x00])).unwrap();
        assert!(!dec.is_sbr());
        assert!(!dec.decodable());
        let reason = dec.unsupported_reason().unwrap();
        assert!(reason.contains("exactly"), "{reason}");
        assert_eq!(dec.total_frames(), Some(3072));
        dec.seek_frame(1024 + 17).unwrap();
        assert_eq!(dec.position_frames(), 1024);
    }

    #[test]
    fn mp4_aac_non_lc_stays_indexed_only_multichannel_decodes() {
        use crate::decoder::Decoder as _;
        // AAC Main (AOT 1) stays indexed-only. AAC-LC 5.1
        // (config 6) synthesizes now (real fixture proof in
        // ffmpeg_m4a_5_1_fixture_decodes_all_channels); the
        // filler payloads here must fail honestly, not fake
        // PCM. Explicit HE-AAC routes too; see
        // mp4_explicit_sbr_routes_and_ps_is_named.
        let mut dec = Mp4AacDecoder::new(m4a_aac_file(0x40, &[0x12, 0x30])).unwrap();
        assert_eq!(dec.codec_name(), "AAC LC");
        assert_eq!(dec.format().channels, 6);
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        let mut out = Vec::new();
        assert!(dec.read_frames(&mut out, 16).is_err());
        assert!(out.is_empty(), "no fake PCM from filler");
        for (asc, label, fragment) in [(&[0x0A, 0x10][..], "AAC Main", "AAC Main")] {
            let mut dec = Mp4AacDecoder::new(m4a_aac_file(0x40, asc)).unwrap();
            assert_eq!(dec.codec_name(), label);
            assert_eq!(dec.total_frames(), Some(3072), "{label} index is real");
            assert!(!dec.decodable(), "{label}");
            let reason = dec.unsupported_reason().unwrap();
            assert!(reason.contains(fragment), "{label}: {reason}");
            assert!(reason.contains("indexed"), "{label}: {reason}");
            let mut out = Vec::new();
            match dec.read_frames(&mut out, 16) {
                Err(crate::decoder::DecodeError::Unsupported(m)) => {
                    assert!(m.contains(fragment), "{label}: {m}")
                }
                other => panic!("{label}: expected Unsupported, got {other:?}"),
            }
            assert!(out.is_empty(), "{label}: no fake PCM");
            // Seek still lands on frame boundaries.
            dec.seek_frame(1024 + 17).unwrap();
            assert_eq!(dec.position_frames(), 1024);
        }
    }

    #[test]
    fn mp4_explicit_sbr_routes_to_synthesis() {
        use crate::decoder::Decoder as _;
        // HE-AAC SBR: AOT 5, core 22050 -> output 44100,
        // stereo, core LC.
        let mut dec = Mp4AacDecoder::new(m4a_aac_file(0x40, &[0x2B, 0x92, 0x08])).unwrap();
        assert_eq!(dec.codec_name(), "HE-AAC");
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 2);
        // Output samples double the coded core count.
        assert_eq!(dec.total_frames(), Some(6144));
        dec.seek_frame(2048 + 17).unwrap();
        assert_eq!(dec.position_frames(), 2048);
        dec.seek_frame(u64::MAX).unwrap();
        assert_eq!(dec.position_frames(), 6144);
        // Seek priming decodes (and discards) the previous
        // access unit; these filler payloads start with a
        // coupling element, so priming fails. The seek must
        // still land, and reading the landing frame must
        // surface the decode error instead of faking PCM.
        dec.seek_frame(2048 + 17).unwrap();
        assert_eq!(dec.position_frames(), 2048);
        let mut out = Vec::new();
        assert!(dec.read_frames(&mut out, 16).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn mp4_aac_fragmented_is_unsupported_not_faked() {
        // Init segment only: mp4a track with an empty sample
        // table plus mvex/trex, samples would arrive via
        // moof — named unsupported, not an empty decode.
        let audio_trak = trak(
            tkhd(1, 0, 0, 0),
            mdhd(44_100, 0, "eng"),
            hdlr(b"soun", "SoundHandler"),
            vec![stsd(mp4a_entry()), stts(&[]), stsz_list(&[])],
        );
        let data = fragmented_file(vec![audio_trak, mvex(vec![trex(1, 1, 1024, 0)])], vec![]);
        match index_aac_frames(&data) {
            Err(Mp4Error::Unsupported(m)) => {
                assert!(m.contains("fragmented"), "{m}");
                assert!(m.contains("moof"), "{m}");
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[test]
    fn ffmpeg_m4a_fixtures_decode_to_reference_pcm() {
        use crate::decoder::Decoder as _;
        // Fixtures (ffmpeg 8.1.2, native AAC-LC encoder,
        // fixture-only tool; no product dependency):
        //   stereo: ffmpeg -f lavfi -i
        //     "aevalsrc=0.5*sin(2*PI*440*t)|0.5*sin(2*PI*880*t)
        //      :s=44100:d=0.5:c=stereo"
        //     -c:a aac -profile:a aac_low -b:a 64k
        //     -movflags +faststart aac-lc-stereo-ffmpeg.m4a
        //   mono:   ffmpeg -f lavfi -i
        //     "aevalsrc=0.5*sin(2*PI*660*t):s=32000:d=0.5:c=mono"
        //     -c:a aac -profile:a aac_low -b:a 48k
        //     -movflags +faststart aac-lc-mono-ffmpeg.m4a
        // Reference RMS/peak are ffmpeg's own decode of the
        // same files to f32le with `-ignore_editlist 1`, so
        // they cover the full coded stream (priming frame
        // included: 23/17 access units x 1024 samples) that
        // this decoder reports; ffprobe confirms aac LC,
        // 44100/32000 Hz, 2/1 ch, 23/17 frames, 0.5 s
        // presentation duration. Tolerances match the ADTS
        // fixture test (IMDCT rounding + decoder-chosen PNS
        // noise, not syntax errors).
        for (name, data, channels, rate, frames, rms, peak) in [
            (
                "stereo",
                &include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.m4a")[..],
                2usize,
                44_100u32,
                23usize,
                [0.364797f64, 0.373030],
                [0.788821f64, 0.972486],
            ),
            (
                "mono",
                &include_bytes!("../tests/fixtures/aac-lc-mono-ffmpeg.m4a")[..],
                1,
                32_000,
                17,
                [0.334990, 0.0],
                [0.857146, 0.0],
            ),
        ] {
            let index = index_aac_frames(data).unwrap();
            assert_eq!(index.config().audio_object_type, 2, "{name}");
            assert_eq!(index.frames().len(), frames, "{name}");
            assert_eq!(index.total_samples(), frames as u64 * 1024, "{name}");
            assert!(!index.truncated, "{name}");
            assert!(index.warnings.is_empty(), "{name}: {:?}", index.warnings);

            let mut dec = Mp4AacDecoder::new(data.to_vec()).unwrap();
            assert_eq!(dec.codec_name(), "AAC LC", "{name}");
            assert!(dec.decodable(), "{name}");
            assert_eq!(dec.format().sample_rate, rate, "{name}");
            assert_eq!(dec.format().channels as usize, channels, "{name}");
            assert_eq!(dec.total_frames(), Some(frames as u64 * 1024), "{name}");
            let mut pcm: Vec<f32> = Vec::new();
            loop {
                let mut buf = Vec::new();
                let got = dec.read_frames(&mut buf, 4096).unwrap();
                if got == 0 {
                    break;
                }
                pcm.extend_from_slice(&buf);
            }
            assert_eq!(pcm.len(), frames * 1024 * channels, "{name}");
            assert_eq!(dec.position_frames(), frames as u64 * 1024, "{name}");
            for c in 0..channels {
                let samples: Vec<f32> = pcm.iter().skip(c).step_by(channels).copied().collect();
                let got_rms = (samples.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>()
                    / samples.len() as f64)
                    .sqrt();
                let got_peak = samples.iter().fold(0f32, |m, x| m.max(x.abs())) as f64;
                assert!(
                    (got_rms - rms[c]).abs() < 0.0005,
                    "{name} ch{c} rms {got_rms} vs {}",
                    rms[c]
                );
                assert!(
                    (got_peak - peak[c]).abs() < 0.001,
                    "{name} ch{c} peak {got_peak} vs {}",
                    peak[c]
                );
                assert!(got_rms > 0.1, "{name} ch{c} is not silence");
            }
            // Tone check: zero crossings of channel 0 over
            // the steady middle approximate the source sine
            // (440 Hz stereo left / 660 Hz mono).
            let ch0: Vec<f32> = pcm.iter().skip(0).step_by(channels).copied().collect();
            let (lo, hi) = (4096, ch0.len() - 4096);
            let crossings = ch0[lo..hi]
                .windows(2)
                .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
                .count();
            let freq = crossings as f64 / 2.0 / ((hi - lo) as f64 / rate as f64);
            let expect = if name == "stereo" { 440.0 } else { 660.0 };
            assert!(
                (freq - expect).abs() < expect * 0.05,
                "{name} tone {freq} Hz vs {expect}"
            );
            // Seek lands on the containing frame and the
            // landing frame decodes non-silently.
            dec.seek_frame(5 * 1024 + 17).unwrap();
            assert_eq!(dec.position_frames(), 5 * 1024, "{name}");
            let mut buf = Vec::new();
            assert_eq!(dec.read_frames(&mut buf, 1024).unwrap(), 1024, "{name}");
            assert!(buf.iter().any(|x| x.abs() > 0.05), "{name} seek PCM");
            dec.seek_frame(u64::MAX).unwrap();
            assert_eq!(dec.position_frames(), frames as u64 * 1024, "{name}");
            let mut buf = Vec::new();
            assert_eq!(dec.read_frames(&mut buf, 16).unwrap(), 0, "{name} EOF");
        }
    }

    #[test]
    fn ffmpeg_m4a_5_1_fixture_decodes_all_channels() {
        use crate::decoder::Decoder as _;
        // Same 5.1 tones as the ADTS fixture (see aac.rs),
        // remuxed: ffmpeg -i aac-lc-5_1-ffmpeg.aac -c copy
        // aac-lc-5_1-ffmpeg.m4a. Element order C/FL/FR/BL/
        // BR/LFE; reference RMS from ffmpeg's own decode
        // with -ignore_editlist 1, remapped to element order.
        let data = include_bytes!("../tests/fixtures/aac-lc-5_1-ffmpeg.m4a");
        let mut dec = Mp4AacDecoder::new(data.to_vec()).unwrap();
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        assert_eq!(dec.format().channels, 6);
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.total_frames(), Some(45 * 1024));
        let mut pcm: Vec<f32> = Vec::new();
        loop {
            let mut buf = Vec::new();
            let got = dec.read_frames(&mut buf, 4096).unwrap();
            if got == 0 {
                break;
            }
            pcm.extend_from_slice(&buf);
        }
        assert_eq!(pcm.len(), 45 * 1024 * 6);
        let expect_rms = [
            0.346111f64,
            0.372039,
            0.373734,
            0.359204,
            0.380953,
            0.345822,
        ];
        let expect_hz = [440.0f64, 220.0, 330.0, 550.0, 660.0, 55.0];
        for c in 0..6 {
            let ch: Vec<f32> = pcm.iter().skip(c).step_by(6).copied().collect();
            let rms =
                (ch.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() / ch.len() as f64).sqrt();
            assert!(
                (rms - expect_rms[c]).abs() < 0.01,
                "ch{c} rms {rms} vs {}",
                expect_rms[c]
            );
            let (lo, hi) = (4096, ch.len() - 4096);
            let crossings = ch[lo..hi]
                .windows(2)
                .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
                .count();
            let freq = crossings as f64 / 2.0 / ((hi - lo) as f64 / 44_100.0);
            assert!(
                (freq - expect_hz[c]).abs() < expect_hz[c] * 0.08,
                "ch{c} tone {freq} Hz vs {}",
                expect_hz[c]
            );
        }
    }

    #[test]
    fn mp4_aac_truncated_payload_errors_not_panics() {
        use crate::decoder::Decoder as _;
        let data = include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.m4a");
        let cut = data[..data.len() - 200].to_vec();
        let index = index_aac_frames(&cut).unwrap();
        assert!(index.truncated);
        let mut dec = Mp4AacDecoder::new(cut).unwrap();
        let mut out = Vec::new();
        let mut result = Ok(1usize);
        while matches!(result, Ok(n) if n > 0) {
            out.clear();
            result = dec.read_frames(&mut out, 4096);
        }
        match result {
            Err(crate::decoder::DecodeError::Invalid(m)) => {
                assert!(m.contains("truncated"), "{m}")
            }
            other => panic!("expected Invalid truncated, got {other:?}"),
        }
    }

    #[test]
    fn alac_frame_index_table_config_mismatch_warns() {
        // One frame longer than frame_length and larger than
        // max_frame_bytes (120), plus a zero-size frame:
        // layout still indexes, inconsistencies are warnings.
        let payload = vec![0u8; 200];
        let build = |offset: u32| {
            let mut ftyp_body = b"M4A ".to_vec();
            ftyp_body.extend_from_slice(&0u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"M4A ");
            let trak = trak(
                tkhd(1, 1000, 0, 0),
                mdhd(48_000, 5096, "eng"),
                hdlr(b"soun", "SoundHandler"),
                vec![
                    stsd(alac_entry()),
                    stts(&[(1, 5000), (1, 96)]),
                    stsc_runs(&[(1, 2, 1)]),
                    stsz_list(&[200, 0]),
                    co64_list(&[offset as u64]),
                ],
            );
            let moov = bx(b"moov", &[mvhd(1000, 1000), trak].concat());
            [bx(b"ftyp", &ftyp_body), moov, bx(b"mdat", &payload)].concat()
        };
        let first = build(0);
        let offset = (first.len() - payload.len()) as u32;
        let index = index_alac_frames(&build(offset)).unwrap();
        assert_eq!(index.frames().len(), 2);
        assert_eq!(index.total_samples(), 5096);
        let warnings = index.warnings.join("\n");
        assert!(
            warnings.contains("more than the config frame length"),
            "{warnings}"
        );
        assert!(warnings.contains("maximum frame size"), "{warnings}");
        assert!(warnings.contains("zero coded size"), "{warnings}");
    }

    #[test]
    fn hvc1_profile_and_dims() {
        let mut body = vec![0u8; 78];
        body[24..26].copy_from_slice(&3840u16.to_be_bytes());
        body[26..28].copy_from_slice(&2160u16.to_be_bytes());
        body[74..76].copy_from_slice(&0x18u16.to_be_bytes());
        // hvcC: version, main-tier Main 10 (profile_idc 2),
        // compatibility, constraints, level 5.1 (153/30).
        let mut hvcc = vec![1u8, 0x02];
        hvcc.extend_from_slice(&[0; 4]);
        hvcc.extend_from_slice(&[0; 6]);
        hvcc.push(153);
        body.extend_from_slice(&bx(b"hvcC", &hvcc));
        let mut track = blank_track();
        track.handler = "vide".to_string();
        parse_visual_entry(&body, &mut track).unwrap();
        let dims = track.video.as_ref().unwrap();
        assert_eq!((dims.width, dims.height), (3840, 2160));
        assert_eq!(
            track.codec_profile.as_deref(),
            Some("Main 10 profile, main tier, level 5.1")
        );
    }

    fn wrap_single_audio_track(entry: Vec<u8>) -> Vec<u8> {
        let mut ftyp_body = b"M4A ".to_vec();
        ftyp_body.extend_from_slice(&0u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"M4A ");
        let ftyp = bx(b"ftyp", &ftyp_body);
        let stbl = bx(
            b"stbl",
            &[stsd(entry), stts(&[(10, 4096)]), stsz_const(64, 10)].concat(),
        );
        let minf = bx(b"minf", &stbl);
        let mdia = bx(
            b"mdia",
            &[
                mdhd(44_100, 44_100, "eng"),
                hdlr(b"soun", "SoundHandler"),
                minf,
            ]
            .concat(),
        );
        let trak = bx(b"trak", &[tkhd(1, 1000, 0, 0), mdia].concat());
        let moov = bx(b"moov", &[mvhd(1000, 1000), trak].concat());
        [ftyp, moov].concat()
    }

    #[test]
    fn malformed_inputs_are_refused_not_panicked() {
        assert!(parse_mp4(&[]).is_err());
        assert!(parse_mp4(b"not a media file at all").is_err());
        assert!(parse_mp4(&[0u8; 64]).is_err());

        let good = sample_m4a();
        // Every truncation: either a clean error, or (only
        // once moov is complete) a probe with real metadata.
        for cut in 0..good.len() {
            if let Ok(info) = parse_mp4(&good[..cut]) {
                assert_eq!(
                    info.metadata.title.as_deref(),
                    Some("Blue in Green"),
                    "truncation at {cut} half-parsed"
                );
            }
        }
        // Deterministic byte-flip fuzz: never panic.
        let mut state = 0x1234_5678u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..2000 {
            let mut mutated = good.clone();
            for _ in 0..4 {
                let at = (next() as usize) % mutated.len();
                mutated[at] = next() as u8;
            }
            let _ = parse_mp4(&mutated);
        }
    }

    #[test]
    fn corrupt_boxes_are_named() {
        // ftyp brands not a multiple of 4.
        let mut bad_ftyp = bx(b"ftyp", b"isom\x00\x00\x02\x00iso");
        bad_ftyp.extend(sample_m4a());
        match parse_mp4(&bad_ftyp) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("ftyp"), "{m}"),
            other => panic!("expected ftyp error, got {other:?}"),
        }
        // Box smaller than its header.
        let mut tiny = 4u32.to_be_bytes().to_vec();
        tiny.extend_from_slice(b"ftyp");
        assert!(parse_mp4(&tiny).is_err());
        // Largesize claiming past the buffer for moov.
        let mut huge = Vec::new();
        huge.extend_from_slice(&1u32.to_be_bytes());
        huge.extend_from_slice(b"moov");
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        match parse_mp4(&huge) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("moov"), "{m}"),
            other => panic!("expected moov truncation, got {other:?}"),
        }
        // Duplicate moov.
        let mut dup = sample_m4a();
        let moov_at = 28;
        let moov_len = u32::from_be_bytes([
            dup[moov_at],
            dup[moov_at + 1],
            dup[moov_at + 2],
            dup[moov_at + 3],
        ]) as usize;
        let moov = dup[moov_at..moov_at + moov_len].to_vec();
        dup.extend_from_slice(&moov);
        match parse_mp4(&dup) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("duplicate moov"), "{m}"),
            other => panic!("expected duplicate moov, got {other:?}"),
        }
        // Child box claiming past its parent (corrupt mvhd size).
        let mut corrupt = sample_m4a();
        let mvhd_size_at = moov_at + 8;
        corrupt[mvhd_size_at..mvhd_size_at + 4].copy_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        assert!(parse_mp4(&corrupt).is_err());
    }

    #[test]
    fn esds_descriptor_overrun_is_refused() {
        // mp4a entry whose esds descriptor claims too much.
        let mut entry_body = vec![0u8; 28];
        entry_body[16..18].copy_from_slice(&2u16.to_be_bytes());
        entry_body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
        let bad_esds = full_bx(b"esds", 0, 0, &[0x03, 0x7F, 0, 1, 0]);
        entry_body.extend_from_slice(&bad_esds);
        let file = wrap_single_audio_track(bx(b"mp4a", &entry_body));
        match parse_mp4(&file) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("esds"), "{m}"),
            other => panic!("expected esds error, got {other:?}"),
        }
    }

    #[test]
    fn looks_like_isobmff_magic() {
        assert!(looks_like_isobmff(&sample_m4a()));
        assert!(looks_like_isobmff(&sample_mp4()));
        assert!(!looks_like_isobmff(b"ID3 not mp4"));
        assert!(!looks_like_isobmff(&[]));
    }

    // --------------------------------------------------------------
    // Subtitle cue extraction
    // --------------------------------------------------------------

    fn cue_texts(extraction: &Mp4SubtitleExtraction) -> Vec<(f64, Option<f64>, &str)> {
        extraction.tracks[0]
            .cues
            .iter()
            .map(|c| (c.start_secs, c.end_secs, c.text.as_str()))
            .collect()
    }

    #[test]
    fn ffmpeg_mov_text_fixture_cues_extract() {
        // Generated on the VM with ffmpeg (libx264 64x48 +
        // mov_text from an SRT, language spa, faststart);
        // ffprobe reports tx3g, time_base 1/1000000, 7 frames
        // (3 cues + empty gap samples), and ffmpeg round-trips
        // it back to the same SRT timings/text.
        let data = include_bytes!("../tests/fixtures/subs-movtext-ffmpeg.mp4");
        let info = parse_mp4(data).unwrap();
        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].sample_entry, "tx3g");
        assert_eq!(subs[0].language, "spa");
        assert_eq!(subs[0].sample_count, 7);

        let extraction = extract_subtitle_cues(data).unwrap();
        assert_eq!(extraction.tracks.len(), 1);
        assert!(extraction.skipped_tracks.is_empty());
        assert_eq!(extraction.dropped_cues, 0, "{:?}", extraction.warnings);
        assert!(!extraction.truncated);
        // ffmpeg converted the SRT <i> markup into tx3g styl
        // modifier atoms, which are stripped, not rendered.
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.5, Some(2.0), "Hello harbor"),
                (3.0, Some(4.5), "Second line\ntwo rows"),
                (5.0, Some(6.25), "Third cue"),
            ]
        );
    }

    #[test]
    fn ffmpeg_stpp_fixture_cues_extract() {
        // Generated on the VM with ffmpeg (-c:s ttml): one
        // stpp sample holding a whole TTML document whose
        // <p> begin/end carry the cue timing.
        let data = include_bytes!("../tests/fixtures/subs-stpp-ffmpeg.mp4");
        let info = parse_mp4(data).unwrap();
        assert_eq!(info.subtitle_tracks().next().unwrap().sample_entry, "stpp");
        let extraction = extract_subtitle_cues(data).unwrap();
        assert_eq!(extraction.dropped_cues, 0, "{:?}", extraction.warnings);
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.5, Some(2.0), "Hello harbor"),
                (3.0, Some(4.5), "Second line\ntwo rows"),
                (5.0, Some(6.25), "Third cue"),
            ]
        );
    }

    #[test]
    fn tx3g_styling_utf16_gaps_and_bad_samples() {
        // Styled sample: text + styl modifier box (stripped).
        let mut styled = tx3g_sample("Styled");
        styled.extend_from_slice(&bx(b"styl", &[0u8; 12]));
        // UTF-16BE with BOM.
        let mut utf16 = Vec::new();
        let text16: Vec<u8> = "Héllo"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        utf16.extend_from_slice(&((text16.len() + 2) as u16).to_be_bytes());
        utf16.extend_from_slice(&[0xFE, 0xFF]);
        utf16.extend_from_slice(&text16);
        // Malformed modifier tail: text kept, warning recorded.
        let mut bad_tail = tx3g_sample("Kept");
        bad_tail.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        // Invalid UTF-8 text: dropped.
        let invalid = vec![0u8, 2, 0xC3, 0x28];
        // Length prefix claiming past the sample: dropped.
        let bad_len = vec![0u8, 100, b'x'];
        let data = subtitle_mp4(
            b"tx3g",
            b"sbtl",
            1000,
            &[
                (1000, styled),
                (1000, tx3g_sample("")), // gap
                (1000, utf16),
                (1000, bad_tail),
                (1000, invalid),
                (1000, bad_len),
                (0, tx3g_sample("Instant")), // zero delta: end unknown
            ],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.0, Some(1.0), "Styled"),
                (2.0, Some(3.0), "Héllo"),
                (3.0, Some(4.0), "Kept"),
                (6.0, None, "Instant"),
            ]
        );
        assert_eq!(extraction.dropped_cues, 2);
        assert!(
            extraction
                .warnings
                .iter()
                .any(|w| w.contains("malformed modifier")),
            "{:?}",
            extraction.warnings
        );
        assert!(
            extraction
                .warnings
                .iter()
                .any(|w| w.contains("not valid UTF-8")),
            "{:?}",
            extraction.warnings
        );
    }

    /// Build a one-subtitle-track file with caller-supplied
    /// stbl children (given the mdat payload offset).
    fn subtitle_file(payload: &[u8], stbl: impl Fn(u32) -> Vec<Vec<u8>>) -> Vec<u8> {
        assemble_with_mdat(payload, |offset| {
            trak(
                tkhd(1, 10_000, 0, 0),
                mdhd(1000, 10_000, "eng"),
                hdlr(b"sbtl", "Subtitles"),
                stbl(offset),
            )
        })
    }

    #[test]
    fn chunk_mapping_co64_stsc_stz2_ctts() {
        // Three samples in two chunks (2 + 1) via co64, sizes
        // in stz2 (8-bit fields), first sample shifted +0.5 s
        // by a version-1 ctts.
        let samples = [tx3g_sample("One"), tx3g_sample("Two"), tx3g_sample("Three")];
        let payload: Vec<u8> = samples.concat();
        let sizes: Vec<u8> = samples.iter().map(|p| p.len() as u8).collect();
        let chunk2 = (samples[0].len() + samples[1].len()) as u64;
        let data = subtitle_file(&payload, |offset| {
            let mut stz2_body = vec![0u8, 0, 0, 8];
            stz2_body.extend_from_slice(&3u32.to_be_bytes());
            stz2_body.extend_from_slice(&sizes);
            vec![
                stsd(tx3g_entry()),
                stts(&[(3, 1000)]),
                ctts(&[(1, 500), (2, 0)], 1),
                stsc_runs(&[(1, 2, 1), (2, 1, 1)]),
                full_bx(b"stz2", 0, 0, &stz2_body),
                co64_list(&[offset as u64, offset as u64 + chunk2]),
            ]
        });
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.5, Some(1.5), "One"),
                (1.0, Some(2.0), "Two"),
                (2.0, Some(3.0), "Three"),
            ]
        );
    }

    #[test]
    fn edit_list_mapping_shifts_clips_repeats_and_scales() {
        let samples: Vec<(u32, Vec<u8>)> = ["A", "B", "C", "D"]
            .iter()
            .map(|t| (1000, tx3g_sample(t)))
            .collect();
        let payload: Vec<u8> = samples.iter().flat_map(|(_, p)| p.clone()).collect();
        let sizes: Vec<u32> = samples.iter().map(|(_, p)| p.len() as u32).collect();
        let build = |edits: Vec<u8>| {
            assemble_with_mdat(&payload, |offset| {
                trak_extra(
                    tkhd(1, 10_000, 0, 0),
                    mdhd(1000, 4000, "eng"),
                    hdlr(b"sbtl", "Subtitles"),
                    vec![
                        stsd(tx3g_entry()),
                        stts(&[(4, 1000)]),
                        stsc_runs(&[(1, 4, 1)]),
                        stsz_list(&sizes),
                        stco(offset),
                    ],
                    vec![bx(b"edts", &edits)],
                )
            })
        };
        // Empty edit 0.5 s, then media 1-3 s (B, C), then a
        // repeat of media 0-1 s (A). D is edited out.
        let data = build(elst(&[(500, -1, 0), (2000, 1000, 1), (1000, 0, 1)]));
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.5, Some(1.5), "B"),
                (1.5, Some(2.5), "C"),
                (2.5, Some(3.5), "A"),
            ]
        );
        // Rate 2: one presentation second covers A and B.
        let data = build(elst(&[(1000, 0, 2)]));
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![(0.0, Some(0.5), "A"), (0.5, Some(1.0), "B")]
        );
        // Dwell (rate 0): not modelled, warned, no cues.
        let data = build(elst(&[(1000, 0, 0)]));
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.tracks[0].cues.is_empty());
        assert!(
            extraction.warnings.iter().any(|w| w.contains("dwell")),
            "{:?}",
            extraction.warnings
        );
    }

    #[test]
    fn wvtt_and_stpp_samples_extract() {
        let vttc = |payl: &str| {
            bx(
                b"vttc",
                &[
                    bx(b"iden", b"cue-1"),
                    bx(b"sttg", b"align:start"),
                    bx(b"payl", payl.as_bytes()),
                ]
                .concat(),
            )
        };
        let malformed = {
            let mut sample = 0xFFFF_FFFFu32.to_be_bytes().to_vec();
            sample.extend_from_slice(b"vttc");
            sample
        };
        let data = subtitle_mp4(
            b"wvtt",
            b"sbtl",
            1000,
            &[
                (2000, vttc("Hello <i>wvtt</i>")),
                (1000, bx(b"vtte", &[])),
                (2000, vttc("Second\nrow")),
                (1000, malformed),
            ],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.0, Some(2.0), "Hello <i>wvtt</i>"),
                (3.0, Some(5.0), "Second\nrow"),
            ]
        );
        assert_eq!(extraction.dropped_cues, 1);

        // stpp: one TTML document sample with timed <p>s
        // (clock form, offset+dur, untimed) plus a namespaced
        // paragraph, span/br markup and entities.
        let ttml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <tt xmlns=\"http://www.w3.org/ns/ttml\" xmlns:tt=\"http://www.w3.org/ns/ttml\">\
            <body><div>\
            <p begin=\"00:00:00.500\" end=\"00:00:02.000\">Hello &amp; <span>harbor</span></p>\
            <tt:p begin=\"3s\" dur=\"1500ms\">Second<br/>two rows</tt:p>\
            <p>Untimed &lt;cue&gt;</p>\
            <p begin=\"8s\" end=\"9s\">   </p>\
            </div></body></tt>";
        let data = subtitle_mp4(
            b"stpp",
            b"sbtl",
            1000,
            &[(10_000, ttml.as_bytes().to_vec())],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(
            cue_texts(&extraction),
            vec![
                (0.0, Some(10.0), "Untimed <cue>"),
                (0.5, Some(2.0), "Hello & harbor"),
                (3.0, Some(4.5), "Second\ntwo rows"),
            ]
        );
    }

    #[test]
    fn unsupported_duplicate_and_zero_timescale_skip() {
        for (entry, needle) in [(b"sbtl" as &[u8; 4], "generic"), (b"subt", "generic")] {
            let data = subtitle_mp4(entry, b"sbtl", 1000, &[(1000, tx3g_sample("X"))]);
            let extraction = extract_subtitle_cues(&data).unwrap();
            assert!(extraction.tracks.is_empty(), "{entry:?}");
            assert_eq!(extraction.skipped_tracks.len(), 1);
            assert!(
                extraction.skipped_tracks[0].reason.contains(needle),
                "{}",
                extraction.skipped_tracks[0].reason
            );
        }
        // Fragmented (mvex present) with an empty sample table.
        let fragmented = {
            let trak = trak(
                tkhd(1, 10_000, 0, 0),
                mdhd(1000, 10_000, "eng"),
                hdlr(b"sbtl", "Subtitles"),
                vec![stsd(tx3g_entry()), stts(&[]), stsz_list(&[])],
            );
            let moov = bx(
                b"moov",
                &[mvhd(1000, 10_000), trak, bx(b"mvex", &[])].concat(),
            );
            let mut ftyp_body = b"isom".to_vec();
            ftyp_body.extend_from_slice(&512u32.to_be_bytes());
            ftyp_body.extend_from_slice(b"isomiso6");
            [bx(b"ftyp", &ftyp_body), moov].concat()
        };
        // An init segment with no fragments yet: a
        // supported track with zero cues, not a skip.
        let extraction = extract_subtitle_cues(&fragmented).unwrap();
        assert_eq!(extraction.tracks.len(), 1);
        assert!(extraction.tracks[0].cues.is_empty());
        assert!(extraction.skipped_tracks.is_empty());
        // Zero timescale.
        let data = subtitle_mp4(b"tx3g", b"sbtl", 0, &[(1000, tx3g_sample("X"))]);
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.tracks.is_empty());
        assert!(
            extraction.skipped_tracks[0].reason.contains("timescale"),
            "{}",
            extraction.skipped_tracks[0].reason
        );
        // Duplicate track id: first extracts, second skips.
        let payload = tx3g_sample("One");
        let sizes = vec![payload.len() as u32];
        let data = assemble_with_mdat(&payload, |offset| {
            let make = || {
                trak(
                    tkhd(1, 1000, 0, 0),
                    mdhd(1000, 1000, "eng"),
                    hdlr(b"sbtl", "Subtitles"),
                    vec![
                        stsd(tx3g_entry()),
                        stts(&[(1, 1000)]),
                        stsc_runs(&[(1, 1, 1)]),
                        stsz_list(&sizes),
                        stco(offset),
                    ],
                )
            };
            [make(), make()].concat()
        });
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(extraction.tracks.len(), 1);
        assert_eq!(extraction.skipped_tracks.len(), 1);
        assert!(
            extraction.skipped_tracks[0].reason.contains("duplicate"),
            "{}",
            extraction.skipped_tracks[0].reason
        );
        // Chapter tracks are neither extracted nor skipped.
        let extraction = extract_subtitle_cues(&sample_mp4()).unwrap();
        assert_eq!(extraction.tracks.len(), 1);
        assert_eq!(extraction.tracks[0].track_id, 3);
        assert!(extraction.skipped_tracks.is_empty());
    }

    #[test]
    fn fragmented_tx3g_moof_trun_extracts() {
        // Init segment (empty sample table, trex defaults)
        // plus two moof/mdat segments. Segment 1 states
        // tfdt and per-sample trun fields; segment 2 has no
        // tfdt (the decode clock continues) and takes its
        // duration/size from tfhd defaults.
        let hello = tx3g_sample("Hello");
        let gap = tx3g_sample("");
        let payload1 = [hello.clone(), gap.clone()].concat();
        let segment1 = moof_mdat(&payload1, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, None, None, true),
                tfdt(1000, 1),
                trun(
                    0,
                    Some(data_offset as i32),
                    &[
                        (Some(2000), Some(hello.len() as u32), None),
                        (Some(1000), Some(gap.len() as u32), None),
                    ],
                ),
            ])]
        });
        let again = tx3g_sample("Again");
        let segment2 = moof_mdat(&again, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(1500), Some(again.len() as u32), true),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let data = fragmented_file(
            vec![
                subtitle_trak_empty(1, b"tx3g", b"sbtl", 1000),
                mvex(vec![trex(1, 1, 0, 0)]),
            ],
            vec![segment1, segment2],
        );
        let info = parse_mp4(&data).unwrap();
        assert!(info.fragmented);
        assert_eq!(info.subtitle_tracks().next().unwrap().sample_count, 0);
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.skipped_tracks.is_empty(), "{extraction:?}");
        assert_eq!(extraction.dropped_cues, 0, "{:?}", extraction.warnings);
        assert_eq!(
            cue_texts(&extraction),
            vec![(1.0, Some(3.0), "Hello"), (4.0, Some(5.5), "Again")]
        );
        // No stated movie/track duration: the subtitle
        // samples' presentation end is the bound.
        assert_eq!(extraction.duration_secs, Some(5.5));
    }

    #[test]
    fn fragmented_implicit_base_and_continuation_trun() {
        // No default-base-is-moof anywhere: the first traf
        // (an unknown track 99) counts from the moof start,
        // the subtitle traf from the end of track 99's
        // data, and its second trun continues after the
        // first run with no data-offset of its own.
        let first = tx3g_sample("Implicit");
        let second = tx3g_sample("Next");
        let payload = [vec![0xAA; 4], first.clone(), second.clone()].concat();
        let segment = moof_mdat(&payload, |data_offset| {
            vec![
                traf(vec![
                    tfhd(99, None, None, Some(1000), Some(4), false),
                    tfdt(0, 0),
                    trun(0, Some(data_offset as i32), &[(None, None, None)]),
                ]),
                traf(vec![
                    tfhd(1, None, None, None, None, false),
                    tfdt(2000, 0),
                    trun(0, Some(0), &[(Some(1000), Some(first.len() as u32), None)]),
                    trun(0, None, &[(Some(1000), Some(second.len() as u32), None)]),
                ]),
            ]
        });
        let data = fragmented_file(
            vec![
                subtitle_trak_empty(1, b"tx3g", b"sbtl", 1000),
                mvex(vec![trex(1, 1, 0, 0), trex(99, 1, 0, 0)]),
            ],
            vec![segment],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(extraction.dropped_cues, 0, "{:?}", extraction.warnings);
        assert_eq!(
            cue_texts(&extraction),
            vec![(2.0, Some(3.0), "Implicit"), (3.0, Some(4.0), "Next")]
        );
    }

    #[test]
    fn fragmented_explicit_base_and_composition_offset() {
        // Explicit tfhd base-data-offset (absolute) with a
        // version-1 trun composition offset of -0.5 s.
        let sample = tx3g_sample("Shifted");
        let moov_children = vec![
            subtitle_trak_empty(1, b"tx3g", b"sbtl", 1000),
            mvex(vec![trex(1, 1, 0, 0)]),
        ];
        let build_segment = |base: u64| {
            moof_mdat(&sample, |_| {
                vec![traf(vec![
                    tfhd(1, Some(base), None, None, None, false),
                    tfdt(2000, 0),
                    trun(
                        1,
                        Some(0),
                        &[(Some(2000), Some(sample.len() as u32), Some(-500))],
                    ),
                ])]
            })
        };
        // Measure the payload's absolute offset in a first
        // pass (box lengths do not depend on the base).
        let probe = fragmented_file(moov_children.clone(), vec![build_segment(0)]);
        let payload_offset = (probe.len() - sample.len()) as u64;
        let data = fragmented_file(moov_children, vec![build_segment(payload_offset)]);
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(cue_texts(&extraction), vec![(1.5, Some(3.5), "Shifted")]);
    }

    #[test]
    fn fragmented_corrupt_trun_named_other_track_skipped() {
        let moov_children = || {
            vec![
                subtitle_trak_empty(1, b"tx3g", b"sbtl", 1000),
                mvex(vec![trex(1, 1, 0, 0)]),
            ]
        };
        // A trun in the subtitle track claiming samples
        // past its own box is refused by name.
        let mut bad_trun_body = 100u32.to_be_bytes().to_vec();
        bad_trun_body.extend_from_slice(&0i32.to_be_bytes());
        let bad_trun = full_bx(b"trun", 0, 0x00_0301, &bad_trun_body);
        let segment = moof_mdat(&tx3g_sample("X"), |_| {
            vec![traf(vec![
                tfhd(1, None, None, None, None, true),
                tfdt(0, 0),
                bad_trun.clone(),
            ])]
        });
        let data = fragmented_file(moov_children(), vec![segment]);
        match extract_subtitle_cues(&data) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains("trun"), "{m}"),
            other => panic!("expected trun error, got {other:?}"),
        }
        // The same corruption in a track that is not being
        // extracted is a warning; the subtitle segment
        // after it still extracts. A truncated trailing
        // moof is flagged, not fatal.
        let bad_segment = moof_mdat(&[0u8; 4], |_| {
            vec![traf(vec![
                tfhd(99, None, None, None, None, true),
                tfdt(0, 0),
                bad_trun.clone(),
            ])]
        });
        let good = tx3g_sample("Kept");
        let good_segment = moof_mdat(&good, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(1000), Some(good.len() as u32), true),
                tfdt(0, 0),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let mut data = fragmented_file(moov_children(), vec![bad_segment, good_segment]);
        data.extend_from_slice(&10_000u32.to_be_bytes());
        data.extend_from_slice(b"moof");
        data.extend_from_slice(&[0u8; 16]);
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(cue_texts(&extraction), vec![(0.0, Some(1.0), "Kept")]);
        assert!(extraction.truncated);
        assert!(
            extraction.warnings.iter().any(|w| w.contains("trun")),
            "{:?}",
            extraction.warnings
        );
    }

    #[test]
    fn clcp_c608_pop_on_extracts_from_sample_table() {
        // Handler clcp, entry c608: the real QuickTime
        // caption-track shape. Pairs spread evenly across
        // each sample (one pair per second here).
        let load = clcp_sample(&[
            (0x14, 0x20), // RCL
            (0x14, 0x70), // PAC row 15
            (b'H', b'i'),
            (b' ', b't'),
            (b'h', b'e'),
            (b'r', b'e'),
            (0x14, 0x2F), // EOC at 6 s
        ]);
        let erase = clcp_sample(&[(0x14, 0x2C), (0x80, 0x80)]); // EDM at 7 s
        let data = subtitle_mp4(b"c608", b"clcp", 1000, &[(7000, load), (2000, erase)]);
        let info = parse_mp4(&data).unwrap();
        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].kind, TrackKind::Subtitle);
        assert_eq!(subs[0].codec_label, "CEA-608 closed captions");
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.skipped_tracks.is_empty(), "{extraction:?}");
        assert_eq!(cue_texts(&extraction), vec![(6.0, Some(7.0), "Hi there")]);
    }

    #[test]
    fn clcp_cdt2_only_and_malformed_samples() {
        // cdt2-only sample (CC3) with an unknown atom
        // before it decodes; a sample with no caption atom
        // and a malformed atom walk are dropped + counted.
        let cdt2_pairs: Vec<u8> = [
            (0x15, 0x20), // RCL (field 2)
            (0x14, 0x70), // PAC row 15
            (b'C', b'C'),
            (b'3', 0x00),
            (0x15, 0x2F), // EOC
        ]
        .iter()
        .flat_map(|(a, b)| [*a, *b])
        .collect();
        let cdt2_sample = [bx(b"zzzz", &[1, 2, 3]), bx(b"cdt2", &cdt2_pairs)].concat();
        let no_caption = bx(b"zzzz", &[1, 2, 3]);
        let mut malformed = 10_000u32.to_be_bytes().to_vec();
        malformed.extend_from_slice(b"cdat");
        let data = subtitle_mp4(
            b"c608",
            b"clcp",
            1000,
            &[(5000, cdt2_sample), (1000, no_caption), (1000, malformed)],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        // EOC is the fifth pair of a 5 s sample: t=4, and
        // nothing erases it, so the end is unknown.
        assert_eq!(cue_texts(&extraction), vec![(4.0, None, "CC3")]);
        assert_eq!(extraction.dropped_cues, 2);
        assert!(
            extraction
                .warnings
                .iter()
                .any(|w| w.contains("no cdat/cdt2")),
            "{:?}",
            extraction.warnings
        );
    }

    #[test]
    fn clcp_fragmented_with_edit_shift() {
        // Fragmented c608 track with a 0.5 s empty edit:
        // the media-time caption (EOC 4 s, EDM 5 s) shifts
        // to 4.5-5.5 s in presentation time.
        let sample = clcp_sample(&[
            (0x14, 0x20),
            (0x14, 0x70),
            (b'F', b'r'),
            (b'a', b'g'),
            (0x14, 0x2F),
            (0x14, 0x2C),
        ]);
        let segment = moof_mdat(&sample, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(6000), Some(sample.len() as u32), true),
                tfdt(0, 0),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let data = fragmented_file(
            vec![
                subtitle_trak_empty_extra(
                    1,
                    b"c608",
                    b"clcp",
                    1000,
                    vec![bx(b"edts", &elst(&[(500, -1, 0), (10_000, 0, 1)]))],
                ),
                mvex(vec![trex(1, 1, 0, 0)]),
            ],
            vec![segment],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(cue_texts(&extraction), vec![(4.5, Some(5.5), "Frag")]);
    }

    #[test]
    fn c708_pop_on_extracts_from_sample_table() {
        // Handler clcp, entry c708: one ccdp CDP per sample.
        // The caption loads hidden in the first sample,
        // displays in the second (t=2) and hides in the
        // third (t=5).
        use crate::cea708::test_fixtures::define_window0;
        let mut load = define_window0(2, 32);
        load.extend([0x88, 0x01]); // CLW
        load.extend_from_slice(b"Hello 708");
        let data = subtitle_mp4(
            b"c708",
            b"clcp",
            1000,
            &[
                (2000, c708_sample(0, &load)),
                (3000, c708_sample(1, &[0x89, 0x01])), // DSW
                (2000, c708_sample(2, &[0x8A, 0x01])), // HDW
            ],
        );
        let info = parse_mp4(&data).unwrap();
        let subs: Vec<_> = info.subtitle_tracks().collect();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].codec_label, "CEA-708 closed captions");
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.skipped_tracks.is_empty(), "{extraction:?}");
        assert_eq!(cue_texts(&extraction), vec![(2.0, Some(5.0), "Hello 708")]);
    }

    #[test]
    fn c708_bare_payloads_and_malformed_samples() {
        use crate::cea708::test_fixtures::{a53, cdp, define_window0, stream_triplets};
        // A bare CDP sample (no ccdp atom), a bare A/53
        // cc_data sample displaying it, then a sample with
        // no caption data and a corrupt CDP: both dropped
        // and counted, the caption stays open-ended.
        let mut load = define_window0(1, 32);
        load.extend_from_slice(b"Bare");
        let bare_cdp = cdp(&stream_triplets(0, 1, &load));
        let bare_a53 = a53(&stream_triplets(1, 1, &[0x89, 0x01]));
        let no_caption = bx(b"zzzz", &[1, 2, 3]);
        let mut corrupt = cdp(&stream_triplets(2, 1, &[0x8A, 0x01]));
        corrupt[9] ^= 0xFF; // break the checksum
        let data = subtitle_mp4(
            b"c708",
            b"clcp",
            1000,
            &[
                (1000, bare_cdp),
                (1000, bare_a53),
                (1000, no_caption),
                (1000, bx(b"ccdp", &corrupt)),
            ],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(cue_texts(&extraction), vec![(1.0, None, "Bare")]);
        assert_eq!(extraction.dropped_cues, 2);
        assert!(
            extraction.warnings.iter().any(|w| w.contains("ccdp")),
            "{:?}",
            extraction.warnings
        );
    }

    #[test]
    fn c708_fragmented_with_edit_shift() {
        // Fragmented c708 track with a 0.5 s empty edit:
        // the media-time caption (DSW 4 s, HDW 5 s in one
        // sample's two ccdp atoms) shifts to 4.5-5.5 s.
        use crate::cea708::test_fixtures::define_window0;
        let mut load = define_window0(1, 32);
        load.extend_from_slice(b"Frag708");
        load.extend([0x89, 0x01]);
        let sample = [c708_sample(0, &load), c708_sample(1, &[0x8A, 0x01])].concat();
        // Two ccdp atoms spread across the 2 s sample from
        // media t=3: DSW at 3, HDW at 4; the empty edit
        // shifts both by 0.5 s. The tfdt starts at 3 s.
        let segment = moof_mdat(&sample, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(2000), Some(sample.len() as u32), true),
                tfdt(3000, 0),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let data = fragmented_file(
            vec![
                subtitle_trak_empty_extra(
                    1,
                    b"c708",
                    b"clcp",
                    1000,
                    vec![bx(b"edts", &elst(&[(500, -1, 0), (10_000, 0, 1)]))],
                ),
                mvex(vec![trex(1, 1, 0, 0)]),
            ],
            vec![segment],
        );
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(cue_texts(&extraction), vec![(3.5, Some(4.5), "Frag708")]);
    }

    #[test]
    fn corrupt_sample_tables_are_named() {
        let payload = [tx3g_sample("One"), tx3g_sample("Two")].concat();
        let sizes = vec![5u32, 5];
        let valid = |offset: u32| {
            vec![
                stsd(tx3g_entry()),
                stts(&[(2, 1000)]),
                stsc_runs(&[(1, 2, 1)]),
                stsz_list(&sizes),
                stco(offset),
            ]
        };
        let expect = |data: &[u8], needle: &str| match extract_subtitle_cues(data) {
            Err(Mp4Error::Invalid(m)) => assert!(m.contains(needle), "want {needle}: {m}"),
            other => panic!("expected {needle} error, got {other:?}"),
        };
        // Sanity: the valid layout extracts.
        assert_eq!(
            extract_subtitle_cues(&subtitle_file(&payload, valid))
                .unwrap()
                .total_cues(),
            2
        );
        // stts / ctts totals disagree with stsz.
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c[1] = stts(&[(1, 1000)]);
                c
            }),
            "stts",
        );
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c.push(ctts(&[(1, 0)], 0));
                c
            }),
            "ctts",
        );
        // Missing tables.
        for (drop_idx, needle) in [(1usize, "stts"), (2, "stsc"), (4, "stco")] {
            expect(
                &subtitle_file(&payload, |o| {
                    let mut c = valid(o);
                    c.remove(drop_idx);
                    c
                }),
                needle,
            );
        }
        // Duplicate tables, incl. stco + co64 together.
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c.push(stts(&[(2, 1000)]));
                c
            }),
            "stts: duplicate",
        );
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c.push(co64_list(&[o as u64]));
                c
            }),
            "stco/co64: duplicate",
        );
        // Bad stsc runs.
        for (runs, needle) in [
            (vec![(2, 2, 1)], "stsc"),
            (vec![(1, 0, 1)], "zero samples per chunk"),
            (vec![(1, 2, 0)], "sample description 0"),
            (vec![(1, 2, 2)], "sample description 2"),
            (vec![(1, 1, 1), (1, 1, 1)], "must increase"),
            (vec![(1, 2, 1), (3, 1, 1)], "stsc: entry starts at chunk 3"),
            (vec![(1, 1, 1)], "chunks hold 1 samples"),
        ] {
            expect(
                &subtitle_file(&payload, |o| {
                    let mut c = valid(o);
                    c[2] = stsc_runs(&runs);
                    c
                }),
                needle,
            );
        }
        // Trailing empty chunk.
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c[4] = stco_list(&[o, o + 5]);
                c
            }),
            "trailing chunks",
        );
        // Unsupported table version.
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                let mut body = 1u32.to_be_bytes().to_vec();
                body.extend_from_slice(&2u32.to_be_bytes());
                body.extend_from_slice(&1000u32.to_be_bytes());
                c[1] = full_bx(b"stts", 1, 0, &body);
                c
            }),
            "stts: unsupported version 1",
        );
        // Sample count over the extraction cap.
        expect(
            &subtitle_file(&payload, |o| {
                let mut c = valid(o);
                c[3] = stsz_const(5, 2_000_000);
                c
            }),
            "stsz: 2000000 subtitle samples",
        );
        // Edit list with media_time below -1.
        let data = assemble_with_mdat(&payload, |offset| {
            trak_extra(
                tkhd(1, 10_000, 0, 0),
                mdhd(1000, 2000, "eng"),
                hdlr(b"sbtl", "Subtitles"),
                valid(offset),
                vec![bx(b"edts", &elst(&[(1000, -2, 1)]))],
            )
        });
        expect(&data, "elst: entry 0 media_time -2");
    }

    #[test]
    fn truncated_sample_bytes_flagged_not_fatal() {
        let data = subtitle_mp4(
            b"tx3g",
            b"sbtl",
            1000,
            &[
                (1000, tx3g_sample("One")),
                (1000, tx3g_sample("Two")),
                (1000, tx3g_sample("Three")),
            ],
        );
        // Cut inside the last sample (moov precedes mdat).
        let cut = &data[..data.len() - 3];
        let extraction = extract_subtitle_cues(cut).unwrap();
        assert!(extraction.truncated);
        assert_eq!(extraction.dropped_cues, 1);
        assert_eq!(
            cue_texts(&extraction),
            vec![(0.0, Some(1.0), "One"), (1.0, Some(2.0), "Two")]
        );
        // A chunk offset far past EOF behaves the same way:
        // flagged and dropped, never read as other bytes.
        let payload = tx3g_sample("One");
        let data = subtitle_file(&payload, |_| {
            vec![
                stsd(tx3g_entry()),
                stts(&[(1, 1000)]),
                stsc_runs(&[(1, 1, 1)]),
                stsz_list(&[5]),
                stco(0xFFFF_FFF0),
            ]
        });
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert!(extraction.truncated);
        assert_eq!(extraction.dropped_cues, 1);
        assert!(extraction.tracks[0].cues.is_empty());
    }

    #[test]
    fn extraction_never_panics_on_mutated_fixture() {
        let good = include_bytes!("../tests/fixtures/subs-movtext-ffmpeg.mp4");
        for cut in 0..good.len() {
            let _ = extract_subtitle_cues(&good[..cut]);
        }
        let mut state = 0x9E37_79B9u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..2000 {
            let mut mutated = good.to_vec();
            for _ in 0..4 {
                let at = (next() as usize) % mutated.len();
                mutated[at] = next() as u8;
            }
            let _ = extract_subtitle_cues(&mutated);
        }
        // Same treatment for a fragmented CEA-608 file:
        // moof/traf/trun and cdat atom walks must refuse or
        // skip corruption, never panic.
        let sample = clcp_sample(&[
            (0x14, 0x20),
            (0x14, 0x70),
            (b'H', b'i'),
            (0x14, 0x2F),
            (0x14, 0x2C),
        ]);
        let segment = moof_mdat(&sample, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(5000), Some(sample.len() as u32), true),
                tfdt(0, 0),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let fragmented = fragmented_file(
            vec![
                subtitle_trak_empty(1, b"c608", b"clcp", 1000),
                mvex(vec![trex(1, 1, 0, 0)]),
            ],
            vec![segment],
        );
        for cut in 0..fragmented.len() {
            let _ = extract_subtitle_cues(&fragmented[..cut]);
        }
        for _ in 0..2000 {
            let mut mutated = fragmented.clone();
            for _ in 0..4 {
                let at = (next() as usize) % mutated.len();
                mutated[at] = next() as u8;
            }
            let _ = extract_subtitle_cues(&mutated);
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::test_fixtures::*;
    use super::*;

    #[test]
    fn proof3_subtitle_cue_flood_is_capped_and_signalled() {
        // One past the aggregate cue cap: retained cues are
        // capped, the excess dropped + counted + warned,
        // never silently presented as the whole track.
        let samples: Vec<(u32, Vec<u8>)> = (0..=MAX_SUBTITLE_CUES)
            .map(|_| (1, tx3g_sample("x")))
            .collect();
        let data = subtitle_mp4(b"tx3g", b"sbtl", 1000, &samples);
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(extraction.total_cues(), MAX_SUBTITLE_CUES);
        assert!(extraction.cues_truncated);
        assert!(extraction.dropped_cues > 0);
        assert!(
            extraction.warnings.iter().any(|w| w.contains("cap")),
            "warnings: {:?}",
            extraction.warnings
        );
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::test_fixtures::*;
    use super::*;

    fn subtitle_trak(stbl_children: Vec<Vec<u8>>, extra: Vec<Vec<u8>>) -> Vec<u8> {
        trak_extra(
            tkhd(1, 10_000, 0, 0),
            mdhd(1000, 10_000, "eng"),
            hdlr(b"sbtl", "Subtitles"),
            stbl_children,
            extra,
        )
    }

    #[test]
    fn proof8_stsc_many_runs_layout_exact() {
        // One stsc run per chunk: the covering-run lookup
        // must advance a pointer, not rescan every run for
        // every chunk (60k x 60k/2 comparisons pre-fix).
        const N: u32 = 60_000;
        let sample = tx3g_sample("x");
        let runs: Vec<(u32, u32, u32)> = (1..=N).map(|i| (i, 1, 1)).collect();
        let data = assemble_with_mdat(&sample, |offset| {
            subtitle_trak(
                vec![
                    stsd(tx3g_entry()),
                    stts(&[(N, 1)]),
                    stsc_runs(&runs),
                    stsz_const(sample.len() as u32, N),
                    stco_list(&vec![offset; N as usize]),
                ],
                Vec::new(),
            )
        });
        let extraction = extract_subtitle_cues(&data).unwrap();
        assert_eq!(extraction.total_cues(), N as usize);
        assert!(!extraction.cues_truncated);
    }

    #[test]
    fn proof8_elst_flood_refused() {
        // Edit segments are mapped per sample; an unbounded
        // elst is a samples x edits amplifier. Real edit
        // lists are a handful of segments.
        let sample = tx3g_sample("hi");
        let edits: Vec<(u32, i32, i16)> = (0..20_000).map(|_| (1, 0, 1)).collect();
        let edts = bx(b"edts", &elst(&edits));
        let data = assemble_with_mdat(&sample, |offset| {
            subtitle_trak(
                vec![
                    stsd(tx3g_entry()),
                    stts(&[(1, 1000)]),
                    stsc_runs(&[(1, 1, 1)]),
                    stsz_list(&[sample.len() as u32]),
                    stco(offset),
                ],
                vec![edts.clone()],
            )
        });
        match extract_subtitle_cues(&data) {
            Err(e) => assert!(e.to_string().contains("elst"), "{e}"),
            Ok(x) => panic!("expected elst cap refusal, got {} cues", x.total_cues()),
        }
    }

    #[test]
    fn proof8_duplicate_mdia_tables_not_merged() {
        // Sample tables split across two mdia/minf/stbl
        // trees must not merge into a Franken-track.
        let sample = tx3g_sample("hi");
        let data = assemble_with_mdat(&sample, |offset| {
            let mdia = |stbl_children: Vec<Vec<u8>>| {
                bx(
                    b"mdia",
                    &[
                        mdhd(1000, 10_000, "eng"),
                        hdlr(b"sbtl", "Subtitles"),
                        bx(b"minf", &bx(b"stbl", &stbl_children.concat())),
                    ]
                    .concat(),
                )
            };
            bx(
                b"trak",
                &[
                    tkhd(1, 10_000, 0, 0),
                    mdia(vec![stsd(tx3g_entry()), stts(&[(1, 1000)])]),
                    mdia(vec![
                        stsc_runs(&[(1, 1, 1)]),
                        stsz_list(&[sample.len() as u32]),
                        stco(offset),
                    ]),
                ]
                .concat(),
            )
        });
        match extract_subtitle_cues(&data) {
            Err(e) => assert!(e.to_string().contains("duplicate"), "{e}"),
            Ok(x) => panic!(
                "expected duplicate mdia refusal, got {} cues",
                x.total_cues()
            ),
        }
    }

    #[test]
    fn proof8_duplicate_tkhd_first_wins_warned() {
        let sample = tx3g_sample("hi");
        let data = assemble_with_mdat(&sample, |offset| {
            subtitle_trak(
                vec![
                    stsd(tx3g_entry()),
                    stts(&[(1, 1000)]),
                    stsc_runs(&[(1, 1, 1)]),
                    stsz_list(&[sample.len() as u32]),
                    stco(offset),
                ],
                vec![tkhd(99, 10_000, 0, 0)],
            )
        });
        let info = parse_mp4(&data).unwrap();
        assert_eq!(info.tracks[0].id, 1, "second tkhd must not overwrite");
        assert!(
            info.warnings.iter().any(|w| w.contains("duplicate tkhd")),
            "warnings: {:?}",
            info.warnings
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::test_fixtures::*;
    use super::*;
    #[test]
    fn proof34_nested_wave_depth_capped() {
        let mut nested = Vec::new();
        for _ in 0..200 {
            nested = bx(b"wave", &nested);
        }
        let mut body = vec![0u8; 28];
        body[16..18].copy_from_slice(&2u16.to_be_bytes());
        body[18..20].copy_from_slice(&16u16.to_be_bytes());
        body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes());
        body.extend_from_slice(&nested);
        let entry = bx(b"mp4a", &body);
        let trak = trak(
            tkhd(1, 1000, 0, 0),
            mdhd(44100, 44100, "eng"),
            hdlr(b"soun", "SoundHandler"),
            vec![stsd(entry)],
        );
        let mut ftyp_body = b"isom".to_vec();
        ftyp_body.extend_from_slice(&512u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"isomiso2mp41");
        let data = [
            bx(b"ftyp", &ftyp_body),
            bx(b"moov", &[mvhd(1000, 1000), trak].concat()),
        ]
        .concat();
        assert!(parse_mp4(&data).is_err(), "200-deep wave accepted");
    }
    #[test]
    fn proof34_alac_cues_every_tiny_interval() {
        let index = index_alac_frames(&sample_alac_m4a()).unwrap();
        let cues = index.cues_every(1e-12);
        assert_eq!(cues.len(), 3);
        assert_eq!(cues[2].frame_index, 2);
    }

    // ---- proof223d seeded helpers ----
    fn covr_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, b'J', b'F'];
        out.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8]);
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out
    }
    fn covr_png(w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&[8, 2, 0, 0, 0]);
        out
    }
    fn covr_gif(w: u16, h: u16) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&w.to_le_bytes());
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        out
    }
    /// M4A with the given ilst items and nothing else
    /// metadata-shaped.
    fn m4a_with_ilst(items: Vec<Vec<u8>>) -> Vec<u8> {
        let ilst = bx(b"ilst", &items.concat());
        let meta = full_bx(b"meta", 0, 0, &ilst);
        let udta = bx(b"udta", &meta);
        let trak = trak(
            tkhd(1, 1000, 0, 0),
            mdhd(44100, 44100, "eng"),
            hdlr(b"soun", "SoundHandler"),
            vec![stsd(mp4a_entry())],
        );
        let mut ftyp_body = b"M4A ".to_vec();
        ftyp_body.extend_from_slice(&0u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"M4A mp42isom");
        [
            bx(b"ftyp", &ftyp_body),
            bx(b"moov", &[mvhd(1000, 1000), trak, udta].concat()),
            bx(b"mdat", &[0u8; 16]),
        ]
        .concat()
    }
    fn covr_item(indicator: u32, bytes: &[u8]) -> Vec<u8> {
        bx(b"covr", &data_atom(indicator, bytes))
    }

    #[test]
    fn proof223d_covr_indicators_beyond_jpeg_png() {
        // GIF/BMP/WebP/HEIC covr art (indicators other than
        // 13/14, incl. reserved 0 written by real muxers) is
        // cover art with its sniffed mime, not skipped.
        let gif = covr_gif(8, 8);
        for indicator in [0u32, 12, 27] {
            let info = parse_mp4(&m4a_with_ilst(vec![covr_item(indicator, &gif)])).unwrap();
            let cover = info
                .metadata
                .cover
                .unwrap_or_else(|| panic!("GIF covr indicator {indicator} skipped"));
            assert_eq!(cover.mime, "image/gif", "indicator {indicator}");
            assert_eq!(cover.bytes, gif);
        }
        // Reserved indicator carrying JPEG, and a lying
        // indicator (13=JPEG over PNG bytes): the sniffed
        // type is reported, never the claimed one.
        let info = parse_mp4(&m4a_with_ilst(vec![covr_item(0, &covr_jpeg(8, 8))])).unwrap();
        assert_eq!(info.metadata.cover.expect("covr 0/JPEG").mime, "image/jpeg");
        let info = parse_mp4(&m4a_with_ilst(vec![covr_item(13, &covr_png(8, 8))])).unwrap();
        assert_eq!(info.metadata.cover.expect("covr 13/PNG").mime, "image/png");
        // A text/numeric indicator is not image data however
        // image-shaped the bytes look, and non-image bytes
        // under an image indicator are not cover art.
        for indicator in [1u32, 2, 21] {
            let info =
                parse_mp4(&m4a_with_ilst(vec![covr_item(indicator, &covr_jpeg(8, 8))])).unwrap();
            assert!(info.metadata.cover.is_none(), "indicator {indicator}");
        }
        let info = parse_mp4(&m4a_with_ilst(vec![covr_item(13, b"not an image")])).unwrap();
        assert!(info.metadata.cover.is_none());
    }

    #[test]
    fn proof223d_covr_bomb_or_ambiguous_never_shadows() {
        // A dimension-bomb first covr must not shadow a valid
        // second covr (the bomb is refused at parse, where
        // the choice between covr items is made).
        let items = vec![
            covr_item(14, &covr_png(100000, 100000)),
            covr_item(13, &covr_jpeg(8, 8)),
        ];
        let info = parse_mp4(&m4a_with_ilst(items)).unwrap();
        assert_eq!(
            info.metadata.cover.expect("valid second covr").mime,
            "image/jpeg"
        );
        // Alone, the bomb is no cover at all.
        let info = parse_mp4(&m4a_with_ilst(vec![covr_item(
            14,
            &covr_png(100000, 100000),
        )]))
        .unwrap();
        assert!(info.metadata.cover.is_none(), "covr bomb alone");
        // A covr item with two data boxes is ambiguous: it
        // is skipped whole (not last-wins), and a clean
        // later covr still wins.
        let ambiguous = bx(
            b"covr",
            &[
                data_atom(13, &covr_jpeg(8, 8)),
                data_atom(14, &covr_png(8, 8)),
            ]
            .concat(),
        );
        let info = parse_mp4(&m4a_with_ilst(vec![ambiguous.clone()])).unwrap();
        assert!(info.metadata.cover.is_none(), "ambiguous covr alone");
        let info = parse_mp4(&m4a_with_ilst(vec![
            ambiguous,
            covr_item(13, &covr_jpeg(9, 9)),
        ]))
        .unwrap();
        assert_eq!(
            info.metadata
                .cover
                .expect("clean covr after ambiguous")
                .bytes,
            covr_jpeg(9, 9)
        );
    }
}
