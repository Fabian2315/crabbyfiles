//! Subtitle track model: sidecar discovery, SRT/WebVTT/ASS cue
//! parsing, embedded Matroska/WebM cue extraction, and track
//! selection. Embedded Matroska/WebM subtitle tracks are
//! listed from the container probe ([`crate::matroska`]) with
//! language/forced/HI flags, and text-codec cues
//! (`S_TEXT/UTF8`, `S_TEXT/ASS`/`S_TEXT/SSA`, legacy
//! `S_ASS`/`S_SSA`) are extracted from Clusters into a
//! [`CueSheet`] by [`load_embedded_cues`]; unsupported embedded
//! codecs (bitmap PGS/VobSub/DVB, WebVTT-in-Matroska) are
//! labeled as not extracted and yield no cue sheet. Embedded
//! MP4/M4A text/subtitle tracks are listed from the
//! [`crate::mp4`] probe with language flags, and
//! `tx3g`/`text`/`wvtt`/`stpp` plus CEA-608 (`c608`/`clcp`)
//! and CEA-708 (`c708`) caption cues are extracted from the
//! sample tables and from fragmented-MP4 `moof` samples by
//! [`load_embedded_cues`]; other entries (generic
//! `sbtl`/`subt`, ...) are labeled as not extracted and
//! yield no sheet. Matroska defines no CEA-708 subtitle
//! CodecID, so CEA-708 carriage is MP4/MOV-only here.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubtitleFormat {
    Srt,
    WebVtt,
    Ass,
    Embedded,
}

impl SubtitleFormat {
    pub fn label(self) -> &'static str {
        match self {
            SubtitleFormat::Srt => "SRT",
            SubtitleFormat::WebVtt => "WebVTT",
            SubtitleFormat::Ass => "ASS",
            SubtitleFormat::Embedded => "Embedded",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SubtitleTrack {
    /// BCP-47-ish code when known ("en", "es", "pt-BR"), else empty.
    pub language: String,
    /// Human label for menus, e.g. "English (SRT)".
    pub label: String,
    pub format: SubtitleFormat,
    /// Sidecar file, or `None` for an embedded stream.
    pub path: Option<PathBuf>,
    /// Container track number/id for an embedded stream
    /// (Matroska track number, MP4 track id), `None` for a
    /// sidecar. Paired with the media file path at load
    /// time ([`load_embedded_cues`]).
    pub embedded_track: Option<u64>,
    pub forced: bool,
    pub hearing_impaired: bool,
}

impl SubtitleTrack {
    pub fn sidecar(path: PathBuf) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        let format = match ext.as_str() {
            "srt" => SubtitleFormat::Srt,
            "vtt" => SubtitleFormat::WebVtt,
            "ass" | "ssa" => SubtitleFormat::Ass,
            _ => return None,
        };
        let stem = path.file_stem()?.to_string_lossy().into_owned();
        let (language, forced, hi) = parse_sidecar_suffix(&stem);
        let label = if language.is_empty() {
            format!("Subtitles ({})", format.label())
        } else {
            format!("{} ({})", language_name(&language), format.label())
        };
        Some(Self {
            language,
            label,
            format,
            path: Some(path),
            embedded_track: None,
            forced,
            hearing_impaired: hi,
        })
    }
}

/// `movie.en.forced`, `movie.pt-BR`, `movie.eng.hi` -> language + flags.
/// Only the trailing dot-segments are inspected, and only short
/// alphabetic ones count as a language code.
fn parse_sidecar_suffix(stem: &str) -> (String, bool, bool) {
    let mut language = String::new();
    let mut forced = false;
    let mut hi = false;
    for part in stem.rsplit('.').take(3) {
        let lower = part.to_ascii_lowercase();
        match lower.as_str() {
            "forced" => forced = true,
            "hi" | "sdh" | "cc" => hi = true,
            _ => {
                if language.is_empty() && is_language_code(part) {
                    language = part.to_string();
                } else {
                    break;
                }
            }
        }
    }
    (language, forced, hi)
}

fn is_language_code(s: &str) -> bool {
    // "en", "eng", "pt-BR", "zh-Hans"
    let mut parts = s.split('-');
    let primary = parts.next().unwrap_or("");
    (2..=3).contains(&primary.len())
        && primary.chars().all(|c| c.is_ascii_alphabetic())
        && parts.all(|p| (2..=4).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphabetic()))
}

pub fn language_name(code: &str) -> String {
    let primary = code.split('-').next().unwrap_or(code).to_ascii_lowercase();
    let name = match primary.as_str() {
        "en" | "eng" => "English",
        "es" | "spa" => "Spanish",
        "fr" | "fra" | "fre" => "French",
        "de" | "deu" | "ger" => "German",
        "pt" | "por" => "Portuguese",
        "it" | "ita" => "Italian",
        "hi" | "hin" => "Hindi",
        "ja" | "jpn" => "Japanese",
        "ko" | "kor" => "Korean",
        "zh" | "zho" | "chi" => "Chinese",
        "ar" | "ara" => "Arabic",
        "ru" | "rus" => "Russian",
        _ => return code.to_string(),
    };
    if code.contains('-') {
        format!("{name} ({code})")
    } else {
        name.to_string()
    }
}

/// Find sidecars for a media file in its directory: same stem, or
/// stem + `.lang[.forced|.hi]`, with a subtitle extension.
pub fn discover_sidecars(media_path: &Path) -> Vec<SubtitleTrack> {
    let Some(dir) = media_path.parent() else {
        return Vec::new();
    };
    let Some(stem) = media_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten().take(MAX_SIDECAR_SCAN_ENTRIES) {
            if out.len() >= MAX_SIDECAR_TRACKS {
                break;
            }
            // A planted sidecar symlink must not pull an
            // arbitrary file into the cue display; real
            // sidecars are regular files in the media folder.
            match entry.file_type() {
                Ok(t) if t.is_file() => {}
                _ => continue,
            }
            let path = entry.path();
            let Some(file_stem) = path.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            let matches = file_stem == stem
                || file_stem
                    .strip_prefix(&stem)
                    .map(|rest| rest.starts_with('.'))
                    .unwrap_or(false);
            if matches {
                if let Some(track) = SubtitleTrack::sidecar(path) {
                    out.push(track);
                }
            }
        }
    }
    // Plain sidecar first, then by language; forced tracks last.
    out.sort_by(|a, b| {
        (a.forced, a.language.clone(), a.label.clone()).cmp(&(
            b.forced,
            b.language.clone(),
            b.label.clone(),
        ))
    });
    out
}

/// Embedded subtitle tracks declared by a Matroska/WebM
/// container probe, in track order. These tracks have
/// `path: None` and carry their Matroska track number in
/// `embedded_track`; [`load_embedded_cues`] extracts their
/// cues from the media file. Tracks whose codec is not
/// extracted say so in their label.
pub fn embedded_from_matroska(info: &crate::matroska::MatroskaInfo) -> Vec<SubtitleTrack> {
    info.subtitle_tracks()
        .map(|track| {
            let language = track
                .language_bcp47
                .clone()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| track.language.clone());
            let base = match track.name.as_deref().filter(|n| !n.is_empty()) {
                Some(name) => name.to_string(),
                None if !language.is_empty() => language_name(&language),
                None => "Subtitles".to_string(),
            };
            let label = if crate::matroska::embedded_subtitle_codec_supported(&track.codec_id) {
                format!("{base} (embedded, {})", track.codec_label())
            } else {
                format!(
                    "{base} (embedded, {}, cues not extracted)",
                    track.codec_label()
                )
            };
            SubtitleTrack {
                language,
                label,
                format: SubtitleFormat::Embedded,
                path: None,
                embedded_track: Some(track.number),
                forced: track.forced,
                hearing_impaired: track.hearing_impaired,
            }
        })
        .collect()
}

/// Embedded subtitle tracks declared by an MP4/M4A
/// container probe, in track order. Tracks whose sample
/// entry extracts (`tx3g`/`text`/`wvtt`/`stpp` text and
/// `c608`/`clcp` CEA-608 / `c708` CEA-708 captions, from
/// the sample tables
/// or `moof` fragments) yield a cue sheet from
/// [`load_embedded_cues`]; the rest say so in their label.
pub fn embedded_from_mp4(info: &crate::mp4::Mp4Info) -> Vec<SubtitleTrack> {
    info.subtitle_tracks()
        .map(|track| {
            let language = track
                .extended_language
                .clone()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| track.language.clone());
            let base = match track.name.as_deref().filter(|n| !n.is_empty()) {
                Some(name) => name.to_string(),
                None if !language.is_empty() && language != "und" => language_name(&language),
                None => "Subtitles".to_string(),
            };
            let extractable = crate::mp4::embedded_subtitle_codec_supported(&track.sample_entry);
            let label = if extractable {
                format!("{base} (embedded, {})", track.codec_label)
            } else {
                format!(
                    "{base} (embedded, {}, cues not extracted)",
                    track.codec_label
                )
            };
            SubtitleTrack {
                language,
                label,
                format: SubtitleFormat::Embedded,
                path: None,
                embedded_track: Some(track.id as u64),
                // MP4 carries no standard forced/HI flag at
                // probe level; do not invent one.
                forced: false,
                hearing_impaired: false,
            }
        })
        .collect()
}

/// Discover embedded subtitle tracks for a media file:
/// Matroska/WebM from its head window (metadata sits before
/// the first Cluster), MP4/M4A via the seek-walking probe
/// (moov may sit at the end). Other files yield an empty
/// list.
pub fn discover_embedded(media_path: &Path) -> Vec<SubtitleTrack> {
    use std::io::Read;
    // Refuse non-regular files before opening: a FIFO would
    // block the open, a device could stream forever. Only a
    // bounded head window is read either way.
    let Ok(mut file) = crate::bounded::open_regular_file(media_path) else {
        return Vec::new();
    };
    let mut head = vec![0u8; 4 * 1024 * 1024];
    let Ok(n) = file.read(&mut head) else {
        return Vec::new();
    };
    head.truncate(n);
    if crate::matroska::looks_like_ebml(&head) {
        return match crate::matroska::parse_matroska(&head) {
            Ok(info) => embedded_from_matroska(&info),
            Err(_) => Vec::new(),
        };
    }
    if crate::mp4::looks_like_isobmff(&head) || crate::track::is_isobmff_path(media_path) {
        return match crate::mp4::probe_mp4_path(media_path) {
            Ok(info) => embedded_from_mp4(&info),
            Err(_) => Vec::new(),
        };
    }
    Vec::new()
}

/// Extract the cue sheet for an embedded subtitle track
/// from its media file: Matroska/WebM by cluster walk,
/// MP4/M4A/MOV by sample-table walk. Reads the whole file,
/// like the video opener, capped at
/// [`crate::bounded::MAX_VIDEO_FILE_BYTES`] and refusing
/// non-regular files. `None` when the track is a sidecar,
/// the file cannot be read/parsed (or is over the cap), or
/// the track's codec is not extracted.
pub fn load_embedded_cues(media_path: &Path, track: &SubtitleTrack) -> Option<CueSheet> {
    let track_number = track.embedded_track?;
    let data =
        crate::bounded::read_file_capped(media_path, crate::bounded::MAX_VIDEO_FILE_BYTES).ok()?;
    if crate::matroska::looks_like_ebml(&data) {
        let extraction = crate::matroska::extract_subtitle_cues(&data).ok()?;
        let cues = extraction.track(track_number)?;
        let mut sheet = CueSheet::from_matroska(cues, extraction.duration_secs);
        sheet.truncated |= extraction.truncated;
        return Some(sheet);
    }
    if crate::mp4::looks_like_isobmff(&data) || crate::track::is_isobmff_path(media_path) {
        let extraction = crate::mp4::extract_subtitle_cues(&data).ok()?;
        let cues = extraction.track(track_number as u32)?;
        let mut sheet = CueSheet::from_mp4(cues, extraction.duration_secs);
        sheet.truncated |= extraction.truncated || extraction.cues_truncated;
        return Some(sheet);
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cue {
    pub start_secs: f64,
    pub end_secs: f64,
    pub text: String,
}

/// Hard cap on cues kept from one track (sidecar text is
/// already byte-capped; embedded extraction is bounded by
/// container size). Excess cues are dropped, first wins,
/// and [`CueSheet::truncated`] is set so the retained
/// prefix is never presented as the complete track.
pub const MAX_CUES: usize = 100_000;
/// Caps for sidecar discovery in one directory: entries
/// scanned and tracks returned, so a flooded/hostile folder
/// cannot stall library scan or flood the track menu.
pub const MAX_SIDECAR_SCAN_ENTRIES: usize = 8192;
pub const MAX_SIDECAR_TRACKS: usize = 64;
/// Cue display text cap (chars); longer cue bodies are
/// truncated, not kept whole.
pub const MAX_CUE_TEXT_CHARS: usize = 8192;
/// ASS Format field cap: real files declare ~10 fields; a
/// flood of fields would make per-dialogue field scans
/// quadratic.
const MAX_ASS_FIELDS: usize = 32;

/// `(text, truncated)`: `truncated` when the display cap
/// cut the cue body, so sheets can signal it.
fn cap_cue_text(text: String) -> (String, bool) {
    if text.chars().count() <= MAX_CUE_TEXT_CHARS {
        (text, false)
    } else {
        (text.chars().take(MAX_CUE_TEXT_CHARS).collect(), true)
    }
}

/// Parsed cues for one subtitle track, sorted by start time.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CueSheet {
    pub cues: Vec<Cue>,
    /// A cap dropped cues (cue-count cap, sidecar byte cap,
    /// or a truncated/cue-capped embedded extraction), or
    /// malformed cues were dropped as unusable: the
    /// retained cues are not the complete track. Exactly
    /// [`MAX_CUES`] cues is not truncation.
    pub truncated: bool,
    /// Cues dropped by this sheet's own cue-count cap
    /// (exact). Zero when truncation came from a cap with
    /// no exact per-track count (sidecar byte cap, cue-text
    /// cap, or an upstream embedded extraction, whose
    /// `dropped_cues` is an aggregate across tracks and is
    /// not attributed to this track).
    pub dropped_cues: usize,
}

impl CueSheet {
    /// Honest UI/status notice when the retained cues are
    /// not the complete track; `None` for a complete sheet.
    pub fn truncation_notice(&self) -> Option<String> {
        if self.dropped_cues > 0 {
            Some(format!(
                "subtitles truncated at cap ({} cue(s) dropped; incomplete)",
                self.dropped_cues
            ))
        } else if self.truncated {
            Some(
                "subtitles truncated (incomplete; retained cues are not the complete track)"
                    .to_string(),
            )
        } else {
            None
        }
    }

    pub fn parse(format: SubtitleFormat, text: &str) -> Self {
        // Sidecar reads are byte-capped by the loader; cap
        // here too so direct callers cannot feed unbounded
        // text into the block/line scanners.
        let byte_capped = text.len() > crate::bounded::MAX_SUBTITLE_FILE_BYTES as usize;
        let text = if byte_capped {
            let mut end = crate::bounded::MAX_SUBTITLE_FILE_BYTES as usize;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            &text[..end]
        } else {
            text
        };
        let (mut cues, cue_capped, dropped_cues) = match format {
            SubtitleFormat::Srt => parse_timed_blocks(text, false),
            SubtitleFormat::WebVtt => parse_timed_blocks(text, true),
            SubtitleFormat::Ass => parse_ass(text),
            // Embedded cues come from cluster extraction
            // (from_matroska), not from text parsing.
            SubtitleFormat::Embedded => (Vec::new(), false, 0),
        };
        cues.truncate(MAX_CUES);
        cues.sort_by(|a, b| a.start_secs.total_cmp(&b.start_secs));
        Self {
            cues,
            truncated: byte_capped || cue_capped,
            dropped_cues,
        }
    }

    /// Build a display cue sheet from extracted Matroska cues:
    /// markup/override tags are cleaned for display, and cues
    /// whose muxer stored no `BlockDuration` (end unknown) are
    /// bounded by the track `DefaultDuration` when declared,
    /// else by the next cue's start, else by the container
    /// duration; a cue with no usable bound is dropped rather
    /// than shown forever. Explicit ends are kept as stored.
    pub fn from_matroska(
        track: &crate::matroska::MatroskaSubtitleCues,
        container_duration_secs: Option<f64>,
    ) -> Self {
        let is_ass = track.codec_id != "S_TEXT/UTF8";
        let starts: Vec<f64> = track
            .cues
            .iter()
            .take(MAX_CUES)
            .map(|c| c.start_secs)
            .collect();
        let next_starts = next_greater_starts(&starts);
        let mut cues = Vec::new();
        let dropped_cues = track.cues.len().saturating_sub(MAX_CUES);
        let mut truncated = dropped_cues > 0;
        for (i, cue) in track.cues.iter().take(MAX_CUES).enumerate() {
            let text = if is_ass {
                clean_ass_text(&cue.text)
            } else {
                strip_markup(&cue.text)
            };
            if text.is_empty() {
                continue; // gap cue, not dropped content
            }
            if !cue.start_secs.is_finite() || cue.start_secs < 0.0 || cue.start_secs > MAX_CUE_SECS
            {
                truncated = true;
                continue;
            }
            let end_secs = cue
                .end_secs
                .filter(|end| end.is_finite() && *end <= MAX_CUE_SECS)
                .or_else(|| {
                    track
                        .default_duration_ns
                        .filter(|ns| *ns > 0 && *ns as f64 <= MAX_CUE_SECS * 1_000_000_000.0)
                        .map(|ns| cue.start_secs + ns as f64 / 1_000_000_000.0)
                })
                .or(next_starts[i])
                .or_else(|| {
                    container_duration_secs.filter(|end| end.is_finite() && *end > cue.start_secs)
                });
            let Some(end_secs) = end_secs
                .map(|end| end.min(MAX_CUE_SECS))
                .filter(|end| end.is_finite() && *end > cue.start_secs)
            else {
                truncated = true;
                continue;
            };
            let (text, text_capped) = cap_cue_text(text);
            truncated |= text_capped;
            cues.push(Cue {
                start_secs: cue.start_secs,
                end_secs,
                text,
            });
        }
        cues.sort_by(|a, b| a.start_secs.total_cmp(&b.start_secs));
        Self {
            cues,
            truncated,
            dropped_cues,
        }
    }

    /// Build a display cue sheet from extracted MP4 cues:
    /// markup is cleaned for display, and a zero-delta cue
    /// (end unknown) is bounded by the next cue's start,
    /// else by the container duration; a cue with no usable
    /// bound is dropped rather than shown forever. Explicit
    /// sample ends are kept as stored.
    pub fn from_mp4(
        track: &crate::mp4::Mp4SubtitleCues,
        container_duration_secs: Option<f64>,
    ) -> Self {
        let starts: Vec<f64> = track
            .cues
            .iter()
            .take(MAX_CUES)
            .map(|c| c.start_secs)
            .collect();
        let next_starts = next_greater_starts(&starts);
        let mut cues = Vec::new();
        let dropped_cues = track.cues.len().saturating_sub(MAX_CUES);
        let mut truncated = dropped_cues > 0;
        for (i, cue) in track.cues.iter().take(MAX_CUES).enumerate() {
            let text = strip_markup(&cue.text);
            if text.is_empty() {
                continue; // gap cue, not dropped content
            }
            if !cue.start_secs.is_finite() || cue.start_secs < 0.0 || cue.start_secs > MAX_CUE_SECS
            {
                truncated = true;
                continue;
            }
            let end_secs = cue
                .end_secs
                .filter(|end| end.is_finite() && *end <= MAX_CUE_SECS)
                .or(next_starts[i])
                .or_else(|| {
                    container_duration_secs.filter(|end| end.is_finite() && *end > cue.start_secs)
                });
            let Some(end_secs) = end_secs
                .map(|end| end.min(MAX_CUE_SECS))
                .filter(|end| end.is_finite() && *end > cue.start_secs)
            else {
                truncated = true;
                continue;
            };
            let (text, text_capped) = cap_cue_text(text);
            truncated |= text_capped;
            cues.push(Cue {
                start_secs: cue.start_secs,
                end_secs,
                text,
            });
        }
        cues.sort_by(|a, b| a.start_secs.total_cmp(&b.start_secs));
        Self {
            cues,
            truncated,
            dropped_cues,
        }
    }

    pub fn load(track: &SubtitleTrack) -> Option<Self> {
        let path = track.path.as_ref()?;
        // Sidecars are small text; cap the read (and refuse
        // non-regular files) so a planted giant sidecar
        // cannot exhaust memory. Over-cap yields no sheet.
        let text =
            crate::bounded::read_text_capped(path, crate::bounded::MAX_SUBTITLE_FILE_BYTES).ok()?;
        Some(Self::parse(track.format, &text))
    }

    /// Cue active at `t` (start inclusive, end exclusive).
    pub fn cue_at(&self, t: f64) -> Option<&Cue> {
        // Binary search on start, then check the candidate window.
        let idx = self
            .cues
            .partition_point(|c| c.start_secs <= t)
            .saturating_sub(1);
        self.cues
            .get(idx)
            .filter(|c| t >= c.start_secs && t < c.end_secs)
            .or_else(|| {
                // Overlapping cues: an earlier cue may still
                // be active (a long cue under many short
                // ones). The sheet is cue-capped, so the
                // backward scan is bounded; stopping after a
                // handful silently lost the long cue.
                self.cues[..idx]
                    .iter()
                    .rev()
                    .find(|c| t >= c.start_secs && t < c.end_secs)
            })
    }
}

/// Cue timestamps past a week are forged, not a cue.
const MAX_CUE_SECS: f64 = 7.0 * 24.0 * 3600.0;

fn parse_timestamp(s: &str) -> Option<f64> {
    // "00:01:23,456" (SRT) or "01:23.456" / "00:01:23.456" (VTT)
    // Strict digit components only: Rust's f64 parser also
    // accepts "NaN"/"inf"/"1e2"/"-0", which would poison
    // sorting/lookup or silently misread the stamp.
    // Fraction belongs on the seconds component only, with
    // digits on both sides of the dot: "1.5:30" (fractional
    // minute) and "00:00:.500" (bare fraction) are not stamps,
    // matching the lyrics parser's strictness.
    let component = |part: &str, allow_fraction: bool| -> Option<f64> {
        let part = part.trim();
        let (int, frac) = match part.split_once('.') {
            Some((i, f)) if allow_fraction => (i, Some(f)),
            Some(_) => return None,
            None => (part, None),
        };
        if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if let Some(frac) = frac {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        let v: f64 = part.parse().ok()?;
        v.is_finite().then_some(v)
    };
    let s = s.trim().replace(',', ".");
    let mut parts = s.split(':');
    let first = component(parts.next()?, false)?;
    let total = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(sec), None) => {
            let (m, sec) = (component(m, false)?, component(sec, true)?);
            if m >= 60.0 || sec >= 60.0 {
                return None;
            }
            first * 3600.0 + m * 60.0 + sec
        }
        (Some(sec), None, None) => {
            let sec = component(sec, true)?;
            if sec >= 60.0 {
                return None;
            }
            first * 60.0 + sec
        }
        _ => return None,
    };
    (total.is_finite() && (0.0..=MAX_CUE_SECS).contains(&total)).then_some(total)
}

/// For each cue, the first later cue start strictly greater
/// than its own (the end bound for cues stored without one).
/// Next-greater-element with a monotonic stack: O(n). The
/// naive forward scan per cue is quadratic on a flood of
/// same-start cues (100k cues -> 10^10 comparisons).
fn next_greater_starts(starts: &[f64]) -> Vec<Option<f64>> {
    let mut out = vec![None; starts.len()];
    let mut stack: Vec<usize> = Vec::new();
    // A forged start past the plausibility bound is not a
    // usable end bound for its neighbour either.
    let usable = |t: f64| t.is_finite() && (0.0..=MAX_CUE_SECS).contains(&t);
    for i in (0..starts.len()).rev() {
        while let Some(&j) = stack.last() {
            if usable(starts[j]) && starts[j] > starts[i] {
                break;
            }
            stack.pop();
        }
        out[i] = stack.last().map(|&j| starts[j]);
        if usable(starts[i]) {
            stack.push(i);
        }
    }
    out
}

fn parse_timed_blocks(text: &str, is_vtt: bool) -> (Vec<Cue>, bool, usize) {
    let mut cues = Vec::new();
    let mut truncated = false;
    let mut dropped_cues = 0usize;
    // Lone-CR endings and separator lines carrying spaces
    // still separate cues; splitting only on "\n\n" merged
    // such cues and turned the next timing line into text.
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in normalized.lines() {
        if line.trim().is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    for block in &blocks {
        let mut lines = block.iter().map(|l| l.trim()).filter(|l| !l.is_empty());
        let Some(first) = lines.next() else { continue };
        let first = first.trim_start_matches('\u{feff}');
        // WebVTT non-cue blocks: header, NOTE, STYLE, REGION.
        // Anything else without a usable timing line is a
        // malformed cue, dropped and signalled, never a
        // silently complete sheet.
        if is_vtt
            && ((first == "WEBVTT"
                || first.starts_with("WEBVTT ")
                || first.starts_with("WEBVTT\t"))
                || first == "NOTE"
                || first.starts_with("NOTE ")
                || first.starts_with("NOTE\t")
                || first == "STYLE"
                || first == "REGION")
        {
            continue;
        }
        // SRT: numeric index line, then timing. VTT: optional cue id.
        let timing = if first.contains("-->") {
            first
        } else {
            match lines.next() {
                Some(l) if l.contains("-->") => l,
                _ => {
                    truncated = true;
                    continue;
                }
            }
        };
        let Some((start, rest)) = timing.split_once("-->") else {
            truncated = true;
            continue;
        };
        let end_token = rest.split_whitespace().next().unwrap_or("");
        let (Some(start_secs), Some(end_secs)) =
            (parse_timestamp(start), parse_timestamp(end_token))
        else {
            truncated = true;
            continue;
        };
        // Accumulate only a bounded prefix: display text is
        // capped at MAX_CUE_TEXT_CHARS anyway, and joining a
        // multi-MB cue body several times is wasted work.
        let mut text = String::new();
        for line in lines {
            if text.len() > 65_536 {
                // Remaining lines are dropped content, even
                // when markup stripping would have shrunk the
                // retained prefix under the cue-text cap:
                // signal it, never present a prefix as whole.
                truncated = true;
                break;
            }
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(line);
        }
        let text = strip_markup(&text);
        if text.is_empty()
            || !start_secs.is_finite()
            || !end_secs.is_finite()
            || start_secs < 0.0
            || end_secs <= start_secs
        {
            truncated = true;
            continue;
        }
        if cues.len() >= MAX_CUES {
            // Valid cue past the cap: first wins, counted.
            // Scanning continues (input is byte-capped) so
            // the dropped count is exact, not "at least one".
            truncated = true;
            dropped_cues += 1;
            continue;
        }
        let (text, text_capped) = cap_cue_text(text);
        truncated |= text_capped;
        cues.push(Cue {
            start_secs,
            end_secs,
            text,
        });
    }
    (cues, truncated, dropped_cues)
}

/// Drop simple `<i>...</i>` / `<font ...>` style tags for
/// display. A `<` that does not open a plausible tag (no
/// closing `>`, or not followed by a tag name / timestamp)
/// is literal cue text: "a < b" and "<3" survive.
fn strip_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(65_536));
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < s.len() {
        if bytes[i] == b'<' {
            let rest = &s[i + 1..];
            let name_start = rest.strip_prefix('/').unwrap_or(rest);
            let plausible = name_start
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c.is_ascii_digit());
            if plausible {
                // Bounded scan: a tag inner is at most 512
                // bytes, so a '>' past that window cannot
                // close this tag. Searching to end-of-string
                // per unclosed '<' was quadratic on a flood
                // cue ("<a<a<a..." with no '>').
                // Stop at the next '<' too: a tag inner
                // cannot contain one, so "<a<a<a..." fails
                // each candidate in O(1), not O(window).
                let gt = rest.as_bytes()[..rest.len().min(513)]
                    .iter()
                    .position(|b| matches!(b, b'>' | b'<'))
                    .filter(|&at| rest.as_bytes()[at] == b'>');
                if let Some(gt) = gt {
                    let inner = &rest[..gt];
                    if inner.len() <= 512 {
                        i += 1 + gt + 1;
                        continue;
                    }
                }
            }
            out.push('<');
            i += 1;
        } else {
            let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    out.trim().to_string()
}

/// ASS/SSA `[Events]` parsing: the `Format:` line declares the
/// field order (Text is last and may contain commas), Dialogue
/// lines become cues, Comment lines are skipped, override tags
/// `{...}` are stripped, `\N`/`\n` become line breaks and
/// `\h` a space. Styling/positioning is not rendered.
fn parse_ass(text: &str) -> (Vec<Cue>, bool, usize) {
    let mut cues = Vec::new();
    let mut truncated = false;
    let mut dropped_cues = 0usize;
    let mut in_events = false;
    let mut format_seen = false;
    // A second Format or a duplicated field makes every
    // Dialogue split ambiguous: poison
    // the sheet (no cues, truncated) rather than minting
    // cues from the occurrence this reader happens to use.
    let mut format_poisoned = false;
    // Default SSA field order when no Format line precedes.
    let mut fields: Vec<String> = [
        "layer", "start", "end", "style", "name", "marginl", "marginr", "marginv", "effect", "text",
    ]
    .iter()
    .map(|f| f.to_string())
    .collect();
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') {
            in_events = line.eq_ignore_ascii_case("[events]");
            continue;
        }
        if !in_events {
            // A Dialogue outside [Events] is a cue we cannot
            // place; dropping it must not read as a complete
            // (or empty) sheet.
            if strip_prefix_ci(line, "dialogue:").is_some() {
                truncated = true;
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ci(line, "format:") {
            if format_seen {
                truncated = true;
                format_poisoned = true;
                cues.clear();
                continue;
            }
            format_seen = true;
            let declared: Vec<String> = rest
                .split(',')
                .map(|f| f.trim().to_ascii_lowercase())
                .collect();
            // Past the field cap, or with a duplicated field,
            // the split of every Dialogue line is ambiguous:
            // signal it instead of silently first-wins.
            if declared.len() > MAX_ASS_FIELDS {
                // Bounded scan: retained fields still split
                // unambiguously; the drop is signalled.
                truncated = true;
            } else if declared
                .iter()
                .enumerate()
                .any(|(i, f)| declared[..i].contains(f))
            {
                truncated = true;
                format_poisoned = true;
                cues.clear();
            }
            fields = declared.into_iter().take(MAX_ASS_FIELDS).collect();
            if fields.is_empty() {
                fields.push("text".to_string());
            }
            continue;
        }
        let Some(rest) = strip_prefix_ci(line, "dialogue:") else {
            // Comment lines (and ';' comments) are not cues;
            // anything else in [Events] is a dropped line,
            // signalled rather than silently complete.
            if !line.is_empty()
                && !line.starts_with(';')
                && strip_prefix_ci(line, "comment:").is_none()
            {
                truncated = true;
            }
            continue;
        };
        if format_poisoned {
            truncated = true;
            continue;
        }
        // Split into at most fields.len() parts; Text (wherever
        // the Format puts it, conventionally last) keeps commas.
        let text_idx = fields
            .iter()
            .position(|f| f == "text")
            .unwrap_or(fields.len() - 1);
        let mut parts: Vec<&str> = Vec::new();
        let mut rest = rest.trim_start();
        for i in 0..fields.len() {
            if i == text_idx {
                parts.push(rest);
                break;
            }
            match rest.split_once(',') {
                Some((head, tail)) => {
                    parts.push(head.trim());
                    rest = tail;
                }
                None => {
                    parts.push(rest.trim());
                    break;
                }
            }
        }
        let get = |name: &str| -> Option<&str> {
            fields
                .iter()
                .position(|f| f == name)
                .and_then(|i| parts.get(i).copied())
        };
        let (Some(start), Some(end), Some(text)) = (get("start"), get("end"), get("text")) else {
            truncated = true;
            continue;
        };
        let (Some(start_secs), Some(end_secs)) =
            (parse_ass_timestamp(start), parse_ass_timestamp(end))
        else {
            truncated = true;
            continue;
        };
        let text = clean_ass_text(text);
        if text.is_empty() {
            // Blank Dialogue is a clear-screen event, not
            // dropped content.
            continue;
        }
        if !start_secs.is_finite()
            || !end_secs.is_finite()
            || start_secs < 0.0
            || end_secs <= start_secs
        {
            truncated = true;
            continue;
        }
        if cues.len() >= MAX_CUES {
            truncated = true;
            dropped_cues += 1;
            continue;
        }
        let (text, text_capped) = cap_cue_text(text);
        truncated |= text_capped;
        cues.push(Cue {
            start_secs,
            end_secs,
            text,
        });
    }
    (cues, truncated, dropped_cues)
}

fn strip_prefix_ci<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    // `get` not indexing: a multibyte char straddling
    // prefix.len() in a hostile sidecar must not panic.
    let head = line.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        line.get(prefix.len()..)
    } else {
        None
    }
}

/// ASS timestamps are `H:MM:SS.cc` (centiseconds).
fn parse_ass_timestamp(s: &str) -> Option<f64> {
    parse_timestamp(s.trim())
}

fn clean_ass_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(65_536));
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '{' => {
                // Override block: skip to closing brace. An
                // unclosed block is literal text, not a
                // licence to swallow the cue tail. The scan
                // is windowed: rescanning to the end per
                // unclosed '{' was quadratic on a brace
                // flood, and real override blocks are short.
                let end = (i + 1 + 4096).min(chars.len());
                // Stop at a nested '{' too (override blocks
                // do not nest): a brace flood then fails
                // each candidate in O(1), not O(window).
                let close = chars[i + 1..end]
                    .iter()
                    .position(|&c| matches!(c, '}' | '{'))
                    .filter(|&rel| chars[i + 1 + rel] == '}');
                match close {
                    Some(rel) => i += rel + 2,
                    None => {
                        out.push('{');
                        i += 1;
                    }
                }
            }
            '\\' => match chars.get(i + 1) {
                Some('N') | Some('n') => {
                    out.push('\n');
                    i += 2;
                }
                Some('h') => {
                    out.push(' ');
                    i += 2;
                }
                Some(other) => {
                    out.push('\\');
                    out.push(*other);
                    i += 2;
                }
                None => {
                    out.push('\\');
                    i += 1;
                }
            },
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

/// Which subtitle track (if any) is showing for the current item.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubtitleSelection {
    /// Index into the current track's `subtitles`, `None` = off.
    pub active: Option<usize>,
}

impl SubtitleSelection {
    pub fn off() -> Self {
        Self { active: None }
    }

    /// Pick the best default for a track: preferred language first
    /// (non-forced), else first non-forced, else off. Forced tracks
    /// are only auto-picked when they match the preferred language
    /// and nothing else does.
    pub fn auto(tracks: &[SubtitleTrack], preferred_lang: &str) -> Self {
        Self::auto_with_prefs(tracks, preferred_lang, false, false)
    }

    /// [`Self::auto`] honouring the forced-only and
    /// prefer-hearing-impaired settings: forced-only picks
    /// only a forced track (preferred language; off when a
    /// preference is set and no forced track matches it);
    /// prefer-HI ranks hearing-impaired tracks ahead
    /// of plain ones within the same language tier.
    pub fn auto_with_prefs(
        tracks: &[SubtitleTrack],
        preferred_lang: &str,
        forced_only: bool,
        prefer_hi: bool,
    ) -> Self {
        // Primary subtag, ISO-639-2 aliases folded to -1:
        // embedded tracks carry spa/eng, the setting carries
        // es/en (possibly regional, en-US), and they must meet.
        fn primary(code: &str) -> String {
            let p = code
                .split(['-', '_'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            match p.as_str() {
                "eng" => "en".into(),
                "spa" => "es".into(),
                "fra" | "fre" => "fr".into(),
                "deu" | "ger" => "de".into(),
                "por" => "pt".into(),
                "ita" => "it".into(),
                "hin" => "hi".into(),
                "jpn" => "ja".into(),
                "kor" => "ko".into(),
                "zho" | "chi" => "zh".into(),
                "ara" => "ar".into(),
                "rus" => "ru".into(),
                _ => p,
            }
        }
        let pref = primary(preferred_lang);
        let matches_pref = |t: &SubtitleTrack| !pref.is_empty() && primary(&t.language) == pref;
        if forced_only {
            // Preferred-language forced, else off (any forced
            // when no preference is set): a forced track in
            // another language is not a substitute.
            let pick = if pref.is_empty() {
                tracks.iter().position(|t| t.forced)
            } else {
                tracks.iter().position(|t| t.forced && matches_pref(t))
            };
            return Self { active: pick };
        }
        // Tier: preferred full, other full, preferred forced.
        // A forced track never beats a full track, and a
        // non-preferred forced track is never auto-picked.
        let tier = |t: &SubtitleTrack| match (t.forced, matches_pref(t)) {
            (false, true) => 0,
            (false, false) => 1,
            (true, true) => 2,
            (true, false) => 3,
        };
        let pick = tracks
            .iter()
            .enumerate()
            .filter(|(_, t)| tier(t) < 3)
            .min_by_key(|(i, t)| (tier(t), prefer_hi && !t.hearing_impaired, *i))
            .map(|(i, _)| i);
        Self { active: pick }
    }

    /// Cycle Off -> track 0 -> track 1 -> ... -> Off.
    pub fn cycle(&mut self, track_count: usize) {
        self.active = match self.active {
            None if track_count > 0 => Some(0),
            Some(i) if i.saturating_add(1) < track_count => Some(i + 1),
            _ => None,
        };
    }

    pub fn label(&self, tracks: &[SubtitleTrack]) -> String {
        match self.active.and_then(|i| tracks.get(i)) {
            Some(t) => t.label.clone(),
            None => "Subtitles off".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ass_multibyte_straddle_does_not_panic() {
        // Regression (Leap-5 sweep): strip_prefix_ci sliced
        // at prefix.len() and panicked when a multibyte char
        // straddled it in a hostile sidecar.
        let text = "[Events]\nFormat: Layer, Start, End, Text\n\
                    Dialogue: 0,0:00:01.00,0:00:02.00,Hi\n\
                    Dial\u{fffd}gue: junk\n\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, text);
        assert_eq!(sheet.cues.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_sidecar_is_not_discovered() {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-subs-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "secret").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("movie.srt")).unwrap();
        std::fs::write(
            dir.join("movie.en.srt"),
            "1\n00:00:01,000 --> 00:00:02,000\nHi\n",
        )
        .unwrap();
        let tracks = discover_sidecars(&dir.join("movie.mp4"));
        assert_eq!(tracks.len(), 1);
        assert_eq!(tracks[0].language, "en");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_language_and_flags() {
        let en = SubtitleTrack::sidecar(PathBuf::from("/v/movie.en.forced.srt")).unwrap();
        assert_eq!(en.language, "en");
        assert!(en.forced);
        assert_eq!(en.label, "English (SRT)");
        let pt = SubtitleTrack::sidecar(PathBuf::from("/v/movie.pt-BR.vtt")).unwrap();
        assert_eq!(pt.language, "pt-BR");
        assert_eq!(pt.format, SubtitleFormat::WebVtt);
        let plain = SubtitleTrack::sidecar(PathBuf::from("/v/movie.srt")).unwrap();
        assert_eq!(plain.language, "");
        assert_eq!(plain.label, "Subtitles (SRT)");
        assert!(SubtitleTrack::sidecar(PathBuf::from("/v/movie.mp4")).is_none());
    }

    #[test]
    fn srt_and_vtt_cues_parse_and_lookup() {
        let srt = "1\n00:00:01,000 --> 00:00:03,500\n<i>Hello</i> there\n\n\
                   2\n00:00:04,000 --> 00:00:06,000\nSecond line\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues.len(), 2);
        assert_eq!(sheet.cue_at(2.0).unwrap().text, "Hello there");
        assert!(sheet.cue_at(3.5).is_none());
        assert_eq!(sheet.cue_at(5.0).unwrap().text, "Second line");

        let vtt = "WEBVTT\n\n00:01.000 --> 00:03.000 align:start\nHi\n";
        let sheet = CueSheet::parse(SubtitleFormat::WebVtt, vtt);
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(sheet.cue_at(1.5).unwrap().text, "Hi");
    }

    #[test]
    fn proof_vtt_blank_line_with_spaces_separates_cues() {
        // A separator line carrying spaces/tabs (and lone-CR
        // line endings) still separates cues; otherwise the
        // second timing line becomes cue text and the cue is
        // lost.
        let vtt = "WEBVTT\n\n00:01.000 --> 00:03.000\nHi\n  \t \n00:04.000 --> 00:06.000\nSecond\n";
        let sheet = CueSheet::parse(SubtitleFormat::WebVtt, vtt);
        assert_eq!(sheet.cues.len(), 2, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(5.0).unwrap().text, "Second");
        let cr = "WEBVTT\r\r00:01.000 --> 00:03.000\rHi\r\r00:04.000 --> 00:06.000\rSecond\r";
        let sheet = CueSheet::parse(SubtitleFormat::WebVtt, cr);
        assert_eq!(sheet.cues.len(), 2, "{:?}", sheet.cues);
    }

    #[test]
    fn ass_dialogue_parses_with_format_and_overrides() {
        let ass = "[Script Info]\nTitle: Demo\n\n[Events]\n\
                   Format: Layer, Start, End, Style, Text\n\
                   Dialogue: 0,0:00:01.00,0:00:03.50,Default,{\\an8}Hello,\\Nworld\\h!\n\
                   Comment: 0,0:00:04.00,0:00:05.00,Default,not a cue\n\
                   Dialogue: 0,0:00:06.25,0:00:08.00,Default,Second {\\i1}line{\\i0}\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, ass);
        assert_eq!(sheet.cues.len(), 2, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(2.0).unwrap().text, "Hello,\nworld !");
        assert_eq!(sheet.cue_at(7.0).unwrap().text, "Second line");
        assert!(sheet.cue_at(4.5).is_none());
    }

    #[test]
    fn auto_with_prefs_forced_only_and_prefer_hi() {
        let tracks = vec![
            SubtitleTrack::sidecar(PathBuf::from("/v/m.en.srt")).unwrap(),
            SubtitleTrack::sidecar(PathBuf::from("/v/m.en.sdh.srt")).unwrap(),
            SubtitleTrack::sidecar(PathBuf::from("/v/m.fr.forced.srt")).unwrap(),
            SubtitleTrack::sidecar(PathBuf::from("/v/m.en.forced.srt")).unwrap(),
        ];
        assert!(tracks[1].hearing_impaired);
        // Default: first preferred-language non-forced.
        assert_eq!(
            SubtitleSelection::auto_with_prefs(&tracks, "en", false, false).active,
            Some(0)
        );
        // Prefer HI: SDH track in the same language wins.
        assert_eq!(
            SubtitleSelection::auto_with_prefs(&tracks, "en", false, true).active,
            Some(1)
        );
        // Forced only: preferred-language forced track.
        assert_eq!(
            SubtitleSelection::auto_with_prefs(&tracks, "en", true, false).active,
            Some(3)
        );
        // Forced only with no forced track: off.
        assert_eq!(
            SubtitleSelection::auto_with_prefs(&tracks[..2], "en", true, false).active,
            None
        );
    }

    #[test]
    fn auto_selection_prefers_language_then_first_non_forced() {
        let tracks = vec![
            SubtitleTrack::sidecar(PathBuf::from("/v/m.es.srt")).unwrap(),
            SubtitleTrack::sidecar(PathBuf::from("/v/m.en.forced.srt")).unwrap(),
            SubtitleTrack::sidecar(PathBuf::from("/v/m.en.srt")).unwrap(),
        ];
        assert_eq!(SubtitleSelection::auto(&tracks, "en").active, Some(2));
        assert_eq!(SubtitleSelection::auto(&tracks, "fr").active, Some(0));
        assert_eq!(SubtitleSelection::auto(&[], "en").active, None);
        let mut sel = SubtitleSelection::off();
        sel.cycle(2);
        assert_eq!(sel.active, Some(0));
        sel.cycle(2);
        assert_eq!(sel.active, Some(1));
        sel.cycle(2);
        assert_eq!(sel.active, None);
    }
    #[test]
    fn embedded_mp4_subtitles_are_listed_and_extracted() {
        let data = crate::mp4::test_fixtures::sample_mp4();
        let info = crate::mp4::parse_mp4(&data).unwrap();
        let tracks = embedded_from_mp4(&info);
        assert_eq!(tracks.len(), 1);
        assert_eq!(tracks[0].embedded_track, Some(3));
        assert_eq!(tracks[0].language, "spa");
        assert!(
            !tracks[0].label.contains("cues not extracted"),
            "{}",
            tracks[0].label
        );
        assert!(tracks[0].path.is_none());

        // The sample's tx3g samples (cue, gap, cue, gap)
        // load through the same surface as Matroska cues.
        let dir =
            std::env::temp_dir().join(format!("crabby-media-mp4-subs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let movie = dir.join("harbor.mp4");
        std::fs::write(&movie, &data).unwrap();
        assert_eq!(discover_embedded(&movie).len(), 1);
        let sheet = load_embedded_cues(&movie, &tracks[0]).unwrap();
        assert_eq!(sheet.cues.len(), 2, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(1.0).unwrap().text, "Hola");
        assert!(sheet.cue_at(3.0).is_none(), "gap sample");
        assert_eq!(sheet.cue_at(6.0).unwrap().text, "Segundo\nlinea");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_mp4_c708_cues_load_and_generic_entry_does_not() {
        use crate::cea708::test_fixtures::define_window0;
        use crate::mp4::test_fixtures::{c708_sample, subtitle_mp4, tx3g_sample};
        // c708 CEA-708 captions: listed as extractable and
        // loaded into the same cue sheet as every other
        // embedded track.
        let mut load = define_window0(1, 32);
        load.extend_from_slice(b"Hello 708");
        load.extend([0x89, 0x01]); // DSW at t=0
        let data = subtitle_mp4(
            b"c708",
            b"clcp",
            1000,
            &[
                (3000, c708_sample(0, &load)),
                (1000, c708_sample(1, &[0x8A, 0x01])), // HDW at t=3
            ],
        );
        let info = crate::mp4::parse_mp4(&data).unwrap();
        let tracks = embedded_from_mp4(&info);
        assert_eq!(tracks.len(), 1);
        assert!(
            !tracks[0].label.contains("cues not extracted"),
            "{}",
            tracks[0].label
        );
        assert!(tracks[0].label.contains("CEA-708"), "{}", tracks[0].label);
        let dir =
            std::env::temp_dir().join(format!("crabby-media-c708-subs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let movie = dir.join("captions.mp4");
        std::fs::write(&movie, &data).unwrap();
        let sheet = load_embedded_cues(&movie, &tracks[0]).unwrap();
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(1.0).unwrap().text, "Hello 708");
        assert!(sheet.cue_at(3.5).is_none());
        let _ = std::fs::remove_dir_all(&dir);

        // A generic sbtl entry is still honestly not
        // extracted: its payload format is not identified.
        let data = subtitle_mp4(b"sbtl", b"sbtl", 1000, &[(2000, tx3g_sample("CC"))]);
        let info = crate::mp4::parse_mp4(&data).unwrap();
        let tracks = embedded_from_mp4(&info);
        assert_eq!(tracks.len(), 1);
        assert!(
            tracks[0].label.contains("cues not extracted"),
            "{}",
            tracks[0].label
        );
    }

    #[test]
    fn embedded_mp4_clcp_and_fragmented_cues_load() {
        use crate::mp4::test_fixtures::*;
        // CEA-608 caption track (handler clcp, entry c608)
        // listed as extractable and loaded into a cue sheet.
        let load = clcp_sample(&[
            (0x14, 0x20),
            (0x14, 0x70),
            (b'H', b'i'),
            (0x14, 0x2F), // EOC at 3 s
        ]);
        let erase = clcp_sample(&[(0x14, 0x2C), (0x80, 0x80)]); // EDM at 4 s
        let data = subtitle_mp4(b"c608", b"clcp", 1000, &[(4000, load), (2000, erase)]);
        let info = crate::mp4::parse_mp4(&data).unwrap();
        let tracks = embedded_from_mp4(&info);
        assert_eq!(tracks.len(), 1);
        assert!(
            !tracks[0].label.contains("cues not extracted"),
            "{}",
            tracks[0].label
        );
        assert!(tracks[0].label.contains("CEA-608"), "{}", tracks[0].label);

        // Fragmented tx3g track: listed as extractable
        // despite the empty sample table, cues load from
        // the moof segment.
        let sample = tx3g_sample("Fragmented hello");
        let segment = moof_mdat(&sample, |data_offset| {
            vec![traf(vec![
                tfhd(1, None, None, Some(2000), Some(sample.len() as u32), true),
                tfdt(1000, 0),
                trun(0, Some(data_offset as i32), &[(None, None, None)]),
            ])]
        });
        let fragmented = fragmented_file(
            vec![
                subtitle_trak_empty(1, b"tx3g", b"sbtl", 1000),
                mvex(vec![trex(1, 1, 0, 0)]),
            ],
            vec![segment],
        );
        let info = crate::mp4::parse_mp4(&fragmented).unwrap();
        assert!(info.fragmented);
        let frag_tracks = embedded_from_mp4(&info);
        assert_eq!(frag_tracks.len(), 1);
        assert!(
            !frag_tracks[0].label.contains("cues not extracted"),
            "{}",
            frag_tracks[0].label
        );

        let dir = std::env::temp_dir().join(format!(
            "crabby-media-clcp-frag-subs-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let captions = dir.join("captions.mov");
        std::fs::write(&captions, &data).unwrap();
        let sheet = load_embedded_cues(&captions, &tracks[0]).unwrap();
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(3.5).unwrap().text, "Hi");
        assert!(sheet.cue_at(4.5).is_none());
        let movie = dir.join("fragmented.mp4");
        std::fs::write(&movie, &fragmented).unwrap();
        assert_eq!(discover_embedded(&movie).len(), 1);
        let sheet = load_embedded_cues(&movie, &frag_tracks[0]).unwrap();
        assert_eq!(sheet.cue_at(1.5).unwrap().text, "Fragmented hello");
        assert!(sheet.cue_at(3.5).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_mp4_ffmpeg_fixture_cues_clean_for_display() {
        // Same ffmpeg-generated mov_text fixture as the mp4
        // cross-check (tx3g track, Spanish).
        let data = include_bytes!("../tests/fixtures/subs-movtext-ffmpeg.mp4");
        let extraction = crate::mp4::extract_subtitle_cues(data).unwrap();
        assert_eq!(extraction.tracks.len(), 1);
        let sheet = CueSheet::from_mp4(&extraction.tracks[0], extraction.duration_secs);
        assert_eq!(sheet.cues.len(), 3);
        assert_eq!(sheet.cue_at(1.0).unwrap().text, "Hello harbor");
        assert!(sheet.cue_at(2.5).is_none());
        assert_eq!(sheet.cue_at(3.5).unwrap().text, "Second line\ntwo rows");
        assert_eq!(sheet.cue_at(6.0).unwrap().text, "Third cue");
        assert!(sheet.cue_at(6.5).is_none());
    }

    #[test]
    fn embedded_matroska_subtitles_are_listed_with_track_numbers() {
        let info =
            crate::matroska::parse_matroska(&crate::matroska::test_fixtures::sample_mkv()).unwrap();
        let tracks = embedded_from_matroska(&info);
        assert_eq!(tracks.len(), 2);
        assert_eq!(tracks[0].language, "eng");
        assert!(tracks[0].forced);
        assert_eq!(tracks[0].format, SubtitleFormat::Embedded);
        assert!(tracks[0].path.is_none());
        assert!(
            tracks[0].label.contains("English forced"),
            "{}",
            tracks[0].label
        );
        assert!(tracks[0].label.contains("embedded"), "{}", tracks[0].label);
        assert_eq!(tracks[0].embedded_track, Some(4));
        assert_eq!(tracks[1].language, "ja");
        assert!(tracks[1].hearing_impaired);
        assert_eq!(tracks[1].embedded_track, Some(5));
        // No sidecar path to load; cues come from the media file.
        assert!(CueSheet::load(&tracks[0]).is_none());

        // discover_embedded reads the container head from disk.
        let dir =
            std::env::temp_dir().join(format!("crabby-media-embedded-subs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let movie = dir.join("harbor.mkv");
        std::fs::write(&movie, crate::matroska::test_fixtures::sample_mkv()).unwrap();
        assert_eq!(discover_embedded(&movie).len(), 2);
        // The sample's subtitle tracks carry no blocks, so the
        // extracted sheet is honestly empty, not missing.
        let sheet = load_embedded_cues(&movie, &tracks[0]).unwrap();
        assert!(sheet.cues.is_empty());
        let not_mkv = dir.join("song.mp3");
        std::fs::write(&not_mkv, b"ID3 not matroska").unwrap();
        assert!(discover_embedded(&not_mkv).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_ffmpeg_fixture_cues_clean_for_display() {
        // Same ffmpeg-generated fixture as the matroska
        // cross-check (SRT track 1, ASS track 2 in the file).
        let data = include_bytes!("../tests/fixtures/subs-ffmpeg.mkv");
        let extraction = crate::matroska::extract_subtitle_cues(data).unwrap();
        let srt = CueSheet::from_matroska(&extraction.tracks[0], extraction.duration_secs);
        assert_eq!(srt.cues.len(), 3);
        assert_eq!(srt.cue_at(1.0).unwrap().text, "Hello harbor");
        assert_eq!(srt.cue_at(3.5).unwrap().text, "Second line\ntwo rows");
        assert!(srt.cue_at(2.5).is_none());
        let ass = CueSheet::from_matroska(&extraction.tracks[1], extraction.duration_secs);
        assert_eq!(ass.cues.len(), 2);
        assert_eq!(
            ass.cue_at(1.5).unwrap().text,
            "ASS hello, world\nsecond row"
        );
        assert_eq!(ass.cue_at(4.5).unwrap().text, "ASS second");
    }

    #[test]
    fn embedded_cues_without_duration_get_bounded_ends() {
        use crate::matroska::test_fixtures::*;
        // SimpleBlocks only: no BlockDuration anywhere.
        let build = |duration_ticks: Option<f64>| {
            mkv(&[
                info_elem(1_000_000, duration_ticks),
                tracks_elem(&[subtitle_track_entry(1, "S_TEXT/UTF8", "eng", None)]),
                cluster(
                    0,
                    &[
                        simple_block(1, 1_000, 0, b"one"),
                        simple_block(1, 3_000, 0, b"two"),
                    ],
                ),
            ])
        };
        // With a container duration, the last cue ends there;
        // the first is bounded by the next cue's start.
        let extraction = crate::matroska::extract_subtitle_cues(&build(Some(6_000.0))).unwrap();
        let sheet = CueSheet::from_matroska(&extraction.tracks[0], extraction.duration_secs);
        assert_eq!(sheet.cues.len(), 2);
        assert_eq!(sheet.cues[0].end_secs, 3.0);
        assert_eq!(sheet.cues[1].end_secs, 6.0);
        // Without any bound, the last cue is dropped rather
        // than shown forever.
        let extraction = crate::matroska::extract_subtitle_cues(&build(None)).unwrap();
        let sheet = CueSheet::from_matroska(&extraction.tracks[0], extraction.duration_secs);
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(sheet.cues[0].text, "one");
    }

    #[test]
    fn non_finite_and_negative_timestamps_are_dropped() {
        // SRT: NaN/inf/negative in either endpoint drops the
        // cue; the valid cue survives and lookup never panics.
        let srt = "1\nNaN:00:01,000 --> 00:00:03,000\nNan start\n\n\
                   2\n00:00:01,000 --> inf:00:03,000\nInf end\n\n\
                   3\n-00:00:01,000 --> 00:00:03,000\nNegative\n\n\
                   4\n-0:01:00,000 --> 00:02:00,000\nNegative zero hour\n\n\
                   5\n00:00:04,000 --> 00:00:06,000\nValid\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(5.0).unwrap().text, "Valid");

        // WebVTT: same rejection in the short MM:SS.mmm form.
        let vtt = "WEBVTT\n\nNaN:01.000 --> 00:03.000\nNan\n\n\
                   00:01.000 --> inf:03.000\nInf\n\n\
                   -00:01.000 --> 00:03.000\nNegative\n\n\
                   00:04.000 --> 00:06.000\nValid\n";
        let sheet = CueSheet::parse(SubtitleFormat::WebVtt, vtt);
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(5.0).unwrap().text, "Valid");

        // ASS: Dialogue lines with bad timestamps are dropped.
        let ass = "[Events]\n\
                   Format: Layer, Start, End, Style, Text\n\
                   Dialogue: 0,NaN:00:01.00,0:00:03.00,Default,Nan\n\
                   Dialogue: 0,0:00:01.00,inf:00:03.00,Default,Inf\n\
                   Dialogue: 0,-0:00:01.00,0:00:03.00,Default,Negative\n\
                   Dialogue: 0,0:00:04.00,0:00:06.00,Default,Valid\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, ass);
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cue_at(5.0).unwrap().text, "Valid");

        // Direct parser checks, incl. overflow to infinity.
        assert_eq!(parse_timestamp("00:01:02,500"), Some(62.5));
        assert_eq!(parse_timestamp("NaN:00:01.000"), None);
        assert_eq!(parse_timestamp("00:00:inf"), None);
        assert_eq!(parse_timestamp("-00:00:01.000"), None);
        assert_eq!(parse_timestamp("1e308:00:00.000"), None);
    }

    #[test]
    fn oversized_sidecar_yields_no_sheet() {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-big-subs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("movie.en.srt");
        // Sparse file one byte over the 16 MiB cap: refused
        // from metadata, not read into memory.
        let f = std::fs::File::create(&sidecar).unwrap();
        f.set_len(crate::bounded::MAX_SUBTITLE_FILE_BYTES + 1)
            .unwrap();
        drop(f);
        let track = SubtitleTrack::sidecar(sidecar.clone()).unwrap();
        assert!(CueSheet::load(&track).is_none());
        // A normal sidecar at the same path still loads.
        std::fs::write(&sidecar, "1\n00:00:01,000 --> 00:00:03,000\nHello\n").unwrap();
        let sheet = CueSheet::load(&track).unwrap();
        assert_eq!(sheet.cue_at(2.0).unwrap().text, "Hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_unsupported_codec_is_labeled_not_extracted() {
        use crate::matroska::test_fixtures::*;
        let file = mkv(&[
            info_elem(1_000_000, None),
            tracks_elem(&[subtitle_track_entry(1, "S_HDMV/PGS", "eng", None)]),
            cluster(0, &[simple_block(1, 0, 0, &[0x16, 0x00])]),
        ]);
        let info = crate::matroska::parse_matroska(&file).unwrap();
        let tracks = embedded_from_matroska(&info);
        assert_eq!(tracks.len(), 1);
        assert!(
            tracks[0].label.contains("cues not extracted"),
            "{}",
            tracks[0].label
        );
        let dir =
            std::env::temp_dir().join(format!("crabby-media-pgs-subs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let movie = dir.join("pgs.mkv");
        std::fs::write(&movie, &file).unwrap();
        assert!(load_embedded_cues(&movie, &tracks[0]).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    fn srt_cues(n: usize) -> String {
        let mut out = String::new();
        for i in 0..n {
            out.push_str(&format!(
                "{}\n00:00:{:02},000 --> 00:00:{:02},500\ncue {i}\n\n",
                i + 1,
                i % 60,
                i % 60
            ));
        }
        out
    }

    #[test]
    fn proof3_cue_cap_truncation_is_signalled_exact_boundary() {
        // Exactly at the cap: complete, not truncated.
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &srt_cues(MAX_CUES));
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(!sheet.truncated, "exact cap is not truncation");
        // One past: first wins, truncation signalled.
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &srt_cues(MAX_CUES + 1));
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(sheet.truncated);
    }

    #[test]
    fn proof3_ass_cue_cap_truncation_is_signalled() {
        let mut ass = String::from("[Events]\nFormat: Layer, Start, End, Text\n");
        for i in 0..=MAX_CUES {
            ass.push_str(&format!("Dialogue: 0,0:00:01.00,0:00:02.00,cue {i}\n"));
        }
        let sheet = CueSheet::parse(SubtitleFormat::Ass, &ass);
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(sheet.truncated);
    }

    #[test]
    fn proof3_embedded_cue_cap_truncation_is_signalled() {
        let track = crate::mp4::Mp4SubtitleCues {
            track_id: 1,
            sample_entry: "tx3g".to_string(),
            cues: (0..=MAX_CUES)
                .map(|i| crate::mp4::Mp4SubtitleCue {
                    start_secs: i as f64,
                    end_secs: Some(i as f64 + 0.5),
                    text: "x".to_string(),
                })
                .collect(),
        };
        let sheet = CueSheet::from_mp4(&track, None);
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(sheet.truncated);
        let track = crate::matroska::MatroskaSubtitleCues {
            track_number: 1,
            codec_id: "S_TEXT/UTF8".to_string(),
            default_duration_ns: None,
            cues: (0..MAX_CUES)
                .map(|i| crate::matroska::MatroskaSubtitleCue {
                    start_secs: i as f64,
                    end_secs: Some(i as f64 + 0.5),
                    text: "x".to_string(),
                })
                .collect(),
        };
        let sheet = CueSheet::from_matroska(&track, None);
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(!sheet.truncated, "exact cap is not truncation");
    }

    #[test]
    fn proof3_cue_text_cap_is_signalled_truncated() {
        let srt = format!(
            "1\n00:00:01,000 --> 00:00:02,000\n{}\n",
            "x".repeat(MAX_CUE_TEXT_CHARS + 1)
        );
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &srt);
        assert_eq!(sheet.cues[0].text.chars().count(), MAX_CUE_TEXT_CHARS);
        assert!(sheet.truncated, "capped cue text must say so");
    }

    #[test]
    fn proof3_oversize_sidecar_text_is_signalled_truncated() {
        let mut text = srt_cues(1);
        text.push_str(&"x".repeat(crate::bounded::MAX_SUBTITLE_FILE_BYTES as usize));
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &text);
        assert!(sheet.truncated, "byte-capped sidecar must say so");
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn proof4_dropped_cues_counted_and_notice_honest() {
        // Three cues past the cap: exact dropped count, and
        // the GUI notice names it instead of presenting the
        // retained prefix as the complete track.
        let mut srt = String::new();
        for i in 0..MAX_CUES + 3 {
            srt.push_str(&format!(
                "{}\n00:00:01,000 --> 00:00:02,000\ncue {i}\n\n",
                i + 1
            ));
        }
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &srt);
        assert_eq!(sheet.cues.len(), MAX_CUES);
        assert!(sheet.truncated);
        assert_eq!(sheet.dropped_cues, 3);
        let notice = sheet.truncation_notice().expect("notice");
        assert!(notice.contains("3 cue(s) dropped"), "{notice}");
        assert!(notice.contains("incomplete"), "{notice}");
        // Complete sheet: no notice, nothing dropped.
        let sheet = CueSheet::parse(
            SubtitleFormat::Srt,
            "1\n00:00:01,000 --> 00:00:02,000\nhi\n",
        );
        assert_eq!(sheet.dropped_cues, 0);
        assert_eq!(sheet.truncation_notice(), None);
        // Truncation without an exact dropped count (cue
        // text cap) still notices, without inventing a count.
        let srt = format!(
            "1\n00:00:01,000 --> 00:00:02,000\n{}\n",
            "x".repeat(MAX_CUE_TEXT_CHARS + 1)
        );
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &srt);
        assert_eq!(sheet.dropped_cues, 0);
        let notice = sheet.truncation_notice().expect("notice");
        assert!(notice.contains("incomplete"), "{notice}");
        assert!(!notice.contains("dropped"), "{notice}");
    }

    #[test]
    fn proof4_embedded_dropped_cues_counted() {
        let track = crate::mp4::Mp4SubtitleCues {
            track_id: 1,
            sample_entry: "tx3g".to_string(),
            cues: (0..MAX_CUES + 2)
                .map(|i| crate::mp4::Mp4SubtitleCue {
                    start_secs: i as f64,
                    end_secs: Some(i as f64 + 0.5),
                    text: "x".to_string(),
                })
                .collect(),
        };
        let sheet = CueSheet::from_mp4(&track, None);
        assert_eq!(sheet.dropped_cues, 2);
        let track = crate::matroska::MatroskaSubtitleCues {
            track_number: 1,
            codec_id: "S_TEXT/UTF8".to_string(),
            default_duration_ns: None,
            cues: (0..MAX_CUES + 1)
                .map(|i| crate::matroska::MatroskaSubtitleCue {
                    start_secs: i as f64,
                    end_secs: Some(i as f64 + 0.5),
                    text: "x".to_string(),
                })
                .collect(),
        };
        let sheet = CueSheet::from_matroska(&track, None);
        assert_eq!(sheet.dropped_cues, 1);
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::*;

    #[test]
    fn proof8_invalid_timed_cues_are_signalled_not_silent() {
        let srt = "1\n00:00:01,000 --> 00:00:02,000\ngood\n\n\
                   2\n00:00:99,000 --> 00:00:03,000\nbad stamp\n\n\
                   3\n00:00:05,000 --> 00:00:04,000\nbackwards\n\n\
                   4\n00:00:06,000 --> 00:00:07,000\n<i></i>\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues.len(), 1);
        assert!(
            sheet.truncated,
            "dropped invalid cues must not present as a complete sheet"
        );
        // Legitimate WebVTT non-cue blocks are not truncation.
        let vtt = "WEBVTT\n\nNOTE a comment\nspanning lines\n\n\
                   STYLE\n::cue { color: lime }\n\n\
                   00:01.000 --> 00:02.000\ngood\n";
        let sheet = CueSheet::parse(SubtitleFormat::WebVtt, vtt);
        assert_eq!(sheet.cues.len(), 1);
        assert!(!sheet.truncated, "NOTE/STYLE blocks are not dropped cues");
    }

    #[test]
    fn proof8_ass_invalid_dialogue_and_unclosed_override() {
        let ass = "[Events]\n\
                   Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n\
                   Dialogue: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,a {unclosed\n\
                   Dialogue: 0,bogus,0:00:03.00,Default,,0,0,0,,lost\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, ass);
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(
            sheet.cues[0].text, "a {unclosed",
            "an unclosed override block must not swallow the cue tail"
        );
        assert!(sheet.truncated, "invalid Dialogue line dropped silently");
    }

    #[test]
    fn proof8_markup_literal_less_than_kept() {
        let srt = "1\n00:00:01,000 --> 00:00:02,000\na < b and <i>hi</i> <3\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(sheet.cues[0].text, "a < b and hi <3");
    }

    #[test]
    fn proof8_embedded_dropped_cues_are_signalled() {
        let track = crate::mp4::Mp4SubtitleCues {
            track_id: 1,
            sample_entry: "tx3g".to_string(),
            cues: vec![
                crate::mp4::Mp4SubtitleCue {
                    start_secs: 1.0,
                    end_secs: Some(2.0),
                    text: "good".to_string(),
                },
                crate::mp4::Mp4SubtitleCue {
                    start_secs: 3.0,
                    end_secs: Some(3.0),
                    text: "zero span".to_string(),
                },
                crate::mp4::Mp4SubtitleCue {
                    start_secs: f64::NAN,
                    end_secs: Some(4.0),
                    text: "nan start".to_string(),
                },
            ],
        };
        let sheet = CueSheet::from_mp4(&track, None);
        assert_eq!(sheet.cues.len(), 1);
        assert!(sheet.truncated, "embedded cues dropped silently");
        assert_eq!(sheet.dropped_cues, 0, "not a cue-count-cap drop");

        let track = crate::matroska::MatroskaSubtitleCues {
            track_number: 1,
            codec_id: "S_TEXT/UTF8".to_string(),
            default_duration_ns: None,
            cues: vec![crate::matroska::MatroskaSubtitleCue {
                start_secs: 1.0,
                end_secs: None,
                text: "no end bound".to_string(),
            }],
        };
        let sheet = CueSheet::from_matroska(&track, None);
        assert!(sheet.cues.is_empty());
        assert!(sheet.truncated, "unbounded cue dropped silently");
    }

    #[test]
    fn proof8_cue_at_deep_overlap() {
        let mut cues = vec![Cue {
            start_secs: 0.0,
            end_secs: 100.0,
            text: "long".to_string(),
        }];
        for i in 0..10 {
            cues.push(Cue {
                start_secs: 1.0 + i as f64,
                end_secs: 2.0 + i as f64,
                text: format!("short {i}"),
            });
        }
        let sheet = CueSheet {
            cues,
            truncated: false,
            dropped_cues: 0,
        };
        assert_eq!(sheet.cue_at(50.0).map(|c| c.text.as_str()), Some("long"));
    }

    #[test]
    fn proof12_ass_dropped_lines_are_signalled() {
        // Dialogue outside [Events] and unknown lines inside
        // it were dropped with truncated=false: the sheet
        // read as complete (or empty) while cues were lost.
        let sheet = CueSheet::parse(
            SubtitleFormat::Ass,
            "Dialogue: 0,0:00:01.00,0:00:02.00,Default,,0,0,0,,Lost\n",
        );
        assert!(sheet.cues.is_empty());
        assert!(sheet.truncated, "dialogue outside [Events] lost silently");
        let sheet = CueSheet::parse(
            SubtitleFormat::Ass,
            "[Events]\nFormat: Layer, Start, End, Text\n\
             Dialogue: 0,0:00:01.00,0:00:02.00,Kept\n\
             Comment: 0,0:00:03.00,0:00:04.00,note\n\
             ; a comment\n\
             Dialog: 0,0:00:05.00,0:00:06.00,Typo line\n",
        );
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert!(sheet.truncated, "unknown [Events] line lost silently");
        // A Format declaring more fields than the cap (or a
        // duplicated field) misaligns every Dialogue split;
        // that ambiguity must be signalled, not first-wins.
        let many = format!(
            "[Events]\nFormat: {}\nDialogue: 0,0:00:01.00,0:00:02.00,Kept\n",
            (0..40)
                .map(|i| format!("F{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(CueSheet::parse(SubtitleFormat::Ass, &many).truncated);
        let dup = "[Events]\nFormat: Layer, Start, Start, End, Text\n\
                   Dialogue: 0,0:00:01.00,0:00:09.00,0:00:02.00,Kept\n";
        assert!(CueSheet::parse(SubtitleFormat::Ass, dup).truncated);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn track(lang: &str, forced: bool) -> SubtitleTrack {
        SubtitleTrack {
            language: lang.into(),
            label: lang.into(),
            format: SubtitleFormat::Srt,
            path: None,
            embedded_track: None,
            forced,
            hearing_impaired: false,
        }
    }
    #[test]
    fn proof15_auto_pick_language_aliases_and_forced_ranking() {
        // Embedded MP4/Matroska codes are ISO-639-2 (spa/eng):
        // a preferred "es"/"en-US" must still match them.
        let tracks = vec![track("eng", false), track("spa", false)];
        assert_eq!(SubtitleSelection::auto(&tracks, "es").active, Some(1));
        assert_eq!(SubtitleSelection::auto(&tracks, "en-US").active, Some(0));
        // A forced preferred-language track does not beat a
        // full track in another language (doc: forced only
        // when nothing else does).
        let tracks = vec![track("es", false), track("en", true)];
        assert_eq!(SubtitleSelection::auto(&tracks, "en").active, Some(0));
        // Forced-only with a preference and no forced track in
        // it is off, not a forced track in another language.
        assert_eq!(
            SubtitleSelection::auto_with_prefs(&tracks, "fr", true, false).active,
            None
        );
        // Forged active index cannot overflow cycle.
        let mut sel = SubtitleSelection {
            active: Some(usize::MAX),
        };
        sel.cycle(3);
        assert_eq!(sel.active, None);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_unclosed_markup_and_ass_brace_floods_are_linear() {
        // Each unclosed '<' rescanned to end-of-string for '>'
        // (and each '{' for '}'): quadratic on a hostile cue.
        let flood = "<a".repeat(200_000);
        let t = std::time::Instant::now();
        let out = strip_markup(&flood);
        assert!(
            t.elapsed().as_secs() < 2,
            "strip_markup quadratic: {:?}",
            t.elapsed()
        );
        assert!(out.starts_with("<a"));
        let flood = "{".repeat(200_000);
        let t = std::time::Instant::now();
        let out = clean_ass_text(&flood);
        assert!(
            t.elapsed().as_secs() < 2,
            "clean_ass_text quadratic: {:?}",
            t.elapsed()
        );
        assert!(out.starts_with('{'));
        // Real tags/overrides still strip.
        assert_eq!(
            strip_markup("<i>Hi</i> <font color=\"red\">there</font>"),
            "Hi there"
        );
        assert_eq!(clean_ass_text("{\\an8}Hi"), "Hi");
    }
    #[test]
    fn proof21_vtt_header_lookalike_is_not_silently_skipped() {
        let sheet = CueSheet::parse(
            SubtitleFormat::WebVtt,
            "WEBVTTjunk\n\n00:01.000 --> 00:03.000\nHi\n",
        );
        assert_eq!(sheet.cues.len(), 1);
        assert!(sheet.truncated, "lookalike header block silently dropped");
        let ok = CueSheet::parse(
            SubtitleFormat::WebVtt,
            "WEBVTT - title\n\n00:01.000 --> 00:03.000\nHi\n",
        );
        assert_eq!(ok.cues.len(), 1);
        assert!(!ok.truncated);
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_markup_heavy_cue_truncation_signalled() {
        let mut text = String::from("1\n00:00:01,000 --> 00:00:04,000\nx");
        for _ in 0..30_000 {
            text.push_str("<i>");
        }
        text.push_str("\nreal tail\n");
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &text);
        assert!(sheet.truncated, "tail silently dropped: {:?}", sheet.cues);
    }
}

/// #758 mutation sweep: truncation at every byte (so cuts land
/// inside multibyte chars), seeded byte flips, defined
/// outcomes for backwards/zero-span/huge/overlapping cues, and
/// a 10k-cue file. Deterministic: in-test xorshift PRNG, no
/// clock, no I/O.
#[cfg(test)]
mod mutation758_tests {
    use super::*;

    const SRT_SEED: &str = "1\r\n00:00:01,000 --> 00:00:02,500\r\n<i>Merhaba</i> dünya\r\n\r\n\
                            2\n00:00:02,000 --> 00:00:04,000 X1:10\nÇığ — ünlü 🎬\nikinci satır\n\n\
                            3\n00:01:00,000 --> 00:00:59,000\nbackwards\n";
    const VTT_SEED: &str = "\u{feff}WEBVTT - başlık\n\nNOTE not\n\n\
                            id-1\n00:01.000 --> 00:03.000 align:start\n<v Ali>Selam <b>sen</b>\n\n\
                            01:00:00.000 --> 01:00:01.500\nçok geç 字幕\n";
    const ASS_SEED: &str = "[Script Info]\nTitle: ç\n\n[Events]\n\
                            Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n\
                            Dialogue: 0,0:00:01.00,0:00:03.00,Default,,0,0,0,,{\\an8}Üst, satır\\Nalt\n\
                            Comment: 0,0:00:02.00,0:00:04.00,Default,,0,0,0,,not\n\
                            Dialogue: 0,0:00:02.50,0:00:05.00,Default,,0,0,0,,çakışan 🎵\n";

    const FORMATS: [SubtitleFormat; 3] = [
        SubtitleFormat::Srt,
        SubtitleFormat::WebVtt,
        SubtitleFormat::Ass,
    ];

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

    /// Invariants every sheet must hold, whatever the input.
    fn assert_sheet_sane(sheet: &CueSheet, ctx: &str) {
        assert!(sheet.cues.len() <= MAX_CUES, "{ctx}");
        assert!(sheet.dropped_cues == 0 || sheet.truncated, "{ctx}");
        for c in &sheet.cues {
            assert!(c.start_secs.is_finite() && c.end_secs.is_finite(), "{ctx}");
            assert!(
                (0.0..=MAX_CUE_SECS).contains(&c.start_secs) && c.end_secs <= MAX_CUE_SECS,
                "{ctx}: {c:?}"
            );
            assert!(c.end_secs > c.start_secs, "{ctx}: {c:?}");
            assert!(!c.text.is_empty(), "{ctx}: {c:?}");
            assert!(c.text.chars().count() <= MAX_CUE_TEXT_CHARS, "{ctx}");
        }
        assert!(
            sheet
                .cues
                .windows(2)
                .all(|w| w[0].start_secs <= w[1].start_secs),
            "{ctx}: unsorted"
        );
        for t in [
            -1.0,
            0.0,
            1.5,
            2.2,
            3.0,
            59.5,
            3600.5,
            f64::NAN,
            f64::INFINITY,
        ] {
            if let Some(c) = sheet.cue_at(t) {
                assert!(t >= c.start_secs && t < c.end_secs, "{ctx}: t={t} {c:?}");
            }
        }
    }

    fn parse_all(bytes: &[u8], ctx: &str) {
        let text = String::from_utf8_lossy(bytes);
        for fmt in FORMATS {
            assert_sheet_sane(&CueSheet::parse(fmt, &text), ctx);
        }
    }

    #[test]
    fn every_byte_truncation_never_panics_and_stays_sane() {
        for seed in [SRT_SEED, VTT_SEED, ASS_SEED] {
            let bytes = seed.as_bytes();
            for n in 0..=bytes.len() {
                // Lossy decode: a cut inside a multibyte char
                // becomes U+FFFD, as a hostile sidecar would.
                parse_all(&bytes[..n], &format!("cut {n}"));
                if let Some(prefix) = seed.get(..n) {
                    for fmt in FORMATS {
                        assert_sheet_sane(&CueSheet::parse(fmt, prefix), &format!("str cut {n}"));
                    }
                }
            }
        }
    }

    #[test]
    fn seeded_byte_flips_never_panic_and_stay_sane() {
        let mut rng = XorShift(0x7580_5eed_c0ff_ee01);
        for seed in [SRT_SEED, VTT_SEED, ASS_SEED] {
            for round in 0..600 {
                let mut m = seed.as_bytes().to_vec();
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(m.len());
                    // Mix plain flips with bytes that matter
                    // here: separators, digits, UTF-8 lead and
                    // continuation bytes.
                    m[at] = match rng.below(6) {
                        0 => m[at] ^ (1 << rng.below(8)),
                        1 => {
                            let set = b":,.->\n\r<{}";
                            set[rng.below(set.len())]
                        }
                        2 => b'0' + rng.below(10) as u8,
                        3 => 0xC3,
                        4 => 0x80 | rng.below(64) as u8,
                        _ => rng.next() as u8,
                    };
                }
                parse_all(&m, &format!("flip round {round}"));
            }
        }
    }

    #[test]
    fn backwards_and_zero_span_cues_are_dropped_and_signalled() {
        let srt = "1\n00:00:05,000 --> 00:00:04,000\nend before start\n\n\
                   2\n00:00:06,000 --> 00:00:06,000\nzero span\n";
        let vtt = "WEBVTT\n\n00:05.000 --> 00:04.000\nend before start\n\n\
                   00:06.000 --> 00:06.000\nzero span\n";
        let ass = "[Events]\nFormat: Layer, Start, End, Text\n\
                   Dialogue: 0,0:00:05.00,0:00:04.00,end before start\n\
                   Dialogue: 0,0:00:06.00,0:00:06.00,zero span\n";
        for (fmt, text) in [
            (SubtitleFormat::Srt, srt),
            (SubtitleFormat::WebVtt, vtt),
            (SubtitleFormat::Ass, ass),
        ] {
            let sheet = CueSheet::parse(fmt, text);
            assert!(sheet.cues.is_empty(), "{fmt:?}: {:?}", sheet.cues);
            assert!(sheet.truncated, "{fmt:?}: dropped cues must be signalled");
            assert_eq!(sheet.dropped_cues, 0, "{fmt:?}: not a cap drop");
            assert_eq!(sheet.cue_at(4.5), None);
            assert_eq!(sheet.cue_at(6.0), None);
        }
    }

    #[test]
    fn huge_timestamps_have_a_defined_bound() {
        // Exactly one week is the last plausible stamp; past
        // it (or any overflowing digit run) is forged.
        assert_eq!(parse_timestamp("168:00:00.000"), Some(MAX_CUE_SECS));
        assert_eq!(parse_timestamp("168:00:00.001"), None);
        assert_eq!(parse_timestamp("10080:00.000"), Some(MAX_CUE_SECS));
        assert_eq!(parse_timestamp("10080:00.001"), None);
        assert_eq!(parse_timestamp("99999999999999999999:00:00,000"), None);
        assert_eq!(
            parse_timestamp(&format!("{}:00:00,000", "9".repeat(400))),
            None
        );
        // A very long fraction is a tiny but valid stamp.
        let tiny = parse_timestamp("00:00:00,0000000000000000000001").unwrap();
        assert!((0.0..1e-9).contains(&tiny));
        let srt = "1\n167:59:59,000 --> 168:00:00,000\nlast second\n\n\
                   2\n168:00:00,000 --> 168:00:01,000\npast the week\n\n\
                   3\n00:00:01,000 --> 9999999:00:00,000\nforged end\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
        assert_eq!(sheet.cues[0].text, "last second");
        assert_eq!(sheet.cues[0].end_secs, MAX_CUE_SECS);
        assert!(sheet.truncated);
        assert_eq!(
            sheet.cue_at(MAX_CUE_SECS - 0.5).map(|c| c.text.as_str()),
            Some("last second")
        );
        assert_eq!(sheet.cue_at(MAX_CUE_SECS), None, "end is exclusive");
    }

    #[test]
    fn overlapping_cues_keep_both_with_defined_lookup() {
        // Same start: both kept, stable order (file order);
        // lookup returns the later one while both are live,
        // then the longer one once the short one ends.
        let srt = "1\n00:00:01,000 --> 00:00:10,000\nlong\n\n\
                   2\n00:00:01,000 --> 00:00:02,000\nshort same start\n\n\
                   3\n00:00:03,000 --> 00:00:04,000\nnested\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert!(!sheet.truncated);
        let texts: Vec<_> = sheet.cues.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["long", "short same start", "nested"]);
        let at = |t: f64| sheet.cue_at(t).map(|c| c.text.as_str());
        assert_eq!(at(1.5), Some("short same start"));
        assert_eq!(at(2.5), Some("long"));
        assert_eq!(at(3.5), Some("nested"));
        assert_eq!(at(9.9), Some("long"));
        assert_eq!(at(10.0), None);
        // Out-of-order file: sorted by start on parse.
        let srt = "1\n00:00:05,000 --> 00:00:06,000\nlater\n\n\
                   2\n00:00:01,000 --> 00:00:02,000\nearlier\n";
        let sheet = CueSheet::parse(SubtitleFormat::Srt, srt);
        assert_eq!(sheet.cues[0].text, "earlier");
        assert_eq!(sheet.cue_at(5.5).map(|c| c.text.as_str()), Some("later"));
    }

    #[test]
    fn byte_cap_cut_inside_multibyte_char_does_not_panic() {
        // The sidecar byte cap lands inside a 4-byte char: the
        // parser must step back to a char boundary, keep the
        // cue before it and signal the cut.
        let cap = crate::bounded::MAX_SUBTITLE_FILE_BYTES as usize;
        let head = "1\n00:00:01,000 --> 00:00:02,000\nkept\n\n";
        let mut text = String::with_capacity(cap + 8);
        text.push_str(head);
        text.push_str(&"x".repeat(cap - head.len() - 2));
        text.push('🎬');
        assert!(!text.is_char_boundary(cap));
        let sheet = CueSheet::parse(SubtitleFormat::Srt, &text);
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(sheet.cues[0].text, "kept");
        assert!(sheet.truncated);
    }

    #[test]
    fn ten_thousand_cue_files_parse_completely_and_bounded() {
        // Memory is bounded by construction: input is cut at
        // MAX_SUBTITLE_FILE_BYTES, cues at MAX_CUES, each cue
        // body at MAX_CUE_TEXT_CHARS, so retained text never
        // exceeds the input. 10k cues sit well under all caps
        // and must come back whole, untruncated and in order.
        const N: usize = 10_000;
        let stamp = |ms: usize, sep: char| {
            format!(
                "{:02}:{:02}:{:02}{sep}{:03}",
                ms / 3_600_000,
                ms / 60_000 % 60,
                ms / 1000 % 60,
                ms % 1000
            )
        };
        let mut srt = String::new();
        let mut vtt = String::from("WEBVTT\n\n");
        let mut ass = String::from("[Events]\nFormat: Layer, Start, End, Text\n");
        for i in 0..N {
            let (s, e) = (i * 500, i * 500 + 400);
            srt.push_str(&format!(
                "{}\n{} --> {}\ncue {i}\n\n",
                i + 1,
                stamp(s, ','),
                stamp(e, ',')
            ));
            vtt.push_str(&format!(
                "{} --> {}\ncue {i}\n\n",
                stamp(s, '.'),
                stamp(e, '.')
            ));
            let cs = |ms: usize| {
                format!(
                    "{}:{:02}:{:02}.{:02}",
                    ms / 3_600_000,
                    ms / 60_000 % 60,
                    ms / 1000 % 60,
                    ms % 1000 / 10
                )
            };
            ass.push_str(&format!("Dialogue: 0,{},{},cue {i}\n", cs(s), cs(e)));
        }
        for (fmt, text) in [
            (SubtitleFormat::Srt, &srt),
            (SubtitleFormat::WebVtt, &vtt),
            (SubtitleFormat::Ass, &ass),
        ] {
            let sheet = CueSheet::parse(fmt, text);
            assert_eq!(sheet.cues.len(), N, "{fmt:?}");
            assert!(!sheet.truncated, "{fmt:?}");
            assert_eq!(sheet.truncation_notice(), None);
            let retained: usize = sheet.cues.iter().map(|c| c.text.len()).sum();
            assert!(retained <= text.len(), "{fmt:?}");
            for i in [0, 1, N / 2, N - 1] {
                let t = (i * 500) as f64 / 1000.0 + 0.2;
                assert_eq!(
                    sheet.cue_at(t).map(|c| c.text.clone()),
                    Some(format!("cue {i}")),
                    "{fmt:?} t={t}"
                );
                // The 100 ms gap between cues is empty.
                assert_eq!(sheet.cue_at(t + 0.25), None, "{fmt:?} gap after {i}");
            }
            assert_sheet_sane(&sheet, &format!("{fmt:?} 10k"));
        }
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    #[test]
    fn proof174_ass_duplicate_format_poisons_cues() {
        // A second, differing Format line redefined the field
        // split mid-sheet, and a duplicated field minted cues
        // from the first occurrence while merely flagging
        // truncation. Both are ambiguous: no cue may be
        // minted from a split another reader resolves
        // differently, and the sheet must say so.
        let second = "[Events]\nFormat: Layer, Start, End, Text\n\
                      Format: Layer, End, Start, Text\n\
                      Dialogue: 0,0:00:02.00,0:00:01.00,Hello\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, second);
        assert!(sheet.truncated, "{sheet:?}");
        assert!(sheet.cues.is_empty(), "{sheet:?}");
        let dup_field = "[Events]\nFormat: Layer, Start, Start, End, Text\n\
                         Dialogue: 0,0:00:01.00,0:00:09.00,0:00:02.00,Hello\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, dup_field);
        assert!(sheet.truncated, "{sheet:?}");
        assert!(sheet.cues.is_empty(), "{sheet:?}");
        // One well-formed Format still parses.
        let ok = "[Events]\nFormat: Layer, Start, End, Text\n\
                  Dialogue: 0,0:00:01.00,0:00:02.00,Hello\n";
        let sheet = CueSheet::parse(SubtitleFormat::Ass, ok);
        assert!(!sheet.truncated, "{sheet:?}");
        assert_eq!(sheet.cues.len(), 1);
        assert_eq!(sheet.cues[0].text, "Hello");
    }
}
