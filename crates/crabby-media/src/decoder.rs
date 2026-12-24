//! Pure-Rust audio decoding: WAV/PCM (incl. IMA/MS ADPCM),
//! AIFF, FLAC, Ogg FLAC, Ogg Vorbis (floor 0/1), and MPEG
//! Layers I/II/III (MP3) decode to
//! interleaved f32 PCM; Ogg Opus is parsed/indexed (duration +
//! tags + seek map) but not synthesized yet — that limit is
//! reported, never faked. Raw ADTS AAC opens via
//! [`crate::aac`]: AAC-LC (up to 8 channels) synthesizes PCM,
//! other profiles/layouts stay indexed with the gap named.
//! Audio-only ALAC (M4A) opens as
//! [`crate::alac::AlacDecoder`] over the sample-table
//! frame index and synthesizes PCM (Rice/Golomb, LPC,
//! stereo matrixing), verified lossless against
//! ffmpeg-generated fixtures, and audio-only MP4/M4A AAC
//! opens as [`crate::mp4::Mp4AacDecoder`]: AAC-LC
//! mono/stereo synthesizes PCM through the same
//! raw-data-block path as ADTS, HE-AAC/multichannel/other
//! profiles stay indexed-only with the gap named. Other
//! MP4/M4A audio is probed via [`crate::mp4`] and reported
//! indexed-only with its real codec/rate/channels.
//!
//! No external crates (ADR 0002): RIFF, FLAC (RFC 9639) and MPEG
//! audio frame headers are parsed by hand. Decoders are streaming
//! where the format allows it (WAV seeks in the file; FLAC frames
//! are decoded on demand from an in-memory image so seek is a frame
//! jump; MP3 builds a frame index).
//!
//! Position is always counted in *decoded frames* (one frame = one
//! sample per channel), so transport position/seek tie to real
//! samples, not wall-clock guesses.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use crate::flac::FlacDecoder;
use crate::mp3::Mp3Index;
use crate::ogg::OggDecoder;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioFormat {
    pub sample_rate: u32,
    pub channels: u16,
}

impl AudioFormat {
    pub fn frames_to_secs(&self, frames: u64) -> f64 {
        if self.sample_rate == 0 {
            0.0
        } else {
            frames as f64 / self.sample_rate as f64
        }
    }
    pub fn secs_to_frames(&self, secs: f64) -> u64 {
        if secs <= 0.0 || !secs.is_finite() {
            0
        } else {
            (secs * self.sample_rate as f64).round() as u64
        }
    }
}

#[derive(Debug)]
pub enum DecodeError {
    Io(io::Error),
    /// Recognized container/codec we do not decode (yet). The string
    /// is user-facing and must say plainly what is missing.
    Unsupported(String),
    /// Corrupt/truncated input. Decoders must return this, not panic.
    Invalid(String),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Io(e) => write!(f, "read error: {e}"),
            DecodeError::Unsupported(m) => write!(f, "unsupported: {m}"),
            DecodeError::Invalid(m) => write!(f, "invalid audio: {m}"),
        }
    }
}
impl std::error::Error for DecodeError {}
impl From<io::Error> for DecodeError {
    fn from(e: io::Error) -> Self {
        DecodeError::Io(e)
    }
}

pub type DecodeResult<T> = Result<T, DecodeError>;

/// A streaming PCM source. `read_frames` appends interleaved f32
/// samples in [-1, 1] to `out` and returns frames appended
/// (0 = end of stream).
pub trait Decoder: Send {
    fn codec_name(&self) -> &'static str;
    fn format(&self) -> AudioFormat;
    /// Total frames when known from the container/index.
    fn total_frames(&self) -> Option<u64>;
    /// Frames decoded so far (the read cursor, in frames).
    fn position_frames(&self) -> u64;
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()>;
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize>;
    /// True when PCM synthesis is implemented for this stream.
    /// Indexed-only codecs (Opus) return false and
    /// name the missing stage in `unsupported_reason`.
    fn decodable(&self) -> bool {
        true
    }
    fn unsupported_reason(&self) -> Option<String> {
        None
    }

    fn duration_secs(&self) -> Option<f64> {
        self.total_frames().map(|f| self.format().frames_to_secs(f))
    }
    fn position_secs(&self) -> f64 {
        self.format().frames_to_secs(self.position_frames())
    }
}

/// Read the whole audio file into memory, capped at
/// [`crate::bounded::MAX_AUDIO_FILE_BYTES`]: the in-memory
/// decoders (FLAC/MP3/Ogg/ADTS/AIFF/ALAC/MP4-AAC) must not
/// allocate without bound for a planted giant file. WAV is
/// the exception: it streams/seeks in the file, uncapped.
fn read_whole_audio(file: &mut File, path: &Path) -> DecodeResult<Vec<u8>> {
    file.seek(SeekFrom::Start(0))?;
    Ok(crate::bounded::read_open_file_capped(
        file,
        path,
        crate::bounded::MAX_AUDIO_FILE_BYTES,
    )?)
}

/// Sniff magic bytes and open the right decoder. Extension is only a
/// hint for MP3 files without ID3 (frame sync decides).
/// Non-regular files are refused before opening (a FIFO
/// would block); whole-file branches are size-capped (see
/// [`read_whole_audio`] and [`crate::video::open_video`]).
pub fn open_decoder(path: &Path) -> DecodeResult<Box<dyn Decoder>> {
    let mut file = crate::bounded::open_regular_file(path)?;
    let file_len = file.metadata()?.len();
    let mut head = [0u8; 16];
    let n = read_up_to(&mut file, &mut head)?;
    let head = &head[..n];
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"AVI " {
        // Video file: play its audio track when the codec is one
        // we decode (PCM/ADPCM/MP3); frames are the UI's job
        // (crate::video). Otherwise name what is missing.
        let video = crate::video::open_video(path)?;
        return match video.audio_decoder() {
            Some(dec) => Ok(dec),
            None => Err(DecodeError::Unsupported(match &video.info().audio {
                Some(a) => format!(
                    "AVI {} video with {} audio (audio codec not decoded yet)",
                    video.info().codec,
                    a.codec
                ),
                None => format!("AVI {} video has no audio track", video.info().codec),
            })),
        };
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WAVE"
        || head.len() >= 12 && &head[0..4] == b"RF64" && &head[8..12] == b"WAVE"
        || head.len() >= 12 && &head[0..4] == b"RIFX" && &head[8..12] == b"WAVE"
    {
        file.seek(SeekFrom::Start(0))?;
        return Ok(Box::new(WavDecoder::new(file)?));
    }
    // Everything below loads the whole file (audio cap
    // 1 GiB, video cap 4 GiB); refuse past the larger cap
    // up front with the honest reason instead of a generic
    // unsupported message. WAV above streams, so it is
    // exempt.
    if file_len > crate::bounded::MAX_VIDEO_FILE_BYTES {
        return Err(crate::bounded::too_large(
            path,
            file_len,
            crate::bounded::MAX_VIDEO_FILE_BYTES,
        )
        .into());
    }
    if head.starts_with(b"fLaC") {
        let bytes = read_whole_audio(&mut file, path)?;
        return Ok(Box::new(FlacDecoder::new(bytes)?));
    }
    if head.starts_with(b"ID3") || (head.len() >= 2 && head[0] == 0xFF && head[1] & 0xE0 == 0xE0) {
        let bytes = read_whole_audio(&mut file, path)?;
        // ADTS AAC shares the 0xFFF sync prefix with MPEG
        // audio; layer bits 00 separate it (reserved in MP3).
        // Check after any ID3v2 tag so tagged .aac files route
        // to the AAC index instead of failing MP3 parsing.
        let start = crate::mp3::audio_start(&bytes);
        if crate::aac::looks_like_adts(&bytes[start.min(bytes.len())..]) {
            return Ok(Box::new(crate::aac::AacDecoder::new(bytes)?));
        }
        return Ok(Box::new(Mp3Index::new(bytes)?));
    }
    if head.starts_with(b"OggS") {
        let bytes = read_whole_audio(&mut file, path)?;
        return Ok(Box::new(OggDecoder::new(bytes)?));
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        // MP4/MOV: an MP3 audio track decodes; a video
        // file's AAC track is named, not faked. A file with
        // no video track (M4A) fails the video open and
        // falls through to the audio-only ALAC/AAC decoders
        // below; anything else gets the container probe's
        // honest unsupported message naming the real audio
        // codec/rate/channels.
        if let Ok(video) = crate::video::open_video(path) {
            if let Some(dec) = video.audio_decoder() {
                return Ok(dec);
            }
            return Err(DecodeError::Unsupported(match &video.info().audio {
                Some(a) => format!(
                    "MP4/MOV {} video with {} audio (audio codec not decoded yet)",
                    video.info().codec,
                    a.codec
                ),
                None => format!("MP4/MOV {} video has no audio track", video.info().codec),
            }));
        }
        // Audio-only ALAC and AAC open as real decoders
        // (exact frame index/seek plus PCM synthesis for
        // ALAC, AAC-LC up to 8 channels and explicit HE-AAC SBR;
        // HE-AAC v2 (PS)/multichannel/other AAC profiles
        // open indexed-only with the gap
        // named, like ADTS). A corrupt sample table keeps
        // the probe error below rather than failing the
        // open with table detail.
        if let Ok(info) = crate::mp4::probe_mp4_path(path) {
            if info.is_audio_only() {
                match info.first_audio_track().map(|t| t.sample_entry.as_str()) {
                    Some("alac") => {
                        let bytes = read_whole_audio(&mut file, path)?;
                        if let Ok(dec) = crate::alac::AlacDecoder::new(bytes) {
                            return Ok(Box::new(dec));
                        }
                    }
                    Some("mp4a") => {
                        let bytes = read_whole_audio(&mut file, path)?;
                        if let Ok(dec) = crate::mp4::Mp4AacDecoder::new(bytes) {
                            return Ok(Box::new(dec));
                        }
                    }
                    _ => {}
                }
            }
        }
        return Err(DecodeError::Unsupported(mp4_audio_unsupported(path)));
    }
    if head.starts_with(b"FORM") {
        let bytes = read_whole_audio(&mut file, path)?;
        return Ok(Box::new(AiffDecoder::new(bytes)?));
    }
    if crate::matroska::looks_like_ebml(head) {
        // Matroska/WebM: play the audio track when its codec
        // decodes (PCM/MPEG/AAC/FLAC/Vorbis); frames are the
        // UI's job (crate::video). Otherwise name the codec.
        let video = crate::video::open_video(path)?;
        return match video.audio_decoder() {
            Some(dec) => Ok(dec),
            None => Err(DecodeError::Unsupported(match &video.info().audio {
                Some(a) => format!(
                    "{} {} video with {} audio (audio codec not decoded yet)",
                    video.info().container,
                    video.info().codec,
                    a.codec
                ),
                None => format!(
                    "{} {} video has no audio track",
                    video.info().container,
                    video.info().codec
                ),
            })),
        };
    }
    Err(DecodeError::Unsupported(format!(
        "no decoder for {} (WAV incl. ADPCM, AIFF, FLAC, Ogg FLAC/Vorbis, MPEG Layers I/II/III, AAC-LC ADTS, MP4/M4A AAC-LC/explicit HE-AAC SBR, ALAC, and Matroska PCM/MPEG/AAC/FLAC/Vorbis audio decode; Ogg Opus, HE-AAC v2 (PS) and other AAC profiles/layouts and inter-frame video are indexed only)",
        path.display()
    )))
}

/// Static codec name for an MP4 audio track (AudioInfo
/// carries `&'static str`); the full label lives on the
/// probe track.
fn mp4_audio_codec_name(track: &crate::mp4::Mp4Track) -> &'static str {
    match track.sample_entry.as_str() {
        "mp4a" => match track.esds.as_ref().and_then(|e| e.audio_object_type) {
            Some(5) => "HE-AAC",
            Some(29) => "HE-AAC v2",
            Some(1) => "AAC Main",
            Some(2) | None => "AAC LC",
            _ => "AAC",
        },
        "alac" => "ALAC",
        ".mp3" | "mp3 " => "MP3",
        "Opus" => "Opus",
        "fLaC" | "dfLa" => "FLAC",
        "ac-3" => "AC-3",
        "ec-3" => "E-AC-3",
        "sowt" | "twos" | "in24" | "in32" | "fl32" | "fl64" => "PCM",
        _ => "MP4 audio",
    }
}

fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// Container facts without decoding the whole stream.
#[derive(Clone, Debug, PartialEq)]
pub struct AudioInfo {
    pub codec: &'static str,
    pub format: AudioFormat,
    pub total_frames: Option<u64>,
    pub duration_secs: Option<f64>,
    /// True when PCM synthesis is implemented for this file.
    pub decodable: bool,
    /// Why synthesis is unavailable, when `decodable` is false.
    pub unsupported_reason: Option<String>,
}

/// Honest unsupported message for an audio-only MP4/M4A,
/// naming the probed codec/rate/channels when the container
/// probe succeeds.
fn mp4_audio_unsupported(path: &Path) -> String {
    if let Ok(info) = crate::mp4::probe_mp4_path(path) {
        if let Some(track) = info.first_audio_track() {
            let (rate, channels) = track
                .audio
                .as_ref()
                .map(|a| (a.sample_rate, a.channels))
                .unwrap_or((0, 0));
            return format!(
                "{} {} audio ({} Hz, {} ch) decoding is not implemented yet; \
                 container and metadata are probed only",
                info.container_label(),
                track.codec_label,
                rate,
                channels
            );
        }
        return format!("{} file has no audio track", info.container_label());
    }
    "MP4/M4A audio decoding is not implemented for this track yet".to_string()
}

pub fn probe_audio(path: &Path) -> DecodeResult<AudioInfo> {
    let dec = match open_decoder(path) {
        Ok(dec) => dec,
        Err(err @ DecodeError::Unsupported(_)) => {
            // Only ISO-BMFF files get the indexed-audio
            // treatment; anything else keeps its own error.
            let head = crate::bounded::open_regular_file(path).and_then(|mut f| {
                let mut buf = vec![0u8; 16];
                let n = f.read(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            });
            let is_mp4 = head
                .as_ref()
                .map(|h| crate::mp4::looks_like_isobmff(h))
                .unwrap_or(false)
                || crate::track::is_isobmff_path(path);
            if !is_mp4 {
                return Err(err);
            }
            // Indexed-only MP4/M4A audio: report the probed
            // codec/rate/channels/duration with decodable
            // false, like Ogg Opus, instead of an error.
            if let Ok(info) = crate::mp4::probe_mp4_path(path) {
                if let Some(track) = info.first_audio_track() {
                    let (rate, channels) = track
                        .audio
                        .as_ref()
                        .map(|a| (a.sample_rate, a.channels))
                        .unwrap_or((0, 0));
                    if rate > 0 && channels > 0 {
                        return Ok(AudioInfo {
                            codec: mp4_audio_codec_name(track),
                            format: AudioFormat {
                                sample_rate: rate,
                                channels,
                            },
                            // Exact PCM frame count is not
                            // claimed for a codec we do not
                            // decode (priming/edit lists).
                            total_frames: None,
                            duration_secs: track.duration_secs.or(info.duration_secs),
                            decodable: false,
                            unsupported_reason: Some(mp4_audio_unsupported(path)),
                        });
                    }
                }
            }
            return Err(DecodeError::Unsupported(mp4_audio_unsupported(path)));
        }
        Err(e) => return Err(e),
    };
    Ok(AudioInfo {
        codec: dec.codec_name(),
        format: dec.format(),
        total_frames: dec.total_frames(),
        duration_secs: dec.duration_secs(),
        decodable: dec.decodable(),
        unsupported_reason: dec.unsupported_reason(),
    })
}

/// Decode (up to `max_frames`) and reduce to min/max peak buckets
/// for waveform display. Returns (peaks, format, total_frames).
/// Buckets cover the whole track when its length is known.
pub fn waveform_peaks(
    path: &Path,
    buckets: usize,
) -> DecodeResult<(Vec<(f32, f32)>, AudioFormat, Option<u64>)> {
    let (peaks, format, total, _, _) = waveform_peaks_with_loudness(path, buckets)?;
    Ok((peaks, format, total))
}

/// [`waveform_peaks`] plus whole-track (peak, RMS) measured
/// in the same decode pass, for normalization gain.
pub fn waveform_peaks_with_loudness(
    path: &Path,
    buckets: usize,
) -> DecodeResult<(Vec<(f32, f32)>, AudioFormat, Option<u64>, f32, f32)> {
    let mut dec = open_decoder(path)?;
    let format = dec.format();
    let total = dec.total_frames();
    // Caller-supplied bucket count is an allocation size;
    // cap it (display columns never need more).
    let buckets = buckets.clamp(1, 100_000);
    let mut peaks = vec![(0.0f32, 0.0f32); buckets];
    // Unknown length: bucket by a provisional 3-minute span, then
    // the caller just draws what filled. Known length: exact map.
    let span = total.unwrap_or(format.sample_rate as u64 * 180).max(1);
    let mut buf: Vec<f32> = Vec::new();
    let mut frame_pos: u64 = 0;
    let mut peak = 0.0f32;
    let mut sum_sq = 0.0f64;
    let mut sample_count = 0u64;
    loop {
        buf.clear();
        let got = dec.read_frames(&mut buf, 8192)?;
        if got == 0 {
            break;
        }
        let ch = format.channels.max(1) as usize;
        for i in 0..got {
            let bucket = ((frame_pos + i as u64) * buckets as u64 / span) as usize;
            if bucket >= buckets {
                break;
            }
            // Peak across channels for this frame.
            let mut lo = 0.0f32;
            let mut hi = 0.0f32;
            for c in 0..ch {
                let s = buf[i * ch + c];
                lo = lo.min(s);
                hi = hi.max(s);
            }
            let p = &mut peaks[bucket];
            p.0 = p.0.min(lo);
            p.1 = p.1.max(hi);
        }
        for &s in &buf {
            if s.is_finite() {
                peak = peak.max(s.abs());
                sum_sq += (s as f64) * (s as f64);
                sample_count += 1;
            }
        }
        frame_pos += got as u64;
    }
    let rms = if sample_count > 0 {
        (sum_sq / sample_count as f64).sqrt() as f32
    } else {
        0.0
    };
    Ok((peaks, format, total, peak, rms))
}

// ---------- WAV / PCM ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WavEncoding {
    Int,
    Float,
    MuLaw,
    ALaw,
    /// IMA ADPCM (WAVE tag 0x11), block-coded.
    ImaAdpcm,
    /// Microsoft ADPCM (WAVE tag 0x02), block-coded.
    MsAdpcm,
}

impl WavEncoding {
    fn is_adpcm(self) -> bool {
        matches!(self, WavEncoding::ImaAdpcm | WavEncoding::MsAdpcm)
    }
}

/// Fail-closed format-field validation shared by WAV/AIFF:
/// forged channel/rate/bit-depth fields must not decode as
/// silence, misaligned samples, or giant frame strides.
/// `bits` is the container width the sample conversion
/// actually reads.
fn validate_format_fields(
    channels: u16,
    sample_rate: u32,
    bits: u16,
    encoding: WavEncoding,
    what: &str,
) -> DecodeResult<()> {
    if channels == 0 || channels > 64 {
        return Err(DecodeError::Invalid(format!(
            "{what} claims {channels} channels (cap 64)"
        )));
    }
    if !(1_000..=768_000).contains(&sample_rate) {
        return Err(DecodeError::Invalid(format!(
            "{what} claims sample rate {sample_rate} Hz (outside 1000..=768000)"
        )));
    }
    let ok = match encoding {
        WavEncoding::Int => matches!(bits, 8 | 16 | 24 | 32),
        WavEncoding::Float => matches!(bits, 32 | 64),
        WavEncoding::MuLaw | WavEncoding::ALaw => bits == 8,
        WavEncoding::ImaAdpcm | WavEncoding::MsAdpcm => bits == 4,
    };
    if !ok {
        return Err(DecodeError::Invalid(format!(
            "{what} bits_per_sample {bits} does not match its encoding"
        )));
    }
    Ok(())
}

/// Streaming RIFF/RF64/RIFX WAV decoder over any Read+Seek.
/// Supports PCM integer 8/16/24/32, IEEE float 32/64, mu-law and
/// A-law, IMA and Microsoft ADPCM (block decode, block seek),
/// WAVE_FORMAT_EXTENSIBLE subformats, and RF64 `ds64` sizes.
/// Multi-`data` files use the first data chunk (standard practice).
pub struct WavDecoder<R: Read + Seek> {
    reader: R,
    format: AudioFormat,
    encoding: WavEncoding,
    bits_per_sample: u16,
    bytes_per_frame: usize,
    big_endian: bool,
    data_start: u64,
    data_len: u64,
    position: u64, // frames
    scratch: Vec<u8>,
    /// ADPCM: samples per block (from fmt extra data, or derived
    /// from block_align). 0 for non-ADPCM encodings.
    samples_per_block: u32,
    /// MS ADPCM predictor coefficients from fmt extra data
    /// (empty = the seven standard pairs).
    ms_coeffs: Vec<(i32, i32)>,
    /// ADPCM decoded-but-unconsumed interleaved samples.
    pending: Vec<f32>,
    pending_pos: usize,
    /// ADPCM: byte offset (relative to data_start) of the next
    /// block to decode.
    next_block: u64,
}

impl<R: Read + Seek> WavDecoder<R> {
    pub fn new(mut reader: R) -> DecodeResult<Self> {
        let mut riff = [0u8; 12];
        reader
            .read_exact(&mut riff)
            .map_err(|_| DecodeError::Invalid("truncated WAV header".into()))?;
        let big_endian = &riff[0..4] == b"RIFX";
        let rf64 = &riff[0..4] == b"RF64";
        if !(&riff[0..4] == b"RIFF" || rf64 || big_endian) || &riff[8..12] != b"WAVE" {
            return Err(DecodeError::Invalid("not a WAV file".into()));
        }
        let u32e = |b: &[u8]| -> u32 {
            if big_endian {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        let u16e = |b: &[u8]| -> u16 {
            if big_endian {
                u16::from_be_bytes([b[0], b[1]])
            } else {
                u16::from_le_bytes([b[0], b[1]])
            }
        };

        let mut fmt: Option<(WavEncoding, AudioFormat, u16, u16, u32, Vec<(i32, i32)>)> = None;
        let mut ds64_data_len: Option<u64> = None;
        let mut saw_ds64 = false;
        let mut data: Option<(u64, u64)> = None;

        let mut chunk_count = 0usize;
        loop {
            chunk_count += 1;
            if chunk_count > 100_000 {
                return Err(DecodeError::Invalid(
                    "WAV has too many chunks before data".into(),
                ));
            }
            let chunk_pos = reader.stream_position()?;
            let mut header = [0u8; 8];
            if reader.read_exact(&mut header).is_err() {
                break; // EOF: whatever we have decides below
            }
            let id = [header[0], header[1], header[2], header[3]];
            let size = u32e(&header[4..8]) as u64;
            let body = chunk_pos + 8;
            match &id {
                b"fmt " => {
                    if fmt.is_some() {
                        return Err(DecodeError::Invalid("WAV has duplicate fmt chunk".into()));
                    }
                    let take = size.min(1024) as usize;
                    let mut buf = vec![0u8; take];
                    reader
                        .read_exact(&mut buf)
                        .map_err(|_| DecodeError::Invalid("truncated fmt chunk".into()))?;
                    if buf.len() < 16 {
                        return Err(DecodeError::Invalid("fmt chunk too small".into()));
                    }
                    // cbSize declares how much extra data
                    // follows it; claiming more than the fmt
                    // chunk holds means the fields it covers
                    // are not in the file, and reading them
                    // from the 1024-byte scratch (or the next
                    // chunk) would invent a format. A 17-byte
                    // fmt truncates cbSize itself.
                    let cb_size = if size > 16 {
                        if buf.len() < 18 {
                            return Err(DecodeError::Invalid(
                                "WAV fmt chunk truncates cbSize".into(),
                            ));
                        }
                        let cb = u16e(&buf[16..18]) as u64;
                        if cb > size - 18 {
                            return Err(DecodeError::Invalid(format!(
                                "WAV fmt cbSize {cb} exceeds the {} extra bytes                                  in its fmt chunk",
                                size - 18
                            )));
                        }
                        cb as usize
                    } else {
                        0
                    };
                    let mut audio_format = u16e(&buf[0..2]);
                    let channels = u16e(&buf[2..4]);
                    let sample_rate = u32e(&buf[4..8]);
                    let block_align = u16e(&buf[12..14]);
                    let bits = u16e(&buf[14..16]);
                    if audio_format == 0xFFFE {
                        // WAVE_FORMAT_EXTENSIBLE: cbSize(2) at 16,
                        // valid bits at 18, channel mask at 20,
                        // SubFormat GUID at 24. The GUID's first
                        // two bytes are the real format tag, but
                        // only inside the KSDATAFORMAT subtype
                        // GUID: a zeroed/random tail is some
                        // other subformat, not PCM by prefix.
                        if buf.len() < 40 {
                            return Err(DecodeError::Invalid(
                                "WAV extensible fmt chunk too small for its GUID".into(),
                            ));
                        }
                        if u16e(&buf[16..18]) < 22 {
                            return Err(DecodeError::Invalid(
                                "WAV extensible fmt cbSize does not cover its fields".into(),
                            ));
                        }
                        const GUID_TAIL: [u8; 14] = [
                            0, 0, 0, 0, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
                        ];
                        if buf[26..40] != GUID_TAIL {
                            return Err(DecodeError::Unsupported(
                                "WAV extensible subformat GUID is not a KSDATAFORMAT subtype"
                                    .into(),
                            ));
                        }
                        // `bits` stays the container width
                        // (the stride conversion reads);
                        // valid bits only describe how
                        // many of them carry signal and
                        // must not exceed the container.
                        let valid_bits = u16e(&buf[18..20]);
                        if valid_bits > bits {
                            return Err(DecodeError::Invalid(
                                "WAV extensible valid bits exceed container bits".into(),
                            ));
                        }
                        audio_format = u16::from_le_bytes([buf[24], buf[25]]);
                    }
                    let encoding = match audio_format {
                        1 => WavEncoding::Int,
                        3 => WavEncoding::Float,
                        6 => WavEncoding::ALaw,
                        7 => WavEncoding::MuLaw,
                        0x11 => WavEncoding::ImaAdpcm,
                        0x02 => WavEncoding::MsAdpcm,
                        other => {
                            return Err(DecodeError::Unsupported(format!(
                                "WAV format tag {other} (only PCM/float/mu-law/A-law/IMA+MS ADPCM decode)"
                            )))
                        }
                    };
                    // ADPCM fmt extra data: cbSize(2) at 16,
                    // wSamplesPerBlock(2) at 18; MS ADPCM then
                    // carries wNumCoef(2) + coefficient pairs.
                    // Fields are read only where cbSize covers
                    // them: bytes past cbSize are not declared
                    // extra data, and a coefficient table
                    // cbSize/chunk does not contain must refuse
                    // instead of truncating to whatever pairs
                    // happen to fit and decoding under them.
                    let mut samples_per_block = 0u32;
                    let mut ms_coeffs: Vec<(i32, i32)> = Vec::new();
                    if encoding.is_adpcm() && cb_size >= 2 && buf.len() >= 20 {
                        samples_per_block = u16e(&buf[18..20]) as u32;
                        if encoding == WavEncoding::MsAdpcm && cb_size >= 4 {
                            if buf.len() < 22 {
                                return Err(DecodeError::Invalid(
                                    "MS ADPCM fmt extra data truncates wNumCoef".into(),
                                ));
                            }
                            let ncoef = u16e(&buf[20..22]) as usize;
                            if ncoef == 0 || ncoef > 64 {
                                return Err(DecodeError::Invalid(format!(
                                    "MS ADPCM fmt claims {ncoef} coefficient pairs                                      (supported 1..=64)"
                                )));
                            }
                            if cb_size < 4 + 4 * ncoef || buf.len() < 22 + 4 * ncoef {
                                return Err(DecodeError::Invalid(format!(
                                    "MS ADPCM fmt claims {ncoef} coefficient pairs                                      its cbSize/fmt chunk does not contain"
                                )));
                            }
                            let i16e = |b: &[u8]| -> i32 {
                                if big_endian {
                                    i16::from_be_bytes([b[0], b[1]]) as i32
                                } else {
                                    i16::from_le_bytes([b[0], b[1]]) as i32
                                }
                            };
                            for i in 0..ncoef {
                                let off = 22 + i * 4;
                                ms_coeffs
                                    .push((i16e(&buf[off..off + 2]), i16e(&buf[off + 2..off + 4])));
                            }
                        }
                    }
                    if channels == 0 || sample_rate == 0 {
                        return Err(DecodeError::Invalid(
                            "WAV fmt has zero channels/rate".into(),
                        ));
                    }
                    validate_format_fields(channels, sample_rate, bits, encoding, "WAV")?;
                    fmt = Some((
                        encoding,
                        AudioFormat {
                            sample_rate,
                            channels,
                        },
                        bits,
                        block_align,
                        samples_per_block,
                        ms_coeffs,
                    ));
                    reader.seek(SeekFrom::Start(body + size + (size & 1)))?;
                }
                b"ds64" => {
                    if saw_ds64 {
                        return Err(DecodeError::Invalid("WAV has duplicate ds64 chunk".into()));
                    }
                    saw_ds64 = true;
                    // RF64 ds64: riffSize(8) dataSize(8)
                    // sampleCount(8) tableLength(4) table...
                    // 28 bytes is the smallest honest ds64.
                    if size < 28 {
                        return Err(DecodeError::Invalid(format!(
                            "ds64 chunk is {size} bytes (minimum 28)"
                        )));
                    }
                    let mut buf = [0u8; 24];
                    reader
                        .read_exact(&mut buf)
                        .map_err(|_| DecodeError::Invalid("truncated ds64 chunk".into()))?;
                    ds64_data_len = Some(u64::from_le_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                    ]));
                    reader.seek(SeekFrom::Start(body + size + (size & 1)))?;
                }
                b"data" => {
                    let len = if rf64 && size == 0xFFFF_FFFF {
                        // The sentinel means "real size in
                        // ds64"; without a preceding ds64 the
                        // length is unknown, not zero. Opening
                        // as a silent empty file is false-ready.
                        ds64_data_len.ok_or_else(|| {
                            DecodeError::Invalid(
                                "RF64 data chunk uses the size sentinel but no ds64 chunk precedes it"
                                    .into(),
                            )
                        })?
                    } else {
                        size
                    };
                    data = Some((body, len));
                    break; // first data chunk wins; fmt must precede it
                }
                _ => {
                    reader.seek(SeekFrom::Start(body + size + (size & 1)))?;
                }
            }
        }

        let (encoding, format, bits, block_align, mut samples_per_block, ms_coeffs) =
            fmt.ok_or_else(|| DecodeError::Invalid("WAV has no fmt chunk".into()))?;
        let (data_start, data_len) =
            data.ok_or_else(|| DecodeError::Invalid("WAV has no data chunk".into()))?;
        let bytes_per_sample = match encoding {
            WavEncoding::MuLaw | WavEncoding::ALaw => 1,
            _ if encoding.is_adpcm() => 1,
            _ => ((bits as usize) + 7) / 8,
        };
        if encoding.is_adpcm() {
            // Block align is the block size; derive samples per
            // block when the fmt extra data did not carry it.
            let ch = format.channels.max(1) as u32;
            if samples_per_block == 0 {
                let header = match encoding {
                    WavEncoding::ImaAdpcm => 4 * ch,
                    _ => 7 * ch,
                };
                let payload = (block_align as u32).saturating_sub(header);
                samples_per_block = payload * 2 / ch
                    + match encoding {
                        WavEncoding::ImaAdpcm => 1,
                        _ => 2,
                    };
            }
            if block_align == 0 || samples_per_block == 0 {
                return Err(DecodeError::Invalid(
                    "ADPCM WAV has zero block align / samples per block".into(),
                ));
            }
            // A forged samples-per-block larger than the block
            // can hold would inflate total_frames/duration by
            // orders of magnitude while decoding far fewer.
            let capacity = adpcm_block_capacity(
                encoding,
                format.channels.max(1) as usize,
                block_align as usize,
            );
            if samples_per_block as usize > capacity {
                return Err(DecodeError::Invalid(format!(
                    "ADPCM WAV claims {samples_per_block} samples per {block_align}-byte block (capacity {capacity})"
                )));
            }
        }
        if bytes_per_sample == 0 {
            return Err(DecodeError::Invalid("WAV bits_per_sample is 0".into()));
        }
        let natural_frame = bytes_per_sample * format.channels as usize;
        // Trust block_align when it is at least the natural frame
        // (some encoders pad); otherwise use the natural size.
        // For ADPCM, bytes_per_frame is the block size.
        let bytes_per_frame = if encoding.is_adpcm() {
            block_align as usize
        } else if (block_align as usize) >= natural_frame {
            block_align as usize
        } else {
            natural_frame
        };
        // A forged data-chunk length must not claim frames
        // past the actual file: total/duration/seek are
        // bounded by the bytes that exist.
        let file_len = reader.seek(SeekFrom::End(0))?;
        let data_len = data_len.min(file_len.saturating_sub(data_start));
        reader.seek(SeekFrom::Start(data_start))?;
        Ok(Self {
            reader,
            format,
            encoding,
            bits_per_sample: bits,
            bytes_per_frame,
            big_endian,
            data_start,
            data_len,
            position: 0,
            scratch: Vec::new(),
            samples_per_block,
            ms_coeffs,
            pending: Vec::new(),
            pending_pos: 0,
            next_block: 0,
        })
    }

    fn total(&self) -> u64 {
        if self.encoding.is_adpcm() {
            let block = self.bytes_per_frame as u64;
            let full = self.data_len / block;
            let rem = self.data_len % block;
            let mut total = full * self.samples_per_block as u64;
            if rem > 0 {
                total += self.adpcm_block_samples(rem as usize) as u64;
            }
            total
        } else {
            self.data_len / self.bytes_per_frame as u64
        }
    }

    /// Samples (per channel) decodable from an ADPCM block of
    /// `block_len` bytes (full or truncated final block).
    fn adpcm_block_samples(&self, block_len: usize) -> usize {
        adpcm_block_capacity(
            self.encoding,
            self.format.channels.max(1) as usize,
            block_len,
        )
        .min(self.samples_per_block as usize)
    }

    /// Decode the next ADPCM block into `pending`. Returns false
    /// at end of data.
    fn fill_adpcm_block(&mut self) -> DecodeResult<bool> {
        if self.next_block >= self.data_len {
            return Ok(false);
        }
        let want = ((self.data_len - self.next_block) as usize).min(self.bytes_per_frame);
        self.reader
            .seek(SeekFrom::Start(self.data_start + self.next_block))?;
        self.scratch.resize(want, 0);
        let mut filled = 0;
        while filled < want {
            match self.reader.read(&mut self.scratch[filled..want])? {
                0 => break,
                n => filled += n,
            }
        }
        self.next_block += want as u64;
        // Block-header predictor/step indices past their
        // tables are corrupt, not values to clamp: clamping
        // decodes invented audio and reports it as the
        // file's. (The block decoders still clamp as a
        // defence for direct callers.)
        let channels = self.format.channels.max(1) as usize;
        match self.encoding {
            WavEncoding::ImaAdpcm if filled >= 4 * channels => {
                for ch in 0..channels {
                    let index = self.scratch[ch * 4 + 2];
                    if index > 88 {
                        return Err(DecodeError::Invalid(format!(
                            "IMA ADPCM block step index {index} exceeds 88"
                        )));
                    }
                }
            }
            WavEncoding::MsAdpcm if filled >= channels => {
                let coeff_count = if self.ms_coeffs.is_empty() {
                    MS_DEFAULT_COEFFS.len()
                } else {
                    self.ms_coeffs.len()
                };
                for ch in 0..channels {
                    let index = self.scratch[ch] as usize;
                    if index >= coeff_count {
                        return Err(DecodeError::Invalid(format!(
                            "MS ADPCM block predictor index {index} exceeds                              its {coeff_count} coefficient pairs"
                        )));
                    }
                }
            }
            _ => {}
        }
        let block = std::mem::take(&mut self.scratch);
        self.pending = match self.encoding {
            WavEncoding::ImaAdpcm => decode_ima_block(
                &block[..filled],
                self.format.channels.max(1) as usize,
                self.adpcm_block_samples(filled),
            ),
            WavEncoding::MsAdpcm => decode_ms_block(
                &block[..filled],
                self.format.channels.max(1) as usize,
                self.adpcm_block_samples(filled),
                &self.ms_coeffs,
            ),
            _ => Vec::new(),
        };
        self.scratch = block;
        self.pending_pos = 0;
        Ok(!self.pending.is_empty())
    }

    fn convert(&self, bytes: &[u8], out: &mut Vec<f32>) {
        let ch = self.format.channels as usize;
        let bps = match self.encoding {
            WavEncoding::MuLaw | WavEncoding::ALaw => 1,
            _ if self.encoding.is_adpcm() => 1,
            _ => ((self.bits_per_sample as usize) + 7) / 8,
        };
        let frames = bytes.len() / self.bytes_per_frame;
        out.reserve(frames * ch);
        for f in 0..frames {
            let frame = &bytes[f * self.bytes_per_frame..];
            for c in 0..ch {
                let s = &frame[c * bps..c * bps + bps];
                let v = match self.encoding {
                    // ADPCM never reaches convert() (block path).
                    WavEncoding::ImaAdpcm | WavEncoding::MsAdpcm => 0.0,
                    WavEncoding::MuLaw => mulaw_to_f32(s[0]),
                    WavEncoding::ALaw => alaw_to_f32(s[0]),
                    WavEncoding::Float => {
                        if bps == 4 {
                            let bits = if self.big_endian {
                                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
                            } else {
                                u32::from_le_bytes([s[0], s[1], s[2], s[3]])
                            };
                            f32::from_bits(bits)
                        } else if bps == 8 {
                            let mut b = [0u8; 8];
                            b.copy_from_slice(s);
                            let v = if self.big_endian {
                                f64::from_be_bytes(b)
                            } else {
                                f64::from_le_bytes(b)
                            };
                            v as f32
                        } else {
                            0.0
                        }
                    }
                    WavEncoding::Int => match bps {
                        // 8-bit WAV PCM is unsigned.
                        1 => (s[0] as f32 - 128.0) / 128.0,
                        2 => {
                            let v = if self.big_endian {
                                i16::from_be_bytes([s[0], s[1]])
                            } else {
                                i16::from_le_bytes([s[0], s[1]])
                            };
                            v as f32 / 32768.0
                        }
                        3 => {
                            let v = if self.big_endian {
                                ((s[0] as i32) << 24) | ((s[1] as i32) << 16) | ((s[2] as i32) << 8)
                            } else {
                                ((s[2] as i32) << 24) | ((s[1] as i32) << 16) | ((s[0] as i32) << 8)
                            };
                            v as f32 / 2147483648.0
                        }
                        4 => {
                            let v = if self.big_endian {
                                i32::from_be_bytes([s[0], s[1], s[2], s[3]])
                            } else {
                                i32::from_le_bytes([s[0], s[1], s[2], s[3]])
                            };
                            v as f32 / 2147483648.0
                        }
                        _ => 0.0,
                    },
                };
                // Float WAV can carry NaN/Inf; PCM handed to
                // callers is finite and in [-1, 1].
                out.push(if v.is_finite() {
                    v.clamp(-1.0, 1.0)
                } else {
                    0.0
                });
            }
        }
    }
}

/// Samples (per channel) an ADPCM block of `block_len` bytes
/// can physically hold, regardless of the fmt claim.
fn adpcm_block_capacity(encoding: WavEncoding, ch: usize, block_len: usize) -> usize {
    match encoding {
        WavEncoding::ImaAdpcm => {
            if block_len < 4 * ch {
                return 0;
            }
            // After the 4-byte/channel headers, nibbles come
            // in 4-byte groups rotating across channels.
            let payload = block_len - 4 * ch;
            let groups = payload / (4 * ch);
            let rem = payload % (4 * ch);
            // Frames are limited by the channel with the
            // fewest nibbles in the partial group.
            let extra = if rem == 0 {
                0
            } else if rem <= 4 * (ch - 1) {
                0
            } else {
                (rem - 4 * (ch - 1)).min(4) * 2
            };
            1 + groups * 8 + extra
        }
        WavEncoding::MsAdpcm => {
            if block_len < 7 * ch {
                return 0;
            }
            let nibbles = (block_len - 7 * ch) * 2;
            2 + nibbles / ch
        }
        _ => 0,
    }
}

impl<R: Read + Seek + Send> Decoder for WavDecoder<R> {
    fn codec_name(&self) -> &'static str {
        match self.encoding {
            WavEncoding::ImaAdpcm => "WAV/IMA ADPCM",
            WavEncoding::MsAdpcm => "WAV/MS ADPCM",
            WavEncoding::MuLaw => "WAV/mu-law",
            WavEncoding::ALaw => "WAV/A-law",
            WavEncoding::Float => "WAV/float",
            WavEncoding::Int => "WAV/PCM",
        }
    }
    fn format(&self) -> AudioFormat {
        self.format
    }
    fn total_frames(&self) -> Option<u64> {
        Some(self.total())
    }
    fn position_frames(&self) -> u64 {
        self.position
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        let frame = frame.min(self.total());
        if self.encoding.is_adpcm() {
            // Jump to the containing block, decode it, and skip
            // to the exact frame inside it.
            let spb = self.samples_per_block.max(1) as u64;
            let block = frame / spb;
            self.next_block = block * self.bytes_per_frame as u64;
            self.pending.clear();
            self.pending_pos = 0;
            self.position = frame;
            if frame < self.total() && self.fill_adpcm_block()? {
                let ch = self.format.channels.max(1) as usize;
                self.pending_pos = ((frame % spb) as usize * ch).min(self.pending.len());
            }
            return Ok(());
        }
        self.reader.seek(SeekFrom::Start(
            self.data_start + frame * self.bytes_per_frame as u64,
        ))?;
        self.position = frame;
        Ok(())
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        if self.encoding.is_adpcm() {
            let ch = self.format.channels.max(1) as usize;
            let mut produced = 0usize;
            while produced < max_frames {
                if self.pending_pos >= self.pending.len() {
                    if !self.fill_adpcm_block()? {
                        break;
                    }
                }
                let avail_frames = (self.pending.len() - self.pending_pos) / ch;
                let take = avail_frames.min(max_frames - produced);
                if take == 0 {
                    break;
                }
                out.extend_from_slice(
                    &self.pending[self.pending_pos..self.pending_pos + take * ch],
                );
                self.pending_pos += take * ch;
                produced += take;
            }
            self.position += produced as u64;
            return Ok(produced);
        }
        let remaining = self.total().saturating_sub(self.position);
        // Cap one call's scratch: a forged data length plus
        // a huge max_frames must not overflow or allocate
        // proportional to the lie. Returning fewer frames
        // than asked is within the Decoder contract.
        let want = (max_frames as u64).min(remaining).min(1 << 18) as usize;
        if want == 0 {
            return Ok(0);
        }
        let want_bytes = want * self.bytes_per_frame;
        self.scratch.resize(want_bytes, 0);
        let mut filled = 0;
        while filled < want_bytes {
            match self.reader.read(&mut self.scratch[filled..want_bytes])? {
                0 => break, // truncated data chunk: decode what exists
                n => filled += n,
            }
        }
        let frames = filled / self.bytes_per_frame;
        // Take scratch out to satisfy the borrow checker.
        let bytes = std::mem::take(&mut self.scratch);
        self.convert(&bytes[..frames * self.bytes_per_frame], out);
        self.scratch = bytes;
        self.position += frames as u64;
        Ok(frames)
    }
}

/// G.711 mu-law expansion (standard table-free form).
fn mulaw_to_f32(byte: u8) -> f32 {
    let b = !byte;
    let sign = if b & 0x80 != 0 { -1.0 } else { 1.0 };
    let exponent = ((b >> 4) & 0x07) as i32;
    let mantissa = (b & 0x0F) as i32;
    let sample = ((mantissa << 3) + 0x84) << exponent;
    sign * (sample - 0x84) as f32 / 32124.0
}

/// G.711 A-law expansion.
fn alaw_to_f32(byte: u8) -> f32 {
    let b = byte ^ 0x55;
    let sign = if b & 0x80 != 0 { -1.0 } else { 1.0 };
    let exponent = ((b >> 4) & 0x07) as i32;
    let mantissa = (b & 0x0F) as i32;
    let sample = if exponent == 0 {
        (mantissa << 4) + 8
    } else {
        ((mantissa << 4) + 0x108) << (exponent - 1)
    };
    sign * sample as f32 / 32256.0
}

// ---------- AIFF / AIFC ----------

/// AIFF/AIFC decoder: COMM + SSND chunks, big-endian PCM
/// 8/16/24/32 (8-bit AIFF is signed, unlike WAV), `sowt`
/// little-endian PCM, `in24`/`in32` big-endian PCM,
/// `fl32`/`fl64` float, and AIFC mu-law / A-law. The whole file image is held in memory; seek is a
/// frame jump.
pub struct AiffDecoder {
    data: Vec<u8>,
    format: AudioFormat,
    encoding: WavEncoding,
    bits_per_sample: u16,
    little_endian: bool,
    data_start: usize,
    total: u64,
    position: u64,
}

fn extended80(b: &[u8]) -> f64 {
    if b.len() < 10 {
        return 0.0;
    }
    let sign = if b[0] & 0x80 != 0 { -1.0 } else { 1.0 };
    let exp = (((b[0] & 0x7F) as i32) << 8) | b[1] as i32;
    let mut mantissa = 0u64;
    for &byte in &b[2..10] {
        mantissa = (mantissa << 8) | byte as u64;
    }
    if exp == 0 && mantissa == 0 {
        return 0.0;
    }
    // 64-bit mantissa with explicit integer bit, bias 16383.
    sign * (mantissa as f64 / (1u64 << 63) as f64) * 2f64.powi(exp - 16383)
}

impl AiffDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        if data.len() < 12
            || &data[0..4] != b"FORM"
            || (&data[8..12] != b"AIFF" && &data[8..12] != b"AIFC")
        {
            return Err(DecodeError::Invalid("not an AIFF/AIFC file".into()));
        }
        let aifc = &data[8..12] == b"AIFC";
        let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let mut comm: Option<(u16, u64, u16, u32, WavEncoding, bool)> = None;
        // (start, len)
        let mut ssnd: Option<(usize, usize)> = None;
        // A malformed COMM/SSND still counts as the chunk:
        // ignoring it would let a second COMM/SSND take its
        // place past the duplicate check.
        let mut saw_comm = false;
        let mut saw_ssnd = false;
        let mut pos = 12usize;
        let mut chunk_count = 0usize;
        while pos + 8 <= data.len() {
            chunk_count += 1;
            if chunk_count > 100_000 {
                return Err(DecodeError::Invalid("AIFF has too many chunks".into()));
            }
            let id = &data[pos..pos + 4];
            let size = be32(&data[pos + 4..pos + 8]) as usize;
            let body = pos + 8;
            let body_end = (body + size).min(data.len());
            match id {
                b"COMM" => {
                    if saw_comm {
                        return Err(DecodeError::Invalid("AIFF has duplicate COMM".into()));
                    }
                    saw_comm = true;
                    if body_end - body < 18 {
                        return Err(DecodeError::Invalid("AIFF COMM chunk is truncated".into()));
                    }
                    let b = &data[body..body_end];
                    let channels = u16::from_be_bytes([b[0], b[1]]);
                    let frames = be32(&b[2..6]) as u64;
                    let bits = u16::from_be_bytes([b[6], b[7]]);
                    let rate = extended80(&b[8..18]).round() as u32;
                    if aifc && b.len() < 22 {
                        return Err(DecodeError::Invalid(
                            "AIFC COMM lacks compression type".into(),
                        ));
                    }
                    let (encoding, little) = if aifc {
                        match &b[18..22] {
                            b"NONE" | b"twos" => (WavEncoding::Int, false),
                            b"sowt" => (WavEncoding::Int, true),
                            b"in24" if bits == 24 => (WavEncoding::Int, false),
                            b"in32" if bits == 32 => (WavEncoding::Int, false),
                            b"in24" | b"in32" => {
                                return Err(DecodeError::Invalid(
                                    "AIFC in24/in32 tag does not match sample size".into(),
                                ))
                            }
                            b"fl32" if bits == 32 => (WavEncoding::Float, false),
                            b"fl64" if bits == 64 => (WavEncoding::Float, false),
                            b"fl32" | b"fl64" => {
                                return Err(DecodeError::Invalid(
                                    "AIFC float tag does not match sample size".into(),
                                ))
                            }
                            b"alaw" | b"ALAW" => (WavEncoding::ALaw, false),
                            b"ulaw" | b"ULAW" => (WavEncoding::MuLaw, false),
                            other => {
                                return Err(DecodeError::Unsupported(format!(
                                    "AIFC compression '{}' (only PCM/float/mu-law/A-law decode)",
                                    String::from_utf8_lossy(other)
                                )))
                            }
                        }
                    } else {
                        (WavEncoding::Int, false)
                    };
                    comm = Some((channels, frames, bits, rate, encoding, little));
                }
                b"SSND" => {
                    if saw_ssnd {
                        return Err(DecodeError::Invalid("AIFF has duplicate SSND".into()));
                    }
                    saw_ssnd = true;
                    if body_end - body < 8 {
                        return Err(DecodeError::Invalid("AIFF SSND chunk is truncated".into()));
                    }
                    let offset = be32(&data[body..body + 4]) as usize;
                    if offset > body_end - body - 8 {
                        return Err(DecodeError::Invalid(format!(
                            "AIFF SSND offset {offset} is past its {}-byte chunk",
                            body_end - body
                        )));
                    }
                    let start = body + 8 + offset;
                    ssnd = Some((start, body_end - start));
                }
                _ => {}
            }
            pos = body + size + (size & 1);
        }
        let (channels, frames, bits, rate, encoding, little) =
            comm.ok_or_else(|| DecodeError::Invalid("AIFF has no COMM chunk".into()))?;
        let (data_start, data_len) =
            ssnd.ok_or_else(|| DecodeError::Invalid("AIFF has no SSND chunk".into()))?;
        if channels == 0 || rate == 0 {
            return Err(DecodeError::Invalid(
                "AIFF COMM has zero channels/rate".into(),
            ));
        }
        validate_format_fields(channels, rate, bits, encoding, "AIFF")?;
        let bytes_per_frame = match encoding {
            WavEncoding::MuLaw | WavEncoding::ALaw => channels as usize,
            _ => channels as usize * ((bits as usize + 7) / 8).max(1),
        };
        let available = (data_len / bytes_per_frame.max(1)) as u64;
        if frames > 0 && available == 0 {
            // COMM declares audio the SSND does not hold:
            // opening as a silent empty file is false-ready.
            return Err(DecodeError::Invalid(format!(
                "AIFF COMM claims {frames} frames but SSND holds none"
            )));
        }
        Ok(Self {
            data,
            format: AudioFormat {
                sample_rate: rate,
                channels,
            },
            encoding,
            bits_per_sample: bits,
            little_endian: little,
            data_start,
            total: if frames > 0 {
                frames.min(available)
            } else {
                available
            },
            position: 0,
        })
    }

    fn bytes_per_frame(&self) -> usize {
        match self.encoding {
            WavEncoding::MuLaw | WavEncoding::ALaw => self.format.channels as usize,
            _ => self.format.channels as usize * ((self.bits_per_sample as usize + 7) / 8).max(1),
        }
    }
}

impl Decoder for AiffDecoder {
    fn codec_name(&self) -> &'static str {
        "AIFF"
    }
    fn format(&self) -> AudioFormat {
        self.format
    }
    fn total_frames(&self) -> Option<u64> {
        Some(self.total)
    }
    fn position_frames(&self) -> u64 {
        self.position
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        self.position = frame.min(self.total);
        Ok(())
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        let remaining = self.total.saturating_sub(self.position);
        let want = (max_frames as u64).min(remaining) as usize;
        if want == 0 {
            return Ok(0);
        }
        let ch = self.format.channels as usize;
        let bps = match self.encoding {
            WavEncoding::MuLaw | WavEncoding::ALaw => 1,
            _ => ((self.bits_per_sample as usize + 7) / 8).max(1),
        };
        let start = self.data_start + self.position as usize * self.bytes_per_frame();
        for f in 0..want {
            for c in 0..ch {
                let off = start + f * self.bytes_per_frame() + c * bps;
                let s = match self.data.get(off..off + bps) {
                    Some(s) => s,
                    None => {
                        self.position += f as u64;
                        return Ok(f);
                    }
                };
                let v = match self.encoding {
                    WavEncoding::MuLaw => mulaw_to_f32(s[0]),
                    WavEncoding::ALaw => alaw_to_f32(s[0]),
                    WavEncoding::Float => {
                        if bps == 8 {
                            let mut b = [0u8; 8];
                            b.copy_from_slice(s);
                            f64::from_be_bytes(b) as f32
                        } else if bps == 4 {
                            f32::from_be_bytes([s[0], s[1], s[2], s[3]])
                        } else {
                            0.0
                        }
                    }
                    _ => match bps {
                        // 8-bit AIFF PCM is signed.
                        1 => s[0] as i8 as f32 / 128.0,
                        2 => {
                            let v = if self.little_endian {
                                i16::from_le_bytes([s[0], s[1]])
                            } else {
                                i16::from_be_bytes([s[0], s[1]])
                            };
                            v as f32 / 32768.0
                        }
                        3 => {
                            let v = if self.little_endian {
                                ((s[2] as i32) << 24) | ((s[1] as i32) << 16) | ((s[0] as i32) << 8)
                            } else {
                                ((s[0] as i32) << 24) | ((s[1] as i32) << 16) | ((s[2] as i32) << 8)
                            };
                            v as f32 / 2147483648.0
                        }
                        4 => {
                            let v = if self.little_endian {
                                i32::from_le_bytes([s[0], s[1], s[2], s[3]])
                            } else {
                                i32::from_be_bytes([s[0], s[1], s[2], s[3]])
                            };
                            v as f32 / 2147483648.0
                        }
                        _ => 0.0,
                    },
                };
                out.push(if v.is_finite() {
                    v.clamp(-1.0, 1.0)
                } else {
                    0.0
                });
            }
        }
        self.position += want as u64;
        Ok(want)
    }
}

// ---------- ADPCM block decoding ----------

const IMA_STEP: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];
const IMA_INDEX_ADJUST: [i32; 8] = [-1, -1, -1, -1, 2, 4, 6, 8];

fn ima_nibble(predictor: &mut i32, index: &mut i32, nibble: u8) -> f32 {
    let step = IMA_STEP[(*index).clamp(0, 88) as usize];
    let mut diff = step >> 3;
    if nibble & 4 != 0 {
        diff += step;
    }
    if nibble & 2 != 0 {
        diff += step >> 1;
    }
    if nibble & 1 != 0 {
        diff += step >> 2;
    }
    if nibble & 8 != 0 {
        *predictor -= diff;
    } else {
        *predictor += diff;
    }
    *predictor = (*predictor).clamp(-32768, 32767);
    *index = (*index + IMA_INDEX_ADJUST[(nibble & 7) as usize]).clamp(0, 88);
    *predictor as f32 / 32768.0
}

/// One IMA ADPCM block -> interleaved f32, `samples` frames.
/// Header per channel: predictor i16, step index u8, reserved u8.
/// Nibbles are low-first, in 4-byte groups rotating channels.
fn decode_ima_block(block: &[u8], channels: usize, samples: usize) -> Vec<f32> {
    if samples == 0 || block.len() < 4 * channels {
        return Vec::new();
    }
    let mut predictor = vec![0i32; channels];
    let mut index = vec![0i32; channels];
    let mut per_channel: Vec<Vec<f32>> = vec![Vec::with_capacity(samples); channels];
    for ch in 0..channels {
        let h = &block[ch * 4..ch * 4 + 4];
        predictor[ch] = i16::from_le_bytes([h[0], h[1]]) as i32;
        index[ch] = (h[2] as i32).min(88);
        per_channel[ch].push(predictor[ch] as f32 / 32768.0);
    }
    let mut pos = 4 * channels;
    'outer: while per_channel[0].len() < samples {
        for ch in 0..channels {
            for _ in 0..4 {
                if per_channel[ch].len() >= samples {
                    break;
                }
                let Some(&byte) = block.get(pos) else {
                    break 'outer;
                };
                pos += 1;
                let lo = ima_nibble(&mut predictor[ch], &mut index[ch], byte & 0x0F);
                per_channel[ch].push(lo);
                if per_channel[ch].len() < samples {
                    let hi = ima_nibble(&mut predictor[ch], &mut index[ch], byte >> 4);
                    per_channel[ch].push(hi);
                }
            }
        }
    }
    interleave(&per_channel, samples)
}

const MS_ADAPT: [i32; 16] = [
    230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230,
];
const MS_DEFAULT_COEFFS: [(i32, i32); 7] = [
    (256, 0),
    (512, -256),
    (0, 0),
    (192, 64),
    (240, 0),
    (460, -208),
    (392, -232),
];

/// One Microsoft ADPCM block -> interleaved f32, `samples`
/// frames. Header fields are grouped across channels: predictor
/// index bytes, then deltas, then sample1s, then sample2s
/// (sample2 is the first output frame, sample1 the second).
/// Nibbles are high-first, alternating channels per nibble.
fn decode_ms_block(
    block: &[u8],
    channels: usize,
    samples: usize,
    coeffs: &[(i32, i32)],
) -> Vec<f32> {
    if samples == 0 || block.len() < 7 * channels {
        return Vec::new();
    }
    let coeffs = if coeffs.is_empty() {
        &MS_DEFAULT_COEFFS[..]
    } else {
        coeffs
    };
    let mut coeff = vec![(256i32, 0i32); channels];
    let mut delta = vec![0i32; channels];
    let mut sample1 = vec![0i32; channels];
    let mut sample2 = vec![0i32; channels];
    for ch in 0..channels {
        let pred_idx = (block[ch] as usize).min(coeffs.len() - 1);
        coeff[ch] = coeffs[pred_idx];
        let d = channels + ch * 2;
        delta[ch] = i16::from_le_bytes([block[d], block[d + 1]]) as i32;
        let s1 = channels + 2 * channels + ch * 2;
        sample1[ch] = i16::from_le_bytes([block[s1], block[s1 + 1]]) as i32;
        let s2 = channels + 4 * channels + ch * 2;
        sample2[ch] = i16::from_le_bytes([block[s2], block[s2 + 1]]) as i32;
    }
    let mut per_channel: Vec<Vec<f32>> = vec![Vec::with_capacity(samples); channels];
    for ch in 0..channels {
        per_channel[ch].push(sample2[ch] as f32 / 32768.0);
        if samples > 1 {
            per_channel[ch].push(sample1[ch] as f32 / 32768.0);
        }
    }
    let mut pos = 7 * channels;
    let mut high = true;
    while per_channel[0].len() < samples {
        for ch in 0..channels {
            if per_channel[ch].len() >= samples {
                continue;
            }
            let Some(&byte) = block.get(pos) else {
                return interleave(&per_channel, samples);
            };
            let nibble = if high { byte >> 4 } else { byte & 0x0F };
            if high {
                high = false;
            } else {
                high = true;
                pos += 1;
            }
            let signed = if nibble < 8 {
                nibble as i32
            } else {
                nibble as i32 - 16
            };
            let (c1, c2) = coeff[ch];
            // Producer coefficients can be i16 extremes:
            // sample1*c1 + sample2*c2 overflows i32
            // (panic in debug, wrapped predictor in release).
            let pred = (((sample1[ch] as i64 * c1 as i64 + sample2[ch] as i64 * c2 as i64) >> 8)
                + delta[ch] as i64 * signed as i64)
                .clamp(-32768, 32767) as i32;
            delta[ch] = ((MS_ADAPT[nibble as usize] * delta[ch]) >> 8).max(16);
            sample2[ch] = sample1[ch];
            sample1[ch] = pred;
            per_channel[ch].push(pred as f32 / 32768.0);
        }
    }
    interleave(&per_channel, samples)
}

fn interleave(per_channel: &[Vec<f32>], samples: usize) -> Vec<f32> {
    let frames = per_channel
        .iter()
        .map(|c| c.len())
        .min()
        .unwrap_or(0)
        .min(samples);
    let mut out = Vec::with_capacity(frames * per_channel.len());
    for i in 0..frames {
        for ch in per_channel {
            out.push(ch[i]);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    /// Minimal WAV writer for generated fixtures.
    pub fn wav_bytes(
        sample_rate: u32,
        channels: u16,
        bits: u16,
        format_tag: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let block_align = channels * ((bits + 7) / 8);
        let byte_rate = sample_rate * block_align as u32;
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&format_tag.to_le_bytes());
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&byte_rate.to_le_bytes());
        out.extend_from_slice(&block_align.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    pub fn wav_i16(sample_rate: u32, channels: u16, samples: &[i16]) -> Vec<u8> {
        let mut data = Vec::new();
        for s in samples {
            data.extend_from_slice(&s.to_le_bytes());
        }
        wav_bytes(sample_rate, channels, 16, 1, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;
    use std::io::Cursor;

    #[test]
    fn oversized_and_non_regular_audio_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-decoder-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Sparse FLAC-magic file one byte over the 1 GiB
        // whole-file audio cap: honest too-large error from
        // metadata, not a giant allocation.
        let path = dir.join("huge.flac");
        std::fs::write(&path, b"fLaC").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(crate::bounded::MAX_AUDIO_FILE_BYTES + 1).unwrap();
        drop(f);
        match open_decoder(&path) {
            Err(DecodeError::Io(e)) => {
                assert!(e.to_string().contains("too large"), "{e}");
            }
            other => panic!("expected too-large Io error, got {:?}", other.map(|_| ())),
        }
        // A directory is not a regular file.
        assert!(open_decoder(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m4a_aac_opens_decodable_with_exact_frames() {
        let dir = std::env::temp_dir().join(format!("crabby-decoder-mp4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Spec-built fixture: 8065 access units of filler
        // payload, so the index is exact and decodable is
        // claimed from the config, but no PCM is asserted
        // from filler bytes.
        let path = dir.join("song.m4a");
        std::fs::write(&path, crate::mp4::test_fixtures::sample_m4a()).unwrap();

        let info = probe_audio(&path).unwrap();
        assert_eq!(info.codec, "AAC LC");
        assert_eq!(info.format.sample_rate, 44_100);
        assert_eq!(info.format.channels, 2);
        assert_eq!(info.total_frames, Some(8065 * 1024));
        assert!((info.duration_secs.unwrap() - 8065.0 * 1024.0 / 44_100.0).abs() < 1e-9);
        assert!(info.decodable);
        assert_eq!(info.unsupported_reason, None);

        let mut dec = open_decoder(&path).unwrap();
        assert_eq!(dec.codec_name(), "AAC LC");
        assert!(dec.decodable());
        assert_eq!(dec.total_frames(), Some(8065 * 1024));
        // Seek within the first frame (seeking later would
        // prime the filterbank by decoding a filler frame).
        dec.seek_frame(17).unwrap();
        assert_eq!(dec.position_frames(), 0);

        // The ffmpeg-generated fixture decodes for real
        // through the same open/probe path (reference PCM
        // stats are asserted in crate::mp4 tests). Coded
        // count includes the priming frame: 23 x 1024.
        let fixture = dir.join("fixture.m4a");
        std::fs::write(
            &fixture,
            include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.m4a"),
        )
        .unwrap();
        let info = probe_audio(&fixture).unwrap();
        assert_eq!(info.codec, "AAC LC");
        assert!(info.decodable);
        assert_eq!(info.total_frames, Some(23 * 1024));
        let mut dec = open_decoder(&fixture).unwrap();
        let mut out = Vec::new();
        let mut frames = 0usize;
        let mut peak = 0f32;
        loop {
            out.clear();
            let got = dec.read_frames(&mut out, 4096).unwrap();
            if got == 0 {
                break;
            }
            peak = out.iter().fold(peak, |m, x| m.max(x.abs()));
            frames += got;
        }
        assert_eq!(frames, 23 * 1024);
        assert!(peak > 0.5, "decoded tone is not silence: peak {peak}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alac_m4a_opens_decodable_with_exact_frames() {
        let dir = std::env::temp_dir().join(format!("crabby-decoder-alac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Spec-built index fixture: payloads are filler,
        // so synthesis must refuse them by name, with no
        // fake PCM, while the index stays exact.
        let path = dir.join("song.m4a");
        std::fs::write(&path, crate::mp4::test_fixtures::sample_alac_m4a()).unwrap();

        let info = probe_audio(&path).unwrap();
        assert_eq!(info.codec, "ALAC");
        assert_eq!(info.format.sample_rate, 48_000);
        assert_eq!(info.format.channels, 2);
        assert_eq!(info.total_frames, Some(9192));
        assert!((info.duration_secs.unwrap() - 9192.0 / 48_000.0).abs() < 1e-12);
        assert!(info.decodable);
        assert_eq!(info.unsupported_reason, None);

        let mut dec = open_decoder(&path).unwrap();
        assert_eq!(dec.codec_name(), "ALAC");
        assert!(dec.decodable());
        assert_eq!(dec.total_frames(), Some(9192));
        // Seek lands on the containing frame's first sample.
        dec.seek_frame(4096 + 17).unwrap();
        assert_eq!(dec.position_frames(), 4096);
        dec.seek_frame(u64::MAX).unwrap();
        assert_eq!(dec.position_frames(), 9192);
        dec.seek_frame(0).unwrap();
        let mut out = Vec::new();
        // Filler payload starts with a PCE element tag:
        // refused by name, no PCM emitted.
        match dec.read_frames(&mut out, 16) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("PCE"), "{m}"),
            other => panic!("expected Unsupported PCE, got {other:?}"),
        }
        assert!(out.is_empty(), "no fake PCM");

        // The ffmpeg-generated fixture decodes for real
        // through the same open/probe path (sample-exact
        // hashes are asserted in crate::alac tests).
        let fixture = dir.join("fixture.m4a");
        std::fs::write(
            &fixture,
            include_bytes!("../tests/fixtures/alac-stereo16-ffmpeg.m4a"),
        )
        .unwrap();
        let info = probe_audio(&fixture).unwrap();
        assert!(info.decodable);
        assert_eq!(info.total_frames, Some(5000));
        let mut dec = open_decoder(&fixture).unwrap();
        let mut frames = 0usize;
        loop {
            out.clear();
            let got = dec.read_frames(&mut out, 1024).unwrap();
            if got == 0 {
                break;
            }
            frames += got;
        }
        assert_eq!(frames, 5000);
        assert_eq!(dec.position_frames(), 5000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adts_aac_probe_routes_to_aac_decoder_not_mp3() {
        // Raw ADTS and ID3-tagged ADTS both route to the AAC
        // index (layer bits 00), never the MP3 parser.
        for tagged in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "crabby-decoder-aac-{}-{tagged}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("song.aac");
            let mut bytes = Vec::new();
            if tagged {
                bytes.extend_from_slice(b"ID3\x04\x00\x00\x00\x00\x00\x00");
            }
            for _ in 0..43 {
                bytes.extend(crate::aac::test_fixtures::lc_stereo(100));
            }
            std::fs::write(&path, &bytes).unwrap();

            let info = probe_audio(&path).unwrap();
            assert_eq!(info.codec, "AAC LC");
            assert_eq!(info.format.sample_rate, 44_100);
            assert_eq!(info.format.channels, 2);
            assert_eq!(info.total_frames, Some(43 * 1024));
            assert!((info.duration_secs.unwrap() - 43.0 * 1024.0 / 44_100.0).abs() < 1e-9);
            // AAC-LC stereo is in the decodable subset.
            assert!(info.decodable);
            assert!(info.unsupported_reason.is_none());

            let mut dec = open_decoder(&path).unwrap();
            assert_eq!(dec.codec_name(), "AAC LC");
            assert!(dec.decodable());
            // Filler payload is not real spectral data:
            // reading fails honestly, no faked PCM.
            let mut out = Vec::new();
            assert!(dec.read_frames(&mut out, 16).is_err());
            assert!(out.is_empty());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn decode_all(bytes: Vec<u8>) -> (AudioFormat, Vec<f32>) {
        let mut dec = WavDecoder::new(Cursor::new(bytes)).unwrap();
        let format = dec.format();
        let mut out = Vec::new();
        loop {
            let n = dec.read_frames(&mut out, 64).unwrap();
            if n == 0 {
                break;
            }
        }
        (format, out)
    }

    #[test]
    fn wav_i16_stereo_exact_and_seek() {
        let samples: Vec<i16> = (0..1000)
            .map(|i| ((i * 37) % 60000 - 30000) as i16)
            .collect();
        let bytes = wav_i16(44100, 2, &samples);
        let mut dec = WavDecoder::new(Cursor::new(bytes)).unwrap();
        assert_eq!(dec.format().sample_rate, 44100);
        assert_eq!(dec.total_frames(), Some(500));
        assert!((dec.duration_secs().unwrap() - 500.0 / 44100.0).abs() < 1e-9);
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 10).unwrap(), 10);
        assert_eq!(dec.position_frames(), 10);
        for i in 0..20 {
            assert_eq!(out[i], samples[i] as f32 / 32768.0);
        }
        // Seek lands on the exact sample.
        dec.seek_frame(250).unwrap();
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 1).unwrap(), 1);
        assert_eq!(out[0], samples[500] as f32 / 32768.0);
        assert_eq!(dec.position_frames(), 251);
        // Seek past end clamps; read is EOF.
        dec.seek_frame(99999).unwrap();
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 10).unwrap(), 0);
    }

    #[test]
    fn wav_formats_8_24_32_float_mulaw() {
        // 8-bit unsigned
        let (_, out) = decode_all(wav_bytes(8000, 1, 8, 1, &[0, 128, 255]));
        assert_eq!(out, vec![-1.0, 0.0, 127.0 / 128.0]);
        // 24-bit
        let data = [0x00, 0x00, 0x40, 0x00, 0x00, 0xC0]; // +0.5, -0.5
        let (_, out) = decode_all(wav_bytes(48000, 1, 24, 1, &data));
        assert_eq!(out, vec![0.5, -0.5]);
        // float32
        let mut data = Vec::new();
        data.extend_from_slice(&0.25f32.to_le_bytes());
        data.extend_from_slice(&(-0.75f32).to_le_bytes());
        let (_, out) = decode_all(wav_bytes(48000, 1, 32, 3, &data));
        assert_eq!(out, vec![0.25, -0.75]);
        // mu-law silence is 0xFF, max negative 0x00
        let (_, out) = decode_all(wav_bytes(8000, 1, 8, 7, &[0xFF, 0x00, 0x80]));
        assert_eq!(out[0], 0.0);
        assert!(out[1] < -0.99 && out[2] > 0.99);
        // A-law silence 0xD5
        let (_, out) = decode_all(wav_bytes(8000, 1, 8, 6, &[0xD5]));
        assert!(out[0].abs() < 0.001);
    }

    #[test]
    fn wav_rejects_garbage_and_unsupported() {
        assert!(WavDecoder::new(Cursor::new(b"NOPE not wav at all".to_vec())).is_err());
        assert!(WavDecoder::new(Cursor::new(Vec::new())).is_err());
        // Format tag 0x2000 (AC-3 in WAV) is honestly unsupported.
        let bytes = wav_bytes(48000, 2, 16, 0x2000, &[0; 8]);
        match WavDecoder::new(Cursor::new(bytes)) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("8192")),
            other => panic!("expected Unsupported, got {:?}", other.map(|_| ())),
        }
        // Truncated data chunk decodes what exists, no panic.
        let mut bytes = wav_i16(44100, 1, &[1000, -1000, 2000]);
        bytes.truncate(bytes.len() - 3);
        let (_, out) = decode_all(bytes);
        assert_eq!(out.len(), 1); // 3 of 6 data bytes remain
    }

    #[test]
    fn proof10_wav_adpcm_fmt_extra_and_predictor_index_strict() {
        // Mono ADPCM WAV with caller-built fmt extra data.
        fn adpcm_wav(tag: u16, block_align: u16, extra: &[u8], data: &[u8]) -> Vec<u8> {
            let mut fmt = Vec::new();
            fmt.extend_from_slice(&tag.to_le_bytes());
            fmt.extend_from_slice(&1u16.to_le_bytes()); // channels
            fmt.extend_from_slice(&22050u32.to_le_bytes());
            fmt.extend_from_slice(&(22050u32 * block_align as u32).to_le_bytes());
            fmt.extend_from_slice(&block_align.to_le_bytes());
            fmt.extend_from_slice(&4u16.to_le_bytes()); // bits
            fmt.extend_from_slice(extra);
            let mut out = Vec::new();
            out.extend_from_slice(b"RIFF");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(b"WAVEfmt ");
            out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
            out.extend_from_slice(&fmt);
            if fmt.len() % 2 == 1 {
                out.push(0);
            }
            out.extend_from_slice(b"data");
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
            out
        }
        // MS ADPCM declaring 100 coefficient pairs while the
        // fmt chunk carries only the standard seven: the
        // table the file claims is not there, so opening with
        // a silently truncated table is false-ready.
        let mut extra = Vec::new();
        extra.extend_from_slice(&32u16.to_le_bytes()); // cbSize
        extra.extend_from_slice(&50u16.to_le_bytes()); // samples/block
        extra.extend_from_slice(&100u16.to_le_bytes()); // ncoef (lying)
        for (a, b) in MS_DEFAULT_COEFFS {
            extra.extend_from_slice(&(a as i16).to_le_bytes());
            extra.extend_from_slice(&(b as i16).to_le_bytes());
        }
        let block = [0u8; 32];
        assert!(
            WavDecoder::new(Cursor::new(adpcm_wav(0x02, 32, &extra, &block))).is_err(),
            "ncoef past the fmt chunk must be refused"
        );
        // cbSize claiming extra data past the fmt chunk.
        let mut extra = Vec::new();
        extra.extend_from_slice(&500u16.to_le_bytes()); // cbSize (lying)
        extra.extend_from_slice(&50u16.to_le_bytes());
        assert!(
            WavDecoder::new(Cursor::new(adpcm_wav(0x11, 32, &extra, &block))).is_err(),
            "cbSize past the fmt chunk must be refused"
        );
        // IMA block header step index 200 (valid 0..=88) used
        // to clamp to 88 and decode invented audio.
        let mut extra = Vec::new();
        extra.extend_from_slice(&2u16.to_le_bytes());
        extra.extend_from_slice(&57u16.to_le_bytes()); // samples/block
        let mut ima_block = [0u8; 32];
        ima_block[2] = 200; // step index
        let mut dec =
            WavDecoder::new(Cursor::new(adpcm_wav(0x11, 32, &extra, &ima_block))).unwrap();
        let mut out = Vec::new();
        assert!(
            dec.read_frames(&mut out, 57).is_err(),
            "IMA step index past 88 must be refused, not clamped"
        );
        // MS block predictor index 7 with seven coefficient
        // pairs (valid 0..=6) used to clamp to the last pair.
        let mut extra = Vec::new();
        extra.extend_from_slice(&32u16.to_le_bytes());
        extra.extend_from_slice(&50u16.to_le_bytes());
        extra.extend_from_slice(&7u16.to_le_bytes());
        for (a, b) in MS_DEFAULT_COEFFS {
            extra.extend_from_slice(&(a as i16).to_le_bytes());
            extra.extend_from_slice(&(b as i16).to_le_bytes());
        }
        let mut ms_block = [0u8; 32];
        ms_block[0] = 7; // predictor index
        let mut dec = WavDecoder::new(Cursor::new(adpcm_wav(0x02, 32, &extra, &ms_block))).unwrap();
        let mut out = Vec::new();
        assert!(
            dec.read_frames(&mut out, 50).is_err(),
            "MS predictor index past the coefficient table must be refused"
        );
    }

    #[test]
    fn adpcm_fixtures_match_ffmpeg_stats_and_seek() {
        // FFmpeg-encoded stereo 440 Hz sine, 0.25 s at 22050 Hz.
        // Reference (FFmpeg decode): IMA 6102 frames peak 0.0908
        // RMS 0.0593; MS 6072 frames peak 0.0892 RMS 0.0595.
        for (bytes, name, frames, peak, rms) in [
            (
                &include_bytes!("../tests/fixtures/tone-ima-adpcm.wav")[..],
                "WAV/IMA ADPCM",
                6102u64,
                0.0908f64,
                0.0593f64,
            ),
            (
                &include_bytes!("../tests/fixtures/tone-ms-adpcm.wav")[..],
                "WAV/MS ADPCM",
                6072,
                0.0892,
                0.0595,
            ),
        ] {
            let mut dec = WavDecoder::new(Cursor::new(bytes.to_vec())).unwrap();
            assert_eq!(dec.codec_name(), name);
            assert_eq!(dec.format().channels, 2);
            assert_eq!(dec.format().sample_rate, 22050);
            assert_eq!(dec.total_frames(), Some(frames), "{name}");
            let (format, out) = decode_all(bytes.to_vec());
            assert_eq!(format.channels, 2);
            assert_eq!(out.len() as u64, frames * 2, "{name}");
            let got_peak = out.iter().fold(0.0f32, |m, s| m.max(s.abs())) as f64;
            let got_rms =
                (out.iter().map(|s| (*s as f64).powi(2)).sum::<f64>() / out.len() as f64).sqrt();
            assert!((got_peak - peak).abs() < 0.01, "{name} peak {got_peak}");
            assert!((got_rms - rms).abs() < 0.005, "{name} rms {got_rms}");
            // Block seek lands exactly: sample at frame 3000 via
            // seek equals the sequentially decoded sample.
            dec.seek_frame(3000).unwrap();
            let mut one = Vec::new();
            assert_eq!(dec.read_frames(&mut one, 1).unwrap(), 1);
            assert_eq!(one[0], out[6000], "{name} seek");
            assert_eq!(one[1], out[6001], "{name} seek");
            // Seek to end: EOF.
            dec.seek_frame(frames).unwrap();
            let mut none = Vec::new();
            assert_eq!(dec.read_frames(&mut none, 4).unwrap(), 0);
        }
    }

    #[test]
    fn aiff_pcm_and_aifc_mulaw() {
        // Synthetic AIFF: mono 22050 Hz, 16-bit BE samples.
        fn aiff(form: &[u8; 4], comm_extra: &[u8], bits: u16, data: &[u8]) -> Vec<u8> {
            let mut comm = Vec::new();
            comm.extend_from_slice(&1u16.to_be_bytes()); // channels
            comm.extend_from_slice(&3u32.to_be_bytes()); // frames
            comm.extend_from_slice(&bits.to_be_bytes());
            // 22050 Hz as 80-bit extended: exponent field 16383+14, mantissa
            // 22050 / 2^14 = 1.346... -> 0xAC44 << 48.
            comm.extend_from_slice(&[0x40, 0x0D, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]);
            comm.extend_from_slice(comm_extra);
            let mut ssnd = Vec::new();
            ssnd.extend_from_slice(&0u32.to_be_bytes());
            ssnd.extend_from_slice(&0u32.to_be_bytes());
            ssnd.extend_from_slice(data);
            let mut out = Vec::new();
            out.extend_from_slice(b"FORM");
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(form);
            for (id, body) in [(b"COMM", &comm), (b"SSND", &ssnd)] {
                out.extend_from_slice(id);
                out.extend_from_slice(&(body.len() as u32).to_be_bytes());
                out.extend_from_slice(body);
                if body.len() % 2 == 1 {
                    out.push(0);
                }
            }
            out
        }
        let mut data = Vec::new();
        for s in [0i16, 16384, -16384] {
            data.extend_from_slice(&s.to_be_bytes());
        }
        let mut dec = AiffDecoder::new(aiff(b"AIFF", &[], 16, &data)).unwrap();
        assert_eq!(dec.format().sample_rate, 22050);
        assert_eq!(dec.total_frames(), Some(3));
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 8).unwrap(), 3);
        assert_eq!(out, vec![0.0, 0.5, -0.5]);
        dec.seek_frame(2).unwrap();
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 1).unwrap(), 1);
        assert_eq!(out, vec![-0.5]);
        // AIFC mu-law: 0xFF is silence.
        let mut extra = b"ulaw".to_vec();
        extra.push(0); // empty pascal name
        let mut dec = AiffDecoder::new(aiff(b"AIFC", &extra, 8, &[0xFF, 0x00, 0x80])).unwrap();
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 8).unwrap(), 3);
        assert_eq!(out[0], 0.0);
        assert!(out[1] < -0.99 && out[2] > 0.99);
        // Unknown AIFC compression is named.
        let mut extra = b"ima4".to_vec();
        extra.push(0);
        match AiffDecoder::new(aiff(b"AIFC", &extra, 16, &data)) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("ima4"), "{m}"),
            other => panic!("expected Unsupported, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn wav_extensible_and_extra_chunks() {
        // fmt extensible (tag 0xFFFE, subformat PCM) + a LIST chunk
        // before data.
        let mut fmt = Vec::new();
        fmt.extend_from_slice(&0xFFFEu16.to_le_bytes());
        fmt.extend_from_slice(&1u16.to_le_bytes()); // channels
        fmt.extend_from_slice(&22050u32.to_le_bytes());
        fmt.extend_from_slice(&(22050u32 * 2).to_le_bytes());
        fmt.extend_from_slice(&2u16.to_le_bytes()); // block align
        fmt.extend_from_slice(&16u16.to_le_bytes()); // bits
        fmt.extend_from_slice(&22u16.to_le_bytes()); // cbSize
        fmt.extend_from_slice(&16u16.to_le_bytes()); // valid bits
        fmt.extend_from_slice(&0u32.to_le_bytes()); // channel mask
        fmt.extend_from_slice(&1u16.to_le_bytes()); // subformat = PCM
                                                    // KSDATAFORMAT_SUBTYPE_PCM GUID tail.
        fmt.extend_from_slice(&[
            0, 0, 0, 0, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
        ]);
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
        out.extend_from_slice(&fmt);
        out.extend_from_slice(b"LIST");
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(b"hello");
        out.push(0); // word align pad
        out.extend_from_slice(b"data");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&16384i16.to_le_bytes());
        out.extend_from_slice(&(-16384i16).to_le_bytes());
        let (format, samples) = decode_all(out);
        assert_eq!(format.sample_rate, 22050);
        assert_eq!(samples, vec![0.5, -0.5]);
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::*;
    use std::io::Cursor;

    fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn fmt_pcm() -> Vec<u8> {
        let mut fmt = Vec::new();
        fmt.extend_from_slice(&1u16.to_le_bytes());
        fmt.extend_from_slice(&1u16.to_le_bytes());
        fmt.extend_from_slice(&22050u32.to_le_bytes());
        fmt.extend_from_slice(&44100u32.to_le_bytes());
        fmt.extend_from_slice(&2u16.to_le_bytes());
        fmt.extend_from_slice(&16u16.to_le_bytes());
        chunk(b"fmt ", &fmt)
    }

    fn riff(form: &[u8; 4], chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(form);
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }

    fn ds64(data_size: u64, sample_count: u64) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u64.to_le_bytes()); // riffSize
        body.extend_from_slice(&data_size.to_le_bytes());
        body.extend_from_slice(&sample_count.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // tableLength
        chunk(b"ds64", &body)
    }

    fn data_sentinel(samples: &[i16]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"data");
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        for s in samples {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    #[test]
    fn proof8_rf64_sentinel_without_ds64_is_refused() {
        // RF64 data size is the 0xFFFFFFFF sentinel and the
        // real size lives in ds64. Without a preceding ds64
        // the decoder must refuse, not open as a silent
        // zero-frame file.
        let bytes = riff(b"RF64", &[fmt_pcm(), data_sentinel(&[16384, -16384])]);
        match WavDecoder::new(Cursor::new(bytes)) {
            Err(DecodeError::Invalid(m)) => assert!(m.contains("ds64"), "{m}"),
            other => panic!(
                "expected Invalid ds64 error, got {:?}",
                other.map(|d| d.total_frames())
            ),
        }
        // A ds64 too small to carry dataSize is the same lie.
        let tiny = chunk(b"ds64", &[0u8; 8]);
        let bytes = riff(b"RF64", &[tiny, fmt_pcm(), data_sentinel(&[1, 2])]);
        assert!(WavDecoder::new(Cursor::new(bytes)).is_err());
    }

    #[test]
    fn proof8_rf64_ds64_data_size_honoured() {
        let bytes = riff(
            b"RF64",
            &[ds64(4, 2), fmt_pcm(), data_sentinel(&[16384, -16384])],
        );
        let mut dec = WavDecoder::new(Cursor::new(bytes)).unwrap();
        assert_eq!(dec.total_frames(), Some(2));
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 8).unwrap(), 2);
        assert_eq!(out, vec![0.5, -0.5]);
    }

    #[test]
    fn proof8_wav_duplicate_fmt_and_ds64_refused() {
        // A second fmt silently replacing the first is a
        // Franken-format (AIFF duplicate COMM already refuses).
        let data = chunk(b"data", &[0, 0, 0, 0]);
        let bytes = riff(b"RIFF", &[fmt_pcm(), fmt_pcm(), data]);
        match WavDecoder::new(Cursor::new(bytes)) {
            Err(DecodeError::Invalid(m)) => assert!(m.contains("duplicate"), "{m}"),
            other => panic!("expected duplicate fmt error, got {:?}", other.map(|_| ())),
        }
        let bytes = riff(
            b"RF64",
            &[ds64(4, 2), ds64(4, 2), fmt_pcm(), data_sentinel(&[1, 2])],
        );
        assert!(WavDecoder::new(Cursor::new(bytes)).is_err());
    }

    #[test]
    fn proof8_wav_extensible_guid_and_cbsize_validated() {
        let build = |cb_size: u16, guid_tail: [u8; 14]| {
            let mut fmt = Vec::new();
            fmt.extend_from_slice(&0xFFFEu16.to_le_bytes());
            fmt.extend_from_slice(&1u16.to_le_bytes());
            fmt.extend_from_slice(&22050u32.to_le_bytes());
            fmt.extend_from_slice(&44100u32.to_le_bytes());
            fmt.extend_from_slice(&2u16.to_le_bytes());
            fmt.extend_from_slice(&16u16.to_le_bytes());
            fmt.extend_from_slice(&cb_size.to_le_bytes());
            fmt.extend_from_slice(&16u16.to_le_bytes()); // valid bits
            fmt.extend_from_slice(&0u32.to_le_bytes()); // channel mask
            fmt.extend_from_slice(&1u16.to_le_bytes()); // subformat PCM
            fmt.extend_from_slice(&guid_tail);
            let data = chunk(b"data", &[0, 64, 0, 192]);
            riff(b"RIFF", &[chunk(b"fmt ", &fmt), data])
        };
        // Real KSDATAFORMAT_SUBTYPE_PCM tail.
        let real_tail = [
            0, 0, 0, 0, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
        ];
        let mut dec = WavDecoder::new(Cursor::new(build(22, real_tail))).unwrap();
        assert_eq!(dec.total_frames(), Some(2));
        // A zeroed GUID tail is not the PCM subformat GUID:
        // the first two bytes alone must not claim PCM.
        match WavDecoder::new(Cursor::new(build(22, [0u8; 14]))) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("GUID"), "{m}"),
            other => panic!("expected GUID refusal, got {:?}", other.map(|_| ())),
        }
        // cbSize must cover the extensible fields it claims.
        assert!(WavDecoder::new(Cursor::new(build(0, real_tail))).is_err());
    }

    #[test]
    fn proof11_aiff_in24_malformed_duplicate_and_ssnd_offset() {
        fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(id);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(0);
            }
            out
        }
        fn comm(bits: u16, extra: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&1u16.to_be_bytes());
            body.extend_from_slice(&3u32.to_be_bytes()); // frames
            body.extend_from_slice(&bits.to_be_bytes());
            body.extend_from_slice(&[0x40, 0x0D, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]);
            body.extend_from_slice(extra);
            body
        }
        fn ssnd(offset: u32, data: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            body.extend_from_slice(data);
            body
        }
        fn form(kind: &[u8; 4], chunks: &[Vec<u8>]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"FORM");
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(kind);
            for c in chunks {
                out.extend_from_slice(c);
            }
            out
        }
        // AIFC in24 is plain big-endian 24-bit PCM.
        let data24 = [0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0xC0, 0x00, 0x00];
        let mut dec = AiffDecoder::new(form(
            b"AIFC",
            &[
                chunk(b"COMM", &comm(24, b"in24\0")),
                chunk(b"SSND", &ssnd(0, &data24)),
            ],
        ))
        .expect("in24 decodes");
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 8).unwrap(), 3);
        assert_eq!(out, vec![0.0, 0.5, -0.5]);
        // in24 with a mismatched sample size is corrupt, not PCM.
        assert!(AiffDecoder::new(form(
            b"AIFC",
            &[
                chunk(b"COMM", &comm(16, b"in24\0")),
                chunk(b"SSND", &ssnd(0, &data24)),
            ],
        ))
        .is_err());
        // A malformed first COMM does not vanish so a second
        // COMM can take its place (duplicate-chunk bypass).
        assert!(AiffDecoder::new(form(
            b"AIFF",
            &[
                chunk(b"COMM", &[0, 1, 0, 3]),
                chunk(b"COMM", &comm(16, &[])),
                chunk(b"SSND", &ssnd(0, &[0, 0, 0x40, 0, 0xC0, 0])),
            ],
        ))
        .is_err());
        // SSND offset past the chunk: COMM claims 3 frames,
        // so opening as a silent 0-frame file is false-ready.
        assert!(AiffDecoder::new(form(
            b"AIFF",
            &[
                chunk(b"COMM", &comm(16, &[])),
                chunk(b"SSND", &ssnd(9999, &[0, 0, 0x40, 0, 0xC0, 0])),
            ],
        ))
        .is_err());
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_ms_adpcm_extreme_coeffs_do_not_overflow() {
        // pred idx 0, delta 0, sample1 = sample2 = -32768,
        // one nibble byte: predictor math must widen to i64.
        let block = [0u8, 0, 0, 0, 0x80, 0, 0x80, 0x00];
        let out = decode_ms_block(&block, 1, 3, &[(-32768, -32768)]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[2], 32767.0 / 32768.0);
    }
}
