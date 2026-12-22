//! Video container demux + frame decoding, pure Rust.
//!
//! What is real here:
//! - **AVI** (RIFF, incl. OpenDML `AVIX` continuation segments):
//!   `avih`/`strh`/`strf` stream headers, `movi` chunk walk
//!   (nested `rec ` lists included), a frame index with
//!   timestamps, and the audio stream's chunks.
//! - **MP4/MOV** (ISO-BMFF): `moov/trak/mdia/minf/stbl` walk,
//!   sample table (`stts`/`stsz`/`stsc`/`stco`/`co64`/`stss`)
//!   expanded into a sample index with timestamps, plus the
//!   [`crate::mp4`] probe (brands, track list with `esds`
//!   codec resolution, `ilst` metadata, `chpl` chapters,
//!   faststart layout) attached to [`VideoInfo`].
//! - **Frame decoding** for intra-only codecs that need no
//!   motion compensation: Motion JPEG (`MJPG`/`jpeg`/`mjpa`/
//!   `mjpb`, via the render crate's JPEG decoder), uncompressed
//!   DIB/RGB (8-bit palette, 16-bit 555/565, 24/32-bit BGR(A),
//!   bottom-up or top-down), packed YUV 4:2:2 (`YUY2`/`UYVY`/
//!   `YVYU`), planar YUV 4:2:0 (`I420`/`IYUV`/`YV12`) and
//!   semi-planar `NV12`. YUV conversion is BT.601 limited range,
//!   which is what AVI/MP4 rawvideo carries; MJPEG frames go
//!   through the JFIF (full-range) JPEG path.
//! - **Audio track extraction**: an audio stream whose codec
//!   the audio side already decodes is handed back as a normal
//!   [`Decoder`], so the playback engine can play a video
//!   file's sound while the UI shows frames at the engine
//!   position. AVI: PCM/float/mu-law/A-law/ADPCM via a
//!   synthesized WAV wrapper, MPEG audio via
//!   [`crate::mp3::Mp3Index`]. MP4/MOV: AAC and ALAC through
//!   their whole-file decoders, MP3/FLAC/PCM by reassembling
//!   samples. Matroska/WebM: PCM, MPEG audio, AAC (ADTS
//!   synthesized from the ASC), FLAC and Vorbis from the
//!   demuxed frames.
//! - **H.264**: I pictures reconstruct (CAVLC/CABAC intra
//!   prediction, residual, deblocking — [`crate::h264_recon`])
//!   in MP4/MOV (`avcC`), Matroska (`V_MPEG4/ISO/AVC`
//!   CodecPrivate) and AVI (Annex B). `decodable` means
//!   keyframes decode; the inter-frame limit is stated in
//!   `unsupported_reason`.
//!
//! What is not: inter-frame decoding (H.264 P/B motion
//! compensation, HEVC/VP8/VP9/AV1/MPEG-4 Part 2/DivX/Xvid/
//! Theora/WMV...) — those frames are demuxed and indexed, and
//! reported `Unsupported` naming the codec, never faked with
//! a placeholder frame.
//! - **Matroska/WebM** (EBML, [`crate::matroska`]): container,
//!   track list (codec/language/flags/dims/rate), chapters and
//!   duration are real, embedded text subtitle cues are
//!   extracted from Clusters
//!   ([`crate::matroska::extract_subtitle_cues`]), and
//!   video/audio frames are demuxed into an index
//!   ([`crate::matroska::extract_frames`]) feeding the
//!   decoders above.
//!
//! Those are the remaining video gaps; see
//! `docs/MEDIA_VIDEO.md`.

use std::path::Path;

use render::image::Image;

use crate::decoder::{DecodeError, DecodeResult, Decoder, WavDecoder};
use crate::mp3::Mp3Index;

/// Hard caps so a corrupt header cannot force a giant allocation.
/// 8K UHD is 7680x4320; anything beyond is treated as corrupt.
const MAX_DIM: u32 = 16384;
const MAX_PIXELS: u64 = 7680 * 4320 * 2;

#[derive(Clone, Debug, PartialEq)]
pub struct VideoAudioInfo {
    /// Codec label, e.g. "MP3", "PCM", "AAC".
    pub codec: String,
    pub sample_rate: u32,
    pub channels: u16,
    /// True when [`VideoDecoder::audio_decoder`] can decode it.
    pub decodable: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VideoInfo {
    /// "AVI", "MP4/MOV", "Matroska" or "WebM".
    pub container: &'static str,
    /// Human codec label, e.g. "Motion JPEG", "H.264".
    pub codec: String,
    /// Raw fourcc / sample-entry type as text.
    pub fourcc: String,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub duration_secs: f64,
    pub frame_count: usize,
    /// True when frames actually decode (intra codecs above).
    pub decodable: bool,
    pub unsupported_reason: Option<String>,
    pub audio: Option<VideoAudioInfo>,
    /// Full Matroska/WebM probe (track list, chapters, title)
    /// when the container is EBML; `None` for AVI/MP4. The
    /// scalar fields above mirror its primary video/audio
    /// tracks, and `frame_count` is the demuxed frame index.
    pub matroska: Option<crate::matroska::MatroskaInfo>,
    /// Full MP4/M4A probe (brands, track list, metadata,
    /// chapters, layout) when the container is ISO-BMFF and
    /// the strict probe accepted it; `None` otherwise. The
    /// scalar fields above mirror its primary video/audio
    /// tracks where they overlap.
    pub mp4: Option<crate::mp4::Mp4Info>,
}

#[derive(Clone, Copy, Debug)]
struct FrameRef {
    offset: usize,
    len: usize,
    pts_secs: f64,
    keyframe: bool,
}

/// Pixel layout of the video stream, resolved at open time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PixFmt {
    Mjpeg,
    /// Uncompressed DIB: bits per pixel + palette present.
    Dib {
        bits: u16,
        top_down: bool,
    },
    Yuy2,
    Uyvy,
    Yvyu,
    I420,
    Yv12,
    Nv12,
    /// H.264: I pictures reconstruct (CAVLC/CABAC, deblocking);
    /// P/B pictures are refused by name (no motion
    /// compensation yet), so `decodable` means "keyframes
    /// decode", with the inter-frame limit in
    /// `unsupported_reason`.
    H264Intra,
    /// Demuxed/indexed only.
    Unsupported,
}

/// How an audio track's payload becomes a [`Decoder`].
enum AudioSource {
    /// AVI WAVEFORMATEX + concatenated chunks (WAV wrap).
    WaveFormat { format: Vec<u8>, data: Vec<u8> },
    /// Concatenated MPEG audio frames.
    Mp3(Vec<u8>),
    /// Synthesized ADTS stream (AAC raw frames + ASC header).
    Adts(Vec<u8>),
    /// Reassembled native FLAC stream.
    Flac(Vec<u8>),
    /// Vorbis header packets + audio packets.
    Vorbis {
        id_packet: Vec<u8>,
        setup_packet: Vec<u8>,
        packets: Vec<Vec<u8>>,
    },
    /// Whole-file MP4/M4A AAC (decoder re-probes `data`).
    Mp4Aac,
    /// Whole-file MP4/M4A ALAC.
    Mp4Alac,
}

struct AudioTrack {
    info: VideoAudioInfo,
    source: Option<AudioSource>,
}

pub struct VideoDecoder {
    data: Vec<u8>,
    info: VideoInfo,
    frames: Vec<FrameRef>,
    pix: PixFmt,
    /// AVI 8-bit palette (BGRA quads), when present.
    palette: Vec<[u8; 4]>,
    audio: Option<AudioTrack>,
    /// avcC record for H.264 (MP4 sample entry / Matroska
    /// CodecPrivate); `None` for Annex B carriage (AVI).
    h264_avcc: Option<Vec<u8>>,
}

impl VideoDecoder {
    pub fn info(&self) -> &VideoInfo {
        &self.info
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn frame_pts(&self, index: usize) -> Option<f64> {
        self.frames.get(index).map(|f| f.pts_secs)
    }

    pub fn is_keyframe(&self, index: usize) -> bool {
        self.frames.get(index).map(|f| f.keyframe).unwrap_or(false)
    }

    /// Index of the frame to show at `secs` (last frame with
    /// pts <= secs, clamped into range).
    pub fn frame_at_time(&self, secs: f64) -> usize {
        if self.frames.is_empty() {
            return 0;
        }
        let secs = if secs.is_finite() { secs.max(0.0) } else { 0.0 };
        match self.frames.binary_search_by(|f| {
            f.pts_secs
                .partial_cmp(&secs)
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => (i - 1).min(self.frames.len() - 1),
        }
    }

    /// Decode one frame to an ARGB8888 image.
    pub fn decode_frame(&self, index: usize) -> DecodeResult<Image> {
        let frame = self.frames.get(index).ok_or_else(|| {
            DecodeError::Invalid(format!(
                "video frame {index} out of range ({} frames)",
                self.frames.len()
            ))
        })?;
        if !self.info.decodable {
            return Err(DecodeError::Unsupported(
                self.info
                    .unsupported_reason
                    .clone()
                    .unwrap_or_else(|| format!("{} video decoding", self.info.codec)),
            ));
        }
        let payload = self
            .data
            .get(frame.offset..frame.offset + frame.len)
            .ok_or_else(|| DecodeError::Invalid("video frame past end of file".into()))?;
        let (w, h) = (self.info.width, self.info.height);
        match self.pix {
            PixFmt::Mjpeg => render::jpeg::decode_jpeg(payload)
                .map_err(|e| DecodeError::Invalid(format!("Motion JPEG frame {index}: {e:?}"))),
            PixFmt::Dib { bits, top_down } => {
                decode_dib(payload, w, h, bits, top_down, &self.palette)
            }
            PixFmt::Yuy2 => decode_packed422(payload, w, h, [0, 1, 2, 3]),
            PixFmt::Uyvy => decode_packed422(payload, w, h, [1, 0, 3, 2]),
            PixFmt::Yvyu => decode_packed422(payload, w, h, [0, 3, 2, 1]),
            PixFmt::I420 => decode_planar420(payload, w, h, false),
            PixFmt::Yv12 => decode_planar420(payload, w, h, true),
            PixFmt::Nv12 => decode_nv12(payload, w, h),
            PixFmt::H264Intra => decode_h264_intra(payload, self.h264_avcc.as_deref(), w, h),
            PixFmt::Unsupported => Err(DecodeError::Unsupported(format!(
                "{} video decoding is not implemented yet",
                self.info.codec
            ))),
        }
    }

    pub fn decode_frame_at(&self, secs: f64) -> DecodeResult<(usize, Image)> {
        let index = self.frame_at_time(secs);
        Ok((index, self.decode_frame(index)?))
    }

    /// The audio track as a PCM [`Decoder`], when its codec is
    /// one the audio side decodes. `None` = no audio track, or
    /// an audio codec we do not decode (named in `info.audio`).
    pub fn audio_decoder(&self) -> Option<Box<dyn Decoder>> {
        let audio = self.audio.as_ref()?;
        if !audio.info.decodable {
            return None;
        }
        match audio.source.as_ref()? {
            AudioSource::Mp3(data) => Mp3Index::new(data.clone())
                .ok()
                .map(|d| Box::new(d) as Box<dyn Decoder>),
            AudioSource::Adts(data) => crate::aac::AacDecoder::new(data.clone())
                .ok()
                .map(|d| Box::new(d) as Box<dyn Decoder>),
            AudioSource::Flac(data) => crate::flac::FlacDecoder::new(data.clone())
                .ok()
                .map(|d| Box::new(d) as Box<dyn Decoder>),
            AudioSource::Vorbis {
                id_packet,
                setup_packet,
                packets,
            } => {
                let setup = crate::vorbis::VorbisSetup::parse(id_packet, setup_packet).ok()?;
                crate::vorbis::VorbisDecoder::new(setup, packets.clone(), None)
                    .ok()
                    .map(|d| Box::new(d) as Box<dyn Decoder>)
            }
            AudioSource::Mp4Aac => crate::mp4::Mp4AacDecoder::new(self.data.clone())
                .ok()
                .map(|d| Box::new(d) as Box<dyn Decoder>),
            AudioSource::Mp4Alac => crate::alac::AlacDecoder::new(self.data.clone())
                .ok()
                .map(|d| Box::new(d) as Box<dyn Decoder>),
            AudioSource::WaveFormat { format, data } => {
                if format.len() < 16 {
                    return None;
                }
                // Wrap WAVEFORMATEX + payloads as a WAV file in
                // memory and reuse the WAV decoder (PCM/float/
                // laws/ADPCM all live there).
                let mut wav = Vec::with_capacity(44 + format.len() + data.len());
                wav.extend_from_slice(b"RIFF");
                wav.extend_from_slice(&0u32.to_le_bytes());
                wav.extend_from_slice(b"WAVEfmt ");
                wav.extend_from_slice(&(format.len() as u32).to_le_bytes());
                wav.extend_from_slice(format);
                if format.len() % 2 == 1 {
                    wav.push(0);
                }
                wav.extend_from_slice(b"data");
                wav.extend_from_slice(&(data.len() as u32).to_le_bytes());
                wav.extend_from_slice(data);
                WavDecoder::new(std::io::Cursor::new(wav))
                    .ok()
                    .map(|d| Box::new(d) as Box<dyn Decoder>)
            }
        }
    }
}

/// Sniff and open a video file (AVI, MP4/MOV, Matroska/WebM)
/// from disk. The whole file is demuxed from memory, capped
/// at [`crate::bounded::MAX_VIDEO_FILE_BYTES`] and refusing
/// non-regular files; over-cap is an honest too-large error,
/// never a truncated demux.
pub fn open_video(path: &Path) -> DecodeResult<VideoDecoder> {
    let data = crate::bounded::read_file_capped(path, crate::bounded::MAX_VIDEO_FILE_BYTES)?;
    VideoDecoder::new(data)
}

/// Probe without keeping the decoder: container/codec/dims/fps/
/// duration/frame count + honest decodable flag.
pub fn probe_video(path: &Path) -> DecodeResult<VideoInfo> {
    Ok(open_video(path)?.info().clone())
}

/// True when the magic bytes look like a container we demux.
pub fn looks_like_video_container(head: &[u8]) -> bool {
    (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"AVI ")
        || (head.len() >= 8 && &head[4..8] == b"ftyp")
        || crate::matroska::looks_like_ebml(head)
}

impl VideoDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"AVI " {
            return parse_avi(data);
        }
        if data.len() >= 8 && &data[4..8] == b"ftyp" {
            return parse_mp4(data);
        }
        if crate::matroska::looks_like_ebml(&data) {
            return parse_matroska_video(data);
        }
        Err(DecodeError::Invalid(
            "not an AVI, MP4/MOV or Matroska/WebM video file".into(),
        ))
    }
}

/// Concatenate a track's sample payloads, capped at the audio
/// file cap: past it the track is named not-decodable rather
/// than copying gigabytes a second time.
fn concat_samples(track: &Mp4Track, data: &[u8]) -> Option<Vec<u8>> {
    let refs = track.sample_refs(data.len());
    let total: usize = refs.iter().map(|r| r.len).sum();
    if total as u64 > crate::bounded::MAX_AUDIO_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(total);
    for r in refs {
        buf.extend_from_slice(&data[r.offset..r.offset + r.len]);
    }
    Some(buf)
}

/// Minimal WAVEFORMATEX for synthesized WAV wraps.
fn wav_format(tag: u16, channels: u16, sample_rate: u32, bits: u16) -> Vec<u8> {
    let block_align = channels.saturating_mul(bits / 8).max(1);
    let mut fmt = Vec::with_capacity(16);
    fmt.extend_from_slice(&tag.to_le_bytes());
    fmt.extend_from_slice(&channels.to_le_bytes());
    fmt.extend_from_slice(&sample_rate.to_le_bytes());
    // Hostile rate/channel claims overflow the byte rate;
    // saturate instead of panicking (debug) / wrapping.
    fmt.extend_from_slice(&sample_rate.saturating_mul(block_align as u32).to_le_bytes());
    fmt.extend_from_slice(&block_align.to_le_bytes());
    fmt.extend_from_slice(&bits.to_le_bytes());
    fmt
}

/// Byte-swap big-endian PCM samples to little-endian in place
/// (trailing partial sample left as-is; the WAV decoder
/// ignores it).
fn swap_endian(payload: &mut [u8], bytes_per_sample: usize) {
    if bytes_per_sample <= 1 {
        return;
    }
    for chunk in payload.chunks_exact_mut(bytes_per_sample) {
        chunk.reverse();
    }
}

/// Reassemble a native FLAC stream from an MP4 `dfLa` box
/// body (version/flags + metadata blocks) and frame samples.
fn flac_from_dfla(dfla: &[u8], samples: &[u8]) -> Option<Vec<u8>> {
    if dfla.len() < 4 {
        return None;
    }
    let mut blocks: Vec<(u8, &[u8])> = Vec::new();
    let mut pos = 4;
    while pos + 4 <= dfla.len() {
        let block_type = dfla[pos] & 0x7F;
        let len = ((dfla[pos + 1] as usize) << 16)
            | ((dfla[pos + 2] as usize) << 8)
            | dfla[pos + 3] as usize;
        pos += 4;
        if pos + len > dfla.len() || blocks.len() > 64 {
            return None;
        }
        blocks.push((block_type, &dfla[pos..pos + len]));
        pos += len;
    }
    if blocks.is_empty() || blocks[0].0 != 0 {
        return None; // first block must be STREAMINFO
    }
    let mut native = b"fLaC".to_vec();
    let last = blocks.len() - 1;
    for (i, (block_type, body)) in blocks.iter().enumerate() {
        native.push(if i == last {
            0x80 | block_type
        } else {
            *block_type
        });
        let len = body.len();
        native.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        native.extend_from_slice(body);
    }
    native.extend_from_slice(samples);
    Some(native)
}

/// Decode one H.264 access unit when it is an I picture:
/// NALs from avcC length-prefixed carriage (MP4/Matroska) or
/// Annex B (AVI / in-band SPS/PPS), CAVLC or CABAC per the
/// PPS entropy flag, reconstruction + deblocking, cropped to
/// the display size. Inter pictures and unsupported profiles
/// are refused by name — never a placeholder frame.
fn decode_h264_intra(
    payload: &[u8],
    avcc: Option<&[u8]>,
    display_w: u32,
    display_h: u32,
) -> DecodeResult<Image> {
    use crate::h264::{NalType, SliceType};
    let mut spss: Vec<crate::h264::Sps> = Vec::new();
    let mut ppss: Vec<crate::h264::Pps> = Vec::new();
    let mut length_size = 4usize;
    if let Some(avcc) = avcc {
        let config = crate::h264::parse_avcc(avcc)?;
        length_size = config.length_size;
        for nal in &config.sps_nals {
            spss.push(crate::h264::parse_sps(nal)?);
        }
        for nal in &config.pps_nals {
            ppss.push(crate::h264::parse_pps(nal, spss.first())?);
        }
    }
    // Annex B start codes win when present; otherwise the
    // avcC length size frames the NALs.
    let annex_b = payload.starts_with(&[0, 0, 0, 1])
        || payload.starts_with(&[0, 0, 1])
        || payload.windows(4).any(|w| w == [0, 0, 0, 1]);
    let nals: Vec<&[u8]> = if annex_b {
        crate::h264::split_annex_b(payload)
    } else {
        crate::h264::split_length_prefixed(payload, length_size)?
    };
    let mut slice_nals: Vec<&[u8]> = Vec::new();
    for nal in nals {
        if nal.is_empty() {
            continue;
        }
        match crate::h264::parse_nal_header(nal)?.nal_type {
            NalType::Sps => {
                let sps = crate::h264::parse_sps(nal)?;
                if !spss.iter().any(|s| s.sps_id == sps.sps_id) {
                    spss.push(sps);
                }
            }
            NalType::Pps => {
                let pps = crate::h264::parse_pps(nal, spss.first())?;
                if !ppss.iter().any(|p| p.pps_id == pps.pps_id) {
                    ppss.push(pps);
                }
            }
            NalType::Slice | NalType::IdrSlice => slice_nals.push(nal),
            _ => {}
        }
    }
    if slice_nals.is_empty() {
        return Err(DecodeError::Invalid(
            "H.264 access unit carries no slice NAL".into(),
        ));
    }
    if spss.is_empty() || ppss.is_empty() {
        return Err(DecodeError::Unsupported(
            "H.264 frame without SPS/PPS (no avcC and none in-band)".into(),
        ));
    }
    // Slice type + entropy mode decide the parse; inter
    // pictures are named, not faked.
    let header = crate::h264::parse_slice_header(slice_nals[0], &spss, &ppss)?;
    if header.slice_type != SliceType::I {
        return Err(DecodeError::Unsupported(format!(
            "H.264 {} picture: inter-frame decoding (motion compensation) \
             is not implemented yet; I frames reconstruct",
            header.slice_type.label()
        )));
    }
    let pps = ppss
        .iter()
        .find(|p| p.pps_id == header.pps_id)
        .unwrap_or(&ppss[0]);
    let sps = spss
        .iter()
        .find(|s| s.sps_id == pps.sps_id)
        .unwrap_or(&spss[0]);
    let mut frame = if pps.entropy_coding_mode_cabac {
        let slices: Vec<_> = slice_nals
            .iter()
            .map(|nal| crate::h264::parse_cabac_i_slice(nal, &spss, &ppss))
            .collect::<DecodeResult<Vec<_>>>()?;
        crate::h264_recon::reconstruct_cabac_i_picture(sps, pps, &slices)?
    } else {
        let slices: Vec<_> = slice_nals
            .iter()
            .map(|nal| crate::h264::parse_cavlc_i_slice(nal, &spss, &ppss))
            .collect::<DecodeResult<Vec<_>>>()?;
        crate::h264_recon::reconstruct_cavlc_i_picture(sps, pps, &slices)?
    };
    frame.deblock();
    let (coded_w, coded_h) = (frame.width as u32, frame.height as u32);
    let img = decode_planar420(&frame.to_yuv420(), coded_w, coded_h, false)?;
    // Crop coded size to display size (SPS cropping / tkhd).
    let (w, h) = (display_w.min(coded_w).max(1), display_h.min(coded_h).max(1));
    if (w, h) == (coded_w, coded_h) {
        return Ok(img);
    }
    let mut pixels = Vec::with_capacity((w * h) as usize);
    for row in 0..h {
        let start = (row * coded_w) as usize;
        pixels.extend_from_slice(&img.pixels[start..start + w as usize]);
    }
    Ok(Image::new(w, h, pixels))
}

/// Matroska/WebM demux: container/track/chapter/duration
/// probe plus a real frame index from the Clusters
/// ([`crate::matroska::extract_frames`]). Motion JPEG and
/// H.264 I frames decode; other video codecs are indexed
/// and named. Audio tracks whose codec the audio side
/// decodes (PCM, MPEG audio, AAC, FLAC, Vorbis) are handed
/// back through [`VideoDecoder::audio_decoder`]; the rest
/// are named in `info.audio`.
fn parse_matroska_video(data: Vec<u8>) -> DecodeResult<VideoDecoder> {
    use crate::matroska::{DocType, MatroskaError};
    let mkv = crate::matroska::parse_matroska(&data).map_err(|e| match e {
        MatroskaError::Unsupported(m) => DecodeError::Unsupported(m),
        MatroskaError::Invalid(m) => DecodeError::Invalid(format!("Matroska/WebM demux: {m}")),
    })?;
    if mkv.tracks.is_empty() {
        return Err(DecodeError::Invalid(
            "Matroska/WebM file declares no tracks".into(),
        ));
    }
    let container = match mkv.doc_type {
        DocType::Matroska => "Matroska",
        DocType::WebM => "WebM",
    };
    let video = mkv.first_video_track();
    let (codec, fourcc, width, height, fps) = match video {
        Some(track) => {
            let (w, h) = track
                .video
                .map(|v| {
                    (
                        v.pixel_width.min(u32::MAX as u64) as u32,
                        v.pixel_height.min(u32::MAX as u64) as u32,
                    )
                })
                .unwrap_or((0, 0));
            (
                track.codec_label(),
                track.codec_id.clone(),
                w,
                h,
                track.fps().unwrap_or(0.0),
            )
        }
        None => ("no video track".to_string(), String::new(), 0, 0, 0.0),
    };
    // Frame index for the primary video track.
    let mut frames: Vec<FrameRef> = Vec::new();
    let mut index_note: Option<String> = None;
    let mut pix = PixFmt::Unsupported;
    let mut h264_avcc = None;
    if let Some(track) = video {
        pix = match track.codec_id.as_str() {
            "V_MJPEG" => PixFmt::Mjpeg,
            "V_MPEG4/ISO/AVC" => PixFmt::H264Intra,
            _ => PixFmt::Unsupported,
        };
        if pix == PixFmt::H264Intra {
            h264_avcc = track.codec_private.clone();
        }
        if width > 0 && height > 0 {
            check_dims(width, height)?;
        }
        match crate::matroska::extract_frames(&data, Some(track.number)) {
            Ok(extraction) => {
                if extraction.truncated {
                    index_note =
                        Some("container is truncated; the frame index is partial".to_string());
                }
                frames = extraction
                    .frames
                    .iter()
                    .filter(|f| !f.invisible)
                    .map(|f| FrameRef {
                        offset: f.offset,
                        len: f.len,
                        pts_secs: f.pts_secs,
                        keyframe: f.keyframe,
                    })
                    .collect();
                frames.sort_by(|a, b| a.pts_secs.total_cmp(&b.pts_secs));
            }
            Err(e) => {
                // Not "0 frames indexed" as if complete: the
                // demux itself failed and says why.
                index_note = Some(format!("frame demux failed: {e:?}"));
            }
        }
    }
    let decodable = pix != PixFmt::Unsupported && !frames.is_empty();
    let audio = mkv.first_audio_track().map(|track| {
        let (source, dec) = matroska_audio_source(track, &data);
        AudioTrack {
            info: VideoAudioInfo {
                codec: track.codec_label(),
                sample_rate: track
                    .audio
                    .map(|a| a.sampling_rate.round().clamp(0.0, u32::MAX as f64) as u32)
                    .unwrap_or(0),
                channels: track
                    .audio
                    .map(|a| a.channels.min(u16::MAX as u64) as u16)
                    .unwrap_or(0),
                decodable: dec,
            },
            source,
        }
    });
    let duration_secs = mkv
        .duration_secs
        .unwrap_or_else(|| frames.last().map(|f| f.pts_secs).unwrap_or(0.0));
    let fps = if fps > 0.0 {
        fps
    } else if duration_secs > 0.0 && !frames.is_empty() {
        frames.len() as f64 / duration_secs
    } else {
        0.0
    };
    let reason = if let Some(note) = index_note {
        // Partial/failed index is stated alongside (or
        // instead of) the codec decode status.
        Some(match (pix == PixFmt::H264Intra && decodable, decodable) {
            (true, _) => format!("{}; {note}", h264_partial_reason().unwrap()),
            (_, true) => note,
            _ => format!(
                "{container} {codec} ({fourcc}) frames are demuxed/indexed \
                 ({} frames); {note}",
                frames.len()
            ),
        })
    } else if pix == PixFmt::H264Intra && decodable {
        h264_partial_reason()
    } else if decodable {
        None
    } else {
        Some(match video {
            Some(_) => format!(
                "{container} {codec} ({fourcc}) frames are demuxed/indexed \
                 ({} frames); {codec} video decoding is not implemented yet \
                 (Motion JPEG and H.264 I frames decode; embedded text \
                 subtitle cues are extracted)",
                frames.len()
            ),
            None => format!(
                "{container} container demuxed ({} track(s), no video track); \
                 embedded text subtitle cues are extracted",
                mkv.tracks.len()
            ),
        })
    };
    let info = VideoInfo {
        container,
        codec,
        fourcc,
        width,
        height,
        fps,
        duration_secs,
        frame_count: frames.len(),
        decodable,
        unsupported_reason: reason,
        audio: audio.as_ref().map(|a| a.info.clone()),
        matroska: Some(mkv),
        mp4: None,
    };
    Ok(VideoDecoder {
        data,
        info,
        frames,
        pix,
        palette: Vec::new(),
        audio,
        h264_avcc,
    })
}

/// Build the audio source for a Matroska audio track when its
/// codec is one the audio side decodes. Returns
/// `(source, decodable)`; decodable is only claimed when the
/// resulting decoder actually opens.
fn matroska_audio_source(
    track: &crate::matroska::MatroskaTrack,
    data: &[u8],
) -> (Option<AudioSource>, bool) {
    let extraction = match crate::matroska::extract_frames(data, Some(track.number)) {
        Ok(e) => e,
        Err(_) => return (None, false),
    };
    let total: usize = extraction.frames.iter().map(|f| f.len).sum();
    if total as u64 > crate::bounded::MAX_AUDIO_FILE_BYTES {
        return (None, false);
    }
    let payloads: Vec<&[u8]> = extraction
        .frames
        .iter()
        .map(|f| &data[f.offset..f.offset + f.len])
        .collect();
    let concat = |payloads: &[&[u8]]| -> Vec<u8> {
        let mut buf = Vec::with_capacity(total);
        for p in payloads {
            buf.extend_from_slice(p);
        }
        buf
    };
    let rate = track
        .audio
        .map(|a| a.sampling_rate.round().clamp(0.0, u32::MAX as f64) as u32)
        .unwrap_or(0);
    let channels = track
        .audio
        .map(|a| a.channels.min(u16::MAX as u64) as u16)
        .unwrap_or(0);
    let bit_depth = track
        .audio
        .and_then(|a| a.bit_depth)
        .unwrap_or(16)
        .min(u16::MAX as u64) as u16;
    match track.codec_id.as_str() {
        "A_PCM/INT/LIT" | "A_PCM/INT/BIG" | "A_PCM/FLOAT/IEEE" => {
            // Decodable is claimed only for a format the WAV
            // decoder can actually open: plausible rate /
            // channel count, a depth the tag supports, and
            // at least one whole frame of payload. Anything
            // else is named-not-decoded, not false-ready.
            let depth_ok = if track.codec_id == "A_PCM/FLOAT/IEEE" {
                matches!(bit_depth, 32 | 64)
            } else {
                matches!(bit_depth, 8 | 16 | 24 | 32)
            };
            let frame_bytes = channels as usize * (bit_depth as usize / 8);
            if !(1_000..=768_000).contains(&rate)
                || channels == 0
                || channels > 64
                || !depth_ok
                || frame_bytes == 0
                || total < frame_bytes
            {
                return (None, false);
            }
            let mut payload = concat(&payloads);
            if track.codec_id != "A_PCM/INT/LIT" {
                swap_endian(&mut payload, (bit_depth / 8) as usize);
            }
            let tag = if track.codec_id == "A_PCM/FLOAT/IEEE" {
                3
            } else {
                1
            };
            (
                Some(AudioSource::WaveFormat {
                    format: wav_format(tag, channels, rate, bit_depth),
                    data: payload,
                }),
                true,
            )
        }
        "A_MPEG/L1" | "A_MPEG/L2" | "A_MPEG/L3" => {
            let payload = concat(&payloads);
            if Mp3Index::new(payload.clone()).is_ok() {
                (Some(AudioSource::Mp3(payload)), true)
            } else {
                (None, false)
            }
        }
        codec if codec == "A_AAC" || codec.starts_with("A_AAC/") => {
            let Some(private) = track.codec_private.as_deref() else {
                return (None, false);
            };
            match adts_from_asc(private, &payloads) {
                Some(adts)
                    if crate::aac::AacDecoder::new(adts.clone())
                        .map(|d| d.decodable())
                        .unwrap_or(false) =>
                {
                    (Some(AudioSource::Adts(adts)), true)
                }
                _ => (None, false),
            }
        }
        "A_FLAC" => {
            let Some(private) = track.codec_private.as_deref() else {
                return (None, false);
            };
            match flac_from_private(private, &concat(&payloads)) {
                Some(native) if crate::flac::FlacDecoder::new(native.clone()).is_ok() => {
                    (Some(AudioSource::Flac(native)), true)
                }
                _ => (None, false),
            }
        }
        "A_VORBIS" => {
            let Some(private) = track.codec_private.as_deref() else {
                return (None, false);
            };
            match vorbis_headers(private) {
                Some((id_packet, setup_packet)) => {
                    let packets: Vec<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
                    let opens = crate::vorbis::VorbisSetup::parse(&id_packet, &setup_packet)
                        .and_then(|setup| {
                            crate::vorbis::VorbisDecoder::new(setup, packets.clone(), None)
                        })
                        .is_ok();
                    if opens {
                        (
                            Some(AudioSource::Vorbis {
                                id_packet,
                                setup_packet,
                                packets,
                            }),
                            true,
                        )
                    } else {
                        (None, false)
                    }
                }
                None => (None, false),
            }
        }
        _ => (None, false),
    }
}

/// Synthesize an ADTS stream from an AudioSpecificConfig
/// (Matroska CodecPrivate) and raw AAC frames. Explicit
/// HE-AAC (AOT 5/29) is carried as AAC-LC at the core rate;
/// the ADTS decoder's SBR/PS probing reconstructs the
/// output rate. 960-sample frames and non-GA object types
/// are refused (`None`) rather than mislabelled.
fn adts_from_asc(asc: &[u8], frames: &[&[u8]]) -> Option<Vec<u8>> {
    let config = crate::aac::parse_audio_specific_config(asc)?;
    let (profile, rate) = match config.audio_object_type {
        1..=4 => (
            (config.audio_object_type - 1) as u8,
            config.sampling_frequency,
        ),
        5 | 29 => (1, config.sampling_frequency), // LC core
        _ => return None,
    };
    if config.ga_specific.is_some_and(|ga| ga.frame_length_flag) {
        return None; // 960-sample frames: ADTS cannot signal them
    }
    let sf_index = crate::aac::AAC_SAMPLE_RATES
        .iter()
        .position(|&r| r == rate)? as u8;
    if config.channel_configuration > 7 {
        return None;
    }
    let total: usize = frames.iter().map(|f| f.len() + 7).sum();
    let mut out = Vec::with_capacity(total);
    for frame in frames {
        let frame_len = frame.len() + 7;
        if frame_len > 0x1FFF {
            return None;
        }
        // ADTS fixed+variable header, no CRC, one raw block.
        out.push(0xFF);
        out.push(0xF1); // sync, MPEG-4, layer 0, protection absent
        out.push((profile << 6) | (sf_index << 2) | (config.channel_configuration >> 2));
        out.push(((config.channel_configuration & 0x3) << 6) | ((frame_len >> 11) as u8 & 0x3));
        out.push((frame_len >> 3) as u8);
        out.push(((frame_len & 0x7) as u8) << 5 | 0x1F);
        out.push(0xFC);
        out.extend_from_slice(frame);
    }
    Some(out)
}

/// Reassemble native FLAC from Matroska CodecPrivate, which
/// carries either the full `fLaC` header, metadata blocks, or
/// a bare STREAMINFO, plus raw frame payloads.
fn flac_from_private(private: &[u8], samples: &[u8]) -> Option<Vec<u8>> {
    if private.starts_with(b"fLaC") {
        let mut native = private.to_vec();
        native.extend_from_slice(samples);
        return Some(native);
    }
    // Metadata blocks (first byte block type, STREAMINFO = 0).
    if private.len() >= 38 && private[0] & 0x7F == 0 {
        let mut native = b"fLaC".to_vec();
        native.extend_from_slice(private);
        native.extend_from_slice(samples);
        return Some(native);
    }
    // Bare STREAMINFO (34 bytes).
    if private.len() == 34 {
        let mut native = b"fLaC".to_vec();
        native.extend_from_slice(&[0x80, 0, 0, 34]);
        native.extend_from_slice(private);
        native.extend_from_slice(samples);
        return Some(native);
    }
    None
}

/// Split Matroska A_VORBIS CodecPrivate: a count byte (2),
/// Xiph-laced sizes of the identification and comment
/// headers, then id + comment + setup packets. Returns
/// (id, setup); the comment header is not needed to decode.
fn vorbis_headers(private: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if private.first() != Some(&2) {
        return None;
    }
    let mut pos = 1;
    let mut sizes = [0usize; 2];
    for size in &mut sizes {
        loop {
            let byte = *private.get(pos)?;
            pos += 1;
            *size += byte as usize;
            if byte < 255 {
                break;
            }
        }
    }
    let id_end = pos.checked_add(sizes[0])?;
    let comment_end = id_end.checked_add(sizes[1])?;
    if comment_end > private.len() {
        return None;
    }
    Some((
        private[pos..id_end].to_vec(),
        private[comment_end..].to_vec(),
    ))
}

fn check_dims(w: u32, h: u32) -> DecodeResult<()> {
    if w == 0 || h == 0 || w > MAX_DIM || h > MAX_DIM || w as u64 * h as u64 > MAX_PIXELS {
        return Err(DecodeError::Invalid(format!(
            "implausible video dimensions {w}x{h}"
        )));
    }
    Ok(())
}

fn fourcc_text(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Map a video fourcc/sample-entry to (label, pixel format).
fn classify_video_codec(fourcc: &[u8; 4], dib_bits: u16, top_down: bool) -> (String, PixFmt) {
    let upper = [
        fourcc[0].to_ascii_uppercase(),
        fourcc[1].to_ascii_uppercase(),
        fourcc[2].to_ascii_uppercase(),
        fourcc[3].to_ascii_uppercase(),
    ];
    match &upper {
        b"MJPG" | b"JPEG" | b"MJPA" | b"MJPB" | b"AVRN" => ("Motion JPEG".into(), PixFmt::Mjpeg),
        b"YUY2" | b"YUYV" | b"V422" => ("YUY2 raw video".into(), PixFmt::Yuy2),
        b"UYVY" | b"2VUY" | b"Y422" => ("UYVY raw video".into(), PixFmt::Uyvy),
        b"YVYU" => ("YVYU raw video".into(), PixFmt::Yvyu),
        b"I420" | b"IYUV" => ("I420 raw video".into(), PixFmt::I420),
        b"YV12" => ("YV12 raw video".into(), PixFmt::Yv12),
        b"NV12" => ("NV12 raw video".into(), PixFmt::Nv12),
        [0, 0, 0, 0] | b"DIB " | b"RAW " | b"RGB " | b"RGBA" | b"BGRA" => (
            format!("Uncompressed RGB ({dib_bits}-bit)"),
            PixFmt::Dib {
                bits: dib_bits,
                top_down,
            },
        ),
        b"AVC1" | b"AVC3" | b"H264" | b"X264" => ("H.264".into(), PixFmt::H264Intra),
        b"HEV1" | b"HVC1" | b"H265" => ("HEVC/H.265".into(), PixFmt::Unsupported),
        b"VP08" | b"VP80" => ("VP8".into(), PixFmt::Unsupported),
        b"VP09" | b"VP90" => ("VP9".into(), PixFmt::Unsupported),
        b"AV01" => ("AV1".into(), PixFmt::Unsupported),
        b"MP4V" | b"DIVX" | b"DX50" | b"XVID" | b"FMP4" | b"MPG4" => {
            ("MPEG-4 Part 2".into(), PixFmt::Unsupported)
        }
        b"THEO" => ("Theora".into(), PixFmt::Unsupported),
        b"WMV3" | b"VC-1" | b"WVC1" => ("VC-1/WMV".into(), PixFmt::Unsupported),
        b"MPG1" | b"MPG2" | b"MPEG" => ("MPEG-1/2 video".into(), PixFmt::Unsupported),
        b"PNG " => ("PNG frames".into(), PixFmt::Unsupported),
        b"HAP " | b"HAPA" | b"HAPQ" => ("Hap".into(), PixFmt::Unsupported),
        b"CFHD" => ("CineForm".into(), PixFmt::Unsupported),
        b"APCH" | b"APCN" | b"APCS" | b"APCO" | b"AP4H" => {
            ("Apple ProRes".into(), PixFmt::Unsupported)
        }
        _ => (
            format!("{} video", fourcc_text(fourcc)),
            PixFmt::Unsupported,
        ),
    }
}

fn unsupported_reason(codec: &str, fourcc: &str) -> Option<String> {
    Some(format!(
        "{codec} ({fourcc}) frames are demuxed/indexed only; \
         inter-frame video decoding is not implemented yet \
         (Motion JPEG, raw video and H.264 I frames decode)"
    ))
}

/// Partial-decode note for H.264: I pictures reconstruct,
/// inter pictures do not (yet).
fn h264_partial_reason() -> Option<String> {
    Some(
        "H.264 I frames reconstruct; P/B inter frames are indexed only \
         (motion compensation not implemented yet)"
            .into(),
    )
}

// ------------------------------------------------------------------
// Pixel conversion
// ------------------------------------------------------------------

/// BT.601 limited-range YUV -> ARGB8888.
fn yuv_to_argb(y: u8, u: u8, v: u8) -> u32 {
    let y = (y as f32 - 16.0) * 1.164;
    let u = u as f32 - 128.0;
    let v = v as f32 - 128.0;
    let r = (y + 1.596 * v).clamp(0.0, 255.0) as u32;
    let g = (y - 0.813 * v - 0.391 * u).clamp(0.0, 255.0) as u32;
    let b = (y + 2.018 * u).clamp(0.0, 255.0) as u32;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Packed 4:2:2: `order` gives the byte offsets of [Y0,U,Y1,V]
/// inside each 4-byte macropixel.
fn decode_packed422(data: &[u8], w: u32, h: u32, order: [usize; 4]) -> DecodeResult<Image> {
    let (w, h) = (w as usize, h as usize);
    let row_bytes = w.div_ceil(2) * 4;
    if data.len() < row_bytes * h {
        return Err(DecodeError::Invalid(format!(
            "packed 4:2:2 frame truncated: {} bytes for {w}x{h}",
            data.len()
        )));
    }
    let mut pixels = vec![0u32; w * h];
    for row in 0..h {
        let src = &data[row * row_bytes..];
        for pair in 0..w.div_ceil(2) {
            let m = &src[pair * 4..pair * 4 + 4];
            let (y0, u, y1, v) = (m[order[0]], m[order[1]], m[order[2]], m[order[3]]);
            pixels[row * w + pair * 2] = yuv_to_argb(y0, u, v);
            if pair * 2 + 1 < w {
                pixels[row * w + pair * 2 + 1] = yuv_to_argb(y1, u, v);
            }
        }
    }
    Ok(Image::new(w as u32, h as u32, pixels))
}

fn decode_planar420(data: &[u8], w: u32, h: u32, swap_uv: bool) -> DecodeResult<Image> {
    let (w, h) = (w as usize, h as usize);
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let y_len = w * h;
    let c_len = cw * ch;
    if data.len() < y_len + 2 * c_len {
        return Err(DecodeError::Invalid(format!(
            "planar 4:2:0 frame truncated: {} bytes for {w}x{h}",
            data.len()
        )));
    }
    let y_plane = &data[..y_len];
    let (u_plane, v_plane) = if swap_uv {
        (
            &data[y_len + c_len..y_len + 2 * c_len],
            &data[y_len..y_len + c_len],
        )
    } else {
        (
            &data[y_len..y_len + c_len],
            &data[y_len + c_len..y_len + 2 * c_len],
        )
    };
    let mut pixels = vec![0u32; w * h];
    for row in 0..h {
        for col in 0..w {
            let ci = (row / 2) * cw + col / 2;
            pixels[row * w + col] = yuv_to_argb(y_plane[row * w + col], u_plane[ci], v_plane[ci]);
        }
    }
    Ok(Image::new(w as u32, h as u32, pixels))
}

fn decode_nv12(data: &[u8], w: u32, h: u32) -> DecodeResult<Image> {
    let (w, h) = (w as usize, h as usize);
    let y_len = w * h;
    let uv_rows = h.div_ceil(2);
    if data.len() < y_len + w.div_ceil(2) * 2 * uv_rows {
        return Err(DecodeError::Invalid(format!(
            "NV12 frame truncated: {} bytes for {w}x{h}",
            data.len()
        )));
    }
    let uv = &data[y_len..];
    let uv_stride = w.div_ceil(2) * 2;
    let mut pixels = vec![0u32; w * h];
    for row in 0..h {
        for col in 0..w {
            let ci = (row / 2) * uv_stride + (col / 2) * 2;
            pixels[row * w + col] = yuv_to_argb(data[row * w + col], uv[ci], uv[ci + 1]);
        }
    }
    Ok(Image::new(w as u32, h as u32, pixels))
}

fn decode_dib(
    data: &[u8],
    w: u32,
    h: u32,
    bits: u16,
    top_down: bool,
    palette: &[[u8; 4]],
) -> DecodeResult<Image> {
    let (w, h) = (w as usize, h as usize);
    // DIB rows are padded to a 4-byte boundary.
    let row_bytes = (w * bits as usize).div_ceil(32) * 4;
    if data.len() < row_bytes * h {
        return Err(DecodeError::Invalid(format!(
            "uncompressed frame truncated: {} bytes for {w}x{h} at {bits} bpp",
            data.len()
        )));
    }
    let mut pixels = vec![0u32; w * h];
    for row in 0..h {
        let src_row = if top_down { row } else { h - 1 - row };
        let src = &data[src_row * row_bytes..];
        for col in 0..w {
            pixels[row * w + col] = match bits {
                32 => {
                    let p = &src[col * 4..col * 4 + 4];
                    0xFF00_0000 | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | p[0] as u32
                }
                24 => {
                    let p = &src[col * 3..col * 3 + 3];
                    0xFF00_0000 | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | p[0] as u32
                }
                16 => {
                    let v = u16::from_le_bytes([src[col * 2], src[col * 2 + 1]]) as u32;
                    // BI_RGB 16-bit defaults to 5-5-5.
                    let r = ((v >> 10) & 0x1F) * 255 / 31;
                    let g = ((v >> 5) & 0x1F) * 255 / 31;
                    let b = (v & 0x1F) * 255 / 31;
                    0xFF00_0000 | (r << 16) | (g << 8) | b
                }
                8 => {
                    let idx = src[col] as usize;
                    match palette.get(idx) {
                        Some(&[b, g, r, _]) => {
                            0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | b as u32
                        }
                        None => {
                            let g = idx as u32;
                            0xFF00_0000 | (g << 16) | (g << 8) | g
                        }
                    }
                }
                other => {
                    return Err(DecodeError::Unsupported(format!(
                        "uncompressed {other}-bit video"
                    )))
                }
            };
        }
    }
    Ok(Image::new(w as u32, h as u32, pixels))
}

// ------------------------------------------------------------------
// AVI
// ------------------------------------------------------------------

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[derive(Default)]
struct AviStream {
    kind: [u8; 4], // vids / auds / txts
    handler: [u8; 4],
    scale: u32,
    rate: u32,
    length: u32,
    strf: Vec<u8>,
}

fn parse_avi(data: Vec<u8>) -> DecodeResult<VideoDecoder> {
    let mut streams: Vec<AviStream> = Vec::new();
    let mut frames: Vec<FrameRef> = Vec::new();
    // Audio chunks per stream index, concatenated in order.
    let mut audio_data: Vec<Vec<u8>> = Vec::new();
    let mut avih_dims = (0u32, 0u32);

    // Walk top-level RIFF segments (AVI + OpenDML AVIX...).
    let mut seg = 0usize;
    let mut strf_budget = MAX_AVI_STRF_TOTAL;
    while seg + 12 <= data.len() && &data[seg..seg + 4] == b"RIFF" {
        let seg_size = le32(&data[seg + 4..seg + 8]) as usize;
        let seg_end = (seg + 8 + seg_size).min(data.len());
        let form = &data[seg + 8..seg + 12];
        if form != b"AVI " && form != b"AVIX" {
            break;
        }
        walk_avi_chunks(
            &data,
            seg + 12,
            seg_end,
            &mut streams,
            &mut frames,
            &mut audio_data,
            &mut avih_dims,
            0,
            &mut strf_budget,
        );
        if seg_size == 0 {
            break;
        }
        seg += 8 + seg_size + (seg_size & 1);
    }

    let video_idx = streams
        .iter()
        .position(|s| &s.kind == b"vids")
        .ok_or_else(|| DecodeError::Invalid("AVI has no video stream".into()))?;
    let vstream = &streams[video_idx];
    // BITMAPINFOHEADER in strf: size(4) width(4) height(4)
    // planes(2) bitcount(2) compression(4) ...
    let (mut width, mut height, mut bits, mut fourcc, mut top_down, mut palette) = (
        avih_dims.0,
        avih_dims.1,
        24u16,
        vstream.handler,
        false,
        Vec::new(),
    );
    if vstream.strf.len() >= 40 {
        let s = &vstream.strf;
        width = le32(&s[4..8]);
        let raw_h = le32(&s[8..12]) as i32;
        top_down = raw_h < 0;
        height = raw_h.unsigned_abs();
        bits = le16(&s[14..16]);
        fourcc = [s[16], s[17], s[18], s[19]];
        if bits == 8 && s.len() > 40 {
            let colors = if s.len() >= 36 && le32(&s[32..36]) > 0 {
                le32(&s[32..36]) as usize
            } else {
                256
            };
            for i in 0..colors.min(256) {
                if let Some(q) = s.get(40 + i * 4..40 + i * 4 + 4) {
                    palette.push([q[0], q[1], q[2], q[3]]);
                }
            }
        }
    }
    check_dims(width, height)?;
    // Frames were collected for every stream; keep the video
    // stream's (chunk ids encode the stream number, filtered in
    // the walk by suffix, but a second video stream would mix).
    // The walk tagged frames with pts = stream index placeholder;
    // filter now that we know the video stream index.
    frames.retain(|f| f.pts_secs == video_idx as f64);
    if frames.is_empty() {
        return Err(DecodeError::Invalid(
            "AVI video stream has no frames in movi".into(),
        ));
    }
    let fps = if vstream.scale > 0 && vstream.rate > 0 {
        vstream.rate as f64 / vstream.scale as f64
    } else {
        0.0
    };
    for (i, f) in frames.iter_mut().enumerate() {
        f.pts_secs = if fps > 0.0 { i as f64 / fps } else { i as f64 };
    }
    let duration = if fps > 0.0 {
        frames.len() as f64 / fps
    } else {
        0.0
    };
    let (codec, pix) = classify_video_codec(&fourcc, bits, top_down);
    let decodable = pix != PixFmt::Unsupported;
    let fourcc_s = fourcc_text(&fourcc);

    // First audio stream, if any.
    let mut audio = None;
    if let Some((ai, astream)) = streams.iter().enumerate().find(|(_, s)| &s.kind == b"auds") {
        let tag = if astream.strf.len() >= 2 {
            le16(&astream.strf[0..2])
        } else {
            0
        };
        let channels = if astream.strf.len() >= 4 {
            le16(&astream.strf[2..4])
        } else {
            0
        };
        let sample_rate = if astream.strf.len() >= 8 {
            le32(&astream.strf[4..8])
        } else {
            0
        };
        let (label, dec) = wave_tag_label(tag);
        let payload = audio_data.get(ai).cloned().unwrap_or_default();
        let source = if !dec {
            None
        } else if tag == 0x0055 || tag == 0x0050 {
            Some(AudioSource::Mp3(payload))
        } else {
            Some(AudioSource::WaveFormat {
                format: astream.strf.clone(),
                data: payload,
            })
        };
        audio = Some(AudioTrack {
            info: VideoAudioInfo {
                codec: label,
                sample_rate,
                channels,
                decodable: dec,
            },
            source,
        });
    }

    let info = VideoInfo {
        container: "AVI",
        codec: codec.clone(),
        fourcc: fourcc_s.clone(),
        width,
        height,
        fps,
        duration_secs: duration,
        frame_count: frames.len(),
        decodable,
        unsupported_reason: if pix == PixFmt::H264Intra {
            h264_partial_reason()
        } else if decodable {
            None
        } else {
            unsupported_reason(&codec, &fourcc_s)
        },
        audio: audio.as_ref().map(|a| a.info.clone()),
        matroska: None,
        mp4: None,
    };
    Ok(VideoDecoder {
        data,
        info,
        frames,
        pix,
        palette,
        audio,
        h264_avcc: None,
    })
}

fn wave_tag_label(tag: u16) -> (String, bool) {
    match tag {
        0x0001 => ("PCM".into(), true),
        0x0003 => ("IEEE float PCM".into(), true),
        0x0006 => ("A-law".into(), true),
        0x0007 => ("mu-law".into(), true),
        0x0002 => ("MS ADPCM".into(), true),
        0x0011 => ("IMA ADPCM".into(), true),
        0x0055 | 0x0050 => ("MP3".into(), true),
        0x00FF | 0x1610 => ("AAC".into(), false),
        0x2000 => ("AC-3".into(), false),
        0x2001 => ("DTS".into(), false),
        0x0161 | 0x0162 | 0x0163 => ("WMA".into(), false),
        0xF1AC => ("FLAC".into(), false),
        0xFFFE => ("PCM (extensible)".into(), true),
        other => (format!("WAVE tag 0x{other:04X}"), false),
    }
}

/// Recursive AVI chunk walk. Collects stream headers, video
/// frame refs (pts placeholder = stream index), audio payloads.
/// Total `strf` bytes retained across all AVI streams.
/// A strf body is copied, and its claimed size clamps to
/// the file, so many strl/strf pairs each claiming the
/// whole file would copy it many times over. Real format
/// headers (BITMAPINFOHEADER + palette, WAVEFORMATEX +
/// extra) are far below this in aggregate.
const MAX_AVI_STRF_TOTAL: usize = 4 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
fn walk_avi_chunks(
    data: &[u8],
    mut pos: usize,
    end: usize,
    streams: &mut Vec<AviStream>,
    frames: &mut Vec<FrameRef>,
    audio_data: &mut Vec<Vec<u8>>,
    avih_dims: &mut (u32, u32),
    depth: usize,
    strf_budget: &mut usize,
) {
    if depth > 8 {
        return;
    }
    while pos + 8 <= end && pos + 8 <= data.len() {
        let id = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
        let size = le32(&data[pos + 4..pos + 8]) as usize;
        let body = pos + 8;
        let body_end = (body + size).min(data.len()).min(end.max(body));
        match &id {
            b"LIST" if body + 4 <= data.len() => {
                let list_type = &data[body..body + 4];
                if list_type == b"strl" {
                    streams.push(AviStream::default());
                    audio_data.push(Vec::new());
                }
                walk_avi_chunks(
                    data,
                    body + 4,
                    body_end,
                    streams,
                    frames,
                    audio_data,
                    avih_dims,
                    depth + 1,
                    strf_budget,
                );
            }
            b"avih" if body_end - body >= 40 => {
                avih_dims.0 = le32(&data[body + 32..body + 36]);
                avih_dims.1 = le32(&data[body + 36..body + 40]);
            }
            b"strh" if body_end - body >= 32 => {
                if let Some(s) = streams.last_mut() {
                    s.kind = [data[body], data[body + 1], data[body + 2], data[body + 3]];
                    s.handler = [
                        data[body + 4],
                        data[body + 5],
                        data[body + 6],
                        data[body + 7],
                    ];
                    s.scale = le32(&data[body + 20..body + 24]);
                    s.rate = le32(&data[body + 24..body + 28]);
                    // A 32-35 byte strh has no length field:
                    // reading 32..36 panicked at EOF (or
                    // borrowed the next chunk header).
                    s.length = if body_end - body >= 36 {
                        le32(&data[body + 32..body + 36])
                    } else {
                        0
                    };
                }
            }
            b"strf" => {
                if let Some(s) = streams.last_mut() {
                    let take = (body_end - body).min(*strf_budget);
                    *strf_budget -= take;
                    s.strf = data[body..body + take].to_vec();
                }
            }
            _ => {
                // Media chunks: two decimal digits + dc/db/wb/tx.
                let stream_no = if id[0].is_ascii_digit() && id[1].is_ascii_digit() {
                    Some(((id[0] - b'0') * 10 + (id[1] - b'0')) as usize)
                } else {
                    None
                };
                if let Some(sn) = stream_no {
                    match &id[2..4] {
                        b"dc" | b"db" => {
                            if size > 0 {
                                frames.push(FrameRef {
                                    offset: body,
                                    len: body_end - body,
                                    pts_secs: sn as f64, // placeholder
                                    keyframe: &id[2..4] == b"db",
                                });
                            }
                        }
                        b"wb" => {
                            while audio_data.len() <= sn {
                                audio_data.push(Vec::new());
                            }
                            audio_data[sn].extend_from_slice(&data[body..body_end]);
                        }
                        _ => {}
                    }
                }
            }
        }
        // Zero-size chunks (dropped frames) still advance past
        // their header, so the walk always makes progress.
        pos = body + size + (size & 1);
    }
}

// ------------------------------------------------------------------
// MP4 / MOV
// ------------------------------------------------------------------

struct Mp4Track {
    handler: [u8; 4],
    timescale: u32,
    duration: u64,
    width: u32,
    height: u32,
    entry_type: [u8; 4],
    /// Audio sample entry fields.
    channels: u16,
    sample_rate: u32,
    /// (count, delta) runs.
    stts: Vec<(u32, u32)>,
    sample_sizes: Vec<u32>,
    /// (first_chunk, samples_per_chunk, sample_description)
    stsc: Vec<(u32, u32, u32)>,
    chunk_offsets: Vec<u64>,
    sync_samples: Vec<u32>,
    /// avcC record from the visual sample entry, when present.
    avcc: Vec<u8>,
    /// dfLa box body from the audio sample entry, when present.
    dfla: Vec<u8>,
}

impl Mp4Track {
    fn new() -> Self {
        Self {
            handler: [0; 4],
            timescale: 0,
            duration: 0,
            width: 0,
            height: 0,
            entry_type: [0; 4],
            channels: 0,
            sample_rate: 0,
            stts: Vec::new(),
            sample_sizes: Vec::new(),
            stsc: Vec::new(),
            chunk_offsets: Vec::new(),
            sync_samples: Vec::new(),
            avcc: Vec::new(),
            dfla: Vec::new(),
        }
    }

    /// Expand the sample table into frame refs.
    fn sample_refs(&self, file_len: usize) -> Vec<FrameRef> {
        let mut refs = Vec::with_capacity(self.sample_sizes.len());
        // Timestamps from stts runs (decode order = presentation
        // order for the intra codecs we decode; ctts offsets are
        // not applied — noted in docs/MEDIA_VIDEO.md).
        let mut pts_units: Vec<u64> = Vec::with_capacity(self.sample_sizes.len());
        let mut t: u64 = 0;
        for &(count, delta) in &self.stts {
            // Only sample_sizes.len() timestamps can ever
            // be read; expanding to a forged stts count is
            // an allocation amplifier (billions of entries
            // for a handful of samples).
            let take = (count as usize).min(self.sample_sizes.len() - pts_units.len());
            for _ in 0..take {
                pts_units.push(t);
                t += delta as u64;
            }
            if pts_units.len() >= self.sample_sizes.len() {
                break;
            }
        }
        let timescale = if self.timescale > 0 {
            self.timescale as f64
        } else {
            1.0
        };
        // Keyframe lookup by binary search over a sorted
        // copy, not a linear contains() per sample.
        let mut sync_sorted = self.sync_samples.clone();
        sync_sorted.sort_unstable();
        let mut sample = 0usize;
        // Covering stsc run pointer (chunk numbers increase,
        // runs are ordered): linear, not a rescan per chunk.
        let mut run_idx = 0usize;
        for (chunk_idx, &chunk_off) in self.chunk_offsets.iter().enumerate() {
            let chunk_no = chunk_idx as u32 + 1;
            while run_idx + 1 < self.stsc.len() && self.stsc[run_idx + 1].0 <= chunk_no {
                run_idx += 1;
            }
            let per_chunk = match self.stsc.get(run_idx) {
                Some(&(first, per, _)) if first <= chunk_no => per,
                _ => 1,
            };
            let mut off = chunk_off as usize;
            for _ in 0..per_chunk {
                if sample >= self.sample_sizes.len() {
                    break;
                }
                let len = self.sample_sizes[sample] as usize;
                if off + len <= file_len && len > 0 {
                    refs.push(FrameRef {
                        offset: off,
                        len,
                        pts_secs: pts_units.get(sample).copied().unwrap_or(0) as f64 / timescale,
                        keyframe: sync_sorted.is_empty()
                            || sync_sorted.binary_search(&(sample as u32 + 1)).is_ok(),
                    });
                }
                off += len;
                sample += 1;
            }
        }
        refs
    }
}

/// Iterate boxes in `data[start..end]`, calling `f(type, body_start, body_end)`.
fn walk_boxes(data: &[u8], mut pos: usize, end: usize, f: &mut impl FnMut(&[u8; 4], usize, usize)) {
    while pos + 8 <= end && pos + 8 <= data.len() {
        let size32 = be32(&data[pos..pos + 4]) as u64;
        let typ = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let (header, size) = if size32 == 1 {
            if pos + 16 > data.len() || pos + 16 > end {
                break;
            }
            let hi = be32(&data[pos + 8..pos + 12]) as u64;
            let lo = be32(&data[pos + 12..pos + 16]) as u64;
            (16usize, (hi << 32) | lo)
        } else if size32 == 0 {
            (8usize, (end - pos) as u64)
        } else {
            (8usize, size32)
        };
        if size < header as u64 {
            break;
        }
        let body_start = pos + header;
        // Largesize can claim u64::MAX: pos + size as usize
        // overflowed (panic/wrap-and-revisit). Clamp the
        // body to the parent and end the walk there.
        let body_end = pos
            .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
            .min(data.len())
            .min(end.max(body_start));
        f(&typ, body_start, body_end);
        if size > (end - pos) as u64 {
            break;
        }
        pos += size as usize;
    }
}

fn parse_mp4(data: Vec<u8>) -> DecodeResult<VideoDecoder> {
    let mut tracks: Vec<Mp4Track> = Vec::new();
    let mut movie_duration = 0f64;
    walk_boxes(&data, 0, data.len(), &mut |typ, start, end| {
        if typ == b"moov" {
            walk_boxes(&data, start, end, &mut |typ, start, end| match typ {
                b"mvhd" if end - start >= 20 => {
                    let version = data[start];
                    let (timescale, duration) = if version == 1 && end - start >= 32 {
                        let ts = be32(&data[start + 20..start + 24]) as f64;
                        let hi = be32(&data[start + 24..start + 28]) as u64;
                        let lo = be32(&data[start + 28..start + 32]) as u64;
                        (ts, ((hi << 32) | lo) as f64)
                    } else {
                        (
                            be32(&data[start + 12..start + 16]) as f64,
                            be32(&data[start + 16..start + 20]) as f64,
                        )
                    };
                    if timescale > 0.0 {
                        movie_duration = duration / timescale;
                    }
                }
                b"trak" => {
                    let mut track = Mp4Track::new();
                    parse_trak(&data, start, end, &mut track);
                    tracks.push(track);
                }
                _ => {}
            });
        }
    });

    // Strict metadata probe alongside the sample index;
    // `None` only when the probe refused a file the lenient
    // index walk accepted.
    let probe = crate::mp4::parse_mp4(&data).ok();
    let vtrack = tracks
        .iter()
        .find(|t| &t.handler == b"vide")
        .ok_or_else(|| {
            let detail = probe
                .as_ref()
                .and_then(|info| info.first_audio_track())
                .map(|audio| {
                    format!(
                        " (audio-only {}: {})",
                        probe
                            .as_ref()
                            .map(|info| info.container_label())
                            .unwrap_or_default(),
                        audio.codec_label
                    )
                })
                .unwrap_or_default();
            DecodeError::Invalid(format!("MP4/MOV has no video track{detail}"))
        })?;
    check_dims(vtrack.width, vtrack.height)?;
    let frames = vtrack.sample_refs(data.len());
    if frames.is_empty() {
        return Err(DecodeError::Invalid(
            "MP4/MOV video track has no samples".into(),
        ));
    }
    let duration = if movie_duration > 0.0 {
        movie_duration
    } else if vtrack.timescale > 0 {
        vtrack.duration as f64 / vtrack.timescale as f64
    } else {
        frames.last().map(|f| f.pts_secs).unwrap_or(0.0)
    };
    let fps = if duration > 0.0 {
        frames.len() as f64 / duration
    } else {
        0.0
    };
    // MP4 rawvideo sample entries carry the pixel format as the
    // entry type itself (yuv2/2vuy/raw ); DIB-style entries do
    // not occur, so bits default to 24 for `raw `.
    let (codec, pix) = classify_video_codec(&vtrack.entry_type, 24, true);
    let decodable = pix != PixFmt::Unsupported;
    let fourcc_s = fourcc_text(&vtrack.entry_type);

    let mut audio = None;
    if let Some(atrack) = tracks.iter().find(|t| &t.handler == b"soun") {
        let (label, sample_rate, channels) = match probe
            .as_ref()
            .and_then(|info| info.first_audio_track())
        {
            Some(track) => (
                track.codec_label.clone(),
                track.audio.as_ref().map(|a| a.sample_rate).unwrap_or(0),
                track.audio.as_ref().map(|a| a.channels).unwrap_or(0),
            ),
            None => (
                match &atrack.entry_type {
                    b"mp4a" => "AAC".to_string(),
                    b".mp3" | b"mp3 " => "MP3".to_string(),
                    b"alac" => "Apple Lossless".to_string(),
                    b"Opus" => "Opus".to_string(),
                    b"fLaC" => "FLAC".to_string(),
                    b"sowt" | b"twos" | b"in24" | b"in32" | b"fl32" | b"fl64" => "PCM".to_string(),
                    other => format!("{} audio", fourcc_text(other)),
                },
                atrack.sample_rate,
                atrack.channels,
            ),
        };
        // Every codec the audio side already decodes is wired:
        // AAC/ALAC through their whole-file decoders (which
        // name their own synthesis gaps), MP3/FLAC/PCM by
        // reassembling the sample payloads. `dec` is only
        // claimed when the decoder actually opens (and, for
        // AAC/ALAC, reports itself decodable).
        let (source, dec) = match &atrack.entry_type {
            b"mp4a" => {
                let dec = crate::mp4::Mp4AacDecoder::new(data.clone())
                    .map(|d| d.decodable())
                    .unwrap_or(false);
                (dec.then_some(AudioSource::Mp4Aac), dec)
            }
            b"alac" => {
                let dec = crate::alac::AlacDecoder::new(data.clone())
                    .map(|d| d.decodable())
                    .unwrap_or(false);
                (dec.then_some(AudioSource::Mp4Alac), dec)
            }
            b".mp3" | b"mp3 " => match concat_samples(atrack, &data) {
                Some(payload) if Mp3Index::new(payload.clone()).is_ok() => {
                    (Some(AudioSource::Mp3(payload)), true)
                }
                _ => (None, false),
            },
            b"fLaC" => {
                let native = concat_samples(atrack, &data)
                    .and_then(|samples| flac_from_dfla(&atrack.dfla, &samples));
                match native {
                    Some(native) if crate::flac::FlacDecoder::new(native.clone()).is_ok() => {
                        (Some(AudioSource::Flac(native)), true)
                    }
                    _ => (None, false),
                }
            }
            b"sowt" | b"twos" | b"in24" | b"in32" | b"fl32" | b"fl64" => {
                let (tag, bits, big_endian): (u16, u16, bool) = match &atrack.entry_type {
                    b"sowt" => (1, 16, false),
                    b"twos" => (1, 16, true),
                    b"in24" => (1, 24, true),
                    b"in32" => (1, 32, true),
                    b"fl32" => (3, 32, true),
                    _ => (3, 64, true),
                };
                match concat_samples(atrack, &data) {
                    Some(mut payload) if channels > 0 && sample_rate > 0 => {
                        if big_endian {
                            swap_endian(&mut payload, (bits / 8) as usize);
                        }
                        (
                            Some(AudioSource::WaveFormat {
                                format: wav_format(tag, channels, sample_rate, bits),
                                data: payload,
                            }),
                            true,
                        )
                    }
                    _ => (None, false),
                }
            }
            _ => (None, false),
        };
        audio = Some(AudioTrack {
            info: VideoAudioInfo {
                codec: label,
                sample_rate,
                channels,
                decodable: dec,
            },
            source,
        });
    }

    let info = VideoInfo {
        container: "MP4/MOV",
        codec: codec.clone(),
        fourcc: fourcc_s.clone(),
        width: vtrack.width,
        height: vtrack.height,
        fps,
        duration_secs: duration,
        frame_count: frames.len(),
        decodable,
        unsupported_reason: if pix == PixFmt::H264Intra {
            h264_partial_reason()
        } else if decodable {
            None
        } else {
            unsupported_reason(&codec, &fourcc_s)
        },
        audio: audio.as_ref().map(|a| a.info.clone()),
        matroska: None,
        mp4: probe,
    };
    Ok(VideoDecoder {
        h264_avcc: (!vtrack.avcc.is_empty()).then(|| vtrack.avcc.clone()),
        data,
        info,
        frames,
        pix,
        palette: Vec::new(),
        audio,
    })
}

fn parse_trak(data: &[u8], start: usize, end: usize, track: &mut Mp4Track) {
    walk_boxes(data, start, end, &mut |typ, start, end| match typ {
        b"tkhd" if end - start >= 8 => {
            // Width/height are the last 8 bytes (16.16 fixed).
            if end - start >= 8 {
                track.width = be32(&data[end - 8..end - 4]) >> 16;
                track.height = be32(&data[end - 4..end]) >> 16;
            }
        }
        b"mdia" => {
            walk_boxes(data, start, end, &mut |typ, start, end| match typ {
                b"mdhd" if end - start >= 20 => {
                    let version = data[start];
                    if version == 1 && end - start >= 32 {
                        track.timescale = be32(&data[start + 20..start + 24]);
                        let hi = be32(&data[start + 24..start + 28]) as u64;
                        let lo = be32(&data[start + 28..start + 32]) as u64;
                        track.duration = (hi << 32) | lo;
                    } else {
                        track.timescale = be32(&data[start + 12..start + 16]);
                        track.duration = be32(&data[start + 16..start + 20]) as u64;
                    }
                }
                b"hdlr" if end - start >= 12 => {
                    track.handler = [
                        data[start + 8],
                        data[start + 9],
                        data[start + 10],
                        data[start + 11],
                    ];
                }
                b"minf" => {
                    walk_boxes(data, start, end, &mut |typ, start, end| {
                        if typ == b"stbl" {
                            parse_stbl(data, start, end, track);
                        }
                    });
                }
                _ => {}
            });
        }
        _ => {}
    });
}

fn parse_stbl(data: &[u8], start: usize, end: usize, track: &mut Mp4Track) {
    walk_boxes(data, start, end, &mut |typ, start, end| match typ {
        b"stsd" if end - start >= 16 => {
            // version/flags(4) entry_count(4) then first entry:
            // size(4) type(4) reserved(6) data_ref(2) ...
            let entry = start + 8;
            if entry + 8 <= end {
                track.entry_type = [
                    data[entry + 4],
                    data[entry + 5],
                    data[entry + 6],
                    data[entry + 7],
                ];
                let body = entry + 8;
                if &track.handler == b"vide" && body + 32 <= end {
                    // VisualSampleEntry: pre_defined(2) reserved(2)
                    // pre_defined[3](12) width(2) height(2) ...
                    let w = u16::from_be_bytes([data[body + 24], data[body + 25]]) as u32;
                    let h = u16::from_be_bytes([data[body + 26], data[body + 27]]) as u32;
                    if w > 0 && h > 0 {
                        track.width = w;
                        track.height = h;
                    }
                }
                if &track.handler == b"soun" && body + 28 <= end {
                    // AudioSampleEntry v0: reserved(8) channelcount(2)
                    // samplesize(2) pre_defined(2) reserved(2)
                    // samplerate(4, 16.16)
                    track.channels = u16::from_be_bytes([data[body + 8], data[body + 9]]);
                    track.sample_rate = be32(&data[body + 24..body + 28]) >> 16;
                }
                // Codec configuration boxes inside the sample
                // entry: avcC after the 78-byte visual entry,
                // dfLa after the 28-byte (v0) or 44-byte (v1)
                // audio entry. Entry size bounds the walk.
                let entry_size = be32(&data[entry..entry + 4]) as usize;
                let entry_end = (entry + entry_size).min(end);
                if &track.handler == b"vide" && body + 78 <= entry_end {
                    walk_boxes(data, body + 78, entry_end, &mut |typ, cs, ce| {
                        if typ == b"avcC" && track.avcc.is_empty() {
                            track.avcc = data[cs..ce].to_vec();
                        }
                    });
                }
                if &track.handler == b"soun" {
                    for child_at in [body + 28, body + 44] {
                        if child_at <= entry_end && track.dfla.is_empty() {
                            walk_boxes(data, child_at, entry_end, &mut |typ, cs, ce| {
                                if typ == b"dfLa" && track.dfla.is_empty() {
                                    track.dfla = data[cs..ce].to_vec();
                                }
                            });
                        }
                    }
                }
            }
        }
        b"stts" if end - start >= 8 => {
            let count = be32(&data[start + 4..start + 8]) as usize;
            for i in 0..count {
                let off = start + 8 + i * 8;
                if off + 8 > end {
                    break;
                }
                track
                    .stts
                    .push((be32(&data[off..off + 4]), be32(&data[off + 4..off + 8])));
            }
        }
        b"stsz" if end - start >= 12 => {
            let sample_size = be32(&data[start + 4..start + 8]);
            let count = be32(&data[start + 8..start + 12]) as usize;
            if sample_size > 0 {
                track.sample_sizes = vec![sample_size; count.min(10_000_000)];
            } else {
                for i in 0..count.min(10_000_000) {
                    let off = start + 12 + i * 4;
                    if off + 4 > end {
                        break;
                    }
                    track.sample_sizes.push(be32(&data[off..off + 4]));
                }
            }
        }
        b"stsc" if end - start >= 8 => {
            let count = be32(&data[start + 4..start + 8]) as usize;
            for i in 0..count {
                let off = start + 8 + i * 12;
                if off + 12 > end {
                    break;
                }
                track.stsc.push((
                    be32(&data[off..off + 4]),
                    be32(&data[off + 4..off + 8]),
                    be32(&data[off + 8..off + 12]),
                ));
            }
        }
        b"stco" if end - start >= 8 => {
            let count = be32(&data[start + 4..start + 8]) as usize;
            for i in 0..count {
                let off = start + 8 + i * 4;
                if off + 4 > end {
                    break;
                }
                track.chunk_offsets.push(be32(&data[off..off + 4]) as u64);
            }
        }
        b"co64" if end - start >= 8 => {
            let count = be32(&data[start + 4..start + 8]) as usize;
            for i in 0..count {
                let off = start + 8 + i * 8;
                if off + 8 > end {
                    break;
                }
                let hi = be32(&data[off..off + 4]) as u64;
                let lo = be32(&data[off + 4..off + 8]) as u64;
                track.chunk_offsets.push((hi << 32) | lo);
            }
        }
        b"stss" if end - start >= 8 => {
            let count = be32(&data[start + 4..start + 8]) as usize;
            for i in 0..count {
                let off = start + 8 + i * 4;
                if off + 4 > end {
                    break;
                }
                track.sync_samples.push(be32(&data[off..off + 4]));
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn list(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut inner = typ.to_vec();
        inner.extend_from_slice(body);
        chunk(b"LIST", &inner)
    }

    /// Synthetic AVI: 4x2 YUY2 video at 10 fps, 3 frames of a
    /// known color, plus a PCM audio stream.
    fn synthetic_avi() -> Vec<u8> {
        // YUY2 macropixel: Y0=76 U=85 Y1=76 V=255 ~ red (BT.601).
        let frame: Vec<u8> = [76u8, 85, 76, 255].repeat(2 * 2);
        let mut strh_v = vec![0u8; 56];
        strh_v[0..4].copy_from_slice(b"vids");
        strh_v[4..8].copy_from_slice(b"YUY2");
        strh_v[20..24].copy_from_slice(&1u32.to_le_bytes()); // scale
        strh_v[24..28].copy_from_slice(&10u32.to_le_bytes()); // rate
        strh_v[32..36].copy_from_slice(&3u32.to_le_bytes()); // length
        let mut strf_v = vec![0u8; 40];
        strf_v[0..4].copy_from_slice(&40u32.to_le_bytes());
        strf_v[4..8].copy_from_slice(&4u32.to_le_bytes());
        strf_v[8..12].copy_from_slice(&2u32.to_le_bytes());
        strf_v[12..14].copy_from_slice(&1u16.to_le_bytes());
        strf_v[14..16].copy_from_slice(&16u16.to_le_bytes());
        strf_v[16..20].copy_from_slice(b"YUY2");
        let strl_v = list(
            b"strl",
            &[chunk(b"strh", &strh_v), chunk(b"strf", &strf_v)].concat(),
        );
        let mut strh_a = vec![0u8; 56];
        strh_a[0..4].copy_from_slice(b"auds");
        strh_a[20..24].copy_from_slice(&2u32.to_le_bytes());
        strh_a[24..28].copy_from_slice(&44100u32.to_le_bytes());
        let mut strf_a = vec![0u8; 18];
        strf_a[0..2].copy_from_slice(&1u16.to_le_bytes()); // PCM
        strf_a[2..4].copy_from_slice(&1u16.to_le_bytes()); // mono
        strf_a[4..8].copy_from_slice(&44100u32.to_le_bytes());
        strf_a[8..12].copy_from_slice(&88200u32.to_le_bytes());
        strf_a[12..14].copy_from_slice(&2u16.to_le_bytes());
        strf_a[14..16].copy_from_slice(&16u16.to_le_bytes());
        let strl_a = list(
            b"strl",
            &[chunk(b"strh", &strh_a), chunk(b"strf", &strf_a)].concat(),
        );
        let mut avih = vec![0u8; 56];
        avih[32..36].copy_from_slice(&4u32.to_le_bytes());
        avih[36..40].copy_from_slice(&2u32.to_le_bytes());
        let hdrl = list(b"hdrl", &[chunk(b"avih", &avih), strl_v, strl_a].concat());
        let pcm: Vec<u8> = [0i16, 16384, -16384, 8192]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let movi = list(
            b"movi",
            &[
                chunk(b"00dc", &frame),
                chunk(b"01wb", &pcm),
                chunk(b"00dc", &frame),
                chunk(b"00dc", &frame),
            ]
            .concat(),
        );
        let body = [hdrl, movi].concat();
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"AVI ");
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn avi_yuy2_frames_and_pcm_audio() {
        let dec = VideoDecoder::new(synthetic_avi()).unwrap();
        let info = dec.info();
        assert_eq!(info.container, "AVI");
        assert_eq!((info.width, info.height), (4, 2));
        assert_eq!(info.frame_count, 3);
        assert!((info.fps - 10.0).abs() < 1e-9);
        assert!((info.duration_secs - 0.3).abs() < 1e-9);
        assert!(info.decodable, "{:?}", info.unsupported_reason);
        let img = dec.decode_frame(1).unwrap();
        assert_eq!((img.width, img.height), (4, 2));
        // BT.601 red: R high, G/B low.
        let px = img.pixel(0, 0);
        assert!((px >> 16) & 0xFF > 200, "{px:08x}");
        assert!((px >> 8) & 0xFF < 60, "{px:08x}");
        assert!(px & 0xFF < 60, "{px:08x}");
        assert_eq!(dec.frame_at_time(0.0), 0);
        assert_eq!(dec.frame_at_time(0.15), 1);
        assert_eq!(dec.frame_at_time(99.0), 2);
        // Audio track decodes through the WAV wrapper.
        let audio = info.audio.as_ref().unwrap();
        assert_eq!(audio.codec, "PCM");
        assert!(audio.decodable);
        let mut adec = dec.audio_decoder().unwrap();
        let mut out = Vec::new();
        assert_eq!(adec.read_frames(&mut out, 16).unwrap(), 4);
        assert_eq!(out, vec![0.0, 0.5, -0.5, 0.25]);
    }

    #[test]
    fn avi_h264_keyframes_claimed_inter_named() {
        let mut bytes = synthetic_avi();
        // Patch handler + compression fourcc to H264.
        for w in bytes.windows(4) {
            let _ = w;
        }
        let mut patched = 0;
        for i in 0..bytes.len() - 4 {
            if &bytes[i..i + 4] == b"YUY2" {
                bytes[i..i + 4].copy_from_slice(b"H264");
                patched += 1;
            }
        }
        assert_eq!(patched, 2);
        let dec = VideoDecoder::new(bytes).unwrap();
        // H.264 I frames decode; the synthetic payloads here
        // are not real slices, so decoding errors honestly
        // and the inter-frame limit is named up front.
        assert!(dec.info().decodable);
        assert_eq!(dec.info().codec, "H.264");
        assert!(dec
            .info()
            .unsupported_reason
            .as_deref()
            .unwrap_or("")
            .contains("P/B inter frames are indexed only"));
        assert!(dec.decode_frame(0).is_err());
    }

    #[test]
    fn dib_bottom_up_and_palette() {
        // 2x2 24-bit bottom-up: bottom row blue, top row green.
        let mut data = Vec::new();
        data.extend_from_slice(&[255, 0, 0, 255, 0, 0, 0, 0]); // BGR blue x2 + pad
        data.extend_from_slice(&[0, 255, 0, 0, 255, 0, 0, 0]); // BGR green x2
        let img = decode_dib(&data, 2, 2, 24, false, &[]).unwrap();
        assert_eq!(img.pixel(0, 0), 0xFF00_FF00);
        assert_eq!(img.pixel(0, 1), 0xFF00_00FF);
        // 8-bit palette.
        let palette = vec![[0, 0, 0, 0], [30, 20, 10, 0]];
        let img = decode_dib(&[1, 0, 0, 0], 2, 1, 8, true, &palette).unwrap();
        assert_eq!(img.pixel(0, 0), 0xFF0A_141E);
        assert_eq!(img.pixel(1, 0), 0xFF00_0000);
    }

    #[test]
    fn planar_and_packed_yuv_gray() {
        // Neutral chroma, Y=128 -> mid gray in limited range.
        let img = decode_planar420(&[128, 128, 128, 128, 128, 128], 2, 2, false).unwrap();
        let px = img.pixel(0, 0);
        let (r, g, b) = ((px >> 16) & 0xFF, (px >> 8) & 0xFF, px & 0xFF);
        assert!((r as i32 - 130).abs() <= 2 && r == g && g == b, "{px:08x}");
        let img = decode_nv12(&[128, 128, 128, 128, 128, 128], 2, 2).unwrap();
        assert_eq!(img.pixel(1, 1), px);
        // Truncated frames are errors, not panics.
        assert!(decode_planar420(&[0; 3], 64, 64, false).is_err());
        assert!(decode_packed422(&[0; 3], 64, 64, [0, 1, 2, 3]).is_err());
    }

    #[test]
    fn ffmpeg_mjpeg_avi_fixture_decodes_frames_and_mp3_audio() {
        // FFmpeg lavfi testsrc2 64x48@5fps 1s, MJPEG + MP3 audio
        // (oracle for dims/frame count/mean color only).
        let data = include_bytes!("../tests/fixtures/tone-mjpeg.avi").to_vec();
        let dec = VideoDecoder::new(data).unwrap();
        let info = dec.info();
        assert_eq!(info.container, "AVI");
        assert_eq!(info.codec, "Motion JPEG");
        assert_eq!((info.width, info.height), (64, 48));
        assert_eq!(info.frame_count, 5);
        assert!((info.fps - 5.0).abs() < 0.01, "fps {}", info.fps);
        assert!(info.decodable);
        let img = dec.decode_frame(0).unwrap();
        assert_eq!((img.width, img.height), (64, 48));
        let mean = |shift: u32| -> f64 {
            img.pixels
                .iter()
                .map(|p| ((p >> shift) & 0xFF) as f64)
                .sum::<f64>()
                / img.pixels.len() as f64
        };
        // FFmpeg reference decode mean RGB = 78.0/60.8/57.4.
        assert!((mean(16) - 78.0).abs() < 3.0, "R {}", mean(16));
        assert!((mean(8) - 60.8).abs() < 3.0, "G {}", mean(8));
        assert!((mean(0) - 57.4).abs() < 3.0, "B {}", mean(0));
        // Every frame decodes; later frames differ (testsrc2 moves).
        let last = dec.decode_frame(4).unwrap();
        assert_ne!(img.pixels, last.pixels);
        let audio = info.audio.as_ref().expect("MP3 audio track");
        assert_eq!(audio.codec, "MP3");
        assert!(audio.decodable);
        let mut adec = dec.audio_decoder().unwrap();
        assert_eq!(adec.format().sample_rate, 22050);
        let mut pcm = Vec::new();
        loop {
            let n = adec.read_frames(&mut pcm, 4096).unwrap();
            if n == 0 {
                break;
            }
        }
        assert!(pcm.len() > 15_000, "audio samples {}", pcm.len());
        assert!(pcm.iter().any(|s| s.abs() > 0.05));
    }

    #[test]
    fn ffmpeg_mjpeg_mov_and_h264_mp4_fixtures() {
        let dec =
            VideoDecoder::new(include_bytes!("../tests/fixtures/tone-mjpeg.mov").to_vec()).unwrap();
        let info = dec.info();
        assert_eq!(info.container, "MP4/MOV");
        assert_eq!(info.codec, "Motion JPEG");
        assert_eq!((info.width, info.height), (64, 48));
        assert_eq!(info.frame_count, 5);
        assert!(info.decodable, "{:?}", info.unsupported_reason);
        assert!(
            (info.duration_secs - 1.0).abs() < 0.05,
            "{}",
            info.duration_secs
        );
        let img = dec.decode_frame_at(0.5).unwrap().1;
        assert_eq!((img.width, img.height), (64, 48));

        let dec =
            VideoDecoder::new(include_bytes!("../tests/fixtures/tone-h264.mp4").to_vec()).unwrap();
        let info = dec.info();
        assert_eq!(info.codec, "H.264");
        assert_eq!((info.width, info.height), (64, 48));
        assert_eq!(info.frame_count, 5);
        // I frames reconstruct; inter frames are named.
        assert!(info.decodable);
        assert!(info
            .unsupported_reason
            .as_deref()
            .unwrap_or("")
            .contains("P/B inter frames are indexed only"));
        let img = dec.decode_frame(0).expect("first frame is an I picture");
        assert_eq!((img.width, img.height), (64, 48));
        // A later inter frame refuses by name, never fakes.
        let inter = (1..info.frame_count)
            .map(|i| dec.decode_frame(i))
            .find(|r| matches!(r, Err(DecodeError::Unsupported(_))));
        assert!(inter.is_some(), "expected an inter-frame refusal");
    }

    #[test]
    fn mp4_probe_attached_with_tracks_metadata_chapters() {
        let dec = VideoDecoder::new(crate::mp4::test_fixtures::sample_mp4()).unwrap();
        let info = dec.info();
        assert_eq!(info.container, "MP4/MOV");
        assert_eq!(info.codec, "H.264");
        assert_eq!((info.width, info.height), (1920, 1080));
        assert_eq!(info.frame_count, 240);
        // Synthetic H.264 payloads: keyframe decode is
        // claimed for the codec, inter limit named.
        assert!(info.decodable);
        let audio = info.audio.as_ref().expect("AAC audio track");
        assert_eq!(audio.codec, "AAC LC");
        assert_eq!((audio.sample_rate, audio.channels), (44_100, 2));
        // AAC-in-MP4 audio now decodes through Mp4AacDecoder.
        assert!(audio.decodable);
        assert!(dec.audio_decoder().is_some());
        let mp4 = info.mp4.as_ref().expect("mp4 probe");
        assert_eq!(mp4.tracks.len(), 4);
        assert_eq!(mp4.subtitle_tracks().count(), 1);
        assert_eq!(mp4.chapters.len(), 2);
        assert_eq!(mp4.metadata.title.as_deref(), Some("Blue in Green"));
        assert_eq!(mp4.faststart, Some(true));
        // Audio-only M4A is not a video file, and says why.
        match VideoDecoder::new(crate::mp4::test_fixtures::sample_m4a()) {
            Err(DecodeError::Invalid(m)) => {
                assert!(m.contains("no video track"), "{m}");
                assert!(m.contains("AAC LC"), "{m}");
            }
            other => panic!("expected audio-only error, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn oversized_video_file_is_refused_before_demux() {
        let dir = std::env::temp_dir().join(format!("crabby-video-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Sparse file one byte over the 4 GiB cap.
        let path = dir.join("huge.mp4");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(crate::bounded::MAX_VIDEO_FILE_BYTES + 1).unwrap();
        drop(f);
        match open_video(&path) {
            Err(DecodeError::Io(e)) => {
                assert!(e.to_string().contains("too large"), "{e}");
            }
            other => panic!("expected too-large Io error, got {:?}", other.map(|_| ())),
        }
        assert!(open_video(&dir).is_err(), "directory refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof_mkv_pcm_hostile_format_not_false_ready() {
        use crate::matroska::test_fixtures::*;
        // Byte-rate arithmetic must saturate, not overflow.
        let fmt = wav_format(1, 1000, u32::MAX, 16);
        assert_eq!(fmt.len(), 16);
        // PCM track claiming an absurd rate/channel count is
        // named, not claimed decodable (the WAV decoder would
        // refuse it, so decodable=true would be false-ready).
        let audio_entry = track_entry(&[
            uint_elem(0xD7, 1),
            uint_elem(0x83, 2),
            str_elem(0x86, "A_PCM/INT/LIT"),
            elem(
                0xE1,
                &concat(&[
                    f64_elem(0xB5, 1.0e12),
                    uint_elem(0x9F, 1000),
                    uint_elem(0x6264, 16),
                ]),
            ),
        ]);
        let file = mkv(&[
            info_elem(1_000_000, Some(1_000.0)),
            elem(0x1654_AE6B, &audio_entry),
            cluster(0, &[simple_block(1, 0, 0x80, &[0u8; 64])]),
        ]);
        let dec = VideoDecoder::new(file).unwrap();
        let audio = dec.info().audio.as_ref().expect("audio track");
        assert!(!audio.decodable, "hostile PCM claimed decodable");
        assert!(dec.audio_decoder().is_none());
    }

    #[test]
    fn matroska_mjpeg_and_pcm_audio_decode_end_to_end() {
        use crate::matroska::test_fixtures::*;
        // A real JPEG frame lifted from the ffmpeg MJPEG MOV.
        let mov =
            VideoDecoder::new(include_bytes!("../tests/fixtures/tone-mjpeg.mov").to_vec()).unwrap();
        let f0 = mov.frames[0];
        let jpeg = mov.data[f0.offset..f0.offset + f0.len].to_vec();
        let (w, h) = (mov.info.width, mov.info.height);

        let video_entry = track_entry(&[
            uint_elem(0xD7, 1),
            uint_elem(0x83, 1),
            str_elem(0x86, "V_MJPEG"),
            elem(
                0xE0,
                &concat(&[uint_elem(0xB0, w as u64), uint_elem(0xBA, h as u64)]),
            ),
        ]);
        let audio_entry = track_entry(&[
            uint_elem(0xD7, 2),
            uint_elem(0x83, 2),
            str_elem(0x86, "A_PCM/INT/LIT"),
            elem(
                0xE1,
                &concat(&[
                    f64_elem(0xB5, 8_000.0),
                    uint_elem(0x9F, 1),
                    uint_elem(0x6264, 16),
                ]),
            ),
        ]);
        // 800 samples of a 440 Hz-ish square-ish wave, s16 LE.
        let mut pcm = Vec::new();
        for i in 0..800i32 {
            let v = if (i / 9) % 2 == 0 { 12_000i16 } else { -12_000 };
            pcm.extend_from_slice(&v.to_le_bytes());
        }
        let file = mkv(&[
            info_elem(1_000_000, Some(1_000.0)),
            elem(0x1654_AE6B, &concat(&[video_entry, audio_entry])),
            cluster(
                0,
                &[
                    simple_block(1, 0, 0x80, &jpeg),
                    simple_block(2, 0, 0x80, &pcm),
                    simple_block(1, 500, 0x80, &jpeg),
                ],
            ),
        ]);
        let dec = VideoDecoder::new(file).unwrap();
        assert_eq!(dec.info().container, "Matroska");
        assert_eq!(dec.info().frame_count, 2);
        assert!(dec.info().decodable);
        let img = dec.decode_frame(0).unwrap();
        assert_eq!((img.width, img.height), (w, h));
        let audio = dec.info().audio.as_ref().unwrap();
        assert!(audio.decodable, "{audio:?}");
        let mut audio_dec = dec.audio_decoder().expect("PCM audio decoder");
        assert_eq!(audio_dec.format().sample_rate, 8_000);
        let mut out = Vec::new();
        let n = audio_dec.read_frames(&mut out, 4096).unwrap();
        assert_eq!(n, 800);
        assert!(out.iter().any(|s| s.abs() > 0.3));
    }

    #[test]
    fn matroska_aac_audio_decodes_via_synthesized_adts() {
        use crate::matroska::test_fixtures::*;
        // Raw AAC frames from the ffmpeg ADTS fixture; ASC for
        // AAC-LC 44.1 kHz stereo is 0x1210.
        let adts = include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.aac");
        let index = crate::aac::AdtsIndex::parse(adts).unwrap();
        let raw: Vec<&[u8]> = index
            .frames()
            .iter()
            .map(|f| &adts[f.payload_range()])
            .collect();
        assert!(!raw.is_empty());
        let audio_entry = track_entry(&[
            uint_elem(0xD7, 1),
            uint_elem(0x83, 2),
            str_elem(0x86, "A_AAC"),
            elem(0x63A2, &[0x12, 0x10]),
            elem(
                0xE1,
                &concat(&[f64_elem(0xB5, 44_100.0), uint_elem(0x9F, 2)]),
            ),
        ]);
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for (i, frame) in raw.iter().enumerate() {
            blocks.push(simple_block(1, (i * 23) as i16, 0x80, frame));
        }
        let file = mkv(&[
            info_elem(1_000_000, None),
            elem(0x1654_AE6B, &audio_entry),
            cluster(0, &blocks),
        ]);
        let dec = VideoDecoder::new(file).unwrap();
        let audio = dec.info().audio.as_ref().unwrap();
        assert!(audio.decodable, "{audio:?}");
        let mut audio_dec = dec.audio_decoder().expect("AAC audio decoder");
        assert_eq!(audio_dec.format().channels, 2);
        let mut out = Vec::new();
        let mut total = 0usize;
        loop {
            let n = audio_dec.read_frames(&mut out, 8192).unwrap();
            if n == 0 {
                break;
            }
            total += n;
            out.clear();
        }
        assert!(total >= 1024, "decoded {total} AAC frames");
    }

    #[test]
    fn garbage_and_broken_matroska_are_honest_errors() {
        assert!(VideoDecoder::new(b"not a video file at all".to_vec()).is_err());
        // EBML magic with garbage after it: a demux error naming
        // Matroska, never a panic or a fake success.
        match VideoDecoder::new(b"\x1a\x45\xdf\xa3rest".to_vec()) {
            Err(DecodeError::Invalid(m)) => assert!(m.contains("Matroska"), "{m}"),
            other => panic!("expected Invalid, got {:?}", other.map(|_| ())),
        }
        assert!(VideoDecoder::new(Vec::new()).is_err());
    }

    #[test]
    fn matroska_probe_indexes_frames_and_names_limits() {
        let dec = VideoDecoder::new(crate::matroska::test_fixtures::sample_mkv()).unwrap();
        let info = dec.info();
        assert_eq!(info.container, "Matroska");
        assert_eq!(info.codec, "H.264");
        assert_eq!(info.fourcc, "V_MPEG4/ISO/AVC");
        assert_eq!((info.width, info.height), (1920, 1080));
        assert!((info.fps - 23.976).abs() < 0.01, "{}", info.fps);
        assert_eq!(info.duration_secs, 5400.0);
        // The sample's single video block is now indexed.
        assert_eq!(info.frame_count, 1);
        assert!(info.decodable);
        let reason = info.unsupported_reason.as_deref().unwrap();
        assert!(
            reason.contains("P/B inter frames are indexed only"),
            "{reason}"
        );
        let audio = info.audio.as_ref().expect("AAC audio track");
        assert_eq!(audio.codec, "AAC");
        assert_eq!(audio.sample_rate, 48_000);
        assert_eq!(audio.channels, 6);
        assert!(!audio.decodable);
        assert!(dec.audio_decoder().is_none());
        let mkv = info.matroska.as_ref().expect("matroska probe");
        assert_eq!(mkv.tracks.len(), 5);
        assert_eq!(mkv.subtitle_tracks().count(), 2);
        assert_eq!(mkv.chapters.len(), 2);
        // The indexed payload is not a real slice, so frame
        // access is an honest error, not a placeholder image.
        assert!(dec.decode_frame(0).is_err());
        assert!(looks_like_video_container(
            &crate::matroska::test_fixtures::sample_mkv()[..16]
        ));
    }
}

#[cfg(test)]
mod proof8_tests {
    use super::*;

    #[test]
    fn proof8_sample_refs_stts_flood_capped_by_sample_count() {
        // stts runs claiming billions of samples for a
        // 3-sample track must not expand a pts vector to
        // the claim: only sample_sizes.len() entries exist.
        let mut track = Mp4Track::new();
        track.timescale = 1;
        track.sample_sizes = vec![4, 4, 4];
        track.stts = vec![(u32::MAX, 1)];
        track.stsc = vec![(1, 3, 1)];
        track.chunk_offsets = vec![0];
        let refs = track.sample_refs(1024);
        assert_eq!(refs.len(), 3);
        assert_eq!(refs[2].pts_secs, 2.0);
    }

    #[test]
    fn proof8_sample_refs_many_runs_and_sync_exact() {
        // One stsc run and one sync entry per sample:
        // covering-run and keyframe lookups must not be
        // quadratic rescans.
        const N: u32 = 60_000;
        let mut track = Mp4Track::new();
        track.timescale = 1000;
        track.sample_sizes = vec![4; N as usize];
        track.stts = vec![(N, 1)];
        track.stsc = (1..=N).map(|i| (i, 1, 1)).collect();
        track.chunk_offsets = vec![0; N as usize];
        track.sync_samples = (1..=N).collect();
        let refs = track.sample_refs(1024);
        assert_eq!(refs.len(), N as usize);
        assert!(refs.iter().all(|r| r.keyframe));
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_truncated_strh_and_largesize_box() {
        // strh body 32 bytes at EOF: length field at 32..36
        // must not be read past the chunk.
        let mut data = Vec::new();
        data.extend_from_slice(b"strh");
        data.extend_from_slice(&32u32.to_le_bytes());
        data.extend_from_slice(&[0u8; 32]);
        let mut streams = vec![AviStream::default()];
        let mut frames = Vec::new();
        let mut audio = vec![Vec::new()];
        let mut dims = (0, 0);
        let mut budget = 1024usize;
        walk_avi_chunks(
            &data,
            0,
            data.len(),
            &mut streams,
            &mut frames,
            &mut audio,
            &mut dims,
            0,
            &mut budget,
        );
        assert_eq!(streams[0].length, 0);
        // Largesize moov claiming u64::MAX: walk must end.
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&1u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&u64::MAX.to_be_bytes());
        let mut seen = 0usize;
        walk_boxes(&mp4, 0, mp4.len(), &mut |_, _, _| seen += 1);
        assert_eq!(seen, 1);
    }
}
