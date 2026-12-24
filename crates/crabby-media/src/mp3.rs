//! MPEG audio frame parsing, indexing, and PCM synthesis.
//!
//! What is real here: ID3v2 skipping, frame header parsing
//! (MPEG 1/2/2.5, Layers I-III), Xing/Info header reading, a full
//! frame index giving exact duration and a sample-accurate seek
//! map, and PCM synthesis for all three layers via
//! [`crate::mp3_synth`] (Layer III: ISO Huffman/band tables in
//! [`crate::mp3_l3_tables`], bit reservoir, granule decoding,
//! joint stereo, IMDCT, polyphase filterbank).

use crate::decoder::{AudioFormat, DecodeError, DecodeResult, Decoder};
use crate::mp3_synth::{
    decode_layer1, decode_layer2, decode_layer3, layer3_main_data, Layer3State, Polyphase,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpegVersion {
    V1,
    V2,
    V25,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrameHeader {
    pub version: MpegVersion,
    pub layer: u8, // 1, 2, 3
    pub bitrate_kbps: u32,
    pub sample_rate: u32,
    pub padding: bool,
    pub channels: u16,
    /// 0 stereo, 1 joint stereo, 2 dual channel, 3 mono.
    pub channel_mode: u8,
    /// Mode extension (joint-stereo intensity/MS flags).
    pub mode_extension: u8,
    /// CRC-16 present after the header.
    pub crc_protected: bool,
    /// 0 none, 1 50/15us, 3 CCITT J.17.
    pub emphasis: u8,
    pub frame_len: usize,
    pub samples_per_frame: u32,
}

// Bitrate tables (kbps), index 1..=14.
const BITRATES_V1_L1: [u32; 14] = [
    32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
];
const BITRATES_V1_L2: [u32; 14] = [
    32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
];
const BITRATES_V1_L3: [u32; 14] = [
    32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
];
const BITRATES_V2_L1: [u32; 14] = [
    32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
];
const BITRATES_V2_L23: [u32; 14] = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

/// Parse a 4-byte MPEG audio frame header. `None` = not a header.
pub fn parse_frame_header(b: &[u8]) -> Option<FrameHeader> {
    if b.len() < 4 || b[0] != 0xFF || b[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = match (b[1] >> 3) & 0x03 {
        0 => MpegVersion::V25,
        2 => MpegVersion::V2,
        3 => MpegVersion::V1,
        _ => return None, // reserved
    };
    let layer = match (b[1] >> 1) & 0x03 {
        1 => 3,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    let bitrate_idx = (b[2] >> 4) as usize;
    if bitrate_idx == 0 || bitrate_idx == 15 {
        return None; // free format / bad
    }
    let bitrate_kbps = match (version, layer) {
        (MpegVersion::V1, 1) => BITRATES_V1_L1[bitrate_idx - 1],
        (MpegVersion::V1, 2) => BITRATES_V1_L2[bitrate_idx - 1],
        (MpegVersion::V1, _) => BITRATES_V1_L3[bitrate_idx - 1],
        (_, 1) => BITRATES_V2_L1[bitrate_idx - 1],
        _ => BITRATES_V2_L23[bitrate_idx - 1],
    };
    let rate_idx = ((b[2] >> 2) & 0x03) as usize;
    if rate_idx == 3 {
        return None;
    }
    let sample_rate = match version {
        MpegVersion::V1 => [44100, 48000, 32000][rate_idx],
        MpegVersion::V2 => [22050, 24000, 16000][rate_idx],
        MpegVersion::V25 => [11025, 12000, 8000][rate_idx],
    };
    let padding = b[2] & 0x02 != 0;
    let crc_protected = b[1] & 0x01 == 0;
    let channel_mode = (b[3] >> 6) & 0x03;
    let channels = if channel_mode == 3 { 1 } else { 2 };
    let samples_per_frame = match layer {
        1 => 384,
        2 => 1152,
        _ => {
            if version == MpegVersion::V1 {
                1152
            } else {
                576
            }
        }
    };
    let frame_len = match layer {
        1 => {
            (12 * bitrate_kbps as usize * 1000 / sample_rate as usize + if padding { 1 } else { 0 })
                * 4
        }
        2 => {
            144 * bitrate_kbps as usize * 1000 / sample_rate as usize + if padding { 1 } else { 0 }
        }
        _ => {
            let coeff = if version == MpegVersion::V1 { 144 } else { 72 };
            coeff * bitrate_kbps as usize * 1000 / sample_rate as usize
                + if padding { 1 } else { 0 }
        }
    };
    if frame_len < 4 {
        return None;
    }
    Some(FrameHeader {
        version,
        layer,
        bitrate_kbps,
        sample_rate,
        padding,
        channels,
        channel_mode,
        mode_extension: (b[3] >> 4) & 0x03,
        crc_protected,
        emphasis: b[3] & 0x03,
        frame_len,
        samples_per_frame,
    })
}

/// Byte offset where audio frames start (after ID3v2, if present).
/// A header with no defined layout (unknown major, reserved
/// flag bits, or a tag size that is not syncsafe) states no
/// trustworthy boundary: masking the size repaired it into
/// an offset the file does not claim, landing the scan
/// inside the tag or past real frames. Returning 0 lets
/// the frame scan resynchronise on chained headers instead.
/// The footer flag exists only in v2.4.
pub fn audio_start(data: &[u8]) -> usize {
    if data.len() < 10 || &data[0..3] != b"ID3" {
        return 0;
    }
    let allowed_flags = match data[3] {
        2 => 0xC0, // unsynchronisation, compression
        3 => 0xE0, // unsynchronisation, extended, experimental
        4 => 0xF0, // plus footer
        _ => return 0,
    };
    if data[5] & !allowed_flags != 0 || data[6..10].iter().any(|b| b & 0x80 != 0) {
        return 0;
    }
    let size = ((data[6] as usize) << 21)
        | ((data[7] as usize) << 14)
        | ((data[8] as usize) << 7)
        | (data[9] as usize);
    let footer = if data[3] == 4 && data[5] & 0x10 != 0 {
        10
    } else {
        0
    };
    (10 + size + footer).min(data.len())
}

#[derive(Clone, Copy, Debug)]
pub struct FrameEntry {
    pub offset: usize,
    pub sample: u64, // first sample of this frame
    pub header: FrameHeader,
}

/// Indexed MPEG audio: exact duration + seek map, with PCM
/// synthesis for Layers I, II, and III.
pub struct Mp3Index {
    data: Vec<u8>,
    frames: Vec<FrameEntry>,
    format: AudioFormat,
    total_samples: u64,
    /// Xing/Info declared frame count, when present.
    pub xing_frames: Option<u32>,
    /// LAME encoder delay+padding samples trimmed from the total
    /// (0 when no LAME tag). Duration/seek use the trimmed total.
    pub lame_trim_samples: u64,
    /// VBRI declared frame count, when present instead of Xing.
    pub vbri_frames: Option<u32>,
    /// Xing TOC (100 bytes) for byte-offset seek estimates.
    pub xing_toc: Option<[u8; 100]>,
    /// First frame byte offset / audio byte length (TOC base).
    audio_start: usize,
    audio_len: usize,
    position: u64,
    /// Polyphase synthesis state (all layers).
    synth: Polyphase,
    /// Layer III reservoir/IMDCT state.
    l3: Layer3State,
    /// Next frame index to decode.
    next_frame: usize,
    /// Decoded-but-unread interleaved PCM, with read cursor.
    pending: Vec<f32>,
    pending_pos: usize,
}

impl Mp3Index {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        let mut pos = audio_start(&data);
        let mut frames: Vec<FrameEntry> = Vec::new();
        let mut sample: u64 = 0;
        let mut xing_frames = None;
        let mut xing_toc = None;
        let mut vbri_frames = None;
        let mut lame_trim_samples = 0u64;
        let audio_start = pos;
        // Scan: trust consecutive frame lengths; resync byte-wise on
        // garbage (requires the *next* header to also parse, which
        // keeps false syncs inside payloads out of the index).
        while pos + 4 <= data.len() {
            let Some(header) = parse_frame_header(&data[pos..]) else {
                pos += 1;
                continue;
            };
            let next = pos + header.frame_len;
            if next > data.len() {
                // Truncated frame: never counted. A lone
                // header is not 1152 frames of silence, and a
                // cut final frame does not claim its samples.
                if frames.is_empty() {
                    pos += 1;
                    continue;
                }
                break;
            }
            // Mixed version/layer/rate/channels is a different
            // stream (concatenation or false sync), not more
            // frames of this one: indexing it would corrupt
            // the format, total, and channel interleave.
            if let Some(first) = frames.first() {
                let f = &first.header;
                if header.version != f.version
                    || header.layer != f.layer
                    || header.sample_rate != f.sample_rate
                    || header.channels != f.channels
                {
                    let plausible_next =
                        next == data.len() || parse_frame_header(&data[next..]).is_some();
                    if plausible_next {
                        break;
                    }
                    pos += 1;
                    continue;
                }
            }
            // A frame chained exactly after the previous one
            // (or at the audio start) is proven sync even
            // when trailing junk follows it.
            let chained = match frames.last() {
                Some(last) => last.offset + last.header.frame_len == pos,
                None => pos == audio_start,
            };
            let plausible = chained
                || next == data.len()
                || parse_frame_header(&data[next..]).is_some()
                // ID3v1 trailer after the final frame.
                || (next + 128 == data.len() && &data[next..next + 3] == b"TAG");
            if !plausible {
                pos += 1;
                continue;
            }
            if frames.len() >= 8_000_000 {
                return Err(DecodeError::Invalid(
                    "MPEG stream has too many frames to index".into(),
                ));
            }
            if frames.is_empty() {
                if let Some((frames, trim, toc)) = parse_xing(&data, pos, &header) {
                    xing_frames = frames;
                    lame_trim_samples = trim;
                    xing_toc = toc;
                }
                vbri_frames = parse_vbri(&data, pos);
            }
            frames.push(FrameEntry {
                offset: pos,
                sample,
                header,
            });
            sample += header.samples_per_frame as u64;
            if next >= data.len() {
                break;
            }
            pos = next;
        }
        let first = frames
            .first()
            .ok_or_else(|| DecodeError::Invalid("no MPEG audio frames found".into()))?;
        let format = AudioFormat {
            sample_rate: first.header.sample_rate,
            channels: first.header.channels,
        };
        let synth = Polyphase::new(format.channels as usize);
        let audio_len = data.len().saturating_sub(audio_start);
        Ok(Self {
            data,
            frames,
            format,
            total_samples: sample.saturating_sub(lame_trim_samples),
            xing_frames,
            lame_trim_samples,
            vbri_frames,
            xing_toc,
            audio_start,
            audio_len,
            position: 0,
            synth,
            l3: Layer3State::new(),
            next_frame: 0,
            pending: Vec::new(),
            pending_pos: 0,
        })
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Frame containing `sample`, for a future decoder's seek.
    pub fn frame_at_sample(&self, sample: u64) -> Option<FrameEntry> {
        let idx = match self.frames.binary_search_by_key(&sample, |f| f.sample) {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        self.frames.get(idx).copied()
    }
}

/// Xing/Info header lives after the side information in frame 1:
/// offset depends on version + channel mode (+ CRC). Returns
/// (declared frame count, LAME delay+padding trim samples).
fn parse_xing(
    data: &[u8],
    frame_at: usize,
    header: &FrameHeader,
) -> Option<(Option<u32>, u64, Option<[u8; 100]>)> {
    if header.layer != 3 {
        return None;
    }
    let crc = data.get(frame_at + 1).map(|b| b & 1 == 0).unwrap_or(false);
    let side_info = match (header.version, header.channels) {
        (MpegVersion::V1, 1) => 17,
        (MpegVersion::V1, _) => 32,
        (_, 1) => 9,
        _ => 17,
    };
    let at = frame_at + 4 + if crc { 2 } else { 0 } + side_info;
    let tag = data.get(at..at + 4)?;
    if tag != b"Xing" && tag != b"Info" {
        return None;
    }
    let flags = u32::from_be_bytes(data.get(at + 4..at + 8)?.try_into().ok()?);
    let mut pos = at + 8;
    let mut frames = None;
    if flags & 1 != 0 {
        frames = Some(u32::from_be_bytes(data.get(pos..pos + 4)?.try_into().ok()?));
        pos += 4;
    }
    if flags & 2 != 0 {
        pos += 4; // byte count
    }
    let mut toc = None;
    if flags & 4 != 0 {
        if let Some(bytes) = data.get(pos..pos + 100) {
            let mut table = [0u8; 100];
            table.copy_from_slice(bytes);
            toc = Some(table);
        }
        pos += 100; // TOC
    }
    if flags & 8 != 0 {
        pos += 4; // quality
    }
    // LAME tag follows Xing: "LAME" + version etc.; encoder delay
    // and padding are 12-bit fields at tag offset 21..24.
    let mut trim = 0u64;
    if data.get(pos..pos + 4) == Some(b"LAME".as_slice()) {
        if let Some(b) = data.get(pos + 21..pos + 24) {
            let delay = ((b[0] as u64) << 4) | ((b[1] as u64) >> 4);
            let padding = (((b[1] & 0x0F) as u64) << 8) | b[2] as u64;
            trim = delay + padding;
        }
    }
    Some((frames, trim, toc))
}

/// VBRI header (Fraunhofer) at fixed offset 36 in frame 1:
/// "VBRI", version, delay, quality, stream bytes, stream frames.
fn parse_vbri(data: &[u8], frame_at: usize) -> Option<u32> {
    let at = frame_at + 36;
    if data.get(at..at + 4)? != b"VBRI" {
        return None;
    }
    Some(u32::from_be_bytes(
        data.get(at + 14..at + 18)?.try_into().ok()?,
    ))
}

impl Mp3Index {
    /// (min, max, mean) bitrate kbps across indexed frames; a
    /// spread means VBR.
    pub fn bitrate_stats(&self) -> (u32, u32, u32) {
        if self.frames.is_empty() {
            return (0, 0, 0);
        }
        let mut min = u32::MAX;
        let mut max = 0u32;
        let mut sum = 0u64;
        for frame in &self.frames {
            min = min.min(frame.header.bitrate_kbps);
            max = max.max(frame.header.bitrate_kbps);
            sum += frame.header.bitrate_kbps as u64;
        }
        (min, max, (sum / self.frames.len() as u64) as u32)
    }

    pub fn is_vbr(&self) -> bool {
        let (min, max, _) = self.bitrate_stats();
        min != max
    }

    /// Byte offset estimate for a seek fraction via the Xing TOC
    /// (linear interpolation between TOC entries), falling back
    /// to the exact frame index when no TOC exists.
    pub fn byte_offset_at_fraction(&self, fraction: f64) -> usize {
        let fraction = fraction.clamp(0.0, 1.0);
        if let Some(toc) = &self.xing_toc {
            let scaled = fraction * 100.0;
            let idx = (scaled as usize).min(99);
            let lo = toc[idx] as f64 / 256.0;
            let hi = if idx < 99 {
                toc[idx + 1] as f64 / 256.0
            } else {
                1.0
            };
            let frac = lo + (hi - lo) * (scaled - idx as f64);
            return self.audio_start + (frac * self.audio_len as f64) as usize;
        }
        let sample = (fraction * self.total_samples as f64) as u64;
        self.frame_at_sample(sample)
            .map(|f| f.offset)
            .unwrap_or(self.audio_start)
    }

    pub fn synthesis_gap(&self) -> String {
        // All layers synthesize PCM; kept for API compatibility
        // with the index-only era.
        String::new()
    }
}

impl Mp3Index {
    fn layer(&self) -> u8 {
        self.frames.first().map(|f| f.header.layer).unwrap_or(3)
    }
}

impl Decoder for Mp3Index {
    fn codec_name(&self) -> &'static str {
        match self.layer() {
            1 => "MP1 (MPEG Layer I)",
            2 => "MP2 (MPEG Layer II)",
            _ => "MP3",
        }
    }
    fn format(&self) -> AudioFormat {
        self.format
    }
    fn total_frames(&self) -> Option<u64> {
        Some(self.total_samples)
    }
    fn position_frames(&self) -> u64 {
        self.position
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        // Jump to the containing frame and decode from its start;
        // the polyphase history restarts empty, so the first
        // ~512 samples after a seek carry a short fade-in
        // transient (the same trade every frame-granular seek
        // makes without pre-rolling earlier frames).
        let frame = frame.min(self.total_samples);
        self.position = frame;
        self.pending.clear();
        self.pending_pos = 0;
        self.synth.reset();
        self.l3.reset_synthesis();
        self.next_frame = match self.frames.binary_search_by_key(&frame, |f| f.sample) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        // Position counts from the frame start we will decode;
        // callers see position advance as PCM is read. If the
        // target was mid-frame, we still start at the frame
        // boundary (documented above) and report that.
        if let Some(entry) = self.frames.get(self.next_frame) {
            self.position = entry.sample;
        }
        // Prime the Layer III bit reservoir with main-data bytes
        // from the frames before the seek target, so its
        // main_data_begin can reach back as it would in a
        // continuous decode. (IMDCT/polyphase history still
        // restarts empty: the usual short seek transient.)
        if self.layer() == 3 {
            let mut tail: Vec<u8> = Vec::new();
            // The reservoir reaches back at most 511 bytes;
            // scanning every prior frame (empty main data)
            // would make seek O(frames) for nothing.
            for entry in self.frames[..self.next_frame].iter().rev().take(64) {
                if tail.len() >= 1024 {
                    break;
                }
                let end = (entry.offset + entry.header.frame_len).min(self.data.len());
                let main = layer3_main_data(&entry.header, &self.data[entry.offset..end]);
                let mut combined = main.to_vec();
                combined.extend_from_slice(&tail);
                tail = combined;
            }
            self.l3.prime_reservoir(&tail);
        }
        Ok(())
    }
    fn decodable(&self) -> bool {
        true
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max: usize) -> DecodeResult<usize> {
        let chs = self.format.channels.max(1) as usize;
        let mut produced = 0usize;
        while produced < max {
            if self.pending_pos < self.pending.len() {
                let avail_frames = (self.pending.len() - self.pending_pos) / chs;
                let take = avail_frames.min(max - produced);
                out.extend_from_slice(
                    &self.pending[self.pending_pos..self.pending_pos + take * chs],
                );
                self.pending_pos += take * chs;
                produced += take;
                self.position += take as u64;
                continue;
            }
            let Some(entry) = self.frames.get(self.next_frame).copied() else {
                break;
            };
            self.next_frame += 1;
            self.pending.clear();
            self.pending_pos = 0;
            let end = (entry.offset + entry.header.frame_len).min(self.data.len());
            let frame = &self.data[entry.offset..end];
            // A corrupt frame mid-stream is skipped (silence of
            // the right length) rather than killing playback;
            // header-level corruption never reaches the index.
            let decoded = match entry.header.layer {
                1 => decode_layer1(&entry.header, frame, &mut self.synth, &mut self.pending),
                2 => decode_layer2(&entry.header, frame, &mut self.synth, &mut self.pending),
                3 => decode_layer3(
                    &entry.header,
                    frame,
                    &mut self.l3,
                    &mut self.synth,
                    &mut self.pending,
                ),
                _ => Err(DecodeError::Unsupported("mixed-layer stream".into())),
            };
            if decoded.is_err() {
                self.pending.clear();
                self.pending
                    .resize(entry.header.samples_per_frame as usize * chs, 0.0);
                self.synth.reset();
                self.l3.reset_synthesis();
            } else {
                // Corrupt granules can synthesize non-finite
                // or exploding samples; PCM out is finite.
                for s in &mut self.pending {
                    *s = if s.is_finite() {
                        s.clamp(-1.0, 1.0)
                    } else {
                        0.0
                    };
                }
            }
        }
        Ok(produced)
    }
    fn unsupported_reason(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic MPEG1 Layer III 128kbps 44.1kHz stereo
    /// frame (header + zero payload of the correct length).
    fn mp3_frame() -> Vec<u8> {
        // FF FB 90 00: sync, MPEG1, Layer III, no CRC, 128kbps,
        // 44.1kHz, no padding, stereo.
        let header = parse_frame_header(&[0xFF, 0xFB, 0x90, 0x00]).unwrap();
        let mut frame = vec![0u8; header.frame_len];
        frame[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        frame
    }

    #[test]
    fn header_parsing() {
        let h = parse_frame_header(&[0xFF, 0xFB, 0x90, 0x00]).unwrap();
        assert_eq!(h.version, MpegVersion::V1);
        assert_eq!(h.layer, 3);
        assert_eq!(h.bitrate_kbps, 128);
        assert_eq!(h.sample_rate, 44100);
        assert_eq!(h.channels, 2);
        assert_eq!(h.frame_len, 417); // 144*128000/44100 = 417.95 -> 417
        assert_eq!(h.samples_per_frame, 1152);
        // MPEG2 L3 64kbps 22050 mono: FF F3 80 C0
        let h = parse_frame_header(&[0xFF, 0xF3, 0x80, 0xC0]).unwrap();
        assert_eq!(h.version, MpegVersion::V2);
        assert_eq!(h.bitrate_kbps, 64);
        assert_eq!(h.sample_rate, 22050);
        assert_eq!(h.channels, 1);
        assert_eq!(h.samples_per_frame, 576);
        assert!(parse_frame_header(&[0xFF, 0xFB, 0xF0, 0x00]).is_none()); // bad bitrate idx
        assert!(parse_frame_header(&[0x00, 0xFB, 0x90, 0x00]).is_none());
        assert!(parse_frame_header(&[0xFF, 0xEB, 0x90, 0x00]).is_none()); // reserved version
    }

    #[test]
    fn index_duration_seek_and_silent_read() {
        let frame = mp3_frame();
        let mut data = Vec::new();
        // ID3v2.3 tag, 20 bytes body.
        data.extend_from_slice(b"ID3");
        data.extend_from_slice(&[3, 0, 0, 0, 0, 0, 20]);
        data.extend_from_slice(&[0u8; 20]);
        for _ in 0..100 {
            data.extend_from_slice(&frame);
        }
        let mut idx = Mp3Index::new(data).unwrap();
        assert_eq!(idx.frame_count(), 100);
        assert_eq!(idx.total_frames(), Some(100 * 1152));
        let dur = idx.duration_secs().unwrap();
        assert!((dur - 100.0 * 1152.0 / 44100.0).abs() < 1e-9);
        assert_eq!(idx.format().sample_rate, 44100);
        // Seek map: sample 1152*10+5 lives in frame 10.
        let entry = idx.frame_at_sample(1152 * 10 + 5).unwrap();
        assert_eq!(entry.sample, 1152 * 10);
        assert_eq!(entry.offset, 30 + 10 * 417);
        idx.seek_frame(44100).unwrap();
        // Seek lands on the containing frame boundary (38*1152).
        assert_eq!(idx.position_frames(), 38 * 1152);
        // Zero-payload frames have zeroed side info (silent
        // granules), so PCM reads back as exact silence.
        assert!(idx.decodable());
        assert_eq!(idx.unsupported_reason(), None);
        let mut out = Vec::new();
        assert_eq!(idx.read_frames(&mut out, 1024).unwrap(), 1024);
        assert_eq!(out.len(), 1024 * 2);
        assert!(out.iter().all(|v| *v == 0.0));
    }

    #[test]
    fn encoder_fixture_mp3_index() {
        // ffmpeg 8.1.2 libmp3lame 64k, 440Hz sine 0.25s stereo.
        let idx = Mp3Index::new(include_bytes!("../tests/fixtures/tone-mp3.mp3").to_vec()).unwrap();
        assert_eq!(idx.format.sample_rate, 44100);
        assert_eq!(idx.format.channels, 2);
        assert!(idx.frame_count() >= 10, "{}", idx.frame_count());
        let dur = idx.duration_secs().unwrap();
        assert!((0.20..0.40).contains(&dur), "{dur}");
        assert!(idx.decodable());
        assert_eq!(idx.unsupported_reason(), None);
        let (min, max, mean) = idx.bitrate_stats();
        assert!(min <= mean && mean <= max, "{min} {mean} {max}");
        assert!(idx.byte_offset_at_fraction(0.5) > 0);
        assert!(idx.byte_offset_at_fraction(0.0) <= idx.byte_offset_at_fraction(1.0));
    }

    #[test]
    fn encoder_fixture_mp3_decodes_to_pcm() {
        // Same fixture through the Decoder trait. FFmpeg's own
        // decode (delay/padding trimmed): peak 0.0846, RMS
        // 0.0594 over 11025 frames. Ours is frame-granular
        // (12 frames x 1152, encoder delay included), peak
        // 0.0867, and matches FFmpeg at 63.7 dB SNR after the
        // 2257-frame delay alignment (measured 2026-12-16).
        let mut dec =
            Mp3Index::new(include_bytes!("../tests/fixtures/tone-mp3.mp3").to_vec()).unwrap();
        assert_eq!(dec.codec_name(), "MP3");
        let mut out: Vec<f32> = Vec::new();
        loop {
            let got = dec.read_frames(&mut out, 4096).unwrap();
            if got == 0 {
                break;
            }
        }
        assert_eq!(out.len(), dec.frame_count() * 1152 * 2);
        assert!(out.iter().all(|v| v.is_finite()));
        let peak = out.iter().map(|v| v.abs()).fold(0f32, f32::max);
        assert!((peak - 0.0867).abs() < 0.005, "peak {peak}");
        // The tone region (past the encoder delay) carries the
        // expected RMS; the head is delay silence.
        let tone = &out[4000 * 2..10000 * 2];
        let rms = (tone.iter().map(|v| v * v).sum::<f32>() / tone.len() as f32).sqrt();
        assert!((rms - 0.0594).abs() < 0.005, "rms {rms}");
        // Seek into the middle: reservoir priming means the
        // target frame decodes its real spectrum immediately
        // (only IMDCT/polyphase history restarts), so the RMS
        // right after the seek is already at tone level rather
        // than concealed silence.
        dec.seek_frame(6 * 1152).unwrap();
        assert_eq!(dec.position_frames(), 6 * 1152);
        let mut seg: Vec<f32> = Vec::new();
        assert_eq!(dec.read_frames(&mut seg, 1152).unwrap(), 1152);
        let seg_rms = (seg.iter().map(|v| v * v).sum::<f32>() / seg.len() as f32).sqrt();
        assert!(seg_rms > 0.03, "seek segment rms {seg_rms}");
    }

    #[test]
    fn xing_header_frame_count() {
        let mut frame = mp3_frame();
        // Xing at 4 + 32 (MPEG1 stereo side info), flags=1, frames=100.
        frame[36..40].copy_from_slice(b"Xing");
        frame[40..44].copy_from_slice(&1u32.to_be_bytes());
        frame[44..48].copy_from_slice(&100u32.to_be_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&frame);
        for _ in 0..99 {
            data.extend_from_slice(&mp3_frame());
        }
        let idx = Mp3Index::new(data).unwrap();
        assert_eq!(idx.xing_frames, Some(100));
        assert_eq!(idx.frame_count(), 100);
        assert_eq!(idx.lame_trim_samples, 0);

        // Same, plus a LAME tag: delay 576, padding 1105.
        let mut frame = mp3_frame();
        frame[36..40].copy_from_slice(b"Xing");
        frame[40..44].copy_from_slice(&1u32.to_be_bytes());
        frame[44..48].copy_from_slice(&100u32.to_be_bytes());
        frame[48..52].copy_from_slice(b"LAME");
        let (delay, padding) = (576u64, 1105u64);
        frame[48 + 21] = (delay >> 4) as u8;
        frame[48 + 22] = (((delay & 0xF) << 4) | (padding >> 8)) as u8;
        frame[48 + 23] = (padding & 0xFF) as u8;
        let mut data = Vec::new();
        data.extend_from_slice(&frame);
        for _ in 0..99 {
            data.extend_from_slice(&mp3_frame());
        }
        let idx = Mp3Index::new(data).unwrap();
        assert_eq!(idx.lame_trim_samples, 576 + 1105);
        assert_eq!(idx.total_frames(), Some(100 * 1152 - 1681));
    }
    #[test]
    fn layer2_stream_decodes_and_seeks() {
        // Same FFmpeg fixture as mp3_synth's, through the Decoder
        // trait: 6 Layer II frames -> 6912 stereo frames of PCM.
        let hex = include_str!("../tests/fixtures/mp2_multi_6frames.hex");
        let data: Vec<u8> = (0..hex.trim().len() / 2)
            .map(|i| u8::from_str_radix(&hex.trim()[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let mut dec = Mp3Index::new(data).unwrap();
        assert!(dec.decodable());
        assert_eq!(dec.codec_name(), "MP2 (MPEG Layer II)");
        assert_eq!(dec.total_frames(), Some(6 * 1152));
        let mut out = Vec::new();
        let mut total = 0;
        loop {
            let got = dec.read_frames(&mut out, 1000).unwrap();
            if got == 0 {
                break;
            }
            total += got;
        }
        assert_eq!(total, 6 * 1152);
        assert_eq!(out.len(), 6 * 1152 * 2);
        assert_eq!(dec.position_frames(), 6 * 1152);
        let peak = out.iter().map(|v| v.abs()).fold(0f32, f32::max);
        assert!((peak - 0.559).abs() < 0.02, "peak {peak}");
        // Seek to frame 3 boundary and read one frame.
        dec.seek_frame(3 * 1152).unwrap();
        assert_eq!(dec.position_frames(), 3 * 1152);
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 1152).unwrap(), 1152);
        assert_eq!(dec.position_frames(), 4 * 1152);
    }
}

#[cfg(test)]
mod proof221b_tests {
    use super::*;

    #[test]
    fn proof221b_audio_start_no_masking() {
        // Honest tags: v2.2/v2.3 plain, v2.4 with footer.
        assert_eq!(audio_start(b"ID3\x02\x00\x00\x00\x00\x00\x14"), 10);
        assert_eq!(audio_start(b"ID3\x03\x00\x00\x00\x00\x00\x14"), 10);
        let mut v4 = b"ID3\x04\x00\x10\x00\x00\x00\x14".to_vec();
        v4.resize(50, 0);
        assert_eq!(audio_start(&v4), 40);
        // A size byte with the high bit set is not syncsafe:
        // masking it repaired a size the file does not state.
        // No trustworthy tag boundary -> scan from 0.
        assert_eq!(audio_start(b"ID3\x03\x00\x00\x00\x00\x00\x94"), 0);
        assert_eq!(audio_start(b"ID3\x04\x00\x00\x80\x00\x00\x14"), 0);
        // Reserved header flags and unknown majors have no
        // defined layout; the v2.4 footer flag is reserved
        // in v2.3.
        assert_eq!(audio_start(b"ID3\x03\x00\x01\x00\x00\x00\x14"), 0);
        assert_eq!(audio_start(b"ID3\x03\x00\x10\x00\x00\x00\x14"), 0);
        assert_eq!(audio_start(b"ID3\x05\x00\x00\x00\x00\x00\x14"), 0);
        // Claimed tag past the buffer still clamps to the end.
        assert_eq!(audio_start(b"ID3\x03\x00\x00\x00\x00\x00\x14"), 10);
    }
}
