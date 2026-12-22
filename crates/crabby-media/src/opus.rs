//! Opus packet framing (RFC 6716 §3) and OpusHead parsing
//! (RFC 7845 §5.1) — milestone 0 of the CELT design in
//! `docs/OPUS_CELT_DESIGN.md`.
//!
//! What is real here: TOC decoding, frame splitting for packet
//! codes 0–3 (including code-3 VBR size signalling and padding
//! length encoding), and OpusHead fields the index path in
//! [`crate::ogg`] does not yet surface (output gain, channel
//! mapping family). What is not: SILK, Hybrid, and CELT PCM
//! synthesis. A parsed packet is a set of frame byte ranges,
//! not audio, and nothing here makes Opus `decodable()`.

use std::ops::Range;

use crate::decoder::{DecodeError, DecodeResult};
use crate::ogg::parse_opus_toc;

/// Which Opus codec a TOC config selects (RFC 6716 table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpusMode {
    Silk,
    Hybrid,
    Celt,
}

impl OpusMode {
    pub fn from_config(config: u8) -> Self {
        match config {
            0..=11 => OpusMode::Silk,
            12..=15 => OpusMode::Hybrid,
            _ => OpusMode::Celt,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            OpusMode::Silk => "SILK",
            OpusMode::Hybrid => "Hybrid",
            OpusMode::Celt => "CELT",
        }
    }
}

/// One Opus packet split into its frames. Frame ranges are byte
/// offsets into the original packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpusPacket {
    pub config: u8,
    pub mode: OpusMode,
    pub bandwidth: &'static str,
    pub stereo: bool,
    /// Duration of one frame at 48 kHz, in samples.
    pub frame_samples: u32,
    pub frames: Vec<Range<usize>>,
    /// Trailing padding bytes (code 3 only, else 0).
    pub padding: usize,
}

impl OpusPacket {
    pub fn total_samples(&self) -> u32 {
        self.frame_samples * self.frames.len() as u32
    }
    /// True when every frame is CELT — the only mode the design
    /// in `docs/OPUS_CELT_DESIGN.md` targets first. (All frames
    /// in a packet share the TOC config by construction.)
    pub fn is_celt(&self) -> bool {
        self.mode == OpusMode::Celt
    }
}

/// Frame-size signalling (RFC 6716 §3.2.1): one byte below 252,
/// otherwise `4 * second + first`.
fn read_frame_size(packet: &[u8], at: &mut usize) -> DecodeResult<usize> {
    let first = *packet
        .get(*at)
        .ok_or_else(|| DecodeError::Invalid("Opus packet truncated in frame size".into()))?
        as usize;
    *at += 1;
    if first < 252 {
        Ok(first)
    } else {
        let second = *packet
            .get(*at)
            .ok_or_else(|| DecodeError::Invalid("Opus packet truncated in frame size".into()))?
            as usize;
        *at += 1;
        Ok(4 * second + first)
    }
}

/// Split an Opus packet into frames (RFC 6716 §3.2). Validates
/// sizes against the packet length and the 120 ms packet
/// duration cap; never panics on corrupt input.
pub fn parse_opus_packet(packet: &[u8]) -> DecodeResult<OpusPacket> {
    let toc = *packet
        .first()
        .ok_or_else(|| DecodeError::Invalid("empty Opus packet".into()))?;
    let config = toc >> 3;
    let code = toc & 0x03;
    let (_, bandwidth, frame_samples, stereo, _) = parse_opus_toc(toc);
    let invalid = |what: &str| DecodeError::Invalid(format!("Opus packet: {what}"));

    let (frames, padding) = match code {
        0 => (vec![1..packet.len()], 0),
        1 => {
            let payload = packet.len() - 1;
            if payload % 2 != 0 {
                return Err(invalid("code 1 packet has odd payload length"));
            }
            let half = payload / 2;
            (vec![1..1 + half, 1 + half..packet.len()], 0)
        }
        2 => {
            let mut at = 1usize;
            let first_size = read_frame_size(packet, &mut at)?;
            if at + first_size > packet.len() {
                return Err(invalid("code 2 first frame overruns packet"));
            }
            (vec![at..at + first_size, at + first_size..packet.len()], 0)
        }
        _ => {
            // Code 3: frame-count byte, optional padding length,
            // optional VBR frame sizes.
            let count_byte = *packet
                .get(1)
                .ok_or_else(|| invalid("code 3 packet missing frame-count byte"))?;
            let vbr = count_byte & 0x80 != 0;
            let has_padding = count_byte & 0x40 != 0;
            let frame_count = (count_byte & 0x3F) as usize;
            if frame_count == 0 {
                return Err(invalid("code 3 packet has zero frames"));
            }
            let mut at = 2usize;
            let mut padding = 0usize;
            if has_padding {
                loop {
                    let byte = *packet
                        .get(at)
                        .ok_or_else(|| invalid("code 3 padding length truncated"))?
                        as usize;
                    at += 1;
                    if byte == 255 {
                        padding += 254;
                    } else {
                        padding += byte;
                        break;
                    }
                }
            }
            if at + padding > packet.len() {
                return Err(invalid("code 3 padding overruns packet"));
            }
            let payload_end = packet.len() - padding;
            let mut frames = Vec::with_capacity(frame_count);
            if vbr {
                let mut sizes = Vec::with_capacity(frame_count);
                for _ in 0..frame_count - 1 {
                    sizes.push(read_frame_size(packet, &mut at)?);
                }
                let mut start = at;
                for size in sizes {
                    if start + size > payload_end {
                        return Err(invalid("code 3 VBR frame overruns packet"));
                    }
                    frames.push(start..start + size);
                    start += size;
                }
                frames.push(start..payload_end);
            } else {
                let payload = payload_end.saturating_sub(at);
                if payload % frame_count != 0 {
                    return Err(invalid("code 3 CBR payload not divisible by frame count"));
                }
                let size = payload / frame_count;
                for i in 0..frame_count {
                    frames.push(at + i * size..at + (i + 1) * size);
                }
            }
            (frames, padding)
        }
    };

    // RFC 6716 §3.2: each frame is at most 1275 bytes, and a
    // packet carries at most 120 ms of audio.
    if frames.iter().any(|f| f.len() > 1275) {
        return Err(invalid("frame exceeds 1275 bytes"));
    }
    if frame_samples as usize * frames.len() > 5760 {
        return Err(invalid("packet duration exceeds 120 ms"));
    }
    Ok(OpusPacket {
        config,
        mode: OpusMode::from_config(config),
        bandwidth,
        stereo,
        frame_samples,
        frames,
        padding,
    })
}

/// OpusHead identification header (RFC 7845 §5.1), including the
/// output gain and channel mapping the index path skips.
#[derive(Clone, Debug, PartialEq)]
pub struct OpusHead {
    pub version: u8,
    pub channels: u8,
    pub pre_skip: u16,
    pub input_sample_rate: u32,
    /// Output gain in dB (stored as Q7.8 fixed point).
    pub output_gain_db: f32,
    pub mapping_family: u8,
    /// Family 1/255 only: (stream count, coupled stream count,
    /// per-channel mapping). `None` for family 0 (mono/stereo).
    pub channel_mapping: Option<(u8, u8, Vec<u8>)>,
}

pub fn parse_opus_head(packet: &[u8]) -> DecodeResult<OpusHead> {
    if packet.len() < 19 || !packet.starts_with(b"OpusHead") {
        return Err(DecodeError::Invalid("not an OpusHead packet".into()));
    }
    // RFC 7845: a version with the high nibble set (>= 16)
    // is incompatible and must be rejected, not decoded
    // as if it were version 1.
    if packet[8] >= 16 {
        return Err(DecodeError::Invalid(
            "OpusHead version is incompatible (>= 16)".into(),
        ));
    }
    let channels = packet[9];
    if channels == 0 {
        return Err(DecodeError::Invalid("OpusHead has zero channels".into()));
    }
    let mapping_family = packet[18];
    let channel_mapping = if mapping_family == 0 {
        if channels > 2 {
            return Err(DecodeError::Invalid(
                "OpusHead mapping family 0 with more than 2 channels".into(),
            ));
        }
        if packet.len() != 19 {
            return Err(DecodeError::Invalid("OpusHead has trailing bytes".into()));
        }
        None
    } else if matches!(mapping_family, 1 | 255) {
        // Family 1 is defined for 1-8 channels only;
        // larger counts need family 255.
        if mapping_family == 1 && channels > 8 {
            return Err(DecodeError::Invalid(
                "OpusHead mapping family 1 with more than 8 channels".into(),
            ));
        }
        if packet.len() != 21 + channels as usize {
            return Err(DecodeError::Invalid(
                "OpusHead channel mapping truncated or trailing bytes".into(),
            ));
        }
        let (streams, coupled) = (packet[19], packet[20]);
        let mapping = &packet[21..21 + channels as usize];
        // RFC 7845 §5.1.1: coupled streams are a subset of the
        // streams, every mapping entry is 255 (silent) or a
        // decoded channel index, and each decoded channel is
        // mapped exactly once.
        let decoded = streams as usize + coupled as usize;
        let mut seen = vec![false; decoded];
        let mapping_ok = streams >= 1
            && coupled <= streams
            && mapping.iter().all(|&m| {
                if m == 255 {
                    true
                } else if (m as usize) < decoded && !seen[m as usize] {
                    seen[m as usize] = true;
                    true
                } else {
                    false
                }
            })
            && seen.iter().all(|&s| s);
        if !mapping_ok {
            return Err(DecodeError::Invalid(
                "OpusHead channel mapping is inconsistent".into(),
            ));
        }
        Some((streams, coupled, mapping.to_vec()))
    } else {
        return Err(DecodeError::Invalid(format!(
            "OpusHead unknown channel mapping family {mapping_family}"
        )));
    };
    Ok(OpusHead {
        version: packet[8],
        channels,
        pre_skip: u16::from_le_bytes([packet[10], packet[11]]),
        input_sample_rate: u32::from_le_bytes(packet[12..16].try_into().unwrap()),
        output_gain_db: i16::from_le_bytes([packet[16], packet[17]]) as f32 / 256.0,
        mapping_family,
        channel_mapping,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toc(config: u8, stereo: bool, code: u8) -> u8 {
        (config << 3) | if stereo { 0x04 } else { 0 } | code
    }

    #[test]
    fn code0_and_code1_splitting() {
        // CELT FB 20 ms stereo, one frame.
        let packet = [toc(31, true, 0), 1, 2, 3, 4];
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.mode, OpusMode::Celt);
        assert!(parsed.is_celt());
        assert_eq!(parsed.bandwidth, "FB");
        assert_eq!(parsed.frame_samples, 960);
        assert_eq!(parsed.frames, vec![1..5]);
        assert_eq!(parsed.total_samples(), 960);

        // Code 1: two equal frames.
        let packet = [toc(31, false, 1), 1, 2, 3, 4];
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.frames, vec![1..3, 3..5]);
        assert_eq!(parsed.total_samples(), 1920);
        // Odd payload is invalid, not guessed.
        assert!(parse_opus_packet(&[toc(31, false, 1), 1, 2, 3]).is_err());
    }

    #[test]
    fn code2_two_byte_size() {
        // First frame 300 bytes: 300 = 4*12 + 252.
        let mut packet = vec![toc(16, false, 2), 252, 12];
        packet.extend(vec![0xAA; 300]);
        packet.extend(vec![0xBB; 10]);
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.frames, vec![3..303, 303..313]);
        // Overrun is invalid.
        assert!(parse_opus_packet(&[toc(16, false, 2), 100, 1, 2]).is_err());
    }

    #[test]
    fn code3_vbr_padding_and_cbr() {
        // VBR, padding present, 3 frames: count byte 0x80|0x40|3,
        // padding length 5, sizes 2 and 3, last frame = rest.
        let mut packet = vec![toc(28, true, 3), 0xC3, 5, 2, 3];
        packet.extend([1, 1]); // frame 0 (2 bytes)
        packet.extend([2, 2, 2]); // frame 1 (3 bytes)
        packet.extend([3, 3, 3, 3]); // frame 2 (4 bytes)
        packet.extend([0; 5]); // padding
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.padding, 5);
        assert_eq!(parsed.frames, vec![5..7, 7..10, 10..14]);
        assert_eq!(parsed.frame_samples, 120); // config 28 = CELT FB 2.5 ms

        // Padding length over 254 uses the 255-continuation form:
        // 255 -> +254, then 10 -> total 264.
        let mut packet = vec![toc(31, false, 3), 0x40 | 1, 255, 10];
        packet.extend([9, 9, 9]);
        packet.extend(vec![0; 264]);
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.padding, 264);
        assert_eq!(parsed.frames, vec![4..7]);

        // CBR: 4 equal frames, no padding.
        let mut packet = vec![toc(31, false, 3), 4];
        packet.extend(vec![7; 40]);
        let parsed = parse_opus_packet(&packet).unwrap();
        assert_eq!(parsed.frames.len(), 4);
        assert!(parsed.frames.iter().all(|f| f.len() == 10));
        // Zero frames and >120 ms are invalid.
        assert!(parse_opus_packet(&[toc(31, false, 3), 0]).is_err());
        let mut packet = vec![toc(31, false, 3), 7]; // 7 x 20 ms
        packet.extend(vec![0; 70]);
        assert!(parse_opus_packet(&packet).is_err());
    }

    #[test]
    fn opus_head_gain_and_mapping() {
        let mut head = b"OpusHead".to_vec();
        head.push(1); // version
        head.push(2); // channels
        head.extend_from_slice(&312u16.to_le_bytes());
        head.extend_from_slice(&44_100u32.to_le_bytes());
        head.extend_from_slice(&(-384i16).to_le_bytes()); // -1.5 dB
        head.push(0); // mapping family
        let parsed = parse_opus_head(&head).unwrap();
        assert_eq!(parsed.pre_skip, 312);
        assert_eq!(parsed.output_gain_db, -1.5);
        assert_eq!(parsed.channel_mapping, None);

        // Family 1, 6 channels.
        let mut head = b"OpusHead".to_vec();
        head.push(1);
        head.push(6);
        head.extend_from_slice(&0u16.to_le_bytes());
        head.extend_from_slice(&48_000u32.to_le_bytes());
        head.extend_from_slice(&0i16.to_le_bytes());
        head.push(1);
        head.push(4); // streams
        head.push(2); // coupled
        head.extend([0, 4, 1, 2, 3, 5]);
        let parsed = parse_opus_head(&head).unwrap();
        assert_eq!(parsed.channel_mapping, Some((4, 2, vec![0, 4, 1, 2, 3, 5])));
        assert!(parse_opus_head(b"OpusTags....").is_err());
    }

    #[test]
    fn fixture_packets_are_hybrid_then_silk_not_celt() {
        // The existing fixture is libopus 32 kbit/s: Hybrid FB
        // then SILK WB. This test pins that fact so nobody
        // claims CELT work "decodes the Opus fixture".
        let data = include_bytes!("../tests/fixtures/tone-opus.opus");
        let demux = crate::ogg::demux_ogg(data).unwrap();
        let head = parse_opus_head(&demux.packets[0].data).unwrap();
        assert_eq!(head.channels, 2);
        assert_eq!(head.mapping_family, 0);
        let mut modes = Vec::new();
        for packet in &demux.packets[2..] {
            let parsed = parse_opus_packet(&packet.data).unwrap();
            assert_eq!(parsed.frames.len(), 1);
            assert_eq!(parsed.frames[0], 1..packet.data.len());
            modes.push(parsed.mode);
        }
        assert_eq!(modes.len(), 13);
        assert!(modes[..9].iter().all(|m| *m == OpusMode::Hybrid));
        assert!(modes[9..].iter().all(|m| *m == OpusMode::Silk));
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;

    #[test]
    fn proof5_oversize_frame_rejected() {
        // Code 0, one CELT frame of 2000 bytes: RFC 6716 caps a
        // frame at 1275 bytes regardless of packet code.
        let mut packet = vec![(31u8 << 3) | 0];
        packet.extend(vec![0xAA; 2000]);
        assert!(parse_opus_packet(&packet).is_err());
        // Code 3 CBR with two 1300-byte frames likewise.
        let mut packet = vec![(31u8 << 3) | 3, 2];
        packet.extend(vec![0xBB; 2600]);
        assert!(parse_opus_packet(&packet).is_err());
    }

    #[test]
    fn proof5_opus_head_mapping_and_trailing_bytes_validated() {
        let mut head = b"OpusHead".to_vec();
        head.extend_from_slice(&[1, 2]); // version, channels
        head.extend_from_slice(&312u16.to_le_bytes());
        head.extend_from_slice(&48000u32.to_le_bytes());
        head.extend_from_slice(&0i16.to_le_bytes());
        head.push(0); // family 0
        assert!(parse_opus_head(&head).is_ok());
        let mut trailing = head.clone();
        trailing.extend_from_slice(b"junk");
        assert!(
            parse_opus_head(&trailing).is_err(),
            "trailing bytes accepted"
        );
        // Family 1: mapping points at stream 5 of 1 stream.
        let mut fam1 = head.clone();
        fam1[18] = 1;
        fam1.extend_from_slice(&[1, 0, 5, 0]);
        assert!(
            parse_opus_head(&fam1).is_err(),
            "bogus channel mapping accepted"
        );
        // Family 1: coupled count exceeds stream count.
        let mut fam1 = head.clone();
        fam1[18] = 1;
        fam1.extend_from_slice(&[1, 2, 0, 1]);
        assert!(parse_opus_head(&fam1).is_err());
        // Unknown mapping family.
        let mut fam9 = head.clone();
        fam9[18] = 9;
        fam9.extend_from_slice(&[1, 0, 0, 1]);
        assert!(parse_opus_head(&fam9).is_err());
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    fn head(version: u8, channels: u8, family: u8) -> Vec<u8> {
        let mut p = b"OpusHead".to_vec();
        p.extend_from_slice(&[version, channels, 0, 0, 0x80, 0xBB, 0, 0, 0, 0, family]);
        if family != 0 {
            p.extend_from_slice(&[channels, 0]);
            p.extend(0..channels);
        }
        p
    }
    #[test]
    fn proof30_opus_head_version_and_family1_channels() {
        assert!(parse_opus_head(&head(15, 2, 0)).is_ok());
        assert!(
            parse_opus_head(&head(16, 2, 0)).is_err(),
            "incompatible version accepted"
        );
        assert!(
            parse_opus_head(&head(1, 9, 1)).is_err(),
            "family 1 is 1-8 channels"
        );
        assert!(parse_opus_head(&head(1, 9, 255)).is_ok());
    }
}
