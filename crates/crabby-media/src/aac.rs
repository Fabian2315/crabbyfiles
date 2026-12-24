//! AAC framing and configuration parsing: ADTS transport
//! (ISO/IEC 13818-7 §6.2 / 14496-3 §1.A.2) and the MPEG-4
//! AudioSpecificConfig (ISO/IEC 14496-3 §1.6.2.1).
//!
//! Audit state this module closes: AAC previously existed only
//! as container labels — MP4/M4A `mp4a` + a partial `esds`
//! AudioSpecificConfig walk in [`crate::mp4`], Matroska
//! `A_AAC` labels, and ALAC sample-entry fields (channels /
//! rate / bit depth / average bitrate) in [`crate::mp4`]. A raw
//! `.aac` ADTS stream had no parser at all and its sync word
//! (`0xFFF`, layer bits `00`) fell into the MPEG-audio branch
//! of [`crate::decoder::open_decoder`], where the MP3 header
//! parser rightly rejects layer `00` as reserved.
//!
//! What is real here: ADTS fixed/variable header parsing with
//! spec validation (sync, layer, profile, sampling-frequency
//! index, frame length, CRC presence, raw-data-block count), a
//! whole-stream frame index (exact coded-sample count,
//! duration, average bitrate, VBR signalling, garbage-resync
//! and truncated-tail accounting, sample/second seek cues), and
//! a fuller AudioSpecificConfig parser than the `esds` walk
//! (explicit sampling frequency, SBR/PS extension rate and core
//! object type, GASpecificConfig frame-length/core-coder/
//! resilience flags). The same ASC bytes appear in MP4 `esds`,
//! Matroska `CodecPrivate`, and LATM, so this is the shared
//! configuration layer for a future synthesis stage.
//!
//! Playback: [`AacDecoder`] synthesizes PCM for AAC-LC
//! ADTS streams up to 8 channels (channel configurations
//! 1-7 and PCE layouts resolving to 1..=8) — Huffman spectral/scalefactor
//! decoding, section/grouping data, element parsing, pulse
//! data, mid/side stereo, PNS noise generation,
//! intensity-stereo reconstruction and TNS filtering in
//! [`crate::aac_spectral`], then the IMDCT +
//! window/overlap-add filterbank in [`crate::aac_synth`]
//! (ffmpeg AAC-LC fixtures decode to reference-matching PCM;
//! see the spectral fixture test for tolerances). Other
//! profiles (Main/SSR/LTP), layouts over 8 channels, and
//! multichannel HE-AAC stay indexed-only with the gap
//! named. Implicit HE-AAC (SBR fill data over a mono or
//! stereo LC core) decodes at twice the core rate, and mono-core
//! HE-AAC v2 (Parametric Stereo in the SBR extension
//! container) reconstructs stereo; see [`AacDecoder`].
//! MP4/M4A AAC-LC (up to 8 channels) plays through
//! [`crate::mp4::Mp4AacDecoder`] over the same raw-data-
//! block path. ADTS CRC-16
//! values are
//! verified by [`verify_adts_frame_crc`] over the spec's
//! protected bits (header plus the first 192 bits of each
//! SCE/CPE/LFE, the first 128 bits of a CPE's second ICS,
//! and all of any DSE; multi-block frames carry a header CRC
//! over the block-position table plus one CRC per block).
//! Verification needs the element walk in
//! [`crate::aac_spectral`], so blocks carrying coupling or
//! program-config elements report `Unsupported` rather than
//! a guessed verdict. LATM/LOAS framing is not parsed.

use crate::decoder::{AudioFormat, DecodeError, DecodeResult, Decoder};

/// Sampling frequencies by `sampling_frequency_index`
/// (ISO/IEC 14496-3 table 1.16). Index 15 is the explicit
/// 24-bit frequency in AudioSpecificConfig and is forbidden
/// in ADTS; 13/14 are reserved in both.
pub const AAC_SAMPLE_RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

/// Channel count for a `channelConfiguration` value, or
/// `None` when configuration 0 defers to a program config
/// element (ADTS/ASC) or the value is reserved (> 7 here;
/// later amendments define more, which we do not guess at).
/// Configuration 7 is 7.1, i.e. 8 channels.
pub fn channel_config_channels(config: u8) -> Option<u16> {
    match config {
        0 => None,
        1..=6 => Some(config as u16),
        7 => Some(8),
        _ => None,
    }
}

/// Speaker layout label for a `channelConfiguration`.
pub fn channel_config_label(config: u8) -> &'static str {
    match config {
        0 => "program-config defined",
        1 => "mono (center)",
        2 => "stereo",
        3 => "3.0 (center, front L/R)",
        4 => "4.0 (center, front L/R, rear center)",
        5 => "5.0",
        6 => "5.1",
        7 => "7.1",
        _ => "reserved channel configuration",
    }
}

/// Friendly name for an AudioSpecificConfig `audioObjectType`.
pub fn audio_object_type_label(aot: u16) -> &'static str {
    match aot {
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
        39 => "AAC ELD",
        _ => "MPEG-4 audio",
    }
}

// ------------------------------------------------------------------
// ADTS header
// ------------------------------------------------------------------

/// AAC profile from the 2-bit ADTS `profile` field. The field
/// stores `audioObjectType - 1` for the MPEG-4 profiles; in
/// MPEG-2 ADTS (ID = 1) only Main/LC/SSR exist and value 3 is
/// reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AacProfile {
    Main,
    Lc,
    Ssr,
    Ltp,
}

impl AacProfile {
    pub fn label(&self) -> &'static str {
        match self {
            AacProfile::Main => "AAC Main",
            AacProfile::Lc => "AAC LC",
            AacProfile::Ssr => "AAC SSR",
            AacProfile::Ltp => "AAC LTP",
        }
    }
    /// Equivalent AudioSpecificConfig audioObjectType.
    pub fn audio_object_type(&self) -> u16 {
        match self {
            AacProfile::Main => 1,
            AacProfile::Lc => 2,
            AacProfile::Ssr => 3,
            AacProfile::Ltp => 4,
        }
    }
}

/// One parsed ADTS header (fixed + variable, 7 bytes). When
/// `protection_absent` is false a CRC-16 follows: directly
/// for single-block frames, or after a table of 16-bit
/// raw-data-block positions for multi-block frames (which
/// then also carry one CRC-16 after each block).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdtsHeader {
    /// True for MPEG-2 ADTS (ID = 1), false for MPEG-4 (ID = 0).
    pub mpeg2: bool,
    pub profile: AacProfile,
    pub sampling_frequency_index: u8,
    pub sample_rate: u32,
    /// Raw 3-bit field; 0 means the layout is defined by a
    /// program config element inside the frame.
    pub channel_configuration: u8,
    /// Resolved channel count; `None` for configuration 0.
    pub channels: Option<u16>,
    pub original_copy: bool,
    pub home: bool,
    pub copyright_bit: bool,
    pub copyright_start: bool,
    /// Whole frame length in bytes, header and CRC included.
    pub frame_length: usize,
    /// 11-bit `adts_buffer_fullness`; `0x7FF` signals VBR.
    pub buffer_fullness: u16,
    /// `number_of_raw_data_blocks` (0..=3); the frame carries
    /// one more block than this value.
    pub raw_data_blocks: u8,
    /// False when a CRC-16 follows the variable header.
    pub protection_absent: bool,
}

impl AdtsHeader {
    /// Header size in bytes, i.e. where the first raw data
    /// block starts: 7 unprotected; 9 with a single-block
    /// CRC-16; for protected multi-block frames 7 plus a
    /// 16-bit position per extra block plus the header
    /// CRC-16. (Per-block CRCs in multi-block frames sit
    /// after each block, inside the frame body.)
    pub fn header_length(&self) -> usize {
        if self.protection_absent {
            7
        } else {
            9 + 2 * self.raw_data_blocks as usize
        }
    }
    /// Coded samples per channel in this frame: 1024 per raw
    /// data block for the ADTS profiles.
    pub fn samples_per_frame(&self) -> u32 {
        1024 * (self.raw_data_blocks as u32 + 1)
    }
    pub fn is_vbr(&self) -> bool {
        self.buffer_fullness == 0x7FF
    }
    /// Instantaneous bitrate implied by this frame's length.
    pub fn bitrate_bps(&self) -> u32 {
        if self.samples_per_frame() == 0 {
            return 0;
        }
        (self.frame_length as u64 * 8 * self.sample_rate as u64 / self.samples_per_frame() as u64)
            as u32
    }
}

/// Parse and validate an ADTS header at the start of `bytes`.
/// `None` = not a valid ADTS header (bad sync, non-zero layer,
/// reserved profile/sampling index, or a frame length that
/// cannot hold the header plus payload). The frame body is
/// not required to be present; callers check truncation.
pub fn parse_adts_header(bytes: &[u8]) -> Option<AdtsHeader> {
    if bytes.len() < 7 {
        return None;
    }
    let b = bytes;
    // syncword: 12 bits, all set.
    if b[0] != 0xFF || b[1] & 0xF0 != 0xF0 {
        return None;
    }
    let mpeg2 = b[1] & 0x08 != 0;
    // layer: always 00 for ADTS (this is what separates ADTS
    // sync from MPEG audio, where 00 is reserved).
    if b[1] & 0x06 != 0 {
        return None;
    }
    let protection_absent = b[1] & 0x01 != 0;
    let profile = match (b[2] >> 6) & 0x03 {
        0 => AacProfile::Main,
        1 => AacProfile::Lc,
        2 => AacProfile::Ssr,
        3 if !mpeg2 => AacProfile::Ltp,
        _ => return None, // reserved in MPEG-2 ADTS
    };
    let sampling_frequency_index = (b[2] >> 2) & 0x0F;
    let sample_rate = *AAC_SAMPLE_RATES.get(sampling_frequency_index as usize)?;
    // private_bit (b[2] bit 1) is skipped by design.
    let channel_configuration = ((b[2] & 0x01) << 2) | (b[3] >> 6);
    let original_copy = b[3] & 0x20 != 0;
    let home = b[3] & 0x10 != 0;
    let copyright_bit = b[3] & 0x08 != 0;
    let copyright_start = b[3] & 0x04 != 0;
    let frame_length =
        (((b[3] & 0x03) as usize) << 11) | ((b[4] as usize) << 3) | ((b[5] as usize) >> 5);
    let buffer_fullness = (((b[5] & 0x1F) as u16) << 6) | ((b[6] as u16) >> 2);
    let raw_data_blocks = b[6] & 0x03;
    let header = AdtsHeader {
        mpeg2,
        profile,
        sampling_frequency_index,
        sample_rate,
        channel_configuration,
        channels: channel_config_channels(channel_configuration),
        original_copy,
        home,
        copyright_bit,
        copyright_start,
        frame_length,
        buffer_fullness,
        raw_data_blocks,
        protection_absent,
    };
    // A frame must hold its header (plus CRC) and at least one
    // payload byte; anything smaller is a false sync.
    if frame_length <= header.header_length() {
        return None;
    }
    Some(header)
}

/// True when `bytes` starts with a valid ADTS header. Used to
/// route raw `.aac` streams (optionally behind ID3v2) away
/// from the MPEG-audio parser.
pub fn looks_like_adts(bytes: &[u8]) -> bool {
    parse_adts_header(bytes).is_some()
}

// ------------------------------------------------------------------
// ADTS CRC-16 verification
// ------------------------------------------------------------------

/// Feed one bit into the MPEG CRC-16 (generator
/// x^16 + x^15 + x^2 + 1, i.e. polynomial 0x8005, register
/// initialised to 0xFFFF, MSB-first, no reflection or final
/// xor — ISO/IEC 11172-3 §2.4.3.1 as referenced by the ADTS
/// error-check definitions).
fn crc16_feed_bit(crc: u16, bit: bool) -> u16 {
    let top = crc & 0x8000 != 0;
    let shifted = (crc << 1) | u16::from(bit);
    if top {
        shifted ^ 0x8005
    } else {
        shifted
    }
}

/// MPEG CRC-16 of a byte string (see [`crc16_feed_bit`]).
/// ADTS protected regions are not byte-aligned in general,
/// so frame verification feeds bits; this byte form exists
/// for whole-byte regions and as a checkable reference.
pub fn adts_crc16(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &byte in data {
        for i in (0..8).rev() {
            crc = crc16_feed_bit(crc, byte & (1 << i) != 0);
        }
    }
    crc
}

/// Feed `len` bits of `data` starting at `start_bit`. Bits
/// past the end of `data` are fed as zero, which is exactly
/// the spec's zero-padding rule for elements shorter than
/// their protected length.
fn crc16_feed_bits(mut crc: u16, data: &[u8], start_bit: usize, len: usize) -> u16 {
    for i in 0..len {
        let pos = start_bit + i;
        let bit = pos < data.len() * 8 && data[pos / 8] & (1 << (7 - (pos % 8))) != 0;
        crc = crc16_feed_bit(crc, bit);
    }
    crc
}

/// Feed the protected bits of one raw data block: first 192
/// bits of each SCE/CPE/LFE element, first 128 bits of a
/// CPE's second ICS (fed again even where it overlaps the
/// CPE's first 192 — the spec's double-protection quirk),
/// and all of any DSE/PCE. Fill elements and the 3-bit
/// `id_syn_ele` fields are excluded. Short elements are
/// zero-padded to their protected length.
fn crc16_feed_protected_block(
    mut crc: u16,
    payload: &[u8],
    elements: &[crate::aac_spectral::AacElementSpan],
) -> u16 {
    use crate::aac_spectral::AacElementKind;
    for element in elements {
        let content_len = element
            .content_end_bit
            .saturating_sub(element.content_start_bit);
        match element.kind {
            AacElementKind::SingleChannel | AacElementKind::Lfe => {
                crc = crc16_feed_bits(
                    crc,
                    payload,
                    element.content_start_bit,
                    192.min(content_len),
                );
                crc = crc16_feed_bits(crc, &[], 0, 192usize.saturating_sub(content_len));
            }
            AacElementKind::ChannelPair => {
                crc = crc16_feed_bits(
                    crc,
                    payload,
                    element.content_start_bit,
                    192.min(content_len),
                );
                crc = crc16_feed_bits(crc, &[], 0, 192usize.saturating_sub(content_len));
                if let Some(second) = element.second_ics_start_bit {
                    let second_len = element.content_end_bit.saturating_sub(second);
                    crc = crc16_feed_bits(crc, payload, second, 128.min(second_len));
                    crc = crc16_feed_bits(crc, &[], 0, 128usize.saturating_sub(second_len));
                }
            }
            AacElementKind::DataStream | AacElementKind::ProgramConfig => {
                crc = crc16_feed_bits(crc, payload, element.content_start_bit, content_len);
            }
            AacElementKind::Fill => {}
        }
    }
    crc
}

/// Outcome of [`verify_adts_frame_crc`]. `Mismatch` is a
/// definite CRC failure; `Unsupported`/`Malformed` mean no
/// verdict could be reached (the element walk hit syntax
/// this decoder does not implement, or the block did not
/// parse), which must not be read as either pass or fail.
/// Note the protected regions are located by parsing the
/// block, so corruption that breaks the syntax itself
/// yields `Malformed`, not `Mismatch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdtsCrcStatus {
    /// `protection_absent` is set; the frame carries no CRC.
    NotPresent,
    /// Every CRC in the frame (header and/or per-block)
    /// matches its protected bits.
    Valid,
    /// A CRC does not match; the string names which one.
    Mismatch(String),
    /// Verification needs syntax that is not implemented
    /// (coupling/program-config elements, Main prediction,
    /// LTP, SSR gain control).
    Unsupported(String),
    /// The frame or a raw data block did not parse, so the
    /// protected regions cannot be located.
    Malformed(String),
}

/// Raw-data-block start offsets (from the frame start) for a
/// protected multi-block frame, read from its position
/// table. `None` for unprotected or single-block frames and
/// when the table does not fit in `frame`.
pub fn adts_raw_block_offsets(frame: &[u8], header: &AdtsHeader) -> Option<Vec<usize>> {
    if header.protection_absent || header.raw_data_blocks == 0 {
        return None;
    }
    let first = header.header_length();
    if frame.len() < first {
        return None;
    }
    let mut offsets = vec![first];
    for i in 0..header.raw_data_blocks as usize {
        let at = 7 + 2 * i;
        let position = u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]) as usize;
        offsets.push(first + position);
    }
    Some(offsets)
}

/// Verify the CRC-16(s) of one complete ADTS frame
/// (`frame` may be longer than the frame; only
/// `frame_length` bytes are examined). Single-block frames
/// carry one CRC over the header plus the block's protected
/// bits; protected multi-block frames carry a header CRC
/// over the header plus position table and one CRC after
/// each block over that block's protected bits.
pub fn verify_adts_frame_crc(frame: &[u8]) -> AdtsCrcStatus {
    use crate::decoder::DecodeError;
    let Some(header) = parse_adts_header(frame) else {
        return AdtsCrcStatus::Malformed("not a valid ADTS header".into());
    };
    if header.protection_absent {
        return AdtsCrcStatus::NotPresent;
    }
    if frame.len() < header.frame_length {
        return AdtsCrcStatus::Malformed(format!(
            "frame truncated: {} of {} bytes present",
            frame.len(),
            header.frame_length
        ));
    }
    let frame = &frame[..header.frame_length];
    let decode_block = |payload: &[u8]| {
        crate::aac_spectral::decode_raw_data_block(
            payload,
            header.profile,
            header.sampling_frequency_index,
        )
    };
    let block_status = |err: DecodeError| match err {
        DecodeError::Unsupported(m) => AdtsCrcStatus::Unsupported(m),
        other => AdtsCrcStatus::Malformed(other.to_string()),
    };

    if header.raw_data_blocks == 0 {
        let stored = u16::from_be_bytes([frame[7], frame[8]]);
        let payload = &frame[header.header_length()..];
        let block = match decode_block(payload) {
            Ok(block) => block,
            Err(e) => return block_status(e),
        };
        let mut crc = crc16_feed_bits(0xFFFF, frame, 0, 56);
        crc = crc16_feed_protected_block(crc, payload, &block.elements);
        return if crc == stored {
            AdtsCrcStatus::Valid
        } else {
            AdtsCrcStatus::Mismatch(format!(
                "ADTS CRC mismatch: stored {stored:#06x}, computed {crc:#06x}"
            ))
        };
    }

    // Protected multi-block: header CRC covers the fixed +
    // variable header and every raw_data_block_position.
    let Some(offsets) = adts_raw_block_offsets(frame, &header) else {
        return AdtsCrcStatus::Malformed("raw data block position table truncated".into());
    };
    let header_crc_at = 7 + 2 * header.raw_data_blocks as usize;
    let stored = u16::from_be_bytes([frame[header_crc_at], frame[header_crc_at + 1]]);
    let crc = crc16_feed_bits(0xFFFF, frame, 0, header_crc_at * 8);
    if crc != stored {
        return AdtsCrcStatus::Mismatch(format!(
            "ADTS header CRC mismatch: stored {stored:#06x}, computed {crc:#06x}"
        ));
    }
    for (i, &start) in offsets.iter().enumerate() {
        let end = offsets.get(i + 1).copied().unwrap_or(header.frame_length);
        if start >= end || end > header.frame_length || (i > 0 && start <= offsets[i - 1]) {
            return AdtsCrcStatus::Malformed(format!(
                "raw data block {i} position {start} out of order or out of frame"
            ));
        }
        let slice = &frame[start..end];
        let block = match decode_block(slice) {
            Ok(block) => block,
            Err(e) => return block_status(e),
        };
        if !block.terminated {
            return AdtsCrcStatus::Malformed(format!(
                "raw data block {i} has no END element; its CRC cannot be located"
            ));
        }
        // The block CRC follows the END element immediately
        // (not byte-aligned), then byte_alignment pads to the
        // next block / frame end.
        let crc_bit = block.bits_consumed;
        if crc_bit + 16 > slice.len() * 8 {
            return AdtsCrcStatus::Malformed(format!("raw data block {i} CRC truncated"));
        }
        let expected_len = (crc_bit + 16).div_ceil(8);
        if expected_len != slice.len() {
            return AdtsCrcStatus::Malformed(format!(
                "raw data block {i} occupies {} bytes, syntax + CRC + alignment is {expected_len}",
                slice.len()
            ));
        }
        let mut stored = 0u16;
        for j in 0..16 {
            let pos = crc_bit + j;
            stored = (stored << 1) | u16::from(slice[pos / 8] & (1 << (7 - (pos % 8))) != 0);
        }
        let crc = crc16_feed_protected_block(0xFFFF, slice, &block.elements);
        if crc != stored {
            return AdtsCrcStatus::Mismatch(format!(
                "ADTS raw data block {i} CRC mismatch: stored {stored:#06x}, computed {crc:#06x}"
            ));
        }
    }
    AdtsCrcStatus::Valid
}

// ------------------------------------------------------------------
// AudioSpecificConfig
// ------------------------------------------------------------------

/// GASpecificConfig flags (the part after the ASC header for
/// the general-audio object types), parsed only as far as the
/// flags are defined; element-level config that follows
/// (program config, layer config) is not walked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GaSpecificConfig {
    /// True selects 960-sample frames instead of 1024.
    pub frame_length_flag: bool,
    pub depends_on_core_coder: bool,
    /// Present only when `depends_on_core_coder` is set.
    pub core_coder_delay: Option<u16>,
    pub extension_flag: bool,
    /// ER resilience flags, present only when `extension_flag`
    /// is set on an error-resilient object type.
    pub section_data_resilience: Option<bool>,
    pub scalefactor_data_resilience: Option<bool>,
    pub spectral_data_resilience: Option<bool>,
}

impl GaSpecificConfig {
    pub fn samples_per_frame(&self) -> u32 {
        if self.frame_length_flag {
            960
        } else {
            1024
        }
    }
}

/// Parsed AudioSpecificConfig (MP4 `esds` decoder-specific
/// info, Matroska `CodecPrivate`, LATM `StreamMuxConfig`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioSpecificConfig {
    pub audio_object_type: u16,
    /// Sampling frequency; for SBR/PS wrappers this is the
    /// core rate and `extension_sampling_frequency` is the
    /// output rate.
    pub sampling_frequency: u32,
    pub channel_configuration: u8,
    pub channels: Option<u16>,
    /// SBR/PS only: output sampling frequency.
    pub extension_sampling_frequency: Option<u32>,
    /// SBR/PS only: object type of the core coder.
    pub core_audio_object_type: Option<u16>,
    /// ER BSAC core under SBR only.
    pub extension_channel_configuration: Option<u8>,
    /// Present for general-audio object types when enough
    /// bits follow; `None` when truncated or not applicable.
    pub ga_specific: Option<GaSpecificConfig>,
}

impl AudioSpecificConfig {
    pub fn codec_label(&self) -> &'static str {
        audio_object_type_label(self.audio_object_type)
    }
    /// Rate a decoder would output: the SBR/PS extension rate
    /// when present, else the declared rate.
    pub fn output_sampling_frequency(&self) -> u32 {
        self.extension_sampling_frequency
            .unwrap_or(self.sampling_frequency)
    }
    /// Coded samples per frame per channel, when the config
    /// determines it (GA frame-length flag; 1024 default for
    /// AAC object types without GA config, e.g. HE-AAC core).
    pub fn samples_per_frame(&self) -> Option<u32> {
        if let Some(ga) = self.ga_specific {
            return Some(ga.samples_per_frame());
        }
        match self.audio_object_type {
            1..=7 | 17 | 19..=23 | 29 | 39 => Some(1024),
            _ => None,
        }
    }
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
    fn flag(&mut self) -> Option<bool> {
        self.get(1).map(|v| v != 0)
    }
}

fn read_object_type(reader: &mut BitReader) -> Option<u16> {
    let aot = reader.get(5)?;
    if aot == 31 {
        // Escape: real type is 32 + 6-bit extension.
        Some(32 + reader.get(6)? as u16)
    } else {
        Some(aot as u16)
    }
}

fn read_frequency(reader: &mut BitReader) -> Option<u32> {
    let index = reader.get(4)? as usize;
    if index == 0xF {
        // An explicit frequency of zero is not a rate.
        reader.get(24).filter(|&rate| rate > 0)
    } else {
        AAC_SAMPLE_RATES.get(index).copied()
    }
}

/// Object types whose ASC continues with GASpecificConfig.
fn has_ga_specific(aot: u16) -> bool {
    matches!(aot, 1..=4 | 6 | 7 | 17 | 19..=23)
}

/// `None` = a reserved bit was set (the whole ASC is
/// invalid); `Some(None)` = truncated trailing config;
/// `Some(Some(_))` = parsed.
fn parse_ga_specific(reader: &mut BitReader, aot: u16) -> Option<Option<GaSpecificConfig>> {
    let parsed = parse_ga_specific_inner(reader, aot);
    match parsed {
        GaParse::Invalid => None,
        GaParse::Truncated => Some(None),
        GaParse::Parsed(ga) => Some(Some(ga)),
    }
}

enum GaParse {
    Invalid,
    Truncated,
    Parsed(GaSpecificConfig),
}

fn parse_ga_specific_inner(reader: &mut BitReader, aot: u16) -> GaParse {
    let Some(frame_length_flag) = reader.flag() else {
        return GaParse::Truncated;
    };
    let Some(depends_on_core_coder) = reader.flag() else {
        return GaParse::Truncated;
    };
    let core_coder_delay = if depends_on_core_coder {
        let Some(delay) = reader.get(14) else {
            return GaParse::Truncated;
        };
        Some(delay as u16)
    } else {
        None
    };
    let Some(extension_flag) = reader.flag() else {
        return GaParse::Truncated;
    };
    let (mut section, mut scalefactor, mut spectral) = (None, None, None);
    if extension_flag {
        if aot == 22 {
            // ER BSAC: numOfSubFrame (5) + layer_length (11).
            if reader.get(5).is_none() || reader.get(11).is_none() {
                return GaParse::Truncated;
            }
        }
        if matches!(aot, 17 | 19 | 20 | 23) {
            section = reader.flag();
            scalefactor = reader.flag();
            spectral = reader.flag();
        }
        // extensionFlag3 is reserved and must be 0; a set
        // bit is a different syntax, not a flag to ignore.
        if reader.flag() == Some(true) {
            return GaParse::Invalid;
        }
    }
    GaParse::Parsed(GaSpecificConfig {
        frame_length_flag,
        depends_on_core_coder,
        core_coder_delay,
        extension_flag,
        section_data_resilience: section,
        scalefactor_data_resilience: scalefactor,
        spectral_data_resilience: spectral,
    })
}

/// Parse an AudioSpecificConfig. `None` when the mandatory
/// fields are truncated or carry a reserved sampling index;
/// optional trailing config that is truncated simply stays
/// unset rather than failing the whole parse.
pub fn parse_audio_specific_config(data: &[u8]) -> Option<AudioSpecificConfig> {
    let mut reader = BitReader { data, pos: 0 };
    let audio_object_type = read_object_type(&mut reader)?;
    // Object type 0 is the null object, not a codec.
    if audio_object_type == 0 {
        return None;
    }
    let sampling_frequency = read_frequency(&mut reader)?;
    let channel_configuration = reader.get(4)? as u8;
    // Configurations above 7 are reserved here; accepting
    // them would make them indistinguishable from the
    // PCE-defined configuration 0 (channels = None).
    if channel_configuration > 7 {
        return None;
    }
    let mut config = AudioSpecificConfig {
        audio_object_type,
        sampling_frequency,
        channel_configuration,
        channels: channel_config_channels(channel_configuration),
        extension_sampling_frequency: None,
        core_audio_object_type: None,
        extension_channel_configuration: None,
        ga_specific: None,
    };
    let mut ga_aot = audio_object_type;
    if audio_object_type == 5 || audio_object_type == 29 {
        // SBR / PS wrapper: extension frequency, then the core
        // object type whose GA config follows. Both are
        // mandatory: a wrapper truncated before them is not
        // a core-only config, and the core must not itself
        // be null or another SBR/PS wrapper. The extension
        // (output) rate is never below the core rate.
        let extension = read_frequency(&mut reader)?;
        if extension < sampling_frequency {
            return None;
        }
        config.extension_sampling_frequency = Some(extension);
        let core = read_object_type(&mut reader)?;
        if core == 0 || core == 5 || core == 29 {
            return None;
        }
        config.core_audio_object_type = Some(core);
        ga_aot = core;
        if core == 22 {
            let ext_config = reader.get(4)? as u8;
            if ext_config > 7 {
                return None;
            }
            config.extension_channel_configuration = Some(ext_config);
        }
    }
    if has_ga_specific(ga_aot) {
        config.ga_specific = parse_ga_specific(&mut reader, ga_aot)?;
    }
    Some(config)
}

// ------------------------------------------------------------------
// ADTS stream index + seek cues
// ------------------------------------------------------------------

/// One indexed ADTS frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdtsFrameEntry {
    pub offset: usize,
    pub header: AdtsHeader,
    /// First coded sample of this frame (per channel).
    pub start_sample: u64,
    /// Presentation time of `start_sample` in seconds, summed
    /// per frame so mid-stream rate changes stay honest.
    pub start_secs: f64,
}

impl AdtsFrameEntry {
    pub fn end_sample(&self) -> u64 {
        self.start_sample + self.header.samples_per_frame() as u64
    }
    /// Frame body after the header (and header CRC /
    /// position table). For protected multi-block frames
    /// this still contains the per-block CRCs between
    /// blocks; use [`adts_raw_block_offsets`] to split it.
    pub fn payload_range(&self) -> std::ops::Range<usize> {
        self.offset + self.header.header_length()..self.offset + self.header.frame_length
    }
}

/// A seek landing point: decode (in a future synthesis stage)
/// would start at this frame to reach `sample`/`secs`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdtsCue {
    pub frame_index: usize,
    pub byte_offset: usize,
    pub sample: u64,
    pub secs: f64,
}

/// Whole-stream ADTS index: exact coded-sample accounting and
/// a frame-accurate seek map, without PCM synthesis.
#[derive(Clone, Debug)]
pub struct AdtsIndex {
    frames: Vec<AdtsFrameEntry>,
    total_samples: u64,
    duration_secs: f64,
    /// Bytes skipped while resynchronising (garbage between
    /// frames, or a false sync rejected for lack of a
    /// confirming next frame).
    pub skipped_bytes: usize,
    /// Bytes of a final frame whose header parsed but whose
    /// body runs past the end of the stream. Not indexed.
    pub truncated_tail_bytes: usize,
    /// Frames whose profile/rate/channel configuration differs
    /// from the first frame's.
    pub format_changes: usize,
    /// True when any frame signals VBR (`buffer_fullness`
    /// 0x7FF) or frame lengths vary.
    pub variable_bitrate: bool,
    /// Frames carrying CRC-16 protection
    /// (`protection_absent` clear). Indexing does not verify
    /// them — that needs the element walk; call
    /// [`verify_adts_frame_crc`] per frame for a verdict.
    pub crc_protected_frames: usize,
    /// PCE from the first frame when channel_configuration
    /// is 0 (layout deferred to program config).
    pub program_config: Option<crate::aac_spectral::AacProgramConfig>,
}

impl AdtsIndex {
    /// Scan `data` (an optional ID3v2 prefix and ID3v1 trailer
    /// are stepped over) and index every complete ADTS frame.
    /// Resync after garbage requires the candidate frame to be
    /// confirmed by a following valid header or an exact fit
    /// to the end of the stream, so sync-like payload bytes do
    /// not become frames.
    pub fn parse(data: &[u8]) -> DecodeResult<Self> {
        let start = crate::mp3::audio_start(data);
        let mut end = data.len();
        if end >= start + 128 && &data[end - 128..end - 125] == b"TAG" {
            end -= 128; // ID3v1 trailer is not audio.
        }
        let mut frames: Vec<AdtsFrameEntry> = Vec::new();
        let mut skipped_bytes = 0usize;
        let mut truncated_tail_bytes = 0usize;
        let mut pos = start;
        // True when `pos` is exactly where the previous frame
        // ended, so no confirmation is needed.
        let mut contiguous = false;
        while pos + 7 <= end {
            let Some(header) = parse_adts_header(&data[pos..end]) else {
                skipped_bytes += 1;
                pos += 1;
                contiguous = false;
                continue;
            };
            let frame_end = pos + header.frame_length;
            if frame_end > end {
                if contiguous || frames.is_empty() {
                    // A real final frame cut short (or a lone
                    // truncated frame): report, do not index.
                    truncated_tail_bytes = end - pos;
                    break;
                }
                skipped_bytes += 1;
                pos += 1;
                continue;
            }
            if !contiguous && frame_end != end {
                // Resync candidate: demand a confirming header
                // where this frame would end.
                if parse_adts_header(&data[frame_end..end]).is_none() {
                    skipped_bytes += 1;
                    pos += 1;
                    continue;
                }
            }
            let (start_sample, start_secs) = match frames.last() {
                Some(prev) => (
                    prev.end_sample(),
                    prev.start_secs
                        + prev.header.samples_per_frame() as f64 / prev.header.sample_rate as f64,
                ),
                None => (0, 0.0),
            };
            frames.push(AdtsFrameEntry {
                offset: pos,
                header,
                start_sample,
                start_secs,
            });
            pos = frame_end;
            contiguous = true;
        }
        if frames.is_empty() {
            return Err(DecodeError::Invalid(
                "no complete ADTS AAC frames found".into(),
            ));
        }
        let last = frames[frames.len() - 1];
        let total_samples = last.end_sample();
        let duration_secs = last.start_secs
            + last.header.samples_per_frame() as f64 / last.header.sample_rate as f64;
        let first = frames[0].header;
        let format_changes = frames
            .iter()
            .filter(|f| {
                f.header.profile != first.profile
                    || f.header.sample_rate != first.sample_rate
                    || f.header.channel_configuration != first.channel_configuration
            })
            .count();
        let variable_bitrate = frames.iter().any(|f| f.header.is_vbr())
            || frames
                .iter()
                .any(|f| f.header.frame_length != first.frame_length);
        let crc_protected_frames = frames
            .iter()
            .filter(|f| !f.header.protection_absent)
            .count();
        let program_config = if first.channel_configuration == 0 {
            frames
                .first()
                .and_then(|f| crate::aac_spectral::scan_program_config(&data[f.payload_range()]))
        } else {
            None
        };
        Ok(Self {
            program_config,
            frames,
            total_samples,
            duration_secs,
            skipped_bytes,
            truncated_tail_bytes,
            format_changes,
            variable_bitrate,
            crc_protected_frames,
        })
    }

    pub fn frames(&self) -> &[AdtsFrameEntry] {
        &self.frames
    }
    pub fn first_header(&self) -> AdtsHeader {
        self.frames[0].header
    }
    /// Exact coded samples per channel. Encoder priming/padding
    /// is not signalled in ADTS, so this is the coded count,
    /// not a gapless-trimmed count.
    pub fn total_samples(&self) -> u64 {
        self.total_samples
    }
    pub fn duration_secs(&self) -> f64 {
        self.duration_secs
    }
    pub fn average_bitrate_bps(&self) -> u32 {
        if self.duration_secs <= 0.0 {
            return 0;
        }
        let bytes: usize = self.frames.iter().map(|f| f.header.frame_length).sum();
        (bytes as f64 * 8.0 / self.duration_secs) as u32
    }
    /// Resolved channels: header config, else PCE layout.
    pub fn resolved_channels(&self) -> Option<u16> {
        self.first_header()
            .channels
            .or_else(|| {
                self.program_config
                    .as_ref()
                    .map(|p| p.channel_count() as u16)
            })
            .filter(|&c| c > 0)
    }
    pub fn format(&self) -> AudioFormat {
        let first = self.first_header();
        AudioFormat {
            sample_rate: first.sample_rate,
            channels: self.resolved_channels().unwrap_or(0),
        }
    }

    /// Cue for the frame containing `sample` (clamped to the
    /// last frame past the end).
    pub fn cue_for_sample(&self, sample: u64) -> AdtsCue {
        let idx = match self
            .frames
            .binary_search_by(|f| f.start_sample.cmp(&sample))
        {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let frame = self.frames[idx];
        AdtsCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Cue for the frame containing time `secs` (clamped).
    pub fn cue_for_secs(&self, secs: f64) -> AdtsCue {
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
        AdtsCue {
            frame_index: idx,
            byte_offset: frame.offset,
            sample: frame.start_sample,
            secs: frame.start_secs,
        }
    }

    /// Seek cues at roughly `every_secs` intervals, starting
    /// with the first frame. Empty when `every_secs` is not
    /// positive and finite.
    pub fn cues_every(&self, every_secs: f64) -> Vec<AdtsCue> {
        if !every_secs.is_finite() || every_secs <= 0.0 {
            return Vec::new();
        }
        let mut cues = vec![self.cue_for_sample(0)];
        let mut next = every_secs;
        for (i, frame) in self.frames.iter().enumerate().skip(1) {
            if frame.start_secs >= next {
                cues.push(AdtsCue {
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

// ------------------------------------------------------------------
// Streaming decoder
// ------------------------------------------------------------------

/// ADTS AAC as a [`Decoder`]. AAC-LC streams up to
/// 8 channels synthesize interleaved f32 PCM frame by
/// frame in element order (SCE/CPE/LFE; Huffman spectral
/// decoding, M/S + PNS + intensity + TNS tools, IMDCT
/// filterbank with overlap state carried across frames).
/// Other profiles (Main/SSR/LTP), layouts over 8 channels,
/// and multichannel HE-AAC (SBR over a multichannel core)
/// stay indexed-only: duration/seek are real and
/// `read_frames` names the missing stage instead of
/// emitting silence. Implicit HE-AAC (SBR extension data
/// in fill elements over an LC core) is wired end to
/// end: the first frames are probed for SBR fill data,
/// and when present the decoder reports twice the ADTS
/// rate, runs one [`crate::aac_sbr::SbrHfGenerator`] per
/// channel over the core PCM, and hands out 2048
/// output-rate samples per raw data block. A frame whose
/// SBR payload is malformed (or whose envelope grid
/// crosses the frame boundary, which the generator
/// rejects) is concealed by reusing the previous decoded
/// SBR payload, or linear-interpolation upsampling when
/// none exists yet; the failure is recorded in
/// [`AacDecoder::sbr_error`], never hidden. Parametric
/// Stereo (SBR extension id 2) over a mono core is
/// HE-AAC v2: the decoder reports stereo at twice the
/// ADTS rate and reconstructs the second channel with
/// [`crate::aac_ps::PsSynthesizer`] over the SBR QMF
/// slots; a malformed or missing PS element is
/// concealed with the previous parameters (dual-mono
/// before the first valid element) and recorded in
/// `sbr_error`. PS over a stereo core, or appearing
/// only after the probe window, is named unsupported
/// instead of silently changing the reported format.
/// The SBR CRC (EXT_SBR_DATA_CRC) is located but not
/// verified.
pub struct AacDecoder {
    data: Vec<u8>,
    index: AdtsIndex,
    /// Next ADTS frame to decode.
    next_frame: usize,
    /// Decoded interleaved PCM not yet handed out, and the
    /// frame offset of its first sample per channel.
    pending: Vec<f32>,
    pending_pos: usize,
    /// Sample position of the next frame `read_frames`
    /// will return (per channel).
    position_sample: u64,
    filterbanks: Vec<crate::aac_synth::AacFilterbank>,
    tools_state: crate::aac_spectral::AacToolsState,
    /// True when SBR fill data was found probing the
    /// first frames: output is at twice the ADTS rate.
    sbr_mode: bool,
    /// SBR fill data seen probing, even when the layout is
    /// multichannel and SBR synthesis is not wired for it
    /// (named unsupported instead of playing the core at
    /// half rate).
    sbr_present: bool,
    /// True when Parametric Stereo extension data was
    /// seen probing the first frames.
    ps_present: bool,
    /// True for mono-core HE-AAC v2: stereo output
    /// reconstructed from the mono SBR slots.
    ps_mode: bool,
    ps_synthesizer: crate::aac_ps::PsSynthesizer,
    /// Last successfully decoded PS element, reused to
    /// conceal a frame whose PS element is malformed
    /// or missing.
    last_ps: Option<crate::aac_ps::PsDecoded>,
    sbr_generators: Vec<crate::aac_sbr::SbrHfGenerator>,
    /// Last successfully decoded SBR payload, reused to
    /// conceal a frame whose payload is malformed.
    last_sbr: Option<crate::aac_sbr::SbrDecoded>,
    /// Most recent SBR decode/generation failure that was
    /// concealed, for status reporting.
    sbr_error: Option<String>,
}

impl AacDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        let index = AdtsIndex::parse(&data)?;
        let channels = index.format().channels as usize;
        // Probe the first frames for SBR fill data so the
        // reported format/total are at the output (2x)
        // rate from the start. Probing decodes raw data
        // blocks with a throwaway tool state; failures are
        // ignored here and surface properly on read.
        let (mut sbr_present, mut ps_present) = (false, false);
        if index.first_header().profile == AacProfile::Lc && (1..=8).contains(&channels) {
            let mut probe_state = crate::aac_spectral::AacToolsState::new();
            for entry in index.frames().iter().take(4) {
                let payload = &data[entry.payload_range()];
                let mut offset = 0usize;
                for _ in 0..=entry.header.raw_data_blocks {
                    if offset >= payload.len() {
                        break;
                    }
                    match crate::aac_spectral::decode_raw_data_block_with_state(
                        &payload[offset..],
                        entry.header.profile,
                        entry.header.sampling_frequency_index,
                        &mut probe_state,
                    ) {
                        Ok(block) => {
                            if block.tools.sbr {
                                sbr_present = true;
                            }
                            if block.sbr.iter().any(|d| d.extension_id == Some(2)) {
                                ps_present = true;
                            }
                            offset += block.bits_consumed.div_ceil(8);
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let sbr_mode = sbr_present && matches!(channels, 1 | 2);
        let ps_mode = ps_present && sbr_mode && channels == 1;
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
            sbr_mode,
            sbr_present,
            ps_present,
            ps_mode,
            ps_synthesizer: crate::aac_ps::PsSynthesizer::new(),
            last_ps: None,
            sbr_generators: (0..channels)
                .map(|_| crate::aac_sbr::SbrHfGenerator::new())
                .collect(),
            last_sbr: None,
            sbr_error: None,
        })
    }
    /// True when this stream carries SBR data and decodes
    /// at twice the ADTS core rate (implicit HE-AAC).
    pub fn is_sbr(&self) -> bool {
        self.sbr_mode
    }
    /// True for mono-core HE-AAC v2: Parametric Stereo
    /// reconstructs stereo at twice the ADTS core rate.
    pub fn is_ps(&self) -> bool {
        self.ps_mode
    }
    /// Most recent concealed SBR failure, when one
    /// occurred (malformed payload or unsupported grid).
    pub fn sbr_error(&self) -> Option<&str> {
        self.sbr_error.as_deref()
    }
    /// Output samples per coded core sample (2 with SBR).
    fn rate_factor(&self) -> u64 {
        if self.sbr_mode {
            2
        } else {
            1
        }
    }
    pub fn index(&self) -> &AdtsIndex {
        &self.index
    }
    /// Why this stream does not synthesize, when it doesn't.
    fn synthesis_gap(&self) -> Option<String> {
        if self.ps_present && !self.ps_mode {
            return Some(
                "HE-AAC Parametric Stereo over a stereo core is not a valid \
                 HE-AAC v2 layout (PS reconstructs stereo from a mono core); \
                 playback is not implemented for this stream"
                    .into(),
            );
        }
        let header = self.index.first_header();
        if header.profile != AacProfile::Lc {
            return Some(format!(
                "{} playback is not implemented yet (ADTS frames are indexed \
                 for duration/seek; only AAC-LC synthesis is wired)",
                header.profile.label()
            ));
        }
        if self.sbr_present && !self.sbr_mode {
            return Some(
                "multichannel HE-AAC playback is not implemented yet \
                 (ADTS frames are indexed for duration/seek; SBR \
                 synthesis is wired for mono/stereo cores, and the \
                 multichannel core is not played at half rate)"
                    .into(),
            );
        }
        match self.index.resolved_channels() {
            Some(1..=8) => None,
            Some(ch) => Some(format!(
                "AAC-LC {ch}-channel playback is not implemented yet \
                 (ADTS frames are indexed for duration/seek; synthesis \
                 is wired up to 8 channels)"
            )),
            None => Some(
                "AAC-LC channel_configuration 0 without a leading \
                 program config element: layout unknown (ADTS frames \
                 are indexed for duration/seek)"
                    .into(),
            ),
        }
    }

    /// Decode the next ADTS frame into `pending`. Returns
    /// false at end of stream.
    fn decode_next_frame(&mut self) -> DecodeResult<bool> {
        let Some(entry) = self.index.frames().get(self.next_frame).copied() else {
            return Ok(false);
        };
        let first = self.index.first_header();
        if entry.header.profile != first.profile
            || entry.header.sample_rate != first.sample_rate
            || entry.header.channel_configuration != first.channel_configuration
        {
            return Err(DecodeError::Unsupported(format!(
                "AAC stream changes format at frame {} ({} {} Hz config {} after \
                 {} {} Hz config {}); mid-stream format changes are not decoded",
                self.next_frame,
                entry.header.profile.label(),
                entry.header.sample_rate,
                entry.header.channel_configuration,
                first.profile.label(),
                first.sample_rate,
                first.channel_configuration
            )));
        }
        let channels = self.index.resolved_channels().unwrap_or(0) as usize;
        let payload = &self.data[entry.payload_range()];
        // One ADTS frame can carry several raw data blocks,
        // each byte-aligned after the previous.
        let mut offset = 0usize;
        let mut interleaved: Vec<f32> = Vec::new();
        for _block in 0..=entry.header.raw_data_blocks {
            if offset >= payload.len() {
                return Err(DecodeError::Invalid(format!(
                    "AAC frame {} truncated before raw data block",
                    self.next_frame
                )));
            }
            let block = crate::aac_spectral::decode_raw_data_block_with_state(
                &payload[offset..],
                entry.header.profile,
                entry.header.sampling_frequency_index,
                &mut self.tools_state,
            )?;
            if block.channels.len() != channels {
                return Err(DecodeError::Invalid(format!(
                    "AAC frame {} has {} channels, header says {channels}",
                    self.next_frame,
                    block.channels.len()
                )));
            }
            let mut frame_pcm: Vec<[f32; 1024]> = Vec::with_capacity(channels);
            for (c, ch) in block.channels.iter().enumerate() {
                let pcm = self.filterbanks[c]
                    .process(ch.ics.window_sequence, ch.ics.window_shape, &ch.spectrum)
                    .ok_or_else(|| {
                        DecodeError::Invalid("AAC filterbank rejected spectrum".into())
                    })?;
                frame_pcm.push(pcm);
            }
            if self.sbr_mode {
                // HE-AAC: 2048 output-rate samples per
                // channel from the SBR generator, or
                // concealment when this block's payload is
                // missing/malformed. Mono-core PS
                // (HE-AAC v2) reconstructs stereo from
                // the mono generator's QMF slots.
                let ps_seen = block.sbr.iter().any(|d| d.extension_id == Some(2));
                if ps_seen && !self.ps_mode {
                    self.ps_present = true;
                    return Err(DecodeError::Unsupported(if channels == 2 {
                        "HE-AAC Parametric Stereo over a stereo core is not a valid \
                         HE-AAC v2 layout (PS reconstructs stereo from a mono core); \
                         playback is not implemented for this stream"
                            .into()
                    } else {
                        "HE-AAC v2 Parametric Stereo appeared after the probe \
                         window; the reported mono format cannot change \
                         mid-stream"
                            .into()
                    }));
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
                // Concealment upsampling: linear
                // interpolation keeps the output rate and
                // duration exact for this frame.
                let upsample = |core: &[f32; 1024]| {
                    let mut up = Vec::with_capacity(2048);
                    for i in 0..1024 {
                        up.push(core[i]);
                        let next = if i + 1 < 1024 { core[i + 1] } else { core[i] };
                        up.push(0.5 * (core[i] + next));
                    }
                    up
                };
                if self.ps_mode {
                    let generated = decoded.as_ref().and_then(|d| {
                        if d.channels.len() != 1 {
                            self.sbr_error = Some(format!(
                                "AAC SBR payload has {} channels, PS core has 1",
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
                                            match self
                                                .ps_synthesizer
                                                .process_dual_mono(&frame.slots)
                                            {
                                                Ok(stereo) => (stereo.left, stereo.right),
                                                Err(_) => (frame.pcm.clone(), frame.pcm),
                                            }
                                        }
                                    }
                                }
                                None => {
                                    if self.sbr_error.is_none() {
                                        self.sbr_error = Some(
                                            "AAC PS element missing; dual-mono concealment".into(),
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
                } else {
                    let mut out_pcm: Vec<Vec<f32>> = Vec::with_capacity(channels);
                    for c in 0..channels {
                        let generated = decoded.as_ref().and_then(|d| {
                            if d.channels.len() != channels {
                                self.sbr_error = Some(format!(
                                    "AAC SBR payload has {} channels, core has {channels}",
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
                        out_pcm.push(generated.unwrap_or_else(|| upsample(&frame_pcm[c])));
                    }
                    for i in 0..2048 {
                        for c in 0..channels {
                            interleaved.push(out_pcm[c][i]);
                        }
                    }
                }
            } else {
                for i in 0..1024 {
                    for c in 0..channels {
                        interleaved.push(frame_pcm[c][i]);
                    }
                }
            }
            offset += block.bits_consumed.div_ceil(8);
        }
        self.pending = interleaved;
        self.pending_pos = 0;
        self.next_frame += 1;
        Ok(true)
    }
}

impl Decoder for AacDecoder {
    fn codec_name(&self) -> &'static str {
        if self.ps_mode {
            "HE-AAC v2"
        } else if self.sbr_mode {
            "HE-AAC"
        } else {
            self.index.first_header().profile.label()
        }
    }
    fn format(&self) -> AudioFormat {
        let mut format = self.index.format();
        format.sample_rate *= self.rate_factor() as u32;
        if self.ps_mode {
            format.channels = 2;
        }
        format
    }
    fn total_frames(&self) -> Option<u64> {
        Some(self.index.total_samples() * self.rate_factor())
    }
    fn position_frames(&self) -> u64 {
        self.position_sample
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        // `frame`/`position_sample` are output-rate
        // samples; index cues are in coded core samples.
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
            gen.reset();
        }
        self.ps_synthesizer.reset();
        self.last_ps = None;
        self.last_sbr = None;
        self.tools_state.reset();
        self.pending.clear();
        self.pending_pos = 0;
        // Prime the overlap state with the previous frame so
        // the landing frame is not missing its overlap tail.
        // Its PCM is discarded; PNS noise after a seek still
        // differs from continuous playback (decoder-chosen
        // generator, reset here).
        self.next_frame = cue.frame_index.saturating_sub(1);
        self.position_sample = self.index.frames()[self.next_frame].start_sample * factor;
        if self.sbr_mode && cue.frame_index > 0 {
            // Restore SBR header/prev-envelope state: scan
            // back (bounded) for a header-carrying payload,
            // then replay spectral decode from there up to
            // the priming frame. Without this a seek into a
            // headerless region would conceal until the
            // next header arrives.
            let prime = self.next_frame;
            let floor = prime.saturating_sub(256);
            let mut start = prime;
            for i in (floor..prime).rev() {
                let entry = self.index.frames()[i];
                let payload = &self.data[entry.payload_range()];
                let mut probe = crate::aac_spectral::AacToolsState::new();
                if let Ok(block) = crate::aac_spectral::decode_raw_data_block_with_state(
                    payload,
                    entry.header.profile,
                    entry.header.sampling_frequency_index,
                    &mut probe,
                ) {
                    if block.sbr.iter().any(|d| d.extension.header.is_some()) {
                        start = i;
                        break;
                    }
                }
            }
            for i in start..prime {
                let entry = self.index.frames()[i];
                let payload = &self.data[entry.payload_range()];
                let _ = crate::aac_spectral::decode_raw_data_block_with_state(
                    payload,
                    entry.header.profile,
                    entry.header.sampling_frequency_index,
                    &mut self.tools_state,
                );
            }
        }
        if cue.frame_index > 0 && self.synthesis_gap().is_none() {
            // Priming PCM is discarded; a priming failure
            // must not fail the seek (see Mp4AacDecoder).
            // Reset partially-updated state and land
            // unprimed; reading the landing frame surfaces
            // its own decode error.
            if self.decode_next_frame().is_err() {
                for fb in &mut self.filterbanks {
                    fb.reset();
                }
                for gen in &mut self.sbr_generators {
                    gen.reset();
                }
                self.ps_synthesizer.reset();
                self.last_ps = None;
                self.last_sbr = None;
                self.tools_state.reset();
                self.next_frame = cue.frame_index;
            }
            self.pending.clear();
            self.pending_pos = 0;
        } else {
            self.next_frame = cue.frame_index;
        }
        self.position_sample = cue.sample * factor;
        Ok(())
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        if let Some(gap) = self.synthesis_gap() {
            return Err(DecodeError::Unsupported(gap));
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

#[cfg(test)]
pub(crate) mod test_fixtures {
    /// Spec-built ADTS frame: bit-pack the fixed/variable
    /// header exactly as ISO/IEC 13818-7 lays it out, then a
    /// filler payload (payload content is not decoded here).
    #[allow(clippy::too_many_arguments)]
    pub fn adts_frame(
        mpeg2: bool,
        profile: u8,
        sf_index: u8,
        channel_config: u8,
        protection_absent: bool,
        buffer_fullness: u16,
        raw_blocks: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        // Protected multi-block frames carry a 16-bit
        // position per extra block before the header CRC.
        let header_len = if protection_absent {
            7
        } else {
            9 + 2 * raw_blocks as usize
        };
        let frame_length = header_len + payload_len;
        let mut bits: Vec<u8> = Vec::new();
        let push = |value: u32, width: usize, bits: &mut Vec<u8>| {
            for i in (0..width).rev() {
                bits.push(((value >> i) & 1) as u8);
            }
        };
        push(0xFFF, 12, &mut bits); // syncword
        push(mpeg2 as u32, 1, &mut bits); // ID
        push(0, 2, &mut bits); // layer
        push(protection_absent as u32, 1, &mut bits);
        push(profile as u32, 2, &mut bits);
        push(sf_index as u32, 4, &mut bits);
        push(0, 1, &mut bits); // private_bit
        push(channel_config as u32, 3, &mut bits);
        push(0, 1, &mut bits); // original_copy
        push(0, 1, &mut bits); // home
        push(0, 1, &mut bits); // copyright bit
        push(0, 1, &mut bits); // copyright start
        push(frame_length as u32, 13, &mut bits);
        push(buffer_fullness as u32, 11, &mut bits);
        push(raw_blocks as u32, 2, &mut bits);
        assert_eq!(bits.len(), 56);
        let mut out = vec![0u8; 7];
        for (i, bit) in bits.iter().enumerate() {
            out[i / 8] |= bit << (7 - (i % 8));
        }
        if !protection_absent {
            // Position table (even split of the filler
            // payload), then the CRC-16 slot. The CRC value
            // is a placeholder; these frames exercise header
            // parsing, not verification.
            for i in 1..=raw_blocks as usize {
                let position = (payload_len * i / (raw_blocks as usize + 1)) as u16;
                out.extend_from_slice(&position.to_be_bytes());
            }
            out.extend_from_slice(&[0x12, 0x34]); // CRC-16 slot
        }
        out.extend(std::iter::repeat_n(0xA5, payload_len));
        out
    }

    pub fn lc_stereo(payload: usize) -> Vec<u8> {
        // MPEG-4, LC (1), 44100 Hz (4), stereo (2), no CRC, VBR.
        adts_frame(false, 1, 4, 2, true, 0x7FF, 0, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::test_fixtures::{adts_frame, lc_stereo};

    #[test]
    fn adts_header_fields_and_derived_values() {
        let frame = lc_stereo(100);
        assert_eq!(&frame[..2], &[0xFF, 0xF1]);
        let header = parse_adts_header(&frame).unwrap();
        assert!(!header.mpeg2);
        assert_eq!(header.profile, AacProfile::Lc);
        assert_eq!(header.profile.label(), "AAC LC");
        assert_eq!(header.profile.audio_object_type(), 2);
        assert_eq!(header.sample_rate, 44_100);
        assert_eq!(header.channels, Some(2));
        assert_eq!(header.frame_length, 107);
        assert_eq!(header.header_length(), 7);
        assert_eq!(header.samples_per_frame(), 1024);
        assert!(header.is_vbr());
        // 107 bytes per 1024 samples at 44.1 kHz.
        assert_eq!(header.bitrate_bps(), 107 * 8 * 44_100 / 1024);
        assert!(looks_like_adts(&frame));
    }

    #[test]
    fn adts_crc_mpeg2_multiblock_and_channel_configs() {
        // MPEG-2, Main (0), 48000 Hz (3), 5.1 (6), CRC present,
        // CBR fullness, 2 raw blocks => 2048 samples.
        let frame = adts_frame(true, 0, 3, 6, false, 0x100, 1, 50);
        assert_eq!(&frame[..2], &[0xFF, 0xF8]); // ID=1, protection_absent=0
        let header = parse_adts_header(&frame).unwrap();
        assert!(header.mpeg2);
        assert_eq!(header.profile, AacProfile::Main);
        assert_eq!(header.sample_rate, 48_000);
        assert_eq!(header.channels, Some(6));
        // Protected multi-block: 7 header + 2 position + 2 CRC.
        assert_eq!(header.header_length(), 11);
        assert_eq!(header.frame_length, 61);
        assert_eq!(header.samples_per_frame(), 2048);
        assert!(!header.is_vbr());

        // 7.1 configuration resolves to 8 channels; config 0
        // defers to a program config element.
        let frame = adts_frame(false, 3, 0, 7, true, 0x7FF, 0, 10);
        let header = parse_adts_header(&frame).unwrap();
        assert_eq!(header.profile, AacProfile::Ltp);
        assert_eq!(header.sample_rate, 96_000);
        assert_eq!(header.channels, Some(8));
        let frame = adts_frame(false, 1, 4, 0, true, 0x7FF, 0, 10);
        assert_eq!(parse_adts_header(&frame).unwrap().channels, None);
    }

    #[test]
    fn adts_header_rejects_reserved_and_false_sync() {
        // Reserved sampling indices 13/14 and forbidden 15.
        for sf in [13u8, 14, 15] {
            assert!(parse_adts_header(&adts_frame(false, 1, sf, 2, true, 0x7FF, 0, 10)).is_none());
        }
        // Profile 3 is reserved in MPEG-2 ADTS.
        assert!(parse_adts_header(&adts_frame(true, 3, 4, 2, true, 0x7FF, 0, 10)).is_none());
        // Non-zero layer is MPEG audio territory, not ADTS:
        // an MP3-style header must not parse as ADTS.
        let mut frame = lc_stereo(10);
        frame[1] |= 0x02; // layer = 01
        assert!(parse_adts_header(&frame).is_none());
        // Frame length that cannot hold header + payload.
        let mut frame = lc_stereo(10);
        frame[3] &= 0xFC;
        frame[4] = 0;
        frame[5] &= 0x1F; // frame_length = 0
        assert!(parse_adts_header(&frame).is_none());
        // Short input / no sync.
        assert!(parse_adts_header(&[0xFF, 0xF1]).is_none());
        assert!(parse_adts_header(b"not aac at all......").is_none());
        assert!(!looks_like_adts(b"ID3\x04\x00\x00\x00\x00\x00\x00"));
    }

    #[test]
    fn adts_index_duration_bitrate_and_cues() {
        // 43 frames of 1024 samples at 44.1 kHz = 44032 samples
        // ≈ 0.998 s; alternate payload sizes (VBR lengths).
        let mut data = Vec::new();
        for i in 0..43 {
            data.extend(lc_stereo(if i % 2 == 0 { 100 } else { 60 }));
        }
        let index = AdtsIndex::parse(&data).unwrap();
        assert_eq!(index.frames().len(), 43);
        assert_eq!(index.total_samples(), 43 * 1024);
        assert!((index.duration_secs() - 43.0 * 1024.0 / 44_100.0).abs() < 1e-9);
        assert_eq!(index.skipped_bytes, 0);
        assert_eq!(index.truncated_tail_bytes, 0);
        assert_eq!(index.format_changes, 0);
        assert!(index.variable_bitrate);
        assert_eq!(index.format().sample_rate, 44_100);
        assert_eq!(index.format().channels, 2);
        let total_bytes: usize = index.frames().iter().map(|f| f.header.frame_length).sum();
        assert_eq!(
            index.average_bitrate_bps(),
            (total_bytes as f64 * 8.0 / index.duration_secs()) as u32
        );
        // Payload range excludes the 7-byte header.
        let first = index.frames()[0];
        assert_eq!(first.payload_range(), 7..107);
        // Cues: sample inside frame 10 lands on frame 10;
        // past-end clamps to the last frame.
        let cue = index.cue_for_sample(10 * 1024 + 500);
        assert_eq!(cue.frame_index, 10);
        assert_eq!(cue.sample, 10 * 1024);
        assert_eq!(cue.byte_offset, index.frames()[10].offset);
        assert_eq!(index.cue_for_sample(u64::MAX).frame_index, 42);
        assert_eq!(index.cue_for_secs(0.5).frame_index, 21);
        let cues = index.cues_every(0.25);
        assert_eq!(cues[0].frame_index, 0);
        assert!(cues.len() >= 4 && cues.len() <= 5, "{cues:?}");
        assert!(index.cues_every(0.0).is_empty());
        assert!(index.cues_every(f64::NAN).is_empty());
    }

    #[test]
    fn adts_index_resync_truncation_id3_and_format_change() {
        // ID3v2 prefix (10-byte header, size 0) + garbage +
        // two frames + a truncated third frame.
        let mut data = b"ID3\x04\x00\x00\x00\x00\x00\x00".to_vec();
        data.extend_from_slice(&[0x00, 0x11, 0x22]);
        data.extend(lc_stereo(40));
        // Second frame at a different rate (32000 Hz, index 5)
        // to exercise format-change accounting.
        data.extend(adts_frame(false, 1, 5, 2, true, 0x7FF, 0, 40));
        let truncated = lc_stereo(80);
        data.extend_from_slice(&truncated[..30]);
        let index = AdtsIndex::parse(&data).unwrap();
        assert_eq!(index.frames().len(), 2);
        assert_eq!(index.skipped_bytes, 3);
        assert_eq!(index.truncated_tail_bytes, 30);
        assert_eq!(index.format_changes, 1);
        assert_eq!(index.total_samples(), 2048);
        let expected = 1024.0 / 44_100.0 + 1024.0 / 32_000.0;
        assert!((index.duration_secs() - expected).abs() < 1e-9);

        // Sync-like garbage that is not confirmed by a next
        // frame must not become a frame.
        let mut data = vec![0xFF, 0xF1, 0x50, 0x80, 0x00, 0x1F, 0xFC];
        data.extend_from_slice(&[0u8; 20]);
        data.extend(lc_stereo(40));
        data.extend(lc_stereo(40));
        let index = AdtsIndex::parse(&data).unwrap();
        assert_eq!(index.frames().len(), 2);
        assert!(index.skipped_bytes >= 7);

        // ID3v1 trailer is stepped over, not counted as tail.
        let mut data = lc_stereo(40);
        let mut tag = vec![0u8; 128];
        tag[..3].copy_from_slice(b"TAG");
        data.extend(tag);
        let index = AdtsIndex::parse(&data).unwrap();
        assert_eq!(index.frames().len(), 1);
        assert_eq!(index.truncated_tail_bytes, 0);

        // Nothing indexable is an error, never a panic.
        assert!(AdtsIndex::parse(b"").is_err());
        assert!(AdtsIndex::parse(&[0u8; 64]).is_err());
        assert!(AdtsIndex::parse(&lc_stereo(80)[..20]).is_err());
    }

    /// Bit-pack an AudioSpecificConfig from (value, width) fields.
    fn asc(fields: &[(u32, usize)]) -> Vec<u8> {
        let mut bits: Vec<u8> = Vec::new();
        for &(value, width) in fields {
            for i in (0..width).rev() {
                bits.push(((value >> i) & 1) as u8);
            }
        }
        let mut out = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            out[i / 8] |= bit << (7 - (i % 8));
        }
        out
    }

    #[test]
    fn asc_lc_explicit_rate_and_ga_flags() {
        // AAC LC, 44.1 kHz index 4, stereo, GA: 1024 frames,
        // no core coder, no extension. Canonical bytes 0x12 0x10.
        let config = parse_audio_specific_config(&[0x12, 0x10]).unwrap();
        assert_eq!(config.audio_object_type, 2);
        assert_eq!(config.codec_label(), "AAC LC");
        assert_eq!(config.sampling_frequency, 44_100);
        assert_eq!(config.output_sampling_frequency(), 44_100);
        assert_eq!(config.channels, Some(2));
        let ga = config.ga_specific.unwrap();
        assert!(!ga.frame_length_flag);
        assert_eq!(config.samples_per_frame(), Some(1024));

        // Explicit 24-bit sampling frequency (index 15).
        let bytes = asc(&[
            (2, 5),
            (15, 4),
            (22_050, 24),
            (1, 4),
            (0, 1),
            (0, 1),
            (0, 1),
        ]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        assert_eq!(config.sampling_frequency, 22_050);
        assert_eq!(config.channels, Some(1));

        // frameLengthFlag selects 960-sample frames;
        // dependsOnCoreCoder carries a 14-bit delay.
        let bytes = asc(&[(2, 5), (4, 4), (2, 4), (1, 1), (1, 1), (512, 14), (0, 1)]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        assert_eq!(config.samples_per_frame(), Some(960));
        assert_eq!(config.ga_specific.unwrap().core_coder_delay, Some(512));

        // Reserved sampling index and truncation fail cleanly.
        assert!(parse_audio_specific_config(&asc(&[(2, 5), (13, 4), (2, 4)])).is_none());
        assert!(parse_audio_specific_config(&[]).is_none());
        assert!(parse_audio_specific_config(&[0x12]).is_none());
        // GA flags absent: the zero padding bits read as an
        // all-false GA config (indistinguishable from explicit
        // zeros, and semantically identical).
        let config = parse_audio_specific_config(&asc(&[(2, 5), (4, 4), (2, 4)])).unwrap();
        let ga = config.ga_specific.unwrap();
        assert!(!ga.frame_length_flag && !ga.depends_on_core_coder && !ga.extension_flag);
        assert_eq!(config.samples_per_frame(), Some(1024));
    }

    #[test]
    fn asc_he_aac_sbr_ps_and_escape() {
        // HE-AAC: AOT 5, core 22050 Hz (7), stereo, extension
        // 44100 Hz (4), core AOT 2, GA flags follow.
        let bytes = asc(&[
            (5, 5),
            (7, 4),
            (2, 4),
            (4, 4),
            (2, 5),
            (0, 1),
            (0, 1),
            (0, 1),
        ]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        assert_eq!(config.codec_label(), "HE-AAC");
        assert_eq!(config.sampling_frequency, 22_050);
        assert_eq!(config.extension_sampling_frequency, Some(44_100));
        assert_eq!(config.output_sampling_frequency(), 44_100);
        assert_eq!(config.core_audio_object_type, Some(2));
        assert!(config.ga_specific.is_some());

        // HE-AAC v2 (PS): AOT 29, mono core config.
        let bytes = asc(&[
            (29, 5),
            (7, 4),
            (1, 4),
            (4, 4),
            (2, 5),
            (0, 1),
            (0, 1),
            (0, 1),
        ]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        assert_eq!(config.codec_label(), "HE-AAC v2");
        assert_eq!(config.channels, Some(1));

        // Escaped object type: 31 + 6-bit extension => 39 (ELD).
        let bytes = asc(&[(31, 5), (7, 6), (3, 4), (2, 4)]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        assert_eq!(config.audio_object_type, 39);
        assert_eq!(config.codec_label(), "AAC ELD");
        assert_eq!(config.sampling_frequency, 48_000);
        assert_eq!(config.ga_specific, None);

        // ER AAC LC with resilience flags in the extension.
        let bytes = asc(&[
            (17, 5),
            (4, 4),
            (2, 4),
            (0, 1), // frameLengthFlag
            (0, 1), // dependsOnCoreCoder
            (1, 1), // extensionFlag
            (1, 1), // section resilience
            (0, 1), // scalefactor resilience
            (1, 1), // spectral resilience
            (0, 1), // extensionFlag3
        ]);
        let config = parse_audio_specific_config(&bytes).unwrap();
        let ga = config.ga_specific.unwrap();
        assert_eq!(ga.section_data_resilience, Some(true));
        assert_eq!(ga.scalefactor_data_resilience, Some(false));
        assert_eq!(ga.spectral_data_resilience, Some(true));
    }

    #[test]
    fn asc_reserved_and_truncated_wrappers_are_refused() {
        // Null object type is not a codec.
        assert!(parse_audio_specific_config(&asc(&[(0, 5), (4, 4), (2, 4)])).is_none());
        // Explicit sampling frequency of zero.
        assert!(parse_audio_specific_config(&asc(&[(2, 5), (15, 4), (0, 24), (2, 4)])).is_none());
        // Reserved channel configurations must not read as
        // the PCE-defined configuration 0.
        for config in 8..=15 {
            assert!(
                parse_audio_specific_config(&asc(&[(2, 5), (4, 4), (config, 4)])).is_none(),
                "channel configuration {config}"
            );
        }
        // SBR wrapper with no extension frequency / core type
        // following is truncated, not a core-only config.
        assert!(parse_audio_specific_config(&asc(&[(5, 5), (7, 4), (2, 4)])).is_none());
        assert!(parse_audio_specific_config(&asc(&[(29, 5), (7, 4), (1, 4), (4, 4)])).is_none());
        // SBR core must not itself be null or another wrapper,
        // and the extension rate must not be below the core.
        assert!(
            parse_audio_specific_config(&asc(&[(5, 5), (7, 4), (2, 4), (4, 4), (0, 5),])).is_none()
        );
        assert!(
            parse_audio_specific_config(&asc(&[(5, 5), (7, 4), (2, 4), (4, 4), (5, 5),])).is_none()
        );
        assert!(
            parse_audio_specific_config(&asc(&[(5, 5), (4, 4), (2, 4), (7, 4), (2, 5),])).is_none()
        );
        // extensionFlag3 is reserved and must be zero.
        assert!(parse_audio_specific_config(&asc(&[
            (17, 5),
            (4, 4),
            (2, 4),
            (0, 1),
            (0, 1),
            (1, 1),
            (0, 1),
            (0, 1),
            (0, 1),
            (1, 1),
        ]))
        .is_none());
    }

    #[test]
    fn aac_lc_stereo_decoder_is_decodable_and_honest() {
        // Header-only filler payload: the stream is in the
        // supported subset, but reading the filler must fail
        // honestly rather than emit faked PCM.
        let mut data = Vec::new();
        for _ in 0..10 {
            data.extend(lc_stereo(50));
        }
        let mut dec = AacDecoder::new(data).unwrap();
        assert_eq!(dec.codec_name(), "AAC LC");
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 2);
        assert_eq!(dec.total_frames(), Some(10 * 1024));
        assert!(dec.decodable());
        assert!(dec.unsupported_reason().is_none());
        let mut out = Vec::new();
        assert!(dec.read_frames(&mut out, 1024).is_err());
        assert!(out.is_empty(), "no faked silence");
        assert_eq!(dec.index().frames().len(), 10);
    }

    #[test]
    fn aac_unsupported_subsets_stay_indexed_only() {
        // AAC Main profile: indexed for duration/seek,
        // read_frames names the gap. (5.1 LC synthesizes;
        // see the ffmpeg 5.1 fixture test.)
        for (profile, config, needle) in [(0u8, 2u8, "AAC Main")] {
            let mut data = Vec::new();
            for _ in 0..4 {
                data.extend(adts_frame(false, profile, 4, config, true, 0x7FF, 0, 50));
            }
            let mut dec = AacDecoder::new(data).unwrap();
            assert!(!dec.decodable(), "{needle}");
            let reason = dec.unsupported_reason().unwrap();
            assert!(reason.contains(needle), "{reason}");
            assert_eq!(dec.total_frames(), Some(4 * 1024));
            let mut out = Vec::new();
            match dec.read_frames(&mut out, 1024) {
                Err(DecodeError::Unsupported(m)) => {
                    assert!(m.contains("not implemented"), "{m}")
                }
                other => panic!("expected Unsupported, got {other:?}"),
            }
            assert!(out.is_empty(), "no faked silence");
            dec.seek_frame(2 * 1024 + 17).unwrap();
            assert_eq!(dec.position_frames(), 2 * 1024);
            dec.seek_frame(u64::MAX).unwrap();
            assert_eq!(dec.position_frames(), 4 * 1024);
        }
    }

    #[test]
    fn aac_decoder_streams_fixture_pcm_and_seeks() {
        // Real ffmpeg AAC-LC stereo fixture (see
        // aac_spectral fixture test for provenance): stream
        // it in odd-sized chunks, then seek and re-read.
        let data = include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.aac").to_vec();
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.decodable());
        assert_eq!(dec.total_frames(), Some(88 * 1024));
        let mut pcm: Vec<f32> = Vec::new();
        loop {
            let n = dec.read_frames(&mut pcm, 1000).unwrap();
            if n == 0 {
                break;
            }
            assert!(n <= 1000);
        }
        assert_eq!(pcm.len(), 88 * 1024 * 2);
        assert_eq!(dec.position_frames(), 88 * 1024);
        let rms =
            (pcm.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt();
        assert!((0.29..0.32).contains(&rms), "fixture RMS {rms}");
        // Seek to a frame boundary and confirm the same
        // samples come back (PNS noise may differ after the
        // reset, so compare RMS, not exact samples).
        dec.seek_frame(40 * 1024).unwrap();
        assert_eq!(dec.position_frames(), 40 * 1024);
        let mut tail: Vec<f32> = Vec::new();
        let n = dec.read_frames(&mut tail, 1024).unwrap();
        assert_eq!(n, 1024);
        let tail_rms =
            (tail.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() / tail.len() as f64).sqrt();
        let orig = &pcm[40 * 1024 * 2..41 * 1024 * 2];
        let orig_rms =
            (orig.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() / orig.len() as f64).sqrt();
        assert!(
            (tail_rms - orig_rms).abs() < 0.02,
            "seek RMS {tail_rms} vs continuous {orig_rms}"
        );
        dec.seek_frame(u64::MAX).unwrap();
        assert_eq!(dec.position_frames(), 88 * 1024);
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 16).unwrap(), 0);
    }

    #[test]
    fn aac_lc_5_1_fixture_decodes_all_channels() {
        // Fixture (ffmpeg 8.1.2 native AAC-LC, fixture-only):
        //   ffmpeg -f lavfi -i "aevalsrc=0.5*sin(2*PI*220*t)|
        //     0.5*sin(2*PI*330*t)|0.5*sin(2*PI*440*t)|
        //     0.5*sin(2*PI*55*t)|0.5*sin(2*PI*550*t)|
        //     0.5*sin(2*PI*660*t):channel_layout=5.1:
        //     sample_rate=44100:duration=1" -c:a aac -b:a 192k
        // 5.1 layout order FL/FR/FC/LFE/BL/BR; AAC element
        // order is C, FL, FR, BL, BR, LFE, so decoded tones
        // are 440/220/330/550/660/55 Hz. Reference RMS from
        // ffmpeg's own decode, remapped to element order.
        let data = include_bytes!("../tests/fixtures/aac-lc-5_1-ffmpeg.aac").to_vec();
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        assert_eq!(dec.format().channels, 6);
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.total_frames(), Some(45 * 1024));
        let mut pcm: Vec<f32> = Vec::new();
        loop {
            let n = dec.read_frames(&mut pcm, 4096).unwrap();
            if n == 0 {
                break;
            }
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
        dec.seek_frame(20 * 1024).unwrap();
        let mut buf = Vec::new();
        assert_eq!(dec.read_frames(&mut buf, 1024).unwrap(), 1024);
        assert_eq!(buf.len(), 1024 * 6);
        assert!(buf.iter().any(|x| x.abs() > 0.05));
    }

    #[test]
    fn crc16_reference_value_and_bit_feeding() {
        // MPEG CRC-16 (poly 0x8005, init 0xFFFF, MSB-first)
        // check value for the ASCII string "123456789",
        // computed independently of this implementation.
        assert_eq!(adts_crc16(b"123456789"), 0x8521);
        assert_eq!(adts_crc16(&[]), 0xFFFF);
        // Bit feeding at a non-byte offset matches feeding
        // the same bits as a byte string.
        let data = [0b1010_1100u8, 0b0110_0011, 0b1111_0000];
        let shifted = crc16_feed_bits(0xFFFF, &data, 3, 16);
        let mut bytes = [0u8; 2];
        for i in 0..16 {
            let pos = 3 + i;
            if data[pos / 8] & (1 << (7 - (pos % 8))) != 0 {
                bytes[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        assert_eq!(shifted, adts_crc16(&bytes));
        // Zero-padding past the end is explicit, not a panic.
        let _ = crc16_feed_bits(0xFFFF, &data, 20, 192);
    }

    // CRC fixtures: the first four frames of the ffmpeg
    // AAC-LC fixtures with protection_absent cleared and a
    // CRC-16 inserted, computed by an independent Python
    // implementation of the spec's protected-bit rules
    // (element spans read from this parser). No encoder on
    // the VM writes ADTS CRCs (ffmpeg's adts muxer has no
    // such option), so these are derived, not
    // encoder-produced; ffmpeg's decoder accepts and
    // decodes both single-block fixtures. The multi-block
    // fixture packs mono raw blocks 1+2 into one protected
    // frame (position table + header CRC + per-block CRCs);
    // ffmpeg's ADTS parser cannot skip the position table
    // and rejects it, which is an ffmpeg limitation, not
    // evidence about the layout.
    const MONO_CRC: &[u8] = include_bytes!("../tests/fixtures/aac-lc-mono-crc.aac");
    const STEREO_CRC: &[u8] = include_bytes!("../tests/fixtures/aac-lc-stereo-crc.aac");
    const MULTIBLOCK_CRC: &[u8] =
        include_bytes!("../tests/fixtures/aac-lc-mono-multiblock-crc.aac");

    #[test]
    fn crc_fixtures_verify_and_index_counts_them() {
        for (name, data, frames) in [("mono", MONO_CRC, 4), ("stereo", STEREO_CRC, 4)] {
            let index = AdtsIndex::parse(data).unwrap();
            assert_eq!(index.frames().len(), frames, "{name}");
            assert_eq!(index.crc_protected_frames, frames, "{name}");
            assert_eq!(index.skipped_bytes, 0, "{name}");
            for frame in index.frames() {
                assert!(!frame.header.protection_absent, "{name}");
                assert_eq!(frame.header.header_length(), 9, "{name}");
                let bytes = &data[frame.offset..frame.offset + frame.header.frame_length];
                assert_eq!(verify_adts_frame_crc(bytes), AdtsCrcStatus::Valid, "{name}");
            }
        }
        // Unprotected fixture: no CRC to verify.
        let plain = include_bytes!("../tests/fixtures/aac-lc-mono-ffmpeg.aac");
        let index = AdtsIndex::parse(plain).unwrap();
        assert_eq!(index.crc_protected_frames, 0);
        let first = index.frames()[0];
        assert_eq!(
            verify_adts_frame_crc(&plain[..first.header.frame_length]),
            AdtsCrcStatus::NotPresent
        );
    }

    #[test]
    fn crc_mismatch_protected_vs_unprotected_bits() {
        let index = AdtsIndex::parse(MONO_CRC).unwrap();
        // Frame 1 is a lone SCE: content starts at payload
        // bit 3, protected bits are payload bits 3..195.
        let frame = index.frames()[1];
        let bytes = &MONO_CRC[frame.offset..frame.offset + frame.header.frame_length];
        // Flip a protected payload bit (payload bytes
        // 0..24 cover the 192 protected bits). Some flips
        // break the syntax itself and yield Malformed (no
        // verdict); at least one parse-preserving flip must
        // yield a definite Mismatch.
        let mut protected_flip_mismatched = false;
        for at in 9..33 {
            let mut bad = bytes.to_vec();
            bad[at] ^= 0x01;
            if matches!(verify_adts_frame_crc(&bad), AdtsCrcStatus::Mismatch(_)) {
                protected_flip_mismatched = true;
                break;
            }
        }
        assert!(protected_flip_mismatched);
        // Flip the stored CRC itself.
        let mut bad = bytes.to_vec();
        bad[7] ^= 0x01;
        assert!(matches!(
            verify_adts_frame_crc(&bad),
            AdtsCrcStatus::Mismatch(_)
        ));
        // Flip a header bit that keeps the header parseable
        // (buffer_fullness): header is protected too. But
        // frame_length lives in the header, so pick a bit
        // outside it: home bit in byte 3.
        let mut bad = bytes.to_vec();
        bad[3] ^= 0x10;
        assert!(matches!(
            verify_adts_frame_crc(&bad),
            AdtsCrcStatus::Mismatch(_)
        ));
        // Flip a spectral bit far past the protected 192:
        // CRC still verifies (that is the spec's coverage,
        // not a bug), as long as the block still parses.
        // Search from the end for a flip that keeps parsing.
        let mut unprotected_flip_verified = false;
        for at in (60..bytes.len()).rev() {
            let mut mutated = bytes.to_vec();
            mutated[at] ^= 0x01;
            if verify_adts_frame_crc(&mutated) == AdtsCrcStatus::Valid {
                unprotected_flip_verified = true;
                break;
            }
        }
        assert!(unprotected_flip_verified);
        // Truncated / garbage frames: malformed, never panic.
        assert!(matches!(
            verify_adts_frame_crc(&bytes[..20]),
            AdtsCrcStatus::Malformed(_)
        ));
        assert!(matches!(
            verify_adts_frame_crc(b"not adts"),
            AdtsCrcStatus::Malformed(_)
        ));
        assert!(matches!(
            verify_adts_frame_crc(&[]),
            AdtsCrcStatus::Malformed(_)
        ));
    }

    #[test]
    fn crc_multiblock_frame_layout_and_verification() {
        let index = AdtsIndex::parse(MULTIBLOCK_CRC).unwrap();
        assert_eq!(index.frames().len(), 1);
        assert_eq!(index.crc_protected_frames, 1);
        let frame = index.frames()[0];
        assert_eq!(frame.header.raw_data_blocks, 1);
        assert_eq!(frame.header.samples_per_frame(), 2048);
        // 7 header + 2 position + 2 header CRC.
        assert_eq!(frame.header.header_length(), 11);
        assert_eq!(index.total_samples(), 2048);
        let offsets = adts_raw_block_offsets(MULTIBLOCK_CRC, &frame.header).unwrap();
        assert_eq!(offsets.len(), 2);
        assert_eq!(offsets[0], 11);
        assert!(offsets[1] > offsets[0] && offsets[1] < frame.header.frame_length);
        assert_eq!(verify_adts_frame_crc(MULTIBLOCK_CRC), AdtsCrcStatus::Valid);
        // Corrupt the position table: header CRC must catch
        // it before any block is trusted.
        let mut bad = MULTIBLOCK_CRC.to_vec();
        bad[8] ^= 0x01;
        assert!(matches!(
            verify_adts_frame_crc(&bad),
            AdtsCrcStatus::Mismatch(_)
        ));
        // Corrupt a protected bit of the second block
        // (parse-preserving flip; syntax-breaking flips
        // yield Malformed instead of a verdict).
        let mut second_block_flip_mismatched = false;
        for at in offsets[1]..offsets[1] + 24 {
            let mut bad = MULTIBLOCK_CRC.to_vec();
            bad[at] ^= 0x01;
            if matches!(verify_adts_frame_crc(&bad), AdtsCrcStatus::Mismatch(_)) {
                second_block_flip_mismatched = true;
                break;
            }
        }
        assert!(second_block_flip_mismatched);
        // Unprotected / single-block frames have no table.
        let plain = parse_adts_header(&lc_stereo(40)).unwrap();
        assert!(adts_raw_block_offsets(&lc_stereo(40), &plain).is_none());
    }

    #[test]
    fn truncation_and_mutation_sweeps_never_panic() {
        // Every truncation of the CRC fixtures through the
        // index, header parser, CRC verifier and decoder.
        for data in [MONO_CRC, STEREO_CRC, MULTIBLOCK_CRC] {
            for cut in 0..=data.len() {
                let slice = &data[..cut];
                let _ = parse_adts_header(slice);
                let _ = verify_adts_frame_crc(slice);
                if let Ok(index) = AdtsIndex::parse(slice) {
                    for frame in index.frames() {
                        let end = frame.offset + frame.header.frame_length;
                        assert!(end <= cut);
                        let _ = verify_adts_frame_crc(&slice[frame.offset..end]);
                    }
                }
                let _ = AacDecoder::new(slice.to_vec());
            }
        }
        // Single-byte mutations (xor 0xFF and zeroing) of a
        // stereo CRC frame and a plain stereo frame through
        // every entry point. Any verdict is acceptable;
        // panicking or looping is not.
        let stereo = AdtsIndex::parse(STEREO_CRC).unwrap();
        let f = stereo.frames()[1];
        let frame = &STEREO_CRC[f.offset..f.offset + f.header.frame_length];
        for at in 0..frame.len() {
            for mutated_byte in [frame[at] ^ 0xFF, 0] {
                let mut mutated = frame.to_vec();
                mutated[at] = mutated_byte;
                let _ = parse_adts_header(&mutated);
                let _ = verify_adts_frame_crc(&mutated);
                let _ = AdtsIndex::parse(&mutated);
                if let Some(header) = parse_adts_header(&mutated) {
                    if header.frame_length <= mutated.len() {
                        let payload = &mutated[header.header_length()..header.frame_length];
                        let _ = crate::aac_spectral::decode_raw_data_block(
                            payload,
                            header.profile,
                            header.sampling_frequency_index,
                        );
                    }
                }
            }
        }
        // AudioSpecificConfig truncations and mutations.
        let configs: [&[u8]; 3] = [
            &[0x12, 0x10],
            &[0x2B, 0x92, 0x08, 0x00],
            &[0xFF, 0xFF, 0xFF],
        ];
        for config in configs {
            for cut in 0..=config.len() {
                let _ = parse_audio_specific_config(&config[..cut]);
            }
            for at in 0..config.len() {
                for value in 0..=255u8 {
                    let mut mutated = config.to_vec();
                    mutated[at] = value;
                    let _ = parse_audio_specific_config(&mutated);
                }
            }
        }
        // Tiny cue intervals must not loop.
        let index = AdtsIndex::parse(MONO_CRC).unwrap();
        assert!(index.cues_every(1e-12).len() <= index.frames().len());
        assert!(index.cues_every(f64::MIN_POSITIVE).len() <= index.frames().len());
    }

    // Spec-built implicit HE-AAC stream (no HE-AAC encoder
    // on the VM: ffmpeg's native AAC encoder is LC-only).
    // Mono LC core at 22050 Hz (silent SCE, max_sfb=0) plus
    // SBR fill payloads: frame 0 carries the header and
    // frequency-delta envelopes, later frames omit the
    // header and time-delta the first envelope against the
    // previous frame, proving header/prev tracking through
    // the decoder. Envelope q=0 (target energy 64/band),
    // noise q=0, one sinusoid band: HF energy is generated
    // from the silent core by added noise/sinusoids.
    #[derive(Default)]
    struct HeWriter {
        bits: Vec<bool>,
    }
    impl HeWriter {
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
        fn sce_silence(&mut self) {
            self.put(0, 3); // SCE
            self.put(0, 4); // tag
            self.put(100, 8); // global_gain
            self.flag(false); // ics reserved
            self.put(0, 2); // only-long
            self.flag(true); // KBD
            self.put(0, 6); // max_sfb=0
            self.flag(false); // predictor
            self.flag(false); // pulse
            self.flag(false); // tns
            self.flag(false); // gain control
        }
        fn cpe_silence(&mut self) {
            self.put(1, 3); // CPE
            self.put(0, 4); // tag
            self.flag(true); // common window
            self.flag(false); // ics reserved
            self.put(0, 2); // only-long
            self.flag(true); // KBD
            self.put(0, 6); // max_sfb=0
            self.flag(false); // predictor
            self.put(0, 2); // ms_mask_present=0
            for _ in 0..2 {
                self.put(100, 8); // global_gain
                self.flag(false); // pulse
                self.flag(false); // tns
                self.flag(false); // gain control
            }
        }
        /// SBR payload bits (after the extension-type
        /// nibble). `stereo` selects the coupled-pair form;
        /// `ps`: 0 = no Parametric Stereo, 1 = real PS
        /// element (IID +3 / ICC 5, 20 bands, header on
        /// the header frame, headerless after), 2 =
        /// malformed PS element (reserved iid_mode).
        fn sbr_payload(&mut self, with_header: bool, stereo: bool, ps: u8) {
            self.flag(with_header);
            if with_header {
                self.flag(false); // amp_res 1.5 dB
                self.put(4, 4); // start_freq
                self.put(8, 4); // stop_freq
                self.put(0, 3); // xover_band
                self.put(0, 2); // reserved
                self.flag(false); // extra_1
                self.flag(false); // extra_2
            }
            self.flag(false); // data_extra
            if stereo {
                self.flag(true); // coupling
            }
            self.put(0, 2); // FIXFIX
            self.put(1, 2); // num_env=2
            self.flag(true); // freq_res high
                             // dtdf: header frame freq-delta, later frames
                             // time-delta first envelope (prev tracking).
            let channels = if stereo { 2 } else { 1 };
            for _ in 0..channels {
                self.flag(!with_header); // df_env[0]
                self.flag(false); // df_env[1]
                self.flag(false); // df_noise[0]
                self.flag(false); // df_noise[1]
            }
            for _ in 0..3 {
                self.put(2, 2); // invf intermediate (NQ=3)
            }
            // Envelopes in spec order. Coupled pair:
            // env0, noise0, env1(balance), noise1(balance).
            let envelope = |w: &mut HeWriter, balance: bool, time_delta: bool| {
                if time_delta {
                    for _ in 0..16 {
                        // T_ENV_1_5 zero = 2 bits;
                        // T_ENV_BAL_1_5 zero = 1 bit.
                        w.put(0, if balance { 1 } else { 2 });
                    }
                } else if balance {
                    w.put(24, 6); // balance start raw (value 0)
                    for _ in 0..15 {
                        w.put(0, 1); // F_ENV_BAL_1_5 zero
                    }
                } else {
                    w.put(0, 7); // start q=0
                    for _ in 0..15 {
                        w.put(0, 2); // F_ENV_1_5 zero
                    }
                }
                // Second envelope, frequency-delta.
                if balance {
                    w.put(24, 6);
                    for _ in 0..15 {
                        w.put(0, 1);
                    }
                } else {
                    w.put(0, 7);
                    for _ in 0..15 {
                        w.put(0, 2);
                    }
                }
            };
            let noise = |w: &mut HeWriter, balance: bool| {
                for _ in 0..2 {
                    if balance {
                        w.put(12, 5); // balance noise raw (0)
                    } else {
                        w.put(0, 5); // noise q=0
                    }
                    w.put(0, 1); // F_ENV_3 zero delta
                    w.put(0, 1);
                }
            };
            if stereo {
                envelope(self, false, !with_header);
                noise(self, false);
                envelope(self, true, !with_header);
                noise(self, true);
            } else {
                envelope(self, false, !with_header);
                noise(self, false);
            }
            for _ in 0..channels {
                self.flag(true); // harmonics present
                self.flag(true); // first high band
                for _ in 0..15 {
                    self.flag(false);
                }
            }
            if ps == 0 {
                self.flag(false); // no extended data
            } else {
                // Build the ps_data element separately to
                // size the extension container.
                let mut element = HeWriter::default();
                if ps == 2 {
                    element.flag(true); // PS header
                    element.flag(true); // enable_iid
                    element.put(6, 3); // reserved iid_mode
                } else {
                    element.flag(with_header);
                    if with_header {
                        element.flag(true); // enable_iid
                        element.put(1, 3); // iid_mode 1: 20 bands
                        element.flag(true); // enable_icc
                        element.put(1, 3); // icc_mode 1: 20 bands
                        element.flag(false); // enable_ext
                    }
                    element.flag(false); // frame_class 0
                    element.put(1, 2); // 1 envelope
                                       // IID frequency delta: +3 then flat
                                       // (IID_DF_COARSE +3 = 5 bits `11100`,
                                       // zero = 1 bit `0`).
                    element.flag(false);
                    element.put(0b11100, 5);
                    for _ in 0..19 {
                        element.put(0, 1);
                    }
                    // ICC frequency delta: index 5 then
                    // flat (ICC_DF +5 = 9 bits, zero =
                    // 1 bit `0`).
                    element.flag(false);
                    element.put(0x01fe, 9);
                    for _ in 0..19 {
                        element.put(0, 1);
                    }
                }
                let count = (2 + element.bits.len()).div_ceil(8);
                self.flag(true); // extended data
                self.put(count as u32, 4);
                self.put(2, 2); // extension id 2 = PS
                for &bit in &element.bits {
                    self.flag(bit);
                }
                for _ in 0..(count * 8 - 2 - element.bits.len()) {
                    self.flag(false);
                }
            }
        }
        fn fill_sbr(&mut self, with_header: bool, stereo: bool, ps: u8) {
            let mut payload = HeWriter::default();
            payload.sbr_payload(with_header, stereo, ps);
            let count = (4 + payload.bits.len()).div_ceil(8);
            self.put(6, 3); // fill element
            if count < 15 {
                self.put(count as u32, 4);
            } else {
                self.put(15, 4);
                self.put((count - 14) as u32, 8);
            }
            self.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
            for &bit in &payload.bits {
                self.flag(bit);
            }
            for _ in 0..(count * 8 - 4 - payload.bits.len()) {
                self.flag(false);
            }
        }
    }

    fn he_adts_frame(payload: &[u8], channels: u32) -> Vec<u8> {
        // MPEG-4 LC, 22050 Hz (index 7), no CRC, VBR.
        let frame_length = 7 + payload.len();
        let mut w = HeWriter::default();
        w.put(0xFFF, 12);
        w.put(0, 1); // MPEG-4
        w.put(0, 2); // layer
        w.flag(true); // protection absent
        w.put(1, 2); // profile LC
        w.put(7, 4); // 22050 Hz
        w.flag(false);
        w.put(channels, 3);
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.put(frame_length as u32, 13);
        w.put(0x7FF, 11);
        w.put(0, 2); // one raw data block
        let mut out = w.bytes();
        assert_eq!(out.len(), 7);
        out.extend_from_slice(payload);
        out
    }

    fn he_stream(
        frames: usize,
        stereo: bool,
        ps: u8,
        corrupt_frame: Option<usize>,
        corrupt_ps_frame: Option<usize>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..frames {
            let mut w = HeWriter::default();
            if stereo {
                w.cpe_silence();
            } else {
                w.sce_silence();
            }
            if corrupt_frame == Some(i) {
                // Malformed SBR fill: count 2, garbage bits.
                w.put(6, 3);
                w.put(2, 4);
                w.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
                w.put(0xFF, 8);
                w.put(0xF, 4);
            } else {
                let frame_ps = if corrupt_ps_frame == Some(i) { 2 } else { ps };
                w.fill_sbr(i == 0, stereo, frame_ps);
            }
            w.put(7, 3); // END
            out.extend(he_adts_frame(&w.bytes(), if stereo { 2 } else { 1 }));
        }
        out
    }

    #[test]
    fn he_aac_sbr_wiring_doubles_rate_and_generates_hf() {
        // Mono implicit HE-AAC: 8 frames, silent LC core.
        let data = he_stream(8, false, 0, None, None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_sbr());
        assert_eq!(dec.codec_name(), "HE-AAC");
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 1);
        assert_eq!(dec.total_frames(), Some(8 * 2048));
        assert!(dec.decodable());
        let mut pcm: Vec<f32> = Vec::new();
        loop {
            let n = dec.read_frames(&mut pcm, 1000).unwrap();
            if n == 0 {
                break;
            }
        }
        assert_eq!(pcm.len(), 8 * 2048);
        assert_eq!(dec.position_frames(), 8 * 2048);
        assert!(pcm.iter().all(|s| s.is_finite()));
        // HF energy from added noise/sinusoid over a silent
        // core: clearly non-silent, unlike the LC core.
        let rms =
            (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt();
        assert!(rms > 0.05, "HE-AAC PCM RMS {rms}");
        assert!(dec.sbr_error().is_none(), "{:?}", dec.sbr_error());
        // Seek in output-rate samples lands on a frame
        // boundary and re-reads non-silence.
        dec.seek_frame(3 * 2048).unwrap();
        assert_eq!(dec.position_frames(), 3 * 2048);
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 2048).unwrap(), 2048);
        assert!(tail.iter().any(|s| s.abs() > 0.01));

        // Same core without SBR fill: plain LC at 22050 Hz,
        // silent, half the samples.
        let mut lc = Vec::new();
        for _ in 0..8 {
            let mut w = HeWriter::default();
            w.sce_silence();
            w.put(7, 3);
            lc.extend(he_adts_frame(&w.bytes(), 1));
        }
        let mut dec = AacDecoder::new(lc).unwrap();
        assert!(!dec.is_sbr());
        assert_eq!(dec.format().sample_rate, 22_050);
        assert_eq!(dec.total_frames(), Some(8 * 1024));
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 4096).unwrap() > 0 {}
        assert_eq!(pcm.len(), 8 * 1024);
        assert!(pcm.iter().all(|s| *s == 0.0));

        // Coupled stereo HE-AAC: both channels generated.
        let data = he_stream(6, true, 0, None, None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_sbr());
        assert_eq!(dec.format().channels, 2);
        assert_eq!(dec.total_frames(), Some(6 * 2048));
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 3000).unwrap() > 0 {}
        assert_eq!(pcm.len(), 6 * 2048 * 2);
        assert!(dec.sbr_error().is_none(), "{:?}", dec.sbr_error());
        for c in 0..2 {
            let rms = (pcm
                .iter()
                .skip(c)
                .step_by(2)
                .map(|s| f64::from(*s).powi(2))
                .sum::<f64>()
                / (6 * 2048) as f64)
                .sqrt();
            assert!(rms > 0.05, "stereo ch{c} RMS {rms}");
        }

        // One malformed SBR frame mid-stream: concealed,
        // exact total, failure recorded, no panic.
        let data = he_stream(6, false, 0, Some(3), None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_sbr());
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 4096).unwrap() > 0 {}
        assert_eq!(pcm.len(), 6 * 2048);
        assert!(pcm.iter().all(|s| s.is_finite()));
        assert!(dec.sbr_error().is_some(), "concealment recorded");

        // HE-AAC v2: mono core + SBR + Parametric
        // Stereo (IID +3, ICC 5) reconstructs stereo at
        // twice the core rate.
        let data = he_stream(8, false, 1, None, None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_sbr());
        assert!(dec.is_ps());
        assert_eq!(dec.codec_name(), "HE-AAC v2");
        assert_eq!(dec.format().sample_rate, 44_100);
        assert_eq!(dec.format().channels, 2);
        assert_eq!(dec.total_frames(), Some(8 * 2048));
        assert!(dec.decodable());
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 3000).unwrap() > 0 {}
        assert_eq!(pcm.len(), 8 * 2048 * 2);
        assert_eq!(dec.position_frames(), 8 * 2048);
        assert!(pcm.iter().all(|s| s.is_finite()));
        assert!(dec.sbr_error().is_none(), "{:?}", dec.sbr_error());
        let energy = |ch: usize| {
            pcm.iter()
                .skip(ch)
                .step_by(2)
                .map(|s| f64::from(*s).powi(2))
                .sum::<f64>()
        };
        let (el, er) = (energy(0), energy(1));
        // IID +3 is a left/right power ratio of about 5;
        // QMF synthesis and the silent core soften it,
        // but the direction and rough magnitude hold.
        assert!(el > er * 2.0, "PS L/R energy {el} vs {er}");
        assert!(er > 0.0, "right channel generated");
        // ICC 5 is uncorrelated: channels must not be
        // copies of each other.
        let cross: f64 = pcm
            .chunks_exact(2)
            .map(|pair| f64::from(pair[0]) * f64::from(pair[1]))
            .sum();
        let corr = cross / (el * er).sqrt();
        assert!(corr.abs() < 0.6, "PS correlation {corr}");
        // Seek in output-rate frames, stereo intact.
        dec.seek_frame(3 * 2048).unwrap();
        assert_eq!(dec.position_frames(), 3 * 2048);
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 2048).unwrap(), 2048);
        assert_eq!(tail.len(), 2048 * 2);
        assert!(tail.iter().any(|s| s.abs() > 0.01));

        // One malformed PS element mid-stream: previous
        // parameters conceal it, exact stereo total,
        // failure recorded.
        let data = he_stream(6, false, 1, None, Some(3));
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_ps());
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 4096).unwrap() > 0 {}
        assert_eq!(pcm.len(), 6 * 2048 * 2);
        assert!(pcm.iter().all(|s| s.is_finite()));
        assert!(
            dec.sbr_error().is_some_and(|e| e.contains("iid_mode")),
            "{:?}",
            dec.sbr_error()
        );

        // Malformed PS from the first frame: dual-mono
        // concealment, still exact stereo counts.
        let data = he_stream(4, false, 2, None, None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(dec.is_ps());
        let mut pcm = Vec::new();
        while dec.read_frames(&mut pcm, 4096).unwrap() > 0 {}
        assert_eq!(pcm.len(), 4 * 2048 * 2);
        assert!(dec.sbr_error().is_some());
        assert!(
            pcm.chunks_exact(2).all(|pair| pair[0] == pair[1]),
            "dual-mono concealment"
        );

        // PS over a stereo core is not a valid HE-AAC v2
        // layout: named unsupported, not faked.
        let data = he_stream(2, true, 1, None, None);
        let mut dec = AacDecoder::new(data).unwrap();
        assert!(!dec.is_ps());
        assert!(!dec.decodable());
        let reason = dec.unsupported_reason().unwrap();
        assert!(reason.contains("Parametric Stereo"), "{reason}");
        assert!(reason.contains("stereo core"), "{reason}");
        let mut out = Vec::new();
        assert!(matches!(
            dec.read_frames(&mut out, 16),
            Err(DecodeError::Unsupported(_))
        ));
    }
}
