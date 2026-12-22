//! ALAC (Apple Lossless) configuration parsing, frame
//! indexing and PCM synthesis for ALAC-in-MP4/M4A.
//!
//! Audit state this module closes: ALAC previously existed
//! only as a sample-entry label in [`crate::mp4`] — the
//! `alac` config box was read for four fields (bit depth,
//! channels, average bitrate, sample rate) inline, with no
//! config type, no validation of the rest of the magic
//! cookie, and no frame index, so an ALAC M4A probed with a
//! codec name but had no exact sample count or seek map.
//! A later round added the cookie parse and frame index
//! but left synthesis indexed-only.
//!
//! What is real here: the full `ALACSpecificConfig` magic
//! cookie (Apple's `ALACMagicCookieDescription`: the
//! mandatory 24-byte config, the optional 24-byte
//! `ALACChannelLayoutInfo` `chan` section, and the legacy
//! `frma` + `alac` atom + terminator wrapping some encoders
//! vend), surfaced on the probe track by [`crate::mp4`],
//! a sample-table frame index
//! ([`crate::mp4::index_alac_frames`]: per-frame file
//! offset/size/chunk, decode-time durations from `stts`,
//! exact coded-sample accounting and sample/second seek
//! cues, mirroring the ADTS AAC index in [`crate::aac`]),
//! and packet synthesis: element walk (SCE/CPE/LFE audio
//! elements, DSE/FIL skipped, CCE/PCE refused by name),
//! adaptive Rice/Golomb residual decoding with zero runs,
//! the adaptive LPC predictor (orders 0..=30 plus the
//! order-31 first-order form and the non-zero-mode extra
//! first-order pass), stereo matrixing (`mixBits`/`mixRes`),
//! shifted-out low bytes for 20/24/32-bit samples, and
//! verbatim (escape) elements, for 1..=8 channels at
//! 16/20/24/32 bits. Synthesis is verified end to end
//! against ffmpeg-generated fixtures pinned in
//! `tests/fixtures/alac-*-ffmpeg.m4a` (stereo 16-bit,
//! mono 24-bit, 5.1 16-bit, and a zero-run stereo frame;
//! decoded samples hash-identical to the PCM ffmpeg was
//! fed and to ffmpeg's own decode of the same files).
//!
//! Remaining named limits: the edit list and gapless
//! priming/padding (`iTunSMPB`) are not applied, so
//! position/total are coded samples; fragmented-MP4 ALAC
//! samples are not indexed (see [`crate::mp4`]); CCE/PCE
//! elements are refused rather than decoded. Corrupt
//! packets are refused with the failing stage named and
//! never yield partial PCM for that packet.

use crate::decoder::{AudioFormat, DecodeError, DecodeResult, Decoder};
use crate::mp4::AlacFrameIndex;

/// The `ALACSpecificConfig` magic cookie, resolved.
///
/// Field order and defaults are Apple's
/// (`ALACAudioTypes.h`): `frame_length` is the samples per
/// channel in a full packet (4096 by default; the final
/// packet of a stream may hold fewer), `pb`/`mb`/`kb` are
/// the Rice/Golomb tuning parameters (40/10/14), `max_run`
/// is unused by current decoders (255), and
/// `max_frame_bytes` / `avg_bit_rate` use 0 for "unknown".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlacConfig {
    pub frame_length: u32,
    pub compatible_version: u8,
    pub bit_depth: u8,
    /// Rice history multiplier (spec default 40).
    pub pb: u8,
    /// Rice initial history (spec default 10).
    pub mb: u8,
    /// Rice parameter limit (spec default 14).
    pub kb: u8,
    pub channels: u8,
    pub max_run: u16,
    /// Largest coded packet in the stream; 0 = unknown.
    pub max_frame_bytes: u32,
    /// Average bit rate in bits per second; 0 = unknown.
    pub avg_bit_rate: u32,
    pub sample_rate: u32,
    /// Core Audio channel-layout tag from the optional
    /// `chan` section (magic-cookie trailing section or a
    /// sibling `chan` atom in the sample entry), when one
    /// was present. The low 16 bits are the channel count
    /// the layout describes.
    pub channel_layout_tag: Option<u32>,
}

impl AlacConfig {
    /// Parse a magic cookie in any of the forms containers
    /// vend it:
    ///
    /// - the bare 24-byte `ALACSpecificConfig`, optionally
    ///   followed by the 24-byte `ALACChannelLayoutInfo`
    ///   (`chan`) section;
    /// - the MP4 `alac` box body: version/flags word, then
    ///   the config (and optional `chan` section);
    /// - a whole `alac` atom (size + type + version/flags +
    ///   config), as ffmpeg extradata carries it;
    /// - the legacy wrapping: a `frma` atom naming `alac`,
    ///   then the `alac` atom, then an 8-byte terminator
    ///   atom (size 8, type 0).
    ///
    /// All fields are big-endian. Semantic validation is
    /// the spec's: compatible version 0, frame length
    /// 1..=65536, bit depth 16/20/24/32, 1..=8 channels,
    /// non-zero sample rate. The tuning parameters are
    /// carried as stored, not forced to their defaults.
    pub fn parse_magic_cookie(data: &[u8]) -> Result<Self, String> {
        let body = unwrap_cookie(data)?;
        // The MP4 box body prefixes a version/flags word;
        // a bare config starts with frame_length, which is
        // never 0 in a valid cookie, so a leading zero word
        // followed by at least a full config is the prefix.
        let body = if body.len() >= 28 && body[..4] == [0, 0, 0, 0] {
            &body[4..]
        } else {
            body
        };
        if body.len() < 24 {
            return Err(format!(
                "alac: magic cookie is {} bytes, ALACSpecificConfig needs 24",
                body.len()
            ));
        }
        let be32 = |off: usize| {
            u32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]])
        };
        let config = AlacConfig {
            frame_length: be32(0),
            compatible_version: body[4],
            bit_depth: body[5],
            pb: body[6],
            mb: body[7],
            kb: body[8],
            channels: body[9],
            max_run: u16::from_be_bytes([body[10], body[11]]),
            max_frame_bytes: be32(12),
            avg_bit_rate: be32(16),
            sample_rate: be32(20),
            channel_layout_tag: None,
        };
        config.validate()?;
        let rest = &body[24..];
        if rest.is_empty() {
            return Ok(config);
        }
        // Optional ALACChannelLayoutInfo: size(4) 'chan'
        // versionFlags(4) channelLayoutTag(4) reserved(8).
        if rest.len() == 24 && &rest[4..8] == b"chan" {
            let size = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            if size != 24 {
                return Err(format!(
                    "alac: chan section declares {size} bytes, expected 24"
                ));
            }
            if rest[8..12] != [0, 0, 0, 0] || rest[16..24] != [0; 8] {
                return Err(
                    "alac: chan section version/flags and reserved words must be zero".to_string(),
                );
            }
            let tag = u32::from_be_bytes([rest[12], rest[13], rest[14], rest[15]]);
            let config = AlacConfig {
                channel_layout_tag: Some(tag),
                ..config
            };
            config.validate()?;
            return Ok(config);
        }
        Err(format!(
            "alac: {} unexpected trailing magic-cookie bytes after ALACSpecificConfig",
            rest.len()
        ))
    }

    fn validate(&self) -> Result<(), String> {
        if self.compatible_version != 0 {
            return Err(format!(
                "alac: compatible version {} is not supported (spec requires 0)",
                self.compatible_version
            ));
        }
        if self.frame_length == 0 || self.frame_length > 65_536 {
            return Err(format!(
                "alac: frame length {} samples is out of range (1..=65536)",
                self.frame_length
            ));
        }
        if !matches!(self.bit_depth, 16 | 20 | 24 | 32) {
            return Err(format!(
                "alac: bit depth {} is not one of 16/20/24/32",
                self.bit_depth
            ));
        }
        if self.channels == 0 || self.channels > 8 {
            return Err(format!(
                "alac: channel count {} is out of range (1..=8)",
                self.channels
            ));
        }
        if self.sample_rate == 0 || self.sample_rate > 768_000 {
            return Err(format!(
                "alac: sample rate {} is out of range (1..=768000)",
                self.sample_rate
            ));
        }
        // kb bounds the Rice parameter; zero (or an absurd
        // limit) makes residual decoding impossible, so the
        // cookie must not probe as playable.
        if self.kb == 0 || self.kb > 32 {
            return Err(format!(
                "alac: Rice parameter limit kb {} is out of range (1..=32)",
                self.kb
            ));
        }
        // A layout tag describing a different channel count
        // than the config is a false layout claim.
        if let Some(tag) = self.channel_layout_tag {
            if tag & 0xFFFF != self.channels as u32 {
                return Err(format!(
                    "alac: channel layout tag describes {} channels, config has {}",
                    tag & 0xFFFF,
                    self.channels
                ));
            }
        }
        Ok(())
    }

    /// Friendly name for the well-known ALAC channel-layout
    /// tags; `None` for an absent or unrecognized tag (the
    /// raw tag stays available in `channel_layout_tag`).
    pub fn channel_layout_label(&self) -> Option<&'static str> {
        let label = match self.channel_layout_tag? >> 16 {
            100 => "Mono",
            101 => "Stereo",
            120 => "MPEG 5.0 D",
            124 => "MPEG 5.1 D",
            127 => "MPEG 7.1 B",
            142 => "AAC 6.1",
            _ => return None,
        };
        Some(label)
    }

    /// One-line config summary for probe output, e.g.
    /// `24-bit, 4096 samples/frame, MPEG 5.1 D layout`.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "{}-bit, {} samples/frame",
            self.bit_depth, self.frame_length
        );
        if let Some(label) = self.channel_layout_label() {
            out.push_str(&format!(", {label} layout"));
        }
        out
    }
}

/// Strip the atom wrappings a magic cookie may carry,
/// returning the bytes that hold the config (possibly
/// still version/flags-prefixed). A bare config is
/// returned as-is.
fn unwrap_cookie(data: &[u8]) -> Result<&[u8], String> {
    // Legacy wrapping: frma atom (size 12, type 'frma',
    // format 'alac'), then the alac atom, then a
    // terminator atom (size 8, type 0).
    if data.len() >= 12 && &data[4..8] == b"frma" {
        let frma_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if frma_len != 12 {
            return Err(format!(
                "alac: frma atom declares {frma_len} bytes, expected 12"
            ));
        }
        if &data[8..12] != b"alac" {
            return Err(format!(
                "alac: frma atom names format '{}', not 'alac'",
                String::from_utf8_lossy(&data[8..12])
            ));
        }
        let rest = &data[12..];
        let (inner, consumed) = unwrap_alac_atom(rest)?;
        let tail = &rest[consumed..];
        if !tail.is_empty() && tail != [0, 0, 0, 8, 0, 0, 0, 0] {
            return Err(format!(
                "alac: {} unexpected trailing bytes after the alac atom in legacy magic cookie",
                tail.len()
            ));
        }
        return Ok(inner);
    }
    // Whole alac atom: size + 'alac' + version/flags +
    // config, with nothing after the atom.
    if data.len() >= 8 && &data[4..8] == b"alac" {
        let (inner, consumed) = unwrap_alac_atom(data)?;
        if consumed != data.len() {
            return Err(format!(
                "alac: {} unexpected trailing bytes after the alac atom in magic cookie",
                data.len() - consumed
            ));
        }
        return Ok(inner);
    }
    Ok(data)
}

/// Unwrap one `alac` atom at the start of `data`, returning
/// its body (version/flags + config) and the atom's total
/// declared length. The version/flags word must be zero:
/// a non-zero version is a different cookie syntax, not a
/// frame length to reinterpret.
fn unwrap_alac_atom(data: &[u8]) -> Result<(&[u8], usize), String> {
    if data.len() < 8 || &data[4..8] != b"alac" {
        return Err("alac: legacy magic cookie has no alac atom after frma".to_string());
    }
    let atom_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if atom_len < 12 || atom_len > data.len() {
        return Err(format!(
            "alac: alac atom declares {atom_len} bytes, cookie has {}",
            data.len()
        ));
    }
    if data[8..12] != [0, 0, 0, 0] {
        return Err("alac: alac atom version/flags must be zero".to_string());
    }
    Ok((&data[8..atom_len], atom_len))
}

// ------------------------------------------------------------------
// Packet synthesis (Rice/Golomb, LPC, matrixing)
// ------------------------------------------------------------------

/// Coded-channel order to output-channel order, by channel
/// count (index 0 unused). ALAC elements arrive centre
/// first (C, L, R, ... as Apple's layout tags list them);
/// output is the conventional L, R, C, LFE, Ls, Rs, ...
/// order other decoders in this crate emit.
const CHANNEL_ORDER: [[usize; 8]; 9] = [
    [0; 8],
    [0, 0, 0, 0, 0, 0, 0, 0],
    [0, 1, 0, 0, 0, 0, 0, 0],
    [2, 0, 1, 0, 0, 0, 0, 0],
    [2, 0, 1, 3, 0, 0, 0, 0],
    [2, 0, 1, 3, 4, 0, 0, 0],
    [2, 0, 1, 4, 5, 3, 0, 0],
    [2, 0, 1, 4, 5, 6, 3, 0],
    [2, 6, 7, 0, 1, 4, 5, 3],
];

/// MSB-first bit reader over one coded packet. Every read
/// is bounds-checked; running off the end is a named
/// truncation error, never a panic or a zero-fill.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // in bits
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.pos
    }
    fn read(&mut self, bits: u32) -> Result<u32, String> {
        if bits > 32 || self.remaining() < bits as usize {
            return Err(format!(
                "alac: packet truncated reading {bits} bits at bit {} of {}",
                self.pos,
                self.data.len() * 8
            ));
        }
        let mut value: u32 = 0;
        let mut need = bits;
        while need > 0 {
            let offset = self.pos % 8;
            let take = (8 - offset).min(need as usize);
            let byte = self.data[self.pos / 8] as u32;
            let chunk = (byte >> (8 - offset - take)) & ((1u32 << take) - 1);
            value = (value << take) | chunk;
            self.pos += take;
            need -= take as u32;
        }
        Ok(value)
    }
    fn peek(&self, bits: u32) -> Result<u32, String> {
        let mut copy = BitReader {
            data: self.data,
            pos: self.pos,
        };
        copy.read(bits)
    }
    fn skip(&mut self, bits: usize) -> Result<(), String> {
        if self.remaining() < bits {
            return Err(format!(
                "alac: packet truncated skipping {bits} bits at bit {} of {}",
                self.pos,
                self.data.len() * 8
            ));
        }
        self.pos += bits;
        Ok(())
    }
    fn align_to_byte(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }
    /// True when every unread bit is zero (packet padding).
    fn rest_is_zero(&self) -> bool {
        let mut pos = self.pos;
        while pos < self.data.len() * 8 {
            if pos.is_multiple_of(8) {
                if self.data[pos / 8..].iter().any(|&b| b != 0) {
                    return false;
                }
                return true;
            }
            if (self.data[pos / 8] >> (7 - (pos % 8))) & 1 != 0 {
                return false;
            }
            pos += 1;
        }
        true
    }
}

fn sign_extend(value: i32, bits: u32) -> i32 {
    if bits == 0 || bits >= 32 {
        value
    } else {
        let shift = 32 - bits;
        (value << shift) >> shift
    }
}

/// One adaptive-Golomb scalar: unary quotient (ones,
/// zero-terminated, nine ones is the escape to a raw
/// `bps`-bit value) over the divisor `2^k - 1`, with the
/// remainder stored as `remainder + 1` in `k` bits, or
/// `k - 1` zero bits when the remainder is zero.
fn decode_scalar(reader: &mut BitReader<'_>, k: u32, bps: u32) -> Result<u32, String> {
    let mut quotient: u32 = 0;
    loop {
        if quotient == 9 {
            // Escape: raw value follows, no terminator bit.
            return reader.read(bps);
        }
        if reader.read(1)? == 0 {
            break;
        }
        quotient += 1;
    }
    if k == 1 {
        return Ok(quotient);
    }
    // k is at most 15 from the history adaptation (and the
    // zero-run parameter at most 8), so this cannot shift
    // out of range; the guard keeps corrupt configs safe.
    if k == 0 || k > 24 {
        return Err(format!("alac: Rice parameter k={k} out of range"));
    }
    let extra = reader.peek(k)?;
    let mut value = quotient * ((1u32 << k) - 1);
    if extra > 1 {
        value += extra - 1;
        reader.skip(k as usize)?;
    } else {
        reader.skip((k - 1) as usize)?;
    }
    Ok(value)
}

/// Adaptive Rice/Golomb residual block: history-tracked
/// parameter `k`, zigzag sign recovery, and zero runs
/// signalled when the history collapses. The sample after
/// a zero run carries a +1 sign modifier, and the history
/// clamp tests the coded value before that modifier.
fn rice_decompress(
    reader: &mut BitReader<'_>,
    config: &AlacConfig,
    samples: usize,
    bps: u32,
    history_mult: u32,
) -> Result<Vec<i32>, String> {
    if config.kb == 0 {
        return Err("alac: Rice parameter limit kb is zero in the magic cookie".to_string());
    }
    let mut out = vec![0i32; samples];
    let mut history: u32 = config.mb as u32;
    let mut sign_modifier: u32 = 0;
    let mut i = 0;
    while i < samples {
        if reader.remaining() == 0 {
            return Err(format!(
                "alac: packet truncated in Rice residuals at sample {i} of {samples}"
            ));
        }
        let k = (31 - ((history >> 9) + 3).leading_zeros()).min(config.kb as u32);
        let coded = decode_scalar(reader, k, bps)?;
        let value = coded.wrapping_add(sign_modifier);
        sign_modifier = 0;
        out[i] = ((value >> 1) as i32) ^ -((value & 1) as i32);
        if coded > 0xffff {
            history = 0xffff;
        } else {
            // history_mult <= 7 * 255 / 4 = 446 < 512, so
            // the decay term never exceeds the history.
            history = history + coded * history_mult - ((history * history_mult) >> 9);
        }
        if history < 128 && i + 1 < samples {
            let run_k = if history == 0 {
                8
            } else {
                7 - (31 - history.leading_zeros()) + ((history + 16) >> 6)
            }
            .min(config.kb as u32);
            let block_size = decode_scalar(reader, run_k, 16)? as usize;
            if block_size >= samples - i {
                return Err(format!(
                    "alac: zero-run of {block_size} samples at sample {i} \
                     overruns the {samples}-sample frame"
                ));
            }
            // out[i+1..=i+block_size] are already zero.
            i += block_size;
            if block_size <= 0xffff {
                sign_modifier = 1;
            }
            history = 0;
        }
        i += 1;
    }
    Ok(out)
}

/// First-order pass: each sample accumulates its
/// predecessor (the order-31 predictor form, and the
/// extra pass a non-zero predictor mode selects).
fn first_order(errors: &mut [i32], bps: u32) {
    for i in 1..errors.len() {
        errors[i] = sign_extend(errors[i - 1].wrapping_add(errors[i]), bps);
    }
}

/// Adaptive LPC reconstruction. Warm-up samples are
/// first-order; from `order` on, the prediction is the
/// coefficient-weighted sum of differences from the
/// oldest history sample, and coefficients adapt by the
/// sign of the residual (the encoder mirrors this exact
/// integer arithmetic, including i16 coefficient wrap).
fn lpc_predict(errors: &[i32], order: usize, coefs: &mut [i32], quant: u32, bps: u32) -> Vec<i32> {
    let samples = errors.len();
    let mut out = vec![0i32; samples];
    if samples == 0 {
        return out;
    }
    out[0] = sign_extend(errors[0], bps);
    if samples == 1 || order == 0 {
        out[1..].copy_from_slice(&errors[1..]);
        for sample in &mut out[1..] {
            *sample = sign_extend(*sample, bps);
        }
        return out;
    }
    if order == 31 {
        out[1..].copy_from_slice(&errors[1..]);
        first_order(&mut out, bps);
        return out;
    }
    let warm = order.min(samples - 1);
    for i in 1..=warm {
        out[i] = sign_extend(out[i - 1].wrapping_add(errors[i]), bps);
    }
    let den_half: i64 = if quant == 0 { 0 } else { 1i64 << (quant - 1) };
    for i in (warm + 1)..samples {
        let base = out[i - order - 1];
        let mut sum: i32 = 0;
        for j in 0..order {
            sum = sum.wrapping_add(out[i - order + j].wrapping_sub(base).wrapping_mul(coefs[j]));
        }
        let predicted = ((sum as i64 + den_half) >> quant) as i32;
        out[i] = sign_extend(predicted.wrapping_add(base).wrapping_add(errors[i]), bps);
        // Coefficient adaptation, driven by the residual.
        let error_sign = errors[i].signum();
        if error_sign != 0 {
            let mut error_val = errors[i];
            for j in 0..order {
                if error_val.wrapping_mul(error_sign) <= 0 {
                    break;
                }
                let diff = base.wrapping_sub(out[i - order + j]);
                let sign = diff.signum() * error_sign;
                coefs[j] = (coefs[j] - sign) as i16 as i32;
                let scaled = diff.wrapping_mul(sign);
                error_val = error_val.wrapping_sub((scaled >> quant).wrapping_mul(j as i32 + 1));
            }
        }
    }
    out
}

/// Decode one SCE/CPE/LFE element (1 or 2 channels) into
/// per-channel samples at the config bit depth. Returns
/// the element's sample count with the channels.
fn decode_element(
    reader: &mut BitReader<'_>,
    config: &AlacConfig,
    channels: usize,
) -> Result<(usize, Vec<Vec<i32>>), String> {
    reader.skip(4)?; // element instance tag
    reader.skip(12)?; // reserved header bits
    let has_size = reader.read(1)? != 0;
    let bytes_shifted = reader.read(2)?;
    let escape = reader.read(1)? != 0;
    let samples = if has_size {
        reader.read(32)? as usize
    } else {
        config.frame_length as usize
    };
    if samples == 0 || samples > config.frame_length as usize {
        return Err(format!(
            "alac: element declares {samples} samples, frame length is {}",
            config.frame_length
        ));
    }
    let depth = config.bit_depth as u32;
    if escape {
        // Verbatim samples, interleaved, at full depth.
        let mut out = vec![vec![0i32; samples]; channels];
        for i in 0..samples {
            for channel in out.iter_mut() {
                let raw = reader.read(depth)?;
                channel[i] = sign_extend(raw as i32, depth);
            }
        }
        return Ok((samples, out));
    }
    let extra_bits = bytes_shifted * 8;
    if extra_bits >= depth {
        return Err(format!(
            "alac: element shifts out {extra_bits} bits of a {depth}-bit sample"
        ));
    }
    // Coded width: depth minus shifted-out low bytes, plus
    // one bit for a pair's matrixed difference channel.
    let bps = depth - extra_bits + channels as u32 - 1;
    if bps > 32 {
        return Err(format!(
            "alac: element coded width {bps} bits exceeds 32 \
             ({depth}-bit, {channels} channels, {bytes_shifted} bytes shifted)"
        ));
    }
    let mix_bits = reader.read(8)?;
    let mix_res = reader.read(8)? as u8 as i8 as i32;
    if channels == 2 && mix_res != 0 && mix_bits > 31 {
        return Err(format!("alac: stereo mix shift {mix_bits} out of range"));
    }
    struct Predictor {
        mode: u32,
        quant: u32,
        history_mult: u32,
        order: usize,
        coefs: Vec<i32>,
    }
    let mut predictors = Vec::with_capacity(channels);
    for _ in 0..channels {
        let mode = reader.read(4)?;
        let quant = reader.read(4)?;
        let pb_factor = reader.read(3)?;
        let order = reader.read(5)? as usize;
        // Coefficients arrive newest-first; an order-31
        // (first-order) header still carries 31 of them,
        // unused by the reconstruction.
        let mut coefs = vec![0i32; order];
        for slot in (0..order).rev() {
            coefs[slot] = reader.read(16)? as u16 as i16 as i32;
        }
        predictors.push(Predictor {
            mode,
            quant,
            history_mult: pb_factor * config.pb as u32 / 4,
            order,
            coefs,
        });
    }
    // Shifted-out low bytes, interleaved, precede the
    // residuals.
    let mut extra = vec![vec![0u32; samples]; channels];
    if extra_bits > 0 {
        for i in 0..samples {
            for channel in extra.iter_mut() {
                channel[i] = reader.read(extra_bits)?;
            }
        }
    }
    let mut out: Vec<Vec<i32>> = Vec::with_capacity(channels);
    for predictor in &mut predictors {
        let mut errors = rice_decompress(reader, config, samples, bps, predictor.history_mult)?;
        if predictor.mode != 0 {
            first_order(&mut errors, bps);
        }
        out.push(lpc_predict(
            &errors,
            predictor.order,
            &mut predictor.coefs,
            predictor.quant,
            bps,
        ));
    }
    if channels == 2 && mix_res != 0 {
        // Undo the matrixing: coded (U, V) to (L, R) with
        // R = U - ((mixRes * V) >> mixBits), L = V + R.
        let (left, right) = out.split_at_mut(1);
        for i in 0..samples {
            let u = left[0][i];
            let v = right[0][i];
            let r = u.wrapping_sub(v.wrapping_mul(mix_res) >> mix_bits);
            left[0][i] = v.wrapping_add(r);
            right[0][i] = r;
        }
    }
    if extra_bits > 0 {
        for (channel, lows) in out.iter_mut().zip(&extra) {
            for (sample, low) in channel.iter_mut().zip(lows) {
                *sample = ((*sample as u32) << extra_bits | low) as i32;
            }
        }
    }
    for channel in &mut out {
        for sample in channel.iter_mut() {
            *sample = sign_extend(*sample, depth);
        }
    }
    Ok((samples, out))
}

/// Decode one ALAC packet to per-channel samples in output
/// channel order, each of the packet's sample count.
/// `expected_samples`, when given (from the sample table),
/// must match the packet's own count. Allocations are
/// bounded by the config frame length and channel count;
/// corrupt packets are refused naming the stage.
pub(crate) fn decode_packet(
    config: &AlacConfig,
    packet: &[u8],
    expected_samples: Option<u64>,
) -> Result<Vec<Vec<i32>>, String> {
    config.validate()?;
    let channels = config.channels as usize;
    let mut reader = BitReader::new(packet);
    let mut decoded: Vec<Option<Vec<i32>>> = vec![None; channels];
    let mut coded_done = 0usize;
    let mut packet_samples: Option<usize> = None;
    let mut fillers = 0usize;
    loop {
        if coded_done == channels {
            // All channels decoded: only an END element,
            // filler elements, or zero padding may follow.
            if reader.remaining() < 3 || reader.rest_is_zero() {
                break;
            }
        } else if reader.remaining() < 3 {
            return Err(format!(
                "alac: packet ended with {coded_done} of {channels} channels decoded"
            ));
        }
        let tag = reader.read(3)?;
        match tag {
            7 => {
                // END element.
                if coded_done != channels {
                    return Err(format!(
                        "alac: END element with {coded_done} of {channels} \
                         channels decoded"
                    ));
                }
                if !reader.rest_is_zero() {
                    return Err("alac: non-zero bytes after the END element".to_string());
                }
                break;
            }
            4 => {
                // DSE: data stream element, skipped.
                fillers += 1;
                if fillers > 1024 {
                    return Err("alac: too many filler elements".to_string());
                }
                reader.skip(4)?; // instance tag
                let align = reader.read(1)? != 0;
                let mut count = reader.read(8)? as usize;
                if count == 255 {
                    count += reader.read(8)? as usize;
                }
                if align {
                    reader.align_to_byte();
                }
                reader.skip(count * 8)?;
            }
            6 => {
                // FIL: filler element, skipped.
                fillers += 1;
                if fillers > 1024 {
                    return Err("alac: too many filler elements".to_string());
                }
                let mut count = reader.read(4)? as usize;
                if count == 15 {
                    // Extension byte 0 would underflow the
                    // `15 + ext - 1` arithmetic (and encodes a
                    // non-canonical 14 that fits the nibble).
                    let ext = reader.read(8)? as usize;
                    if ext == 0 {
                        return Err("alac: FIL extension count 0".to_string());
                    }
                    count += ext - 1;
                }
                reader.skip(count * 8)?;
            }
            2 | 5 => {
                return Err(format!(
                    "alac: unsupported {} element in packet",
                    if tag == 2 { "CCE" } else { "PCE" }
                ));
            }
            0 | 1 | 3 => {
                let element_channels = if tag == 1 { 2 } else { 1 };
                if coded_done + element_channels > channels {
                    return Err(format!(
                        "alac: element for {element_channels} channels overruns \
                         the {channels}-channel config"
                    ));
                }
                let (samples, element) = decode_element(&mut reader, config, element_channels)?;
                match packet_samples {
                    None => packet_samples = Some(samples),
                    Some(first) if first != samples => {
                        return Err(format!(
                            "alac: element sample count {samples} does not \
                             match the packet's {first}"
                        ));
                    }
                    _ => {}
                }
                for (offset, channel_samples) in element.into_iter().enumerate() {
                    let output = CHANNEL_ORDER[channels][coded_done + offset];
                    if decoded[output].is_some() {
                        return Err(format!(
                            "alac: channel {output} decoded twice in one packet"
                        ));
                    }
                    decoded[output] = Some(channel_samples);
                }
                coded_done += element_channels;
            }
            _ => unreachable!("3-bit tag"),
        }
    }
    let samples = packet_samples.unwrap_or(0);
    if let Some(expected) = expected_samples {
        if samples as u64 != expected {
            return Err(format!(
                "alac: packet holds {samples} samples, sample table says {expected}"
            ));
        }
    }
    decoded
        .into_iter()
        .enumerate()
        .map(|(channel, samples)| {
            samples.ok_or_else(|| format!("alac: channel {channel} missing from packet"))
        })
        .collect()
}

// ------------------------------------------------------------------
// Decoder
// ------------------------------------------------------------------

/// ALAC-in-MP4/M4A as a [`Decoder`]: the magic cookie,
/// the sample-table frame index (exact coded sample
/// count, duration and seek position) and packet
/// synthesis are real; frames decode on demand from the
/// in-memory file image, so seek is a frame jump.
pub struct AlacDecoder {
    data: Vec<u8>,
    index: AlacFrameIndex,
    position_sample: u64,
    next_frame: usize,
    /// Interleaved f32 PCM of the current frame.
    pending: Vec<f32>,
    /// Frames already consumed from `pending`.
    pending_pos: usize,
}

impl AlacDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        let index = crate::mp4::index_alac_frames(&data).map_err(|e| match e {
            crate::mp4::Mp4Error::Invalid(m) => DecodeError::Invalid(m),
            crate::mp4::Mp4Error::Unsupported(m) => DecodeError::Unsupported(m),
            crate::mp4::Mp4Error::Io(m) => DecodeError::Invalid(m),
        })?;
        Ok(Self {
            data,
            index,
            position_sample: 0,
            next_frame: 0,
            pending: Vec::new(),
            pending_pos: 0,
        })
    }

    pub fn index(&self) -> &AlacFrameIndex {
        &self.index
    }

    pub fn config(&self) -> &AlacConfig {
        self.index.config()
    }

    /// Decode the next indexed frame into `pending`.
    /// Returns false at end of stream.
    fn fill_pending(&mut self) -> DecodeResult<bool> {
        loop {
            let Some(entry) = self.index.frames().get(self.next_frame) else {
                return Ok(false);
            };
            let entry = *entry;
            self.next_frame += 1;
            if entry.duration_samples == 0 {
                continue;
            }
            let range = entry.byte_range();
            let packet = self
                .data
                .get(range.start as usize..range.end as usize)
                .ok_or_else(|| {
                    DecodeError::Invalid(format!(
                        "alac: frame {} bytes {}..{} lie past the {}-byte file \
                         (truncated)",
                        entry.index,
                        range.start,
                        range.end,
                        self.data.len()
                    ))
                })?;
            let channels = decode_packet(self.index.config(), packet, Some(entry.duration_samples))
                .map_err(|message| {
                    let message = format!("alac frame {}: {message}", entry.index);
                    if message.contains("unsupported") {
                        DecodeError::Unsupported(message)
                    } else {
                        DecodeError::Invalid(message)
                    }
                })?;
            let depth = self.index.config().bit_depth as u32;
            let scale = 1.0 / (1i64 << (depth - 1)) as f32;
            let samples = channels.first().map_or(0, Vec::len);
            self.pending.clear();
            self.pending.reserve(samples * channels.len());
            for i in 0..samples {
                for channel in &channels {
                    self.pending.push(channel[i] as f32 * scale);
                }
            }
            self.pending_pos = 0;
            return Ok(true);
        }
    }
}

impl Decoder for AlacDecoder {
    fn codec_name(&self) -> &'static str {
        "ALAC"
    }
    fn format(&self) -> AudioFormat {
        let config = self.index.config();
        AudioFormat {
            sample_rate: config.sample_rate,
            channels: config.channels as u16,
        }
    }
    fn total_frames(&self) -> Option<u64> {
        Some(self.index.total_samples())
    }
    fn position_frames(&self) -> u64 {
        self.position_sample
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        // Seek lands on the containing frame's first sample.
        self.pending.clear();
        self.pending_pos = 0;
        if frame >= self.index.total_samples() {
            self.position_sample = self.index.total_samples();
            self.next_frame = self.index.frames().len();
        } else {
            let cue = self.index.cue_for_sample(frame);
            self.position_sample = cue.sample;
            self.next_frame = cue.frame_index;
        }
        Ok(())
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        let channels = self.index.config().channels as usize;
        let mut produced = 0usize;
        while produced < max_frames {
            let pending_frames = self.pending.len() / channels;
            if self.pending_pos >= pending_frames {
                if !self.fill_pending()? {
                    break;
                }
                continue;
            }
            let take = (pending_frames - self.pending_pos).min(max_frames - produced);
            let start = self.pending_pos * channels;
            out.extend_from_slice(&self.pending[start..start + take * channels]);
            self.pending_pos += take;
            self.position_sample += take as u64;
            produced += take;
        }
        Ok(produced)
    }
    fn decodable(&self) -> bool {
        true
    }
    fn unsupported_reason(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    /// Spec-built `ALACSpecificConfig` bytes (24), big-endian
    /// in Apple's field order.
    #[allow(clippy::too_many_arguments)]
    pub fn alac_config_bytes(
        frame_length: u32,
        bit_depth: u8,
        channels: u8,
        max_frame_bytes: u32,
        avg_bit_rate: u32,
        sample_rate: u32,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&frame_length.to_be_bytes());
        out.push(0); // compatible version
        out.push(bit_depth);
        out.push(40); // pb
        out.push(10); // mb
        out.push(14); // kb
        out.push(channels);
        out.extend_from_slice(&255u16.to_be_bytes()); // maxRun
        out.extend_from_slice(&max_frame_bytes.to_be_bytes());
        out.extend_from_slice(&avg_bit_rate.to_be_bytes());
        out.extend_from_slice(&sample_rate.to_be_bytes());
        out
    }

    /// The 24-byte `ALACChannelLayoutInfo` section for a
    /// Core Audio layout tag.
    pub fn alac_chan_section(tag: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&24u32.to_be_bytes());
        out.extend_from_slice(b"chan");
        out.extend_from_slice(&0u32.to_be_bytes()); // version/flags
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&[0; 8]); // reserved
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;

    fn stereo_24() -> Vec<u8> {
        alac_config_bytes(4096, 24, 2, 12_345, 900_000, 48_000)
    }

    #[test]
    fn bare_cookie_parses_every_field() {
        let config = AlacConfig::parse_magic_cookie(&stereo_24()).unwrap();
        assert_eq!(config.frame_length, 4096);
        assert_eq!(config.compatible_version, 0);
        assert_eq!(config.bit_depth, 24);
        assert_eq!((config.pb, config.mb, config.kb), (40, 10, 14));
        assert_eq!(config.channels, 2);
        assert_eq!(config.max_run, 255);
        assert_eq!(config.max_frame_bytes, 12_345);
        assert_eq!(config.avg_bit_rate, 900_000);
        assert_eq!(config.sample_rate, 48_000);
        assert_eq!(config.channel_layout_tag, None);
        assert_eq!(config.describe(), "24-bit, 4096 samples/frame");
    }

    #[test]
    fn cookie_wrappings_all_parse() {
        let bare = stereo_24();
        // MP4 alac box body: version/flags + config.
        let mut box_body = vec![0u8; 4];
        box_body.extend_from_slice(&bare);
        // Whole alac atom.
        let mut atom = ((8 + box_body.len()) as u32).to_be_bytes().to_vec();
        atom.extend_from_slice(b"alac");
        atom.extend_from_slice(&box_body);
        // Legacy frma + alac atom + terminator.
        let mut legacy = 12u32.to_be_bytes().to_vec();
        legacy.extend_from_slice(b"frma");
        legacy.extend_from_slice(b"alac");
        legacy.extend_from_slice(&atom);
        legacy.extend_from_slice(&[0, 0, 0, 8, 0, 0, 0, 0]);
        for cookie in [&bare, &box_body, &atom, &legacy] {
            let config = AlacConfig::parse_magic_cookie(cookie).unwrap();
            assert_eq!(config.sample_rate, 48_000);
            assert_eq!(config.channels, 2);
        }
        // A frma naming another format is refused.
        let mut wrong = legacy.clone();
        wrong[8..12].copy_from_slice(b"mp4a");
        assert!(AlacConfig::parse_magic_cookie(&wrong)
            .unwrap_err()
            .contains("frma"));
    }

    #[test]
    fn chan_section_carries_layout_tag() {
        let mut cookie = alac_config_bytes(4096, 16, 6, 0, 0, 44_100);
        cookie.extend(alac_chan_section((124 << 16) | 6));
        let config = AlacConfig::parse_magic_cookie(&cookie).unwrap();
        assert_eq!(config.channel_layout_tag, Some((124 << 16) | 6));
        assert_eq!(config.channel_layout_label(), Some("MPEG 5.1 D"));
        assert!(config.describe().contains("MPEG 5.1 D layout"));
        // Unknown tag: raw value kept, no invented label.
        let mut cookie = alac_config_bytes(4096, 16, 2, 0, 0, 44_100);
        cookie.extend(alac_chan_section((999 << 16) | 2));
        let config = AlacConfig::parse_magic_cookie(&cookie).unwrap();
        assert_eq!(config.channel_layout_label(), None);
    }

    #[test]
    fn invalid_cookies_are_refused() {
        assert!(AlacConfig::parse_magic_cookie(&stereo_24()[..23])
            .unwrap_err()
            .contains("needs 24"));
        let mut bad = stereo_24();
        bad[4] = 1; // compatible version
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("compatible version"));
        let mut bad = stereo_24();
        bad[5] = 12; // bit depth
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("bit depth"));
        let mut bad = stereo_24();
        bad[9] = 0; // channels
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("channel count"));
        let mut bad = stereo_24();
        bad[..4].copy_from_slice(&0u32.to_be_bytes()); // frame length
                                                       // A zero first word reads as the box-body prefix, so
                                                       // the remaining 20 bytes are too short for a config.
        assert!(AlacConfig::parse_magic_cookie(&bad).is_err());
        let mut bad = stereo_24();
        bad[20..24].copy_from_slice(&0u32.to_be_bytes()); // sample rate
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("sample rate"));
        let mut bad = stereo_24();
        bad.extend_from_slice(&[1, 2, 3]); // trailing junk
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("trailing"));
    }

    #[test]
    fn cookie_layout_and_wrapper_mismatches_are_refused() {
        // chan tag describing a different channel count than
        // the config must not be claimed as the layout.
        let mut cookie = alac_config_bytes(4096, 16, 2, 0, 0, 44_100);
        cookie.extend(alac_chan_section((124 << 16) | 6));
        assert!(AlacConfig::parse_magic_cookie(&cookie)
            .unwrap_err()
            .contains("channel"));
        // chan version/flags and reserved words must be zero.
        let mut cookie = alac_config_bytes(4096, 16, 2, 0, 0, 44_100);
        let mut chan = alac_chan_section((101 << 16) | 2);
        chan[8] = 1;
        cookie.extend(chan);
        assert!(AlacConfig::parse_magic_cookie(&cookie).is_err());
        let mut cookie = alac_config_bytes(4096, 16, 2, 0, 0, 44_100);
        let mut chan = alac_chan_section((101 << 16) | 2);
        chan[23] = 1;
        cookie.extend(chan);
        assert!(AlacConfig::parse_magic_cookie(&cookie).is_err());
        // Trailing junk after a whole alac atom is not part
        // of the cookie and must not be silently dropped.
        let bare = stereo_24();
        let mut atom = ((12 + bare.len()) as u32).to_be_bytes().to_vec();
        atom.extend_from_slice(b"alac");
        atom.extend_from_slice(&[0; 4]);
        atom.extend_from_slice(&bare);
        atom.extend_from_slice(b"junk");
        assert!(AlacConfig::parse_magic_cookie(&atom)
            .unwrap_err()
            .contains("trailing"));
        // Non-zero version/flags inside the alac atom.
        let mut atom = ((12 + bare.len()) as u32).to_be_bytes().to_vec();
        atom.extend_from_slice(b"alac");
        atom.extend_from_slice(&[0, 0, 0, 1]);
        atom.extend_from_slice(&bare);
        assert!(AlacConfig::parse_magic_cookie(&atom).is_err());
        // frma atom must declare its real size (12).
        let mut legacy = 99u32.to_be_bytes().to_vec();
        legacy.extend_from_slice(b"frma");
        legacy.extend_from_slice(b"alac");
        let mut atom = ((12 + bare.len()) as u32).to_be_bytes().to_vec();
        atom.extend_from_slice(b"alac");
        atom.extend_from_slice(&[0; 4]);
        atom.extend_from_slice(&bare);
        legacy.extend_from_slice(&atom);
        assert!(AlacConfig::parse_magic_cookie(&legacy)
            .unwrap_err()
            .contains("frma"));
        // kb = 0 makes Rice decoding impossible; an absurd
        // sample rate makes every duration a lie.
        let mut bad = stereo_24();
        bad[8] = 0;
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("kb"));
        let mut bad = stereo_24();
        bad[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(AlacConfig::parse_magic_cookie(&bad)
            .unwrap_err()
            .contains("sample rate"));
    }

    // ---- synthesis: ffmpeg fixtures ----
    //
    // Provenance: generated 2026-12-16 on the VM with
    // ffmpeg 8.1.2 (`ffmpeg -i in.wav -c:a alac out.m4a`)
    // from deterministic sine PCM (stereo 16-bit 8 kHz
    // 5000 frames, mono 24-bit 11025 Hz 4500 frames,
    // 5.1 16-bit 8 kHz 700 frames, stereo 16-bit silence
    // with two impulses 4096 frames). The hashes below
    // are FNV-1a 64 over the original interleaved samples
    // as little-endian i32; ffmpeg's own decode of each
    // fixture was verified sample-identical to the input
    // before pinning, so a hash match here is an
    // end-to-end lossless check against an independent
    // encoder/decoder, not against this code.

    fn fnv1a_i32(samples: &[i32]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for sample in samples {
            for byte in sample.to_le_bytes() {
                hash ^= byte as u64;
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        hash
    }

    fn decode_all_i32(bytes: &[u8]) -> (AlacDecoder, Vec<i32>) {
        let mut decoder = AlacDecoder::new(bytes.to_vec()).unwrap();
        assert!(decoder.decodable());
        assert_eq!(decoder.unsupported_reason(), None);
        let depth = decoder.config().bit_depth as u32;
        let scale = (1i64 << (depth - 1)) as f32;
        let mut pcm = Vec::new();
        let mut out = Vec::new();
        loop {
            out.clear();
            // Odd chunk size crosses frame boundaries.
            let got = decoder.read_frames(&mut out, 999).unwrap();
            if got == 0 {
                break;
            }
            pcm.extend(out.iter().map(|s| (s * scale).round() as i32));
        }
        (decoder, pcm)
    }

    #[test]
    fn ffmpeg_fixtures_decode_losslessly() {
        let cases: &[(&[u8], u64, usize, i32, i32)] = &[
            (
                include_bytes!("../tests/fixtures/alac-stereo16-ffmpeg.m4a"),
                0x0abd_cc5a_f25e_d94e,
                5000,
                0,
                8942,
            ),
            (
                include_bytes!("../tests/fixtures/alac-mono24-ffmpeg.m4a"),
                0xa896_980e_9f04_33fb,
                4500,
                0,
                581_110,
            ),
            (
                include_bytes!("../tests/fixtures/alac-5_1-16-ffmpeg.m4a"),
                0x9ffe_485c_53c2_fbf5,
                700,
                0,
                4628,
            ),
            (
                include_bytes!("../tests/fixtures/alac-zero16-ffmpeg.m4a"),
                0xe620_60eb_57f6_8510,
                4096,
                0,
                0,
            ),
        ];
        for (bytes, hash, frames, first, second) in cases {
            let (decoder, pcm) = decode_all_i32(bytes);
            assert_eq!(decoder.total_frames(), Some(*frames as u64));
            assert_eq!(decoder.position_frames(), *frames as u64);
            assert_eq!(pcm.len(), frames * decoder.config().channels as usize);
            assert_eq!(fnv1a_i32(&pcm), *hash);
            assert_eq!((pcm[0], pcm[1]), (*first, *second));
        }
        // The zero-run fixture really is silence plus the
        // two impulses, at their exact positions.
        let (_, pcm) = decode_all_i32(include_bytes!("../tests/fixtures/alac-zero16-ffmpeg.m4a"));
        assert_eq!(pcm[2000 * 2], 1000);
        assert_eq!(pcm[3000 * 2 + 1], -500);
        assert_eq!(pcm.iter().filter(|&&s| s != 0).count(), 2);
    }

    #[test]
    fn seek_lands_on_frame_and_reads_exact_slice() {
        let bytes = include_bytes!("../tests/fixtures/alac-stereo16-ffmpeg.m4a");
        let (_, whole) = decode_all_i32(bytes);
        let mut decoder = AlacDecoder::new(bytes.to_vec()).unwrap();
        decoder.seek_frame(4096 + 17).unwrap();
        assert_eq!(decoder.position_frames(), 4096);
        let mut out = Vec::new();
        assert_eq!(decoder.read_frames(&mut out, 10).unwrap(), 10);
        let slice: Vec<i32> = out.iter().map(|s| (s * 32768.0).round() as i32).collect();
        assert_eq!(slice, whole[4096 * 2..4096 * 2 + 20]);
        decoder.seek_frame(u64::MAX).unwrap();
        assert_eq!(decoder.position_frames(), 5000);
        assert_eq!(decoder.read_frames(&mut out, 10).unwrap(), 0);
    }

    // ---- synthesis: hand-built exact vectors ----
    //
    // ffmpeg's encoder writes mixRes 0, so matrixing,
    // verbatim elements, non-zero predictor modes,
    // order 31 and 20-bit shifted bytes are covered by
    // packets built bit by bit here from the spec, with
    // expected samples derived by hand in each test. The
    // Rice writer below mirrors the spec's scalar code;
    // that code itself is fixture-verified above.

    struct BitWriter {
        bits: Vec<bool>,
    }
    impl BitWriter {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }
        fn write(&mut self, value: u32, count: u32) {
            for shift in (0..count).rev() {
                self.bits.push((value >> shift) & 1 != 0);
            }
        }
        fn align(&mut self) {
            while !self.bits.len().is_multiple_of(8) {
                self.bits.push(false);
            }
        }
        fn bytes(mut self) -> Vec<u8> {
            self.align();
            self.bits
                .chunks(8)
                .map(|chunk| {
                    chunk.iter().fold(0u8, |acc, &bit| (acc << 1) | bit as u8) << (8 - chunk.len())
                })
                .collect()
        }
    }

    fn write_scalar(writer: &mut BitWriter, coded: u32, k: u32, bps: u32) {
        let divisor = if k == 1 { 1 } else { (1u32 << k) - 1 };
        let quotient = coded / divisor;
        let remainder = coded % divisor;
        if quotient > 8 {
            writer.write(0x1ff, 9);
            writer.write(coded, bps);
            return;
        }
        for _ in 0..quotient {
            writer.write(1, 1);
        }
        writer.write(0, 1);
        if k > 1 {
            if remainder > 0 {
                writer.write(remainder + 1, k);
            } else {
                writer.write(0, k - 1);
            }
        }
    }

    /// Rice-encode residuals; the vectors keep history
    /// high after the first sample so no zero run is
    /// signalled (zero runs are fixture-covered).
    fn write_residuals(
        writer: &mut BitWriter,
        config: &AlacConfig,
        residuals: &[i32],
        bps: u32,
        history_mult: u32,
    ) {
        let mut history = config.mb as u32;
        for (i, &residual) in residuals.iter().enumerate() {
            let coded = if residual >= 0 {
                residual as u32 * 2
            } else {
                (-residual) as u32 * 2 - 1
            };
            let k = (31 - ((history >> 9) + 3).leading_zeros()).min(config.kb as u32);
            write_scalar(writer, coded, k, bps);
            if coded > 0xffff {
                history = 0xffff;
            } else {
                history = history + coded * history_mult - ((history * history_mult) >> 9);
            }
            assert!(
                history >= 128 || i + 1 == residuals.len(),
                "vector would signal a zero run"
            );
        }
    }

    fn element_header(
        writer: &mut BitWriter,
        tag: u32,
        bytes_shifted: u32,
        escape: bool,
        samples: u32,
    ) {
        writer.write(tag, 3);
        writer.write(0, 4); // instance
        writer.write(0, 12); // reserved
        writer.write(1, 1); // has size
        writer.write(bytes_shifted, 2);
        writer.write(escape as u32, 1);
        writer.write(samples, 32);
    }

    fn predictor_header(writer: &mut BitWriter, mode: u32, quant: u32, order: u32) {
        writer.write(mode, 4);
        writer.write(quant, 4);
        writer.write(4, 3); // pbFactor: history mult = pb
        writer.write(order, 5);
        for _ in 0..order {
            writer.write(0, 16); // coefficients
        }
    }

    fn make_config(frame_length: u32, depth: u8, channels: u8) -> AlacConfig {
        AlacConfig::parse_magic_cookie(&alac_config_bytes(
            frame_length,
            depth,
            channels,
            0,
            0,
            8000,
        ))
        .unwrap()
    }

    #[test]
    fn stereo_matrixing_exact_vector() {
        // Desired L/R; mixBits 2, mixRes 1 codes
        // V = L - R and U = R + (V >> 2), order-0
        // predictors pass U/V through as residuals.
        let left = [1000, 1200, 900, 1500];
        let right = [800, 700, 1100, 600];
        let v: Vec<i32> = left.iter().zip(&right).map(|(l, r)| l - r).collect();
        let u: Vec<i32> = right.iter().zip(&v).map(|(r, v)| r + (v >> 2)).collect();
        assert_eq!(u, [850, 825, 1050, 825]);
        let config = make_config(4, 16, 2);
        let mut writer = BitWriter::new();
        element_header(&mut writer, 1, 0, false, 4); // CPE
        writer.write(2, 8); // mixBits
        writer.write(1, 8); // mixRes
        predictor_header(&mut writer, 0, 9, 0);
        predictor_header(&mut writer, 0, 9, 0);
        write_residuals(&mut writer, &config, &u, 17, 40);
        write_residuals(&mut writer, &config, &v, 17, 40);
        writer.write(7, 3); // END
        let channels = decode_packet(&config, &writer.bytes(), Some(4)).unwrap();
        assert_eq!(channels, vec![left.to_vec(), right.to_vec()]);
    }

    #[test]
    fn verbatim_dse_fil_exact_vector() {
        let config = make_config(3, 32, 1);
        let mut writer = BitWriter::new();
        writer.write(6, 3); // FIL
        writer.write(1, 4); // one filler byte
        writer.write(0xa5, 8);
        writer.write(4, 3); // DSE
        writer.write(0, 4); // instance
        writer.write(1, 1); // byte-align flag
        writer.write(2, 8); // two data bytes
        writer.align();
        writer.write(0x1122, 16);
        element_header(&mut writer, 0, 0, true, 3); // SCE escape
        for sample in [0i32, -1, i32::MAX] {
            writer.write(sample as u32, 32);
        }
        writer.write(7, 3); // END
        let channels = decode_packet(&config, &writer.bytes(), Some(3)).unwrap();
        assert_eq!(channels, vec![vec![0, -1, i32::MAX]]);
    }

    #[test]
    fn mode_and_order31_exact_vector() {
        // Non-zero mode adds a first-order pass before
        // the order-31 first-order predictor, so the
        // residuals are the second difference of the
        // output [1000, 1010, 990, 1030]:
        // first difference [1000, 10, -20, 40], again
        // [1000, -990, -30, 60]. The first residual is
        // scaled up by the history assertion in
        // write_residuals only through its coded size.
        let config = make_config(4, 16, 1);
        let mut writer = BitWriter::new();
        element_header(&mut writer, 0, 0, false, 4);
        writer.write(0, 8); // mixBits
        writer.write(0, 8); // mixRes
        predictor_header(&mut writer, 1, 9, 31);
        write_residuals(&mut writer, &config, &[1000, -990, -30, 60], 16, 40);
        writer.write(7, 3);
        let channels = decode_packet(&config, &writer.bytes(), Some(4)).unwrap();
        assert_eq!(channels, vec![vec![1000, 1010, 990, 1030]]);
    }

    #[test]
    fn shifted_low_bytes_20bit_exact_vector() {
        let config = make_config(3, 20, 1);
        let mut writer = BitWriter::new();
        element_header(&mut writer, 0, 1, false, 3);
        writer.write(0, 8);
        writer.write(0, 8);
        predictor_header(&mut writer, 0, 9, 0);
        for low in [0xabu32, 0x00, 0xff] {
            writer.write(low, 8);
        }
        write_residuals(&mut writer, &config, &[1000, -1000, 2000], 12, 40);
        writer.write(7, 3);
        let channels = decode_packet(&config, &writer.bytes(), Some(3)).unwrap();
        assert_eq!(
            channels,
            vec![vec![(1000 << 8) | 0xab, -1000 << 8, (2000 << 8) | 0xff]]
        );
    }

    #[test]
    fn shifted_low_bytes_32bit_stereo_exact_vector() {
        // 32-bit stereo, two bytes shifted out per
        // channel: coded width 32 - 16 + 1 = 17 bits,
        // mixRes 0, order-0 predictors.
        let config = make_config(2, 32, 2);
        let mut writer = BitWriter::new();
        element_header(&mut writer, 1, 2, false, 2);
        writer.write(0, 8);
        writer.write(0, 8);
        predictor_header(&mut writer, 0, 9, 0);
        predictor_header(&mut writer, 0, 9, 0);
        // Low bytes interleaved per sample.
        for low in [0x1234u32, 0xabcd, 0x0001, 0xffff] {
            writer.write(low, 16);
        }
        write_residuals(&mut writer, &config, &[1000, -2000], 17, 40);
        write_residuals(&mut writer, &config, &[3000, 4000], 17, 40);
        writer.write(7, 3);
        let channels = decode_packet(&config, &writer.bytes(), Some(2)).unwrap();
        assert_eq!(
            channels,
            vec![
                vec![(1000 << 16) | 0x1234, (-2000 << 16) | 0x0001],
                vec![(3000 << 16) | 0xabcd, (4000 << 16) | 0xffff],
            ]
        );
    }

    #[test]
    fn rice_scalar_and_lpc_exact_vectors() {
        // k=2, coded 7 = quotient 2, remainder 1:
        // unary 110, remainder+1 = 10b in 2 bits.
        let mut reader = BitReader::new(&[0b1101_0000]);
        assert_eq!(decode_scalar(&mut reader, 2, 16).unwrap(), 7);
        // k=2, coded 3 = quotient 1, remainder 0:
        // unary 10, one zero bit, next bit untouched.
        let mut reader = BitReader::new(&[0b1001_0000]);
        assert_eq!(decode_scalar(&mut reader, 2, 16).unwrap(), 3);
        assert_eq!(reader.read(1).unwrap(), 1);
        // Escape: nine ones, then the raw 16-bit value.
        let mut writer = BitWriter::new();
        writer.write(0x1ff, 9);
        writer.write(0xbeef, 16);
        let bytes = writer.bytes();
        let mut reader = BitReader::new(&bytes);
        assert_eq!(decode_scalar(&mut reader, 5, 16).unwrap(), 0xbeef);
        // LPC order 1, coefficient 256, quant 8:
        // warm-up 100, 110; prediction for the third is
        // 100 + ((110-100)*256 + 128) >> 8 = 110, plus
        // residual -5 gives 105.
        let mut coefs = vec![256];
        assert_eq!(
            lpc_predict(&[100, 10, -5], 1, &mut coefs, 8, 16),
            vec![100, 110, 105]
        );
    }

    #[test]
    fn corrupt_packets_refused_by_name() {
        let config = make_config(4, 16, 2);
        // CCE and PCE elements are named, not decoded.
        for (tag, name) in [(2, "CCE"), (5, "PCE")] {
            let mut writer = BitWriter::new();
            writer.write(tag, 3);
            writer.write(0, 29);
            let error = decode_packet(&config, &writer.bytes(), None).unwrap_err();
            assert!(error.contains(name), "{error}");
            assert!(error.contains("unsupported"), "{error}");
        }
        // END before any channel.
        let error = decode_packet(&config, &[0b1110_0000], None).unwrap_err();
        assert!(error.contains("END"), "{error}");
        // Sample count past the frame length.
        let mut writer = BitWriter::new();
        element_header(&mut writer, 1, 0, false, 5);
        let error = decode_packet(&config, &writer.bytes(), None).unwrap_err();
        assert!(error.contains("frame length"), "{error}");
        // Zero-run overrun: a zero residual collapses the
        // history, then a run longer than the frame.
        let mono = make_config(4, 16, 1);
        let mut writer = BitWriter::new();
        element_header(&mut writer, 0, 0, false, 4);
        writer.write(0, 8);
        writer.write(0, 8);
        predictor_header(&mut writer, 0, 9, 0);
        // Residual 0 at k=1 (history 10): unary terminator.
        write_scalar(&mut writer, 0, 1, 16);
        // Run parameter k=4 (history still 10): block 100.
        write_scalar(&mut writer, 100, 4, 16);
        let error = decode_packet(&mono, &writer.bytes(), None).unwrap_err();
        assert!(error.contains("zero-run"), "{error}");
        // kb = 0 in the cookie refuses compressed packets.
        let mut bad = make_config(4, 16, 1);
        bad.kb = 0;
        let mut writer = BitWriter::new();
        element_header(&mut writer, 0, 0, false, 4);
        writer.write(0, 8);
        writer.write(0, 8);
        predictor_header(&mut writer, 0, 9, 0);
        let error = decode_packet(&bad, &writer.bytes(), None).unwrap_err();
        assert!(error.contains("kb"), "{error}");
    }

    #[test]
    fn truncation_and_mutation_sweep_never_panics() {
        let bytes = include_bytes!("../tests/fixtures/alac-stereo16-ffmpeg.m4a");
        // Whole-file truncations: open/read may fail with
        // a named error, never panic or loop.
        for cut in (0..bytes.len()).step_by(97) {
            if let Ok(mut decoder) = AlacDecoder::new(bytes[..cut].to_vec()) {
                let mut out = Vec::new();
                for _ in 0..8 {
                    match decoder.read_frames(&mut out, 4096) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => out.clear(),
                    }
                }
            }
        }
        // Packet truncations and single-byte mutations:
        // Ok only with the exact frame shape.
        let decoder = AlacDecoder::new(bytes.to_vec()).unwrap();
        let entry = decoder.index().frames()[0];
        let packet = &bytes[entry.offset as usize..(entry.offset + entry.size as u64) as usize];
        let config = *decoder.config();
        for cut in (0..packet.len()).step_by(29) {
            if let Ok(channels) = decode_packet(&config, &packet[..cut], Some(4096)) {
                assert_eq!(channels.len(), 2);
                assert!(channels.iter().all(|c| c.len() == 4096));
            }
        }
        for at in (0..packet.len()).step_by(29) {
            for flip in [0x01u8, 0xff] {
                let mut mutated = packet.to_vec();
                mutated[at] ^= flip;
                if let Ok(channels) = decode_packet(&config, &mutated, Some(4096)) {
                    assert_eq!(channels.len(), 2);
                    assert!(channels.iter().all(|c| c.len() == 4096));
                }
            }
        }
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_fil_zero_extension_rejected_not_underflow() {
        let config = AlacConfig::parse_magic_cookie(&test_fixtures::alac_config_bytes(
            4096, 16, 1, 0, 0, 44100,
        ))
        .unwrap();
        // FIL tag 110, count 1111, extension byte 0x00.
        assert!(decode_packet(&config, &[0xDE, 0x00], None).is_err());
    }
}
