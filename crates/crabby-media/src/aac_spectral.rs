//! AAC spectral decoding: `raw_data_block` element parsing,
//! `ics_info`, section data, scalefactor data and Huffman
//! spectral data (ISO/IEC 14496-3 §4.6.2 syntax, §4.6.3
//! inverse quantization, §4.6.8 Huffman coding), producing
//! per-channel quantized coefficients and the dequantized
//! spectrum that [`crate::aac_synth::AacFilterbank`] consumes.
//! Normative numbers (codebooks, scalefactor bands) live in
//! [`crate::aac_tables`].
//!
//! What is real here: single/channel-pair/LFE elements, fill
//! and data-stream element skipping, window sequence/shape,
//! max_sfb and short-window grouping, section codebooks with
//! run-length section lengths, differentially coded
//! scalefactors (including the noise-energy and intensity-
//! position accumulators, so parsing stays bit-exact when
//! those tools are present), all eleven spectral Huffman
//! codebooks with sign bits and the codebook-11 escape,
//! pulse data, mid/side stereo, intensity stereo,
//! perceptual noise substitution and TNS filtering, all
//! applied in the dequantized domain (in that order: M/S, PNS,
//! intensity, TNS), so the spectrum returned is the
//! finished spectrum the filterbank consumes. Tools present
//! in a block are reported in [`AacRawDataBlock::tools`].
//! PNS noise comes from a deterministic LCG carried in
//! [`AacToolsState`] (the standard leaves the generator to
//! the decoder; each band is scaled to exactly the coded
//! energy `2^(noise_nrg/2)` in spec units).
//! SBR extension payloads in fill elements are fully
//! decoded (header/grid, band tables, envelope/noise
//! Huffman data; see [`crate::aac_sbr`]) and attached to
//! the block as [`crate::aac_sbr::SbrDecoded`], with the
//! effective header and previous-frame envelope/noise
//! values carried in [`AacToolsState`] so headerless and
//! time-delta payloads decode across frames. Applying
//! them (HF generation at twice the core rate) is the
//! streaming decoder's job; a malformed SBR payload does
//! not sink the LC core — it is recorded in
//! [`AacRawDataBlock::sbr_error`] and the block decodes
//! without band replication for that frame.
//!
//! Program config elements are parsed and exposed on the
//! block (layout, mixdown flags, comment); they carry no
//! audio. What is not: coupling channel elements,
//! AAC Main prediction, LTP data, SSR gain control
//! and error-resilient (ER) syntax are rejected with an
//! honest `Unsupported`, never silently misparsed. The
//! 960/120-sample frame lengths are likewise not handled
//! (1024/128 only, matching [`crate::aac_synth`]).

use crate::aac::AacProfile;
use crate::aac_synth::{aac_inverse_quantize, AacWindowSequence, AacWindowShape};
use crate::aac_tables;
use crate::decoder::{DecodeError, DecodeResult};

/// Band type / section codebook values above the spectral
/// codebooks (ISO/IEC 14496-3 table 4.46).
pub const SECT_CB_NOISE: u8 = 13;
pub const SECT_CB_INTENSITY2: u8 = 14;
pub const SECT_CB_INTENSITY: u8 = 15;

/// Coding tools present in a channel/block. All three are
/// applied before the spectrum is returned; the flags are a
/// census for status text and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AacTools {
    /// Temporal noise shaping filters present and run.
    pub tns: bool,
    /// Perceptual noise substitution bands present and filled.
    pub pns: bool,
    /// Intensity-stereo bands present and reconstructed.
    pub intensity: bool,
    /// SBR extension data present (HE-AAC). The payload is
    /// fully decoded and attached to the block; the core
    /// spectrum itself is still half-rate bandwidth — HF
    /// reconstruction happens after the filterbank, in the
    /// streaming decoder.
    pub sbr: bool,
}

/// Back-compat name from when these tools were parsed only.
pub type AacUnappliedTools = AacTools;

/// Cross-frame tool state: the PNS noise generator plus
/// the SBR header in force and previous-frame SBR
/// envelope/noise values (the reference for headerless
/// payloads and time-delta coding). A streaming decoder
/// keeps one of these for the stream so noise does not
/// repeat every frame and SBR state carries across
/// frames; seeking resets it (the noise sequence after a
/// seek therefore differs from continuous playback, which
/// the standard permits — the generator is
/// decoder-chosen; SBR likewise re-primes from the next
/// header-carrying payload).
#[derive(Clone, Debug)]
pub struct AacToolsState {
    pns_seed: u32,
    sbr_header: Option<crate::aac_sbr::SbrHeader>,
    sbr_prev: Vec<Option<crate::aac_sbr::SbrPrevChannel>>,
    ps_prev: Option<crate::aac_ps::PsPrevState>,
}

impl Default for AacToolsState {
    fn default() -> Self {
        Self::new()
    }
}

impl AacToolsState {
    pub fn new() -> Self {
        Self {
            pns_seed: 0,
            sbr_header: None,
            sbr_prev: Vec::new(),
            ps_prev: None,
        }
    }
    pub fn reset(&mut self) {
        self.pns_seed = 0;
        self.sbr_header = None;
        self.sbr_prev.clear();
        self.ps_prev = None;
    }
    /// SBR header currently in force, when one has been
    /// seen in this stream.
    pub fn sbr_header(&self) -> Option<crate::aac_sbr::SbrHeader> {
        self.sbr_header
    }
    /// Parametric Stereo state currently in force, when
    /// a PS element has been decoded in this stream.
    pub fn ps_prev(&self) -> Option<&crate::aac_ps::PsPrevState> {
        self.ps_prev.as_ref()
    }
    /// Next noise sample in [-1, 1): a Numerical-Recipes
    /// style LCG (constants are the classic 1664525 /
    /// 1013904223 pair), advanced once per coefficient.
    fn next_noise(&mut self) -> f32 {
        self.pns_seed = self
            .pns_seed
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        (self.pns_seed >> 8) as f32 / (1u32 << 23) as f32 - 1.0
    }
}

impl AacTools {
    pub fn any(&self) -> bool {
        self.tns || self.pns || self.intensity || self.sbr
    }
    /// Human-readable list for status/error text.
    pub fn describe(&self) -> String {
        let mut names = Vec::new();
        if self.tns {
            names.push("TNS filtering");
        }
        if self.pns {
            names.push("PNS noise generation");
        }
        if self.intensity {
            names.push("intensity stereo");
        }
        if self.sbr {
            names.push("SBR high-band reconstruction");
        }
        names.join(", ")
    }
    fn merge(&mut self, other: AacTools) {
        self.tns |= other.tns;
        self.pns |= other.pns;
        self.intensity |= other.intensity;
        self.sbr |= other.sbr;
    }
}

/// Parsed `ics_info` plus derived grouping/band layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AacIcsInfo {
    pub window_sequence: AacWindowSequence,
    pub window_shape: AacWindowShape,
    pub max_sfb: usize,
    /// Windows per group (1 group of 1 for long windows).
    pub window_group_length: Vec<usize>,
    /// Scalefactor band offsets within one window (long:
    /// 0..=1024 domain, short: 0..=128), `num_swb + 1` entries.
    pub swb_offsets: &'static [u16],
    pub num_swb: usize,
}

impl AacIcsInfo {
    pub fn is_eight_short(&self) -> bool {
        self.window_sequence.is_eight_short()
    }
    pub fn num_window_groups(&self) -> usize {
        self.window_group_length.len()
    }
    /// First window index of group `g`.
    fn group_first_window(&self, g: usize) -> usize {
        self.window_group_length[..g].iter().sum()
    }
}

/// One parsed TNS filter (ISO/IEC 14496-3 table 4.48
/// `tns_data()`), applied to the spectrum by
/// [`decode_raw_data_block`] (see module docs). `coef` holds
/// the transmitted reflection-coefficient indices (each
/// `coef_res + 3 - coef_compress` bits in the stream).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AacTnsFilter {
    /// Filter region length in scalefactor bands, counted
    /// down from the top of the band table (see
    /// [`aac_tns_max_bands`] for the clipping applied).
    pub length: u8,
    /// Filter order as signalled; application clamps it to
    /// [`aac_tns_max_order`].
    pub order: u8,
    /// Filtering direction: false = upward (low to high
    /// spectral lines), true = downward.
    pub direction: bool,
    /// The window's `coef_res`: false = 3-bit coefficient
    /// resolution, true = 4-bit.
    pub coef_res: bool,
    /// True when each coefficient was sent with its top bit
    /// dropped (`coef_res + 2` bits instead of `coef_res + 3`).
    pub coef_compress: bool,
    /// Raw coefficient codewords, `order` entries, each the
    /// unsigned bit pattern of a signed value of
    /// `coef_res + 3 - coef_compress` bits. Decode them with
    /// [`aac_tns_reflection_coefficients`].
    pub coef: Vec<u8>,
}

/// One channel of a decoded raw data block.
#[derive(Clone, Debug)]
pub struct AacChannel {
    pub ics: AacIcsInfo,
    pub global_gain: u8,
    /// Section codebook per [group][sfb], `max_sfb` entries
    /// per group.
    pub sect_cb: Vec<Vec<u8>>,
    /// Absolute scalefactor (or noise energy / intensity
    /// position for those band types) per [group][sfb].
    pub scalefactors: Vec<Vec<i32>>,
    /// Quantized spectral coefficients, 1024, in window order
    /// (eight-short blocks de-grouped to window-major).
    /// Pulse data has been applied.
    pub quantized: [i32; 1024],
    /// Scalefactor governing each coefficient (0 where the
    /// band carries no spectral data).
    pub coeff_scalefactor: [i32; 1024],
    /// Dequantized spectrum ready for the filterbank, with
    /// mid/side stereo and TNS filtering already applied
    /// where signalled (in that spec order).
    pub spectrum: [f32; 1024],
    /// TNS filters per window (empty when absent). They have
    /// been applied to `spectrum`; kept for inspection.
    pub tns_filters: Vec<Vec<AacTnsFilter>>,
    /// True when at least one TNS filter actually ran over
    /// at least one spectral line of this channel (a filter
    /// whose region clips to empty, or with order 0, does
    /// not count). `tools.tns` is the coarser census flag
    /// (filters present).
    pub tns_applied: bool,
    pub tools: AacTools,
}

/// Syntactic element kind in a `raw_data_block`, for the
/// elements this parser walks. Coupling (CCE) elements are
/// rejected before a span is recorded, so they have no
/// variant here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AacElementKind {
    SingleChannel,
    ChannelPair,
    Lfe,
    DataStream,
    Fill,
    ProgramConfig,
}

/// One element reference inside a program config element:
/// whether it is a channel pair and its instance tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AacPceElement {
    pub is_cpe: bool,
    pub tag: u8,
}

/// Parsed `program_config_element` (ISO/IEC 14496-3
/// table 4.4): the in-stream channel layout declaration
/// used when the transport signals channel configuration
/// 0. It carries no audio; decoders use it to name/order
/// the channel elements that follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AacProgramConfig {
    pub tag: u8,
    pub profile: u8,
    pub sampling_frequency_index: u8,
    pub front: Vec<AacPceElement>,
    pub side: Vec<AacPceElement>,
    pub back: Vec<AacPceElement>,
    pub lfe_tags: Vec<u8>,
    pub assoc_data_tags: Vec<u8>,
    /// (independently-switched flag, tag) per valid CCE.
    pub coupling: Vec<(bool, u8)>,
    pub mono_mixdown_element: Option<u8>,
    pub stereo_mixdown_element: Option<u8>,
    /// (matrix_mixdown_idx, pseudo_surround_enable)
    pub matrix_mixdown: Option<(u8, bool)>,
    pub comment: Vec<u8>,
}

impl AacProgramConfig {
    /// Total audio channels the layout declares (CPE = 2).
    pub fn channel_count(&self) -> usize {
        let pairs = self.front.iter().chain(&self.side).chain(&self.back);
        pairs.map(|e| if e.is_cpe { 2 } else { 1 }).sum::<usize>() + self.lfe_tags.len()
    }
    /// Human layout, e.g. `front CPE, back SCE, LFE`.
    pub fn layout_label(&self) -> String {
        let mut parts = Vec::new();
        for (name, els) in [
            ("front", &self.front),
            ("side", &self.side),
            ("back", &self.back),
        ] {
            for e in els {
                parts.push(format!("{name} {}", if e.is_cpe { "CPE" } else { "SCE" }));
            }
        }
        for _ in &self.lfe_tags {
            parts.push("LFE".into());
        }
        if parts.is_empty() {
            "empty PCE layout".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Scan a raw data block's leading program config element
/// without decoding audio. PCE is defined to precede the
/// channel elements it describes; `None` when the block does
/// not start with a well-formed PCE.
pub fn scan_program_config(payload: &[u8]) -> Option<AacProgramConfig> {
    let mut bits = Bits::new(payload);
    if bits.get(3).ok()? != 5 {
        return None;
    }
    parse_program_config(&mut bits).ok()
}

/// Bit span of one syntactic element inside a raw data
/// block. `content_start_bit` is the first bit after the
/// 3-bit `id_syn_ele` (the element instance tag for channel
/// elements); `content_end_bit` is one past the element's
/// last bit. These spans are what ADTS CRC verification
/// feeds on: the protected region is defined per element
/// (first 192 bits of SCE/CPE/CCE/LFE, first 128 bits of a
/// CPE's second ICS, all of PCE/DSE, `id_syn_ele` excluded),
/// so element boundaries must survive parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AacElementSpan {
    pub kind: AacElementKind,
    pub content_start_bit: usize,
    pub content_end_bit: usize,
    /// Channel-pair only: bit offset where the second
    /// `individual_channel_stream` (its `global_gain`)
    /// starts, for the extra 128 protected bits.
    pub second_ics_start_bit: Option<usize>,
}

/// A decoded `raw_data_block` (one ADTS frame payload, or one
/// MP4 sample): channels in element order.
#[derive(Clone, Debug)]
pub struct AacRawDataBlock {
    pub channels: Vec<AacChannel>,
    /// True when mid/side stereo was signalled and applied.
    pub ms_applied: bool,
    /// True when TNS filtering ran on at least one channel.
    pub tns_applied: bool,
    pub tools: AacTools,
    /// Fully decoded SBR extension payloads from fill
    /// elements, in stream order (usually zero or one).
    pub sbr: Vec<crate::aac_sbr::SbrDecoded>,
    /// Why an SBR fill payload in this block could not be
    /// decoded, when one was present but malformed or
    /// unsupported. The LC core still decoded; the frame
    /// simply has no band replication. `None` when every
    /// SBR payload decoded (or none was present).
    pub sbr_error: Option<String>,
    /// Bit spans of the SBR payloads in the raw block,
    /// in stream order, so a decoder with its own
    /// sample-rate/previous-frame state (MP4 explicit
    /// SBR) can run stage-2 decoding itself
    /// ([`crate::aac_sbr::decode_sbr_extension_data`]).
    pub sbr_payloads: Vec<SbrPayloadSpan>,
    /// Bits consumed by elements (excluding final padding).
    pub bits_consumed: usize,
    /// Element spans in stream order (see [`AacElementSpan`]).
    pub elements: Vec<AacElementSpan>,
    /// True when an END element terminated the block, so
    /// `bits_consumed` is the exact end of the syntax (the
    /// ADTS per-block CRC, when present, starts there).
    /// False when parsing stopped by running out of bits.
    pub terminated: bool,
    /// Program config element present in this block, if any.
    pub program_config: Option<AacProgramConfig>,
}

/// Location of one SBR extension payload inside a raw
/// data block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbrPayloadSpan {
    pub start_bit: usize,
    pub bit_len: usize,
    /// Channel element the payload belongs to (0 = SCE,
    /// 1 = CPE), as `id_aac` for the SBR parser.
    pub id_aac: u8,
    pub crc: bool,
}

// ------------------------------------------------------------------
// Bit reader
// ------------------------------------------------------------------

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.pos
    }
    fn get(&mut self, n: usize) -> DecodeResult<u32> {
        if self.remaining() < n {
            return Err(DecodeError::Invalid("AAC raw data block truncated".into()));
        }
        let mut value = 0u32;
        for _ in 0..n {
            let byte = self.data[self.pos / 8];
            let bit = (byte >> (7 - (self.pos % 8))) & 1;
            value = (value << 1) | bit as u32;
            self.pos += 1;
        }
        Ok(value)
    }
    fn flag(&mut self) -> DecodeResult<bool> {
        Ok(self.get(1)? != 0)
    }
    fn peek(&self, n: usize) -> u32 {
        // Zero-padded peek for Huffman matching; `get` still
        // enforces the real end of the block when consuming.
        let mut value = 0u32;
        for i in 0..n {
            let p = self.pos + i;
            let bit = if p < self.data.len() * 8 {
                (self.data[p / 8] >> (7 - (p % 8))) & 1
            } else {
                0
            };
            value = (value << 1) | bit as u32;
        }
        value
    }
}

// ------------------------------------------------------------------
// Huffman decoding
// ------------------------------------------------------------------

/// Decode one Huffman codeword from a (codes, bits) table.
/// Tables are complete prefix codes (validated in
/// [`crate::aac_tables`] tests), so a match always exists
/// when enough bits remain; the longest codeword bounds the
/// peek.
fn huffman_decode<T>(bits: &mut Bits, codes: &[T], lengths: &[u8]) -> DecodeResult<usize>
where
    T: Copy + Into<u32>,
{
    let max_len = *lengths.iter().max().unwrap_or(&0) as usize;
    if bits.remaining() == 0 {
        return Err(DecodeError::Invalid(
            "AAC raw data block truncated in Huffman data".into(),
        ));
    }
    let window = bits.peek(max_len);
    for (index, (&code, &len)) in codes.iter().zip(lengths).enumerate() {
        let len = len as usize;
        if window >> (max_len - len) == code.into() {
            if bits.remaining() < len {
                return Err(DecodeError::Invalid(
                    "AAC raw data block truncated in Huffman data".into(),
                ));
            }
            bits.get(len)?;
            return Ok(index);
        }
    }
    Err(DecodeError::Invalid(
        "AAC Huffman codeword not in codebook".into(),
    ))
}

/// Spectral codebook metadata: (tuple length, max absolute
/// value before escape, unsigned-with-sign-bits).
fn codebook_shape(cb: u8) -> Option<(usize, i32, bool)> {
    Some(match cb {
        1 | 2 => (4, 1, false),
        3 | 4 => (4, 2, true),
        5 | 6 => (2, 4, false),
        7 | 8 => (2, 7, true),
        9 | 10 => (2, 12, true),
        11 => (2, 16, true),
        _ => return None,
    })
}

fn spectral_tables(cb: u8) -> (&'static [u16], &'static [u8]) {
    match cb {
        1 => (&aac_tables::CODES1, &aac_tables::BITS1),
        2 => (&aac_tables::CODES2, &aac_tables::BITS2),
        3 => (&aac_tables::CODES3, &aac_tables::BITS3),
        4 => (&aac_tables::CODES4, &aac_tables::BITS4),
        5 => (&aac_tables::CODES5, &aac_tables::BITS5),
        6 => (&aac_tables::CODES6, &aac_tables::BITS6),
        7 => (&aac_tables::CODES7, &aac_tables::BITS7),
        8 => (&aac_tables::CODES8, &aac_tables::BITS8),
        9 => (&aac_tables::CODES9, &aac_tables::BITS9),
        10 => (&aac_tables::CODES10, &aac_tables::BITS10),
        _ => (&aac_tables::CODES11, &aac_tables::BITS11),
    }
}

/// Decode one spectral tuple (2 or 4 coefficients) with
/// codebook `cb` (1..=11), including sign bits for unsigned
/// codebooks and the codebook-11 escape sequence
/// (ISO/IEC 14496-3 §4.6.8): a magnitude of 16 is followed by
/// a unary run of `i - 4` one-bits terminated by a zero, then
/// `i` bits; the magnitude is `2^i +` those bits.
pub fn decode_spectral_tuple(bits_data: &[u8], cb: u8) -> DecodeResult<([i32; 4], usize)> {
    let mut bits = Bits::new(bits_data);
    let (tuple, _tuple_len) = decode_tuple(&mut bits, cb)?;
    Ok((tuple, bits.pos))
}

fn decode_tuple(bits: &mut Bits, cb: u8) -> DecodeResult<([i32; 4], usize)> {
    let (tuple_len, max_abs, unsigned) = codebook_shape(cb).ok_or_else(|| {
        DecodeError::Invalid(format!("AAC section codebook {cb} is not spectral"))
    })?;
    let (codes, lengths) = spectral_tables(cb);
    let index = huffman_decode(bits, codes, lengths)?;
    // Index packs the tuple in base (2*max+1) for signed
    // codebooks (values -max..=max) and base (max+1) for
    // unsigned ones (magnitudes 0..=max), first coefficient
    // most significant.
    let base = if unsigned {
        max_abs as usize + 1
    } else {
        2 * max_abs as usize + 1
    };
    let mut values = [0i32; 4];
    let mut rest = index;
    for slot in values[..tuple_len].iter_mut().rev() {
        let digit = (rest % base) as i32;
        rest /= base;
        *slot = if unsigned { digit } else { digit - max_abs };
    }
    if unsigned {
        // Sign bits for every nonzero value come first; the
        // codebook-11 escape sequences follow them
        // (ISO/IEC 14496-3 §4.6.8, verified against ffmpeg
        // encodes: interleaving escape/sign per value
        // desynchronises the stream).
        let mut signs = [false; 4];
        for (slot, sign) in values[..tuple_len].iter().zip(signs.iter_mut()) {
            if *slot != 0 {
                *sign = bits.flag()?;
            }
        }
        for (slot, sign) in values[..tuple_len].iter_mut().zip(signs) {
            if *slot == 16 && cb == 11 {
                let mut i = 4usize;
                while bits.flag()? {
                    i += 1;
                    if i > 13 {
                        return Err(DecodeError::Invalid(
                            "AAC codebook-11 escape too long".into(),
                        ));
                    }
                }
                let extra = bits.get(i)? as i32;
                *slot = (1i32 << i) + extra;
            }
            if sign {
                *slot = -*slot;
            }
        }
    }
    Ok((values, tuple_len))
}

/// Decode one differentially coded scalefactor value: the
/// scalefactor codebook index minus 60.
fn decode_scalefactor_delta(bits: &mut Bits) -> DecodeResult<i32> {
    let index = huffman_decode(
        bits,
        &aac_tables::SCALEFACTOR_CODE,
        &aac_tables::SCALEFACTOR_BITS,
    )?;
    Ok(index as i32 - 60)
}

// ------------------------------------------------------------------
// ics_info / section / scalefactor / pulse / TNS syntax
// ------------------------------------------------------------------

fn parse_ics_info(
    bits: &mut Bits,
    profile: AacProfile,
    sampling_frequency_index: u8,
) -> DecodeResult<AacIcsInfo> {
    let _ics_reserved = bits.flag()?;
    let window_sequence = AacWindowSequence::from_bits(bits.get(2)? as u8)
        .ok_or_else(|| DecodeError::Invalid("AAC window_sequence out of range".into()))?;
    let window_shape = AacWindowShape::from_bit(bits.flag()?);
    let eight_short = window_sequence.is_eight_short();
    let (max_sfb, window_group_length) = if eight_short {
        let max_sfb = bits.get(4)? as usize;
        let grouping = bits.get(7)?;
        let mut groups = vec![1usize];
        for i in 0..7 {
            if grouping & (1 << (6 - i)) != 0 {
                *groups.last_mut().unwrap() += 1;
            } else {
                groups.push(1);
            }
        }
        (max_sfb, groups)
    } else {
        let max_sfb = bits.get(6)? as usize;
        let predictor_present = bits.flag()?;
        if predictor_present {
            match profile {
                AacProfile::Main => {
                    return Err(DecodeError::Unsupported(
                        "AAC Main prediction is not implemented".into(),
                    ))
                }
                AacProfile::Ltp => {
                    let ltp_data_present = bits.flag()?;
                    if ltp_data_present {
                        return Err(DecodeError::Unsupported(
                            "AAC LTP data is not implemented".into(),
                        ));
                    }
                }
                _ => {
                    return Err(DecodeError::Invalid(
                        "AAC predictor_present set for LC/SSR profile".into(),
                    ))
                }
            }
        }
        (max_sfb, vec![1usize])
    };
    let sf_index = sampling_frequency_index as usize;
    let (swb_offsets, num_swb) = if eight_short {
        (
            aac_tables::swb_offset_128(sf_index),
            aac_tables::NUM_SWB_128[sf_index] as usize,
        )
    } else {
        (
            aac_tables::swb_offset_1024(sf_index),
            aac_tables::NUM_SWB_1024[sf_index] as usize,
        )
    };
    if max_sfb > num_swb {
        return Err(DecodeError::Invalid(format!(
            "AAC max_sfb {max_sfb} exceeds {num_swb} scalefactor bands"
        )));
    }
    Ok(AacIcsInfo {
        window_sequence,
        window_shape,
        max_sfb,
        window_group_length,
        swb_offsets,
        num_swb,
    })
}

fn parse_section_data(bits: &mut Bits, ics: &AacIcsInfo) -> DecodeResult<Vec<Vec<u8>>> {
    // sect_cb is 4 bits for both window kinds (noise and
    // intensity codebooks occur in short windows too); only
    // the section-length field narrows for eight-short.
    let len_bits = if ics.is_eight_short() { 3 } else { 5 };
    let esc = (1u32 << len_bits) - 1;
    let mut sect_cb = Vec::with_capacity(ics.num_window_groups());
    for _g in 0..ics.num_window_groups() {
        let mut group = vec![0u8; ics.max_sfb];
        let mut sfb = 0usize;
        while sfb < ics.max_sfb {
            let cb = bits.get(4)? as u8;
            if cb == 12 {
                return Err(DecodeError::Invalid(
                    "AAC section codebook 12 is reserved".into(),
                ));
            }
            let mut sect_len = 0usize;
            loop {
                let incr = bits.get(len_bits)?;
                sect_len += incr as usize;
                if incr != esc {
                    break;
                }
                if sect_len > ics.max_sfb {
                    return Err(DecodeError::Invalid(
                        "AAC section length exceeds max_sfb".into(),
                    ));
                }
            }
            if sect_len == 0 || sfb + sect_len > ics.max_sfb {
                return Err(DecodeError::Invalid(
                    "AAC section length exceeds max_sfb".into(),
                ));
            }
            for slot in &mut group[sfb..sfb + sect_len] {
                *slot = cb;
            }
            sfb += sect_len;
        }
        sect_cb.push(group);
    }
    Ok(sect_cb)
}

fn parse_scale_factor_data(
    bits: &mut Bits,
    ics: &AacIcsInfo,
    sect_cb: &[Vec<u8>],
    global_gain: u8,
) -> DecodeResult<(Vec<Vec<i32>>, AacTools)> {
    let mut scalefactor = i32::from(global_gain);
    let mut noise_nrg = i32::from(global_gain) - 90;
    let mut is_position = 0i32;
    let mut first_noise = true;
    let mut tools = AacTools::default();
    let mut out = Vec::with_capacity(sect_cb.len());
    for group in sect_cb {
        let mut row = Vec::with_capacity(ics.max_sfb);
        for &cb in group {
            let value = match cb {
                0 => 0,
                SECT_CB_NOISE => {
                    tools.pns = true;
                    if first_noise {
                        noise_nrg += bits.get(9)? as i32 - 256;
                        first_noise = false;
                    } else {
                        noise_nrg += decode_scalefactor_delta(bits)?;
                    }
                    noise_nrg
                }
                SECT_CB_INTENSITY | SECT_CB_INTENSITY2 => {
                    tools.intensity = true;
                    is_position += decode_scalefactor_delta(bits)?;
                    is_position
                }
                _ => {
                    scalefactor += decode_scalefactor_delta(bits)?;
                    scalefactor
                }
            };
            row.push(value);
        }
        out.push(row);
    }
    Ok((out, tools))
}

struct Pulse {
    offset: usize,
    amp: i32,
}

fn parse_pulse_data(bits: &mut Bits, ics: &AacIcsInfo) -> DecodeResult<(usize, Vec<Pulse>)> {
    let number_pulse = bits.get(2)? as usize;
    let pulse_start_sfb = bits.get(6)? as usize;
    if pulse_start_sfb > ics.num_swb {
        return Err(DecodeError::Invalid(
            "AAC pulse_start_sfb out of range".into(),
        ));
    }
    let mut pulses = Vec::with_capacity(number_pulse + 1);
    for _ in 0..=number_pulse {
        pulses.push(Pulse {
            offset: bits.get(5)? as usize,
            amp: bits.get(4)? as i32,
        });
    }
    Ok((pulse_start_sfb, pulses))
}

fn parse_tns_data(bits: &mut Bits, ics: &AacIcsInfo) -> DecodeResult<Vec<Vec<AacTnsFilter>>> {
    let eight_short = ics.is_eight_short();
    let num_windows = if eight_short { 8 } else { 1 };
    let mut per_window = Vec::with_capacity(num_windows);
    for _w in 0..num_windows {
        let n_filt = bits.get(if eight_short { 1 } else { 2 })? as usize;
        let mut filters = Vec::with_capacity(n_filt);
        if n_filt > 0 {
            let coef_res = bits.flag()?;
            for _f in 0..n_filt {
                let length = bits.get(if eight_short { 4 } else { 6 })? as u8;
                let order = bits.get(if eight_short { 3 } else { 5 })? as u8;
                let (direction, coef_compress, coef) = if order > 0 {
                    let direction = bits.flag()?;
                    let coef_compress = bits.flag()?;
                    let coef_bits = (if coef_res { 4 } else { 3 }) - usize::from(coef_compress);
                    let mut coef = Vec::with_capacity(order as usize);
                    for _i in 0..order {
                        coef.push(bits.get(coef_bits)? as u8);
                    }
                    (direction, coef_compress, coef)
                } else {
                    (false, false, Vec::new())
                };
                filters.push(AacTnsFilter {
                    length,
                    order,
                    direction,
                    coef_res,
                    coef_compress,
                    coef,
                });
            }
        }
        per_window.push(filters);
    }
    Ok(per_window)
}

// ------------------------------------------------------------------
// individual_channel_stream
// ------------------------------------------------------------------

fn parse_ics(
    bits: &mut Bits,
    profile: AacProfile,
    sampling_frequency_index: u8,
    common_ics: Option<&AacIcsInfo>,
) -> DecodeResult<AacChannel> {
    let global_gain = bits.get(8)? as u8;
    let ics = match common_ics {
        Some(common) => common.clone(),
        None => parse_ics_info(bits, profile, sampling_frequency_index)?,
    };
    let sect_cb = parse_section_data(bits, &ics)?;
    let (scalefactors, mut tools) = parse_scale_factor_data(bits, &ics, &sect_cb, global_gain)?;

    let pulse = if bits.flag()? {
        if ics.is_eight_short() {
            return Err(DecodeError::Invalid(
                "AAC pulse data in eight-short frame".into(),
            ));
        }
        Some(parse_pulse_data(bits, &ics)?)
    } else {
        None
    };
    let tns_filters = if bits.flag()? {
        tools.tns = true;
        parse_tns_data(bits, &ics)?
    } else {
        Vec::new()
    };
    if bits.flag()? {
        // gain_control_data_present: SSR only.
        return Err(DecodeError::Unsupported(
            "AAC SSR gain control is not implemented".into(),
        ));
    }

    // spectral_data
    let mut quantized = [0i32; 1024];
    let mut coeff_scalefactor = [0i32; 1024];
    for (g, group) in sect_cb.iter().enumerate() {
        let first_window = ics.group_first_window(g);
        for (sfb, &cb) in group.iter().enumerate() {
            if cb == 0 || cb >= SECT_CB_NOISE {
                continue;
            }
            let (tuple_len, _, _) = codebook_shape(cb).unwrap();
            let start = ics.swb_offsets[sfb] as usize;
            let end = ics.swb_offsets[sfb + 1] as usize;
            for w in 0..ics.window_group_length[g] {
                let window_base = if ics.is_eight_short() {
                    (first_window + w) * 128
                } else {
                    0
                };
                let mut k = start;
                while k < end {
                    let (values, _) = decode_tuple(bits, cb)?;
                    for (j, &value) in values[..tuple_len].iter().enumerate() {
                        if k + j < end {
                            quantized[window_base + k + j] = value;
                            coeff_scalefactor[window_base + k + j] = scalefactors[g][sfb];
                        }
                    }
                    k += tuple_len;
                }
            }
        }
    }

    if let Some((pulse_start_sfb, pulses)) = pulse {
        let mut k = ics.swb_offsets[pulse_start_sfb] as usize;
        for p in pulses {
            k += p.offset;
            if k >= 1024 {
                return Err(DecodeError::Invalid(
                    "AAC pulse position out of range".into(),
                ));
            }
            if quantized[k] > 0 {
                quantized[k] += p.amp;
            } else {
                quantized[k] -= p.amp;
            }
        }
    }

    // The spec's dequantized spectrum is in 16-bit PCM
    // units (a full-scale sine peaks near 32768 after the
    // IMDCT, because scalefactors sit ~60 steps above the
    // SF_OFFSET=100 reference); normalize to the +/-1.0
    // float domain the filterbank and player use.
    let mut spectrum = [0f32; 1024];
    for i in 0..1024 {
        spectrum[i] = aac_inverse_quantize(quantized[i], coeff_scalefactor[i]) / 32768.0;
    }

    Ok(AacChannel {
        ics,
        global_gain,
        sect_cb,
        scalefactors,
        quantized,
        coeff_scalefactor,
        spectrum,
        tns_filters,
        // Set by decode_raw_data_block, which applies PNS /
        // intensity / TNS after mid/side stereo (the spec
        // tool order); the spectrum leaving parse_ics is
        // pre-tool.
        tns_applied: false,
        tools,
    })
}

// ------------------------------------------------------------------
// raw_data_block
// ------------------------------------------------------------------

/// Parse a `program_config_element` (the element id is
/// already consumed). All counts come from fixed-width
/// fields, so allocations are bounded by construction.
fn parse_program_config(bits: &mut Bits) -> DecodeResult<AacProgramConfig> {
    let tag = bits.get(4)? as u8;
    let profile = bits.get(2)? as u8;
    let sampling_frequency_index = bits.get(4)? as u8;
    let num_front = bits.get(4)? as usize;
    let num_side = bits.get(4)? as usize;
    let num_back = bits.get(4)? as usize;
    let num_lfe = bits.get(2)? as usize;
    let num_assoc = bits.get(3)? as usize;
    let num_cc = bits.get(4)? as usize;
    let mono_mixdown_element = if bits.flag()? {
        Some(bits.get(4)? as u8)
    } else {
        None
    };
    let stereo_mixdown_element = if bits.flag()? {
        Some(bits.get(4)? as u8)
    } else {
        None
    };
    let matrix_mixdown = if bits.flag()? {
        let idx = bits.get(2)? as u8;
        let pseudo = bits.flag()?;
        Some((idx, pseudo))
    } else {
        None
    };
    let read_elements = |bits: &mut Bits, n: usize| -> DecodeResult<Vec<AacPceElement>> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let is_cpe = bits.flag()?;
            let tag = bits.get(4)? as u8;
            out.push(AacPceElement { is_cpe, tag });
        }
        Ok(out)
    };
    let front = read_elements(bits, num_front)?;
    let side = read_elements(bits, num_side)?;
    let back = read_elements(bits, num_back)?;
    let mut lfe_tags = Vec::with_capacity(num_lfe);
    for _ in 0..num_lfe {
        lfe_tags.push(bits.get(4)? as u8);
    }
    let mut assoc_data_tags = Vec::with_capacity(num_assoc);
    for _ in 0..num_assoc {
        assoc_data_tags.push(bits.get(4)? as u8);
    }
    let mut coupling = Vec::with_capacity(num_cc);
    for _ in 0..num_cc {
        let ind_sw = bits.flag()?;
        let cc_tag = bits.get(4)? as u8;
        coupling.push((ind_sw, cc_tag));
    }
    // byte_alignment(), then comment_field_bytes + data.
    let skip = (8 - bits.pos % 8) % 8;
    bits.get(skip)?;
    let comment_len = bits.get(8)? as usize;
    let mut comment = Vec::with_capacity(comment_len);
    for _ in 0..comment_len {
        comment.push(bits.get(8)? as u8);
    }
    Ok(AacProgramConfig {
        tag,
        profile,
        sampling_frequency_index,
        front,
        side,
        back,
        lfe_tags,
        assoc_data_tags,
        coupling,
        mono_mixdown_element,
        stereo_mixdown_element,
        matrix_mixdown,
        comment,
    })
}

/// Decode one AAC `raw_data_block` (the payload of one ADTS
/// frame or MP4 sample) for the given profile and
/// sampling-frequency index (0..=12). Channels come back in
/// element order (SCE = 1, CPE = 2, LFE = 1). PNS noise
/// uses a fresh generator; streaming callers should use
/// [`decode_raw_data_block_with_state`] so noise does not
/// repeat every frame.
pub fn decode_raw_data_block(
    payload: &[u8],
    profile: AacProfile,
    sampling_frequency_index: u8,
) -> DecodeResult<AacRawDataBlock> {
    decode_raw_data_block_with_state(
        payload,
        profile,
        sampling_frequency_index,
        &mut AacToolsState::new(),
    )
}

/// [`decode_raw_data_block`] with caller-carried PNS state.
pub fn decode_raw_data_block_with_state(
    payload: &[u8],
    profile: AacProfile,
    sampling_frequency_index: u8,
    state: &mut AacToolsState,
) -> DecodeResult<AacRawDataBlock> {
    if sampling_frequency_index > 12 {
        return Err(DecodeError::Invalid(format!(
            "AAC sampling_frequency_index {sampling_frequency_index} out of range"
        )));
    }
    let mut bits = Bits::new(payload);
    let mut channels: Vec<AacChannel> = Vec::new();
    let mut ms_applied = false;
    let mut tns_applied = false;
    let mut tools = AacTools::default();
    let mut sbr = Vec::new();
    let mut sbr_error: Option<String> = None;
    let mut sbr_payloads = Vec::new();
    let mut last_channel_element: Option<u8> = None;
    let mut program_config: Option<AacProgramConfig> = None;
    let mut elements: Vec<AacElementSpan> = Vec::new();
    let mut terminated = false;

    loop {
        if bits.remaining() < 3 {
            break;
        }
        let element_id = bits.get(3)?;
        let content_start_bit = bits.pos;
        match element_id {
            0 => {
                last_channel_element = Some(0);
                // single_channel_element
                let _tag = bits.get(4)?;
                let mut ch = parse_ics(&mut bits, profile, sampling_frequency_index, None)?;
                apply_pns(&mut ch, state, None);
                ch.tns_applied = apply_tns(&mut ch, profile, sampling_frequency_index);
                tns_applied |= ch.tns_applied;
                tools.merge(ch.tools);
                channels.push(ch);
                elements.push(AacElementSpan {
                    kind: AacElementKind::SingleChannel,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: None,
                });
            }
            1 => {
                last_channel_element = Some(1);
                // channel_pair_element
                let _tag = bits.get(4)?;
                let common_window = bits.flag()?;
                let (common_ics, ms_used) = if common_window {
                    let ics = parse_ics_info(&mut bits, profile, sampling_frequency_index)?;
                    let ms_mask_present = bits.get(2)?;
                    let ms_used = match ms_mask_present {
                        0 => None,
                        1 => {
                            let mut used = Vec::with_capacity(ics.num_window_groups());
                            for _g in 0..ics.num_window_groups() {
                                let mut row = Vec::with_capacity(ics.max_sfb);
                                for _sfb in 0..ics.max_sfb {
                                    row.push(bits.flag()?);
                                }
                                used.push(row);
                            }
                            Some(used)
                        }
                        2 => Some(vec![vec![true; ics.max_sfb]; ics.num_window_groups()]),
                        _ => {
                            return Err(DecodeError::Invalid(
                                "AAC ms_mask_present 3 is reserved".into(),
                            ))
                        }
                    };
                    (Some(ics), ms_used)
                } else {
                    (None, None)
                };
                let mut left = parse_ics(
                    &mut bits,
                    profile,
                    sampling_frequency_index,
                    common_ics.as_ref(),
                )?;
                let second_ics_start_bit = bits.pos;
                let mut right = parse_ics(
                    &mut bits,
                    profile,
                    sampling_frequency_index,
                    common_ics.as_ref(),
                )?;
                if let Some(ms_used) = &ms_used {
                    apply_ms_stereo(&mut left, &mut right, ms_used);
                    ms_applied = true;
                }
                // Spec tool order (ISO/IEC 14496-3 §4.6):
                // mid/side, then PNS, intensity stereo, then
                // TNS filtering.
                apply_pns_pair(&mut left, &mut right, state, ms_used.as_deref());
                apply_intensity_stereo(&mut left, &mut right, ms_used.as_deref());
                left.tns_applied = apply_tns(&mut left, profile, sampling_frequency_index);
                right.tns_applied = apply_tns(&mut right, profile, sampling_frequency_index);
                tns_applied |= left.tns_applied || right.tns_applied;
                tools.merge(left.tools);
                tools.merge(right.tools);
                channels.push(left);
                channels.push(right);
                elements.push(AacElementSpan {
                    kind: AacElementKind::ChannelPair,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: Some(second_ics_start_bit),
                });
            }
            3 => {
                // lfe_channel_element
                let _tag = bits.get(4)?;
                let mut ch = parse_ics(&mut bits, profile, sampling_frequency_index, None)?;
                apply_pns(&mut ch, state, None);
                ch.tns_applied = apply_tns(&mut ch, profile, sampling_frequency_index);
                tns_applied |= ch.tns_applied;
                tools.merge(ch.tools);
                channels.push(ch);
                elements.push(AacElementSpan {
                    kind: AacElementKind::Lfe,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: None,
                });
            }
            4 => {
                // data_stream_element: skip its bytes.
                let _tag = bits.get(4)?;
                let byte_align = bits.flag()?;
                let mut count = bits.get(8)? as usize;
                if count == 255 {
                    count += bits.get(8)? as usize;
                }
                if byte_align {
                    let skip = (8 - bits.pos % 8) % 8;
                    bits.get(skip)?;
                }
                bits.get(count * 8)?;
                elements.push(AacElementSpan {
                    kind: AacElementKind::DataStream,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: None,
                });
            }
            6 => {
                // fill_element: `count` bytes follow the count
                // field, the first nibble being extension_type.
                let mut count = bits.get(4)? as usize;
                if count == 15 {
                    // Extension byte 0 underflows `15 + ext - 1`
                    // (non-canonical 14; see alac FIL).
                    let ext = bits.get(8)? as usize;
                    if ext == 0 {
                        return Err(DecodeError::Invalid("AAC fill extension count 0".into()));
                    }
                    count += ext - 1;
                }
                if count == 0 {
                    return Err(DecodeError::Invalid("AAC fill element count 0".into()));
                }
                let extension_type = bits.get(4)? as u8;
                let payload_bits = count * 8 - 4;
                if extension_type == crate::aac_sbr::EXT_SBR_DATA
                    || extension_type == crate::aac_sbr::EXT_SBR_DATA_CRC
                {
                    let id_aac = last_channel_element.ok_or_else(|| {
                        DecodeError::Invalid(
                            "AAC SBR fill element before any channel element".into(),
                        )
                    })?;
                    tools.sbr = true;
                    // Full SBR decode at twice the core rate,
                    // with the header in force and previous
                    // envelope/noise values carried in the
                    // tool state. A malformed payload must
                    // not sink the LC core: record the
                    // failure and decode this frame without
                    // band replication (the streaming
                    // decoder conceals at the output rate).
                    let core_rate = crate::aac::AAC_SAMPLE_RATES[sampling_frequency_index as usize];
                    match crate::aac_sbr::decode_sbr_extension_data_with_ps(
                        payload,
                        bits.pos,
                        payload_bits,
                        id_aac,
                        extension_type == crate::aac_sbr::EXT_SBR_DATA_CRC,
                        state.sbr_header,
                        core_rate * 2,
                        &state.sbr_prev,
                        state.ps_prev.as_ref(),
                    ) {
                        Ok(decoded) => {
                            state.sbr_header = Some(decoded.header);
                            state.sbr_prev = decoded
                                .channels
                                .iter()
                                .zip(decoded.extension.channels.iter())
                                .map(|(data, grid)| {
                                    Some(crate::aac_sbr::SbrPrevChannel {
                                        envelope: data
                                            .envelopes
                                            .last()
                                            .cloned()
                                            .unwrap_or_default(),
                                        envelope_freq_res: grid
                                            .freq_res
                                            .last()
                                            .copied()
                                            .unwrap_or(true),
                                        noise: data.noise.last().cloned().unwrap_or_default(),
                                    })
                                })
                                .collect();
                            if let Some(ps) = &decoded.ps {
                                state.ps_prev = Some(ps.prev_state());
                            }
                            sbr.push(decoded);
                        }
                        Err(e) => {
                            if sbr_error.is_none() {
                                sbr_error = Some(e.to_string());
                            }
                        }
                    }
                    sbr_payloads.push(SbrPayloadSpan {
                        start_bit: bits.pos,
                        bit_len: payload_bits,
                        id_aac,
                        crc: extension_type == crate::aac_sbr::EXT_SBR_DATA_CRC,
                    });
                }
                bits.get(payload_bits)?;
                elements.push(AacElementSpan {
                    kind: AacElementKind::Fill,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: None,
                });
            }
            7 => {
                terminated = true;
                break; // end element; padding follows
            }
            2 => {
                return Err(DecodeError::Unsupported(
                    "AAC coupling channel elements are not implemented".into(),
                ))
            }
            5 => {
                program_config = Some(parse_program_config(&mut bits)?);
                elements.push(AacElementSpan {
                    kind: AacElementKind::ProgramConfig,
                    content_start_bit,
                    content_end_bit: bits.pos,
                    second_ics_start_bit: None,
                });
            }
            _ => unreachable!("3-bit element id"),
        }
    }

    if channels.is_empty() {
        return Err(DecodeError::Invalid(
            "AAC raw data block has no channel elements".into(),
        ));
    }
    Ok(AacRawDataBlock {
        channels,
        ms_applied,
        tns_applied,
        tools,
        sbr,
        sbr_error,
        sbr_payloads,
        bits_consumed: bits.pos,
        elements,
        terminated,
        program_config,
    })
}

/// Mid/side stereo in the dequantized domain
/// (ISO/IEC 14496-3 §4.6.8.2): where `ms_used` and neither
/// channel uses intensity/noise coding for the band,
/// L' = L + R and R' = L − R.
fn apply_ms_stereo(left: &mut AacChannel, right: &mut AacChannel, ms_used: &[Vec<bool>]) {
    let ics = &left.ics;
    for (g, row) in ms_used.iter().enumerate() {
        let first_window = ics.group_first_window(g);
        for (sfb, &used) in row.iter().enumerate() {
            if !used {
                continue;
            }
            let lcb = left.sect_cb[g][sfb];
            let rcb = right.sect_cb[g][sfb];
            if lcb >= SECT_CB_NOISE || rcb >= SECT_CB_NOISE {
                continue;
            }
            let start = ics.swb_offsets[sfb] as usize;
            let end = ics.swb_offsets[sfb + 1] as usize;
            for w in 0..ics.window_group_length[g] {
                let base = if ics.is_eight_short() {
                    (first_window + w) * 128
                } else {
                    0
                };
                for k in start..end {
                    let l = left.spectrum[base + k];
                    let r = right.spectrum[base + k];
                    left.spectrum[base + k] = l + r;
                    right.spectrum[base + k] = l - r;
                }
            }
        }
    }
}

// ------------------------------------------------------------------
// Temporal noise shaping (ISO/IEC 14496-3 §4.6.9)
// ------------------------------------------------------------------

/// `TNS_MAX_BANDS` (ISO/IEC 14496-3 table 4.139): the
/// highest scalefactor band a TNS filter region may reach,
/// by sampling-frequency index (0 = 96 kHz .. 11 = 8 kHz)
/// and window kind. The table stops at 8 kHz; index 12
/// (7350 Hz) uses the 8 kHz row, matching its scalefactor
/// band table. Indices above 12 clamp the same way.
pub fn aac_tns_max_bands(sampling_frequency_index: u8, eight_short: bool) -> usize {
    const LONG: [usize; 12] = [31, 31, 34, 40, 42, 51, 46, 46, 42, 42, 42, 39];
    const SHORT: [usize; 12] = [9, 9, 10, 14, 14, 14, 14, 14, 14, 14, 14, 14];
    let index = usize::from(sampling_frequency_index).min(11);
    if eight_short {
        SHORT[index]
    } else {
        LONG[index]
    }
}

/// `TNS_MAX_ORDER` (ISO/IEC 14496-3 §4.6.9.4): 7 for
/// eight-short windows, 20 for AAC Main long windows, 12
/// for every other profile's long windows. A signalled
/// order above this is clamped to it during application
/// (the spec's `min(order, TNS_MAX_ORDER)`), not an error.
pub fn aac_tns_max_order(profile: AacProfile, eight_short: bool) -> usize {
    if eight_short {
        7
    } else if profile == AacProfile::Main {
        20
    } else {
        12
    }
}

/// Decode a TNS filter's quantized coefficients to
/// reflection coefficients (ISO/IEC 14496-3 §4.6.9.3).
/// Each raw codeword is a signed value `c` of
/// `coef_res + 3 - coef_compress` bits; with resolution
/// `r = coef_res + 3` the reflection coefficient is
/// `sin(c / iqfac)` where
/// `iqfac = (2^(r-1) - 0.5) / (pi/2)` for `c >= 0` and
/// `(2^(r-1) + 0.5) / (pi/2)` for `c < 0` (the quantizer
/// has one more step on the negative side). Every result
/// lies in `(-1, 1)`, so the all-pole filter is stable.
pub fn aac_tns_reflection_coefficients(filter: &AacTnsFilter) -> Vec<f32> {
    let resolution = 3 + usize::from(filter.coef_res);
    let coef_bits = resolution - usize::from(filter.coef_compress);
    let sign_bit = 1i32 << (coef_bits - 1);
    let modulus = 1i32 << coef_bits;
    filter
        .coef
        .iter()
        .map(|&raw| {
            let raw = i32::from(raw);
            let c = if raw >= sign_bit { raw - modulus } else { raw };
            let half_range = f64::from(1i32 << (resolution - 1));
            let iqfac =
                (half_range + if c >= 0 { -0.5 } else { 0.5 }) / std::f64::consts::FRAC_PI_2;
            (f64::from(c) / iqfac).sin() as f32
        })
        .collect()
}

/// Convert a TNS filter's reflection coefficients to the
/// all-pole (LPC) coefficients the decoder filter runs,
/// by the Levinson step-up recursion
/// (ISO/IEC 14496-3 §4.6.9.3): starting from
/// `lpc = [rc[0]]`, each further reflection coefficient
/// `rc[m]` extends the filter with `lpc[m] = rc[m]` and
/// `lpc[i] += rc[m] * lpc[m-1-i]` for `i < m` (using the
/// previous stage's values). At most `max_order`
/// coefficients are used (see [`aac_tns_max_order`]); the
/// result's length is the effective filter order.
pub fn aac_tns_lpc_coefficients(filter: &AacTnsFilter, max_order: usize) -> Vec<f32> {
    let rc = aac_tns_reflection_coefficients(filter);
    let order = usize::from(filter.order).min(max_order).min(rc.len());
    let mut lpc: Vec<f64> = Vec::with_capacity(order);
    for m in 0..order {
        let r = f64::from(rc[m]);
        let prev = lpc.clone();
        lpc.push(r);
        for i in 0..m {
            lpc[i] = prev[i] + r * prev[m - 1 - i];
        }
    }
    lpc.into_iter().map(|v| v as f32).collect()
}

/// Corrupt-input bound for the TNS recursion state, in the
/// normalized spectrum domain. Legitimate spectra stay
/// orders of magnitude inside this; the bound only keeps a
/// hostile spectrum (near-`f32::MAX` lines through a
/// high-gain filter) from overflowing to inf/NaN and
/// poisoning the rest of the region.
const TNS_STATE_CLAMP: f64 = 1.0e38;

/// Apply one channel's TNS filters to its dequantized
/// spectrum in place (ISO/IEC 14496-3 §4.6.9.3). Per
/// window, filter regions stack downward from the top of
/// the scalefactor band table: the first filter covers
/// bands `[num_swb - length, num_swb)`, the next continues
/// below it, and each region is then clipped to
/// `min(max_sfb, TNS_MAX_BANDS)` bands before mapping to
/// spectral lines through the band offsets. Within its
/// region each filter is the all-pole recursion
/// `y[n] = x[n] - sum_{j=1..=order} lpc[j-1] * y[n-j]`,
/// run upward (`direction` false, history from lower
/// lines) or downward (true, history from higher lines);
/// history does not cross the region boundary. Returns
/// true when at least one filter ran over at least one
/// line. Non-finite input lines are treated as zero, like
/// the filterbank treats them.
fn apply_tns(channel: &mut AacChannel, profile: AacProfile, sampling_frequency_index: u8) -> bool {
    if channel.tns_filters.is_empty() {
        return false;
    }
    let eight_short = channel.ics.is_eight_short();
    let limit = channel
        .ics
        .max_sfb
        .min(aac_tns_max_bands(sampling_frequency_index, eight_short));
    let max_order = aac_tns_max_order(profile, eight_short);
    let mut applied = false;
    for (w, filters) in channel.tns_filters.iter().enumerate() {
        let window_base = if eight_short { w * 128 } else { 0 };
        let mut bottom = channel.ics.num_swb;
        for filter in filters {
            let top = bottom;
            bottom = top.saturating_sub(usize::from(filter.length));
            let order = usize::from(filter.order).min(max_order);
            if order == 0 {
                continue;
            }
            let start = channel.ics.swb_offsets[bottom.min(limit)] as usize;
            let end = channel.ics.swb_offsets[top.min(limit)] as usize;
            if end <= start || window_base + end > 1024 {
                continue;
            }
            let lpc: Vec<f64> = aac_tns_lpc_coefficients(filter, max_order)
                .into_iter()
                .map(f64::from)
                .collect();
            if lpc.is_empty() {
                continue;
            }
            let region = &mut channel.spectrum[window_base + start..window_base + end];
            let input: Vec<f64> = region
                .iter()
                .map(|&x| if x.is_finite() { f64::from(x) } else { 0.0 })
                .collect();
            let mut output = vec![0.0f64; input.len()];
            if filter.direction {
                // Downward: history is the already-filtered
                // higher lines.
                for i in (0..input.len()).rev() {
                    let mut y = input[i];
                    for (j, &coef) in lpc.iter().enumerate() {
                        if i + j + 1 >= input.len() {
                            break;
                        }
                        y -= coef * output[i + j + 1];
                    }
                    output[i] = y.clamp(-TNS_STATE_CLAMP, TNS_STATE_CLAMP);
                }
            } else {
                // Upward: history is the already-filtered
                // lower lines.
                for i in 0..input.len() {
                    let mut y = input[i];
                    for (j, &coef) in lpc.iter().enumerate() {
                        if j >= i {
                            break;
                        }
                        y -= coef * output[i - j - 1];
                    }
                    output[i] = y.clamp(-TNS_STATE_CLAMP, TNS_STATE_CLAMP);
                }
            }
            for (slot, y) in region.iter_mut().zip(output) {
                *slot = y.clamp(f64::from(f32::MIN), f64::from(f32::MAX)) as f32;
            }
            applied = true;
        }
    }
    applied
}

/// Intensity stereo (ISO/IEC 14496-3 §4.6.8.2): a right
/// band coded 14/15 carries no coefficients; it is the left
/// band scaled by `0.5^(0.25 * is_position)`, negated for
/// codebook 14 (out of phase) and again where M/S was
/// signalled for the band (the transmitted left band is
/// then the mid signal). Runs after M/S and PNS, before TNS.
fn apply_intensity_stereo(
    left: &mut AacChannel,
    right: &mut AacChannel,
    ms_used: Option<&[Vec<bool>]>,
) {
    // Clone the band layout so both spectra can be borrowed.
    let ics = right.ics.clone();
    for (g, group) in right.sect_cb.iter().enumerate() {
        let first_window = ics.group_first_window(g);
        for (sfb, &cb) in group.iter().enumerate() {
            if cb != SECT_CB_INTENSITY && cb != SECT_CB_INTENSITY2 {
                continue;
            }
            let position = right.scalefactors[g][sfb].clamp(-120, 120);
            let mut scale = 0.5f64.powf(0.25 * f64::from(position)) as f32;
            if cb == SECT_CB_INTENSITY2 {
                scale = -scale;
            }
            if ms_used
                .and_then(|rows| rows.get(g))
                .and_then(|row| row.get(sfb))
                .copied()
                .unwrap_or(false)
            {
                scale = -scale;
            }
            let start = ics.swb_offsets[sfb] as usize;
            let end = ics.swb_offsets[sfb + 1] as usize;
            for w in 0..ics.window_group_length[g] {
                let base = if ics.is_eight_short() {
                    (first_window + w) * 128
                } else {
                    0
                };
                for k in start..end {
                    right.spectrum[base + k] = left.spectrum[base + k] * scale;
                }
            }
        }
    }
}

/// Fill one noise band/window: random vector normalized so
/// its summed energy is `2^(noise_nrg/2)` in spec units
/// (our spectrum is spec units / 32768). `shared` supplies
/// a pre-generated unit vector for M/S-correlated pairs.
fn fill_noise_band(
    spectrum: &mut [f32; 1024],
    base: usize,
    start: usize,
    end: usize,
    noise_nrg: i32,
    state: &mut AacToolsState,
    shared: Option<&[f32]>,
) {
    let width = end - start;
    if width == 0 {
        return;
    }
    let mut vector: Vec<f32> = match shared {
        Some(v) => v.to_vec(),
        None => (0..width).map(|_| state.next_noise()).collect(),
    };
    let energy: f64 = vector.iter().map(|x| f64::from(*x).powi(2)).sum();
    if energy <= 0.0 || !energy.is_finite() {
        return;
    }
    let target = (0.25 * f64::from(noise_nrg.clamp(-120, 100))).exp2() / 32768.0;
    let norm = target / energy.sqrt();
    for (i, value) in vector.iter_mut().enumerate() {
        spectrum[base + start + i] = (f64::from(*value) * norm) as f32;
    }
}

/// Perceptual noise substitution for one channel
/// (ISO/IEC 14496-3 §4.6.13): noise bands (codebook 13)
/// are filled with generated noise at the coded energy.
/// `shared_noise`, when given, is called for bands the
/// caller wants correlated with a pair channel.
fn apply_pns(
    ch: &mut AacChannel,
    state: &mut AacToolsState,
    mut shared_noise: Option<&mut dyn FnMut(usize, usize, usize) -> Option<Vec<f32>>>,
) {
    let ics = ch.ics.clone();
    for (g, group) in ch.sect_cb.clone().iter().enumerate() {
        let first_window = ics.group_first_window(g);
        for (sfb, &cb) in group.iter().enumerate() {
            if cb != SECT_CB_NOISE {
                continue;
            }
            let start = ics.swb_offsets[sfb] as usize;
            let end = ics.swb_offsets[sfb + 1] as usize;
            for w in 0..ics.window_group_length[g] {
                let base = if ics.is_eight_short() {
                    (first_window + w) * 128
                } else {
                    0
                };
                let shared = shared_noise
                    .as_mut()
                    .and_then(|f| f(g, sfb, first_window + w));
                fill_noise_band(
                    &mut ch.spectrum,
                    base,
                    start,
                    end,
                    ch.scalefactors[g][sfb],
                    state,
                    shared.as_deref(),
                );
            }
        }
    }
}

/// PNS for a channel pair. Where both channels code a band
/// as noise and M/S was signalled for it, both channels get
/// the same random vector (scaled to each channel's coded
/// energy), preserving the correlation M/S implies; all
/// other noise bands are independent.
fn apply_pns_pair(
    left: &mut AacChannel,
    right: &mut AacChannel,
    state: &mut AacToolsState,
    ms_used: Option<&[Vec<bool>]>,
) {
    // Pre-generate shared vectors keyed by (group, sfb,
    // window) so both channels consume the same sequence.
    let mut shared: std::collections::HashMap<(usize, usize, usize), Vec<f32>> =
        std::collections::HashMap::new();
    if let Some(rows) = ms_used {
        let ics = left.ics.clone();
        for (g, row) in rows.iter().enumerate() {
            if g >= left.sect_cb.len() || g >= right.sect_cb.len() {
                continue;
            }
            let first_window = ics.group_first_window(g);
            for (sfb, &used) in row.iter().enumerate() {
                if !used
                    || sfb >= left.sect_cb[g].len()
                    || sfb >= right.sect_cb[g].len()
                    || left.sect_cb[g][sfb] != SECT_CB_NOISE
                    || right.sect_cb[g][sfb] != SECT_CB_NOISE
                {
                    continue;
                }
                let width = (ics.swb_offsets[sfb + 1] - ics.swb_offsets[sfb]) as usize;
                for w in 0..ics.window_group_length[g] {
                    let vector: Vec<f32> = (0..width).map(|_| state.next_noise()).collect();
                    shared.insert((g, sfb, first_window + w), vector);
                }
            }
        }
    }
    let mut lookup = |g: usize, sfb: usize, w: usize| shared.get(&(g, sfb, w)).cloned();
    apply_pns(left, state, Some(&mut lookup));
    let mut lookup = |g: usize, sfb: usize, w: usize| shared.get(&(g, sfb, w)).cloned();
    apply_pns(right, state, Some(&mut lookup));
}

/// Reflection coefficient for one transmitted TNS index.
/// The indices quantize the arcsine of the reflection
/// coefficient: with `bits = coef_res + 3` and signed index
/// value `v` (two's complement in `bits`), the coefficient
/// is `sin(pi * v / (2^bits - 1))` for `v >= 0` and
/// `sin(pi * v / (2^bits + 1))` for `v < 0` — computed
/// from the formula, no table copied. `coef_compress`
/// drops the middle indices: transmitted values at or above
/// `2^(bits-2)` shift up by `2^(bits-1)` to recover the
/// uncompressed index.
#[cfg(test)]
fn tns_reflection(index: u8, coef_res: bool, coef_compress: bool) -> f64 {
    let bits = if coef_res { 4 } else { 3 };
    let mut orig = i32::from(index);
    if coef_compress && orig >= 1 << (bits - 2) {
        orig += 1 << (bits - 1);
    }
    let v = if orig >= 1 << (bits - 1) {
        orig - (1 << bits)
    } else {
        orig
    };
    let denom = if v >= 0 {
        f64::from((1 << bits) - 1)
    } else {
        f64::from((1 << bits) + 1)
    };
    (std::f64::consts::PI * f64::from(v) / denom).sin()
}

/// LPC coefficients from reflection coefficients by the
/// Levinson step-up recursion
/// `a_m(i) = a_{m-1}(i) + k_m * a_{m-1}(m-i)`, `a_m(m) = k_m`.
#[cfg(test)]
fn tns_lpc(filter: &AacTnsFilter) -> Vec<f64> {
    let order = filter.coef.len().min(20);
    let mut a = vec![0.0f64; order];
    for m in 1..=order {
        let k = tns_reflection(filter.coef[m - 1], filter.coef_res, filter.coef_compress);
        let prev = a.clone();
        for i in 1..m {
            a[i - 1] = prev[i - 1] + k * prev[m - i - 1];
        }
        a[m - 1] = k;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit writer for synthetic spec-syntax streams. Huffman
    /// codewords are looked up from the normative tables (the
    /// tables themselves are validated structurally in
    /// `aac_tables` and end-to-end against ffmpeg fixtures
    /// below; these tests prove the syntax walk).
    #[derive(Default)]
    struct Writer {
        bits: Vec<bool>,
    }
    impl Writer {
        fn put(&mut self, value: u32, n: usize) {
            for i in (0..n).rev() {
                self.bits.push(value & (1 << i) != 0);
            }
        }
        fn flag(&mut self, b: bool) {
            self.put(b as u32, 1);
        }
        fn sf_delta(&mut self, delta: i32) {
            let index = (delta + 60) as usize;
            self.put(
                aac_tables::SCALEFACTOR_CODE[index],
                aac_tables::SCALEFACTOR_BITS[index] as usize,
            );
        }
        fn tuple(&mut self, cb: u8, values: &[i32]) {
            let (tuple_len, max_abs, unsigned) = codebook_shape(cb).unwrap();
            assert_eq!(values.len(), tuple_len);
            let base = if unsigned {
                max_abs as usize + 1
            } else {
                2 * max_abs as usize + 1
            };
            let mut index = 0usize;
            for &v in values {
                let digit = if unsigned {
                    v.unsigned_abs() as usize
                } else {
                    (v + max_abs) as usize
                };
                index = index * base + digit;
            }
            let (codes, lengths) = spectral_tables(cb);
            self.put(codes[index] as u32, lengths[index] as usize);
            if unsigned {
                for &v in values {
                    if v != 0 {
                        self.flag(v < 0);
                    }
                }
            }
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
    }

    #[test]
    fn huffman_known_codewords() {
        // Scalefactor delta 0 is the 1-bit codeword "0"
        // (index 60); delta +1 is "1010" (index 61, code
        // 0xa, 4 bits) and delta -1 is "100" (index 59, code
        // 0x4, 3 bits).
        let mut bits = Bits::new(&[0b0101_0100]);
        assert_eq!(decode_scalefactor_delta(&mut bits).unwrap(), 0);
        assert_eq!(decode_scalefactor_delta(&mut bits).unwrap(), 1);
        assert_eq!(decode_scalefactor_delta(&mut bits).unwrap(), -1);
        assert_eq!(bits.pos, 8);

        // Codebook 1 (signed quad, max 1): all-zero tuple is
        // index 40, codeword "0".
        let (tuple, used) = decode_spectral_tuple(&[0x00], 1).unwrap();
        assert_eq!(tuple, [0, 0, 0, 0]);
        assert_eq!(used, 1);
        // Codebook 5 (signed pair, max 4): (0,0) is index 40.
        let (codes, lengths) = spectral_tables(5);
        let mut w = Writer::default();
        w.put(codes[40] as u32, lengths[40] as usize);
        let (tuple, used) = decode_spectral_tuple(&w.bytes(), 5).unwrap();
        assert_eq!(&tuple[..2], &[0, 0]);
        assert_eq!(used, lengths[40] as usize);

        // Every codebook: encode each index's tuple via the
        // writer and decode it back (sign bits included).
        for cb in 1..=11u8 {
            let (tuple_len, max_abs, unsigned) = codebook_shape(cb).unwrap();
            let base = if unsigned {
                max_abs as usize + 1
            } else {
                2 * max_abs as usize + 1
            };
            let (codes, _) = spectral_tables(cb);
            for index in 0..codes.len() {
                // Skip escape magnitudes here; tested below.
                let mut digits = vec![0i32; tuple_len];
                let mut rest = index;
                for slot in digits.iter_mut().rev() {
                    *slot = (rest % base) as i32;
                    rest /= base;
                }
                if cb == 11 && digits.contains(&16) {
                    continue;
                }
                let values: Vec<i32> = digits
                    .iter()
                    .enumerate()
                    .map(|(j, &d)| {
                        if unsigned {
                            // Alternate signs to exercise sign bits.
                            if d != 0 && (index + j) % 2 == 0 {
                                -d
                            } else {
                                d
                            }
                        } else {
                            d - max_abs
                        }
                    })
                    .collect();
                let mut w = Writer::default();
                w.tuple(cb, &values);
                let (decoded, _) = decode_spectral_tuple(&w.bytes(), cb).unwrap();
                assert_eq!(&decoded[..tuple_len], &values[..], "cb {cb} index {index}");
            }
        }
    }

    #[test]
    fn codebook11_escape_sequences() {
        // Magnitude 16 in a pair: escape with i=4: "0" then
        // 4 bits; value = 16 + extra. Build (19, -300):
        // 19 = 16+3 (i=4, extra 0011), 300 = 256+44 (i=8:
        // four 1-bits then 0, extra 00101100).
        let (codes, lengths) = spectral_tables(11);
        let index = 16 * 17 + 16;
        let mut w = Writer::default();
        w.put(codes[index] as u32, lengths[index] as usize);
        // Sign bits first: positive, then negative.
        w.flag(false);
        w.flag(true);
        // Then escape sequences: 19 (i=4, extra 3), then
        // 300 (i=8, extra 44).
        w.flag(false); // i stays 4
        w.put(3, 4);
        w.put(0b1111, 4);
        w.flag(false);
        w.put(44, 8);
        let (tuple, _) = decode_spectral_tuple(&w.bytes(), 11).unwrap();
        assert_eq!(&tuple[..2], &[19, -300]);

        // Over-long escape is an error, not a panic.
        let mut w = Writer::default();
        w.put(codes[index] as u32, lengths[index] as usize);
        w.put(0, 2); // sign bits
        w.put(0x3FF, 10); // ten 1-bits: i would exceed 13
        assert!(decode_spectral_tuple(&w.bytes(), 11).is_err());
        // Truncation mid-codeword errors cleanly.
        assert!(decode_spectral_tuple(&[], 11).is_err());
        assert!(decode_spectral_tuple(&[0xFF], 0).is_err());
    }

    /// Synthetic mono LC raw_data_block: SCE, only-long KBD,
    /// max_sfb=2 at 44.1 kHz (sf index 4; band offsets
    /// 0,4,8,...), section cb 5 for band 0 and cb 11 for
    /// band 1, known scalefactors and coefficients, pulse,
    /// then END.
    fn synthetic_mono() -> Vec<u8> {
        let mut w = Writer::default();
        w.put(0, 3); // SCE
        w.put(0, 4); // tag
        w.put(120, 8); // global_gain
                       // ics_info: reserved, only-long, KBD, max_sfb=2, no predictor
        w.flag(false);
        w.put(0, 2);
        w.flag(true);
        w.put(2, 6);
        w.flag(false);
        // section_data: one section of length 1 (cb 5), one
        // of length 1 (cb 11)
        w.put(5, 4);
        w.put(1, 5);
        w.put(11, 4);
        w.put(1, 5);
        // scale_factor_data: 120-20=100, then 100+4=104
        w.sf_delta(-20);
        w.sf_delta(4);
        // pulse present: 1 pulse (number_pulse=0), start sfb 0,
        // offset 2, amp 3 -> coefficient 2 grows in magnitude
        w.flag(true);
        w.put(0, 2);
        w.put(0, 6);
        w.put(2, 5);
        w.put(3, 4);
        w.flag(false); // no TNS
        w.flag(false); // no gain control
                       // spectral: band 0 (4 coeffs, cb 5 pairs), band 1
                       // (4 coeffs, cb 11 pairs)
        w.tuple(5, &[1, -2]);
        w.tuple(5, &[0, 4]);
        w.tuple(11, &[16 - 1, -7]); // 15: no escape
        w.tuple(11, &[0, 1]);
        w.put(7, 3); // END
        w.bytes()
    }

    #[test]
    fn synthetic_mono_block_decodes_coefficients() {
        let block = decode_raw_data_block(&synthetic_mono(), AacProfile::Lc, 4).unwrap();
        assert_eq!(block.channels.len(), 1);
        assert!(!block.ms_applied);
        assert!(!block.tools.any());
        let ch = &block.channels[0];
        assert_eq!(ch.global_gain, 120);
        assert_eq!(ch.ics.window_sequence, AacWindowSequence::OnlyLong);
        assert_eq!(ch.ics.window_shape, AacWindowShape::Kbd);
        assert_eq!(ch.ics.max_sfb, 2);
        assert_eq!(ch.sect_cb, vec![vec![5, 11]]);
        assert_eq!(ch.scalefactors, vec![vec![100, 104]]);
        // Pulse applied at k=2: 0 -> -3 (zero takes the
        // subtract branch, per spec).
        assert_eq!(&ch.quantized[..8], &[1, -2, -3, 4, 15, -7, 0, 1]);
        assert!(ch.quantized[8..].iter().all(|&q| q == 0));
        assert_eq!(
            &ch.coeff_scalefactor[..8],
            &[100, 100, 100, 100, 104, 104, 104, 104]
        );
        // Dequantized (spec units / 32768): q=1,sf=100 -> 1;
        // q=4,sf=100 -> 4^(4/3); q=1,sf=104 -> 2.
        assert!((ch.spectrum[0] - 1.0 / 32768.0).abs() < 1e-9);
        assert!((ch.spectrum[3] - 4f32.powf(4.0 / 3.0) / 32768.0).abs() < 1e-9);
        assert!((ch.spectrum[7] - 2.0 / 32768.0).abs() < 1e-9);
    }

    #[test]
    fn synthetic_stereo_ms_and_short_grouping() {
        // CPE, common window, eight-short, grouping bits
        // 1110000 -> groups [4,1,1,1,1] windows, max_sfb=1,
        // ms_mask_present=2 (all MS). At 44.1 kHz short band 0
        // is offsets 0..4. cb 7 (unsigned pair max 7).
        let mut w = Writer::default();
        w.put(1, 3); // CPE
        w.put(0, 4);
        w.flag(true); // common_window
        w.flag(false); // ics reserved
        w.put(2, 2); // eight-short
        w.flag(false); // sine
        w.put(1, 4); // max_sfb
        w.put(0b111_0000, 7); // grouping
        w.put(2, 2); // ms all
        for (gain, pair) in [(100u32, [2, -1]), (100, [1, 1])] {
            w.put(gain, 8);
            // section_data: one section (cb 7, length 1) per
            // window group (5 groups; cb 4 bits, length 3).
            for _g in 0..5 {
                w.put(7, 4);
                w.put(1, 3);
            }
            // scale_factor_data: one delta per group; the
            // accumulator stays at 100 with zero deltas.
            for _g in 0..5 {
                w.sf_delta(0);
            }
            w.flag(false); // pulse
            w.flag(false); // tns
            w.flag(false); // gain control
                           // spectral: per group, per band, per window in the
                           // group; band 0 = 4 coeffs = 2 pairs per window.
            for _window in 0..8 {
                w.tuple(7, &pair);
                w.tuple(7, &[0, 0]);
            }
        }
        w.put(7, 3);
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).unwrap();
        assert_eq!(block.channels.len(), 2);
        assert!(block.ms_applied);
        let (l, r) = (&block.channels[0], &block.channels[1]);
        assert_eq!(l.ics.window_group_length, vec![4, 1, 1, 1, 1]);
        assert_eq!(&l.quantized[..4], &[2, -1, 0, 0]);
        assert_eq!(&l.quantized[128..132], &[2, -1, 0, 0]);
        // MS applied on dequantized (sf=100): L'=L+R, R'=L-R.
        let dq = |q: i32| aac_inverse_quantize(q, 100) / 32768.0;
        assert!((l.spectrum[0] - (dq(2) + dq(1))).abs() < 1e-6);
        assert!((r.spectrum[0] - (dq(2) - dq(1))).abs() < 1e-6);
        assert!((l.spectrum[1] - (dq(-1) + dq(1))).abs() < 1e-6);
        assert!((r.spectrum[1] - (dq(-1) - dq(1))).abs() < 1e-6);
    }

    #[test]
    fn synthetic_noise_intensity_flagged_tns_region_clips_empty() {
        // CPE common long window, max_sfb=3: left cb [5,13,0]
        // (noise band), right cb [5,15,0] (intensity band),
        // TNS present on left. Parsing must stay bit-exact
        // and census-flag all three tools (PNS/intensity
        // applied, TNS present). The TNS filter
        // (length 20 from the top of the 49-band table at
        // 44.1 kHz, clipped to min(max_sfb=3, 42) bands)
        // covers no lines, so it applies to nothing.
        let mut w = Writer::default();
        w.put(1, 3);
        w.put(0, 4);
        w.flag(true);
        w.flag(false);
        w.put(0, 2); // only-long
        w.flag(true); // KBD
        w.put(3, 6); // max_sfb
        w.flag(false); // predictor
        w.put(0, 2); // ms none
                     // Left channel
        w.put(110, 8); // global gain
        for cb in [5u32, 13, 0] {
            w.put(cb, 4);
            w.put(1, 5);
        }
        w.sf_delta(-10); // sf 100
        w.put(256 + 30, 9); // first noise: 110-90+30 = 50
                            // band 2 cb 0: no scalefactor bits
        w.flag(false); // pulse
        w.flag(true); // TNS
        w.put(1, 2); // n_filt
        w.flag(true); // coef_res (4-bit coefs)
        w.put(20, 6); // length
        w.put(2, 5); // order
        w.flag(false); // direction
        w.flag(false); // coef_compress
        w.put(3, 4);
        w.put(9, 4);
        w.flag(false); // gain control
        w.tuple(5, &[3, 0]);
        w.tuple(5, &[0, -1]);
        // Right channel
        w.put(110, 8);
        for cb in [5u32, 15, 0] {
            w.put(cb, 4);
            w.put(1, 5);
        }
        w.sf_delta(-10);
        w.sf_delta(7); // intensity position 7
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.tuple(5, &[1, 1]);
        w.tuple(5, &[2, 0]);
        w.put(7, 3);
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).unwrap();
        assert!(block.tools.pns);
        assert!(block.tools.intensity);
        assert_eq!(
            block.tools.describe(),
            "TNS filtering, PNS noise generation, intensity stereo"
        );
        assert!(!block.tns_applied, "region clips to empty");
        assert!(block.tools.tns);
        let (l, r) = (&block.channels[0], &block.channels[1]);
        assert_eq!(l.scalefactors, vec![vec![100, 50, 0]]);
        assert_eq!(r.scalefactors, vec![vec![100, 7, 0]]);
        assert_eq!(l.tns_filters.len(), 1);
        assert_eq!(l.tns_filters[0][0].order, 2);
        assert!(l.tns_filters[0][0].coef_res);
        assert_eq!(l.tns_filters[0][0].coef, vec![3, 9]);
        assert!(!l.tns_applied);
        // Spectrum is the plain dequantized band 0 (sf 100):
        // the empty TNS region changed nothing.
        let dq = |q: i32| aac_inverse_quantize(q, 100) / 32768.0;
        assert!((l.spectrum[0] - dq(3)).abs() < 1e-9);
        assert!((l.spectrum[3] - dq(-1)).abs() < 1e-9);
        assert_eq!(&l.quantized[..4], &[3, 0, 0, -1]);
        assert_eq!(&r.quantized[..4], &[1, 1, 2, 0]);
        // Noise/intensity bands carry no quantized
        // coefficients, but the tools fill the spectrum:
        // left band 1 (offsets 4..8) is PNS noise at coded
        // energy 2^(50/2) spec units, and right band 1 is
        // that noise scaled by 0.5^(0.25*7) (intensity
        // position 7, in phase, no M/S).
        assert!(l.quantized[4..].iter().all(|&q| q == 0));
        assert!(r.quantized[4..].iter().all(|&q| q == 0));
        let noise_energy: f64 = l.spectrum[4..8]
            .iter()
            .map(|x| (f64::from(*x) * 32768.0).powi(2))
            .sum();
        let coded = 2f64.powf(25.0);
        assert!(
            (noise_energy / coded - 1.0).abs() < 1e-4,
            "PNS energy {noise_energy} vs coded {coded}"
        );
        let is_scale = 0.5f32.powf(0.25 * 7.0);
        for k in 4..8 {
            assert!(
                (r.spectrum[k] - l.spectrum[k] * is_scale).abs() < 1e-9,
                "intensity copy at {k}"
            );
        }
    }

    #[test]
    fn tns_reflection_coefficient_formula() {
        // 3-bit indices: sin(pi*v/7) for v >= 0,
        // sin(pi*v/9) for v < 0 (v two's complement).
        let cases = [
            (0u8, false, false, 0.0),
            (1, false, false, 0.4338837391),
            (3, false, false, 0.9749279122),
            (4, false, false, -0.9848077530),
            (7, false, false, -0.3420201433),
            // 4-bit extremes.
            (7, true, false, 0.9945218954),
            (8, true, false, -0.9957341763),
            // Compressed: middle indices are dropped, so
            // transmitted 2/3 (3-bit) mean uncompressed 6/7,
            // and transmitted 4..7 (4-bit) mean 12..15.
            (2, false, true, -0.6427876097),
            (3, false, true, -0.3420201433),
            (4, true, true, -0.6736956436),
            (7, true, true, -0.1837495178),
        ];
        for (index, res, compress, expected) in cases {
            let got = tns_reflection(index, res, compress);
            assert!(
                (got - expected).abs() < 1e-9,
                "index {index} res {res} compress {compress}: {got} vs {expected}"
            );
        }
        // Order-1 LPC is the reflection coefficient itself;
        // order-2 step-up: a = [k1(1+k2), k2].
        let filter = AacTnsFilter {
            length: 12,
            order: 2,
            direction: false,
            coef_res: false,
            coef_compress: false,
            coef: vec![1, 7],
        };
        let lpc = tns_lpc(&filter);
        let (k1, k2) = (0.4338837391f64, -0.3420201433f64);
        assert!((lpc[0] - k1 * (1.0 + k2)).abs() < 1e-9);
        assert!((lpc[1] - k2).abs() < 1e-9);
    }

    /// Synthetic mono LC block, max_sfb=2 at 44.1 kHz (band
    /// offsets 0,4,8; 49 bands in the table), cb 5 in both
    /// bands at scalefactor 100, with the given quantized
    /// coefficients and TNS filters as (length, direction,
    /// raw coef codewords) at coef_res 0 / no compression.
    /// A filter of length 49 covers lines 0..8 (clipped to
    /// max_sfb=2 bands); length 48 covers lines 4..8.
    fn synthetic_tns_mono(quantized: [i32; 8], filters: &[(u32, bool, &[u32])]) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(0, 3); // SCE
        w.put(0, 4); // tag
        w.put(100, 8); // global_gain
        w.flag(false); // ics reserved
        w.put(0, 2); // only-long
        w.flag(true); // KBD
        w.put(2, 6); // max_sfb
        w.flag(false); // predictor
        for _ in 0..2 {
            w.put(5, 4); // cb 5
            w.put(1, 5); // section length 1
        }
        w.sf_delta(0);
        w.sf_delta(0);
        w.flag(false); // pulse
        w.flag(!filters.is_empty()); // TNS present
        if !filters.is_empty() {
            w.put(filters.len() as u32, 2); // n_filt
            w.flag(false); // coef_res: 3-bit
            for &(length, direction, coefs) in filters {
                w.put(length, 6);
                w.put(coefs.len() as u32, 5); // order
                if !coefs.is_empty() {
                    w.flag(direction);
                    w.flag(false); // coef_compress
                    for &coef in coefs {
                        w.put(coef, 3);
                    }
                }
            }
        }
        w.flag(false); // gain control
        for pair in quantized.chunks(2) {
            w.tuple(5, pair);
        }
        w.put(7, 3); // END
        w.bytes()
    }

    #[test]
    fn tns_coefficient_decoding_and_step_up() {
        let filter = |coef_res: bool, coef_compress: bool, coef: Vec<u8>| AacTnsFilter {
            length: 0,
            order: coef.len() as u8,
            direction: false,
            coef_res,
            coef_compress,
            coef,
        };
        // 3-bit resolution, uncompressed: raw 0..8 is the
        // signed range 0,1,2,3,-4,-3,-2,-1 and the
        // reflection coefficients are sin(c/iqfac) with the
        // asymmetric iqfac (known values, ISO/IEC 14496-3
        // §4.6.9.3).
        let rc = aac_tns_reflection_coefficients(&filter(false, false, (0..8).collect()));
        let expected = [
            0.0,
            0.43388373,
            0.78183150,
            0.97492790,
            -0.98480773,
            -0.86602539,
            -0.64278758,
            -0.34202015,
        ];
        for (got, want) in rc.iter().zip(expected) {
            assert!((got - want).abs() < 1e-7, "rc {got} vs {want}");
        }
        // 4-bit resolution: raw 1, 8 (signed -8), 15 (-1).
        let rc = aac_tns_reflection_coefficients(&filter(true, false, vec![1, 8, 15]));
        assert!((rc[0] - 0.20791170).abs() < 1e-7, "{rc:?}");
        assert!((rc[1] + 0.99573416).abs() < 1e-7, "{rc:?}");
        assert!((rc[2] + 0.18374951).abs() < 1e-7, "{rc:?}");
        // Compression drops the top bit of the codeword but
        // not the resolution: 4-bit res, 3-bit codeword 5 is
        // signed -3 at 4-bit resolution; 3-bit res, 2-bit
        // codeword 2 is signed -2 at 3-bit resolution.
        let rc = aac_tns_reflection_coefficients(&filter(true, true, vec![5]));
        assert!((rc[0] + 0.52643216).abs() < 1e-7, "{rc:?}");
        let rc = aac_tns_reflection_coefficients(&filter(false, true, vec![2, 1]));
        assert!((rc[0] + 0.64278758).abs() < 1e-7, "{rc:?}");
        assert!((rc[1] - 0.43388373).abs() < 1e-7, "{rc:?}");

        // Step-up: rc [a, -b] -> lpc [a(1-b), -b];
        // rc [a, a, a] -> [a+2a^2, a+a^2+a^3, a].
        let (a, b) = (0.43388373f32, 0.34202015f32);
        let lpc = aac_tns_lpc_coefficients(&filter(false, false, vec![1, 7]), 12);
        assert!((lpc[0] - a * (1.0 - b)).abs() < 1e-6, "{lpc:?}");
        assert!((lpc[1] + b).abs() < 1e-7, "{lpc:?}");
        let lpc = aac_tns_lpc_coefficients(&filter(false, false, vec![1, 1, 1]), 12);
        assert!((lpc[0] - (a + 2.0 * a * a)).abs() < 1e-6, "{lpc:?}");
        assert!((lpc[1] - (a + a * a + a * a * a)).abs() < 1e-6, "{lpc:?}");
        assert!((lpc[2] - a).abs() < 1e-7, "{lpc:?}");
        // Order clamps to the profile maximum; order 0 is
        // an empty filter.
        let lpc = aac_tns_lpc_coefficients(&filter(false, false, vec![1; 20]), 12);
        assert_eq!(lpc.len(), 12);
        assert!(aac_tns_lpc_coefficients(&filter(false, false, vec![]), 12).is_empty());

        // Normative limits (tables 4.139 / §4.6.9.4).
        assert_eq!(aac_tns_max_bands(0, false), 31);
        assert_eq!(aac_tns_max_bands(4, false), 42);
        assert_eq!(aac_tns_max_bands(5, false), 51);
        assert_eq!(aac_tns_max_bands(11, false), 39);
        assert_eq!(
            aac_tns_max_bands(12, false),
            39,
            "7350 Hz uses the 8 kHz row"
        );
        assert_eq!(aac_tns_max_bands(0, true), 9);
        assert_eq!(aac_tns_max_bands(4, true), 14);
        assert_eq!(aac_tns_max_bands(12, true), 14);
        assert_eq!(aac_tns_max_order(AacProfile::Main, false), 20);
        assert_eq!(aac_tns_max_order(AacProfile::Lc, false), 12);
        assert_eq!(aac_tns_max_order(AacProfile::Ssr, false), 12);
        assert_eq!(aac_tns_max_order(AacProfile::Ltp, false), 12);
        assert_eq!(aac_tns_max_order(AacProfile::Main, true), 7);
        assert_eq!(aac_tns_max_order(AacProfile::Lc, true), 7);
    }

    #[test]
    fn synthetic_tns_upward_downward_and_stacked_regions() {
        // Order-1 filter, coef raw 1 at 3-bit resolution:
        // rc = lpc = a. Dequantized input at sf 100 is
        // q/32768, so a unit impulse gives the all-pole
        // impulse response (-a)^i / 32768 in the filtering
        // direction.
        let a = 0.43388373f32;
        let unit = 1.0 / 32768.0;

        // Upward over lines 0..8, impulse at line 0.
        let block = decode_raw_data_block(
            &synthetic_tns_mono([1, 0, 0, 0, 0, 0, 0, 0], &[(49, false, &[1])]),
            AacProfile::Lc,
            4,
        )
        .unwrap();
        assert!(block.tns_applied && block.channels[0].tns_applied);
        assert!(block.tools.tns && !block.tools.pns && !block.tools.intensity);
        let ch = &block.channels[0];
        for i in 0..8 {
            let want = (-a).powi(i as i32) * unit;
            assert!(
                (ch.spectrum[i] - want).abs() < 1e-9,
                "up {i}: {} vs {want}",
                ch.spectrum[i]
            );
        }
        assert!(ch.spectrum[8..].iter().all(|&x| x == 0.0));
        // Quantized coefficients are untouched by TNS.
        assert_eq!(&ch.quantized[..8], &[1, 0, 0, 0, 0, 0, 0, 0]);

        // Downward over lines 0..8, impulse at line 7: the
        // response runs toward lower lines.
        let block = decode_raw_data_block(
            &synthetic_tns_mono([0, 0, 0, 0, 0, 0, 0, 1], &[(49, true, &[1])]),
            AacProfile::Lc,
            4,
        )
        .unwrap();
        let ch = &block.channels[0];
        for i in 0..8 {
            let want = (-a).powi(7 - i as i32) * unit;
            assert!(
                (ch.spectrum[i] - want).abs() < 1e-9,
                "down {i}: {} vs {want}",
                ch.spectrum[i]
            );
        }

        // Two filters stack downward from the band-table
        // top: length 48 covers bands 1..2 (lines 4..8,
        // coef raw 1, lpc a), then length 1 covers band 0
        // (lines 0..4, coef raw 7 = signed -1, lpc -b).
        // Impulses at lines 0 and 4 stay inside their own
        // regions (no history crosses a region boundary).
        let b = 0.34202015f32;
        let block = decode_raw_data_block(
            &synthetic_tns_mono(
                [1, 0, 0, 0, 1, 0, 0, 0],
                &[(48, false, &[1]), (1, false, &[7])],
            ),
            AacProfile::Lc,
            4,
        )
        .unwrap();
        let ch = &block.channels[0];
        for i in 0..4 {
            let want = b.powi(i as i32) * unit;
            assert!((ch.spectrum[i] - want).abs() < 1e-9, "stack lo {i}");
            let want = (-a).powi(i as i32) * unit;
            assert!((ch.spectrum[4 + i] - want).abs() < 1e-9, "stack hi {i}");
        }

        // Order-0 filter and a length-0 region apply to
        // nothing and do not count as applied.
        let block = decode_raw_data_block(
            &synthetic_tns_mono([1, 0, 0, 0, 0, 0, 0, 0], &[(49, false, &[])]),
            AacProfile::Lc,
            4,
        )
        .unwrap();
        assert!(!block.tns_applied);
        assert!((block.channels[0].spectrum[0] - unit).abs() < 1e-9);
        assert!(block.channels[0].spectrum[1..8].iter().all(|&x| x == 0.0));
    }

    #[test]
    fn synthetic_tns_short_windows_filter_independently() {
        // SCE eight-short, max_sfb=1, no grouping (8
        // groups), cb 7 band 0 (short offsets 0..4 at
        // 44.1 kHz) at sf 100, impulse q=1 at line 0 of
        // every window. TNS per window: length 14 (the
        // whole 14-band short table, clipped to max_sfb=1
        // band = lines 0..4), order 1, coef raw 1 (lpc a),
        // upward. Each window's response must restart at
        // its own line 0.
        let mut w = Writer::default();
        w.put(0, 3); // SCE
        w.put(0, 4);
        w.put(100, 8); // global_gain
        w.flag(false);
        w.put(2, 2); // eight-short
        w.flag(false); // sine
        w.put(1, 4); // max_sfb
        w.put(0, 7); // grouping: 8 groups of 1
        for _g in 0..8 {
            w.put(7, 4); // cb 7
            w.put(1, 3); // section length 1
        }
        for _g in 0..8 {
            w.sf_delta(0);
        }
        w.flag(false); // pulse
        w.flag(true); // TNS
        for _window in 0..8 {
            w.put(1, 1); // n_filt
            w.flag(false); // coef_res 3-bit
            w.put(14, 4); // length
            w.put(1, 3); // order
            w.flag(false); // upward
            w.flag(false); // coef_compress
            w.put(1, 3); // coef raw 1
        }
        w.flag(false); // gain control
        for _window in 0..8 {
            w.tuple(7, &[1, 0]);
            w.tuple(7, &[0, 0]);
        }
        w.put(7, 3);
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).unwrap();
        assert!(block.tns_applied);
        let ch = &block.channels[0];
        assert_eq!(ch.tns_filters.len(), 8);
        let a = 0.43388373f32;
        let unit = 1.0 / 32768.0;
        for window in 0..8 {
            for i in 0..4 {
                let want = (-a).powi(i as i32) * unit;
                let got = ch.spectrum[window * 128 + i];
                assert!(
                    (got - want).abs() < 1e-9,
                    "w{window} line {i}: {got} vs {want}"
                );
            }
            // Line 4 is outside the clipped region.
            assert_eq!(ch.spectrum[window * 128 + 4], 0.0);
        }
    }

    #[test]
    fn synthetic_tns_runs_after_ms_stereo() {
        // CPE common long window, max_sfb=1, ms all bands.
        // Left q=[2,0,0,0], right q=[1,0,0,0] at sf 100;
        // TNS on the left only (length 49 -> lines 0..4,
        // order 1, lpc a, upward). Spec order is MS first,
        // so the filter's input impulse is dq(2)+dq(1) and
        // line 1 is -a*(dq(2)+dq(1)) -- not -a*dq(2), which
        // TNS-before-MS would produce.
        let mut w = Writer::default();
        w.put(1, 3); // CPE
        w.put(0, 4);
        w.flag(true); // common_window
        w.flag(false);
        w.put(0, 2); // only-long
        w.flag(true); // KBD
        w.put(1, 6); // max_sfb
        w.flag(false); // predictor
        w.put(2, 2); // ms all
                     // Left
        w.put(100, 8);
        w.put(5, 4);
        w.put(1, 5);
        w.sf_delta(0);
        w.flag(false); // pulse
        w.flag(true); // TNS
        w.put(1, 2); // n_filt
        w.flag(false); // coef_res
        w.put(49, 6); // length
        w.put(1, 5); // order
        w.flag(false); // upward
        w.flag(false); // coef_compress
        w.put(1, 3); // coef raw 1
        w.flag(false); // gain control
        w.tuple(5, &[2, 0]);
        w.tuple(5, &[0, 0]);
        // Right
        w.put(100, 8);
        w.put(5, 4);
        w.put(1, 5);
        w.sf_delta(0);
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.tuple(5, &[1, 0]);
        w.tuple(5, &[0, 0]);
        w.put(7, 3);
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).unwrap();
        assert!(block.ms_applied && block.tns_applied);
        let (l, r) = (&block.channels[0], &block.channels[1]);
        assert!(l.tns_applied && !r.tns_applied);
        let dq = |q: i32| aac_inverse_quantize(q, 100) / 32768.0;
        let a = 0.43388373f32;
        let mid = dq(2) + dq(1);
        assert!((l.spectrum[0] - mid).abs() < 1e-9);
        assert!((l.spectrum[1] + a * mid).abs() < 1e-9, "{}", l.spectrum[1]);
        assert!((l.spectrum[2] - a * a * mid).abs() < 1e-9);
        assert!((r.spectrum[0] - (dq(2) - dq(1))).abs() < 1e-9);
        assert!(r.spectrum[1..4].iter().all(|&x| x == 0.0));
    }

    #[test]
    fn fill_element_sbr_payload_is_parsed_and_flagged() {
        // Synthetic mono block (as synthetic_mono) followed by
        // a fill element carrying SBR data for the SCE, then
        // END. Rebuild the mono prefix without its END by
        // replaying the same writer steps via synthetic_mono
        // is not possible (bit-packed), so construct directly:
        // SCE with max_sfb=0 (no sections/spectral data).
        let mut w = Writer::default();
        w.put(0, 3); // SCE
        w.put(0, 4); // tag
        w.put(100, 8); // global_gain
        w.flag(false);
        w.put(0, 2); // only-long
        w.flag(true); // KBD
        w.put(0, 6); // max_sfb=0
        w.flag(false); // predictor
        w.flag(false); // pulse
        w.flag(false); // tns
        w.flag(false); // gain control
                       // fill_element: count bytes = extension_type nibble +
                       // SBR payload, padded to a whole byte count.
                       // SBR payload: header_flag, header (no extras),
                       // data_extra=0, FIXFIX num_env=2, freq_res, dtdf.
                       // Full payload at a 22050 Hz core (sf index 7), so
                       // the SBR tables derive at 44100 Hz: 16 high bands,
                       // 3 noise bands. Flat envelope q=0, noise q=12.
        let mut sbr = Writer::default();
        sbr.flag(true);
        sbr.flag(false); // amp_res 1.5 dB
        sbr.put(4, 4); // start_freq
        sbr.put(8, 4); // stop_freq
        sbr.put(0, 3); // xover_band
        sbr.put(0, 2); // reserved
        sbr.flag(false);
        sbr.flag(false);
        sbr.flag(false); // data_extra
        sbr.put(0, 2); // FIXFIX
        sbr.put(1, 2); // num_env=2
        sbr.flag(true); // freq_res
        sbr.flag(false); // df_env[0] frequency
        sbr.flag(false); // df_env[1]
        sbr.flag(false); // df_noise[0]
        sbr.flag(false); // df_noise[1]
        for _ in 0..3 {
            sbr.put(2, 2); // invf intermediate
        }
        for _ in 0..2 {
            sbr.put(0, 7); // envelope start q=0
            for _ in 0..15 {
                sbr.put(0, 2); // F_ENV_1_5 zero delta
            }
        }
        for _ in 0..2 {
            sbr.put(12, 5); // noise start q=12
            sbr.put(0, 1); // F_ENV_3 zero delta
            sbr.put(0, 1);
        }
        sbr.flag(false); // no harmonics
        sbr.flag(false); // no extended data
        let payload_bits = sbr.bits.len();
        let count = (4 + payload_bits).div_ceil(8);
        w.put(6, 3); // fill element id
        if count < 15 {
            w.put(count as u32, 4);
        } else {
            w.put(15, 4);
            w.put((count - 14) as u32, 8);
        }
        w.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
        for &bit in &sbr.bits {
            w.flag(bit);
        }
        for _ in 0..(count * 8 - 4 - payload_bits) {
            w.flag(false);
        }
        w.put(7, 3); // END
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 7).unwrap();
        assert_eq!(block.channels.len(), 1);
        assert!(block.tools.sbr);
        assert!(block.tools.any());
        assert_eq!(block.sbr.len(), 1);
        assert!(block.sbr_error.is_none(), "{:?}", block.sbr_error);
        let decoded = &block.sbr[0];
        assert_eq!(decoded.header.start_freq, 4);
        assert_eq!(decoded.extension.channels[0].num_env, 2);
        assert_eq!(decoded.channels[0].envelopes, vec![vec![0; 16]; 2]);
        assert_eq!(decoded.channels[0].noise, vec![vec![12; 3]; 2]);
        assert!(decoded.unparsed_bits < 8);

        // SBR fill before any channel element is an error,
        // and a plain fill element still skips cleanly.
        let mut w = Writer::default();
        w.put(6, 3);
        w.put(1, 4);
        w.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
        w.put(0, 4);
        w.put(7, 3);
        assert!(decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).is_err());

        // A malformed SBR payload after a channel element
        // does not sink the LC core: the block decodes with
        // the failure recorded and no SBR data attached.
        let mut w = Writer::default();
        w.put(0, 3); // SCE
        w.put(0, 4);
        w.put(100, 8);
        w.flag(false);
        w.put(0, 2);
        w.flag(true);
        w.put(0, 6); // max_sfb=0
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.flag(false);
        w.put(6, 3); // fill
        w.put(2, 4); // count = 2 bytes
        w.put(crate::aac_sbr::EXT_SBR_DATA as u32, 4);
        w.put(0xFF, 8);
        w.put(0xF, 4);
        w.put(7, 3); // END
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 7).unwrap();
        assert_eq!(block.channels.len(), 1);
        assert!(block.tools.sbr);
        assert!(block.sbr.is_empty());
        assert!(block.sbr_error.is_some(), "malformed SBR recorded");
    }

    #[test]
    fn program_config_element_parses_layout_and_comment() {
        // PCE (front SCE tag 0, comment "hi") before the
        // synthetic mono SCE: layout exposed, audio intact.
        let mut w = Writer::default();
        w.put(5, 3); // PCE
        w.put(0, 4); // tag
        w.put(1, 2); // profile LC
        w.put(4, 4); // 44.1 kHz
        w.put(1, 4); // num_front
        w.put(0, 4); // num_side
        w.put(0, 4); // num_back
        w.put(0, 2); // num_lfe
        w.put(0, 3); // num_assoc
        w.put(0, 4); // num_cc
        w.flag(false); // mono mixdown
        w.flag(false); // stereo mixdown
        w.flag(false); // matrix mixdown
        w.flag(false); // front[0] is SCE
        w.put(0, 4); // front[0] tag
        while w.bits.len() % 8 != 0 {
            w.flag(false); // byte_alignment
        }
        w.put(2, 8);
        w.put(u32::from(b'h'), 8);
        w.put(u32::from(b'i'), 8);
        for byte in synthetic_mono() {
            w.put(u32::from(byte), 8);
        }
        let block = decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4).unwrap();
        let pce = block.program_config.expect("PCE parsed");
        assert_eq!(pce.profile, 1);
        assert_eq!(pce.sampling_frequency_index, 4);
        assert_eq!(
            pce.front,
            vec![AacPceElement {
                is_cpe: false,
                tag: 0
            }]
        );
        assert_eq!(pce.channel_count(), 1);
        assert_eq!(pce.comment, b"hi");
        assert_eq!(block.elements[0].kind, AacElementKind::ProgramConfig);
        assert_eq!(block.channels.len(), 1);
        assert_eq!(&block.channels[0].quantized[..4], &[1, -2, -3, 4]);
        let scanned = scan_program_config(&w.bytes()).expect("scan PCE");
        assert_eq!(scanned.channel_count(), 1);
        assert_eq!(scanned.layout_label(), "front SCE");
        assert!(scan_program_config(&synthetic_mono()).is_none());
        assert!(scan_program_config(&[]).is_none());
    }

    #[test]
    fn malformed_blocks_error_without_panic() {
        // Empty, END only, coupling, reserved cb 12,
        // max_sfb too large, truncated spectral data.
        assert!(decode_raw_data_block(&[], AacProfile::Lc, 4).is_err());
        assert!(decode_raw_data_block(&[0b1110_0000], AacProfile::Lc, 4).is_err());
        let mut w = Writer::default();
        w.put(2, 3); // CCE
        w.put(0, 4);
        match decode_raw_data_block(&w.bytes(), AacProfile::Lc, 4) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("coupling"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        let mono = synthetic_mono();
        for cut in 0..mono.len() {
            // Every truncation either errors or (only when the
            // cut removes just END/padding) still decodes the
            // same coefficients; never panics.
            if let Ok(block) = decode_raw_data_block(&mono[..cut], AacProfile::Lc, 4) {
                assert_eq!(
                    &block.channels[0].quantized[..8],
                    &[1, -2, -3, 4, 15, -7, 0, 1]
                );
            }
        }
        // Random garbage never panics.
        let mut state = 0x9e37_79b9u32;
        for _ in 0..200 {
            let len = (state >> 16) as usize % 64;
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect();
            if let Ok(block) = decode_raw_data_block(&data, AacProfile::Lc, 4) {
                for ch in &block.channels {
                    assert!(ch.spectrum.iter().all(|x| x.is_finite()));
                }
            }
        }
        assert!(decode_raw_data_block(&mono, AacProfile::Lc, 13).is_err());
    }

    #[test]
    fn element_spans_and_termination_are_recorded() {
        // Synthetic mono block: one SCE, END-terminated, span
        // starts after the 3-bit id and ends 3 bits before
        // bits_consumed (the END id itself).
        let block = decode_raw_data_block(&synthetic_mono(), AacProfile::Lc, 4).unwrap();
        assert!(block.terminated);
        assert_eq!(block.elements.len(), 1);
        let span = block.elements[0];
        assert_eq!(span.kind, AacElementKind::SingleChannel);
        assert_eq!(span.content_start_bit, 3);
        assert_eq!(span.content_end_bit + 3, block.bits_consumed);
        assert_eq!(span.second_ics_start_bit, None);

        // Stereo fixture frame 1: one CPE whose second ICS
        // starts strictly inside the element span.
        let data = include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.aac");
        let index = crate::aac::AdtsIndex::parse(data).unwrap();
        let frame = index.frames()[1];
        let block = decode_raw_data_block(
            &data[frame.payload_range()],
            frame.header.profile,
            frame.header.sampling_frequency_index,
        )
        .unwrap();
        assert!(block.terminated);
        assert_eq!(block.elements.len(), 1);
        let span = block.elements[0];
        assert_eq!(span.kind, AacElementKind::ChannelPair);
        let second = span.second_ics_start_bit.unwrap();
        assert!(second > span.content_start_bit && second < span.content_end_bit);
    }

    #[test]
    fn fixture_payload_truncation_and_mutation_never_panic() {
        // Every truncation and single-byte mutation of a
        // real stereo CPE payload and a mono SCE payload.
        // Errors and Unsupported are fine; panics are not.
        for (data, frame_no) in [
            (
                &include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.aac")[..],
                1usize,
            ),
            (
                &include_bytes!("../tests/fixtures/aac-lc-mono-ffmpeg.aac")[..],
                1usize,
            ),
        ] {
            let index = crate::aac::AdtsIndex::parse(data).unwrap();
            let frame = index.frames()[frame_no];
            let payload = &data[frame.payload_range()];
            for cut in 0..=payload.len() {
                let _ = decode_raw_data_block(
                    &payload[..cut],
                    frame.header.profile,
                    frame.header.sampling_frequency_index,
                );
            }
            for at in 0..payload.len() {
                for mutated_byte in [payload[at] ^ 0xFF, payload[at] ^ 0x01, 0] {
                    let mut mutated = payload.to_vec();
                    mutated[at] = mutated_byte;
                    let _ = decode_raw_data_block(
                        &mutated,
                        frame.header.profile,
                        frame.header.sampling_frequency_index,
                    );
                }
            }
        }
    }
    /// Decode an ADTS fixture end to end (spectral stage +
    /// filterbank) and return interleaved PCM plus a census
    /// of what the stream actually used.
    #[derive(Default, Debug)]
    struct Census {
        frames: usize,
        codebooks: [usize; 16],
        sequences: [usize; 4],
        ms_frames: usize,
        tns_applied_frames: usize,
        tns_frames: usize,
        pns_frames: usize,
        intensity_frames: usize,
        nonzero_coeffs: usize,
        max_abs_coeff: i32,
    }

    fn decode_fixture(data: &[u8]) -> (Vec<f32>, usize, Census) {
        let index = crate::aac::AdtsIndex::parse(data).unwrap();
        let header = index.first_header();
        let channels = header.channels.unwrap() as usize;
        let mut filterbanks: Vec<crate::aac_synth::AacFilterbank> = (0..channels)
            .map(|_| crate::aac_synth::AacFilterbank::new())
            .collect();
        let mut pcm = Vec::new();
        let mut census = Census::default();
        let mut tools_state = AacToolsState::new();
        for (fi, frame) in index.frames().iter().enumerate() {
            let payload = &data[frame.payload_range()];
            let block = decode_raw_data_block_with_state(
                payload,
                frame.header.profile,
                frame.header.sampling_frequency_index,
                &mut tools_state,
            )
            .unwrap_or_else(|e| panic!("frame {fi}: {e}"));
            assert_eq!(block.channels.len(), channels);
            census.frames += 1;
            census.ms_frames += usize::from(block.ms_applied);
            census.tns_applied_frames += usize::from(block.tns_applied);
            census.tns_frames += usize::from(block.tools.tns);
            census.pns_frames += usize::from(block.tools.pns);
            census.intensity_frames += usize::from(block.tools.intensity);
            let mut frame_pcm: Vec<[f32; 1024]> = Vec::new();
            for (c, ch) in block.channels.iter().enumerate() {
                census.sequences[ch.ics.window_sequence.bits() as usize] += 1;
                for group in &ch.sect_cb {
                    for &cb in group {
                        census.codebooks[cb as usize] += 1;
                    }
                }
                census.nonzero_coeffs += ch.quantized.iter().filter(|&&q| q != 0).count();
                census.max_abs_coeff = census
                    .max_abs_coeff
                    .max(ch.quantized.iter().map(|q| q.abs()).max().unwrap());
                frame_pcm.push(
                    filterbanks[c]
                        .process(ch.ics.window_sequence, ch.ics.window_shape, &ch.spectrum)
                        .unwrap(),
                );
            }
            for i in 0..1024 {
                for c in 0..channels {
                    pcm.push(frame_pcm[c][i]);
                }
            }
        }
        (pcm, channels, census)
    }

    #[test]
    fn ffmpeg_fixtures_decode_to_reference_pcm() {
        // Fixtures: ffmpeg 8.1.2 native AAC-LC encoder, ADTS.
        // Stereo: 2 s 44.1 kHz chirp+sines at 128 kbit/s.
        // Mono: 1 s 32 kHz sines at 64 kbit/s. Reference PCM
        // stats below are from ffmpeg's own decode of the
        // same files (f32le), pinned with tolerances that
        // absorb IMDCT rounding and the decoder-chosen PNS
        // noise sequence but not syntax errors. Measured
        // sample-wise against ffmpeg's decode with tools
        // applied: stereo RMS error 3.8e-4 (58 dB SNR),
        // mono 3.3e-4 (59 dB); before TNS/PNS/intensity
        // application stereo was 2.1e-3 (43 dB). Peak is a
        // single sample, so decoder-chosen PNS noise moves it
        // more (measured mono diff 4.9e-4); 1e-3 peak / 5e-4
        // RMS tolerances still catch syntax errors.
        for (name, data, channels, rms, peak) in [
            (
                "stereo",
                &include_bytes!("../tests/fixtures/aac-lc-stereo-ffmpeg.aac")[..],
                2usize,
                [0.304671f64, 0.308415],
                [0.792548f64, 0.755258],
            ),
            (
                "mono",
                &include_bytes!("../tests/fixtures/aac-lc-mono-ffmpeg.aac")[..],
                1,
                [0.305738, 0.0],
                [0.897368, 0.0],
            ),
        ] {
            let (pcm, got_channels, census) = decode_fixture(data);
            assert_eq!(got_channels, channels, "{name}");
            // Census pins what the fixtures actually exercise,
            // so the PCM match above cannot silently stop
            // covering a tool/codebook/window sequence.
            if name == "stereo" {
                assert_eq!(census.frames, 88);
                assert_eq!(census.sequences, [164, 4, 6, 2]); // long/start/short/stop
                assert!(census.codebooks[1..=11].iter().all(|&n| n > 0));
                assert_eq!(census.ms_frames, 86);
                assert_eq!(census.tns_applied_frames, 5);
                assert_eq!(census.pns_frames, 87);
                assert_eq!(census.intensity_frames, 19);
                assert!(census.max_abs_coeff > 16, "escape range exercised");
            } else {
                assert_eq!(census.frames, 33);
                assert_eq!(census.sequences, [27, 2, 3, 1]);
                assert_eq!(census.tns_applied_frames, 0);
                assert_eq!(census.pns_frames, 20);
                assert!(census.max_abs_coeff > 16, "escape range exercised");
            }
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
            }
        }
    }
}
