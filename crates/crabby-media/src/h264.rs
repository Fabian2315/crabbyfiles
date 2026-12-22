//! H.264 / AVC stage-1+2 structure parsing, pure Rust.
//!
//! What is real here (ITU-T H.264 syntax, transcribed from the
//! specification's syntax tables — no reference-implementation
//! tables are copied; the CAVLC VLC tables are the normative
//! Tables 9-4/9-5/9-7..9-10, provenance flagged below):
//! - NAL unit splitting for both carriage forms: Annex B start
//!   codes and AVCC length-prefixed samples, plus `avcC`
//!   (AVCDecoderConfigurationRecord) parsing.
//! - RBSP emulation-prevention removal and an Exp-Golomb bit
//!   reader with hard bounds (every read is checked; corrupt
//!   input is `Invalid`, never a panic or a giant allocation).
//! - Sequence parameter sets: profile/level, chroma format and
//!   bit depths, frame-number/POC configuration, reference
//!   frame count, picture size in macroblocks with frame
//!   cropping applied, and the VUI block (aspect ratio, video
//!   signal type, timing/fixed-frame-rate, HRD presence,
//!   bitstream restrictions). Scaling matrices are walked and
//!   skipped, not retained.
//! - Picture parameter sets: entropy mode (CAVLC/CABAC), slice
//!   groups, default reference indices, weighted prediction,
//!   initial QP/QS, chroma QP offsets, deblocking control,
//!   constrained intra, redundant pictures, and the
//!   transform-8x8 extension when the SPS is known.
//! - Slice headers through `slice_qp_delta` and the deblocking
//!   controls: first macroblock, slice type, frame number, IDR
//!   id, picture order count fields, reference-list
//!   modification, prediction weight table, decoded-reference
//!   marking (MMCO), and CABAC init id.
//! - Stage 2: the CAVLC macroblock layer of I slices
//!   (`parse_cavlc_i_slice`): mb_type (I_NxN / I_16x16 /
//!   I_PCM), resolved Intra_4x4 modes, intra chroma mode,
//!   coded block pattern, mb_qp_delta tracking, and CAVLC
//!   residual coefficient levels in scan order (luma,
//!   Intra16x16 DC/AC, chroma DC/AC), ending exactly at
//!   the RBSP trailing stop bit.
//! - Stage 3: the CAVLC macroblock layer of P slices
//!   (`parse_cavlc_slice`): mb_skip_run, P mb_type
//!   (P_L0_16x16 / 16x8 / 8x16 / P_8x8 / P_8x8ref0) with
//!   sub_mb_type, ref_idx_l0 (te(v)), mvd_l0 per partition
//!   and sub-partition, intra-in-P macroblocks (I_NxN /
//!   I_16x16 / I_PCM at P mb_type 5 / 6..29 / 30), the
//!   inter coded-block-pattern mapping, mb_qp_delta
//!   tracking (skipped macroblocks carry the previous QP),
//!   and the same CAVLC residual machinery as I slices,
//!   ending exactly at the RBSP trailing stop bit.
//! - Stage 4: the 8x8-transform CAVLC layer
//!   (`transform_8x8_mode_flag = 1`): `transform_size_8x8_flag`
//!   in both syntax positions (before `mb_pred` for I_NxN,
//!   making it Intra_8x8 with per-8x8 prediction modes;
//!   after `coded_block_pattern` for eligible inter
//!   macroblocks), and the CAVLC 8x8 residual — four 4x4
//!   `residual_block_cavlc` sub-blocks per coded 8x8 block,
//!   interleaved into 64-coefficient scan order
//!   (`LumaLevel8x8[i][4*j + i4x4]`), ending exactly at
//!   the RBSP trailing stop bit.
//! - Stage 5: CABAC stage 1 for I slices
//!   (`parse_cabac_i_slice`): the §9.3 arithmetic decoder
//!   (decision / bypass / terminate bins with
//!   renormalisation), I-slice context initialisation from
//!   the slice QP, and the macroblock header layer —
//!   mb_type (I_NxN / I_16x16), `transform_size_8x8_flag`,
//!   resolved Intra_4x4 / Intra_8x8 modes, intra chroma
//!   mode, coded block pattern, mb_qp_delta, the
//!   Intra_16x16 DC `coded_block_flag`, and the per-
//!   macroblock `end_of_slice_flag` terminate bin. A slice
//!   whose macroblocks carry no residual (I_NxN with CBP 0,
//!   I_16x16 with CBP 0 and DC coded_block_flag 0) is
//!   consumed exactly to its end_of_slice terminate bin.
//! - Stage 6: CABAC residual coefficients for I slices
//!   (`residual_block_cabac`, §7.3.5.3.2): coded_block_flag
//!   with neighbour-derived contexts for every ctxBlockCat
//!   (0 Intra_16x16 DC, 1 Intra_16x16 AC, 2 luma 4x4,
//!   3 chroma DC, 4 chroma AC, 5 luma 8x8 — the 8x8 block
//!   carries no coded_block_flag syntax), the
//!   significant/last-significant coefficient maps (frame
//!   and field context offsets; Table 9-34 scan-position
//!   maps for 8x8, levelListIdx for 4x4, Min(idx, 2) for
//!   chroma DC), and coeff_abs_level_minus1 (TU prefix
//!   cMax 14 with eq1/gt1 contexts, EG0 bypass suffix)
//!   with bypass coeff_sign_flag, levels decoded in
//!   reverse scan order and reported in scan order.
//!   Field/MBAFF pictures still report `Unsupported`
//!   before slice data, so the field context offsets are
//!   initialised and mapped but not yet exercised by a
//!   field slice.
//! - Stage 7: CABAC P slices (`parse_cabac_p_slice`,
//!   `cabac_init_idc` 0/1/2): `mb_skip_flag`, the inter
//!   mb_type prefix (P_L0_16x16 / 16x8 / 8x16 / P_8x8;
//!   P_8x8ref0 has no CABAC binarization) and the
//!   intra-in-P suffix (I_NxN / I_16x16 at P mb_type
//!   5 / 6..29), `sub_mb_type`, `ref_idx_l0` (unary,
//!   neighbour-derived first-bin context), `mvd_l0`
//!   (UEG3: context-coded TU prefix with the
//!   neighbouring-partition absolute-mvd context,
//!   bypass EG3 suffix and sign), inter
//!   `transform_size_8x8_flag` after the coded block
//!   pattern, mb_qp_delta, and the stage-6 residual
//!   machinery with P-slice context initialisation
//!   selected by `cabac_init_idc` (§9.3.1.1; contexts
//!   60..=69 are idc-independent), ending exactly at
//!   the final `end_of_slice_flag` terminate bin.
//!   I slices carry no `cabac_init_idc`; their table
//!   is fixed.
//! - Stage 8: CABAC B slices (`parse_cabac_b_slice`,
//!   `cabac_init_idc` 0/1/2): `mb_skip_flag` (B_Skip),
//!   the B mb_type prefix (B_Direct_16x16, L0/L1/Bi
//!   16x16, the 16x8/8x16 prediction-mode pairs, B_8x8)
//!   and the intra-in-B suffix (I_NxN / I_16x16 at B
//!   mb_type 23 / 24..47), B `sub_mb_type` (direct /
//!   L0 / L1 / Bi 8x8, 8x4, 4x8 and 4x4), `ref_idx_l0`
//!   and `ref_idx_l1`, `mvd_l0` and `mvd_l1` with
//!   per-list neighbour contexts (a direct, intra or
//!   wrong-list neighbour contributes cond term 0),
//!   inter `transform_size_8x8_flag` with the
//!   direct-8x8-inference eligibility rule, CBP,
//!   mb_qp_delta and the stage-6 residual machinery,
//!   ending exactly at the final `end_of_slice_flag`
//!   terminate bin. Direct-mode motion vectors are
//!   not derived (no picture is reconstructed), so a
//!   direct partition reports its prediction mode with
//!   no ref_idx/mvd syntax.
//!
//! What is not: no picture is reconstructed — intra/inter
//! prediction, inverse transform/quantisation, motion
//! compensation and the loop filter are not done (motion
//! vectors are reported as signalled mvd_l0 differences,
//! not resolved against predictors), CABAC I_PCM sample
//! decoding, CABAC SP/SI macroblock layers, and CAVLC
//! B/SP/SI macroblock layers report `Unsupported` naming
//! the feature and macroblock, and H.264 stays
//! indexed-only in
//! [`crate::video`] (`decodable` false, frames report
//! `Unsupported` naming the codec). This module is the
//! verified structural foundation a decoder would build on,
//! the same staged shape as the AAC/SILK work. Slice data
//! partitions (types 2-4), SVC/MVC extensions (types 14/15/20),
//! and filler/SEI payload interpretation are named/skipped,
//! not parsed.

use crate::decoder::{DecodeError, DecodeResult};

fn invalid(what: impl Into<String>) -> DecodeError {
    DecodeError::Invalid(format!("H.264: {}", what.into()))
}

/// NAL unit types this layer distinguishes (H.264 Table 7-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NalType {
    Slice,
    SliceDataPartitionA,
    SliceDataPartitionB,
    SliceDataPartitionC,
    IdrSlice,
    Sei,
    Sps,
    Pps,
    Aud,
    EndOfSequence,
    EndOfStream,
    Filler,
    SpsExtension,
    Prefix,
    SubsetSps,
    DepthParameterSet,
    AuxiliarySlice,
    SliceExtension,
    Other(u8),
}

impl NalType {
    pub fn from_id(id: u8) -> Self {
        match id {
            1 => Self::Slice,
            2 => Self::SliceDataPartitionA,
            3 => Self::SliceDataPartitionB,
            4 => Self::SliceDataPartitionC,
            5 => Self::IdrSlice,
            6 => Self::Sei,
            7 => Self::Sps,
            8 => Self::Pps,
            9 => Self::Aud,
            10 => Self::EndOfSequence,
            11 => Self::EndOfStream,
            12 => Self::Filler,
            13 => Self::SpsExtension,
            14 => Self::Prefix,
            15 => Self::SubsetSps,
            16 => Self::DepthParameterSet,
            19 => Self::AuxiliarySlice,
            20 => Self::SliceExtension,
            other => Self::Other(other),
        }
    }
    pub fn id(self) -> u8 {
        match self {
            Self::Slice => 1,
            Self::SliceDataPartitionA => 2,
            Self::SliceDataPartitionB => 3,
            Self::SliceDataPartitionC => 4,
            Self::IdrSlice => 5,
            Self::Sei => 6,
            Self::Sps => 7,
            Self::Pps => 8,
            Self::Aud => 9,
            Self::EndOfSequence => 10,
            Self::EndOfStream => 11,
            Self::Filler => 12,
            Self::SpsExtension => 13,
            Self::Prefix => 14,
            Self::SubsetSps => 15,
            Self::DepthParameterSet => 16,
            Self::AuxiliarySlice => 19,
            Self::SliceExtension => 20,
            Self::Other(id) => id,
        }
    }
    pub fn is_slice(self) -> bool {
        matches!(self, Self::Slice | Self::IdrSlice)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NalHeader {
    pub nal_ref_idc: u8,
    pub nal_type: NalType,
}

pub fn parse_nal_header(nal: &[u8]) -> DecodeResult<NalHeader> {
    let b = *nal.first().ok_or_else(|| invalid("empty NAL unit"))?;
    if b & 0x80 != 0 {
        return Err(invalid("forbidden_zero_bit set in NAL header"));
    }
    Ok(NalHeader {
        nal_ref_idc: (b >> 5) & 0x3,
        nal_type: NalType::from_id(b & 0x1f),
    })
}

/// Split an Annex B byte stream into NAL units (header byte
/// included, start codes and trailing zero bytes excluded).
/// Leading garbage before the first start code is skipped, as
/// Annex B permits; a stream with no start code yields none.
pub fn split_annex_b(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            // 00 00 00 01: the extra zero belongs to the prefix.
            let prefix = if i > 0 && data[i - 1] == 0 { i - 1 } else { i };
            starts.push((prefix, i + 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(starts.len());
    for (idx, &(_, begin)) in starts.iter().enumerate() {
        let end = starts
            .get(idx + 1)
            .map(|&(prefix, _)| prefix)
            .unwrap_or(data.len());
        let mut nal = &data[begin..end];
        while nal.last() == Some(&0) {
            nal = &nal[..nal.len() - 1];
        }
        if !nal.is_empty() {
            out.push(nal);
        }
    }
    out
}

/// Split one AVCC sample (length-prefixed NAL units).
/// `length_size` is 1, 2 or 4 (from `avcC`); anything else,
/// or a length running past the sample, is `Invalid`.
pub fn split_length_prefixed(data: &[u8], length_size: usize) -> DecodeResult<Vec<&[u8]>> {
    if !matches!(length_size, 1 | 2 | 4) {
        return Err(invalid(format!(
            "AVCC length size {length_size} is not 1, 2 or 4"
        )));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + length_size > data.len() {
            return Err(invalid("truncated NAL length prefix in sample"));
        }
        let mut len = 0usize;
        for &b in &data[pos..pos + length_size] {
            len = (len << 8) | b as usize;
        }
        pos += length_size;
        if len == 0 || pos + len > data.len() {
            return Err(invalid("NAL length runs past end of sample"));
        }
        out.push(&data[pos..pos + len]);
        pos += len;
    }
    Ok(out)
}

/// Remove emulation-prevention bytes (`00 00 03` -> `00 00`)
/// from a NAL payload (header byte excluded by the caller).
pub fn rbsp_unescape(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len());
    let mut zeros = 0usize;
    for &b in payload {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

/// Bounded MSB-first bit reader over an RBSP.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // bit position
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn bit(&mut self) -> DecodeResult<u32> {
        let byte = self
            .data
            .get(self.pos / 8)
            .ok_or_else(|| invalid("RBSP overrun"))?;
        let v = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        Ok(v as u32)
    }
    fn bits(&mut self, n: u32) -> DecodeResult<u32> {
        if n > 32 {
            return Err(invalid("bit field wider than 32"));
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }
    fn flag(&mut self) -> DecodeResult<bool> {
        Ok(self.bit()? == 1)
    }
    /// Unsigned Exp-Golomb ue(v). Leading-zero runs beyond 24
    /// cannot occur in a valid stream (every ue field here is
    /// bounded far below 2^25) and are refused: a 31-zero
    /// prefix yields values near u32::MAX, and callers'
    /// `ue()? + const` then overflows (debug panic, release
    /// wrap past the field caps).
    fn ue(&mut self) -> DecodeResult<u32> {
        let mut zeros = 0u32;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 24 {
                return Err(invalid("Exp-Golomb prefix too long"));
            }
        }
        if zeros == 0 {
            return Ok(0);
        }
        let suffix = self.bits(zeros)?;
        Ok((1u32 << zeros) - 1 + suffix)
    }
    /// Signed Exp-Golomb se(v).
    fn se(&mut self) -> DecodeResult<i32> {
        let code = self.ue()? as i64;
        let v = if code % 2 == 1 {
            (code + 1) / 2
        } else {
            -(code / 2)
        };
        Ok(v as i32)
    }
    fn more_rbsp_data(&self) -> bool {
        // True when bits remain beyond the rbsp_stop_one_bit:
        // the next set bit is not the final set bit of the RBSP.
        let total = self.data.len() * 8;
        let mut last_set = None;
        for p in self.pos..total {
            if (self.data[p / 8] >> (7 - (p % 8))) & 1 == 1 {
                last_set = Some(p);
            }
        }
        match last_set {
            None => false,
            Some(p) => p > self.pos,
        }
    }
}

/// `avcC` AVCDecoderConfigurationRecord.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvccConfig {
    pub profile_idc: u8,
    pub constraint_flags: u8,
    pub level_idc: u8,
    /// Bytes per NAL length prefix in samples (1, 2 or 4).
    pub length_size: usize,
    /// SPS NAL units (header included), as stored.
    pub sps_nals: Vec<Vec<u8>>,
    /// PPS NAL units (header included), as stored.
    pub pps_nals: Vec<Vec<u8>>,
    /// Extension fields present for High-family profiles
    /// (chroma format / bit depths), when the record carries
    /// them; `None` for Baseline/Main records.
    pub chroma_format_idc: Option<u8>,
    pub bit_depth_luma_minus8: Option<u8>,
    pub bit_depth_chroma_minus8: Option<u8>,
}

pub fn parse_avcc(data: &[u8]) -> DecodeResult<AvccConfig> {
    if data.len() < 7 {
        return Err(invalid("avcC record too short"));
    }
    if data[0] != 1 {
        return Err(invalid(format!(
            "avcC configurationVersion {} is not 1",
            data[0]
        )));
    }
    let length_size = (data[4] & 0x03) as usize + 1;
    if length_size == 3 {
        return Err(invalid("avcC lengthSizeMinusOne 2 is reserved"));
    }
    let mut pos = 5usize;
    let read_nals = |data: &[u8], pos: &mut usize, count: usize| -> DecodeResult<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for _ in 0..count {
            if *pos + 2 > data.len() {
                return Err(invalid("avcC truncated in parameter set length"));
            }
            let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
            *pos += 2;
            if len == 0 || *pos + len > data.len() {
                return Err(invalid("avcC parameter set runs past record"));
            }
            out.push(data[*pos..*pos + len].to_vec());
            *pos += len;
        }
        Ok(out)
    };
    let num_sps = (data[pos] & 0x1f) as usize;
    pos += 1;
    let sps_nals = read_nals(data, &mut pos, num_sps)?;
    if pos >= data.len() {
        return Err(invalid("avcC truncated before PPS count"));
    }
    let num_pps = data[pos] as usize;
    pos += 1;
    let pps_nals = read_nals(data, &mut pos, num_pps)?;
    let (mut chroma, mut bd_luma, mut bd_chroma) = (None, None, None);
    if matches!(data[1], 100 | 110 | 122 | 144) && pos + 4 <= data.len() {
        chroma = Some(data[pos] & 0x03);
        bd_luma = Some(data[pos + 1] & 0x07);
        bd_chroma = Some(data[pos + 2] & 0x07);
    }
    Ok(AvccConfig {
        profile_idc: data[1],
        constraint_flags: data[2],
        level_idc: data[3],
        length_size,
        sps_nals,
        pps_nals,
        chroma_format_idc: chroma,
        bit_depth_luma_minus8: bd_luma,
        bit_depth_chroma_minus8: bd_chroma,
    })
}

/// VUI parameters (the fields a player/probe needs; HRD
/// sub-blocks are walked for validity, counts retained).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VuiParams {
    pub aspect_ratio_idc: Option<u8>,
    pub sar_width: Option<u16>,
    pub sar_height: Option<u16>,
    pub overscan_appropriate: Option<bool>,
    pub video_format: Option<u8>,
    pub video_full_range: Option<bool>,
    pub colour_primaries: Option<u8>,
    pub transfer_characteristics: Option<u8>,
    pub matrix_coefficients: Option<u8>,
    pub chroma_sample_loc_type_top: Option<u32>,
    pub chroma_sample_loc_type_bottom: Option<u32>,
    pub num_units_in_tick: Option<u32>,
    pub time_scale: Option<u32>,
    pub fixed_frame_rate: Option<bool>,
    pub nal_hrd_cpb_cnt: Option<u32>,
    pub vcl_hrd_cpb_cnt: Option<u32>,
    pub pic_struct_present: bool,
    pub max_num_reorder_frames: Option<u32>,
    pub max_dec_frame_buffering: Option<u32>,
}

impl VuiParams {
    /// Frame rate implied by VUI timing, when present:
    /// `time_scale / (2 * num_units_in_tick)` per the spec's
    /// field/frame clock convention.
    pub fn fps(&self) -> Option<f64> {
        match (self.num_units_in_tick, self.time_scale) {
            (Some(tick), Some(scale)) if tick > 0 => Some(scale as f64 / (2.0 * tick as f64)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Sps {
    pub profile_idc: u8,
    pub constraint_flags: u8,
    pub level_idc: u8,
    pub sps_id: u32,
    /// 0 = monochrome, 1 = 4:2:0, 2 = 4:2:2, 3 = 4:4:4.
    /// Baseline/Main profiles imply 1.
    pub chroma_format_idc: u32,
    pub separate_colour_plane: bool,
    pub bit_depth_luma: u32,
    pub bit_depth_chroma: u32,
    pub log2_max_frame_num: u32,
    pub pic_order_cnt_type: u32,
    pub log2_max_pic_order_cnt_lsb: Option<u32>,
    pub delta_pic_order_always_zero: bool,
    pub max_num_ref_frames: u32,
    pub gaps_in_frame_num_allowed: bool,
    pub width_mbs: u32,
    pub height_map_units: u32,
    pub frame_mbs_only: bool,
    pub mb_adaptive_frame_field: bool,
    pub direct_8x8_inference: bool,
    pub crop: Option<(u32, u32, u32, u32)>, // left, right, top, bottom
    pub vui: Option<VuiParams>,
    /// seq_scaling_matrix_present_flag. The list values
    /// are skipped, not retained; reconstruction refuses
    /// custom scaling lists rather than guessing.
    pub seq_scaling_matrix_present: bool,
}

impl Sps {
    /// Coded picture size in pixels before cropping.
    pub fn coded_size(&self) -> (u32, u32) {
        let h_mbs = (2 - self.frame_mbs_only as u32) * self.height_map_units;
        (self.width_mbs * 16, h_mbs * 16)
    }
    /// Display size after frame cropping.
    pub fn display_size(&self) -> (u32, u32) {
        let (w, h) = self.coded_size();
        let Some((l, r, t, b)) = self.crop else {
            return (w, h);
        };
        // Crop units (H.264 §7.4.2.1): chroma subsampling
        // factors, doubled vertically for field pictures.
        let (sub_w, sub_h) = match self.chroma_format_idc {
            0 => (1, 2 - self.frame_mbs_only as u32),
            1 => (2, 2 * (2 - self.frame_mbs_only as u32)),
            2 => (2, 1 * (2 - self.frame_mbs_only as u32)),
            _ => (1, 2 - self.frame_mbs_only as u32),
        };
        (
            w.saturating_sub(l.saturating_add(r).saturating_mul(sub_w)),
            h.saturating_sub(t.saturating_add(b).saturating_mul(sub_h)),
        )
    }
    pub fn profile_label(&self) -> &'static str {
        match self.profile_idc {
            66 => {
                if self.constraint_flags & 0x40 != 0 {
                    "Constrained Baseline"
                } else {
                    "Baseline"
                }
            }
            77 => "Main",
            88 => "Extended",
            100 => "High",
            110 => "High 10",
            122 => "High 4:2:2",
            244 => "High 4:4:4 Predictive",
            44 => "CAVLC 4:4:4 Intra",
            83 => "Scalable Baseline",
            86 => "Scalable High",
            118 => "Multiview High",
            128 => "Stereo High",
            138 => "Multiview Depth High",
            139 => "Enhanced Multiview Depth High",
            134 => "MFC High",
            135 => "MFC Depth High",
            _ => "Unknown",
        }
    }
}

fn skip_scaling_list(r: &mut BitReader, size: usize) -> DecodeResult<()> {
    let mut last = 8i32;
    let mut next = 8i32;
    for _ in 0..size {
        if next != 0 {
            let delta = r.se()?;
            next = (last + delta).rem_euclid(256);
        }
        last = if next == 0 { last } else { next };
    }
    Ok(())
}

fn parse_hrd(r: &mut BitReader) -> DecodeResult<u32> {
    let cpb_cnt = r.ue()? + 1;
    if cpb_cnt > 32 {
        return Err(invalid("HRD cpb_cnt above 32"));
    }
    r.bits(4)?; // bit_rate_scale
    r.bits(4)?; // cpb_size_scale
    for _ in 0..cpb_cnt {
        r.ue()?; // bit_rate_value_minus1
        r.ue()?; // cpb_size_value_minus1
        r.flag()?; // cbr_flag
    }
    r.bits(5)?; // initial_cpb_removal_delay_length_minus1
    r.bits(5)?; // cpb_removal_delay_length_minus1
    r.bits(5)?; // dpb_output_delay_length_minus1
    r.bits(5)?; // time_offset_length
    Ok(cpb_cnt)
}

fn parse_vui(r: &mut BitReader) -> DecodeResult<VuiParams> {
    let mut vui = VuiParams::default();
    if r.flag()? {
        // aspect_ratio_info_present
        let idc = r.bits(8)? as u8;
        vui.aspect_ratio_idc = Some(idc);
        // Table E-1 sample aspect ratios.
        let sar = match idc {
            1 => Some((1, 1)),
            2 => Some((12, 11)),
            3 => Some((10, 11)),
            4 => Some((16, 11)),
            5 => Some((40, 33)),
            6 => Some((24, 11)),
            7 => Some((20, 11)),
            8 => Some((32, 11)),
            9 => Some((80, 33)),
            10 => Some((18, 11)),
            11 => Some((15, 11)),
            12 => Some((64, 33)),
            13 => Some((160, 99)),
            14 => Some((4, 3)),
            15 => Some((3, 2)),
            16 => Some((2, 1)),
            255 => Some((r.bits(16)? as u16, r.bits(16)? as u16)),
            _ => None,
        };
        if let Some((w, h)) = sar {
            vui.sar_width = Some(w);
            vui.sar_height = Some(h);
        }
    }
    if r.flag()? {
        // overscan_info_present
        vui.overscan_appropriate = Some(r.flag()?);
    }
    if r.flag()? {
        // video_signal_type_present
        vui.video_format = Some(r.bits(3)? as u8);
        vui.video_full_range = Some(r.flag()?);
        if r.flag()? {
            // colour_description_present
            vui.colour_primaries = Some(r.bits(8)? as u8);
            vui.transfer_characteristics = Some(r.bits(8)? as u8);
            vui.matrix_coefficients = Some(r.bits(8)? as u8);
        }
    }
    if r.flag()? {
        // chroma_loc_info_present
        vui.chroma_sample_loc_type_top = Some(r.ue()?);
        vui.chroma_sample_loc_type_bottom = Some(r.ue()?);
    }
    if r.flag()? {
        // timing_info_present
        vui.num_units_in_tick = Some(r.bits(32)?);
        vui.time_scale = Some(r.bits(32)?);
        vui.fixed_frame_rate = Some(r.flag()?);
    }
    let nal_hrd = r.flag()?;
    if nal_hrd {
        vui.nal_hrd_cpb_cnt = Some(parse_hrd(r)?);
    }
    let vcl_hrd = r.flag()?;
    if vcl_hrd {
        vui.vcl_hrd_cpb_cnt = Some(parse_hrd(r)?);
    }
    if nal_hrd || vcl_hrd {
        r.flag()?; // low_delay_hrd_flag
    }
    vui.pic_struct_present = r.flag()?;
    if r.flag()? {
        // bitstream_restriction
        r.flag()?; // motion_vectors_over_pic_boundaries
        r.ue()?; // max_bytes_per_pic_denom
        r.ue()?; // max_bits_per_mb_denom
        r.ue()?; // log2_max_mv_length_horizontal
        r.ue()?; // log2_max_mv_length_vertical
        vui.max_num_reorder_frames = Some(r.ue()?);
        vui.max_dec_frame_buffering = Some(r.ue()?);
    }
    Ok(vui)
}

/// Parse an SPS NAL unit (header included).
pub fn parse_sps(nal: &[u8]) -> DecodeResult<Sps> {
    let header = parse_nal_header(nal)?;
    if header.nal_type != NalType::Sps {
        return Err(invalid(format!(
            "expected SPS NAL, got type {}",
            header.nal_type.id()
        )));
    }
    let rbsp = rbsp_unescape(&nal[1..]);
    let mut r = BitReader::new(&rbsp);
    let profile_idc = r.bits(8)? as u8;
    let constraint_flags = r.bits(8)? as u8;
    let level_idc = r.bits(8)? as u8;
    let sps_id = r.ue()?;
    if sps_id > 31 {
        return Err(invalid("sps_id above 31"));
    }
    let (mut chroma_format_idc, mut separate_colour_plane) = (1u32, false);
    let (mut bit_depth_luma, mut bit_depth_chroma) = (8u32, 8u32);
    let mut seq_scaling_matrix_present = false;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma_format_idc = r.ue()?;
        if chroma_format_idc > 3 {
            return Err(invalid("chroma_format_idc above 3"));
        }
        if chroma_format_idc == 3 {
            separate_colour_plane = r.flag()?;
        }
        bit_depth_luma = r.ue()? + 8;
        bit_depth_chroma = r.ue()? + 8;
        if bit_depth_luma > 14 || bit_depth_chroma > 14 {
            return Err(invalid("bit depth above 14"));
        }
        r.flag()?; // qpprime_y_zero_transform_bypass
        seq_scaling_matrix_present = r.flag()?;
        if seq_scaling_matrix_present {
            let lists = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..lists {
                if r.flag()? {
                    skip_scaling_list(&mut r, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    let log2_max_frame_num = r.ue()? + 4;
    if log2_max_frame_num > 16 {
        return Err(invalid("log2_max_frame_num above 16"));
    }
    let pic_order_cnt_type = r.ue()?;
    let mut log2_max_pic_order_cnt_lsb = None;
    let mut delta_pic_order_always_zero = false;
    match pic_order_cnt_type {
        0 => {
            let v = r.ue()? + 4;
            if v > 16 {
                return Err(invalid("log2_max_pic_order_cnt_lsb above 16"));
            }
            log2_max_pic_order_cnt_lsb = Some(v);
        }
        1 => {
            delta_pic_order_always_zero = r.flag()?;
            r.se()?; // offset_for_non_ref_pic
            r.se()?; // offset_for_top_to_bottom_field
            let cycle = r.ue()?;
            if cycle > 255 {
                return Err(invalid("POC cycle length above 255"));
            }
            for _ in 0..cycle {
                r.se()?;
            }
        }
        2 => {}
        other => return Err(invalid(format!("pic_order_cnt_type {other}"))),
    }
    let max_num_ref_frames = r.ue()?;
    if max_num_ref_frames > 16 {
        return Err(invalid("max_num_ref_frames above 16"));
    }
    let gaps_in_frame_num_allowed = r.flag()?;
    let width_mbs = r.ue()? + 1;
    let height_map_units = r.ue()? + 1;
    if width_mbs > 1024 || height_map_units > 1024 {
        return Err(invalid("picture size in macroblocks implausible"));
    }
    let frame_mbs_only = r.flag()?;
    let mb_adaptive_frame_field = if frame_mbs_only { false } else { r.flag()? };
    let direct_8x8_inference = r.flag()?;
    let crop = if r.flag()? {
        Some((r.ue()?, r.ue()?, r.ue()?, r.ue()?))
    } else {
        None
    };
    let vui = if r.flag()? {
        Some(parse_vui(&mut r)?)
    } else {
        None
    };
    Ok(Sps {
        profile_idc,
        constraint_flags,
        level_idc,
        sps_id,
        chroma_format_idc,
        separate_colour_plane,
        bit_depth_luma,
        bit_depth_chroma,
        log2_max_frame_num,
        pic_order_cnt_type,
        log2_max_pic_order_cnt_lsb,
        delta_pic_order_always_zero,
        max_num_ref_frames,
        gaps_in_frame_num_allowed,
        width_mbs,
        height_map_units,
        frame_mbs_only,
        mb_adaptive_frame_field,
        direct_8x8_inference,
        crop,
        vui,
        seq_scaling_matrix_present,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pps {
    pub pps_id: u32,
    pub sps_id: u32,
    /// false = CAVLC, true = CABAC.
    pub entropy_coding_mode_cabac: bool,
    pub bottom_field_pic_order_in_frame_present: bool,
    pub num_slice_groups: u32,
    pub num_ref_idx_l0_default: u32,
    pub num_ref_idx_l1_default: u32,
    pub weighted_pred: bool,
    pub weighted_bipred_idc: u32,
    pub pic_init_qp: i32,
    pub pic_init_qs: i32,
    pub chroma_qp_index_offset: i32,
    pub deblocking_filter_control_present: bool,
    pub constrained_intra_pred: bool,
    pub redundant_pic_cnt_present: bool,
    /// Extension fields; `None` when the PPS carries no
    /// extension or no SPS was supplied to size the scaling
    /// lists.
    pub transform_8x8_mode: Option<bool>,
    pub second_chroma_qp_index_offset: Option<i32>,
    /// pic_scaling_matrix_present_flag (values skipped,
    /// not retained; see `Sps::seq_scaling_matrix_present`).
    pub pic_scaling_matrix_present: bool,
}

/// Parse a PPS NAL unit (header included). Pass the SPS it
/// references to also parse the transform/scaling extension.
pub fn parse_pps(nal: &[u8], sps: Option<&Sps>) -> DecodeResult<Pps> {
    let header = parse_nal_header(nal)?;
    if header.nal_type != NalType::Pps {
        return Err(invalid(format!(
            "expected PPS NAL, got type {}",
            header.nal_type.id()
        )));
    }
    let rbsp = rbsp_unescape(&nal[1..]);
    let mut r = BitReader::new(&rbsp);
    let pps_id = r.ue()?;
    let sps_id = r.ue()?;
    if pps_id > 255 || sps_id > 31 {
        return Err(invalid("pps_id/sps_id out of range"));
    }
    let entropy_coding_mode_cabac = r.flag()?;
    let bottom_field_pic_order_in_frame_present = r.flag()?;
    let num_slice_groups = r.ue()? + 1;
    if num_slice_groups > 8 {
        return Err(invalid("num_slice_groups above 8"));
    }
    if num_slice_groups > 1 {
        let map_type = r.ue()?;
        match map_type {
            0 => {
                for _ in 0..num_slice_groups {
                    r.ue()?; // run_length_minus1
                }
            }
            1 => {}
            2 => {
                for _ in 0..num_slice_groups - 1 {
                    r.ue()?; // top_left
                    r.ue()?; // bottom_right
                }
            }
            3 | 4 | 5 => {
                r.flag()?; // slice_group_change_direction
                r.ue()?; // slice_group_change_rate_minus1
            }
            6 => {
                let pic_size = r.ue()? + 1;
                if pic_size > 1024 * 1024 {
                    return Err(invalid("slice group map size implausible"));
                }
                let bits = (32 - (num_slice_groups).leading_zeros()).max(1);
                for _ in 0..pic_size {
                    r.bits(bits)?;
                }
            }
            other => return Err(invalid(format!("slice_group_map_type {other}"))),
        }
    }
    let num_ref_idx_l0_default = r.ue()? + 1;
    let num_ref_idx_l1_default = r.ue()? + 1;
    if num_ref_idx_l0_default > 32 || num_ref_idx_l1_default > 32 {
        return Err(invalid("default reference index count above 32"));
    }
    let weighted_pred = r.flag()?;
    let weighted_bipred_idc = r.bits(2)?;
    let pic_init_qp = 26 + r.se()?;
    let pic_init_qs = 26 + r.se()?;
    let chroma_qp_index_offset = r.se()?;
    let deblocking_filter_control_present = r.flag()?;
    let constrained_intra_pred = r.flag()?;
    let redundant_pic_cnt_present = r.flag()?;
    let (mut transform_8x8_mode, mut second_chroma_qp_index_offset) = (None, None);
    let mut pic_scaling_matrix_present = false;
    if r.more_rbsp_data() {
        if let Some(sps) = sps {
            let t8 = r.flag()?;
            transform_8x8_mode = Some(t8);
            pic_scaling_matrix_present = r.flag()?;
            if pic_scaling_matrix_present {
                let lists = 6 + if t8 {
                    if sps.chroma_format_idc != 3 {
                        2
                    } else {
                        6
                    }
                } else {
                    0
                };
                for i in 0..lists {
                    if r.flag()? {
                        skip_scaling_list(&mut r, if i < 6 { 16 } else { 64 })?;
                    }
                }
            }
            second_chroma_qp_index_offset = Some(r.se()?);
        }
    }
    Ok(Pps {
        pps_id,
        sps_id,
        entropy_coding_mode_cabac,
        bottom_field_pic_order_in_frame_present,
        num_slice_groups,
        num_ref_idx_l0_default,
        num_ref_idx_l1_default,
        weighted_pred,
        weighted_bipred_idc,
        pic_init_qp,
        pic_init_qs,
        chroma_qp_index_offset,
        deblocking_filter_control_present,
        constrained_intra_pred,
        redundant_pic_cnt_present,
        transform_8x8_mode,
        second_chroma_qp_index_offset,
        pic_scaling_matrix_present,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceType {
    P,
    B,
    I,
    Sp,
    Si,
}

impl SliceType {
    pub fn label(self) -> &'static str {
        match self {
            Self::P => "P",
            Self::B => "B",
            Self::I => "I",
            Self::Sp => "SP",
            Self::Si => "SI",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SliceHeader {
    pub first_mb_in_slice: u32,
    pub slice_type: SliceType,
    /// slice_type was signalled in the "all slices of the
    /// picture have this type" range (5-9).
    pub all_slices_same_type: bool,
    pub pps_id: u32,
    pub frame_num: u32,
    pub field_pic: bool,
    pub bottom_field: bool,
    pub idr_pic_id: Option<u32>,
    pub pic_order_cnt_lsb: Option<u32>,
    pub delta_pic_order_cnt_bottom: Option<i32>,
    pub delta_pic_order_cnt: [Option<i32>; 2],
    pub redundant_pic_cnt: Option<u32>,
    pub direct_spatial_mv_pred: Option<bool>,
    pub num_ref_idx_l0_active: u32,
    pub num_ref_idx_l1_active: u32,
    pub cabac_init_idc: Option<u32>,
    pub slice_qp_delta: i32,
    /// Absolute slice QP (PPS pic_init_qp + delta).
    pub slice_qp: i32,
    pub disable_deblocking_filter_idc: Option<u32>,
    /// slice_alpha_c0_offset_div2 (0 when absent: PPS
    /// deblocking control absent, or idc == 1).
    /// FilterOffsetA is twice this (§7.4.3).
    pub slice_alpha_c0_offset_div2: i32,
    /// slice_beta_offset_div2 (0 when absent).
    /// FilterOffsetB is twice this (§7.4.3).
    pub slice_beta_offset_div2: i32,
    /// Bit position in the RBSP where macroblock data begins
    /// (after byte alignment for CABAC).
    pub header_bits: usize,
}

fn ref_pic_list_modification(r: &mut BitReader) -> DecodeResult<()> {
    if r.flag()? {
        loop {
            let idc = r.ue()?;
            match idc {
                0 | 1 => {
                    r.ue()?; // abs_diff_pic_num_minus1
                }
                2 => {
                    r.ue()?; // long_term_pic_num
                }
                3 => break,
                other => return Err(invalid(format!("modification_of_pic_nums_idc {other}"))),
            }
        }
    }
    Ok(())
}

fn pred_weight_table(
    r: &mut BitReader,
    sps: &Sps,
    num_l0: u32,
    num_l1: u32,
    is_b: bool,
) -> DecodeResult<()> {
    r.ue()?; // luma_log2_weight_denom
    if sps.chroma_format_idc != 0 {
        r.ue()?; // chroma_log2_weight_denom
    }
    for list in 0..if is_b { 2 } else { 1 } {
        let n = if list == 0 { num_l0 } else { num_l1 };
        for _ in 0..n {
            if r.flag()? {
                // luma_weight_flag
                r.se()?;
                r.se()?;
            }
            if sps.chroma_format_idc != 0 && r.flag()? {
                // chroma_weight_flag
                for _ in 0..2 {
                    r.se()?;
                    r.se()?;
                }
            }
        }
    }
    Ok(())
}

fn dec_ref_pic_marking(r: &mut BitReader, idr: bool) -> DecodeResult<()> {
    if idr {
        r.flag()?; // no_output_of_prior_pics
        r.flag()?; // long_term_reference
        return Ok(());
    }
    if r.flag()? {
        // adaptive_ref_pic_marking_mode
        loop {
            let mmco = r.ue()?;
            match mmco {
                0 => break,
                1 | 3 => {
                    r.ue()?; // difference_of_pic_nums_minus1
                    if mmco == 3 {
                        r.ue()?; // long_term_frame_idx
                    }
                }
                2 => {
                    r.ue()?; // long_term_pic_num
                }
                4 => {
                    r.ue()?; // max_long_term_frame_idx_plus1
                }
                5 | 6 => {
                    if mmco == 6 {
                        r.ue()?; // long_term_frame_idx
                    }
                }
                other => {
                    return Err(invalid(format!(
                        "memory_management_control_operation {other}"
                    )))
                }
            }
        }
    }
    Ok(())
}

/// Parse a coded slice NAL header (types 1 and 5). `spss` /
/// `ppss` are the parameter sets in scope; the slice's PPS id
/// selects among them. Macroblock data is not decoded.
pub fn parse_slice_header(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<SliceHeader> {
    let header = parse_nal_header(nal)?;
    if !header.nal_type.is_slice() {
        return Err(invalid(format!(
            "expected slice NAL, got type {}",
            header.nal_type.id()
        )));
    }
    let idr = header.nal_type == NalType::IdrSlice;
    let rbsp = rbsp_unescape(&nal[1..]);
    let mut r = BitReader::new(&rbsp);
    let first_mb_in_slice = r.ue()?;
    let raw_type = r.ue()?;
    if raw_type > 9 {
        return Err(invalid(format!("slice_type {raw_type}")));
    }
    let slice_type = match raw_type % 5 {
        0 => SliceType::P,
        1 => SliceType::B,
        2 => SliceType::I,
        3 => SliceType::Sp,
        _ => SliceType::Si,
    };
    let pps_id = r.ue()?;
    let pps = ppss
        .iter()
        .find(|p| p.pps_id == pps_id)
        .ok_or_else(|| invalid(format!("slice references unknown PPS {pps_id}")))?;
    let sps = spss
        .iter()
        .find(|s| s.sps_id == pps.sps_id)
        .ok_or_else(|| invalid(format!("PPS references unknown SPS {}", pps.sps_id)))?;
    if sps.separate_colour_plane {
        r.bits(2)?; // colour_plane_id
    }
    let frame_num = r.bits(sps.log2_max_frame_num)?;
    let (mut field_pic, mut bottom_field) = (false, false);
    if !sps.frame_mbs_only {
        field_pic = r.flag()?;
        if field_pic {
            bottom_field = r.flag()?;
        }
    }
    let idr_pic_id = if idr { Some(r.ue()?) } else { None };
    let mut pic_order_cnt_lsb = None;
    let mut delta_pic_order_cnt_bottom = None;
    let mut delta_pic_order_cnt = [None, None];
    match sps.pic_order_cnt_type {
        0 => {
            pic_order_cnt_lsb = Some(r.bits(sps.log2_max_pic_order_cnt_lsb.unwrap_or(4))?);
            if pps.bottom_field_pic_order_in_frame_present && !field_pic {
                delta_pic_order_cnt_bottom = Some(r.se()?);
            }
        }
        1 => {
            if !sps.delta_pic_order_always_zero {
                delta_pic_order_cnt[0] = Some(r.se()?);
                if pps.bottom_field_pic_order_in_frame_present && !field_pic {
                    delta_pic_order_cnt[1] = Some(r.se()?);
                }
            }
        }
        _ => {}
    }
    let redundant_pic_cnt = if pps.redundant_pic_cnt_present {
        Some(r.ue()?)
    } else {
        None
    };
    let direct_spatial_mv_pred = if slice_type == SliceType::B {
        Some(r.flag()?)
    } else {
        None
    };
    let (mut num_l0, mut num_l1) = (pps.num_ref_idx_l0_default, pps.num_ref_idx_l1_default);
    if matches!(slice_type, SliceType::P | SliceType::Sp | SliceType::B) && r.flag()? {
        // num_ref_idx_active_override
        num_l0 = r.ue()? + 1;
        if slice_type == SliceType::B {
            num_l1 = r.ue()? + 1;
        }
        if num_l0 > 32 || num_l1 > 32 {
            return Err(invalid("active reference index count above 32"));
        }
    }
    if !matches!(slice_type, SliceType::I | SliceType::Si) {
        ref_pic_list_modification(&mut r)?;
        if slice_type == SliceType::B {
            ref_pic_list_modification(&mut r)?;
        }
    }
    if (pps.weighted_pred && matches!(slice_type, SliceType::P | SliceType::Sp))
        || (pps.weighted_bipred_idc == 1 && slice_type == SliceType::B)
    {
        pred_weight_table(&mut r, sps, num_l0, num_l1, slice_type == SliceType::B)?;
    }
    if header.nal_ref_idc != 0 {
        dec_ref_pic_marking(&mut r, idr)?;
    }
    let cabac_init_idc =
        if pps.entropy_coding_mode_cabac && !matches!(slice_type, SliceType::I | SliceType::Si) {
            Some(r.ue()?)
        } else {
            None
        };
    let slice_qp_delta = r.se()?;
    if slice_type == SliceType::Sp {
        r.flag()?; // sp_for_switch
    }
    if matches!(slice_type, SliceType::Sp | SliceType::Si) {
        r.se()?; // slice_qs_delta
    }
    let mut disable_deblocking_filter_idc = None;
    let (mut slice_alpha_c0_offset_div2, mut slice_beta_offset_div2) = (0, 0);
    if pps.deblocking_filter_control_present {
        let idc = r.ue()?;
        if idc > 2 {
            return Err(invalid(format!("disable_deblocking_filter_idc {idc}")));
        }
        disable_deblocking_filter_idc = Some(idc);
        if idc != 1 {
            slice_alpha_c0_offset_div2 = r.se()?;
            slice_beta_offset_div2 = r.se()?;
            if !(-6..=6).contains(&slice_alpha_c0_offset_div2)
                || !(-6..=6).contains(&slice_beta_offset_div2)
            {
                return Err(invalid("slice deblocking offset out of range"));
            }
        }
    }
    Ok(SliceHeader {
        first_mb_in_slice,
        slice_type,
        all_slices_same_type: raw_type >= 5,
        pps_id,
        frame_num,
        field_pic,
        bottom_field,
        idr_pic_id,
        pic_order_cnt_lsb,
        delta_pic_order_cnt_bottom,
        delta_pic_order_cnt,
        redundant_pic_cnt,
        direct_spatial_mv_pred,
        num_ref_idx_l0_active: num_l0,
        num_ref_idx_l1_active: num_l1,
        cabac_init_idc,
        slice_qp_delta,
        slice_qp: pps.pic_init_qp + slice_qp_delta,
        disable_deblocking_filter_idc,
        slice_alpha_c0_offset_div2,
        slice_beta_offset_div2,
        header_bits: r.pos,
    })
}

/// One access unit's structural summary from an Annex B stream.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessUnitInfo {
    pub nal_types: Vec<NalType>,
    pub slices: Vec<SliceHeader>,
    pub is_idr: bool,
}

/// Group an Annex B stream into access units and parse every
/// slice header. A new picture starts at an AUD, or at a slice
/// with `first_mb_in_slice == 0` whose frame number / POC /
/// IDR identity differs from the picture being accumulated.
/// SPS/PPS NALs encountered update the parameter sets in scope.
pub fn parse_annex_b_access_units(data: &[u8]) -> DecodeResult<Vec<AccessUnitInfo>> {
    let mut spss: Vec<Sps> = Vec::new();
    let mut ppss: Vec<Pps> = Vec::new();
    let mut units: Vec<AccessUnitInfo> = Vec::new();
    let mut current: Option<AccessUnitInfo> = None;
    let flush = |current: &mut Option<AccessUnitInfo>, units: &mut Vec<AccessUnitInfo>| {
        if let Some(au) = current.take() {
            if !au.slices.is_empty() {
                units.push(au);
            }
        }
    };
    for nal in split_annex_b(data) {
        let header = parse_nal_header(nal)?;
        match header.nal_type {
            NalType::Sps => {
                let sps = parse_sps(nal)?;
                spss.retain(|s| s.sps_id != sps.sps_id);
                spss.push(sps);
            }
            NalType::Pps => {
                let sps_id_hint = None;
                let pps = parse_pps(nal, sps_id_hint)?;
                // Re-parse with SPS for the extension block.
                let sps = spss.iter().find(|s| s.sps_id == pps.sps_id);
                let pps = parse_pps(nal, sps)?;
                ppss.retain(|p| p.pps_id != pps.pps_id);
                ppss.push(pps);
            }
            NalType::Aud => {
                flush(&mut current, &mut units);
                current = Some(AccessUnitInfo {
                    nal_types: vec![header.nal_type],
                    slices: Vec::new(),
                    is_idr: false,
                });
                continue;
            }
            t if t.is_slice() => {
                let slice = parse_slice_header(nal, &spss, &ppss)?;
                let new_picture = match &current {
                    None => true,
                    Some(au) => {
                        !au.slices.is_empty()
                            && slice.first_mb_in_slice == 0
                            && (au.is_idr != (t == NalType::IdrSlice)
                                || au.slices[0].frame_num != slice.frame_num
                                || au.slices[0].pic_order_cnt_lsb != slice.pic_order_cnt_lsb
                                || au.slices[0].idr_pic_id != slice.idr_pic_id)
                    }
                };
                if new_picture {
                    flush(&mut current, &mut units);
                    current = Some(AccessUnitInfo {
                        nal_types: Vec::new(),
                        slices: Vec::new(),
                        is_idr: t == NalType::IdrSlice,
                    });
                }
                let au = current.as_mut().expect("access unit started");
                au.is_idr |= t == NalType::IdrSlice;
                au.slices.push(slice);
            }
            _ => {}
        }
        if let Some(au) = &mut current {
            au.nal_types.push(header.nal_type);
        }
    }
    flush(&mut current, &mut units);
    Ok(units)
}

// ---- Stages 2+3: CAVLC macroblock layer for I/P slices ----
//
// Syntax follows H.264 §7.3.4/§7.3.5 (slice_data /
// macroblock_layer / mb_pred / residual) and the CAVLC
// parsing process of §9.2. The VLC tables below are the
// normative Tables 9-4, 9-5, 9-7, 9-8, 9-9 and 9-10,
// transcribed from the specification text (the same
// provenance question as the AAC Huffman / SILK tables is
// flagged for the coordinator in the gaps doc; no
// reference-implementation table was copied).
//
// Scope, honestly: CAVLC (entropy_coding_mode_flag == 0)
// I and P slices only, frame pictures, one slice group,
// chroma 4:2:0 or monochrome, including PPS
// transform_8x8_mode_flag == 1 streams (Intra_8x8 modes
// and the interleaved 8x8 CAVLC residual). CABAC slices,
// B/SP/SI slices, field/MBAFF pictures, slice groups and
// 4:2:2/4:4:4 chroma report `Unsupported` naming the
// feature. Coefficient levels are
// recovered in scan order; prediction, inverse transform /
// quantisation, reconstruction and the loop filter are not
// done, so no picture is produced and H.264 stays
// indexed-only in the player.

/// Table 9-4, Intra_4x4 column: codeNum -> coded_block_pattern.
const CBP_INTRA: [u32; 48] = [
    47, 31, 15, 0, 23, 27, 29, 30, 7, 11, 13, 14, 39, 43, 45, 46, 16, 3, 5, 10, 12, 19, 21, 26, 28,
    35, 37, 42, 44, 1, 2, 4, 8, 17, 18, 20, 24, 6, 9, 22, 25, 32, 33, 34, 36, 40, 38, 41,
];

/// Table 9-4, Inter column: codeNum -> coded_block_pattern
/// (P macroblocks whose MbPartPredMode is Pred_L0; intra
/// macroblocks in a P slice use the Intra column above).
const CBP_INTER: [u32; 48] = [
    0, 16, 1, 2, 4, 8, 32, 3, 5, 10, 12, 15, 47, 7, 11, 13, 14, 6, 9, 31, 35, 37, 42, 44, 33, 34,
    36, 40, 39, 43, 45, 46, 17, 18, 20, 24, 19, 21, 26, 28, 23, 27, 29, 30, 22, 25, 38, 41,
];

/// Table 9-5 coeff_token VLCs, indexed
/// `[table][TotalCoeff][TrailingOnes]`; table 0/1/2 is
/// nC in 0..2 / 2..4 / 4..8. Empty = impossible pair.
/// nC >= 8 uses the 6-bit fixed-length code (see
/// `parse_coeff_token`), nC == -1 (chroma DC) uses
/// `COEFF_TOKEN_CHROMA_DC`.
const COEFF_TOKEN: [[[&str; 4]; 17]; 3] = [
    [
        ["1", "", "", ""],
        ["000101", "01", "", ""],
        ["00000111", "000100", "001", ""],
        ["000000111", "00000110", "0000101", "00011"],
        ["0000000111", "000000110", "00000101", "000011"],
        ["00000000111", "0000000110", "000000101", "0000100"],
        ["0000000001111", "00000000110", "0000000101", "00000100"],
        ["0000000001011", "0000000001110", "00000000101", "000000100"],
        [
            "0000000001000",
            "0000000001010",
            "0000000001101",
            "0000000100",
        ],
        [
            "00000000001111",
            "00000000001110",
            "0000000001001",
            "00000000100",
        ],
        [
            "00000000001011",
            "00000000001010",
            "00000000001101",
            "0000000001100",
        ],
        [
            "000000000001111",
            "000000000001110",
            "00000000001001",
            "00000000001100",
        ],
        [
            "000000000001011",
            "000000000001010",
            "000000000001101",
            "00000000001000",
        ],
        [
            "0000000000001111",
            "000000000000001",
            "000000000001001",
            "000000000001100",
        ],
        [
            "0000000000001011",
            "0000000000001110",
            "0000000000001101",
            "000000000001000",
        ],
        [
            "0000000000000111",
            "0000000000001010",
            "0000000000001001",
            "0000000000001100",
        ],
        [
            "0000000000000100",
            "0000000000000110",
            "0000000000000101",
            "0000000000001000",
        ],
    ],
    [
        ["11", "", "", ""],
        ["001011", "10", "", ""],
        ["000111", "00111", "011", ""],
        ["0000111", "001010", "001001", "0101"],
        ["00000111", "000110", "000101", "0100"],
        ["00000100", "0000110", "0000101", "00110"],
        ["000000111", "00000110", "00000101", "001000"],
        ["00000001111", "000000110", "000000101", "000100"],
        ["00000001011", "00000001110", "00000001101", "0000100"],
        ["000000001111", "00000001010", "00000001001", "000000100"],
        [
            "000000001011",
            "000000001110",
            "000000001101",
            "00000001100",
        ],
        [
            "000000001000",
            "000000001010",
            "000000001001",
            "00000001000",
        ],
        [
            "0000000001111",
            "0000000001110",
            "0000000001101",
            "000000001100",
        ],
        [
            "0000000001011",
            "0000000001010",
            "0000000001001",
            "0000000001100",
        ],
        [
            "0000000000111",
            "00000000001011",
            "0000000000110",
            "0000000001000",
        ],
        [
            "00000000001001",
            "00000000001000",
            "00000000001010",
            "0000000000001",
        ],
        [
            "00000000000111",
            "00000000000110",
            "00000000000101",
            "00000000000100",
        ],
    ],
    [
        ["1111", "", "", ""],
        ["001111", "1110", "", ""],
        ["001011", "01111", "1101", ""],
        ["001000", "01100", "01110", "1100"],
        ["0001111", "01010", "01011", "1011"],
        ["0001011", "01000", "01001", "1010"],
        ["0001001", "001110", "001101", "1001"],
        ["0001000", "001010", "001001", "1000"],
        ["00001111", "0001110", "0001101", "01101"],
        ["00001011", "00001110", "0001010", "001100"],
        ["000001111", "00001010", "00001101", "0001100"],
        ["000001011", "000001110", "00001001", "00001100"],
        ["000001000", "000001010", "000001101", "00001000"],
        ["0000001101", "000000111", "000001001", "000001100"],
        ["0000001001", "0000001100", "0000001011", "0000001010"],
        ["0000000101", "0000001000", "0000000111", "0000000110"],
        ["0000000001", "0000000100", "0000000011", "0000000010"],
    ],
];

/// Table 9-5, nC == -1 column (chroma DC), TotalCoeff 0..=4.
const COEFF_TOKEN_CHROMA_DC: [[&str; 4]; 5] = [
    ["01", "", "", ""],
    ["000111", "1", "", ""],
    ["000100", "000110", "001", ""],
    ["000011", "0000011", "0000010", "000101"],
    ["000010", "00000011", "00000010", "0000000"],
];

/// Tables 9-7/9-8 total_zeros for 4x4 blocks, indexed
/// `[TotalCoeff - 1][total_zeros]`.
const TOTAL_ZEROS_4X4: [&[&str]; 15] = [
    &[
        "1",
        "011",
        "010",
        "0011",
        "0010",
        "00011",
        "00010",
        "000011",
        "000010",
        "0000011",
        "0000010",
        "00000011",
        "00000010",
        "000000011",
        "000000010",
        "000000001",
    ],
    &[
        "111", "110", "101", "100", "011", "0101", "0100", "0011", "0010", "00011", "00010",
        "000011", "000010", "000001", "000000",
    ],
    &[
        "0101", "111", "110", "101", "0100", "0011", "100", "011", "0010", "00011", "00010",
        "000001", "00001", "000000",
    ],
    &[
        "00011", "111", "0101", "0100", "110", "101", "100", "0011", "011", "0010", "00010",
        "00001", "00000",
    ],
    &[
        "0101", "0100", "0011", "111", "110", "101", "100", "011", "0010", "00001", "0001", "00000",
    ],
    &[
        "000001", "00001", "111", "110", "101", "100", "011", "010", "0001", "001", "000000",
    ],
    &[
        "000001", "00001", "101", "100", "011", "11", "010", "0001", "001", "000000",
    ],
    &[
        "000001", "0001", "00001", "011", "11", "10", "010", "001", "000000",
    ],
    &["000001", "000000", "0001", "11", "10", "001", "01", "00001"],
    &["00001", "00000", "001", "11", "10", "01", "0001"],
    &["0000", "0001", "001", "010", "1", "011"],
    &["0000", "0001", "01", "1", "001"],
    &["000", "001", "1", "01"],
    &["00", "01", "1"],
    &["0", "1"],
];

/// Table 9-9 total_zeros for chroma DC 2x2 blocks,
/// indexed `[TotalCoeff - 1][total_zeros]`.
const TOTAL_ZEROS_CHROMA_DC: [&[&str]; 3] =
    [&["1", "01", "001", "000"], &["1", "01", "00"], &["1", "0"]];

/// Table 9-10 run_before, indexed
/// `[min(zerosLeft, 7) - 1][run_before]`.
const RUN_BEFORE: [&[&str]; 7] = [
    &["1", "0"],
    &["1", "01", "00"],
    &["11", "10", "01", "00"],
    &["11", "10", "01", "001", "000"],
    &["11", "10", "011", "010", "001", "000"],
    &["11", "000", "001", "011", "010", "101", "100"],
    &[
        "111",
        "110",
        "101",
        "100",
        "011",
        "010",
        "001",
        "0001",
        "00001",
        "000001",
        "0000001",
        "00000001",
        "000000001",
        "0000000001",
        "00000000001",
    ],
];

fn unsupported(what: impl Into<String>) -> DecodeError {
    DecodeError::Unsupported(format!("H.264 macroblock layer: {}", what.into()))
}

/// Decode one VLC from a codeword table (values are the
/// entry indices). Reads bit by bit; a bit pattern that is
/// no entry's prefix is `Invalid`.
fn decode_vlc(r: &mut BitReader, codes: &[&str], what: &str) -> DecodeResult<usize> {
    let max_len = codes.iter().map(|c| c.len()).max().unwrap_or(0);
    let mut acc = String::new();
    for _ in 0..max_len {
        acc.push(if r.bit()? == 1 { '1' } else { '0' });
        if let Some(i) = codes.iter().position(|c| *c == acc) {
            return Ok(i);
        }
        if !codes.iter().any(|c| c.starts_with(&acc)) {
            break;
        }
    }
    Err(invalid(format!("{what} codeword {acc} not in table")))
}

/// One CAVLC residual block: coefficient levels in scan
/// order (length = maxNumCoeff, 16/15/4), with the
/// coeff_token summary that produced them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CavlcBlock {
    pub total_coeff: u32,
    pub trailing_ones: u32,
    pub coeffs: Vec<i32>,
}

impl CavlcBlock {
    fn zero(max_coeff: usize) -> Self {
        Self {
            total_coeff: 0,
            trailing_ones: 0,
            coeffs: vec![0; max_coeff],
        }
    }
}

/// coeff_token (§9.2.1). `nc` is the neighbour-derived
/// context, or `None` for chroma DC (nC == -1).
fn parse_coeff_token(
    r: &mut BitReader,
    nc: Option<i32>,
    max_coeff: usize,
) -> DecodeResult<(u32, u32)> {
    let (total, trailing) = match nc {
        None => {
            let mut codes: Vec<&str> = Vec::new();
            let mut pairs: Vec<(u32, u32)> = Vec::new();
            for (tc, row) in COEFF_TOKEN_CHROMA_DC.iter().enumerate() {
                for (t1, code) in row.iter().enumerate() {
                    if !code.is_empty() {
                        codes.push(code);
                        pairs.push((tc as u32, t1 as u32));
                    }
                }
            }
            pairs[decode_vlc(r, &codes, "chroma DC coeff_token")?]
        }
        Some(nc) if nc >= 8 => {
            // 6-bit fixed-length code: 000011 is (0, 0);
            // otherwise TotalCoeff = code/4 + 1,
            // TrailingOnes = code%4.
            let code = r.bits(6)?;
            if code == 3 {
                (0, 0)
            } else {
                (code / 4 + 1, code % 4)
            }
        }
        Some(nc) => {
            let table = if nc < 2 {
                0
            } else if nc < 4 {
                1
            } else {
                2
            };
            let mut codes: Vec<&str> = Vec::new();
            let mut pairs: Vec<(u32, u32)> = Vec::new();
            for (tc, row) in COEFF_TOKEN[table].iter().enumerate() {
                for (t1, code) in row.iter().enumerate() {
                    if !code.is_empty() {
                        codes.push(code);
                        pairs.push((tc as u32, t1 as u32));
                    }
                }
            }
            pairs[decode_vlc(r, &codes, &format!("coeff_token (nC {nc})"))?]
        }
    };
    if total as usize > max_coeff || trailing > total.min(3) {
        return Err(invalid(format!(
            "coeff_token TotalCoeff {total} TrailingOnes {trailing} exceeds maxNumCoeff {max_coeff}"
        )));
    }
    Ok((total, trailing))
}

/// CAVLC residual block (§9.2): coeff_token, trailing-one
/// signs, levels (§9.2.2), total_zeros / run_before
/// (§9.2.3), combined into scan-order levels (§9.2.4).
fn parse_cavlc_block(
    r: &mut BitReader,
    max_coeff: usize,
    nc: Option<i32>,
) -> DecodeResult<CavlcBlock> {
    let (total, trailing) = parse_coeff_token(r, nc, max_coeff)?;
    if total == 0 {
        return Ok(CavlcBlock::zero(max_coeff));
    }
    // Levels in reverse scan order: trailing ones first.
    let mut level: Vec<i32> = Vec::with_capacity(total as usize);
    for _ in 0..trailing {
        level.push(if r.flag()? { -1 } else { 1 });
    }
    let mut suffix_length: u32 = if total > 10 && trailing < 3 { 1 } else { 0 };
    for i in trailing..total {
        // level_prefix: Table 9-6 is a unary code, the
        // value is the leading-zero count, capped at 15.
        let mut prefix = 0u32;
        while r.bit()? == 0 {
            prefix += 1;
            if prefix > 15 {
                return Err(invalid("level_prefix above 15"));
            }
        }
        let suffix_size = match (prefix, suffix_length) {
            (14, 0) => 4,
            (15, _) => 12,
            _ => suffix_length,
        };
        let suffix = if suffix_size > 0 {
            r.bits(suffix_size)? as i64
        } else {
            0
        };
        let mut level_code = ((prefix as i64) << suffix_length) + suffix;
        if prefix == 15 && suffix_length == 0 {
            level_code += 15;
        }
        if i == trailing && trailing < 3 {
            level_code += 2;
        }
        let value = if level_code % 2 == 0 {
            (level_code + 2) >> 1
        } else {
            (-level_code - 1) >> 1
        };
        if value == 0 || value.abs() > 2048 {
            return Err(invalid(format!("CAVLC level {value} out of range")));
        }
        level.push(value as i32);
        if suffix_length == 0 {
            suffix_length = 1;
        }
        if value.abs() > (3i64 << (suffix_length - 1)) && suffix_length < 6 {
            suffix_length += 1;
        }
    }
    // Run information.
    let mut zeros_left: i32 = if total as usize == max_coeff {
        0
    } else {
        let table: &[&str] = if max_coeff == 4 {
            TOTAL_ZEROS_CHROMA_DC[(total - 1) as usize]
        } else {
            TOTAL_ZEROS_4X4[(total - 1) as usize]
        };
        decode_vlc(r, table, "total_zeros")? as i32
    };
    if zeros_left as usize > max_coeff - total as usize {
        return Err(invalid(format!(
            "total_zeros {zeros_left} exceeds block capacity (TotalCoeff {total}, maxNumCoeff {max_coeff})"
        )));
    }
    let mut run: Vec<i32> = Vec::with_capacity(total as usize);
    for _ in 0..total - 1 {
        let rb = if zeros_left > 0 {
            let table = RUN_BEFORE[(zeros_left.min(7) - 1) as usize];
            decode_vlc(r, table, "run_before")? as i32
        } else {
            0
        };
        if rb > zeros_left {
            return Err(invalid("run_before exceeds zerosLeft"));
        }
        run.push(rb);
        zeros_left -= rb;
    }
    run.push(zeros_left);
    // Combine (§9.2.4): walk from the lowest frequency.
    let mut coeffs = vec![0i32; max_coeff];
    let mut coeff_num: i32 = -1;
    for i in (0..total as usize).rev() {
        coeff_num += run[i] + 1;
        if coeff_num < 0 || coeff_num as usize >= max_coeff {
            return Err(invalid("CAVLC coefficient position out of block"));
        }
        coeffs[coeff_num as usize] = level[i];
    }
    Ok(CavlcBlock {
        total_coeff: total,
        trailing_ones: trailing,
        coeffs,
    })
}

/// Macroblock prediction kind in an I slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntraMbKind {
    /// I_NxN: per-4x4 intra prediction modes.
    NxN,
    /// I_16x16 with its prediction mode (0..=3).
    SixteenBySixteen(u8),
    /// I_PCM: raw samples follow the type.
    Pcm,
}

/// Prediction mode of one inter partition
/// (MbPartPredMode / SubMbPredMode, §7.4.5): direct
/// (B_Direct_16x16, B_Skip, B_Direct_8x8 — no
/// ref_idx/mvd syntax), list 0, list 1, or
/// bi-predictive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MbPredMode {
    Direct,
    L0,
    L1,
    Bi,
}

impl MbPredMode {
    /// Whether this mode signals ref_idx/mvd for
    /// reference list `list` (0 or 1).
    pub fn uses_list(self, list: usize) -> bool {
        match self {
            Self::Direct => false,
            Self::L0 => list == 0,
            Self::L1 => list == 1,
            Self::Bi => true,
        }
    }
}

/// Inter macroblock partition shape in a P slice
/// (Table 7-10, mb_type 0..=4) or a B slice
/// (Table 7-11, mb_type 0..=22; the array carries
/// the per-partition prediction modes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterMbKind {
    /// P_L0_16x16 (mb_type 0): one partition.
    L0_16x16,
    /// P_L0_L0_16x8 (mb_type 1): two partitions.
    L0_16x8,
    /// P_L0_L0_8x16 (mb_type 2): two partitions.
    L0_8x16,
    /// P_8x8 (mb_type 3): four partitions, each with a
    /// sub_mb_type; ref_idx_l0 signalled per partition
    /// when more than one reference is active.
    L0_8x8,
    /// P_8x8ref0 (mb_type 4): as P_8x8, but every
    /// partition's ref_idx_l0 is implicitly 0 and is not
    /// signalled.
    L0_8x8Ref0,
    /// B_Direct_16x16 (B mb_type 0): one direct
    /// partition, no ref_idx/mvd syntax (the coded
    /// block pattern and residual still follow, unlike
    /// B_Skip).
    BDirect16x16,
    /// B_L0_16x16 / B_L1_16x16 / B_Bi_16x16
    /// (B mb_type 1..=3).
    B16x16(MbPredMode),
    /// Two 16x8 partitions (B mb_type 4/6/8/10/12/
    /// 14/16/18/20).
    B16x8([MbPredMode; 2]),
    /// Two 8x16 partitions (B mb_type 5/7/9/11/13/
    /// 15/17/19/21).
    B8x16([MbPredMode; 2]),
    /// B_8x8 (B mb_type 22): four partitions, each
    /// with a B sub_mb_type (Table 7-14).
    B8x8,
}

/// Macroblock kind in a CAVLC I or P slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroblockKind {
    /// P_Skip: covered by mb_skip_run; no mb_type, no
    /// residual, QP carried from the previous macroblock.
    Skipped,
    Inter(InterMbKind),
    Intra(IntraMbKind),
}

/// One inter partition of a P or B macroblock: its
/// prediction mode, reference indices and the
/// signalled motion-vector differences (quarter-pel
/// units) per sub-partition. The motion vectors
/// themselves are not resolved against their
/// predictors — no picture is reconstructed, and
/// direct-mode vectors are not derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbPartition {
    /// Prediction mode of this partition (always
    /// `L0` in a P slice; for B_8x8 it is derived
    /// from `sub_mb_type`).
    pub pred_mode: MbPredMode,
    /// ref_idx_l0; meaningful only when `pred_mode`
    /// uses list 0 (0 and unsignalled otherwise, and
    /// implicitly 0 when one L0 reference is active).
    pub ref_idx_l0: u32,
    /// ref_idx_l1 for B partitions whose prediction
    /// mode uses list 1 (implicitly 0 when one L1
    /// reference is active); `None` otherwise.
    pub ref_idx_l1: Option<u32>,
    /// sub_mb_type for 8x8 partitions: P slices
    /// Table 7-13 (0 = P_L0_8x8, 1 = 8x4, 2 = 4x8,
    /// 3 = 4x4), B slices Table 7-14 (0 =
    /// B_Direct_8x8, 1..=3 = L0/L1/Bi 8x8, 4..=9 =
    /// L0/L1/Bi 8x4 and 4x8, 10..=12 = L0/L1/Bi
    /// 4x4); `None` for 16x16 / 16x8 / 8x16.
    pub sub_mb_type: Option<u32>,
    /// mvd_l0 (x, y) per sub-partition, in syntax
    /// order: one entry except 8x4/4x8
    /// sub-partitions (two) and 4x4 sub-partitions
    /// (four); empty when the prediction mode does
    /// not use list 0.
    pub mvd_l0: Vec<(i32, i32)>,
    /// mvd_l1 per sub-partition, as `mvd_l0`; empty
    /// when the prediction mode does not use list 1.
    pub mvd_l1: Vec<(i32, i32)>,
}

/// One parsed macroblock of a CAVLC I or P slice. Residual
/// blocks are `None` where the coded block pattern says
/// the block carries no coefficients.
#[derive(Clone, Debug, PartialEq)]
pub struct MacroblockInfo {
    pub addr: u32,
    /// Signalled mb_type; `None` for a skipped macroblock
    /// (mb_skip_run carries no per-macroblock type).
    pub mb_type: Option<u32>,
    pub kind: MacroblockKind,
    /// Inter partitions (empty for intra and skipped
    /// macroblocks): 1 / 2 / 2 / 4 / 4 entries for
    /// P_L0_16x16 / 16x8 / 8x16 / P_8x8 / P_8x8ref0.
    pub partitions: Vec<MbPartition>,
    /// Resolved Intra_4x4 prediction modes by
    /// luma4x4BlkIdx (`None` unless I_NxN). For an
    /// Intra_8x8 macroblock each 4x4 entry carries its
    /// quadrant's Intra_8x8 mode, which is how later
    /// Intra_4x4 mode prediction reads it.
    pub intra4x4_modes: [Option<u8>; 16],
    /// `transform_size_8x8_flag` as signalled/inferred:
    /// true only when the PPS enables the 8x8 transform
    /// and this macroblock selected it (Intra_8x8 for
    /// I_NxN, 8x8 residual for eligible inter types).
    pub transform_size_8x8: bool,
    /// Resolved Intra_8x8 prediction modes by
    /// luma8x8BlkIdx (`None` unless I_NxN with
    /// `transform_size_8x8`).
    pub intra8x8_modes: [Option<u8>; 4],
    pub intra_chroma_pred_mode: Option<u32>,
    pub coded_block_pattern: u32,
    /// Macroblock QP after mb_qp_delta (slice QP carried
    /// forward when no delta is present).
    pub qp: i32,
    /// Intra16x16 DC block (I_16x16 only).
    pub intra16_dc: Option<CavlcBlock>,
    /// Luma blocks by luma4x4BlkIdx: full 16-coefficient
    /// blocks for I_NxN, 15-coefficient AC blocks for
    /// I_16x16. For an 8x8-transform macroblock these are
    /// the four CAVLC sub-blocks of each coded 8x8 block,
    /// in syntax order.
    pub luma_blocks: Vec<Option<CavlcBlock>>,
    /// Assembled 8x8 luma blocks by luma8x8BlkIdx
    /// (length 4): 64 coefficients in 8x8 scan order,
    /// interleaved from the four 4x4 sub-blocks
    /// (`coeffs[4*i + i4x4]`). `Some` only for coded
    /// quadrants of an 8x8-transform macroblock;
    /// `total_coeff`/`trailing_ones` are the sub-block
    /// sums. This is a view of `luma_blocks`, not
    /// additional coefficients (`nonzero_coeffs` counts
    /// the sub-blocks once).
    pub luma8x8_blocks: Vec<Option<CavlcBlock>>,
    /// Chroma DC blocks [Cb, Cr] (2x2, 4:2:0).
    pub chroma_dc: [Option<CavlcBlock>; 2],
    /// Chroma AC blocks [Cb, Cr][chroma4x4BlkIdx].
    pub chroma_ac: [[Option<CavlcBlock>; 4]; 2],
    /// I_PCM raw samples: luma then Cb then Cr.
    pub pcm_samples: Vec<u16>,
}

impl MacroblockInfo {
    pub fn nonzero_coeffs(&self) -> u32 {
        let mut n = 0;
        if let Some(b) = &self.intra16_dc {
            n += b.total_coeff;
        }
        for b in self.luma_blocks.iter().flatten() {
            n += b.total_coeff;
        }
        for b in self.chroma_dc.iter().flatten() {
            n += b.total_coeff;
        }
        for comp in &self.chroma_ac {
            for b in comp.iter().flatten() {
                n += b.total_coeff;
            }
        }
        n
    }
}

/// A CAVLC I or P slice with its macroblock layer parsed.
/// `end_bit` is the RBSP bit position of the trailing
/// stop bit: parsing consumed the slice data exactly.
#[derive(Clone, Debug, PartialEq)]
pub struct CavlcSlice {
    pub header: SliceHeader,
    pub macroblocks: Vec<MacroblockInfo>,
    pub end_bit: usize,
}

/// Stage-2 name for [`CavlcSlice`].
pub type CavlcISlice = CavlcSlice;

impl CavlcSlice {
    pub fn nonzero_coeffs(&self) -> u32 {
        self.macroblocks.iter().map(|m| m.nonzero_coeffs()).sum()
    }
    pub fn skipped_macroblocks(&self) -> u32 {
        self.macroblocks
            .iter()
            .filter(|m| m.kind == MacroblockKind::Skipped)
            .count() as u32
    }
}

/// Per-macroblock neighbour state for nC derivation
/// (§9.2.1) and Intra_4x4 mode prediction.
#[derive(Clone)]
struct MbNeighbourState {
    kind: MacroblockKind,
    cbp_luma: u32,
    cbp_chroma: u32,
    /// TotalCoeff per luma block (AC count for I_16x16).
    luma_n: [u8; 16],
    chroma_n: [[u8; 4]; 2],
    intra4x4_modes: [Option<u8>; 16],
    transform_size_8x8: bool,
    intra8x8_modes: [Option<u8>; 4],
    /// CABAC neighbour state: intra chroma mode (context
    /// derivation for `intra_chroma_pred_mode`), the
    /// signalled mb_qp_delta (0 when the syntax was
    /// absent), and the Intra_16x16 DC coded_block_flag.
    intra_chroma_pred_mode: Option<u32>,
    qp_delta: i32,
    intra16_dc_cbf: Option<bool>,
    /// CABAC coded_block_flag per luma 4x4 block
    /// (ctxBlockCat 1/2 neighbour derivation). For an
    /// Intra_8x8 macroblock the 8x8 block has no
    /// coded_block_flag syntax; neighbours derive it as
    /// coded when the quadrant CBP bit is set.
    luma_cbf: [Option<bool>; 16],
    chroma_dc_cbf: [Option<bool>; 2],
    chroma_ac_cbf: [[Option<bool>; 4]; 2],
    /// CABAC P inter partitions as decoded so far
    /// (neighbouring-partition derivation for the
    /// ref_idx_l0 / mvd_l0 contexts, §9.3.3.1.1.6/7).
    /// During mb_pred the current macroblock's entries
    /// are pre-created with their sub_mb_type and
    /// filled in syntax order; a sub-partition whose
    /// mvd_l0 is not yet in `mvd_l0` is not yet decoded.
    partitions: Vec<MbPartition>,
}

impl MbNeighbourState {
    fn new(kind: MacroblockKind, cbp: u32) -> Self {
        Self {
            kind,
            cbp_luma: cbp & 0xf,
            cbp_chroma: cbp >> 4,
            luma_n: [0; 16],
            chroma_n: [[0; 4]; 2],
            intra4x4_modes: [None; 16],
            transform_size_8x8: false,
            intra8x8_modes: [None; 4],
            intra_chroma_pred_mode: None,
            qp_delta: 0,
            intra16_dc_cbf: None,
            luma_cbf: [None; 16],
            chroma_dc_cbf: [None; 2],
            chroma_ac_cbf: [[None; 4]; 2],
            partitions: Vec::new(),
        }
    }
}

/// luma4x4BlkIdx -> (x, y) within the macroblock (§6.4.3
/// inverse scan): blocks visit 8x8 quadrants in raster
/// order, 4x4 blocks within a quadrant likewise.
fn luma_block_xy(idx: usize) -> (i32, i32) {
    let x = (idx % 2) + ((idx / 4) % 2) * 2;
    let y = ((idx / 2) % 2) + (idx / 8) * 2;
    (x as i32, y as i32)
}

fn luma_block_idx(x: i32, y: i32) -> usize {
    ((y % 2) * 2 + (x % 2) + (x / 2) * 4 + (y / 2) * 8) as usize
}

/// Neighbour lookup context for one slice being parsed.
struct SliceNeighbours<'a> {
    width_mbs: u32,
    /// States of macroblocks already parsed in this slice,
    /// indexed by macroblock address.
    states: &'a [Option<MbNeighbourState>],
    current_addr: u32,
    current: &'a MbNeighbourState,
    /// PPS constrained_intra_pred_flag; only mode
    /// derivation reads it (nC sites pass false).
    constrained_intra_pred: bool,
}

impl SliceNeighbours<'_> {
    /// State of the macroblock containing global block
    /// coordinates, if it is in this slice and parsed (or
    /// is the current macroblock). `None` = not available
    /// (picture edge or another slice).
    fn mb_state(&self, mbx: i32, mby: i32) -> Option<&MbNeighbourState> {
        if mbx < 0 || mby < 0 || mbx >= self.width_mbs as i32 {
            return None;
        }
        let addr = mby as u32 * self.width_mbs + mbx as u32;
        if addr == self.current_addr {
            return Some(self.current);
        }
        self.states.get(addr as usize).and_then(|s| s.as_ref())
    }

    /// (macroblock available, nN) for the luma block at
    /// global 4x4 coordinates (§9.2.1).
    fn luma_n(&self, bx: i32, by: i32) -> (bool, i32) {
        let Some(st) = self.mb_state(bx.div_euclid(4), by.div_euclid(4)) else {
            return (false, 0);
        };
        if st.kind == MacroblockKind::Intra(IntraMbKind::Pcm) {
            return (true, 16);
        }
        let idx = luma_block_idx(bx.rem_euclid(4), by.rem_euclid(4));
        let (x, y) = luma_block_xy(idx);
        let quadrant = (y / 2) * 2 + (x / 2);
        if st.cbp_luma & (1 << quadrant) == 0 {
            return (true, 0);
        }
        (true, st.luma_n[idx] as i32)
    }

    /// (macroblock available, nN) for a chroma AC block at
    /// global chroma-4x4 coordinates (2 per macroblock
    /// dimension in 4:2:0).
    fn chroma_n(&self, comp: usize, bx: i32, by: i32) -> (bool, i32) {
        let Some(st) = self.mb_state(bx.div_euclid(2), by.div_euclid(2)) else {
            return (false, 0);
        };
        if st.kind == MacroblockKind::Intra(IntraMbKind::Pcm) {
            return (true, 16);
        }
        if st.cbp_chroma != 2 {
            return (true, 0);
        }
        let idx = (by.rem_euclid(2) * 2 + bx.rem_euclid(2)) as usize;
        (true, st.chroma_n[comp][idx] as i32)
    }

    fn nc_luma(&self, mbx: i32, mby: i32, idx: usize) -> i32 {
        let (x, y) = luma_block_xy(idx);
        let (bx, by) = (mbx * 4 + x, mby * 4 + y);
        let (avail_a, na) = self.luma_n(bx - 1, by);
        let (avail_b, nb) = self.luma_n(bx, by - 1);
        if avail_a && avail_b {
            (na + nb + 1) >> 1
        } else {
            na + nb
        }
    }

    fn nc_chroma(&self, comp: usize, mbx: i32, mby: i32, idx: usize) -> i32 {
        let (x, y) = ((idx % 2) as i32, (idx / 2) as i32);
        let (bx, by) = (mbx * 2 + x, mby * 2 + y);
        let (avail_a, na) = self.chroma_n(comp, bx - 1, by);
        let (avail_b, nb) = self.chroma_n(comp, bx, by - 1);
        if avail_a && avail_b {
            (na + nb + 1) >> 1
        } else {
            na + nb
        }
    }

    /// Intra prediction mode of a neighbouring block for
    /// mode prediction (§8.3.1.1): `None` only when the
    /// neighbouring macroblock is unavailable (or inter
    /// under constrained intra prediction, which forces
    /// dcPredModePredictedFlag); an available macroblock
    /// that is not I_NxN contributes DC (2), it does not
    /// make the prediction DC by itself.
    fn intra4x4_mode(&self, bx: i32, by: i32) -> Option<u8> {
        let st = self.mb_state(bx.div_euclid(4), by.div_euclid(4))?;
        match st.kind {
            MacroblockKind::Intra(IntraMbKind::NxN) => {
                st.intra4x4_modes[luma_block_idx(bx.rem_euclid(4), by.rem_euclid(4))]
            }
            MacroblockKind::Inter(_) | MacroblockKind::Skipped if self.constrained_intra_pred => {
                None
            }
            _ => Some(2),
        }
    }

    /// Intra prediction mode of the 8x8 block at global
    /// 8x8 coordinates, for Intra_8x8 mode prediction
    /// (§8.3.2.1): the neighbouring block's Intra_8x8
    /// mode, or — when that macroblock is Intra_4x4 — the
    /// Intra_4x4 mode of its top-left 4x4 sub-block.
    /// `None` when the macroblock is unavailable or not
    /// I_NxN (the caller then predicts DC).
    fn intra8x8_mode(&self, ex: i32, ey: i32) -> Option<u8> {
        let st = self.mb_state(ex.div_euclid(2), ey.div_euclid(2))?;
        if st.kind != MacroblockKind::Intra(IntraMbKind::NxN) {
            // As in intra4x4_mode (§8.3.2.1): available
            // non-I_NxN contributes DC; inter under
            // constrained intra forces DC prediction.
            return match st.kind {
                MacroblockKind::Inter(_) | MacroblockKind::Skipped
                    if self.constrained_intra_pred =>
                {
                    None
                }
                _ => Some(2),
            };
        }
        let quadrant = (ey.rem_euclid(2) * 2 + ex.rem_euclid(2)) as usize;
        if st.transform_size_8x8 {
            st.intra8x8_modes[quadrant]
        } else {
            let (qx, qy) = (quadrant % 2, quadrant / 2);
            st.intra4x4_modes[luma_block_idx((qx * 2) as i32, (qy * 2) as i32)]
        }
    }
}

/// ref_idx_l0 te(v) (§9.1.2): with two active references
/// the code is a single inverted bit (0 -> ref 1, 1 -> ref
/// 0); with more, it is ue(v) bounded by the active count.
/// Only called when more than one reference is active.
fn parse_ref_idx_l0(r: &mut BitReader, num_active: u32) -> DecodeResult<u32> {
    if num_active == 2 {
        return Ok(1 - r.bit()?);
    }
    let v = r.ue()?;
    if v >= num_active {
        return Err(invalid(format!(
            "ref_idx_l0 {v} with only {num_active} active references"
        )));
    }
    Ok(v)
}

fn parse_mvd_l0(r: &mut BitReader) -> DecodeResult<(i32, i32)> {
    let x = r.se()?;
    let y = r.se()?;
    if x.abs() > 8192 || y.abs() > 8192 {
        return Err(invalid(format!("mvd_l0 ({x}, {y}) implausible")));
    }
    Ok((x, y))
}

/// Residual blocks of one macroblock, as returned by
/// `parse_residual`: (Intra16x16 DC, luma 4x4 blocks,
/// assembled luma 8x8 blocks, chroma DC, chroma AC).
type ResidualBlocks = (
    Option<CavlcBlock>,
    Vec<Option<CavlcBlock>>,
    Vec<Option<CavlcBlock>>,
    [Option<CavlcBlock>; 2],
    [[Option<CavlcBlock>; 4]; 2],
);

/// residual() (§7.3.5.3) for a non-PCM macroblock whose
/// coded block pattern is already in `state`: luma blocks
/// per CodedBlockPatternLuma quadrant (Intra16x16 DC + AC
/// when `intra16`), then chroma DC/AC per
/// CodedBlockPatternChroma. Updates `state`'s TotalCoeff
/// counts for neighbour nC derivation.
#[allow(clippy::too_many_arguments)]
fn parse_residual(
    r: &mut BitReader,
    sps: &Sps,
    width_mbs: u32,
    states: &[Option<MbNeighbourState>],
    addr: u32,
    state: &mut MbNeighbourState,
    intra16: bool,
    transform_size_8x8: bool,
) -> DecodeResult<ResidualBlocks> {
    let mbx = (addr % width_mbs) as i32;
    let mby = (addr / width_mbs) as i32;
    let mut intra16_dc = None;
    let mut luma_blocks: Vec<Option<CavlcBlock>> = vec![None; 16];
    if intra16 {
        let nc = SliceNeighbours {
            width_mbs,
            states,
            current_addr: addr,
            current: state,
            constrained_intra_pred: false,
        }
        .nc_luma(mbx, mby, 0);
        intra16_dc = Some(parse_cavlc_block(r, 16, Some(nc))?);
        if state.cbp_luma == 15 {
            for idx in 0..16 {
                let nc = SliceNeighbours {
                    width_mbs,
                    states,
                    current_addr: addr,
                    current: state,
                    constrained_intra_pred: false,
                }
                .nc_luma(mbx, mby, idx);
                let block = parse_cavlc_block(r, 15, Some(nc))?;
                state.luma_n[idx] = block.total_coeff as u8;
                luma_blocks[idx] = Some(block);
            }
        }
    } else {
        for idx in 0..16 {
            let (x, y) = luma_block_xy(idx);
            let quadrant = (y / 2) * 2 + (x / 2);
            if state.cbp_luma & (1 << quadrant) == 0 {
                continue;
            }
            let nc = SliceNeighbours {
                width_mbs,
                states,
                current_addr: addr,
                current: state,
                constrained_intra_pred: false,
            }
            .nc_luma(mbx, mby, idx);
            let block = parse_cavlc_block(r, 16, Some(nc))?;
            state.luma_n[idx] = block.total_coeff as u8;
            luma_blocks[idx] = Some(block);
        }
    }
    // CAVLC 8x8 residual (§7.3.5.3): the four 4x4
    // sub-blocks just parsed interleave into 8x8 scan
    // order, LumaLevel8x8[i8x8][4*i + i4x4] =
    // LumaLevel[i8x8*4 + i4x4][i].
    let mut luma8x8_blocks: Vec<Option<CavlcBlock>> = vec![None; 4];
    if transform_size_8x8 && !intra16 {
        for quadrant in 0..4 {
            if state.cbp_luma & (1 << quadrant) == 0 {
                continue;
            }
            let mut coeffs = vec![0i32; 64];
            let (mut total, mut trailing) = (0u32, 0u32);
            for sub in 0..4 {
                if let Some(block) = &luma_blocks[quadrant * 4 + sub] {
                    total += block.total_coeff;
                    trailing += block.trailing_ones;
                    for (i, &c) in block.coeffs.iter().enumerate() {
                        coeffs[4 * i + sub] = c;
                    }
                }
            }
            luma8x8_blocks[quadrant] = Some(CavlcBlock {
                total_coeff: total,
                trailing_ones: trailing,
                coeffs,
            });
        }
    }
    let mut chroma_dc: [Option<CavlcBlock>; 2] = [None, None];
    let mut chroma_ac: [[Option<CavlcBlock>; 4]; 2] =
        [[None, None, None, None], [None, None, None, None]];
    if sps.chroma_format_idc == 1 && state.cbp_chroma > 0 {
        for comp in 0..2 {
            chroma_dc[comp] = Some(parse_cavlc_block(r, 4, None)?);
        }
        if state.cbp_chroma == 2 {
            for comp in 0..2 {
                for idx in 0..4 {
                    let nc = SliceNeighbours {
                        width_mbs,
                        states,
                        current_addr: addr,
                        current: state,
                        constrained_intra_pred: false,
                    }
                    .nc_chroma(comp, mbx, mby, idx);
                    let block = parse_cavlc_block(r, 15, Some(nc))?;
                    state.chroma_n[comp][idx] = block.total_coeff as u8;
                    chroma_ac[comp][idx] = Some(block);
                }
            }
        }
    }
    Ok((
        intra16_dc,
        luma_blocks,
        luma8x8_blocks,
        chroma_dc,
        chroma_ac,
    ))
}

/// Parse the macroblock layer of a CAVLC I or P slice NAL
/// (types 1/5 with slice_type I or P, entropy mode CAVLC).
/// See the stage-2+3 scope note above for what reports
/// `Unsupported` instead.
pub fn parse_cavlc_slice(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<CavlcSlice> {
    let header = parse_slice_header(nal, spss, ppss)?;
    let pps = ppss
        .iter()
        .find(|p| p.pps_id == header.pps_id)
        .ok_or_else(|| invalid(format!("slice references unknown PPS {}", header.pps_id)))?;
    let sps = spss
        .iter()
        .find(|s| s.sps_id == pps.sps_id)
        .ok_or_else(|| invalid(format!("PPS references unknown SPS {}", pps.sps_id)))?;
    if pps.entropy_coding_mode_cabac {
        return Err(unsupported(
            "CABAC slice data (entropy_coding_mode_flag = 1; use parse_cabac_i_slice / parse_cabac_p_slice / parse_cabac_b_slice)",
        ));
    }
    if !matches!(header.slice_type, SliceType::I | SliceType::P) {
        return Err(unsupported(format!(
            "{} slice macroblock layer (only I and P slices are parsed)",
            header.slice_type.label()
        )));
    }
    if pps.num_slice_groups > 1 {
        return Err(unsupported("slice groups (FMO)"));
    }
    if !sps.frame_mbs_only {
        return Err(unsupported("field / MBAFF pictures"));
    }
    if sps.separate_colour_plane {
        return Err(unsupported("separate colour planes"));
    }
    if !matches!(sps.chroma_format_idc, 0 | 1) {
        return Err(unsupported(format!(
            "chroma_format_idc {} (only monochrome and 4:2:0)",
            sps.chroma_format_idc
        )));
    }
    let is_p = header.slice_type == SliceType::P;
    let transform_8x8_mode = pps.transform_8x8_mode == Some(true);
    let width_mbs = sps.width_mbs;
    let total_mbs = width_mbs * sps.height_map_units;
    if header.first_mb_in_slice >= total_mbs {
        return Err(invalid("first_mb_in_slice past end of picture"));
    }
    let rbsp = rbsp_unescape(&nal[1..]);
    // Position of the final set bit = rbsp_stop_one_bit.
    let last_set = (0..rbsp.len() * 8)
        .rev()
        .find(|&p| (rbsp[p / 8] >> (7 - (p % 8))) & 1 == 1)
        .ok_or_else(|| invalid("slice RBSP has no trailing stop bit"))?;
    let mut r = BitReader::new(&rbsp);
    r.pos = header.header_bits;
    let qp_bd_offset = 6 * (sps.bit_depth_luma as i32 - 8);
    let mut qp = header.slice_qp;
    let mut states: Vec<Option<MbNeighbourState>> = vec![None; total_mbs as usize];
    let mut macroblocks = Vec::new();
    let mut addr = header.first_mb_in_slice;
    // slice_data(): macroblocks until no RBSP data remains
    // before the trailing stop bit. In a P slice each
    // coded macroblock is preceded by mb_skip_run, the
    // count of skipped macroblocks before it; a run that
    // reaches the end of the picture (or the end of the
    // slice data) has no coded macroblock after it
    // (§7.3.4).
    while r.pos < last_set {
        if is_p {
            let skip_run = r.ue()?;
            if skip_run > total_mbs.saturating_sub(addr) {
                return Err(invalid(format!(
                    "mb_skip_run {skip_run} runs past end of picture at macroblock {addr}"
                )));
            }
            for _ in 0..skip_run {
                let state = MbNeighbourState::new(MacroblockKind::Skipped, 0);
                macroblocks.push(MacroblockInfo {
                    addr,
                    mb_type: None,
                    kind: MacroblockKind::Skipped,
                    partitions: Vec::new(),
                    intra4x4_modes: [None; 16],
                    transform_size_8x8: false,
                    intra8x8_modes: [None; 4],
                    intra_chroma_pred_mode: None,
                    coded_block_pattern: 0,
                    qp,
                    intra16_dc: None,
                    luma_blocks: vec![None; 16],
                    luma8x8_blocks: vec![None; 4],
                    chroma_dc: [None, None],
                    chroma_ac: [[None, None, None, None], [None, None, None, None]],
                    pcm_samples: Vec::new(),
                });
                states[addr as usize] = Some(state);
                addr += 1;
            }
            if addr >= total_mbs || r.pos >= last_set {
                continue;
            }
        }
        if addr >= total_mbs {
            return Err(invalid("slice data has more macroblocks than the picture"));
        }
        let mbx = (addr % width_mbs) as i32;
        let mby = (addr / width_mbs) as i32;
        let mb_type = r.ue()?;
        // Resolve mb_type to a kind (Tables 7-8 / 7-10).
        // Intra16x16 types carry their coded block pattern;
        // other non-PCM types signal it after mb_pred.
        let (kind, cbp_from_type): (MacroblockKind, Option<u32>) = if is_p {
            match mb_type {
                0 => (MacroblockKind::Inter(InterMbKind::L0_16x16), None),
                1 => (MacroblockKind::Inter(InterMbKind::L0_16x8), None),
                2 => (MacroblockKind::Inter(InterMbKind::L0_8x16), None),
                3 => (MacroblockKind::Inter(InterMbKind::L0_8x8), None),
                4 => (MacroblockKind::Inter(InterMbKind::L0_8x8Ref0), None),
                5 => (MacroblockKind::Intra(IntraMbKind::NxN), None),
                6..=29 => {
                    let idx = mb_type - 6;
                    let group = idx / 4;
                    let cbp = (group % 3) * 16 + if group >= 3 { 15 } else { 0 };
                    (
                        MacroblockKind::Intra(IntraMbKind::SixteenBySixteen((idx % 4) as u8)),
                        Some(cbp),
                    )
                }
                30 => (MacroblockKind::Intra(IntraMbKind::Pcm), None),
                other => return Err(invalid(format!("P slice mb_type {other}"))),
            }
        } else {
            match mb_type {
                0 => (MacroblockKind::Intra(IntraMbKind::NxN), None),
                1..=24 => {
                    // Table 7-8: groups of four prediction
                    // modes; groups 0..3 carry
                    // CodedBlockPatternChroma 0/1/2 with
                    // CodedBlockPatternLuma = 0, groups
                    // 3..6 repeat the chroma values with
                    // luma = 15.
                    let idx = mb_type - 1;
                    let group = idx / 4;
                    let cbp = (group % 3) * 16 + if group >= 3 { 15 } else { 0 };
                    (
                        MacroblockKind::Intra(IntraMbKind::SixteenBySixteen((idx % 4) as u8)),
                        Some(cbp),
                    )
                }
                25 => (MacroblockKind::Intra(IntraMbKind::Pcm), None),
                other => return Err(invalid(format!("I slice mb_type {other}"))),
            }
        };
        if kind == MacroblockKind::Intra(IntraMbKind::Pcm) {
            // I_PCM: byte-align, then raw samples.
            while r.pos % 8 != 0 {
                if r.bit()? != 0 {
                    return Err(invalid("pcm_alignment_zero_bit set"));
                }
            }
            let mut samples = Vec::with_capacity(384);
            for _ in 0..256 {
                samples.push(r.bits(sps.bit_depth_luma)? as u16);
            }
            if sps.chroma_format_idc == 1 {
                for _ in 0..128 {
                    samples.push(r.bits(sps.bit_depth_chroma)? as u16);
                }
            }
            let mut state = MbNeighbourState::new(kind, 47);
            state.luma_n = [16; 16];
            state.chroma_n = [[16; 4]; 2];
            macroblocks.push(MacroblockInfo {
                addr,
                mb_type: Some(mb_type),
                kind,
                partitions: Vec::new(),
                intra4x4_modes: [None; 16],
                transform_size_8x8: false,
                intra8x8_modes: [None; 4],
                intra_chroma_pred_mode: None,
                coded_block_pattern: 47,
                qp,
                intra16_dc: None,
                luma_blocks: vec![None; 16],
                luma8x8_blocks: vec![None; 4],
                chroma_dc: [None, None],
                chroma_ac: [[None, None, None, None], [None, None, None, None]],
                pcm_samples: samples,
            });
            states[addr as usize] = Some(state);
            addr += 1;
            continue;
        }
        // mb_pred(). The CBP is not known yet except for
        // Intra16x16, but neighbour state for mode
        // prediction only needs modes; fill cbp in below
        // before residual parsing reads it.
        let mut state = MbNeighbourState::new(kind, cbp_from_type.unwrap_or(0));
        let mut partitions: Vec<MbPartition> = Vec::new();
        let mut intra_chroma_pred_mode = None;
        // transform_size_8x8_flag (§7.3.5): for I_NxN it
        // precedes mb_pred (selecting Intra_8x8 modes);
        // for eligible inter types it follows the coded
        // block pattern (below). Intra_16x16 never has it.
        let is_nxn = kind == MacroblockKind::Intra(IntraMbKind::NxN);
        let mut transform_size_8x8 = false;
        if is_nxn && transform_8x8_mode {
            transform_size_8x8 = r.flag()?;
            state.transform_size_8x8 = transform_size_8x8;
        }
        // noSubMbPartSizeLessThan8x8Flag: cleared by a
        // P_8x8 sub-partition smaller than 8x8.
        let mut no_sub_mb_part_less_than_8x8 = true;
        match kind {
            MacroblockKind::Intra(IntraMbKind::NxN) if transform_size_8x8 => {
                for quadrant in 0..4usize {
                    let (qx, qy) = ((quadrant % 2) as i32, (quadrant / 2) as i32);
                    let (ex, ey) = (mbx * 2 + qx, mby * 2 + qy);
                    let neighbours = SliceNeighbours {
                        width_mbs,
                        states: &states,
                        current_addr: addr,
                        current: &state,
                        constrained_intra_pred: pps.constrained_intra_pred,
                    };
                    let predicted = match (
                        neighbours.intra8x8_mode(ex - 1, ey),
                        neighbours.intra8x8_mode(ex, ey - 1),
                    ) {
                        (Some(a), Some(b)) => a.min(b),
                        _ => 2, // DC when a neighbour is unavailable
                    };
                    let mode = if r.flag()? {
                        predicted
                    } else {
                        let rem = r.bits(3)? as u8;
                        if rem < predicted {
                            rem
                        } else {
                            rem + 1
                        }
                    };
                    if mode > 8 {
                        return Err(invalid(format!("Intra_8x8 prediction mode {mode}")));
                    }
                    state.intra8x8_modes[quadrant] = Some(mode);
                    // Later Intra_4x4 prediction reads the
                    // quadrant's mode from its 4x4 entries.
                    for idx in quadrant * 4..quadrant * 4 + 4 {
                        state.intra4x4_modes[idx] = Some(mode);
                    }
                }
            }
            MacroblockKind::Intra(IntraMbKind::NxN) => {
                for idx in 0..16 {
                    let (x, y) = luma_block_xy(idx);
                    let (bx, by) = (mbx * 4 + x, mby * 4 + y);
                    let neighbours = SliceNeighbours {
                        width_mbs,
                        states: &states,
                        current_addr: addr,
                        current: &state,
                        constrained_intra_pred: pps.constrained_intra_pred,
                    };
                    let predicted = match (
                        neighbours.intra4x4_mode(bx - 1, by),
                        neighbours.intra4x4_mode(bx, by - 1),
                    ) {
                        (Some(a), Some(b)) => a.min(b),
                        _ => 2, // DC when a neighbour is unavailable
                    };
                    let mode = if r.flag()? {
                        predicted
                    } else {
                        let rem = r.bits(3)? as u8;
                        if rem < predicted {
                            rem
                        } else {
                            rem + 1
                        }
                    };
                    if mode > 8 {
                        return Err(invalid(format!("Intra_4x4 prediction mode {mode}")));
                    }
                    state.intra4x4_modes[idx] = Some(mode);
                }
            }
            MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_)) => {}
            MacroblockKind::Inter(inter) => {
                let num_ref = header.num_ref_idx_l0_active;
                match inter {
                    InterMbKind::L0_16x16 | InterMbKind::L0_16x8 | InterMbKind::L0_8x16 => {
                        let num_parts = if inter == InterMbKind::L0_16x16 { 1 } else { 2 };
                        let mut refs = vec![0u32; num_parts];
                        if num_ref > 1 {
                            for part in refs.iter_mut() {
                                *part = parse_ref_idx_l0(&mut r, num_ref)?;
                            }
                        }
                        for &ref_idx_l0 in &refs {
                            partitions.push(MbPartition {
                                pred_mode: MbPredMode::L0,
                                ref_idx_l0,
                                ref_idx_l1: None,
                                sub_mb_type: None,
                                mvd_l0: vec![parse_mvd_l0(&mut r)?],
                                mvd_l1: Vec::new(),
                            });
                        }
                    }
                    InterMbKind::BDirect16x16
                    | InterMbKind::B16x16(_)
                    | InterMbKind::B16x8(_)
                    | InterMbKind::B8x16(_)
                    | InterMbKind::B8x8 => {
                        return Err(unsupported(
                            "CAVLC B slice macroblock layer (only I/P slices are parsed)",
                        ));
                    }
                    InterMbKind::L0_8x8 | InterMbKind::L0_8x8Ref0 => {
                        // sub_mb_pred(): all sub_mb_types,
                        // then ref_idx_l0 per partition
                        // (unless P_8x8ref0), then mvd_l0
                        // per partition/sub-partition.
                        let mut sub_types = [0u32; 4];
                        for sub in sub_types.iter_mut() {
                            *sub = r.ue()?;
                            if *sub > 3 {
                                return Err(invalid(format!("P sub_mb_type {sub}")));
                            }
                        }
                        if sub_types.iter().any(|&sub| sub != 0) {
                            no_sub_mb_part_less_than_8x8 = false;
                        }
                        let mut refs = [0u32; 4];
                        if inter == InterMbKind::L0_8x8 && num_ref > 1 {
                            for part in refs.iter_mut() {
                                *part = parse_ref_idx_l0(&mut r, num_ref)?;
                            }
                        }
                        for (i, &sub) in sub_types.iter().enumerate() {
                            // Table 7-13 NumSubMbPart.
                            let num_sub = match sub {
                                0 => 1,
                                1 | 2 => 2,
                                _ => 4,
                            };
                            let mut mvd_l0 = Vec::with_capacity(num_sub);
                            for _ in 0..num_sub {
                                mvd_l0.push(parse_mvd_l0(&mut r)?);
                            }
                            partitions.push(MbPartition {
                                pred_mode: MbPredMode::L0,
                                ref_idx_l0: refs[i],
                                ref_idx_l1: None,
                                sub_mb_type: Some(sub),
                                mvd_l0,
                                mvd_l1: Vec::new(),
                            });
                        }
                    }
                }
            }
            MacroblockKind::Skipped | MacroblockKind::Intra(IntraMbKind::Pcm) => {
                unreachable!("skipped and PCM macroblocks handled above")
            }
        }
        if matches!(kind, MacroblockKind::Intra(_)) && sps.chroma_format_idc != 0 {
            let mode = r.ue()?;
            if mode > 3 {
                return Err(invalid(format!("intra_chroma_pred_mode {mode}")));
            }
            intra_chroma_pred_mode = Some(mode);
        }
        let cbp = match cbp_from_type {
            Some(cbp) => cbp,
            None => {
                let code = r.ue()?;
                if code > 47 {
                    return Err(invalid(format!("coded_block_pattern codeNum {code}")));
                }
                // Table 9-4 column follows MbPartPredMode:
                // intra macroblocks (either slice type) use
                // the Intra column, inter the Inter column.
                if matches!(kind, MacroblockKind::Intra(_)) {
                    CBP_INTRA[code as usize]
                } else {
                    CBP_INTER[code as usize]
                }
            }
        };
        state.cbp_luma = cbp & 0xf;
        state.cbp_chroma = cbp >> 4;
        if sps.chroma_format_idc == 0 && state.cbp_chroma != 0 {
            return Err(invalid("chroma CBP in a monochrome picture"));
        }
        // Inter transform_size_8x8_flag (§7.3.5): present
        // only when luma residual is coded, the PPS
        // enables the 8x8 transform, and no sub-partition
        // is smaller than 8x8; inferred 0 otherwise.
        if cbp_from_type.is_none()
            && !is_nxn
            && state.cbp_luma > 0
            && transform_8x8_mode
            && no_sub_mb_part_less_than_8x8
        {
            transform_size_8x8 = r.flag()?;
            state.transform_size_8x8 = transform_size_8x8;
        }
        let intra16 = matches!(
            kind,
            MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
        );
        // residual(): mb_qp_delta precedes the blocks when
        // any residual is present or the macroblock is
        // Intra_16x16.
        if state.cbp_luma > 0 || state.cbp_chroma > 0 || intra16 {
            let delta = r.se()?;
            let modulus = 52 + qp_bd_offset;
            qp = (qp + delta + modulus).rem_euclid(modulus);
        }
        let (intra16_dc, luma_blocks, luma8x8_blocks, chroma_dc, chroma_ac) = parse_residual(
            &mut r,
            sps,
            width_mbs,
            &states,
            addr,
            &mut state,
            intra16,
            transform_size_8x8,
        )?;
        macroblocks.push(MacroblockInfo {
            addr,
            mb_type: Some(mb_type),
            kind,
            partitions,
            intra4x4_modes: state.intra4x4_modes,
            transform_size_8x8,
            intra8x8_modes: state.intra8x8_modes,
            intra_chroma_pred_mode,
            coded_block_pattern: cbp,
            qp,
            intra16_dc,
            luma_blocks,
            luma8x8_blocks,
            chroma_dc,
            chroma_ac,
            pcm_samples: Vec::new(),
        });
        states[addr as usize] = Some(state);
        addr += 1;
    }
    if macroblocks.is_empty() {
        return Err(invalid(format!(
            "{} slice carries no macroblocks",
            header.slice_type.label()
        )));
    }
    if r.pos != last_set {
        return Err(invalid(format!(
            "macroblock layer ended at RBSP bit {}, trailing stop bit is at {last_set}",
            r.pos
        )));
    }
    Ok(CavlcSlice {
        header,
        macroblocks,
        end_bit: r.pos,
    })
}

/// One parsed macroblock of a CABAC I, P or B slice:
/// header layer plus residual coefficient levels in
/// scan order (the same block shape as
/// [`MacroblockInfo`]; `CavlcBlock` is reused as the
/// scan-order level list, with `trailing_ones` counting
/// the trailing +/-1 levels from the last significant
/// coefficient, capped at 3). Blocks the coded block
/// pattern does not code are `None`; a coded quadrant
/// whose coded_block_flag is 0 is `Some` with zero
/// levels.
#[derive(Clone, Debug, PartialEq)]
pub struct CabacMacroblockInfo {
    pub addr: u32,
    /// Signalled mb_type (I slices, Table 7-8: 0 =
    /// I_NxN, 1..=24 = I_16x16, 25 = I_PCM; P slices,
    /// Table 7-10: 0..=3 inter, 5 = I_NxN, 6..=29 =
    /// I_16x16, 30 = I_PCM; B slices, Table 7-11:
    /// 0 = B_Direct_16x16, 1..=22 inter, 23 = I_NxN,
    /// 24..=47 = I_16x16, 48 = I_PCM — I_PCM reports
    /// `Unsupported` and is never returned, and
    /// P_8x8ref0 (4) has no CABAC binarization).
    /// `None` for a P_Skip/B_Skip macroblock, which
    /// carries only `mb_skip_flag`.
    pub mb_type: Option<u32>,
    pub kind: MacroblockKind,
    /// Inter partitions (empty for intra and skipped
    /// macroblocks): 1 / 2 / 2 / 4 entries for the
    /// 16x16 / 16x8 / 8x16 / 8x8 shapes, with the
    /// prediction mode, ref_idx_l0/l1 and the
    /// signalled mvd_l0/l1 differences per
    /// sub-partition (a B_Direct_16x16 macroblock has
    /// one direct partition with no ref/mvd syntax).
    pub partitions: Vec<MbPartition>,
    /// Resolved Intra_4x4 prediction modes by
    /// luma4x4BlkIdx (`None` unless I_NxN). For an
    /// Intra_8x8 macroblock each 4x4 entry carries its
    /// quadrant's Intra_8x8 mode, matching
    /// [`MacroblockInfo`].
    pub intra4x4_modes: [Option<u8>; 16],
    /// `transform_size_8x8_flag` as signalled/inferred:
    /// true only when the PPS enables the 8x8 transform
    /// and this macroblock selected it (Intra_8x8 for
    /// I_NxN, 8x8 residual for eligible inter types).
    pub transform_size_8x8: bool,
    /// Resolved Intra_8x8 prediction modes by
    /// luma8x8BlkIdx (`None` unless Intra_8x8).
    pub intra8x8_modes: [Option<u8>; 4],
    pub intra_chroma_pred_mode: Option<u32>,
    /// Coded block pattern: luma in the low nibble
    /// (bit per 8x8 quadrant), chroma (0/1/2) above it.
    pub coded_block_pattern: u32,
    /// Signalled mb_qp_delta (0 when the syntax was
    /// absent because the macroblock carries no residual
    /// and is not Intra_16x16).
    pub qp_delta: i32,
    /// Macroblock QP after mb_qp_delta.
    pub qp: i32,
    /// Intra_16x16 DC `coded_block_flag` (ctxBlockCat 0);
    /// `None` unless I_16x16.
    pub intra16_dc_cbf: Option<bool>,
    /// Intra_16x16 DC levels (16, scan order).
    pub intra16_dc: Option<CavlcBlock>,
    /// Luma 4x4 levels by luma4x4BlkIdx (Intra_16x16 AC
    /// levels, 15 each in scan order starting at AC, or
    /// 16 each otherwise). `None` for 8x8-transform
    /// macroblocks (see `luma8x8_blocks`).
    pub luma_blocks: Vec<Option<CavlcBlock>>,
    /// Luma 8x8 levels by luma8x8BlkIdx (64 each, scan
    /// order) for 8x8-transform macroblocks.
    pub luma8x8_blocks: Vec<Option<CavlcBlock>>,
    /// Chroma DC levels per component (4 each).
    pub chroma_dc: [Option<CavlcBlock>; 2],
    /// Chroma AC levels per component and
    /// chroma4x4BlkIdx (15 each).
    pub chroma_ac: [[Option<CavlcBlock>; 4]; 2],
}

impl CabacMacroblockInfo {
    pub fn nonzero_coeffs(&self) -> u32 {
        let mut n = 0;
        if let Some(b) = &self.intra16_dc {
            n += b.total_coeff;
        }
        for b in self.luma_blocks.iter().flatten() {
            n += b.total_coeff;
        }
        for b in self.luma8x8_blocks.iter().flatten() {
            n += b.total_coeff;
        }
        for b in self.chroma_dc.iter().flatten() {
            n += b.total_coeff;
        }
        for comp in &self.chroma_ac {
            for b in comp.iter().flatten() {
                n += b.total_coeff;
            }
        }
        n
    }
}

/// A CABAC I, P or B slice with its macroblock header and
/// residual layers parsed. `end_bit` is the RBSP bit
/// position of the arithmetic decoder after the final
/// macroblock's `end_of_slice_flag` terminate bin;
/// arithmetic flush bits and the RBSP trailing bits
/// may follow it.
#[derive(Clone, Debug, PartialEq)]
pub struct CabacSlice {
    pub header: SliceHeader,
    pub macroblocks: Vec<CabacMacroblockInfo>,
    pub end_bit: usize,
}

impl CabacSlice {
    pub fn nonzero_coeffs(&self) -> u32 {
        self.macroblocks.iter().map(|m| m.nonzero_coeffs()).sum()
    }
    pub fn skipped_macroblocks(&self) -> u32 {
        self.macroblocks
            .iter()
            .filter(|m| m.kind == MacroblockKind::Skipped)
            .count() as u32
    }
}

// CABAC arithmetic decoding (H.264 §9.3.3.2). The two
// tables below are the normative rangeTabLPS (Table
// 9-44) and transIdxLPS (Table 9-45); the context
// initialisation (m, n) pairs are the normative I/SI
// slice values of §9.3.1.1, transcribed only for the
// contexts this stage decodes. No reference-implementation
// code is copied.
const CABAC_RANGE_LPS: [[u32; 4]; 64] = [
    [128, 176, 208, 240],
    [128, 167, 197, 227],
    [128, 158, 187, 216],
    [123, 150, 178, 205],
    [116, 142, 169, 195],
    [111, 135, 160, 185],
    [105, 128, 152, 175],
    [100, 122, 144, 166],
    [95, 116, 137, 158],
    [90, 110, 130, 150],
    [85, 104, 123, 142],
    [81, 99, 117, 135],
    [77, 94, 111, 128],
    [73, 89, 105, 122],
    [69, 85, 100, 116],
    [66, 80, 95, 110],
    [62, 76, 90, 104],
    [59, 72, 86, 99],
    [56, 69, 81, 94],
    [53, 65, 77, 89],
    [51, 62, 73, 85],
    [48, 59, 69, 80],
    [46, 56, 66, 76],
    [43, 53, 63, 72],
    [41, 50, 59, 69],
    [39, 48, 56, 65],
    [37, 45, 54, 62],
    [35, 43, 51, 59],
    [33, 41, 48, 56],
    [32, 39, 46, 53],
    [30, 37, 43, 50],
    [29, 35, 41, 48],
    [27, 33, 39, 45],
    [26, 31, 37, 43],
    [24, 30, 35, 41],
    [23, 28, 33, 39],
    [22, 27, 32, 37],
    [21, 26, 30, 35],
    [20, 24, 29, 33],
    [19, 23, 27, 31],
    [18, 22, 26, 30],
    [17, 21, 25, 28],
    [16, 20, 23, 27],
    [15, 19, 22, 25],
    [14, 18, 21, 24],
    [14, 17, 20, 23],
    [13, 16, 19, 22],
    [12, 15, 18, 21],
    [12, 14, 17, 20],
    [11, 14, 16, 19],
    [11, 13, 15, 18],
    [10, 12, 15, 17],
    [10, 12, 14, 16],
    [9, 11, 13, 15],
    [9, 11, 12, 14],
    [8, 10, 12, 14],
    [8, 9, 11, 13],
    [7, 9, 11, 12],
    [7, 9, 10, 12],
    [7, 8, 10, 11],
    [6, 8, 9, 11],
    [6, 7, 9, 10],
    [6, 7, 8, 9],
    [2, 2, 2, 2],
];
const CABAC_TRANS_LPS: [u8; 64] = [
    0, 0, 1, 2, 2, 4, 4, 5, 6, 7, 8, 9, 9, 11, 11, 12, 13, 13, 15, 15, 16, 16, 18, 18, 19, 19, 21,
    21, 22, 22, 23, 24, 24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32, 32, 33, 33, 33, 34,
    34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63,
];

/// I-slice context initialisation (m, n) by ctxIdx for
/// the contexts decoded here: mb_type (3..=10),
/// mb_qp_delta (60..=63), intra_chroma_pred_mode
/// (64..=67), prev/rem intra modes (68, 69),
/// coded_block_pattern luma/chroma (73..=84),
/// Intra_16x16 DC coded_block_flag (85..=88), and
/// transform_size_8x8_flag (399..=401). The residual
/// contexts are in [`CABAC_INIT_I_RESIDUAL`].
const CABAC_INIT_I: &[(usize, i32, i32)] = &[
    (3, 20, -15),
    (4, 2, 54),
    (5, 3, 74),
    (6, -28, 127),
    (7, -23, 104),
    (8, -6, 53),
    (9, -1, 54),
    (10, 7, 51),
    (60, 0, 41),
    (61, 0, 63),
    (62, 0, 63),
    (63, 0, 63),
    (64, -9, 83),
    (65, 4, 86),
    (66, 0, 97),
    (67, -7, 72),
    (68, 13, 41),
    (69, 3, 62),
    (73, -17, 127),
    (74, -13, 102),
    (75, 0, 82),
    (76, -7, 74),
    (77, -21, 107),
    (78, -27, 127),
    (79, -31, 127),
    (80, -24, 127),
    (81, -18, 95),
    (82, -27, 127),
    (83, -21, 114),
    (84, -30, 127),
    (85, -17, 123),
    (86, -12, 115),
    (87, -16, 122),
    (88, -11, 115),
    (399, 31, 21),
    (400, 31, 31),
    (401, 25, 50),
];

/// Initial (pStateIdx, valMPS) for one I-slice context
/// at the given SliceQPY (§9.3.1.1):
/// preCtxState = Clip3(1, 126, ((m * Clip3(0, 51,
/// SliceQPY)) >> 4) + n); pStateIdx/valMPS split at 63.
/// `None` for a context this stage does not initialise.
fn cabac_context_init(ctx: usize, slice_qp_y: i32) -> Option<(u8, u8)> {
    cabac_context_init_from(cabac_init_pair(ctx)?, slice_qp_y)
}

/// Initial (pStateIdx, valMPS) for one P-slice context
/// under `cabac_init_idc` at the given SliceQPY.
fn cabac_context_init_p(ctx: usize, slice_qp_y: i32, cabac_init_idc: u32) -> Option<(u8, u8)> {
    cabac_context_init_from(cabac_init_pair_p(ctx, cabac_init_idc)?, slice_qp_y)
}

/// Initial (pStateIdx, valMPS) for one B-slice
/// context under `cabac_init_idc` at the given
/// SliceQPY.
fn cabac_context_init_b(ctx: usize, slice_qp_y: i32, cabac_init_idc: u32) -> Option<(u8, u8)> {
    cabac_context_init_from(cabac_init_pair_b(ctx, cabac_init_idc)?, slice_qp_y)
}

fn cabac_context_init_from((m, n): (i32, i32), slice_qp_y: i32) -> Option<(u8, u8)> {
    let pre = ((m * slice_qp_y.clamp(0, 51)) >> 4) + n;
    let pre = pre.clamp(1, 126);
    if pre <= 63 {
        Some(((63 - pre) as u8, 0))
    } else {
        Some(((pre - 64) as u8, 1))
    }
}

/// The §9.3 arithmetic decoder over one slice RBSP.
/// Every bit read is bounds-checked; running past the
/// RBSP is `Invalid`, never a panic.
struct CabacDecoder<'a> {
    data: &'a [u8],
    pos: usize,                      // bit position
    range: u32,                      // codIRange
    offset: u32,                     // codIOffset
    contexts: Vec<Option<(u8, u8)>>, // (pStateIdx, valMPS) by ctxIdx
}

impl<'a> CabacDecoder<'a> {
    /// Initialise at the slice-data bit position: consume
    /// the cabac_alignment_one_bit padding to the byte
    /// boundary, set codIRange = 510, read the 9-bit
    /// codIOffset, and initialise the I-slice contexts
    /// from SliceQPY (§9.3.1).
    fn new(data: &'a [u8], bitpos: usize, slice_qp_y: i32) -> DecodeResult<Self> {
        let mut dec = Self::engine(data, bitpos)?;
        for &(ctx, _, _) in CABAC_INIT_I {
            dec.contexts[ctx] = cabac_context_init(ctx, slice_qp_y);
        }
        for &(start, pairs) in CABAC_INIT_I_RESIDUAL {
            for i in 0..pairs.len() {
                dec.contexts[start + i] = cabac_context_init(start + i, slice_qp_y);
            }
        }
        Ok(dec)
    }

    /// As [`CabacDecoder::new`], but initialise the
    /// P- or B-slice contexts for `cabac_init_idc`
    /// 0/1/2 (§9.3.1.1) instead of the I-slice
    /// contexts: the slice-type range (P 11..=23,
    /// B 24..=39), the shared ranges from 40 up,
    /// and 60..=69.
    fn new_inter(
        data: &'a [u8],
        bitpos: usize,
        slice_qp_y: i32,
        cabac_init_idc: u32,
        is_b: bool,
    ) -> DecodeResult<Self> {
        let mut dec = Self::engine(data, bitpos)?;
        if is_b {
            for ctx in 24..=39 {
                dec.contexts[ctx] = cabac_context_init_b(ctx, slice_qp_y, cabac_init_idc);
            }
        }
        for &(start, pairs) in cabac_init_table_p(cabac_init_idc) {
            if is_b && start < 40 {
                continue; // P-only mb_skip/mb_type/sub_mb_type range
            }
            for i in 0..pairs.len() {
                dec.contexts[start + i] =
                    cabac_context_init_p(start + i, slice_qp_y, cabac_init_idc);
            }
        }
        for ctx in 60..=69 {
            dec.contexts[ctx] = cabac_context_init_p(ctx, slice_qp_y, cabac_init_idc);
        }
        Ok(dec)
    }

    fn engine(data: &'a [u8], bitpos: usize) -> DecodeResult<Self> {
        let mut dec = Self {
            data,
            pos: bitpos,
            range: 510,
            offset: 0,
            contexts: vec![None; 460],
        };
        while dec.pos % 8 != 0 {
            if dec.next_bit()? != 1 {
                return Err(invalid("cabac_alignment_one_bit is zero"));
            }
        }
        for _ in 0..9 {
            dec.offset = (dec.offset << 1) | dec.next_bit()?;
        }
        Ok(dec)
    }

    fn next_bit(&mut self) -> DecodeResult<u32> {
        let byte = self
            .data
            .get(self.pos / 8)
            .ok_or_else(|| invalid("CABAC slice data overruns RBSP"))?;
        let v = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        Ok(v as u32)
    }

    fn renormalize(&mut self) -> DecodeResult<()> {
        while self.range < 256 {
            self.range <<= 1;
            self.offset = (self.offset << 1) | self.next_bit()?;
        }
        Ok(())
    }

    /// Decode one decision bin with context `ctx`
    /// (§9.3.3.2.1): LPS/MPS range split, state
    /// transition (MPS flips on an LPS at state 0), then
    /// renormalisation.
    fn decision(&mut self, ctx: usize) -> DecodeResult<u32> {
        let (state, mps) = self
            .contexts
            .get(ctx)
            .copied()
            .flatten()
            .ok_or_else(|| invalid(format!("CABAC context {ctx} not initialised")))?;
        let q = ((self.range >> 6) & 3) as usize;
        let range_lps = CABAC_RANGE_LPS[state as usize][q];
        let range_mps = self.range - range_lps;
        let (bin, next_state, next_mps) = if self.offset >= range_mps {
            self.offset -= range_mps;
            self.range = range_lps;
            (
                1 - mps as u32,
                CABAC_TRANS_LPS[state as usize],
                if state == 0 { 1 - mps } else { mps },
            )
        } else {
            self.range = range_mps;
            (mps as u32, (state + 1).min(62), mps)
        };
        self.contexts[ctx] = Some((next_state, next_mps));
        self.renormalize()?;
        Ok(bin)
    }

    /// Decode one bypass bin (§9.3.3.2.2): shift the
    /// offset, bring in the next bit, compare against
    /// the unchanged range.
    fn bypass(&mut self) -> DecodeResult<u32> {
        self.offset = (self.offset << 1) | self.next_bit()?;
        if self.offset >= self.range {
            self.offset -= self.range;
            Ok(1)
        } else {
            Ok(0)
        }
    }

    /// Decode one terminate bin (§9.3.3.2.3, ctxIdx 276):
    /// the range shrinks by 2; an offset inside the
    /// shrunken range renormalises and yields 0.
    fn terminate(&mut self) -> DecodeResult<u32> {
        self.range -= 2;
        if self.offset >= self.range {
            Ok(1)
        } else {
            self.renormalize()?;
            Ok(0)
        }
    }
}

/// I-slice residual context initialisation (m, n) as
/// contiguous ctxIdx ranges (§9.3.1.1 Tables 9-18..9-23):
/// coded_block_flag 85..=104 (85..=88 in
/// [`CABAC_INIT_I`]), significant_coeff_flag frame
/// 105..=165 / field 277..=337, last_significant frame
/// 166..=226 / field 338..=398, coeff_abs_level_minus1
/// 227..=275, and the 8x8 contexts 402..=435
/// (significant 402..=416, last 417..=425, level
/// 426..=435), and the field 8x8 contexts
/// 436..=459 (significant 436..=450, last 451..=459).
const CABAC_INIT_I_RESIDUAL: &[(usize, &[(i32, i32)])] = &[
    (
        88,
        &[
            (-11, 115),
            (-12, 63),
            (-2, 68),
            (-15, 84),
            (-13, 104),
            (-3, 70),
            (-8, 93),
            (-10, 90),
            (-30, 127),
            (-1, 74),
            (-6, 97),
            (-7, 91),
            (-20, 127),
            (-4, 56),
            (-5, 82),
            (-7, 76),
            (-22, 125),
        ],
    ),
    (
        105,
        &[
            (-7, 93),
            (-11, 87),
            (-3, 77),
            (-5, 71),
            (-4, 63),
            (-4, 68),
            (-12, 84),
            (-7, 62),
            (-7, 65),
            (8, 61),
            (5, 56),
            (-2, 66),
            (1, 64),
            (0, 61),
            (-2, 78),
            (1, 50),
            (7, 52),
            (10, 35),
            (0, 44),
            (11, 38),
            (1, 45),
            (0, 46),
            (5, 44),
            (31, 17),
            (1, 51),
            (7, 50),
            (28, 19),
            (16, 33),
            (14, 62),
            (-13, 108),
            (-15, 100),
        ],
    ),
    (
        136,
        &[
            (-13, 101),
            (-13, 91),
            (-12, 94),
            (-10, 88),
            (-16, 84),
            (-10, 86),
            (-7, 83),
            (-13, 87),
            (-19, 94),
            (1, 70),
            (0, 72),
            (-5, 74),
            (18, 59),
            (-8, 102),
            (-15, 100),
            (0, 95),
            (-4, 75),
            (2, 72),
            (-11, 75),
            (-3, 71),
            (15, 46),
            (-13, 69),
            (0, 62),
            (0, 65),
            (21, 37),
            (-15, 72),
            (9, 57),
            (16, 54),
            (0, 62),
            (12, 72),
        ],
    ),
    (
        166,
        &[
            (24, 0),
            (15, 9),
            (8, 25),
            (13, 18),
            (15, 9),
            (13, 19),
            (10, 37),
            (12, 18),
            (6, 29),
            (20, 33),
            (15, 30),
            (4, 45),
            (1, 58),
            (0, 62),
            (7, 61),
            (12, 38),
            (11, 45),
            (15, 39),
            (11, 42),
            (13, 44),
            (16, 45),
            (12, 41),
            (10, 49),
            (30, 34),
            (18, 42),
            (10, 55),
            (17, 51),
            (17, 46),
            (0, 89),
            (26, -19),
            (22, -17),
        ],
    ),
    (
        197,
        &[
            (26, -17),
            (30, -25),
            (28, -20),
            (33, -23),
            (37, -27),
            (33, -23),
            (40, -28),
            (38, -17),
            (33, -11),
            (40, -15),
            (41, -6),
            (38, 1),
            (41, 17),
            (30, -6),
            (27, 3),
            (26, 22),
            (37, -16),
            (35, -4),
            (38, -8),
            (38, -3),
            (37, 3),
            (38, 5),
            (42, 0),
            (35, 16),
            (39, 22),
            (14, 48),
            (27, 37),
            (21, 60),
            (12, 68),
            (2, 97),
        ],
    ),
    (
        227,
        &[
            (-3, 71),
            (-6, 42),
            (-5, 50),
            (-3, 54),
            (-2, 62),
            (0, 58),
            (1, 63),
            (-2, 72),
            (-1, 74),
            (-9, 91),
            (-5, 67),
            (-5, 27),
            (-3, 39),
            (-2, 44),
            (0, 46),
            (-16, 64),
            (-8, 68),
            (-10, 78),
            (-6, 77),
            (-10, 86),
            (-12, 92),
            (-15, 55),
            (-10, 60),
            (-6, 62),
            (-4, 65),
        ],
    ),
    (
        252,
        &[
            (-12, 73),
            (-8, 76),
            (-7, 80),
            (-9, 88),
            (-17, 110),
            (-11, 97),
            (-20, 84),
            (-11, 79),
            (-6, 73),
            (-4, 74),
            (-13, 86),
            (-13, 96),
            (-11, 97),
            (-19, 117),
            (-8, 78),
            (-5, 33),
            (-4, 48),
            (-2, 53),
            (-3, 62),
            (-13, 71),
            (-10, 79),
            (-12, 86),
            (-13, 90),
            (-14, 97),
        ],
    ),
    (
        277,
        &[
            (-6, 93),
            (-6, 84),
            (-8, 79),
            (0, 66),
            (-1, 71),
            (0, 62),
            (-2, 60),
            (-2, 59),
            (-5, 75),
            (-3, 62),
            (-4, 58),
            (-9, 66),
            (-1, 79),
            (0, 71),
            (3, 68),
            (10, 44),
            (-7, 62),
            (15, 36),
            (14, 40),
            (16, 27),
            (12, 29),
            (1, 44),
            (20, 36),
            (18, 32),
            (5, 42),
            (1, 48),
            (10, 62),
            (17, 46),
            (9, 64),
            (-12, 104),
            (-11, 97),
        ],
    ),
    (
        308,
        &[
            (-16, 96),
            (-7, 88),
            (-8, 85),
            (-7, 85),
            (-9, 85),
            (-13, 88),
            (4, 66),
            (-3, 77),
            (-3, 76),
            (-6, 76),
            (10, 58),
            (-1, 76),
            (-1, 83),
            (-7, 99),
            (-14, 95),
            (2, 95),
            (0, 76),
            (-5, 74),
            (0, 70),
            (-11, 75),
            (1, 68),
            (0, 65),
            (-14, 73),
            (3, 62),
            (4, 62),
            (-1, 68),
            (-13, 75),
            (11, 55),
            (5, 64),
            (12, 70),
        ],
    ),
    (
        338,
        &[
            (15, 6),
            (6, 19),
            (7, 16),
            (12, 14),
            (18, 13),
            (13, 11),
            (13, 15),
            (15, 16),
            (12, 23),
            (13, 23),
            (15, 20),
            (14, 26),
            (14, 44),
            (17, 40),
            (17, 47),
            (24, 17),
            (21, 21),
            (25, 22),
            (31, 27),
            (22, 29),
            (19, 35),
            (14, 50),
            (10, 57),
            (7, 63),
            (-2, 77),
            (-4, 82),
            (-3, 94),
            (9, 69),
            (-12, 109),
            (36, -35),
            (36, -34),
        ],
    ),
    (
        369,
        &[
            (32, -26),
            (37, -30),
            (44, -32),
            (34, -18),
            (34, -15),
            (40, -15),
            (33, -7),
            (35, -5),
            (33, 0),
            (38, 2),
            (33, 13),
            (23, 35),
            (13, 58),
            (29, -3),
            (26, 0),
            (22, 30),
            (31, -7),
            (35, -15),
            (34, -3),
            (34, 3),
            (36, -1),
            (34, 5),
            (32, 11),
            (35, 5),
            (34, 12),
            (39, 11),
            (30, 29),
            (34, 26),
            (29, 39),
            (19, 66),
        ],
    ),
    (
        402,
        &[
            (-17, 120),
            (-20, 112),
            (-18, 114),
            (-11, 85),
            (-15, 92),
            (-14, 89),
            (-26, 71),
            (-15, 81),
            (-14, 80),
            (0, 68),
            (-14, 70),
            (-24, 56),
            (-23, 68),
            (-24, 50),
            (-11, 74),
            (23, -13),
            (26, -13),
            (40, -15),
            (49, -14),
            (44, 3),
            (45, 6),
            (44, 34),
            (33, 54),
            (19, 82),
            (-3, 75),
            (-1, 23),
            (1, 34),
            (1, 43),
            (0, 54),
            (-2, 55),
            (0, 61),
            (1, 64),
            (0, 68),
            (-9, 92),
        ],
    ),
    (
        436,
        &[
            (-14, 106),
            (-13, 97),
            (-15, 90),
            (-12, 90),
            (-18, 88),
            (-10, 73),
            (-9, 79),
            (-14, 86),
            (-10, 73),
            (-10, 70),
            (-10, 69),
            (-5, 66),
            (-9, 64),
            (-5, 58),
            (2, 59),
            (21, -10),
            (24, -11),
            (28, -8),
            (28, -1),
            (29, 3),
            (29, 9),
            (35, 20),
            (29, 36),
            (14, 67),
        ],
    ),
];

/// P-slice context initialisation (m, n) for
/// `cabac_init_idc` 0 as contiguous ctxIdx ranges
/// (§9.3.1.1 Tables 9-13, 9-15, 9-16, 9-18..9-21 and
/// the 8x8 contexts 399..=435): mb_skip_flag /
/// mb_type / sub_mb_type 11..=23, mvd_l0 40..=53,
/// ref_idx_l0 54..=59, coded_block_pattern and
/// coded_block_flag 73..=104, significant/last frame
/// 105..=226, coeff_abs_level_minus1 227..=275, and
/// transform_size_8x8_flag plus the 8x8 residual
/// contexts 399..=435. Contexts 60..=69 (mb_qp_delta,
/// intra chroma, intra modes) share the I-slice pairs
/// of Table 9-17 (the same pairs for every
/// `cabac_init_idc`); the field contexts 277..=398
/// and 436..=459 are not initialised (field pictures
/// report `Unsupported` before slice data). The
/// `cabac_init_idc` 1/2 columns of the same tables
/// are [`CABAC_INIT_P_IDC1`] / [`CABAC_INIT_P_IDC2`],
/// in the same ctxIdx ranges.
const CABAC_INIT_P_IDC0: &[(usize, &[(i32, i32)])] = &[
    (
        11,
        &[
            (23, 33),
            (23, 2),
            (21, 0),
            (1, 9),
            (0, 49),
            (-37, 118),
            (5, 57),
            (-13, 78),
            (-11, 65),
            (1, 62),
            (12, 49),
            (-4, 73),
            (17, 50),
        ],
    ),
    (
        40,
        &[
            (-3, 69),
            (-6, 81),
            (-11, 96),
            (6, 55),
            (7, 67),
            (-5, 86),
            (2, 88),
            (0, 58),
            (-3, 76),
            (-10, 94),
            (5, 54),
            (4, 69),
            (-3, 81),
            (0, 88),
            (-7, 67),
            (-5, 74),
            (-4, 74),
            (-5, 80),
            (-7, 72),
            (1, 58),
        ],
    ),
    (
        73,
        &[
            (-27, 126),
            (-28, 98),
            (-25, 101),
            (-23, 67),
            (-28, 82),
            (-20, 94),
            (-16, 83),
            (-22, 110),
            (-21, 91),
            (-18, 102),
            (-13, 93),
            (-29, 127),
            (-7, 92),
            (-5, 89),
            (-7, 96),
            (-13, 108),
            (-3, 46),
            (-1, 65),
            (-1, 57),
            (-9, 93),
            (-3, 74),
            (-9, 92),
            (-8, 87),
            (-23, 126),
            (5, 54),
            (6, 60),
            (6, 59),
            (6, 69),
            (-1, 48),
            (0, 68),
            (-4, 69),
            (-8, 88),
        ],
    ),
    (
        105,
        &[
            (-2, 85),
            (-6, 78),
            (-1, 75),
            (-7, 77),
            (2, 54),
            (5, 50),
            (-3, 68),
            (1, 50),
            (6, 42),
            (-4, 81),
            (1, 63),
            (-4, 70),
            (0, 67),
            (2, 57),
            (-2, 76),
            (11, 35),
            (4, 64),
            (1, 61),
            (11, 35),
            (18, 25),
            (12, 24),
            (13, 29),
            (13, 36),
            (-10, 93),
            (-7, 73),
            (-2, 73),
            (13, 46),
            (9, 49),
            (-7, 100),
            (9, 53),
            (2, 53),
        ],
    ),
    (
        136,
        &[
            (5, 53),
            (-2, 61),
            (0, 56),
            (0, 56),
            (-13, 63),
            (-5, 60),
            (-1, 62),
            (4, 57),
            (-6, 69),
            (4, 57),
            (14, 39),
            (4, 51),
            (13, 68),
            (3, 64),
            (1, 61),
            (9, 63),
            (7, 50),
            (16, 39),
            (5, 44),
            (4, 52),
            (11, 48),
            (-5, 60),
            (-1, 59),
            (0, 59),
            (22, 33),
            (5, 44),
            (14, 43),
            (-1, 78),
            (0, 60),
            (9, 69),
        ],
    ),
    (
        166,
        &[
            (11, 28),
            (2, 40),
            (3, 44),
            (0, 49),
            (0, 46),
            (2, 44),
            (2, 51),
            (0, 47),
            (4, 39),
            (2, 62),
            (6, 46),
            (0, 54),
            (3, 54),
            (2, 58),
            (4, 63),
            (6, 51),
            (6, 57),
            (7, 53),
            (6, 52),
            (6, 55),
            (11, 45),
            (14, 36),
            (8, 53),
            (-1, 82),
            (7, 55),
            (-3, 78),
            (15, 46),
            (22, 31),
            (-1, 84),
            (25, 7),
            (30, -7),
        ],
    ),
    (
        197,
        &[
            (28, 3),
            (28, 4),
            (32, 0),
            (34, -1),
            (30, 6),
            (30, 6),
            (32, 9),
            (31, 19),
            (26, 27),
            (26, 30),
            (37, 20),
            (28, 34),
            (17, 70),
            (1, 67),
            (5, 59),
            (9, 67),
            (16, 30),
            (18, 32),
            (18, 35),
            (22, 29),
            (24, 31),
            (23, 38),
            (18, 43),
            (20, 41),
            (11, 63),
            (9, 59),
            (9, 64),
            (-1, 94),
            (-2, 89),
            (-9, 108),
        ],
    ),
    (
        227,
        &[
            (-6, 76),
            (-2, 44),
            (0, 45),
            (0, 52),
            (-3, 64),
            (-2, 59),
            (-4, 70),
            (-4, 75),
            (-8, 82),
            (-17, 102),
            (-9, 77),
            (3, 24),
            (0, 42),
            (0, 48),
            (0, 55),
            (-6, 59),
            (-7, 71),
            (-12, 83),
            (-11, 87),
            (-30, 119),
            (1, 58),
            (-3, 29),
            (-1, 36),
            (1, 38),
            (2, 43),
        ],
    ),
    (
        252,
        &[
            (-6, 55),
            (0, 58),
            (0, 64),
            (-3, 74),
            (-10, 90),
            (0, 70),
            (-4, 29),
            (5, 31),
            (7, 42),
            (1, 59),
            (-2, 58),
            (-3, 72),
            (-3, 81),
            (-11, 97),
            (0, 58),
            (8, 5),
            (10, 14),
            (14, 18),
            (13, 27),
            (2, 40),
            (0, 58),
            (-3, 70),
            (-6, 79),
            (-8, 85),
        ],
    ),
    (
        399,
        &[
            (12, 40),
            (11, 51),
            (14, 59),
            (-4, 79),
            (-7, 71),
            (-5, 69),
            (-9, 70),
            (-8, 66),
            (-10, 68),
            (-19, 73),
            (-12, 69),
            (-16, 70),
            (-15, 67),
            (-20, 62),
            (-19, 70),
            (-16, 66),
            (-22, 65),
            (-20, 63),
            (9, -2),
            (26, -9),
            (33, -9),
            (39, -7),
            (41, -2),
            (45, 3),
            (49, 9),
            (45, 27),
            (36, 59),
            (-6, 66),
            (-7, 35),
            (-7, 42),
            (-8, 45),
            (-5, 48),
            (-12, 56),
            (-6, 60),
            (-5, 62),
            (-8, 66),
            (-8, 76),
        ],
    ),
];

/// P-slice context initialisation (m, n) for
/// `cabac_init_idc` 1, same ctxIdx ranges as
/// [`CABAC_INIT_P_IDC0`] (§9.3.1.1). Note ctxIdx
/// 179 and 193 are (0, 0) in the spec table for
/// this idc, so they initialise to preCtxState 1
/// (pStateIdx 62, valMPS 0) at every QP.
const CABAC_INIT_P_IDC1: &[(usize, &[(i32, i32)])] = &[
    (
        11,
        &[
            (22, 25),
            (34, 0),
            (16, 0),
            (-2, 9),
            (4, 41),
            (-29, 118),
            (2, 65),
            (-6, 71),
            (-13, 79),
            (5, 52),
            (9, 50),
            (-3, 70),
            (10, 54),
        ],
    ),
    (
        40,
        &[
            (-2, 69),
            (-5, 82),
            (-10, 96),
            (2, 59),
            (2, 75),
            (-3, 87),
            (-3, 100),
            (1, 56),
            (-3, 74),
            (-6, 85),
            (0, 59),
            (-3, 81),
            (-7, 86),
            (-5, 95),
            (-1, 66),
            (-1, 77),
            (1, 70),
            (-2, 86),
            (-5, 72),
            (0, 61),
        ],
    ),
    (
        73,
        &[
            (-39, 127),
            (-18, 91),
            (-17, 96),
            (-26, 81),
            (-35, 98),
            (-24, 102),
            (-23, 97),
            (-27, 119),
            (-24, 99),
            (-21, 110),
            (-18, 102),
            (-36, 127),
            (0, 80),
            (-5, 89),
            (-7, 94),
            (-4, 92),
            (0, 39),
            (0, 65),
            (-15, 84),
            (-35, 127),
            (-2, 73),
            (-12, 104),
            (-9, 91),
            (-31, 127),
            (3, 55),
            (7, 56),
            (7, 55),
            (8, 61),
            (-3, 53),
            (0, 68),
            (-7, 74),
            (-9, 88),
        ],
    ),
    (
        105,
        &[
            (-13, 103),
            (-13, 91),
            (-9, 89),
            (-14, 92),
            (-8, 76),
            (-12, 87),
            (-23, 110),
            (-24, 105),
            (-10, 78),
            (-20, 112),
            (-17, 99),
            (-78, 127),
            (-70, 127),
            (-50, 127),
            (-46, 127),
            (-4, 66),
            (-5, 78),
            (-4, 71),
            (-8, 72),
            (2, 59),
            (-1, 55),
            (-7, 70),
            (-6, 75),
            (-8, 89),
            (-34, 119),
            (-3, 75),
            (32, 20),
            (30, 22),
            (-44, 127),
            (0, 54),
            (-5, 61),
        ],
    ),
    (
        136,
        &[
            (0, 58),
            (-1, 60),
            (-3, 61),
            (-8, 67),
            (-25, 84),
            (-14, 74),
            (-5, 65),
            (5, 52),
            (2, 57),
            (0, 61),
            (-9, 69),
            (-11, 70),
            (18, 55),
            (-4, 71),
            (0, 58),
            (7, 61),
            (9, 41),
            (18, 25),
            (9, 32),
            (5, 43),
            (9, 47),
            (0, 44),
            (0, 51),
            (2, 46),
            (19, 38),
            (-4, 66),
            (15, 38),
            (12, 42),
            (9, 34),
            (0, 89),
        ],
    ),
    (
        166,
        &[
            (4, 45),
            (10, 28),
            (10, 31),
            (33, -11),
            (52, -43),
            (18, 15),
            (28, 0),
            (35, -22),
            (38, -25),
            (34, 0),
            (39, -18),
            (32, -12),
            (102, -94),
            (0, 0),
            (56, -15),
            (33, -4),
            (29, 10),
            (37, -5),
            (51, -29),
            (39, -9),
            (52, -34),
            (69, -58),
            (67, -63),
            (44, -5),
            (32, 7),
            (55, -29),
            (32, 1),
            (0, 0),
            (27, 36),
            (33, -25),
            (34, -30),
        ],
    ),
    (
        197,
        &[
            (36, -28),
            (38, -28),
            (38, -27),
            (34, -18),
            (35, -16),
            (34, -14),
            (32, -8),
            (37, -6),
            (35, 0),
            (30, 10),
            (28, 18),
            (26, 25),
            (29, 41),
            (0, 75),
            (2, 72),
            (8, 77),
            (14, 35),
            (18, 31),
            (17, 35),
            (21, 30),
            (17, 45),
            (20, 42),
            (18, 45),
            (27, 26),
            (16, 54),
            (7, 66),
            (16, 56),
            (11, 73),
            (10, 67),
            (-10, 116),
        ],
    ),
    (
        227,
        &[
            (-23, 112),
            (-15, 71),
            (-7, 61),
            (0, 53),
            (-5, 66),
            (-11, 77),
            (-9, 80),
            (-9, 84),
            (-10, 87),
            (-34, 127),
            (-21, 101),
            (-3, 39),
            (-5, 53),
            (-7, 61),
            (-11, 75),
            (-15, 77),
            (-17, 91),
            (-25, 107),
            (-25, 111),
            (-28, 122),
            (-11, 76),
            (-10, 44),
            (-10, 52),
            (-10, 57),
            (-9, 58),
        ],
    ),
    (
        252,
        &[
            (-16, 72),
            (-7, 69),
            (-4, 69),
            (-5, 74),
            (-9, 86),
            (2, 66),
            (-9, 34),
            (1, 32),
            (11, 31),
            (5, 52),
            (-2, 55),
            (-2, 67),
            (0, 73),
            (-8, 89),
            (3, 52),
            (7, 4),
            (10, 8),
            (17, 8),
            (16, 19),
            (3, 37),
            (-1, 61),
            (-5, 73),
            (-1, 70),
            (-4, 78),
        ],
    ),
    (
        399,
        &[
            (25, 32),
            (21, 49),
            (21, 54),
            (-5, 85),
            (-6, 81),
            (-10, 77),
            (-7, 81),
            (-17, 80),
            (-18, 73),
            (-4, 74),
            (-10, 83),
            (-9, 71),
            (-9, 67),
            (-1, 61),
            (-8, 66),
            (-14, 66),
            (0, 59),
            (2, 59),
            (17, -10),
            (32, -13),
            (42, -9),
            (49, -5),
            (53, 0),
            (64, 3),
            (68, 10),
            (66, 27),
            (47, 57),
            (-5, 71),
            (0, 24),
            (-1, 36),
            (-2, 42),
            (-2, 52),
            (-9, 57),
            (-6, 63),
            (-4, 65),
            (-4, 67),
            (-7, 82),
        ],
    ),
];

/// P-slice context initialisation (m, n) for
/// `cabac_init_idc` 2, same ctxIdx ranges as
/// [`CABAC_INIT_P_IDC0`] (§9.3.1.1).
const CABAC_INIT_P_IDC2: &[(usize, &[(i32, i32)])] = &[
    (
        11,
        &[
            (29, 16),
            (25, 0),
            (14, 0),
            (-10, 51),
            (-3, 62),
            (-27, 99),
            (26, 16),
            (-4, 85),
            (-24, 102),
            (5, 57),
            (6, 57),
            (-17, 73),
            (14, 57),
        ],
    ),
    (
        40,
        &[
            (-11, 89),
            (-15, 103),
            (-21, 116),
            (19, 57),
            (20, 58),
            (4, 84),
            (6, 96),
            (1, 63),
            (-5, 85),
            (-13, 106),
            (5, 63),
            (6, 75),
            (-3, 90),
            (-1, 101),
            (3, 55),
            (-4, 79),
            (-2, 75),
            (-12, 97),
            (-7, 50),
            (1, 60),
        ],
    ),
    (
        73,
        &[
            (-36, 127),
            (-17, 91),
            (-14, 95),
            (-25, 84),
            (-25, 86),
            (-12, 89),
            (-17, 91),
            (-31, 127),
            (-14, 76),
            (-18, 103),
            (-13, 90),
            (-37, 127),
            (11, 80),
            (5, 76),
            (2, 84),
            (5, 78),
            (-6, 55),
            (4, 61),
            (-14, 83),
            (-37, 127),
            (-5, 79),
            (-11, 104),
            (-11, 91),
            (-30, 127),
            (0, 65),
            (-2, 79),
            (0, 72),
            (-4, 92),
            (-6, 56),
            (3, 68),
            (-8, 71),
            (-13, 98),
        ],
    ),
    (
        105,
        &[
            (-4, 86),
            (-12, 88),
            (-5, 82),
            (-3, 72),
            (-4, 67),
            (-8, 72),
            (-16, 89),
            (-9, 69),
            (-1, 59),
            (5, 66),
            (4, 57),
            (-4, 71),
            (-2, 71),
            (2, 58),
            (-1, 74),
            (-4, 44),
            (-1, 69),
            (0, 62),
            (-7, 51),
            (-4, 47),
            (-6, 42),
            (-3, 41),
            (-6, 53),
            (8, 76),
            (-9, 78),
            (-11, 83),
            (9, 52),
            (0, 67),
            (-5, 90),
            (1, 67),
            (-15, 72),
        ],
    ),
    (
        136,
        &[
            (-5, 75),
            (-8, 80),
            (-21, 83),
            (-21, 64),
            (-13, 31),
            (-25, 64),
            (-29, 94),
            (9, 75),
            (17, 63),
            (-8, 74),
            (-5, 35),
            (-2, 27),
            (13, 91),
            (3, 65),
            (-7, 69),
            (8, 77),
            (-10, 66),
            (3, 62),
            (-3, 68),
            (-20, 81),
            (0, 30),
            (1, 7),
            (-3, 23),
            (-21, 74),
            (16, 66),
            (-23, 124),
            (17, 37),
            (44, -18),
            (50, -34),
            (-22, 127),
        ],
    ),
    (
        166,
        &[
            (4, 39),
            (0, 42),
            (7, 34),
            (11, 29),
            (8, 31),
            (6, 37),
            (7, 42),
            (3, 40),
            (8, 33),
            (13, 43),
            (13, 36),
            (4, 47),
            (3, 55),
            (2, 58),
            (6, 60),
            (8, 44),
            (11, 44),
            (14, 42),
            (7, 48),
            (4, 56),
            (4, 52),
            (13, 37),
            (9, 49),
            (19, 58),
            (10, 48),
            (12, 45),
            (0, 69),
            (20, 33),
            (8, 63),
            (35, -18),
            (33, -25),
        ],
    ),
    (
        197,
        &[
            (28, -3),
            (24, 10),
            (27, 0),
            (34, -14),
            (52, -44),
            (39, -24),
            (19, 17),
            (31, 25),
            (36, 29),
            (24, 33),
            (34, 15),
            (30, 20),
            (22, 73),
            (20, 34),
            (19, 31),
            (27, 44),
            (19, 16),
            (15, 36),
            (15, 36),
            (21, 28),
            (25, 21),
            (30, 20),
            (31, 12),
            (27, 16),
            (24, 42),
            (0, 93),
            (14, 56),
            (15, 57),
            (26, 38),
            (-24, 127),
        ],
    ),
    (
        227,
        &[
            (-24, 115),
            (-22, 82),
            (-9, 62),
            (0, 53),
            (0, 59),
            (-14, 85),
            (-13, 89),
            (-13, 94),
            (-11, 92),
            (-29, 127),
            (-21, 100),
            (-14, 57),
            (-12, 67),
            (-11, 71),
            (-10, 77),
            (-21, 85),
            (-16, 88),
            (-23, 104),
            (-15, 98),
            (-37, 127),
            (-10, 82),
            (-8, 48),
            (-8, 61),
            (-8, 66),
            (-7, 70),
        ],
    ),
    (
        252,
        &[
            (-14, 75),
            (-10, 79),
            (-9, 83),
            (-9, 88),
            (-18, 108),
            (-4, 79),
            (-22, 69),
            (-16, 75),
            (-2, 58),
            (1, 58),
            (-13, 78),
            (-9, 83),
            (-4, 81),
            (-13, 99),
            (-13, 81),
            (-6, 38),
            (-13, 62),
            (-6, 58),
            (-2, 59),
            (-16, 73),
            (-10, 76),
            (-13, 86),
            (-9, 83),
            (-10, 87),
        ],
    ),
    (
        399,
        &[
            (21, 33),
            (19, 50),
            (17, 61),
            (-3, 78),
            (-8, 74),
            (-9, 72),
            (-10, 72),
            (-18, 75),
            (-12, 71),
            (-11, 63),
            (-5, 70),
            (-17, 75),
            (-14, 72),
            (-16, 67),
            (-8, 53),
            (-14, 59),
            (-9, 52),
            (-11, 68),
            (9, -2),
            (30, -10),
            (31, -4),
            (33, -1),
            (33, 7),
            (31, 12),
            (37, 23),
            (31, 38),
            (20, 64),
            (-9, 71),
            (-7, 37),
            (-8, 44),
            (-11, 49),
            (-10, 56),
            (-12, 59),
            (-8, 63),
            (-9, 67),
            (-6, 68),
            (-10, 79),
        ],
    ),
];

/// B-slice context initialisation (m, n) for
/// ctxIdx 24..=39 (§9.3.1.1 Table 9-14):
/// mb_skip_flag 24..=26, mb_type 27..=32 (the
/// intra-in-B suffix shares 32..=35), sub_mb_type
/// 36..=39. Contexts from 40 up share the P-slice
/// tables of the same `cabac_init_idc` (Tables
/// 9-15..9-21 and 399..=435 are not slice-type
/// specific), and 60..=69 share the I pairs.
const CABAC_INIT_B_IDC0: &[(i32, i32)] = &[
    (18, 64),
    (9, 43),
    (29, 0),
    (26, 67),
    (16, 90),
    (9, 104),
    (-46, 127),
    (-20, 104),
    (1, 67),
    (-13, 78),
    (-11, 65),
    (1, 62),
    (-6, 86),
    (-17, 95),
    (-6, 61),
    (9, 45),
];
const CABAC_INIT_B_IDC1: &[(i32, i32)] = &[
    (26, 34),
    (19, 22),
    (40, 0),
    (57, 2),
    (41, 36),
    (26, 69),
    (-45, 127),
    (-15, 101),
    (-4, 76),
    (-6, 71),
    (-13, 79),
    (5, 52),
    (6, 69),
    (-13, 90),
    (0, 52),
    (8, 43),
];
const CABAC_INIT_B_IDC2: &[(i32, i32)] = &[
    (20, 40),
    (20, 10),
    (29, 0),
    (54, 0),
    (37, 42),
    (12, 97),
    (-32, 127),
    (-22, 117),
    (-2, 74),
    (-4, 85),
    (-24, 102),
    (5, 57),
    (-6, 93),
    (-14, 88),
    (-6, 44),
    (4, 55),
];

fn cabac_init_table_b(cabac_init_idc: u32) -> &'static [(i32, i32)] {
    match cabac_init_idc {
        1 => CABAC_INIT_B_IDC1,
        2 => CABAC_INIT_B_IDC2,
        _ => CABAC_INIT_B_IDC0,
    }
}

/// B-slice initialisation pair for one context
/// under `cabac_init_idc`: Table 9-14 for
/// 24..=39, the shared P-slice pair from 40 up
/// (including 60..=69). `None` for a context a
/// frame B slice does not decode.
fn cabac_init_pair_b(ctx: usize, cabac_init_idc: u32) -> Option<(i32, i32)> {
    if (24..=39).contains(&ctx) {
        return Some(cabac_init_table_b(cabac_init_idc)[ctx - 24]);
    }
    if ctx >= 40 {
        return cabac_init_pair_p(ctx, cabac_init_idc);
    }
    None
}

/// The P-slice initialisation table selected by
/// `cabac_init_idc`; values above 2 are rejected by
/// the caller before slice data, so they fall back
/// to the idc 0 table here rather than panicking.
fn cabac_init_table_p(cabac_init_idc: u32) -> &'static [(usize, &'static [(i32, i32)])] {
    match cabac_init_idc {
        1 => CABAC_INIT_P_IDC1,
        2 => CABAC_INIT_P_IDC2,
        _ => CABAC_INIT_P_IDC0,
    }
}

fn cabac_init_pair(ctx: usize) -> Option<(i32, i32)> {
    if let Some(&(_, m, n)) = CABAC_INIT_I.iter().find(|&&(c, _, _)| c == ctx) {
        return Some((m, n));
    }
    for &(start, pairs) in CABAC_INIT_I_RESIDUAL {
        if ctx >= start && ctx < start + pairs.len() {
            return Some(pairs[ctx - start]);
        }
    }
    None
}

/// P-slice initialisation pair for one context under
/// `cabac_init_idc`; contexts 60..=69 share the
/// I-slice Table 9-17 pairs for every idc. `None`
/// for a context a frame P slice does not decode.
fn cabac_init_pair_p(ctx: usize, cabac_init_idc: u32) -> Option<(i32, i32)> {
    for &(start, pairs) in cabac_init_table_p(cabac_init_idc) {
        if ctx >= start && ctx < start + pairs.len() {
            return Some(pairs[ctx - start]);
        }
    }
    if (60..=69).contains(&ctx) {
        return cabac_init_pair(ctx);
    }
    None
}

/// Table 9-34: ctxIdxInc for significant_coeff_flag in
/// 8x8 luma blocks (ctxBlockCat 5), by levelListIdx
/// 0..=62, frame macroblocks.
const CABAC_SIG8_FRAME: [usize; 63] = [
    0, 1, 2, 3, 4, 5, 5, 4, 4, 3, 3, 4, 4, 4, 5, 5, 4, 4, 4, 4, 3, 3, 6, 7, 7, 7, 8, 9, 10, 9, 8,
    7, 7, 6, 11, 12, 13, 11, 6, 7, 8, 9, 14, 10, 9, 8, 6, 11, 12, 13, 11, 6, 9, 14, 10, 9, 11, 12,
    13, 11, 14, 10, 12,
];
/// Table 9-34, field macroblocks.
const CABAC_SIG8_FIELD: [usize; 63] = [
    0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 7, 7, 7, 8, 4, 5, 6, 9, 10, 10, 8, 11, 12, 11, 9, 9, 10, 10, 8,
    11, 12, 11, 9, 9, 10, 10, 8, 11, 12, 11, 9, 9, 10, 10, 8, 13, 13, 9, 9, 10, 10, 8, 13, 13, 9,
    9, 10, 10, 14, 14, 14, 14, 14,
];
/// Table 9-34: ctxIdxInc for last_significant_coeff_flag
/// in 8x8 luma blocks (same for frame and field).
const CABAC_LAST8: [usize; 63] = [
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8,
];

/// ctxIdxBlockCatOffset for significant/last flags
/// (Table 9-31), by ctxBlockCat 0..=4.
const CABAC_SIG_CAT_OFFSET: [usize; 5] = [0, 15, 29, 44, 47];
/// ctxIdxBlockCatOffset for coeff_abs_level_minus1
/// (Table 9-31), by ctxBlockCat 0..=4.
const CABAC_LEVEL_CAT_OFFSET: [usize; 5] = [0, 10, 20, 30, 39];

fn cabac_sig_ctx(cat: usize, idx: usize, field: bool) -> usize {
    if cat == 5 {
        if field {
            436 + CABAC_SIG8_FIELD[idx]
        } else {
            402 + CABAC_SIG8_FRAME[idx]
        }
    } else {
        (if field { 277 } else { 105 })
            + CABAC_SIG_CAT_OFFSET[cat]
            + if cat == 3 { idx.min(2) } else { idx }
    }
}

fn cabac_last_ctx(cat: usize, idx: usize, field: bool) -> usize {
    if cat == 5 {
        (if field { 451 } else { 417 }) + CABAC_LAST8[idx]
    } else {
        (if field { 338 } else { 166 })
            + CABAC_SIG_CAT_OFFSET[cat]
            + if cat == 3 { idx.min(2) } else { idx }
    }
}

/// ctxIdx for one coeff_abs_level_minus1 prefix bin
/// (§9.3.3.1.3): bin 0 by the eq1/gt1 counts decoded so
/// far in this block, later bins by the gt1 count.
fn cabac_level_ctx(cat: usize, bin_idx: usize, eq1: usize, gt1: usize) -> usize {
    let base = if cat == 5 {
        426
    } else {
        227 + CABAC_LEVEL_CAT_OFFSET[cat]
    };
    let inc = if bin_idx == 0 {
        if gt1 != 0 {
            0
        } else {
            (1 + eq1).min(4)
        }
    } else {
        5 + gt1.min(if cat == 3 { 3 } else { 4 })
    };
    base + inc
}

/// residual_block_cabac (§7.3.5.3.2) for one transform
/// block: coded_block_flag (absent for the 64-coefficient
/// 8x8 block, ctxBlockCat 5), the significance map, then
/// levels in reverse scan order. `cbf_ctx_inc` is the
/// neighbour-derived ctxIdxInc for coded_block_flag
/// (§9.3.3.1.1.9); ignored for cat 5. Returns the
/// coded_block_flag (true for cat 5) and the levels in
/// scan order.
fn residual_block_cabac(
    dec: &mut CabacDecoder,
    cat: usize,
    max_coeff: usize,
    field: bool,
    cbf_ctx_inc: usize,
) -> DecodeResult<(bool, CavlcBlock)> {
    let cbf = if cat == 5 {
        true
    } else {
        dec.decision(85 + cat * 4 + cbf_ctx_inc)? == 1
    };
    if !cbf {
        return Ok((false, CavlcBlock::zero(max_coeff)));
    }
    let mut significant = vec![false; max_coeff];
    let mut last_found = false;
    for idx in 0..max_coeff - 1 {
        if dec.decision(cabac_sig_ctx(cat, idx, field))? == 1 {
            significant[idx] = true;
            if dec.decision(cabac_last_ctx(cat, idx, field))? == 1 {
                last_found = true;
                break;
            }
        }
    }
    if !last_found {
        // No last flag: the final scan position is the
        // last significant coefficient by inference.
        significant[max_coeff - 1] = true;
    }
    let mut coeffs = vec![0i32; max_coeff];
    let (mut eq1, mut gt1) = (0usize, 0usize);
    for idx in (0..max_coeff).rev() {
        if !significant[idx] {
            continue;
        }
        // coeff_abs_level_minus1: TU prefix cMax 14,
        // EG0 bypass suffix when the prefix saturates.
        let mut prefix = 0usize;
        while prefix < 14 {
            if dec.decision(cabac_level_ctx(cat, prefix, eq1, gt1))? == 0 {
                break;
            }
            prefix += 1;
        }
        let abs_minus1 = if prefix < 14 {
            prefix as u32
        } else {
            let mut k = 0u32;
            while dec.bypass()? == 1 {
                k += 1;
                if k > 20 {
                    return Err(invalid("coeff_abs_level_minus1 suffix too long"));
                }
            }
            let mut suffix = 0u32;
            for _ in 0..k {
                suffix = (suffix << 1) | dec.bypass()?;
            }
            14 + ((1u32 << k) - 1) + suffix
        };
        if abs_minus1 > (1 << 20) {
            return Err(invalid(format!(
                "coeff_abs_level_minus1 {abs_minus1} implausible"
            )));
        }
        let level = abs_minus1 as i32 + 1;
        // coeff_sign_flag is a bypass bin: 0 positive.
        coeffs[idx] = if dec.bypass()? == 1 { -level } else { level };
        if level == 1 {
            eq1 += 1;
        } else {
            gt1 += 1;
        }
    }
    let total_coeff = significant.iter().filter(|&&s| s).count() as u32;
    let mut trailing_ones = 0u32;
    for &c in coeffs.iter().rev() {
        if c == 0 {
            continue;
        }
        if c.abs() == 1 && trailing_ones < 3 {
            trailing_ones += 1;
        } else {
            break;
        }
    }
    Ok((
        true,
        CavlcBlock {
            total_coeff,
            trailing_ones,
            coeffs,
        },
    ))
}

/// Neighbour coded_block_flag state for §9.3.3.1.1.9:
/// `None` = neighbouring macroblock unavailable (cond
/// term 1 when the current macroblock is intra, 0
/// when it is inter), `Some(None)` = macroblock
/// available but the transform block is not (cond
/// term 0; this covers skipped neighbours), and
/// `Some(Some(cbf))` = the block's flag.
type CbfNeighbour = Option<Option<bool>>;

fn cbf_ctx_inc(a: CbfNeighbour, b: CbfNeighbour, current_intra: bool) -> usize {
    let cond = |n: CbfNeighbour| match n {
        None => usize::from(current_intra),
        Some(None) => 0,
        Some(Some(cbf)) => usize::from(cbf),
    };
    cond(a) + 2 * cond(b)
}

/// Macroblock state at (mbx, mby) for neighbour
/// derivation: the current macroblock's in-progress
/// state, an already-decoded macroblock of this slice,
/// or `None` when unavailable (picture edge / other
/// slice).
#[allow(clippy::too_many_arguments)]
fn cabac_mb_state<'a>(
    states: &'a [Option<MbNeighbourState>],
    current: &'a MbNeighbourState,
    current_addr: u32,
    width_mbs: u32,
    mbx: i32,
    mby: i32,
) -> Option<&'a MbNeighbourState> {
    if mbx < 0 || mby < 0 || mbx >= width_mbs as i32 {
        return None;
    }
    let addr = mby as u32 * width_mbs + mbx as u32;
    if addr == current_addr {
        return Some(current);
    }
    states.get(addr as usize).and_then(|s| s.as_ref())
}

/// coded_block_flag neighbour state of the luma 4x4
/// block at global 4x4 coordinates (ctxBlockCat 1/2).
#[allow(clippy::too_many_arguments)]
fn cabac_luma_cbf_neighbour(
    states: &[Option<MbNeighbourState>],
    current: &MbNeighbourState,
    current_addr: u32,
    width_mbs: u32,
    bx: i32,
    by: i32,
) -> CbfNeighbour {
    let st = cabac_mb_state(
        states,
        current,
        current_addr,
        width_mbs,
        bx.div_euclid(4),
        by.div_euclid(4),
    )?;
    let idx = luma_block_idx(bx.rem_euclid(4), by.rem_euclid(4));
    let (x, y) = luma_block_xy(idx);
    let quadrant = (y / 2) * 2 + (x / 2);
    if st.cbp_luma & (1 << quadrant) == 0 {
        return Some(None);
    }
    if st.transform_size_8x8 {
        // The 8x8 block carries no coded_block_flag
        // syntax; a set CBP quadrant bit means coded.
        return Some(Some(true));
    }
    Some(st.luma_cbf[idx])
}

/// coded_block_flag neighbour state of the chroma AC
/// block at global chroma-4x4 coordinates (ctxBlockCat
/// 4; 2 blocks per macroblock dimension in 4:2:0).
#[allow(clippy::too_many_arguments)]
fn cabac_chroma_ac_cbf_neighbour(
    states: &[Option<MbNeighbourState>],
    current: &MbNeighbourState,
    current_addr: u32,
    width_mbs: u32,
    comp: usize,
    bx: i32,
    by: i32,
) -> CbfNeighbour {
    let st = cabac_mb_state(
        states,
        current,
        current_addr,
        width_mbs,
        bx.div_euclid(2),
        by.div_euclid(2),
    )?;
    if st.cbp_chroma != 2 {
        return Some(None);
    }
    let idx = (by.rem_euclid(2) * 2 + bx.rem_euclid(2)) as usize;
    Some(st.chroma_ac_cbf[comp][idx])
}

/// Inter partition rectangles in 4x4-block units:
/// (mbPartIdx, subMbPartIdx, x, y, width, height)
/// within the macroblock (§6.4.2 inverse partition
/// scanning). Empty for intra/skipped macroblocks.
fn cabac_partition_rects(
    kind: MacroblockKind,
    partitions: &[MbPartition],
) -> Vec<(usize, usize, i32, i32, i32, i32)> {
    let MacroblockKind::Inter(inter) = kind else {
        return Vec::new();
    };
    match inter {
        InterMbKind::L0_16x16 | InterMbKind::BDirect16x16 | InterMbKind::B16x16(_) => {
            vec![(0, 0, 0, 0, 4, 4)]
        }
        InterMbKind::L0_16x8 | InterMbKind::B16x8(_) => {
            vec![(0, 0, 0, 0, 4, 2), (1, 0, 0, 2, 4, 2)]
        }
        InterMbKind::L0_8x16 | InterMbKind::B8x16(_) => {
            vec![(0, 0, 0, 0, 2, 4), (1, 0, 2, 0, 2, 4)]
        }
        InterMbKind::L0_8x8 | InterMbKind::L0_8x8Ref0 | InterMbKind::B8x8 => {
            let is_b = inter == InterMbKind::B8x8;
            let mut rects = Vec::new();
            for part in 0..4usize {
                let (qx, qy) = ((part % 2) as i32 * 2, (part / 2) as i32 * 2);
                // Sub-partition shapes: P Table 7-13
                // (1 = 8x4, 2 = 4x8, 3 = 4x4), B
                // Table 7-14 (4/6/8 = 8x4, 5/7/9 =
                // 4x8, 10..=12 = 4x4, else 8x8).
                let subs: &[(i32, i32, i32, i32)] = match partitions
                    .get(part)
                    .and_then(|p| p.sub_mb_type)
                {
                    Some(1) if !is_b => &[(0, 0, 2, 1), (0, 1, 2, 1)],
                    Some(2) if !is_b => &[(0, 0, 1, 2), (1, 0, 1, 2)],
                    Some(3) if !is_b => &[(0, 0, 1, 1), (1, 0, 1, 1), (0, 1, 1, 1), (1, 1, 1, 1)],
                    Some(4 | 6 | 8) if is_b => &[(0, 0, 2, 1), (0, 1, 2, 1)],
                    Some(5 | 7 | 9) if is_b => &[(0, 0, 1, 2), (1, 0, 1, 2)],
                    Some(10..=12) if is_b => {
                        &[(0, 0, 1, 1), (1, 0, 1, 1), (0, 1, 1, 1), (1, 1, 1, 1)]
                    }
                    _ => &[(0, 0, 2, 2)],
                };
                for (sub, &(x, y, w, h)) in subs.iter().enumerate() {
                    rects.push((part, sub, qx + x, qy + y, w, h));
                }
            }
            rects
        }
    }
}

/// Prediction mode of a B_8x8 partition from its
/// sub_mb_type (Table 7-14).
fn b_sub_pred_mode(sub_mb_type: u32) -> MbPredMode {
    match sub_mb_type {
        0 => MbPredMode::Direct,
        1 | 4 | 5 | 10 => MbPredMode::L0,
        2 | 6 | 7 | 11 => MbPredMode::L1,
        _ => MbPredMode::Bi,
    }
}

/// Per-partition prediction modes of an inter
/// macroblock kind (B_8x8 modes come from the
/// sub_mb_types, filled in after they are decoded;
/// P kinds are all L0).
fn inter_pred_modes(inter: InterMbKind) -> Vec<MbPredMode> {
    use MbPredMode::*;
    match inter {
        InterMbKind::L0_16x16 => vec![L0],
        InterMbKind::L0_16x8 | InterMbKind::L0_8x16 => vec![L0, L0],
        InterMbKind::L0_8x8 | InterMbKind::L0_8x8Ref0 => vec![L0; 4],
        InterMbKind::BDirect16x16 => vec![Direct],
        InterMbKind::B16x16(mode) => vec![mode],
        InterMbKind::B16x8(modes) | InterMbKind::B8x16(modes) => modes.to_vec(),
        InterMbKind::B8x8 => vec![Direct; 4],
    }
}

/// A neighbouring inter partition as the
/// ref_idx/mvd context derivations (§9.3.3.1.1.6/7)
/// read it for one reference list: `ref_idx` is
/// `Some` only when the partition predicts from
/// that list and its ref_idx is already decoded,
/// `mvd` only when it predicts from that list and
/// that sub-partition's mvd is already decoded. A
/// direct, intra, skipped or wrong-list neighbour
/// therefore contributes cond term 0.
#[derive(Clone, Copy)]
struct CabacNeighbourPart {
    ref_idx: Option<u32>,
    mvd: Option<(i32, i32)>,
}

/// Neighbouring inter partition covering the global
/// 4x4-block location (gx, gy) (§6.4.7.5: neighbour
/// A is the partition covering the location left of
/// the current partition's top-left block, B the
/// one above it), read for reference `list`.
/// `current_ref_decoded[part][list]` says whether
/// the current macroblock's partition ref_idx for
/// that list is already decoded (syntax order);
/// a not-yet-decoded current-macroblock neighbour
/// reports `ref_idx: None`. `None` overall when
/// the macroblock is unavailable, skipped or intra.
#[allow(clippy::too_many_arguments)]
fn cabac_neighbour_partition(
    states: &[Option<MbNeighbourState>],
    current: &MbNeighbourState,
    current_addr: u32,
    width_mbs: u32,
    gx: i32,
    gy: i32,
    list: usize,
    current_ref_decoded: &[[bool; 2]],
) -> Option<CabacNeighbourPart> {
    let st = cabac_mb_state(
        states,
        current,
        current_addr,
        width_mbs,
        gx.div_euclid(4),
        gy.div_euclid(4),
    )?;
    if !matches!(st.kind, MacroblockKind::Inter(_)) {
        return None;
    }
    let (lx, ly) = (gx.rem_euclid(4), gy.rem_euclid(4));
    let (part, sub, ..) = cabac_partition_rects(st.kind, &st.partitions)
        .into_iter()
        .find(|&(_, _, x, y, w, h)| lx >= x && lx < x + w && ly >= y && ly < y + h)?;
    let partition = st.partitions.get(part)?;
    if !partition.pred_mode.uses_list(list) {
        return Some(CabacNeighbourPart {
            ref_idx: None,
            mvd: None,
        });
    }
    let mbx = gx.div_euclid(4);
    let mby = gy.div_euclid(4);
    let is_current = mby as u32 * width_mbs + mbx as u32 == current_addr;
    let ref_decoded = !is_current
        || current_ref_decoded
            .get(part)
            .is_some_and(|decoded| decoded[list]);
    let ref_idx = if ref_decoded {
        Some(if list == 0 {
            partition.ref_idx_l0
        } else {
            partition.ref_idx_l1.unwrap_or(0)
        })
    } else {
        None
    };
    let mvd = if list == 0 {
        partition.mvd_l0.get(sub).copied()
    } else {
        partition.mvd_l1.get(sub).copied()
    };
    Some(CabacNeighbourPart { ref_idx, mvd })
}

/// ref_idx_lX first-bin ctxIdxInc (§9.3.3.1.1.6):
/// condTermFlagN is 1 only when the neighbouring
/// partition predicts from list X with an already
/// decoded ref_idx_lX > 0.
fn cabac_ref_cond(a: Option<CabacNeighbourPart>, b: Option<CabacNeighbourPart>) -> usize {
    usize::from(a.is_some_and(|n| n.ref_idx.is_some_and(|r| r > 0)))
        + 2 * usize::from(b.is_some_and(|n| n.ref_idx.is_some_and(|r| r > 0)))
}

/// mvd_lX first-bin ctxIdxInc (§9.3.3.1.1.7) for
/// one component: 0 when the neighbouring
/// partitions' absolute mvd_lX components sum to
/// less than 3, 2 when the sum exceeds 32, else 1.
/// An unavailable, skipped, intra, direct,
/// wrong-list or not-yet-decoded neighbour
/// contributes 0.
fn cabac_mvd_cond(
    a: Option<CabacNeighbourPart>,
    b: Option<CabacNeighbourPart>,
    comp: usize,
) -> usize {
    let abs_comp = |n: Option<CabacNeighbourPart>| match n.and_then(|n| n.mvd) {
        Some(mvd) => {
            if comp == 0 {
                mvd.0.abs()
            } else {
                mvd.1.abs()
            }
        }
        None => 0,
    };
    let sum = abs_comp(a) + abs_comp(b);
    if sum < 3 {
        0
    } else if sum > 32 {
        2
    } else {
        1
    }
}

/// Decode ref_idx_l0/l1 (ae(v), ctxIdxOffset 54): unary
/// bins, bin 0 in ctx 54+cond (§9.3.3.1.1.6), bin 1
/// in ctx 58, later bins in ctx 59 (Table 9-29).
fn cabac_decode_ref_idx(
    dec: &mut CabacDecoder,
    cond_inc: usize,
    num_ref: u32,
) -> DecodeResult<u32> {
    let mut value = 0u32;
    loop {
        let ctx = match value {
            0 => 54 + cond_inc,
            1 => 58,
            _ => 59,
        };
        if dec.decision(ctx)? == 0 {
            return Ok(value);
        }
        value += 1;
        if value >= num_ref {
            return Err(invalid(format!(
                "ref_idx at least {value} with only {num_ref} active references"
            )));
        }
    }
}

/// Decode one mvd_l0/l1 component (ae(v), ctxIdxOffset
/// 40 for x, 47 for y): UEG3 binarization (§9.3.2.3)
/// — a TU prefix with cMax 9 for Min(|mvd|, 9), bin 0
/// in ctx offset+cond (§9.3.3.1.1.7), bins 1/2/3 in
/// ctx offset+3/+4/+5 and later prefix bins in ctx
/// offset+6 (Table 9-29), then, when |mvd| >= 9, a
/// bypass EG3 suffix for |mvd| - 9, and a bypass sign
/// bin (1 = negative) for a nonzero value.
fn cabac_decode_mvd(
    dec: &mut CabacDecoder,
    ctx_offset: usize,
    cond_inc: usize,
) -> DecodeResult<i32> {
    let mut prefix = 0usize;
    while prefix < 9 {
        let ctx = ctx_offset
            + match prefix {
                0 => cond_inc,
                1 => 3,
                2 => 4,
                3 => 5,
                _ => 6,
            };
        if dec.decision(ctx)? == 0 {
            break;
        }
        prefix += 1;
    }
    if prefix == 0 {
        return Ok(0);
    }
    let abs = if prefix < 9 {
        prefix as i32
    } else {
        // EG3 suffix: unary bins of 1 each add 1<<k
        // (k from 3), a terminating 0 is followed by
        // k bypass bits of remainder.
        let mut value = 9i32;
        let mut k = 3u32;
        loop {
            if dec.bypass()? == 1 {
                value += 1 << k;
                k += 1;
                if value > 8192 {
                    return Err(invalid("mvd component implausible"));
                }
            } else {
                let mut remainder = 0i32;
                for _ in 0..k {
                    remainder = (remainder << 1) | dec.bypass()? as i32;
                }
                value += remainder;
                break;
            }
        }
        value
    };
    if abs > 8192 {
        return Err(invalid(format!("mvd component {abs} implausible")));
    }
    Ok(if dec.bypass()? == 1 { -abs } else { abs })
}

/// mb_qp_delta value for its unary codeNum (§9.3.2.7):
/// 0 -> 0, 1 -> +1, 2 -> -1, 3 -> +2, 4 -> -2, ...
fn cabac_qp_delta_from_code_num(code_num: u32) -> i32 {
    if code_num % 2 == 1 {
        ((code_num + 1) / 2) as i32
    } else {
        -((code_num / 2) as i32)
    }
}

/// Decode mb_qp_delta (ae(v), ctxIdxOffset 60): unary
/// bins, bin 0 in ctx 60/61 by whether the previous
/// macroblock signalled a nonzero delta, bin 1 in
/// ctx 62, later bins in ctx 63 (§9.3.3.1).
fn cabac_decode_qp_delta(
    dec: &mut CabacDecoder,
    prev: Option<&MbNeighbourState>,
    max_code_num: u32,
) -> DecodeResult<i32> {
    let cond = match prev {
        Some(p)
            if p.qp_delta != 0
                && (matches!(
                    p.kind,
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
                ) || p.cbp_luma > 0
                    || p.cbp_chroma > 0) =>
        {
            1
        }
        _ => 0,
    };
    if dec.decision(60 + cond)? == 0 {
        return Ok(0);
    }
    let mut code_num = 1u32;
    let mut bin_idx = 1u32;
    loop {
        let ctx = if bin_idx == 1 { 62 } else { 63 };
        if dec.decision(ctx)? == 0 {
            break;
        }
        code_num += 1;
        bin_idx += 1;
        if code_num > max_code_num {
            return Err(invalid(format!("mb_qp_delta codeNum above {max_code_num}")));
        }
    }
    Ok(cabac_qp_delta_from_code_num(code_num))
}

/// Parse the macroblock header and residual layers of
/// a CABAC I slice NAL (types 1/5 with slice_type I,
/// entropy mode CABAC). See the stage-5+6 scope notes
/// above: the slice is consumed exactly to its final
/// `end_of_slice_flag` terminate bin. An I_PCM
/// macroblock reports `Unsupported` naming it, after
/// its mb_type bins have been decoded.
pub fn parse_cabac_i_slice(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<CabacSlice> {
    parse_cabac_slice(nal, spss, ppss, SliceType::I)
}

/// Parse the macroblock header and residual layers of
/// a CABAC P slice NAL (type 1 with slice_type P,
/// entropy mode CABAC, `cabac_init_idc` 0/1/2). See the
/// stage-7 scope note above: mb_skip_flag, inter and
/// intra-in-P mb_type, sub_mb_type, ref_idx_l0,
/// mvd_l0, coded block pattern, mb_qp_delta and the
/// residual layer are consumed exactly to the final
/// `end_of_slice_flag` terminate bin. Motion vectors
/// are reported as signalled mvd_l0 differences, not
/// resolved against predictors, and no picture is
/// reconstructed. I_PCM macroblocks report
/// `Unsupported` naming them; a `cabac_init_idc`
/// above 2 (outside the spec range) is `Invalid`.
pub fn parse_cabac_p_slice(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<CabacSlice> {
    parse_cabac_slice(nal, spss, ppss, SliceType::P)
}

/// Parse the macroblock header and residual layers
/// of a CABAC B slice NAL (type 1 with slice_type B,
/// entropy mode CABAC, `cabac_init_idc` 0/1/2). See
/// the stage-8 scope note above: mb_skip_flag
/// (B_Skip), direct/L0/L1/Bi mb_type and sub_mb_type,
/// intra-in-B mb_type, ref_idx_l0/l1, mvd_l0/l1,
/// coded block pattern, mb_qp_delta and the residual
/// layer are consumed exactly to the final
/// `end_of_slice_flag` terminate bin. Motion vectors
/// are reported as signalled mvd differences, not
/// resolved against predictors, direct-mode vectors
/// are not derived, and no picture is reconstructed.
/// I_PCM macroblocks report `Unsupported` naming
/// them; a `cabac_init_idc` above 2 (outside the
/// spec range) is `Invalid`.
pub fn parse_cabac_b_slice(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<CabacSlice> {
    parse_cabac_slice(nal, spss, ppss, SliceType::B)
}

fn parse_cabac_slice(
    nal: &[u8],
    spss: &[Sps],
    ppss: &[Pps],
    expected: SliceType,
) -> DecodeResult<CabacSlice> {
    let header = parse_slice_header(nal, spss, ppss)?;
    let pps = ppss
        .iter()
        .find(|p| p.pps_id == header.pps_id)
        .ok_or_else(|| invalid(format!("slice references unknown PPS {}", header.pps_id)))?;
    let sps = spss
        .iter()
        .find(|s| s.sps_id == pps.sps_id)
        .ok_or_else(|| invalid(format!("PPS references unknown SPS {}", pps.sps_id)))?;
    if !pps.entropy_coding_mode_cabac {
        return Err(unsupported(
            "CAVLC slice data (entropy_coding_mode_flag = 0; use parse_cavlc_slice)",
        ));
    }
    if header.slice_type != expected {
        return Err(unsupported(format!(
            "CABAC {} slice macroblock layer (only {} slices are parsed by this entry point; SP/SI CABAC is not yet implemented)",
            header.slice_type.label(),
            expected.label()
        )));
    }
    let is_p = expected == SliceType::P;
    let is_b = expected == SliceType::B;
    let cabac_init_idc = if is_p || is_b {
        match header.cabac_init_idc {
            Some(idc @ 0..=2) => idc,
            other => {
                return Err(invalid(format!(
                    "cabac_init_idc {other:?} in a CABAC {} slice (spec range 0..=2)",
                    expected.label()
                )));
            }
        }
    } else {
        0
    };
    if pps.num_slice_groups > 1 {
        return Err(unsupported("slice groups (FMO)"));
    }
    if !sps.frame_mbs_only {
        return Err(unsupported("field / MBAFF pictures"));
    }
    if sps.separate_colour_plane {
        return Err(unsupported("separate colour planes"));
    }
    if !matches!(sps.chroma_format_idc, 0 | 1) {
        return Err(unsupported(format!(
            "chroma_format_idc {} (only monochrome and 4:2:0)",
            sps.chroma_format_idc
        )));
    }
    let transform_8x8_mode = pps.transform_8x8_mode == Some(true);
    let width_mbs = sps.width_mbs;
    let total_mbs = width_mbs * sps.height_map_units;
    if header.first_mb_in_slice >= total_mbs {
        return Err(invalid("first_mb_in_slice past end of picture"));
    }
    if nal.is_empty() {
        return Err(invalid("empty slice NAL"));
    }
    let rbsp = rbsp_unescape(&nal[1..]);
    let qp_bd_offset = 6 * (sps.bit_depth_luma as i32 - 8);
    let mut dec = if is_p || is_b {
        CabacDecoder::new_inter(
            &rbsp,
            header.header_bits,
            header.slice_qp - qp_bd_offset,
            cabac_init_idc,
            is_b,
        )?
    } else {
        CabacDecoder::new(&rbsp, header.header_bits, header.slice_qp - qp_bd_offset)?
    };
    let mut qp = header.slice_qp;
    let mut states: Vec<Option<MbNeighbourState>> = vec![None; total_mbs as usize];
    let mut prev_state: Option<MbNeighbourState> = None;
    let mut macroblocks = Vec::new();
    let mut addr = header.first_mb_in_slice;
    loop {
        let mbx = (addr % width_mbs) as i32;
        let mby = (addr / width_mbs) as i32;
        let left = if mbx > 0 {
            states[(addr - 1) as usize].as_ref()
        } else {
            None
        };
        let top = if mby > 0 {
            states[(addr - width_mbs) as usize].as_ref()
        } else {
            None
        };
        // mb_skip_flag (P slices ctxIdxOffset 11, B
        // slices ctxIdxOffset 24, §9.3.3.1.1.1):
        // condTermFlagN is 1 when the neighbour is
        // available and not skipped. A skipped
        // macroblock carries no further syntax but
        // the end_of_slice_flag below; it falls
        // through with CBP 0 and the carried QP.
        // B mb_type (ctxIdxOffset 27, Table 9-37):
        // bin 0 (ctx 27+cond, condTermFlagN 1 when
        // the neighbour is available and neither
        // B_Direct_16x16 nor B_Skip) separates
        // B_Direct_16x16; bin 1 in ctx 30 separates
        // B_L0/B_L1_16x16 (bin 2 in ctx 32) from the
        // rest; then a 4-bin field (ctx 31, then
        // ctx 32) maps 0..=7 to mb_type 3..=10
        // (B_Bi_16x16 through B_L1_L0_16x8), 13 to
        // the intra suffix (ctxIdxOffset 32, as the
        // P suffix at 17: I_NxN 23, I_PCM terminate
        // 48, I_16x16 24..47), 14 to B_L1_L0_8x16
        // (11), 15 to B_8x8 (22), and 8..=12 plus
        // one more ctx-32 bin to mb_type 12..=21
        // (the L0_Bi/L1_Bi/Bi_L0/Bi_L1/Bi_Bi pairs).
        // mb_type (ae(v), §9.3.2.5 / §9.3.3.1): in an
        // I slice (ctxIdxOffset 3) bin 0 separates
        // I_NxN, bin 1 is the terminate process
        // separating I_PCM from I_16x16, then
        // luma/chroma CBP and prediction mode bins;
        // condTermFlagN for bin 0 is 0 when the
        // neighbour is unavailable or I_NxN, else 1.
        // In a P slice the prefix (ctxIdxOffset 14,
        // Table 9-27) is 000 P_L0_16x16, 011
        // P_L0_L0_16x8, 010 P_L0_L0_8x16, 001 P_8x8
        // (bin 2 in ctx 16 when bin 1 is 0, ctx 17
        // when bin 1 is 1; P_8x8ref0 has no CABAC
        // binarization), and a prefix bin of 1 starts
        // the intra suffix (ctxIdxOffset 17, Table
        // 9-26 indexed by mb_type - 5): bin 0 separates
        // I_NxN, bin 1 is the I_PCM terminate bin, then
        // CBP/mode bins in ctx 18/19/19-or-20/20.
        let (mb_type, kind, cbp_from_type): (Option<u32>, MacroblockKind, Option<u32>) = if is_b {
            let cond = usize::from(left.is_some_and(|s| s.kind != MacroblockKind::Skipped))
                + usize::from(top.is_some_and(|s| s.kind != MacroblockKind::Skipped));
            if dec.decision(24 + cond)? == 1 {
                (None, MacroblockKind::Skipped, Some(0))
            } else {
                let direct_neighbour = |st: Option<&MbNeighbourState>| {
                    st.is_some_and(|s| {
                        s.kind != MacroblockKind::Skipped
                            && s.kind != MacroblockKind::Inter(InterMbKind::BDirect16x16)
                    })
                };
                let cond = usize::from(direct_neighbour(left)) + usize::from(direct_neighbour(top));
                if dec.decision(27 + cond)? == 0 {
                    (
                        Some(0),
                        MacroblockKind::Inter(InterMbKind::BDirect16x16),
                        None,
                    )
                } else if dec.decision(30)? == 0 {
                    let mode = if dec.decision(32)? == 0 {
                        MbPredMode::L0
                    } else {
                        MbPredMode::L1
                    };
                    let mb_type = if mode == MbPredMode::L0 { 1 } else { 2 };
                    (
                        Some(mb_type),
                        MacroblockKind::Inter(InterMbKind::B16x16(mode)),
                        None,
                    )
                } else {
                    let bits = (dec.decision(31)? << 3)
                        | (dec.decision(32)? << 2)
                        | (dec.decision(32)? << 1)
                        | dec.decision(32)?;
                    // Prediction-mode pairs for the
                    // 16x8/8x16 mb_types 4..=21
                    // (Table 7-11), in mb_type order.
                    const PAIRS: [(MbPredMode, MbPredMode); 9] = [
                        (MbPredMode::L0, MbPredMode::L0),
                        (MbPredMode::L1, MbPredMode::L1),
                        (MbPredMode::L0, MbPredMode::L1),
                        (MbPredMode::L1, MbPredMode::L0),
                        (MbPredMode::L0, MbPredMode::Bi),
                        (MbPredMode::L1, MbPredMode::Bi),
                        (MbPredMode::Bi, MbPredMode::L0),
                        (MbPredMode::Bi, MbPredMode::L1),
                        (MbPredMode::Bi, MbPredMode::Bi),
                    ];
                    let pair_kind = |mb_type: u32| {
                        let (a, b) = PAIRS[((mb_type - 4) / 2) as usize];
                        if mb_type % 2 == 0 {
                            InterMbKind::B16x8([a, b])
                        } else {
                            InterMbKind::B8x16([a, b])
                        }
                    };
                    match bits {
                        0 => (
                            Some(3),
                            MacroblockKind::Inter(InterMbKind::B16x16(MbPredMode::Bi)),
                            None,
                        ),
                        1..=7 => {
                            let mb_type = bits + 3;
                            (
                                Some(mb_type),
                                MacroblockKind::Inter(pair_kind(mb_type)),
                                None,
                            )
                        }
                        13 => {
                            // Intra-in-B suffix.
                            if dec.decision(32)? == 0 {
                                (Some(23), MacroblockKind::Intra(IntraMbKind::NxN), None)
                            } else if dec.terminate()? == 1 {
                                return Err(unsupported(format!(
                                    "CABAC I_PCM macroblock {addr} (mb_type 48; PCM sample decoding is not yet implemented)"
                                )));
                            } else {
                                let cbp_luma = if dec.decision(33)? == 1 { 15 } else { 0 };
                                let (cbp_chroma, mode) = if dec.decision(34)? == 0 {
                                    (0, (dec.decision(35)? * 2 + dec.decision(35)?) as u8)
                                } else {
                                    let cbp_chroma = if dec.decision(34)? == 1 { 2 } else { 1 };
                                    (
                                        cbp_chroma,
                                        (dec.decision(35)? * 2 + dec.decision(35)?) as u8,
                                    )
                                };
                                let group = (if cbp_luma == 15 { 3 } else { 0 }) + cbp_chroma;
                                (
                                    Some(24 + group * 4 + mode as u32),
                                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(mode)),
                                    Some(cbp_luma | (cbp_chroma << 4)),
                                )
                            }
                        }
                        14 => (Some(11), MacroblockKind::Inter(pair_kind(11)), None),
                        15 => (Some(22), MacroblockKind::Inter(InterMbKind::B8x8), None),
                        _ => {
                            let mb_type = (bits << 1 | dec.decision(32)?) - 4;
                            (
                                Some(mb_type),
                                MacroblockKind::Inter(pair_kind(mb_type)),
                                None,
                            )
                        }
                    }
                }
            }
        } else if is_p {
            let cond = usize::from(left.is_some_and(|s| s.kind != MacroblockKind::Skipped))
                + usize::from(top.is_some_and(|s| s.kind != MacroblockKind::Skipped));
            if dec.decision(11 + cond)? == 1 {
                (None, MacroblockKind::Skipped, Some(0))
            } else if dec.decision(14)? == 1 {
                // Intra-in-P suffix.
                if dec.decision(17)? == 0 {
                    (Some(5), MacroblockKind::Intra(IntraMbKind::NxN), None)
                } else if dec.terminate()? == 1 {
                    return Err(unsupported(format!(
                            "CABAC I_PCM macroblock {addr} (mb_type 30; PCM sample decoding is not yet implemented)"
                        )));
                } else {
                    let cbp_luma = if dec.decision(18)? == 1 { 15 } else { 0 };
                    let (cbp_chroma, mode) = if dec.decision(19)? == 0 {
                        // No chroma CBP bin follows;
                        // the mode bins are ctx 20/20.
                        (0, (dec.decision(20)? * 2 + dec.decision(20)?) as u8)
                    } else {
                        let cbp_chroma = if dec.decision(19)? == 1 { 2 } else { 1 };
                        (
                            cbp_chroma,
                            (dec.decision(20)? * 2 + dec.decision(20)?) as u8,
                        )
                    };
                    let group = (if cbp_luma == 15 { 3 } else { 0 }) + cbp_chroma;
                    (
                        Some(6 + group * 4 + mode as u32),
                        MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(mode)),
                        Some(cbp_luma | (cbp_chroma << 4)),
                    )
                }
            } else {
                let b1 = dec.decision(15)?;
                let b2 = dec.decision(if b1 == 1 { 17 } else { 16 })?;
                let (mb_type, inter) = match (b1, b2) {
                    (0, 0) => (0, InterMbKind::L0_16x16),
                    (1, 1) => (1, InterMbKind::L0_16x8),
                    (1, 0) => (2, InterMbKind::L0_8x16),
                    _ => (3, InterMbKind::L0_8x8),
                };
                (Some(mb_type), MacroblockKind::Inter(inter), None)
            }
        } else {
            let cond = usize::from(
                left.is_some_and(|s| s.kind != MacroblockKind::Intra(IntraMbKind::NxN)),
            ) + usize::from(
                top.is_some_and(|s| s.kind != MacroblockKind::Intra(IntraMbKind::NxN)),
            );
            if dec.decision(3 + cond)? == 0 {
                (Some(0), MacroblockKind::Intra(IntraMbKind::NxN), None)
            } else if dec.terminate()? == 1 {
                return Err(unsupported(format!(
                        "CABAC I_PCM macroblock {addr} (mb_type 25; PCM sample decoding is not yet implemented)"
                    )));
            } else {
                let cbp_luma = if dec.decision(6)? == 1 { 15 } else { 0 };
                let cbp_chroma = if dec.decision(7)? == 0 {
                    0
                } else if dec.decision(8)? == 1 {
                    2
                } else {
                    1
                };
                // Prediction-mode bins: ctx 9 then
                // ctx 10 whether or not the
                // chroma-CBP bin was present
                // (§9.3.3.1 ctxIdxInc for bins
                // 4..=6).
                let mode = (dec.decision(9)? * 2 + dec.decision(10)?) as u8;
                let group = (if cbp_luma == 15 { 3 } else { 0 }) + cbp_chroma;
                (
                    Some(1 + group * 4 + mode as u32),
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(mode)),
                    Some(cbp_luma | (cbp_chroma << 4)),
                )
            }
        };
        let mut state = MbNeighbourState::new(kind, cbp_from_type.unwrap_or(0));
        // transform_size_8x8_flag (ctxIdxOffset 399) for
        // I_NxN precedes mb_pred; condTermFlagN is 0 when
        // the neighbour is unavailable or did not select
        // the 8x8 transform, else 1.
        let mut transform_size_8x8 = false;
        if kind == MacroblockKind::Intra(IntraMbKind::NxN) && transform_8x8_mode {
            let cond = usize::from(left.is_some_and(|s| s.transform_size_8x8))
                + usize::from(top.is_some_and(|s| s.transform_size_8x8));
            transform_size_8x8 = dec.decision(399 + cond)? == 1;
            state.transform_size_8x8 = transform_size_8x8;
        }
        // mb_pred() / sub_mb_pred() for inter
        // macroblocks (§7.3.5.1/2): sub_mb_type for
        // P_8x8 (ctxIdxOffset 21, Table 9-38: 1 =
        // P_L0_8x8, 00 = P_L0_8x4, 011 = P_L0_4x8,
        // 010 = P_L0_4x4) and B_8x8 (ctxIdxOffset
        // 36: 0 = B_Direct_8x8, 10x = B_L0/L1_8x8,
        // then ctx 38/39 bins walk B_Bi_8x8 through
        // B_Bi_4x4 in Table 7-14 order), then
        // ref_idx_l0 for the partitions predicting
        // from list 0 (when more than one L0
        // reference is active), ref_idx_l1 likewise,
        // then mvd_l0 and mvd_l1 per
        // partition/sub-partition. A direct partition
        // carries no ref/mvd syntax. Neighbour
        // contexts come from the neighbouring
        // partition covering the location left of /
        // above the current (sub-)partition's
        // top-left block (§6.4.7.5), reading the
        // current macroblock's partitions as they
        // are filled in syntax order.
        let mut no_sub_mb_part_less_than_8x8 = true;
        if let MacroblockKind::Inter(inter) = kind {
            let pred_modes = inter_pred_modes(inter);
            let num_parts = pred_modes.len();
            state.partitions = pred_modes
                .iter()
                .map(|&pred_mode| MbPartition {
                    pred_mode,
                    ref_idx_l0: 0,
                    ref_idx_l1: if pred_mode.uses_list(1) {
                        Some(0)
                    } else {
                        None
                    },
                    sub_mb_type: None,
                    mvd_l0: Vec::new(),
                    mvd_l1: Vec::new(),
                })
                .collect();
            if inter == InterMbKind::L0_8x8 {
                for part in 0..4 {
                    let sub = if dec.decision(21)? == 1 {
                        0
                    } else if dec.decision(22)? == 0 {
                        1
                    } else if dec.decision(23)? == 1 {
                        2
                    } else {
                        3
                    };
                    if sub != 0 {
                        no_sub_mb_part_less_than_8x8 = false;
                    }
                    state.partitions[part].sub_mb_type = Some(sub);
                }
            } else if inter == InterMbKind::B8x8 {
                for part in 0..4 {
                    let sub = if dec.decision(36)? == 0 {
                        0
                    } else if dec.decision(37)? == 0 {
                        1 + dec.decision(39)?
                    } else if dec.decision(38)? == 0 {
                        // B_Bi_8x8 through B_L1_8x4
                        // (3..=6).
                        3 + 2 * dec.decision(39)? + dec.decision(39)?
                    } else if dec.decision(39)? == 0 {
                        // B_L1_4x8 through B_L0_4x4
                        // (7..=10).
                        7 + 2 * dec.decision(39)? + dec.decision(39)?
                    } else {
                        // B_L1_4x4 / B_Bi_4x4 (11/12).
                        11 + dec.decision(39)?
                    };
                    state.partitions[part].sub_mb_type = Some(sub);
                    state.partitions[part].pred_mode = b_sub_pred_mode(sub);
                    if state.partitions[part].pred_mode.uses_list(1) {
                        state.partitions[part].ref_idx_l1 = Some(0);
                    }
                    if sub >= 4 {
                        no_sub_mb_part_less_than_8x8 = false;
                    }
                    if sub == 0 && !sps.direct_8x8_inference {
                        // A direct sub-partition is
                        // smaller than 8x8 when direct
                        // 8x8 inference is off
                        // (§7.4.5).
                        no_sub_mb_part_less_than_8x8 = false;
                    }
                }
            }
            if inter == InterMbKind::BDirect16x16 && !sps.direct_8x8_inference {
                no_sub_mb_part_less_than_8x8 = false;
            }
            // ref_idx_l0, then ref_idx_l1 (B only),
            // for the partitions predicting from
            // each list.
            let mut ref_decoded = vec![[false; 2]; num_parts];
            for list in 0..2usize {
                if list == 1 && !is_b {
                    break;
                }
                let num_ref = if list == 0 {
                    header.num_ref_idx_l0_active
                } else {
                    header.num_ref_idx_l1_active
                };
                for part in 0..num_parts {
                    if !state.partitions[part].pred_mode.uses_list(list) {
                        ref_decoded[part][list] = true;
                        continue;
                    }
                    if num_ref > 1 {
                        let (_, _, x, y, _, _) = cabac_partition_rects(kind, &state.partitions)
                            .into_iter()
                            .find(|&(pp, ss, ..)| pp == part && ss == 0)
                            .expect("partition rectangle");
                        let (gx, gy) = (mbx * 4 + x, mby * 4 + y);
                        let cond = cabac_ref_cond(
                            cabac_neighbour_partition(
                                &states,
                                &state,
                                addr,
                                width_mbs,
                                gx - 1,
                                gy,
                                list,
                                &ref_decoded,
                            ),
                            cabac_neighbour_partition(
                                &states,
                                &state,
                                addr,
                                width_mbs,
                                gx,
                                gy - 1,
                                list,
                                &ref_decoded,
                            ),
                        );
                        let ref_idx = cabac_decode_ref_idx(&mut dec, cond, num_ref)?;
                        if list == 0 {
                            state.partitions[part].ref_idx_l0 = ref_idx;
                        } else {
                            state.partitions[part].ref_idx_l1 = Some(ref_idx);
                        }
                    }
                    ref_decoded[part][list] = true;
                }
            }
            // mvd_l0, then mvd_l1 (B only), per
            // partition/sub-partition predicting
            // from each list.
            for list in 0..2usize {
                if list == 1 && !is_b {
                    break;
                }
                for part in 0..num_parts {
                    if !state.partitions[part].pred_mode.uses_list(list) {
                        continue;
                    }
                    let rects: Vec<(i32, i32)> = cabac_partition_rects(kind, &state.partitions)
                        .into_iter()
                        .filter(|&(pp, ..)| pp == part)
                        .map(|(_, _, x, y, _, _)| (x, y))
                        .collect();
                    for (x, y) in rects {
                        let (gx, gy) = (mbx * 4 + x, mby * 4 + y);
                        let neighbour_a = cabac_neighbour_partition(
                            &states,
                            &state,
                            addr,
                            width_mbs,
                            gx - 1,
                            gy,
                            list,
                            &ref_decoded,
                        );
                        let neighbour_b = cabac_neighbour_partition(
                            &states,
                            &state,
                            addr,
                            width_mbs,
                            gx,
                            gy - 1,
                            list,
                            &ref_decoded,
                        );
                        let mvd_x = cabac_decode_mvd(
                            &mut dec,
                            40,
                            cabac_mvd_cond(neighbour_a, neighbour_b, 0),
                        )?;
                        // The y component's neighbours
                        // are the same partitions; the
                        // x just decoded is not yet in
                        // state, which is correct —
                        // cond terms read the
                        // neighbours' y components only.
                        let mvd_y = cabac_decode_mvd(
                            &mut dec,
                            47,
                            cabac_mvd_cond(neighbour_a, neighbour_b, 1),
                        )?;
                        if list == 0 {
                            state.partitions[part].mvd_l0.push((mvd_x, mvd_y));
                        } else {
                            state.partitions[part].mvd_l1.push((mvd_x, mvd_y));
                        }
                    }
                }
            }
        }
        // mb_pred(): prev_intra*_pred_mode_flag (ctx 68)
        // interleaved with rem_intra*_pred_mode (FL cMax
        // 7, ctx 69 for all three bins; FL binIdx 0 is
        // the least significant bit, §9.3.2.4).
        if kind == MacroblockKind::Intra(IntraMbKind::NxN) && transform_size_8x8 {
            for quadrant in 0..4usize {
                let (qx, qy) = ((quadrant % 2) as i32, (quadrant / 2) as i32);
                let (ex, ey) = (mbx * 2 + qx, mby * 2 + qy);
                let neighbours = SliceNeighbours {
                    width_mbs,
                    states: &states,
                    current_addr: addr,
                    current: &state,
                    constrained_intra_pred: pps.constrained_intra_pred,
                };
                let predicted = match (
                    neighbours.intra8x8_mode(ex - 1, ey),
                    neighbours.intra8x8_mode(ex, ey - 1),
                ) {
                    (Some(a), Some(b)) => a.min(b),
                    _ => 2, // DC when a neighbour is unavailable
                };
                let mode = if dec.decision(68)? == 1 {
                    predicted
                } else {
                    let rem =
                        (dec.decision(69)? + dec.decision(69)? * 2 + dec.decision(69)? * 4) as u8;
                    if rem < predicted {
                        rem
                    } else {
                        rem + 1
                    }
                };
                if mode > 8 {
                    return Err(invalid(format!("Intra_8x8 prediction mode {mode}")));
                }
                state.intra8x8_modes[quadrant] = Some(mode);
                for idx in quadrant * 4..quadrant * 4 + 4 {
                    state.intra4x4_modes[idx] = Some(mode);
                }
            }
        } else if kind == MacroblockKind::Intra(IntraMbKind::NxN) {
            for idx in 0..16 {
                let (x, y) = luma_block_xy(idx);
                let (bx, by) = (mbx * 4 + x, mby * 4 + y);
                let neighbours = SliceNeighbours {
                    width_mbs,
                    states: &states,
                    current_addr: addr,
                    current: &state,
                    constrained_intra_pred: pps.constrained_intra_pred,
                };
                let predicted = match (
                    neighbours.intra4x4_mode(bx - 1, by),
                    neighbours.intra4x4_mode(bx, by - 1),
                ) {
                    (Some(a), Some(b)) => a.min(b),
                    _ => 2, // DC when a neighbour is unavailable
                };
                let mode = if dec.decision(68)? == 1 {
                    predicted
                } else {
                    let rem =
                        (dec.decision(69)? + dec.decision(69)? * 2 + dec.decision(69)? * 4) as u8;
                    if rem < predicted {
                        rem
                    } else {
                        rem + 1
                    }
                };
                if mode > 8 {
                    return Err(invalid(format!("Intra_4x4 prediction mode {mode}")));
                }
                state.intra4x4_modes[idx] = Some(mode);
            }
        }
        // intra_chroma_pred_mode (TU cMax 3, ctxIdxOffset
        // 64): bin 0 context by condTermFlagN (0 when the
        // neighbour is unavailable or its chroma mode is
        // 0, else 1), later bins in ctx 67.
        let mut intra_chroma_pred_mode = None;
        if matches!(kind, MacroblockKind::Intra(_)) && sps.chroma_format_idc != 0 {
            let cond =
                usize::from(left.is_some_and(|s| s.intra_chroma_pred_mode.is_some_and(|m| m != 0)))
                    + usize::from(
                        top.is_some_and(|s| s.intra_chroma_pred_mode.is_some_and(|m| m != 0)),
                    );
            let mode = if dec.decision(64 + cond)? == 0 {
                0
            } else if dec.decision(67)? == 0 {
                1
            } else if dec.decision(67)? == 0 {
                2
            } else {
                3
            };
            intra_chroma_pred_mode = Some(mode);
            state.intra_chroma_pred_mode = Some(mode);
        }
        // coded_block_pattern (ctxIdxOffset 73) for
        // I_NxN and inter macroblocks; Intra_16x16
        // carries it in mb_type and P_Skip has none. Luma
        // prefix bins are the four quadrant bits in
        // luma8x8BlkIdx order, ctxIdxInc =
        // condTermFlagA + 2*condTermFlagB where
        // condTermFlagN is 1 when the neighbouring
        // quadrant (internal quadrants count) is
        // available with its CBP bit 0, and 0 when it is
        // unavailable or its bit is 1 (§9.3.3.1). Chroma
        // suffix is TU cMax 2 at ctxIdxOffset 77:
        // condTermFlagN is 1 when the neighbour is
        // available with CodedBlockPatternChroma > 0
        // (bin 0) or == 2 (bin 1), else 0.
        let cbp = match cbp_from_type {
            Some(cbp) => cbp,
            None => {
                let mut cbp_luma = 0u32;
                for i in 0..4usize {
                    let cond_a = if i % 2 == 1 {
                        usize::from((cbp_luma >> (i - 1)) & 1 == 0)
                    } else {
                        usize::from(left.is_some_and(|s| (s.cbp_luma >> (i + 1)) & 1 == 0))
                    };
                    let cond_b = if i >= 2 {
                        usize::from((cbp_luma >> (i - 2)) & 1 == 0)
                    } else {
                        usize::from(top.is_some_and(|s| (s.cbp_luma >> (i + 2)) & 1 == 0))
                    };
                    let bit = dec.decision(73 + cond_a + 2 * cond_b)?;
                    cbp_luma |= bit << i;
                }
                let cbp_chroma = if sps.chroma_format_idc == 0 {
                    0
                } else {
                    let cond_a = usize::from(left.is_some_and(|s| s.cbp_chroma > 0));
                    let cond_b = usize::from(top.is_some_and(|s| s.cbp_chroma > 0));
                    if dec.decision(77 + cond_a + 2 * cond_b)? == 0 {
                        0
                    } else {
                        let cond_a = usize::from(left.is_some_and(|s| s.cbp_chroma == 2));
                        let cond_b = usize::from(top.is_some_and(|s| s.cbp_chroma == 2));
                        if dec.decision(81 + cond_a + 2 * cond_b)? == 1 {
                            2
                        } else {
                            1
                        }
                    }
                };
                cbp_luma | (cbp_chroma << 4)
            }
        };
        state.cbp_luma = cbp & 0xf;
        state.cbp_chroma = cbp >> 4;
        if sps.chroma_format_idc == 0 && state.cbp_chroma != 0 {
            return Err(invalid("chroma CBP in a monochrome picture"));
        }
        let intra16 = matches!(
            kind,
            MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
        );
        let current_intra = matches!(kind, MacroblockKind::Intra(_));
        // Inter transform_size_8x8_flag (§7.3.5,
        // ctxIdxOffset 399): present only when luma
        // residual is coded, the PPS enables the 8x8
        // transform, and no sub-partition is smaller
        // than 8x8; inferred 0 otherwise. The neighbour
        // cond terms match the I_NxN position.
        if matches!(kind, MacroblockKind::Inter(_))
            && state.cbp_luma > 0
            && transform_8x8_mode
            && no_sub_mb_part_less_than_8x8
        {
            let cond = usize::from(left.is_some_and(|s| s.transform_size_8x8))
                + usize::from(top.is_some_and(|s| s.transform_size_8x8));
            transform_size_8x8 = dec.decision(399 + cond)? == 1;
            state.transform_size_8x8 = transform_size_8x8;
        }
        // residual() (§7.3.5.3): mb_qp_delta precedes the
        // blocks when any residual is present or the
        // macroblock is Intra_16x16, then
        // residual_block_cabac per coded block in luma,
        // chroma DC, chroma AC order.
        let mut qp_delta = 0;
        let mut intra16_dc_cbf = None;
        let mut intra16_dc = None;
        let mut luma_blocks: Vec<Option<CavlcBlock>> = vec![None; 16];
        let mut luma8x8_blocks: Vec<Option<CavlcBlock>> = vec![None; 4];
        let mut chroma_dc: [Option<CavlcBlock>; 2] = [None, None];
        let mut chroma_ac: [[Option<CavlcBlock>; 4]; 2] =
            [[None, None, None, None], [None, None, None, None]];
        if state.cbp_luma > 0 || state.cbp_chroma > 0 || intra16 {
            qp_delta = cabac_decode_qp_delta(
                &mut dec,
                prev_state.as_ref(),
                (52 + qp_bd_offset).max(0) as u32,
            )?;
            let modulus = 52 + qp_bd_offset;
            qp = (qp + qp_delta + modulus).rem_euclid(modulus);
            state.qp_delta = qp_delta;
            if intra16 {
                // Intra_16x16 DC (ctxBlockCat 0): the
                // neighbour block exists only when the
                // neighbouring macroblock is Intra_16x16;
                // an unavailable neighbour gives cond
                // term 1 (intra macroblock, §9.3.3.1.1.9).
                let neighbour = |st: Option<&MbNeighbourState>| -> CbfNeighbour {
                    match st {
                        None => None,
                        Some(st)
                            if matches!(
                                st.kind,
                                MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
                            ) =>
                        {
                            Some(st.intra16_dc_cbf)
                        }
                        Some(_) => Some(None),
                    }
                };
                let cond = cbf_ctx_inc(neighbour(left), neighbour(top), current_intra);
                let (cbf, block) = residual_block_cabac(&mut dec, 0, 16, false, cond)?;
                intra16_dc_cbf = Some(cbf);
                state.intra16_dc_cbf = Some(cbf);
                intra16_dc = Some(block);
                if state.cbp_luma == 15 {
                    for idx in 0..16 {
                        let (x, y) = luma_block_xy(idx);
                        let (bx, by) = (mbx * 4 + x, mby * 4 + y);
                        let cond = cbf_ctx_inc(
                            cabac_luma_cbf_neighbour(&states, &state, addr, width_mbs, bx - 1, by),
                            cabac_luma_cbf_neighbour(&states, &state, addr, width_mbs, bx, by - 1),
                            current_intra,
                        );
                        let (cbf, block) = residual_block_cabac(&mut dec, 1, 15, false, cond)?;
                        state.luma_cbf[idx] = Some(cbf);
                        state.luma_n[idx] = block.total_coeff as u8;
                        luma_blocks[idx] = Some(block);
                    }
                }
            } else if transform_size_8x8 {
                for quadrant in 0..4 {
                    if state.cbp_luma & (1 << quadrant) == 0 {
                        continue;
                    }
                    let (_, block) = residual_block_cabac(&mut dec, 5, 64, false, 0)?;
                    for sub in 0..4 {
                        state.luma_n[quadrant * 4 + sub] = block.total_coeff as u8;
                    }
                    luma8x8_blocks[quadrant] = Some(block);
                }
            } else {
                for idx in 0..16 {
                    let (x, y) = luma_block_xy(idx);
                    let quadrant = (y / 2) * 2 + (x / 2);
                    if state.cbp_luma & (1 << quadrant) == 0 {
                        continue;
                    }
                    let (bx, by) = (mbx * 4 + x, mby * 4 + y);
                    let cond = cbf_ctx_inc(
                        cabac_luma_cbf_neighbour(&states, &state, addr, width_mbs, bx - 1, by),
                        cabac_luma_cbf_neighbour(&states, &state, addr, width_mbs, bx, by - 1),
                        current_intra,
                    );
                    let (cbf, block) = residual_block_cabac(&mut dec, 2, 16, false, cond)?;
                    state.luma_cbf[idx] = Some(cbf);
                    state.luma_n[idx] = block.total_coeff as u8;
                    luma_blocks[idx] = Some(block);
                }
            }
            if sps.chroma_format_idc == 1 && state.cbp_chroma > 0 {
                for comp in 0..2 {
                    // Chroma DC (ctxBlockCat 3): neighbour
                    // block exists only when the
                    // neighbouring macroblock codes chroma
                    // residual.
                    let neighbour = |st: Option<&MbNeighbourState>| -> CbfNeighbour {
                        match st {
                            None => None,
                            Some(st) if st.cbp_chroma > 0 => Some(st.chroma_dc_cbf[comp]),
                            Some(_) => Some(None),
                        }
                    };
                    let cond = cbf_ctx_inc(neighbour(left), neighbour(top), current_intra);
                    let (cbf, block) = residual_block_cabac(&mut dec, 3, 4, false, cond)?;
                    state.chroma_dc_cbf[comp] = Some(cbf);
                    chroma_dc[comp] = Some(block);
                }
                if state.cbp_chroma == 2 {
                    for comp in 0..2 {
                        for idx in 0..4 {
                            let (x, y) = ((idx % 2) as i32, (idx / 2) as i32);
                            let (bx, by) = (mbx * 2 + x, mby * 2 + y);
                            let cond = cbf_ctx_inc(
                                cabac_chroma_ac_cbf_neighbour(
                                    &states,
                                    &state,
                                    addr,
                                    width_mbs,
                                    comp,
                                    bx - 1,
                                    by,
                                ),
                                cabac_chroma_ac_cbf_neighbour(
                                    &states,
                                    &state,
                                    addr,
                                    width_mbs,
                                    comp,
                                    bx,
                                    by - 1,
                                ),
                                current_intra,
                            );
                            let (cbf, block) = residual_block_cabac(&mut dec, 4, 15, false, cond)?;
                            state.chroma_ac_cbf[comp][idx] = Some(cbf);
                            state.chroma_n[comp][idx] = block.total_coeff as u8;
                            chroma_ac[comp][idx] = Some(block);
                        }
                    }
                }
            }
        }
        macroblocks.push(CabacMacroblockInfo {
            addr,
            mb_type,
            kind,
            partitions: state.partitions.clone(),
            intra4x4_modes: state.intra4x4_modes,
            transform_size_8x8,
            intra8x8_modes: state.intra8x8_modes,
            intra_chroma_pred_mode,
            coded_block_pattern: cbp,
            qp_delta,
            qp,
            intra16_dc_cbf,
            intra16_dc,
            luma_blocks,
            luma8x8_blocks,
            chroma_dc,
            chroma_ac,
        });
        states[addr as usize] = Some(state.clone());
        prev_state = Some(state);
        // end_of_slice_flag is a terminate bin after every
        // macroblock in CABAC slice data (§7.3.4).
        let end_of_slice = dec.terminate()?;
        addr += 1;
        if end_of_slice == 1 {
            break;
        }
        if addr >= total_mbs {
            return Err(invalid(
                "end_of_slice_flag is 0 at the final macroblock of the picture",
            ));
        }
    }
    if macroblocks.is_empty() {
        return Err(invalid(format!(
            "{} slice carries no macroblocks",
            expected.label()
        )));
    }
    // The loop only exits on an end_of_slice_flag
    // terminate bin of 1, so the slice data is consumed
    // exactly; arithmetic flush bits and RBSP trailing
    // bits after dec.pos carry no further syntax.
    Ok(CabacSlice {
        header,
        macroblocks,
        end_bit: dec.pos,
    })
}

/// Parse the macroblock layer of a CAVLC I slice NAL.
/// A P slice reports `Unsupported` naming the slice type;
/// use [`parse_cavlc_slice`] for I and P slices.
pub fn parse_cavlc_i_slice(nal: &[u8], spss: &[Sps], ppss: &[Pps]) -> DecodeResult<CavlcISlice> {
    let header = parse_slice_header(nal, spss, ppss)?;
    if header.slice_type != SliceType::I {
        return Err(unsupported(format!(
            "{} slice macroblock layer (only I slices are parsed by parse_cavlc_i_slice)",
            header.slice_type.label()
        )));
    }
    parse_cavlc_slice(nal, spss, ppss)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures: FFmpeg 8.1.2 libx264, testsrc2.
    // tone-h264-high.mp4: High profile, 128x96, 10 fps, 10
    // frames, B-frames, CABAC, GOP 5 (IDR at 0 and 5).
    // tone-h264-baseline.mp4: Constrained Baseline, 96x80,
    // 10 fps, 5 frames, no B-frames, CAVLC.
    // tone-h264-baseline-intra.mp4: see INTRA_MP4 below.
    // tone-h264-high.h264: Annex B copy of the High stream
    // (h264_mp4toannexb). Cross-checked with ffprobe stream /
    // frame output (profile, level, dims, pict types).
    const HIGH_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-high.mp4");
    const BASE_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-baseline.mp4");
    const HIGH_ANNEXB: &[u8] = include_bytes!("../tests/fixtures/tone-h264-high.h264");
    // tone-h264-baseline-intra.mp4: FFmpeg 8.1.2 libx264
    // Constrained Baseline, testsrc2 128x96, 10 fps, 3
    // frames, all-intra (keyint 1), qp 18, 2 slices per
    // picture (first_mb_in_slice 0 and 24). ffprobe: 3
    // frames, all pict_type I; trace_headers first_mb /
    // slice_type cross-checked.
    const INTRA_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-baseline-intra.mp4");
    // tone-h264-main-cavlc.mp4: FFmpeg 8.1.2 libx264,
    // testsrc2 128x96, 10 fps, 5 frames (I P P P P),
    // -coder 0 (CAVLC) with 8x8dct=0:bframes=0:keyint=250:
    // scenecut=0:ref=3:partitions=all, which x264 signals
    // as Main profile (no High-only tools in use). P slices
    // carry 1/3/4/4 active L0 references, P_8x8 and
    // P_8x8ref0 macroblocks, all four sub_mb_types, and
    // intra-in-P macroblocks. ffprobe pict_types and
    // trace_headers slice_type / num_ref_idx cross-checked.
    const MAIN_CAVLC_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-main-cavlc.mp4");
    // tone-h264-high-cavlc-8x8.mp4: FFmpeg 8.1.2 libx264,
    // testsrc2 128x96, 10 fps, 5 frames (I P P P P),
    // -profile:v high -coder 0 (CAVLC) -qp 28 with
    // 8x8dct=1:bframes=0:keyint=250:scenecut=0:ref=3:
    // partitions=all, faststart. PPS
    // transform_8x8_mode_flag = 1; one Intra_8x8
    // macroblock in the I slice and inter
    // 8x8-transform macroblocks in the P slices.
    // ffprobe: High profile, pict_types I P P P P.
    const HIGH_CAVLC_8X8_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-high-cavlc-8x8.mp4");
    // tone-h264-high-cavlc-8x8-intra.mp4: same encoder
    // settings on gradients 128x96, 10 fps, 3 frames
    // (I P P), -qp 24, duration 0.3, seed=0 (both 8x8
    // fixtures regenerated at integration from these
    // recipes; they were missing from PR #131). The
    // smooth source
    // makes x264 choose Intra_8x8 for 11 of 48 I-slice
    // macroblocks, exercising Intra_8x8 mode prediction
    // across neighbours. ffprobe: High, I P P.
    const HIGH_CAVLC_8X8_INTRA_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-high-cavlc-8x8-intra.mp4");
    // tone-h264-high-cabac-gray.mp4: FFmpeg 8.1.2 libx264,
    // color=c=0x808080:size=128x96:rate=10, 1 frame,
    // -profile:v high -qp 51 with
    // cabac=1:8x8dct=1:bframes=0:keyint=1:scenecut=0,
    // faststart. ffprobe: High profile, one I frame.
    // FFmpeg `-debug mb_type`: all 48 macroblocks `i`
    // (I_NxN); `-debug qp`: all QP 48. x264 stats:
    // I_NxN 100%, 8x8 transform intra 100%, coded
    // y/uvDC/uvAC intra 0%, Intra_8x8 DC 100%, chroma DC
    // 100% — a zero-residual CABAC I slice.
    const HIGH_CABAC_GRAY_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-high-cabac-gray.mp4");
    // tone-h264-main-cabac-i16-gray.mp4: FFmpeg 8.1.2
    // libx264, color=c=0x808080:size=16x16:rate=10, 1
    // frame, -profile:v main -qp 51 with
    // cabac=1:8x8dct=0:bframes=0:keyint=1:scenecut=0,
    // faststart. ffprobe: Main profile, one I frame.
    // FFmpeg `-debug mb_type`: the single macroblock is
    // `I` (I_16x16); `-debug qp`: QP 48.
    const MAIN_CABAC_I16_GRAY_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-main-cabac-i16-gray.mp4");
    // tone-h264-high-cabac-residual.mp4: FFmpeg 8.1.2
    // libx264, testsrc2=size=128x96:rate=1, 1 frame,
    // -profile:v high -pix_fmt yuv420p with
    // cabac=1:8x8dct=1:bframes=0:keyint=1:scenecut=0:qp=28,
    // faststart. ffprobe: High profile, one I frame.
    // x264 stats: mb I I16..4 35.4%/10.4%/54.2% (of 48
    // macroblocks: 17 I_16x16, 5 Intra_8x8, 26 Intra_4x4),
    // 8x8 transform intra 10.4%, coded y/uvDC/uvAC intra
    // 42.2%/72.9%/66.7%, Avg QP 25.00. FFmpeg
    // `-debug qp`: every macroblock QP 25.
    const HIGH_CABAC_RESIDUAL_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-high-cabac-residual.mp4");
    // tone-h264-high-cabac-p.mp4: FFmpeg 8.1.2 libx264,
    // testsrc2 128x96, 10 fps, 5 frames (I P P P P),
    // -profile:v high -pix_fmt yuv420p -qp 28 with
    // cabac=1:8x8dct=1:bframes=0:keyint=250:scenecut=0:
    // ref=3:partitions=all, faststart. ffprobe: High
    // profile, pict_types I P P P P. trace_headers:
    // entropy_coding_mode_flag 1, transform_8x8_mode_flag
    // 1, P slices cabac_init_idc 0, slice_qp_delta 0
    // (slice QP 28), num_ref_idx_l0_active 1/3/4/4.
    // x264 stats over the 4 P frames (192 macroblocks):
    // mb P I16..4 1.0%/0.0%/2.1%, P16..4
    // 21.4%/11.5%/16.1%/6.6%/2.7%, skip 38.5%; 8x8
    // transform inter 19.7%; coded y/uvDC/uvAC inter
    // 19.2%/44.6%/35.5%; ref P L0
    // 73.4%/14.7%/8.7%/3.1%. FFmpeg `-debug qp`: every
    // P macroblock QP 28.
    const HIGH_CABAC_P_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-high-cabac-p.mp4");
    // tone-h264-high-cabac-p-idc12.mp4: synthetic
    // cabac_init_idc 1/2 fixture. No available encoder
    // emits idc 1/2 (libx264 always writes 0), so the
    // two P slices were built with a spec CABAC encoder
    // (arithmetic encoding per §9.3.4, context init from
    // the §9.3.1.1 idc 1/2 tables) over the SPS/PPS/IDR
    // of tone-h264-high-cabac-p.mp4 (128x96, slice QP
    // 28), then muxed with FFmpeg stream copy. Each P
    // slice carries the same designed macroblocks:
    // 38 skipped, P_L0_16x16/16x8/8x16/P_8x8 (all four
    // sub_mb_types, mvd through the EG3 suffix),
    // inter 8x8-transform residual, I_NxN and I_16x16
    // intra-in-P, chroma DC/AC residual, and an
    // mb_qp_delta +2/-2 pair; the idc 1 slice has one
    // active reference, the idc 2 slice two (one
    // ref_idx_l0 = 1 partition). FFmpeg 8.1.2 decodes
    // the file with no warnings or concealment
    // (framemd5 601fc58d... / 511d685b... for the two P
    // frames); corrupting one init-table entry in the
    // encoder makes FFmpeg report CABAC decode errors,
    // so the clean decode cross-checks the tables
    // against an independent decoder. The table values
    // themselves were transcribed from §9.3.1.1 and
    // cross-checked against two independent published
    // transcriptions of the same normative tables.
    const HIGH_CABAC_P_IDC12_MP4: &[u8] =
        include_bytes!("../tests/fixtures/tone-h264-high-cabac-p-idc12.mp4");
    // tone-h264-high-cabac-b.mp4: FFmpeg 8.1.2 libx264,
    // testsrc2 128x96, 10 fps, 9 frames (presentation
    // I B B B P B B B P), -profile:v high -pix_fmt
    // yuv420p -qp 28 with cabac=1:8x8dct=1:bframes=3:
    // b-adapt=0:keyint=250:scenecut=0:ref=3:
    // partitions=all, faststart. x264 stats: I 1 frame
    // avg QP 25, P 2 frames avg QP 28, B 6 frames avg
    // QP 29.67; B mb I16..4 0.3%/0.0%/1.4%, B16..8
    // 23.3%/20.8%/7.3%, direct 4.9%, skip 42.0%; L0
    // 37.2% L1 45.9% BI 16.9%; 8x8 transform inter
    // 19.5%; ref B L0 86.3/10.1/3.6, L1 97.6/2.4.
    // FFmpeg `-debug qp`: every B macroblock at its
    // slice QP (29 or 30); `-debug mb_type` grids are
    // cross-checked in the B exact-consumption test.
    const HIGH_CABAC_B_MP4: &[u8] = include_bytes!("../tests/fixtures/tone-h264-high-cabac-b.mp4");

    /// Extract the avcC record and sample payloads from an MP4
    /// fixture with a minimal box walk (test-only; the real
    /// demux lives in video.rs/mp4.rs).
    fn mp4_avcc_and_samples(data: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        fn boxes<'a>(d: &'a [u8], mut s: usize, e: usize) -> Vec<(&'a [u8], usize, usize)> {
            let mut out = Vec::new();
            while s + 8 <= e {
                let sz = u32::from_be_bytes(d[s..s + 4].try_into().unwrap()) as usize;
                if sz < 8 || s + sz > e {
                    break;
                }
                out.push((&d[s + 4..s + 8], s + 8, s + sz));
                s += sz;
            }
            out
        }
        fn find<'a>(d: &'a [u8], path: &[&[u8]], s: usize, e: usize) -> Vec<(usize, usize)> {
            let mut out = Vec::new();
            for (typ, a, b) in boxes(d, s, e) {
                if typ == path[0] {
                    if path.len() == 1 {
                        out.push((a, b));
                    } else {
                        out.extend(find(d, &path[1..], a, b));
                    }
                }
            }
            out
        }
        let stsd = find(
            data,
            &[b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd"],
            0,
            data.len(),
        )[0];
        // stsd header 8, sample entry header 78, then children.
        let entry = stsd.0 + 8;
        let entry_size = u32::from_be_bytes(data[entry..entry + 4].try_into().unwrap()) as usize;
        let avcc = boxes(data, entry + 8 + 78, entry + entry_size)
            .into_iter()
            .find(|(t, _, _)| *t == b"avcC")
            .map(|(_, a, b)| data[a..b].to_vec())
            .expect("avcC present");
        // Samples via stsz + stco/stsc is overkill here: the
        // fixtures are single-chunk-per-sample faststart files,
        // so walk mdat by stsz sizes in order.
        let stsz = find(
            data,
            &[b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsz"],
            0,
            data.len(),
        )[0];
        let sample_size =
            u32::from_be_bytes(data[stsz.0 + 4..stsz.0 + 8].try_into().unwrap()) as usize;
        let count = u32::from_be_bytes(data[stsz.0 + 8..stsz.0 + 12].try_into().unwrap()) as usize;
        // A nonzero stsz sample_size means every sample
        // has that size and no per-sample entries follow
        // (the single-frame CABAC fixtures use this form).
        let sizes: Vec<usize> = if sample_size != 0 {
            vec![sample_size; count]
        } else {
            (0..count)
                .map(|i| {
                    u32::from_be_bytes(
                        data[stsz.0 + 12 + i * 4..stsz.0 + 16 + i * 4]
                            .try_into()
                            .unwrap(),
                    ) as usize
                })
                .collect()
        };
        // These fixtures store samples contiguously in mdat in
        // decode order (verified against ffprobe packet
        // positions), so slice sequentially by stsz sizes.
        let mdat = find(data, &[b"mdat"], 0, data.len())[0];
        let mut pos = mdat.0;
        let samples = sizes
            .iter()
            .map(|&s| {
                let sample = data[pos..pos + s].to_vec();
                pos += s;
                sample
            })
            .collect();
        (avcc, samples)
    }

    #[test]
    fn avcc_sps_pps_high_profile() {
        let (avcc, _) = mp4_avcc_and_samples(HIGH_MP4);
        let cfg = parse_avcc(&avcc).unwrap();
        assert_eq!(cfg.profile_idc, 100);
        assert_eq!(cfg.level_idc, 10);
        assert_eq!(cfg.length_size, 4);
        assert_eq!(cfg.sps_nals.len(), 1);
        assert_eq!(cfg.pps_nals.len(), 1);
        assert_eq!(cfg.chroma_format_idc, Some(1));
        let sps = parse_sps(&cfg.sps_nals[0]).unwrap();
        assert_eq!(sps.profile_label(), "High");
        assert_eq!(sps.display_size(), (128, 96));
        assert_eq!(sps.chroma_format_idc, 1);
        assert_eq!(sps.bit_depth_luma, 8);
        assert!(sps.frame_mbs_only);
        assert_eq!(sps.pic_order_cnt_type, 0);
        assert!(sps.max_num_ref_frames >= 1);
        let pps = parse_pps(&cfg.pps_nals[0], Some(&sps)).unwrap();
        assert!(pps.entropy_coding_mode_cabac, "x264 High defaults to CABAC");
        assert_eq!(pps.num_slice_groups, 1);
        assert_eq!(pps.transform_8x8_mode, Some(true));
    }

    #[test]
    fn avcc_sps_pps_baseline_cavlc() {
        let (avcc, _) = mp4_avcc_and_samples(BASE_MP4);
        let cfg = parse_avcc(&avcc).unwrap();
        assert_eq!(cfg.profile_idc, 66);
        let sps = parse_sps(&cfg.sps_nals[0]).unwrap();
        assert_eq!(sps.profile_label(), "Constrained Baseline");
        assert_eq!(sps.display_size(), (96, 80));
        assert_eq!(sps.chroma_format_idc, 1, "implied for Baseline");
        let pps = parse_pps(&cfg.pps_nals[0], Some(&sps)).unwrap();
        assert!(!pps.entropy_coding_mode_cabac, "Baseline is CAVLC");
    }

    #[test]
    fn mp4_samples_slice_headers_match_ffprobe_pict_types() {
        // ffprobe presentation order is I B B P P I B P P P;
        // decode (sample) order with B-pyramid reordering is
        // I P B B P I P B P P, GOP 5.
        let (avcc, samples) = mp4_avcc_and_samples(HIGH_MP4);
        let cfg = parse_avcc(&avcc).unwrap();
        let sps = parse_sps(&cfg.sps_nals[0]).unwrap();
        let pps = parse_pps(&cfg.pps_nals[0], Some(&sps)).unwrap();
        assert_eq!(samples.len(), 10);
        let mut types = Vec::new();
        let mut frame_nums = Vec::new();
        for sample in &samples {
            for nal in split_length_prefixed(sample, cfg.length_size).unwrap() {
                let h = parse_nal_header(nal).unwrap();
                if h.nal_type.is_slice() {
                    let sh = parse_slice_header(
                        nal,
                        std::slice::from_ref(&sps),
                        std::slice::from_ref(&pps),
                    )
                    .unwrap();
                    assert_eq!(sh.first_mb_in_slice, 0);
                    assert!((0..=51).contains(&sh.slice_qp), "qp {}", sh.slice_qp);
                    types.push(sh.slice_type);
                    frame_nums.push(sh.frame_num);
                }
            }
        }
        assert_eq!(
            types,
            vec![
                SliceType::I,
                SliceType::P,
                SliceType::B,
                SliceType::B,
                SliceType::P,
                SliceType::I,
                SliceType::P,
                SliceType::B,
                SliceType::P,
                SliceType::P
            ]
        );
        // frame_num increments per reference picture, resets
        // at the second IDR (sample 5).
        assert_eq!(frame_nums[0], 0);
        assert_eq!(frame_nums[5], 0);
    }

    #[test]
    fn annex_b_access_units() {
        let units = parse_annex_b_access_units(HIGH_ANNEXB).unwrap();
        assert_eq!(units.len(), 10);
        assert!(units[0].is_idr);
        assert!(units[5].is_idr);
        assert_eq!(units[0].slices[0].slice_type, SliceType::I);
        assert_eq!(units[1].slices[0].slice_type, SliceType::P);
        // POC lsb steps by 2 per frame in presentation order;
        // decode order is I(0) P(6) B(2) B(4) P(8)...
        let pocs: Vec<u32> = units
            .iter()
            .map(|u| u.slices[0].pic_order_cnt_lsb.unwrap())
            .collect();
        assert_eq!(pocs[0], 0);
        assert!(pocs[1] > pocs[2]);
    }

    #[test]
    fn annex_b_and_length_prefixed_agree() {
        let (avcc, samples) = mp4_avcc_and_samples(HIGH_MP4);
        let cfg = parse_avcc(&avcc).unwrap();
        let mut mp4_slices = 0usize;
        for sample in &samples {
            for nal in split_length_prefixed(sample, cfg.length_size).unwrap() {
                if parse_nal_header(nal).unwrap().nal_type.is_slice() {
                    mp4_slices += 1;
                }
            }
        }
        let annex_slices = split_annex_b(HIGH_ANNEXB)
            .iter()
            .filter(|n| parse_nal_header(n).unwrap().nal_type.is_slice())
            .count();
        assert_eq!(mp4_slices, annex_slices);
        assert_eq!(mp4_slices, 10);
    }

    #[test]
    fn rbsp_unescape_and_golomb() {
        assert_eq!(
            rbsp_unescape(&[0, 0, 3, 1, 0, 0, 3, 0]),
            vec![0, 0, 1, 0, 0, 0]
        );
        // ue: 1->0, 010->1, 011->2, 00100->3 ; se: 1->0,010->1,011->-1
        let mut r = BitReader::new(&[0b1010_0110, 0b0100_0000]);
        assert_eq!(r.ue().unwrap(), 0);
        assert_eq!(r.ue().unwrap(), 1);
        assert_eq!(r.ue().unwrap(), 2);
        let mut r = BitReader::new(&[0b1010_0110]);
        assert_eq!(r.se().unwrap(), 0);
        assert_eq!(r.se().unwrap(), 1);
        assert_eq!(r.se().unwrap(), -1);
    }

    fn fixture_params(data: &[u8]) -> (Sps, Pps, Vec<Vec<Vec<u8>>>) {
        let (avcc, samples) = mp4_avcc_and_samples(data);
        let cfg = parse_avcc(&avcc).unwrap();
        let sps = parse_sps(&cfg.sps_nals[0]).unwrap();
        let pps = parse_pps(&cfg.pps_nals[0], Some(&sps)).unwrap();
        let slices = samples
            .iter()
            .map(|sample| {
                split_length_prefixed(sample, cfg.length_size)
                    .unwrap()
                    .into_iter()
                    .filter(|nal| parse_nal_header(nal).unwrap().nal_type.is_slice())
                    .map(|nal| nal.to_vec())
                    .collect()
            })
            .collect();
        (sps, pps, slices)
    }

    #[test]
    fn cavlc_i_slice_baseline_idr_exact_consumption() {
        let (sps, pps, samples) = fixture_params(BASE_MP4);
        // Sample 0 is the IDR: 96x80 = 6x5 macroblocks.
        let slice = parse_cavlc_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        // Exact macroblock types and QPs, cross-checked
        // against FFmpeg `-debug mb_type` / `-debug qp`
        // for this fixture's first frame.
        let types: Vec<u32> = slice
            .macroblocks
            .iter()
            .map(|m| m.mb_type.expect("I slice macroblock type"))
            .collect();
        assert_eq!(
            types,
            vec![
                0, 0, 0, 0, 0, 0, //
                0, 0, 0, 22, 23, 0, //
                0, 0, 0, 0, 0, 0, //
                5, 0, 5, 0, 24, 0, //
                1, 0, 1, 0, 0, 5,
            ]
        );
        let qps: Vec<i32> = slice.macroblocks.iter().map(|m| m.qp).collect();
        assert_eq!(
            qps,
            vec![
                27, 27, 27, 27, 27, 27, //
                27, 22, 24, 24, 24, 27, //
                25, 25, 29, 29, 29, 27, //
                6, 29, 10, 27, 27, 29, //
                8, 25, 10, 23, 23, 4,
            ]
        );
        assert_eq!(slice.nonzero_coeffs(), 2587);
        assert_eq!(slice.end_bit, 16691);
        assert_eq!(slice.macroblocks.len(), 30);
        for (i, mb) in slice.macroblocks.iter().enumerate() {
            assert_eq!(mb.addr, i as u32);
            assert!((0..=51).contains(&mb.qp), "qp {}", mb.qp);
            if mb.kind == MacroblockKind::Intra(IntraMbKind::NxN) {
                assert!(mb.intra4x4_modes.iter().all(|m| matches!(m, Some(0..=8))));
            }
            // Coefficient counts in each block match its
            // coeff_token TotalCoeff.
            for block in mb.luma_blocks.iter().flatten() {
                assert_eq!(
                    block.coeffs.iter().filter(|c| **c != 0).count() as u32,
                    block.total_coeff
                );
            }
        }
        // Sample 1 is a P slice: named Unsupported, not a
        // mis-parse.
        let err = parse_cavlc_i_slice(
            &samples[1][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("P slice"), "{err}");
    }

    fn mb_grid(slice: &CavlcSlice, width_mbs: usize) -> String {
        let mut out = String::new();
        for (i, mb) in slice.macroblocks.iter().enumerate() {
            let ch = match mb.kind {
                MacroblockKind::Skipped => 'S',
                MacroblockKind::Inter(InterMbKind::L0_16x16) => '>',
                MacroblockKind::Inter(InterMbKind::L0_16x8) => '-',
                MacroblockKind::Inter(InterMbKind::L0_8x16) => '|',
                MacroblockKind::Inter(InterMbKind::L0_8x8) => '+',
                // FFmpeg -debug mb_type prints '+' for both
                // P_8x8 and P_8x8ref0; '*' distinguishes the
                // ref0 form here.
                MacroblockKind::Inter(InterMbKind::L0_8x8Ref0) => '*',
                MacroblockKind::Inter(_) => 'B',
                MacroblockKind::Intra(IntraMbKind::NxN) => 'i',
                MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_)) => 'I',
                MacroblockKind::Intra(IntraMbKind::Pcm) => 'P',
            };
            out.push_str(&format!("{}{ch} ", mb.qp));
            if i % width_mbs == width_mbs - 1 {
                out.push('\n');
            }
        }
        out
    }

    #[test]
    fn cavlc_p_slices_baseline_exact_consumption() {
        let (sps, pps, samples) = fixture_params(BASE_MP4);
        // Samples 1, 2, 4 are P slices (96x80 = 6x5
        // macroblocks). QP/kind grids cross-checked against
        // FFmpeg 8.1.2 `-debug mb_type` and `-debug qp`
        // (run separately; the combined print shifts some
        // kind characters) and trace_headers slice_type /
        // num_ref_idx_l0_active (1, 2, 1 active references).
        let expected: [(usize, u32, u32, u32, usize, &str); 3] = [
            (
                1,
                1,
                8,
                897,
                5528,
                "28> 28> 28S 28S 28* 28> \n\
                 26* 23- 25* 23* 23* 27* \n\
                 27S 27S 30> 28* 28- 28- \n\
                 28S 25| 25S 28- 28| 30* \n\
                 30S 25| 25S 23> 25| 25> \n",
            ),
            (
                2,
                2,
                5,
                1030,
                6327,
                "28> 28> 28S 28> 28- 28- \n\
                 26- 23- 25i 21* 23* 27- \n\
                 27S 27S 31> 29- 27* 30- \n\
                 26- 26S 26> 26> 28* 30> \n\
                 26> 26S 26> 24| 24| 24> \n",
            ),
            (
                4,
                1,
                5,
                781,
                4961,
                "30> 30S 30S 30S 30* 30> \n\
                 28- 24* 24* 24* 24> 28* \n\
                 28> 30> 30- 30* 30* 30> \n\
                 30> 30S 30> 30* 30| 30| \n\
                 28| 28S 28- 28> 28> 30* \n",
            ),
        ];
        for (sample_idx, refs, skipped, coeffs, end_bit, grid) in expected {
            let slice = parse_cavlc_slice(
                &samples[sample_idx][0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, SliceType::P);
            assert_eq!(slice.header.num_ref_idx_l0_active, refs);
            assert_eq!(slice.macroblocks.len(), 30);
            assert_eq!(slice.skipped_macroblocks(), skipped);
            assert_eq!(slice.nonzero_coeffs(), coeffs);
            assert_eq!(slice.end_bit, end_bit);
            assert_eq!(mb_grid(&slice, 6), grid, "sample {sample_idx}");
            for mb in &slice.macroblocks {
                assert!((0..=51).contains(&mb.qp), "qp {}", mb.qp);
                match mb.kind {
                    MacroblockKind::Skipped => {
                        assert_eq!(mb.mb_type, None);
                        assert!(mb.partitions.is_empty());
                        assert_eq!(mb.coded_block_pattern, 0);
                        assert_eq!(mb.nonzero_coeffs(), 0);
                    }
                    MacroblockKind::Inter(_) => {
                        assert!(matches!(mb.mb_type, Some(0..=4)));
                        for part in &mb.partitions {
                            assert!(part.ref_idx_l0 < refs);
                            assert!(!part.mvd_l0.is_empty());
                        }
                    }
                    MacroblockKind::Intra(_) => assert!(mb.partitions.is_empty()),
                }
                for block in mb.luma_blocks.iter().flatten() {
                    assert_eq!(
                        block.coeffs.iter().filter(|c| **c != 0).count() as u32,
                        block.total_coeff
                    );
                }
            }
        }
        // Sample 2 has two active references: ref_idx_l0 is
        // the te(v) single inverted bit, and both values
        // occur. It also carries the fixture's one
        // intra-in-P macroblock (I_NxN at addr 8, mb_type 5).
        let slice = parse_cavlc_slice(
            &samples[2][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        let ref_values: Vec<u32> = slice
            .macroblocks
            .iter()
            .flat_map(|m| m.partitions.iter().map(|p| p.ref_idx_l0))
            .collect();
        assert!(ref_values.contains(&0) && ref_values.contains(&1));
        let intra = &slice.macroblocks[8];
        assert_eq!(intra.mb_type, Some(5));
        assert_eq!(intra.kind, MacroblockKind::Intra(IntraMbKind::NxN));
        assert!(intra
            .intra4x4_modes
            .iter()
            .all(|m| matches!(m, Some(0..=8))));
    }

    #[test]
    fn cavlc_p_slices_main_partitions_and_refs() {
        let (sps, pps, samples) = fixture_params(MAIN_CAVLC_MP4);
        assert_eq!(sps.profile_label(), "Main");
        assert!(!pps.entropy_coding_mode_cabac);
        assert_ne!(pps.transform_8x8_mode, Some(true));
        assert_eq!(samples.len(), 5);
        // (active L0 refs, skipped, nonzero coeffs, end bit)
        // per P sample; exact RBSP consumption is enforced
        // by parse_cavlc_slice itself.
        let expected = [
            (1u32, 21u32, 839u32, 5717usize),
            (3, 19, 738, 5602),
            (4, 18, 702, 5117),
            (4, 14, 730, 5206),
        ];
        let mut sub_types_seen = [false; 4];
        let mut max_ref = 0u32;
        let mut kinds_seen: Vec<MacroblockKind> = Vec::new();
        for (i, (refs, skipped, coeffs, end_bit)) in expected.iter().enumerate() {
            let slice = parse_cavlc_slice(
                &samples[i + 1][0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, SliceType::P);
            assert_eq!(slice.header.num_ref_idx_l0_active, *refs);
            assert_eq!(slice.macroblocks.len(), 48, "128x96 = 8x6 macroblocks");
            assert_eq!(slice.skipped_macroblocks(), *skipped);
            assert_eq!(slice.nonzero_coeffs(), *coeffs);
            assert_eq!(slice.end_bit, *end_bit);
            for mb in &slice.macroblocks {
                if !kinds_seen.contains(&mb.kind) {
                    kinds_seen.push(mb.kind);
                }
                let expected_parts = match mb.kind {
                    MacroblockKind::Inter(InterMbKind::L0_16x16) => 1,
                    MacroblockKind::Inter(InterMbKind::L0_16x8 | InterMbKind::L0_8x16) => 2,
                    MacroblockKind::Inter(InterMbKind::L0_8x8 | InterMbKind::L0_8x8Ref0) => 4,
                    _ => 0,
                };
                assert_eq!(mb.partitions.len(), expected_parts);
                for part in &mb.partitions {
                    assert!(part.ref_idx_l0 < *refs);
                    max_ref = max_ref.max(part.ref_idx_l0);
                    if let Some(sub) = part.sub_mb_type {
                        sub_types_seen[sub as usize] = true;
                        // Table 7-13 NumSubMbPart.
                        let num_sub = match sub {
                            0 => 1,
                            1 | 2 => 2,
                            _ => 4,
                        };
                        assert_eq!(part.mvd_l0.len(), num_sub);
                    } else {
                        assert_eq!(part.mvd_l0.len(), 1);
                    }
                }
                if mb.kind == MacroblockKind::Inter(InterMbKind::L0_8x8Ref0) {
                    assert!(mb.partitions.iter().all(|p| p.ref_idx_l0 == 0));
                }
            }
        }
        // partitions=all: every sub_mb_type occurs, ref_idx
        // reaches 3 with four active references (ue(v) te
        // path), and both P_8x8 forms plus intra-in-P
        // macroblocks occur.
        assert_eq!(sub_types_seen, [true; 4]);
        assert_eq!(max_ref, 3);
        assert!(kinds_seen.contains(&MacroblockKind::Inter(InterMbKind::L0_8x8)));
        assert!(kinds_seen.contains(&MacroblockKind::Inter(InterMbKind::L0_8x8Ref0)));
        assert!(kinds_seen.contains(&MacroblockKind::Intra(IntraMbKind::NxN)));
        assert!(kinds_seen
            .iter()
            .any(|k| matches!(k, MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_)))));
        // The I slice parses through the same entry point.
        let idr = parse_cavlc_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(idr.header.slice_type, SliceType::I);
        assert_eq!(idr.macroblocks.len(), 48);
        assert_eq!(idr.nonzero_coeffs(), 2919);
    }

    #[test]
    fn cavlc_8x8_transform_high_exact_consumption() {
        // (slice type, skipped, nonzero coeffs, end bit,
        // 8x8-transform macroblocks, of which Intra_8x8)
        // per sample; exact RBSP consumption is enforced
        // by parse_cavlc_slice itself. The flag positions
        // (I_NxN before mb_pred, inter after
        // coded_block_pattern) and the four-sub-block
        // CAVLC residual are what make these slices end
        // exactly on the trailing stop bit.
        let expected = [
            (SliceType::I, 0u32, 3016u32, 20091usize, 1usize, 1usize),
            (SliceType::P, 23, 798, 5245, 0, 0),
            (SliceType::P, 20, 725, 5499, 5, 0),
            (SliceType::P, 18, 769, 5158, 3, 0),
            (SliceType::P, 14, 886, 5935, 3, 0),
        ];
        let (sps, pps, samples) = fixture_params(HIGH_CAVLC_8X8_MP4);
        assert_eq!(sps.profile_label(), "High");
        assert!(!pps.entropy_coding_mode_cabac, "coder 0 is CAVLC");
        assert_eq!(pps.transform_8x8_mode, Some(true));
        assert_eq!(samples.len(), expected.len());
        for (sample, &(slice_type, skipped, coeffs, end_bit, t8_count, intra8_count)) in
            samples.iter().zip(&expected)
        {
            let slice = parse_cavlc_slice(
                &sample[0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, slice_type);
            assert_eq!(slice.macroblocks.len(), 48);
            assert_eq!(slice.skipped_macroblocks(), skipped);
            assert_eq!(slice.nonzero_coeffs(), coeffs);
            assert_eq!(slice.end_bit, end_bit);
            let t8: Vec<&MacroblockInfo> = slice
                .macroblocks
                .iter()
                .filter(|m| m.transform_size_8x8)
                .collect();
            assert_eq!(t8.len(), t8_count);
            assert_eq!(
                t8.iter()
                    .filter(|m| m.kind == MacroblockKind::Intra(IntraMbKind::NxN))
                    .count(),
                intra8_count
            );
            for mb in &slice.macroblocks {
                assert_eq!(mb.luma8x8_blocks.len(), 4);
                if !mb.transform_size_8x8 {
                    assert!(mb.luma8x8_blocks.iter().all(|b| b.is_none()));
                    assert_eq!(mb.intra8x8_modes, [None; 4]);
                }
                // A P_8x8 macroblock with a sub-partition
                // smaller than 8x8 never carries the flag.
                if mb
                    .partitions
                    .iter()
                    .any(|p| matches!(p.sub_mb_type, Some(1..=3)))
                {
                    assert!(!mb.transform_size_8x8, "mb {}", mb.addr);
                }
                for quadrant in 0..4 {
                    let assembled = &mb.luma8x8_blocks[quadrant];
                    if !mb.transform_size_8x8 || mb.coded_block_pattern & (1 << quadrant) == 0 {
                        assert!(assembled.is_none(), "mb {} q{quadrant}", mb.addr);
                        continue;
                    }
                    let assembled = assembled.as_ref().unwrap();
                    assert_eq!(assembled.coeffs.len(), 64);
                    assert_eq!(
                        assembled.coeffs.iter().filter(|c| **c != 0).count() as u32,
                        assembled.total_coeff
                    );
                    // Interleave: coeffs[4*i + i4x4] is the
                    // i-th coefficient of sub-block i4x4.
                    let mut total = 0;
                    for sub in 0..4 {
                        let block = mb.luma_blocks[quadrant * 4 + sub].as_ref().unwrap();
                        total += block.total_coeff;
                        for (i, &c) in block.coeffs.iter().enumerate() {
                            assert_eq!(assembled.coeffs[4 * i + sub], c);
                        }
                    }
                    assert_eq!(assembled.total_coeff, total);
                }
            }
        }
        // The I slice's one Intra_8x8 macroblock: addr 5,
        // modes [1, 1, 2, 2], replicated into the 4x4
        // mode entries quadrant by quadrant.
        let idr = parse_cavlc_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        let mb = &idr.macroblocks[5];
        assert_eq!(mb.mb_type, Some(0));
        assert_eq!(mb.kind, MacroblockKind::Intra(IntraMbKind::NxN));
        assert!(mb.transform_size_8x8);
        assert_eq!(mb.intra8x8_modes, [Some(1), Some(1), Some(2), Some(2)]);
        for quadrant in 0..4 {
            for idx in quadrant * 4..quadrant * 4 + 4 {
                assert_eq!(mb.intra4x4_modes[idx], mb.intra8x8_modes[quadrant]);
            }
        }
        // Sample 4 carries a P_8x8 8x8-transform
        // macroblock (addr 9): all sub_mb_types are 0,
        // which is what makes the flag present.
        let p4 = parse_cavlc_slice(
            &samples[4][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        let mb = &p4.macroblocks[9];
        assert_eq!(mb.kind, MacroblockKind::Inter(InterMbKind::L0_8x8));
        assert!(mb.transform_size_8x8);
        assert!(mb.partitions.iter().all(|p| p.sub_mb_type == Some(0)));

        // Intra-heavy gradients fixture: 11 Intra_8x8
        // macroblocks in the I slice, exact consumption
        // in all three slices.
        let (sps, pps, samples) = fixture_params(HIGH_CAVLC_8X8_INTRA_MP4);
        assert_eq!(pps.transform_8x8_mode, Some(true));
        let expected = [
            (SliceType::I, 0u32, 309u32, 3121usize, 11usize),
            (SliceType::P, 26, 9, 290, 0),
            (SliceType::P, 20, 7, 411, 0),
        ];
        assert_eq!(samples.len(), expected.len());
        for (sample, &(slice_type, skipped, coeffs, end_bit, intra8_count)) in
            samples.iter().zip(&expected)
        {
            let slice = parse_cavlc_slice(
                &sample[0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, slice_type);
            assert_eq!(slice.macroblocks.len(), 48);
            assert_eq!(slice.skipped_macroblocks(), skipped);
            assert_eq!(slice.nonzero_coeffs(), coeffs);
            assert_eq!(slice.end_bit, end_bit);
            let intra8: Vec<&MacroblockInfo> = slice
                .macroblocks
                .iter()
                .filter(|m| {
                    m.transform_size_8x8 && m.kind == MacroblockKind::Intra(IntraMbKind::NxN)
                })
                .collect();
            assert_eq!(intra8.len(), intra8_count);
            for mb in intra8 {
                assert!(mb.intra8x8_modes.iter().all(|m| matches!(m, Some(0..=8))));
            }
        }
    }

    #[test]
    fn cavlc_8x8_slice_corrupt_inputs_refuse_not_panic() {
        let (sps, pps, samples) = fixture_params(HIGH_CAVLC_8X8_MP4);
        // I slice (Intra_8x8 flag before mb_pred) and a P
        // slice with inter 8x8-transform macroblocks.
        for sample_idx in [0usize, 2] {
            let nal = &samples[sample_idx][0];
            for cut in 0..nal.len() {
                let _ = parse_cavlc_slice(
                    &nal[..cut],
                    std::slice::from_ref(&sps),
                    std::slice::from_ref(&pps),
                );
            }
            for pos in (1..nal.len()).step_by(7) {
                for mask in [0x01u8, 0x80, 0xff] {
                    let mut mutated = nal.clone();
                    mutated[pos] ^= mask;
                    let _ = parse_cavlc_slice(
                        &mutated,
                        std::slice::from_ref(&sps),
                        std::slice::from_ref(&pps),
                    );
                }
            }
        }
    }

    #[test]
    fn cavlc_slice_refuses_cabac_and_b_by_name() {
        // High fixture is CABAC with B slices; entropy mode
        // is named first. B/SP/SI CAVLC macroblock layers
        // are likewise Unsupported (no CAVLC B fixture is
        // pinned; the refusal is by slice type in
        // parse_cavlc_slice).
        let (sps, pps, samples) = fixture_params(HIGH_MP4);
        let b_header = parse_slice_header(
            &samples[2][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(b_header.slice_type, SliceType::B);
        let err = parse_cavlc_slice(
            &samples[2][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC"), "{err}");
    }

    #[test]
    fn cavlc_p_slice_corrupt_inputs_refuse_not_panic() {
        let (sps, pps, samples) = fixture_params(BASE_MP4);
        let nal = &samples[1][0];
        for cut in 0..nal.len() {
            let _ = parse_cavlc_slice(
                &nal[..cut],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            );
        }
        let mut mutated = nal.clone();
        for i in (0..mutated.len()).step_by(13) {
            mutated[i] ^= 0xff;
            let _ = parse_cavlc_slice(
                &mutated,
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            );
            mutated[i] ^= 0xff;
        }
    }

    #[test]
    fn cavlc_i_slices_all_intra_two_slices_per_picture() {
        let (sps, pps, samples) = fixture_params(INTRA_MP4);
        assert_eq!(samples.len(), 3);
        for sample in &samples {
            assert_eq!(sample.len(), 2, "two slices per picture");
            let mut total_mbs = 0;
            for (i, nal) in sample.iter().enumerate() {
                let slice = parse_cavlc_i_slice(
                    nal,
                    std::slice::from_ref(&sps),
                    std::slice::from_ref(&pps),
                )
                .unwrap();
                assert_eq!(slice.header.first_mb_in_slice, (i * 24) as u32);
                assert_eq!(slice.macroblocks.len(), 24);
                assert!(slice.nonzero_coeffs() > 0);
                // FFmpeg `-debug qp`: every macroblock in
                // this fixture carries QP 15.
                assert!(slice.macroblocks.iter().all(|m| m.qp == 15));
                total_mbs += slice.macroblocks.len();
            }
            assert_eq!(total_mbs, 48, "128x96 = 8x6 macroblocks");
        }
    }

    #[test]
    fn cavlc_i_slice_refuses_cabac_by_name() {
        let (sps, pps, samples) = fixture_params(HIGH_MP4);
        let err = parse_cavlc_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC"), "{err}");
    }

    #[test]
    fn cavlc_vlc_tables_are_prefix_free() {
        fn check(codes: &[&str], what: &str) {
            for (i, a) in codes.iter().enumerate() {
                assert!(!a.is_empty(), "{what} empty code");
                for (j, b) in codes.iter().enumerate() {
                    if i != j {
                        assert!(!b.starts_with(a), "{what}: {a} is a prefix of {b}");
                    }
                }
            }
        }
        for (t, table) in COEFF_TOKEN.iter().enumerate() {
            let codes: Vec<&str> = table
                .iter()
                .flatten()
                .copied()
                .filter(|c| !c.is_empty())
                .collect();
            assert_eq!(codes.len(), 62, "coeff_token table {t}");
            check(&codes, "coeff_token");
        }
        let codes: Vec<&str> = COEFF_TOKEN_CHROMA_DC
            .iter()
            .flatten()
            .copied()
            .filter(|c| !c.is_empty())
            .collect();
        check(&codes, "chroma DC coeff_token");
        for row in TOTAL_ZEROS_4X4 {
            check(row, "total_zeros 4x4");
        }
        for row in TOTAL_ZEROS_CHROMA_DC {
            check(row, "total_zeros chroma DC");
        }
        for row in RUN_BEFORE {
            check(row, "run_before");
        }
    }

    #[test]
    fn cavlc_i_slice_corrupt_inputs_refuse_not_panic() {
        let (sps, pps, samples) = fixture_params(INTRA_MP4);
        let nal = &samples[0][0];
        for cut in 0..nal.len() {
            let _ = parse_cavlc_i_slice(
                &nal[..cut],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            );
        }
        let mut mutated = nal.clone();
        for i in (0..mutated.len()).step_by(13) {
            mutated[i] ^= 0xff;
            let _ = parse_cavlc_i_slice(
                &mutated,
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            );
            mutated[i] ^= 0xff;
        }
    }

    #[test]
    fn cabac_engine_worked_vector() {
        // §9.3 arithmetic-decoder worked example: one
        // context at pStateIdx 10 / valMPS 0, decision
        // bins 0,0,1,0, then a bypass bin 1 and a
        // terminate bin 1, encoded as 7b 38 with 13
        // meaningful bits.
        let mut dec = CabacDecoder::new(&[0x7b, 0x38], 0, 26).unwrap();
        dec.contexts[0] = Some((10, 0));
        let bins: Vec<u32> = (0..4).map(|_| dec.decision(0).unwrap()).collect();
        assert_eq!(bins, vec![0, 0, 1, 0]);
        assert_eq!(dec.bypass().unwrap(), 1);
        assert_eq!(dec.terminate().unwrap(), 1);
        assert_eq!(dec.pos, 13);
    }

    #[test]
    fn cabac_engine_lps_transition_mps_flip_bypass_terminate() {
        // Offset above the MPS range at state 0: LPS bin,
        // transIdxLPS[0] = 0, valMPS flips.
        let mut dec = CabacDecoder::new(&[0xff, 0xff], 0, 26).unwrap();
        dec.contexts[0] = Some((0, 0));
        assert_eq!(dec.decision(0).unwrap(), 1);
        assert_eq!(dec.contexts[0], Some((0, 1)));
        assert_eq!(dec.decision(0).unwrap(), 0);
        assert_eq!(dec.contexts[0], Some((0, 0)));
        assert_eq!(dec.pos, 11);
        // Bypass 0 and terminate 0 on a zero offset;
        // bypass 1 when the shifted offset reaches the
        // range.
        let mut dec = CabacDecoder::new(&[0x00, 0x00], 0, 26).unwrap();
        assert_eq!(dec.bypass().unwrap(), 0);
        assert_eq!(dec.terminate().unwrap(), 0);
        let mut dec = CabacDecoder::new(&[0xff, 0xff], 0, 26).unwrap();
        assert_eq!(dec.bypass().unwrap(), 1);
    }

    #[test]
    fn cabac_context_init_values() {
        // §9.3.1.1 formula applied to the normative
        // (m, n) pairs, at the fixture QP and the range
        // ends (clipping included).
        for (ctx, qp, expect) in [
            (3, 48, (18, 0)),
            (6, 48, (20, 0)),
            (10, 48, (8, 1)),
            (60, 48, (22, 0)),
            (61, 48, (0, 0)),
            (64, 48, (7, 0)),
            (68, 48, (16, 1)),
            (73, 48, (12, 1)),
            (74, 48, (0, 0)),
            (77, 48, (19, 0)),
            (85, 48, (8, 1)),
            (399, 48, (50, 1)),
            (401, 48, (61, 1)),
            (3, 0, (62, 0)),
            (6, 0, (62, 1)),
            (399, 0, (42, 0)),
            (3, 51, (15, 0)),
            (400, 51, (62, 1)),
            (73, 26, (35, 1)),
            (67, 26, (3, 0)),
        ] {
            assert_eq!(
                cabac_context_init(ctx, qp),
                Some(expect),
                "ctx {ctx} qp {qp}"
            );
        }
        assert_eq!(
            cabac_context_init(11, 26),
            None,
            "P-slice context not initialised"
        );
        // mb_qp_delta unary codeNum mapping (§9.3.2.7).
        let deltas: Vec<i32> = (0..7).map(cabac_qp_delta_from_code_num).collect();
        assert_eq!(deltas, vec![0, 1, -1, 2, -2, 3, -3]);
    }

    #[test]
    fn cabac_i_slice_gray_exact_consumption() {
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_GRAY_MP4);
        assert!(pps.entropy_coding_mode_cabac);
        assert_eq!(pps.transform_8x8_mode, Some(true));
        let slice = parse_cabac_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(slice.header.slice_qp, 48);
        assert_eq!(slice.macroblocks.len(), 48, "128x96 = 8x6 macroblocks");
        // FFmpeg `-debug mb_type` / `-debug qp` and the
        // x264 stats in the fixture note: every macroblock
        // is I_NxN Intra_8x8 DC, chroma DC, CBP 0, QP 48.
        for (i, mb) in slice.macroblocks.iter().enumerate() {
            assert_eq!(mb.addr, i as u32);
            assert_eq!(mb.mb_type, Some(0));
            assert_eq!(mb.kind, MacroblockKind::Intra(IntraMbKind::NxN));
            assert!(mb.transform_size_8x8);
            assert_eq!(mb.intra8x8_modes, [Some(2); 4]);
            assert_eq!(mb.intra4x4_modes, [Some(2); 16]);
            assert_eq!(mb.intra_chroma_pred_mode, Some(0));
            assert_eq!(mb.coded_block_pattern, 0);
            assert_eq!(mb.qp_delta, 0);
            assert_eq!(mb.qp, 48);
            assert_eq!(mb.intra16_dc_cbf, None);
        }
        // Terminate bin 1 at macroblock 47, ending at
        // RBSP bit 106 of 112 (flush/trailing bits follow).
        assert_eq!(slice.end_bit, 106);
    }

    #[test]
    fn cabac_i_slice_i16_gray_exact_consumption() {
        let (sps, pps, samples) = fixture_params(MAIN_CABAC_I16_GRAY_MP4);
        assert!(pps.entropy_coding_mode_cabac);
        let slice = parse_cabac_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(slice.header.slice_qp, 48);
        assert_eq!(slice.macroblocks.len(), 1);
        let mb = &slice.macroblocks[0];
        // mb_type 3 = I_16x16 DC mode, CBP luma 0 chroma
        // 0 (Table 7-8); mb_qp_delta 0; DC
        // coded_block_flag 0.
        assert_eq!(mb.mb_type, Some(3));
        assert_eq!(
            mb.kind,
            MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(2))
        );
        assert!(!mb.transform_size_8x8);
        assert_eq!(mb.intra_chroma_pred_mode, Some(0));
        assert_eq!(mb.coded_block_pattern, 0);
        assert_eq!(mb.qp_delta, 0);
        assert_eq!(mb.qp, 48);
        assert_eq!(mb.intra16_dc_cbf, Some(false));
        // Both neighbours unavailable: condTermFlagA/B
        // are 1 for an intra macroblock (§9.3.3.1.1.9),
        // so the DC coded_block_flag uses ctx 88.
        assert_eq!(slice.end_bit, 42);
    }

    #[test]
    fn cabac_residual_context_maps() {
        // ctxIdxOffset + ctxIdxBlockCatOffset (Table
        // 9-31) + ctxIdxInc (§9.3.3.1.3), frame and
        // field, every ctxBlockCat.
        assert_eq!(cabac_sig_ctx(0, 14, false), 119);
        assert_eq!(cabac_sig_ctx(1, 13, false), 133);
        assert_eq!(cabac_sig_ctx(2, 15, false), 149);
        assert_eq!(cabac_sig_ctx(3, 2, false), 151);
        assert_eq!(cabac_sig_ctx(3, 3, false), 151, "chroma DC Min(idx, 2)");
        assert_eq!(cabac_sig_ctx(4, 13, false), 165);
        assert_eq!(cabac_sig_ctx(0, 0, true), 277);
        assert_eq!(cabac_sig_ctx(4, 13, true), 337);
        assert_eq!(cabac_last_ctx(0, 0, false), 166);
        assert_eq!(cabac_last_ctx(4, 13, false), 226);
        assert_eq!(cabac_last_ctx(2, 15, true), 338 + 29 + 15);
        // 8x8 Table 9-34 maps, incl. the high scan
        // positions where frame/field diverge.
        assert_eq!(cabac_sig_ctx(5, 0, false), 402);
        assert_eq!(cabac_sig_ctx(5, 42, false), 402 + 14);
        assert_eq!(cabac_sig_ctx(5, 55, false), 402 + 9);
        assert_eq!(cabac_sig_ctx(5, 62, false), 402 + 12);
        assert_eq!(cabac_sig_ctx(5, 37, true), 436 + 11);
        assert_eq!(cabac_sig_ctx(5, 62, true), 436 + 14);
        assert_eq!(cabac_last_ctx(5, 0, false), 417);
        assert_eq!(cabac_last_ctx(5, 16, false), 417 + 2);
        assert_eq!(cabac_last_ctx(5, 62, false), 417 + 8);
        assert_eq!(cabac_last_ctx(5, 62, true), 451 + 8);
        // coeff_abs_level_minus1 eq1/gt1 contexts.
        assert_eq!(cabac_level_ctx(0, 0, 0, 0), 227 + 1);
        assert_eq!(cabac_level_ctx(0, 0, 9, 0), 227 + 4);
        assert_eq!(cabac_level_ctx(0, 0, 9, 1), 227);
        assert_eq!(cabac_level_ctx(0, 1, 0, 0), 227 + 5);
        assert_eq!(cabac_level_ctx(3, 1, 0, 9), 227 + 30 + 8, "cat 3 cap");
        assert_eq!(cabac_level_ctx(5, 0, 0, 0), 426 + 1);
        assert_eq!(cabac_level_ctx(5, 3, 0, 9), 426 + 9);
        // Residual context initialisation pairs at the
        // range boundaries (§9.3.1.1).
        for (ctx, pair) in [
            (88, (-11, 115)),
            (104, (-22, 125)),
            (105, (-7, 93)),
            (165, (12, 72)),
            (166, (24, 0)),
            (226, (2, 97)),
            (227, (-3, 71)),
            (275, (-14, 97)),
            (277, (-6, 93)),
            (337, (12, 70)),
            (338, (15, 6)),
            (398, (19, 66)),
            (402, (-17, 120)),
            (416, (-11, 74)),
            (417, (23, -13)),
            (425, (19, 82)),
            (426, (-3, 75)),
            (435, (-9, 92)),
            (436, (-14, 106)),
            (450, (2, 59)),
            (451, (21, -10)),
            (459, (14, 67)),
        ] {
            assert_eq!(cabac_init_pair(ctx), Some(pair), "ctx {ctx}");
        }
        assert_eq!(cabac_init_pair(276), None, "terminate context");
        // coded_block_flag neighbour cond terms
        // (§9.3.3.1.1.9): unavailable neighbour = 1,
        // available macroblock without the block = 0.
        assert_eq!(cbf_ctx_inc(None, None, true), 3);
        assert_eq!(cbf_ctx_inc(None, None, false), 0, "inter current");
        assert_eq!(cbf_ctx_inc(Some(None), Some(Some(true)), true), 2);
        assert_eq!(cbf_ctx_inc(Some(Some(true)), Some(None), false), 1);
        assert_eq!(cbf_ctx_inc(Some(Some(false)), Some(Some(false)), true), 0);
    }

    #[test]
    fn cabac_i_slice_residual_exact_consumption() {
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_RESIDUAL_MP4);
        assert!(pps.entropy_coding_mode_cabac);
        assert_eq!(pps.transform_8x8_mode, Some(true));
        let slice = parse_cabac_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(slice.header.slice_qp, 25);
        assert_eq!(slice.macroblocks.len(), 48);
        // x264 stats in the fixture note: 17 I_16x16,
        // 5 Intra_8x8, 26 Intra_4x4. FFmpeg
        // `-debug mb_type` I_16x16 positions and
        // `-debug qp` (all QP 25) cross-check the
        // header layer; exact consumption to the final
        // terminate bin cross-checks every residual
        // context.
        let i16_at: Vec<u32> = slice
            .macroblocks
            .iter()
            .filter(|m| {
                matches!(
                    m.kind,
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
                )
            })
            .map(|m| m.addr)
            .collect();
        assert_eq!(
            i16_at,
            vec![9, 10, 12, 21, 25, 26, 27, 35, 36, 38, 39, 40, 43, 44, 45, 46, 47]
        );
        assert_eq!(
            slice
                .macroblocks
                .iter()
                .filter(|m| m.transform_size_8x8)
                .count(),
            5
        );
        assert!(slice.macroblocks.iter().all(|m| m.qp == 25));
        // Nonzero levels by ctxBlockCat: Intra16 DC 60,
        // Intra16 AC 50, luma 4x4 1120, luma 8x8 129,
        // chroma DC 225, chroma AC 1425.
        let (mut dc, mut ac, mut l4, mut l8, mut cdc, mut cac) = (0, 0, 0, 0, 0, 0);
        let (mut max_abs, mut neg, mut gt1) = (0, 0, 0);
        for mb in &slice.macroblocks {
            let mut scan = |b: &CavlcBlock| {
                for &c in &b.coeffs {
                    max_abs = max_abs.max(c.abs());
                    if c < 0 {
                        neg += 1;
                    }
                    if c.abs() > 1 {
                        gt1 += 1;
                    }
                }
            };
            if let Some(b) = &mb.intra16_dc {
                dc += b.total_coeff;
                scan(b);
            }
            for b in mb.luma_blocks.iter().flatten() {
                if matches!(
                    mb.kind,
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
                ) {
                    ac += b.total_coeff;
                } else {
                    l4 += b.total_coeff;
                }
                scan(b);
            }
            for b in mb.luma8x8_blocks.iter().flatten() {
                l8 += b.total_coeff;
                scan(b);
            }
            for b in mb.chroma_dc.iter().flatten() {
                cdc += b.total_coeff;
                scan(b);
            }
            for comp in &mb.chroma_ac {
                for b in comp.iter().flatten() {
                    cac += b.total_coeff;
                    scan(b);
                }
            }
        }
        assert_eq!((dc, ac, l4, l8, cdc, cac), (60, 50, 1120, 129, 225, 1425));
        assert_eq!(slice.nonzero_coeffs(), 3009);
        // Levels above the TU prefix (EG0 suffix) and
        // bypass signs are exercised: max |level| 62,
        // 1466 negative, 2082 with |level| > 1.
        assert_eq!((max_abs, neg, gt1), (62, 1466, 2082));
        assert_eq!(samples[0][0].len(), 2267);
        assert_eq!(slice.end_bit, 18123);
    }

    #[test]
    fn cabac_i_slice_high_fixture_residual_exact() {
        // The pre-existing High testsrc2 fixture: its I
        // slice now parses through the residual layer.
        // FFmpeg `-debug mb_type`: 11 I_16x16 at the
        // positions below; `-debug qp`: QP range
        // 0..=30 (adaptive quantisation).
        let (sps, pps, samples) = fixture_params(HIGH_MP4);
        let slice = parse_cabac_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap();
        assert_eq!(slice.header.slice_qp, 26);
        assert_eq!(slice.macroblocks.len(), 48);
        let i16_at: Vec<u32> = slice
            .macroblocks
            .iter()
            .filter(|m| {
                matches!(
                    m.kind,
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_))
                )
            })
            .map(|m| m.addr)
            .collect();
        assert_eq!(i16_at, vec![7, 9, 10, 19, 24, 27, 36, 38, 44, 45, 46]);
        assert_eq!(
            slice
                .macroblocks
                .iter()
                .filter(|m| m.transform_size_8x8)
                .count(),
            7
        );
        assert_eq!(slice.nonzero_coeffs(), 2956);
        assert_eq!(slice.end_bit, 17675);
    }

    #[test]
    fn cabac_p_slice_exact_consumption() {
        // The 4 P slices of the High CABAC fixture (see
        // the fixture note): exact consumption to each
        // final end_of_slice_flag terminate bin, with
        // mb_type/QP cross-checked against FFmpeg
        // `-debug mb_type` / `-debug qp` and the skip /
        // intra counts against the x264 stats (74/192
        // skipped = 38.5%, 6 intra-in-P).
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_P_MP4);
        assert!(pps.entropy_coding_mode_cabac);
        assert_eq!(pps.transform_8x8_mode, Some(true));
        assert_eq!(samples.len(), 5);
        let expect = [
            // (num_ref, skipped, nonzero, end_bit, nal_len)
            (1, 22, 795, 5090, 638),
            (3, 20, 666, 4935, 618),
            (4, 17, 730, 5137, 644),
            (4, 15, 870, 5870, 735),
        ];
        let (mut kinds, mut subs, mut refs) = ([0u32; 7], [0u32; 4], [0u32; 4]);
        let (mut partitions, mut mvds, mut t8_inter) = (0u32, 0u32, 0u32);
        let (mut max_mvd, mut eg_suffix) = (0i32, 0u32);
        let mut intra_at = Vec::new();
        for (i, &(num_ref, skipped, nonzero, end_bit, nal_len)) in expect.iter().enumerate() {
            let sample = &samples[i + 1];
            let slice = parse_cabac_p_slice(
                &sample[0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, SliceType::P);
            assert_eq!(slice.header.cabac_init_idc, Some(0));
            assert_eq!(slice.header.slice_qp, 28);
            assert_eq!(slice.header.num_ref_idx_l0_active, num_ref);
            assert_eq!(slice.macroblocks.len(), 48, "128x96 = 8x6 macroblocks");
            assert_eq!(slice.skipped_macroblocks(), skipped);
            assert_eq!(slice.nonzero_coeffs(), nonzero);
            assert_eq!(slice.end_bit, end_bit);
            assert_eq!(sample[0].len(), nal_len);
            for (addr, mb) in slice.macroblocks.iter().enumerate() {
                assert_eq!(mb.addr, addr as u32);
                assert_eq!(mb.qp, 28, "FFmpeg -debug qp: all P macroblocks QP 28");
                assert_eq!(mb.qp_delta, 0);
                kinds[match mb.kind {
                    MacroblockKind::Skipped => 0,
                    MacroblockKind::Inter(InterMbKind::L0_16x16) => 1,
                    MacroblockKind::Inter(InterMbKind::L0_16x8) => 2,
                    MacroblockKind::Inter(InterMbKind::L0_8x16) => 3,
                    MacroblockKind::Inter(InterMbKind::L0_8x8) => 4,
                    MacroblockKind::Intra(IntraMbKind::NxN) => 5,
                    MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(_)) => 6,
                    other => panic!("unexpected kind {other:?}"),
                }] += 1;
                if mb.kind == MacroblockKind::Skipped {
                    assert_eq!(mb.mb_type, None);
                    assert!(mb.partitions.is_empty());
                    assert_eq!(mb.coded_block_pattern, 0);
                }
                if matches!(mb.kind, MacroblockKind::Intra(_)) {
                    intra_at.push((i + 1, mb.addr, mb.mb_type));
                }
                if matches!(mb.kind, MacroblockKind::Inter(_)) && mb.transform_size_8x8 {
                    t8_inter += 1;
                }
                for part in &mb.partitions {
                    partitions += 1;
                    assert!(part.ref_idx_l0 < num_ref);
                    refs[part.ref_idx_l0 as usize] += 1;
                    if let Some(sub) = part.sub_mb_type {
                        subs[sub as usize] += 1;
                    }
                    for &(x, y) in &part.mvd_l0 {
                        mvds += 1;
                        max_mvd = max_mvd.max(x.abs()).max(y.abs());
                        eg_suffix += u32::from(x.abs() >= 9) + u32::from(y.abs() >= 9);
                    }
                }
            }
        }
        // Skipped / 16x16 / 16x8 / 8x16 / P_8x8 / I_NxN /
        // I_16x16 over the 192 P macroblocks.
        assert_eq!(kinds, [74, 41, 16, 6, 49, 4, 2]);
        // FFmpeg `-debug mb_type` intra positions
        // (sample, addr, mb_type): I_NxN at P mb_type 5,
        // I_16x16 at 6/7.
        assert_eq!(
            intra_at,
            vec![
                (1, 14, Some(5)),
                (2, 23, Some(6)),
                (2, 34, Some(5)),
                (3, 34, Some(7)),
                (4, 9, Some(5)),
                (4, 10, Some(5)),
            ]
        );
        // All four sub_mb_types, ref_idx_l0 0..=3 (the
        // x264 ref distribution is area-weighted, hence
        // close but not identical), 15 inter
        // 8x8-transform macroblocks, and mvd_l0 values
        // through the EG3 suffix (|mvd| >= 9).
        assert_eq!(subs, [124, 33, 18, 21]);
        assert_eq!(refs, [204, 43, 27, 7]);
        assert_eq!((partitions, mvds, t8_inter), (281, 395, 15));
        assert_eq!((max_mvd, eg_suffix), (48, 124));
    }

    #[test]
    fn cabac_p_context_init_and_neighbour_conds() {
        // P-slice cabac_init_idc 0 pairs at the range
        // boundaries (§9.3.1.1); contexts 60..=69 share
        // the I pairs, field/B contexts are absent.
        for (ctx, pair) in [
            (11, (23, 33)),
            (13, (21, 0)),
            (14, (1, 9)),
            (20, (1, 62)),
            (23, (17, 50)),
            (40, (-3, 69)),
            (53, (0, 88)),
            (54, (-7, 67)),
            (59, (1, 58)),
            (60, (0, 41)),
            (69, (3, 62)),
            (73, (-27, 126)),
            (84, (-29, 127)),
            (85, (-7, 92)),
            (104, (-8, 88)),
            (105, (-2, 85)),
            (165, (9, 69)),
            (166, (11, 28)),
            (226, (-9, 108)),
            (227, (-6, 76)),
            (275, (-8, 85)),
            (399, (12, 40)),
            (401, (14, 59)),
            (402, (-4, 79)),
            (435, (-8, 76)),
        ] {
            assert_eq!(cabac_init_pair_p(ctx, 0), Some(pair), "ctx {ctx}");
        }
        for ctx in [3, 24, 70, 276, 277, 436] {
            assert_eq!(cabac_init_pair_p(ctx, 0), None, "ctx {ctx}");
        }
        // The §9.3.1.1 formula at the fixture slice QP.
        assert_eq!(cabac_context_init_p(11, 28, 0), Some((9, 1)));
        assert_eq!(cabac_context_init_p(14, 28, 0), Some((53, 0)));
        // ref_idx_l0 cond (§9.3.3.1.1.6): only an
        // available inter neighbour with ref > 0 counts.
        let r = |ref_idx: Option<u32>| Some(CabacNeighbourPart { ref_idx, mvd: None });
        assert_eq!(cabac_ref_cond(None, None), 0);
        assert_eq!(cabac_ref_cond(r(Some(0)), r(Some(2))), 2);
        assert_eq!(cabac_ref_cond(r(Some(1)), r(Some(0))), 1);
        assert_eq!(cabac_ref_cond(r(Some(3)), r(Some(1))), 3);
        assert_eq!(cabac_ref_cond(r(None), r(Some(1))), 2, "not decoded");
        // mvd_l0 cond (§9.3.3.1.1.7): absolute-component
        // sum thresholds 3 and 32, per component.
        let n = |x: i32, y: i32| {
            Some(CabacNeighbourPart {
                ref_idx: Some(0),
                mvd: Some((x, y)),
            })
        };
        assert_eq!(cabac_mvd_cond(None, n(2, 40), 0), 0);
        assert_eq!(cabac_mvd_cond(n(1, 0), n(-2, 0), 0), 1, "sum 3");
        assert_eq!(cabac_mvd_cond(n(16, 0), n(-16, 0), 0), 1, "sum 32");
        assert_eq!(cabac_mvd_cond(n(16, 0), n(-17, 0), 0), 2, "sum 33");
        assert_eq!(cabac_mvd_cond(n(0, 20), n(0, -13), 1), 2);
        assert_eq!(cabac_mvd_cond(r(Some(0)), None, 0), 0, "not decoded");
    }

    #[test]
    fn cabac_b_slice_exact_consumption() {
        // Six B slices (decode-order samples 2, 3, 4, 6,
        // 7, 8; cabac_init_idc 0) consumed exactly to
        // the final end_of_slice_flag terminate bin:
        // (sample, slice QP, refs L0/L1, end_bit,
        // NAL length, B_Skip, B_Direct_16x16, nonzero
        // coefficients, 8x8-transform macroblocks,
        // partitions, mvd_l0 count, mvd_l1 count).
        // Cross-checks: FFmpeg `-debug qp` shows every
        // B macroblock at its slice QP (29/30);
        // `-debug mb_type` intra positions match
        // (sample 2 addr 19, sample 3 addr 14/37,
        // sample 8 addr 34 I_16x16 and 37, all other
        // intra I_NxN); x264 stats skip 42.0% of 288
        // macroblocks = 121 B_Skip, direct 4.9% = the
        // 2 B_Direct_16x16 plus 48 B_Direct_8x8
        // sub-partitions (12 macroblock equivalents),
        // intra-in-B 1.7% = 5 macroblocks.
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_B_MP4);
        assert_eq!(samples.len(), 9);
        let expected = [
            (
                2usize,
                29,
                (1, 1),
                4801usize,
                602usize,
                19u32,
                0usize,
                692u32,
                7usize,
                60usize,
                30usize,
                26usize,
            ),
            (3, 30, (1, 2), 3713, 466, 24, 2, 569, 4, 51, 22, 22),
            (4, 30, (2, 1), 3293, 413, 17, 0, 491, 1, 51, 28, 27),
            (6, 29, (3, 1), 4799, 601, 18, 0, 723, 3, 57, 24, 32),
            (7, 30, (1, 2), 3231, 405, 23, 0, 494, 5, 48, 23, 28),
            (8, 30, (2, 1), 3348, 420, 20, 0, 515, 2, 54, 17, 31),
        ];
        let mut intra_positions = Vec::new();
        let (mut modes, mut subs) = ([0usize; 4], [0usize; 13]);
        let (mut ref0_nonzero, mut ref1_nonzero, mut max_mvd, mut eg3) = (0, 0, 0, 0);
        for &(si, qp, refs, end_bit, nal_len, skipped, direct, nonzero, t8, parts, mvd0, mvd1) in
            &expected
        {
            let nal = &samples[si][0];
            let slice =
                parse_cabac_b_slice(nal, std::slice::from_ref(&sps), std::slice::from_ref(&pps))
                    .unwrap();
            assert_eq!(slice.header.slice_type, SliceType::B);
            assert_eq!(slice.header.cabac_init_idc, Some(0));
            assert_eq!(slice.header.slice_qp, qp, "sample {si}");
            assert_eq!(
                (
                    slice.header.num_ref_idx_l0_active,
                    slice.header.num_ref_idx_l1_active
                ),
                refs,
                "sample {si}"
            );
            assert_eq!(slice.macroblocks.len(), 48, "sample {si}");
            assert_eq!(slice.end_bit, end_bit, "sample {si}");
            assert_eq!(nal.len(), nal_len, "sample {si}");
            assert_eq!(slice.skipped_macroblocks(), skipped, "sample {si}");
            assert_eq!(
                slice
                    .macroblocks
                    .iter()
                    .filter(|m| m.mb_type == Some(0))
                    .count(),
                direct,
                "sample {si}"
            );
            assert_eq!(slice.nonzero_coeffs(), nonzero, "sample {si}");
            assert_eq!(
                slice
                    .macroblocks
                    .iter()
                    .filter(|m| m.transform_size_8x8)
                    .count(),
                t8,
                "sample {si}"
            );
            assert!(slice.macroblocks.iter().all(|m| m.qp == qp), "sample {si}");
            let mut counts = (0usize, 0usize, 0usize);
            for m in &slice.macroblocks {
                if matches!(m.kind, MacroblockKind::Intra(_)) {
                    intra_positions.push((si, m.addr, m.mb_type));
                }
                for part in &m.partitions {
                    counts.0 += 1;
                    counts.1 += part.mvd_l0.len();
                    counts.2 += part.mvd_l1.len();
                    modes[match part.pred_mode {
                        MbPredMode::Direct => 0,
                        MbPredMode::L0 => 1,
                        MbPredMode::L1 => 2,
                        MbPredMode::Bi => 3,
                    }] += 1;
                    if let Some(sub) = part.sub_mb_type {
                        subs[sub as usize] += 1;
                        assert_eq!(part.pred_mode, b_sub_pred_mode(sub));
                    }
                    if part.pred_mode.uses_list(0) && part.ref_idx_l0 > 0 {
                        ref0_nonzero += 1;
                    }
                    if part.ref_idx_l1.is_some_and(|r| r > 0) {
                        ref1_nonzero += 1;
                    }
                    // Direct partitions carry no
                    // ref/mvd syntax; a partition's
                    // mvd lists follow its mode.
                    assert_eq!(part.mvd_l0.is_empty(), !part.pred_mode.uses_list(0));
                    assert_eq!(part.mvd_l1.is_empty(), !part.pred_mode.uses_list(1));
                    assert_eq!(part.ref_idx_l1.is_some(), part.pred_mode.uses_list(1));
                    for &(x, y) in part.mvd_l0.iter().chain(&part.mvd_l1) {
                        max_mvd = max_mvd.max(x.abs()).max(y.abs());
                        if x.abs() >= 9 || y.abs() >= 9 {
                            eg3 += 1;
                        }
                    }
                }
            }
            assert_eq!(counts, (parts, mvd0, mvd1), "sample {si}");
        }
        assert_eq!(
            intra_positions,
            [
                (2, 19, Some(23)),
                (3, 14, Some(23)),
                (3, 37, Some(23)),
                (8, 34, Some(25)),
                (8, 37, Some(23)),
            ]
        );
        // Partition prediction modes over the six
        // slices: direct / L0 / L1 / Bi.
        assert_eq!(modes, [50, 105, 127, 39]);
        // B sub_mb_types present: direct/L0/L1/Bi 8x8
        // only — libx264 does not emit the 8x4/4x8/4x4
        // B sub-partitions (4..=12) in this fixture,
        // so that binarization path is implemented
        // from Table 9-38 but not fixture-exercised.
        assert_eq!(subs[..4], [48, 36, 42, 6]);
        assert!(subs[4..].iter().all(|&n| n == 0));
        assert_eq!((ref0_nonzero, ref1_nonzero), (19, 5));
        assert_eq!((max_mvd, eg3), (88, 96));
        // The I/P entry points refuse a B slice by
        // name, and the B entry point refuses I/P.
        for parse in [
            parse_cabac_i_slice as fn(&[u8], &[Sps], &[Pps]) -> DecodeResult<CabacSlice>,
            parse_cabac_p_slice,
        ] {
            let err = parse(
                &samples[2][0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap_err();
            assert!(format!("{err}").contains("CABAC B slice"), "{err}");
        }
        for (si, name) in [(0, "CABAC I slice"), (1, "CABAC P slice")] {
            let err = parse_cabac_b_slice(
                &samples[si][0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap_err();
            assert!(format!("{err}").contains(name), "{err}");
        }
    }

    #[test]
    fn cabac_b_context_init() {
        // B-slice Table 9-14 pairs (ctx 24..=39) at
        // the range boundaries for each
        // cabac_init_idc, the shared P pairs from 40
        // up, and no pair for P-only or field
        // contexts.
        for (idc, pairs) in [
            (
                0,
                [
                    (24, (18, 64)),
                    (26, (29, 0)),
                    (27, (26, 67)),
                    (30, (-46, 127)),
                    (32, (1, 67)),
                    (36, (-6, 86)),
                    (39, (9, 45)),
                ],
            ),
            (
                1,
                [
                    (24, (26, 34)),
                    (26, (40, 0)),
                    (27, (57, 2)),
                    (30, (-45, 127)),
                    (32, (-4, 76)),
                    (36, (6, 69)),
                    (39, (8, 43)),
                ],
            ),
            (
                2,
                [
                    (24, (20, 40)),
                    (26, (29, 0)),
                    (27, (54, 0)),
                    (30, (-32, 127)),
                    (32, (-2, 74)),
                    (36, (-6, 93)),
                    (39, (4, 55)),
                ],
            ),
        ] {
            for (ctx, pair) in pairs {
                assert_eq!(
                    cabac_init_pair_b(ctx, idc),
                    Some(pair),
                    "idc {idc} ctx {ctx}"
                );
            }
            for ctx in [40, 54, 60, 73, 105, 227, 399, 435] {
                assert_eq!(
                    cabac_init_pair_b(ctx, idc),
                    cabac_init_pair_p(ctx, idc),
                    "shared idc {idc} ctx {ctx}"
                );
            }
            for ctx in [3, 11, 23, 70, 276, 436] {
                assert_eq!(cabac_init_pair_b(ctx, idc), None, "idc {idc} ctx {ctx}");
            }
        }
        // The §9.3.1.1 formula at a fixture slice QP.
        assert_eq!(cabac_context_init_b(24, 29, 0), Some((32, 1)));
    }

    #[test]
    fn cabac_b_slice_corrupt_inputs_refuse_not_panic() {
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_B_MP4);
        for sample in [&samples[2], &samples[3], &samples[6]] {
            let nal = &sample[0];
            for cut in 0..nal.len() {
                let _ = parse_cabac_b_slice(
                    &nal[..cut],
                    std::slice::from_ref(&sps),
                    std::slice::from_ref(&pps),
                );
            }
            for pos in 1..nal.len() {
                for mask in [0x01u8, 0x80, 0xff] {
                    let mut mutated = nal.clone();
                    mutated[pos] ^= mask;
                    let _ = parse_cabac_b_slice(
                        &mutated,
                        std::slice::from_ref(&sps),
                        std::slice::from_ref(&pps),
                    );
                }
            }
        }
    }

    #[test]
    fn cabac_p_context_init_idc12() {
        // P-slice cabac_init_idc 1/2 pairs at the range
        // boundaries (§9.3.1.1 idc 1/2 columns),
        // including the idc 1 (0, 0) entries at
        // ctx 179/193.
        for (idc, pairs) in [
            (
                1,
                [
                    (11, (22, 25)),
                    (14, (-2, 9)),
                    (23, (10, 54)),
                    (40, (-2, 69)),
                    (53, (-5, 95)),
                    (54, (-1, 66)),
                    (59, (0, 61)),
                    (73, (-39, 127)),
                    (84, (-36, 127)),
                    (85, (0, 80)),
                    (104, (-9, 88)),
                    (105, (-13, 103)),
                    (165, (0, 89)),
                    (166, (4, 45)),
                    (179, (0, 0)),
                    (193, (0, 0)),
                    (226, (-10, 116)),
                    (227, (-23, 112)),
                    (275, (-4, 78)),
                    (399, (25, 32)),
                    (401, (21, 54)),
                    (402, (-5, 85)),
                    (435, (-7, 82)),
                ],
            ),
            (
                2,
                [
                    (11, (29, 16)),
                    (14, (-10, 51)),
                    (23, (14, 57)),
                    (40, (-11, 89)),
                    (53, (-1, 101)),
                    (54, (3, 55)),
                    (59, (1, 60)),
                    (73, (-36, 127)),
                    (84, (-37, 127)),
                    (85, (11, 80)),
                    (104, (-13, 98)),
                    (105, (-4, 86)),
                    (165, (-22, 127)),
                    (166, (4, 39)),
                    (179, (2, 58)),
                    (193, (20, 33)),
                    (226, (-24, 127)),
                    (227, (-24, 115)),
                    (275, (-10, 87)),
                    (399, (21, 33)),
                    (401, (17, 61)),
                    (402, (-3, 78)),
                    (435, (-10, 79)),
                ],
            ),
        ] {
            for (ctx, pair) in pairs {
                assert_eq!(
                    cabac_init_pair_p(ctx, idc),
                    Some(pair),
                    "idc {idc} ctx {ctx}"
                );
            }
        }
        // The idc 1/2 tables cover exactly the idc 0
        // ranges (273 contexts), contexts 60..=69 are
        // idc-independent, and field/B contexts stay
        // absent for every idc.
        let ranges = [
            (11, 23),
            (40, 59),
            (73, 104),
            (105, 135),
            (136, 165),
            (166, 196),
            (197, 226),
            (227, 251),
            (252, 275),
            (399, 435),
        ];
        let mut total = 0;
        for (lo, hi) in ranges {
            for ctx in lo..=hi {
                total += 1;
                for idc in 0..=2 {
                    assert!(cabac_init_pair_p(ctx, idc).is_some(), "idc {idc} ctx {ctx}");
                }
            }
        }
        assert_eq!(total, 273);
        for ctx in 60..=69 {
            assert_eq!(cabac_init_pair_p(ctx, 1), cabac_init_pair_p(ctx, 0));
            assert_eq!(cabac_init_pair_p(ctx, 2), cabac_init_pair_p(ctx, 0));
        }
        for ctx in [3, 24, 70, 276, 277, 436] {
            for idc in 0..=2 {
                assert_eq!(cabac_init_pair_p(ctx, idc), None, "idc {idc} ctx {ctx}");
            }
        }
        // Selection actually differs by idc where the
        // tables differ.
        assert_ne!(cabac_init_pair_p(11, 1), cabac_init_pair_p(11, 2));
        assert_ne!(cabac_init_pair_p(11, 1), cabac_init_pair_p(11, 0));
        // The §9.3.1.1 formula at the fixture slice QP,
        // including the idc 1 (0, 0) contexts, which
        // initialise to preCtxState 1 at every QP.
        assert_eq!(cabac_context_init_p(11, 28, 1), Some((0, 0)));
        assert_eq!(cabac_context_init_p(11, 28, 2), Some((2, 1)));
        assert_eq!(cabac_context_init_p(14, 28, 1), Some((58, 0)));
        assert_eq!(cabac_context_init_p(14, 28, 2), Some((30, 0)));
        assert_eq!(cabac_context_init_p(73, 28, 1), Some((5, 0)));
        assert_eq!(cabac_context_init_p(73, 28, 2), Some((0, 1)));
        for qp in [0, 28, 51] {
            assert_eq!(cabac_context_init_p(179, qp, 1), Some((62, 0)));
            assert_eq!(cabac_context_init_p(193, qp, 1), Some((62, 0)));
        }
    }

    #[test]
    fn cabac_p_slice_idc12_exact_consumption() {
        // The synthetic cabac_init_idc 1/2 fixture (see
        // the fixture note): both P slices parse exactly
        // to their final end_of_slice_flag terminate bin
        // under the idc 1/2 context initialisation, with
        // the designed macroblock layer recovered.
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_P_IDC12_MP4);
        assert_eq!(samples.len(), 3);
        // (cabac_init_idc, num_ref, end_bit, nal_len)
        let expect = [(1, 1, 640, 82), (2, 2, 634, 81)];
        for (i, &(idc, num_ref, end_bit, nal_len)) in expect.iter().enumerate() {
            let sample = &samples[i + 1];
            let slice = parse_cabac_p_slice(
                &sample[0],
                std::slice::from_ref(&sps),
                std::slice::from_ref(&pps),
            )
            .unwrap();
            assert_eq!(slice.header.slice_type, SliceType::P);
            assert_eq!(slice.header.cabac_init_idc, Some(idc));
            assert_eq!(slice.header.slice_qp, 28);
            assert_eq!(slice.header.num_ref_idx_l0_active, num_ref);
            assert_eq!(slice.macroblocks.len(), 48);
            assert_eq!(slice.skipped_macroblocks(), 38);
            assert_eq!(slice.nonzero_coeffs(), 32);
            assert_eq!(slice.end_bit, end_bit);
            assert_eq!(sample[0].len(), nal_len);
            let mb = |addr: usize| &slice.macroblocks[addr];
            assert_eq!(mb(0).kind, MacroblockKind::Inter(InterMbKind::L0_16x16));
            assert_eq!(mb(2).kind, MacroblockKind::Inter(InterMbKind::L0_16x8));
            assert_eq!(mb(2).coded_block_pattern, 1);
            assert_eq!(mb(3).kind, MacroblockKind::Inter(InterMbKind::L0_8x16));
            assert_eq!(mb(3).coded_block_pattern, 32, "chroma CBP 2");
            assert_eq!(mb(4).kind, MacroblockKind::Inter(InterMbKind::L0_8x8));
            let subs: Vec<Option<u32>> = mb(4).partitions.iter().map(|p| p.sub_mb_type).collect();
            assert_eq!(subs, vec![Some(0), Some(1), Some(2), Some(3)]);
            assert_eq!(mb(4).partitions[0].mvd_l0, vec![(12, -9)]);
            assert_eq!(
                mb(4).partitions[3].mvd_l0,
                vec![(1, 1), (0, 0), (0, 0), (-20, 17)]
            );
            assert_eq!(mb(5).kind, MacroblockKind::Inter(InterMbKind::L0_16x16));
            assert!(mb(5).transform_size_8x8);
            assert_eq!(mb(5).coded_block_pattern, 31);
            assert_eq!(mb(6).kind, MacroblockKind::Intra(IntraMbKind::NxN));
            assert_eq!(mb(6).mb_type, Some(5));
            assert_eq!(mb(6).coded_block_pattern, 8);
            assert_eq!(
                mb(7).kind,
                MacroblockKind::Intra(IntraMbKind::SixteenBySixteen(2))
            );
            assert_eq!(mb(7).mb_type, Some(28));
            assert_eq!(mb(7).coded_block_pattern, 47);
            // ref_idx_l0 syntax only in the two-reference
            // idc 2 slice, where macroblock 8 uses ref 1.
            assert_eq!(mb(8).partitions[0].ref_idx_l0, u32::from(idc == 2));
            // The mb_qp_delta +2 / -2 pair.
            assert_eq!((mb(16).qp_delta, mb(16).qp), (2, 30));
            assert_eq!((mb(17).qp_delta, mb(17).qp), (-2, 28));
            for (addr, m) in slice.macroblocks.iter().enumerate() {
                assert_eq!(m.addr, addr as u32);
                if addr != 16 {
                    assert_eq!(m.qp, 28, "addr {addr}");
                }
            }
        }
    }

    #[test]
    fn cabac_i_slice_wrong_modes_refuse_by_name() {
        // A CABAC B slice is named, not misparsed as I
        // or P (it has its own entry point); SP/SI
        // CABAC remains Unsupported.
        let (sps, pps, samples) = fixture_params(HIGH_MP4);
        let err = parse_cabac_i_slice(
            &samples[2][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC B slice"), "{err}");
        let err = parse_cabac_p_slice(
            &samples[2][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC B slice"), "{err}");
        // I and P entry points refuse each other's slices
        // by name.
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_P_MP4);
        let err = parse_cabac_p_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC I slice"), "{err}");
        let err = parse_cabac_i_slice(
            &samples[1][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CABAC P slice"), "{err}");
        // A CAVLC slice points at the CAVLC entry point.
        let (sps, pps, samples) = fixture_params(BASE_MP4);
        let err = parse_cabac_i_slice(
            &samples[0][0],
            std::slice::from_ref(&sps),
            std::slice::from_ref(&pps),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("CAVLC"), "{err}");
    }

    #[test]
    fn cabac_i_slice_corrupt_inputs_refuse_not_panic() {
        for fixture in [
            HIGH_CABAC_GRAY_MP4,
            MAIN_CABAC_I16_GRAY_MP4,
            HIGH_CABAC_RESIDUAL_MP4,
        ] {
            let (sps, pps, samples) = fixture_params(fixture);
            let nal = &samples[0][0];
            for cut in 0..nal.len() {
                let _ = parse_cabac_i_slice(
                    &nal[..cut],
                    std::slice::from_ref(&sps),
                    std::slice::from_ref(&pps),
                );
            }
            for pos in 1..nal.len() {
                for mask in [0x01u8, 0x80, 0xff] {
                    let mut mutated = nal.clone();
                    mutated[pos] ^= mask;
                    let _ = parse_cabac_i_slice(
                        &mutated,
                        std::slice::from_ref(&sps),
                        std::slice::from_ref(&pps),
                    );
                }
            }
        }
    }

    #[test]
    fn cabac_p_slice_corrupt_inputs_refuse_not_panic() {
        let (sps, pps, samples) = fixture_params(HIGH_CABAC_P_MP4);
        for sample in &samples[1..] {
            let nal = &sample[0];
            for cut in 0..nal.len() {
                let _ = parse_cabac_p_slice(
                    &nal[..cut],
                    std::slice::from_ref(&sps),
                    std::slice::from_ref(&pps),
                );
            }
            for pos in 1..nal.len() {
                for mask in [0x01u8, 0x80, 0xff] {
                    let mut mutated = nal.clone();
                    mutated[pos] ^= mask;
                    let _ = parse_cabac_p_slice(
                        &mutated,
                        std::slice::from_ref(&sps),
                        std::slice::from_ref(&pps),
                    );
                }
            }
        }
    }

    #[test]
    fn corrupt_inputs_refuse_not_panic() {
        assert!(parse_sps(&[]).is_err());
        assert!(parse_sps(&[0x67]).is_err());
        assert!(parse_sps(&[0xe7, 100, 0, 10]).is_err(), "forbidden bit");
        assert!(parse_pps(&[0x68, 0xff], None).is_err());
        assert!(parse_avcc(&[2, 100, 0, 10, 0xff, 0xe1, 0]).is_err());
        assert!(split_length_prefixed(&[0, 0, 0, 9, 0x65], 4).is_err());
        assert!(split_length_prefixed(&[0x65], 3).is_err());
        assert!(split_annex_b(&[1, 2, 3]).is_empty());
        // Every truncation + strided mutation of the Annex B
        // stream: parse must return, never panic.
        for cut in 0..HIGH_ANNEXB.len() {
            let _ = parse_annex_b_access_units(&HIGH_ANNEXB[..cut]);
        }
        let mut mutated = HIGH_ANNEXB.to_vec();
        for i in (0..mutated.len()).step_by(37) {
            mutated[i] ^= 0xff;
            let _ = parse_annex_b_access_units(&mutated);
            mutated[i] ^= 0xff;
        }
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    fn nal(bits: &[bool]) -> Vec<u8> {
        let mut out = vec![0x67u8];
        let mut cur = 0u8;
        let mut n = 0;
        for &b in bits {
            cur = (cur << 1) | b as u8;
            n += 1;
            if n == 8 {
                out.push(cur);
                cur = 0;
                n = 0;
            }
        }
        // rbsp stop bit + align
        cur = (cur << 1) | 1;
        n += 1;
        if n == 8 {
            out.push(cur);
        } else {
            out.push(cur << (8 - n));
        }
        out
    }
    fn push(v: &mut Vec<bool>, val: u32, n: u32) {
        for i in (0..n).rev() {
            v.push((val >> i) & 1 == 1);
        }
    }
    fn ue(v: &mut Vec<bool>, val: u32) {
        let code = val + 1;
        let zeros = 31 - code.leading_zeros();
        for _ in 0..zeros {
            v.push(false);
        }
        push(v, code, zeros + 1);
    }
    fn ue_huge(v: &mut Vec<bool>) {
        for _ in 0..31 {
            v.push(false);
        }
        for _ in 0..32 {
            v.push(true);
        }
    }
    #[test]
    fn proof34_sps_huge_bit_depth_ue_rejected_not_panic() {
        let mut b = Vec::new();
        push(&mut b, 100, 8);
        push(&mut b, 0, 8);
        push(&mut b, 40, 8);
        ue(&mut b, 0);
        ue(&mut b, 1);
        ue_huge(&mut b);
        assert!(parse_sps(&nal(&b)).is_err());
    }
    #[test]
    fn proof34_sps_huge_crop_ue_rejected_not_panic() {
        let mut b = Vec::new();
        push(&mut b, 66, 8);
        push(&mut b, 0, 8);
        push(&mut b, 40, 8);
        ue(&mut b, 0);
        ue(&mut b, 0);
        ue(&mut b, 2);
        ue(&mut b, 1);
        b.push(false);
        ue(&mut b, 79);
        ue(&mut b, 44);
        b.push(true);
        b.push(true);
        b.push(true);
        ue_huge(&mut b);
        ue_huge(&mut b);
        ue_huge(&mut b);
        ue_huge(&mut b);
        b.push(false);
        assert!(parse_sps(&nal(&b)).is_err());
    }
}
