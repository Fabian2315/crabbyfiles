//! FLAC decoder (RFC 9639), pure Rust, no external crates.
//!
//! Decodes native FLAC: STREAMINFO/SEEKTABLE metadata, frame
//! headers with CRC-8, constant/verbatim/fixed/LPC subframes,
//! Rice-coded residuals (incl. escape partitions), wasted bits,
//! left/right/mid-side decorrelation, and CRC-16 frame checks.
//!
//! The file image is held in memory so seek is a frame jump
//! (seektable when present, otherwise decode-forward from the
//! nearest known frame). Position is counted in decoded frames.

use crate::decoder::{AudioFormat, DecodeError, DecodeResult, Decoder};

#[derive(Clone, Copy, Debug)]
struct SeekPoint {
    sample: u64,
    offset: u64, // relative to first frame byte
    #[allow(dead_code)]
    frame_samples: u16,
}

pub struct FlacDecoder {
    data: Vec<u8>,
    frames_start: usize,
    format: AudioFormat,
    bits_per_sample: u32,
    total_samples: Option<u64>,
    seek_table: Vec<SeekPoint>,
    /// Byte offset of the next frame to decode.
    cursor: usize,
    /// Sample index of the next frame's first sample.
    position: u64,
    /// Decoded-but-unconsumed interleaved samples.
    pending: Vec<f32>,
    pending_pos: usize,
    eof: bool,
    /// Blocking strategy of the first frame decoded; a stream
    /// is fixed- or variable-blocking throughout, never mixed.
    blocking: Option<bool>,
    /// Fixed-blocking: frame number the next frame must carry.
    /// `None` at stream start and after a seek jump, where the
    /// landed frame is anchored against `position` instead.
    expected_frame: Option<u64>,
    /// Fixed-blocking: the stream's block size (a shorter
    /// frame is legal only as the final frame).
    fixed_block_size: Option<usize>,
    /// A short fixed-blocking frame was decoded; any further
    /// frame proves it was not final.
    short_frame_seen: bool,
}

struct BitReader<'a> {
    data: &'a [u8],
    byte: usize,
    bit: u32, // bits already consumed in current byte (0..8)
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            byte: start,
            bit: 0,
        }
    }
    fn bits(&mut self, n: u32) -> DecodeResult<u64> {
        let mut v: u64 = 0;
        let mut need = n;
        while need > 0 {
            let byte = *self
                .data
                .get(self.byte)
                .ok_or_else(|| DecodeError::Invalid("FLAC frame truncated".into()))?;
            let avail = 8 - self.bit;
            let take = avail.min(need);
            let shift = avail - take;
            let chunk = ((byte >> shift) & ((1u16 << take) - 1) as u8) as u64;
            v = (v << take) | chunk;
            self.bit += take;
            if self.bit == 8 {
                self.bit = 0;
                self.byte += 1;
            }
            need -= take;
        }
        Ok(v)
    }
    fn signed(&mut self, n: u32) -> DecodeResult<i64> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.bits(n)? as i64;
        let sign_bit = 1i64 << (n - 1);
        Ok(if v & sign_bit != 0 {
            v - (1i64 << n)
        } else {
            v
        })
    }
    /// Unary: count zero bits up to and including the terminating 1.
    fn unary(&mut self) -> DecodeResult<u64> {
        let mut count: u64 = 0;
        // Fast path: whole zero bytes while byte-aligned.
        if self.bit == 0 {
            while self.data.get(self.byte) == Some(&0) {
                self.byte += 1;
                count += 8;
                if count > 1_000_000 {
                    return Err(DecodeError::Invalid("FLAC Rice quotient runaway".into()));
                }
            }
        }
        loop {
            if self.bits(1)? == 1 {
                return Ok(count);
            }
            count += 1;
            if count > 1_000_000 {
                return Err(DecodeError::Invalid("FLAC Rice quotient runaway".into()));
            }
        }
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.byte += 1;
        }
    }
    fn byte_pos(&self) -> usize {
        self.byte + if self.bit > 0 { 1 } else { 0 }
    }
}

fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x8005
            } else {
                crc << 1
            };
        }
    }
    crc
}

const BLOCK_SIZES: [u32; 16] = [
    0, 192, 576, 1152, 2304, 4608, 0, 0, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768,
];
const SAMPLE_RATES: [u32; 12] = [
    0, 88200, 176400, 192000, 8000, 16000, 22050, 24000, 32000, 44100, 48000, 96000,
];

struct FrameHeader {
    block_size: usize,
    sample_rate: u32,
    channel_assignment: u32,
    bits_per_sample: u32,
    /// Coded frame/sample number (meaning depends on blocking).
    coded_number: u64,
    variable_blocking: bool,
    header_len: usize,
}

impl FlacDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        if !data.starts_with(b"fLaC") {
            return Err(DecodeError::Invalid("not a FLAC stream".into()));
        }
        let mut pos = 4usize;
        let mut streaminfo: Option<(AudioFormat, u32, Option<u64>)> = None;
        let mut seek_table = Vec::new();
        let mut saw_seek_table = false;
        let mut block_count = 0usize;
        loop {
            block_count += 1;
            if block_count > 10_000 {
                return Err(DecodeError::Invalid(
                    "FLAC has too many metadata blocks".into(),
                ));
            }
            let header = *data
                .get(pos)
                .ok_or_else(|| DecodeError::Invalid("FLAC metadata truncated".into()))?;
            let last = header & 0x80 != 0;
            let block_type = header & 0x7F;
            let len = ((data.get(pos + 1).copied().unwrap_or(0) as usize) << 16)
                | ((data.get(pos + 2).copied().unwrap_or(0) as usize) << 8)
                | (data.get(pos + 3).copied().unwrap_or(0) as usize);
            let body_start = pos + 4;
            let body = data
                .get(body_start..body_start + len)
                .ok_or_else(|| DecodeError::Invalid("FLAC metadata block truncated".into()))?;
            match block_type {
                0 => {
                    if streaminfo.is_some() {
                        return Err(DecodeError::Invalid("FLAC has duplicate STREAMINFO".into()));
                    }
                    if block_count != 1 {
                        return Err(DecodeError::Invalid(
                            "FLAC STREAMINFO is not the first metadata block".into(),
                        ));
                    }
                    if body.len() != 34 {
                        return Err(DecodeError::Invalid(
                            "FLAC STREAMINFO is not 34 bytes".into(),
                        ));
                    }
                    let rate = ((body[10] as u32) << 12)
                        | ((body[11] as u32) << 4)
                        | ((body[12] as u32) >> 4);
                    let channels = (((body[12] >> 1) & 0x07) + 1) as u16;
                    let bps = ((((body[12] & 1) as u32) << 4) | ((body[13] as u32) >> 4)) + 1;
                    let total = (((body[13] & 0x0F) as u64) << 32)
                        | ((body[14] as u64) << 24)
                        | ((body[15] as u64) << 16)
                        | ((body[16] as u64) << 8)
                        | (body[17] as u64);
                    if !(1_000..=768_000).contains(&rate) {
                        return Err(DecodeError::Invalid(format!(
                            "FLAC sample rate {rate} Hz out of range"
                        )));
                    }
                    if !(4..=32).contains(&bps) {
                        return Err(DecodeError::Invalid(format!(
                            "FLAC bits per sample {bps} out of range"
                        )));
                    }
                    streaminfo = Some((
                        AudioFormat {
                            sample_rate: rate,
                            channels,
                        },
                        bps,
                        if total > 0 { Some(total) } else { None },
                    ));
                }
                3 => {
                    // At most one SEEKTABLE, of whole 18-byte
                    // points: a ragged tail or a second table
                    // is corrupt metadata, not points to drop
                    // silently. Sorting once after the metadata
                    // loop also keeps many planted tables from
                    // re-sorting the accumulated points each time.
                    if saw_seek_table {
                        return Err(DecodeError::Invalid("FLAC has duplicate SEEKTABLE".into()));
                    }
                    saw_seek_table = true;
                    if body.len() % 18 != 0 {
                        return Err(DecodeError::Invalid(
                            "FLAC SEEKTABLE is not a multiple of 18 bytes".into(),
                        ));
                    }
                    for point in body.chunks_exact(18) {
                        if seek_table.len() >= 100_000 {
                            break;
                        }
                        let sample = u64::from_be_bytes(point[0..8].try_into().unwrap());
                        if sample == u64::MAX {
                            continue; // placeholder point
                        }
                        let offset = u64::from_be_bytes(point[8..16].try_into().unwrap());
                        // A seek offset past the file can only
                        // fake a position; drop the point.
                        if offset > data.len() as u64 {
                            continue;
                        }
                        seek_table.push(SeekPoint {
                            sample,
                            offset,
                            frame_samples: u16::from_be_bytes([point[16], point[17]]),
                        });
                    }
                }
                127 => return Err(DecodeError::Invalid("FLAC metadata type 127".into())),
                _ => {}
            }
            pos = body_start + len;
            if last {
                break;
            }
        }
        seek_table.sort_by_key(|p| p.sample);
        let (format, bps, total) =
            streaminfo.ok_or_else(|| DecodeError::Invalid("FLAC has no STREAMINFO".into()))?;
        Ok(Self {
            frames_start: pos,
            cursor: pos,
            data,
            format,
            bits_per_sample: bps,
            total_samples: total,
            seek_table,
            position: 0,
            pending: Vec::new(),
            pending_pos: 0,
            eof: false,
            blocking: None,
            expected_frame: None,
            fixed_block_size: None,
            short_frame_seen: false,
        })
    }

    fn parse_header(&self, at: usize) -> DecodeResult<FrameHeader> {
        let d = &self.data;
        let b = |i: usize| -> DecodeResult<u8> {
            d.get(at + i)
                .copied()
                .ok_or_else(|| DecodeError::Invalid("FLAC frame header truncated".into()))
        };
        // Sync: 14 bits all set except last is 0: FF F8 / FF F9.
        if b(0)? != 0xFF || (b(1)? & 0xFE) != 0xF8 {
            return Err(DecodeError::Invalid(format!(
                "FLAC frame sync not found at byte {at}"
            )));
        }
        let variable_blocking = b(1)? & 1 != 0;
        let block_code = (b(2)? >> 4) as usize;
        let rate_code = (b(2)? & 0x0F) as usize;
        let channel_assignment = (b(3)? >> 4) as u32;
        let bps_code = (b(3)? >> 1) & 0x07;
        if channel_assignment >= 11 {
            return Err(DecodeError::Invalid(
                "FLAC reserved channel assignment".into(),
            ));
        }
        let bits_per_sample = match bps_code {
            0 => self.bits_per_sample,
            1 => 8,
            2 => 12,
            4 => 16,
            5 => 20,
            6 => 24,
            _ => return Err(DecodeError::Invalid("FLAC reserved sample size".into())),
        };
        // Coded frame/sample number: UTF-8-like, 1..=7 bytes.
        let mut idx = 4usize;
        let first = b(idx)?;
        idx += 1;
        let (mut coded_number, extra) = if first & 0x80 == 0 {
            (first as u64, 0)
        } else if first & 0xE0 == 0xC0 {
            ((first & 0x1F) as u64, 1)
        } else if first & 0xF0 == 0xE0 {
            ((first & 0x0F) as u64, 2)
        } else if first & 0xF8 == 0xF0 {
            ((first & 0x07) as u64, 3)
        } else if first & 0xFC == 0xF8 {
            ((first & 0x03) as u64, 4)
        } else if first & 0xFE == 0xFC {
            ((first & 0x01) as u64, 5)
        } else if first == 0xFE {
            (0, 6)
        } else {
            return Err(DecodeError::Invalid("FLAC coded number invalid".into()));
        };
        for _ in 0..extra {
            let cont = b(idx)?;
            idx += 1;
            if cont & 0xC0 != 0x80 {
                return Err(DecodeError::Invalid("FLAC coded number invalid".into()));
            }
            coded_number = (coded_number << 6) | (cont & 0x3F) as u64;
        }
        let block_size = match block_code {
            0 => return Err(DecodeError::Invalid("FLAC reserved block size".into())),
            6 => b(idx)? as usize + 1,
            7 => {
                let v = ((b(idx)? as usize) << 8) | b(idx + 1)? as usize;
                v + 1
            }
            c => BLOCK_SIZES[c] as usize,
        };
        if block_code == 6 {
            idx += 1;
        } else if block_code == 7 {
            idx += 2;
        }
        let sample_rate = match rate_code {
            0 => self.format.sample_rate,
            12 => b(idx)? as u32 * 1000,
            13 => ((b(idx)? as u32) << 8) | b(idx + 1)? as u32,
            14 => (((b(idx)? as u32) << 8) | b(idx + 1)? as u32) * 10,
            15 => return Err(DecodeError::Invalid("FLAC invalid sample rate code".into())),
            c => SAMPLE_RATES[c],
        };
        if rate_code == 12 {
            idx += 1;
        } else if rate_code == 13 || rate_code == 14 {
            idx += 2;
        }
        let crc = b(idx)?;
        if crc8(&d[at..at + idx]) != crc {
            return Err(DecodeError::Invalid(
                "FLAC frame header CRC-8 mismatch".into(),
            ));
        }
        Ok(FrameHeader {
            block_size,
            sample_rate,
            channel_assignment,
            bits_per_sample,
            coded_number,
            variable_blocking,
            header_len: idx + 1,
        })
    }

    fn decode_subframe(
        &self,
        br: &mut BitReader,
        block_size: usize,
        bps: u32,
    ) -> DecodeResult<Vec<i64>> {
        if br.bits(1)? != 0 {
            return Err(DecodeError::Invalid("FLAC subframe padding bit set".into()));
        }
        let sub_type = br.bits(6)? as u32;
        let mut wasted = 0u32;
        if br.bits(1)? == 1 {
            wasted = 1;
            while br.bits(1)? == 0 {
                wasted += 1;
                if wasted >= bps {
                    return Err(DecodeError::Invalid("FLAC wasted bits >= bps".into()));
                }
            }
        }
        let eff_bps = bps - wasted;
        // Reconstructed samples must fit the coded range;
        // a residual stream that explodes past it is corrupt,
        // not loud audio (and must not overflow i64).
        let range_check = |v: i128| -> DecodeResult<i64> {
            let lo = -(1i128 << (eff_bps - 1));
            let hi = (1i128 << (eff_bps - 1)) - 1;
            if (lo..=hi).contains(&v) {
                Ok(v as i64)
            } else {
                Err(DecodeError::Invalid(
                    "FLAC reconstructed sample out of range".into(),
                ))
            }
        };
        let mut samples: Vec<i64> = Vec::with_capacity(block_size);
        if sub_type == 0 {
            // Constant.
            let v = br.signed(eff_bps)?;
            samples.resize(block_size, v);
        } else if sub_type == 1 {
            // Verbatim.
            for _ in 0..block_size {
                samples.push(br.signed(eff_bps)?);
            }
        } else if (0b001000..=0b001111).contains(&sub_type) {
            let order = (sub_type & 0b111) as usize;
            if order > 4 {
                return Err(DecodeError::Invalid("FLAC fixed order > 4".into()));
            }
            if order > block_size {
                return Err(DecodeError::Invalid(
                    "FLAC fixed order exceeds block size".into(),
                ));
            }
            for _ in 0..order {
                samples.push(br.signed(eff_bps)?);
            }
            let residual = decode_residual(br, block_size, order)?;
            for (i, r) in residual.into_iter().enumerate() {
                let n = order + i;
                let s = |i: usize| samples[i] as i128;
                let pred: i128 = match order {
                    0 => 0,
                    1 => s(n - 1),
                    2 => 2 * s(n - 1) - s(n - 2),
                    3 => 3 * s(n - 1) - 3 * s(n - 2) + s(n - 3),
                    _ => 4 * s(n - 1) - 6 * s(n - 2) + 4 * s(n - 3) - s(n - 4),
                };
                samples.push(range_check(pred + r as i128)?);
            }
        } else if sub_type >= 0b100000 {
            let order = (sub_type & 0b011111) as usize + 1;
            if order > block_size {
                return Err(DecodeError::Invalid(
                    "FLAC LPC order exceeds block size".into(),
                ));
            }
            for _ in 0..order {
                samples.push(br.signed(eff_bps)?);
            }
            let precision = br.bits(4)? as u32;
            if precision == 0b1111 {
                return Err(DecodeError::Invalid("FLAC LPC precision invalid".into()));
            }
            let precision = precision + 1;
            let shift = br.signed(5)?;
            let mut coeffs = Vec::with_capacity(order);
            for _ in 0..order {
                coeffs.push(br.signed(precision)?);
            }
            let residual = decode_residual(br, block_size, order)?;
            for (i, r) in residual.into_iter().enumerate() {
                let n = order + i;
                let mut pred: i128 = 0;
                for (j, c) in coeffs.iter().enumerate() {
                    pred += *c as i128 * samples[n - 1 - j] as i128;
                }
                // Arithmetic shift; negative shift means left shift.
                let pred = if shift >= 0 {
                    pred >> shift
                } else {
                    pred << (-shift)
                };
                samples.push(range_check(pred + r as i128)?);
            }
        } else {
            return Err(DecodeError::Invalid(format!(
                "FLAC reserved subframe type {sub_type:#08b}"
            )));
        }
        if wasted > 0 {
            for s in &mut samples {
                *s <<= wasted;
            }
        }
        Ok(samples)
    }

    /// Clean EOF only when the declared total (if any) was
    /// actually decoded; a stream that stops short is
    /// truncated, not finished.
    fn end_of_stream(&mut self) -> DecodeResult<usize> {
        if let Some(total) = self.total_samples {
            if self.position < total {
                return Err(DecodeError::Invalid(format!(
                    "FLAC stream truncated: {} of {total} declared samples decoded",
                    self.position
                )));
            }
        }
        self.eof = true;
        Ok(0)
    }

    /// Decode one frame at `cursor` into `pending` (interleaved f32).
    /// Returns frames decoded, 0 at end of stream.
    fn decode_next_frame(&mut self) -> DecodeResult<usize> {
        // Skip any padding/garbage by scanning for frame sync; ID3v1
        // trailers and trailing junk end the stream cleanly.
        let mut at = self.cursor;
        // No frame decoded yet and none in reach: that is a
        // corrupt/truncated stream, not a clean empty one
        // (a claimed total must not read as silent EOF).
        let never_decoded = self.position == 0 && self.cursor == self.frames_start;
        loop {
            if at + 4 > self.data.len() {
                if never_decoded && self.total_samples != Some(0) {
                    return Err(DecodeError::Invalid(
                        "FLAC stream has no audio frames".into(),
                    ));
                }
                return self.end_of_stream();
            }
            if self.data[at] == 0xFF && (self.data[at + 1] & 0xFE) == 0xF8 {
                break;
            }
            at += 1;
            if at - self.cursor > 65536 {
                if never_decoded {
                    return Err(DecodeError::Invalid("FLAC frame sync not found".into()));
                }
                return self.end_of_stream();
            }
        }
        let header = self.parse_header(at)?;
        // A frame running past the declared total means the
        // total (or the frame sequence) is forged; decoding it
        // would report samples the stream claims do not exist.
        // `position` is the decoded-frame count here because
        // callers only decode with an empty pending buffer.
        // Variable blocking codes the frame's first sample
        // number: it must continue exactly where decoding left
        // off (or where an honest seektable point landed). A
        // gap, replay, or forged seek point is corrupt, not
        // audio to concatenate silently at a false position.
        if header.variable_blocking && header.coded_number != self.position {
            return Err(DecodeError::Invalid(format!(
                "FLAC frame coded sample {} does not continue at {}",
                header.coded_number, self.position
            )));
        }
        // One blocking strategy per stream: mixing fixed and
        // variable frames makes the coded number's meaning
        // (frame vs sample) ambiguous mid-stream.
        if let Some(blocking) = self.blocking {
            if blocking != header.variable_blocking {
                return Err(DecodeError::Invalid(
                    "FLAC blocking strategy changes mid-stream".into(),
                ));
            }
        }
        // Fixed blocking codes the frame number: it must start
        // at 0 and advance by one per frame. A gap, replay, or
        // forged seektable landing is corrupt, not audio to
        // concatenate at a false position. After a seek jump
        // the landed frame anchors against the claimed sample
        // position (frame * block size), allowing only the
        // short final frame to sit below that product.
        let mut fixed_block_candidate = self.fixed_block_size;
        if !header.variable_blocking {
            if self.short_frame_seen {
                return Err(DecodeError::Invalid(
                    "FLAC frame follows the short final fixed-blocking frame".into(),
                ));
            }
            match self.expected_frame {
                Some(expected) if header.coded_number != expected => {
                    return Err(DecodeError::Invalid(format!(
                        "FLAC fixed frame number {} does not continue at {expected}",
                        header.coded_number
                    )));
                }
                Some(_) => {}
                None if self.position == 0 => {
                    if header.coded_number != 0 {
                        return Err(DecodeError::Invalid(format!(
                            "FLAC fixed stream starts at frame {}, not 0",
                            header.coded_number
                        )));
                    }
                }
                None => {
                    let product = header.coded_number.checked_mul(header.block_size as u64);
                    let short_final = self.total_samples.is_some_and(|total| {
                        self.position + header.block_size as u64 == total
                            && header.coded_number > 0
                            && self.position % header.coded_number == 0
                            && (header.block_size as u64) < self.position / header.coded_number
                    });
                    if product != Some(self.position) && !short_final {
                        return Err(DecodeError::Invalid(format!(
                            "FLAC fixed frame {} does not land at sample {}",
                            header.coded_number, self.position
                        )));
                    }
                    if short_final {
                        fixed_block_candidate =
                            Some((self.position / header.coded_number) as usize);
                    }
                }
            }
            match fixed_block_candidate {
                Some(fixed) if header.block_size > fixed => {
                    return Err(DecodeError::Invalid(
                        "FLAC fixed block size grows mid-stream".into(),
                    ));
                }
                Some(fixed) if header.block_size < fixed => {
                    // Shorter is legal only as the final frame;
                    // with a declared total that is decidable
                    // now, otherwise the next frame decides.
                    if let Some(total) = self.total_samples {
                        if self.position + header.block_size as u64 != total {
                            return Err(DecodeError::Invalid(
                                "FLAC short fixed frame is not the final frame".into(),
                            ));
                        }
                    }
                }
                Some(_) => {}
                None => fixed_block_candidate = Some(header.block_size),
            }
        }
        if let Some(total) = self.total_samples {
            if self.position + header.block_size as u64 > total {
                return Err(DecodeError::Invalid(format!(
                    "FLAC frame at sample {} runs past declared total {total}",
                    self.position
                )));
            }
        }
        if header.sample_rate != self.format.sample_rate {
            // Mid-stream rate changes are legal FLAC but our output
            // format is fixed per track; surface it honestly.
            return Err(DecodeError::Unsupported(format!(
                "FLAC sample rate changes mid-stream ({} -> {})",
                self.format.sample_rate, header.sample_rate
            )));
        }
        let channels = match header.channel_assignment {
            8..=10 => 2,
            n => (n + 1) as usize,
        };
        if channels != self.format.channels as usize {
            return Err(DecodeError::Invalid(
                "FLAC frame channel count differs from STREAMINFO".into(),
            ));
        }
        let mut br = BitReader::new(&self.data, at + header.header_len);
        let mut channel_samples: Vec<Vec<i64>> = Vec::with_capacity(channels);
        for ch in 0..channels {
            // Side channel carries one extra bit.
            let side = matches!(header.channel_assignment, 8 | 10) && ch == 1
                || header.channel_assignment == 9 && ch == 0;
            let bps = header.bits_per_sample + if side { 1 } else { 0 };
            channel_samples.push(self.decode_subframe(&mut br, header.block_size, bps)?);
        }
        br.align_byte();
        let crc_pos = br.byte_pos();
        let stored = self
            .data
            .get(crc_pos..crc_pos + 2)
            .ok_or_else(|| DecodeError::Invalid("FLAC frame CRC-16 truncated".into()))?;
        let stored = u16::from_be_bytes([stored[0], stored[1]]);
        if crc16(&self.data[at..crc_pos]) != stored {
            return Err(DecodeError::Invalid("FLAC frame CRC-16 mismatch".into()));
        }
        self.cursor = crc_pos + 2;
        // Commit blocking/frame-number state only once the
        // frame's CRC-16 has verified, so a corrupt frame does
        // not advance the expected number past itself.
        self.blocking = Some(header.variable_blocking);
        if !header.variable_blocking {
            self.expected_frame = Some(header.coded_number + 1);
            self.fixed_block_size = fixed_block_candidate;
            if fixed_block_candidate.is_some_and(|fixed| header.block_size < fixed) {
                self.short_frame_seen = true;
            }
        }

        // Decorrelate + interleave + normalize.
        let scale = 1.0 / (1i64 << (header.bits_per_sample - 1)) as f32;
        self.pending.clear();
        self.pending_pos = 0;
        self.pending.reserve(header.block_size * channels);
        match header.channel_assignment {
            8 => {
                // left / side
                for i in 0..header.block_size {
                    let left = channel_samples[0][i];
                    let right = left - channel_samples[1][i];
                    self.pending.push((left as f32 * scale).clamp(-1.0, 1.0));
                    self.pending.push((right as f32 * scale).clamp(-1.0, 1.0));
                }
            }
            9 => {
                // side / right
                for i in 0..header.block_size {
                    let right = channel_samples[1][i];
                    let left = right + channel_samples[0][i];
                    self.pending.push((left as f32 * scale).clamp(-1.0, 1.0));
                    self.pending.push((right as f32 * scale).clamp(-1.0, 1.0));
                }
            }
            10 => {
                // mid / side
                for i in 0..header.block_size {
                    let side = channel_samples[1][i];
                    let mid = (channel_samples[0][i] << 1) | (side & 1);
                    let left = (mid + side) >> 1;
                    let right = (mid - side) >> 1;
                    self.pending.push((left as f32 * scale).clamp(-1.0, 1.0));
                    self.pending.push((right as f32 * scale).clamp(-1.0, 1.0));
                }
            }
            _ => {
                for i in 0..header.block_size {
                    for ch in 0..channels {
                        self.pending
                            .push((channel_samples[ch][i] as f32 * scale).clamp(-1.0, 1.0));
                    }
                }
            }
        }
        Ok(header.block_size)
    }
}

fn decode_residual(
    br: &mut BitReader,
    block_size: usize,
    predictor_order: usize,
) -> DecodeResult<Vec<i64>> {
    let method = br.bits(2)?;
    let param_bits = match method {
        0 => 4,
        1 => 5,
        _ => return Err(DecodeError::Invalid("FLAC residual method reserved".into())),
    };
    let partition_order = br.bits(4)? as usize;
    let partitions = 1usize << partition_order;
    if block_size % partitions != 0 {
        return Err(DecodeError::Invalid(
            "FLAC block size not divisible by partitions".into(),
        ));
    }
    let per_partition = block_size / partitions;
    let escape = (1u64 << param_bits) - 1;
    let mut out = Vec::with_capacity(block_size.saturating_sub(predictor_order));
    for p in 0..partitions {
        let count = if p == 0 {
            per_partition
                .checked_sub(predictor_order)
                .ok_or_else(|| DecodeError::Invalid("FLAC partition smaller than order".into()))?
        } else {
            per_partition
        };
        let param = br.bits(param_bits)?;
        if param == escape {
            let raw_bits = br.bits(5)? as u32;
            for _ in 0..count {
                out.push(br.signed(raw_bits)?);
            }
        } else {
            for _ in 0..count {
                let quotient = br.unary()?;
                let remainder = if param > 0 { br.bits(param as u32)? } else { 0 };
                let u = (quotient << param) | remainder;
                // Zigzag: even -> u/2, odd -> -(u+1)/2
                let v = if u & 1 == 0 {
                    (u >> 1) as i64
                } else {
                    -(((u + 1) >> 1) as i64)
                };
                out.push(v);
            }
        }
    }
    Ok(out)
}

impl Decoder for FlacDecoder {
    fn codec_name(&self) -> &'static str {
        "FLAC"
    }
    fn format(&self) -> AudioFormat {
        self.format
    }
    fn total_frames(&self) -> Option<u64> {
        self.total_samples
    }
    fn position_frames(&self) -> u64 {
        // Frames already handed out: decoded position minus pending.
        let pending_frames =
            (self.pending.len() - self.pending_pos) / self.format.channels.max(1) as usize;
        self.position - pending_frames as u64
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        let target = match self.total_samples {
            Some(total) => frame.min(total),
            None => frame,
        };
        // Jump to the best seektable point at or before target, else
        // restart; then decode forward discarding until target.
        let mut start_sample = 0u64;
        let mut start_offset = self.frames_start;
        for point in &self.seek_table {
            if point.sample <= target && point.sample >= start_sample {
                if let Some(off) = self
                    .frames_start
                    .checked_add(point.offset as usize)
                    .filter(|off| *off <= self.data.len())
                {
                    start_sample = point.sample;
                    start_offset = off;
                }
            }
        }
        // If we are already closer (and not past target), stay.
        let consumed = self.position_frames();
        if consumed <= target && consumed >= start_sample && !self.eof {
            // keep current cursor/pending
        } else {
            self.cursor = start_offset;
            self.position = start_sample;
            self.pending.clear();
            self.pending_pos = 0;
            self.eof = false;
            // The landed frame re-anchors the fixed frame
            // number/block size against the seek position.
            self.expected_frame = None;
            self.fixed_block_size = None;
            self.short_frame_seen = false;
        }
        // Decode-forward until the pending buffer covers target.
        loop {
            let consumed = self.position_frames();
            if consumed > target || self.eof {
                break;
            }
            if consumed == target {
                // Landing exactly on a seektable point must
                // still decode (and thereby validate) the
                // landed frame; otherwise a forged point
                // reports a position nothing has verified.
                // At the declared total there is no frame to
                // validate.
                let pending_frames =
                    (self.pending.len() - self.pending_pos) / self.format.channels.max(1) as usize;
                if pending_frames > 0 || self.total_samples == Some(target) {
                    break;
                }
                let decoded = self.decode_next_frame()?;
                if decoded == 0 {
                    break;
                }
                self.position += decoded as u64;
                break;
            }
            let pending_frames =
                (self.pending.len() - self.pending_pos) / self.format.channels.max(1) as usize;
            if pending_frames == 0 {
                let decoded = self.decode_next_frame()?;
                if decoded == 0 {
                    break;
                }
                self.position += decoded as u64;
                continue;
            }
            let skip = ((target - consumed) as usize).min(pending_frames);
            self.pending_pos += skip * self.format.channels.max(1) as usize;
            if self.pending_pos >= self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }
        }
        Ok(())
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        let ch = self.format.channels.max(1) as usize;
        let mut produced = 0usize;
        while produced < max_frames {
            let avail = (self.pending.len() - self.pending_pos) / ch;
            if avail == 0 {
                if self.eof {
                    break;
                }
                let decoded = self.decode_next_frame()?;
                if decoded == 0 {
                    break;
                }
                self.position += decoded as u64;
                continue;
            }
            let take = avail.min(max_frames - produced);
            out.extend_from_slice(&self.pending[self.pending_pos..self.pending_pos + take * ch]);
            self.pending_pos += take * ch;
            produced += take;
            if self.pending_pos >= self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }
        }
        Ok(produced)
    }
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::{crc16, crc8};

    pub struct BitWriter {
        pub bytes: Vec<u8>,
        cur: u32,
        nbits: u32,
    }
    impl BitWriter {
        pub fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                nbits: 0,
            }
        }
        pub fn bits(&mut self, value: u64, n: u32) {
            for i in (0..n).rev() {
                self.cur = (self.cur << 1) | ((value >> i) & 1) as u32;
                self.nbits += 1;
                if self.nbits == 8 {
                    self.bytes.push(self.cur as u8);
                    self.cur = 0;
                    self.nbits = 0;
                }
            }
        }
        pub fn signed(&mut self, value: i64, n: u32) {
            let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
            self.bits((value as u64) & mask, n);
        }
        pub fn unary(&mut self, quotient: u64) {
            for _ in 0..quotient {
                self.bits(0, 1);
            }
            self.bits(1, 1);
        }
        pub fn align(&mut self) {
            if self.nbits > 0 {
                self.bits(0, 8 - self.nbits);
            }
        }
    }

    pub fn rice_encode(bw: &mut BitWriter, values: &[i64], param: u32) {
        for &v in values {
            let u = if v >= 0 {
                (v as u64) << 1
            } else {
                ((-v) as u64) * 2 - 1
            };
            bw.unary(u >> param);
            if param > 0 {
                bw.bits(u & ((1u64 << param) - 1), param);
            }
        }
    }

    /// One frame: header + caller-written subframes + CRC-16.
    /// block_size via 16-bit escape, rate from STREAMINFO (code 0),
    /// bps code 0 (from STREAMINFO), variable blocking with coded
    /// sample number (< 128 for fixtures).
    pub fn frame(
        block_size: usize,
        channel_assignment: u32,
        sample_number: u64,
        subframes: impl Fn(&mut BitWriter),
    ) -> Vec<u8> {
        let mut out = vec![0xFF, 0xF9]; // sync + variable blocking
        out.push(0x70); // block size code 7 (16-bit escape), rate code 0
        out.push(((channel_assignment as u8) << 4) | 0x00); // bps code 0
        assert!(sample_number < 128);
        out.push(sample_number as u8);
        out.extend_from_slice(&((block_size - 1) as u16).to_be_bytes());
        let crc = crc8(&out);
        out.push(crc);
        let mut bw = BitWriter::new();
        subframes(&mut bw);
        bw.align();
        out.extend_from_slice(&bw.bytes);
        let crc = crc16(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    pub fn streaminfo(
        sample_rate: u32,
        channels: u16,
        bps: u32,
        total: u64,
        seek_table: &[(u64, u64, u16)],
    ) -> Vec<u8> {
        let mut body = vec![0u8; 34];
        body[0..2].copy_from_slice(&16u16.to_be_bytes()); // min block
        body[2..4].copy_from_slice(&4096u16.to_be_bytes()); // max block
        body[10] = (sample_rate >> 12) as u8;
        body[11] = (sample_rate >> 4) as u8;
        body[12] = (((sample_rate & 0xF) << 4) as u8)
            | (((channels - 1) as u8) << 1)
            | (((bps - 1) >> 4) as u8);
        body[13] = ((((bps - 1) & 0xF) << 4) as u8) | ((total >> 32) & 0xF) as u8;
        body[14] = (total >> 24) as u8;
        body[15] = (total >> 16) as u8;
        body[16] = (total >> 8) as u8;
        body[17] = total as u8;
        let mut out = b"fLaC".to_vec();
        let last = seek_table.is_empty();
        out.push(if last { 0x80 } else { 0x00 });
        out.extend_from_slice(&[0, 0, 34]);
        out.extend_from_slice(&body);
        if !seek_table.is_empty() {
            let mut table = Vec::new();
            for (sample, offset, frame_samples) in seek_table {
                table.extend_from_slice(&sample.to_be_bytes());
                table.extend_from_slice(&offset.to_be_bytes());
                table.extend_from_slice(&frame_samples.to_be_bytes());
            }
            out.push(0x80 | 3);
            let len = table.len();
            out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
            out.extend_from_slice(&table);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;

    fn decode_all(bytes: Vec<u8>) -> Vec<f32> {
        let mut dec = FlacDecoder::new(bytes).unwrap();
        let mut out = Vec::new();
        loop {
            let n = dec.read_frames(&mut out, 7).unwrap();
            if n == 0 {
                break;
            }
        }
        out
    }

    #[test]
    fn flac_verbatim_stereo_and_constant() {
        let left: Vec<i64> = (0..16).map(|i| i * 1000 - 8000).collect();
        let right: Vec<i64> = (0..16).map(|i| 8000 - i * 500).collect();
        let mut bytes = streaminfo(44100, 2, 16, 32, &[]);
        bytes.extend(frame(16, 1, 0, |bw| {
            for samples in [&left, &right] {
                bw.bits(0, 1);
                bw.bits(0b000001, 6); // verbatim
                bw.bits(0, 1); // no wasted bits
                for s in samples {
                    bw.signed(*s, 16);
                }
            }
        }));
        bytes.extend(frame(16, 1, 16, |bw| {
            for v in [16384i64, -16384] {
                bw.bits(0, 1);
                bw.bits(0b000000, 6); // constant
                bw.bits(0, 1);
                bw.signed(v, 16);
            }
        }));
        let out = decode_all(bytes);
        assert_eq!(out.len(), 64);
        for i in 0..16 {
            assert_eq!(out[i * 2], left[i] as f32 / 32768.0);
            assert_eq!(out[i * 2 + 1], right[i] as f32 / 32768.0);
            assert_eq!(out[32 + i * 2], 0.5);
            assert_eq!(out[32 + i * 2 + 1], -0.5);
        }
    }

    #[test]
    fn flac_fixed_lpc_rice_and_wasted_bits() {
        // Mono, 32 samples: x[n] = x[n-1] + small residual (fixed 1),
        // then a second frame with LPC order 2 and wasted bits.
        let mut samples = vec![100i64];
        let residuals: Vec<i64> = (0..31).map(|i| (i % 5) - 2).collect();
        for r in &residuals {
            samples.push(samples.last().unwrap() + r);
        }
        let mut bytes = streaminfo(48000, 1, 16, 64, &[]);
        bytes.extend(frame(32, 0, 0, |bw| {
            bw.bits(0, 1);
            bw.bits(0b001001, 6); // fixed order 1
            bw.bits(0, 1);
            bw.signed(samples[0], 16); // warmup
            bw.bits(0, 2); // Rice, 4-bit param
            bw.bits(0, 4); // partition order 0
            bw.bits(2, 4); // param 2
            rice_encode(bw, &residuals, 2);
        }));
        // LPC: coeffs [2, -1] precision 3, shift 0 => pred = 2x[n-1]-x[n-2]
        // (linear ramp has zero residual). Samples are multiples of 4
        // so 2 wasted bits apply: stored at 14 bps, shifted back.
        let ramp: Vec<i64> = (0..32).map(|i| (i * 40 - 600) * 4).collect();
        bytes.extend(frame(32, 0, 32, |bw| {
            bw.bits(0, 1);
            bw.bits(0b100001, 6); // LPC order 2
            bw.bits(1, 1); // wasted bits flag
            bw.bits(0, 1); // unary: one zero...
            bw.bits(1, 1); // ...then 1 => wasted = 2
            bw.signed(ramp[0] >> 2, 14);
            bw.signed(ramp[1] >> 2, 14);
            bw.bits(2, 4); // precision 3
            bw.signed(0, 5); // shift
            bw.signed(2, 3);
            bw.signed(-1, 3);
            bw.bits(0, 2);
            bw.bits(0, 4);
            bw.bits(0, 4); // Rice param 0
            rice_encode(bw, &vec![0i64; 30], 0);
        }));
        let out = decode_all(bytes);
        assert_eq!(out.len(), 64);
        for i in 0..32 {
            assert_eq!(out[i], samples[i] as f32 / 32768.0, "fixed {i}");
            assert_eq!(out[32 + i], ramp[i] as f32 / 32768.0, "lpc {i}");
        }
    }

    #[test]
    fn flac_left_side_decorrelation_and_seek() {
        // Two frames of 16, left+side verbatim (side = left-right,
        // stored at 17 bps). Seektable points at frame 2.
        let make_frame = |base: i64, sample_number: u64| {
            frame(16, 8, sample_number, |bw| {
                let left: Vec<i64> = (0..16).map(|i| base + i * 100).collect();
                let right: Vec<i64> = (0..16).map(|i| base - i * 50).collect();
                bw.bits(0, 1);
                bw.bits(0b000001, 6);
                bw.bits(0, 1);
                for s in &left {
                    bw.signed(*s, 16);
                }
                bw.bits(0, 1);
                bw.bits(0b000001, 6);
                bw.bits(0, 1);
                for i in 0..16 {
                    bw.signed(left[i] - right[i], 17);
                }
            })
        };
        let f1 = make_frame(0, 0);
        let f2 = make_frame(10000, 16);
        let mut bytes = streaminfo(44100, 2, 16, 32, &[(16, f1.len() as u64, 16)]);
        bytes.extend(&f1);
        bytes.extend(&f2);

        let mut dec = FlacDecoder::new(bytes).unwrap();
        assert_eq!(dec.total_frames(), Some(32));
        // Seek into frame 2 via seektable, exact sample.
        dec.seek_frame(20).unwrap();
        assert_eq!(dec.position_frames(), 20);
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 1).unwrap(), 1);
        assert_eq!(out[0], (10000 + 4 * 100) as f32 / 32768.0);
        assert_eq!(out[1], (10000 - 4 * 50) as f32 / 32768.0);
        // Seek back to start and read through.
        dec.seek_frame(0).unwrap();
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 32).unwrap(), 32);
        assert_eq!(out[0], 0.0);
        assert_eq!(dec.position_frames(), 32);
        out.clear();
        assert_eq!(dec.read_frames(&mut out, 1).unwrap(), 0);
    }

    #[test]
    fn flac_rejects_corruption() {
        assert!(FlacDecoder::new(b"fLaC".to_vec()).is_err());
        assert!(FlacDecoder::new(b"NOPE".to_vec()).is_err());
        let mut bytes = streaminfo(44100, 1, 16, 16, &[]);
        bytes.extend(frame(16, 0, 0, |bw| {
            bw.bits(0, 1);
            bw.bits(0b000000, 6);
            bw.bits(0, 1);
            bw.signed(1234, 16);
        }));
        // Flip a payload byte: CRC-16 must catch it.
        let n = bytes.len();
        bytes[n - 3] ^= 0xFF;
        let mut dec = FlacDecoder::new(bytes).unwrap();
        let mut out = Vec::new();
        assert!(dec.read_frames(&mut out, 16).is_err());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::test_fixtures::*;
    use super::*;

    fn const_frame(sample_number: u64, value: i64) -> Vec<u8> {
        frame(16, 0, sample_number, |bw| {
            bw.bits(0, 1);
            bw.bits(0b000000, 6);
            bw.bits(0, 1);
            bw.signed(value, 16);
        })
    }

    #[test]
    fn proof5_truncated_against_declared_total_is_not_clean_eof() {
        // STREAMINFO declares 32 samples, only one 16-sample
        // frame exists: the second read must error, not report
        // a clean end of stream at half the declared total.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(const_frame(0, 100));
        let mut dec = FlacDecoder::new(bytes).unwrap();
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 16).unwrap(), 16);
        assert!(
            dec.read_frames(&mut out, 16).is_err(),
            "truncated FLAC read as clean EOF"
        );
    }

    #[test]
    fn proof5_frames_past_declared_total_are_rejected() {
        let mut bytes = streaminfo(44100, 1, 16, 16, &[]);
        bytes.extend(const_frame(0, 100));
        bytes.extend(const_frame(16, 200));
        let mut dec = FlacDecoder::new(bytes).unwrap();
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 16).unwrap(), 16);
        assert!(
            dec.read_frames(&mut out, 16).is_err(),
            "frame past declared total accepted"
        );
    }

    #[test]
    fn proof5_duplicate_and_ragged_seektable_rejected() {
        // Ragged: seektable length 19 (not a multiple of 18).
        let mut bytes = streaminfo(44100, 1, 16, 16, &[(0, 0, 16)]);
        let table_header = 4 + 4 + 34;
        assert_eq!(bytes[table_header], 0x80 | 3);
        bytes[table_header + 3] = 19;
        bytes.push(0xFF);
        bytes.extend(const_frame(0, 100));
        assert!(
            FlacDecoder::new(bytes).is_err(),
            "ragged seektable accepted"
        );
        // Duplicate: two SEEKTABLE metadata blocks.
        let mut bytes = streaminfo(44100, 1, 16, 16, &[(0, 0, 16)]);
        bytes[table_header] = 3; // not last
        bytes.push(0x80 | 3);
        bytes.extend_from_slice(&[0, 0, 18]);
        bytes.extend_from_slice(&[0u8; 18]);
        bytes.extend(const_frame(0, 100));
        assert!(
            FlacDecoder::new(bytes).is_err(),
            "duplicate seektable accepted"
        );
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::test_fixtures::*;
    use super::*;

    /// Fixed-blocking constant mono frame (coded frame number).
    fn fixed_frame(block_size: usize, frame_number: u64, value: i64) -> Vec<u8> {
        let mut out = vec![0xFF, 0xF8]; // sync + fixed blocking
        out.push(0x70); // block size code 7 (16-bit escape), rate code 0
        out.push(0x00); // mono, bps from STREAMINFO
        assert!(frame_number < 128);
        out.push(frame_number as u8);
        out.extend_from_slice(&((block_size - 1) as u16).to_be_bytes());
        let crc = crc8(&out);
        out.push(crc);
        let mut bw = BitWriter::new();
        bw.bits(0, 1);
        bw.bits(0b000000, 6); // constant
        bw.bits(0, 1);
        bw.signed(value, 16);
        bw.align();
        out.extend_from_slice(&bw.bytes);
        let crc = crc16(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn read_all(bytes: Vec<u8>) -> DecodeResult<Vec<f32>> {
        let mut dec = FlacDecoder::new(bytes)?;
        let mut out = Vec::new();
        loop {
            let n = dec.read_frames(&mut out, 64)?;
            if n == 0 {
                break;
            }
        }
        Ok(out)
    }

    #[test]
    fn proof6_fixed_blocking_frame_numbers_validated() {
        // Honest sequence 0,1,2 decodes.
        let mut bytes = streaminfo(44100, 1, 16, 48, &[]);
        for n in 0..3 {
            bytes.extend(fixed_frame(16, n, 100));
        }
        assert_eq!(read_all(bytes).unwrap().len(), 48);
        // First frame claiming frame 1: samples before it are
        // missing, not a stream starting at position 0.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(fixed_frame(16, 1, 100));
        bytes.extend(fixed_frame(16, 2, 100));
        assert!(
            read_all(bytes).is_err(),
            "fixed stream starting at frame 1 accepted"
        );
        // Gap 0 -> 2.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(fixed_frame(16, 0, 100));
        bytes.extend(fixed_frame(16, 2, 100));
        assert!(read_all(bytes).is_err(), "fixed frame-number gap accepted");
        // Replay 0 -> 0.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(fixed_frame(16, 0, 100));
        bytes.extend(fixed_frame(16, 0, 200));
        assert!(read_all(bytes).is_err(), "fixed frame replay accepted");
    }

    #[test]
    fn proof6_mixed_blocking_and_fixed_block_size_validated() {
        // Variable then fixed is not one stream.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(frame(16, 0, 0, |bw| {
            bw.bits(0, 1);
            bw.bits(0b000000, 6);
            bw.bits(0, 1);
            bw.signed(100, 16);
        }));
        bytes.extend(fixed_frame(16, 1, 100));
        assert!(read_all(bytes).is_err(), "mixed blocking accepted");
        // Fixed block size growing mid-stream.
        let mut bytes = streaminfo(44100, 1, 16, 48, &[]);
        bytes.extend(fixed_frame(16, 0, 100));
        bytes.extend(fixed_frame(32, 1, 100));
        assert!(read_all(bytes).is_err(), "fixed block size growth accepted");
        // Short frame is only legal as the final frame: 16+8
        // reaching the declared total is fine...
        let mut bytes = streaminfo(44100, 1, 16, 24, &[]);
        bytes.extend(fixed_frame(16, 0, 100));
        bytes.extend(fixed_frame(8, 1, 100));
        assert_eq!(read_all(bytes).unwrap().len(), 24);
        // ...but a frame after the short one is not.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[]);
        bytes.extend(fixed_frame(16, 0, 100));
        bytes.extend(fixed_frame(8, 1, 100));
        bytes.extend(fixed_frame(8, 2, 100));
        assert!(
            read_all(bytes).is_err(),
            "frame after short fixed frame accepted"
        );
    }

    #[test]
    fn proof6_fixed_seektable_point_must_match_frame_number() {
        let f1 = fixed_frame(16, 0, 100);
        let f2 = fixed_frame(16, 1, 200);
        // Honest point: sample 16 at frame 1.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[(16, f1.len() as u64, 16)]);
        bytes.extend(&f1);
        bytes.extend(&f2);
        let mut dec = FlacDecoder::new(bytes).unwrap();
        dec.seek_frame(16).unwrap();
        let mut out = Vec::new();
        assert_eq!(dec.read_frames(&mut out, 1).unwrap(), 1);
        assert_eq!(out[0], 200.0 / 32768.0);
        // Forged point: sample 16 claimed at frame 0's offset.
        let mut bytes = streaminfo(44100, 1, 16, 32, &[(16, 0, 16)]);
        bytes.extend(&f1);
        bytes.extend(&f2);
        let mut dec = FlacDecoder::new(bytes).unwrap();
        assert!(
            dec.seek_frame(16).is_err(),
            "forged fixed seek point landed at a false position"
        );
    }
}
