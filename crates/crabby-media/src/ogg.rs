//! Ogg container parsing and codec identification, pure Rust.
//!
//! What is real here:
//! - Page parsing with the Ogg CRC-32 (poly 0x04C11DB7, init 0,
//!   non-reflected) verified per page, resync past garbage/corrupt
//!   pages, packet reassembly across pages (255-byte lacing +
//!   continued flag), and multiplexed + chained logical streams.
//! - Codec identification from the first packet: Vorbis, Opus,
//!   FLAC (RFC 5334 mapping), Speex, Theora, Skeleton, or an honest
//!   "unknown" label.
//! - Vorbis/Opus identification headers (channels, rate, Opus
//!   pre-skip), Vorbis-comment / OpusTags metadata, exact duration
//!   from the final granule position, and a granule seek-point map
//!   (frame -> page byte offset) for a future synthesis decoder.
//! - **Ogg FLAC actually decodes**: the RFC 5334 header packets are
//!   reassembled into a native FLAC stream and handed to
//!   [`crate::flac::FlacDecoder`], so `.ogg`/`.oga` files carrying
//!   FLAC produce real PCM with sample-accurate seek.
//! - **Ogg Vorbis actually decodes** (floor 0 and floor 1):
//!   setup parsing, floor/residue synthesis and IMDCT
//!   overlap-add live in [`crate::vorbis`]. A stream whose
//!   setup header does not parse (or whose floor-0 config is
//!   degenerate) stays indexed-only with the precise reason in
//!   `unsupported_reason`.
//!
//! What is not: Opus PCM synthesis (SILK/CELT) is not implemented
//! yet — see `docs/OPUS_CELT_DESIGN.md` for the CELT plan,
//! [`crate::opus`] for packet framing and [`crate::celt`] for
//! the range-decoder/energies/allocation milestones that have
//! landed ahead of PVQ/IMDCT synthesis. Opus streams are indexed (duration, tags, seek map)
//! and `read_frames` returns an honest `Unsupported`.
//! The deepen2 demux/index API (`demux_ogg`, `OggIndex`, Vorbis
//! setup summary, Opus TOC accounting) is merged below and tested
//! against encoder-produced fixtures.

use crate::decoder::{AudioFormat, DecodeError, DecodeResult, Decoder};
use crate::flac::FlacDecoder;
use crate::vorbis::{VorbisDecoder, VorbisSetup};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OggCodec {
    Vorbis,
    Opus,
    Flac,
    /// Recognized non-audio or not-yet-decoded codec, by name.
    Other(String),
}

impl OggCodec {
    pub fn label(&self) -> &str {
        match self {
            OggCodec::Vorbis => "Ogg Vorbis",
            OggCodec::Opus => "Ogg Opus",
            OggCodec::Flac => "Ogg FLAC",
            OggCodec::Other(name) => name,
        }
    }
    pub fn is_audio(&self) -> bool {
        matches!(self, OggCodec::Vorbis | OggCodec::Opus | OggCodec::Flac)
    }
    /// True when PCM synthesis exists for this codec today.
    /// Per-stream exceptions still apply (e.g. a Vorbis stream
    /// with a degenerate setup); `OggDecoder::decodable` is authoritative
    /// for a concrete file.
    pub fn decodable(&self) -> bool {
        matches!(self, OggCodec::Flac | OggCodec::Vorbis)
    }
}

/// Facts about one logical Ogg stream (one BOS..EOS chain link).
#[derive(Clone, Debug, PartialEq)]
pub struct OggStreamInfo {
    pub serial: u32,
    pub codec: OggCodec,
    /// Decoded format when the codec header provides one. Opus is
    /// always 48 kHz here (the granule clock), whatever the input
    /// rate in OpusHead was.
    pub format: Option<AudioFormat>,
    /// Total frames at `format.sample_rate`, from the final granule
    /// (Opus: granule minus pre-skip). `None` when no page carried
    /// a granule or, for head probes, EOS was not seen.
    pub total_frames: Option<u64>,
    pub duration_secs: Option<f64>,
    pub vendor: Option<String>,
    /// Vorbis-comment / OpusTags entries, keys as written.
    pub tags: Vec<(String, String)>,
    pub packets: usize,
    pub pages: usize,
    pub eos: bool,
    /// (frame, page byte offset) checkpoints, monotonic in frame.
    pub seek_points: Vec<(u64, u64)>,
}

impl OggStreamInfo {
    /// Case-insensitive Vorbis-comment lookup (`TITLE`, `Artist`, …).
    pub fn tag(&self, key: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct OggFile {
    pub streams: Vec<OggStreamInfo>,
    /// Pages dropped for CRC/version failure (resync continued).
    pub bad_pages: usize,
    /// Non-page bytes skipped while resyncing.
    pub skipped_bytes: usize,
}

impl OggFile {
    /// First audio stream (Vorbis/Opus/FLAC), if any.
    pub fn audio_stream(&self) -> Option<&OggStreamInfo> {
        self.streams.iter().find(|s| s.codec.is_audio())
    }
}

/// Ogg CRC-32: polynomial 0x04C11DB7, initial value 0, no input or
/// output reflection, no final XOR (RFC 3533 §6).
pub fn ogg_crc32(data: &[u8]) -> u32 {
    ogg_crc32_update(0, data)
}

fn ogg_crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, entry) in t.iter_mut().enumerate() {
            let mut r = (i as u32) << 24;
            for _ in 0..8 {
                r = if r & 0x8000_0000 != 0 {
                    (r << 1) ^ 0x04C1_1DB7
                } else {
                    r << 1
                };
            }
            *entry = r;
        }
        t
    });
    for &b in data {
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
    }
    crc
}

struct Packet {
    data: Vec<u8>,
    /// Granule of the page this packet completed on, when this was
    /// the last packet to complete on that page and it was >= 0.
    granule: Option<i64>,
}

struct LogicalStream {
    serial: u32,
    packets: Vec<Packet>,
    pages: usize,
    eos: bool,
    /// (granule, page offset) for pages where a packet completed.
    granule_pages: Vec<(i64, u64)>,
    pending: Vec<u8>,
    /// Discarding the tail of a packet whose head was lost.
    discarding: bool,
    /// Sequence number of the last accepted page.
    last_seq: Option<u32>,
    /// Last granule claim accepted as monotonic and well-formed.
    last_granule_seen: Option<i64>,
    /// A granule claim was forged/missing where it matters
    /// (regression, BOS nonzero, claim with no packet ending,
    /// EOS without a usable granule, EOS mid-packet): packet
    /// delivery continues, but no total/seek claim past the
    /// taint is trusted.
    granule_invalid: bool,
}

impl LogicalStream {
    fn new(serial: u32) -> Self {
        Self {
            serial,
            packets: Vec::new(),
            pages: 0,
            eos: false,
            granule_pages: Vec::new(),
            pending: Vec::new(),
            discarding: false,
            last_seq: None,
            last_granule_seen: None,
            granule_invalid: false,
        }
    }
    fn last_granule(&self) -> Option<i64> {
        // The final accepted claim, never the maximum: a
        // regressed EOS granule must not be masked by an
        // earlier larger one.
        if self.granule_invalid {
            None
        } else {
            self.granule_pages.last().map(|(g, _)| *g)
        }
    }
}

/// Logical-stream cap: chained/multiplexed files carry a
/// handful; a distinct-serial page flood must not grow the
/// stream table (or its linear serial scan) without bound.
/// Pages for streams past the cap are dropped and counted
/// in `bad_pages`.
const MAX_OGG_STREAMS: usize = 1024;
/// Packet cap across all streams: zero-length packets pack
/// 255 to a 282-byte page, so packet-table memory can
/// amplify input ~30x without a cap. Excess pages are
/// dropped and counted in `bad_pages`.
const MAX_OGG_PACKETS: usize = 1_000_000;
/// Bad-page cap: resync after a CRC failure re-checks
/// overlapping claimed pages, so an overlap flood is
/// quadratic CRC work without a cap.
const MAX_OGG_BAD_PAGES: usize = 1024;
/// Single-packet cap (setup/comment packets with cover art
/// are the largest legitimate packets, a few MiB).
const MAX_OGG_PACKET_BYTES: usize = 64 * 1024 * 1024;

struct ParsedOgg {
    streams: Vec<LogicalStream>,
    bad_pages: usize,
    skipped_bytes: usize,
}

/// Parse pages and reassemble packets. Corrupt pages are dropped
/// and parsing resyncs at the next capture pattern; a truncated
/// final page simply ends parsing. Never panics on bad input.
fn parse_pages(data: &[u8]) -> ParsedOgg {
    let mut streams: Vec<LogicalStream> = Vec::new();
    // Active (non-EOS) stream index by serial: a linear scan
    // per page is quadratic once a multiplexed file plants
    // many serials and then many pages.
    let mut active: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let mut bad_pages = 0usize;
    let mut skipped_bytes = 0usize;
    let mut total_packets = 0usize;
    let mut pos = 0usize;

    while pos + 27 <= data.len() {
        // Resync to the capture pattern.
        match find_capture(&data[pos..]) {
            Some(0) => {}
            Some(off) => {
                skipped_bytes += off;
                pos += off;
                continue;
            }
            None => {
                skipped_bytes += data.len() - pos;
                break;
            }
        }
        if pos + 27 > data.len() {
            break;
        }
        let header = &data[pos..pos + 27];
        let version = header[4];
        let flags = header[5];
        let granule = i64::from_le_bytes(header[6..14].try_into().unwrap());
        let serial = u32::from_le_bytes(header[14..18].try_into().unwrap());
        let seq = u32::from_le_bytes(header[18..22].try_into().unwrap());
        let stored_crc = u32::from_le_bytes(header[22..26].try_into().unwrap());
        let n_segments = header[26] as usize;
        if pos + 27 + n_segments > data.len() {
            break; // truncated segment table
        }
        let segments = &data[pos + 27..pos + 27 + n_segments];
        let body_len: usize = segments.iter().map(|&s| s as usize).sum();
        let page_len = 27 + n_segments + body_len;
        if pos + page_len > data.len() {
            break; // truncated final page: keep what we have
        }
        let page = &data[pos..pos + page_len];

        // CRC over the whole page with the CRC field zeroed.
        let crc = ogg_crc32_update(
            ogg_crc32_update(ogg_crc32(&page[..22]), &[0, 0, 0, 0]),
            &page[26..],
        );
        if version != 0 || crc != stored_crc {
            bad_pages += 1;
            if bad_pages > MAX_OGG_BAD_PAGES {
                skipped_bytes += data.len() - pos;
                break;
            }
            pos += 4; // resync after this capture pattern
            continue;
        }

        let continued = flags & 0x01 != 0;
        let bos = flags & 0x02 != 0;
        let eos = flags & 0x04 != 0;
        // Reserved header-type bits must be zero, and a stream
        // cannot begin with the tail of a packet.
        if flags & !0x07 != 0 || (bos && continued) {
            bad_pages += 1;
            pos += page_len;
            continue;
        }

        // Find or start the logical stream for this serial. A BOS
        // after EOS (chained stream, possibly reusing the serial)
        // starts a fresh entry; a BOS while the serial is still
        // active is a replay/forgery, not a second stream.
        let idx = match active.get(&serial).copied() {
            Some(i) => {
                if bos && streams[i].pages > 0 {
                    bad_pages += 1;
                    pos += page_len;
                    continue;
                }
                i
            }
            None => {
                // Only a BOS page starts a logical stream. A
                // non-BOS page for an unknown serial is a lost
                // head or a post-EOS leftover, not a new stream
                // (chained streams re-BOS, possibly reusing the
                // serial).
                if !bos {
                    bad_pages += 1;
                    pos += page_len;
                    continue;
                }
                if streams.len() >= MAX_OGG_STREAMS {
                    bad_pages += 1;
                    pos += page_len;
                    continue;
                }
                streams.push(LogicalStream::new(serial));
                let i = streams.len() - 1;
                active.insert(serial, i);
                i
            }
        };
        // Page sequence must advance by one per logical stream.
        // A replayed or regressed page is dropped whole (its
        // packets were already delivered); a forward gap means
        // lost pages, so any partial packet is orphaned and a
        // continued packet's tail is discarded.
        if let Some(last) = streams[idx].last_seq {
            let expected = last.wrapping_add(1);
            if seq != expected {
                if seq.wrapping_sub(expected) > u32::MAX / 2 {
                    bad_pages += 1;
                    pos += page_len;
                    continue;
                }
                streams[idx].pending.clear();
                streams[idx].discarding = continued;
            }
        }
        streams[idx].last_seq = Some(seq);
        let stream = &mut streams[idx];
        stream.pages += 1;
        if continued && stream.pending.is_empty() && !stream.discarding {
            // Head of this packet was on a page we never saw.
            stream.discarding = true;
        }
        if !continued && !stream.pending.is_empty() {
            // Previous packet never completed (lost page): drop it.
            stream.pending.clear();
            stream.discarding = false;
        }

        let mut body_off = pos + 27 + n_segments;
        let mut completed: Vec<usize> = Vec::new(); // packet indexes
        for &seg in segments {
            let seg = seg as usize;
            if !stream.discarding {
                if stream.pending.len() + seg > MAX_OGG_PACKET_BYTES {
                    // Oversized packet: drop it whole.
                    stream.pending.clear();
                    stream.discarding = true;
                    bad_pages += 1;
                } else {
                    stream
                        .pending
                        .extend_from_slice(&data[body_off..body_off + seg]);
                }
            }
            body_off += seg;
            if seg < 255 {
                if stream.discarding {
                    stream.discarding = false;
                } else if total_packets >= MAX_OGG_PACKETS {
                    stream.pending.clear();
                    bad_pages += 1;
                } else {
                    total_packets += 1;
                    let packet = Packet {
                        data: std::mem::take(&mut stream.pending),
                        granule: None,
                    };
                    stream.packets.push(packet);
                    completed.push(stream.packets.len() - 1);
                }
            }
        }
        // Granule policing (RFC 3533): the granule is the
        // position of the last packet ending on the page, or
        // -1 when no packet ends there; BOS carries 0; claims
        // never regress within a stream. A forged or missing
        // claim taints the duration/seek claims (counted in
        // bad_pages) without discarding the packets. An empty
        // EOS page may carry the final granule with no packet
        // ending on it.
        let packet_ends = segments.iter().any(|&seg| seg < 255);
        let empty_eos = eos && segments.is_empty();
        let mut granule_ok = false;
        if granule < -1 || (bos && granule != 0) {
            stream.granule_invalid = true;
            bad_pages += 1;
        } else if granule >= 0 && !packet_ends && !empty_eos {
            stream.granule_invalid = true;
            bad_pages += 1;
        } else if granule == -1 && packet_ends {
            bad_pages += 1;
            if eos {
                // The final position is unclaimed; an earlier
                // granule is not the track length.
                stream.granule_invalid = true;
            }
        } else if granule >= 0 {
            if stream.last_granule_seen.is_some_and(|prev| granule < prev) {
                stream.granule_invalid = true;
                bad_pages += 1;
            } else {
                granule_ok = !stream.granule_invalid;
                stream.last_granule_seen = Some(granule);
            }
        }
        if granule_ok {
            if let Some(&last) = completed.last() {
                stream.packets[last].granule = Some(granule);
            }
            if packet_ends || empty_eos {
                stream.granule_pages.push((granule, pos as u64));
            }
        }
        if eos {
            // EOS is clean only when no packet is left
            // incomplete; a mid-packet EOS is truncation, not
            // a finished stream, and its total is unknown.
            // Either way the serial is retired: a chained
            // stream must re-BOS.
            if stream.pending.is_empty() && !stream.discarding {
                stream.eos = true;
            } else {
                stream.granule_invalid = true;
                bad_pages += 1;
            }
            active.remove(&serial);
        }
        pos += page_len;
    }

    ParsedOgg {
        streams,
        bad_pages,
        skipped_bytes,
    }
}

fn find_capture(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"OggS")
}

/// Vorbis-comment body: vendor string + counted `KEY=value` entries
/// (all lengths little-endian u32). `framing` expects the trailing
/// framing byte Vorbis comment headers carry (OpusTags/FLAC do not).
fn parse_comment(data: &[u8], framing: bool) -> Option<(String, Vec<(String, String)>)> {
    let mut pos = 0usize;
    let take_str = |data: &[u8], pos: &mut usize| -> Option<String> {
        let len = u32::from_le_bytes(data.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
        *pos += 4;
        let bytes = data.get(*pos..*pos + len)?;
        *pos += len;
        Some(String::from_utf8_lossy(bytes).into_owned())
    };
    let vendor: String = take_str(data, &mut pos)?.chars().take(512).collect();
    let count = u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?) as usize;
    pos += 4;
    if count > 4096 {
        return None;
    }
    let mut tags = Vec::new();
    for _ in 0..count {
        let entry = take_str(data, &mut pos)?;
        if let Some((key, value)) = entry.split_once('=') {
            if !key.is_empty() {
                // Display tags are capped; the picture block
                // is base64 cover art and gets a cover-sized
                // cap instead of a display-sized one.
                let value_cap = if key.eq_ignore_ascii_case("METADATA_BLOCK_PICTURE") {
                    8_388_608
                } else if matches!(
                    key.to_ascii_uppercase().as_str(),
                    "LYRICS" | "UNSYNCEDLYRICS" | "UNSYNCED LYRICS"
                ) {
                    // Lyrics are long-form text; the display
                    // cap would silently truncate them.
                    262_144
                } else {
                    4096
                };
                tags.push((
                    key.chars().take(128).collect(),
                    value.chars().take(value_cap).collect(),
                ));
            }
        }
    }
    if framing && data.get(pos).map(|b| b & 1) != Some(1) {
        return None;
    }
    Some((vendor, tags))
}

fn identify(stream: &LogicalStream, complete: bool) -> OggStreamInfo {
    let first: &[u8] = stream
        .packets
        .first()
        .map(|p| p.data.as_slice())
        .unwrap_or(&[]);
    let mut codec = OggCodec::Other("Ogg (unknown codec)".into());
    let mut format = None;
    let mut vendor = None;
    let mut tags = Vec::new();
    // Frames to subtract from granules (Opus pre-skip).
    let mut granule_bias: i64 = 0;
    let mut header_total: Option<u64> = None;

    if first.starts_with(b"\x01vorbis") && first.len() >= 30 {
        codec = OggCodec::Vorbis;
        let channels = first[11] as u16;
        let rate = u32::from_le_bytes(first[12..16].try_into().unwrap());
        if (1..=64).contains(&channels) && (1_000..=768_000).contains(&rate) {
            format = Some(AudioFormat {
                sample_rate: rate,
                channels,
            });
        }
        if let Some(comment) = stream.packets.get(1) {
            if comment.data.starts_with(b"\x03vorbis") {
                if let Some((v, t)) = parse_comment(&comment.data[7..], true) {
                    vendor = Some(v);
                    tags = t;
                }
            }
        }
    } else if first.starts_with(b"OpusHead") && first.len() >= 19 {
        codec = OggCodec::Opus;
        let channels = first[9] as u16;
        granule_bias = u16::from_le_bytes([first[10], first[11]]) as i64;
        if (1..=64).contains(&channels) {
            format = Some(AudioFormat {
                sample_rate: 48_000,
                channels,
            });
        }
        if let Some(comment) = stream.packets.get(1) {
            if comment.data.starts_with(b"OpusTags") {
                if let Some((v, t)) = parse_comment(&comment.data[8..], false) {
                    vendor = Some(v);
                    tags = t;
                }
            }
        }
    } else if first.len() >= 9 && first[0] == 0x7F && &first[1..5] == b"FLAC" {
        codec = OggCodec::Flac;
        if let Ok(blocks) = flac_header_blocks(stream) {
            for (block_type, body) in &blocks {
                match block_type {
                    0 if body.len() >= 34 => {
                        let rate = ((body[10] as u32) << 12)
                            | ((body[11] as u32) << 4)
                            | ((body[12] as u32) >> 4);
                        let channels = (((body[12] >> 1) & 0x07) + 1) as u16;
                        let total = (((body[13] & 0x0F) as u64) << 32)
                            | ((body[14] as u64) << 24)
                            | ((body[15] as u64) << 16)
                            | ((body[16] as u64) << 8)
                            | (body[17] as u64);
                        if rate > 0 {
                            format = Some(AudioFormat {
                                sample_rate: rate,
                                channels,
                            });
                        }
                        if total > 0 {
                            header_total = Some(total);
                        }
                    }
                    4 => {
                        if let Some((v, t)) = parse_comment(body, false) {
                            vendor = Some(v);
                            tags = t;
                        }
                    }
                    _ => {}
                }
            }
        }
    } else if first.starts_with(b"Speex   ") {
        codec = OggCodec::Other("Ogg Speex".into());
    } else if first.starts_with(b"\x80theora") {
        codec = OggCodec::Other("Ogg Theora".into());
    } else if first.starts_with(b"fishead\0") {
        codec = OggCodec::Other("Ogg Skeleton".into());
    }

    // Duration: header total (FLAC STREAMINFO) wins; otherwise the
    // final granule, but only when the data is the whole file or
    // EOS was seen — a head probe of a long file must not report
    // the granule it happened to reach as the track length.
    // A granule is a claim; sanity-bound it by packet
    // count at a generous 65536 frames/packet so
    // sparse-granule streams still pass. Past that it is
    // forged and duration is unknown, not astronomical.
    // Unknown codecs have no granule unit we can vouch for.
    let per_packet_max: Option<u64> = match codec {
        OggCodec::Vorbis | OggCodec::Opus | OggCodec::Flac => Some(65536),
        OggCodec::Other(_) => None,
    };
    let granule_bound = per_packet_max.map(|m| m * stream.packets.len() as u64);
    let plausible = |frames: u64| granule_bound.map(|bound| frames <= bound).unwrap_or(false);
    let granule_total = stream
        .last_granule()
        .map(|g| (g - granule_bias).max(0) as u64)
        .filter(|f| plausible(*f));
    let header_total = header_total.filter(|f| plausible(*f));
    let total_frames = header_total.or(if complete || stream.eos {
        granule_total
    } else {
        None
    });
    let duration_secs = match (format, total_frames) {
        (Some(f), Some(frames)) if f.sample_rate > 0 => Some(frames as f64 / f.sample_rate as f64),
        _ => None,
    };
    let mut seek_points: Vec<(u64, u64)> = Vec::new();
    for &(granule, offset) in &stream.granule_pages {
        let frame = (granule - granule_bias).max(0) as u64;
        if !plausible(frame) {
            continue;
        }
        if seek_points.last().map(|(f, _)| frame > *f).unwrap_or(true) {
            seek_points.push((frame, offset));
        }
    }

    OggStreamInfo {
        serial: stream.serial,
        codec,
        format,
        total_frames,
        duration_secs,
        vendor,
        tags,
        packets: stream.packets.len(),
        pages: stream.pages,
        eos: stream.eos,
        seek_points,
    }
}

/// RFC 5334 header packets -> native FLAC metadata blocks
/// (type, body), plus the index of the first audio packet.
/// The first packet is `\x7F FLAC major minor header-count(2 BE)`
/// followed by `fLaC` and the STREAMINFO block; each remaining
/// metadata block occupies its own packet. The header-count field
/// is recorded by encoders with either convention (including or
/// excluding the first packet), so block structure — the
/// last-metadata-block flag — decides, not the count.
fn flac_header_blocks(stream: &LogicalStream) -> DecodeResult<Vec<(u8, Vec<u8>)>> {
    let (blocks, _) = flac_split(stream)?;
    Ok(blocks)
}

fn flac_split(stream: &LogicalStream) -> DecodeResult<(Vec<(u8, Vec<u8>)>, usize)> {
    let first = &stream
        .packets
        .first()
        .ok_or_else(|| DecodeError::Invalid("Ogg FLAC stream has no packets".into()))?
        .data;
    if first.len() < 9 || first[0] != 0x7F || &first[1..5] != b"FLAC" {
        return Err(DecodeError::Invalid("not an Ogg FLAC stream".into()));
    }
    if first[5] != 1 {
        return Err(DecodeError::Unsupported(format!(
            "Ogg FLAC mapping version {}.{} (only 1.x is supported)",
            first[5], first[6]
        )));
    }
    if first.get(9..13) != Some(b"fLaC".as_slice()) {
        return Err(DecodeError::Invalid(
            "Ogg FLAC first packet lacks the fLaC signature".into(),
        ));
    }
    let mut blocks: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut last_seen = false;
    // Blocks packed into the first packet after the signature
    // (spec: STREAMINFO only, but tolerate more).
    let mut pos = 13usize;
    while pos + 4 <= first.len() && !last_seen {
        let header = first[pos];
        let len = ((first[pos + 1] as usize) << 16)
            | ((first[pos + 2] as usize) << 8)
            | (first[pos + 3] as usize);
        let body = first
            .get(pos + 4..pos + 4 + len)
            .ok_or_else(|| DecodeError::Invalid("Ogg FLAC header block truncated".into()))?;
        blocks.push((header & 0x7F, body.to_vec()));
        last_seen = header & 0x80 != 0;
        pos += 4 + len;
    }
    if blocks.is_empty() || blocks[0].0 != 0 {
        return Err(DecodeError::Invalid(
            "Ogg FLAC first header block is not STREAMINFO".into(),
        ));
    }
    let mut next = 1usize;
    while !last_seen && next < stream.packets.len() {
        let packet = &stream.packets[next].data;
        // A FLAC frame sync here means the encoder never set the
        // last-block flag; treat the rest as audio.
        if packet.len() >= 2 && packet[0] == 0xFF && (packet[1] & 0xFE) == 0xF8 {
            break;
        }
        if packet.len() < 4 {
            return Err(DecodeError::Invalid(
                "Ogg FLAC header packet too small".into(),
            ));
        }
        let header = packet[0];
        let len = ((packet[1] as usize) << 16) | ((packet[2] as usize) << 8) | (packet[3] as usize);
        if len + 4 != packet.len() {
            return Err(DecodeError::Invalid(
                "Ogg FLAC header packet length mismatch".into(),
            ));
        }
        blocks.push((header & 0x7F, packet[4..].to_vec()));
        last_seen = header & 0x80 != 0;
        next += 1;
    }
    Ok((blocks, next))
}

/// Parse a complete Ogg file image into stream facts.
pub fn parse_ogg(data: &[u8]) -> DecodeResult<OggFile> {
    if !data.starts_with(b"OggS") {
        return Err(DecodeError::Invalid("not an Ogg file".into()));
    }
    let parsed = parse_pages(data);
    if parsed.streams.is_empty() {
        return Err(DecodeError::Invalid(
            "Ogg file contains no valid pages".into(),
        ));
    }
    Ok(OggFile {
        streams: parsed.streams.iter().map(|s| identify(s, true)).collect(),
        bad_pages: parsed.bad_pages,
        skipped_bytes: parsed.skipped_bytes,
    })
}

/// Probe the first audio stream from leading bytes (tags always;
/// duration only when EOS is inside the window). `None` when the
/// bytes are not Ogg or carry no audio stream.
pub fn probe_ogg_head(data: &[u8]) -> Option<OggStreamInfo> {
    if !data.starts_with(b"OggS") {
        return None;
    }
    let parsed = parse_pages(data);
    parsed
        .streams
        .iter()
        .map(|s| identify(s, false))
        .find(|s| s.codec.is_audio())
}

enum OggInner {
    Flac(FlacDecoder),
    Vorbis(VorbisDecoder),
}

impl OggInner {
    fn as_decoder(&self) -> &dyn Decoder {
        match self {
            OggInner::Flac(d) => d,
            OggInner::Vorbis(d) => d,
        }
    }
    fn as_decoder_mut(&mut self) -> &mut dyn Decoder {
        match self {
            OggInner::Flac(d) => d,
            OggInner::Vorbis(d) => d,
        }
    }
}

/// Decoder for an Ogg file image. Ogg FLAC decodes via the
/// native FLAC decoder and Ogg Vorbis (floor 0/1) via
/// [`crate::vorbis`]; Opus and invalid-setup Vorbis are
/// indexed only, with the reason kept in `unsupported`.
pub struct OggDecoder {
    info: OggStreamInfo,
    streams: Vec<OggStreamInfo>,
    inner: Option<OggInner>,
    unsupported: Option<String>,
    position: u64,
}

impl OggDecoder {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        if !data.starts_with(b"OggS") {
            return Err(DecodeError::Invalid("not an Ogg file".into()));
        }
        let parsed = parse_pages(&data);
        let streams: Vec<OggStreamInfo> =
            parsed.streams.iter().map(|s| identify(s, true)).collect();
        let audio_idx = streams
            .iter()
            .position(|s| s.codec.is_audio())
            .ok_or_else(|| {
                let names: Vec<&str> = streams.iter().map(|s| s.codec.label()).collect();
                DecodeError::Unsupported(format!(
                    "Ogg file has no Vorbis/Opus/FLAC audio stream (found: {})",
                    if names.is_empty() {
                        "no valid pages".to_string()
                    } else {
                        names.join(", ")
                    }
                ))
            })?;
        let info = streams[audio_idx].clone();
        let mut unsupported: Option<String> = None;
        let inner = if info.codec == OggCodec::Flac {
            let logical = &parsed.streams[audio_idx];
            let (blocks, first_audio) = flac_split(logical)?;
            // Reassemble the native FLAC stream: signature, metadata
            // blocks (last-block flag only on the final one), then
            // the audio packets, each of which is one FLAC frame.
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
            for packet in &logical.packets[first_audio..] {
                native.extend_from_slice(&packet.data);
            }
            Some(OggInner::Flac(FlacDecoder::new(native)?))
        } else if info.codec == OggCodec::Vorbis {
            let logical = &parsed.streams[audio_idx];
            // Header packets: identification, comment, setup.
            // A setup that does not parse keeps
            // the stream indexed-only with the reason named,
            // rather than failing the whole open: tags/duration
            // are still exact.
            let attempt = (|| -> DecodeResult<VorbisDecoder> {
                let id = logical
                    .packets
                    .first()
                    .ok_or_else(|| DecodeError::Invalid("Vorbis stream has no packets".into()))?;
                let setup_packet = logical.packets.get(2).ok_or_else(|| {
                    DecodeError::Invalid("Vorbis stream is missing its setup header".into())
                })?;
                let setup = VorbisSetup::parse(&id.data, &setup_packet.data)?;
                let audio: Vec<Vec<u8>> = logical.packets[3.min(logical.packets.len())..]
                    .iter()
                    .map(|p| p.data.clone())
                    .collect();
                VorbisDecoder::new(setup, audio, info.total_frames)
            })();
            match attempt {
                Ok(decoder) => Some(OggInner::Vorbis(decoder)),
                Err(e) => {
                    unsupported = Some(format!(
                        "Ogg Vorbis is indexed (duration/tags/seek map) but PCM synthesis                          is unavailable for this stream: {e}"
                    ));
                    None
                }
            }
        } else {
            unsupported = Some(format!(
                "{} is indexed (duration/tags/seek map) but PCM synthesis is not                  implemented yet (SILK/CELT; see docs/OPUS_CELT_DESIGN.md)",
                info.codec.label()
            ));
            None
        };
        Ok(Self {
            info,
            streams,
            inner,
            unsupported,
            position: 0,
        })
    }

    pub fn info(&self) -> &OggStreamInfo {
        &self.info
    }
    pub fn streams(&self) -> &[OggStreamInfo] {
        &self.streams
    }
}

impl Decoder for OggDecoder {
    fn codec_name(&self) -> &'static str {
        match self.info.codec {
            OggCodec::Vorbis => "Ogg Vorbis",
            OggCodec::Opus => "Ogg Opus",
            OggCodec::Flac => "Ogg FLAC",
            OggCodec::Other(_) => "Ogg",
        }
    }
    fn format(&self) -> AudioFormat {
        if let Some(inner) = &self.inner {
            return inner.as_decoder().format();
        }
        self.info.format.unwrap_or(AudioFormat {
            sample_rate: 0,
            channels: 0,
        })
    }
    fn total_frames(&self) -> Option<u64> {
        // STREAMINFO total via the inner decoder when it has one;
        // otherwise the Ogg granule total.
        self.inner
            .as_ref()
            .and_then(|d| d.as_decoder().total_frames())
            .or(self.info.total_frames)
    }
    fn position_frames(&self) -> u64 {
        match &self.inner {
            Some(inner) => inner.as_decoder().position_frames(),
            None => self.position,
        }
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        match &mut self.inner {
            Some(inner) => inner.as_decoder_mut().seek_frame(frame),
            None => {
                // The granule seek map is exact even though
                // synthesis is missing.
                self.position = match self.info.total_frames {
                    Some(total) => frame.min(total),
                    None => frame,
                };
                Ok(())
            }
        }
    }
    fn read_frames(&mut self, out: &mut Vec<f32>, max_frames: usize) -> DecodeResult<usize> {
        match &mut self.inner {
            Some(inner) => inner.as_decoder_mut().read_frames(out, max_frames),
            None => Err(DecodeError::Unsupported(
                self.unsupported.clone().unwrap_or_else(|| {
                    format!("{} PCM synthesis is not implemented yet", self.codec_name())
                }),
            )),
        }
    }
    fn decodable(&self) -> bool {
        self.inner.is_some()
    }
    fn unsupported_reason(&self) -> Option<String> {
        if self.inner.is_some() {
            None
        } else {
            self.unsupported.clone()
        }
    }
}

// ---- deepen2 demux/index API (merged with the FLAC-decoding
// OggDecoder above; names adapted where both branches defined
// OggStreamInfo/OggCodec with different shapes) ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OggPacket {
    pub data: Vec<u8>,
    /// Granule of the page that completed this packet, when the
    /// packet ends a page (else None / -1 pages).
    pub granule: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OggDemuxInfo {
    pub serial: u32,
    pub pages: usize,
    pub packets: usize,
    pub crc_errors: usize,
    pub sequence_gaps: usize,
    pub last_granule: Option<i64>,
    pub eos: bool,
}

#[derive(Clone, Debug)]
pub struct OggDemux {
    pub packets: Vec<OggPacket>,
    pub stream: OggDemuxInfo,
    /// Additional serials seen (multiplexed/chained streams are
    /// reported, only the first logical stream is indexed).
    pub extra_serials: Vec<u32>,
}

/// Demux the first logical stream. Corrupt pages (bad CRC) are
pub fn demux_ogg(data: &[u8]) -> DecodeResult<OggDemux> {
    let mut pos = 0usize;
    let mut packets: Vec<OggPacket> = Vec::new();
    let mut partial: Vec<u8> = Vec::new();
    let mut stream = OggDemuxInfo::default();
    let mut extra_serials: Vec<u32> = Vec::new();
    let mut extra_seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut expected_seq: Option<u32> = None;
    let mut saw_page = false;
    // Discarding the tail of a packet whose head was lost
    // (gap, bad CRC, oversize): it must not be delivered as a
    // fresh packet when its final segment arrives.
    let mut discarding = false;
    // Granule/EOS policing parity with parse_pages: a tainted
    // granule claim voids last_granule, EOS retires the serial,
    // and only a BOS page claims the stream.
    let mut granule_invalid = false;
    let mut last_granule_seen: Option<i64> = None;
    let mut ended = false;
    while pos + 27 <= data.len() {
        if &data[pos..pos + 4] != b"OggS" {
            // Resync to next capture pattern.
            match data[pos + 1..].windows(4).position(|w| w == b"OggS") {
                Some(off) => {
                    pos += 1 + off;
                    continue;
                }
                None => break,
            }
        }
        let version = data[pos + 4];
        let header_type = data[pos + 5];
        let granule = i64::from_le_bytes(data[pos + 6..pos + 14].try_into().unwrap());
        let serial = u32::from_le_bytes(data[pos + 14..pos + 18].try_into().unwrap());
        let seq = u32::from_le_bytes(data[pos + 18..pos + 22].try_into().unwrap());
        let crc_stored = u32::from_le_bytes(data[pos + 22..pos + 26].try_into().unwrap());
        let nseg = data[pos + 26] as usize;
        if pos + 27 + nseg > data.len() {
            break;
        }
        let segments = &data[pos + 27..pos + 27 + nseg];
        let body_len: usize = segments.iter().map(|&s| s as usize).sum();
        let page_len = 27 + nseg + body_len;
        if pos + page_len > data.len() {
            break;
        }
        let page = &data[pos..pos + page_len];
        // CRC over the page with the CRC field zeroed
        // (no per-page copy).
        let crc = ogg_crc32_update(
            ogg_crc32_update(ogg_crc32(&page[..22]), &[0, 0, 0, 0]),
            &page[26..],
        );
        let crc_ok = version == 0 && crc == crc_stored;
        pos += page_len;
        if saw_page && serial != stream.serial {
            if extra_serials.len() < MAX_OGG_STREAMS && extra_seen.insert(serial) {
                extra_serials.push(serial);
            }
            continue;
        }
        if !crc_ok {
            // A corrupt first page must not claim the stream
            // identity and demote the real stream to "extra".
            if saw_page {
                stream.pages += 1;
                stream.crc_errors += 1;
                partial.clear();
                discarding = true;
                expected_seq = Some(seq.wrapping_add(1));
            }
            continue;
        }
        let bos = header_type & 0x02 != 0;
        if header_type & !0x07 != 0 || (bos && header_type & 0x01 != 0) {
            // Reserved bits / BOS+continued: not a valid page;
            // it neither claims nor extends the stream.
            if saw_page {
                stream.pages += 1;
                stream.crc_errors += 1;
                partial.clear();
                discarding = true;
                expected_seq = Some(seq.wrapping_add(1));
            }
            continue;
        }
        if ended {
            // Pages after EOS (including a chained re-BOS of
            // the same serial) are not part of this stream.
            stream.crc_errors += 1;
            continue;
        }
        if !saw_page {
            if !bos {
                continue;
            }
            stream.serial = serial;
            saw_page = true;
        }
        if let Some(expected) = expected_seq {
            if seq != expected {
                stream.sequence_gaps += 1;
                if seq.wrapping_sub(expected) > u32::MAX / 2 {
                    // Replay/regression: packets already
                    // delivered; drop the page whole.
                    continue;
                }
                partial.clear();
                discarding = header_type & 0x01 != 0;
            }
        }
        stream.pages += 1;
        expected_seq = Some(seq.wrapping_add(1));
        if header_type & 0x01 == 0 {
            // Not a continued packet: any partial is orphaned.
            partial.clear();
            discarding = false;
        } else if partial.is_empty() {
            // Continued packet whose head page never arrived.
            discarding = true;
        }
        let eos_page = header_type & 0x04 != 0;
        let packet_ends = segments.iter().any(|&seg| seg < 255);
        let empty_eos = eos_page && segments.is_empty();
        let mut granule_ok = false;
        if granule < -1 || (bos && granule != 0) {
            granule_invalid = true;
            stream.crc_errors += 1;
        } else if granule >= 0 && !packet_ends && !empty_eos {
            granule_invalid = true;
            stream.crc_errors += 1;
        } else if granule == -1 && packet_ends {
            stream.crc_errors += 1;
            if eos_page {
                granule_invalid = true;
            }
        } else if granule >= 0 {
            if last_granule_seen.is_some_and(|prev| granule < prev) {
                granule_invalid = true;
                stream.crc_errors += 1;
            } else {
                granule_ok = !granule_invalid;
                last_granule_seen = Some(granule);
            }
        }
        if granule_invalid {
            stream.last_granule = None;
        } else if granule_ok {
            stream.last_granule = Some(granule);
        }
        let mut body_at = 27 + nseg;
        let mut completed: Vec<usize> = Vec::new();
        for &seg in segments.iter() {
            let seg = seg as usize;
            if discarding {
                // Tail of a lost packet: skip to its end.
            } else if partial.len() + seg > MAX_OGG_PACKET_BYTES {
                partial.clear();
                discarding = true;
                stream.crc_errors += 1;
            } else {
                partial.extend_from_slice(&page[body_at..body_at + seg]);
            }
            body_at += seg;
            if seg < 255 {
                if discarding {
                    // A discarded tail completes nothing; it
                    // must not deliver an empty packet.
                    discarding = false;
                    partial.clear();
                } else if packets.len() >= MAX_OGG_PACKETS {
                    partial.clear();
                    stream.crc_errors += 1;
                } else {
                    packets.push(OggPacket {
                        data: std::mem::take(&mut partial),
                        granule: None,
                    });
                    completed.push(packets.len() - 1);
                }
            }
        }
        // The granule belongs to the last packet ending on
        // the page, even if a new packet starts after it.
        if granule_ok {
            if let Some(&last) = completed.last() {
                packets[last].granule = Some(granule);
            }
        }
        if eos_page {
            ended = true;
            if partial.is_empty() && !discarding {
                stream.eos = true;
            } else {
                // Mid-packet EOS is truncation, not a clean
                // end, and the total is unknown.
                granule_invalid = true;
                stream.last_granule = None;
                stream.crc_errors += 1;
            }
        }
    }
    if !saw_page {
        return Err(DecodeError::Invalid("no Ogg pages found".into()));
    }
    stream.packets = packets.len();
    Ok(OggDemux {
        packets,
        stream,
        extra_serials,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VorbisSetupSummary {
    pub codebooks: usize,
    pub floors: usize,
    pub residues: usize,
    pub mappings: usize,
    pub modes: usize,
}

#[derive(Clone, Debug)]
pub struct OggIndex {
    pub codec: OggCodec,
    pub format: AudioFormat,
    pub total_frames: Option<u64>,
    pub tags: Vec<(String, String)>,
    pub vendor: String,
    pub stream: OggDemuxInfo,
    pub extra_serials: Vec<u32>,
    /// Vorbis: (bitrate_max, nominal, min) bps; block sizes.
    pub vorbis_bitrates: Option<(i32, i32, i32)>,
    pub vorbis_block_sizes: Option<(u32, u32)>,
    pub vorbis_setup: Option<VorbisSetupSummary>,
    /// Opus: pre-skip samples at 48 kHz, input sample rate.
    pub opus_pre_skip: Option<u16>,
    pub opus_input_rate: Option<u32>,
    /// Audio packets (excluding headers).
    pub audio_packets: usize,
    position: u64,
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn parse_comment_at(data: &[u8], header_len: usize) -> (String, Vec<(String, String)>) {
    let mut at = header_len;
    let read_str = |data: &[u8], at: &mut usize| -> Option<String> {
        let len = le_u32(data, *at)? as usize;
        *at += 4;
        let bytes = data.get(*at..*at + len)?;
        *at += len;
        Some(String::from_utf8_lossy(bytes).into_owned())
    };
    let vendor: String = read_str(data, &mut at)
        .unwrap_or_default()
        .chars()
        .take(512)
        .collect();
    let count = le_u32(data, at).unwrap_or(0) as usize;
    at += 4;
    let mut tags = Vec::new();
    for _ in 0..count.min(4096) {
        let Some(entry) = read_str(data, &mut at) else {
            break;
        };
        if let Some((k, v)) = entry.split_once('=') {
            let value_cap = if k.eq_ignore_ascii_case("METADATA_BLOCK_PICTURE") {
                8_388_608
            } else {
                4096
            };
            tags.push((
                k.to_ascii_uppercase().chars().take(128).collect(),
                v.chars().take(value_cap).collect(),
            ));
        }
    }
    (vendor, tags)
}

/// LSB-first bit reader for the Vorbis setup header.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> BitReader<'a> {
    fn read(&mut self, bits: usize) -> Option<u32> {
        let mut value = 0u32;
        for i in 0..bits {
            let byte = *self.data.get(self.pos / 8)?;
            let bit = (byte >> (self.pos % 8)) & 1;
            value |= (bit as u32) << i;
            self.pos += 1;
        }
        Some(value)
    }
}

/// Count setup-header structures. Returns None on any structural
/// inconsistency (the file is then labeled setup-unparsed rather
/// than guessed at). This walks the real Vorbis I setup grammar:
/// codebooks, time placeholders, floors, residues, mappings,
/// modes — enough to validate, not to synthesize.
fn parse_vorbis_setup(data: &[u8], channels: u16) -> Option<VorbisSetupSummary> {
    // data starts after "\x05vorbis".
    let mut r = BitReader { data, pos: 0 };
    let codebooks = r.read(8)? as usize + 1;
    for _ in 0..codebooks {
        if r.read(24)? != 0x5643_42 {
            return None; // "BCV" sync
        }
        let dimensions = r.read(16)?;
        let entries = r.read(24)?;
        if dimensions > 1024 || entries > 262_144 {
            return None;
        }
        if r.read(1)? == 1 {
            // Ordered codeword lengths.
            let mut current = r.read(5)? + 1;
            let mut count = 0u32;
            while count < entries {
                let bits = 32 - (entries - count).leading_zeros();
                count += r.read(bits as usize)?;
                current += 1;
                if current > 32 {
                    return None;
                }
            }
            if count != entries {
                return None;
            }
        } else {
            let sparse = r.read(1)? == 1;
            for _ in 0..entries {
                if !sparse || r.read(1)? == 1 {
                    r.read(5)?;
                }
            }
        }
        let lookup_type = r.read(4)?;
        if lookup_type > 2 {
            return None;
        }
        if lookup_type != 0 {
            r.read(32)?; // minimum value
            r.read(32)?; // delta value
            let value_bits = r.read(4)? + 1;
            let sequence_p = r.read(1)?;
            let _ = sequence_p;
            let values: u64 = if lookup_type == 1 {
                // lookup1_values: largest root.
                let mut v = 1u32;
                while v
                    .checked_pow(dimensions.max(1))
                    .map_or(false, |p| p <= entries)
                {
                    v += 1;
                }
                (v - 1) as u64
            } else {
                // u64: entries*dimensions overflows u32 for
                // forged headers (panic in debug).
                entries as u64 * dimensions as u64
            };
            // Each multiplicand consumes value_bits from the
            // packet; a count past the remaining bits is
            // forged, not a long loop.
            let remaining_bits = (data.len() * 8).saturating_sub(r.pos) as u64;
            if values > remaining_bits / value_bits.max(1) as u64 {
                return None;
            }
            for _ in 0..values {
                r.read(value_bits as usize)?;
            }
        }
    }
    let times = r.read(6)? as usize + 1;
    for _ in 0..times {
        if r.read(16)? != 0 {
            return None;
        }
    }
    let floors = r.read(6)? as usize + 1;
    for _ in 0..floors {
        let floor_type = r.read(16)?;
        match floor_type {
            0 => {
                r.read(8)?; // order
                r.read(16)?; // rate
                r.read(16)?; // bark map size
                r.read(6)?; // amplitude bits
                r.read(8)?; // amplitude offset
                let books = r.read(4)? as usize + 1;
                for _ in 0..books {
                    r.read(8)?;
                }
            }
            1 => {
                let partitions = r.read(5)? as usize;
                let mut partition_classes = Vec::new();
                let mut max_class = 0u32;
                for _ in 0..partitions {
                    let class = r.read(4)?;
                    partition_classes.push(class);
                    max_class = max_class.max(class);
                }
                let mut class_dims = Vec::new();
                for _ in 0..=max_class {
                    let dim = r.read(3)? + 1;
                    class_dims.push(dim);
                    let subclasses = r.read(2)?;
                    if subclasses != 0 {
                        r.read(8)?; // masterbooks
                    }
                    for _ in 0..(1usize << subclasses) {
                        r.read(8)?; // subclass book + 1 (0 = unused)
                    }
                }
                r.read(2)?; // multiplier - 1
                let range_bits = r.read(4)?;
                // X[0]=0 and X[1]=1<<range_bits are implicit.
                for &class in &partition_classes {
                    let dim = class_dims[class as usize];
                    for _ in 0..dim {
                        r.read(range_bits as usize)?;
                    }
                }
            }
            _ => return None,
        }
    }
    let residues = r.read(6)? as usize + 1;
    for _ in 0..residues {
        let residue_type = r.read(16)?;
        if residue_type > 2 {
            return None;
        }
        r.read(24)?; // begin
        r.read(24)?; // end
        let partition_size = r.read(24)? + 1;
        let _ = partition_size;
        let classifications = r.read(6)? + 1;
        r.read(8)?; // classbook
        let mut cascade = Vec::new();
        for _ in 0..classifications {
            let low = r.read(3)?;
            let high = if r.read(1)? == 1 { r.read(5)? } else { 0 };
            cascade.push((high << 3) | low);
        }
        for &bits in &cascade {
            for stage in 0..8 {
                if bits & (1 << stage) != 0 {
                    r.read(8)?; // book
                }
            }
        }
    }
    let mappings = r.read(6)? as usize + 1;
    for _ in 0..mappings {
        if r.read(16)? != 0 {
            return None; // only mapping type 0 exists
        }
        let submaps = if r.read(1)? == 1 { r.read(4)? + 1 } else { 1 };
        if r.read(1)? == 1 {
            let coupling_steps = r.read(8)? + 1;
            let channel_bits = {
                let mut v = 1u32;
                let mut bits = 0usize;
                while v < channels as u32 {
                    v <<= 1;
                    bits += 1;
                }
                bits
            };
            for _ in 0..coupling_steps {
                r.read(channel_bits)?;
                r.read(channel_bits)?;
            }
        }
        if r.read(2)? != 0 {
            return None; // reserved
        }
        if submaps > 1 {
            for _ in 0..channels {
                r.read(4)?;
            }
        }
        for _ in 0..submaps {
            r.read(8)?; // time config (discarded)
            r.read(8)?; // floor
            r.read(8)?; // residue
        }
    }
    let modes = r.read(6)? as usize + 1;
    for _ in 0..modes {
        r.read(1)?; // blockflag
        r.read(16)?; // window type
        r.read(16)?; // transform type
        r.read(8)?; // mapping
    }
    if r.read(1)? != 1 {
        return None; // framing bit
    }
    Some(VorbisSetupSummary {
        codebooks,
        floors,
        residues,
        mappings,
        modes,
    })
}

/// Opus TOC byte: mode/bandwidth/frame-duration/stereo + frame
/// count code. Returns (mode name, bandwidth, frame duration in
/// 48 kHz samples, stereo, frame count code).
pub fn parse_opus_toc(toc: u8) -> (&'static str, &'static str, u32, bool, u8) {
    let config = toc >> 3;
    let stereo = toc & 0x04 != 0;
    let code = toc & 0x03;
    // RFC 6716 table 2: config -> mode, bandwidth, frame duration.
    let (mode, bandwidth, dur_ms_x10): (&str, &str, u32) = match config {
        0..=3 => ("SILK", "NB", [100, 200, 400, 600][(config % 4) as usize]),
        4..=7 => ("SILK", "MB", [100, 200, 400, 600][(config % 4) as usize]),
        8..=11 => ("SILK", "WB", [100, 200, 400, 600][(config % 4) as usize]),
        12..=13 => ("Hybrid", "SWB", [100, 200][(config % 2) as usize]),
        14..=15 => ("Hybrid", "FB", [100, 200][(config % 2) as usize]),
        16..=19 => ("CELT", "NB", [25, 50, 100, 200][(config % 4) as usize]),
        20..=23 => ("CELT", "WB", [25, 50, 100, 200][(config % 4) as usize]),
        24..=27 => ("CELT", "SWB", [25, 50, 100, 200][(config % 4) as usize]),
        _ => ("CELT", "FB", [25, 50, 100, 200][(config % 4) as usize]),
    };
    (mode, bandwidth, dur_ms_x10 * 48 / 10, stereo, code)
}

/// Duration of one Opus packet in 48 kHz samples (TOC + frame
/// count code; code 3 reads the frame-count byte).
pub fn opus_packet_samples(packet: &[u8]) -> Option<u32> {
    let toc = *packet.first()?;
    let (_, _, frame_samples, _, code) = parse_opus_toc(toc);
    let frames = match code {
        0 => 1,
        1 | 2 => 2,
        _ => (*packet.get(1)? & 0x3F) as u32,
    };
    if frames == 0 {
        return None;
    }
    Some(frame_samples * frames)
}

impl OggIndex {
    pub fn new(data: Vec<u8>) -> DecodeResult<Self> {
        let demux = demux_ogg(&data)?;
        let first = demux
            .packets
            .first()
            .ok_or_else(|| DecodeError::Invalid("Ogg stream has no packets".into()))?;
        let mut index = OggIndex {
            codec: OggCodec::Other("unknown".into()),
            format: AudioFormat {
                sample_rate: 0,
                channels: 0,
            },
            total_frames: None,
            tags: Vec::new(),
            vendor: String::new(),
            stream: demux.stream.clone(),
            extra_serials: demux.extra_serials.clone(),
            vorbis_bitrates: None,
            vorbis_block_sizes: None,
            vorbis_setup: None,
            opus_pre_skip: None,
            opus_input_rate: None,
            audio_packets: 0,
            position: 0,
        };
        if first.data.len() >= 30 && &first.data[1..7] == b"vorbis" && first.data[0] == 1 {
            // Vorbis identification header.
            let p = &first.data;
            let channels = p[11] as u16;
            let rate = le_u32(p, 12).unwrap_or(0);
            if channels == 0 || channels > 64 || !(1_000..=768_000).contains(&rate) {
                return Err(DecodeError::Invalid(
                    "Vorbis identification header channels/rate out of range".into(),
                ));
            }
            index.codec = OggCodec::Vorbis;
            index.format = AudioFormat {
                sample_rate: rate,
                channels,
            };
            index.vorbis_bitrates = Some((
                le_i32(p, 16).unwrap_or(0),
                le_i32(p, 20).unwrap_or(0),
                le_i32(p, 24).unwrap_or(0),
            ));
            let blocksizes = p[28];
            let (short, long) = (1u32 << (blocksizes & 0x0F), 1u32 << (blocksizes >> 4));
            index.vorbis_block_sizes =
                if (64..=8192).contains(&short) && short <= long && long <= 8192 {
                    Some((short, long))
                } else {
                    None
                };
            for packet in demux.packets.iter().skip(1).take(2) {
                if packet.data.len() >= 7 && &packet.data[1..7] == b"vorbis" {
                    match packet.data[0] {
                        3 => {
                            let (vendor, tags) = parse_comment_at(&packet.data, 7);
                            index.vendor = vendor;
                            index.tags = tags;
                        }
                        5 => {
                            index.vorbis_setup = parse_vorbis_setup(&packet.data[7..], channels);
                        }
                        _ => {}
                    }
                }
            }
            index.audio_packets = demux.packets.len().saturating_sub(3);
            index.total_frames = demux
                .stream
                .last_granule
                .filter(|g| *g >= 0)
                .map(|g| g as u64)
                .filter(|f| *f <= 65536 * demux.packets.len() as u64);
        } else if first.data.len() >= 19 && &first.data[0..8] == b"OpusHead" {
            let p = &first.data;
            let channels = p[9] as u16;
            let pre_skip = u16::from_le_bytes(p[10..12].try_into().unwrap());
            let input_rate = le_u32(p, 12).unwrap_or(0);
            index.codec = OggCodec::Opus;
            // Opus always decodes at 48 kHz (RFC 7845).
            if channels == 0 || channels > 64 {
                return Err(DecodeError::Invalid(
                    "OpusHead channel count out of range".into(),
                ));
            }
            index.format = AudioFormat {
                sample_rate: 48_000,
                channels,
            };
            index.opus_pre_skip = Some(pre_skip);
            index.opus_input_rate = Some(input_rate);
            if let Some(tags_packet) = demux.packets.get(1) {
                if tags_packet.data.len() >= 8 && &tags_packet.data[0..8] == b"OpusTags" {
                    let (vendor, tags) = parse_comment_at(&tags_packet.data, 8);
                    index.vendor = vendor;
                    index.tags = tags;
                }
            }
            let audio = &demux.packets[2.min(demux.packets.len())..];
            index.audio_packets = audio.len();
            // Granule is authoritative (includes pre-skip); fall
            // back to summing packet durations.
            let packet_sum: u64 = audio
                .iter()
                .filter_map(|p| opus_packet_samples(&p.data))
                .map(|s| s as u64)
                .sum();
            index.total_frames = match demux.stream.last_granule.filter(|g| *g >= 0) {
                // Granule past what the packets can hold is
                // forged; the packet sum is the honest total.
                Some(granule) if (granule as u64) <= 65536 * demux.packets.len() as u64 => {
                    Some((granule as u64).saturating_sub(pre_skip as u64))
                }
                _ => Some(packet_sum.saturating_sub(pre_skip as u64)),
            };
        } else if first.data.len() >= 9 && &first.data[0..5] == b"\x7fFLAC" {
            index.codec = OggCodec::Flac;
            index.audio_packets = demux.packets.len().saturating_sub(1);
            // STREAMINFO follows the mapping header; rate/channels
            // live at fixed offsets when present.
            if let Some(info) = demux.packets.get(1) {
                if info.data.len() >= 34 {
                    let rate = ((info.data[10] as u32) << 12)
                        | ((info.data[11] as u32) << 4)
                        | ((info.data[12] as u32) >> 4);
                    let channels = (((info.data[12] >> 1) & 0x07) as u16) + 1;
                    index.format = AudioFormat {
                        sample_rate: rate,
                        channels,
                    };
                }
            }
            index.total_frames = demux
                .stream
                .last_granule
                .filter(|g| *g >= 0)
                .map(|g| g as u64)
                .filter(|f| *f <= 65536 * demux.packets.len() as u64);
        } else {
            index.audio_packets = demux.packets.len();
        }
        Ok(index)
    }

    pub fn synthesis_gap(&self) -> String {
        match &self.codec {
            OggCodec::Vorbis => {
                "Vorbis floor-1 synthesis decodes via OggDecoder; OggIndex is the                  index-only view"
                    .into()
            }
            OggCodec::Opus => "Opus is demuxed/indexed (TOC, tags, exact duration) but PCM \
                 synthesis (SILK/CELT) is not implemented yet"
                .into(),
            OggCodec::Flac => {
                "FLAC-in-Ogg decodes via OggDecoder; OggIndex is the index-only view".into()
            }
            OggCodec::Other(name) => {
                format!("Ogg container with codec {name}; no PCM decoder")
            }
        }
    }
}

impl Decoder for OggIndex {
    fn codec_name(&self) -> &'static str {
        match &self.codec {
            OggCodec::Vorbis => "Ogg Vorbis",
            OggCodec::Opus => "Ogg Opus",
            OggCodec::Flac => "Ogg FLAC",
            OggCodec::Other(_) => "Ogg (unknown codec)",
        }
    }
    fn format(&self) -> AudioFormat {
        self.format
    }
    fn total_frames(&self) -> Option<u64> {
        self.total_frames
    }
    fn position_frames(&self) -> u64 {
        self.position
    }
    fn seek_frame(&mut self, frame: u64) -> DecodeResult<()> {
        self.position = frame.min(self.total_frames.unwrap_or(frame));
        Ok(())
    }
    fn read_frames(&mut self, _out: &mut Vec<f32>, _max: usize) -> DecodeResult<usize> {
        Err(DecodeError::Unsupported(self.synthesis_gap()))
    }
    fn decodable(&self) -> bool {
        false
    }
    fn unsupported_reason(&self) -> Option<String> {
        Some(self.synthesis_gap())
    }
}

#[cfg(test)]
#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::ogg_crc32;

    pub const BOS: u8 = 0x02;
    pub const EOS: u8 = 0x04;
    pub const CONTINUED: u8 = 0x01;

    pub fn last_capture(data: &[u8]) -> usize {
        data.windows(4).rposition(|w| w == b"OggS").unwrap()
    }

    /// One Ogg page from raw segment payloads (each <= 255 bytes).
    pub fn page(serial: u32, seq: u32, flags: u8, granule: i64, segments: &[&[u8]]) -> Vec<u8> {
        let mut out = b"OggS".to_vec();
        out.push(0); // version
        out.push(flags);
        out.extend_from_slice(&granule.to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        out.push(segments.len() as u8);
        for seg in segments {
            assert!(seg.len() <= 255);
            out.push(seg.len() as u8);
        }
        for seg in segments {
            out.extend_from_slice(seg);
        }
        let crc = ogg_crc32(&out);
        out[22..26].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Page carrying whole packets (lacing applied per packet).
    pub fn packet_page(
        serial: u32,
        seq: u32,
        flags: u8,
        granule: i64,
        packets: &[&[u8]],
    ) -> Vec<u8> {
        let mut segments: Vec<&[u8]> = Vec::new();
        for packet in packets {
            let mut rest = *packet;
            loop {
                let take = rest.len().min(255);
                segments.push(&rest[..take]);
                rest = &rest[take..];
                if take < 255 {
                    break;
                }
                if rest.is_empty() {
                    segments.push(&[]);
                    break;
                }
            }
        }
        page(serial, seq, flags, granule, &segments)
    }

    pub fn comment_body(vendor: &str, tags: &[(&str, &str)], framing: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
        out.extend_from_slice(vendor.as_bytes());
        out.extend_from_slice(&(tags.len() as u32).to_le_bytes());
        for (k, v) in tags {
            let entry = format!("{k}={v}");
            out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
            out.extend_from_slice(entry.as_bytes());
        }
        if framing {
            out.push(1);
        }
        out
    }

    pub fn vorbis_id(channels: u8, rate: u32) -> Vec<u8> {
        let mut p = b"\x01vorbis".to_vec();
        p.extend_from_slice(&0u32.to_le_bytes()); // version
        p.push(channels);
        p.extend_from_slice(&rate.to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes()); // bitrate max
        p.extend_from_slice(&128_000i32.to_le_bytes()); // nominal
        p.extend_from_slice(&0i32.to_le_bytes()); // min
        p.push(0xB8); // blocksizes
        p.push(1); // framing
        p
    }

    pub fn vorbis_file() -> Vec<u8> {
        let id = vorbis_id(2, 44_100);
        let mut comment = b"\x03vorbis".to_vec();
        comment.extend(comment_body(
            "crabby-test",
            &[
                ("TITLE", "Test Song"),
                ("ARTIST", "Tester"),
                ("TRACKNUMBER", "3/9"),
            ],
            true,
        ));
        let setup = b"\x05vorbis-setup-bytes".to_vec();
        let mut out = packet_page(7, 0, BOS, 0, &[&id]);
        out.extend(packet_page(7, 1, 0, 0, &[&comment, &setup]));
        out.extend(packet_page(7, 2, 0, 44_100, &[&[0xAA; 40]]));
        out.extend(packet_page(7, 3, EOS, 88_200, &[&[0xBB; 30]]));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::*;
    use super::*;
    use crate::flac::test_fixtures as flac_fixtures;

    #[test]
    fn crc_matches_bitwise_reference() {
        // Independent bit-at-a-time implementation of RFC 3533 CRC.
        fn reference(data: &[u8]) -> u32 {
            let mut crc = 0u32;
            for &b in data {
                crc ^= (b as u32) << 24;
                for _ in 0..8 {
                    crc = if crc & 0x8000_0000 != 0 {
                        (crc << 1) ^ 0x04C1_1DB7
                    } else {
                        crc << 1
                    };
                }
            }
            crc
        }
        assert_eq!(ogg_crc32(b""), 0);
        for sample in [&b"OggS"[..], b"123456789", &[0xFF; 300]] {
            assert_eq!(ogg_crc32(sample), reference(sample));
        }
    }

    #[test]
    fn vorbis_indexed_with_tags_duration_and_seek_map() {
        let data = vorbis_file();
        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.bad_pages, 0);
        let info = file.audio_stream().unwrap();
        assert_eq!(info.codec, OggCodec::Vorbis);
        assert_eq!(
            info.format,
            Some(AudioFormat {
                sample_rate: 44_100,
                channels: 2
            })
        );
        assert_eq!(info.total_frames, Some(88_200));
        assert_eq!(info.duration_secs, Some(2.0));
        assert_eq!(info.vendor.as_deref(), Some("crabby-test"));
        assert_eq!(info.tag("title"), Some("Test Song"));
        assert_eq!(info.tag("ARTIST"), Some("Tester"));
        assert!(info.eos);
        // Seek checkpoints at each granule-bearing page.
        let frames: Vec<u64> = info.seek_points.iter().map(|(f, _)| *f).collect();
        assert_eq!(frames, vec![0, 44_100, 88_200]);

        let mut dec = OggDecoder::new(data).unwrap();
        assert_eq!(dec.codec_name(), "Ogg Vorbis");
        // The synthetic setup packet is not a real setup header,
        // so this stream stays indexed-only with the reason named
        // (real encoder files decode; see the fixture test).
        assert!(!dec.decodable());
        assert_eq!(dec.total_frames(), Some(88_200));
        dec.seek_frame(999_999).unwrap();
        assert_eq!(dec.position_frames(), 88_200);
        let mut out = Vec::new();
        match dec.read_frames(&mut out, 16) {
            Err(DecodeError::Unsupported(msg)) => {
                assert!(msg.contains("setup"), "{msg}")
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[test]
    fn opus_duration_subtracts_preskip() {
        let mut head = b"OpusHead".to_vec();
        head.push(1); // version
        head.push(2); // channels
        head.extend_from_slice(&312u16.to_le_bytes()); // pre-skip
        head.extend_from_slice(&44_100u32.to_le_bytes()); // input rate
        head.extend_from_slice(&0i16.to_le_bytes()); // gain
        head.push(0); // mapping family
        let mut tags = b"OpusTags".to_vec();
        tags.extend(comment_body(
            "crabby-test",
            &[("TITLE", "Opus Song")],
            false,
        ));
        let mut data = packet_page(9, 0, BOS, 0, &[&head]);
        data.extend(packet_page(9, 1, 0, 0, &[&tags]));
        // Final granule includes the 312 pre-skip samples.
        data.extend(packet_page(9, 2, EOS, 48_312, &[&[0x00; 20]]));

        let file = parse_ogg(&data).unwrap();
        let info = file.audio_stream().unwrap();
        assert_eq!(info.codec, OggCodec::Opus);
        assert_eq!(info.format.unwrap().sample_rate, 48_000);
        assert_eq!(info.total_frames, Some(48_000));
        assert_eq!(info.duration_secs, Some(1.0));
        assert_eq!(info.tag("TITLE"), Some("Opus Song"));
    }

    /// Ogg FLAC: STREAMINFO + comment header packets, then two
    /// verbatim stereo frames; granules track cumulative samples.
    fn ogg_flac_file() -> (Vec<u8>, Vec<i64>, Vec<i64>) {
        let left: Vec<i64> = (0..16).map(|i| i * 1000 - 8000).collect();
        let right: Vec<i64> = (0..16).map(|i| 8000 - i * 500).collect();
        // Native header with last-block flag cleared: a comment
        // block follows in its own packet.
        let mut native_head = flac_fixtures::streaminfo(44_100, 2, 16, 32, &[]);
        native_head[4] = 0x00;
        let mut first = vec![0x7F];
        first.extend_from_slice(b"FLAC");
        first.push(1); // major
        first.push(0); // minor
        first.extend_from_slice(&2u16.to_be_bytes()); // header packets
        first.extend_from_slice(&native_head);

        let comment = comment_body("crabby-test", &[("TITLE", "Flac Song")], false);
        let mut comment_packet = vec![0x80 | 4];
        comment_packet.extend_from_slice(&[
            (comment.len() >> 16) as u8,
            (comment.len() >> 8) as u8,
            comment.len() as u8,
        ]);
        comment_packet.extend_from_slice(&comment);

        let frame1 = flac_fixtures::frame(16, 1, 0, |bw| {
            for samples in [&left, &right] {
                bw.bits(0, 1);
                bw.bits(0b000001, 6); // verbatim
                bw.bits(0, 1);
                for s in samples {
                    bw.signed(*s, 16);
                }
            }
        });
        let frame2 = flac_fixtures::frame(16, 1, 16, |bw| {
            for v in [16384i64, -16384] {
                bw.bits(0, 1);
                bw.bits(0b000000, 6); // constant
                bw.bits(0, 1);
                bw.signed(v, 16);
            }
        });

        let mut data = packet_page(3, 0, BOS, 0, &[&first]);
        data.extend(packet_page(3, 1, 0, 0, &[&comment_packet]));
        data.extend(packet_page(3, 2, 0, 16, &[&frame1]));
        data.extend(packet_page(3, 3, EOS, 32, &[&frame2]));
        (data, left, right)
    }

    #[test]
    fn ogg_flac_decodes_real_pcm_and_seeks() {
        let (data, left, right) = ogg_flac_file();
        let file = parse_ogg(&data).unwrap();
        let info = file.audio_stream().unwrap();
        assert_eq!(info.codec, OggCodec::Flac);
        assert!(info.codec.decodable());
        assert_eq!(info.tag("TITLE"), Some("Flac Song"));
        assert_eq!(info.total_frames, Some(32));

        let mut dec = OggDecoder::new(data).unwrap();
        assert_eq!(dec.codec_name(), "Ogg FLAC");
        assert!(dec.decodable());
        assert_eq!(dec.format().sample_rate, 44_100);
        let mut out = Vec::new();
        loop {
            let n = dec.read_frames(&mut out, 7).unwrap();
            if n == 0 {
                break;
            }
        }
        assert_eq!(out.len(), 64);
        for i in 0..16 {
            assert_eq!(out[i * 2], left[i] as f32 / 32768.0);
            assert_eq!(out[i * 2 + 1], right[i] as f32 / 32768.0);
            assert_eq!(out[32 + i * 2], 0.5);
            assert_eq!(out[32 + i * 2 + 1], -0.5);
        }
        dec.seek_frame(16).unwrap();
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 4).unwrap(), 4);
        assert_eq!(tail, vec![0.5, -0.5, 0.5, -0.5, 0.5, -0.5, 0.5, -0.5]);
    }

    #[test]
    fn packet_spanning_pages_reassembles() {
        // A 600-byte comment packet split across two pages: the
        // first page ends mid-packet (255 lacing), the second is
        // flagged continued.
        let id = vorbis_id(1, 22_050);
        let long_title = "x".repeat(560);
        let mut comment = b"\x03vorbis".to_vec();
        comment.extend(comment_body("v", &[("TITLE", &long_title)], true));
        assert!(comment.len() > 510);
        let mut data = packet_page(5, 0, BOS, 0, &[&id]);
        data.extend(page(5, 1, 0, -1, &[&comment[..255], &comment[255..510]]));
        data.extend(packet_page(5, 2, EOS, 22_050, &[&comment[510..]]));
        // Note: packet_page laces the tail as its own packet shape;
        // reassembly only cares that segments continue the packet.
        // The tail page needs the continued flag, so rebuild it:
        let tail_start = data.len() - packet_page(5, 2, EOS, 22_050, &[&comment[510..]]).len();
        data.truncate(tail_start);
        data.extend(page(5, 2, CONTINUED | EOS, 22_050, &[&comment[510..]]));

        let info = parse_ogg(&data).unwrap().audio_stream().unwrap().clone();
        assert_eq!(info.tag("TITLE"), Some(long_title.as_str()));
        assert_eq!(info.total_frames, Some(22_050));
    }

    #[test]
    fn multiplexed_and_chained_streams() {
        // Theora (serial 1) multiplexed with Vorbis (serial 2).
        let theora = b"\x80theora-video-head".to_vec();
        let id = vorbis_id(2, 48_000);
        let mut data = packet_page(1, 0, BOS, 0, &[&theora]);
        data.extend(packet_page(2, 0, BOS, 0, &[&id]));
        data.extend(packet_page(1, 1, EOS, 30, &[&[1u8; 10]]));
        data.extend(packet_page(2, 1, EOS, 48_000, &[&[2u8; 10]]));
        // Chained: a second Vorbis stream after EOS, serial reused.
        data.extend(packet_page(2, 0, BOS, 0, &[&id]));
        data.extend(packet_page(2, 1, EOS, 24_000, &[&[3u8; 10]]));

        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.streams.len(), 3);
        assert_eq!(file.streams[0].codec, OggCodec::Other("Ogg Theora".into()));
        let audio = file.audio_stream().unwrap();
        assert_eq!(audio.serial, 2);
        assert_eq!(audio.total_frames, Some(48_000));
        assert_eq!(file.streams[2].total_frames, Some(24_000));
    }

    #[test]
    fn corrupt_page_and_garbage_resync() {
        let good = vorbis_file();
        // Corrupt one audio page's payload (CRC now wrong) and put
        // garbage before the stream; headers/tags must survive.
        let mut data = b"garbage!".to_vec();
        data.extend_from_slice(&good);
        let last_page = last_capture(&data);
        let payload = last_page + 27 + 1;
        data[payload] ^= 0xFF;
        // parse_ogg requires the capture pattern up front; the
        // decoder path does too, so test resync on a sliced image
        // starting at the first page.
        let sliced = &data[8..];
        let file = parse_ogg(sliced).unwrap();
        assert_eq!(file.bad_pages, 1);
        let info = file.audio_stream().unwrap();
        assert_eq!(info.tag("TITLE"), Some("Test Song"));
        // Final page dropped: duration falls back to the previous
        // granule rather than failing.
        assert_eq!(info.total_frames, Some(44_100));
    }

    #[test]
    fn head_probe_gates_duration_on_eos() {
        let full = vorbis_file();
        // Everything except the final EOS page.
        let head = &full[..last_capture(&full)];
        let info = probe_ogg_head(head).unwrap();
        assert_eq!(info.tag("TITLE"), Some("Test Song"));
        assert_eq!(info.total_frames, None);
        assert_eq!(info.duration_secs, None);
        let info = probe_ogg_head(&full).unwrap();
        assert_eq!(info.total_frames, Some(88_200));
        assert!(probe_ogg_head(b"not ogg at all").is_none());
    }

    #[test]
    fn unknown_and_non_audio_streams_are_honest() {
        let skeleton = b"fishead\0skeleton-head".to_vec();
        let data = packet_page(1, 0, BOS | EOS, 0, &[&skeleton]);
        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.streams[0].codec.label(), "Ogg Skeleton");
        assert!(file.audio_stream().is_none());
        match OggDecoder::new(data) {
            Err(DecodeError::Unsupported(msg)) => {
                assert!(msg.contains("Skeleton"), "{msg}")
            }
            Err(e) => panic!("expected Unsupported, got {e}"),
            Ok(_) => panic!("expected Unsupported, got a decoder"),
        }
        assert!(parse_ogg(b"RIFF....WAVE").is_err());
        // Truncated final page: earlier pages still parse.
        let mut truncated = vorbis_file();
        truncated.truncate(truncated.len() - 5);
        let info = parse_ogg(&truncated)
            .unwrap()
            .audio_stream()
            .unwrap()
            .clone();
        assert_eq!(info.total_frames, Some(44_100));
    }
}

#[cfg(test)]
mod tests_deepen2 {
    use super::*;

    fn page(serial: u32, seq: u32, granule: i64, header_type: u8, packets: &[&[u8]]) -> Vec<u8> {
        let mut segments = Vec::new();
        let mut body = Vec::new();
        for packet in packets {
            let mut remaining = packet.len();
            loop {
                let take = remaining.min(255);
                segments.push(take as u8);
                if take < 255 {
                    break;
                }
                remaining -= 255;
                if remaining == 0 {
                    segments.push(0);
                    break;
                }
            }
            body.extend_from_slice(packet);
        }
        let mut page = Vec::new();
        page.extend_from_slice(b"OggS");
        page.push(0);
        page.push(header_type);
        page.extend_from_slice(&granule.to_le_bytes());
        page.extend_from_slice(&serial.to_le_bytes());
        page.extend_from_slice(&seq.to_le_bytes());
        page.extend_from_slice(&[0; 4]);
        page.push(segments.len() as u8);
        page.extend_from_slice(&segments);
        page.extend_from_slice(&body);
        let crc = ogg_crc32(&page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        page
    }

    fn vorbis_id() -> Vec<u8> {
        let mut p = vec![1u8];
        p.extend_from_slice(b"vorbis");
        p.extend_from_slice(&0u32.to_le_bytes()); // version
        p.push(2); // channels
        p.extend_from_slice(&44100u32.to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&128000i32.to_le_bytes());
        p.extend_from_slice(&0i32.to_le_bytes());
        p.push((11 << 4) | 8); // block sizes 256 / 2048
        p.push(1); // framing
        p
    }

    fn vorbis_comment() -> Vec<u8> {
        let mut p = vec![3u8];
        p.extend_from_slice(b"vorbis");
        let vendor = b"test-encoder";
        p.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
        p.extend_from_slice(vendor);
        p.extend_from_slice(&1u32.to_le_bytes());
        let tag = b"TITLE=Tone";
        p.extend_from_slice(&(tag.len() as u32).to_le_bytes());
        p.extend_from_slice(tag);
        p.push(1);
        p
    }

    #[test]
    fn vorbis_index_headers_tags_duration_honest_read() {
        let mut data = page(7, 0, 0, 0x02, &[&vorbis_id()]);
        data.extend(page(7, 1, 0, 0, &[&vorbis_comment(), &[5u8; 8]]));
        data.extend(page(7, 2, 11025, 0x04, &[&[0u8; 40], &[0u8; 40]]));
        let mut idx = OggIndex::new(data).unwrap();
        assert_eq!(idx.codec, OggCodec::Vorbis);
        assert_eq!(idx.format.sample_rate, 44100);
        assert_eq!(idx.format.channels, 2);
        assert_eq!(idx.total_frames, Some(11025));
        assert_eq!(idx.tags, vec![("TITLE".into(), "Tone".into())]);
        assert_eq!(idx.vendor, "test-encoder");
        assert_eq!(idx.vorbis_block_sizes, Some((256, 2048)));
        assert_eq!(idx.audio_packets, 2);
        assert!(!idx.decodable());
        let mut out = Vec::new();
        match idx.read_frames(&mut out, 1024) {
            Err(DecodeError::Unsupported(m)) => assert!(m.contains("index-only"), "{m}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        assert!(out.is_empty());
    }

    #[test]
    fn opus_index_toc_duration_preskip() {
        let mut head = b"OpusHead".to_vec();
        head.push(1); // version
        head.push(2); // channels
        head.extend_from_slice(&312u16.to_le_bytes()); // pre-skip
        head.extend_from_slice(&48000u32.to_le_bytes());
        head.extend_from_slice(&0i16.to_le_bytes()); // gain
        head.push(0); // mapping family
        let mut tags = b"OpusTags".to_vec();
        tags.extend_from_slice(&4u32.to_le_bytes());
        tags.extend_from_slice(b"test");
        tags.extend_from_slice(&0u32.to_le_bytes());
        // CELT FB 20ms stereo code 0: config 31 -> toc 31<<3|4.
        let toc = (31u8 << 3) | 0x04;
        assert_eq!(parse_opus_toc(toc), ("CELT", "FB", 960, true, 0));
        assert_eq!(opus_packet_samples(&[toc, 1, 2]), Some(960));
        // Code 3 with 3 frames of 20ms.
        assert_eq!(opus_packet_samples(&[toc | 3, 3, 9]), Some(2880));
        let mut data = page(9, 0, 0, 0x02, &[&head, &tags]);
        // Granule includes pre-skip: 312 + 12000 = 0.25s at 48k.
        data.extend(page(9, 1, 12312, 0x04, &[&[toc, 1], &[toc, 2]]));
        let idx = OggIndex::new(data).unwrap();
        assert_eq!(idx.codec, OggCodec::Opus);
        assert_eq!(idx.format.sample_rate, 48000);
        assert_eq!(idx.total_frames, Some(12000));
        assert_eq!(idx.opus_pre_skip, Some(312));
        assert!((idx.duration_secs().unwrap() - 0.25).abs() < 1e-9);
    }

    #[test]
    fn encoder_fixtures_vorbis_and_opus() {
        // Generated locally with ffmpeg 8.1.2 (validation only,
        // not a runtime/build dependency):
        //   sine 440Hz 0.25s stereo -> libvorbis q3 / libopus 32k
        let vorbis =
            OggIndex::new(include_bytes!("../tests/fixtures/tone-vorbis.ogg").to_vec()).unwrap();
        assert_eq!(vorbis.codec, OggCodec::Vorbis);
        assert_eq!(vorbis.format.sample_rate, 44100);
        assert_eq!(vorbis.format.channels, 2);
        assert_eq!(vorbis.total_frames, Some(11025));
        assert_eq!(vorbis.stream.crc_errors, 0);
        let setup = vorbis
            .vorbis_setup
            .expect("setup header structure parses on a real encoder file");
        assert!(setup.codebooks > 0 && setup.modes > 0, "{setup:?}");
        assert!(vorbis.audio_packets > 0);

        let opus =
            OggIndex::new(include_bytes!("../tests/fixtures/tone-opus.opus").to_vec()).unwrap();
        assert_eq!(opus.codec, OggCodec::Opus);
        assert_eq!(opus.format.sample_rate, 48000);
        assert_eq!(opus.format.channels, 2);
        assert_eq!(opus.total_frames, Some(12000));
        assert_eq!(opus.stream.crc_errors, 0);
        assert!(opus.opus_pre_skip.is_some());
    }

    #[test]
    fn encoder_fixture_vorbis_synthesizes_tone() {
        // Same libvorbis fixture as above: 440 Hz sine, 0.25 s,
        // stereo 44.1 kHz. Synthesis must produce real PCM at
        // the right pitch/level, not silence or noise.
        let data = include_bytes!("../tests/fixtures/tone-vorbis.ogg").to_vec();
        let mut dec = OggDecoder::new(data.clone()).unwrap();
        assert!(dec.decodable(), "{:?}", dec.unsupported_reason());
        assert_eq!(dec.total_frames(), Some(11025));
        let mut pcm = Vec::new();
        loop {
            let n = dec.read_frames(&mut pcm, 1024).unwrap();
            if n == 0 {
                break;
            }
        }
        let frames = pcm.len() / 2;
        // Output is trimmed to the granule total exactly.
        // (FFmpeg's decode of this fixture stops 128 frames
        // early; the first 10897 frames match it at >130 dB SNR,
        // measured during development — see vorbis.rs docs.)
        assert_eq!(frames, 11025);
        assert_eq!(dec.position_frames(), frames as u64);
        let peak = pcm.iter().fold(0.0f32, |a, s| a.max(s.abs()));
        let rms = (pcm.iter().map(|s| (*s as f64).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt();
        assert!(peak > 0.085 && peak < 0.095, "peak {peak}");
        assert!(rms > 0.06 && rms < 0.065, "rms {rms}");
        // Stereo tone: channels track each other closely.
        let max_diff = pcm
            .chunks_exact(2)
            .map(|f| (f[0] - f[1]).abs())
            .fold(0.0f32, f32::max);
        assert!(max_diff < 0.02, "channel diff {max_diff}");
        // Zero crossings of the left channel estimate the pitch.
        let left: Vec<f32> = pcm.iter().step_by(2).copied().collect();
        let crossings = left
            .windows(2)
            .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
            .count();
        let freq = crossings as f64 / 2.0 / (frames as f64 / 44100.0);
        assert!((freq - 440.0).abs() < 10.0, "freq {freq}");

        // Seek is exact: samples after seek_frame(5000) equal the
        // sequential decode at the same position.
        let mut dec = OggDecoder::new(data).unwrap();
        dec.seek_frame(5000).unwrap();
        assert_eq!(dec.position_frames(), 5000);
        let mut tail = Vec::new();
        assert_eq!(dec.read_frames(&mut tail, 256).unwrap(), 256);
        assert_eq!(&tail[..], &pcm[5000 * 2..5256 * 2]);
    }

    #[test]
    fn corrupt_crc_counted_and_unknown_codec() {
        let mut data = page(3, 0, 0, 0x02, &[b"NotACodecHeader"]);
        let mut bad = page(3, 1, 100, 0x04, &[&[1u8; 10]]);
        bad[30] ^= 0xFF; // break CRC
        data.extend(bad);
        let idx = OggIndex::new(data).unwrap();
        assert_eq!(idx.codec, OggCodec::Other("unknown".into()));
        assert_eq!(idx.stream.crc_errors, 1);
        assert!(OggIndex::new(vec![0u8; 64]).is_err());
        assert!(OggIndex::new(Vec::new()).is_err());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::test_fixtures::*;
    use super::*;

    #[test]
    fn proof5_replayed_page_is_not_demuxed_twice() {
        let p0 = packet_page(7, 0, BOS, 0, &[b"head"]);
        let p1 = packet_page(7, 1, 0, 100, &[b"audio-one"]);
        let p2 = packet_page(7, 2, EOS, 200, &[b"audio-two"]);
        let mut data = p0.clone();
        data.extend(&p1);
        data.extend(&p1); // replay of seq 1
        data.extend(&p2);
        let demux = demux_ogg(&data).unwrap();
        let bodies: Vec<&[u8]> = demux.packets.iter().map(|p| p.data.as_slice()).collect();
        assert_eq!(
            bodies,
            vec![&b"head"[..], &b"audio-one"[..], &b"audio-two"[..]],
            "replayed page duplicated a packet"
        );
        assert!(demux.stream.sequence_gaps >= 1);
        // Same through the multi-stream page parser.
        let parsed = parse_pages(&data);
        assert_eq!(parsed.streams.len(), 1);
        assert_eq!(parsed.streams[0].packets.len(), 3);
    }

    #[test]
    fn proof5_regressed_sequence_is_dropped_not_reordered_in() {
        let mut data = packet_page(9, 5, BOS, 0, &[b"a"]);
        data.extend(packet_page(9, 6, 0, 10, &[b"b"]));
        data.extend(packet_page(9, 3, 0, 5, &[b"stale"]));
        data.extend(packet_page(9, 7, EOS, 20, &[b"c"]));
        let demux = demux_ogg(&data).unwrap();
        let bodies: Vec<&[u8]> = demux.packets.iter().map(|p| p.data.as_slice()).collect();
        assert_eq!(bodies, vec![&b"a"[..], &b"b"[..], &b"c"[..]]);
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::test_fixtures::*;
    use super::*;

    fn vorbis_head() -> Vec<u8> {
        packet_page(7, 0, BOS, 0, &[&vorbis_id(2, 44_100)])
    }

    #[test]
    fn proof6_granule_regression_does_not_mask_as_max() {
        let mut data = vorbis_head();
        data.extend(packet_page(7, 1, 0, 44_100, &[&[0xAA; 10]]));
        // EOS granule regresses: total is unknown, not the
        // earlier maximum presented as the track length.
        data.extend(packet_page(7, 2, EOS, 100, &[&[0xBB; 10]]));
        let file = parse_ogg(&data).unwrap();
        let info = file.audio_stream().unwrap();
        assert_eq!(info.total_frames, None, "regressed granule masked by max");
        assert!(file.bad_pages >= 1);
        // Demux/index path agrees.
        let demux = demux_ogg(&data).unwrap();
        assert_eq!(demux.stream.last_granule, None);
    }

    #[test]
    fn proof6_eos_without_granule_or_with_bad_granule_is_unknown_total() {
        for eos_granule in [-1i64, -2] {
            let mut data = vorbis_head();
            data.extend(packet_page(7, 1, 0, 44_100, &[&[0xAA; 10]]));
            data.extend(packet_page(7, 2, EOS, eos_granule, &[&[0xBB; 10]]));
            let file = parse_ogg(&data).unwrap();
            assert_eq!(
                file.audio_stream().unwrap().total_frames,
                None,
                "EOS granule {eos_granule} fell back to an earlier granule as total"
            );
            assert!(file.bad_pages >= 1);
        }
    }

    #[test]
    fn proof6_granule_claims_without_packet_completion_taint_total() {
        // Granule on a page where no packet ends (all-255
        // lacing) must be -1; a claim there is forged.
        let mut data = vorbis_head();
        data.extend(page(7, 1, 0, 100, &[&[0xAA; 255]]));
        data.extend(page(7, 2, CONTINUED | EOS, 200, &[&[0xBB; 10]]));
        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.audio_stream().unwrap().total_frames, None);
        assert!(file.bad_pages >= 1);
        // BOS granule must be 0.
        let mut data = packet_page(7, 0, BOS, 44_100, &[&vorbis_id(2, 44_100)]);
        data.extend(packet_page(7, 1, EOS, 88_200, &[&[0xBB; 10]]));
        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.audio_stream().unwrap().total_frames, None);
        assert!(file.bad_pages >= 1);
    }

    #[test]
    fn proof6_eos_with_incomplete_packet_is_not_clean_eos() {
        let mut data = vorbis_head();
        // EOS page ends mid-packet (255 lacing, never completed).
        data.extend(page(7, 1, EOS, -1, &[&[0xAA; 255]]));
        let file = parse_ogg(&data).unwrap();
        let info = file.audio_stream().unwrap();
        assert!(!info.eos, "truncated packet reported as clean EOS");
        assert_eq!(info.total_frames, None);
        assert_eq!(info.packets, 1);
        assert!(file.bad_pages >= 1);
        let demux = demux_ogg(&data).unwrap();
        assert!(!demux.stream.eos);
        assert_eq!(demux.packets.len(), 1);
    }

    #[test]
    fn proof6_pages_after_eos_and_without_bos_are_dropped() {
        // Post-EOS page reusing the serial without BOS must not
        // become a second stream or extend the first.
        let mut data = vorbis_file();
        let before = parse_ogg(&data).unwrap();
        data.extend(packet_page(7, 4, 0, 999_999, &[&[0xCC; 10]]));
        let file = parse_ogg(&data).unwrap();
        assert_eq!(file.streams.len(), before.streams.len());
        assert_eq!(file.audio_stream().unwrap().total_frames, Some(88_200));
        assert!(file.bad_pages >= 1);
        // Demux: packets after EOS are not appended.
        let demux = demux_ogg(&data).unwrap();
        assert_eq!(demux.packets.len(), 5);
        assert_eq!(demux.stream.last_granule, Some(88_200));
        // A stream whose first page lacks BOS is not a stream.
        let mut data = packet_page(7, 0, 0, 0, &[&vorbis_id(2, 44_100)]);
        data.extend(packet_page(7, 1, EOS, 44_100, &[&[0xBB; 10]]));
        assert!(
            parse_ogg(&data).is_err(),
            "non-BOS first page created a stream"
        );
        assert!(demux_ogg(&data).is_err());
        // BOS+CONTINUED and reserved flag bits are invalid.
        let data = packet_page(7, 0, BOS | CONTINUED, 0, &[&vorbis_id(2, 44_100)]);
        assert!(parse_ogg(&data).is_err());
        let data = packet_page(7, 0, BOS | 0x08, 0, &[&vorbis_id(2, 44_100)]);
        assert!(parse_ogg(&data).is_err(), "reserved header flag accepted");
        assert!(demux_ogg(&data).is_err());
    }

    #[test]
    fn proof6_demux_discarded_tail_emits_no_empty_packet() {
        // Seq gap: page 2 is the continued tail of a packet
        // whose head page was lost. Its completion must not
        // deliver an empty packet.
        let mut data = packet_page(7, 0, BOS, 0, &[b"head"]);
        data.extend(page(7, 2, CONTINUED, 100, &[b"tail"]));
        data.extend(packet_page(7, 3, EOS, 200, &[b"audio"]));
        let demux = demux_ogg(&data).unwrap();
        let bodies: Vec<&[u8]> = demux.packets.iter().map(|p| p.data.as_slice()).collect();
        assert_eq!(bodies, vec![&b"head"[..], &b"audio"[..]]);
        // Granule belongs to the last packet completing on a
        // page even when a new packet starts (255 lacing) after
        // it on the same page.
        let mut data = packet_page(7, 0, BOS, 0, &[b"head"]);
        data.extend(page(7, 1, 0, 100, &[b"done", &[0xAA; 255]]));
        data.extend(page(7, 2, CONTINUED | EOS, 200, &[b"end"]));
        let demux = demux_ogg(&data).unwrap();
        assert_eq!(demux.packets[1].data, b"done");
        assert_eq!(demux.packets[1].granule, Some(100));
    }
}
