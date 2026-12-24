//! Corpus-style hostile depth (chunk-6 depth round 2, Media):
//! deterministic seeded generated/mutated/truncated inputs
//! across the WAV/AIFF/Ogg/MP3/FLAC/playlist/subtitle/lyrics/
//! metadata parsers. Seeds are generated valid files (plus the
//! encoder fixtures); mutations come from a fixed xorshift
//! stream so any failure reproduces from the seed constant in
//! the test name. Invariants, not just "does not panic":
//! decoded PCM is finite, reads never exceed the request,
//! position/seek stay inside the claimed total, text-model
//! caps hold, and durations are finite and plausible.

#![cfg(test)]

use crate::decoder::Decoder as _;
use std::io::Cursor;

/// xorshift64* — tiny deterministic PRNG, no new deps.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// One mutated/truncated variant of `seed`.
fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut v = seed.to_vec();
    match rng.below(6) {
        0 => {
            // Truncate.
            let n = rng.below(v.len() + 1);
            v.truncate(n);
        }
        1 => {
            // Byte flips.
            for _ in 0..1 + rng.below(16) {
                if v.is_empty() {
                    break;
                }
                let i = rng.below(v.len());
                v[i] ^= (rng.next() as u8) | 1;
            }
        }
        2 => {
            // Forged-field run (0xFF / 0x7F / 0x00).
            if v.len() >= 8 {
                let i = rng.below(v.len() - 7);
                let fill = [0xFFu8, 0x7F, 0x00][rng.below(3)];
                let n = 1 + rng.below(8);
                v[i..i + n].fill(fill);
            }
        }
        3 => {
            // Splice: duplicate a slice over another region.
            if v.len() >= 16 {
                let src = rng.below(v.len() - 8);
                let dst = rng.below(v.len() - 8);
                let n = 1 + rng.below(64.min(v.len() - src.max(dst)));
                let chunk: Vec<u8> = v[src..src + n].to_vec();
                v[dst..dst + n].copy_from_slice(&chunk);
            }
        }
        4 => {
            // Truncate + flip.
            let n = rng.below(v.len() + 1);
            v.truncate(n);
            if !v.is_empty() {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
        }
        _ => {
            // Append garbage / repeat the tail.
            let extra = 1 + rng.below(256);
            for _ in 0..extra {
                v.push(rng.next() as u8);
            }
        }
    }
    v
}

fn corpus(seed: &[u8], seed_const: u64, iterations: usize) -> Vec<Vec<u8>> {
    let mut rng = Rng(seed_const | 1);
    (0..iterations).map(|_| mutate(seed, &mut rng)).collect()
}

/// Drain a decoder with bounded reads; assert the PCM and
/// position invariants every decoder owes its caller.
fn drain(mut dec: Box<dyn crate::decoder::Decoder>, label: &str) {
    let ch = dec.format().channels.max(1) as usize;
    assert!(
        dec.format().sample_rate <= 768_000,
        "{label}: rate {}",
        dec.format().sample_rate
    );
    assert!(
        dec.format().channels <= 64,
        "{label}: channels {}",
        dec.format().channels
    );
    if let Some(total) = dec.total_frames() {
        assert!(total <= 1 << 40, "{label}: forged total {total}");
    }
    let mut produced_total = 0usize;
    for round in 0..512 {
        let mut out = Vec::new();
        let want = [1usize, 7, 997, 8192][round % 4];
        match dec.read_frames(&mut out, want) {
            Ok(got) => {
                assert!(got <= want, "{label}: read {got} > requested {want}");
                assert_eq!(out.len(), got * ch, "{label}: sample count mismatch");
                assert!(
                    out.iter().all(|s| s.is_finite() && s.abs() <= 8.0),
                    "{label}: non-finite/huge PCM"
                );
                produced_total += got;
                assert!(produced_total <= 8_000_000, "{label}: unbounded decode");
                if got == 0 {
                    break;
                }
            }
            Err(_) => break, // honest error mid-stream is fine
        }
    }
    // Seek to extremes must land inside the claimed total.
    for target in [0u64, 1, u64::MAX] {
        if dec.seek_frame(target).is_ok() {
            if let Some(total) = dec.total_frames() {
                assert!(
                    dec.position_frames() <= total + 8192,
                    "{label}: seek {target} position {} past total {total}",
                    dec.position_frames()
                );
            }
        }
    }
}

fn aiff_seed(form: &[u8; 4], comm_extra: &[u8], bits: u16, data: &[u8]) -> Vec<u8> {
    let mut comm = Vec::new();
    comm.extend_from_slice(&2u16.to_be_bytes());
    comm.extend_from_slice(&64u32.to_be_bytes());
    comm.extend_from_slice(&bits.to_be_bytes());
    // 44100 Hz 80-bit extended.
    comm.extend_from_slice(&[0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]);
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

fn flac_seed() -> Vec<u8> {
    use crate::flac::test_fixtures::*;
    let mut bytes = streaminfo(44100, 2, 16, 64, &[(32, 0, 32)]);
    for (base, num) in [(0i64, 0u64), (1000, 32)] {
        bytes.extend(frame(32, 1, num, |bw| {
            for ch in 0..2 {
                bw.bits(0, 1);
                bw.bits(0b001001, 6); // fixed order 1
                bw.bits(0, 1);
                bw.signed(base + ch * 100, 16);
                bw.bits(0, 2);
                bw.bits(0, 4);
                bw.bits(2, 4);
                rice_encode(bw, &vec![3i64; 31], 2);
            }
        }));
    }
    bytes
}

#[test]
fn corpus_wav_aiff() {
    let wav = crate::decoder::test_fixtures::wav_bytes(44100, 2, 16, 1, &[0x34; 512]);
    let wav_float = crate::decoder::test_fixtures::wav_bytes(48000, 1, 32, 3, &[0x3C; 256]);
    let ima = include_bytes!("../tests/fixtures/tone-ima-adpcm.wav").to_vec();
    for (i, seed) in [&wav, &wav_float, &ima].iter().enumerate() {
        for v in corpus(seed, 0xA11CE + i as u64, 500) {
            if let Ok(dec) = crate::decoder::WavDecoder::new(Cursor::new(v)) {
                drain(Box::new(dec), "wav");
            }
        }
    }
    let aiff = aiff_seed(b"AIFF", &[], 16, &[0x12; 256]);
    let aifc = aiff_seed(b"AIFC", b"ulaw\0", 8, &[0xFF; 128]);
    for (i, seed) in [&aiff, &aifc].iter().enumerate() {
        for v in corpus(seed, 0xA1FF + i as u64, 500) {
            if let Ok(dec) = crate::decoder::AiffDecoder::new(v) {
                drain(Box::new(dec), "aiff");
            }
        }
    }
}

#[test]
fn corpus_flac() {
    let seed = flac_seed();
    for v in corpus(&seed, 0xF1AC, 600) {
        if let Ok(dec) = crate::flac::FlacDecoder::new(v) {
            drain(Box::new(dec), "flac");
        }
    }
}

#[test]
fn corpus_mp3() {
    let seed = include_bytes!("../tests/fixtures/tone-mp3.mp3").to_vec();
    for v in corpus(&seed, 0x9933, 200) {
        let _ = crate::mp3::audio_start(&v);
        if let Ok(dec) = crate::mp3::Mp3Index::new(v) {
            drain(Box::new(dec), "mp3");
        }
    }
}

#[test]
fn corpus_ogg() {
    let seeds = [
        crate::ogg::test_fixtures::vorbis_file(),
        include_bytes!("../tests/fixtures/tone-vorbis.ogg").to_vec(),
        include_bytes!("../tests/fixtures/tone-opus.opus").to_vec(),
    ];
    for (i, seed) in seeds.iter().enumerate() {
        for v in corpus(seed, 0x0660 + i as u64, 250) {
            if let Ok(file) = crate::ogg::parse_ogg(&v) {
                assert!(file.streams.len() <= 1024);
                for s in &file.streams {
                    for (_, value) in &s.tags {
                        assert!(value.chars().count() <= 8_388_608, "tag value flood");
                    }
                    if let Some(d) = s.duration_secs {
                        assert!(d.is_finite() && d >= 0.0, "ogg duration {d}");
                    }
                }
            }
            let _ = crate::ogg::probe_ogg_head(&v);
            if let Ok(demux) = crate::ogg::demux_ogg(&v) {
                assert!(demux.extra_serials.len() <= 1024);
            }
            if let Ok(index) = crate::ogg::OggIndex::new(v.clone()) {
                if let Some(d) = index.duration_secs() {
                    assert!(d.is_finite() && d >= 0.0);
                }
            }
            if let Ok(dec) = crate::ogg::OggDecoder::new(v) {
                if dec.decodable() {
                    drain(Box::new(dec), "ogg");
                }
            }
        }
    }
}

const MAX_PLAUSIBLE_SECS: f64 = 7.0 * 24.0 * 3600.0;

#[test]
fn corpus_playlist_subtitle_lyrics() {
    let seeds: Vec<&[u8]> = vec![
        b"#EXTM3U\n#PLAYLIST:Mix\n#EXTINF:123,Artist - Title\nsong.mp3\n#EXTINF:-1,Other\nhttp://example.invalid/x.mp3\n",
        b"[playlist]\nFile1=a.mp3\nTitle1=A\nLength1=123\nFile2=b.flac\nNumberOfEntries=2\n",
        b"<playlist xmlns=\"http://xspf.org/ns/0/\"><title>Mix</title><trackList><track><location>a%20b.mp3</location><title>T</title><creator>C</creator><duration>123000</duration></track></trackList></playlist>",
        b"1\n00:00:01,000 --> 00:00:02,500\nHello <b>world</b>\n\n2\n00:00:03,000 --> 00:00:04,000\nSecond\n",
        b"WEBVTT\n\n00:01.000 --> 00:02.500 align:start\nHello\n\ncue-id\n00:03.000 --> 00:04.000\nSecond\n",
        b"[Script Info]\nTitle: x\n[Events]\nFormat: Layer, Start, End, Style, Text\nDialogue: 0,0:00:01.00,0:00:02.00,Default,Hi, there\n",
        b"[ti:Song]\n[ar:Band]\n[offset:+500]\n[00:01.00]first\n[00:03.50][00:10.00]chorus\nplain\n",
    ];
    for (i, seed) in seeds.iter().enumerate() {
        for v in corpus(seed, 0x7E57 + i as u64, 400) {
            let text = String::from_utf8_lossy(&v);
            for fmt in [
                crate::playlist_io::PlaylistFormat::M3u,
                crate::playlist_io::PlaylistFormat::Pls,
                crate::playlist_io::PlaylistFormat::Xspf,
            ] {
                let parsed = crate::playlist_io::parse_playlist(&text, fmt);
                assert!(parsed.entries.len() <= crate::playlist_io::MAX_PLAYLIST_ENTRIES);
                for e in &parsed.entries {
                    assert!(e.location.chars().count() <= crate::playlist_io::MAX_ENTRY_CHARS);
                    if let Some(t) = &e.title {
                        assert!(t.chars().count() <= crate::playlist_io::MAX_TITLE_CHARS);
                    }
                    if let Some(d) = e.duration_secs {
                        assert!(
                            d.is_finite() && (0.0..=MAX_PLAUSIBLE_SECS).contains(&d),
                            "playlist duration {d}"
                        );
                    }
                }
            }
            let _ = crate::playlist_io::PlaylistFormat::detect(std::path::Path::new("x"), &text);
            for fmt in [
                crate::subtitles::SubtitleFormat::Srt,
                crate::subtitles::SubtitleFormat::WebVtt,
                crate::subtitles::SubtitleFormat::Ass,
            ] {
                let sheet = crate::subtitles::CueSheet::parse(fmt, &text);
                assert!(sheet.cues.len() <= crate::subtitles::MAX_CUES);
                for cue in &sheet.cues {
                    assert!(cue.text.chars().count() <= crate::subtitles::MAX_CUE_TEXT_CHARS);
                    assert!(cue.start_secs.is_finite() && cue.end_secs > cue.start_secs);
                    assert!(
                        cue.end_secs <= MAX_PLAUSIBLE_SECS,
                        "cue end {}",
                        cue.end_secs
                    );
                }
                let _ = sheet.cue_at(f64::NAN);
                let _ = sheet.cue_at(1.5);
            }
            let lyrics = crate::lyrics::parse_lrc(&text);
            assert!(lyrics.lines.len() <= crate::lyrics::MAX_LYRIC_LINES);
            for line in &lyrics.lines {
                assert!(line.text.chars().count() <= 4096);
                if let Some(t) = line.at_secs {
                    assert!(t.is_finite() && (0.0..=MAX_PLAUSIBLE_SECS).contains(&t));
                }
            }
            if let Some(t) = &lyrics.title {
                assert!(t.chars().count() <= 512);
            }
        }
    }
}

#[test]
fn corpus_metadata() {
    // ID3v2.3 with TIT2/TLEN/APIC, FLAC with comment+picture
    // shapes, Ogg Vorbis comments: mutated heads must keep
    // track fields capped and durations plausible.
    let mut id3 = Vec::new();
    let mut tag = Vec::new();
    for (id, body) in [
        (b"TIT2".as_slice(), b"\x03A Title".as_slice()),
        (b"TPE1".as_slice(), b"\x03An Artist".as_slice()),
        (b"TLEN".as_slice(), b"\x03123000".as_slice()),
        (
            b"APIC".as_slice(),
            b"\x03image/png\0\x03cover\0\x89PNG\r\n\x1a\nbody".as_slice(),
        ),
    ] {
        tag.extend_from_slice(id);
        tag.extend_from_slice(&(body.len() as u32).to_be_bytes());
        tag.extend_from_slice(&[0, 0]);
        tag.extend_from_slice(body);
    }
    id3.extend_from_slice(b"ID3");
    id3.extend_from_slice(&[3, 0, 0]);
    let size = tag.len();
    id3.extend_from_slice(&[
        ((size >> 21) & 0x7f) as u8,
        ((size >> 14) & 0x7f) as u8,
        ((size >> 7) & 0x7f) as u8,
        (size & 0x7f) as u8,
    ]);
    id3.extend_from_slice(&tag);
    id3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    id3.extend_from_slice(&[0u8; 512]);

    let seeds = [
        id3,
        flac_seed(),
        crate::ogg::test_fixtures::vorbis_file(),
        crate::decoder::test_fixtures::wav_bytes(44100, 2, 16, 1, &[0u8; 512]),
    ];
    for (i, seed) in seeds.iter().enumerate() {
        for v in corpus(seed, 0x9E7A + i as u64, 400) {
            let mut track =
                crate::track::Track::from_path(1, std::path::PathBuf::from("/m/song.mp3"), 0)
                    .unwrap();
            track.apply_tags(&v);
            for field in [&track.title, &track.artist, &track.album, &track.genre] {
                assert!(
                    field.chars().count() <= 512,
                    "tag field flood: {}",
                    field.len()
                );
            }
            if let Some(art) = crate::track::extract_cover_art(&v) {
                assert!(art.bytes.len() <= 4 * 1024 * 1024);
            }
            if let Some(d) = crate::track::duration_from_bytes(&v, std::path::Path::new("x.mp3")) {
                assert!(
                    d.is_finite() && (0.0..=MAX_PLAUSIBLE_SECS).contains(&d),
                    "duration {d}"
                );
            }
        }
    }
}

// ---- Targeted defect reproductions ----

#[test]
fn wav_aiff_float_nan_inf_sanitized() {
    // Float samples carrying NaN/Inf must not poison PCM.
    let mut data = Vec::new();
    for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.5] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let wav = crate::decoder::test_fixtures::wav_bytes(44100, 1, 32, 3, &data);
    let mut dec = crate::decoder::WavDecoder::new(Cursor::new(wav)).unwrap();
    let mut out = Vec::new();
    assert_eq!(dec.read_frames(&mut out, 4).unwrap(), 4);
    assert!(
        out.iter().all(|s| s.is_finite() && s.abs() <= 1.0),
        "{out:?}"
    );
    assert_eq!(out[3], 0.5);

    let mut be = Vec::new();
    for v in [f32::NAN, f32::INFINITY, -0.5f32] {
        // Stereo seed: each value in both channels.
        be.extend_from_slice(&v.to_be_bytes());
        be.extend_from_slice(&v.to_be_bytes());
    }
    let aiff = aiff_seed(b"AIFC", b"fl32\0", 32, &be);
    let mut dec = crate::decoder::AiffDecoder::new(aiff).unwrap();
    out.clear();
    let got = dec.read_frames(&mut out, 8).unwrap();
    assert!(got >= 3);
    assert!(
        out.iter().all(|s| s.is_finite() && s.abs() <= 1.0),
        "{out:?}"
    );
}

#[test]
fn wav_forged_data_len_total_clamped_to_file() {
    let mut wav = crate::decoder::test_fixtures::wav_bytes(44100, 1, 16, 1, &[0, 0, 0, 0]);
    wav[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    let dec = crate::decoder::WavDecoder::new(Cursor::new(wav)).unwrap();
    assert_eq!(
        dec.total_frames(),
        Some(2),
        "total must not claim forged length"
    );
}

#[test]
fn wav_adpcm_forged_samples_per_block_rejected() {
    // IMA ADPCM, mono, block_align 8 (header 4 + 4 payload =
    // 9 samples/block) but fmt claims 65535 samples/block:
    // total_frames would lie by ~7000x.
    let mut fmt = Vec::new();
    fmt.extend_from_slice(&0x11u16.to_le_bytes());
    fmt.extend_from_slice(&1u16.to_le_bytes());
    fmt.extend_from_slice(&44100u32.to_le_bytes());
    fmt.extend_from_slice(&44100u32.to_le_bytes());
    fmt.extend_from_slice(&8u16.to_le_bytes()); // block align
    fmt.extend_from_slice(&4u16.to_le_bytes()); // bits
    fmt.extend_from_slice(&2u16.to_le_bytes()); // cbSize
    fmt.extend_from_slice(&65535u16.to_le_bytes()); // samples/block (forged)
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    out.extend_from_slice(&fmt);
    out.extend_from_slice(b"data");
    out.extend_from_slice(&64u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 64]);
    assert!(crate::decoder::WavDecoder::new(Cursor::new(out)).is_err());
}

#[test]
fn aifc_short_comm_and_float_tag_bits_mismatch_rejected() {
    // AIFC COMM without compression type was treated as PCM.
    let aiff = aiff_seed(b"AIFC", &[], 16, &[0u8; 64]);
    assert!(crate::decoder::AiffDecoder::new(aiff).is_err());
    // fl32 tag with 64-bit samples decoded as f64.
    let aiff = aiff_seed(b"AIFC", b"fl32\0", 64, &[0u8; 64]);
    assert!(crate::decoder::AiffDecoder::new(aiff).is_err());
    let aiff = aiff_seed(b"AIFC", b"fl64\0", 32, &[0u8; 64]);
    assert!(crate::decoder::AiffDecoder::new(aiff).is_err());
}

#[test]
fn flac_order_exceeding_block_and_residual_explosion_rejected() {
    use crate::flac::test_fixtures::*;
    // LPC order 32 in a 16-sample block: residual sizing
    // underflowed (panic in debug).
    let mut bytes = streaminfo(44100, 1, 16, 16, &[]);
    bytes.extend(frame(16, 0, 0, |bw| {
        bw.bits(0, 1);
        bw.bits(0b111111, 6); // LPC order 32
        bw.bits(0, 1);
        for _ in 0..32 {
            bw.signed(0, 16);
        }
        bw.bits(0, 4);
        bw.signed(0, 5);
        for _ in 0..32 {
            bw.signed(0, 1);
        }
        bw.bits(0, 2);
        bw.bits(0, 4);
        bw.bits(0, 4);
        rice_encode(bw, &[0], 0);
    }));
    let mut dec = crate::flac::FlacDecoder::new(bytes).unwrap();
    let mut out = Vec::new();
    assert!(dec.read_frames(&mut out, 16).is_err());

    // Fixed order 1 with escape residuals near i32::MAX:
    // reconstruction explodes past the 16-bit range.
    let mut bytes = streaminfo(44100, 1, 16, 16, &[]);
    bytes.extend(frame(16, 0, 0, |bw| {
        bw.bits(0, 1);
        bw.bits(0b001001, 6); // fixed order 1
        bw.bits(0, 1);
        bw.signed(30000, 16);
        bw.bits(0, 2); // Rice method 0
        bw.bits(0, 4); // partition order 0
        bw.bits(0b1111, 4); // escape
        bw.bits(31, 5); // raw bits
        for _ in 0..15 {
            bw.signed(1 << 30, 31);
        }
    }));
    let mut dec = crate::flac::FlacDecoder::new(bytes).unwrap();
    out.clear();
    assert!(
        dec.read_frames(&mut out, 16).is_err(),
        "exploded samples must fail closed"
    );
}

#[test]
fn flac_streaminfo_and_seektable_forgery_rejected_or_dropped() {
    use crate::flac::test_fixtures::*;
    // bps 1 / rate 1 STREAMINFO.
    let mut bytes = streaminfo(1, 1, 1, 16, &[]);
    bytes.extend(frame(16, 0, 0, |bw| {
        bw.bits(0, 1);
        bw.bits(0, 6);
        bw.bits(0, 1);
        bw.signed(0, 1);
    }));
    assert!(crate::flac::FlacDecoder::new(bytes).is_err());
    // Seek point offset far past EOF must not fake position.
    let mut bytes = streaminfo(44100, 1, 16, 32, &[(16, u64::MAX - 8, 16)]);
    bytes.extend(frame(16, 0, 0, |bw| {
        bw.bits(0, 1);
        bw.bits(0, 6);
        bw.bits(0, 1);
        bw.signed(100, 16);
    }));
    bytes.extend(frame(16, 0, 16, |bw| {
        bw.bits(0, 1);
        bw.bits(0, 6);
        bw.bits(0, 1);
        bw.signed(200, 16);
    }));
    let mut dec = crate::flac::FlacDecoder::new(bytes).unwrap();
    dec.seek_frame(20).unwrap();
    assert!(dec.position_frames() <= 32);
    let mut out = Vec::new();
    assert_eq!(dec.read_frames(&mut out, 4).unwrap(), 4);
    // Garbage where the first frame should be: honest error,
    // not silent EOF with a claimed total.
    let mut bytes = streaminfo(44100, 1, 16, 44100, &[]);
    bytes.extend(vec![0x42u8; 70_000]);
    let mut dec = crate::flac::FlacDecoder::new(bytes).unwrap();
    out.clear();
    assert!(dec.read_frames(&mut out, 16).is_err());
}

#[test]
fn mp3_truncated_and_mixed_format_frames_not_false_ready() {
    // Lone 4-byte header: was 1152 frames of silence.
    assert!(crate::mp3::Mp3Index::new(vec![0xFF, 0xFB, 0x90, 0x00]).is_err());
    // Two complete frames + a truncated third: total counts
    // only complete frames.
    let header = crate::mp3::parse_frame_header(&[0xFF, 0xFB, 0x90, 0x00]).unwrap();
    let mut frame = vec![0u8; header.frame_len];
    frame[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    let mut data = frame.clone();
    data.extend_from_slice(&frame);
    data.extend_from_slice(&frame[..100]);
    let index = crate::mp3::Mp3Index::new(data).unwrap();
    assert_eq!(index.frame_count(), 2);
    assert_eq!(index.total_frames(), Some(2304));
    // Mixed format: stereo 44.1k frame then mono 22.05k
    // frames must not join the same index/total.
    let mono = crate::mp3::parse_frame_header(&[0xFF, 0xF3, 0x80, 0xC0]).unwrap();
    let mut mono_frame = vec![0u8; mono.frame_len];
    mono_frame[0..4].copy_from_slice(&[0xFF, 0xF3, 0x80, 0xC0]);
    let mut data = frame.clone();
    data.extend_from_slice(&mono_frame);
    data.extend_from_slice(&mono_frame);
    let index = crate::mp3::Mp3Index::new(data).unwrap();
    assert_eq!(index.frame_count(), 1, "mixed-format frames indexed");
    assert_eq!(index.total_frames(), Some(1152));
}

#[test]
fn ogg_floods_and_forged_granule_capped() {
    use crate::ogg::test_fixtures::*;
    // Zero-length packet flood: 255 packets per 282-byte page.
    let mut data = Vec::new();
    let empty: &[u8] = &[];
    let segments = vec![empty; 255];
    for seq in 0..20_000u32 {
        data.extend(page(9, seq, if seq == 0 { BOS } else { 0 }, 0, &segments));
    }
    let parsed = crate::ogg::parse_ogg(&data).unwrap();
    let packets: usize = parsed.streams.iter().map(|s| s.packets).sum();
    assert!(packets <= 1_000_000, "packets {packets}");
    assert!(parsed.bad_pages > 0, "excess must be counted, not silent");

    // Distinct-serial flood through the demux API.
    let mut data = Vec::new();
    for serial in 0..5000u32 {
        data.extend(packet_page(serial, 0, BOS, 0, &[b"x"]));
    }
    let demux = crate::ogg::demux_ogg(&data).unwrap();
    assert!(
        demux.extra_serials.len() <= 1024,
        "serials {}",
        demux.extra_serials.len()
    );

    // Forged final granule on a 2-packet Vorbis stream.
    let id = vorbis_id(2, 44100);
    let mut comment = b"\x03vorbis".to_vec();
    comment.extend(comment_body("v", &[("TITLE", &"t".repeat(20_000))], true));
    let mut data = packet_page(3, 0, BOS, 0, &[&id]);
    data.extend(packet_page(3, 1, EOS, i64::MAX, &[&comment]));
    let parsed = crate::ogg::parse_ogg(&data).unwrap();
    let info = parsed.audio_stream().unwrap();
    assert_eq!(
        info.total_frames, None,
        "forged granule claimed as duration"
    );
    assert!(info.tag("TITLE").unwrap().chars().count() <= 4096);
}

#[test]
fn ogg_bad_crc_overlap_flood_is_bounded() {
    // Overlapping capture patterns each claiming a ~65 KiB
    // page with a bad CRC: resync-by-4 with a full-page CRC
    // per step is quadratic work. The parser must cap bad
    // pages and stop, counting them.
    let mut data = Vec::new();
    for _ in 0..4000 {
        data.extend_from_slice(b"OggS");
        data.push(0); // version
        data.push(0); // flags
        data.extend_from_slice(&0i64.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // bad CRC
        data.push(255); // segments
        data.extend_from_slice(&[255u8; 255]);
    }
    data.extend(vec![0u8; 70_000]);
    let parsed = crate::ogg::parse_ogg(&data);
    // Either an honest error (no valid pages) or a capped
    // bad-page count; never unbounded CRC work.
    if let Ok(file) = parsed {
        assert!(file.bad_pages <= 4096, "bad_pages {}", file.bad_pages);
    }
}

#[test]
fn text_duration_and_timestamp_forgery_capped() {
    let parsed = crate::playlist_io::parse_m3u("#EXTM3U\n#EXTINF:1e30,Big\nsong.mp3\n");
    assert_eq!(parsed.entries[0].duration_secs, None);
    let parsed = crate::playlist_io::parse_pls("[playlist]\nFile1=a.mp3\nLength1=99999999999\n");
    assert_eq!(parsed.entries[0].duration_secs, None);
    let sheet = crate::subtitles::CueSheet::parse(
        crate::subtitles::SubtitleFormat::Srt,
        "1\n999999:00:00,000 --> 999999:00:01,000\nFar future\n\n2\n00:00:01,000 --> 00:00:02,000\nNear\n",
    );
    assert_eq!(sheet.cues.len(), 1);
    assert_eq!(sheet.cues[0].text, "Near");
    // LRC stamps are mm:ss, not float expressions.
    let lyrics = crate::lyrics::parse_lrc("[1.5:30]not a stamp\n[00:05.00]real\n");
    assert_eq!(
        lyrics.lines.iter().filter(|l| l.at_secs.is_some()).count(),
        1
    );
}

#[test]
fn subtitle_embedded_next_cue_scan_is_linear_and_correct() {
    // 100k cues, same start, no explicit end: the next-cue
    // bound scan must not be quadratic, and the container
    // duration bound still applies.
    let cues: Vec<crate::mp4::Mp4SubtitleCue> = (0..100_000)
        .map(|_| crate::mp4::Mp4SubtitleCue {
            start_secs: 1.0,
            end_secs: None,
            text: "x".to_string(),
        })
        .collect();
    let track = crate::mp4::Mp4SubtitleCues {
        track_id: 1,
        sample_entry: "tx3g".to_string(),
        cues,
    };
    let sheet = crate::subtitles::CueSheet::from_mp4(&track, Some(10.0));
    assert_eq!(sheet.cues.len(), 100_000);
    assert!(sheet.cues.iter().all(|c| c.end_secs == 10.0));
}

#[test]
fn metadata_forgery_capped() {
    // APIC whose mime NUL is the last byte: description slice
    // used to panic.
    let mut tag = Vec::new();
    let apic: &[u8] = &[0, b'a', b'b', b'c', 0];
    tag.extend_from_slice(b"APIC");
    tag.extend_from_slice(&(apic.len() as u32).to_be_bytes());
    tag.extend_from_slice(&[0, 0]);
    tag.extend_from_slice(apic);
    let mut head = Vec::new();
    head.extend_from_slice(b"ID3");
    head.extend_from_slice(&[3, 0, 0]);
    let size = tag.len();
    head.extend_from_slice(&[
        ((size >> 21) & 0x7f) as u8,
        ((size >> 14) & 0x7f) as u8,
        ((size >> 7) & 0x7f) as u8,
        (size & 0x7f) as u8,
    ]);
    head.extend_from_slice(&tag);
    assert!(crate::track::extract_cover_art(&head).is_none());

    // TLEN with a digit flood parses to inf: not a duration.
    let mut tag = Vec::new();
    let body = format!("\x03{}", "9".repeat(400));
    tag.extend_from_slice(b"TLEN");
    tag.extend_from_slice(&(body.len() as u32).to_be_bytes());
    tag.extend_from_slice(&[0, 0]);
    tag.extend_from_slice(body.as_bytes());
    let mut head = Vec::new();
    head.extend_from_slice(b"ID3");
    head.extend_from_slice(&[3, 0, 0]);
    let size = tag.len();
    head.extend_from_slice(&[
        ((size >> 21) & 0x7f) as u8,
        ((size >> 14) & 0x7f) as u8,
        ((size >> 7) & 0x7f) as u8,
        (size & 0x7f) as u8,
    ]);
    head.extend_from_slice(&tag);
    assert_eq!(crate::track::id3_tlen_duration(&head), None);

    // WAV duration with forged byte_rate=1: derived from
    // rate x block_align, not the claim.
    let mut wav = crate::decoder::test_fixtures::wav_bytes(44100, 2, 16, 1, &[0u8; 512]);
    wav[28..32].copy_from_slice(&1u32.to_le_bytes()); // byte rate
    assert_eq!(
        crate::track::wav_duration(&wav),
        Some(512.0 / (44100.0 * 4.0))
    );
}

// ---- Round 3: timing/URL/art/model-cap reproductions ----

#[test]
fn round3_subtitle_fractional_hour_minute_rejected() {
    // Fraction belongs on seconds only: "1.5:30" is not a
    // stamp (lyrics already reject it), and a bare ".5"
    // seconds component is not a timestamp either.
    let sheet = crate::subtitles::CueSheet::parse(
        crate::subtitles::SubtitleFormat::Srt,
        "1\n1.5:30,000 --> 3:00,000\nFractional minute\n\n\
         2\n00:1.5:30,000 --> 00:02:00,000\nFractional middle\n\n\
         3\n00:00:.500 --> 00:00:02,000\nBare fraction\n\n\
         4\n00:00:03,000 --> 00:00:04,000\nReal\n",
    );
    assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues);
    assert_eq!(sheet.cues[0].text, "Real");
}

#[test]
fn round3_embedded_cue_text_and_times_capped() {
    // Embedded cues bypassed the sidecar text cap and the
    // one-week plausibility bound: a forged container cue
    // could retain megabytes of text and show for years.
    let track = crate::mp4::Mp4SubtitleCues {
        track_id: 1,
        sample_entry: "tx3g".to_string(),
        cues: vec![
            crate::mp4::Mp4SubtitleCue {
                start_secs: 1.0,
                end_secs: Some(2.0),
                text: "x".repeat(200_000),
            },
            crate::mp4::Mp4SubtitleCue {
                start_secs: 10.0,
                end_secs: Some(1.0e12),
                text: "forever".to_string(),
            },
            crate::mp4::Mp4SubtitleCue {
                start_secs: 1.0e12,
                end_secs: Some(1.0e12 + 10.0),
                text: "far future".to_string(),
            },
        ],
    };
    let sheet = crate::subtitles::CueSheet::from_mp4(&track, None);
    assert_eq!(sheet.cues.len(), 1, "{:?}", sheet.cues.len());
    assert!(sheet.cues[0].text.chars().count() <= crate::subtitles::MAX_CUE_TEXT_CHARS);
}

#[test]
fn round3_playlist_export_path_cannot_inject_entries() {
    // A track path containing a newline was written raw into
    // M3U/PLS exports, forging extra entries on re-import;
    // a relative path starting with '#' became a comment.
    let mut lib = crate::library::Library::new();
    let mut ids = Vec::new();
    for p in [
        "/music/evil\n#EXTINF:1,Forged\n/forged.mp3",
        "#hidden.mp3",
        "/music/ok.mp3",
    ] {
        let t = crate::track::Track::from_path(0, std::path::PathBuf::from(p), 1).unwrap();
        ids.push(lib.insert(t));
    }
    let mut playlist = crate::playlist::Playlist::new("Mix");
    playlist.track_ids = ids;
    // Proof21: a newline path is unrepresentable in a line
    // format; rewriting it to a space exported a different
    // path counted as written. It is now skipped+counted,
    // so only the representable entries re-import.
    let m3u = crate::playlist_io::export_m3u(&playlist, &lib, None);
    assert_eq!((m3u.written, m3u.skipped_overlong), (2, 1), "{}", m3u.text);
    let parsed = crate::playlist_io::parse_m3u(&m3u.text);
    assert_eq!(parsed.entries.len(), 2, "{}", m3u.text);
    assert!(
        parsed.entries.iter().all(|e| e.location != "/forged.mp3"),
        "{}",
        m3u.text
    );
    let pls = crate::playlist_io::export_pls(&playlist, &lib, None);
    assert_eq!((pls.written, pls.skipped_overlong), (2, 1), "{}", pls.text);
    let parsed = crate::playlist_io::parse_pls(&pls.text);
    assert_eq!(parsed.entries.len(), 2, "{}", pls.text);
}

#[test]
fn round3_playlist_url_scheme_and_localhost_handling() {
    let entry = |loc: &str| crate::playlist_io::PlaylistEntry {
        location: loc.to_string(),
        title: None,
        duration_secs: None,
    };
    // Scheme without "//" is still remote, never a local file
    // named "http:..." resolved against the playlist folder.
    assert!(entry("http:example.invalid/x.mp3").is_remote());
    assert_eq!(
        entry("http:example.invalid/x.mp3").local_path(std::path::Path::new("/music")),
        None
    );
    assert!(entry("javascript:alert(1)").is_remote());
    // A scheme must start with a letter: "123://x" is not one.
    assert!(!entry("123://x.mp3").is_remote());
    // file://localhost.evil/... is a host, not localhost:
    // stripping the prefix left a relative ".evil/..." path.
    let p = entry("file://localhost.evil.example/share/x.mp3")
        .local_path(std::path::Path::new("/music"));
    assert_eq!(
        p,
        Some(std::path::PathBuf::from(
            "//localhost.evil.example/share/x.mp3"
        ))
    );
    // Real localhost and file: forms still resolve.
    assert_eq!(
        entry("file://localhost/music/x.mp3").local_path(std::path::Path::new("/m")),
        Some(std::path::PathBuf::from("/music/x.mp3"))
    );
    assert_eq!(
        entry("file:///music/x%20y.mp3").local_path(std::path::Path::new("/m")),
        Some(std::path::PathBuf::from("/music/x y.mp3"))
    );
    // Percent-decoded NUL/control in a file URL is refused,
    // not handed to the filesystem layer as a path.
    assert_eq!(
        entry("file:///music/x%00.mp3").local_path(std::path::Path::new("/m")),
        None
    );
    // Windows drive paths stay local.
    assert!(!entry("C:/music/x.mp3").is_remote());
    assert!(entry("C:/music/x.mp3")
        .local_path(std::path::Path::new("/m"))
        .is_some());
}

#[test]
fn round3_cover_art_dimension_bomb_rejected() {
    // PNG header claiming 100000x100000 in a tiny APIC: the
    // byte cap alone lets a decoder allocate gigabytes.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&100_000u32.to_be_bytes());
    png.extend_from_slice(&100_000u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut apic = vec![0u8];
    apic.extend_from_slice(b"image/png\0");
    apic.push(3);
    apic.extend_from_slice(b"cover\0");
    apic.extend_from_slice(&png);
    let mut tag = Vec::new();
    tag.extend_from_slice(b"APIC");
    tag.extend_from_slice(&(apic.len() as u32).to_be_bytes());
    tag.extend_from_slice(&[0, 0]);
    tag.extend_from_slice(&apic);
    let mut head = b"ID3".to_vec();
    head.extend_from_slice(&[3, 0, 0]);
    let size = tag.len();
    head.extend_from_slice(&[
        ((size >> 21) & 0x7f) as u8,
        ((size >> 14) & 0x7f) as u8,
        ((size >> 7) & 0x7f) as u8,
        (size & 0x7f) as u8,
    ]);
    head.extend_from_slice(&tag);
    assert!(
        crate::track::extract_cover_art(&head).is_none(),
        "dimension bomb accepted as cover art"
    );
}

#[test]
fn round3_recently_played_count_saturates() {
    // A restored play count at u32::MAX (hostile session
    // file) panicked on the next play in debug builds.
    let mut recent = crate::playlist::RecentlyPlayed::new(3);
    recent.restore(vec![(7, 100, u32::MAX)]);
    recent.record(7, 200);
    assert_eq!(recent.play_count(7), u32::MAX);
}

#[test]
fn round3_lyrics_offset_overflow_clamps_not_zeroes() {
    // [offset:] past i64 range used to parse-fail to 0
    // instead of clamping like every other large offset.
    let lyrics = crate::lyrics::parse_lrc("[offset:+99999999999999999999999]\n[00:01.00]line\n");
    assert_eq!(lyrics.offset_ms, 60_000);
    assert_eq!(lyrics.lines[0].at_secs, Some(61.0));
    // Bare-fraction seconds are not a stamp.
    let lyrics = crate::lyrics::parse_lrc("[00:.50]not a stamp\n[00:05.00]real\n");
    assert_eq!(
        lyrics.lines.iter().filter(|l| l.at_secs.is_some()).count(),
        1
    );
}

#[test]
fn round3_seeded_text_corpus_invariants() {
    // Round-3 seeds: URL-heavy playlists, fractional stamps,
    // entity-heavy XSPF, offset floods. Invariants: entry
    // locations carry no control chars, cue/lyric times are
    // plausible, exports re-import to the written count.
    let seeds: Vec<&[u8]> = vec![
        b"#EXTM3U\nfile://localhost.evil.example/x.mp3\nhttp:example.invalid/y.mp3\nfile:///m/%00.mp3\nC:/m/z.mp3\n",
        b"<playlist xmlns=\"http://xspf.org/ns/0/\"><trackList><track><location>a&#10;b.mp3</location><title>&#65;&#x42;</title></track></trackList></playlist>",
        b"1\n1.5:30,000 --> 00:02:00,000\nFractional\n\n2\n00:00:01,000 --> 00:00:02,000\nReal\n",
        b"[offset:+99999999999999999999]\n[00:.50]bad\n[00:01.00]line\n",
    ];
    for (i, seed) in seeds.iter().enumerate() {
        for v in corpus(seed, 0x33AA + i as u64, 300) {
            let text = String::from_utf8_lossy(&v);
            for fmt in [
                crate::playlist_io::PlaylistFormat::M3u,
                crate::playlist_io::PlaylistFormat::Pls,
                crate::playlist_io::PlaylistFormat::Xspf,
            ] {
                let parsed = crate::playlist_io::parse_playlist(&text, fmt);
                for e in &parsed.entries {
                    assert!(
                        !e.location.chars().any(|c| matches!(c, '\0' | '\n' | '\r')),
                        "control char in location {:?}",
                        e.location
                    );
                    if let Some(p) = e.local_path(std::path::Path::new("/music")) {
                        assert!(
                            !p.to_string_lossy()
                                .chars()
                                .any(|c| matches!(c, '\0' | '\n' | '\r')),
                            "control char in local path {p:?}"
                        );
                    }
                }
            }
            let sheet =
                crate::subtitles::CueSheet::parse(crate::subtitles::SubtitleFormat::Srt, &text);
            for cue in &sheet.cues {
                assert!(cue.end_secs <= MAX_PLAUSIBLE_SECS);
                assert!(cue.text.chars().count() <= crate::subtitles::MAX_CUE_TEXT_CHARS);
            }
            let lyrics = crate::lyrics::parse_lrc(&text);
            assert!(lyrics.offset_ms.abs() <= 60_000);
        }
    }
}
