//! Deterministic malformed-frame robustness audit of the
//! guest-agent frame codec (`crabby_compat::guest_agent`).
//!
//! No randomness from the OS and no `rand` crate: a hand-rolled
//! xorshift64 with a fixed seed drives the mutation corpus, so
//! every run exercises byte-identical inputs.
//!
//! The central invariant asserted over the whole corpus: a
//! decode either fails with `Err` (never a panic, never a
//! partial `Ok`), or succeeds with a message whose re-encoding
//! is byte-identical to the consumed prefix of the input. The
//! codec is canonical — direction bytes are only 0/1, format
//! codes only 1..=3, every text/name/payload rule is checked on
//! both sides — so any accepted mutation must be exactly some
//! valid frame, and `consumed` must report its true length.
//!
//! Honest limit: this is structural codec robustness over byte
//! slices only. It says nothing about a live guest, a socket
//! transport, or session-level trust (that is `AgentSession`).

use crabby_compat::guest_agent::{
    caps, decode_frame, decode_stream, encode_message, AgentMessage, ClipboardFormat,
    MAX_CHUNK_BYTES, MAX_DRAG_FILES, MAX_FILE_BYTES, MAX_FRAME_BYTES, MAX_STREAM_MESSAGES,
    PROTOCOL_VERSION,
};
use std::collections::BTreeSet;

/// Deterministic xorshift64* PRNG. Fixed seed => fixed corpus.
struct XorShift(u64);

impl XorShift {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
}

fn rng() -> XorShift {
    XorShift(0xC0FF_EE15_600D_F00D)
}

/// Hand-craft a frame: u32 LE payload length (kind included),
/// kind byte, body.
fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.extend_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn png_payload(width: u32, height: u32) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut input = kind.to_vec();
        input.extend_from_slice(body);
        out.extend_from_slice(&crc32(&input).to_be_bytes());
    }
    // A real zlib stream for an all-zero RGBA8 raster: one
    // fixed-Huffman block, literal 0 then length-258 /
    // distance-1 matches, so a 640x480 seed stays a few KiB.
    // Out-of-bounds dimensions keep a placeholder IDAT: those
    // fixtures are refused on IHDR before inflate ever runs.
    fn zero_raster_zlib(total: usize) -> Vec<u8> {
        struct Bits {
            bytes: Vec<u8>,
            cur: u32,
            nbits: u32,
        }
        impl Bits {
            fn bits(&mut self, value: u32, count: u32) {
                self.cur |= value << self.nbits;
                self.nbits += count;
                while self.nbits >= 8 {
                    self.bytes.push(self.cur as u8);
                    self.cur >>= 8;
                    self.nbits -= 8;
                }
            }
            fn code(&mut self, code: u32, count: u32) {
                self.bits(code.reverse_bits() >> (32 - count), count);
            }
        }
        const LEN_BASE: [usize; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
            115, 131, 163, 195, 227, 258,
        ];
        const LEN_EXTRA: [u32; 29] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
        ];
        let mut w = Bits {
            bytes: Vec::new(),
            cur: 0,
            nbits: 0,
        };
        w.bits(1, 1); // BFINAL
        w.bits(1, 2); // BTYPE fixed
        if total > 0 {
            w.code(0x30, 8); // literal 0
            let mut remaining = total - 1;
            while remaining > 0 {
                let len = remaining.min(258);
                let len = if remaining - len == 1 || remaining - len == 2 {
                    len - (3 - (remaining - len))
                } else {
                    len
                };
                if len < 3 {
                    for _ in 0..len {
                        w.code(0x30, 8);
                    }
                    break;
                }
                let idx = (0..29)
                    .rev()
                    .find(|&i| LEN_BASE[i] <= len && (len < 258 || i == 28))
                    .unwrap();
                let symbol = 257 + idx as u32;
                // Fixed literal/length codes for 256..=287.
                let (code, clen) = if symbol < 280 {
                    (symbol - 256, 7)
                } else {
                    (0xc0 + (symbol - 280), 8)
                };
                w.code(code, clen);
                w.bits((len - LEN_BASE[idx]) as u32, LEN_EXTRA[idx]);
                w.code(0, 5); // distance symbol 0 = distance 1
                remaining -= len;
            }
        }
        w.code(0, 7); // end of block (256)
        if w.nbits > 0 {
            w.bytes.push(w.cur as u8);
        }
        let mut out = vec![0x78, 0x9c];
        out.extend_from_slice(&w.bytes);
        // Adler-32 of `total` zero bytes.
        let adler = (((total % 65521) as u32) << 16) | 1;
        out.extend_from_slice(&adler.to_be_bytes());
        out
    }
    let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut data, b"IHDR", &ihdr);
    let decoded = (u64::from(width) * 4 + 1).checked_mul(u64::from(height));
    match decoded {
        Some(decoded)
            if width > 0
                && width <= 16384
                && height > 0
                && height <= 16384
                && decoded <= 1 << 24 =>
        {
            chunk(&mut data, b"IDAT", &zero_raster_zlib(decoded as usize));
        }
        _ => chunk(&mut data, b"IDAT", b"placeholder"),
    }
    chunk(&mut data, b"IEND", &[]);
    data
}

/// Representative valid messages covering every kind 1..=20,
/// both directions where applicable, and all clipboard formats.
fn seed_messages() -> Vec<AgentMessage> {
    vec![
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "crabby-guest-agent".into(),
            caps: caps::KNOWN,
        },
        AgentMessage::Hello {
            version: PROTOCOL_VERSION,
            agent_name: "a".into(),
            caps: 0,
        },
        AgentMessage::HelloAck {
            version: PROTOCOL_VERSION,
            caps: caps::WINDOWS | caps::CLIPBOARD,
            clipboard_max_bytes: 1_048_576,
        },
        AgentMessage::WindowOpened {
            id: 7,
            title: "Notes — draft.txt".into(),
        },
        AgentMessage::WindowOpened {
            id: u32::MAX,
            title: "x".repeat(512), // exactly MAX_TITLE_BYTES
        },
        AgentMessage::WindowFocused { id: 7 },
        AgentMessage::WindowClosed { id: 7 },
        AgentMessage::WindowFocusCleared,
        AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: b"hello\tworld\nsecond line".to_vec(),
        },
        AgentMessage::Clipboard {
            guest_to_host: false,
            format: ClipboardFormat::Text,
            data: Vec::new(),
        },
        AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Png,
            data: png_payload(640, 480),
        },
        AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::FileList,
            data: b"a.txt\nb report.pdf".to_vec(),
        },
        AgentMessage::DragDropOffer {
            guest_to_host: true,
            names: vec!["a.txt".into(), "b report.pdf".into(), "c".into()],
        },
        AgentMessage::DragDropOffer {
            guest_to_host: false,
            names: vec!["only.bin".into()],
        },
        AgentMessage::Heartbeat { seq: 0 },
        AgentMessage::Heartbeat { seq: u64::MAX },
        AgentMessage::Shutdown {
            reason: "guest powering off".into(),
        },
        AgentMessage::Error {
            code: 42,
            message: "window enumerator unavailable".into(),
        },
        AgentMessage::FileOffer {
            transfer_id: 1,
            guest_to_host: true,
            name: "archive.tar".into(),
            size: 123_456,
            sha256: [0xA5; 32],
        },
        AgentMessage::FileOffer {
            transfer_id: u32::MAX,
            guest_to_host: false,
            name: "n".repeat(128), // exactly MAX_NAME_BYTES
            size: MAX_FILE_BYTES,
            sha256: [0x5A; 32],
        },
        AgentMessage::FileAccept { transfer_id: 1 },
        AgentMessage::FileChunk {
            transfer_id: 1,
            offset: 0,
            data: vec![0x5A; 1024],
        },
        AgentMessage::FileChunk {
            transfer_id: 2,
            offset: MAX_FILE_BYTES - 1,
            data: vec![0xFF],
        },
        AgentMessage::FileComplete { transfer_id: 1 },
        AgentMessage::FileAbort {
            transfer_id: 1,
            reason: "digest mismatch".into(),
        },
        AgentMessage::FileStored { transfer_id: 1 },
        AgentMessage::FileResume {
            transfer_id: 1,
            offset: 4096,
        },
        AgentMessage::FileResume {
            transfer_id: 3,
            offset: MAX_FILE_BYTES,
        },
        AgentMessage::WindowFocusRequest { id: 7 },
        AgentMessage::WindowCloseRequest { id: u32::MAX },
    ]
}

fn seed_frames() -> Vec<Vec<u8>> {
    seed_messages()
        .iter()
        .map(|m| encode_message(m).expect("seed must encode"))
        .collect()
}

/// Assert the canonical invariant for one `decode_frame` call.
/// Returns true when the input was accepted.
fn assert_frame_canonical(buf: &[u8]) -> bool {
    match decode_frame(buf) {
        Ok((msg, consumed)) => {
            assert!(
                (5..=buf.len()).contains(&consumed),
                "consumed {consumed} outside 5..={} for {buf:02x?}",
                buf.len()
            );
            let declared = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
            assert_eq!(
                consumed,
                4 + declared,
                "consumed must equal 4 + declared length"
            );
            let reencoded = encode_message(&msg)
                .unwrap_or_else(|e| panic!("decoded message must re-encode: {e} ({msg:?})"));
            assert_eq!(
                reencoded.as_slice(),
                &buf[..consumed],
                "accepted frame must be canonical (re-encode == consumed prefix)"
            );
            true
        }
        Err(e) => {
            assert!(!e.is_empty(), "error must carry a reason");
            false
        }
    }
}

/// Same invariant for `decode_stream`: acceptance means the
/// whole buffer is exactly the concatenation of the messages.
fn assert_stream_canonical(buf: &[u8]) -> bool {
    match decode_stream(buf) {
        Ok(messages) => {
            assert!(messages.len() <= MAX_STREAM_MESSAGES);
            let mut reencoded = Vec::with_capacity(buf.len());
            for msg in &messages {
                reencoded.extend_from_slice(
                    &encode_message(msg).expect("decoded message must re-encode"),
                );
            }
            assert_eq!(
                reencoded.as_slice(),
                buf,
                "accepted stream must re-encode byte-identically"
            );
            true
        }
        Err(e) => {
            assert!(!e.is_empty(), "error must carry a reason");
            false
        }
    }
}

#[test]
fn seeds_cover_all_kinds_and_round_trip() {
    let messages = seed_messages();
    let mut kinds = BTreeSet::new();
    for msg in &messages {
        let bytes = encode_message(msg).expect("seed encodes");
        kinds.insert(bytes[4]);
        let (decoded, consumed) = decode_frame(&bytes).expect("seed decodes");
        assert_eq!(&decoded, msg, "round-trip identity");
        assert_eq!(consumed, bytes.len(), "whole frame consumed");
        // describe() must also survive every seed (no indexing panic).
        assert!(!decoded.describe().is_empty());
    }
    assert_eq!(
        kinds,
        (1..=20).collect::<BTreeSet<u8>>(),
        "seeds must cover kinds 1..=20"
    );
    // The concatenated seed stream decodes to the same messages.
    let stream: Vec<u8> = seed_frames().concat();
    assert_eq!(decode_stream(&stream).unwrap(), messages);
    eprintln!("seeds: {} messages, kinds 1..=20", messages.len());
}

#[test]
fn every_truncation_of_every_seed_is_err() {
    let mut corpus = 0usize;
    for bytes in seed_frames() {
        for cut in 0..bytes.len() {
            corpus += 1;
            assert!(
                decode_frame(&bytes[..cut]).is_err(),
                "truncation to {cut} of {} bytes must be Err, never partial Ok",
                bytes.len()
            );
            if cut == 0 {
                assert_eq!(
                    decode_stream(&[]).unwrap().len(),
                    0,
                    "empty stream is empty"
                );
            } else {
                assert!(
                    decode_stream(&bytes[..cut]).is_err(),
                    "truncated stream at {cut} must be Err"
                );
            }
        }
    }
    eprintln!("truncation corpus: {corpus} cases");
}

#[test]
fn single_byte_flips_never_panic_and_stay_canonical() {
    // Add two larger seeds: sampled positions for big frames,
    // every position for the rest.
    let mut frames = seed_frames();
    frames.push(
        encode_message(&AgentMessage::FileChunk {
            transfer_id: 9,
            offset: 0,
            data: (0..64 * 1024).map(|i| (i % 251) as u8).collect(),
        })
        .unwrap(),
    );
    frames.push(
        encode_message(&AgentMessage::Clipboard {
            guest_to_host: true,
            format: ClipboardFormat::Text,
            data: vec![b'a'; 8192],
        })
        .unwrap(),
    );
    let masks = [0x01u8, 0x02, 0x10, 0x55, 0x80, 0xFF];
    let (mut corpus, mut accepted) = (0usize, 0usize);
    for bytes in &frames {
        let positions: BTreeSet<usize> = if bytes.len() <= 600 {
            (0..bytes.len()).collect()
        } else {
            (0..64)
                .chain((64..bytes.len()).step_by(251))
                .chain(bytes.len() - 8..bytes.len())
                .collect()
        };
        for pos in positions {
            for mask in masks {
                let mut mutated = bytes.clone();
                mutated[pos] ^= mask;
                corpus += 1;
                if assert_frame_canonical(&mutated) {
                    accepted += 1;
                }
            }
        }
    }
    eprintln!("single-byte flip corpus: {corpus} cases, {accepted} still-valid frames");
    assert!(corpus > 10_000, "corpus must stay substantial");
    assert!(accepted > 0, "some flips (ids, seqs, payload) stay valid");
}

#[test]
fn length_field_lies_are_refused_before_body_is_trusted() {
    let seed = encode_message(&AgentMessage::WindowFocused { id: 7 }).unwrap();
    let true_len = (seed.len() - 4) as u32;
    // Oversize declarations against a tiny buffer: the error
    // must be the cap refusal, not "truncated" — i.e. the
    // declared size is refused before any body is read or any
    // buffer of the claimed size is allocated. This test never
    // constructs a buffer anywhere near the claimed sizes.
    for lie in [
        (MAX_FRAME_BYTES + 1) as u32,
        (MAX_FRAME_BYTES + 4096) as u32,
        u32::MAX - 1,
        u32::MAX,
    ] {
        let mut buf = lie.to_le_bytes().to_vec();
        buf.extend_from_slice(&seed[4..]);
        let err = decode_frame(&buf).unwrap_err();
        assert!(
            err.contains("over the") && err.contains("cap"),
            "declared {lie} must hit the cap refusal, got: {err}"
        );
        assert!(decode_stream(&buf).is_err());
        // Header alone, no body at all: same cap refusal.
        let err = decode_frame(&lie.to_le_bytes()).unwrap_err();
        assert!(err.contains("cap"), "header-only {lie}: {err}");
    }
    // At/under the cap but beyond the buffer: truncated, and
    // still no allocation of the claimed size is needed to say so.
    for lie in [
        true_len + 1,
        4096,
        (MAX_FRAME_BYTES - 1) as u32,
        MAX_FRAME_BYTES as u32,
    ] {
        let mut buf = lie.to_le_bytes().to_vec();
        buf.extend_from_slice(&seed[4..]);
        let err = decode_frame(&buf).unwrap_err();
        assert!(
            err.contains("truncated"),
            "declared {lie} with short buffer must be truncated, got: {err}"
        );
    }
    // Zero and undersized declarations.
    for lie in [0u32, 1, 2, 3, 4] {
        let mut buf = lie.to_le_bytes().to_vec();
        buf.extend_from_slice(&seed[4..]);
        assert!(
            decode_frame(&buf).is_err(),
            "declared {lie} for a 5-byte body must be Err"
        );
    }
    assert!(decode_frame(&0u32.to_le_bytes())
        .unwrap_err()
        .contains("zero-length"));
    // A length lie that lands exactly on a smaller valid frame
    // is that frame (canonical), with consumption to match:
    // kind 11 needs no body, so declared 1 + kind byte is whole.
    let cleared = frame(11, &[]);
    let (msg, consumed) = decode_frame(&cleared).unwrap();
    assert_eq!(msg, AgentMessage::WindowFocusCleared);
    assert_eq!(consumed, 5);
    // Declared 1 with a kind that needs a body: truncated body.
    assert!(decode_frame(&frame(4, &[])).is_err());
    // Length lie swallowing a following frame: the extra bytes
    // become trailing body bytes and are refused.
    let mut swallowed = seed.clone();
    swallowed.extend_from_slice(&cleared);
    let lying = (swallowed.len() - 4) as u32;
    swallowed[..4].copy_from_slice(&lying.to_le_bytes());
    assert!(
        decode_frame(&swallowed).is_err(),
        "frame claiming the next frame's bytes must be Err (trailing body)"
    );
}

#[test]
fn unknown_kind_bytes_are_all_refused() {
    let mut corpus = 0usize;
    for kind in std::iter::once(0u8).chain(21..=255u8) {
        for body in [&[][..], &[0u8; 16][..], &[0xFFu8; 64][..]] {
            corpus += 1;
            let err = decode_frame(&frame(kind, body)).unwrap_err();
            assert!(
                err.contains("unknown message kind"),
                "kind {kind} must be refused as unknown, got: {err}"
            );
        }
    }
    eprintln!("unknown-kind corpus: {corpus} cases");
    // Kinds 19/20 are known but id 0 is structurally refused
    // on the wire and on encode, never decoded as a request.
    for kind in [19u8, 20] {
        let err = decode_frame(&frame(kind, &0u32.to_le_bytes())).unwrap_err();
        assert!(err.contains("id 0"), "kind {kind} id 0: {err}");
    }
    for msg in [
        AgentMessage::WindowFocusRequest { id: 0 },
        AgentMessage::WindowCloseRequest { id: 0 },
    ] {
        assert!(encode_message(&msg).unwrap_err().contains("id 0"));
    }
}

#[test]
fn trailing_garbage_after_valid_frame() {
    let seed = encode_message(&AgentMessage::Heartbeat { seq: 5 }).unwrap();
    for garbage in [
        vec![0x00],
        vec![0xFF; 3],
        vec![0x01, 0x00, 0x00, 0x00, 0x63], // valid length, unknown kind 0x63
        b"garbage!".to_vec(),
    ] {
        let mut buf = seed.clone();
        buf.extend_from_slice(&garbage);
        // decode_frame reports the valid prefix exactly...
        let (msg, consumed) = decode_frame(&buf).expect("valid prefix decodes");
        assert_eq!(msg, AgentMessage::Heartbeat { seq: 5 });
        assert_eq!(consumed, seed.len(), "consumption stops at frame end");
        // ...while decode_stream refuses the stream and names
        // the bad frame's index.
        let err = decode_stream(&buf).unwrap_err();
        assert!(
            err.starts_with("frame 1:"),
            "stream error must name frame 1, got: {err}"
        );
    }
    // Two valid frames: sequential consumption walks both.
    let second = encode_message(&AgentMessage::WindowFocusCleared).unwrap();
    let mut buf = seed.clone();
    buf.extend_from_slice(&second);
    let (_, first_consumed) = decode_frame(&buf).unwrap();
    let (msg, second_consumed) = decode_frame(&buf[first_consumed..]).unwrap();
    assert_eq!(msg, AgentMessage::WindowFocusCleared);
    assert_eq!(first_consumed + second_consumed, buf.len());
    assert_eq!(decode_stream(&buf).unwrap().len(), 2);
}

#[test]
fn decode_stream_many_frames_and_bad_frame_mid_stream() {
    let seeds = seed_messages();
    let frames = seed_frames();
    // ~1000 concatenated frames cycling the seed set.
    let mut stream = Vec::new();
    let mut expected = Vec::new();
    for i in 0..1000 {
        stream.extend_from_slice(&frames[i % frames.len()]);
        expected.push(seeds[i % seeds.len()].clone());
    }
    assert_eq!(decode_stream(&stream).unwrap(), expected);

    // One bad frame mid-stream fails the whole stream (no
    // partial Ok) and names its index, wherever it sits.
    for bad_at in [0usize, 1, 17, 99] {
        let mut buf = Vec::new();
        for i in 0..100 {
            if i == bad_at {
                buf.extend_from_slice(&frame(200, &[1, 2, 3])); // unknown kind
            } else {
                buf.extend_from_slice(&frames[i % frames.len()]);
            }
        }
        let err = decode_stream(&buf).unwrap_err();
        assert!(
            err.starts_with(&format!("frame {bad_at}:")),
            "bad frame at {bad_at} must be named, got: {err}"
        );
    }
    // Truncated final frame after many good ones: still Err.
    let mut buf = stream.clone();
    buf.truncate(buf.len() - 1);
    assert!(decode_stream(&buf).is_err());
}

#[test]
fn decode_stream_message_cap_boundary() {
    // Minimum-size frame (5 bytes): MAX_STREAM_MESSAGES of them
    // is ~320 KiB, cheap to build.
    let tiny = frame(11, &[]);
    assert_eq!(tiny.len(), 5);
    let at_cap = tiny.repeat(MAX_STREAM_MESSAGES);
    let messages = decode_stream(&at_cap).expect("exactly at cap decodes");
    assert_eq!(messages.len(), MAX_STREAM_MESSAGES);
    assert!(messages
        .iter()
        .all(|m| *m == AgentMessage::WindowFocusCleared));
    let over_cap = tiny.repeat(MAX_STREAM_MESSAGES + 1);
    let err = decode_stream(&over_cap).unwrap_err();
    assert!(
        err.contains("message cap"),
        "one past the cap must be refused, got: {err}"
    );
    eprintln!(
        "stream cap: {} messages ok, {} refused ({} bytes)",
        MAX_STREAM_MESSAGES,
        MAX_STREAM_MESSAGES + 1,
        over_cap.len()
    );
}

#[test]
fn inner_length_and_field_lies_are_refused() {
    // Text length fields: lying past the body, past the cap
    // (with the bytes present), invalid UTF-8, control and
    // bidi/format characters smuggled into chrome text.
    let mut body = 7u32.to_le_bytes().to_vec(); // window id
    body.extend_from_slice(&0xFFFFu16.to_le_bytes());
    body.extend_from_slice(b"short");
    assert!(decode_frame(&frame(3, &body)).is_err(), "title len lie");
    let mut body = 7u32.to_le_bytes().to_vec();
    body.extend_from_slice(&513u16.to_le_bytes());
    body.extend_from_slice(&[b'x'; 513]);
    assert!(decode_frame(&frame(3, &body)).is_err(), "title over cap");
    for bad_title in [
        &b"\xff\xfe"[..],
        b"bad\x1b[31mred",
        "spoof\u{202e}txt".as_bytes(),
        b"line\nbreak",
    ] {
        let mut body = 7u32.to_le_bytes().to_vec();
        body.extend_from_slice(&(bad_title.len() as u16).to_le_bytes());
        body.extend_from_slice(bad_title);
        assert!(
            decode_frame(&frame(3, &body)).is_err(),
            "hostile title {bad_title:02x?} must be refused"
        );
    }
    // Trailing byte inside an otherwise valid body.
    let mut body = 7u32.to_le_bytes().to_vec();
    body.push(0);
    assert!(
        decode_frame(&frame(4, &body)).is_err(),
        "trailing body byte"
    );

    // Clipboard direction / format bytes outside their domains.
    for direction in [2u8, 0x80, 0xFF] {
        assert!(decode_frame(&frame(6, &[direction, 1, b'a'])).is_err());
    }
    for format in [0u8, 4, 0xFF] {
        assert!(decode_frame(&frame(6, &[1, format, b'a'])).is_err());
    }
    // Clipboard payload rules per format.
    assert!(
        decode_frame(&frame(6, &[1, 1, 0xFF, 0xFE])).is_err(),
        "text not UTF-8"
    );
    assert!(
        decode_frame(&frame(6, &[1, 1, 0x1B])).is_err(),
        "text escape"
    );
    assert!(decode_frame(&frame(6, &[1, 3])).is_err(), "empty file list");
    assert!(
        decode_frame(&frame(6, &[1, 3, b'.', b'.', b'/', b'x'])).is_err(),
        "file list path"
    );
    let mut png = vec![1u8, 2];
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    assert!(decode_frame(&frame(6, &png)).is_err(), "PNG signature only");
    let mut png = vec![1u8, 2];
    png.extend_from_slice(&png_payload(0, 480));
    assert!(decode_frame(&frame(6, &png)).is_err(), "PNG zero width");
    let mut png = vec![1u8, 2];
    png.extend_from_slice(&png_payload(16385, 1));
    assert!(
        decode_frame(&frame(6, &png)).is_err(),
        "PNG width over bound"
    );

    // Drag-drop count lies and hostile names.
    for count in [(MAX_DRAG_FILES + 1) as u16, 0xFFFF] {
        let mut body = vec![1u8];
        body.extend_from_slice(&count.to_le_bytes());
        assert!(
            decode_frame(&frame(7, &body)).is_err(),
            "drag count {count} over cap refused before allocation"
        );
    }
    for name in [
        "../etc/passwd",
        "a/b",
        "a\\b",
        "..",
        ".",
        "con.txt",
        "a.txt:ads",
        "x.",
    ] {
        let mut body = vec![1u8];
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        assert!(
            decode_frame(&frame(7, &body)).is_err(),
            "drag name {name:?} must be refused"
        );
    }
    // Drag count claims more names than the body holds.
    let mut body = vec![1u8];
    body.extend_from_slice(&3u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.push(b'a');
    assert!(decode_frame(&frame(7, &body)).is_err(), "drag count > body");

    // File-offer size / direction lies.
    let offer = |direction: u8, size: u64| {
        let mut body = 1u32.to_le_bytes().to_vec();
        body.push(direction);
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&5u16.to_le_bytes());
        body.extend_from_slice(b"a.txt");
        frame(12, &body)
    };
    assert!(decode_frame(&offer(2, 10)).is_err(), "offer direction");
    assert!(
        decode_frame(&offer(1, MAX_FILE_BYTES + 1)).is_err(),
        "offer size"
    );
    assert!(decode_frame(&offer(1, u64::MAX)).is_err(), "offer size max");

    // File-chunk offset arithmetic: empty chunk, offset at/past
    // the cap, and offset+len overflow must all fail closed.
    let chunk = |offset: u64, data: &[u8]| {
        let mut body = 1u32.to_le_bytes().to_vec();
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(data);
        frame(14, &body)
    };
    assert!(decode_frame(&chunk(0, &[])).is_err(), "empty chunk");
    assert!(
        decode_frame(&chunk(MAX_FILE_BYTES, b"x")).is_err(),
        "chunk ends past cap"
    );
    assert!(
        decode_frame(&chunk(u64::MAX, b"x")).is_err(),
        "chunk offset max"
    );
    assert!(
        decode_frame(&chunk(u64::MAX - 1, b"xy")).is_err(),
        "chunk offset+len overflow"
    );
    assert!(
        decode_frame(&chunk(MAX_FILE_BYTES - 1, b"x")).is_ok(),
        "chunk at cap edge"
    );

    // File-resume offset domain: 1..=MAX_FILE_BYTES only.
    let resume = |offset: u64| {
        let mut body = 1u32.to_le_bytes().to_vec();
        body.extend_from_slice(&offset.to_le_bytes());
        frame(18, &body)
    };
    assert!(decode_frame(&resume(0)).is_err(), "resume offset 0");
    assert!(
        decode_frame(&resume(MAX_FILE_BYTES + 1)).is_err(),
        "resume past cap"
    );
    assert!(
        decode_frame(&resume(u64::MAX)).is_err(),
        "resume offset max"
    );
    assert!(decode_frame(&resume(1)).is_ok(), "resume offset 1");
}

#[test]
fn boundary_sizes_round_trip_and_encode_refuses_over_cap() {
    // Chunk exactly at MAX_CHUNK_BYTES; one byte over refused
    // at encode (decode side is bounded by the frame cap plus
    // the same check).
    let chunk = AgentMessage::FileChunk {
        transfer_id: 1,
        offset: 0,
        data: vec![0xA5; MAX_CHUNK_BYTES],
    };
    let bytes = encode_message(&chunk).unwrap();
    assert_eq!(decode_frame(&bytes).unwrap().0, chunk);
    let over = AgentMessage::FileChunk {
        transfer_id: 1,
        offset: 0,
        data: vec![0xA5; MAX_CHUNK_BYTES + 1],
    };
    assert!(encode_message(&over).is_err(), "chunk over cap at encode");
    // Hand-craft the over-cap chunk frame to prove decode also
    // refuses it (frame itself is under MAX_FRAME_BYTES).
    let mut body = 1u32.to_le_bytes().to_vec();
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&vec![0xA5; MAX_CHUNK_BYTES + 1]);
    assert!(
        decode_frame(&frame(14, &body)).is_err(),
        "chunk over cap at decode"
    );

    // Clipboard text filling the frame exactly to the cap:
    // kind + direction + format + data == MAX_FRAME_BYTES.
    let data_len = MAX_FRAME_BYTES - 3;
    let clip = AgentMessage::Clipboard {
        guest_to_host: true,
        format: ClipboardFormat::Text,
        data: vec![b'a'; data_len],
    };
    let bytes = encode_message(&clip).unwrap();
    assert_eq!(bytes.len(), 4 + MAX_FRAME_BYTES);
    assert_eq!(decode_frame(&bytes).unwrap().0, clip);
    let over = AgentMessage::Clipboard {
        guest_to_host: true,
        format: ClipboardFormat::Text,
        data: vec![b'a'; data_len + 1],
    };
    assert!(encode_message(&over).is_err(), "frame over cap at encode");

    // Drag-drop exactly at the file-count cap.
    let drag = AgentMessage::DragDropOffer {
        guest_to_host: true,
        names: (0..MAX_DRAG_FILES).map(|i| format!("f{i}.txt")).collect(),
    };
    let bytes = encode_message(&drag).unwrap();
    assert_eq!(decode_frame(&bytes).unwrap().0, drag);
}

#[test]
fn deterministic_random_mutations_stay_canonical() {
    let frames: Vec<Vec<u8>> = seed_frames()
        .into_iter()
        .filter(|f| f.len() < 200)
        .collect();
    let length_lies = [
        0u32,
        1,
        2,
        5,
        64,
        4096,
        MAX_FRAME_BYTES as u32,
        (MAX_FRAME_BYTES + 1) as u32,
        u32::MAX,
    ];
    let mut rng = rng();
    let (mut corpus, mut accepted) = (0usize, 0usize);
    for _ in 0..30_000 {
        let mut buf = frames[rng.below(frames.len())].clone();
        match rng.below(5) {
            // Flip 1..=8 random bytes.
            0 => {
                for _ in 0..1 + rng.below(8) {
                    let pos = rng.below(buf.len());
                    buf[pos] ^= 1u8 << rng.below(8);
                }
            }
            // Truncate (possibly to nothing).
            1 => buf.truncate(rng.below(buf.len() + 1)),
            // Append garbage.
            2 => {
                for _ in 0..1 + rng.below(16) {
                    buf.push(rng.byte());
                }
            }
            // Overwrite the length field with a lie.
            3 => {
                let lie = length_lies[rng.below(length_lies.len())];
                buf[..4].copy_from_slice(&lie.to_le_bytes());
            }
            // Random kind byte.
            _ => buf[4] = rng.byte(),
        }
        corpus += 1;
        if assert_frame_canonical(&buf) {
            accepted += 1;
        }
        assert_stream_canonical(&buf);
    }
    eprintln!("random-mutation corpus: {corpus} cases, {accepted} accepted frames");
}

#[test]
fn deterministic_random_garbage_and_structured_bodies() {
    let mut rng = rng();
    let (mut corpus, mut accepted) = (0usize, 0usize);
    // Pure garbage buffers.
    for _ in 0..5_000 {
        let len = rng.below(256);
        let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        corpus += 1;
        if assert_frame_canonical(&buf) {
            accepted += 1;
        }
        assert_stream_canonical(&buf);
    }
    // Structured: plausible length + real kind + random body,
    // so the per-kind body parsers get exercised, not just the
    // header checks.
    for _ in 0..20_000 {
        let kind = 1 + rng.below(20) as u8;
        let body_len = rng.below(160);
        let body: Vec<u8> = (0..body_len).map(|_| rng.byte()).collect();
        let buf = frame(kind, &body);
        corpus += 1;
        if assert_frame_canonical(&buf) {
            accepted += 1;
        }
        assert_stream_canonical(&buf);
    }
    eprintln!("garbage/structured corpus: {corpus} cases, {accepted} accepted frames");
}
