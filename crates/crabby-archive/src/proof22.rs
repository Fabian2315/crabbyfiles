//! Proof/depth round 22: hostile/false-ready shapes rounds
//! 1-21 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-22 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::probe_archive;
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item22(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged22(index: usize, name: &str, size: u64) -> EntryView {
    EntryView {
        index,
        name: name.into(),
        size,
        packed_size: Some(size),
        is_dir: name.ends_with('/'),
        modified_unix: None,
        method: "Stored".into(),
        encryption: Encryption::No,
        decryptable: false,
        is_link: false,
        link_kind: None,
        link_target: None,
        special: None,
        crc32: None,
        solid: false,
        split: false,
        detail: String::new(),
    }
}
fn doc22(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item22("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir22(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof22-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn22(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent22(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
    crate::agent::AgentApi::new(
        doc,
        Some(dir.to_path_buf()),
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        },
    )
}
fn agent_refuses22(names: &[&str], tag: &str) {
    let dir = tempdir22(tag);
    for name in names {
        let mut api = agent22(doc22(vec![forged22(0, name, 4)]), &dir);
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read sensitive name {name:?}"
        );
        assert!(
            !api.actions()
                .iter()
                .find(|a| a.name == "read_entry")
                .is_some_and(|a| a.allowed),
            "catalog allowed sensitive name {name:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ RAR / 7z

fn rar5_block22(header_type: u8, flags: u8, extra: &[u8]) -> Vec<u8> {
    let mut header = Vec::new();
    header.push((2 + extra.len()) as u8);
    header.push(header_type);
    header.push(flags);
    header.extend_from_slice(extra);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}
fn rar5_22(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_block22(header_type: u8, flags: u16, extra: &[u8]) -> Vec<u8> {
    let size = (7 + extra.len()) as u16;
    let mut header = vec![header_type];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&size.to_le_bytes());
    header.extend_from_slice(extra);
    let crc = (crate::strict::crc32(&header) & 0xffff) as u16;
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}
fn rar4_22(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn proof22_rar5_main_and_end_semantics() {
    let main = rar5_block22(1, 0, &[0; 9]);
    let end = rar5_block22(5, 0, &[0]);
    // No main header at all: only an end block.
    let data = rar5_22(vec![end.clone()]);
    assert!(
        warn22("x.rar", &data, &["main"]),
        "rar5 without main header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Duplicate main header.
    let data = rar5_22(vec![main.clone(), main.clone(), end.clone()]);
    assert!(
        warn22("x.rar", &data, &["main", "duplicate"]),
        "rar5 duplicate main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // End flags: more volumes follow.
    let data = rar5_22(vec![main.clone(), rar5_block22(5, 0, &[1])]);
    assert!(
        warn22("x.rar", &data, &["more volumes", "volume"]),
        "rar5 end more-volumes probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Main archive flags: volume (0x01) + locked (0x10).
    let data = rar5_22(vec![rar5_block22(1, 0, &[0x11, 0, 0, 0]), end]);
    assert!(
        warn22("x.rar", &data, &["volume", "locked"]),
        "rar5 volume/locked main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof22_rar5_split_and_extra_area_lie() {
    let main = rar5_block22(1, 0, &[0; 9]);
    let end = rar5_block22(5, 0, &[0]);
    // File header common flags: split from previous (0x08)
    // and into next volume (0x10).
    let data = rar5_22(vec![
        main.clone(),
        rar5_block22(2, 0x18, &[0; 16]),
        end.clone(),
    ]);
    assert!(
        warn22("x.rar", &data, &["split", "volume"]),
        "rar5 split file header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Extra-area flag set, extra size 100 in a tiny header.
    let data = rar5_22(vec![main, rar5_block22(2, 0x01, &[100, 0, 0]), end]);
    assert!(
        warn22("x.rar", &data, &["extra"]),
        "rar5 extra-area size lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof22_rar4_main_and_end_semantics() {
    let main = rar4_block22(0x73, 0, &[0; 14]);
    let end = rar4_block22(0x7b, 0, &[]);
    // Main flags: volume (0x0001).
    let data = rar4_22(vec![rar4_block22(0x73, 0x0001, &[0; 14]), end.clone()]);
    assert!(
        warn22("x.rar", &data, &["volume"]),
        "rar4 volume main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Main flags: locked (0x0004) + headers encrypted (0x0080).
    let data = rar4_22(vec![rar4_block22(0x73, 0x0084, &[0; 14]), end.clone()]);
    assert!(
        warn22("x.rar", &data, &["locked", "encrypt"]),
        "rar4 locked/encrypted main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // End flags: more volumes (0x0001).
    let data = rar4_22(vec![main.clone(), rar4_block22(0x7b, 0x0001, &[])]);
    assert!(
        warn22("x.rar", &data, &["more volumes", "volume"]),
        "rar4 end more-volumes probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // No main header.
    let data = rar4_22(vec![end]);
    assert!(
        warn22("x.rar", &data, &["main"]),
        "rar4 without main probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let _ = main;
}

#[test]
fn proof22_sevenzip_inner_header_id_and_end() {
    let build = |next: &[u8]| {
        let mut data = Vec::new();
        data.extend_from_slice(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]);
        data.extend_from_slice(&0u32.to_le_bytes()); // start CRC, repaired below
        data.extend_from_slice(&0u64.to_le_bytes()); // next offset
        data.extend_from_slice(&(next.len() as u64).to_le_bytes());
        data.extend_from_slice(&crate::strict::crc32(next).to_le_bytes());
        let crc = crate::strict::crc32(&data[12..32]);
        data[8..12].copy_from_slice(&crc.to_le_bytes());
        data.extend_from_slice(next);
        data
    };
    for next in [&[0x01u8, 0x7f][..], &[0x01][..], &[0x01, 0x05][..]] {
        let data = build(next);
        assert!(
            warn22(
                "x.7z",
                &data,
                &[
                    "header id",
                    "streamsinfo",
                    "filesinfo",
                    "end marker",
                    "inner header"
                ]
            ),
            "7z next header {next:02x?} probed clean: {:?}",
            probe_archive("x.7z", &data).warnings
        );
    }
}

// ------------------------------------------------------------ streams

fn xz22() -> Vec<u8> {
    create_archive(
        CreateSpec {
            format: CreateFormat::TarXz,
            level: CompressionLevel::Normal,
        },
        &[item22("a.txt", b"hi")],
    )
    .unwrap()
}
fn xz_vli22(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}
fn xz_reindex22(base: &[u8], index_body: &[u8]) -> Vec<u8> {
    let footer_at = base.len() - 12;
    let backward = u32::from_le_bytes(base[footer_at + 4..footer_at + 8].try_into().unwrap());
    let index_at = footer_at - (backward as usize + 1) * 4;
    let mut index = index_body.to_vec();
    while index.len() % 4 != 0 {
        index.push(0);
    }
    let crc = crate::strict::crc32(&index);
    index.extend_from_slice(&crc.to_le_bytes());
    let mut out = base[..index_at].to_vec();
    out.extend_from_slice(&index);
    let backward = (index.len() / 4 - 1) as u32;
    let mut footer_body = backward.to_le_bytes().to_vec();
    footer_body.extend_from_slice(&base[footer_at + 8..footer_at + 10]);
    let crc = crate::strict::crc32(&footer_body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    out
}
fn xz_index_parts22(base: &[u8]) -> (u64, u64) {
    let footer_at = base.len() - 12;
    let backward = u32::from_le_bytes(base[footer_at + 4..footer_at + 8].try_into().unwrap());
    let index_at = footer_at - (backward as usize + 1) * 4;
    let mut at = index_at + 1;
    let read = |data: &[u8], at: &mut usize| -> u64 {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let b = data[*at];
            *at += 1;
            value |= ((b & 0x7f) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return value;
            }
        }
    };
    assert_eq!(read(base, &mut at), 1, "fixture index records");
    let unpadded = read(base, &mut at);
    let uncompressed = read(base, &mut at);
    (unpadded, uncompressed)
}

#[test]
fn proof22_xz_index_unpadded_size_lie() {
    let base = xz22();
    let (_, uncompressed) = xz_index_parts22(&base);
    for unpadded in [0u64, 1, 1 << 40] {
        let mut body = vec![0u8, 1];
        xz_vli22(&mut body, unpadded);
        xz_vli22(&mut body, uncompressed);
        let data = xz_reindex22(&base, &body);
        assert!(
            warn22("x.tar.xz", &data, &["unpadded"]),
            "xz index unpadded {unpadded} probed clean: {:?}",
            probe_archive("x.tar.xz", &data).warnings
        );
    }
}

#[test]
fn proof22_xz_truncated_no_footer() {
    let base = xz22();
    let data = base[..64].to_vec();
    assert!(
        warn22("x.tar.xz", &data, &["truncated", "footer"]),
        "xz truncated stream probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    let mut data = base[..12].to_vec();
    data.extend_from_slice(&[0u8; 52]);
    assert!(
        warn22("x.tar.xz", &data, &["truncated", "footer"]),
        "xz header-only stream probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
}

#[test]
fn proof22_xz_lzma2_dictionary_property_reserved() {
    let base = xz22();
    let header_size = (base[12] as usize + 1) * 4;
    let filter_at = (13..12 + header_size - 4)
        .find(|&i| base[i] == 0x21)
        .expect("LZMA2 filter id");
    // Props size byte then the dictionary-size property:
    // 0..=40 defined, 41..=255 reserved.
    assert_eq!(base[filter_at + 1], 1, "LZMA2 props size");
    let mut data = base.clone();
    data[filter_at + 2] = 0x7f;
    let crc = crate::strict::crc32(&data[12..12 + header_size - 4]);
    data[12 + header_size - 4..12 + header_size].copy_from_slice(&crc.to_le_bytes());
    assert!(
        warn22("x.tar.xz", &data, &["dictionary", "properties", "filter"]),
        "xz LZMA2 reserved dict property probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
}

#[test]
fn proof22_cumulative_declared_size_concatenated() {
    // Two zstd frames, each declaring 12 MiB (under the
    // 16 MiB allowance alone), 24 MiB together.
    let frame = |blocks: usize| {
        let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
        data.extend_from_slice(&((blocks as u64) * 131072).to_le_bytes());
        for i in 0..blocks {
            let value: u32 = (131072 << 3) | (1 << 1) | u32::from(i + 1 == blocks);
            data.extend_from_slice(&value.to_le_bytes()[..3]);
            data.push(0);
        }
        data
    };
    let mut data = frame(96);
    data.extend_from_slice(&frame(96));
    assert!(
        warn22("x.zst", &data, &["declared", "ratio", "exceeds"]),
        "zstd cumulative declared size probed without ratio warning: {:?}",
        probe_archive("x.zst", &data).warnings
    );
    // Two xz streams whose indexes each declare 12 MiB.
    let base = xz22();
    let (unpadded, _) = xz_index_parts22(&base);
    let mut body = vec![0u8, 1];
    xz_vli22(&mut body, unpadded);
    xz_vli22(&mut body, 12 * 1024 * 1024);
    let one = xz_reindex22(&base, &body);
    let mut data = one.clone();
    data.extend_from_slice(&one);
    assert!(
        warn22("x.tar.xz", &data, &["declared", "ratio", "exceeds"]),
        "xz cumulative declared size probed without ratio warning: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
}

fn gzip_member22(cm: u8, flags: u8, extra: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, cm, flags];
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0, 255]);
    out.extend_from_slice(extra);
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn proof22_gzip_invalid_deflate_first_member() {
    // BFINAL + reserved BTYPE 11 as the whole body.
    let mut data = vec![0x1f, 0x8b, 8, 0];
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&[0, 255]);
    data.push(0x07);
    data.extend_from_slice(&[0u8; 16]);
    assert!(
        warn22("x.gz", &data, &["deflate", "truncated", "invalid"]),
        "gzip invalid deflate probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

#[test]
fn proof22_gzip_later_member_method_and_first_extra_duplicates() {
    // Later member compression method 7 (only 8 defined).
    let mut data = gzip_member22(8, 0, &[]);
    data.extend_from_slice(&gzip_member22(7, 0, &[]));
    assert!(
        warn22("x.gz", &data, &["method"]),
        "gzip later-member method probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
    // First member: duplicate extra subfield id AB.
    let extra = [8u8, 0, b'A', b'B', 0, 0, b'A', b'B', 0, 0];
    let data = gzip_member22(8, 0x04, &extra);
    assert!(
        warn22("x.gz", &data, &["duplicate", "extra"]),
        "gzip first-member duplicate extra subfield probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

#[test]
fn proof22_bzip2_truncated_and_origptr_past_block() {
    let full = crate::bzip2_write::encode_bzip2(b"hi", 9);
    let data = full[..20].to_vec();
    assert!(
        warn22(
            "x.bz2",
            &data,
            &["truncated", "end of stream", "incomplete"]
        ),
        "bzip2 truncated stream probed clean: {:?}",
        probe_archive("x.bz2", &data).warnings
    );
    // origPtr 50_000 in a 2-byte block: under the level
    // maximum, far past the actual block.
    let mut data = full.clone();
    let value: u32 = 50_000;
    data[14] = (data[14] & 0x80) | ((value >> 17) as u8 & 0x7f);
    data[15] = (value >> 9) as u8;
    data[16] = (value >> 1) as u8;
    data[17] = (data[17] & 0x7f) | ((value as u8 & 1) << 7);
    assert!(
        warn22("x.bz2", &data, &["origptr", "pointer", "decode", "invalid"]),
        "bzip2 origPtr past block probed clean: {:?}",
        probe_archive("x.bz2", &data).warnings
    );
}

#[test]
fn proof22_zstd_checksum_unverified_compressed_block() {
    // Single-segment, FCS=5, checksum flag, one compressed
    // last block: checksum present but never verified.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x24, 5];
    let value: u32 = 1 | (2 << 1) | (5 << 3);
    data.extend_from_slice(&value.to_le_bytes()[..3]);
    data.extend_from_slice(b"junk!");
    data.extend_from_slice(&[0, 0, 0, 0]);
    assert!(
        warn22("x.zst", &data, &["checksum"]),
        "zstd unverified checksum probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
}

#[test]
fn proof22_lz4_declared_size_and_checksum_compressed_block() {
    // FLG: version 1, independent blocks, content size,
    // content checksum. BD 0x70. Declared size 1 GiB, one
    // compressed literal-only block regenerating "hello",
    // bogus content checksum.
    let mut descriptor = vec![0x6cu8, 0x70];
    descriptor.extend_from_slice(&(1u64 << 30).to_le_bytes());
    let mut data = 0x184d_2204u32.to_le_bytes().to_vec();
    data.extend_from_slice(&descriptor);
    data.push(((super::xxh32(&descriptor, 0) >> 8) & 0xff) as u8);
    let block = [0x50u8, b'h', b'e', b'l', b'l', b'o'];
    data.extend_from_slice(&(block.len() as u32).to_le_bytes());
    data.extend_from_slice(&block);
    data.extend_from_slice(&0u32.to_le_bytes()); // EndMark
    data.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    assert!(
        warn22(
            "x.lz4",
            &data,
            &["content size", "declared", "checksum", "ratio"]
        ),
        "lz4 declared-size/checksum lie probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
}

// ------------------------------------------------------------ CAB / packages / ISO

fn cab22(rows: &[(&str, u32, u32, u16)], stream: &[u8], compress: u16) -> Vec<u8> {
    let coff_files = 36 + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let total = data_at + 8 + stream.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&compress.to_le_bytes());
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, attribs) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&attribs.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(stream);
    out
}

#[test]
fn proof22_cab_mszip_signature_and_stored_block_sizes() {
    // MSZIP folder whose block lacks the CK signature.
    let data = cab22(&[("a.txt", 5, 0, 0x80)], b"hello", 1);
    assert!(
        warn22("x.cab", &data, &["mszip", "ck signature", "signature"]),
        "cab MSZIP without CK probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Stored folder: cbData 4 != cbUncomp 5.
    let mut data = cab22(&[("a.txt", 5, 0, 0x80)], b"hello", 0);
    let block_at = 44 + 16 + 6;
    data[block_at + 4..block_at + 6].copy_from_slice(&4u16.to_le_bytes());
    assert!(
        warn22("x.cab", &data, &["cbdata", "stored", "block size"]),
        "cab stored cbData lie probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof22_cab_quantum_lzx_parameter_bits() {
    // LZX window 31, reserved bit 13 on LZX, Quantum
    // memory parameter 0: parameter fields are defined
    // ranges, not free bits.
    for compress in [0x1f03u16, 0x2003, 0x0002] {
        let data = cab22(&[("a.txt", 5, 0, 0x80)], b"hello", compress);
        assert!(
            warn22(
                "x.cab",
                &data,
                &["parameter", "window", "memory", "reserved"]
            ),
            "cab typeCompress {compress:#06x} probed clean: {:?}",
            probe_archive("x.cab", &data).warnings
        );
    }
}

#[test]
fn proof22_cab_unreferenced_folder_dir_payload_bad_date() {
    // One folder, no files: hidden stream bytes.
    let data = cab22(&[], b"hidden", 0);
    assert!(
        warn22("x.cab", &data, &["unreferenced", "folder", "hidden"]),
        "cab unreferenced folder probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Directory attribute carrying payload bytes.
    let data = cab22(&[("a.txt", 5, 0, 0x10)], b"hello", 0);
    assert!(
        warn22("x.cab", &data, &["director"]),
        "cab directory payload probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // February 31 is not a calendar date.
    let mut data = cab22(&[("a.txt", 5, 0, 0x80)], b"hello", 0);
    let feb31: u16 = ((2023 - 1980) << 9) | (2 << 5) | 31;
    data[44 + 10..44 + 12].copy_from_slice(&feb31.to_le_bytes());
    assert!(
        warn22("x.cab", &data, &["date"]),
        "cab Feb 31 probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

fn ar_member22(name: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{name:<16}").as_bytes());
    out.extend_from_slice(format!("{:<12}", 0).as_bytes());
    out.extend_from_slice(format!("{:<6}", 0).as_bytes());
    out.extend_from_slice(format!("{:<6}", 0).as_bytes());
    out.extend_from_slice(format!("{:<8}", "100644").as_bytes());
    out.extend_from_slice(format!("{:<10}", body.len()).as_bytes());
    out.extend_from_slice(b"`\n");
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

#[test]
fn proof22_deb_missing_and_misordered_members() {
    let binary = ar_member22("debian-binary/", b"2.0\n");
    let control = ar_member22("control.tar.gz/", b"ctrl");
    let data_m = ar_member22("data.tar.gz/", b"data");
    for (label, members) in [
        ("no control", vec![&binary, &data_m]),
        ("no data", vec![&binary, &control]),
        ("data before control", vec![&binary, &data_m, &control]),
    ] {
        let mut data = b"!<arch>\n".to_vec();
        for m in members {
            data.extend_from_slice(m);
        }
        assert!(
            warn22("x.deb", &data, &["missing", "order", "control", "data.tar"]),
            "deb {label} probed clean: {:?}",
            probe_archive("x.deb", &data).warnings
        );
    }
}

#[test]
fn proof22_rpm_lead_minor_arch_name() {
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[6..8].copy_from_slice(&0u16.to_be_bytes());
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[10..14].copy_from_slice(b"pkg\0");
    base[78..80].copy_from_slice(&1u16.to_be_bytes());
    base[80..82].copy_from_slice(&5u16.to_be_bytes());
    for (label, mutate) in [
        ("minor", 5usize),
        ("archnum", 8),
        ("name no NUL", 10),
        ("name control", 11),
    ] {
        let mut data = base.clone();
        match label {
            "minor" => data[5] = 9,
            "archnum" => data[8..10].copy_from_slice(&999u16.to_be_bytes()),
            "name no NUL" => data[10..76].copy_from_slice(&[b'A'; 66]),
            _ => data[11] = 0x01,
        }
        let _ = mutate;
        assert!(
            warn22("x.rpm", &data, &["lead"]),
            "rpm lead {label} probed clean: {:?}",
            probe_archive("x.rpm", &data).warnings
        );
    }
}

#[test]
fn proof22_iso_trailing_and_missing_terminator() {
    let build = |sectors: usize, volume_blocks: u32| {
        let mut data = vec![0u8; sectors * 2048];
        let at = 16 * 2048;
        data[at] = 1;
        data[at + 1..at + 6].copy_from_slice(b"CD001");
        data[at + 6] = 1;
        data[at + 80..at + 84].copy_from_slice(&volume_blocks.to_le_bytes());
        data[at + 84..at + 88].copy_from_slice(&volume_blocks.to_be_bytes());
        data
    };
    // Declared volume 17 blocks, file carries an 18th
    // garbage sector past it.
    let data = build(18, 17);
    assert!(
        warn22("x.iso", &data, &["trailing", "past the declared", "beyond"]),
        "iso trailing sector probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Exactly the PVD and nothing else: no descriptor-set
    // terminator.
    let data = build(17, 17);
    assert!(
        warn22("x.iso", &data, &["terminator"]),
        "iso without terminator probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ names

#[test]
fn proof22_unicode_space_reserved_and_ogham() {
    for name in [
        "CON\u{00a0}.txt", // NBSP inside the reserved stem
        "aux\u{2003}.txt", // em space inside the stem
        "a.txt\u{1680}",   // Ogham space mark edge
        "\u{1680}a.txt",
        "..\u{1680}/evil.txt",
        "dir/a.txt\u{1680}",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
    let preflight = preflight_create(&[item22("a.txt\u{1680}", b"hi")]);
    assert!(
        !preflight.is_ready(),
        "create Ogham-space name preflight ready: {}",
        preflight.summary()
    );
    let converted = converted_name("a\u{1680}.zip", CreateSpec::default());
    assert!(
        !converted.contains('\u{1680}'),
        "converted name {converted:?} keeps Ogham space"
    );
    agent_refuses22(&["\u{1680}.env"], "agent-ogham");
}

#[test]
fn proof22_agent_sensitive_backup_suffix_laundering() {
    agent_refuses22(
        &[
            ".npmrc.bak",
            ".pgpass.old",
            "vault.kdbx.bak",
            "key.pem.bak",
            "shadow~",
            ".netrc.swp",
            ".env.orig",
            "id_rsa.save",
        ],
        "agent-backup",
    );
}

#[test]
fn proof22_agent_sensitive_more_credential_names() {
    agent_refuses22(
        &[
            ".authinfo",
            "login.keyring",
            ".config/gh/hosts.yml",
            "docker/config.json",
            "Local State",
            "secret.yaml",
            "access_token.json",
            "api_key.txt",
            "ssh_host_rsa_key",
            "cert9.db",
            "cookies.sqlite",
            "msal_token_cache.json",
            "clouds.yaml",
            "gradle.properties",
            ".yarnrc",
            "my.cnf",
            ".htdigest",
            "wireguard/wg0.conf",
        ],
        "agent-sensitive22",
    );
}

#[test]
fn proof22_compatibility_fold_math_roman_letterlike() {
    for (a, b) in [
        ("\u{1d400}.txt", "a.txt"), // mathematical bold A
        ("\u{1d41e}.txt", "e.txt"), // mathematical bold e
        ("\u{216c}.txt", "l.txt"),  // roman numeral fifty
        ("\u{217c}.txt", "l.txt"),  // small roman fifty
        ("\u{2102}.txt", "c.txt"),  // double-struck capital C
        ("\u{212a}.txt", "k.txt"),  // Kelvin sign
        ("\u{1d43}.txt", "a.txt"),  // modifier letter small a
        ("\u{2090}.txt", "a.txt"),  // subscript a
        ("\u{1d9c}.txt", "c.txt"),  // modifier letter small c
    ] {
        assert!(
            names_collide_windows(a, b),
            "{a:?} and {b:?} do not collide"
        );
    }
    // Mathematical-bold CON is a reserved-name spoof.
    assert_ne!(
        classify_entry_name("\u{1d402}\u{1d40e}\u{1d40d}.txt"),
        NameClass::Safe,
        "math-bold CON classified safe"
    );
    let entry = forged22(
        0,
        "\u{1d42b}\u{1d41e}\u{1d429}\u{1d428}\u{1d42b}\u{1d42d}.txt",
        4,
    );
    assert!(
        entry_matches_query(&entry, "report"),
        "query report does not match math-bold report entry"
    );
    agent_refuses22(&[".\u{1d41e}\u{1d427}\u{1d42f}"], "agent-math-env");
}

#[test]
fn proof22_small_form_punctuation_spellings() {
    for (a, b) in [
        ("a\u{fe52}txt", "a.txt"),              // small form full stop
        ("a\u{fe50}txt", "a,txt"),              // small comma
        ("dir\u{fe68}CON.txt", "dir\\con.txt"), // small backslash
    ] {
        assert!(
            names_collide_windows(a, b),
            "{a:?} and {b:?} do not collide"
        );
    }
    for name in [
        "CON\u{fe52}txt",
        "dir\u{fe68}CON.txt",
        "\u{2024}\u{2024}/evil.txt", // one-dot leaders as ..
        "\u{2025}/evil.txt",         // two-dot leader as ..
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
    agent_refuses22(&["\u{fe52}env"], "agent-small-dot-env");
    let converted = converted_name("dir\u{fe68}evil.zip", CreateSpec::default());
    assert!(
        !converted.contains('\u{fe68}'),
        "converted name {converted:?} keeps small backslash"
    );
}

#[test]
fn proof22_converted_reserved_interior_stem_and_double_ext() {
    for name in ["CON.foo.zip", "aux.backup.tar", "COM1.foo.zip"] {
        let converted = converted_name(name, CreateSpec::default());
        assert_ne!(
            classify_entry_name(&converted),
            NameClass::WindowsHostile(
                "reserved device name, trailing dot/space, or illegal character"
            ),
            "converted name {converted:?} from {name:?} is windows-hostile"
        );
    }
    for name in ["x.tar.zstd", "x.tar.br", "x.tar.lzma"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.contains("tar-converted"),
            "converted name {converted:?} from {name:?} keeps tar stem"
        );
    }
}

#[test]
fn proof22_nested_archive_extensions_and_normalization() {
    for name in [
        "inner.xlsx",
        "inner.pptx",
        "inner.odt",
        "inner.ods",
        "inner.vsdx",
        "inner.ipsw",
        "inner.aab",
        "inner.appxbundle",
        "inner.msixbundle",
        "inner.apkg",
        "inner.3mf",
        "inner.usdz",
        "inner.kmz",
        "inner.lha",
        "inner.vhd",
        "inner.qcow",
        "inner.tar.Z",
        "inner.tar.lzo",
        "inner.cbt",
        "inner.swm",
        "inner.msp",
        "inner.udeb",
        "inner.ipk",
        "inner.srpm",
        "inner.aar",
        "inner.nar",
        "inner.mar",
        "inner\u{ff0e}\u{ff5a}\u{ff49}\u{ff50}", // fullwidth .zip
        "inner.zip\u{00a0}",
        "inner.zip:stream",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-shaped");
    }
    let health = analyze_listing(&[forged22(0, "inner.xlsx", 4)]);
    assert!(
        !health.is_clean(),
        "health clean for nested xlsx: {}",
        health.summary()
    );
}

#[test]
fn proof22_query_link_kind_distinction() {
    let mut hard = forged22(0, "link", 0);
    hard.is_link = true;
    hard.link_kind = Some("hardlink".into());
    assert!(
        !entry_matches_query(&hard, "type:symlink"),
        "type:symlink matched a hardlink"
    );
    assert!(entry_matches_query(&hard, "type:hardlink"));
    assert!(entry_matches_query(&hard, "type:link"));
    let mut sym = forged22(0, "link", 0);
    sym.is_link = true;
    sym.link_kind = Some("symlink".into());
    assert!(
        !entry_matches_query(&sym, "type:hardlink"),
        "type:hardlink matched a symlink"
    );
    assert!(entry_matches_query(&sym, "type:symlink"));
}

#[test]
fn proof22_query_fold_decomposition_and_lookalikes() {
    let entry = forged22(0, "caf\u{00e9}.txt", 4);
    assert!(
        entry_matches_query(&entry, "cafe\u{0301}"),
        "decomposed query does not match precomposed entry"
    );
    let entry = forged22(0, "cafe\u{0301}.txt", 4);
    assert!(
        entry_matches_query(&entry, "caf\u{00e9}"),
        "precomposed query does not match decomposed entry"
    );
    let entry = forged22(0, "\u{00b5}.txt", 4); // micro sign
    assert!(
        entry_matches_query(&entry, "\u{03bc}"),
        "mu query does not match micro-sign entry"
    );
    let entry = forged22(0, "\u{0131}.txt", 4); // dotless i
    assert!(
        entry_matches_query(&entry, "i"),
        "i query does not match dotless-i entry"
    );
}

#[test]
fn proof22_query_size_units_tb_kib() {
    let big = forged22(0, "big.bin", 2 << 40);
    assert!(
        entry_matches_query(&big, "size:>1tb"),
        "size:>1tb does not match a 2 TiB entry"
    );
    assert!(
        entry_matches_query(&big, "size:>1tib"),
        "size:>1tib does not match a 2 TiB entry"
    );
    let small = forged22(0, "small.bin", 2048);
    assert!(
        entry_matches_query(&small, "size:>1kib"),
        "size:>1kib does not match a 2048-byte entry"
    );
    assert!(
        !entry_matches_query(&small, "size:>3kib"),
        "size:>3kib matched a 2048-byte entry"
    );
}

#[test]
fn proof22_prefs_near_cap_preserved_lines_not_dropped() {
    let text = format!("future={}\n", "x".repeat(65_500));
    let prefs = parse_archive_prefs(&text);
    assert!(
        prefs.load_failed || serialize_archive_prefs(&prefs).contains("future="),
        "near-cap preserved prefs line silently dropped on serialize"
    );
}

#[test]
fn proof22_agent_catalog_split_honesty() {
    let dir = tempdir22("agent-split");
    // Split entry with all volumes present: catalog and
    // verb must agree.
    let mut entry = forged22(0, "a.txt", 4);
    entry.split = true;
    let mut doc = doc22(vec![entry]);
    doc.volume_count = 2;
    let mut api = agent22(doc, &dir);
    let catalog = api
        .actions()
        .iter()
        .find(|a| a.name == "read_entry")
        .is_some_and(|a| a.allowed);
    let verb = api.read_entry(0, 0).is_ok();
    assert_eq!(
        catalog, verb,
        "catalog read_entry allowed={catalog} but verb ok={verb} for split entry"
    );
    // Split-only directory: preview catalog vs verb.
    let mut entry = forged22(0, "dir/", 0);
    entry.split = true;
    let mut doc = doc22(vec![entry]);
    doc.volume_count = 2;
    let mut api = agent22(doc, &dir);
    let catalog = api
        .actions()
        .iter()
        .find(|a| a.name == "preview")
        .is_some_and(|a| a.allowed);
    let verb = api.preview(0, 4096, 0).is_ok();
    assert_eq!(
        catalog, verb,
        "catalog preview allowed={catalog} but verb ok={verb} for split dir"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof22_invisible_noncharacters() {
    for name in [
        "a\u{fffe}.txt",
        "a\u{ffff}.txt",
        "a\u{fdd0}.txt",
        "a\u{e0200}.txt",
        "a\u{1fffe}.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
        assert!(is_invisible_format(name.chars().nth(1).unwrap()));
    }
    agent_refuses22(&[".env\u{fffe}"], "agent-nonchar-env");
}

#[test]
fn proof22_homoglyph_confusable_names() {
    // Cyrillic/Greek lookalikes fold onto Latin for
    // collision, reserved, and sensitive judging.
    assert!(
        names_collide_windows("\u{0430}.txt", "a.txt"),
        "Cyrillic a / Latin a do not collide"
    );
    assert!(
        names_collide_windows("\u{03bf}.txt", "o.txt"),
        "Greek omicron / Latin o do not collide"
    );
    assert_ne!(
        classify_entry_name("\u{0440}\u{0430}ypal.txt"),
        NameClass::Safe,
        "mixed-script homoglyph name classified safe"
    );
    assert_ne!(
        classify_entry_name("\u{0421}ON.txt"),
        NameClass::Safe,
        "Cyrillic-C CON classified safe"
    );
    agent_refuses22(&[".\u{0435}nv"], "agent-homoglyph-env");
}

#[test]
fn proof22_leading_space_component() {
    for name in ["dir/ a.txt", " a.txt", "dir/  /a.txt"] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
    let preflight = preflight_create(&[item22("dir/ a.txt", b"hi")]);
    assert!(
        !preflight.is_ready(),
        "create leading-space name preflight ready: {}",
        preflight.summary()
    );
}
