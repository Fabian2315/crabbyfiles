//! Proof/depth round 21: hostile/false-ready shapes rounds
//! 1-20 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-21 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{
    audit_archive_bytes, audit_tar, audit_zip, classify_entry_name, names_collide_windows,
    NameClass,
};

fn item21(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged21(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc21(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item21("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir21(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof21-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn21(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}

/// One stored ZIP entry, caller-chosen name/host/attrs.
fn zip21(name: &[u8], payload: &[u8], version_made_by: u16, ext_attrs: u32) -> Vec<u8> {
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&version_made_by.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&ext_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);
    let cd_len = out.len() as u32 - cd_at;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn tar_block21(name: &[u8], typeflag: u8, body: &[u8], mutate: &dyn Fn(&mut [u8; 512])) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
    for b in &mut block[148..156] {
        *b = b' ';
    }
    block[156] = typeflag;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    mutate(&mut block);
    let sum: u32 = block.iter().map(|&b| b as u32).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = block.to_vec();
    out.extend_from_slice(body);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
fn tar21(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax21(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in records {
        let mut len = key.len() + value.len() + 4;
        loop {
            let text = format!("{len} {key}={value}\n");
            if text.len() == len {
                out.extend_from_slice(text.as_bytes());
                break;
            }
            len = text.len();
        }
    }
    out
}

// ------------------------------------------------------------ 7z / RAR

#[test]
fn proof21_sevenzip_next_header_crc_and_extent_overflow() {
    let base = create_archive(
        CreateSpec {
            format: CreateFormat::SevenZip,
            level: CompressionLevel::Normal,
        },
        &[item21("a.txt", b"hi")],
    )
    .unwrap();
    // NextHeaderCRC (bytes 28..32) is never verified: the
    // header it checks can be swapped/corrupted silently.
    let mut data = base.clone();
    data[28] ^= 0xff;
    // Fix the start-header CRC so only the next-header CRC lies.
    let crc = crate::strict::crc32(&data[12..32]);
    data[8..12].copy_from_slice(&crc.to_le_bytes());
    assert!(
        warn21("x.7z", &data, &["next-header crc", "next header crc"]),
        "7z next-header CRC lie probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Extent overflow: next_offset near u64::MAX makes
    // checked_add fail and the extent check silently skips.
    let mut data = base.clone();
    data[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
    let crc = crate::strict::crc32(&data[12..32]);
    data[8..12].copy_from_slice(&crc.to_le_bytes());
    assert!(
        warn21(
            "x.7z",
            &data,
            &["truncated", "past end", "extent", "overflow"]
        ),
        "7z extent overflow probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Zero-size next header: no Header ID byte at all.
    let mut data = base[..32].to_vec();
    data[12..20].copy_from_slice(&0u64.to_le_bytes());
    data[20..28].copy_from_slice(&0u64.to_le_bytes());
    data[28..32].copy_from_slice(&0u32.to_le_bytes());
    let crc = crate::strict::crc32(&data[12..32]);
    data[8..12].copy_from_slice(&crc.to_le_bytes());
    assert!(
        warn21("x.7z", &data, &["next header", "empty", "zero"]),
        "7z empty next header probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

fn rar5_block21(header_type: u8, flags: u8, extra: &[u8], corrupt_crc: bool) -> Vec<u8> {
    // header = size vint, type, flags, type-specific bytes.
    let mut header = Vec::new();
    let body_len = 2 + extra.len();
    header.push(body_len as u8);
    header.push(header_type);
    header.push(flags);
    header.extend_from_slice(extra);
    let mut crc = crate::strict::crc32(&header);
    if corrupt_crc {
        crc ^= 0xffff;
    }
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}
fn rar5_21(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn proof21_rar5_header_crc_truncation_unknown_encryption() {
    let main = rar5_block21(1, 0, &[0, 0, 0, 0, 0, 0, 0, 0, 0], false); // main, archive flags 0 + padding
    let end = rar5_block21(5, 0, &[0], false); // end, end flags 0
    let good = rar5_21(vec![main.clone(), end.clone()]);
    assert!(
        probe_archive("x.rar", &good).warnings.is_empty(),
        "well-formed rar5 warned: {:?}",
        probe_archive("x.rar", &good).warnings
    );
    // Header CRC lie.
    let data = rar5_21(vec![
        rar5_block21(1, 0, &[0, 0, 0, 0, 0, 0, 0, 0, 0], true),
        end.clone(),
    ]);
    assert!(
        warn21("x.rar", &data, &["crc"]),
        "rar5 header CRC lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // No end block: truncated archive probed clean.
    let data = rar5_21(vec![main.clone()]);
    assert!(
        warn21("x.rar", &data, &["truncated", "end block", "incomplete"]),
        "rar5 without end block probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Unknown header type 99.
    let data = rar5_21(vec![
        main.clone(),
        rar5_block21(99, 0, &[], false),
        end.clone(),
    ]);
    assert!(
        warn21("x.rar", &data, &["unknown", "header type"]),
        "rar5 unknown header type probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Encryption header (type 4): headers are encrypted,
    // listing cannot be plain.
    let data = rar5_21(vec![
        main.clone(),
        rar5_block21(4, 0, &[0, 0], false),
        end.clone(),
    ]);
    assert!(
        warn21("x.rar", &data, &["encrypt"]),
        "rar5 encryption header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Non-canonical vint: header size encoded with a
    // redundant leading zero group (0x83 0x00 for 3).
    let mut header = vec![0x83, 0x00, 1, 0, 0];
    let crc = crate::strict::crc32(&header);
    let mut block = crc.to_le_bytes().to_vec();
    block.append(&mut header);
    let data = rar5_21(vec![block, end]);
    assert!(
        warn21(
            "x.rar",
            &data,
            &["non-canonical", "vint", "varint", "overlong"]
        ),
        "rar5 non-canonical vint probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn rar4_block21(header_type: u8, flags: u16, extra: &[u8], corrupt_crc: bool) -> Vec<u8> {
    let size = (7 + extra.len()) as u16;
    let mut header = vec![header_type];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&size.to_le_bytes());
    header.extend_from_slice(extra);
    let mut crc = (crate::strict::crc32(&header) & 0xffff) as u16;
    if corrupt_crc {
        crc ^= 0xffff;
    }
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}

#[test]
fn proof21_rar4_header_crc_truncation_unknown() {
    let main = rar4_block21(0x73, 0, &[0; 14], false);
    let end = rar4_block21(0x7b, 0, &[], false);
    let mut good = b"Rar!\x1a\x07\x00".to_vec();
    good.extend_from_slice(&main);
    good.extend_from_slice(&end);
    assert!(
        probe_archive("x.rar", &good).warnings.is_empty(),
        "well-formed rar4 warned: {:?}",
        probe_archive("x.rar", &good).warnings
    );
    let mut data = b"Rar!\x1a\x07\x00".to_vec();
    data.extend_from_slice(&rar4_block21(0x73, 0, &[0; 14], true));
    data.extend_from_slice(&end);
    assert!(
        warn21("x.rar", &data, &["crc"]),
        "rar4 header CRC lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let mut data = b"Rar!\x1a\x07\x00".to_vec();
    data.extend_from_slice(&main);
    assert!(
        warn21("x.rar", &data, &["truncated", "end block", "incomplete"]),
        "rar4 without end block probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let mut data = b"Rar!\x1a\x07\x00".to_vec();
    data.extend_from_slice(&main);
    data.extend_from_slice(&rar4_block21(0x99, 0, &[], false));
    data.extend_from_slice(&end);
    assert!(
        warn21("x.rar", &data, &["unknown", "header type"]),
        "rar4 unknown header type probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ streams

#[test]
fn proof21_zstd_content_checksum_unverified() {
    // Single-segment frame, FCS=2, one raw last block,
    // content-checksum flag set, checksum bytes zero.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x24, 2];
    data.extend_from_slice(&[0x11, 0x00, 0x00]); // last, raw, size 2
    data.extend_from_slice(b"hi");
    data.extend_from_slice(&[0, 0, 0, 0]); // bogus checksum
    assert!(
        warn21("x.zst", &data, &["checksum"]),
        "zstd content checksum lie probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
    let audit = audit_archive_bytes("x.zst", &data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.to_lowercase().contains("checksum")),
        "zstd content checksum lie audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof21_zstd_window_exponent_and_zero_dict_id() {
    // Window descriptor exponent 31 => windowLog 41, far
    // past the format maximum (31); a decoder must refuse
    // or allocate absurdly. Descriptor: not single
    // segment, no FCS, no dict, no checksum.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xf8];
    data.extend_from_slice(&[0x01, 0x00, 0x00]); // last raw size 0
    assert!(
        warn21("x.zst", &data, &["window"]),
        "zstd absurd window probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
    // Dictionary-id flag set with id zero: header claims a
    // dictionary field that names no dictionary.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x21, 0, 0];
    // descriptor 0x21: single segment + dict flag 1; FCS 0, dict id 0
    data.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert!(
        warn21("x.zst", &data, &["dictionary"]),
        "zstd zero dictionary id probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
}

#[test]
fn proof21_zstd_declared_bomb_refused_before_decode() {
    // FCS declares 64 MiB; RLE blocks regenerate it from
    // ~2.4 KiB. Open/audit must refuse from the declared
    // size, not decode 78 MiB to learn it is a bomb.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
    data.extend_from_slice(&(600u64 * 131072).to_le_bytes());
    for i in 0..600 {
        let last = i == 599;
        let value: u32 = (131072 << 3) | (1 << 1) | u32::from(last);
        data.extend_from_slice(&value.to_le_bytes()[..3]);
        data.push(0);
    }
    let err = ArchiveDoc::open_bytes("bomb.zst".into(), data.clone())
        .err()
        .expect("zstd bomb opened")
        .to_string();
    assert!(
        err.to_lowercase().contains("declared"),
        "zstd bomb refusal did not name the declared size (decoded first?): {err}"
    );
    let audit = audit_archive_bytes("bomb.zst", &data);
    assert!(
        audit.refusals() > 0
            && audit
                .findings
                .iter()
                .any(|f| f.message.to_lowercase().contains("declared")),
        "zstd bomb audit did not refuse on declared size: {:?}",
        audit.findings
    );
}

fn xz21() -> Vec<u8> {
    create_archive(
        CreateSpec {
            format: CreateFormat::TarXz,
            level: CompressionLevel::Normal,
        },
        &[item21("a.txt", b"hi")],
    )
    .unwrap()
}
fn xz_vli21(out: &mut Vec<u8>, mut value: u64) {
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
/// Rebuild the xz index/footer with caller-chosen index
/// body (indicator + records, before padding/CRC).
fn xz_reindex21(base: &[u8], index_body: &[u8]) -> Vec<u8> {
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
    // Footer: CRC32, backward size, flags, YZ.
    let backward = (index.len() / 4 - 1) as u32;
    let mut footer_body = backward.to_le_bytes().to_vec();
    footer_body.extend_from_slice(&base[footer_at + 8..footer_at + 10]);
    let crc = crate::strict::crc32(&footer_body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    out
}
fn xz_index_parts21(base: &[u8]) -> (u64, u64) {
    // Parse the single index record (unpadded, uncompressed).
    let footer_at = base.len() - 12;
    let backward = u32::from_le_bytes(base[footer_at + 4..footer_at + 8].try_into().unwrap());
    let index_at = footer_at - (backward as usize + 1) * 4;
    let mut at = index_at + 1; // indicator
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
    let records = read(base, &mut at);
    assert_eq!(records, 1, "fixture index records");
    let unpadded = read(base, &mut at);
    let uncompressed = read(base, &mut at);
    (unpadded, uncompressed)
}

#[test]
fn proof21_xz_block_header_filter_and_crc() {
    let base = xz21();
    // Block header at offset 12: size indicator, flags,
    // filter id/props, padding, CRC32.
    let header_size = (base[12] as usize + 1) * 4;
    assert!(header_size >= 8 && 12 + header_size <= base.len());
    // Unknown filter id (0x7f) with the block-header CRC
    // repaired so only the filter claim lies.
    let mut data = base.clone();
    let filter_at = (13..12 + header_size - 4)
        .find(|&i| data[i] == 0x21)
        .expect("LZMA2 filter id in block header");
    data[filter_at] = 0x7f;
    let crc = crate::strict::crc32(&data[12..12 + header_size - 4]);
    data[12 + header_size - 4..12 + header_size].copy_from_slice(&crc.to_le_bytes());
    assert!(
        warn21("x.tar.xz", &data, &["filter"]),
        "xz unknown filter probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    // Block-header CRC lie.
    let mut data = base.clone();
    data[12 + header_size - 1] ^= 0xff;
    assert!(
        warn21("x.tar.xz", &data, &["block header crc", "block-header crc"]),
        "xz block header CRC lie probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
}

#[test]
fn proof21_xz_index_noncanonical_and_padding() {
    let base = xz21();
    let (unpadded, uncompressed) = xz_index_parts21(&base);
    // Non-canonical VLI for the record count: 1 as 0x81 0x00.
    let mut body = vec![0u8, 0x81, 0x00];
    xz_vli21(&mut body, unpadded);
    xz_vli21(&mut body, uncompressed);
    let data = xz_reindex21(&base, &body);
    assert!(
        warn21("x.tar.xz", &data, &["non-canonical", "index"]),
        "xz non-canonical index VLI probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    // Record count zero while a block exists.
    let data = xz_reindex21(&base, &[0u8, 0]);
    assert!(
        warn21("x.tar.xz", &data, &["index", "record"]),
        "xz zero-record index probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    // Non-zero index padding byte (CRC repaired).
    let mut body = vec![0u8, 1];
    xz_vli21(&mut body, unpadded);
    xz_vli21(&mut body, uncompressed);
    let mut data = xz_reindex21(&base, &body);
    // Padding sits between body end and the index CRC.
    let footer_at = data.len() - 12;
    let backward = u32::from_le_bytes(data[footer_at + 4..footer_at + 8].try_into().unwrap());
    let index_at = footer_at - (backward as usize + 1) * 4;
    let pad_at = index_at + body.len();
    if pad_at < footer_at - 4 {
        data[pad_at] = 0xaa;
        let crc = crate::strict::crc32(&data[index_at..footer_at - 4]);
        data[footer_at - 4..footer_at].copy_from_slice(&crc.to_le_bytes());
        assert!(
            warn21("x.tar.xz", &data, &["padding", "index"]),
            "xz non-zero index padding probed clean: {:?}",
            probe_archive("x.tar.xz", &data).warnings
        );
    }
}

#[test]
fn proof21_xz_declared_bomb_refused_before_decode() {
    let base = xz21();
    let (unpadded, _) = xz_index_parts21(&base);
    let mut body = vec![0u8, 1];
    xz_vli21(&mut body, unpadded);
    xz_vli21(&mut body, 1 << 30);
    let data = xz_reindex21(&base, &body);
    assert!(
        warn21(
            "x.tar.xz",
            &data,
            &["declared", "uncompressed size", "ratio", "bomb"]
        ),
        "xz declared 1 GiB probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    let err = ArchiveDoc::open_bytes("bomb.tar.xz".into(), data)
        .err()
        .expect("xz declared bomb opened")
        .to_string();
    assert!(
        err.to_lowercase().contains("declared"),
        "xz bomb refusal did not name the declared size (decoded first?): {err}"
    );
}

#[test]
fn proof21_lz4_legacy_truncated_and_oversized_block() {
    // Legacy frame magic + a block size claiming bytes
    // past EOF: walk stops silently.
    let mut data = 0x184c_2102u32.to_le_bytes().to_vec();
    data.extend_from_slice(&1000u32.to_le_bytes());
    data.extend_from_slice(b"short");
    assert!(
        warn21("x.lz4", &data, &["truncated"]),
        "lz4 legacy truncated block probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
    // Legacy block larger than the 8 MiB legacy maximum.
    let mut data = 0x184c_2102u32.to_le_bytes().to_vec();
    data.extend_from_slice(&(9 * 1024 * 1024u32).to_le_bytes());
    assert!(
        warn21("x.lz4", &data, &["exceeds", "maximum"]),
        "lz4 legacy oversized block probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
}

#[test]
fn proof21_bzip2_origptr_out_of_range() {
    let mut data = crate::bzip2_write::encode_bzip2(b"hi", 9);
    // After header+block magic+CRC (14 bytes): randomised
    // bit, then the 24-bit origPtr. Set it to 0xffffff,
    // past any block size.
    data[14] = (data[14] & 0x80) | 0x7f;
    data[15] = 0xff;
    data[16] = 0xff;
    data[17] |= 0x80;
    assert!(
        warn21("x.bz2", &data, &["origptr", "block pointer", "pointer"]),
        "bzip2 origPtr lie probed clean: {:?}",
        probe_archive("x.bz2", &data).warnings
    );
}

fn cab21(rows: &[(&str, u32, u32, u16)], stream: &[u8], compress: u16) -> Vec<u8> {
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
fn proof21_cab_folder_compression_type_reserved() {
    // typeCompress 0x0004 is unassigned; MSZIP (1) with
    // parameter bits set is equally undefined.
    for compress in [0x0004u16, 0x0101, 0x8000] {
        let data = cab21(&[("a.txt", 5, 0, 0x80)], b"hello", compress);
        assert!(
            warn21("x.cab", &data, &["compression", "compress"]),
            "cab typeCompress {compress:#06x} probed clean: {:?}",
            probe_archive("x.cab", &data).warnings
        );
    }
}

#[test]
fn proof21_cab_reserved_area_and_utf8_attrib() {
    // Reserved-area flag (0x0004): the layout walk skips
    // it entirely, so smuggled reserved bytes are silent.
    let mut data = cab21(&[("a.txt", 5, 0, 0x80)], b"hello", 0);
    data[30..32].copy_from_slice(&0x0004u16.to_le_bytes());
    assert!(
        warn21("x.cab", &data, &["reserved"]),
        "cab reserved-area flag probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // UTF-8 attribute set but the name bytes are not UTF-8.
    let mut data = cab21(&[("a.txt", 5, 0, 0x80)], b"hello", 0);
    data[44 + 16] = 0xff;
    assert!(
        warn21("x.cab", &data, &["utf-8", "utf8", "encoding"]),
        "cab non-UTF8 name with UTF flag probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof21_gzip_later_member_bad_header_crc() {
    fn member21(flags: u8, extra: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, flags];
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0, 255]);
        out.extend_from_slice(extra);
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }
    // Second member carries FHCRC with a wrong value.
    let mut data = member21(0, &[]);
    data.extend_from_slice(&member21(0x02, &[0xde, 0xad]));
    assert!(
        warn21("x.gz", &data, &["header crc", "fhcrc", "crc"]),
        "gzip later-member FHCRC lie probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
    // Second member sets a reserved flag bit.
    let mut data = member21(0, &[]);
    data.extend_from_slice(&member21(0x80, &[]));
    assert!(
        warn21("x.gz", &data, &["reserved"]),
        "gzip later-member reserved flag probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

#[test]
fn proof21_iso_truncated_volume_and_descriptor() {
    // Primary volume descriptor at sector 16 claiming a
    // volume far larger than the file.
    let mut data = vec![0u8; 17 * 2048];
    let at = 16 * 2048;
    data[at] = 1;
    data[at + 1..at + 6].copy_from_slice(b"CD001");
    data[at + 6] = 1;
    data[at + 80..at + 84].copy_from_slice(&1_000_000u32.to_le_bytes());
    data[at + 84..at + 88].copy_from_slice(&1_000_000u32.to_be_bytes());
    assert!(
        warn21("x.iso", &data, &["truncated", "volume", "iso"]),
        "iso truncated volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let audit = audit_archive_bytes("x.iso", &data);
    assert!(
        audit.refusals() + audit.warnings() > 0,
        "iso truncated volume audited clean: {:?}",
        audit.findings
    );
}

fn ar_member21(name: &str, body: &[u8]) -> Vec<u8> {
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
fn proof21_deb_member_order_duplicates_version() {
    let control = ar_member21("control.tar.gz/", b"ctrl");
    let data_m = ar_member21("data.tar.gz/", b"data");
    let binary = ar_member21("debian-binary/", b"2.0\n");
    let good = [b"!<arch>\n".as_slice(), &binary, &control, &data_m].concat();
    // debian-binary not first / wrong version content /
    // duplicate data member: package shape lies.
    let bad_order = [b"!<arch>\n".as_slice(), &control, &binary, &data_m].concat();
    assert!(
        warn21("x.deb", &bad_order, &["debian-binary", "first", "order"]),
        "deb member order probed clean: {:?}",
        probe_archive("x.deb", &bad_order).warnings
    );
    let bad_version = [
        b"!<arch>\n".as_slice(),
        &ar_member21("debian-binary/", b"9.9\n"),
        &control,
        &data_m,
    ]
    .concat();
    assert!(
        warn21("x.deb", &bad_version, &["debian-binary", "version"]),
        "deb format version probed clean: {:?}",
        probe_archive("x.deb", &bad_version).warnings
    );
    let duplicate = [good.as_slice(), &data_m].concat();
    assert!(
        warn21("x.deb", &duplicate, &["duplicate", "data.tar"]),
        "deb duplicate data member probed clean: {:?}",
        probe_archive("x.deb", &duplicate).warnings
    );
}

#[test]
fn proof21_rpm_lead_fields_unjudged() {
    // Lead: magic, major, minor, type, archnum, name[66],
    // osnum, sigtype, reserved[16]. Mutate each judged
    // field of an otherwise magic-only lead.
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[5] = 0;
    base[6..8].copy_from_slice(&0u16.to_be_bytes()); // binary
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[78..80].copy_from_slice(&1u16.to_be_bytes()); // linux
    base[80..82].copy_from_slice(&5u16.to_be_bytes()); // header sig
    for (label, at, bytes) in [
        ("major", 4usize, &[9u8][..]),
        ("type", 6, &7u16.to_be_bytes()[..]),
        ("osnum", 78, &99u16.to_be_bytes()[..]),
        ("sigtype", 80, &99u16.to_be_bytes()[..]),
        ("reserved", 82, &[1u8][..]),
    ] {
        let mut data = base.clone();
        data[at..at + bytes.len()].copy_from_slice(bytes);
        assert!(
            warn21("x.rpm", &data, &["lead"]),
            "rpm lead {label} mutation probed clean: {:?}",
            probe_archive("x.rpm", &data).warnings
        );
    }
}

// ------------------------------------------------------------ ZIP / names

#[test]
fn proof21_zip_dos_attr_kind_mismatch() {
    // Volume-label attribute on a payload entry, and the
    // DOS directory bit disagreeing with the name slash.
    let data = zip21(b"a.txt", b"hi", 20, 0x08);
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.to_lowercase().contains("volume")),
        "zip volume-label entry audited clean: {:?}",
        audit.findings
    );
    let data = zip21(b"a.txt", b"hi", 20, 0x10);
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.to_lowercase().contains("director")),
        "zip DOS dir bit on file audited clean: {:?}",
        audit.findings
    );
    let data = zip21(b"dir/", b"", 20, 0);
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.to_lowercase().contains("director")),
        "zip dir without DOS dir bit audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof21_fullwidth_reserved_and_letter_fold() {
    // Fullwidth spelling of a reserved device name.
    assert_ne!(
        classify_entry_name("\u{ff23}\u{ff2f}\u{ff2e}.txt"),
        NameClass::Safe,
        "fullwidth CON classified safe"
    );
    assert_ne!(
        classify_entry_name("dir/\u{ff41}\u{ff55}\u{ff58}"),
        NameClass::Safe,
        "fullwidth aux classified safe"
    );
    // Fullwidth letters fold onto ASCII destinations.
    assert!(
        names_collide_windows("\u{ff21}.txt", "a.txt"),
        "fullwidth A / a do not collide"
    );
    assert!(
        names_collide_windows("\u{ff11}\u{ff12}.txt", "12.txt"),
        "fullwidth digits do not collide"
    );
}

#[test]
fn proof21_destination_fold_compatibility_spellings() {
    for (a, b) in [
        ("\u{24b6}.txt", "a.txt"),        // circled A
        ("\u{ff71}.txt", "\u{30a2}.txt"), // halfwidth katakana a
        ("\u{2167}.txt", "viii.txt"),     // roman numeral VIII
        ("\u{00b2}.txt", "2.txt"),        // superscript two
        ("\u{3371}.txt", "hpa.txt"),      // square HPA
        ("\u{2100}.txt", "a/c.txt"),      // account of (a/c)
    ] {
        assert!(
            names_collide_windows(a, b),
            "{a:?} and {b:?} do not collide"
        );
    }
}

#[test]
fn proof21_invisible_and_unicode_space_names() {
    for name in [
        "a\u{06dd}.txt", // arabic end of ayah (Cf)
        "a\u{302e}.txt", // hangul single dot tone mark
        "a\u{302f}.txt",
        "a\u{2800}.txt", // braille pattern blank
        "a.txt\u{00a0}", // trailing NBSP
        "a.txt\u{3000}", // trailing ideographic space
        "\u{2007}a.txt", // leading figure space
        "dir\u{00a0}/a.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof21_nested_archive_extensions_more() {
    for name in [
        "inner.tzst",
        "inner.tlz4",
        "inner.tar.lzma",
        "inner.br",
        "inner.zpaq",
        "inner.ace",
        "inner.arj",
        "inner.lzh",
        "inner.sitx",
        "inner.vhdx",
        "inner.vmdk",
        "inner.vdi",
        "inner.ovf",
        "inner.snupkg",
        "inner.appx",
        "inner.msix",
        "inner.xapk",
        "inner.apks",
        "inner.egg",
        "inner.conda",
        "inner.flatpak",
        "inner.snap",
        "inner.pkg",
        "inner.xip",
        "inner.esd",
        "inner.squashfs",
        "inner.box",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-shaped");
    }
}

#[test]
fn proof21_split_volume_more_schemes() {
    for (name, first) in [
        ("movie.part1.zip", true),
        ("movie.part2.7z", false),
        ("backup.tar.gz.001", true),
        ("backup.tar.gz.002", false),
        ("movie.r001", false),
        ("spanned.z001", true),
    ] {
        let v = detect_split_volume(name)
            .unwrap_or_else(|| panic!("{name} not detected as split volume"));
        assert_eq!(v.is_first, first, "{name} first-volume flag");
    }
}

#[test]
fn proof21_audit_name_content_mismatch_more() {
    let tar = tar21(vec![tar_block21(b"a.txt", b'0', b"hi", &|_| {})]);
    for name in [
        "x.docx",
        "x.tar.zstd",
        "x.tzst",
        "x.cb7",
        "x.cbr",
        "x.xlsx",
        "x.crate",
        "x\u{ff0e}zip",
    ] {
        let audit = audit_archive_bytes(name, &tar);
        assert!(
            audit.findings.iter().any(|f| f.message.contains("claims")),
            "{name} tar content audited without mismatch: {:?}",
            audit.findings
        );
    }
    // Probe names the mismatch too, not only strict audit.
    let probe = probe_archive("x.zip", &tar);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.to_lowercase().contains("claims") || w.to_lowercase().contains("mismatch")),
        "probe zip-named tar probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof21_agent_sensitive_more_names() {
    let names = [
        "application_default_credentials.json",
        "rclone.conf",
        ".rclone.conf",
        ".s3cfg",
        ".curlrc",
        ".wgetrc",
        ".fetchmailrc",
        ".msmtprc",
        "capture.har",
        "vault.kdb",
        "accessTokens.json",
        ".config/gcloud/credentials.db",
    ];
    let dir = tempdir21("agent-sensitive");
    for name in names {
        let doc = doc21(vec![forged21(0, name, 4)]);
        let mut api = crate::agent::AgentApi::new(
            doc,
            Some(dir.clone()),
            crate::agent::AgentPermissions {
                can_read: true,
                can_read_content: true,
                can_control: true,
                can_overwrite: true,
                require_confirmation: false,
            },
        );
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

#[test]
fn proof21_query_compatibility_fold() {
    let entry = forged21(0, "\u{24b6}.txt", 4);
    assert!(
        entry_matches_query(&entry, "a.txt"),
        "query a.txt does not match circled-A entry"
    );
    let entry = forged21(0, "report.txt", 4);
    assert!(
        entry_matches_query(&entry, "ext:\u{ff54}\u{ff58}\u{ff54}"),
        "fullwidth ext: query does not match"
    );
    let mut link = forged21(0, "link", 0);
    link.is_link = true;
    link.link_kind = Some("symlink".into());
    assert!(
        entry_matches_query(&link, "type:symlink"),
        "type:symlink does not match a symlink entry"
    );
}

#[test]
fn proof21_converted_name_reserved_fullwidth() {
    let spec = CreateSpec::default();
    for name in [
        "\u{ff23}\u{ff2f}\u{ff2e}.zip",
        "CON\u{00a0}.zip",
        "aux\u{3000}.tar",
    ] {
        let converted = converted_name(name, spec);
        assert_ne!(
            classify_entry_name(&converted),
            NameClass::WindowsHostile(
                "reserved device name, trailing dot/space, or illegal character"
            ),
            "converted name {converted:?} from {name:?} is windows-hostile"
        );
        assert!(
            !converted
                .chars()
                .any(|c| ('\u{ff10}'..='\u{ff19}').contains(&c)
                    || ('\u{ff21}'..='\u{ff3a}').contains(&c)
                    || ('\u{ff41}'..='\u{ff5a}').contains(&c)),
            "converted name {converted:?} from {name:?} keeps fullwidth letters"
        );
    }
}

// ------------------------------------------------------------ tar/ar/cpio

#[test]
fn proof21_tar_v7_fields_and_typeflags() {
    // v7 header (no magic) carrying ustar-only prefix and
    // uname fields: readers split on whether they apply.
    let data = tar21(vec![tar_block21(b"a.txt", b'0', b"hi", &|b| {
        b[257..265].copy_from_slice(&[0; 8]);
        b[345..350].copy_from_slice(b"evil/");
        b[265..270].copy_from_slice(b"root\0");
    })]);
    let audit = audit_tar(&data);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "tar v7 with prefix/uname audited clean: {:?}",
        audit.findings
    );
    // Mode field carrying file-type bits that disagree
    // with the typeflag (directory bits on a regular file).
    let data = tar21(vec![tar_block21(b"a.txt", b'0', b"hi", &|b| {
        b[100..108].copy_from_slice(b"0040755\0");
    })]);
    let audit = audit_tar(&data);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "tar mode type bits audited clean: {:?}",
        audit.findings
    );
    // Old GNU 'N' longname and '7' contiguous typeflags.
    for typeflag in [b'N', b'7'] {
        let data = tar21(vec![tar_block21(b"a.txt", typeflag, b"hi", &|_| {})]);
        let audit = audit_tar(&data);
        assert!(
            audit.findings.iter().any(|f| f.severity != Severity::Info),
            "tar typeflag {} audited clean: {:?}",
            typeflag as char,
            audit.findings
        );
        let probe = probe_archive("x.tar", &data);
        assert!(
            !probe.warnings.is_empty(),
            "tar typeflag {} probed clean: {:?}",
            typeflag as char,
            probe.warnings
        );
    }
}

#[test]
fn proof21_tar_pax_hdrcharset_and_libarchive_keys() {
    for (key, value) in [
        ("hdrcharset", "BINARY"),
        ("LIBARCHIVE.creationtime", "123"),
        ("atime", "-62135596801"),
        ("ctime", "99999999999999999999"),
    ] {
        let pax = pax21(&[(key, value)]);
        let data = tar21(vec![
            tar_block21(b"pax", b'x', &pax, &|_| {}),
            tar_block21(b"a.txt", b'0', b"hi", &|_| {}),
        ]);
        let audit = audit_tar(&data);
        assert!(
            audit.findings.iter().any(|f| f.severity != Severity::Info),
            "tar pax {key}={value} audited clean: {:?}",
            audit.findings
        );
    }
}

// ------------------------------------------------------------ edit/create

#[test]
fn proof21_edit_rename_reserved_fullwidth() {
    let doc = doc21(vec![forged21(0, "a.txt", 4)]);
    for new_name in [
        "\u{ff23}\u{ff2f}\u{ff2e}.txt",
        "a.txt\u{00a0}",
        "\u{24b6}.txt",
    ] {
        // Renaming onto a name that collides with an
        // existing entry under the fold, or is reserved.
        let doc = if new_name.contains('\u{24b6}') {
            doc21(vec![forged21(0, "a.txt", 4), forged21(1, "b.txt", 4)])
        } else {
            doc.clone()
        };
        let index = if new_name.contains('\u{24b6}') { 1 } else { 0 };
        let plan = doc.edit_plan(&[EditOp::Rename {
            index,
            new_name: new_name.into(),
        }]);
        assert!(
            !plan.is_ready(),
            "edit rename to {new_name:?} planned ready: {}",
            plan.summary()
        );
    }
}

#[test]
fn proof21_create_fullwidth_reserved_refused() {
    for name in ["\u{ff23}\u{ff2f}\u{ff2e}.txt", "\u{ff21}.txt"] {
        let items = if name.contains('\u{ff21}') {
            vec![item21("a.txt", b"hi"), item21(name, b"yo")]
        } else {
            vec![item21(name, b"hi")]
        };
        let preflight = preflight_create(&items);
        assert!(
            !preflight.is_ready(),
            "create with {name:?} preflight ready: {}",
            preflight.summary()
        );
    }
}

#[test]
fn proof21_zip_deflate_crc_mismatch_audited() {
    // Stored-entry CRC is verified (proof20); a deflate
    // entry whose CRC lies is only caught at read time.
    let mut data =
        create_archive(CreateSpec::default(), &[item21("a.txt", &vec![b'x'; 4096])]).unwrap();
    // Local CRC at 14, central CRC after PK\x01\x02 + 16.
    data[14] ^= 0xff;
    let cd = data
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory");
    data[cd + 16] ^= 0xff;
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.to_lowercase().contains("crc")),
        "zip deflate CRC lie audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof21_gzip_trailer_isize_crc_lie_probed() {
    let mut data = Vec::new();
    data.extend_from_slice(&[0x1f, 0x8b, 8, 0]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&[0, 255]);
    data.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]); // stored empty
    data.extend_from_slice(&0xdead_beefu32.to_le_bytes()); // CRC lie
    data.extend_from_slice(&12345u32.to_le_bytes()); // ISIZE lie
    assert!(
        warn21("x.gz", &data, &["crc", "isize", "trailer"]),
        "gzip trailer lie probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

#[test]
fn proof21_cab_duplicate_fold_names_probed() {
    let data = cab21(&[("A.txt", 2, 0, 0x80), ("a.txt", 3, 2, 0x80)], b"hello", 0);
    assert!(
        warn21("x.cab", &data, &["duplicate", "collide", "collision"]),
        "cab fold-duplicate names probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof21_xz_stream_padding_between_streams() {
    let base = xz21();
    // Two zero bytes (not a multiple of four) between
    // concatenated streams, and non-zero padding.
    let mut data = base.clone();
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&base);
    assert!(
        warn21("x.tar.xz", &data, &["padding"]),
        "xz short stream padding probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
    let mut data = base.clone();
    data.extend_from_slice(&[0, 0, 0, 0xaa]);
    data.extend_from_slice(&base);
    assert!(
        warn21("x.tar.xz", &data, &["padding", "trailing"]),
        "xz non-zero stream padding probed clean: {:?}",
        probe_archive("x.tar.xz", &data).warnings
    );
}

#[test]
fn proof21_bzip2_combined_crc_lie_probed() {
    let mut data = crate::bzip2_write::encode_bzip2(b"hello world", 9);
    let last = data.len() - 1;
    data[last] ^= 0xff;
    assert!(
        warn21("x.bz2", &data, &["crc"]),
        "bzip2 combined CRC lie probed clean: {:?}",
        probe_archive("x.bz2", &data).warnings
    );
}

#[test]
fn proof21_health_nested_and_invisible_more() {
    let health = analyze_listing(&[
        forged21(0, "inner.tzst", 4),
        forged21(1, "a\u{06dd}.txt", 4),
        forged21(2, "\u{ff23}\u{ff2f}\u{ff2e}.txt", 4),
    ]);
    assert!(
        !health.is_clean(),
        "health clean for nested/invisible/reserved names: {}",
        health.summary()
    );
}

#[test]
fn proof21_preview_invisible_text_is_binary() {
    let bytes = create_archive(
        CreateSpec::default(),
        &[item21("a.txt", "hello\u{06dd}world\n".as_bytes())],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    assert!(
        matches!(
            doc.preview_entry(0, 4096).unwrap(),
            EntryPreview::Binary { .. }
        ),
        "preview called invisible-format text plain text"
    );
}

#[test]
fn proof21_deb_unknown_member_named() {
    let binary = ar_member21("debian-binary/", b"2.0\n");
    let control = ar_member21("control.tar.gz/", b"ctrl");
    let data_m = ar_member21("data.tar.zst/", b"data");
    let evil = ar_member21("evil.sh/", b"rm");
    let data = [b"!<arch>\n".as_slice(), &binary, &control, &data_m, &evil].concat();
    assert!(
        warn21("x.deb", &data, &["unknown", "unexpected", "member", "zst"]),
        "deb unknown/extra members probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
}
