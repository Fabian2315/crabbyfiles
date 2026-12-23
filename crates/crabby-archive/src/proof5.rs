//! Proof/depth round 5: hostile/false-ready shapes rounds
//! 1-4 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-5 commit/report.

use super::*;
use crate::probe::{probe_tar, probe_zip};
use crate::strict::{audit_ar, audit_cpio, audit_gzip, audit_tar, audit_zip, parse_pax_records};

fn item(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}

/// (name bytes, flags, method, data, cd_extra, local_extra)
type ZipRow<'a> = (&'a [u8], u16, u16, &'a [u8], &'a [u8], &'a [u8]);

fn manual_zip(rows: &[ZipRow<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, flags, method, data, extra, local_extra) in rows {
        let local_at = out.len() as u32;
        let crc = crate::strict::crc32(data);
        let size = data.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(local_extra);
        out.extend_from_slice(data);
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_at.to_le_bytes());
        cd.extend_from_slice(name);
        cd.extend_from_slice(extra);
    }
    let cd_at = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn refusal_codes(findings: &[Finding]) -> Vec<&'static str> {
    findings
        .iter()
        .filter(|f| f.severity == Severity::Refusal)
        .map(|f| f.code)
        .collect()
}

#[test]
fn proof5_zip_stored_size_lie_and_dir_data() {
    // Stored (method 0): compressed and uncompressed sizes
    // are the same number by definition. A directory that
    // disagrees is forged, however clean the CRC looks.
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], &[])]);
    // Local uncompressed size (offset 22) and CD copy.
    bytes[22..26].copy_from_slice(&999u32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 24..cd + 28].copy_from_slice(&999u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "stored size lie audited clean: {:?}",
        audit.findings
    );
    // A directory entry carrying data bytes: extraction
    // creates the folder and drops the bytes.
    let bytes = manual_zip(&[(b"dir/", 0, 0, b"x", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("dir")),
        "zip dir-with-data not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip_encrypted_too_small_to_decrypt() {
    // Traditional encryption prepends a 12-byte header; an
    // "encrypted" entry with 5 packed bytes can never be
    // decrypted with any password.
    let bytes = manual_zip(&[(b"secret.txt", 1, 0, b"hello", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "undersized encrypted entry audited clean: {:?}",
        audit.findings
    );
    // WinZip AES needs salt + password verifier + auth code
    // around the data (at least 12 bytes for AES-128).
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x9901u16.to_le_bytes());
    extra.extend_from_slice(&7u16.to_le_bytes());
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(b"AE");
    extra.push(1); // AES-128
    extra.extend_from_slice(&0u16.to_le_bytes()); // stored
    let bytes = manual_zip(&[(b"secret.txt", 1, 99, b"hello", &extra, &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "undersized AES entry audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip_non_utf8_name_and_local_extra() {
    // Name bytes that are not UTF-8, with and without the
    // UTF-8 flag: the lossy rendering is not the name, and
    // other readers decode CP437 — a reader split the audit
    // must name, not present as a clean entry.
    for flags in [0u16, 0x0800] {
        let bytes = manual_zip(&[(b"bad-\xff.txt", flags, 0, b"x", &[], &[])]);
        let audit = audit_zip(&bytes);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.code.contains("utf8") || f.code.contains("encoding")),
            "flags {flags:#x}: {:?}",
            audit.findings
        );
    }
    // Local extra field that does not tile (subfield claims
    // 10 bytes, 2 present): the CD extra was checked, the
    // local one a streaming reader trusts was not.
    let local_extra: &[u8] = &[0x01, 0x00, 10, 0, 1, 2];
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], local_extra)]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "malformed local extra audited clean: {:?}",
        audit.findings
    );
    // Local ZIP64 extra declaring a different uncompressed
    // size than the directory (classic fields unsaturated,
    // so the extra is pure contradiction).
    let mut local_extra = Vec::new();
    local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    local_extra.extend_from_slice(&8u16.to_le_bytes());
    local_extra.extend_from_slice(&999u64.to_le_bytes());
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], &local_extra)]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local ZIP64 size contradiction audited clean: {:?}",
        audit.findings
    );
}

fn tar_block(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    block[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
    block[156] = typeflag;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    for i in 148..156 {
        block[i] = b' ';
    }
    let sum: u64 = block.iter().map(|&b| b as u64).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = block.to_vec();
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn proof5_tar_fold_collision_hostile_and_folder_file() {
    // The ZIP audit refuses Windows-fold collisions; the
    // TAR audit walked the same names clean.
    let mut tar = tar_block(b"A.txt", b'0', b"a");
    tar.extend(tar_block(b"a.txt", b'0', b"b"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "tar case collision audited clean: {:?}",
        audit.findings
    );
    // Windows-hostile (reserved) names in TAR.
    let mut tar = tar_block(b"CON.txt", b'0', b"x");
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("windows")),
        "tar CON.txt not named: {:?}",
        audit.findings
    );
    // Regular-file typeflag with a folder-shaped name
    // carrying data: kind and name disagree.
    let mut tar = tar_block(b"dir/", b'0', b"xyz");
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "tar folder-shaped file audited clean: {:?}",
        audit.findings
    );
    // Non-UTF-8 header name bytes (lossy-rendered).
    let mut tar = tar_block(b"bad-\xff.txt", b'0', b"x");
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("utf8") || f.code.contains("encoding")),
        "tar non-UTF-8 name not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_tar_sparse_realsize_counts_toward_budget() {
    // GNU sparse: stored size 0, expanded (realsize) size
    // 20 GiB in the header's realsize field. The aggregate
    // budget judged the stored size and called it clean.
    let mut block = tar_block(b"sparse.bin", b'S', b"");
    let realsize: u64 = 20 * 1024 * 1024 * 1024;
    block[483..495].copy_from_slice(format!("{realsize:012o}").as_bytes());
    // Recompute the header checksum over the tampered block.
    for i in 148..156 {
        block[i] = b' ';
    }
    let sum: u64 = block[..512].iter().map(|&b| b as u64).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&block);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "sparse 20 GiB realsize audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_pax_non_utf8_value_refused() {
    // Pax values are UTF-8 by spec; a lossy-rendered path
    // is a different name than the extractor may read.
    let record = b"path=bad-\xff.txt\n";
    let mut data = format!("{} ", record.len() + 3).into_bytes();
    data.extend_from_slice(record);
    assert_eq!(data.len(), record.len() + 3);
    assert!(
        parse_pax_records(&data).is_err(),
        "non-UTF-8 pax value accepted lossily"
    );
}

fn cpio_entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let header = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        1,
        mode,
        0,
        0,
        1,
        1_700_000_000u32,
        data.len(),
        0,
        0,
        0,
        0,
        name.len() + 1,
        0
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn proof5_cpio_collision_dir_file_and_trailer_data() {
    let mut cpio = cpio_entry("A.txt", 0o100644, b"a");
    cpio.extend(cpio_entry("a.txt", 0o100644, b"b"));
    cpio.extend(cpio_entry("TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "cpio case collision audited clean: {:?}",
        audit.findings
    );
    // `a` (file) + `a/` (dir) is one destination.
    let mut cpio = cpio_entry("a", 0o100644, b"x");
    cpio.extend(cpio_entry("a/", 0o040755, b""));
    cpio.extend(cpio_entry("TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "cpio dir/file duplicate audited clean: {:?}",
        audit.findings
    );
    // Trailer carrying data bytes is not a terminator.
    let mut cpio = cpio_entry("a.txt", 0o100644, b"x");
    cpio.extend(cpio_entry("TRAILER!!!", 0, b"hidden"));
    let audit = audit_cpio(&cpio);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "cpio trailer-with-data audited clean: {:?}",
        audit.findings
    );
    // Windows-hostile name.
    let mut cpio = cpio_entry("CON.txt", 0o100644, b"x");
    cpio.extend(cpio_entry("TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("windows")),
        "cpio CON.txt not named: {:?}",
        audit.findings
    );
}

fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        1_700_000_000u64,
        0,
        0,
        0o100644,
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

#[test]
fn proof5_ar_fold_collision_and_hostile() {
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("A.txt/", b"a"));
    ar.extend(ar_member("a.txt/", b"b"));
    let audit = audit_ar(&ar);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "ar case collision audited clean: {:?}",
        audit.findings
    );
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("CON.txt/", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("windows")),
        "ar CON.txt not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_probe_tar_pax_size_walk() {
    // Pax size override: header size 0, real extent 1024.
    // The probe walked by the header size, landed inside
    // the data, and reported a bad checksum / truncation
    // for a well-formed archive (the audit learned this in
    // round 3; the probe did not).
    let pax = b"13 size=1024\n";
    let mut tar = tar_block(b"pax", b'x', pax);
    tar.extend(tar_block(b"big.bin", b'0', b""));
    tar.extend_from_slice(&[b'x'; 1024]);
    tar.extend(tar_block(b"after.txt", b'0', b"y"));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = probe_tar(&tar).expect("tar probes");
    assert_eq!(probe.bad_checksums, 0, "{probe:?}");
    assert!(!probe.truncated, "{probe:?}");
    assert_eq!(probe.headers_scanned, 3, "{probe:?}");
}

#[test]
fn proof5_probe_zip64_classic_disagreement_unknown() {
    // Classic EOCD fields are unsaturated and real (1 entry);
    // a ZIP64 record claiming 0 entries contradicts them.
    // Trusting either silently is a reader split: encryption
    // state must come back unknown, not a clean zero.
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let eocd = bytes.len() - 22;
    let mut forged = bytes[..eocd].to_vec();
    let record_at = forged.len() as u64;
    forged.extend_from_slice(b"PK\x06\x06");
    forged.extend_from_slice(&44u64.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u64.to_le_bytes()); // entries this disk
    forged.extend_from_slice(&0u64.to_le_bytes()); // entries total
    forged.extend_from_slice(&0u64.to_le_bytes()); // cd size
    forged.extend_from_slice(&0u64.to_le_bytes()); // cd offset
    forged.extend_from_slice(b"PK\x06\x07");
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&record_at.to_le_bytes());
    forged.extend_from_slice(&1u32.to_le_bytes());
    forged.extend_from_slice(&bytes[eocd..]);
    let probe = probe_zip(&forged).expect("eocd found");
    assert_eq!(
        probe.encrypted_entries, None,
        "classic/ZIP64 disagreement reported as known: {probe:?}"
    );
}

#[test]
fn proof5_gzip_audit_trailing_garbage_named() {
    let gz = crabby_core::tar::gzip_level(b"hello gz", 0, None, 6);
    let mut forged = gz.clone();
    forged.extend_from_slice(b"GARBAGE!");
    let audit = audit_gzip(&forged);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("trailing") || f.code.contains("concatenated")),
        "trailing bytes after gzip member not named: {:?}",
        audit.findings
    );
    // Concatenated second member likewise.
    let mut forged = gz.clone();
    forged.extend_from_slice(&gz);
    let audit = audit_gzip(&forged);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("trailing") || f.code.contains("concatenated")),
        "concatenated gzip member not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_queue_move_item_overflow() {
    let mut queue = DropQueue::new();
    // index as isize + delta overflowed (panic in debug,
    // wrap in release) for hostile index/delta pairs.
    assert!(!queue.move_item(isize::MAX as usize, 1));
    assert!(!queue.move_item(usize::MAX, isize::MAX));
    assert!(!queue.move_item(0, isize::MIN));
}

#[test]
fn proof5_converted_name_windows_illegal_chars() {
    // Control/bidi chars were sanitized; Windows-illegal
    // filename characters (and the ADS colon) survived
    // into a name callers join onto a directory.
    let name = converted_name("a:b*c?d\"e<f>g|h.zip", CreateSpec::default());
    assert!(
        !name
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')),
        "{name:?}"
    );
    assert!(name.ends_with("-converted.zip"), "{name}");
}

#[test]
fn proof5_create_extreme_mtime_no_panic() {
    // Hostile/accidental mtimes at the i64 extremes must
    // clamp or refuse honestly in every writer, never panic
    // or wrap into a plausible-looking wrong time silently
    // at create time (convert already warns on clamp).
    for format in CreateFormat::all() {
        for mtime in [i64::MIN, i64::MAX] {
            let mut it = item("a.txt", b"hi");
            it.modified_unix = Some(mtime);
            let spec = CreateSpec {
                format,
                level: CompressionLevel::Normal,
            };
            if let Ok(bytes) = create_archive(spec, &[it]) {
                let doc = ArchiveDoc::open_bytes(format!("a.{}", format.extension()), bytes)
                    .unwrap_or_else(|e| panic!("{format:?} mtime {mtime}: reopen failed: {e}"));
                assert_eq!(doc.entries.len(), 1);
                assert_eq!(doc.read_entry(0).unwrap(), b"hi");
            }
        }
    }
}

#[test]
fn proof5_probe_zip64_locator_offset_overflow() {
    // Locator declaring the ZIP64 record at u64::MAX: the
    // candidate-offset check added 4 unchecked (panic).
    let mut d = Vec::new();
    d.extend_from_slice(b"PK\x06\x07");
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&u64::MAX.to_le_bytes());
    d.extend_from_slice(&1u32.to_le_bytes());
    d.extend_from_slice(b"PK\x05\x06");
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&0xFFFFu16.to_le_bytes());
    d.extend_from_slice(&0xFFFFu16.to_le_bytes());
    d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    let probe = probe_zip(&d).expect("eocd found");
    assert_eq!(probe.encrypted_entries, None);
}

#[test]
fn proof5_zip_descriptor_offset_overflow() {
    // Data-descriptor entry whose ZIP64 compressed size is
    // near u64::MAX: descriptor field offsets overflowed
    // usize before the truncated/past-EOF refusals ran.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&16u16.to_le_bytes());
    extra.extend_from_slice(&5u64.to_le_bytes()); // uncompressed
    extra.extend_from_slice(&(u64::MAX - 10).to_le_bytes()); // compressed
    let mut bytes = manual_zip(&[(b"a.txt", 0x0008, 8, b"hello", &extra, &[])]);
    // Saturate CD compressed/uncompressed sizes.
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 20..cd + 24].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bytes[cd + 24..cd + 28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "descriptor overflow shape audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip_cd_extra_truncated_past_eocd() {
    // CD entry declares a 100-byte extra that is not in the
    // file (the EOCD sits where the extra should be, and
    // cd_size accounts for the phantom bytes). The extra
    // slice silently became empty and the audit was clean.
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], &[])]);
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 30..cd + 32].copy_from_slice(&100u16.to_le_bytes());
    let eocd = bytes.len() - 22;
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap());
    bytes[eocd + 12..eocd + 16].copy_from_slice(&(cd_size + 100).to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "CD extra truncated past EOCD audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip64_extra_body_length_exact() {
    // Unsolicited ZIP64 extra: no classic field saturated,
    // yet the extra carries a 10 GiB value readers split on.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&8u16.to_le_bytes());
    extra.extend_from_slice(&(10u64 * 1024 * 1024 * 1024).to_le_bytes());
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &extra, &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "unsolicited ZIP64 extra audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip_local_cd_name_bytes_differ() {
    // Local name a\xfe.txt vs CD name a\xff.txt: lossy
    // renderings are identical, so name agreement passed
    // for two different byte names.
    let mut bytes = manual_zip(&[(b"a\xff.txt", 0x0800, 0, b"x", &[], &[])]);
    bytes[31] = 0xfe; // local name second byte
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local/CD name byte mismatch audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_zip_unix_symlink_external_attrs() {
    // Unix symlink stored in external attributes (version
    // made by Unix, mode S_IFLNK): tar/cpio audits name
    // links; the ZIP audit never read the attributes.
    let mut bytes = manual_zip(&[(b"link", 0, 0, b"/etc/passwd", &[], &[])]);
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 5] = 3; // version made by: Unix
    let mode: u32 = 0o120777;
    bytes[cd + 38..cd + 42].copy_from_slice(&(mode << 16).to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("link")),
        "zip symlink entry not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_tar_pax_sparse_realsize() {
    // Pax GNU.sparse.realsize is the expanded size; the
    // aggregate judged the 512 stored bytes and was clean.
    let mut records = String::new();
    for kv in [
        "GNU.sparse.major=1",
        "GNU.sparse.realsize=21474836480",
        "path=sparse.bin",
    ] {
        let len = kv.len() + 4;
        records.push_str(&format!("{len} {kv}\n"));
    }
    let mut tar = tar_block(b"pax", b'x', records.as_bytes());
    tar.extend(tar_block(b"sparse.bin", b'0', &[b'x'; 512]));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "pax sparse 20 GiB realsize audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof5_ar_longname_table_not_quadratic() {
    // 512 KiB long-name table with no terminator + 4000
    // members resolving into it: each member re-scanned and
    // re-cloned the whole table (~2 GiB of copying).
    let table = vec![b'a'; 512 * 1024];
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("//", &table));
    for _ in 0..4000 {
        ar.extend(ar_member("/0", b""));
    }
    let start = std::time::Instant::now();
    let audit = audit_ar(&ar);
    let elapsed = start.elapsed();
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "over-long ar names must refuse: {:?}",
        audit.findings
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "ar long-name audit took {elapsed:?} (quadratic table re-scan?)"
    );
}

#[test]
fn proof5_destination_ancestor_walk_bounded() {
    // One entry nested 50k components deep: the
    // file-is-parent walk hashed every ancestor prefix
    // (quadratic in name length) before the depth refusal.
    let name = format!("{}b", "a/".repeat(50_000));
    let entry = EntryView {
        index: 0,
        name,
        size: 1,
        packed_size: Some(1),
        is_dir: false,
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
    };
    let start = std::time::Instant::now();
    let audit = crate::strict::audit_destinations(&[entry]);
    let elapsed = start.elapsed();
    assert!(!audit.is_shape_clean(), "{:?}", audit.findings);
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "destination audit took {elapsed:?} (quadratic ancestor hashing?)"
    );
}

#[test]
fn proof5_extract_windows_hostile_preflight() {
    // Health/convert/create all refuse Windows-hostile
    // names; extraction wrote CON.txt on Linux and failed
    // mid-write on a >255-byte component — after earlier
    // Replace entries had already mutated the destination.
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof5-extract-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("good.txt"), b"original").unwrap();
    for hostile in ["CON.txt", "trailing. ", &"x".repeat(300)] {
        let bytes = manual_zip(&[
            (b"good.txt", 0, 0, b"replacement", &[], &[]),
            (hostile.as_bytes(), 0, 0, b"x", &[], &[]),
        ]);
        let doc = ArchiveDoc::open_bytes("h.zip".into(), bytes).unwrap();
        let result = doc.extract_all(&dir, Overwrite::Replace);
        assert!(
            result.is_err(),
            "{hostile:?} extracted: {result:?} entries={:?}",
            doc.entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
        assert_eq!(
            fs::read(dir.join("good.txt")).unwrap(),
            b"original",
            "{hostile:?}: destination mutated before refusal"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proof5_queue_expand_names_omitted_non_ready() {
    // expand() silently omitted Duplicate/Missing/Symlink/
    // Unsupported queue items: create_file reported success
    // with no warning naming what was left out (the GUI
    // then cleared the whole queue).
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof5-queue-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("one")).unwrap();
    fs::create_dir_all(dir.join("two")).unwrap();
    fs::write(dir.join("one/note.txt"), b"one").unwrap();
    fs::write(dir.join("two/note.txt"), b"two").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[
        dir.join("one/note.txt"),
        dir.join("two/note.txt"),
        dir.join("missing.txt"),
    ]);
    let (items, warnings) = queue.expand().unwrap();
    assert_eq!(items.len(), 1);
    assert!(
        warnings.iter().any(|w| w.contains("note.txt")),
        "omitted duplicate not named: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.contains("missing.txt")),
        "omitted missing item not named: {warnings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}
