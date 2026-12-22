//! Proof/depth round 6: hostile/false-ready shapes rounds
//! 1-5 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-6 commit/report.

use super::*;
use crate::probe::probe_tar;
use crate::strict::{audit_ar, audit_cpio, audit_gzip, audit_tar, audit_zip};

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

fn has_code(findings: &[Finding], needle: &str) -> bool {
    findings.iter().any(|f| f.code.contains(needle))
}

fn aes_extra(version: u16, strength: u8, actual: u16) -> Vec<u8> {
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x9901u16.to_le_bytes());
    extra.extend_from_slice(&7u16.to_le_bytes());
    extra.extend_from_slice(&version.to_le_bytes());
    extra.extend_from_slice(b"AE");
    extra.push(strength);
    extra.extend_from_slice(&actual.to_le_bytes());
    extra
}

#[test]
fn proof6_zip_windows_hostile_and_file_is_parent() {
    // Round 5 taught tar/cpio/ar to name Windows-hostile
    // names standalone; the ZIP audit still walked CON.txt
    // clean (only the destination audit warned).
    let bytes = manual_zip(&[(b"CON.txt", 0, 0, b"x", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        has_code(&audit.findings, "windows"),
        "zip CON.txt not named: {:?}",
        audit.findings
    );
    // A file that is also a parent directory: extraction
    // cannot create both, whatever order it walks.
    let bytes = manual_zip(&[
        (b"a", 0, 0, b"x", &[], &[]),
        (b"a/b.txt", 0, 0, b"y", &[], &[]),
    ]);
    let audit = audit_zip(&bytes);
    assert!(
        has_code(&audit.findings, "file-is-parent"),
        "zip file-is-parent audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_encrypted_stored_exact_size_and_ae2_crc() {
    // Traditional encryption prepends exactly 12 bytes to a
    // stored entry: packed must be unpacked + 12, not merely
    // "at least 12". Here packed 20 claims unpacked 5.
    let mut bytes = manual_zip(&[(b"secret.txt", 1, 0, &[7u8; 20], &[], &[])]);
    bytes[22..26].copy_from_slice(&5u32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 24..cd + 28].copy_from_slice(&5u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "encrypted stored size lie audited clean: {:?}",
        audit.findings
    );
    // WinZip AES with actual method stored: packed is
    // salt + verifier + data + auth code exactly. And an
    // AE-2 entry must carry CRC 0 (the auth code replaces
    // it); a non-zero CRC is a reader split.
    let extra = aes_extra(2, 1, 0);
    let data = [9u8; 30]; // salt 8 + 2 + 10 auth = 20 overhead, claims 30 unpacked
    let bytes = manual_zip(&[(b"secret.txt", 1, 99, &data, &extra, &extra)]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "AES stored size lie / AE-2 CRC audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_method_minimum_packed() {
    // A deflate stream is at least 2 bytes (final empty
    // block); zero packed bytes cannot decode to anything,
    // not even an empty file.
    let bytes = manual_zip(&[(b"a.txt", 0, 8, b"", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "empty deflate entry audited clean: {:?}",
        audit.findings
    );
    // Encrypted deflate whose packed size is exactly the
    // 12-byte encryption header has no deflate stream left
    // to produce its declared content.
    let mut bytes = manual_zip(&[(b"secret.txt", 1, 8, &[3u8; 12], &[], &[])]);
    bytes[22..26].copy_from_slice(&100u32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 24..cd + 28].copy_from_slice(&100u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "header-only encrypted deflate audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_unicode_path_extra_mismatch() {
    // Info-ZIP Unicode Path extra (0x7075): some extractors
    // prefer it over the central name. A safe central name
    // with a traversing unicode-path twin is a checker /
    // extractor split.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7075u16.to_le_bytes());
    let body_len = 1 + 4 + "../evil.txt".len();
    extra.extend_from_slice(&(body_len as u16).to_le_bytes());
    extra.push(1); // version
    extra.extend_from_slice(&crate::strict::crc32(b"safe.txt").to_le_bytes());
    extra.extend_from_slice(b"../evil.txt");
    let bytes = manual_zip(&[(b"safe.txt", 0, 0, b"x", &extra, &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "unicode-path traversal twin audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_local_aes_extra_mismatch() {
    // The local AES extra a streaming reader trusts must
    // agree with the central one (strength/method/version).
    let cd_extra = aes_extra(2, 1, 8);
    let local_extra = aes_extra(2, 3, 0);
    let data = [5u8; 40];
    let bytes = manual_zip(&[(b"secret.txt", 1, 99, &data, &cd_extra, &local_extra)]);
    // AE-2 CRC must be zero for the shape to be otherwise
    // plausible; zero it so only the mismatch is judged.
    let mut bytes = bytes;
    bytes[14..18].copy_from_slice(&0u32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 16..cd + 20].copy_from_slice(&0u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        has_code(&audit.findings, "aes") || has_code(&audit.findings, "local"),
        "local/CD AES mismatch audited clean: {:?}",
        audit.findings
    );
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local/CD AES mismatch only warned: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_unreferenced_gaps() {
    // Gap between the last local extent and the central
    // directory: bytes no entry names (smuggled payload).
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], &[])]);
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let mut gapped = bytes[..cd].to_vec();
    gapped.extend_from_slice(b"SMUGGLE");
    gapped.extend_from_slice(&bytes[cd..]);
    let eocd = gapped.len() - 22;
    let cd_off = u32::from_le_bytes(gapped[eocd + 16..eocd + 20].try_into().unwrap()) + 7;
    gapped[eocd + 16..eocd + 20].copy_from_slice(&cd_off.to_le_bytes());
    let audit = audit_zip(&gapped);
    assert!(
        has_code(&audit.findings, "unreferenced"),
        "gap before CD not named: {:?}",
        audit.findings
    );
    // Gap between the central directory and the EOCD.
    let mut gapped = bytes[..bytes.len() - 22].to_vec();
    gapped.extend_from_slice(b"SMUGGLE");
    gapped.extend_from_slice(&bytes[bytes.len() - 22..]);
    let audit = audit_zip(&gapped);
    assert!(
        has_code(&audit.findings, "unreferenced"),
        "gap after CD not named: {:?}",
        audit.findings
    );
    // An "empty" ZIP whose bytes before the (empty)
    // directory are a whole local entry.
    let local = &bytes[..cd];
    let mut empty = local.to_vec();
    empty.extend_from_slice(b"PK\x05\x06");
    empty.extend_from_slice(&0u16.to_le_bytes());
    empty.extend_from_slice(&0u16.to_le_bytes());
    empty.extend_from_slice(&0u16.to_le_bytes());
    empty.extend_from_slice(&0u16.to_le_bytes());
    empty.extend_from_slice(&0u32.to_le_bytes());
    empty.extend_from_slice(&(local.len() as u32).to_le_bytes());
    empty.extend_from_slice(&0u16.to_le_bytes());
    let audit = audit_zip(&empty);
    assert!(
        has_code(&audit.findings, "unreferenced"),
        "empty zip with local entry bytes audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_kind_attr_mismatch_and_version_mismatch() {
    // DOS directory attribute on a data-carrying file name,
    // and a Unix directory mode without the trailing slash:
    // kind claims disagree with the name.
    let mut bytes = manual_zip(&[(b"file.txt", 0, 0, b"data", &[], &[])]);
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 38..cd + 42].copy_from_slice(&0x10u32.to_le_bytes()); // DOS dir bit
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "DOS-dir file entry audited clean: {:?}",
        audit.findings
    );
    // Local version-needed disagrees with the directory's.
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"x", &[], &[])]);
    bytes[4..6].copy_from_slice(&45u16.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local/CD version-needed mismatch audited clean: {:?}",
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

fn tar_fix_checksum(tar: &mut [u8]) {
    for i in 148..156 {
        tar[i] = b' ';
    }
    let sum: u64 = tar[..512].iter().map(|&b| b as u64).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

#[test]
fn proof6_tar_longname_encoding_nul_and_padding() {
    // GNU longname body that is not UTF-8: the lossy
    // rendering is a different name than other readers see.
    let mut tar = tar_block(b"././@LongLink", b'L', b"bad-\xff-name.txt\0");
    tar.extend(tar_block(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "non-UTF-8 longname not named: {:?}",
        audit.findings
    );
    // Embedded NUL in the longname body: readers split on
    // which side of the NUL is the name.
    let mut tar = tar_block(b"././@LongLink", b'L', b"a.txt\0../evil.txt\0");
    tar.extend(tar_block(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "embedded-NUL longname audited clean: {:?}",
        audit.findings
    );
    // Non-zero padding after entry data: smuggled bytes in
    // the 512-byte block tail.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[512 + 100] = b'Z';
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "padding"),
        "non-zero tar padding not named: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_tar_prefix_link_encoding_and_missing_end() {
    // ustar prefix field non-UTF-8.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[345..350].copy_from_slice(b"bad-\xff");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "non-UTF-8 tar prefix not named: {:?}",
        audit.findings
    );
    // No end-of-archive zero blocks at all: a truncated
    // stream some readers accept and others refuse.
    let tar = tar_block(b"a.txt", b'0', b"x");
    let audit = audit_tar(&tar);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "tar without end marker audited clean: {:?}",
        audit.findings
    );
    // File-is-parent standalone, like the destination audit.
    let mut tar = tar_block(b"a", b'0', b"x");
    tar.extend(tar_block(b"a/b.txt", b'0', b"y"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "file-is-parent"),
        "tar file-is-parent audited clean: {:?}",
        audit.findings
    );
}

fn cpio_entry(name: &[u8], mode: u32, data: &[u8], check: u32) -> Vec<u8> {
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
        check
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(name);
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
fn proof6_cpio_check_field_name_encoding_padding() {
    // 070701 (newc, no CRC): the check field must be zero.
    let mut cpio = cpio_entry(b"a.txt", 0o100644, b"x", 12345);
    cpio.extend(cpio_entry(b"TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "cpio nonzero check field audited clean: {:?}",
        audit.findings
    );
    // Non-UTF-8 name bytes.
    let mut cpio = cpio_entry(b"bad-\xff.txt", 0o100644, b"x", 0);
    cpio.extend(cpio_entry(b"TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "cpio non-UTF-8 name not named: {:?}",
        audit.findings
    );
    // Non-zero name padding (110 + namesize aligned to 4).
    let mut cpio = cpio_entry(b"a", 0o100644, b"x", 0);
    // header 110 + "a\0" = 112, already aligned; use a
    // 2-char name so one padding byte exists.
    let mut cpio2 = cpio_entry(b"ab", 0o100644, b"x", 0);
    cpio2[110 + 3] = b'Z';
    cpio2.extend(cpio_entry(b"TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio2);
    assert!(
        has_code(&audit.findings, "padding"),
        "cpio non-zero padding not named: {:?}",
        audit.findings
    );
    let _ = &mut cpio;
    // File-is-parent standalone.
    let mut cpio = cpio_entry(b"a", 0o100644, b"x", 0);
    cpio.extend(cpio_entry(b"a/b.txt", 0o100644, b"y", 0));
    cpio.extend(cpio_entry(b"TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        has_code(&audit.findings, "file-is-parent"),
        "cpio file-is-parent audited clean: {:?}",
        audit.findings
    );
}

fn ar_member(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut header = [b' '; 60];
    header[..name.len()].copy_from_slice(name);
    let fields = format!(
        "{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        1_700_000_000u64,
        0,
        0,
        0o100644,
        data.len()
    );
    header[16..60].copy_from_slice(fields.as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

#[test]
fn proof6_ar_duplicate_tables_encoding_dirshape() {
    // Two GNU long-name tables: offsets before/after the
    // second table resolve against different tables.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"//", b"first-name.txt/\n"));
    ar.extend(ar_member(b"//", b"second-name.txt/\n"));
    ar.extend(ar_member(b"/0", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "duplicate ar long-name table audited clean: {:?}",
        audit.findings
    );
    // Non-UTF-8 member name.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"bad-\xff.o/", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "ar non-UTF-8 name not named: {:?}",
        audit.findings
    );
    // Folder-shaped member name carrying data.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"dir//", b"data"));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "ar folder-shaped member audited clean: {:?}",
        audit.findings
    );
    // File-is-parent across members.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"a/", b"x"));
    ar.extend(ar_member(b"a/b.txt/", b"y"));
    let audit = audit_ar(&ar);
    assert!(
        has_code(&audit.findings, "file-is-parent"),
        "ar file-is-parent audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_gzip_name_hostile_encoding_header_len() {
    // Stored original name CON.txt: Windows-hostile, like
    // every other format's name judging.
    let mut gz = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 255];
    gz.extend_from_slice(b"CON.txt\0");
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        has_code(&audit.findings, "windows") || has_code(&audit.findings, "hostile"),
        "gzip CON.txt original name not named: {:?}",
        audit.findings
    );
    // Non-UTF-8 original name.
    let mut gz = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 255];
    gz.extend_from_slice(b"bad-\xff.txt\0");
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "gzip non-UTF-8 name not named: {:?}",
        audit.findings
    );
    // Extra field claiming far more than the file holds:
    // header_len must not quote a position past EOF.
    let mut gz = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 255];
    gz.extend_from_slice(&60000u16.to_le_bytes());
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        audit.header_len.is_none_or(|n| n <= gz.len()),
        "gzip header_len past EOF: {:?}",
        audit.header_len
    );
}

#[test]
fn proof6_probe_tar_pax_huge_header_size_no_panic() {
    // Pax header with a base-256 size near u64::MAX: the
    // probe's body slice arithmetic overflowed.
    let mut tar = tar_block(b"pax", b'x', b"13 size=1024\n");
    // Size field: base-256 with the high bit set.
    tar[124] = 0x80;
    for b in &mut tar[125..136] {
        *b = 0xff;
    }
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = probe_tar(&tar).expect("tar probes");
    assert!(probe.truncated, "{probe:?}");
}

#[test]
fn proof6_create_dot_dir_and_backslash_name() {
    // Spelling noise must not be stored verbatim: a "."
    // directory is the payload root ("./"). The stored
    // names must match the destination the preflight
    // judged. Backslash is a different name, not noise
    // (proof3): refuse it.
    let dot = CreateItem {
        archive_name: ".".into(),
        data: Vec::new(),
        is_dir: true,
        modified_unix: None,
    };
    let bytes = create_archive(CreateSpec::default(), &[dot]).unwrap();
    let doc = ArchiveDoc::open_bytes("dot.zip".into(), bytes).unwrap();
    assert_eq!(doc.entries[0].name, "./", "dot dir stored verbatim");
    assert!(
        create_archive(CreateSpec::default(), &[item("a\\b.txt", b"x")]).is_err(),
        "create stored a backslash name"
    );
    let bytes = create_archive(CreateSpec::default(), &[item("a//./b.txt", b"x")]).unwrap();
    let doc = ArchiveDoc::open_bytes("noise.zip".into(), bytes).unwrap();
    assert_eq!(
        doc.entries[0].name, "a/b.txt",
        "spelling noise stored verbatim"
    );
}

#[test]
fn proof6_destination_folder_shaped_file() {
    // Destination audit: a file entry named like a folder
    // (even empty) has no unambiguous destination kind.
    let entries = vec![EntryView {
        index: 0,
        name: "dir/".into(),
        is_dir: false,
        size: 0,
        packed_size: Some(0),
        method: "stored".into(),
        modified_unix: None,
        encryption: Encryption::No,
        decryptable: false,
        solid: false,
        split: false,
        is_link: false,
        link_kind: None,
        link_target: None,
        special: None,
        crc32: None,
        detail: String::new(),
    }];
    let audit = crate::strict::audit_destinations(&entries);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "folder-shaped empty file audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_shape_warnings_trailing_and_truncated() {
    // LZ4 frame followed by garbage: zstd/gzip name their
    // trailing bytes; LZ4 stayed silent.
    let mut lz4 = Vec::new();
    lz4.extend_from_slice(&0x184D_2204u32.to_le_bytes());
    lz4.push(0x40); // FLG: version 01, block independence
    lz4.push(0x70); // BD
    lz4.push(0); // HC (shape walk does not verify)
    lz4.extend_from_slice(&(0x8000_0003u32).to_le_bytes()); // uncompressed block, 3 bytes
    lz4.extend_from_slice(b"abc");
    lz4.extend_from_slice(&0u32.to_le_bytes()); // end mark
    lz4.extend_from_slice(b"GARBAGE");
    let warnings = crate::lz4_shape_warnings(&lz4);
    assert!(
        warnings.iter().any(|w| w.contains("trailing")),
        "lz4 trailing garbage not named: {warnings:?}"
    );
    // Cabinet declaring far more bytes than the file holds.
    let mut cab = b"MSCF".to_vec();
    cab.extend_from_slice(&[0u8; 4]);
    cab.extend_from_slice(&100_000u32.to_le_bytes());
    cab.resize(36, 0);
    let warnings = crate::cab_shape_warnings(&cab);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("declared") || w.contains("truncated")),
        "cab declared-size past EOF not named: {warnings:?}"
    );
    // Zstd skippable frame claiming more than remains.
    let mut zst = Vec::new();
    zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zst.extend_from_slice(&100u32.to_le_bytes());
    zst.extend_from_slice(b"ab");
    let warnings = crate::zstd_shape_warnings(&zst);
    assert!(
        warnings.iter().any(|w| w.contains("truncated")),
        "zstd truncated skippable frame not named as such: {warnings:?}"
    );
}

#[test]
fn proof6_zip64_huge_entry_count_no_panic() {
    // ZIP64 record declaring 2^48 entries over a real
    // 1-entry directory: the listing builder must not
    // allocate capacity for the declared count.
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hi", &[], &[])]);
    let eocd = bytes.len() - 22;
    let cd_off = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
    let mut forged = bytes[..eocd].to_vec();
    let record_at = forged.len() as u64;
    forged.extend_from_slice(b"PK\x06\x06");
    forged.extend_from_slice(&44u64.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&(1u64 << 48).to_le_bytes());
    forged.extend_from_slice(&(1u64 << 48).to_le_bytes());
    forged.extend_from_slice(&cd_size.to_le_bytes());
    forged.extend_from_slice(&cd_off.to_le_bytes());
    forged.extend_from_slice(b"PK\x06\x07");
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&record_at.to_le_bytes());
    forged.extend_from_slice(&1u32.to_le_bytes());
    forged.extend_from_slice(b"PK\x05\x06");
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0xffffu16.to_le_bytes());
    forged.extend_from_slice(&0xffffu16.to_le_bytes());
    forged.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    forged.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    let audit = audit_archive_bytes("huge.zip", &forged);
    assert!(
        audit.refusals() > 0,
        "huge zip64 count audited clean: {:?}",
        audit.findings
    );
    assert!(
        ArchiveDoc::open_bytes("huge.zip".into(), forged).is_err(),
        "huge zip64 count opened"
    );
}

#[test]
fn proof6_zip64_bogus_locator_not_clean() {
    // A ZIP64 locator whose record offset points at garbage
    // (no record adjacent): readers honouring the locator
    // fail; the probe/audit must not call it a clean
    // classic ZIP.
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hi", &[], &[])]);
    let eocd = bytes.len() - 22;
    let mut forged = bytes[..eocd].to_vec();
    forged.extend_from_slice(b"PK\x06\x07");
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&999_999u64.to_le_bytes()); // record offset: garbage
    forged.extend_from_slice(&0u32.to_le_bytes()); // total disks: 0 is invalid
    forged.extend_from_slice(&bytes[eocd..]);
    let probe = crate::probe::probe_zip(&forged).expect("probe");
    assert!(
        probe.encrypted_entries.is_none() || probe.directory_disagreement,
        "bogus locator probed clean: {probe:?}"
    );
    let audit = audit_zip(&forged);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "bogus locator audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_local_sizes_saturated_and_descriptor() {
    // CD sizes saturated with ZIP64 values 5/5; local
    // header claims 999/999 with no local ZIP64 extra.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&16u16.to_le_bytes());
    extra.extend_from_slice(&5u64.to_le_bytes());
    extra.extend_from_slice(&5u64.to_le_bytes());
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &extra, &[])]);
    bytes[18..22].copy_from_slice(&999u32.to_le_bytes());
    bytes[22..26].copy_from_slice(&999u32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 20..cd + 24].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    bytes[cd + 24..cd + 28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local size lie under saturated CD audited clean: {:?}",
        audit.findings
    );
    // Descriptor flag: local sizes may be zero or equal,
    // never a different non-zero claim.
    let mut bytes = manual_zip(&[(b"a.txt", 0x0008, 0, b"hello", &[], &[])]);
    // Insert a descriptor after the data (before CD).
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let crc = crate::strict::crc32(b"hello");
    let mut desc = Vec::new();
    desc.extend_from_slice(b"PK\x07\x08");
    desc.extend_from_slice(&crc.to_le_bytes());
    desc.extend_from_slice(&5u32.to_le_bytes());
    desc.extend_from_slice(&5u32.to_le_bytes());
    let mut with_desc = bytes[..cd].to_vec();
    with_desc.extend_from_slice(&desc);
    with_desc.extend_from_slice(&bytes[cd..]);
    bytes = with_desc;
    let eocd = bytes.len() - 22;
    let cd_off =
        u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) + desc.len() as u32;
    bytes[eocd + 16..eocd + 20].copy_from_slice(&cd_off.to_le_bytes());
    bytes[18..22].copy_from_slice(&999u32.to_le_bytes());
    bytes[22..26].copy_from_slice(&999u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local size lie under descriptor flag audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_local_extra_exactness_and_duplicates() {
    // Local ZIP64 extra with a trailing third value: the
    // CD walk refuses inexact bodies; the local walk
    // checked only the needed prefix.
    let mut local_extra = Vec::new();
    local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    local_extra.extend_from_slice(&24u16.to_le_bytes());
    local_extra.extend_from_slice(&5u64.to_le_bytes());
    local_extra.extend_from_slice(&5u64.to_le_bytes());
    local_extra.extend_from_slice(&12345u64.to_le_bytes());
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &[], &local_extra)]);
    bytes[18..22].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    bytes[22..26].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "inexact local ZIP64 body audited clean: {:?}",
        audit.findings
    );
    // Duplicate UT timestamp extras with different mtimes:
    // first-wins vs last-wins readers split.
    let mut extra = Vec::new();
    for mtime in [1_000_000i32, 2_000_000] {
        extra.extend_from_slice(&0x5455u16.to_le_bytes());
        extra.extend_from_slice(&5u16.to_le_bytes());
        extra.push(1);
        extra.extend_from_slice(&mtime.to_le_bytes());
    }
    let bytes = manual_zip(&[(b"a.txt", 0, 0, b"hello", &extra, &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "duplicate UT extras audited clean: {:?}",
        audit.findings
    );
    // Local-only Unicode-path extra naming a traversal.
    let mut local_extra = Vec::new();
    local_extra.extend_from_slice(&0x7075u16.to_le_bytes());
    let body_len = 1 + 4 + "../evil.txt".len();
    local_extra.extend_from_slice(&(body_len as u16).to_le_bytes());
    local_extra.push(1);
    local_extra.extend_from_slice(&crate::strict::crc32(b"safe.txt").to_le_bytes());
    local_extra.extend_from_slice(b"../evil.txt");
    let bytes = manual_zip(&[(b"safe.txt", 0, 0, b"x", &[], &local_extra)]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "local unicode-path traversal audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_unix_mode_host_and_empty_crc() {
    // Symlink mode in external attrs with host byte 0: the
    // listing derives is_link from the mode regardless of
    // host, so the standalone audit must name it too.
    let mut bytes = manual_zip(&[(b"link", 0, 0, b"/etc/passwd", &[], &[])]);
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 5] = 0; // version-made-by host: FAT
    bytes[cd + 38..cd + 42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        has_code(&audit.findings, "link"),
        "host-0 symlink mode audited clean: {:?}",
        audit.findings
    );
    // Empty entry with a non-zero CRC is impossible.
    let mut bytes = manual_zip(&[(b"empty.txt", 0, 0, b"", &[], &[])]);
    bytes[14..18].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 16..cd + 20].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "empty entry with forged CRC audited clean: {:?}",
        audit.findings
    );
    // Non-stored method with zero packed bytes.
    let bytes = manual_zip(&[(b"a.txt", 0, 12, b"", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "bzip2 entry with no packed bytes audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof6_zip_probe_strong_unknown_and_flags() {
    // Saturated classic EOCD with no ZIP64 record: strong
    // encryption is unknown, not false.
    let mut bytes = manual_zip(&[(b"a.txt", 0, 0, b"hi", &[], &[])]);
    let eocd = bytes.len() - 22;
    bytes[eocd + 8..eocd + 10].copy_from_slice(&0xffffu16.to_le_bytes());
    bytes[eocd + 10..eocd + 12].copy_from_slice(&0xffffu16.to_le_bytes());
    let probe = crate::probe::probe_zip(&bytes).expect("probe");
    assert!(probe.strong_encryption_unknown, "{probe:?}");
    // Masked local values (bit 13): the local/CD cross-check
    // cannot be trusted, so this is not a mere warning.
    let bytes = manual_zip(&[(b"a.txt", 0x2000, 0, b"hi", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "masked-local-values entry only warned: {:?}",
        audit.findings
    );
    // Patched-data flag (bit 5) is not a plain stream.
    let bytes = manual_zip(&[(b"a.txt", 0x0020, 8, b"hi", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "patched-data entry audited clean: {:?}",
        audit.findings
    );
    // Valid UTF-8 non-ASCII name without the UTF-8 flag:
    // CP437 readers render a different name.
    let bytes = manual_zip(&[("caf\u{e9}.txt".as_bytes(), 0, 0, b"hi", &[], &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("encoding") || f.code.contains("utf8")),
        "unflagged UTF-8 name not named: {:?}",
        audit.findings
    );
}

fn tempdir6(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof6-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn proof6_agent_dest_root_parent_spelling() {
    // "/../<root>" is the root itself; lexical folding must
    // not pop the filesystem root and re-root the path
    // under the process working directory.
    let root = tempdir6("agent-root");
    let mut api = crate::agent::AgentApi::new(
        sample_archive(),
        Some(root.clone()),
        crate::agent::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        },
    );
    let dest = PathBuf::from(format!(
        "/../{}",
        root.display().to_string().trim_start_matches('/')
    ));
    let report = api.extract(None, &dest, Overwrite::Skip, true, 100);
    assert!(report.is_ok(), "extract to /../root refused: {report:?}");
    assert!(
        root.join("docs/hello.txt").exists() || root.read_dir().unwrap().next().is_some(),
        "nothing extracted into the granted root"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof6_agent_edit_replace_folder_silent_drop() {
    // Replace source is a folder holding one file plus an
    // empty subfolder: the subfolder must not be silently
    // dropped by the all-or-nothing agent facade.
    let root = tempdir6("agent-replace");
    let folder = root.join("src");
    std::fs::create_dir_all(folder.join("empty-sub")).unwrap();
    std::fs::write(folder.join("only.txt"), b"replacement").unwrap();
    let doc = ArchiveDoc::open_bytes(
        "a.zip".into(),
        create_archive(CreateSpec::default(), &[item("a.txt", b"old")]).unwrap(),
    )
    .unwrap();
    let mut api = crate::agent::AgentApi::new(
        doc,
        Some(root.clone()),
        crate::agent::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        },
    );
    let out = root.join("edited.zip");
    let result = api.edit(
        &[crate::agent::AgentEditOp::Replace {
            index: 0,
            path: folder,
        }],
        &out,
        CreateSpec::default(),
        true,
        100,
    );
    assert!(
        result.is_err(),
        "folder replace silently dropped the subfolder: {result:?}"
    );
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof6_queue_expand_child_hostile_name() {
    // A Windows-hostile descendant must be named in the
    // expansion warnings (and skipped), not included so
    // creation refuses the whole queue later.
    let root = tempdir6("queue-child");
    let folder = root.join("tree");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("CON.txt"), b"x").unwrap();
    std::fs::write(folder.join("ok.txt"), b"y").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(std::slice::from_ref(&folder));
    let (items, warnings) = queue.expand().unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("CON")),
        "hostile child not named in warnings: {warnings:?}"
    );
    assert!(
        items.iter().all(|i| !i.archive_name.contains("CON")),
        "hostile child included in expansion: {:?}",
        items.iter().map(|i| &i.archive_name).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn proof6_agent_dangling_symlink_dest_escape() {
    // A dangling symlink inside the granted root pointing
    // outside it: canonicalize fails, lexical resolution
    // calls the destination "inside", and extraction then
    // creates the outside directory through the link.
    let root = tempdir6("agent-dangling");
    let outside = std::env::temp_dir().join(format!(
        "crabby-archive-proof6-outside-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&outside);
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
    let mut api = crate::agent::AgentApi::new(
        sample_archive(),
        Some(root.clone()),
        crate::agent::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        },
    );
    let result = api.extract(None, &root.join("link/sub"), Overwrite::Skip, true, 100);
    assert!(
        result.is_err(),
        "dangling-symlink extract escaped: {result:?}"
    );
    assert!(!outside.exists(), "outside directory was created");
    // Same shape through create_archive's parent path.
    let src = root.join("src.txt");
    std::fs::write(&src, b"data").unwrap();
    let result = api.create_archive(
        std::slice::from_ref(&src),
        &root.join("link/new.zip"),
        CreateSpec::default(),
        true,
        101,
    );
    assert!(
        result.is_err(),
        "dangling-symlink create escaped: {result:?}"
    );
    assert!(!outside.exists(), "outside directory was created");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

// ---- Late audit handoffs (tar/cpio/ar/gzip + agent slices) ----

fn pax_body(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in records {
        let mut len = k.len() + v.len() + 3;
        loop {
            let rec = format!("{len} {k}={v}\n");
            if rec.len() == len {
                out.extend_from_slice(rec.as_bytes());
                break;
            }
            len = rec.len();
        }
    }
    out
}

#[test]
fn proof6_tar_base256_size_overflow_not_wrapped() {
    // 12-byte base-256 size 2^88: checked_shl only rejects
    // shift amounts, so this wrapped to size 0 and audited /
    // probed clean while core refuses it.
    let mut tar = tar_block(b"a.txt", b'0', b"");
    tar[124..136].copy_from_slice(&[0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !refusal_codes(&audit.findings).is_empty(),
        "base-256 2^88 size audited clean: {:?}",
        audit.findings
    );
    let probe = probe_tar(&tar).expect("tar probe");
    assert!(probe.truncated, "base-256 overflow probed clean: {probe:?}");
    // A '+'-signed octal field is not a tar number either.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[124..136].copy_from_slice(b"+1\0\0\0\0\0\0\0\0\0\0");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        !refusal_codes(&audit_tar(&tar).findings).is_empty(),
        "plus-signed tar size audited clean"
    );
}

#[test]
fn proof6_tar_pax_sparse_global_and_old_gnu_names() {
    // Pax sparse 0.1: the real name/size live in GNU.sparse.*
    // records; the dummy header name must not be judged.
    let body = pax_body(&[
        ("GNU.sparse.name", "../evil.txt"),
        ("GNU.sparse.size", "9999999999"),
        ("GNU.sparse.map", "0,1"),
    ]);
    let mut tar = tar_block(b"pax", b'x', &body);
    tar.extend(tar_block(b"dummy", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "unsafe"),
        "sparse pax name not judged: {:?}",
        audit.findings
    );
    // Global pax applies to following entries, not just next.
    let body = pax_body(&[("path", "../evil.txt")]);
    let mut tar = tar_block(b"global", b'g', &body);
    tar.extend(tar_block(b"safe.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        has_code(&audit_tar(&tar).findings, "unsafe"),
        "global pax path ignored"
    );
    // Old GNU longname 'N' is a longname, not a regular file.
    let mut tar = tar_block(b"././@LongLink", b'N', b"../evil.txt\0");
    tar.extend(tar_block(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        has_code(&audit_tar(&tar).findings, "unsafe"),
        "old-GNU N longname ignored"
    );
    // Override combination: L then an unrelated x must not
    // clear the pending longname (core keeps per-kind slots).
    let mut tar = tar_block(b"././@LongLink", b'L', b"../evil.txt\0");
    tar.extend(tar_block(b"pax", b'x', &pax_body(&[("comment", "hi")])));
    tar.extend(tar_block(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        has_code(&audit_tar(&tar).findings, "unsafe"),
        "L+x combination cleared pending longname"
    );
}

#[test]
fn proof6_probe_tar_malformed_pax_and_stale_size() {
    // Malformed pax body must be named, not swallowed.
    let mut tar = tar_block(b"pax", b'x', b"garbage");
    tar.extend(tar_block(b"a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = crate::probe::probe_archive("a.tar", &tar);
    assert!(
        probe.warnings.iter().any(|w| w.contains("pax")),
        "malformed pax probed warning-free: {:?}",
        probe.warnings
    );
    // x size=1024 then x comment: the second x replaces the
    // pending override; walking 1024 bytes lands mid-stream.
    let mut tar = tar_block(b"pax", b'x', &pax_body(&[("size", "1024")]));
    tar.extend(tar_block(b"pax", b'x', &pax_body(&[("comment", "hi")])));
    tar.extend(tar_block(b"a.txt", b'0', b""));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = probe_tar(&tar).expect("tar probe");
    assert!(
        !probe.truncated && probe.bad_checksums == 0,
        "stale pax size leaked into walk: {probe:?}"
    );
}

#[test]
fn proof6_ar_longname_termination_and_malformed_bsd() {
    // Unterminated long-name table entry: core refuses.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"//", b"safe-name.txt"));
    ar.extend(ar_member(b"/0", b"x"));
    assert!(
        !refusal_codes(&audit_ar(&ar).findings).is_empty()
            || audit_ar(&ar)
                .findings
                .iter()
                .any(|f| f.severity == Severity::Warning),
        "unterminated ar long name audited clean: {:?}",
        audit_ar(&ar).findings
    );
    // Embedded NUL before the terminator: readers split.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"//", b"safe\0../evil/\n"));
    ar.extend(ar_member(b"/0", b"x"));
    assert!(
        audit_ar(&ar)
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info),
        "NUL-split ar long name audited clean: {:?}",
        audit_ar(&ar).findings
    );
    // Malformed BSD name marker is not a literal safe name.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"#1/12x", b"x"));
    assert!(
        audit_ar(&ar)
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info),
        "malformed #1/ audited clean: {:?}",
        audit_ar(&ar).findings
    );
}

#[test]
fn proof6_gzip_truncated_trailer_named() {
    // Stored-deflate member with only 4 of 8 trailer bytes.
    let data = b"hello";
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    gz.push(1); // final stored block
    gz.extend_from_slice(&(data.len() as u16).to_le_bytes());
    gz.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    gz.extend_from_slice(data);
    gz.extend_from_slice(&crate::strict::crc32(data).to_le_bytes());
    // ISIZE missing entirely.
    let audit = audit_gzip(&gz);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "truncated gzip trailer audited clean: {:?}",
        audit.findings
    );
    let probe = crate::probe::probe_archive("a.gz", &gz);
    assert!(
        !probe.warnings.is_empty(),
        "truncated gzip trailer probed warning-free"
    );
    // Concatenated members are named at probe time too.
    let mut full = gz.clone();
    full.extend_from_slice(&(data.len() as u32).to_le_bytes());
    let mut concat = full.clone();
    concat.extend_from_slice(&full);
    let probe = crate::probe::probe_archive("a.gz", &concat);
    assert!(
        probe.warnings.iter().any(|w| w.contains("concatenated")),
        "concatenated gzip probed warning-free: {:?}",
        probe.warnings
    );
}

#[test]
fn proof6_queue_remove_promotion_no_two_ready() {
    let root = tempdir6("queue-promote");
    for sub in ["a", "b"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
        std::fs::write(root.join(sub).join("note.txt"), b"x").unwrap();
    }
    std::fs::write(root.join("third.txt"), b"x").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[
        root.join("a/note.txt"),
        root.join("b/note.txt"),
        root.join("third.txt"),
    ]);
    // Move the Duplicate to the front, then remove the
    // unrelated third item: promotion must still see the
    // existing Ready note.txt.
    assert!(queue.move_item(1, -1));
    assert!(queue.remove(2));
    assert_eq!(
        queue.ready_count(),
        1,
        "two Ready duplicates after move+remove"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof6_edited_name_and_catalog_unknown_encryption() {
    assert_eq!(
        edited_name("a-converted.b.zip", CreateSpec::default()),
        "a-converted.b-edited.zip"
    );
    // Unknown-encryption entries refuse agent convert in the
    // facade; the catalog must not call it allowed.
    let root = tempdir6("catalog-unknown");
    let mut doc = sample_archive();
    doc.entries[1].encryption = Encryption::Unknown("strong");
    let api = crate::agent::AgentApi::new(
        doc,
        Some(root.clone()),
        crate::agent::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        },
    );
    let convert = api
        .actions()
        .into_iter()
        .find(|a| a.name == "convert")
        .expect("convert action");
    assert!(
        !convert.allowed,
        "convert allowed with unknown encryption: {convert:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof6_agent_rename_name_length_capped() {
    // A 1 MiB rename target over a directory subtree must
    // refuse before per-entry rename strings are built.
    let root = tempdir6("rename-cap");
    let api_doc = sample_archive();
    let mut api = crate::agent::AgentApi::new(
        api_doc,
        Some(root.clone()),
        crate::agent::AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..Default::default()
        },
    );
    let out = root.join("edited.zip");
    let result = api.edit(
        &[crate::agent::AgentEditOp::Rename {
            index: 0,
            new_name: "x".repeat(1_000_000),
        }],
        &out,
        CreateSpec::default(),
        true,
        100,
    );
    assert!(result.is_err(), "megabyte rename accepted: {result:?}");
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof6_cpio_hardlink_aggregate_resolved() {
    // One 2 MiB carrier + 6000 empty hardlink siblings
    // resolves to ~12 GiB extracted, over budget, though
    // stored bytes are ~2 MiB. (Added with the fix from the
    // late audit handoff; verified post-fix.)
    fn entry(name: &str, data: &[u8]) -> Vec<u8> {
        let header = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            42u32,
            0o100644u32,
            0,
            0,
            6001,
            1_700_000_000u32,
            data.len(),
            1,
            2,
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
    let mut cpio = entry("carrier.bin", &vec![0u8; 2 * 1024 * 1024]);
    for i in 0..6000 {
        cpio.extend(entry(&format!("link{i}.bin"), b""));
    }
    cpio.extend(cpio_entry(b"TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        has_code(&audit.findings, "aggregate"),
        "hardlink-resolved aggregate not refused: {:?}",
        audit.findings.iter().take(5).collect::<Vec<_>>()
    );
}
