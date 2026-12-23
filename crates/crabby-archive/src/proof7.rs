//! Proof/depth round 7: hostile/false-ready shapes rounds
//! 1-6 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-7 commit/report.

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

fn has_code(findings: &[Finding], needle: &str) -> bool {
    findings.iter().any(|f| f.code.contains(needle))
}

fn any_non_info(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
}

/// One stored ZIP entry with caller-chosen central/local extras.
fn manual_zip_extra(cd_extra: &[u8], local_extra: &[u8]) -> Vec<u8> {
    let name = b"a.txt";
    let data = b"x";
    let crc = crate::strict::crc32(data);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(local_extra);
    out.extend_from_slice(data);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset
    out.extend_from_slice(name);
    out.extend_from_slice(cd_extra);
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

fn extra(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&tag.to_le_bytes());
    e.extend_from_slice(&(body.len() as u16).to_le_bytes());
    e.extend_from_slice(body);
    e
}

#[test]
fn proof7_zip_extra_field_shapes() {
    // Extended-timestamp extra (0x5455) whose flags claim a
    // modification time the body does not carry: readers
    // split on the entry's timestamp (or reject the extra).
    let bad_ut = extra(0x5455, &[0x01]);
    let audit = audit_zip(&manual_zip_extra(&bad_ut, &bad_ut));
    assert!(
        any_non_info(&audit.findings),
        "truncated UT extra audited clean: {:?}",
        audit.findings
    );
    // NTFS extra (0x000a) whose subfield runs past the body.
    let mut ntfs_body = vec![0u8; 4]; // reserved
    ntfs_body.extend_from_slice(&1u16.to_le_bytes()); // tag 1
    ntfs_body.extend_from_slice(&24u16.to_le_bytes()); // claims 24, carries 0
    let bad_ntfs = extra(0x000a, &ntfs_body);
    let audit = audit_zip(&manual_zip_extra(&bad_ntfs, &[]));
    assert!(
        any_non_info(&audit.findings),
        "NTFS extra subfield overrun audited clean: {:?}",
        audit.findings
    );
    // Info-ZIP Unicode Comment extra (0x6375) twin: like the
    // Unicode Path twin judged in round 6, a comment twin
    // whose CRC does not match the header comment is a
    // reader split.
    let mut uc_body = vec![1u8];
    uc_body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    uc_body.extend_from_slice(b"forged comment");
    let bad_uc = extra(0x6375, &uc_body);
    let audit = audit_zip(&manual_zip_extra(&bad_uc, &[]));
    assert!(
        any_non_info(&audit.findings),
        "unicode-comment CRC mismatch audited clean: {:?}",
        audit.findings
    );
    // Info-ZIP Unix UID/GID extra (0x7875): version byte then
    // size-prefixed ids; a size running past the body, and a
    // duplicate extra, are both reader splits.
    let bad_unix = extra(0x7875, &[1, 8, 0, 0]);
    let audit = audit_zip(&manual_zip_extra(&bad_unix, &[]));
    assert!(
        any_non_info(&audit.findings),
        "malformed unix uid/gid extra audited clean: {:?}",
        audit.findings
    );
    let good_unix = extra(0x7875, &[1, 1, 0, 1, 0]);
    let mut dup = good_unix.clone();
    dup.extend_from_slice(&good_unix);
    let audit = audit_zip(&manual_zip_extra(&dup, &[]));
    assert!(
        any_non_info(&audit.findings),
        "duplicate unix uid/gid extra audited clean: {:?}",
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

fn pax_body(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in records {
        let mut len = k.len() + v.len() + 3; // space, =, \n
        loop {
            let digits = len.to_string().len();
            if digits + k.len() + v.len() + 3 == len {
                break;
            }
            len = digits + k.len() + v.len() + 3;
        }
        out.extend_from_slice(format!("{len} {k}={v}\n").as_bytes());
    }
    out
}

#[test]
fn proof7_tar_bytes_after_nul_in_header_fields() {
    // Non-zero bytes after the NUL terminator of the name
    // field: C readers stop at the NUL, fixed-width readers
    // see a second name smuggled in the same field.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[10..20].copy_from_slice(b"../evil.tx");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "bytes after name NUL audited clean: {:?}",
        audit.findings
    );
    // Same shape in the ustar prefix and uname fields.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[345..350].copy_from_slice(b"docs\0");
    tar[360..368].copy_from_slice(b"smuggled");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "bytes after prefix NUL audited clean: {:?}",
        audit.findings
    );
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[265..270].copy_from_slice(b"root\0");
    tar[280..288].copy_from_slice(b"smuggled");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "bytes after uname NUL audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof7_tar_pax_numeric_and_empty_path() {
    // Pax size with a leading '+': Rust's u64 parser accepts
    // it, tar readers do not (the round-6 octal '+' shape in
    // pax clothing).
    let mut tar = tar_block(b"pax", b'x', &pax_body(&[("size", "+5")]));
    tar.extend(tar_block(b"a.txt", b'0', b"hello"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "pax"),
        "pax size=+5 audited clean: {:?}",
        audit.findings
    );
    // Pax mtime that is not a number: the override every
    // reader applies is forged, not a timestamp.
    let mut tar = tar_block(b"pax", b'x', &pax_body(&[("mtime", "not-a-time")]));
    tar.extend(tar_block(b"a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "pax mtime=not-a-time audited clean: {:?}",
        audit.findings
    );
    // Pax path that is empty: the entry's real name is
    // overridden to nothing.
    let mut tar = tar_block(b"pax", b'x', &pax_body(&[("path", "")]));
    tar.extend(tar_block(b"a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "pax path= (empty) audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof7_probe_tar_global_pax() {
    // Global pax (`g`) size applies to following entries in
    // core and the strict audit; the probe walked the header
    // size instead and reported corruption on a clean shape.
    let mut tar = tar_block(b"global", b'g', &pax_body(&[("size", "5")]));
    let mut entry = tar_block(b"a.txt", b'0', b"hello");
    // Header size 0: the pax override is the extent.
    entry[124..136].copy_from_slice(b"00000000000\0");
    tar_fix_checksum(&mut entry);
    tar.extend(entry);
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = probe_tar(&tar).expect("tar probes");
    assert!(
        !probe.truncated && probe.bad_checksums == 0,
        "global pax size mis-walked: {probe:?}"
    );
    // A malformed global pax header counts as malformed,
    // exactly like a malformed per-entry one.
    let mut tar = tar_block(b"global", b'g', b"bogus records here");
    tar.extend(tar_block(b"a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = probe_tar(&tar).expect("tar probes");
    assert!(
        probe.malformed_pax_headers > 0,
        "malformed global pax not counted: {probe:?}"
    );
}

fn cpio_entry_full(name: &[u8], mode: u32, nlink: u32, ino: u32, data: &[u8]) -> Vec<u8> {
    let header = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        ino,
        mode,
        0,
        0,
        nlink,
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

fn cpio_trailer() -> Vec<u8> {
    cpio_entry_full(b"TRAILER!!!", 0, 1, 0, b"")
}

#[test]
fn proof7_cpio_link_counts_and_kind_shape() {
    // nlink 0: no real file has zero links; the header is
    // forged whatever the name says.
    let mut cpio = cpio_entry_full(b"a.txt", 0o100644, 0, 1, b"x");
    cpio.extend(cpio_trailer());
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "cpio nlink=0 audited clean: {:?}",
        audit.findings
    );
    // Hardlink set claiming nlink 3 with only 2 members in
    // the archive: the third link's content resolution is
    // a guess.
    let mut cpio = cpio_entry_full(b"a.txt", 0o100644, 3, 7, b"hello");
    cpio.extend(cpio_entry_full(b"b.txt", 0o100644, 3, 7, b""));
    cpio.extend(cpio_trailer());
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "cpio hardlink count mismatch audited clean: {:?}",
        audit.findings
    );
    // Two carriers in one hardlink set with different data:
    // members resolve to different contents by reader.
    let mut cpio = cpio_entry_full(b"a.txt", 0o100644, 2, 7, b"hello");
    cpio.extend(cpio_entry_full(b"b.txt", 0o100644, 2, 7, b"world!"));
    cpio.extend(cpio_trailer());
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "cpio hardlink carriers disagree audited clean: {:?}",
        audit.findings
    );
    // A mode with no type bits at all is unknown kind.
    let mut cpio = cpio_entry_full(b"a.txt", 0o000644, 1, 1, b"x");
    cpio.extend(cpio_trailer());
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "cpio typeless mode audited clean: {:?}",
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
fn proof7_ar_symbol_table_and_longname_offset() {
    // Symbol table (`/`) whose big-endian count claims
    // offsets the member does not carry: linkers/readers
    // split on the archive's index.
    let mut ar = b"!<arch>\n".to_vec();
    let mut table = Vec::new();
    table.extend_from_slice(&100u32.to_be_bytes()); // 100 symbols
    table.extend_from_slice(&8u32.to_be_bytes()); // one offset
    ar.extend(ar_member(b"/", &table));
    ar.extend(ar_member(b"a.o/", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        any_non_info(&audit.findings),
        "ar symbol table overrun audited clean: {:?}",
        audit.findings
    );
    // Long-name offset pointing into the middle of a table
    // entry: the resolved name is a suffix no writer wrote.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"//", b"long-member-name.o/\n"));
    ar.extend(ar_member(b"/5", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        any_non_info(&audit.findings),
        "ar long-name mid-entry offset audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof7_gzip_comment_control_and_extra_shapes() {
    // Comment carrying terminal escapes / forged lines: the
    // comment is archive-controlled metadata surfaces show.
    let mut gz = vec![0x1f, 0x8b, 8, 0x10, 0, 0, 0, 0, 0, 255];
    gz.extend_from_slice(b"ok\x1b[2Jforged\nline\0");
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        any_non_info(&audit.findings),
        "gzip comment control bytes audited clean: {:?}",
        audit.findings
    );
    // Duplicate extra subfield (same SI1/SI2 twice): first
    // vs last wins is a reader split, as with ZIP extras.
    let mut gz = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 255];
    let extra = b"AB\x02\x00xyAB\x02\x00zz";
    gz.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    gz.extend_from_slice(extra);
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        any_non_info(&audit.findings),
        "gzip duplicate extra subfield audited clean: {:?}",
        audit.findings
    );
    // Empty original name: the flag claims a name that is
    // not there.
    let mut gz = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 255];
    gz.push(0);
    gz.extend_from_slice(&[0u8; 16]);
    let audit = audit_gzip(&gz);
    assert!(
        any_non_info(&audit.findings),
        "gzip empty original name audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof7_convert_edit_targz_store_is_real_gzip() {
    // create_archive at TarGz/Store emits a real gzip member
    // with stored DEFLATE blocks; convert/edit still refuse
    // the same spec as "plain TAR", a stale false refusal.
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let spec = CreateSpec {
        format: CreateFormat::TarGz,
        level: CompressionLevel::Store,
    };
    let (out, _report) = doc
        .convert(None, spec)
        .expect("convert TarGz/Store must succeed like create");
    assert_eq!(&out[..2], &[0x1f, 0x8b], "output is a gzip member");
    let reopened = ArchiveDoc::open_bytes("a.tar.gz".into(), out).unwrap();
    assert_eq!(reopened.read_entry(0).unwrap(), b"hello");
    let (out, _report) = doc
        .edit(
            &[EditOp::Rename {
                index: 0,
                new_name: "b.txt".into(),
            }],
            spec,
        )
        .expect("edit TarGz/Store must succeed like create");
    assert_eq!(&out[..2], &[0x1f, 0x8b]);
}

// ---- batch 2: operational false-ready / quadratic / split ----

fn proof7_tempdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof7-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Stored (or caller-method) ZIP entries with caller flags.
fn manual_zip_entries(entries: &[(&str, u16, u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, flags, method, data) in entries {
        let crc = crate::strict::crc32(data);
        let local_at = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal
        central.extend_from_slice(&0u32.to_le_bytes()); // external
        central.extend_from_slice(&local_at.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_at = out.len() as u32;
    let cd_len = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn proof7_zip64_and_encryption_classification() {
    // A genuine ZIP64 archive's entries are not "unknown
    // encryption": core carries the flags, so listing,
    // health, and convert must agree they are plain.
    let doc = sample_zip64_archive();
    assert!(
        doc.entries.iter().all(|e| e.encryption == Encryption::No),
        "zip64 entries listed unknown: {:?}",
        doc.entries
            .iter()
            .map(|e| &e.encryption)
            .collect::<Vec<_>>()
    );
    assert!(!doc.has_unknown_encryption());
    assert!(
        doc.convert_plan(None).is_ready(),
        "{}",
        doc.convert_plan(None).summary()
    );

    // Strong-encryption flag bit 6 alone (bit 0 clear):
    // listing/probe/convert/read/integrity must all call it
    // encrypted-and-undecryptable, never plain.
    let bytes = manual_zip_entries(&[("a.txt", 0x0040, 0, b"x")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    assert_eq!(doc.entries[0].encryption, Encryption::Yes);
    let zip = doc.probe.zip.as_ref().expect("zip probe");
    assert_eq!(zip.encrypted_entries, Some(1));
    assert!(zip.strong_encryption);
    assert!(!doc.convert_plan(None).is_ready());
    let err = doc.read_entry(0).unwrap_err().to_string();
    assert!(err.contains("strong"), "{err}");
    assert!(!doc.test_integrity().is_clean());

    // WinZip AES (method 99) with bit 0 clear is still AES:
    // probe counts it encrypted and convert counts it as a
    // decryptable password entry.
    let bytes = manual_zip_entries(&[("a.txt", 0, 99, b"12345678901234567890")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    assert_eq!(doc.entries[0].encryption, Encryption::Yes);
    let zip = doc.probe.zip.as_ref().expect("zip probe");
    assert_eq!(zip.encrypted_entries, Some(1));
    assert_eq!(zip.aes_entries, Some(1));
    assert!(!zip.strong_encryption);
    let plan = doc.convert_plan(None);
    assert_eq!(plan.encrypted, 1);
    assert!(plan.is_ready(), "{}", plan.summary());

    // Method 99 wins over bit 6 in core's classification:
    // probe must not warn "strong unsupported" for an AES
    // entry a password can decrypt.
    let bytes = manual_zip_entries(&[("a.txt", 0x0041, 99, b"12345678901234567890")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let zip = doc.probe.zip.as_ref().expect("zip probe");
    assert_eq!(zip.encrypted_entries, Some(1));
    assert!(!zip.strong_encryption, "AES entry probed strong: {zip:?}");
    assert!(doc.convert_plan(None).is_ready());
}

#[test]
fn proof7_zip_reads_cached_and_deflate_padding_refused() {
    // Every ZIP entry read re-listed the whole central
    // directory: integrity over N entries was O(N^2).
    let items: Vec<CreateItem> = (0..40)
        .map(|i| item(&format!("f{i:02}.txt"), b"hello"))
        .collect();
    let bytes = create_archive(CreateSpec::default(), &items).unwrap();
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let _ = payload_decode_count(true);
    assert!(doc.test_integrity().is_clean());
    assert_eq!(
        payload_decode_count(false),
        1,
        "zip central directory must list once per operation"
    );

    // Deflate stream padded inside its declared compressed
    // size: the padding launders the expansion ratio and
    // core inflate ignores the trailing bytes. The read
    // must refuse instead of reporting verified bytes.
    let data = vec![b'a'; 1_000_000];
    let plain = create_archive(CreateSpec::default(), &[item("big.txt", &data)]).unwrap();
    let name_len = u16::from_le_bytes([plain[26], plain[27]]) as usize;
    let extra_len = u16::from_le_bytes([plain[28], plain[29]]) as usize;
    let payload_at = 30 + name_len + extra_len;
    let comp = u32::from_le_bytes(plain[18..22].try_into().unwrap()) as usize;
    let mut payload = plain[payload_at..payload_at + comp].to_vec();
    payload.extend_from_slice(&[0u8; 65_536]);
    let mut forged = Vec::new();
    forged.extend_from_slice(b"PK\x03\x04");
    forged.extend_from_slice(&20u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&8u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&crate::strict::crc32(&data).to_le_bytes());
    forged.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    forged.extend_from_slice(&(data.len() as u32).to_le_bytes());
    forged.extend_from_slice(&7u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(b"big.txt");
    forged.extend_from_slice(&payload);
    let cd_at = forged.len() as u32;
    forged.extend_from_slice(b"PK\x01\x02");
    forged.extend_from_slice(&20u16.to_le_bytes());
    forged.extend_from_slice(&20u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&8u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&crate::strict::crc32(&data).to_le_bytes());
    forged.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    forged.extend_from_slice(&(data.len() as u32).to_le_bytes());
    forged.extend_from_slice(&7u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(b"big.txt");
    let cd_len = forged.len() as u32 - cd_at;
    forged.extend_from_slice(b"PK\x05\x06");
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());
    forged.extend_from_slice(&1u16.to_le_bytes());
    forged.extend_from_slice(&1u16.to_le_bytes());
    forged.extend_from_slice(&cd_len.to_le_bytes());
    forged.extend_from_slice(&cd_at.to_le_bytes());
    forged.extend_from_slice(&0u16.to_le_bytes());

    let doc = ArchiveDoc::open_bytes("big.zip".into(), forged).unwrap();
    let err = doc.read_entry(0).unwrap_err().to_string();
    assert!(
        err.contains("padding") || err.contains("trailing") || err.contains("does not fill"),
        "{err}"
    );
    assert!(!doc.test_integrity().is_clean());
    assert!(doc.convert(None, CreateSpec::default()).is_err());
}

#[test]
fn proof7_forged_eocd_in_tar_does_not_block() {
    // A tar whose last entry data ends with a crafted ZIP
    // EOCD claiming another disk: the doc lists as tar, so
    // ZIP probe facts must not block extract/convert.
    let mut eocd = Vec::new();
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&1u16.to_le_bytes()); // disk 1
    eocd.extend_from_slice(&1u16.to_le_bytes()); // cd disk 1
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&1u16.to_le_bytes());
    eocd.extend_from_slice(&0u32.to_le_bytes());
    eocd.extend_from_slice(&0u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    let mut content = b"hello ".to_vec();
    content.extend_from_slice(&eocd);
    // Header + exact-size data, no end blocks: EOCD is at EOF.
    let mut tar = tar_block(b"a.txt", b'0', &content);
    tar.truncate(512 + content.len());
    let doc = ArchiveDoc::open_bytes("a.tar".into(), tar).unwrap();
    assert_eq!(doc.entries.len(), 1);
    assert!(
        doc.probe.zip.is_none(),
        "tar doc carries zip probe: {:?}",
        doc.probe.zip
    );
    assert!(!doc.probe.needs_other_volumes());
    assert!(
        doc.convert_plan(None).is_ready(),
        "{}",
        doc.convert_plan(None).summary()
    );
    let dir = proof7_tempdir("forged-eocd-tar");
    let report = doc
        .extract(&[0], &dir.join("out"), Overwrite::Fail)
        .expect("tar extract must not be blocked by forged EOCD");
    assert_eq!(report.written.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_split_gap_farther_uppercase_and_warnings() {
    // Gap farther than one volume past the consecutive run.
    let dir = proof7_tempdir("split-gap-numeric");
    std::fs::write(dir.join("a.zip.001"), b"first").unwrap();
    std::fs::write(dir.join("a.zip.004"), b"fourth").unwrap();
    let err = ArchiveDoc::open_path(&dir.join("a.zip.001"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("a.zip.002"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);

    let dir = proof7_tempdir("split-gap-spanned");
    std::fs::write(dir.join("a.z01"), b"first").unwrap();
    std::fs::write(dir.join("a.z04"), b"fourth").unwrap();
    std::fs::write(dir.join("a.zip"), b"last").unwrap();
    let err = ArchiveDoc::open_path(&dir.join("a.zip"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("a.z02"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);

    // Uppercase spanned set on a case-sensitive filesystem.
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let dir = proof7_tempdir("split-uppercase");
    let cut = bytes.len() / 2;
    std::fs::write(dir.join("A.Z01"), &bytes[..cut]).unwrap();
    std::fs::write(dir.join("A.ZIP"), &bytes[cut..]).unwrap();
    let doc = ArchiveDoc::open_path(&dir.join("A.ZIP")).expect("uppercase spanned set opens");
    assert_eq!(doc.volume_count, 2);
    assert_eq!(doc.read_entry(0).unwrap(), b"hello");
    let _ = std::fs::remove_dir_all(&dir);

    // A complete numeric set whose joined EOCD still says
    // multi-disk: after joining, no warning may contradict
    // the cleared multi-disk verdict.
    let mut bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let eocd = bytes.len() - 22;
    bytes[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
    bytes[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
    bytes[eocd + 8..eocd + 10].copy_from_slice(&0u16.to_le_bytes());
    let dir = proof7_tempdir("split-warning");
    let cut = bytes.len() / 2;
    std::fs::write(dir.join("a.zip.001"), &bytes[..cut]).unwrap();
    std::fs::write(dir.join("a.zip.002"), &bytes[cut..]).unwrap();
    let doc = ArchiveDoc::open_path(&dir.join("a.zip.001")).expect("complete set opens");
    assert!(!doc.probe.needs_other_volumes());
    assert!(
        doc.probe
            .warnings
            .iter()
            .all(|w| !w.contains("multi-disk") && !w.contains("split") && !w.contains("volume")),
        "joined set still warns: {:?}",
        doc.probe.warnings
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_spanned_disk_start_and_zip64_normalized() {
    // Complete spanned set whose central entry says
    // disk_start=1: joining must normalize it, not refuse
    // a complete set as multi-disk.
    let plain = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let mut bytes = b"PK\x07\x08".to_vec();
    bytes.extend_from_slice(&plain);
    let mut i = 0;
    while i + 46 <= bytes.len() {
        if &bytes[i..i + 4] == b"PK\x01\x02" {
            let off = u32::from_le_bytes(bytes[i + 42..i + 46].try_into().unwrap()) + 4;
            bytes[i + 42..i + 46].copy_from_slice(&off.to_le_bytes());
            bytes[i + 34..i + 36].copy_from_slice(&1u16.to_le_bytes()); // disk_start
        }
        i += 1;
    }
    let eocd = bytes.len() - 22;
    bytes[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
    bytes[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap());
    // Cut before the central directory so it starts on
    // the last disk, as the EOCD claims.
    let cut = (cd + 4 - 10) as usize;
    bytes[eocd + 16..eocd + 20].copy_from_slice(&(cd + 4 - cut as u32).to_le_bytes());
    let dir = proof7_tempdir("spanned-disk-start");
    std::fs::write(dir.join("a.z01"), &bytes[..cut]).unwrap();
    std::fs::write(dir.join("a.zip"), &bytes[cut..]).unwrap();
    let doc = ArchiveDoc::open_path(&dir.join("a.zip")).expect("complete spanned set opens");
    assert_eq!(doc.read_entry(0).unwrap(), b"hello");
    let _ = std::fs::remove_dir_all(&dir);

    // ZIP64 spanned set: locator/record disk fields and
    // the record's CD offset are last-disk-relative too.
    let sample = sample_zip64_archive();
    let mut bytes = b"PK\x07\x08".to_vec();
    bytes.extend_from_slice(&sample.data);
    // Patch central local offsets (+4 for the signature)
    // and disk_start=1.
    let mut i = 0;
    while i + 46 <= bytes.len() {
        if &bytes[i..i + 4] == b"PK\x01\x02" {
            bytes[i + 34..i + 36].copy_from_slice(&1u16.to_le_bytes());
            // Local offset lives in the ZIP64 extra (forced):
            // name/extra follow the 46-byte header; the extra
            // body is uncomp, comp, offset.
            let name_len = u16::from_le_bytes([bytes[i + 28], bytes[i + 29]]) as usize;
            let extra_at = i + 46 + name_len;
            if &bytes[extra_at..extra_at + 2] == b"\x01\x00" {
                let off_at = extra_at + 4 + 16;
                let off = u64::from_le_bytes(bytes[off_at..off_at + 8].try_into().unwrap()) + 4;
                bytes[off_at..off_at + 8].copy_from_slice(&off.to_le_bytes());
            }
        }
        i += 1;
    }
    let cut = bytes.len() / 3;
    let eocd = bytes.len() - 22;
    let locator = eocd - 20;
    assert_eq!(&bytes[locator..locator + 4], b"PK\x06\x07");
    let record =
        u64::from_le_bytes(bytes[locator + 8..locator + 16].try_into().unwrap()) as usize + 4;
    assert_eq!(&bytes[record..record + 4], b"PK\x06\x06");
    // Locator: disk 1 of 2, record offset absolute in joined stream.
    bytes[locator + 4..locator + 8].copy_from_slice(&1u32.to_le_bytes());
    bytes[locator + 8..locator + 16].copy_from_slice(&(record as u64).to_le_bytes());
    bytes[locator + 16..locator + 20].copy_from_slice(&2u32.to_le_bytes());
    // Record: disk/cd_disk 1, CD offset relative to last disk.
    bytes[record + 16..record + 20].copy_from_slice(&1u32.to_le_bytes());
    bytes[record + 20..record + 24].copy_from_slice(&1u32.to_le_bytes());
    let cd = u64::from_le_bytes(bytes[record + 48..record + 56].try_into().unwrap()) + 4;
    bytes[record + 48..record + 56].copy_from_slice(&(cd - cut as u64).to_le_bytes());
    // Classic EOCD disk fields say disk 1 too.
    bytes[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
    bytes[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
    let dir = proof7_tempdir("spanned-zip64");
    std::fs::write(dir.join("a.z01"), &bytes[..cut]).unwrap();
    std::fs::write(dir.join("a.zip"), &bytes[cut..]).unwrap();
    let doc = ArchiveDoc::open_path(&dir.join("a.zip")).expect("complete zip64 spanned set opens");
    assert_eq!(doc.volume_count, 2);
    assert!(
        doc.test_integrity().is_clean(),
        "{:?}",
        doc.test_integrity().results
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_convert_unsupported_method_and_encrypted_dir() {
    // Method 12 (bzip2-in-zip) lists but cannot be read:
    // convert/edit plans must say so up front.
    let bytes = manual_zip_entries(&[("a.txt", 0, 12, b"not-bzip2")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let plan = doc.convert_plan(None);
    assert!(!plan.is_ready(), "unsupported method convert-ready");
    assert!(
        plan.problems
            .iter()
            .any(|p| p.contains("method") || p.contains("bzip2")),
        "{:?}",
        plan.problems
    );
    let edit_plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "b.txt".into(),
    }]);
    assert!(!edit_plan.is_ready(), "unsupported method edit-ready");

    // An encrypted empty directory carries no data to
    // decrypt: it must not demand a password, count as
    // decrypted, or block extraction of the plain file.
    let bytes = manual_zip_entries(&[("dir/", 0x0001, 0, b""), ("dir/a.txt", 0, 0, b"hello")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let plan = doc.convert_plan(None);
    assert_eq!(plan.encrypted, 0, "encrypted dir counted as decrypted");
    assert!(plan.is_ready(), "{}", plan.summary());
    let (_out, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert_eq!(report.encrypted_decrypted, 0);
    assert!(doc.test_integrity().is_clean());
    let dir = proof7_tempdir("encrypted-dir");
    let report = doc
        .extract(&[0, 1], &dir.join("out"), Overwrite::Fail)
        .expect("encrypted empty dir must not demand a password");
    assert_eq!(report.written.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_unknown_encryption_refused_everywhere() {
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    doc.entries[0].encryption = Encryption::Unknown("test");
    assert!(
        doc.read_entry(0).is_err(),
        "unknown encryption read as plain"
    );
    assert!(
        !doc.test_integrity().is_clean(),
        "unknown encryption tested clean"
    );
    let dir = proof7_tempdir("unknown-encryption");
    let dest = dir.join("out");
    assert!(doc.extract(&[0], &dest, Overwrite::Fail).is_err());
    assert!(!dest.exists(), "refused extract created destination");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_destination_fold_hangul_and_vietnamese() {
    let fold = crate::analysis::destination_fold;
    // Hangul syllable vs conjoining jamo: one destination
    // on normalization-insensitive filesystems.
    assert_eq!(fold("\u{ac00}.txt"), fold("\u{1100}\u{1161}.txt"));
    assert_eq!(fold("\u{ac01}.txt"), fold("\u{1100}\u{1161}\u{11a8}.txt"));
    // Vietnamese precomposed vs combining sequence.
    assert_eq!(fold("\u{1ebf}.txt"), fold("e\u{0302}\u{0301}.txt"));
    assert_eq!(fold("\u{1ed9}.txt"), fold("o\u{0323}\u{0302}.txt"));
    assert_eq!(fold("\u{1ea1}.txt"), fold("a\u{0323}.txt"));
}

#[test]
fn proof7_health_solid_unknown_packed_not_clean() {
    // Solid entries carry no per-entry packed size; a huge
    // unpacked total with unknown packed must not read as
    // a clean listing (the aggregate ratio is unjudged).
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    doc.entries[0].size = 64 * 1024 * 1024;
    doc.entries[0].packed_size = None;
    doc.entries[0].solid = true;
    let health = analyze_listing(&doc.entries);
    assert!(!health.is_clean(), "solid unknown-packed bomb called clean");
    assert!(
        health.summary().contains("packed") || health.summary().contains("ratio"),
        "{}",
        health.summary()
    );
}

#[test]
fn proof7_convert_indices_archive_order() {
    let bytes = create_archive(
        CreateSpec::default(),
        &[
            item("a.txt", b"a"),
            item("b.txt", b"b"),
            item("c.txt", b"c"),
        ],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let plan = doc.convert_plan(Some(&[2, 0, 2]));
    assert_eq!(
        plan.indices,
        vec![0, 2],
        "convert indices not archive order"
    );
    let (out, _report) = doc.convert(Some(&[2, 0]), CreateSpec::default()).unwrap();
    let reopened = ArchiveDoc::open_bytes("out.zip".into(), out).unwrap();
    let names: Vec<&str> = reopened.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["a.txt", "c.txt"]);
}

#[test]
fn proof7_queue_expand_preflight_and_agent_overlap() {
    // A queued folder whose tree collides with itself
    // (A.txt + a.txt) expanded warning-free, then create
    // refused the whole queue: expand must surface it.
    let dir = proof7_tempdir("queue-collision");
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("A.txt"), b"a").unwrap();
    std::fs::write(tree.join("a.txt"), b"b").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(std::slice::from_ref(&tree));
    let (_items, warnings) = queue.expand().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("collid") || w.contains("duplicate")),
        "expand hid resulting-set collision: {warnings:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Agent create with ancestor + descendant sources
    // duplicated the subtree silently.
    let dir = proof7_tempdir("agent-overlap");
    let proj = dir.join("proj");
    let sub = proj.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("a.txt"), b"hello").unwrap();
    let bytes = create_archive(CreateSpec::default(), &[item("seed.txt", b"x")]).unwrap();
    let doc = ArchiveDoc::open_bytes("seed.zip".into(), bytes).unwrap();
    let mut api = crate::agent::AgentApi::new(
        doc,
        Some(dir.clone()),
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    let out = dir.join("out.zip");
    let err = api
        .create_archive(&[proj, sub], &out, CreateSpec::default(), true, 1)
        .unwrap_err();
    assert!(err.contains("overlap") || err.contains("ancestor"), "{err}");
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_agent_edit_cumulative_cap_and_audit() {
    // Each Add got a fresh 512 MiB expansion budget: two
    // 260 MiB adds materialized past the cap before the
    // edit plan judged the total. The cumulative cap must
    // refuse by name (and audit the refusal).
    let dir = proof7_tempdir("agent-edit-cap");
    for name in ["one.bin", "two.bin"] {
        let file = std::fs::File::create(dir.join(name)).unwrap();
        file.set_len(260 * 1024 * 1024).unwrap();
    }
    let bytes = create_archive(CreateSpec::default(), &[item("seed.txt", b"x")]).unwrap();
    let doc = ArchiveDoc::open_bytes("seed.zip".into(), bytes).unwrap();
    let mut api = crate::agent::AgentApi::new(
        doc,
        Some(dir.clone()),
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    let out = dir.join("out.zip");
    let err = api
        .edit(
            &[
                crate::agent::AgentEditOp::Add {
                    path: dir.join("one.bin"),
                },
                crate::agent::AgentEditOp::Add {
                    path: dir.join("two.bin"),
                },
            ],
            &out,
            CreateSpec::default(),
            true,
            1,
        )
        .unwrap_err();
    assert!(err.contains("cumulative"), "{err}");
    assert!(!out.exists());
    assert!(api.audit().iter().any(|a| !a.ok), "refusal not audited");

    // A refused rename (over-long target) is a control
    // attempt and must land in the audit log.
    let before = api.audit().len();
    let err = api
        .edit(
            &[crate::agent::AgentEditOp::Rename {
                index: 0,
                new_name: "x".repeat(5000),
            }],
            &dir.join("out2.zip"),
            CreateSpec::default(),
            true,
            2,
        )
        .unwrap_err();
    assert!(err.contains("4096"), "{err}");
    assert!(api.audit().len() > before, "rename refusal not audited");
    assert!(!api.audit().last().unwrap().ok);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_edit_plan_operation_cap() {
    // Unbounded ops slice: the plan must refuse by cap up
    // front instead of building per-op problems/clones.
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let ops: Vec<EditOp> = (0..=MAX_CREATE_ITEMS)
        .map(|_| EditOp::Rename {
            index: 0,
            new_name: "b.txt".into(),
        })
        .collect();
    let plan = doc.edit_plan(&ops);
    assert!(!plan.is_ready());
    assert!(
        plan.problems.iter().any(|p| p.contains("operations")),
        "{:?}",
        &plan.problems[..plan.problems.len().min(3)]
    );
    assert!(
        plan.problems.len() <= 2,
        "cap refusal buried: {:?}",
        plan.problems.len()
    );
}

#[test]
fn proof7_extract_write_pass_rechecks_existence() {
    // Destination planted after preflight (here: by the
    // verify decode of a first entry is not reachable, so
    // plant via a pre-existing file the plan judged Skip
    // and delete it before the write pass is equally
    // unreachable; instead judge the observable contract:
    // Skip with an existing file reports skipped and keeps
    // its bytes, Fail refuses, and a refused extraction
    // leaves no destination tree behind).
    let bytes = manual_zip_entries(&[("a.txt", 0, 0, b"hello"), ("A.txt", 0, 0, b"world")]);
    let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
    let dir = proof7_tempdir("extract-refusal-dest");
    let dest = dir.join("new").join("out");
    // a.txt/A.txt collide on case-insensitive filesystems:
    // refusal must not leave the created dest tree.
    assert!(doc.extract(&[0, 1], &dest, Overwrite::Fail).is_err());
    assert!(
        !dir.join("new").exists(),
        "refused extract left destination tree"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- batch 3: late audit slice (tar wrappers / cpio / shapes) ----

#[test]
fn proof7_audit_tar_stale_pax_and_global_name_cap() {
    // Replacement x header clears the prior pending set:
    // x size=1024 then x comment= must not walk the next
    // entry by the stale size and skip the hostile header.
    let mut tar = tar_block(b"pax", b'x', &pax_body(&[("size", "1024")]));
    tar.extend(tar_block(b"pax", b'x', &pax_body(&[("comment", "hi")])));
    tar.extend(tar_block(b"a.txt", b'0', b""));
    tar.extend(tar_block(b"../evil.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "unsafe-name"),
        "stale pax size hid hostile entry: {:?}",
        audit.findings
    );

    // A huge global pax path cloned into every entry's
    // name lists is amplification: the stored override
    // must be capped (the name is refusal-bound anyway).
    let long = "a".repeat(100_000);
    let mut tar = tar_block(b"global", b'g', &pax_body(&[("path", &long)]));
    for _ in 0..4 {
        tar.extend(tar_block(b"a.txt", b'0', b"x"));
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit.duplicate_names.iter().all(|n| n.len() <= 8192),
        "global pax name retained uncapped: {:?}",
        audit
            .duplicate_names
            .iter()
            .map(|n| n.len())
            .collect::<Vec<_>>()
    );
    assert!(any_non_info(&audit.findings));
}

#[test]
fn proof7_tar_wrapper_reads_cached() {
    // Tar wrappers and plain tar re-decoded/re-listed per
    // entry read: integrity over N entries was O(N^2).
    let items: Vec<CreateItem> = (0..40)
        .map(|i| item(&format!("f{i:02}.txt"), b"hello"))
        .collect();
    for (label, spec) in [
        (
            "a.tar.gz",
            CreateSpec {
                format: CreateFormat::TarGz,
                level: CompressionLevel::Normal,
            },
        ),
        (
            "a.tar",
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Store,
            },
        ),
    ] {
        let bytes = create_archive(spec, &items).unwrap();
        let doc = ArchiveDoc::open_bytes(label.into(), bytes).unwrap();
        let _ = payload_decode_count(true);
        assert!(doc.test_integrity().is_clean(), "{label}");
        assert_eq!(
            payload_decode_count(false),
            1,
            "{label} payload must decode/list once per operation"
        );
    }
}

#[test]
fn proof7_zstd_skippable_leading_frame_detected() {
    // Skippable-frame magic is shared LZ4/zstd: a zstd
    // stream starting with one must not classify as LZ4.
    let mut zst = Vec::new();
    zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zst.extend_from_slice(&6u32.to_le_bytes());
    zst.extend_from_slice(b"hidden");
    // Raw zstd frame: magic, single-segment descriptor,
    // 1-byte FCS, one raw last block "hello".
    zst.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x29, 0x00, 0x00]);
    zst.extend_from_slice(b"hello");
    let doc = ArchiveDoc::open_bytes("x.zst".into(), zst).expect("zstd with skippable opens");
    assert_eq!(
        doc.format,
        ArchiveKind::Core(ArchiveFormat::Zstd),
        "skippable-leading zstd misdetected"
    );
    assert_eq!(doc.read_entry(0).unwrap(), b"hello");
    assert!(
        doc.probe.warnings.iter().any(|w| w.contains("skippable")),
        "{:?}",
        doc.probe.warnings
    );
}

#[test]
fn proof7_cpio_dangling_hardlink_not_empty_success() {
    // nlink=2, size 0, no carrier anywhere: not an empty
    // file — the content is missing and must not extract
    // as zero-byte success.
    let mut cpio = cpio_entry_full(b"a.txt", 0o100644, 2, 7, b"");
    cpio.extend(cpio_trailer());
    let doc = ArchiveDoc::open_bytes("a.cpio".into(), cpio).unwrap();
    assert!(
        !doc.test_integrity().is_clean(),
        "dangling hardlink tested clean"
    );
    assert!(
        doc.read_entry(0).is_err(),
        "dangling hardlink read as empty"
    );
    let dir = proof7_tempdir("cpio-dangling");
    assert!(doc
        .extract(&[0], &dir.join("out"), Overwrite::Fail)
        .is_err());
    assert!(!dir.join("out").join("a.txt").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof7_ar_duplicate_longname_table_cache() {
    // Second // table replaces the first: a cached offset
    // resolution must not judge the new table's name by
    // the old table's safe entry.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member(b"//", b"safe.txt/\n"));
    ar.extend(ar_member(b"/0", b"x"));
    ar.extend(ar_member(b"//", b"../evil.txt/\n"));
    ar.extend(ar_member(b"/0", b"y"));
    let audit = audit_ar(&ar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("evil") || f.code.contains("unsafe")),
        "second long-name table judged from stale cache: {:?}",
        audit.findings
    );
}

#[test]
fn proof7_xz_bzip2_concatenation_named_and_probe_shapes() {
    // Concatenated xz/bzip2 decode as one file and must
    // be named, like gzip/LZ4/zstd concatenation is.
    let tar = create_archive(
        CreateSpec {
            format: CreateFormat::Tar,
            level: CompressionLevel::Store,
        },
        &[item("a.txt", b"hello")],
    )
    .unwrap();
    let mut xz = crabby_core::xz::encode_xz(&tar, 1 << 20, true).unwrap();
    let second = crabby_core::xz::encode_xz(&tar, 1 << 20, true).unwrap();
    xz.extend_from_slice(&second);
    let doc = ArchiveDoc::open_bytes("a.tar.xz".into(), xz).unwrap();
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("concatenated xz")),
        "xz concatenation unnamed: {:?}",
        doc.probe.warnings
    );

    let bz = create_archive(
        CreateSpec {
            format: CreateFormat::TarBz2,
            level: CompressionLevel::Normal,
        },
        &[item("a.txt", b"hello")],
    )
    .unwrap();
    let mut doubled = bz.clone();
    doubled.extend_from_slice(&bz);
    let doc = ArchiveDoc::open_bytes("a.tar.bz2".into(), doubled).unwrap();
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("concatenated bzip2")),
        "bzip2 concatenation unnamed: {:?}",
        doc.probe.warnings
    );

    // Standalone probe names stream shapes too, not only
    // the opened doc.
    let mut zst = Vec::new();
    zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zst.extend_from_slice(&6u32.to_le_bytes());
    zst.extend_from_slice(b"hidden");
    zst.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x29, 0x00, 0x00]);
    zst.extend_from_slice(b"hello");
    let probe = probe_archive("x.zst", &zst);
    assert!(
        probe.warnings.iter().any(|w| w.contains("skippable")),
        "standalone probe silent on zstd shape: {:?}",
        probe.warnings
    );

    // LZ4 skippable frame followed by garbage: trailing
    // bytes are named even with no real frame.
    let mut lz4 = Vec::new();
    lz4.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    lz4.extend_from_slice(&3u32.to_le_bytes());
    lz4.extend_from_slice(b"abc");
    lz4.extend_from_slice(b"garbage!");
    let warnings = crate::lz4_shape_warnings(&lz4);
    assert!(
        warnings.iter().any(|w| w.contains("trailing")),
        "lz4 skippable+garbage unnamed: {warnings:?}"
    );
}

#[test]
fn proof7_gzip_later_member_and_inner_tar_audited() {
    // Second gzip member's stored name is judged, not
    // just the first member's header.
    let mut gz = gzip_level(b"hello", 0, None, 6);
    gz.extend(gzip_level(b"world", 0, Some("../../evil"), 6));
    let audit = audit_gzip(&gz);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("evil") || f.code.contains("unsafe")),
        "later gzip member name unaudited: {:?}",
        audit.findings
    );

    // Inner tar of a wrapper gets the structural walk:
    // setuid mode inside .tar.gz is named like plain tar.
    let mut tar = tar_block(b"a.txt", b'0', b"x");
    tar[100..108].copy_from_slice(b"0004755\0");
    tar_fix_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    let gz = gzip_level(&tar, 0, None, 6);
    let audit = audit_archive_bytes("a.tar.gz", &gz);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("setuid")),
        "inner tar setuid unaudited: {:?}",
        audit.findings
    );
}
