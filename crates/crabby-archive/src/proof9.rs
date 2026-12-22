//! Proof/depth round 9: hostile/false-ready shapes rounds
//! 1-8 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-9 commit/report.

use super::*;
use crate::strict::{audit_ar, audit_cpio, audit_gzip, audit_tar, audit_zip};

fn item(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}

fn dir_item(name: &str) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: Vec::new(),
        is_dir: true,
        modified_unix: None,
    }
}

fn has_code(findings: &[Finding], needle: &str) -> bool {
    findings.iter().any(|f| f.code.contains(needle))
}

fn any_non_info(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
}

fn tempdir9(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof9-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn doc_of(items: &[CreateItem]) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), items).unwrap();
    ArchiveDoc::open_bytes("proof9.zip".into(), bytes).unwrap()
}

fn forged_entry(index: usize, name: &str, size: u64) -> EntryView {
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

/// One stored ZIP entry with caller-shaped local/central
/// extras, flags, method and declared sizes.
#[allow(clippy::too_many_arguments)]
fn manual_zip9(
    name: &str,
    flags: u16,
    method: u16,
    crc: u32,
    comp: u32,
    uncomp: u32,
    local_extra: &[u8],
    central_extra: &[u8],
    payload: &[u8],
    local_offset_override: Option<u32>,
    comment: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes()); // 1980-01-01
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp.to_le_bytes());
    out.extend_from_slice(&uncomp.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(local_extra);
    out.extend_from_slice(payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp.to_le_bytes());
    out.extend_from_slice(&uncomp.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&local_offset_override.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(central_extra);
    let cd_len = out.len() as u32 - cd_at;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn extra9(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn tar_block9(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
    tar_block_mode9(name, typeflag, 0o644, data)
}

fn tar_block_mode9(name: &[u8], typeflag: u8, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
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

fn pax_body9(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in records {
        let mut len = k.len() + v.len() + 3;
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

fn cpio_entry9(name: &[u8], mode: u32, nlink: u32, ino: u32, data: &[u8]) -> Vec<u8> {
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

fn cpio_trailer9() -> Vec<u8> {
    cpio_entry9(b"TRAILER!!!", 0, 1, 0, b"")
}

/// odc entry with caller-shaped ino/dev/uid/gid/nlink/rdev.
#[allow(clippy::too_many_arguments)]
fn odc_entry9(
    name: &[u8],
    ino: u32,
    dev: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    rdev: u32,
    data: &[u8],
) -> Vec<u8> {
    let header = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        dev,
        ino,
        mode,
        uid,
        gid,
        nlink,
        rdev,
        1_700_000_000u64,
        name.len() + 1,
        data.len()
    );
    assert_eq!(header.len(), 76);
    let mut out = header.into_bytes();
    out.extend_from_slice(name);
    out.push(0);
    out.extend_from_slice(data);
    out
}

fn odc_simple9(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
    odc_entry9(name, 1, 1, mode, 0, 0, 1, 0, data)
}

fn ar_member9(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut header = [b' '; 60];
    header[..name.len()].copy_from_slice(name);
    let fields = format!(
        "{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        1_700_000_000u64,
        0,
        0,
        "100644",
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

fn gzip_member9(extra: &[u8], name: Option<&[u8]>, comment: Option<&[u8]>) -> Vec<u8> {
    let mut flags = 0u8;
    if !extra.is_empty() {
        flags |= 0x04;
    }
    if name.is_some() {
        flags |= 0x08;
    }
    if comment.is_some() {
        flags |= 0x10;
    }
    let mut out = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];
    if !extra.is_empty() {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    if let Some(name) = name {
        out.extend_from_slice(name);
        out.push(0);
    }
    if let Some(comment) = comment {
        out.extend_from_slice(comment);
        out.push(0);
    }
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

// ---------- batch A: strict audit / probe parity ----------

#[test]
fn proof9_zip64_locator_decoy_record_not_repaired() {
    // A locator pointing at 999999 with a well-formed record
    // merely adjacent: locator-honouring readers fail, so
    // probe/audit must not silently substitute the decoy.
    let zip = manual_zip9(
        "a.txt",
        0,
        0,
        crate::strict::crc32(b"x"),
        1,
        1,
        &[],
        &[],
        b"x",
        None,
        &[],
    );
    // Split off the classic EOCD, insert record + locator.
    let eocd_at = zip.len() - 22;
    let cd_len = u32::from_le_bytes(zip[eocd_at + 12..eocd_at + 16].try_into().unwrap());
    let cd_at = u32::from_le_bytes(zip[eocd_at + 16..eocd_at + 20].try_into().unwrap());
    let mut forged = zip[..eocd_at].to_vec();
    forged.extend_from_slice(b"PK\x06\x06");
    forged.extend_from_slice(&44u64.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&45u16.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&1u64.to_le_bytes());
    forged.extend_from_slice(&1u64.to_le_bytes());
    forged.extend_from_slice(&(cd_len as u64).to_le_bytes());
    forged.extend_from_slice(&(cd_at as u64).to_le_bytes());
    forged.extend_from_slice(b"PK\x06\x07");
    forged.extend_from_slice(&0u32.to_le_bytes()); // disk with record
    forged.extend_from_slice(&999_999u64.to_le_bytes()); // bogus offset
    forged.extend_from_slice(&1u32.to_le_bytes()); // total disks
    forged.extend_from_slice(&zip[eocd_at..]);
    let probe = crate::probe::probe_archive("a.zip", &forged);
    let z = probe.zip.expect("zip probe");
    assert!(
        z.directory_disagreement,
        "decoy ZIP64 record repaired a bogus locator offset"
    );
    assert_eq!(
        z.encrypted_entries, None,
        "encryption claimed known from a decoy record"
    );
    let audit = audit_zip(&forged);
    assert!(
        any_non_info(&audit.findings),
        "bogus locator offset audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof9_cpio_odc_hardlink_aggregate_and_fields() {
    // odc hardlink group: one carrier with data, the rest
    // size 0. Resolved extraction writes the payload per
    // member; the audit aggregate must judge resolved bytes.
    // 40 members x 1 MiB resolved from 1 MiB stored.
    let payload = vec![b'x'; 1024 * 1024];
    let mut cpio = odc_entry9(b"f00", 7, 3, 0o100644, 0, 0, 40, 0, &payload);
    for i in 1..40 {
        cpio.extend(odc_entry9(
            format!("f{i:02}").as_bytes(),
            7,
            3,
            0o100644,
            0,
            0,
            40,
            0,
            b"",
        ));
    }
    cpio.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        has_code(&audit.findings, "hardlink") || has_code(&audit.findings, "aggregate"),
        "odc hardlink resolved bytes unjudged: {:?}",
        audit.findings
    );
    // Garbage numeric fields (uid past the 6-digit octal
    // field's sane range is impossible; use non-octal digits
    // via a patched header) and folder-shaped / non-UTF-8
    // names get the newc treatment in odc too.
    let mut bad = odc_simple9(b"a.txt", 0o100644, b"x");
    bad[6 + 18..6 + 24].copy_from_slice(b"999999"); // uid field
    bad.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&bad).findings),
        "odc non-octal uid audited clean"
    );
    let mut folder = odc_simple9(b"a/", 0o100644, b"x");
    folder.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&folder).findings),
        "odc folder-shaped regular file audited clean"
    );
    let mut nonutf = odc_simple9(b"\xff\xfe.txt", 0o100644, b"x");
    nonutf.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&nonutf).findings),
        "odc non-UTF-8 name audited clean"
    );
}

#[test]
fn proof9_tar_sparse_chunk_validation() {
    // 0.0 offset/numbytes chunk running past the realsize.
    let mut tar = tar_block9(
        b"pax",
        b'x',
        &pax_body9(&[
            ("path", "s"),
            ("GNU.sparse.size", "100"),
            ("GNU.sparse.offset", "90"),
            ("GNU.sparse.numbytes", "50"),
        ]),
    );
    tar.extend(tar_block9(b"s", b'0', &[b'x'; 50]));
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        has_code(&audit_tar(&tar).findings, "sparse"),
        "sparse chunk past realsize audited clean: {:?}",
        audit_tar(&tar).findings
    );
    // 0.1 map with overlapping chunks.
    let mut tar = tar_block9(
        b"pax",
        b'x',
        &pax_body9(&[
            ("path", "s"),
            ("GNU.sparse.major", "0"),
            ("GNU.sparse.minor", "1"),
            ("GNU.sparse.name", "s"),
            ("GNU.sparse.realsize", "100"),
            ("GNU.sparse.map", "0,10,0,10"),
        ]),
    );
    tar.extend(tar_block9(b"s", b'0', &[b'x'; 10]));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("sparse") && f.severity == Severity::Refusal),
        "overlapping sparse map not refused: {:?}",
        audit.findings
    );
    // Unpaired repeated offset/numbytes records.
    let mut tar = tar_block9(
        b"pax",
        b'x',
        &pax_body9(&[
            ("path", "s"),
            ("GNU.sparse.size", "100"),
            ("GNU.sparse.offset", "0"),
            ("GNU.sparse.offset", "10"),
            ("GNU.sparse.offset", "20"),
            ("GNU.sparse.numbytes", "10"),
        ]),
    );
    tar.extend(tar_block9(b"s", b'0', &[b'x'; 10]));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("sparse") && f.severity == Severity::Refusal),
        "unpaired sparse offset/numbytes not refused: {:?}",
        audit.findings
    );
}

#[test]
fn proof9_gzip_extra_flood_not_quadratic() {
    // 16k distinct 4-byte extra subfields: duplicate judging
    // must be set membership, not a linear scan per subfield.
    let mut extra = Vec::new();
    for i in 0..16_000u16 {
        extra.extend_from_slice(&i.to_le_bytes());
        extra.extend_from_slice(&0u16.to_le_bytes());
    }
    let gz = gzip_member9(&extra, None, None);
    let start = std::time::Instant::now();
    for _ in 0..20 {
        let audit = audit_gzip(&gz);
        assert!(!has_code(&audit.findings, "duplicate-extra"));
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "gzip extra duplicate judging quadratic: {:?}",
        start.elapsed()
    );
}

#[test]
fn proof9_tar_global_pax_dangling_hostile() {
    // A global pax header no entry consumes: its hostile
    // path/link/size overrides must not audit clean.
    let mut tar = tar_block9(
        b"global",
        b'g',
        &pax_body9(&[
            ("path", "../evil"),
            ("linkpath", "/etc/passwd"),
            ("size", "99999999999"),
            ("GNU.sparse.realsize", "99999999999"),
        ]),
    );
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        any_non_info(&audit.findings),
        "dangling hostile global pax audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof9_probe_forged_eocd_in_tar_not_clean_zip() {
    // Tar entry data ending exactly at EOF with a forged
    // empty EOCD, no end-of-archive blocks: probe must not
    // report a clean empty ZIP and suppress the tar verdict.
    let mut payload = vec![b'x'; 100];
    payload.extend_from_slice(b"PK\x05\x06");
    payload.extend_from_slice(&[0u8; 18]);
    let tar = tar_block9(b"a.bin", b'0', &payload);
    // Trim the data-block padding so the EOCD ends at EOF:
    // header 512 + payload, no end marker.
    let tar = &tar[..512 + payload.len()];
    let probe = crate::probe::probe_archive("a.tar", tar);
    assert!(
        probe.tar.is_some() || !probe.warnings.is_empty() || !probe.notable_summary().is_empty(),
        "truncated tar with forged EOCD probed clean: zip={:?} summary={:?}",
        probe.zip.is_some(),
        probe.notable_summary()
    );
    if let Some(z) = &probe.zip {
        assert!(
            z.directory_disagreement || z.encrypted_entries.is_none(),
            "forged EOCD lent a clean ZIP verdict"
        );
    }
}

#[test]
fn proof9_zip_central_local_extra_disagreement() {
    // Central UT mtime 0 vs local UT mtime u32::MAX: each is
    // shape-valid alone; readers split on the timestamp.
    let central = extra9(0x5455, &[1, 0, 0, 0, 0]);
    let local = extra9(0x5455, &[1, 0xff, 0xff, 0xff, 0xff]);
    let zip = manual_zip9(
        "a.txt",
        0,
        0,
        crate::strict::crc32(b"x"),
        1,
        1,
        &local,
        &central,
        b"x",
        None,
        &[],
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "central/local UT disagreement audited clean: {:?}",
        audit_zip(&zip).findings
    );
    // Duplicate ASi Unix (0x756e) extras with conflicting
    // bodies, and a malformed UID/GID extra (0x7855).
    let mut central = extra9(0x756e, &[0x01, 0x02, 0x03, 0x04]);
    central.extend(extra9(0x756e, &[0x05, 0x06, 0x07, 0x08]));
    let zip = manual_zip9(
        "a.txt",
        0,
        0,
        crate::strict::crc32(b"x"),
        1,
        1,
        &[],
        &central,
        b"x",
        None,
        &[],
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "duplicate ASi Unix extras audited clean"
    );
    let central = extra9(0x7855, &[0x01]); // truncated uid/gid body
    let zip = manual_zip9(
        "a.txt",
        0,
        0,
        crate::strict::crc32(b"x"),
        1,
        1,
        &[],
        &central,
        b"x",
        None,
        &[],
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "malformed 0x7855 body audited clean"
    );
}

#[test]
fn proof9_ar_blank_numeric_longname_and_symdef() {
    // Blank size field coerced to 0 walks into the next
    // member as if the header were well-formed.
    let mut ar = b"!<arch>\n".to_vec();
    let mut member = ar_member9(b"a.o/", b"");
    member[48..58].copy_from_slice(b"          "); // blank size
    ar.extend(member);
    ar.extend(ar_member9(b"b.o/", b"x"));
    assert!(
        any_non_info(&audit_ar(&ar).findings),
        "ar blank size audited clean: {:?}",
        audit_ar(&ar).findings
    );
    // GNU long-name table entry without the terminating '/'.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member9(b"//", b"safe.txt\n"));
    ar.extend(ar_member9(b"/0", b"x"));
    assert!(
        any_non_info(&audit_ar(&ar).findings),
        "ar longname without slash audited clean"
    );
    // BSD symbol table with garbage offsets is not a regular
    // member to wave through.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member9(b"__.SYMDEF", &[0xff; 32]));
    ar.extend(ar_member9(b"a.o/", b"x"));
    assert!(
        has_code(&audit_ar(&ar).findings, "symbol"),
        "BSD SYMDEF garbage audited clean: {:?}",
        audit_ar(&ar).findings
    );
    // Both GNU and SYM64 symbol tables: duplicate-table
    // judging must not treat them as unrelated.
    let mut table = Vec::new();
    table.extend_from_slice(&1u32.to_be_bytes());
    table.extend_from_slice(&8u32.to_be_bytes());
    table.extend_from_slice(b"foo\0");
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member9(b"/", &table));
    let mut table64 = Vec::new();
    table64.extend_from_slice(&1u64.to_be_bytes());
    table64.extend_from_slice(&8u64.to_be_bytes());
    table64.extend_from_slice(b"foo\0");
    ar.extend(ar_member9(b"/SYM64/", &table64));
    ar.extend(ar_member9(b"a.o/", b"x"));
    assert!(
        any_non_info(&audit_ar(&ar).findings),
        "dual ar symbol tables audited clean: {:?}",
        audit_ar(&ar).findings
    );
}

#[test]
fn proof9_probe_needs_other_volumes_and_summary() {
    // First volume of a split set still needs the others.
    let zip = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let probe = crate::probe::probe_archive("a.zip.001", &zip);
    assert!(
        probe.needs_other_volumes(),
        "first split volume claimed self-contained"
    );
    // Malformed pax and ZIP disagreement must reach the
    // one-line summary, not just the struct fields.
    let mut tar = tar_block9(b"pax", b'x', b"garbage-not-pax");
    tar.extend(tar_block9(b"a.txt", b'0', b"hi"));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = crate::probe::probe_archive("a.tar", &tar);
    assert!(
        probe.notable_summary().contains("pax"),
        "malformed pax missing from summary: {:?}",
        probe.notable_summary()
    );
}

#[test]
fn proof9_cpio_mixed_concatenation_walked() {
    // newc segment then odc segment carrying a traversal
    // name (initramfs concatenation shape), and the reverse.
    let mut cpio = cpio_entry9(b"a.txt", 0o100644, 1, 1, b"x");
    cpio.extend(cpio_trailer9());
    cpio.extend(odc_simple9(b"../evil.txt", 0o100644, b"x"));
    cpio.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "mixed cpio second segment unjudged: {:?}",
        audit.findings
    );
    let mut cpio = odc_simple9(b"a.txt", 0o100644, b"x");
    cpio.extend(odc_simple9(b"TRAILER!!!", 0, b""));
    cpio.extend(cpio_entry9(b"../evil.txt", 0o100644, 1, 1, b"x"));
    cpio.extend(cpio_trailer9());
    let audit = audit_cpio(&cpio);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "mixed cpio (odc first) second segment unjudged: {:?}",
        audit.findings
    );
}

#[test]
fn proof9_gzip_bidi_comment_and_header_len() {
    // Bidi format control in the comment: ZIP comments are
    // judged for this; gzip must agree.
    let comment = "ok\u{202e}txt.exe".as_bytes();
    let gz = gzip_member9(&[], None, Some(comment));
    assert!(
        any_non_info(&audit_gzip(&gz).findings),
        "gzip bidi comment audited clean: {:?}",
        audit_gzip(&gz).findings
    );
    // Over-long FNAME: header_len must not point inside the
    // name field (a coerced parse position).
    let long_name = vec![b'a'; 5000];
    let gz = gzip_member9(&[], Some(&long_name), Some(b"note"));
    let audit = audit_gzip(&gz);
    assert!(any_non_info(&audit.findings));
    if let Some(header_len) = audit.header_len {
        assert!(
            header_len >= 10 + 5000 + 1,
            "header_len {header_len} points inside the over-long name"
        );
    }
}

// ---------- batch B: operational false-ready ----------

#[test]
fn proof9_zip_deflate_truncated_local_header_no_panic() {
    // Deflate entry whose CD local offset points at a bare
    // PK\x03\x04 in the EOCD comment (last 4 bytes): read
    // must refuse, not panic indexing name/extra lengths.
    let comment = b"PK\x03\x04";
    let mut zip = manual_zip9(
        "a.txt",
        0,
        8,
        crate::strict::crc32(b"hello"),
        5,
        5,
        &[],
        &[],
        b"hello",
        None,
        comment,
    );
    let local_at = (zip.len() - 4) as u32;
    // Patch CD local_header_offset (CD starts after local
    // header 30+5 + payload 5 = 40; offset field at +42).
    zip[40 + 42..40 + 46].copy_from_slice(&local_at.to_le_bytes());
    let doc = ArchiveDoc::open_bytes("trunc.zip".into(), zip).unwrap();
    assert!(
        doc.read_entry(0).is_err(),
        "truncated local header read as data"
    );
    assert!(!doc.test_integrity().is_clean());
}

#[test]
fn proof9_zip_huge_compressed_size_no_overflow() {
    // Stored (and unsupported-method) entries with a ZIP64
    // compressed size near u64::MAX: extent arithmetic must
    // refuse, not overflow-panic in core delegation.
    for method in [0u16, 12] {
        let mut z64 = Vec::new();
        z64.extend_from_slice(&5u64.to_le_bytes()); // uncomp (saturated below? no)
                                                    // Only compressed is saturated, so the extra carries
                                                    // just the compressed value.
        let extra = extra9(0x0001, &(u64::MAX - 10).to_le_bytes());
        let _ = z64;
        let zip = manual_zip9(
            "a.txt",
            0,
            method,
            crate::strict::crc32(b"hello"),
            0xFFFF_FFFF,
            5,
            &[],
            &extra,
            b"hello",
            None,
            &[],
        );
        let doc = ArchiveDoc::open_bytes("huge.zip".into(), zip).unwrap();
        assert!(
            doc.read_entry(0).is_err(),
            "method {method} huge compressed size read ok"
        );
    }
}

#[test]
fn proof9_forged_shrink_size_and_kind_not_laundered() {
    // Shrinking a bomb entry's listed size/packed must not
    // pass the budget: the actual directory sizes judge.
    // Deflate entry declaring 100 MiB from a tiny payload is
    // ratio-refused; forge size=1, packed=huge.
    let zip = manual_zip9(
        "bomb.bin",
        0,
        8,
        0,
        10,
        100 * 1024 * 1024,
        &[],
        &[],
        &[0u8; 10],
        None,
        &[],
    );
    let mut doc = ArchiveDoc::open_bytes("bomb.zip".into(), zip).unwrap();
    assert!(doc.read_entry(0).is_err(), "bomb read before forging");
    doc.entries[0].size = 1;
    doc.entries[0].packed_size = Some(100 * 1024 * 1024);
    let err = doc.read_entry(0).unwrap_err().to_string();
    assert!(
        err.contains("ratio") || err.contains("budget") || err.contains("bomb"),
        "forged shrink laundered the bomb budget: {err}"
    );
    // Forging a tar symlink into a plain file must not make
    // read/extract treat it as one.
    let mut tar = tar_block9(b"link", b'2', b"");
    // linkname at 157..257
    tar[157..168].copy_from_slice(b"/etc/passwd");
    for i in 148..156 {
        tar[i] = b' ';
    }
    let sum: u64 = tar[..512].iter().map(|&b| b as u64).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar.extend_from_slice(&[0u8; 1024]);
    let mut doc = ArchiveDoc::open_bytes("link.tar".into(), tar).unwrap();
    assert!(doc.entries[0].is_link, "fixture is not a link");
    doc.entries[0].is_link = false;
    doc.entries[0].link_kind = None;
    doc.entries[0].link_target = None;
    assert!(
        doc.read_entry(0).is_err(),
        "forged plain-file symlink read as a file"
    );
    // Forging a payload-carrying directory's size to 0 must
    // not let convert silently drop the payload.
    let zip = manual_zip9(
        "d/",
        0,
        0,
        crate::strict::crc32(b"secret"),
        6,
        6,
        &[],
        &[],
        b"secret",
        None,
        &[],
    );
    let mut doc = ArchiveDoc::open_bytes("dir.zip".into(), zip).unwrap();
    doc.entries[0].size = 0;
    doc.entries[0].packed_size = None;
    assert!(
        doc.convert(None, CreateSpec::default()).is_err(),
        "forged empty dir payload silently dropped by convert"
    );
}

#[test]
fn proof9_queue_ancestor_descendant_no_duplicate() {
    let dir = tempdir9("queue-overlap");
    let proj = dir.join("proj");
    let sub = proj.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("a.txt"), b"hi").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[proj.clone(), sub.clone()]);
    let (items, warnings) = queue.expand().unwrap();
    let names: Vec<&str> = items.iter().map(|i| i.archive_name.as_str()).collect();
    assert!(
        !warnings.is_empty() || names.iter().filter(|n| n.ends_with("a.txt")).count() == 1,
        "ancestor+descendant duplicated silently: {names:?} {warnings:?}"
    );
    assert!(
        !(names.contains(&"proj/sub/a.txt") && names.contains(&"sub/a.txt")),
        "subtree duplicated under two names: {names:?}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof9_convert_plan_index_flood_capped() {
    let doc = doc_of(&[item("a.txt", b"hi")]);
    let indices: Vec<usize> = (0..2_000_000).collect();
    let start = std::time::Instant::now();
    let plan = doc.convert_plan(Some(&indices));
    assert!(!plan.is_ready(), "index flood planned ready");
    assert!(
        plan.problems.len() <= 128,
        "problem flood materialized: {}",
        plan.problems.len()
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "convert_plan index flood quadratic/slow: {:?}",
        start.elapsed()
    );
}

#[test]
fn proof9_split_disk_fields_beyond_set_refused() {
    // Two-volume set whose joined ZIP claims disk 99: a set
    // claiming 97 missing disks is not complete.
    let zip = create_archive(CreateSpec::default(), &[item("a.txt", b"hello")]).unwrap();
    let mut joined = zip.clone();
    let eocd_at = joined.len() - 22;
    joined[eocd_at + 4..eocd_at + 6].copy_from_slice(&99u16.to_le_bytes());
    joined[eocd_at + 6..eocd_at + 8].copy_from_slice(&99u16.to_le_bytes());
    let dir = tempdir9("split-disk99");
    let half = joined.len() / 2;
    fs::write(dir.join("set.zip.001"), &joined[..half]).unwrap();
    fs::write(dir.join("set.zip.002"), &joined[half..]).unwrap();
    assert!(
        ArchiveDoc::open_path(&dir.join("set.zip.001")).is_err(),
        "disk-99 claim laundered by a 2-volume set"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof9_encrypted_dir_read_prompt_convert_agree() {
    // Encrypted empty directory + plain file: read of the
    // dir, the password prompt gate, and convert must agree
    // with extract/preview/integrity (no password needed).
    let zip = manual_zip9("dir/", 0x0001, 0, 0, 0, 0, &[], &[], b"", None, &[]);
    // Append a plain file entry by rebuilding a 2-entry zip
    // through create and patching the dir entry is complex;
    // use the single-entry doc for read/prompt, and a forged
    // unknown-encryption dir for convert agreement.
    let doc = ArchiveDoc::open_bytes("encdir.zip".into(), zip).unwrap();
    assert_eq!(
        doc.read_entry(0).unwrap(),
        Vec::<u8>::new(),
        "encrypted empty dir demanded a password to read"
    );
    assert!(
        !doc.has_decryptable_encrypted(),
        "password prompt gate counts an encrypted empty dir"
    );
    let mut doc = doc_of(&[dir_item("vault/"), item("a.txt", b"hi")]);
    doc.entries[0].encryption = Encryption::Unknown("fixture".into());
    assert!(
        doc.convert_plan(None).is_ready(),
        "unknown-encryption empty dir blocks convert: {}",
        doc.convert_plan(None).summary()
    );
    doc.convert(None, CreateSpec::default()).unwrap();
}

#[test]
fn proof9_create_aggregate_name_bytes_capped() {
    // 10k items with ~3.8 KiB names: aggregate name bytes
    // alone blow past any sane output bound; preflight must
    // refuse instead of building a >2x-name-bytes archive
    // open_bytes would then refuse.
    let comp = "a".repeat(255);
    let items: Vec<CreateItem> = (0..10_000)
        .map(|i| {
            let name =
                (0..15).map(|_| comp.as_str()).collect::<Vec<_>>().join("/") + &format!("/{i}.txt");
            item(&name, b"")
        })
        .collect();
    assert!(
        !preflight_create(&items).is_ready(),
        "aggregate name flood preflighted ready"
    );
    assert!(
        create_archive(CreateSpec::default(), &items).is_err(),
        "aggregate name flood created an archive"
    );
}

#[test]
fn proof9_extract_private_mode_warned() {
    // Stored mode 0600 is never applied; extracting under a
    // typical umask widens it. The report must name that.
    let mut tar = tar_block_mode9(b"secret.txt", b'0', 0o600, b"shh");
    tar.extend_from_slice(&[0u8; 1024]);
    let doc = ArchiveDoc::open_bytes("priv.tar".into(), tar).unwrap();
    let dir = tempdir9("extract-mode");
    let report = doc.extract_all(&dir, Overwrite::Skip).unwrap();
    assert!(
        report
            .mode_warnings
            .iter()
            .any(|w| w.contains("0600") || w.contains("mode")),
        "private stored mode widened silently: {:?}",
        report.mode_warnings
    );
    let _ = fs::remove_dir_all(dir);
}

// ---------- batch C: agent / analysis / edit ----------

fn agent_perms9(can_read: bool) -> crate::agent::AgentPermissions {
    crate::agent::AgentPermissions {
        can_read,
        can_read_content: false,
        can_control: true,
        can_overwrite: false,
        require_confirmation: false,
    }
}

#[test]
fn proof9_agent_can_read_gates_control_verbs() {
    use crate::agent::AgentApi;
    // can_control without can_read: extract/convert/edit
    // disclose full contents, so they must refuse like list.
    let dir = tempdir9("agent-noread");
    let mut api = AgentApi::new(
        doc_of(&[item("a.txt", b"hello")]),
        Some(dir.clone()),
        agent_perms9(false),
    );
    assert!(api.list("").is_err());
    assert!(
        api.extract(None, &dir.join("out"), Overwrite::Skip, true, 1)
            .is_err(),
        "extract disclosed contents without can_read"
    );
    assert!(
        api.convert(None, &dir.join("copy.zip"), CreateSpec::default(), true, 2)
            .is_err(),
        "convert disclosed contents without can_read"
    );
    assert!(
        api.edit(
            &[crate::agent::AgentEditOp::Rename {
                index: 0,
                new_name: "b.txt".into(),
            }],
            &dir.join("edited.zip"),
            CreateSpec::default(),
            true,
            3,
        )
        .is_err(),
        "edit disclosed contents without can_read"
    );
    let actions = api.actions();
    for name in ["extract", "convert", "edit"] {
        assert!(
            !actions.iter().find(|a| a.name == name).unwrap().allowed,
            "catalog allowed {name} without can_read"
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof9_agent_catalog_edit_convert_agree() {
    use crate::agent::AgentApi;
    let dir = tempdir9("agent-catalog");
    // Encrypted file: edit catalog must not call edit
    // allowed when the verb always refuses.
    let mut doc = doc_of(&[item("vault.txt", b"secret"), item("a.txt", b"hi")]);
    doc.entries[0].encryption = Encryption::Yes;
    let api = AgentApi::new(doc, Some(dir.clone()), agent_perms9(true));
    let edit_action = api
        .actions()
        .into_iter()
        .find(|a| a.name == "edit")
        .unwrap();
    assert!(
        !edit_action.allowed,
        "catalog allowed edit on encrypted archive: {}",
        edit_action.reason
    );
    // Sensitive entry name: convert catalog vs verb.
    let doc = doc_of(&[item(".env", b"SECRET=1"), item("a.txt", b"hi")]);
    let mut api = AgentApi::new(doc, Some(dir.clone()), agent_perms9(true));
    let convert_action = api
        .actions()
        .into_iter()
        .find(|a| a.name == "convert")
        .unwrap();
    assert!(
        !convert_action.allowed,
        "catalog allowed convert of a sensitive entry: {}",
        convert_action.reason
    );
    assert!(
        api.convert(None, &dir.join("c.zip"), CreateSpec::default(), true, 1)
            .is_err(),
        "convert verb accepted a sensitive entry"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof9_edit_rename_subtree_flood_capped() {
    // Nested dirs + many files under the deepest: renaming
    // every ancestor must hit a cumulative cap, not build
    // one string per (rename x descendant) first.
    let mut doc = doc_of(&[item("seed.txt", b"x")]);
    doc.entries.clear();
    let depth = 60usize;
    let mut prefix = String::new();
    for i in 0..depth {
        prefix.push_str(&format!("d{i}/"));
        doc.entries.push(forged_entry(i, &prefix, 0));
    }
    for i in 0..20_000usize {
        doc.entries
            .push(forged_entry(depth + i, &format!("{prefix}f{i}.txt"), 1));
    }
    let ops: Vec<EditOp> = (0..depth)
        .map(|i| EditOp::Rename {
            index: i,
            new_name: format!("r{i}"),
        })
        .collect();
    let start = std::time::Instant::now();
    let plan = doc.edit_plan(&ops);
    assert!(!plan.is_ready(), "rename flood planned ready");
    assert!(
        plan.problems
            .iter()
            .any(|p| p.contains("too many") || p.contains("cap")),
        "rename flood not cap-refused: {:?}",
        &plan.problems[..plan.problems.len().min(3)]
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "rename subtree expansion unbounded: {:?}",
        start.elapsed()
    );
}

#[test]
fn proof9_agent_create_cumulative_source_cap() {
    use crate::agent::AgentApi;
    // Two sparse 300 MiB sources: each passes alone, the
    // cumulative total exceeds the create byte cap and must
    // be refused as cumulative before expansion reads them.
    let dir = tempdir9("agent-cumulative");
    for name in ["big1.bin", "big2.bin"] {
        let f = fs::File::create(dir.join(name)).unwrap();
        f.set_len(300 * 1024 * 1024).unwrap();
    }
    let mut api = AgentApi::new(
        doc_of(&[item("a.txt", b"hi")]),
        Some(dir.clone()),
        agent_perms9(true),
    );
    let err = api
        .create_archive(
            &[dir.join("big1.bin"), dir.join("big2.bin")],
            &dir.join("out.zip"),
            CreateSpec::default(),
            true,
            1,
        )
        .unwrap_err();
    assert!(
        err.contains("cumulative"),
        "cumulative create cap not judged: {err}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof9_forged_default_verdicts_not_ready() {
    assert!(
        !EditPlan::default().is_ready(),
        "default EditPlan claimed ready"
    );
    assert!(
        !CreatePreflight::default().is_ready(),
        "default CreatePreflight claimed ready"
    );
    assert!(
        !ConvertPlan::default().is_ready(),
        "default ConvertPlan claimed ready"
    );
    assert!(
        !ListingHealth::default().is_clean(),
        "default ListingHealth claimed clean"
    );
}

#[test]
fn proof9_health_savings_unknown_and_duplicate_dirs() {
    // Savings over the known-packed subset must not be
    // printed as a whole-archive clean verdict.
    let mut a = forged_entry(0, "a.bin", 100);
    a.packed_size = Some(10);
    let mut b = forged_entry(1, "b.bin", 100);
    b.packed_size = None;
    let h = analyze_listing(&[a, b]);
    assert!(
        !h.summary().contains("90% smaller"),
        "unknown packed size estimated in summary: {}",
        h.summary()
    );
    // Duplicate directory entries (routine tar shape):
    // health and edit must agree with convert's dedupe.
    let mut tar = tar_block9(b"d/", b'5', b"");
    tar.extend(tar_block9(b"d/", b'5', b""));
    tar.extend(tar_block9(b"d/f.txt", b'0', b"hi"));
    tar.extend_from_slice(&[0u8; 1024]);
    let doc = ArchiveDoc::open_bytes("dup.tar".into(), tar).unwrap();
    assert!(doc.convert_plan(None).is_ready());
    let h = analyze_listing(&doc.entries);
    assert!(
        h.duplicate_names.is_empty(),
        "duplicate dirs flagged by health but deduped by convert: {:?}",
        h.duplicate_names
    );
    let plan = doc.edit_plan(&[EditOp::Delete { index: 2 }]);
    assert!(
        plan.is_ready(),
        "duplicate dirs block edit: {}",
        plan.summary()
    );
}

#[test]
fn proof9_destination_fold_greek_extended_hebrew() {
    // Greek Extended precomposed vs decomposed, and Hebrew
    // presentation form vs base+mark: one APFS destination.
    let items = vec![
        item("\u{1f08}.txt", b"1"),         // Ἀ
        item("\u{0391}\u{0313}.txt", b"2"), // Α + psili
    ];
    assert!(
        !preflight_create(&items).is_ready(),
        "Greek Extended NFC/NFD collision preflighted ready"
    );
    let items = vec![
        item("\u{fb2a}.txt", b"1"),         // שׁ shin with shin dot
        item("\u{05e9}\u{05c1}.txt", b"2"), // ש + shin dot
    ];
    assert!(
        !preflight_create(&items).is_ready(),
        "Hebrew presentation-form collision preflighted ready"
    );
}

#[test]
fn proof9_locale_explicit_unknown_not_fallthrough() {
    // An explicitly set but unknown CRABBY_ARCHIVE_LOCALE is
    // "unknown = English", not a cue to apply LANG.
    let locale = crate::i18n::Locale::from_env_with(|key| match key {
        "CRABBY_ARCHIVE_LOCALE" => Some("ja_JP".to_string()),
        "LANG" => Some("fr_FR.UTF-8".to_string()),
        _ => None,
    });
    assert_eq!(locale, crate::i18n::Locale::En);
    // LC_ALL outranks LANG when no explicit locale is set.
    let locale = crate::i18n::Locale::from_env_with(|key| match key {
        "LC_ALL" => Some("de_DE.UTF-8".to_string()),
        "LANG" => Some("fr_FR.UTF-8".to_string()),
        _ => None,
    });
    assert_eq!(locale, crate::i18n::Locale::De);
}
