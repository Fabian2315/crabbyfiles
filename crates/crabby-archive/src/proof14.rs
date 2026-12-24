//! Proof/depth round 14: hostile/false-ready shapes rounds
//! 1-13 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-14 commit/report.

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
fn any_non_info(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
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
fn doc14(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra14(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}
fn tempdir14(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof14-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One-entry ZIP builder (proof13's, plus disk_start).
#[derive(Clone)]
struct Zip14 {
    name: String,
    method: u16,
    flags: u16,
    version_needed: u16,
    version_made_by: u16,
    external_attrs: u32,
    crc: u32,
    comp_field: u32,
    uncomp_field: u32,
    payload: Vec<u8>,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    comment: Vec<u8>,
    disk_start: u16,
}
impl Default for Zip14 {
    fn default() -> Self {
        Self {
            name: "a.txt".into(),
            method: 0,
            flags: 0,
            version_needed: 20,
            version_made_by: 20,
            external_attrs: 0,
            crc: crate::strict::crc32(b"hi"),
            comp_field: 2,
            uncomp_field: 2,
            payload: b"hi".to_vec(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            comment: Vec::new(),
            disk_start: 0,
        }
    }
}
fn build_zip14(z: &Zip14) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&z.version_needed.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&z.crc.to_le_bytes());
    out.extend_from_slice(&z.comp_field.to_le_bytes());
    out.extend_from_slice(&z.uncomp_field.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.local_extra);
    out.extend_from_slice(&z.payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&z.version_made_by.to_le_bytes());
    out.extend_from_slice(&z.version_needed.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&z.crc.to_le_bytes());
    out.extend_from_slice(&z.comp_field.to_le_bytes());
    out.extend_from_slice(&z.uncomp_field.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&z.disk_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&z.external_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.central_extra);
    out.extend_from_slice(&z.comment);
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

fn tar_block14(name: &[u8], typeflag: u8, data: &[u8], mutate: &dyn Fn(&mut [u8])) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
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
    let mut out = block;
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
fn tar14(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body14(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in records {
        let mut len = key.len() + value.len() + 3;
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
fn pax_tar14(records: &[(&str, &str)]) -> Vec<u8> {
    tar14(vec![
        tar_block14(b"pax", b'x', &pax_body14(records), &|_| {}),
        tar_block14(b"a.txt", b'0', b"hi", &|_| {}),
    ])
}
fn ar_member14(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        String::from_utf8_lossy(name),
        1_700_000_000u64,
        0,
        0,
        0o100644,
        data.len()
    )
    .into_bytes();
    header.extend_from_slice(data);
    if data.len() % 2 == 1 {
        header.push(b'\n');
    }
    header
}
fn odc_entry14(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0,
        1,
        mode,
        0,
        0,
        1,
        0,
        0,
        name.len() + 1,
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(data);
    out
}
fn gzip14(
    flags: u8,
    extra: &[u8],
    name: Option<&[u8]>,
    comment: Option<&[u8]>,
    body: &[u8],
    crc: u32,
    isize: u32,
) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];
    if flags & 0x04 != 0 {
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
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize.to_le_bytes());
    out
}
fn stored_deflate14(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![1, 0, 0, 0xff, 0xff];
    }
    let mut out = Vec::new();
    let mut chunks = data.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        out.push(if chunks.peek().is_none() { 1 } else { 0 });
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

// ------------------------------------------------------------ zip

#[test]
fn proof14_zip_strong_encryption_extra_without_flag() {
    // Strong-encryption header extra (0x0017) with flag
    // bit 6 clear: classification keyed only on flags, so
    // the entry audited/probed as plain stored data.
    let strong = extra14(0x0017, &[2, 0, 0, 0, 1, 0, 0, 0]);
    let data = build_zip14(&Zip14 {
        local_extra: strong.clone(),
        central_extra: strong,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "strong-encryption extra without flag audited clean: {:?}",
        audit_zip(&data).findings
    );
    let probe = crate::probe::probe_archive("a.zip", &data);
    assert!(
        probe.zip.as_ref().is_some_and(|z| z.strong_encryption)
            && probe
                .zip
                .as_ref()
                .is_some_and(|z| z.encrypted_entries != Some(0)),
        "strong-encryption extra probed plain: {:?}",
        probe.zip
    );
}

#[test]
fn proof14_zip_asi_crc_forged() {
    // ASi extra's stored CRC over the rest was never
    // verified: a forged-CRC extra (which ASi readers
    // ignore and others honour) audited clean.
    let mut rest = Vec::new();
    rest.extend_from_slice(&(0o100644u16).to_be_bytes());
    rest.extend_from_slice(&0u32.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend_from_slice(&rest);
    let asi = extra14(0x756e, &body);
    let data = build_zip14(&Zip14 {
        version_made_by: (3 << 8) | 20,
        external_attrs: 0o100644 << 16,
        local_extra: asi.clone(),
        central_extra: asi,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "ASi extra with forged CRC audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof14_zip_ntfs_filetime_range() {
    // NTFS FILETIMEs were shape-checked only: a value past
    // year 9999 (or u64::MAX) audited clean and clamps/
    // wraps in readers that apply it.
    let make = |filetime: u64| {
        let mut body = vec![0u8; 4];
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&24u16.to_le_bytes());
        for _ in 0..3 {
            body.extend_from_slice(&filetime.to_le_bytes());
        }
        let ntfs = extra14(0x000a, &body);
        build_zip14(&Zip14 {
            local_extra: ntfs.clone(),
            central_extra: ntfs,
            ..Default::default()
        })
    };
    assert!(
        any_non_info(&audit_zip(&make(u64::MAX)).findings),
        "NTFS FILETIME u64::MAX audited clean: {:?}",
        audit_zip(&make(u64::MAX)).findings
    );
    // Control: a 2023 FILETIME, and zero (unset).
    let honest = (1_700_000_000u64 + 11_644_473_600) * 10_000_000;
    assert!(
        !any_non_info(&audit_zip(&make(honest)).findings),
        "honest NTFS extra flagged: {:?}",
        audit_zip(&make(honest)).findings
    );
    assert!(
        !any_non_info(&audit_zip(&make(0)).findings),
        "zero NTFS FILETIME flagged: {:?}",
        audit_zip(&make(0)).findings
    );
}

#[test]
fn proof14_zip_unix_uid_gid_sentinel_noncanonical() {
    // Unix UID/GID extras were shape-checked only: the
    // -1 sentinel (u32::MAX / 0xffff) and a non-canonical
    // leading-zero encoding audited clean.
    for (tag, body) in [
        (0x7875u16, vec![1, 4, 0xff, 0xff, 0xff, 0xff, 1, 0]),
        (0x7875, vec![1, 2, 232, 0, 1, 0]),
        (0x7855, vec![0xff, 0xff, 0, 0]),
    ] {
        let extra = extra14(tag, &body);
        let data = build_zip14(&Zip14 {
            local_extra: extra.clone(),
            central_extra: extra,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "uid/gid extra {tag:#06x} {body:?} audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
    let extra = extra14(0x7875, &[1, 2, 0xe8, 0x03, 2, 0xe8, 0x03]);
    let data = build_zip14(&Zip14 {
        local_extra: extra.clone(),
        central_extra: extra,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest uid/gid extra flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof14_zip64_record_versions_judged() {
    // The ZIP64 EOCD record's version-made-by/needed were
    // never read: host 99 / spec 99 / needed 10 (below
    // ZIP64's 45) probed as an ordinary ZIP64 directory.
    let make = |made_by: u16, needed: u16| {
        let base = build_zip14(&Zip14::default());
        // Split base at its EOCD; cd offset/len from it.
        let eocd = base.len() - 22;
        let cd_len = u32::from_le_bytes(base[eocd + 12..eocd + 16].try_into().unwrap());
        let cd_at = u32::from_le_bytes(base[eocd + 16..eocd + 20].try_into().unwrap());
        let mut out = base[..eocd].to_vec();
        let record_at = out.len() as u64;
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&made_by.to_le_bytes());
        out.extend_from_slice(&needed.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&(cd_len as u64).to_le_bytes());
        out.extend_from_slice(&(cd_at as u64).to_le_bytes());
        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&record_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    };
    for (made_by, needed) in [((99 << 8) | 99, 45u16), (45, 10), (45, 99)] {
        let probe = crate::probe::probe_zip(&make(made_by, needed)).unwrap();
        assert!(
            probe.directory_disagreement,
            "ZIP64 record versions made_by={made_by:#06x} needed={needed} probed clean: {probe:?}"
        );
    }
    let probe = crate::probe::probe_zip(&make((3 << 8) | 45, 45)).unwrap();
    assert!(
        !probe.directory_disagreement,
        "honest ZIP64 record flagged: {probe:?}"
    );
}

// ------------------------------------------------------------ gzip / probe

#[test]
fn proof14_gzip_dictzip_ra_chlen_vs_decoded() {
    // RA CHLEN (uncompressed chunk length) was never
    // checked against the decoded size: CHLEN=1/CHCNT=1
    // over a 100-byte member audited clean.
    let payload = vec![b'x'; 100];
    let body = stored_deflate14(&payload);
    let make = |chlen: u16, chcnt: u16| {
        let mut ra = b"RA".to_vec();
        ra.extend_from_slice(&(6 + 2 * chcnt).to_le_bytes());
        ra.extend_from_slice(&1u16.to_le_bytes());
        ra.extend_from_slice(&chlen.to_le_bytes());
        ra.extend_from_slice(&chcnt.to_le_bytes());
        // Chunk sizes sum to the deflate extent.
        let mut left = body.len() as u16;
        for i in 0..chcnt {
            let chunk = if i + 1 == chcnt { left } else { 1 };
            left -= chunk;
            ra.extend_from_slice(&chunk.to_le_bytes());
        }
        gzip14(
            0x04,
            &ra,
            None,
            None,
            &body,
            crate::strict::crc32(&payload),
            payload.len() as u32,
        )
    };
    assert!(
        any_non_info(&audit_gzip(&make(1, 1)).findings),
        "RA CHLEN=1 over 100 decoded bytes audited clean: {:?}",
        audit_gzip(&make(1, 1)).findings
    );
    assert!(
        any_non_info(&audit_gzip(&make(60, 1)).findings),
        "RA CHLEN=60/CHCNT=1 over 100 decoded bytes audited clean"
    );
    assert!(
        !any_non_info(&audit_gzip(&make(100, 1)).findings),
        "honest RA table flagged: {:?}",
        audit_gzip(&make(100, 1)).findings
    );
    assert!(
        !any_non_info(&audit_gzip(&make(60, 2)).findings),
        "RA table with short last chunk flagged: {:?}",
        audit_gzip(&make(60, 2)).findings
    );
}

#[test]
fn proof14_probe_tar_magic_version() {
    // Probe classified any good-checksum non-ustar magic
    // as v7 and ustar/GNU by magic alone: forged magic/
    // version probed clean while the audit warned.
    for mutate in [
        &|block: &mut [u8]| block[257..265].copy_from_slice(b"evil!!99"),
        &|block: &mut [u8]| block[263..265].copy_from_slice(b"99"),
        &|block: &mut [u8]| {
            block[257..263].copy_from_slice(b"ustar ");
            block[263..265].copy_from_slice(b"xx");
        },
    ] as [&dyn Fn(&mut [u8]); 3]
    {
        let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", mutate)]);
        let probe = crate::probe::probe_archive("a.tar", &data);
        assert!(
            !probe.warnings.is_empty(),
            "forged tar magic/version probed clean: {probe:?}"
        );
    }
    // Controls: honest ustar and honest v7 (zero tail).
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|_| {})]);
    assert!(
        crate::probe::probe_archive("a.tar", &data)
            .warnings
            .is_empty(),
        "honest ustar probed with warnings"
    );
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[257..265].copy_from_slice(&[0; 8]);
    })]);
    assert!(
        crate::probe::probe_archive("a.tar", &data)
            .warnings
            .is_empty(),
        "honest v7 probed with warnings"
    );
}

#[test]
fn proof14_probe_gzip_name_comment_judged() {
    // Probe warned only on unsafe stored names: path /
    // Windows-hostile / control / empty name and comment
    // shapes the audit names probed clean.
    let body = stored_deflate14(b"hi");
    let crc = crate::strict::crc32(b"hi");
    for (flags, name, comment) in [
        (0x08u8, Some(b"a/b.txt".as_slice()), None),
        (0x08, Some(b"CON.txt".as_slice()), None),
        (0x08, Some(b"a\x1b[31m.txt".as_slice()), None),
        (0x08, Some(b"".as_slice()), None),
        (0x08, Some([0xff, 0xfe].as_slice()), None),
        (0x10, None, Some(b"bad\x1b[31m".as_slice())),
        (0x10, None, Some(b"".as_slice())),
    ] {
        let data = gzip14(flags, &[], name, comment, &body, crc, 2);
        let probe = crate::probe::probe_archive("a.gz", &data);
        assert!(
            !probe.warnings.is_empty(),
            "gzip name/comment {name:?}/{comment:?} probed clean: {probe:?}"
        );
    }
    let data = gzip14(0x08, &[], Some(b"a.txt"), None, &body, crc, 2);
    assert!(
        crate::probe::probe_archive("a.gz", &data)
            .warnings
            .is_empty(),
        "honest gzip stored name probed with warnings"
    );
}

// ------------------------------------------------------------ tar / pax

#[test]
fn proof14_tar_header_owner_name_mismatch() {
    // Header uname=root beside uid=1000 (proof13 judged
    // only the pax spelling): owner-name-lookup extractors
    // resolve root to uid 0.
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[108..116].copy_from_slice(b"0001750\0");
        block[265..270].copy_from_slice(b"root\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "header uname=root uid=1000 audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[116..124].copy_from_slice(b"0001750\0");
        block[297..303].copy_from_slice(b"wheel\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "header gname=wheel gid=1000 audited clean"
    );
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[265..270].copy_from_slice(b"root\0");
    })]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "consistent header root owner flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof14_tar_uid_gid_sentinel() {
    // uid/gid == u32::MAX is the -1 sentinel (cpio warns);
    // tar header and pax spellings audited clean.
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "tar header uid -1 audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = pax_tar14(&[("gid", "4294967295")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax gid -1 audited clean: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof14_tar_mode_type_mismatch() {
    // Mode type bits contradicting the typeflag (regular
    // typeflag + symlink mode, symlink typeflag + regular
    // mode) audited clean; kind readers split.
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|block| {
        block[100..108].copy_from_slice(b"0120777\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "regular typeflag with symlink mode audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar14(vec![tar_block14(b"link", b'2', b"", &|block| {
        block[100..108].copy_from_slice(b"0100644\0");
        block[157..162].copy_from_slice(b"a.txt");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "symlink typeflag with regular mode audited clean: {:?}",
        audit_tar(&data).findings
    );
    // Control: permission-only mode (the usual spelling).
    let data = tar14(vec![tar_block14(b"a.txt", b'0', b"hi", &|_| {})]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest tar mode flagged"
    );
}

#[test]
fn proof14_pax_sparse_numblocks_and_filetype() {
    // GNU.sparse.numblocks disagreeing with the pair
    // count, and a SCHILY.filetype kind claim on a regular
    // entry, audited clean.
    let data = pax_tar14(&[
        ("GNU.sparse.major", "0"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.realsize", "2"),
        ("GNU.sparse.numblocks", "2"),
        ("GNU.sparse.offset", "0"),
        ("GNU.sparse.numbytes", "2"),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "sparse numblocks=2 with one pair audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = pax_tar14(&[("SCHILY.filetype", "symlink")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "SCHILY.filetype=symlink on regular entry audited clean: {:?}",
        audit_tar(&data).findings
    );
}

// ------------------------------------------------------------ ar / cpio

#[test]
fn proof14_ar_bsd_symdef_whole_table() {
    // Only referenced BSD SYMDEF strings were judged, and
    // without the invisible-format check: unreferenced
    // hostile symbols audited clean.
    let make = |strings: &[u8]| {
        let mut body = 8u32.to_le_bytes().to_vec();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        body.extend_from_slice(strings);
        let table = ar_member14(b"__.SYMDEF", &body);
        let member = ar_member14(b"a.o/", b"data");
        let offset = (8 + table.len()) as u32;
        let mut table = table;
        table[60 + 8..60 + 12].copy_from_slice(&offset.to_le_bytes());
        let mut out = b"!<arch>\n".to_vec();
        out.extend_from_slice(&table);
        out.extend_from_slice(&member);
        out
    };
    for strings in [
        b"good\0\x1b[31mevil\0".as_slice(),
        "good\0evil\u{202e}txt\0".as_bytes(),
        b"good\0\0".as_slice(),
    ] {
        let data = make(strings);
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "hostile unreferenced BSD symbol {strings:?} audited clean: {:?}",
            audit_ar(&data).findings
        );
    }
    let data = make(b"good\0");
    assert!(
        !any_non_info(&audit_ar(&data).findings),
        "honest BSD SYMDEF flagged: {:?}",
        audit_ar(&data).findings
    );
}

#[test]
fn proof14_ar_odc_tab_padding_grammar() {
    // ar/odc numeric and name fields were trim()-parsed:
    // tab/CR padding (not the space padding the formats
    // define) was silently repaired.
    let mut member = ar_member14(b"a.o/", b"hi");
    member[48..58].copy_from_slice(b"2\t        ");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "ar size field with tab padding audited clean: {:?}",
        audit_ar(&data).findings
    );
    let mut member = ar_member14(b"a.o/", b"hi");
    member[0..16].copy_from_slice(b"a.o/\t           ");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "ar name field with tab padding audited clean: {:?}",
        audit_ar(&data).findings
    );
    // odc: tab inside the mode field.
    let mut data = odc_entry14("a.txt", 0o100644, b"hi");
    data[18..24].copy_from_slice(b"100644");
    data[23] = b'\t';
    data.extend_from_slice(&odc_entry14("TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "odc mode field with tab audited clean: {:?}",
        audit_cpio(&data).findings
    );
}

#[test]
fn proof14_cpio_odc_mtime_and_mode_range() {
    // odc mtime (11-digit octal, wider than newc's u32)
    // and mode bits past st_mode audited clean; ar mode
    // past st_mode likewise.
    let mut data = odc_entry14("a.txt", 0o100644, b"hi");
    data[48..59].copy_from_slice(b"77777777777");
    data.extend_from_slice(&odc_entry14("TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "odc mtime past year 9999 audited clean: {:?}",
        audit_cpio(&data).findings
    );
    let mut data = odc_entry14("a.txt", 0o100644, b"hi");
    data[18..24].copy_from_slice(b"777777");
    data.extend_from_slice(&odc_entry14("TRAILER!!!", 0, b""));
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "odc mode past st_mode audited clean: {:?}",
        audit_cpio(&data).findings
    );
    let mut member = ar_member14(b"a.o/", b"hi");
    member[40..48].copy_from_slice(b"40000000");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "ar mode past st_mode audited clean: {:?}",
        audit_ar(&data).findings
    );
}

// ------------------------------------------------------------ split / fold / query

#[test]
fn proof14_split_zip64_disk_start_beyond_set() {
    // A ZIP64 entry disk-start of 99 in a two-volume set
    // was zeroed without the beyond-set check the classic
    // spelling gets: the joined set opened as complete.
    let mut z64 = 99u32.to_le_bytes().to_vec();
    let extra = extra14(0x0001, &z64);
    z64.clear();
    let bytes = build_zip14(&Zip14 {
        disk_start: 0xffff,
        central_extra: extra,
        ..Default::default()
    });
    let dir = tempdir14("split-disk");
    let half = bytes.len() / 2;
    std::fs::write(dir.join("a.zip.001"), &bytes[..half]).unwrap();
    std::fs::write(dir.join("a.zip.002"), &bytes[half..]).unwrap();
    let result = ArchiveDoc::open_path(&dir.join("a.zip.001"));
    assert!(
        result.is_err(),
        "ZIP64 disk-start 99 in two-volume set opened: {:?}",
        result.map(|d| d.entries.len())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof14_fold_greek_hebrew_presentation() {
    // Canonical decompositions outside the covered tables
    // (Greek oxia capitals, U+1FBE, Hebrew presentation
    // form U+FB1D) folded apart from their decomposed /
    // base spellings.
    let pairs = [
        ("\u{1fbb}.txt", "\u{3ac}.txt"),
        ("\u{1fcb}.txt", "\u{3ae}.txt"),
        ("\u{1fdb}.txt", "\u{3af}.txt"),
        ("\u{1feb}.txt", "\u{3cd}.txt"),
        ("\u{1ffb}.txt", "\u{3ce}.txt"),
        ("\u{1fbe}.txt", "\u{3b9}.txt"),
        ("\u{fb1d}.txt", "\u{5d9}\u{5b4}.txt"),
    ];
    for (a, b) in pairs {
        assert!(
            names_collide_windows(a, b),
            "{a:?} vs {b:?} fold apart: {:?} vs {:?}",
            windows_fold(a),
            windows_fold(b)
        );
        assert!(
            !preflight_create(&[item(a, b"1"), item(b, b"2")]).is_ready(),
            "{a:?} / {b:?} preflighted ready"
        );
    }
}

#[test]
fn proof14_query_size_decimal_exact() {
    // Decimal size thresholds saturated at exactly 2^64
    // (u64::MAX as f64 rounds up) and truncated fractional
    // bytes, matching entries they should not.
    let e = forged_entry(0, "a.txt", u64::MAX);
    assert!(
        !entry_matches_query(&e, "size:=17592186044416.0mb"),
        "2^64 decimal threshold saturated to MAX"
    );
    let e = forged_entry(0, "a.txt", 1024);
    assert!(
        !entry_matches_query(&e, "size:=1.0009kb"),
        "fractional-byte threshold truncated to 1024"
    );
    assert!(
        !entry_matches_query(&e, "size:>=1.0009kb"),
        "1024 >= 1024.9216 claimed"
    );
    assert!(
        entry_matches_query(&e, "size:<=1.0009kb"),
        "1024 <= 1024.9216 denied"
    );
    assert!(
        entry_matches_query(&e, "size:=1.0kb"),
        "exact decimal threshold does not match"
    );
}

#[test]
fn proof14_query_ext_unicode() {
    // ext: compared ASCII-only while tokens/names are
    // Unicode-lowercased: ext:ä never matched a.Ä.
    let e = forged_entry(0, "a.Ä", 2);
    assert!(entry_matches_query(&e, "ext:ä"), "ext:ä missed a.Ä");
    assert!(entry_matches_query(&e, "ext:Ä"), "ext:Ä missed a.Ä");
    assert!(!entry_matches_query(&e, "ext:ö"), "ext:ö matched a.Ä");
}

// ------------------------------------------------------------ plans / reports / health

#[test]
fn proof14_convert_warnings_unselected_entries() {
    // Conversion warnings counted executable bits and
    // per-entry comments over the whole archive, blaming
    // entries the selection never carried.
    let mut z = Zip14 {
        name: "b.sh".into(),
        external_attrs: 0o100755 << 16,
        version_made_by: (3 << 8) | 20,
        comment: b"note".to_vec(),
        ..Default::default()
    };
    // Two entries: plain a.txt first, then b.sh. Build by
    // hand from the one-entry builder shape.
    let plain = build_zip14(&Zip14::default());
    let _ = &mut z;
    let exec_zip = build_zip14(&z);
    // Splice: local(a) + local(b) + central(a) + central(b)
    // with b's central local-offset patched, then EOCD.
    let split_at = |bytes: &[u8]| {
        let eocd = bytes.len() - 22;
        let cd_at = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        (bytes[..cd_at].to_vec(), bytes[cd_at..eocd].to_vec())
    };
    let (local_a, central_a) = split_at(&plain);
    let (local_b, mut central_b) = split_at(&exec_zip);
    let offset_at = central_b.len() - 4 - z.name.len() - z.comment.len();
    central_b[offset_at..offset_at + 4].copy_from_slice(&(local_a.len() as u32).to_le_bytes());
    let mut bytes = local_a.clone();
    bytes.extend_from_slice(&local_b);
    let cd_at = bytes.len() as u32;
    bytes.extend_from_slice(&central_a);
    bytes.extend_from_slice(&central_b);
    let cd_len = bytes.len() as u32 - cd_at;
    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&cd_len.to_le_bytes());
    bytes.extend_from_slice(&cd_at.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    assert_eq!(doc.entries.len(), 2, "fixture entries: {:?}", doc.entries);
    let (_, report) = doc.convert(Some(&[0]), CreateSpec::default()).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !w.contains("executable") && !w.contains("per-entry")),
        "converting only a.txt warned about b.sh: {:?}",
        report.warnings
    );
    let (_, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("executable")),
        "converting all dropped the executable warning: {:?}",
        report.warnings
    );
}

#[test]
fn proof14_extract_mode_warnings_skipped_and_cap() {
    // Mode warnings fired for files Skip left unwritten,
    // and the 64-warning cap dropped the tail silently.
    let dir = tempdir14("mode-warn");
    let dest = dir.join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("a.txt"), b"old").unwrap();
    let mut entry = forged_entry(0, "a.txt", 2);
    entry.detail = "mode 0600".into();
    let doc = doc14(vec![entry]);
    let report = doc.extract(&[0], &dest, Overwrite::Skip).unwrap();
    assert_eq!(report.skipped.len(), 1);
    assert!(
        report.mode_warnings.is_empty(),
        "skipped file warned as extracted: {:?}",
        report.mode_warnings
    );
    // 65 written private files: tail counted, not dropped.
    let bytes = create_archive(
        CreateSpec::default(),
        &(0..65)
            .map(|i| item(&format!("f{i}.txt"), b"hi"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    for entry in &mut doc.entries {
        entry.detail = "mode 0600".into();
    }
    let dest2 = dir.join("out2");
    let report = doc.extract_all(&dest2, Overwrite::Fail).unwrap();
    assert_eq!(report.written.len(), 65);
    assert!(
        report
            .mode_warnings
            .iter()
            .any(|w| w.contains("more") && w.contains('1')),
        "mode-warning cap dropped tail silently: {} warnings",
        report.mode_warnings.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof14_health_unknown_packed_impossible() {
    // Forged health with every packed size unknown still
    // claimed a known-packed total and 100% savings.
    let health = ListingHealth {
        files: 1,
        total_unpacked: 10,
        total_packed_known: u64::MAX,
        packed_unknown: 1,
        savings_ratio: Some(1.0),
        largest: vec![("a.txt".into(), 10)],
        ..Default::default()
    };
    assert!(!health.is_clean(), "impossible unknown-packed health clean");
    let health = ListingHealth {
        files: 2,
        total_unpacked: 100,
        total_packed_known: 90,
        packed_unknown: 1,
        savings_ratio: Some(0.99),
        largest: vec![("a.txt".into(), 60), ("b.txt".into(), 40)],
        ..Default::default()
    };
    assert!(
        !health.is_clean(),
        "savings past the known-packed bound clean"
    );
}

#[test]
fn proof14_report_and_plan_forged_bounds() {
    // ConvertReport claimed reopening verification for
    // counts past every cap; ConvertPlan accepted an
    // index past the listing cap and folder-only bytes;
    // CreatePreflight accepted folder-only bytes.
    let report = ConvertReport {
        files: 100_001,
        bytes_in: u64::MAX,
        bytes_out: 1,
        verified_entries: 100_001,
        ..Default::default()
    };
    assert!(
        !report
            .summary(CreateFormat::Zip)
            .contains("verified by reopening"),
        "impossible convert report claims verification"
    );
    let plan = ConvertPlan {
        indices: vec![100_000],
        files: 1,
        ..Default::default()
    };
    assert!(
        !plan.is_ready(),
        "convert plan index past listing cap ready"
    );
    let plan = ConvertPlan {
        indices: vec![0],
        directories: 1,
        total_unpacked: 999,
        ..Default::default()
    };
    assert!(
        !plan.is_ready(),
        "folder-only convert plan with bytes ready"
    );
    let pf = CreatePreflight {
        directories: 1,
        total_bytes: 999,
        ..Default::default()
    };
    assert!(!pf.is_ready(), "folder-only preflight with bytes ready");
}

#[test]
fn proof14_dir_payload_method_spelling() {
    // A folder's packed extent hid under the generic
    // overhead allowance when the method spelling carried
    // an invisible-format suffix or said "Copy".
    for method in ["stored\u{200b}", "Copy", "copy", "Stored\u{202e}"] {
        let mut entry = forged_entry(0, "d/", 0);
        entry.packed_size = Some(64);
        entry.method = method.into();
        let health = analyze_listing(&[entry]);
        assert!(
            !health.dirs_with_data.is_empty() && !health.is_clean(),
            "folder payload under method {method:?} clean: {health:?}"
        );
    }
}

#[test]
fn proof14_preflight_summary_truncated_count() {
    // Summary undercounted suppressed problems: 100 bad
    // items showed "57 more" though 92 were unshown.
    let items: Vec<CreateItem> = (0..100)
        .map(|i| item(&format!("../evil{i}.txt"), b"x"))
        .collect();
    let pf = preflight_create(&items);
    assert!(!pf.is_ready());
    let summary = pf.summary();
    assert!(
        summary.contains("92 more"),
        "preflight summary miscounts suppressed problems: {summary:?}"
    );
}

#[test]
fn proof14_listing_summary_link_bytes_folders() {
    // Listing summary counted files excluding links but
    // quoted unpacked bytes including link sizes, and
    // never named folders.
    let mut link = forged_entry(0, "link", 1 << 30);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let doc = doc14(vec![link]);
    let summary = doc.listing_summary();
    assert!(
        summary.contains("0 B unpacked"),
        "link size quoted as unpacked file bytes: {summary:?}"
    );
    let mut dir_entry = forged_entry(0, "docs/", 0);
    dir_entry.is_dir = true;
    let doc = doc14(vec![dir_entry, forged_entry(1, "docs/a.txt", 2)]);
    let summary = doc.listing_summary();
    assert!(
        summary.contains("1 folder"),
        "folder count unnamed in listing summary: {summary:?}"
    );
}

// ------------------------------------------------------------ agent / edit / misc

fn agent14(doc: ArchiveDoc) -> crate::agent::AgentApi {
    use crate::agent::{AgentApi, AgentPermissions};
    let perms = AgentPermissions {
        can_read: true,
        can_read_content: true,
        can_control: true,
        can_overwrite: true,
        require_confirmation: false,
    };
    AgentApi::new(doc, Some(PathBuf::from("/tmp")), perms)
}

#[test]
fn proof14_agent_catalog_encrypted_unreadable() {
    // Catalog called extract allowed on an encrypted-only
    // archive (agent extract holds no password) and
    // read/preview allowed when no entry is readable.
    let mut enc = forged_entry(0, "a.txt", 2);
    enc.encryption = Encryption::Yes;
    let api = agent14(doc14(vec![enc]));
    for action in api.actions() {
        if matches!(action.name, "extract" | "extract_replace") {
            assert!(
                !action.allowed,
                "catalog allows {} on encrypted-only archive",
                action.name
            );
        }
    }
    for entries in [
        vec![],
        vec![forged_entry(0, ".env", 2)],
        vec![forged_entry(0, "big.bin", 2 << 20)],
    ] {
        let api = agent14(doc14(entries));
        for action in api.actions() {
            if matches!(action.name, "read_entry" | "preview") {
                assert!(
                    !action.allowed,
                    "catalog allows {} with nothing readable",
                    action.name
                );
            }
        }
    }
    // Control: a plain readable entry keeps read allowed.
    let api = agent14(doc14(vec![forged_entry(0, "a.txt", 2)]));
    assert!(
        api.actions()
            .iter()
            .filter(|a| matches!(a.name, "read_entry" | "preview" | "extract"))
            .all(|a| a.allowed),
        "plain archive catalogued blocked"
    );
}

#[test]
fn proof14_agent_sensitive_drive_relative() {
    // `C:.env` / `C:.ssh/config`: the ADS stem split
    // judged only `C`, never the credential remainder.
    for name in ["C:.env", "C:.ssh/config"] {
        // Forged listing: create_archive itself refuses
        // the drive spelling, a hostile archive carries it.
        let mut api = agent14(doc14(vec![forged_entry(0, name, 6)]));
        assert!(
            api.read_entry(0, 0).is_err(),
            "drive-relative sensitive {name:?} read through agent"
        );
        assert!(
            api.actions()
                .iter()
                .filter(|a| matches!(a.name, "extract" | "convert" | "edit"))
                .all(|a| !a.allowed),
            "drive-relative sensitive {name:?} catalogued allowed"
        );
    }
}

#[test]
fn proof14_edit_duplicate_dir_rename() {
    // Renaming a subtree with duplicate directory entries
    // counted renames past kept, so a valid edit planned
    // not-ready with no recorded problem.
    let mut entries = vec![
        forged_entry(0, "d/", 0),
        forged_entry(1, "d/a/", 0),
        forged_entry(2, "d/a/", 0),
        forged_entry(3, "d/a/b.txt", 2),
    ];
    for entry in &mut entries {
        entry.is_dir = entry.name.ends_with('/');
    }
    let doc = doc14(entries);
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "x".into(),
    }]);
    assert!(
        plan.is_ready(),
        "duplicate-dir subtree rename not ready: {plan:?}"
    );
    assert!(plan.renamed <= plan.kept, "renamed past kept: {plan:?}");
}

#[test]
fn proof14_locale_grammar_segments() {
    // Locale segments were non-empty-alphanumeric only:
    // malformed territory/codeset/modifier spellings
    // parsed as real locales.
    use crate::i18n::Locale;
    for bad in [
        "fr_1",
        "fr_1234",
        "fr_FRANCE",
        "fr.---",
        "fr.UTF-8-",
        "fr@-",
        "fr@_",
    ] {
        assert_eq!(Locale::parse(bad), None, "{bad:?} parsed as a locale");
    }
    for good in ["fr", "fr-CA", "es-419", "fr_FR.UTF-8@euro", "de_DE"] {
        assert!(Locale::parse(good).is_some(), "{good:?} refused");
    }
}

#[test]
fn proof14_agent_audit_detail_identifies_ops() {
    // Control-action audit details recorded destination
    // and counts only: an edit deleting/renaming entries
    // could not be reconstructed from the audit log.
    let dir = tempdir14("agent-audit");
    let bytes = create_archive(
        CreateSpec::default(),
        &[item("a.txt", b"hi"), item("b.txt", b"yo")],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    use crate::agent::{AgentApi, AgentEditOp, AgentPermissions};
    let perms = AgentPermissions {
        can_read: true,
        can_read_content: true,
        can_control: true,
        can_overwrite: true,
        require_confirmation: false,
    };
    let mut api = AgentApi::new(doc, Some(dir.clone()), perms);
    let out = dir.join("edited.zip");
    api.edit(
        &[
            AgentEditOp::Delete { index: 0 },
            AgentEditOp::Rename {
                index: 1,
                new_name: "renamed.txt".into(),
            },
        ],
        &out,
        CreateSpec::default(),
        true,
        0,
    )
    .unwrap();
    let detail = &api.audit().last().unwrap().detail;
    assert!(
        detail.contains("delete") && detail.contains("renamed.txt"),
        "edit audit detail does not identify ops: {detail:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof14_queue_unreadable_dir_not_empty_success() {
    // An unreadable subdirectory was included as an empty
    // folder while the warning said it was skipped.
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir14("queue-unreadable");
    let tree = dir.join("tree");
    let locked = tree.join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::write(tree.join("a.txt"), b"hi").unwrap();
    std::fs::write(locked.join("secret.txt"), b"hi").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&locked).is_ok() {
        // Running as root: mode 000 does not make the
        // directory unreadable, so the shape cannot be
        // exercised here.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let mut queue = DropQueue::new();
    queue.add_paths(&[tree.clone()]);
    let expanded = queue.expand();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (items, warnings) = expanded.unwrap();
    assert!(
        items.iter().all(|i| !i.archive_name.contains("locked")),
        "unreadable dir included empty: {:?}",
        items.iter().map(|i| &i.archive_name).collect::<Vec<_>>()
    );
    assert!(
        warnings.iter().any(|w| w.contains("locked")),
        "unreadable dir unnamed in warnings: {warnings:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof14_entry_split_convert_extract_refused() {
    // A per-entry split flag (fragment of a set the doc
    // does not hold) planned convert-ready and extracted.
    let mut entry = forged_entry(0, "a.txt", 2);
    entry.split = true;
    let doc = doc14(vec![entry]);
    assert!(
        !doc.convert_plan(None).is_ready(),
        "split entry convert-planned ready"
    );
    let dir = tempdir14("split-entry");
    assert!(
        doc.extract(&[0], &dir.join("out"), Overwrite::Fail)
            .is_err(),
        "split entry extracted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
