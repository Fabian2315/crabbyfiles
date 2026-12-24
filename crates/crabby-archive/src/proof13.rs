//! Proof/depth round 13: hostile/false-ready shapes rounds
//! 1-12 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-13 commit/report.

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
fn doc13(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra13(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Flexible one-entry ZIP builder (proof12's, plus local
/// extra, archive comment, and a prefix region).
#[derive(Clone)]
struct Zip13 {
    name: String,
    method: u16,
    flags: u16,
    version_needed: u16,
    version_made_by: u16,
    internal_attrs: u16,
    external_attrs: u32,
    crc: u32,
    comp_field: u32,
    uncomp_field: u32,
    local_crc: u32,
    local_comp: u32,
    local_uncomp: u32,
    payload: Vec<u8>,
    descriptor: Vec<u8>,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    comment: Vec<u8>,
    archive_comment: Vec<u8>,
    prefix: Vec<u8>,
}
impl Default for Zip13 {
    fn default() -> Self {
        Self {
            name: "a.txt".into(),
            method: 0,
            flags: 0,
            version_needed: 20,
            version_made_by: 20,
            internal_attrs: 0,
            external_attrs: 0,
            crc: crate::strict::crc32(b"hi"),
            comp_field: 2,
            uncomp_field: 2,
            local_crc: crate::strict::crc32(b"hi"),
            local_comp: 2,
            local_uncomp: 2,
            payload: b"hi".to_vec(),
            descriptor: Vec::new(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            comment: Vec::new(),
            archive_comment: Vec::new(),
            prefix: Vec::new(),
        }
    }
}
fn build_zip13(z: &Zip13) -> Vec<u8> {
    let mut out = z.prefix.clone();
    let local_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&z.version_needed.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&z.local_crc.to_le_bytes());
    out.extend_from_slice(&z.local_comp.to_le_bytes());
    out.extend_from_slice(&z.local_uncomp.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.local_extra);
    out.extend_from_slice(&z.payload);
    out.extend_from_slice(&z.descriptor);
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
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&z.internal_attrs.to_le_bytes());
    out.extend_from_slice(&z.external_attrs.to_le_bytes());
    out.extend_from_slice(&local_offset.to_le_bytes());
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
    out.extend_from_slice(&(z.archive_comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&z.archive_comment);
    out
}

fn tar_block13(name: &[u8], typeflag: u8, data: &[u8], mutate: &dyn Fn(&mut [u8])) -> Vec<u8> {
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
fn tar13(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body13(records: &[(&str, &str)]) -> Vec<u8> {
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
fn pax_tar13(records: &[(&str, &str)]) -> Vec<u8> {
    tar13(vec![
        tar_block13(b"pax", b'x', &pax_body13(records), &|_| {}),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ])
}
fn ar_member13(name: &[u8], data: &[u8]) -> Vec<u8> {
    // GNU index/long-name tables claim no mtime or mode.
    let table = matches!(name, b"/" | b"//" | b"/SYM64/");
    let mut header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        String::from_utf8_lossy(name),
        if table { 0 } else { 1_700_000_000u64 },
        0,
        0,
        if table { 0 } else { 0o100644 },
        data.len()
    )
    .into_bytes();
    header.extend_from_slice(data);
    if data.len() % 2 == 1 {
        header.push(b'\n');
    }
    header
}
fn cpio_entry13(name: &str, mode: u32, data: &[u8], mutate: &dyn Fn(&mut [u32; 13])) -> Vec<u8> {
    let mut fields = [
        if name == "TRAILER!!!" { 0 } else { 1 },
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        (name.len() + 1) as u32,
        0,
    ];
    mutate(&mut fields);
    let mut out = b"070701".to_vec();
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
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
fn odc_entry13(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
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

// ------------------------------------------------------------ zip

#[test]
fn proof13_zip_prefix_smuggled_legacy_method() {
    // A complete local entry in the prefix region evaded
    // the smuggled-entry scan when its method was a legacy
    // assigned method (Implode/Reduced) outside the short
    // list the scan recognised: streaming readers extract
    // it, directory readers never see it.
    for method in [6u16, 1, 10, 98] {
        let mut prefix = Vec::new();
        prefix.extend_from_slice(b"PK\x03\x04");
        prefix.extend_from_slice(&20u16.to_le_bytes());
        prefix.extend_from_slice(&0u16.to_le_bytes());
        prefix.extend_from_slice(&method.to_le_bytes());
        prefix.extend_from_slice(&0u16.to_le_bytes());
        prefix.extend_from_slice(&0x21u16.to_le_bytes());
        prefix.extend_from_slice(&crate::strict::crc32(b"hi").to_le_bytes());
        prefix.extend_from_slice(&2u32.to_le_bytes());
        prefix.extend_from_slice(&2u32.to_le_bytes());
        prefix.extend_from_slice(&8u16.to_le_bytes());
        prefix.extend_from_slice(&0u16.to_le_bytes());
        prefix.extend_from_slice(b"evil.txt");
        prefix.extend_from_slice(b"hi");
        let data = build_zip13(&Zip13 {
            prefix,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "prefix smuggled method {method} entry audited clean: {:?}",
            audit_zip(&data).findings
        );
        let probe = crate::probe::probe_archive("a.zip", &data);
        assert!(
            !probe.warnings.is_empty(),
            "prefix smuggled method {method} entry probed clean"
        );
    }
}

#[test]
fn proof13_zip_local_zip64_must_carry_both_sizes() {
    // APPNOTE 4.5.3: the local-header ZIP64 extra MUST
    // include both sizes (both classic fields saturated).
    // A one-size local extra audited clean; readers that
    // assume the pair misread it.
    let one = extra13(0x0001, &2u64.to_le_bytes());
    for (comp_sat, uncomp_sat) in [(true, false), (false, true)] {
        let data = build_zip13(&Zip13 {
            version_needed: 45,
            comp_field: if comp_sat { 0xffff_ffff } else { 2 },
            uncomp_field: if uncomp_sat { 0xffff_ffff } else { 2 },
            local_comp: if comp_sat { 0xffff_ffff } else { 2 },
            local_uncomp: if uncomp_sat { 0xffff_ffff } else { 2 },
            local_extra: one.clone(),
            central_extra: one.clone(),
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "one-size local zip64 (comp_sat={comp_sat}) audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
    // Control: both saturated, 16-byte pair in both headers.
    let mut pair = 2u64.to_le_bytes().to_vec();
    pair.extend_from_slice(&2u64.to_le_bytes());
    let both = extra13(0x0001, &pair);
    let data = build_zip13(&Zip13 {
        version_needed: 45,
        comp_field: 0xffff_ffff,
        uncomp_field: 0xffff_ffff,
        local_comp: 0xffff_ffff,
        local_uncomp: 0xffff_ffff,
        local_extra: both.clone(),
        central_extra: both,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest both-sizes zip64 flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_aes_extra_central_only_refused() {
    // WinZip AE: the AES extra is stored in both headers.
    // Central-only left streaming readers unable to learn
    // strength/actual method, and audited clean.
    let aes = extra13(0x9901, &[2, 0, b'A', b'E', 1, 0, 0]);
    let base = Zip13 {
        method: 99,
        flags: 1,
        version_needed: 51,
        crc: 0,
        local_crc: 0,
        comp_field: 20,
        uncomp_field: 0,
        local_comp: 20,
        local_uncomp: 0,
        payload: vec![0; 20],
        central_extra: aes.clone(),
        ..Default::default()
    };
    let data = build_zip13(&base);
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "central-only AES extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    let data = build_zip13(&Zip13 {
        local_extra: aes,
        ..base
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest both-headers AES flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_asi_unix_extra_judged() {
    // ASi Unix extra (0x756e) was a duplicate-singleton
    // only: a symlink mode + escaping target in the extra
    // audited as a plain regular file, as did a truncated
    // body.
    let mut rest = Vec::new();
    rest.extend_from_slice(&(0o120777u16).to_be_bytes());
    rest.extend_from_slice(&11u32.to_be_bytes());
    rest.extend_from_slice(&0u16.to_be_bytes());
    rest.extend_from_slice(&0u16.to_be_bytes());
    rest.extend_from_slice(b"../evil.txt");
    let mut body = crate::strict::crc32(&rest).to_be_bytes().to_vec();
    body.extend_from_slice(&rest);
    let asi = extra13(0x756e, &body);
    let data = build_zip13(&Zip13 {
        version_made_by: (3 << 8) | 20,
        external_attrs: 0o100644 << 16,
        local_extra: asi.clone(),
        central_extra: asi,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "ASi symlink extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    let truncated = extra13(0x756e, &[1]);
    let data = build_zip13(&Zip13 {
        local_extra: truncated.clone(),
        central_extra: truncated,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "truncated ASi extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Control: regular-file ASi, no link target.
    let mut rest = Vec::new();
    rest.extend_from_slice(&(0o100644u16).to_be_bytes());
    rest.extend_from_slice(&0u32.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    let mut body = crate::strict::crc32(&rest).to_be_bytes().to_vec();
    body.extend_from_slice(&rest);
    let asi = extra13(0x756e, &body);
    let data = build_zip13(&Zip13 {
        version_made_by: (3 << 8) | 20,
        external_attrs: 0o100644 << 16,
        local_extra: asi.clone(),
        central_extra: asi,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest ASi extra flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_alternate_name_extras_named() {
    // ZipIt Macintosh (0x2605) and Xceed Unicode (0x554e)
    // extras carry an alternate filename some readers use
    // instead of the header name: the Unicode-path twin
    // split through a different tag, audited clean.
    let zipit = extra13(0x2605, b"ZPIT\x0b../evil.txtTEXTMACS");
    let data = build_zip13(&Zip13 {
        local_extra: zipit.clone(),
        central_extra: zipit,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "ZipIt alternate-name extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    let utf16: Vec<u8> = "../evil.txt"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let xceed = extra13(0x554e, &utf16);
    let data = build_zip13(&Zip13 {
        local_extra: xceed.clone(),
        central_extra: xceed,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "Xceed alternate-name extra audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_ux_extra_shape_dup_precedence() {
    // Info-ZIP Unix type-1 extra (0x5855 "UX") was entirely
    // unjudged: truncated bodies, duplicates, and UX-vs-UT
    // mtime precedence splits audited clean.
    let truncated = extra13(0x5855, &[1]);
    let data = build_zip13(&Zip13 {
        local_extra: truncated.clone(),
        central_extra: truncated,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "truncated UX extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    let mut ux_body = 1_700_000_000u32.to_le_bytes().to_vec();
    ux_body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    let ux = extra13(0x5855, &ux_body);
    let mut dup = ux.clone();
    dup.extend_from_slice(&ux);
    let data = build_zip13(&Zip13 {
        local_extra: ux.clone(),
        central_extra: dup,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "duplicate UX extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    // UX + UT with different mtimes: precedence split.
    let mut ut_body = vec![1u8];
    ut_body.extend_from_slice(&1_600_000_000u32.to_le_bytes());
    let mut both = ux.clone();
    both.extend_from_slice(&extra13(0x5455, &ut_body));
    let data = build_zip13(&Zip13 {
        local_extra: both.clone(),
        central_extra: both,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "UX+UT mtime split audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Control: UX alone, agreeing in both headers.
    let data = build_zip13(&Zip13 {
        local_extra: ux.clone(),
        central_extra: ux,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest UX extra flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_ut_local_only_named() {
    // UT extra claiming mtime in the local header MUST
    // carry it in the central header too; local-only was a
    // streaming-vs-directory timestamp split audited clean.
    let mut ut_body = vec![1u8];
    ut_body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    let data = build_zip13(&Zip13 {
        local_extra: extra13(0x5455, &ut_body),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "local-only UT extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    let ut = extra13(0x5455, &ut_body);
    let data = build_zip13(&Zip13 {
        local_extra: ut.clone(),
        central_extra: ut,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest UT extra flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_undefined_flag_option_bits() {
    // Bits 1/2 are deflate/implode options (bit 1 = LZMA
    // EOS) and bit 4 is reserved: undefined for the method
    // carrying them, yet the reserved-flag mask exempted
    // all of bits 0-5.
    let data = build_zip13(&Zip13 {
        flags: 0x0016,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "stored entry with option bits audited clean: {:?}",
        audit_zip(&data).findings
    );
    let data = build_zip13(&Zip13 {
        method: 8,
        flags: 0x0010,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "deflate entry with reserved bit 4 audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Control: deflate option bits on a deflate entry.
    let data = build_zip13(&Zip13 {
        method: 8,
        flags: 0x0006,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest deflate option bits flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof13_zip_version_needed_feature_minimums() {
    // Folder (2.0), traditional encryption (2.0), and the
    // AES actual method never raised the version-needed
    // minimum: a claim below the feature used splits
    // readers honouring the claim from readers honouring
    // the bytes.
    let folder = build_zip13(&Zip13 {
        name: "dir/".into(),
        version_needed: 10,
        crc: 0,
        local_crc: 0,
        comp_field: 0,
        uncomp_field: 0,
        local_comp: 0,
        local_uncomp: 0,
        payload: Vec::new(),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&folder).findings),
        "folder claiming version 10 audited clean: {:?}",
        audit_zip(&folder).findings
    );
    let encrypted = build_zip13(&Zip13 {
        flags: 1,
        version_needed: 10,
        comp_field: 14,
        local_comp: 14,
        payload: vec![0; 14],
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&encrypted).findings),
        "encrypted entry claiming version 10 audited clean: {:?}",
        audit_zip(&encrypted).findings
    );
    let aes = extra13(0x9901, &[2, 0, b'A', b'E', 1, 14, 0]);
    let aes_lzma = build_zip13(&Zip13 {
        method: 99,
        flags: 1,
        version_needed: 51,
        crc: 0,
        local_crc: 0,
        comp_field: 25,
        uncomp_field: 2,
        local_comp: 25,
        local_uncomp: 2,
        payload: vec![0; 25],
        local_extra: aes.clone(),
        central_extra: aes,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&aes_lzma).findings),
        "AES-LZMA claiming version 51 audited clean: {:?}",
        audit_zip(&aes_lzma).findings
    );
}

#[test]
fn proof13_zip_comment_encoding_judged() {
    // Flag bit 11 declares name *and* comment UTF-8; a
    // comment contradicting it (or non-ASCII with no flag)
    // was checked for control bytes only.
    let data = build_zip13(&Zip13 {
        flags: 0x0800,
        comment: vec![0xff, 0xfe],
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "UTF-8-flagged invalid comment audited clean: {:?}",
        audit_zip(&data).findings
    );
    let data = build_zip13(&Zip13 {
        comment: "café".as_bytes().to_vec(),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "non-ASCII unflagged comment audited clean: {:?}",
        audit_zip(&data).findings
    );
    let data = build_zip13(&Zip13 {
        archive_comment: vec![0xff, 0xfe],
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "invalid archive comment audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Control: UTF-8 flag with a UTF-8 comment.
    let data = build_zip13(&Zip13 {
        flags: 0x0800,
        comment: "café".as_bytes().to_vec(),
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest UTF-8 comment flagged: {:?}",
        audit_zip(&data).findings
    );
}

// ------------------------------------------------------------ gzip

fn gzip13(extra: &[u8], body: &[u8], crc: u32, isize: u32) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(extra);
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize.to_le_bytes());
    out
}
fn stored_deflate13(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunks = data.chunks(65535).peekable();
    if data.is_empty() {
        return vec![1, 0, 0, 0xff, 0xff];
    }
    while let Some(chunk) = chunks.next() {
        out.push(if chunks.peek().is_none() { 1 } else { 0 });
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[test]
fn proof13_gzip_bgzf_decoded_over_64k() {
    // BGZF blocks are at most 64 KiB before *and* after
    // compression; a correct-BSIZE block decoding to
    // 100,000 bytes audited clean (virtual offsets cannot
    // address it).
    // Real deflate body for 100,000 zeros (via tar.gz of a
    // zero file): the member fits 64 KiB compressed, so
    // BSIZE is honest, but it decodes past 64 KiB.
    let spec = CreateSpec {
        format: CreateFormat::TarGz,
        level: CompressionLevel::Normal,
    };
    let gz = create_archive(spec, &[item("zeros", &vec![0u8; 100_000])]).unwrap();
    let body = gz[10..gz.len() - 8].to_vec();
    let crc = u32::from_le_bytes(gz[gz.len() - 8..gz.len() - 4].try_into().unwrap());
    let isize = u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap());
    assert!(isize > 65536, "fixture decodes to {isize}");
    let total = 10 + 2 + 6 + body.len() + 8;
    assert!(total <= 65536, "fixture member is {total} bytes");
    let mut extra = b"BC".to_vec();
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(&((total - 1) as u16).to_le_bytes());
    let data = gzip13(&extra, &body, crc, isize);
    assert_eq!(data.len(), total);
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "BGZF block decoding past 64 KiB audited clean: {:?}",
        audit_gzip(&data).findings
    );
    // Control: honest small BGZF block.
    let zeros = vec![0u8; 1000];
    let body = stored_deflate13(&zeros);
    let total = 10 + 2 + 6 + body.len() + 8;
    let mut extra = b"BC".to_vec();
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(&((total - 1) as u16).to_le_bytes());
    let data = gzip13(
        &extra,
        &body,
        crate::strict::crc32(&zeros),
        zeros.len() as u32,
    );
    assert!(
        !any_non_info(&audit_gzip(&data).findings),
        "honest BGZF block flagged: {:?}",
        audit_gzip(&data).findings
    );
}

#[test]
fn proof13_gzip_dictzip_ra_and_reserved_subfield() {
    // dictzip RA random-access table shape and reserved
    // SI2=0 subfield ids were never judged: a forged RA
    // table sends random-access readers to wrong offsets
    // while generic gunzip ignores it.
    let empty_body = [1u8, 0, 0, 0xff, 0xff];
    // RA: VER=1 CHLEN=2 CHCNT=1 chunk=999 (body is 5 bytes).
    let mut ra = b"RA".to_vec();
    ra.extend_from_slice(&8u16.to_le_bytes());
    ra.extend_from_slice(&1u16.to_le_bytes());
    ra.extend_from_slice(&2u16.to_le_bytes());
    ra.extend_from_slice(&1u16.to_le_bytes());
    ra.extend_from_slice(&999u16.to_le_bytes());
    let data = gzip13(&ra, &empty_body, 0, 0);
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "forged dictzip RA table audited clean: {:?}",
        audit_gzip(&data).findings
    );
    // RA claiming 999 chunks it does not carry.
    let mut ra = b"RA".to_vec();
    ra.extend_from_slice(&6u16.to_le_bytes());
    ra.extend_from_slice(&1u16.to_le_bytes());
    ra.extend_from_slice(&58969u16.to_le_bytes());
    ra.extend_from_slice(&999u16.to_le_bytes());
    let data = gzip13(&ra, &empty_body, 0, 0);
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "truncated dictzip RA table audited clean: {:?}",
        audit_gzip(&data).findings
    );
    // Reserved subfield id (SI2 = 0).
    let data = gzip13(b"X\0\0\0", &empty_body, 0, 0);
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "reserved gzip subfield audited clean: {:?}",
        audit_gzip(&data).findings
    );
    // Control: RA table describing the actual body.
    let mut ra = b"RA".to_vec();
    ra.extend_from_slice(&8u16.to_le_bytes());
    ra.extend_from_slice(&1u16.to_le_bytes());
    ra.extend_from_slice(&58315u16.to_le_bytes());
    ra.extend_from_slice(&1u16.to_le_bytes());
    ra.extend_from_slice(&5u16.to_le_bytes());
    let data = gzip13(&ra, &empty_body, 0, 0);
    assert!(
        !any_non_info(&audit_gzip(&data).findings),
        "honest dictzip RA table flagged: {:?}",
        audit_gzip(&data).findings
    );
}

// ------------------------------------------------------------ tar / pax

#[test]
fn proof13_tar_volume_header_consumes_nothing() {
    // A volume header (V) consumed the pending pax size
    // override, hiding the whole following entry from the
    // audit; a V carrying data bytes was info-only.
    let data = tar13(vec![
        tar_block13(b"pax", b'x', &pax_body13(&[("size", "1024")]), &|_| {}),
        tar_block13(b"vol", b'V', b"", &|_| {}),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax size swallowed by volume header audited clean: {:?}",
        audit_tar(&data).findings
    );
    let hidden = tar_block13(b"evil.txt", b'0', b"hi", &|_| {});
    let data = tar13(vec![
        tar_block13(b"vol", b'V', &hidden, &|_| {}),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "volume header carrying an entry audited clean: {:?}",
        audit_tar(&data).findings
    );
    // Control: plain volume header between entries.
    let data = tar13(vec![
        tar_block13(b"vol", b'V', b"", &|_| {}),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest volume header flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof13_tar_override_header_identity_judged() {
    // Override headers (x/g/L/K/N) had mode/uid/gid/mtime
    // judged (proof12) but not their name/prefix/linkname
    // identity: pre-pax readers extract the override header
    // itself under that identity.
    let data = tar13(vec![
        tar_block13(
            b"../../evil",
            b'x',
            &pax_body13(&[("path", "a.txt")]),
            &|block| {
                block[157..168].copy_from_slice(b"/etc/passwd");
                block[345..356].copy_from_slice(b"../../evil\0");
            },
        ),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "override header traversal identity audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar13(vec![
        tar_block13(b"../../evil", b'L', b"a.txt\0", &|_| {}),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "longname header traversal name audited clean: {:?}",
        audit_tar(&data).findings
    );
    // Control: ordinary pax header name.
    let data = tar13(vec![
        tar_block13(
            b"PaxHeaders/a.txt",
            b'x',
            &pax_body13(&[("path", "a.txt")]),
            &|_| {},
        ),
        tar_block13(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest pax header flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof13_tar_magic_and_tail_padding_judged() {
    // Non-ustar magic, v7 headers with ustar-tail fields,
    // and non-zero header tail padding audited clean:
    // layout-assuming readers read prefix/uname/dev fields
    // the audit ignored.
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        block[257..263].copy_from_slice(b"evil\0\0");
        block[345..356].copy_from_slice(b"../../evil\0");
        block[329..337].copy_from_slice(b"0000001\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "forged tar magic with prefix audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        block[500..512].copy_from_slice(b"smuggledbyte");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "non-zero tar header tail padding audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        block[257..265].copy_from_slice(&[0; 8]);
        block[345..356].copy_from_slice(b"../../evil\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "v7 header with ustar prefix audited clean: {:?}",
        audit_tar(&data).findings
    );
    // Control: clean v7 header (zero tail).
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        block[257..265].copy_from_slice(&[0; 8]);
    })]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest v7 header flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof13_header_numeric_ranges_bounded() {
    // Proof12 bounded pax uid/gid/time overrides; the
    // header spellings of the same facts were unbounded:
    // base-256 uid 2^32 truncates to root in u32 readers.
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        block[108..116].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0]);
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "tar uid 2^32 audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = tar13(vec![tar_block13(b"a.txt", b'0', b"hi", &|block| {
        // Base-256 mtime = 253402300800 (year 10000).
        let mut field = [0u8; 12];
        field[0] = 0x80;
        field[7..12].copy_from_slice(&253_402_300_800u64.to_be_bytes()[3..8]);
        block[136..148].copy_from_slice(&field);
    })]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "tar mtime year 10000 audited clean: {:?}",
        audit_tar(&data).findings
    );
    // ar mtime field (12 decimal digits).
    let mut member = ar_member13(b"a.o/", b"hi");
    member[16..28].copy_from_slice(b"999999999999");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "ar mtime year ~33658 audited clean: {:?}",
        audit_ar(&data).findings
    );
    // cpio uid/gid = u32::MAX is the -1 sentinel.
    let mut data = cpio_entry13("a.txt", 0o100644, b"hi", &|f| {
        f[2] = u32::MAX;
        f[3] = u32::MAX;
    });
    data.extend_from_slice(&cpio_entry13("TRAILER!!!", 0, b"", &|_| {}));
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "cpio uid/gid -1 audited clean: {:?}",
        audit_cpio(&data).findings
    );
}

#[test]
fn proof13_pax_owner_name_override_judged() {
    // pax uname=root beside uid=1000: owner-name-lookup
    // extractors resolve root to uid 0, overriding the
    // audited uid. Empty uname overrides identity to
    // nothing.
    let data = pax_tar13(&[("uname", "root"), ("uid", "1000")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax uname=root with uid=1000 audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = pax_tar13(&[("uname", "")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax empty uname audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = pax_tar13(&[("uname", "alice"), ("uid", "1000")]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest pax uname flagged: {:?}",
        audit_tar(&data).findings
    );
    let data = pax_tar13(&[("uname", "root"), ("uid", "0")]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "consistent pax root owner flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof13_pax_privilege_metadata_keys_named() {
    // SCHILY xattr/ACL/fflags pax keys carry privilege
    // metadata honouring extractors apply (capabilities,
    // ACLs); key presence audited clean.
    for records in [
        vec![("SCHILY.xattr.security.capability", "AAAA")],
        vec![("SCHILY.acl.access", "user::rwx,group::rwx,other::rwx")],
        vec![("SCHILY.fflags", "uchg")],
        vec![("LIBARCHIVE.xattr.user.evil", "AAAA")],
    ] {
        let data = pax_tar13(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax privilege metadata {records:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
}

// ------------------------------------------------------------ ar / cpio

#[test]
fn proof13_ar_longname_table_validated_whole() {
    // Only referenced long-name table entries were judged;
    // unreferenced hostile entries in the table audited
    // clean (proof12 judged the whole symbol-string set).
    let table = ar_member13(b"//", b"good.txt/\n../../evil/\n\x1b[31m/\n");
    let member = ar_member13(b"/0", b"data");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&table);
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "hostile unreferenced longname entries audited clean: {:?}",
        audit_ar(&data).findings
    );
    let table = ar_member13(b"//", b"good.txt/\n/\n");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&table);
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "empty longname table entry audited clean: {:?}",
        audit_ar(&data).findings
    );
    let table = ar_member13(b"//", b"good.txt/");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&table);
    data.extend_from_slice(&member);
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "unterminated longname table audited clean: {:?}",
        audit_ar(&data).findings
    );
    // Control: clean table, referenced entry.
    let table = ar_member13(b"//", b"good.txt/\n");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&table);
    data.extend_from_slice(&member);
    assert!(
        !any_non_info(&audit_ar(&data).findings),
        "honest longname table flagged: {:?}",
        audit_ar(&data).findings
    );
}

#[test]
fn proof13_ar_symdef_mid_symbol_and_sorted() {
    // BSD SYMDEF string offsets could land mid-symbol
    // (forging a suffix symbol), and __.SYMDEF SORTED
    // need not be sorted.
    let make = |table_name: &[u8], pairs: &[(u32, u32)], strings: &[u8]| {
        // Member offset patched to the a.o member start.
        let mut body = ((pairs.len() * 8) as u32).to_le_bytes().to_vec();
        for (string_off, _) in pairs {
            body.extend_from_slice(&string_off.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        body.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        body.extend_from_slice(strings);
        let table = ar_member13(table_name, &body);
        let member = ar_member13(b"a.o/", b"data");
        let offset = (8 + table.len()) as u32;
        let mut table = table;
        for i in 0..pairs.len() {
            table[60 + 4 + i * 8 + 4..60 + 4 + i * 8 + 8].copy_from_slice(&offset.to_le_bytes());
        }
        let mut out = b"!<arch>\n".to_vec();
        out.extend_from_slice(&table);
        out.extend_from_slice(&member);
        out
    };
    let data = make(b"__.SYMDEF", &[(3, 0)], b"foobar\0");
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "mid-symbol SYMDEF offset audited clean: {:?}",
        audit_ar(&data).findings
    );
    let data = make(b"__.SYMDEF SORTED", &[(0, 0), (5, 0)], b"zsym\0asym\0");
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "unsorted SYMDEF SORTED audited clean: {:?}",
        audit_ar(&data).findings
    );
    let data = make(b"__.SYMDEF SORTED", &[(0, 0), (5, 0)], b"asym\0zsym\0");
    assert!(
        !any_non_info(&audit_ar(&data).findings),
        "honest SYMDEF SORTED flagged: {:?}",
        audit_ar(&data).findings
    );
}

#[test]
fn proof13_ar_member_header_grammar() {
    // Member mode type bits (dir/link/device) and short
    // name-field junk after the terminator / internal
    // slash audited clean: readers split on the name and
    // kind in the header field itself.
    for mode in [b"40755   ", b"120777  ", b"20644   "] {
        let mut member = ar_member13(b"a.o/", b"hi");
        member[40..48].copy_from_slice(mode);
        let mut data = b"!<arch>\n".to_vec();
        data.extend_from_slice(&member);
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "ar member mode {mode:?} audited clean: {:?}",
            audit_ar(&data).findings
        );
    }
    for name in [b"a.o/ junk".as_slice(), b"dir/a.o/".as_slice()] {
        let member = ar_member13(name, b"hi");
        let mut data = b"!<arch>\n".to_vec();
        data.extend_from_slice(&member);
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "ar member name {name:?} audited clean: {:?}",
            audit_ar(&data).findings
        );
    }
    // Control: permissions-only mode (type 0).
    let mut member = ar_member13(b"a.o/", b"hi");
    member[40..48].copy_from_slice(b"644     ");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&member);
    assert!(
        !any_non_info(&audit_ar(&data).findings),
        "perms-only ar mode flagged: {:?}",
        audit_ar(&data).findings
    );
}

#[test]
fn proof13_cpio_trailer_residual_identity() {
    // Trailer mtime and nlink=0 (newc), trailer mtime
    // (odc) audited clean: proof12's trailer test bundled
    // these with fields that were caught.
    let mut data = cpio_entry13("a.txt", 0o100644, b"hi", &|_| {});
    data.extend_from_slice(&cpio_entry13("TRAILER!!!", 0, b"", &|f| {
        f[4] = 0;
        f[5] = 1_700_000_000;
    }));
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "cpio trailer mtime/nlink audited clean: {:?}",
        audit_cpio(&data).findings
    );
    let mut data = odc_entry13("a.txt", 0o100644, b"hi");
    let mut trailer = odc_entry13("TRAILER!!!", 0, b"");
    trailer[48..59].copy_from_slice(b"00014550000");
    data.extend_from_slice(&trailer);
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "odc trailer mtime audited clean: {:?}",
        audit_cpio(&data).findings
    );
    // Control: plain trailers.
    let mut data = cpio_entry13("a.txt", 0o100644, b"hi", &|_| {});
    data.extend_from_slice(&cpio_entry13("TRAILER!!!", 0, b"", &|_| {}));
    assert!(
        !any_non_info(&audit_cpio(&data).findings),
        "honest cpio trailer flagged: {:?}",
        audit_cpio(&data).findings
    );
}

// ------------------------------------------------------------ app layer

#[test]
fn proof13_agent_sensitive_name_fold_spellings() {
    // The sensitive-name gate matched ASCII-lowercase
    // exactly, while the destination fold equates long-s
    // with s (and Kelvin with k): `.ſsh/authorized_keys`
    // read out through the agent facade.
    use crate::agent::{AgentApi, AgentPermissions};
    for name in [".ſsh/authorized_keys", "Kubeconfig", ".ſſh/config"] {
        let bytes = create_archive(CreateSpec::default(), &[item(name, b"SECRET")]).unwrap();
        let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        };
        let mut api = AgentApi::new(doc, Some(PathBuf::from("/tmp")), perms);
        assert!(
            api.read_entry(0, 0).is_err(),
            "sensitive fold spelling {name:?} read through agent"
        );
        assert!(
            api.actions()
                .iter()
                .filter(|a| matches!(a.name, "extract" | "convert" | "edit"))
                .all(|a| !a.allowed),
            "sensitive fold spelling {name:?} catalogued allowed"
        );
    }
}

#[test]
fn proof13_prefs_serializer_never_poisons() {
    // The serializer re-validates forged prefs so it cannot
    // poison the next load, but an over-long recent (past
    // the parser's 4096 cap) was written verbatim.
    let prefs = ArchivePrefs {
        recent: vec![PathBuf::from(format!("/tmp/{}.zip", "a".repeat(5000)))],
        ..Default::default()
    };
    let text = serialize_archive_prefs(&prefs);
    assert!(
        !parse_archive_prefs(&text).load_failed,
        "serialized prefs poison next load: {text:?}"
    );
}

#[test]
fn proof13_edit_replace_mtime_judged_by_plan() {
    // The edit plan shelled kept entries with the original
    // mtime, not the replacement's: a year-10000 replacement
    // planned ready and failed at execute; the converse
    // planned not-ready though execute would succeed.
    let doc = doc13(vec![forged_entry(0, "a.txt", 2)]);
    let plan = doc.edit_plan(&[EditOp::Replace {
        index: 0,
        data: b"new".to_vec(),
        modified_unix: Some(253_402_300_800),
    }]);
    assert!(!plan.is_ready(), "year-10000 replacement mtime ready");
    let mut entry = forged_entry(0, "a.txt", 2);
    entry.modified_unix = Some(253_402_300_800);
    let doc = doc13(vec![entry]);
    let plan = doc.edit_plan(&[EditOp::Replace {
        index: 0,
        data: b"new".to_vec(),
        modified_unix: Some(1_700_000_000),
    }]);
    assert!(
        plan.is_ready(),
        "valid replacement of out-of-range entry not ready: {:?}",
        plan.problems
    );
}

#[test]
fn proof13_health_forged_aggregate_not_clean() {
    // Forged health totals implying aggregate-over-budget /
    // extreme-ratio / over-cap listings read clean because
    // is_clean trusted the forged flags.
    let health = ListingHealth {
        files: 1,
        total_unpacked: 20 << 30,
        total_packed_known: 1,
        savings_ratio: Some(1.0),
        largest: vec![("a".into(), 20 << 30)],
        ..Default::default()
    };
    assert!(!health.is_clean(), "20 GiB forged health clean");
    let health = ListingHealth {
        files: 100_001,
        total_unpacked: 100_001,
        total_packed_known: 100_001,
        savings_ratio: Some(0.0),
        largest: vec![
            ("a".into(), 1),
            ("b".into(), 1),
            ("c".into(), 1),
            ("d".into(), 1),
            ("e".into(), 1),
        ],
        ..Default::default()
    };
    assert!(!health.is_clean(), "over-cap forged health clean");
    // Aggregate ratio past the allowance with unknown packed.
    let health = ListingHealth {
        files: 2,
        total_unpacked: 100 << 20,
        total_packed_known: 50 << 20,
        packed_unknown: 1,
        savings_ratio: Some(0.5),
        largest: vec![("a".into(), 60 << 20), ("b".into(), 40 << 20)],
        ..Default::default()
    };
    assert!(
        !health.is_clean(),
        "unknown-packed aggregate past allowance clean"
    );
}

#[test]
fn proof13_health_largest_names_judged() {
    // Forged largest-entry names were never judged: unsafe,
    // nested-archive, Windows-hostile, fold-duplicate, and
    // file-is-parent largest pairs read clean.
    for largest in [
        vec![("../evil.zip".into(), 60), ("CON.txt".into(), 40)],
        vec![("Docs/a.txt".into(), 60), ("docs/A.txt".into(), 40)],
        vec![("a".into(), 60), ("a/b".into(), 40)],
        vec![("dir\\evil.txt".into(), 60), ("b.txt".into(), 40)],
    ] {
        let health = ListingHealth {
            files: 2,
            total_unpacked: 100,
            total_packed_known: 50,
            savings_ratio: Some(0.5),
            largest,
            ..Default::default()
        };
        assert!(
            !health.is_clean(),
            "forged largest names clean: {:?}",
            health.largest
        );
    }
    let health = ListingHealth {
        files: 2,
        total_unpacked: 100,
        total_packed_known: 50,
        savings_ratio: Some(0.5),
        largest: vec![("a.txt".into(), 60), ("b.txt".into(), 40)],
        ..Default::default()
    };
    assert!(health.is_clean(), "honest health not clean");
}

#[test]
fn proof13_report_summaries_never_claim_impossible() {
    // Proof12 fixed count-mismatch verification claims;
    // empty/zero-byte and decrypted-past-kept forgeries
    // still claimed reopening verification.
    let summary = ConvertReport::default().summary(CreateFormat::Zip);
    assert!(
        !summary.contains("verified by reopening"),
        "empty convert report claims verification: {summary:?}"
    );
    let report = ConvertReport {
        files: 1,
        bytes_in: 2,
        bytes_out: 0,
        verified_entries: 1,
        ..Default::default()
    };
    assert!(
        !report
            .summary(CreateFormat::Zip)
            .contains("verified by reopening"),
        "zero-byte convert report claims verification"
    );
    let report = EditReport {
        kept: 1,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 1,
        encrypted_decrypted: 999,
        ..Default::default()
    };
    let summary = report.summary(CreateFormat::Zip);
    assert!(
        !summary.contains("verified by reopening") && !summary.contains("999"),
        "edit report claims impossible decryption: {summary:?}"
    );
    // Control: honest reports keep the claim, including a
    // delete-everything edit.
    let report = EditReport {
        deleted: 1,
        bytes_out: 22,
        verified_entries: 0,
        ..Default::default()
    };
    assert!(
        report.summary(CreateFormat::Zip).contains("verified"),
        "delete-everything edit lost verification claim"
    );
}

#[test]
fn proof13_probe_summary_names_warnings_sanitized() {
    // notable_summary ignored the warnings vector (a
    // smuggled-entry warning never reached the listing
    // summary) and embedded the container string raw.
    let probe = crate::probe::ArchiveProbe {
        container: Some("x\nSignatures verified"),
        warnings: vec!["smuggled entry at offset 0".into()],
        ..Default::default()
    };
    let summary = probe.notable_summary();
    assert!(
        summary.contains("smuggled") && !summary.contains('\n'),
        "probe summary drops warnings or forges a line: {summary:?}"
    );
}

#[test]
fn proof13_query_size_threshold_never_saturates() {
    // size: thresholds past u64::MAX saturated into a false
    // equality with a u64::MAX entry instead of matching
    // nothing (exact grammar, no repair).
    let e = forged_entry(0, "a.txt", u64::MAX);
    assert!(
        !entry_matches_query(&e, "size:=18446744073709551616"),
        "over-range size threshold saturated to MAX"
    );
    assert!(
        entry_matches_query(&e, "size:=18446744073709551615"),
        "exact MAX size threshold does not match"
    );
    assert!(
        !entry_matches_query(&e, "size:=99999999999999999999gb"),
        "over-range unit size threshold saturated"
    );
    assert!(
        !entry_matches_query(&e, "size:=18446744073709551615kb"),
        "unit-multiplied size threshold wrapped/saturated"
    );
}

#[test]
fn proof13_fold_indic_tibetan_decompositions() {
    // Canonical decompositions outside the Latin/Greek/
    // Cyrillic/Hebrew tables (Tibetan vowel signs, Indic
    // two-part vowels and nukta letters) folded apart from
    // their decomposed spellings.
    let pairs = [
        ("\u{0f73}.txt", "\u{0f71}\u{0f72}.txt"),
        ("\u{0f75}.txt", "\u{0f71}\u{0f74}.txt"),
        ("\u{0f81}.txt", "\u{0f71}\u{0f80}.txt"),
        ("\u{09cb}.txt", "\u{09c7}\u{09be}.txt"),
        ("\u{0b4b}.txt", "\u{0b47}\u{0b3e}.txt"),
        ("\u{0bca}.txt", "\u{0bc6}\u{0bbe}.txt"),
        ("\u{0d4a}.txt", "\u{0d46}\u{0d3e}.txt"),
        ("\u{0929}.txt", "\u{0928}\u{093c}.txt"),
        ("\u{0f43}.txt", "\u{0f42}\u{0fb7}.txt"),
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
fn proof13_invisible_format_tag_ranges() {
    // Tag/default-ignorable codepoints outside the covered
    // ranges (U+E0000, U+E0002-E001F, U+E0080-E00FF) slipped
    // name judging, preflight, and metadata sanitizing.
    for c in [
        '\u{e0000}',
        '\u{e0002}',
        '\u{e001f}',
        '\u{e0080}',
        '\u{e00ff}',
    ] {
        assert!(is_invisible_format(c), "{c:?} not invisible-format");
        let name = format!("evil{c}.txt");
        assert!(unsafe_entry_name(&name), "name with {c:?} not unsafe");
        assert!(
            !preflight_create(&[item(&name, b"1")]).is_ready(),
            "name with {c:?} preflighted ready"
        );
    }
}

#[test]
fn proof13_agent_catalog_link_special_blocked() {
    // The catalog called extract/convert allowed on
    // link/special-only archives whose verbs always refuse.
    use crate::agent::{AgentApi, AgentPermissions};
    let mut link = forged_entry(0, "link", 0);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let mut fifo = forged_entry(0, "pipe", 0);
    fifo.special = Some("fifo");
    for entry in [link, fifo] {
        let doc = doc13(vec![entry]);
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        };
        let api = AgentApi::new(doc, Some(PathBuf::from("/tmp")), perms);
        for action in api.actions() {
            if matches!(action.name, "extract" | "extract_replace" | "convert") {
                assert!(
                    !action.allowed,
                    "catalog allows {} on refused-kind archive",
                    action.name
                );
            }
        }
    }
}

#[test]
fn proof13_edit_plan_summary_names_warnings() {
    // The edit plan summary dropped plan warnings —
    // including the protection-loss warning the plan itself
    // records for a replaced encrypted entry.
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 2)],
        kept: 1,
        replaced: 1,
        total_unpacked: 2,
        warnings: vec!["a.txt was password-protected; its replacement is not encrypted".into()],
        ..Default::default()
    };
    assert!(plan.is_ready());
    assert!(
        plan.summary().contains("not encrypted"),
        "edit plan summary drops warning: {:?}",
        plan.summary()
    );
}

#[test]
fn proof13_debug_never_prints_payload() {
    // Derived Debug printed whole archive/entry payloads:
    // logging a doc or create item leaked contents and
    // flooded the log with up to 512 MiB of bytes.
    let secret = b"SECRET-PAYLOAD-MARKER".repeat(2000);
    let secret = secret.as_slice();
    let bytes = create_archive(CreateSpec::default(), &[item(".env", secret)]).unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    let debug = format!("{doc:?}");
    assert!(
        !debug.contains("SECRET") && debug.len() < 4096,
        "ArchiveDoc Debug leaks payload ({} chars)",
        debug.len()
    );
    let create = item("a.txt", secret);
    let debug = format!("{create:?}");
    assert!(
        !debug.contains("SECRET") && debug.len() < 512,
        "CreateItem Debug leaks payload: {debug:?}"
    );
    let op = EditOp::Replace {
        index: 0,
        data: secret.to_vec(),
        modified_unix: None,
    };
    let debug = format!("{op:?}");
    assert!(
        !debug.contains("SECRET") && debug.len() < 512,
        "EditOp Debug leaks payload: {debug:?}"
    );
    let op = EditOp::Add(item("a.txt", secret));
    let debug = format!("{op:?}");
    assert!(
        !debug.contains("SECRET"),
        "EditOp::Add Debug leaks payload: {debug:?}"
    );
}
