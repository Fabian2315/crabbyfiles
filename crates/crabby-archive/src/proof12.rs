//! Proof/depth round 12: hostile/false-ready shapes rounds
//! 1-11 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-12 commit/report.

use super::*;
use crate::strict::{
    audit_ar, audit_cpio, audit_destinations, audit_gzip, audit_tar, audit_zip, DestinationAudit,
};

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
fn extra12(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Flexible one-entry ZIP builder for descriptor/method/
/// version/extra shapes.
#[derive(Clone)]
struct Zip12 {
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
    central_extra: Vec<u8>,
    comment: Vec<u8>,
}
impl Default for Zip12 {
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
            central_extra: Vec::new(),
            comment: Vec::new(),
        }
    }
}
fn build_zip12(z: &Zip12) -> Vec<u8> {
    let mut out = Vec::new();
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
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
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
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&z.internal_attrs.to_le_bytes());
    out.extend_from_slice(&z.external_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset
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

fn tar_block12(name: &[u8], typeflag: u8, data: &[u8], mutate: &dyn Fn(&mut [u8])) -> Vec<u8> {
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
fn tar12(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body12(records: &[(&str, &str)]) -> Vec<u8> {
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
fn pax_tar12(records: &[(&str, &str)]) -> Vec<u8> {
    tar12(vec![
        tar_block12(b"pax", b'x', &pax_body12(records), &|_| {}),
        tar_block12(b"a.txt", b'0', b"hi", &|_| {}),
    ])
}
fn ar_member12(name: &[u8], data: &[u8]) -> Vec<u8> {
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
fn cpio_entry12(name: &str, mode: u32, data: &[u8], mutate: &dyn Fn(&mut [u32; 13])) -> Vec<u8> {
    // newc fields: ino,mode,uid,gid,nlink,mtime,size,devmaj,
    // devmin,rdevmaj,rdevmin,namesize,check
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
fn odc_entry12(name: &str, mode: u32, rdev: u32, data: &[u8]) -> Vec<u8> {
    // odc: magic 070707, dev,ino,mode,uid,gid,nlink,rdev,
    // mtime(11),namesize(6),filesize(11), all octal.
    let mut out = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0,
        if name == "TRAILER!!!" { 0 } else { 1 },
        mode,
        0,
        0,
        1,
        rdev,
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
fn proof12_zip64_descriptor_crc_is_four_bytes() {
    // APPNOTE: descriptor = CRC-32 (4) + comp (8) + uncomp
    // (8) in ZIP64. Reading three 8-byte fields accepted a
    // forged descriptor spec readers parse differently,
    // and refused the honest one.
    let payload = b"hello".to_vec();
    let crc = crate::strict::crc32(&payload);
    let mut z64_body = Vec::new();
    z64_body.extend_from_slice(&5u64.to_le_bytes()); // uncomp
    z64_body.extend_from_slice(&5u64.to_le_bytes()); // comp
    let base = Zip12 {
        flags: 0x0008,
        version_needed: 45,
        crc,
        comp_field: 0xffff_ffff,
        uncomp_field: 0xffff_ffff,
        local_crc: 0,
        local_comp: 0,
        local_uncomp: 0,
        payload: payload.clone(),
        central_extra: extra12(0x0001, &z64_body),
        ..Default::default()
    };
    let mut honest_desc = b"PK\x07\x08".to_vec();
    honest_desc.extend_from_slice(&crc.to_le_bytes());
    honest_desc.extend_from_slice(&5u64.to_le_bytes());
    honest_desc.extend_from_slice(&5u64.to_le_bytes());
    let honest = build_zip12(&Zip12 {
        descriptor: honest_desc,
        ..base.clone()
    });
    assert!(
        !any_non_info(&audit_zip(&honest).findings),
        "honest zip64 descriptor flagged: {:?}",
        audit_zip(&honest).findings
    );
    let mut forged_desc = b"PK\x07\x08".to_vec();
    forged_desc.extend_from_slice(&(crc as u64).to_le_bytes());
    forged_desc.extend_from_slice(&5u64.to_le_bytes());
    forged_desc.extend_from_slice(&5u64.to_le_bytes());
    let forged = build_zip12(&Zip12 {
        descriptor: forged_desc,
        ..base
    });
    assert!(
        any_non_info(&audit_zip(&forged).findings),
        "forged 8-byte-crc zip64 descriptor audited clean: {:?}",
        audit_zip(&forged).findings
    );
}

#[test]
fn proof12_zip_tiny_nondeflate_payloads_refused() {
    // A 1-byte bzip2/LZMA/zstd/xz stream cannot exist
    // (headers alone exceed it); only deflate had a floor.
    for (method, version) in [(12u16, 46u16), (14, 63), (93, 63), (95, 63)] {
        let data = build_zip12(&Zip12 {
            method,
            version_needed: version,
            crc: 0x1234_5678,
            comp_field: 1,
            uncomp_field: 1,
            local_crc: 0x1234_5678,
            local_comp: 1,
            local_uncomp: 1,
            payload: vec![0],
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "method {method} 1-byte payload audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
}

#[test]
fn proof12_zip_version_made_by_and_internal_attrs_judged() {
    // Version-made-by spec byte past 63 / unassigned host,
    // and reserved internal-attribute bits, audited clean.
    for (made_by, internal) in [(0xffffu16, 0u16), (20, 0xfffe), ((200u16 << 8) | 20, 0)] {
        let data = build_zip12(&Zip12 {
            version_made_by: made_by,
            internal_attrs: internal,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "made_by {made_by:#06x} internal {internal:#06x} audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
    // Control: unix host (3), spec 20, text bit set.
    let data = build_zip12(&Zip12 {
        version_made_by: (3 << 8) | 20,
        internal_attrs: 1,
        external_attrs: 0o100644 << 16,
        ..Default::default()
    });
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest made-by/internal flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof12_zip_unicode_comment_twin_controls_refused() {
    // The Unicode-comment twin was checked for shape/CRC/
    // UTF-8 only: bidi/escape text in the twin (the text
    // surfaces actually show) audited clean.
    for twin in ["evil\u{202e}txt", "a\u{1b}[31mb", "a\u{fe0f}b"] {
        let comment = b"plain".to_vec();
        let mut body = vec![1u8];
        body.extend_from_slice(&crate::strict::crc32(&comment).to_le_bytes());
        body.extend_from_slice(twin.as_bytes());
        let data = build_zip12(&Zip12 {
            central_extra: extra12(0x6375, &body),
            comment,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "unicode comment twin {twin:?} audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
}

// ------------------------------------------------------------ root spellings

#[test]
fn proof12_absolute_root_dir_spellings_refused() {
    // Only `.`/`./` are payload-root spellings. `/`, `//`,
    // `\` as a directory audited clean in destinations,
    // tar, cpio, and create, while ZIP refused them.
    for name in ["/", "//", "\\", "\\\\"] {
        let mut e = forged_entry(0, name, 0);
        e.is_dir = true;
        e.packed_size = Some(0);
        assert!(
            !audit_destinations(&[e]).is_shape_clean(),
            "destination dir {name:?} shape-clean"
        );
        assert!(
            !preflight_create(&[dir_item(name)]).is_ready(),
            "create dir {name:?} preflighted ready"
        );
        assert!(
            !crate::strict::audit_create_items(&[dir_item(name)]).is_ready(),
            "create dir {name:?} audit ready"
        );
    }
    for name in [b"/".as_slice(), b"\\".as_slice(), b"//".as_slice()] {
        let data = tar12(vec![tar_block12(name, b'5', b"", &|_| {})]);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "tar dir {name:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
    let mut cpio = cpio_entry12("/", 0o040755, b"", &|_| {});
    cpio.extend_from_slice(&cpio_entry12("TRAILER!!!", 0, b"", &|_| {}));
    assert!(
        any_non_info(&audit_cpio(&cpio).findings),
        "cpio dir / audited clean: {:?}",
        audit_cpio(&cpio).findings
    );
    // Controls: payload-root spellings stay benign.
    let mut e = forged_entry(0, "./", 0);
    e.is_dir = true;
    e.packed_size = Some(0);
    assert!(audit_destinations(&[e]).is_shape_clean());
    let data = tar12(vec![tar_block12(b"./", b'5', b"", &|_| {})]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "tar ./ flagged: {:?}",
        audit_tar(&data).findings
    );
}

// ------------------------------------------------------------ tar / pax

#[test]
fn proof12_tar_link_target_on_nonlink_judged() {
    // linkname/linkpath identity fields on regular/dir
    // entries were never classified.
    let header = tar12(vec![tar_block12(b"a.txt", b'0', b"hi", &|block| {
        block[157..157 + 11].copy_from_slice(b"../../evil\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&header).findings),
        "linkname on regular file audited clean: {:?}",
        audit_tar(&header).findings
    );
    let pax = pax_tar12(&[("linkpath", "/etc/passwd")]);
    assert!(
        any_non_info(&audit_tar(&pax).findings),
        "pax linkpath on regular file audited clean: {:?}",
        audit_tar(&pax).findings
    );
    let dir = tar12(vec![tar_block12(b"d/", b'5', b"", &|block| {
        block[157..157 + 11].copy_from_slice(b"../../evil\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&dir).findings),
        "linkname on directory audited clean: {:?}",
        audit_tar(&dir).findings
    );
    // Control: a real symlink to an internal target is a
    // named link warning, and plain files stay clean.
    let clean = tar12(vec![tar_block12(b"a.txt", b'0', b"hi", &|_| {})]);
    assert!(!any_non_info(&audit_tar(&clean).findings));
}

#[test]
fn proof12_tar_sparse_identity_incomplete_refused() {
    for records in [
        vec![("GNU.sparse.major", "1")],
        vec![("GNU.sparse.minor", "9")],
        vec![("GNU.sparse.name", "evil.txt")],
        vec![("GNU.sparse.major", "0"), ("GNU.sparse.minor", "1")],
        vec![("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0")],
    ] {
        let data = pax_tar12(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "sparse identity {records:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
    // Bad minor with an otherwise complete-looking set is
    // a refusal, not the generic sparse warning.
    let data = pax_tar12(&[
        ("GNU.sparse.major", "0"),
        ("GNU.sparse.minor", "9"),
        ("GNU.sparse.realsize", "10"),
        ("GNU.sparse.map", "0,2"),
    ]);
    assert!(
        audit_tar(&data)
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal && f.code.contains("sparse")),
        "sparse minor 9 not refused: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof12_tar_override_header_numeric_fields_judged() {
    // x/L headers skipped mode/uid/gid/mtime parsing.
    let body = pax_body12(&[("path", "a.txt")]);
    let pax = tar12(vec![
        tar_block12(b"pax", b'x', &body, &|block| {
            block[100..108].copy_from_slice(b"9999999\0");
            block[108..116].copy_from_slice(b"garbage\0");
        }),
        tar_block12(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&pax).findings),
        "pax header garbage mode/uid audited clean: {:?}",
        audit_tar(&pax).findings
    );
    let gnu = tar12(vec![
        tar_block12(b"././@LongLink", b'L', b"a.txt\0", &|block| {
            block[100..108].copy_from_slice(b"0007777\0"); // setuid+setgid+sticky+rwx
        }),
        tar_block12(b"a.txt", b'0', b"hi", &|_| {}),
    ]);
    assert!(
        any_non_info(&audit_tar(&gnu).findings),
        "longname header setuid mode audited clean: {:?}",
        audit_tar(&gnu).findings
    );
}

#[test]
fn proof12_pax_numeric_overrides_bounded() {
    let long_time = "9".repeat(30);
    let long_frac = format!("1.{}", "9".repeat(100));
    for records in [
        vec![("mtime", long_time.as_str())],
        vec![("atime", long_frac.as_str())],
        vec![("uid", "18446744073709551615")],
        vec![("gid", "4294967296")],
        vec![("SCHILY.devmajor", "18446744073709551615")],
    ] {
        let data = pax_tar12(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax numeric {records:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
    let data = pax_tar12(&[("mtime", "1700000000.5"), ("uid", "1000")]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest pax numerics flagged: {:?}",
        audit_tar(&data).findings
    );
}

// ------------------------------------------------------------ gzip / ar / cpio

#[test]
fn proof12_gzip_fname_path_and_later_member_header_judged() {
    let spec = CreateSpec {
        format: CreateFormat::TarGz,
        level: CompressionLevel::Normal,
    };
    let clean = create_archive(spec, &[item("a.txt", b"hi")]).unwrap();
    // FNAME with directory components: rebuild header with
    // FNAME flag and a path, body/trailer unchanged.
    let mut evil = Vec::new();
    evil.extend_from_slice(&clean[..3]);
    evil.push(clean[3] | 0x08);
    evil.extend_from_slice(&clean[4..10]);
    evil.extend_from_slice(b"dir/evil.txt\0");
    evil.extend_from_slice(&clean[10..]);
    assert!(
        any_non_info(&audit_gzip(&evil).findings),
        "gzip FNAME path audited clean: {:?}",
        audit_gzip(&evil).findings
    );
    // Later concatenated member XFL/OS unjudged.
    let mut second = clean.clone();
    second[8] = 99;
    second[9] = 200;
    let mut concat = clean.clone();
    concat.extend_from_slice(&second);
    assert!(
        audit_gzip(&concat)
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info
                && (f.code.contains("xfl") || f.code.contains("os"))),
        "later gzip member XFL/OS not named: {:?}",
        audit_gzip(&concat).findings
    );
}

#[test]
fn proof12_ar_late_longname_table_judged() {
    let member = ar_member12(b"a.o/", b"\x7fELFdata");
    let table = ar_member12(b"//", b"longname.txt/\n");
    let long = ar_member12(b"/0", b"data");
    // Honest: table first.
    let mut clean = b"!<arch>\n".to_vec();
    clean.extend_from_slice(&table);
    clean.extend_from_slice(&member);
    clean.extend_from_slice(&long);
    assert!(
        !any_non_info(&audit_ar(&clean).findings),
        "honest ar longname table flagged: {:?}",
        audit_ar(&clean).findings
    );
    let mut late = b"!<arch>\n".to_vec();
    late.extend_from_slice(&member);
    late.extend_from_slice(&table);
    late.extend_from_slice(&long);
    assert!(
        audit_ar(&late)
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info && f.code.contains("long")),
        "late ar longname table audited clean: {:?}",
        audit_ar(&late).findings
    );
}

#[test]
fn proof12_ar_symbol_strings_empty_and_control_refused() {
    let member = ar_member12(b"a.o/", b"\x7fELFdata");
    let make = |strings: &[u8]| {
        let mut table_data = 1u32.to_be_bytes().to_vec();
        // Offset of a.o member: global magic + table member.
        let table_len = 60 + 4 + 4 + strings.len() + (strings.len() % 2);
        let _ = table_len;
        table_data.extend_from_slice(&[0, 0, 0, 0]); // patched below
        table_data.extend_from_slice(strings);
        let table = ar_member12(b"/", &table_data);
        let offset = (8 + table.len()) as u32;
        let mut table = table;
        table[60 + 4..60 + 8].copy_from_slice(&offset.to_be_bytes());
        let mut out = b"!<arch>\n".to_vec();
        out.extend_from_slice(&table);
        out.extend_from_slice(&member);
        out
    };
    assert!(
        !any_non_info(&audit_ar(&make(b"sym\0")).findings),
        "honest ar symbols flagged: {:?}",
        audit_ar(&make(b"sym\0")).findings
    );
    for strings in [&b"sym\0\0"[..], b"\0sym\0", b"a\nb\0", b"a\x1b[31mb\0"] {
        let data = make(strings);
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "ar symbols {strings:?} audited clean: {:?}",
            audit_ar(&data).findings
        );
    }
}

#[test]
fn proof12_cpio_variant_and_identity_gaps() {
    // Mixed newc (070701) + CRC (070702) in one segment.
    let mut mixed = cpio_entry12("a.txt", 0o100644, b"hi", &|_| {});
    let mut crc_entry = cpio_entry12("b.txt", 0o100644, b"hi", &|f| {
        f[12] = b'h' as u32 + b'i' as u32;
    });
    crc_entry[..6].copy_from_slice(b"070702");
    mixed.extend_from_slice(&crc_entry);
    mixed.extend_from_slice(&cpio_entry12("TRAILER!!!", 0, b"", &|_| {}));
    assert!(
        any_non_info(&audit_cpio(&mixed).findings),
        "mixed newc/CRC cpio audited clean: {:?}",
        audit_cpio(&mixed).findings
    );
    // odc rdev on a regular file (proof11 fixed newc only).
    let mut odc = odc_entry12("a.txt", 0o100644, 1, b"hi");
    odc.extend_from_slice(&odc_entry12("TRAILER!!!", 0, 0, b""));
    assert!(
        any_non_info(&audit_cpio(&odc).findings),
        "odc rdev on regular file audited clean: {:?}",
        audit_cpio(&odc).findings
    );
    let mut odc_clean = odc_entry12("a.txt", 0o100644, 0, b"hi");
    odc_clean.extend_from_slice(&odc_entry12("TRAILER!!!", 0, 0, b""));
    assert!(
        !any_non_info(&audit_cpio(&odc_clean).findings),
        "clean odc flagged: {:?}",
        audit_cpio(&odc_clean).findings
    );
    // Trailer identity fields nonzero.
    let mut trailer = cpio_entry12("a.txt", 0o100644, b"hi", &|_| {});
    trailer.extend_from_slice(&cpio_entry12("TRAILER!!!", 0, b"", &|f| {
        f[0] = 99; // ino
        f[2] = 1000; // uid
        f[4] = 999; // nlink
        f[5] = 1_700_000_000; // mtime
        f[7] = 1; // devmajor
    }));
    assert!(
        any_non_info(&audit_cpio(&trailer).findings),
        "cpio trailer identity fields audited clean: {:?}",
        audit_cpio(&trailer).findings
    );
}

// ------------------------------------------------------------ forged verdicts / fold / prefs

#[test]
fn proof12_forged_destination_totals_not_shape_clean() {
    let mut dest = DestinationAudit::default();
    dest.totals.entries = 200_000;
    dest.totals.files = 200_000;
    dest.totals.total_unpacked = Some(0);
    dest.totals.total_packed_known = Some(0);
    dest.totals.packed_unknown = 999;
    assert!(!dest.is_shape_clean(), "over-cap forged totals clean");
    let mut dest = DestinationAudit::default();
    dest.totals.entries = 1;
    dest.totals.files = 1;
    dest.totals.total_unpacked = Some(10);
    dest.totals.total_packed_known = Some(10);
    dest.totals.largest = Some(100);
    assert!(!dest.is_shape_clean(), "largest past total clean");
    dest.totals.largest = Some(10);
    dest.totals.packed_unknown = 2;
    assert!(!dest.is_shape_clean(), "packed_unknown past files clean");
    dest.totals.packed_unknown = 0;
    dest.totals.dirs_with_data = 1;
    assert!(!dest.is_shape_clean(), "dirs_with_data without dirs clean");
    // Control.
    dest.totals.dirs_with_data = 0;
    assert!(dest.is_shape_clean(), "honest forged totals not clean");
}

#[test]
fn proof12_fold_two_mark_latin_ext_additional() {
    // Two-mark precomposed letters folded with only the
    // first mark: they collided with the one-mark letter
    // and folded apart from their decomposed spelling.
    let pairs = [
        ("\u{1e08}.txt", "C\u{0327}\u{0301}.txt"),
        ("\u{1e14}.txt", "E\u{0304}\u{0300}.txt"),
        ("\u{1e16}.txt", "E\u{0304}\u{0301}.txt"),
        ("\u{1e1c}.txt", "E\u{0327}\u{0306}.txt"),
        ("\u{1e2e}.txt", "I\u{0308}\u{0301}.txt"),
        ("\u{1e38}.txt", "L\u{0323}\u{0304}.txt"),
        ("\u{1e4c}.txt", "O\u{0303}\u{0301}.txt"),
        ("\u{1e4e}.txt", "O\u{0303}\u{0308}.txt"),
        ("\u{1e50}.txt", "O\u{0304}\u{0300}.txt"),
        ("\u{1e52}.txt", "O\u{0304}\u{0301}.txt"),
        ("\u{1e5c}.txt", "R\u{0323}\u{0304}.txt"),
        ("\u{1e64}.txt", "S\u{0301}\u{0307}.txt"),
        ("\u{1e66}.txt", "S\u{030c}\u{0307}.txt"),
        ("\u{1e68}.txt", "S\u{0323}\u{0307}.txt"),
        ("\u{1e78}.txt", "U\u{0303}\u{0301}.txt"),
        ("\u{1e7a}.txt", "U\u{0304}\u{0308}.txt"),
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
    // And they must not collide with the one-mark letter.
    assert!(
        !names_collide_windows("\u{1e14}.txt", "\u{0112}.txt"),
        "two-mark letter collided with one-mark letter"
    );
}

#[test]
fn proof12_prefs_recent_parent_spelling_duplicate() {
    // `/tmp/../tmp/a.zip` is `/tmp/a.zip`: the recent
    // dedupe kept both spellings as two recents.
    let prefs = parse_archive_prefs("recent=/tmp/a.zip\nrecent=/tmp/../tmp/a.zip\n");
    assert!(
        prefs.load_failed,
        "parent-spelling duplicate recent accepted: {:?}",
        prefs.recent
    );
    let mut prefs = ArchivePrefs::default();
    prefs.note_opened(Path::new("/tmp/a.zip"));
    prefs.note_opened(Path::new("/tmp/../tmp/a.zip"));
    assert_eq!(prefs.recent.len(), 1, "note_opened kept both spellings");
    // Over-long recent the note_opened gate refuses must
    // not load either.
    let long = format!("recent=/{}.zip\n", "a".repeat(5000));
    assert!(
        parse_archive_prefs(&long).load_failed,
        "over-long recent loaded"
    );
}

#[test]
fn proof12_health_largest_sum_and_empty_total_consistency() {
    // Largest entries are files: their sizes cannot sum
    // past the total, and all-empty files total zero.
    let mut health = ListingHealth {
        files: 2,
        total_unpacked: 100,
        total_packed_known: 50,
        savings_ratio: Some(0.5),
        largest: vec![("a".into(), 60), ("b".into(), 60)],
        ..Default::default()
    };
    assert!(!health.is_clean(), "largest sum past total clean");
    health.largest = vec![("a".into(), 60), ("b".into(), 40)];
    assert!(health.is_clean(), "honest health not clean");
    health.empty_files = 2;
    assert!(!health.is_clean(), "all-empty files with total clean");
    health.empty_files = 0;
    health.largest = vec![("a".into(), 100), ("b".into(), 0)];
    assert!(
        !health.is_clean(),
        "zero-size largest with no empty files clean"
    );
}

#[test]
fn proof12_root_spelling_health_and_edit_plan() {
    let mut e = forged_entry(0, "/", 0);
    e.is_dir = true;
    e.packed_size = Some(0);
    assert!(!analyze_listing(&[e]).is_clean(), "health / dir clean");
    let plan = EditPlan {
        resulting: vec![("/".into(), true, 0)],
        kept: 1,
        total_unpacked: 0,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "edit plan / dir ready");
    let plan = EditPlan {
        resulting: vec![("./".into(), true, 0)],
        kept: 1,
        total_unpacked: 0,
        ..Default::default()
    };
    assert!(plan.is_ready(), "edit plan ./ dir not ready");
}

#[test]
fn proof12_report_summaries_do_not_claim_unverified() {
    // Forged reports: verified_entries disagreeing with
    // the entry counts must not summarize as verified.
    let report = ConvertReport {
        files: 1,
        directories: 0,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 0,
        ..Default::default()
    };
    let summary = report.summary(CreateFormat::Zip);
    assert!(
        !summary.contains("verified by reopening"),
        "convert summary claims verification it lacks: {summary:?}"
    );
    let report = EditReport {
        kept: 1,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 0,
        ..Default::default()
    };
    let summary = report.summary(CreateFormat::Zip);
    assert!(
        !summary.contains("verified by reopening"),
        "edit summary claims verification it lacks: {summary:?}"
    );
    // Honest reports keep the claim.
    let report = ConvertReport {
        files: 1,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 1,
        ..Default::default()
    };
    assert!(report.summary(CreateFormat::Zip).contains("verified"));
}

// ------------------------------------------------------------ tranche 2 (late audits)

fn doc12(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}

#[test]
fn proof12_convert_plan_unreadable_methods_and_mtime() {
    // Method gate was ZIP-only: RAR unknown method and 7z
    // BCJ planned Ready, then convert failed mid-read.
    let mut e = forged_entry(0, "odd.txt", 2);
    e.method = "RAR method 6".into();
    e.detail = "lists only: rar5 unknown compression method".into();
    let mut doc = doc12(vec![e]);
    doc.format = ArchiveKind::Core(ArchiveFormat::Rar);
    assert!(
        !doc.convert_plan(None).is_ready(),
        "RAR unknown method ready"
    );
    let mut e = forged_entry(0, "odd.txt", 2);
    e.method = "BCJ+LZMA".into();
    let mut doc = doc12(vec![e]);
    doc.format = ArchiveKind::Core(ArchiveFormat::SevenZip);
    assert!(!doc.convert_plan(None).is_ready(), "7z BCJ ready");
    // Out-of-range mtime the writer refuses planned Ready.
    let mut e = forged_entry(0, "a.txt", 2);
    e.modified_unix = Some(253_402_300_800);
    let doc = doc12(vec![e]);
    assert!(!doc.convert_plan(None).is_ready(), "year-10000 mtime ready");
    // Controls stay ready.
    let doc = doc12(vec![forged_entry(0, "a.txt", 2)]);
    assert!(
        doc.convert_plan(None).is_ready(),
        "honest convert not ready"
    );
}

#[test]
fn proof12_preview_zero_head_and_special_label() {
    let bytes = create_archive(
        CreateSpec::default(),
        &[item("bin.dat", b"\x00\xff\xfe\x01")],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    match doc.preview_entry(0, 0).unwrap() {
        EntryPreview::Binary { .. } => {}
        other => panic!("binary entry at max_bytes=0 previewed as {other:?}"),
    }
    let mut e = forged_entry(0, "pipe", 0);
    e.special = Some("fifo");
    let doc = doc12(vec![e]);
    let err = doc.preview_entry(0, 16).unwrap_err().to_string();
    assert!(
        err.contains("fifo") && !err.contains("link entry"),
        "fifo preview mislabelled: {err:?}"
    );
}

#[test]
fn proof12_overlong_query_sentinel_unmatchable() {
    let e = forged_entry(0, "\u{0}query-too-long", 1);
    assert!(
        !entry_matches_query(&e, &"x".repeat(4097)),
        "over-long query matched its sentinel name"
    );
}

#[test]
fn proof12_listing_summary_links_specials_dir_payload() {
    let mut link = forged_entry(0, "link", 0);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let doc = doc12(vec![link]);
    let summary = doc.listing_summary();
    assert!(
        summary.to_ascii_lowercase().contains("link") && !summary.contains("1 files"),
        "link-only summary: {summary:?}"
    );
    let mut dir = forged_entry(0, "d/", 1 << 30);
    dir.is_dir = true;
    dir.packed_size = Some(1 << 30);
    let doc = doc12(vec![dir]);
    let summary = doc.listing_summary();
    assert!(
        summary.to_ascii_lowercase().contains("director")
            || summary.to_ascii_lowercase().contains("folder"),
        "payload-dir summary hides it: {summary:?}"
    );
}

#[test]
fn proof12_link_unknown_kind_and_absolute_entry() {
    // Generic kind may be a hardlink: root-relative judging
    // is the conservative class, not symlink-relative.
    assert_ne!(
        classify_link_target("a/b/link", Some("link"), "../outside"),
        LinkEscape::Internal,
        "unknown-kind link judged internal"
    );
    assert_ne!(
        classify_link_target("a/b/link", None, "../outside"),
        LinkEscape::Internal,
        "kindless link judged internal"
    );
    // The link itself outside the root is not internal.
    assert!(classify_link_target("/a/link", Some("symlink"), "../etc").escapes());
    assert!(classify_link_target("C:/a/link", Some("symlink"), "../etc").escapes());
    // Controls.
    assert_eq!(
        classify_link_target("a/b/link", Some("symlink"), "../outside"),
        LinkEscape::Internal
    );
}

#[test]
fn proof12_prefs_nonutf8_recent_not_mangled() {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let path = PathBuf::from(std::ffi::OsString::from_vec(b"/tmp/\xff.zip".to_vec()));
        let prefs = ArchivePrefs {
            recent: vec![path],
            ..Default::default()
        };
        let text = serialize_archive_prefs(&prefs);
        assert!(
            !text.contains('\u{fffd}'),
            "non-UTF-8 recent serialized lossy: {text:?}"
        );
        assert!(
            !text.contains("recent="),
            "non-UTF-8 recent written at all: {text:?}"
        );
    }
}

#[test]
fn proof12_report_summaries_name_warnings() {
    let report = ConvertReport {
        files: 1,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 1,
        warnings: vec!["maintainer scripts dropped".into()],
        ..Default::default()
    };
    assert!(
        report
            .summary(CreateFormat::Zip)
            .contains("maintainer scripts dropped"),
        "convert summary drops warnings: {:?}",
        report.summary(CreateFormat::Zip)
    );
    let report = EditReport {
        kept: 1,
        bytes_in: 2,
        bytes_out: 100,
        verified_entries: 1,
        warnings: vec!["executable bits dropped".into()],
        ..Default::default()
    };
    assert!(
        report
            .summary(CreateFormat::Zip)
            .contains("executable bits dropped"),
        "edit summary drops warnings: {:?}",
        report.summary(CreateFormat::Zip)
    );
}

#[test]
fn proof12_probe_disk_number_overflow() {
    let probe = crate::probe::ArchiveProbe {
        zip: Some(crate::probe::ZipProbe {
            zip64: true,
            multi_disk: true,
            disk_number: u32::MAX,
            entries_total: 0,
            central_dir_size: 0,
            central_dir_offset: 0,
            comment_len: 0,
            encrypted_entries: Some(0),
            aes_entries: Some(0),
            strong_encryption: false,
            strong_encryption_unknown: false,
            directory_disagreement: false,
            security_extras: false,
            local_disagreement: false,
        }),
        ..Default::default()
    };
    let summary = probe.notable_summary();
    assert!(
        !summary.contains("disk 0"),
        "disk overflow wrapped: {summary:?}"
    );
}

#[test]
fn proof12_forged_edit_plan_and_health_shape() {
    let plan = EditPlan {
        resulting: vec![("a".into(), false, 0), ("a/b".into(), false, 0)],
        kept: 2,
        total_unpacked: 0,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "file-is-parent edit plan ready");
    let health = ListingHealth {
        files: 1,
        total_unpacked: 100,
        total_packed_known: 50,
        savings_ratio: Some(0.5),
        largest: Vec::new(),
        ..Default::default()
    };
    assert!(
        !health.is_clean(),
        "health with no largest for its file clean"
    );
}

#[test]
fn proof12_agent_no_read_no_disclosure() {
    use crate::agent::{AgentApi, AgentPermissions};
    let bytes = create_archive(CreateSpec::default(), &[item(".env", b"SECRET=x")]).unwrap();
    let doc = ArchiveDoc::open_bytes("secret.zip".into(), bytes).unwrap();
    let perms = AgentPermissions {
        can_read: false,
        can_read_content: false,
        can_control: true,
        can_overwrite: true,
        require_confirmation: false,
    };
    let api = AgentApi::new(doc, Some(PathBuf::from("/tmp")), perms);
    for action in api.actions() {
        assert!(
            !action.reason.contains("sensitive")
                && !action.reason.contains("encrypted")
                && !action.reason.contains("empty archive"),
            "catalog leaks contents without can_read: {} {:?}",
            action.name,
            action.reason
        );
    }
}

#[test]
fn proof12_locale_exact_grammar() {
    use crate::i18n::Locale;
    assert_eq!(Locale::parse("fr_!!!"), None);
    assert_eq!(Locale::parse("fr_FR.UTF-8.extra"), None);
    assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
    assert_eq!(
        Locale::from_env_with(|k| match k {
            "CRABBY_ARCHIVE_LOCALE" => Some(String::new()),
            "LANG" => Some("fr_FR".into()),
            _ => None,
        }),
        Locale::Fr,
        "empty explicit locale blocked fallback"
    );
}

#[test]
fn proof12_fold_hebrew_combining_class() {
    // U+05C7 class 18 sorts before U+05C4 class 230.
    assert!(
        names_collide_windows(
            "\u{05d0}\u{05c4}\u{05c7}.txt",
            "\u{05d0}\u{05c7}\u{05c4}.txt"
        ),
        "hebrew mark order folds apart: {:?} vs {:?}",
        windows_fold("\u{05d0}\u{05c4}\u{05c7}.txt"),
        windows_fold("\u{05d0}\u{05c7}\u{05c4}.txt")
    );
}
