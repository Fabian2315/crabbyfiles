//! Proof/depth round 15: hostile/false-ready shapes rounds
//! 1-14 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-15 commit/report.

use super::*;
use crate::strict::{audit_gzip, audit_tar, audit_zip, parse_pax_records};

fn item15(name: &str, data: &[u8]) -> CreateItem {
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
fn doc15(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item15("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra15(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Clone)]
struct Zip15 {
    name: String,
    method: u16,
    flags: u16,
    external_attrs: u32,
    payload: Vec<u8>,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    comment: Vec<u8>,
    dos_time: u16,
    dos_date: u16,
}
impl Default for Zip15 {
    fn default() -> Self {
        Self {
            name: "a.txt".into(),
            method: 0,
            flags: 0,
            external_attrs: 0,
            payload: b"hi".to_vec(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            comment: Vec::new(),
            dos_time: 0,
            dos_date: 0x21,
        }
    }
}
fn build_zip15(z: &Zip15) -> Vec<u8> {
    let crc = crate::strict::crc32(&z.payload);
    let size = z.payload.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&z.dos_time.to_le_bytes());
    out.extend_from_slice(&z.dos_date.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.local_extra);
    out.extend_from_slice(&z.payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&z.dos_time.to_le_bytes());
    out.extend_from_slice(&z.dos_date.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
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

fn tar_block15(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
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
    let sum: u32 = block.iter().map(|&b| b as u32).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = block;
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
fn tar15(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body15(records: &[(&str, &str)]) -> Vec<u8> {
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
fn pax_tar15(records: &[(&str, &str)]) -> Vec<u8> {
    tar15(vec![
        tar_block15(b"pax", b'x', &pax_body15(records)),
        tar_block15(b"a.txt", b'0', b"hi"),
    ])
}
fn stored_deflate15(data: &[u8]) -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    out.extend_from_slice(data);
    out
}
fn gzip15(flags: u8, extra: &[u8], mtime: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags];
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&[0, 255]);
    if flags & 0x04 != 0 {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    out.extend_from_slice(&stored_deflate15(body));
    out.extend_from_slice(&crate::strict::crc32(body).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out
}
fn agent15(doc: ArchiveDoc) -> crate::agent::AgentApi {
    agent15_root(doc, PathBuf::from("/tmp"))
}
fn agent15_root(doc: ArchiveDoc, root: PathBuf) -> crate::agent::AgentApi {
    use crate::agent::{AgentApi, AgentPermissions};
    AgentApi::new(
        doc,
        Some(root),
        AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        },
    )
}
fn action_allowed(api: &crate::agent::AgentApi, name: &str) -> bool {
    api.actions()
        .iter()
        .find(|a| a.name == name)
        .is_some_and(|a| a.allowed)
}

// ------------------------------------------------------------ zip

#[test]
fn proof15_zip_unicode_comment_twin_differs_from_ascii_comment() {
    // Twin CRC matches the header comment, but the twin
    // text itself is a different comment than the ASCII
    // header comment every other reader shows.
    let mut body = vec![1u8];
    body.extend_from_slice(&crate::strict::crc32(b"hello").to_le_bytes());
    body.extend_from_slice(b"evil");
    let data = build_zip15(&Zip15 {
        central_extra: extra15(0x6375, &body),
        comment: b"hello".to_vec(),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "unicode-comment twin differing from ASCII comment audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof15_zip_ut_atime_ctime_local_central_disagree() {
    // Full UT bodies in both headers, mtime agreeing but
    // atime/ctime split: only mtime was compared.
    let ut = |atime: u32, ctime: u32| {
        let mut body = vec![0x07u8];
        body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        body.extend_from_slice(&atime.to_le_bytes());
        body.extend_from_slice(&ctime.to_le_bytes());
        extra15(0x5455, &body)
    };
    let data = build_zip15(&Zip15 {
        local_extra: ut(100, 200),
        central_extra: ut(999, 888),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "UT atime/ctime local/central split audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof15_zip_asi_sentinel_ids_and_nonutf8_target() {
    let asi = |mode: u16, uid: u16, gid: u16, target: &[u8]| {
        let mut rest = Vec::new();
        rest.extend_from_slice(&mode.to_be_bytes());
        rest.extend_from_slice(&0u32.to_be_bytes());
        rest.extend_from_slice(&uid.to_be_bytes());
        rest.extend_from_slice(&gid.to_be_bytes());
        rest.extend_from_slice(target);
        let mut body = crate::strict::crc32(&rest).to_be_bytes().to_vec();
        body.extend_from_slice(&rest);
        extra15(0x756e, &body)
    };
    let sentinel = asi(0o100644, 0xffff, 1000, b"");
    let data = build_zip15(&Zip15 {
        local_extra: sentinel.clone(),
        central_extra: sentinel,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "ASi uid -1 sentinel audited clean: {:?}",
        audit_zip(&data).findings
    );
    let bad_target = asi(0o120777, 1000, 1000, b"a\xff");
    let data = build_zip15(&Zip15 {
        local_extra: bad_target.clone(),
        central_extra: bad_target,
        ..Default::default()
    });
    assert!(
        audit_zip(&data)
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "ASi non-UTF-8 link target not refused: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof15_zip_unix_extra_sentinel_ids() {
    // 0x000d / 0x5855 12-byte forms carry uid/gid as
    // u16s; 0xffff is the -1 sentinel there too.
    for tag in [0x000du16, 0x5855] {
        let mut body = Vec::new();
        body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        body.extend_from_slice(&0xffffu16.to_le_bytes());
        body.extend_from_slice(&1000u16.to_le_bytes());
        let extra = extra15(tag, &body);
        // 0x5855 central is 8 bytes by spec; carry the
        // 12-byte form locally only for that tag.
        let data = if tag == 0x5855 {
            build_zip15(&Zip15 {
                local_extra: extra,
                ..Default::default()
            })
        } else {
            build_zip15(&Zip15 {
                local_extra: extra.clone(),
                central_extra: extra,
                ..Default::default()
            })
        };
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "unix extra {tag:#06x} uid sentinel audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
}

#[test]
fn proof15_zip_ntfs_unknown_or_empty_subfields() {
    for body in [vec![0u8; 4], {
        let mut b = vec![0u8; 4];
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&4u16.to_le_bytes());
        b.extend_from_slice(&[1, 2, 3, 4]);
        b
    }] {
        let extra = extra15(0x000a, &body);
        let data = build_zip15(&Zip15 {
            local_extra: extra.clone(),
            central_extra: extra,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "NTFS extra with no/unknown timestamp subfield audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
}

#[test]
fn proof15_zip_dos_date_zero_time_nonzero() {
    // DOS date zero is the unset sentinel; a non-zero
    // time beside it is half a timestamp readers split
    // on (epoch vs 1980 vs unset).
    let data = build_zip15(&Zip15 {
        dos_time: (12 << 11) | (30 << 5),
        dos_date: 0,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "DOS date zero with non-zero time audited clean: {:?}",
        audit_zip(&data).findings
    );
}

// ------------------------------------------------------------ tar

#[test]
fn proof15_tar_pax_record_length_leading_zero() {
    let record = b"030 path=a.txt\n";
    assert_eq!(record.len(), 15);
    // Length field itself is non-canonical: "030" claims
    // 30 but the record is 15; craft a self-consistent
    // leading-zero length instead.
    let mut body = Vec::new();
    let text = "path=a.txt";
    let len = text.len() + 5; // "0NN " + text + "\n" is 4+len(text)+1
    body.extend_from_slice(format!("0{len} {text}\n").as_bytes());
    assert!(
        parse_pax_records(&body).is_err(),
        "pax length with leading zero parsed clean: {body:?}"
    );
    let data = tar15(vec![
        tar_block15(b"pax", b'x', &body),
        tar_block15(b"a.txt", b'0', b"hi"),
    ]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "leading-zero pax length audited clean: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof15_tar_pax_privilege_metadata_libarchive() {
    for records in [
        vec![("LIBARCHIVE.xattr.user.evil", "payload")],
        vec![("SCHILY.acl.access", "user::rwx")],
        vec![("LIBARCHIVE.creationtime", "1700000000")],
    ] {
        let data = pax_tar15(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax privilege metadata {records:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
}

#[test]
fn proof15_tar_sparse_map_zero_chunk() {
    for map in ["0,0", "2,0", "0,2,2,0"] {
        let data = pax_tar15(&[("GNU.sparse.realsize", "2"), ("GNU.sparse.map", map)]);
        assert!(
            audit_tar(&data)
                .findings
                .iter()
                .any(|f| f.code == "tar.sparse-map" && f.severity == Severity::Refusal),
            "sparse map {map:?} with zero-length chunk not refused: {:?}",
            audit_tar(&data).findings
        );
    }
}

#[test]
fn proof15_tar_sparse_pairs_zero_numbytes() {
    let data = pax_tar15(&[
        ("GNU.sparse.realsize", "2"),
        ("GNU.sparse.offset", "0"),
        ("GNU.sparse.numbytes", "0"),
    ]);
    assert!(
        audit_tar(&data)
            .findings
            .iter()
            .any(|f| f.code == "tar.sparse-map" && f.severity == Severity::Refusal),
        "sparse pair with zero numbytes not refused: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof15_tar_pax_integer_leading_zeros() {
    for records in [vec![("size", "0002")], vec![("uid", "01000")]] {
        let data = pax_tar15(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax integer {records:?} with leading zeros audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
}

#[test]
fn proof15_tar_pax_timestamp_noncanonical() {
    for records in [
        vec![("mtime", "001700000000")],
        vec![("atime", "-0")],
        vec![("ctime", "0000000001.5")],
    ] {
        let data = pax_tar15(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax timestamp {records:?} non-canonical audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
}

// ------------------------------------------------------------ gzip

#[test]
fn proof15_gzip_fextra_empty_and_control_subfield_id() {
    let empty = gzip15(0x04, &[], 0, b"hi");
    assert!(
        any_non_info(&audit_gzip(&empty).findings),
        "FEXTRA flag with empty extra audited clean: {:?}",
        audit_gzip(&empty).findings
    );
    let mut extra = vec![0x01u8, 0x02];
    extra.extend_from_slice(&0u16.to_le_bytes());
    let control = gzip15(0x04, &extra, 0, b"hi");
    assert!(
        any_non_info(&audit_gzip(&control).findings),
        "gzip subfield control id audited clean: {:?}",
        audit_gzip(&control).findings
    );
}

#[test]
fn proof15_gzip_mtime_far_future() {
    let data = gzip15(0, &[], u32::MAX, b"hi");
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "gzip MTIME u32::MAX audited clean: {:?}",
        audit_gzip(&data).findings
    );
}

#[test]
fn proof15_gzip_bgzf_and_dictzip_both_claims() {
    // One member claiming both BGZF and dictzip random
    // access: the two tables describe different chunking.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"BC");
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(&44u16.to_le_bytes());
    extra.extend_from_slice(b"RA");
    extra.extend_from_slice(&8u16.to_le_bytes());
    extra.extend_from_slice(&1u16.to_le_bytes()); // VER
    extra.extend_from_slice(&2u16.to_le_bytes()); // CHLEN
    extra.extend_from_slice(&1u16.to_le_bytes()); // CHCNT
    extra.extend_from_slice(&7u16.to_le_bytes()); // chunk = deflate len
    let data = gzip15(0x04, &extra, 0, b"hi");
    assert_eq!(data.len(), 45);
    assert!(
        any_non_info(&audit_gzip(&data).findings),
        "BGZF+dictzip double claim audited clean: {:?}",
        audit_gzip(&data).findings
    );
}

// ------------------------------------------------------------ lib

#[test]
fn proof15_query_ext_glob_separator_malformed_literal() {
    // Malformed ext: tokens fall back to literal text like
    // malformed type:/size: tokens, instead of an ext
    // filter that can never match.
    let star = forged_entry(0, "notes ext:*.txt", 2);
    assert!(
        entry_matches_query(&star, "ext:*.txt"),
        "ext:*.txt did not fall back to literal matching"
    );
    let slash = forged_entry(0, "notes ext:a/b", 2);
    assert!(
        entry_matches_query(&slash, "ext:a/b"),
        "ext:a/b did not fall back to literal matching"
    );
    let plain = forged_entry(0, "a.txt", 2);
    assert!(entry_matches_query(&plain, "ext:txt"));
}

#[test]
fn proof15_prefs_unknown_key_shape_and_case_variant() {
    for text in [
        ".future=1\n",
        "-future=1\n",
        "1future=1\n",
        "future.=1\n",
        "Format=tar\n",
        "FORMAT=tar\n",
        "Recent=/tmp/a.zip\n",
    ] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs {text:?} loaded clean"
        );
    }
    // Serializer must not emit forged unknown lines of
    // those shapes either (they poison the next load).
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = vec!["Format=tar".into(), ".future=1".into()];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        !text.contains("Format=tar") && !text.contains(".future=1"),
        "serializer emitted malformed unknown lines: {text:?}"
    );
    assert!(!parse_archive_prefs(&text).load_failed);
}

#[test]
fn proof15_ratio_percent_dir_link_zero_packed() {
    let mut dir = forged_entry(0, "d/", 100);
    dir.packed_size = Some(50);
    assert_eq!(dir.ratio_percent(), None, "directory ratio quoted");
    let mut link = forged_entry(0, "l", 100);
    link.is_link = true;
    link.packed_size = Some(50);
    assert_eq!(link.ratio_percent(), None, "link ratio quoted");
    let mut zero = forged_entry(0, "a.txt", 100);
    zero.packed_size = Some(0);
    assert_eq!(zero.ratio_percent(), None, "zero packed ratio quoted as 0%");
    let plain = forged_entry(0, "a.txt", 100);
    assert_eq!(plain.ratio_percent(), Some(100.0));
}

#[test]
fn proof15_destination_audit_dir_packed_payload() {
    // Directory declaring size 0 but a stored packed
    // extent: payload extraction would drop.
    let mut dir = forged_entry(0, "d/", 0);
    dir.packed_size = Some(100);
    let audit = crate::strict::audit_destinations(&[dir]);
    assert!(
        !audit.is_shape_clean() && any_non_info(&audit.findings),
        "packed-payload directory destination audited clean: {audit:?}"
    );
    let totals = crate::strict::declared_totals(&[forged_entry(0, "d/", 0)]);
    assert_eq!(totals.dirs_with_data, 0);
}

// ------------------------------------------------------------ analysis

fn health15() -> crate::analysis::ListingHealth {
    crate::analysis::ListingHealth {
        files: 1,
        directories: 0,
        total_unpacked: 100,
        total_packed_known: 50,
        packed_unknown: 0,
        savings_ratio: Some(0.5),
        empty_files: 0,
        encrypted: 0,
        links: 0,
        escaping_links: Vec::new(),
        special: 0,
        split: 0,
        duplicate_names: Vec::new(),
        case_collisions: Vec::new(),
        unsafe_names: Vec::new(),
        largest: vec![("a.txt".into(), 100)],
        nested_archives: Vec::new(),
        extreme_ratio: Vec::new(),
        windows_hostile: Vec::new(),
        file_is_parent: Vec::new(),
        unknown_encryption: 0,
        dirs_with_data: Vec::new(),
        aggregate_over_budget: false,
        aggregate_ratio_unknown: false,
        lists_truncated: false,
    }
}

#[test]
fn proof15_health_empty_file_accounting_forged() {
    assert!(health15().is_clean());
    let mut a = health15();
    a.files = 6;
    a.empty_files = 5;
    a.total_unpacked = 15;
    a.total_packed_known = 15;
    a.savings_ratio = Some(0.0);
    a.largest = vec![
        ("a".into(), 5),
        ("b".into(), 4),
        ("c".into(), 3),
        ("d".into(), 2),
        ("e".into(), 1),
    ];
    assert!(
        !a.is_clean(),
        "five positive largest beside five empty files clean"
    );
    let mut b = health15();
    b.files = 6;
    b.empty_files = 1;
    b.total_packed_known = 100;
    b.savings_ratio = Some(0.0);
    b.largest = vec![
        ("a".into(), 100),
        ("b".into(), 0),
        ("c".into(), 0),
        ("d".into(), 0),
        ("e".into(), 0),
    ];
    assert!(
        !b.is_clean(),
        "four zero largest beside one empty file clean"
    );
}

#[test]
fn proof15_health_savings_absent_or_impossible_negative() {
    let mut a = health15();
    a.savings_ratio = None;
    assert!(
        !a.is_clean(),
        "all-known packed with no savings ratio clean"
    );
    let mut b = health15();
    b.files = 2;
    b.packed_unknown = 1;
    b.savings_ratio = Some(-100.0);
    b.largest = vec![("a".into(), 60), ("b".into(), 40)];
    assert!(!b.is_clean(), "impossibly negative savings ratio clean");
}

#[test]
fn proof15_health_empty_summary_hides_problems() {
    let mut h = health15();
    h.files = 0;
    h.total_unpacked = 0;
    h.total_packed_known = 0;
    h.savings_ratio = None;
    h.largest = Vec::new();
    h.encrypted = 3;
    h.unknown_encryption = 2;
    h.links = 1;
    h.duplicate_names = vec!["a".into()];
    h.unsafe_names = vec!["../a".into()];
    assert!(!h.is_clean());
    assert_ne!(
        h.summary(),
        "Empty listing",
        "empty summary hides recorded problems"
    );
}

#[test]
fn proof15_preflight_truncated_overflow_and_zero() {
    let overflow = CreatePreflight {
        files: 1,
        directories: 0,
        total_bytes: 1,
        problems: vec![
            CreateProblem::Truncated(usize::MAX),
            CreateProblem::Truncated(1),
        ],
    };
    let summary = overflow.summary();
    assert!(
        summary.contains("more problem"),
        "truncated overflow summary wrong: {summary}"
    );
    let zero = CreatePreflight {
        files: 1,
        directories: 0,
        total_bytes: 1,
        problems: vec![CreateProblem::Truncated(0)],
    };
    assert!(
        !zero.summary().contains("0 more"),
        "Truncated(0) summary claims zero suppressed: {}",
        zero.summary()
    );
    let forged_counts = CreatePreflight {
        files: usize::MAX,
        directories: 1,
        total_bytes: 0,
        problems: Vec::new(),
    };
    assert!(!forged_counts.is_ready());
    let _ = forged_counts.summary();
}

// ------------------------------------------------------------ edit

#[test]
fn proof15_edit_plan_deleted_unbounded() {
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        kept: 1,
        renamed: 0,
        deleted: usize::MAX,
        added: 0,
        replaced: 0,
        total_unpacked: 1,
        encrypted: 0,
        warnings: Vec::new(),
        problems: Vec::new(),
    };
    assert!(!plan.is_ready(), "forged deleted count plan ready");
    assert!(
        !plan.summary().contains(&usize::MAX.to_string()),
        "plan summary quotes forged deleted count: {}",
        plan.summary()
    );
}

#[test]
fn proof15_edit_report_forged_bounds() {
    let report = EditReport {
        kept: 100_001,
        renamed: 0,
        deleted: usize::MAX,
        added: 0,
        replaced: 0,
        bytes_in: u64::MAX,
        bytes_out: 1,
        encrypted_decrypted: 0,
        verified_entries: 100_001,
        warnings: Vec::new(),
    };
    let summary = report.summary(CreateFormat::Zip);
    assert!(
        !summary.contains("100001 entries verified by reopening"),
        "forged edit report claims verification: {summary}"
    );
}

// ------------------------------------------------------------ probe

#[test]
fn proof15_probe_zip_strong_extra_not_double_counted() {
    let strong = extra15(0x0017, &[2, 0, 0, 0, 1, 0, 0, 0]);
    let mut both = strong.clone();
    both.extend_from_slice(&strong);
    for (flags, central) in [(0x0001u16, strong.clone()), (0, both)] {
        let data = build_zip15(&Zip15 {
            flags,
            central_extra: central,
            ..Default::default()
        });
        let probe = crate::probe::probe_zip(&data).expect("zip probes");
        assert_eq!(
            probe.encrypted_entries,
            Some(1),
            "one entry double-counted encrypted: {probe:?}"
        );
        assert!(probe.strong_encryption);
    }
}

#[test]
fn proof15_probe_forged_zip_inconsistent() {
    let probe = ArchiveProbe {
        split: None,
        zip: Some(crate::probe::ZipProbe {
            zip64: false,
            multi_disk: false,
            disk_number: 2,
            entries_total: 1,
            central_dir_size: 0,
            central_dir_offset: 0,
            comment_len: 0,
            encrypted_entries: Some(999),
            aes_entries: Some(1000),
            strong_encryption: true,
            strong_encryption_unknown: true,
            directory_disagreement: false,
            security_extras: false,
            local_disagreement: false,
        }),
        tar: None,
        gzip: None,
        container: None,
        warnings: Vec::new(),
    };
    assert!(
        probe.needs_other_volumes(),
        "disk_number 2 with multi_disk false needs no volumes"
    );
    let summary = probe.notable_summary();
    assert!(
        !summary.contains("999 encrypted"),
        "summary quotes impossible encrypted count: {summary}"
    );
}

// ------------------------------------------------------------ agent

#[test]
fn proof15_agent_catalog_split_probe_blocks() {
    let bytes = create_archive(CreateSpec::default(), &[item15("a.txt", b"hi")]).unwrap();
    let doc = ArchiveDoc::open_bytes("a.zip.001".into(), bytes).unwrap();
    assert!(doc.probe.split.is_some(), "fixture is not split-probed");
    let api = agent15(doc);
    for name in ["extract", "convert", "edit"] {
        assert!(
            !action_allowed(&api, name),
            "catalog allows {name} on split-probe archive"
        );
    }
}

#[test]
fn proof15_agent_catalog_convert_empty_unreadable_dir_payload() {
    let empty = agent15(doc15(Vec::new()));
    assert!(
        !action_allowed(&empty, "convert"),
        "convert allowed on empty"
    );
    let mut ppmd = forged_entry(0, "a.txt", 2);
    ppmd.method = "PPMd".into();
    let api = agent15(doc15(vec![ppmd]));
    assert!(
        !action_allowed(&api, "convert"),
        "convert allowed on unreadable-method archive"
    );
    let mut dir = forged_entry(0, "d/", 10);
    dir.packed_size = Some(10);
    let api = agent15(doc15(vec![dir]));
    assert!(
        !action_allowed(&api, "convert"),
        "convert allowed on payload-directory archive"
    );
}

#[test]
fn proof15_agent_catalog_read_preview_method_sensitive_dir() {
    let mut ppmd = forged_entry(0, "a.txt", 2);
    ppmd.method = "PPMd".into();
    let api = agent15(doc15(vec![ppmd]));
    assert!(!action_allowed(&api, "read_entry"), "read allowed on PPMd");
    assert!(!action_allowed(&api, "preview"), "preview allowed on PPMd");
    let sensitive_dir = forged_entry(0, ".ssh/", 0);
    let api = agent15(doc15(vec![sensitive_dir]));
    assert!(
        !action_allowed(&api, "preview"),
        "preview allowed on sensitive directory only"
    );
    let mut payload_dir = forged_entry(0, "d/", 10);
    payload_dir.packed_size = Some(10);
    let api = agent15(doc15(vec![payload_dir]));
    assert!(
        !action_allowed(&api, "preview"),
        "preview allowed on payload directory only"
    );
}

#[test]
fn proof15_agent_catalog_allowed_root_not_directory() {
    let dir = std::env::temp_dir().join(format!("crabby-archive-proof15-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file_root = dir.join("root-is-a-file");
    std::fs::write(&file_root, b"x").unwrap();
    for root in [file_root, dir.join("does-not-exist")] {
        let api = agent15_root(doc15(vec![forged_entry(0, "a.txt", 2)]), root);
        for name in ["extract", "create_archive", "convert", "edit"] {
            assert!(
                !action_allowed(&api, name),
                "catalog allows {name} with non-directory allowed_root"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ i18n

#[test]
fn proof15_locale_script_variant_spellings() {
    use crate::i18n::Locale;
    assert_eq!(Locale::parse("en_US_POSIX"), Some(Locale::En));
    assert_eq!(Locale::parse("fr-Latn-FR"), Some(Locale::Fr));
    assert_eq!(Locale::parse("de-CH-1901"), Some(Locale::De));
    assert_eq!(Locale::parse("es-419"), Some(Locale::Es));
    // Still refused: bogus script/variant segments.
    assert_eq!(Locale::parse("fr-Lat-FR"), None);
    assert_eq!(Locale::parse("de-CH-19"), None);
    assert_eq!(Locale::parse("en_US_POSIXX"), None);
}
