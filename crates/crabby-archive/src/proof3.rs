//! Proof/depth round 3: hostile/false-ready shapes rounds 1-2
//! did not reach. Tests were written first; all 14 failed
//! against the pre-fix behaviour.

use super::*;
use crate::strict::{audit_ar, audit_archive_bytes, audit_cpio, audit_tar, audit_zip};

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof3-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn item(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}

fn tar_entry_raw(name: &str, mode_field: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..100 + mode_field.len()].copy_from_slice(mode_field);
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

fn tar_entry(name: &str, mode: u32, typeflag: u8, data: &[u8]) -> Vec<u8> {
    tar_entry_raw(name, format!("{mode:07o}\0").as_bytes(), typeflag, data)
}

fn tar_entry_sized(name: &str, typeflag: u8, header_size: usize, data: &[u8]) -> Vec<u8> {
    let mut out = tar_entry_raw(name, b"0000644\0", typeflag, &vec![0u8; header_size]);
    out.truncate(512);
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!("{key}={value}\n");
    let mut len = body.len() + 2;
    loop {
        let text = format!("{len} {body}");
        if text.len() == len {
            return text.into_bytes();
        }
        len = text.len();
    }
}

struct ZipRow {
    name: &'static str,
    data: &'static [u8],
    method: u16,
    flags: u16,
    cd_extra: Vec<u8>,
    descriptor: Option<(u32, u32, u32)>, // crc, comp, uncomp as written
}

fn zip_row(name: &'static str, data: &'static [u8]) -> ZipRow {
    ZipRow {
        name,
        data,
        method: 0,
        flags: 0,
        cd_extra: Vec::new(),
        descriptor: None,
    }
}

fn manual_zip(rows: &[ZipRow]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for row in rows {
        let local_at = out.len() as u32;
        let crc = crate::strict::crc32(row.data);
        let size = row.data.len() as u32;
        let (local_crc, local_comp, local_uncomp) = if row.flags & 0x08 != 0 {
            (0, 0, 0)
        } else {
            (crc, size, size)
        };
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&row.flags.to_le_bytes());
        out.extend_from_slice(&row.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&local_crc.to_le_bytes());
        out.extend_from_slice(&local_comp.to_le_bytes());
        out.extend_from_slice(&local_uncomp.to_le_bytes());
        out.extend_from_slice(&(row.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(row.name.as_bytes());
        out.extend_from_slice(row.data);
        if let Some((d_crc, d_comp, d_uncomp)) = row.descriptor {
            out.extend_from_slice(b"PK\x07\x08");
            out.extend_from_slice(&d_crc.to_le_bytes());
            out.extend_from_slice(&d_comp.to_le_bytes());
            out.extend_from_slice(&d_uncomp.to_le_bytes());
        }
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&row.flags.to_le_bytes());
        cd.extend_from_slice(&row.method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&(row.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(row.cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_at.to_le_bytes());
        cd.extend_from_slice(row.name.as_bytes());
        cd.extend_from_slice(&row.cd_extra);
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

fn cpio_entry(magic: &str, name: &str, mode: u32, data: &[u8], check: u32) -> Vec<u8> {
    let namesize = name.len() + 1;
    let header = format!(
        "{magic}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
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
        namesize,
        check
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

fn ar_member(name: &str, mode_field: &str, data: &[u8], pad: u8) -> Vec<u8> {
    let mut out = format!(
        "{name:<16}{:<12}{:<6}{:<6}{mode_field:<8}{:<10}`\n",
        1_700_000_000u64,
        0,
        0,
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(pad);
    }
    out
}

#[test]
fn proof3_case_fold_beyond_lowercase() {
    for (a, b) in [
        ("\u{03a3}.txt", "\u{03c2}.txt"),                   // Σ vs ς
        ("\u{017f}ecret.txt", "secret.txt"),                // ſ vs s
        ("\u{00b5}.txt", "\u{03bc}.txt"),                   // µ vs μ
        ("\u{0131}.txt", "i.txt"),                          // ı vs i
        ("\u{03ac}.txt", "\u{03b1}\u{0301}.txt"),           // ά NFC vs NFD
        ("a\u{0301}\u{0327}.txt", "a\u{0327}\u{0301}.txt"), // mark order
    ] {
        assert!(
            names_collide_windows(a, b),
            "{a:?} vs {b:?} must collide on a case/normalization-insensitive fs"
        );
        let pf = preflight_create(&[item(a, b"x"), item(b, b"y")]);
        assert!(!pf.is_ready(), "{a:?}/{b:?}: {}", pf.summary());
    }
}

#[test]
fn proof3_edit_subtree_fold_equivalence() {
    let mut tar = tar_entry("Docs/", 0o040755, b'5', b"");
    tar.extend(tar_entry("docs/a.txt", 0o100644, b'0', b"a"));
    tar.extend(tar_entry("keep.txt", 0o100644, b'0', b"k"));
    tar.extend_from_slice(&[0u8; 1024]);
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    let plan = doc.edit_plan(&[EditOp::Delete { index: 0 }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert_eq!(plan.deleted, 2, "subtree delete: {:?}", plan.resulting);
    assert_eq!(plan.resulting.len(), 1);
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "papers".into(),
    }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert!(
        plan.resulting.iter().any(|(n, _, _)| n == "papers/a.txt"),
        "renamed children: {:?}",
        plan.resulting
    );
}

#[test]
fn proof3_zip_audit_dir_names_methods_flags_extras() {
    let audit = audit_zip(&manual_zip(&[
        zip_row("../", b""),
        zip_row("ok.txt", b"hi"),
    ]));
    assert!(
        audit.findings.iter().any(|f| f.code == "zip.unsafe-name"),
        "unsafe dir name audits clean: {:?}",
        audit.findings
    );
    let mut row = zip_row("a.bin", b"hi");
    row.method = 1234;
    let audit = audit_zip(&manual_zip(&[row]));
    assert!(
        audit.findings.iter().any(|f| f.message.contains("method")),
        "unknown method audits clean: {:?}",
        audit.findings
    );
    let mut row = zip_row("a.bin", b"hi");
    row.flags = 0x0080;
    let audit = audit_zip(&manual_zip(&[row]));
    assert!(
        audit.findings.iter().any(|f| f.message.contains("flag")),
        "reserved flag audits clean: {:?}",
        audit.findings
    );
    let mut row = zip_row("a.bin", b"hi");
    row.cd_extra = vec![0x01, 0x00, 0x08, 0x00, 1, 2];
    let audit = audit_zip(&manual_zip(&[row]));
    assert!(
        audit.findings.iter().any(|f| f.message.contains("extra")),
        "malformed extra audits clean: {:?}",
        audit.findings
    );
    let mut row = zip_row("a.bin", b"hi");
    row.cd_extra = vec![
        0x01, 0x00, 0x00, 0x00, // zip64, len 0
        0x01, 0x00, 0x00, 0x00, // zip64 again
    ];
    let audit = audit_zip(&manual_zip(&[row]));
    assert!(
        audit.findings.iter().any(|f| f.message.contains("extra")),
        "duplicate zip64 extra audits clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof3_zip_audit_data_descriptor_checked() {
    let mut row = zip_row("a.bin", b"hello");
    row.flags = 0x08;
    row.descriptor = Some((0xdead_beef, 999, 999));
    let audit = audit_zip(&manual_zip(&[row, zip_row("b.bin", b"world")]));
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("descriptor")),
        "lying descriptor audits clean: {:?}",
        audit.findings
    );
    let mut row = zip_row("a.bin", b"hello");
    row.flags = 0x08;
    row.descriptor = Some((crate::strict::crc32(b"hello"), 5, 5));
    let audit = audit_zip(&manual_zip(&[row, zip_row("b.bin", b"world")]));
    assert!(
        !audit
            .findings
            .iter()
            .any(|f| f.message.contains("descriptor")),
        "honest descriptor flagged: {:?}",
        audit.findings
    );
}

#[test]
fn proof3_tar_audit_pax_size_and_dangling() {
    let mut tar = tar_entry("pax", 0o100644, b'x', &pax_record("size", "5"));
    tar.extend(tar_entry_sized("a.txt", b'0', 0, b"hello"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .all(|f| f.severity != crate::strict::Severity::Refusal),
        "honest pax-size tar refused: {:?}",
        audit.findings
    );
    let mut tar = tar_entry("pax", 0o100644, b'x', &pax_record("size", "21990232555520"));
    tar.extend(tar_entry("a.txt", 0o100644, b'0', b"hi"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == crate::strict::Severity::Refusal),
        "forged pax size audits clean: {:?}",
        audit.findings
    );
    for (ty, body) in [
        (b'x', pax_record("path", "ghost.txt")),
        (b'L', b"ghost.txt\0".to_vec()),
    ] {
        let mut tar = tar_entry("hdr", 0o100644, ty, &body);
        tar.extend_from_slice(&[0u8; 1024]);
        let audit = audit_tar(&tar);
        assert!(
            !audit.findings.is_empty(),
            "dangling {} header audits clean",
            ty as char
        );
    }
    let mut tar = tar_entry_raw("a.txt", b"zzzzzzz\0", b'0', b"hi");
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("mode")),
        "garbage mode audits clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof3_cpio_audit_crc_and_fields() {
    let mut cpio = cpio_entry("070702", "a.txt", 0o100644, b"hello", 0xdead);
    cpio.extend(cpio_entry("070702", "TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("check")),
        "bad cpio checksum audits clean: {:?}",
        audit.findings
    );
    let good: u32 = b"hello".iter().map(|&b| b as u32).sum();
    let mut cpio = cpio_entry("070702", "a.txt", 0o100644, b"hello", good);
    cpio.extend(cpio_entry("070702", "TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        !audit.findings.iter().any(|f| f.message.contains("check")),
        "honest cpio checksum flagged: {:?}",
        audit.findings
    );
    let mut cpio = cpio_entry("070701", "a.txt", 0o030644, b"hi", 0);
    cpio[6 + 2 * 8..6 + 3 * 8].copy_from_slice(b"zzzzzzzz");
    cpio.extend(cpio_entry("070701", "TRAILER!!!", 0, b"", 0));
    let audit = audit_cpio(&cpio);
    assert!(
        audit.findings.len() >= 2,
        "bad field + unknown mode audit clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof3_ar_audit_mode_and_padding() {
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("a.o/", "1004755", b"hi", b'\n'));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("setuid")),
        "setuid ar member audits clean: {:?}",
        audit.findings
    );
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("a.o/", "garbage!", b"hi", b'\n'));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("mode")),
        "garbage ar mode audits clean: {:?}",
        audit.findings
    );
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("a.o/", "100644", b"xyz", b'X'));
    ar.extend(ar_member("b.o/", "100644", b"hi", b'\n'));
    let audit = audit_ar(&ar);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("pad")),
        "bad ar padding audits clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof3_split_set_gaps_named() {
    let bytes = create_archive(
        CreateSpec::default(),
        &[item(
            "docs/hello.txt",
            b"hello proof3 ".repeat(30).as_slice(),
        )],
    )
    .unwrap();
    let dir = tempdir("split-gap");
    let cut = bytes.len() / 3;
    fs::write(dir.join("a.z01"), &bytes[..cut]).unwrap();
    fs::write(dir.join("a.z03"), &bytes[cut..cut * 2]).unwrap();
    fs::write(dir.join("a.zip"), &bytes[cut * 2..]).unwrap();
    let err = ArchiveDoc::open_path(&dir.join("a.z03")).unwrap_err();
    assert!(
        err.to_string().contains("a.z02"),
        "spanned gap must name the missing volume: {err}"
    );
    fs::write(dir.join("b.zip.00000000000000000001"), &bytes[..cut]).unwrap();
    fs::write(dir.join("b.zip.99999999999999999999"), &bytes[cut * 2..]).unwrap();
    let err = ArchiveDoc::open_path(&dir.join("b.zip.99999999999999999999")).unwrap_err();
    assert!(
        err.to_string().contains("b.zip.00000000000000000002"),
        "huge-index gap must name the missing volume: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn proof3_sample_split_never_follows_predictable_symlink() {
    let fixed = std::env::temp_dir().join("crabby-archive-split-qa");
    let _ = fs::remove_dir_all(&fixed);
    let _ = fs::remove_file(&fixed);
    fs::create_dir_all(&fixed).unwrap();
    let victim = fixed.join("victim.txt");
    fs::write(&victim, b"precious").unwrap();
    std::os::unix::fs::symlink(&victim, fixed.join("sample.zip.001")).unwrap();
    let doc = sample_split_archive();
    assert_eq!(doc.volume_count, 3);
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"precious",
        "sample split overwrote through a planted symlink"
    );
    let _ = fs::remove_dir_all(&fixed);
}

#[test]
fn proof3_extract_refuses_names_health_calls_unsafe() {
    for name in [
        "evil\u{202e}txt.exe".to_string(),
        format!("{}/file.txt", vec!["a"; 65].join("/")),
    ] {
        let mut w = ZipWriter::new();
        w.add_file(&name, b"data", false);
        let doc = ArchiveDoc::open_bytes("x.zip".into(), w.finish()).unwrap();
        assert!(
            !analyze_listing(&doc.entries).is_clean(),
            "{name:?} should not be clean"
        );
        let dir = tempdir("extract-unsafe");
        let dest = dir.join("out");
        assert!(
            doc.extract_all(&dest, Overwrite::Fail).is_err(),
            "{name:?} extracted despite unsafe verdict"
        );
        assert!(
            !dest.exists(),
            "{name:?}: refusal must precede dest creation"
        );
        let _ = fs::remove_dir_all(&dir);
    }
    let deep = format!("{}/file.txt", vec!["a"; 65].join("/"));
    assert!(!preflight_create(&[item(&deep, b"x")]).is_ready());
}

#[test]
fn proof3_problem_and_warning_floods_capped() {
    let items: Vec<CreateItem> = (0..5000)
        .map(|i| item(&format!("../evil{i}.txt"), b"x"))
        .collect();
    let pf = preflight_create(&items);
    assert!(!pf.is_ready());
    assert!(
        pf.problems.len() <= 65,
        "preflight problems flood: {}",
        pf.problems.len()
    );
    assert!(pf.summary().len() <= 8192, "summary flood");
    #[cfg(unix)]
    {
        let dir = tempdir("queue-warnings");
        fs::write(dir.join("real.txt"), b"real").unwrap();
        for i in 0..200 {
            std::os::unix::fs::symlink(dir.join("real.txt"), dir.join(format!("link{i}"))).unwrap();
        }
        let mut queue = DropQueue::new();
        queue.add_paths(std::slice::from_ref(&dir));
        let (_, warnings) = queue.expand().unwrap();
        assert!(
            warnings.len() <= 65,
            "expand warnings flood: {}",
            warnings.len()
        );
        let _ = fs::remove_dir_all(&dir);
    }
    let mut queue = DropQueue::new();
    queue.add_paths(&[PathBuf::from("/")]);
    assert_eq!(queue.ready_count(), 0, "root must not queue as Ready");
}

#[test]
fn proof3_strict_audit_findings_bounded_when_merged() {
    let mut w = ZipWriter::new();
    for i in 0..300 {
        w.add_file(&format!("../evil{i}.txt"), b"x", false);
    }
    let doc = ArchiveDoc::open_bytes("x.zip".into(), w.finish()).unwrap();
    let audit = doc.strict_audit();
    assert!(
        audit.findings.len() <= crate::strict::MAX_FINDINGS + 1,
        "merged findings flood: {}",
        audit.findings.len()
    );
    assert!(audit.findings_truncated);
}

#[test]
fn proof3_convert_verification_names_not_just_counts() {
    let bytes = create_archive(CreateSpec::default(), &[item("a/b.txt", b"data")]).unwrap();
    let reopened = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    assert!(!crate::verify_reopened(
        &reopened,
        &[item("a\\b.txt", b"data")],
        4
    ));
    assert!(!crate::verify_reopened(
        &reopened,
        &[item("a/b.txt", b"XXXX")],
        4
    ));
    assert!(crate::verify_reopened(
        &reopened,
        &[item("./a/b.txt", b"data")],
        4
    ));
    let bytes = create_archive(
        CreateSpec::default(),
        &[item("a//b.txt", b"data"), item("c.txt", b"more")],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    for format in [CreateFormat::SevenZip, CreateFormat::Tar] {
        let spec = CreateSpec {
            format,
            level: CompressionLevel::Normal,
        };
        if let Ok((out, _)) = doc.convert(None, spec) {
            let reopened =
                ArchiveDoc::open_bytes(format!("x.{}", format.extension()), out).unwrap();
            let names: Vec<&str> = reopened.entries.iter().map(|e| e.name.as_str()).collect();
            assert!(
                names.iter().any(|n| n.ends_with("b.txt")),
                "{format:?} conversion lost the entry but verified: {names:?}"
            );
        }
    }
}

#[test]
fn proof3_probe_zip64_record_shape_and_gzip_name() {
    let mut d = Vec::new();
    d.extend_from_slice(b"PK\x06\x06");
    d.extend_from_slice(&0u64.to_le_bytes()); // bogus record size
    d.extend_from_slice(&45u16.to_le_bytes());
    d.extend_from_slice(&45u16.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(b"PK\x06\x07");
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&1u32.to_le_bytes());
    d.extend_from_slice(b"PK\x05\x06");
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&0xFFFFu16.to_le_bytes());
    d.extend_from_slice(&0xFFFFu16.to_le_bytes());
    d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    let probe = probe::probe_zip(&d).expect("eocd found");
    assert_eq!(
        probe.encrypted_entries, None,
        "bogus ZIP64 record must report unknown, not a clean count"
    );
    let mut gz = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
    gz.extend_from_slice(b"../evil.txt\0");
    gz.extend_from_slice(&[0u8; 9]);
    let probe = probe_archive("x.gz", &gz);
    assert!(
        probe.warnings.iter().any(|w| w.contains("original name")),
        "unsafe gzip original name unnamed: {:?}",
        probe.warnings
    );
    let audit = audit_archive_bytes("x.zip", &d);
    assert!(audit.refusals() > 0 || audit.warnings() > 0);
}
