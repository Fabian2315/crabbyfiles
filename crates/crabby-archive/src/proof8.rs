//! Proof/depth round 8: hostile/false-ready shapes rounds
//! 1-7 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-8 commit/report.

use super::*;
use crate::strict::{audit_ar, audit_cpio, audit_destinations, audit_gzip, audit_tar, audit_zip};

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

fn tempdir8(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof8-{tag}-{}-{}",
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
    ArchiveDoc::open_bytes("proof8.zip".into(), bytes).unwrap()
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

#[test]
fn proof8_forged_entry_index_never_redirects_reads() {
    // EntryView.index is a public field: a forged/swapped
    // index must not make extract/integrity read a different
    // entry's bytes under this entry's name (same-size
    // contents, so the size check cannot catch the swap),
    // nor make edit panic on an out-of-range index.
    let mut doc = doc_of(&[item("a.txt", b"AAAA"), item("b.txt", b"BBBB")]);
    doc.entries[0].index = 1;
    doc.entries[1].index = 0;
    let dir = tempdir8("forged-index");
    let out = dir.join("out");
    doc.extract_all(&out, Overwrite::Fail).unwrap();
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"AAAA");
    assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"BBBB");
    assert!(doc.test_integrity().is_clean());
    // Edit by position: delete position 1, keep a.txt.
    let (bytes, _) = doc
        .edit(&[EditOp::Delete { index: 1 }], CreateSpec::default())
        .unwrap();
    let reopened = ArchiveDoc::open_bytes("edited.zip".into(), bytes).unwrap();
    assert_eq!(reopened.entries.len(), 1);
    assert_eq!(reopened.read_entry(0).unwrap(), b"AAAA");
    // Out-of-range forged index: no panic anywhere.
    doc.entries[0].index = 999;
    doc.entries[1].index = 999;
    let plan = doc.edit_plan(&[EditOp::Delete { index: 0 }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    let (bytes, _) = doc
        .edit(&[EditOp::Delete { index: 0 }], CreateSpec::default())
        .unwrap();
    let reopened = ArchiveDoc::open_bytes("edited.zip".into(), bytes).unwrap();
    assert_eq!(reopened.read_entry(0).unwrap(), b"BBBB");
    assert!(doc.convert_plan(None).is_ready());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof8_root_dir_delete_rename_only_root() {
    // The payload-root directory entry (`./`, routine in
    // RPM/DEB/tar) is a placeholder, not the owner of every
    // entry: deleting it must not delete the whole archive
    // and renaming it must not re-root every entry.
    let bytes = create_archive(
        CreateSpec {
            format: CreateFormat::Tar,
            level: CompressionLevel::Normal,
        },
        &[
            dir_item("./"),
            item("a.txt", b"a"),
            item("docs/b.txt", b"b"),
        ],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("root.tar".into(), bytes).unwrap();
    let root = doc
        .entries
        .iter()
        .position(|e| e.is_dir && crate::analysis::destination_key(&e.name).is_empty())
        .expect("root dir entry lists");
    let plan = doc.edit_plan(&[EditOp::Delete { index: root }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert_eq!(plan.deleted, 1, "root delete took subtree: {plan:?}");
    assert_eq!(plan.resulting.len(), 2);
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: root,
        new_name: "papers".into(),
    }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert_eq!(plan.renamed, 1, "root rename took subtree: {plan:?}");
    assert!(
        plan.resulting.iter().any(|(n, _, _)| n == "a.txt"),
        "children re-rooted: {:?}",
        plan.resulting
    );
}

#[test]
fn proof8_folder_shaped_dot_file_not_clean() {
    // `a.txt/.` is a file named like a folder (create
    // preflight refuses it): health and the destination
    // audit called it clean, and a nested archive spelled
    // `inner.zip/.` hid from the nested-archive flag.
    let entries = vec![
        forged_entry(0, "a.txt/.", 1),
        forged_entry(1, "inner.zip/.", 1),
    ];
    let health = analyze_listing(&entries);
    assert!(
        !health.is_clean(),
        "folder-shaped dot file clean: {health:?}"
    );
    assert!(
        !health.nested_archives.is_empty() || !health.unsafe_names.is_empty(),
        "nested dot-spelling unflagged: {health:?}"
    );
    let audit = audit_destinations(&entries);
    assert!(
        !audit.is_shape_clean(),
        "destination audit clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof8_query_empty_ext_matches_nothing_extra() {
    // `ext:` with no extension is not a filter that matches
    // every dotted name, and a hidden file `.txt` has no
    // extension to match (its whole name is the stem).
    let dotted = forged_entry(0, "a.", 1);
    let hidden = forged_entry(1, ".txt", 1);
    let plain = forged_entry(2, "a.txt", 1);
    assert!(!entry_matches_query(&dotted, "ext:"), "ext: matched a.");
    assert!(!entry_matches_query(&dotted, "ext:."), "ext:. matched a.");
    assert!(
        !entry_matches_query(&hidden, "ext:txt"),
        "ext:txt matched .txt"
    );
    assert!(entry_matches_query(&plain, "ext:txt"));
    assert!(entry_matches_query(&plain, "ext:.txt"));
}

#[test]
fn proof8_prefs_serialize_never_poisons_and_duplicate_unknown_refused() {
    // Duplicate unknown (future-build) keys are as ambiguous
    // as duplicate scalars: the strict load must fail closed
    // instead of preserving both for a later build to split on.
    let prefs = parse_archive_prefs("future=1\nfuture=2\n");
    assert!(prefs.load_failed, "duplicate unknown key loaded: {prefs:?}");
    // A forged prefs struct (public fields) with oversized
    // unknown lines / recents must serialize to something
    // the strict parser accepts, never a file that poisons
    // the next load (the round-2 serializer contract).
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = (0..64)
        .map(|i| format!("future{i}={}", "x".repeat(4096)))
        .collect();
    prefs.recent = vec![PathBuf::from(format!("/{}", "a".repeat(70_000)))];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        (text.len() as u64) <= MAX_PREFS_BYTES,
        "serialized prefs {} bytes over cap",
        text.len()
    );
    assert!(
        !parse_archive_prefs(&text).load_failed,
        "serialized prefs poison next load"
    );
    // Duplicate unknown keys in a forged struct likewise.
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = vec!["future=1".into(), "future=2".into()];
    let text = serialize_archive_prefs(&prefs);
    assert!(!parse_archive_prefs(&text).load_failed, "{text}");
}

#[test]
fn proof8_line_separator_format_controls_not_clean() {
    // U+2028/U+2029 are line/paragraph separators: in a name
    // or metadata line they forge extra lines exactly like
    // the bidi controls rounds 1-7 refused. U+2060 word
    // joiner and U+061C arabic letter mark are invisible
    // format controls of the same class.
    for name in [
        "evil\u{2028}txt.exe",
        "evil\u{2029}txt.exe",
        "evil\u{2060}txt.exe",
        "evil\u{061c}txt.exe",
    ] {
        assert!(unsafe_entry_name(name), "{name:?} called safe");
        assert!(
            matches!(classify_entry_name(name), NameClass::Unsafe(_)),
            "{name:?} classified safe"
        );
    }
    let doc = doc_of(&[item("a.txt", "hello\u{2028}world".as_bytes())]);
    match doc.preview_entry(0, 1024).unwrap() {
        EntryPreview::Text { text, .. } => {
            panic!("line-separator preview rendered as text: {text:?}")
        }
        EntryPreview::Binary { .. } => {}
        other => panic!("unexpected preview {other:?}"),
    }
    // Converted output names never carry them either.
    let name = converted_name("evil\u{2028}name.zip", CreateSpec::default());
    assert!(!name.contains('\u{2028}'), "{name:?}");
}

fn manual_zip_named(names: &[String], local_override: Option<(usize, &str)>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut locals = Vec::new();
    for (i, name) in names.iter().enumerate() {
        locals.push(out.len() as u32);
        let local_name = match local_override {
            Some((at, n)) if at == i => n,
            _ => name.as_str(),
        };
        let crc = crate::strict::crc32(b"x");
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(local_name.as_bytes());
        out.extend_from_slice(b"x");
    }
    let cd_at = out.len() as u32;
    for (i, name) in names.iter().enumerate() {
        let crc = crate::strict::crc32(b"x");
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        for _ in 0..4 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        for _ in 0..4 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&locals[i].to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    let cd_len = out.len() as u32 - cd_at;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(names.len() as u16).to_le_bytes());
    out.extend_from_slice(&(names.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn proof8_strict_audit_merge_refusal_not_crowded_out() {
    // 300 Windows-hostile names fill the destination
    // findings cap with warnings; a structural refusal from
    // the byte walk must still surface (severity eviction,
    // as inside Findings), not break at the cap.
    let mut names: Vec<String> = (0..300).map(|i| format!("CON{i}.txt ")).collect();
    names.push("victim.txt".into());
    let bytes = manual_zip_named(&names, Some((300, "Xictim.txt")));
    let doc = ArchiveDoc::open_bytes("crowd.zip".into(), bytes).unwrap();
    let audit = doc.strict_audit();
    assert!(
        audit.refusals() > 0,
        "structural refusal crowded out: {}",
        audit.summary()
    );
}

// ---------- batch B: strict-audit/probe parity ----------

fn tar_block8(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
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

fn pax_body8(records: &[(&str, &str)]) -> Vec<u8> {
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

#[test]
fn proof8_tar_pax_override_beats_gnu_longname() {
    // Core applies pax path/linkpath after GNU longname/
    // longlink, so pax wins regardless of header order.
    // The audit's single last-wins slot judged the safe
    // GNU name while core lists the escaping pax name.
    let mut tar = tar_block8(b"pax", b'x', &pax_body8(&[("path", "../evil.txt")]));
    tar.extend(tar_block8(b"././@LongLink", b'L', b"safe.txt\0"));
    tar.extend(tar_block8(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "unsafe-name"),
        "pax ../evil hidden by GNU longname: {:?}",
        audit.findings
    );
    // Global pax path likewise beats a GNU longname.
    let mut tar = tar_block8(b"global", b'g', &pax_body8(&[("path", "../evil.txt")]));
    tar.extend(tar_block8(b"././@LongLink", b'L', b"safe.txt\0"));
    tar.extend(tar_block8(b"placeholder", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "unsafe-name"),
        "global pax ../evil hidden by GNU longname: {:?}",
        audit.findings
    );
    // Linkpath beats longlink the same way.
    let mut tar = tar_block8(b"pax", b'x', &pax_body8(&[("linkpath", "/etc/passwd")]));
    tar.extend(tar_block8(b"././@LongLink", b'K', b"safe.txt\0"));
    tar.extend(tar_block8(b"link", b'2', b""));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        has_code(&audit.findings, "escaping-link"),
        "pax linkpath hidden by GNU longlink: {:?}",
        audit.findings
    );
}

#[test]
fn proof8_tar_volume_and_dump_dir_kinds() {
    // `V` is a volume header core skips, not a file: it
    // must not duplicate-refuse the real file of the same
    // name. `D` is a directory kind in core, not a file
    // that is also a parent.
    let mut tar = tar_block8(b"a.txt", b'V', b"");
    tar.extend(tar_block8(b"a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !has_code(&audit.findings, "duplicate"),
        "volume header judged as file: {:?}",
        audit.findings
    );
    let mut tar = tar_block8(b"dir", b'D', b"x");
    tar.extend(tar_block8(b"dir/a.txt", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !has_code(&audit.findings, "file-is-parent"),
        "dump-dir judged as file parent: {:?}",
        audit.findings
    );
    assert!(
        has_code(&audit.findings, "dir-with-data"),
        "dump-dir data unjudged: {:?}",
        audit.findings
    );
}

fn cpio_entry8(name: &[u8], mode: u32, nlink: u32, ino: u32, data: &[u8], crc: bool) -> Vec<u8> {
    let magic = if crc { "070702" } else { "070701" };
    let check = if crc {
        data.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32))
    } else {
        0
    };
    let header = format!(
        "{magic}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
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

fn cpio_trailer8() -> Vec<u8> {
    cpio_entry8(b"TRAILER!!!", 0, 1, 0, b"", false)
}

#[test]
fn proof8_cpio_ino_zero_hardlink_and_concatenated_walk() {
    // nlink>1 with ino 0: core lists hardlinks whose
    // identity is unresolvable (dangling); audit was clean.
    let mut cpio = cpio_entry8(b"a.txt", 0o100644, 2, 0, b"", false);
    cpio.extend(cpio_entry8(b"b.txt", 0o100644, 2, 0, b"", false));
    cpio.extend(cpio_trailer8());
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "ino-0 hardlink set audited clean: {:?}",
        audit.findings
    );
    // Concatenated second archive (initramfs shape core
    // lists merged): its structural shapes must be walked,
    // not waved at as trailing data. Second segment carries
    // a bad 070702 checksum.
    let mut cpio = cpio_entry8(b"a.txt", 0o100644, 1, 1, b"x", false);
    cpio.extend(cpio_trailer8());
    while cpio.len() % 512 != 0 {
        cpio.push(0);
    }
    let mut second = cpio_entry8(b"b.txt", 0o100644, 1, 2, b"hello", true);
    // Corrupt the stored check field (last 8 header bytes).
    second[102..110].copy_from_slice(b"deadbeef");
    cpio.extend(second);
    cpio.extend(cpio_trailer8());
    let audit = audit_cpio(&cpio);
    assert!(
        has_code(&audit.findings, "checksum"),
        "second cpio segment not walked: {:?}",
        audit.findings
    );
}

fn odc_entry8(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
    // odc: 76-byte octal header, name (NUL-terminated),
    // then data with no padding (core's layout).
    let header = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0,
        1,
        mode,
        0,
        0,
        1,
        0,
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

#[test]
fn proof8_cpio_odc_clean_archive_not_refused() {
    // Core lists odc cpio; the audit refused every odc
    // archive as bad magic, clean ones included.
    let mut cpio = odc_entry8(b"a.txt", 0o100644, b"hello");
    cpio.extend(odc_entry8(b"TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        !audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "clean odc refused: {:?}",
        audit.findings
    );
    // And a hostile odc name is judged, not waved through.
    let mut cpio = odc_entry8(b"../evil.txt", 0o100644, b"x");
    cpio.extend(odc_entry8(b"TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        any_non_info(&audit.findings),
        "hostile odc audited clean: {:?}",
        audit.findings
    );
}

fn ar_member8(name: &[u8], mode_text: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [b' '; 60];
    header[..name.len()].copy_from_slice(name);
    let fields = format!(
        "{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        1_700_000_000u64,
        0,
        0,
        mode_text,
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
fn proof8_ar_signed_mode_and_symbol_offset_to_table() {
    // `+`-signed octal mode: Rust's parser accepts it,
    // core's digits-only parser does not (round-6 tar shape).
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member8(b"a.o/", "+100644", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        any_non_info(&audit.findings),
        "ar +signed mode audited clean: {:?}",
        audit.findings
    );
    // Symbol-table offset landing on the symbol table
    // itself (or the long-name table): a linker would
    // parse the table as an object member.
    let mut ar = b"!<arch>\n".to_vec();
    let mut table = Vec::new();
    table.extend_from_slice(&1u32.to_be_bytes());
    table.extend_from_slice(&8u32.to_be_bytes()); // the table itself
    table.extend_from_slice(b"foo\0");
    ar.extend(ar_member8(b"/", "100644", &table));
    ar.extend(ar_member8(b"a.o/", "100644", b"x"));
    let audit = audit_ar(&ar);
    assert!(
        has_code(&audit.findings, "symbol"),
        "ar symbol offset to table audited clean: {:?}",
        audit.findings
    );
}

fn gzip_member8(extra: &[u8], name: Option<&[u8]>, comment: Option<&[u8]>) -> Vec<u8> {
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
    // Empty stored deflate block + trailer (crc 0, isize 0).
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn proof8_gzip_later_member_full_header_judging() {
    // Later members get first-member judging in full:
    // duplicate extra subfields, Windows-hostile original
    // name, and empty comment were skipped in member two.
    let mut extra = Vec::new();
    for _ in 0..2 {
        extra.extend_from_slice(b"AB");
        extra.extend_from_slice(&0u16.to_le_bytes());
    }
    let mut gz = gzip_member8(&[], None, None);
    gz.extend(gzip_member8(&extra, Some(b"CON.txt"), Some(b"")));
    let audit = audit_gzip(&gz);
    for needle in ["duplicate-extra", "windows-hostile", "empty-comment"] {
        assert!(
            has_code(&audit.findings, needle),
            "later gzip member {needle} unjudged: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof8_probe_tar_end_marker_and_zip_zero_entry_cd() {
    // Probe said nothing about a missing/short tar end
    // marker the audit warns on.
    let mut tar = tar_block8(b"a.txt", b'0', b"x");
    tar.extend_from_slice(&[0u8; 512]); // single zero block
    let probe = probe_archive("a.tar", &tar);
    assert!(
        probe.warnings.iter().any(|w| w.contains("end")),
        "short tar end marker silent in probe: {:?}",
        probe.warnings
    );
    let tar = tar_block8(b"a.txt", b'0', b"x"); // exact EOF
    let probe = probe_archive("a.tar", &tar);
    assert!(
        probe.warnings.iter().any(|w| w.contains("end")),
        "missing tar end marker silent in probe: {:?}",
        probe.warnings
    );
    // EOCD declaring zero entries over a non-empty CD:
    // encryption is unknown and the probe must say so.
    let names = vec!["a.txt".to_string()];
    let mut zip = manual_zip_named(&names, None);
    let eocd = zip.len() - 22;
    zip[eocd + 8..eocd + 10].copy_from_slice(&0u16.to_le_bytes());
    zip[eocd + 10..eocd + 12].copy_from_slice(&0u16.to_le_bytes());
    let probe = probe_archive("a.zip", &zip);
    assert!(
        !probe.warnings.is_empty(),
        "zero-entry EOCD over CD silent in probe: {probe:?}"
    );
}

#[test]
fn proof8_zip_dos_time_calendar_and_comment_controls() {
    // DOS time 31:63:62 on Feb 31 in both headers (so no
    // disagreement finding): the calendar itself is forged.
    let names = vec!["a.txt".to_string()];
    let mut zip = manual_zip_named(&names, None);
    // Local header time/date at 10/12; CD time/date inside
    // the CD record at +12/+14.
    let dos_time: u16 = (31 << 11) | (63 << 5) | 31;
    let dos_date: u16 = ((2024 - 1980) << 9) | (2 << 5) | 31;
    zip[10..12].copy_from_slice(&dos_time.to_le_bytes());
    zip[12..14].copy_from_slice(&dos_date.to_le_bytes());
    let cd = zip
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("cd present");
    zip[cd + 12..cd + 14].copy_from_slice(&dos_time.to_le_bytes());
    zip[cd + 14..cd + 16].copy_from_slice(&dos_date.to_le_bytes());
    let audit = audit_zip(&zip);
    assert!(
        any_non_info(&audit.findings),
        "forged DOS calendar audited clean: {:?}",
        audit.findings
    );
    // Archive comment carrying terminal escapes / bidi:
    // metadata every surface may show verbatim.
    let mut zip = manual_zip_named(&names, None);
    let comment = b"\x1b[31mforged\xe2\x80\xae";
    let eocd = zip.len() - 22;
    zip[eocd + 20..eocd + 22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    zip.extend_from_slice(comment);
    let audit = audit_zip(&zip);
    assert!(
        any_non_info(&audit.findings),
        "control bytes in archive comment audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof8_zip_extra_duplicate_flood_not_quadratic() {
    // One entry, long name, central extra full of duplicate
    // singleton tags: each duplicate formatted the full
    // name into a finding the cap then discarded.
    let name = format!("{}.txt", "a".repeat(60_000));
    let mut extra = Vec::new();
    for _ in 0..16_000 {
        extra.extend_from_slice(&0x5455u16.to_le_bytes());
        extra.extend_from_slice(&1u16.to_le_bytes());
        extra.push(0);
    }
    // Manual ZIP: stored entry, extra in central only.
    let crc = crate::strict::crc32(b"x");
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    for v in [20u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&v.to_le_bytes());
    }
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&1u32.to_le_bytes());
    zip.extend_from_slice(&1u32.to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(b"x");
    let cd_at = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    for v in [20u16, 20, 0, 0, 0, 0] {
        zip.extend_from_slice(&v.to_le_bytes());
    }
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&1u32.to_le_bytes());
    zip.extend_from_slice(&1u32.to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    for _ in 0..4 {
        zip.extend_from_slice(&0u16.to_le_bytes());
    }
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(&extra);
    let cd_len = zip.len() as u32 - cd_at;
    zip.extend_from_slice(b"PK\x05\x06");
    for _ in 0..4 {
        zip.extend_from_slice(&0u16.to_le_bytes());
    }
    // fix counts below
    let eocd = zip.len() - 4;
    zip.extend_from_slice(&cd_len.to_le_bytes());
    zip.extend_from_slice(&cd_at.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
    zip[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
    let start = std::time::Instant::now();
    let audit = audit_zip(&zip);
    let elapsed = start.elapsed();
    assert!(any_non_info(&audit.findings));
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "duplicate-extra audit took {elapsed:?} (quadratic name formatting?)"
    );
}

#[test]
fn proof8_deep_name_ancestor_walk_bounded() {
    // Names at the 4096 cap with ~2000 components: hashing
    // every ancestor prefix per entry is quadratic in the
    // name length. Depth past 64 is already unsafe, so the
    // file-is-parent walk must not re-hash all prefixes.
    let deep = format!("{}b", "a/".repeat(2047));
    let entries: Vec<EntryView> = (0..500).map(|i| forged_entry(i, &deep, 1)).collect();
    let start = std::time::Instant::now();
    let audit = audit_destinations(&entries);
    let elapsed = start.elapsed();
    assert!(!audit.is_shape_clean());
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "deep-name destination audit took {elapsed:?} (quadratic ancestor hashing?)"
    );
    let start = std::time::Instant::now();
    let health = analyze_listing(&entries);
    let elapsed = start.elapsed();
    assert!(!health.is_clean());
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "deep-name health took {elapsed:?} (quadratic ancestor hashing?)"
    );
}

#[test]
fn proof8_tar_sparse_map_major_and_repeated_pairs() {
    // Sparse 0.1 map that does not parse: core refuses the
    // listing; audit warned "sparse" only.
    let mut tar = tar_block8(
        b"pax",
        b'x',
        &pax_body8(&[
            ("path", "sparse.bin"),
            ("GNU.sparse.map", "garbage"),
            ("GNU.sparse.size", "100"),
        ]),
    );
    tar.extend(tar_block8(b"sparse.bin", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "garbage sparse map not refused: {:?}",
        audit.findings
    );
    // Unknown sparse major version.
    let mut tar = tar_block8(
        b"pax",
        b'x',
        &pax_body8(&[
            ("path", "sparse.bin"),
            ("GNU.sparse.major", "9"),
            ("GNU.sparse.realsize", "100"),
        ]),
    );
    tar.extend(tar_block8(b"sparse.bin", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "sparse major=9 not refused: {:?}",
        audit.findings
    );
    // Map chunk running past the declared realsize.
    let mut tar = tar_block8(
        b"pax",
        b'x',
        &pax_body8(&[
            ("path", "sparse.bin"),
            ("GNU.sparse.map", "90,50"),
            ("GNU.sparse.size", "100"),
        ]),
    );
    tar.extend(tar_block8(b"sparse.bin", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "sparse chunk past realsize not refused: {:?}",
        audit.findings
    );
    // Sparse 0.0 legitimately repeats offset/numbytes
    // pairs; duplicate-key rejection refused a valid shape
    // core lists.
    let mut tar = tar_block8(
        b"pax",
        b'x',
        &pax_body8(&[
            ("path", "sparse.bin"),
            ("GNU.sparse.size", "100"),
            ("GNU.sparse.offset", "0"),
            ("GNU.sparse.numbytes", "10"),
            ("GNU.sparse.offset", "50"),
            ("GNU.sparse.numbytes", "10"),
        ]),
    );
    tar.extend(tar_block8(b"sparse.bin", b'0', b"0123456789"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        !has_code(&audit.findings, "pax-malformed"),
        "sparse 0.0 repeated pairs refused as malformed: {:?}",
        audit.findings
    );
}

#[test]
fn proof8_gzip_member_scan_cap_named() {
    // Past the 1000-member walk cap, a forged later member
    // must not audit as if every member was judged: the
    // cap itself is a finding.
    let mut gz = Vec::new();
    for _ in 0..1002 {
        gz.extend(gzip_member8(&[], None, None));
    }
    let mut bad = gzip_member8(&[], None, None);
    bad[3] = 0xe0; // reserved flags
    gz.extend(bad);
    let audit = audit_gzip(&gz);
    assert!(
        has_code(&audit.findings, "reserved-flags") || has_code(&audit.findings, "capped"),
        "member past scan cap silently unjudged: {:?}",
        audit.findings
    );
}

// ---------- batch D: split/forged/agent/queue ----------

fn zip_entries8(entries: &[(&str, &[u8], u32, u32)]) -> Vec<u8> {
    // (name, stored data, external attrs, declared size)
    let mut out = Vec::new();
    let mut locals = Vec::new();
    for (name, data, _, declared) in entries {
        locals.push(out.len() as u32);
        let crc = crate::strict::crc32(data);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
    }
    let cd_at = out.len() as u32;
    for (i, (name, data, attrs, declared)) in entries.iter().enumerate() {
        let crc = crate::strict::crc32(data);
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&0x0314u16.to_le_bytes()); // unix creator
        out.extend_from_slice(&20u16.to_le_bytes());
        for _ in 0..4 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        for _ in 0..2 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&attrs.to_le_bytes());
        out.extend_from_slice(&locals[i].to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    let cd_len = out.len() as u32 - cd_at;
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
fn proof8_split_volume_panic_corruption_and_symlink_sibling() {
    let dir = tempdir8("split");
    // Truncated central directory in a joined ZIP: malformed
    // must be an error, never a panic in disk-field
    // normalization.
    let mut joined = b"PK\x03\x04".to_vec();
    joined.resize(10, 0);
    let cd_at = joined.len() as u32;
    joined.extend_from_slice(b"PK\x01\x02");
    joined.extend_from_slice(b"PK\x05\x06");
    joined.extend_from_slice(&1u16.to_le_bytes()); // disk
    joined.extend_from_slice(&1u16.to_le_bytes()); // cd disk
    joined.extend_from_slice(&1u16.to_le_bytes());
    joined.extend_from_slice(&1u16.to_le_bytes());
    joined.extend_from_slice(&4u32.to_le_bytes());
    joined.extend_from_slice(&cd_at.to_le_bytes());
    joined.extend_from_slice(&0u16.to_le_bytes());
    let half = joined.len() / 2;
    fs::write(dir.join("bad.zip.001"), &joined[..half]).unwrap();
    fs::write(dir.join("bad.zip.002"), &joined[half..]).unwrap();
    assert!(
        ArchiveDoc::open_path(&dir.join("bad.zip.001")).is_err(),
        "truncated joined CD opened"
    );
    // Split plain tar whose payload ends in a crafted EOCD:
    // ZIP disk-field normalization must not zero bytes inside
    // a non-ZIP payload.
    let mut payload = b"hello".to_vec();
    let eocd_at_in_payload = payload.len();
    payload.extend_from_slice(b"PK\x05\x06");
    payload.extend_from_slice(&7u16.to_le_bytes()); // disk
    payload.extend_from_slice(&9u16.to_le_bytes()); // cd disk
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes()); // comment len, patched below
    let mut tar = tar_block8(b"payload.bin", b'0', &payload);
    tar.extend_from_slice(&[0u8; 1024]);
    // Payload data starts at offset 512; make the crafted
    // EOCD's comment length reach exactly EOF so a naive
    // EOCD search finds it.
    let eocd_abs = 512 + eocd_at_in_payload;
    let comment_len = (tar.len() - (eocd_abs + 22)) as u16;
    tar[eocd_abs + 20..eocd_abs + 22].copy_from_slice(&comment_len.to_le_bytes());
    payload[eocd_at_in_payload + 20..eocd_at_in_payload + 22]
        .copy_from_slice(&comment_len.to_le_bytes());
    let half = tar.len() / 2;
    fs::write(dir.join("plain.tar.001"), &tar[..half]).unwrap();
    fs::write(dir.join("plain.tar.002"), &tar[half..]).unwrap();
    let doc = ArchiveDoc::open_path(&dir.join("plain.tar.001")).unwrap();
    assert_eq!(
        doc.read_entry(0).unwrap(),
        payload,
        "split tar payload corrupted by ZIP normalization"
    );
    // A discovered sibling volume that is a symlink must not
    // inject bytes from outside the set.
    #[cfg(unix)]
    {
        let zip = zip_entries8(&[("a.txt", b"hello", 0o100644 << 16, 5)]);
        let half = zip.len() / 2;
        fs::write(dir.join("set.zip.001"), &zip[..half]).unwrap();
        let outside = dir.join("outside.bin");
        fs::write(&outside, &zip[half..]).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("set.zip.002")).unwrap();
        assert!(
            ArchiveDoc::open_path(&dir.join("set.zip.001")).is_err(),
            "symlinked sibling volume followed"
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof8_forged_archive_size_and_dir_payload_shapes() {
    // archive_size is a public field: forging it huge must
    // not launder a whole-archive ratio bomb.
    let mut doc = doc_of(&[item("a.txt", b"x")]);
    doc.entries[0].size = 50_000_000;
    doc.entries[0].packed_size = None;
    doc.archive_size = u64::MAX;
    assert!(
        !doc.convert_plan(None).is_ready(),
        "forged archive_size laundered convert ratio"
    );
    assert!(
        !doc.test_integrity().is_clean(),
        "forged archive_size laundered integrity ratio"
    );
    assert!(
        doc.read_entry(0).is_err(),
        "forged archive_size laundered read ratio"
    );
    // Directory entry carrying stored payload bytes with
    // declared size 0: dropping it silently is false-clean.
    let bytes = zip_entries8(&[("d/", b"secret", 0o40755 << 16, 0)]);
    let doc = ArchiveDoc::open_bytes("dirpayload.zip".into(), bytes).unwrap();
    assert!(doc.entries[0].is_dir, "{:?}", doc.entries);
    assert!(
        !doc.test_integrity().is_clean(),
        "dir payload integrity clean: {:?}",
        doc.test_integrity()
    );
    assert!(
        !doc.convert_plan(None).is_ready(),
        "dir payload convert ready"
    );
    let dir = tempdir8("dirpayload");
    assert!(
        doc.extract_all(&dir.join("out"), Overwrite::Fail).is_err(),
        "dir payload extracted clean"
    );
    // Link-shaped directory: integrity/preview must agree
    // with extract/convert refusal, not report Directory.
    let bytes = zip_entries8(&[("link/", b"/etc", 0o120777 << 16, 4)]);
    let doc = ArchiveDoc::open_bytes("linkdir.zip".into(), bytes).unwrap();
    assert!(
        doc.entries[0].is_link || doc.entries[0].special.is_some(),
        "link dir not marked refused kind: {:?}",
        doc.entries[0]
    );
    assert!(
        !doc.test_integrity().is_clean(),
        "link dir integrity clean: {:?}",
        doc.test_integrity()
    );
    assert!(
        doc.preview_entry(0, 64).is_err(),
        "link dir previewed as directory"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof8_health_backslash_fold_gaps_and_duplicate_dirs() {
    // Backslash file name: create/convert refuse, health
    // must not call it clean.
    let entries = vec![forged_entry(0, "a\\b.txt", 1)];
    assert!(
        !analyze_listing(&entries).is_clean(),
        "backslash name health-clean"
    );
    // Normalization collisions outside Latin-1/Ext-A:
    // U+1E02 vs b+U+0307, U+01A1 vs o+U+031B.
    for (a, b) in [
        ("\u{1e02}.txt", "b\u{0307}.txt"),
        ("\u{01a1}.txt", "o\u{031b}.txt"),
        ("\u{01cd}.txt", "a\u{030c}.txt"),
    ] {
        let entries = vec![forged_entry(0, a, 1), forged_entry(1, b, 1)];
        let health = analyze_listing(&entries);
        assert!(
            !health.case_collisions.is_empty(),
            "fold gap {a:?} vs {b:?}: {health:?}"
        );
    }
    // Duplicate directory entries: extract dedupes, convert
    // must agree instead of refusing a shape extract accepts.
    let mut tar = tar_block8(b"d/", b'5', b"");
    tar.extend(tar_block8(b"d/", b'5', b""));
    tar.extend(tar_block8(b"d/f.txt", b'0', b"hi"));
    tar.extend_from_slice(&[0u8; 1024]);
    let doc = ArchiveDoc::open_bytes("dupdir.tar".into(), tar).unwrap();
    let plan = doc.convert_plan(None);
    assert!(
        plan.is_ready(),
        "duplicate dirs convert refused: {}",
        plan.summary()
    );
    let (bytes, _) = doc.convert(None, CreateSpec::default()).unwrap();
    let reopened = ArchiveDoc::open_bytes("dupdir.zip".into(), bytes).unwrap();
    assert_eq!(
        reopened.entries.iter().filter(|e| e.name == "d/").count(),
        1,
        "converted duplicate dirs not deduped: {:?}",
        reopened.entries
    );
}

#[test]
fn proof8_agent_permission_catalog_and_replace_exemptions() {
    use crate::agent::{AgentApi, AgentEditOp, AgentPermissions};
    // can_read_content without can_read must not disclose:
    // content grant is additional, not standalone.
    let mut api = AgentApi::new(
        doc_of(&[item("a.txt", b"hello")]),
        None,
        AgentPermissions {
            can_read: false,
            can_read_content: true,
            can_control: false,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    assert!(
        api.read_entry(0, 1).is_err(),
        "content read without can_read"
    );
    assert!(api.preview(0, 64, 1).is_err(), "preview without can_read");
    assert!(
        api.actions()
            .iter()
            .filter(|a| a.name == "read_entry" || a.name == "preview")
            .all(|a| !a.allowed),
        "catalog allowed content without can_read"
    );
    // Encrypted empty directory + plain file: catalog must
    // not refuse convert wholesale when the verb can convert
    // the plain selection, and agent convert of all (empty
    // encrypted dir carries no data) must agree with model.
    let mut doc = doc_of(&[dir_item("vault/"), item("a.txt", b"hi")]);
    doc.entries[0].encryption = Encryption::Yes;
    let dir = tempdir8("agent-encdir");
    let mut api = AgentApi::new(
        doc,
        Some(dir.clone()),
        AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    let convert_action = api
        .actions()
        .into_iter()
        .find(|a| a.name == "convert")
        .unwrap();
    assert!(
        convert_action.allowed,
        "catalog refused encrypted-empty-dir convert: {}",
        convert_action.reason
    );
    api.convert(None, &dir.join("out.zip"), CreateSpec::default(), true, 2)
        .unwrap();
    // Replace a link entry / unknown-encryption entry: old
    // bytes are never carried, so replacement must be
    // allowed like replacing an encrypted entry, and the
    // replaced-encrypted protection loss must be warned.
    let mut doc = doc_of(&[item("link", b"x"), item("a.txt", b"hi")]);
    doc.entries[0].is_link = true;
    doc.entries[0].link_kind = Some("symlink".into());
    doc.entries[0].link_target = Some("/etc/passwd".into());
    let plan = doc.edit_plan(&[EditOp::Replace {
        index: 0,
        data: b"new".to_vec(),
        modified_unix: None,
    }]);
    assert!(plan.is_ready(), "replace link refused: {}", plan.summary());
    let mut doc = doc_of(&[item("mystery", b"x"), item("a.txt", b"hi")]);
    doc.entries[0].encryption = Encryption::Unknown("fixture".into());
    let plan = doc.edit_plan(&[EditOp::Replace {
        index: 0,
        data: b"new".to_vec(),
        modified_unix: None,
    }]);
    assert!(
        plan.is_ready(),
        "replace unknown-encryption refused: {}",
        plan.summary()
    );
    // Agent replace of unknown-encryption agrees.
    fs::write(dir.join("repl.txt"), b"new").unwrap();
    let mut api = AgentApi::new(
        doc,
        Some(dir.clone()),
        AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    api.edit(
        &[AgentEditOp::Replace {
            index: 0,
            path: dir.join("repl.txt"),
        }],
        &dir.join("edited.zip"),
        CreateSpec::default(),
        true,
        3,
    )
    .unwrap();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof8_queue_vanished_and_tar_exec_convert_warning() {
    // One vanished queued subtree must not abort expansion
    // of the rest: skip-and-warn like symlinks/specials.
    let dir = tempdir8("queue");
    let good = dir.join("good.txt");
    fs::write(&good, b"good").unwrap();
    let gone = dir.join("gone.txt");
    fs::write(&gone, b"gone").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[good.clone(), gone.clone()]);
    fs::remove_file(&gone).unwrap();
    let (items, warnings) = queue.expand().unwrap();
    assert_eq!(items.len(), 1, "vanished item aborted queue: {warnings:?}");
    assert_eq!(items[0].archive_name, "good.txt");
    assert!(!warnings.is_empty(), "vanished item silently dropped");
    // Tar executable bits dropped by convert must be named,
    // like ZIP exec bits already are.
    let mut tar = tar_block8(b"run.sh", b'0', b"#!/bin/sh\n");
    // Patch mode to 0000755 and fix checksum.
    tar[100..108].copy_from_slice(b"0000755\0");
    for i in 148..156 {
        tar[i] = b' ';
    }
    let sum: u64 = tar[..512].iter().map(|&b| b as u64).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar.extend_from_slice(&[0u8; 1024]);
    let doc = ArchiveDoc::open_bytes("exec.tar".into(), tar).unwrap();
    let (_, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("executable")),
        "tar exec bits silently dropped: {:?}",
        report.warnings
    );
    let _ = fs::remove_dir_all(dir);
}
