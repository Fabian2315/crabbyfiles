//! Proof/depth round 4: hostile/false-ready shapes rounds
//! 1-3 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-4 commit/report.

use super::*;
use crate::agent::{AgentApi, AgentEditOp, AgentPermissions};
use crate::strict::{audit_ar, audit_cpio, audit_destinations, audit_tar, audit_zip};

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof4-{}-{tag}-{}",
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

fn entry(name: &str, size: u64, packed: Option<u64>, is_dir: bool) -> EntryView {
    EntryView {
        index: 0,
        name: name.into(),
        size,
        packed_size: packed,
        is_dir,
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

fn doc_of(items: &[CreateItem]) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), items).unwrap();
    ArchiveDoc::open_bytes("proof4.zip".into(), bytes).unwrap()
}

#[test]
fn proof4_preview_utf8_invalid_vs_split() {
    // Invalid byte inside the head, more data after it: the
    // valid prefix must not be presented as a text preview.
    let doc = doc_of(&[item("bin.dat", b"hello\xffworld, more bytes here")]);
    let preview = doc.preview_entry(0, 8).unwrap();
    assert!(
        matches!(preview, EntryPreview::Binary { .. }),
        "invalid UTF-8 in head must be binary, got {preview:?}"
    );
    // A multi-byte char split by the cap at offset 0 is text
    // trimmed to nothing, not binary.
    let doc = doc_of(&[item("uni.txt", "éclair and more text".as_bytes())]);
    let preview = doc.preview_entry(0, 1).unwrap();
    assert!(
        matches!(
            preview,
            EntryPreview::Text {
                truncated: true,
                ..
            }
        ),
        "split multi-byte char must stay text, got {preview:?}"
    );
}

#[test]
fn proof4_preflight_caps_and_folder_shaped_file() {
    // A file item named like a folder becomes a folder in
    // ZIP/7z output (data dropped or kind flipped); the
    // preflight the GUI shows must not call it ready.
    let pf = preflight_create(&[item("folder/", b"data")]);
    assert!(!pf.is_ready(), "{}", pf.summary());
    assert!(create_archive(CreateSpec::default(), &[item("folder/", b"data")]).is_err());
    // Item-count cap: the writer refuses >MAX_CREATE_ITEMS,
    // so preflight must not say Ready either.
    let many: Vec<CreateItem> = (0..=MAX_CREATE_ITEMS)
        .map(|i| item(&format!("f{i}.txt"), b""))
        .collect();
    let pf = preflight_create(&many);
    assert!(!pf.is_ready(), "{}", pf.summary());
}

#[test]
fn proof4_fold_combining_order_and_console_names() {
    // Same combining class (230): mark order is significant,
    // a+acute+grave and a+grave+acute are different names and
    // must not be reported as one destination.
    assert!(!names_collide_windows(
        "a\u{0301}\u{0300}.txt",
        "a\u{0300}\u{0301}.txt"
    ));
    // Different classes still reorder canonically.
    assert!(names_collide_windows(
        "a\u{0301}\u{0327}.txt",
        "a\u{0327}\u{0301}.txt"
    ));
    // Windows console device names are reserved like CON.
    for name in ["CONIN$", "CONOUT$.txt", "dir/CONIN$"] {
        let pf = preflight_create(&[item(name, b"x")]);
        assert!(!pf.is_ready(), "{name} must be Windows-hostile");
    }
}

#[test]
fn proof4_health_negative_savings_and_size_rounding() {
    // Packed larger than unpacked is not "-100% smaller".
    let h = analyze_listing(&[entry("a.bin", 100, Some(200), false)]);
    assert!(h.is_clean(), "{}", h.summary());
    assert!(
        !h.summary().contains("-") && !h.summary().contains("smaller"),
        "{}",
        h.summary()
    );
    // 1 MiB - 1 byte must not render as "1024.0 KB".
    assert_eq!(format_size(1024 * 1024 - 1), "1.0 MB");
    assert_eq!(format_size(1023), "1023 B");
}

fn manual_zip(rows: &[(&str, u16, u16, &[u8], &[u8])]) -> Vec<u8> {
    // (name, flags, method, data, cd_extra); local header
    // mirrors the directory except where a test tampers.
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, flags, method, data, extra) in rows {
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
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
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
        cd.extend_from_slice(name.as_bytes());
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

#[test]
fn proof4_zip_audit_local_crc_and_aes_extra() {
    // Local-header CRC disagrees with the directory CRC.
    let mut bytes = manual_zip(&[("a.txt", 0, 0, b"hello", &[])]);
    bytes[14] ^= 0xFF; // local CRC field
    let audit = audit_zip(&bytes);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code == "zip.local-header-mismatch"),
        "{:?}",
        audit.findings
    );
    // Method 99 (WinZip AES) without the 0x9901 extra field
    // that carries strength/actual method is not a readable
    // AES entry; the audit must name it.
    let bytes = manual_zip(&[("secret.txt", 1, 99, b"hello", &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("aes")),
        "{:?}",
        audit.findings
    );
    // A well-formed AES extra (AE-2, strength 3, deflate)
    // does not draw that finding.
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x9901u16.to_le_bytes());
    extra.extend_from_slice(&7u16.to_le_bytes());
    extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
    extra.extend_from_slice(b"AE");
    extra.push(3); // AES-256
    extra.extend_from_slice(&8u16.to_le_bytes()); // deflate
                                                  // Packed size covers AES-256 salt+verifier+auth
                                                  // overhead (round 5 refuses undersized AES entries).
    let mut bytes = manual_zip(&[("secret.txt", 1, 99, &[7u8; 40], &extra)]);
    // AE-2 carries CRC 0 (round 6 refuses a non-zero one).
    bytes[14..18].copy_from_slice(&0u32.to_le_bytes());
    // Honest AES shape (proof13): version 51 and the AES
    // extra in the local header too, not directory-only.
    bytes[4..6].copy_from_slice(&51u16.to_le_bytes());
    bytes[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());
    let name_end = 30 + "secret.txt".len();
    bytes.splice(name_end..name_end, extra.iter().copied());
    let eocd = bytes.len() - 22;
    let cd_off = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap());
    bytes[eocd + 16..eocd + 20].copy_from_slice(&(cd_off + extra.len() as u32).to_le_bytes());
    let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bytes[cd + 6..cd + 8].copy_from_slice(&51u16.to_le_bytes());
    bytes[cd + 16..cd + 20].copy_from_slice(&0u32.to_le_bytes());
    let audit = audit_zip(&bytes);
    assert!(
        !audit.findings.iter().any(|f| f.code.contains("aes")),
        "{:?}",
        audit.findings
    );
}

fn tar_block(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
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
fn proof4_audit_duplicate_dir_file_and_root_entries() {
    // `a` (file) + `a/` (dir) is one destination: the ZIP
    // and TAR structural audits must refuse it, not only
    // the merged destination audit.
    let bytes = manual_zip(&[("a", 0, 0, b"x", &[]), ("a/", 0, 0, b"", &[])]);
    let audit = audit_zip(&bytes);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "zip dir/file duplicate: {:?}",
        audit.findings
    );
    let mut tar = tar_block("a", b'0', b"x");
    tar.extend(tar_block("a/", b'5', b""));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "tar dir/file duplicate: {:?}",
        audit.findings
    );
    // Root spellings judged by kind: a file named `./` has
    // no destination (refusal); a directory named `.` is
    // the payload root (clean).
    let audit = audit_destinations(&[entry("./", 3, Some(3), false)]);
    assert!(!audit.is_shape_clean(), "{:?}", audit.findings);
    let audit = audit_destinations(&[entry(".", 0, None, true)]);
    assert!(audit.is_shape_clean(), "{:?}", audit.findings);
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
fn proof4_ar_blank_name_and_cpio_root() {
    // A member with a blank name is not a clean archive.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member("", b"data"));
    let audit = audit_ar(&ar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "{:?}",
        audit.findings
    );
    // The cpio payload root `.` (initramfs spelling) is a
    // benign directory, not an unsafe name.
    let mut cpio = cpio_entry(".", 0o040755, b"");
    cpio.extend(cpio_entry("init", 0o100755, b"#!/bin/sh\n"));
    cpio.extend(cpio_entry("TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        !audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal),
        "{:?}",
        audit.findings
    );
}

fn agent_perms() -> AgentPermissions {
    AgentPermissions {
        can_read: true,
        can_read_content: true,
        can_control: true,
        can_overwrite: false,
        require_confirmation: true,
    }
}

#[cfg(unix)]
#[test]
fn proof4_agent_create_no_silent_drop() {
    let root = tempdir("agent-create");
    // Two sources with one basename: the second must not be
    // silently dropped while create reports success.
    fs::create_dir_all(root.join("one")).unwrap();
    fs::create_dir_all(root.join("two")).unwrap();
    fs::write(root.join("one/note.txt"), b"one").unwrap();
    fs::write(root.join("two/note.txt"), b"two").unwrap();
    let mut api = AgentApi::new(sample_archive(), Some(root.clone()), agent_perms());
    let out = root.join("made.zip");
    let result = api.create_archive(
        &[root.join("one/note.txt"), root.join("two/note.txt")],
        &out,
        CreateSpec::default(),
        true,
        100,
    );
    assert!(
        result.is_err(),
        "duplicate-basename source dropped silently"
    );
    assert!(!out.exists(), "refused create wrote a file");
    // A tree containing a symlink: skipped entries must be
    // an error through the agent facade, not a warning the
    // caller never sees.
    let tree = root.join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink("keep.txt", tree.join("alias.txt")).unwrap();
    let out = root.join("tree.zip");
    let result = api.create_archive(&[tree], &out, CreateSpec::default(), true, 101);
    assert!(result.is_err(), "symlink in tree dropped silently");
    assert!(!out.exists());
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn proof4_agent_edit_add_no_silent_drop() {
    let root = tempdir("agent-edit");
    let tree = root.join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink("keep.txt", tree.join("alias.txt")).unwrap();
    let mut api = AgentApi::new(sample_archive(), Some(root.clone()), agent_perms());
    let out = root.join("edited.zip");
    let result = api.edit(
        &[AgentEditOp::Add { path: tree }],
        &out,
        CreateSpec::default(),
        true,
        100,
    );
    assert!(result.is_err(), "symlink in added tree dropped silently");
    assert!(!out.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn proof4_queue_special_and_hostile_not_ready() {
    let dir = tempdir("queue");
    fs::write(dir.join("CON.txt"), b"x").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[dir.join("CON.txt")]);
    assert_ne!(
        queue.items[0].state,
        QueueState::Ready,
        "Windows-hostile name queued as Ready"
    );
    assert_eq!(queue.ready_count(), 0);
    // A device node is never archivable; it must not queue
    // as Ready either.
    #[cfg(unix)]
    {
        let mut queue = DropQueue::new();
        queue.add_paths(&[PathBuf::from("/dev/null")]);
        assert_ne!(queue.items[0].state, QueueState::Ready);
        assert_eq!(queue.ready_count(), 0);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proof4_wrapper_single_file_names() {
    // Single-file wrappers name the entry from the display
    // name when the stream stores no name (LZ4 already did;
    // xz/bzip2/gzip-without-FNAME said "data").
    let xz = crabby_core::xz::encode_xz(b"hello xz", 1 << 20, true).unwrap();
    let doc = ArchiveDoc::open_bytes("notes.txt.xz".into(), xz).unwrap();
    assert_eq!(doc.entries[0].name, "notes.txt");
    let bz2 = bzip2_write::encode_bzip2(b"hello bz2", 1);
    let doc = ArchiveDoc::open_bytes("notes.txt.bz2".into(), bz2).unwrap();
    assert_eq!(doc.entries[0].name, "notes.txt");
    let gz = crabby_core::tar::gzip_level(b"hello gz", 0, None, 6);
    let doc = ArchiveDoc::open_bytes("notes.txt.gz".into(), gz).unwrap();
    assert_eq!(doc.entries[0].name, "notes.txt");
}

#[test]
fn proof4_converted_name_bounded_and_sanitized() {
    let long = format!("{}.zip", "a".repeat(400));
    let name = converted_name(&long, CreateSpec::default());
    assert!(
        name.len() <= 255,
        "converted name is {} bytes, over filename limits",
        name.len()
    );
    assert!(name.ends_with("-converted.zip"), "{name}");
    let name = converted_name("evil\u{202e}txt.zip", CreateSpec::default());
    assert!(!name.contains('\u{202e}'), "{name:?}");
}

#[test]
fn proof4_edit_rename_spelling_noise() {
    let doc = doc_of(&[item("a.txt", b"a"), item("dir/b.txt", b"b")]);
    // Rename to the same destination in another spelling is
    // a no-op, not a rename.
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "./a.txt".into(),
    }]);
    assert!(!plan.is_ready(), "{}", plan.summary());
    // Surrounding whitespace is not silently trimmed away:
    // the user typed a different (Windows-hostile) name.
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "a.txt ".into(),
    }]);
    assert!(!plan.is_ready(), "{}", plan.summary());
    // Spelling noise in a real rename is canonicalized in
    // the plan the user approves, not stored verbatim.
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "x//y.txt".into(),
    }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert!(
        plan.resulting.iter().any(|(n, _, _)| n == "x/y.txt"),
        "{:?}",
        plan.resulting
    );
}

#[test]
fn proof4_probe_zip_encryption_unknown_warned() {
    // ZIP64 directory declaring more entries than the probe
    // walks: encryption state is unknown and must be said,
    // not left as a silent None beside a ZIP64 note.
    let mut d = Vec::new();
    d.extend_from_slice(b"PK\x06\x06");
    d.extend_from_slice(&44u64.to_le_bytes());
    d.extend_from_slice(&45u16.to_le_bytes());
    d.extend_from_slice(&45u16.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&200_000u64.to_le_bytes());
    d.extend_from_slice(&200_000u64.to_le_bytes());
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
    let probe = probe_archive("big.zip", &d);
    assert_eq!(probe.zip.as_ref().unwrap().encrypted_entries, None);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("encryption") && w.contains("unknown")),
        "{:?}",
        probe.warnings
    );
}

#[cfg(unix)]
#[test]
fn proof4_expand_non_utf8_name_warned() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempdir("nonutf8");
    let bad = dir.join(std::ffi::OsStr::from_bytes(b"bad-\xff.txt"));
    fs::write(&bad, b"x").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(std::slice::from_ref(&bad));
    let (items, warnings) = queue.expand().unwrap();
    assert_eq!(items.len(), 1);
    assert!(
        warnings.iter().any(|w| w.contains("UTF-8")),
        "lossy rename must be warned: {warnings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proof4_many_encrypted_zip_not_quadratic() {
    // has_decryptable_encrypted / convert_plan /
    // test_integrity each re-parsed the whole central
    // directory per encrypted entry (O(n^2) on a hostile
    // listing). One pass must serve all of them.
    let rows: Vec<(String, u16, u16, &[u8], &[u8])> = (0..20_000)
        .map(|i| (format!("f{i}.txt"), 1, 0, &b""[..], &b""[..]))
        .collect();
    let refs: Vec<(&str, u16, u16, &[u8], &[u8])> = rows
        .iter()
        .map(|(n, f, m, d, e)| (n.as_str(), *f, *m, *d, *e))
        .collect();
    let bytes = manual_zip(&refs);
    let doc = ArchiveDoc::open_bytes("many.zip".into(), bytes).unwrap();
    assert_eq!(doc.encrypted_count(), 20_000);
    let start = std::time::Instant::now();
    let _ = doc.has_decryptable_encrypted();
    let _ = doc.convert_plan(None);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "encrypted-entry classification took {elapsed:?} (quadratic CD re-parse?)"
    );
}

#[test]
fn proof4_extract_empty_selection_refused() {
    let doc = doc_of(&[item("a.txt", b"a")]);
    let dir = tempdir("empty-extract");
    let dest = dir.join("out");
    assert!(doc.extract(&[], &dest, Overwrite::Fail).is_err());
    assert!(!dest.exists(), "empty extract created the destination");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proof4_convert_mtime_clamp_warned() {
    // A year-9999 mtime cannot be represented in ZIP's
    // timestamp fields (it truncates to 2108); conversion
    // must say the time was clamped instead of reporting a
    // clean verified carry-over.
    let spec = CreateSpec {
        format: CreateFormat::Tar,
        level: CompressionLevel::Normal,
    };
    let mut old = item("old.txt", b"old");
    old.modified_unix = Some(253_402_300_799);
    let bytes = create_archive(spec, &[old]).unwrap();
    let doc = ArchiveDoc::open_bytes("old.tar".into(), bytes).unwrap();
    let (_bytes, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("modification time")),
        "warnings: {:?}",
        report.warnings
    );
}
