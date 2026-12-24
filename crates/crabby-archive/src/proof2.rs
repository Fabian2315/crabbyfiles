//! Proof/depth round 2: hostile/false-ready surfaces beyond
//! round 1's CAB/LZ4/RPM/DEB integration — the other formats
//! (ZIP/TAR/gzip/xz/bzip2/zstd/7z/RAR/ar/cpio/ISO), aggregate
//! caps (many allowance-sized entries, whole-archive ratio,
//! total/entry budgets), destination equivalence beyond
//! spelling noise (Unicode normalization, case-insensitive
//! file-is-parent), directory entries carrying data, audit
//! walks that were signature-only, warning/problem floods,
//! edit/agent/prefs/queue policy gaps, and panic shapes in
//! forged directory offsets. Each test names the bug it pins;
//! most were written first against the pre-fix behaviour and
//! failed there.
//!
//! Deterministic only: fixed seeds, no wall-clock asserts
//! (the FIFO test uses a thread + timeout purely so a hang
//! fails instead of stalling the suite).

use super::*;
use crate::agent::{AgentApi, AgentPermissions};
use crate::strict::{audit_archive_bytes, audit_destinations, parse_pax_records, Severity};

// ------------------------------------------------------------ builders

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof2-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn entry(name: &str, size: u64, packed: Option<u64>) -> EntryView {
    EntryView {
        index: 0,
        name: name.into(),
        size,
        packed_size: packed,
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

/// Manual ustar entry: (name, mode, typeflag, linkname, data).
fn tar_entry(name: &str, mode: u32, typeflag: u8, link: &str, data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 512];
    let put = |block: &mut [u8; 512], at: usize, bytes: &[u8]| {
        block[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut block, 0, name.as_bytes());
    put(&mut block, 100, format!("{mode:07o}\0").as_bytes());
    put(&mut block, 108, b"0000000\0");
    put(&mut block, 116, b"0000000\0");
    put(&mut block, 124, format!("{:011o}\0", data.len()).as_bytes());
    put(
        &mut block,
        136,
        format!("{:011o}\0", 1_700_000_000u64).as_bytes(),
    );
    block[156] = typeflag;
    put(&mut block, 157, link.as_bytes());
    put(&mut block, 257, b"ustar\0");
    put(&mut block, 263, b"00");
    for i in 148..156 {
        block[i] = b' ';
    }
    let sum: u64 = block.iter().map(|&b| b as u64).sum();
    put(&mut block, 148, format!("{sum:06o}\0 ").as_bytes());
    let mut out = block.to_vec();
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}

fn tar_of(entries: &[(&str, u32, u8, &str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, mode, ty, link, data) in entries {
        out.extend(tar_entry(name, *mode, *ty, link, data));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn item(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}

fn zip_of(items: &[CreateItem]) -> Vec<u8> {
    create_archive(CreateSpec::default(), items).unwrap()
}

/// Every read surface that must stay panic-free and honest on
/// hostile bytes, gated on declared sizes so the sweep itself
/// never allocates a bomb.
fn exercise(name: &str, data: Vec<u8>) {
    let _ = probe_archive(name, &data);
    let audit = audit_archive_bytes(name, &data);
    assert!(audit.findings.len() <= crate::strict::MAX_FINDINGS + 1);
    for finding in &audit.findings {
        assert!(
            finding.message.chars().count() <= 600,
            "{name}: finding message flood ({} chars)",
            finding.message.chars().count()
        );
    }
    let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), data) else {
        return;
    };
    assert!(doc.entries.len() <= MAX_LISTED_ENTRIES, "{name}: entry cap");
    assert!(doc.listing_summary().len() <= 1024, "{name}: summary flood");
    assert!(doc.probe.warnings.len() <= 64, "{name}: warning flood");
    let _ = doc.package_lines();
    let _ = analyze_listing(&doc.entries);
    let _ = doc.strict_audit();
    let plan = doc.convert_plan(None);
    assert!(plan.problems.len() <= 65, "{name}: problem flood");
    assert!(plan.summary().len() <= 8192, "{name}: plan summary flood");
    let _ = doc.visible_entries("*.txt size:>1kb type:file", SortKey::Name);
    if doc.total_unpacked() <= 2 * 1024 * 1024 {
        let report = doc.test_integrity();
        if report.is_clean() {
            assert_eq!(report.skipped_count(), 0, "{name}: clean but skipped");
            assert!(report.failed().is_empty(), "{name}: clean but failed");
        }
    }
    for entry in doc.entries.iter().take(8) {
        if !entry.is_dir && entry.size <= 256 * 1024 {
            if let Ok(bytes) = doc.read_entry(entry.index) {
                assert_eq!(bytes.len() as u64, entry.size, "{name}: read size");
            }
            let _ = doc.preview_entry(entry.index, 128);
        }
    }
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let items = vec![
        item("docs/hello.txt", b"hello proof2\n"),
        item("data.bin", &[7u8; 300]),
    ];
    let tar = tar_of(&[
        ("docs/", 0o040755, b'5', "", b""),
        ("docs/hello.txt", 0o100644, b'0', "", b"hello proof2\n"),
    ]);
    vec![
        ("x.zip", zip_of(&items)),
        ("x.tar", tar.clone()),
        ("x.tar.gz", crabby_core::tar::gzip(&tar, 0, None)),
        (
            "x.tar.xz",
            create_archive(
                CreateSpec {
                    format: CreateFormat::TarXz,
                    ..Default::default()
                },
                &items,
            )
            .unwrap(),
        ),
        (
            "x.tar.bz2",
            create_archive(
                CreateSpec {
                    format: CreateFormat::TarBz2,
                    ..Default::default()
                },
                &items,
            )
            .unwrap(),
        ),
        (
            "x.7z",
            create_archive(
                CreateSpec {
                    format: CreateFormat::SevenZip,
                    ..Default::default()
                },
                &items,
            )
            .unwrap(),
        ),
        ("x.gz", crabby_core::tar::gzip(b"single file\n", 0, None)),
    ]
}

// ------------------------------------------------------------ corpus sweeps

#[test]
fn proof2_truncation_and_mutation_sweeps() {
    for (name, bytes) in fixtures() {
        for len in 0..=bytes.len().min(160) {
            exercise(name, bytes[..len].to_vec());
        }
        let stride = (bytes.len() / 128).max(1);
        let mut len = 160;
        while len < bytes.len() {
            exercise(name, bytes[..len].to_vec());
            len += stride;
        }
        let stride = (bytes.len() / 160).max(1);
        let mut pos = 0;
        while pos < bytes.len() {
            for pattern in [0xffu8, 0x00] {
                let mut mutated = bytes.clone();
                mutated[pos] = pattern;
                exercise(name, mutated);
            }
            pos += stride;
        }
        let mut rng = Lcg(0xBEEF ^ bytes.len() as u64);
        for _ in 0..250 {
            let mut mutated = bytes.clone();
            match rng.below(3) {
                0 => {
                    for _ in 0..1 + rng.below(12) {
                        let at = rng.below(mutated.len());
                        mutated[at] = rng.next() as u8;
                    }
                }
                1 => {
                    let at = rng.below(mutated.len());
                    for i in 0..1 + rng.below(24) {
                        if at + i < mutated.len() {
                            mutated[at + i] = rng.next() as u8;
                        }
                    }
                }
                _ => {
                    for _ in 0..1 + rng.below(64) {
                        mutated.push(rng.next() as u8);
                    }
                }
            }
            exercise(name, mutated);
        }
        exercise(name, bytes);
    }
}

#[test]
fn proof2_extraction_never_escapes() {
    let base = tempdir("escape");
    let dest = base.join("dest");
    let sentinel = base.join("sentinel.txt");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&sentinel, b"untouched").unwrap();
    let mut rng = Lcg(0xFACE);
    for (name, bytes) in fixtures() {
        for _ in 0..60 {
            let mut mutated = bytes.clone();
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(mutated.len());
                mutated[at] = rng.next() as u8;
            }
            let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), mutated) else {
                continue;
            };
            if doc.total_unpacked() > 1024 * 1024 {
                continue;
            }
            let _ = doc.extract_all(&dest, Overwrite::Replace);
            assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
            assert_eq!(fs::read_dir(&base).unwrap().count(), 2, "escape {name}");
        }
    }
    let _ = fs::remove_dir_all(&base);
}

// ------------------------------------------------------------ forged offsets / panics

#[test]
fn proof2_forged_zip_cd_offset_never_panics() {
    // EOCD declaring a central directory at an offset near
    // usize::MAX: probe/audit slice arithmetic (`pos + 4`,
    // `pos + 8`) overflowed — panic in debug, wrap-then-panic
    // in release — on 22 attacker bytes.
    for cd_offset in [0xffff_fff0u32, 0xffff_ffff, 0x8000_0000] {
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes()); // disk
        eocd.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        eocd.extend_from_slice(&1u16.to_le_bytes()); // entries this disk
        eocd.extend_from_slice(&1u16.to_le_bytes()); // entries total
        eocd.extend_from_slice(&46u32.to_le_bytes()); // cd size
        eocd.extend_from_slice(&cd_offset.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes()); // comment
        let probe = probe_archive("x.zip", &eocd);
        if let Some(zip) = &probe.zip {
            assert_eq!(
                zip.encrypted_entries, None,
                "forged cd offset {cd_offset:#x} must report unknown, not a count"
            );
        }
        let audit = audit_archive_bytes("x.zip", &eocd);
        assert!(
            audit.refusals() > 0,
            "forged cd offset {cd_offset:#x}: {}",
            audit.summary()
        );
        exercise("x.zip", eocd);
    }
    // ZIP64 record offset near u64::MAX, same shape.
    let mut bytes = zip_of(&[item("a.txt", b"a")]);
    // Append a forged ZIP64 locator+record before a fresh EOCD
    // is complex; instead forge the classic fields of a real
    // archive: cd offset/size/count extremes.
    let eocd_at = bytes.len() - 22;
    bytes[eocd_at + 16..eocd_at + 20].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    exercise("x.zip", bytes);
}

// ------------------------------------------------------------ signature-only audits

#[test]
fn proof2_strict_audit_walks_every_format() {
    // Round 1 fixed signature-only audits for CAB/LZ4/RPM/DEB;
    // 7z/RAR/xz/bzip2/zstd/gzip/ISO still audited a bare magic
    // prefix with zero refusals, and hostile payloads inside
    // wrapper tars produced no findings at all.
    for (name, bytes) in [
        ("a.7z", vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]),
        ("a.rar", b"Rar!".to_vec()),
        ("a.xz", vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]),
        ("a.bz2", b"BZh9".to_vec()),
        ("a.zst", vec![0x28, 0xb5, 0x2f, 0xfd]),
        ("a.gz", vec![0x1f, 0x8b]),
    ] {
        let audit = audit_archive_bytes(name, &bytes);
        assert!(
            audit.refusals() > 0,
            "{name}: truncated magic must refuse, got {} {:?}",
            audit.summary(),
            audit.findings
        );
    }
    // Hostile tar payload inside gzip/xz/bzip2 wrappers.
    let tar = tar_of(&[
        ("../evil.txt", 0o100644, b'0', "", b"evil"),
        ("link", 0o120777, b'2', "/etc/passwd", b""),
    ]);
    let gz = crabby_core::tar::gzip(&tar, 0, None);
    let audit = audit_archive_bytes("x.tar.gz", &gz);
    assert!(audit.refusals() > 0, "gzip payload: {}", audit.summary());
    assert_eq!(audit.entries_examined, Some(2));
    let xz = crabby_core::xz::encode_xz(&tar, 1 << 20, true).unwrap();
    let audit = audit_archive_bytes("x.tar.xz", &xz);
    assert!(audit.refusals() > 0, "xz payload: {}", audit.summary());
    let bz2 = crate::bzip2_write::encode_bzip2(&tar, 1);
    let audit = audit_archive_bytes("x.tar.bz2", &bz2);
    assert!(audit.refusals() > 0, "bzip2 payload: {}", audit.summary());
    // gzip bomb: header-only audit called this info-only.
    let bomb_tar = tar_of(&[("big.bin", 0o100644, b'0', "", &vec![0u8; 20 * 1024 * 1024])]);
    let audit = audit_archive_bytes("bomb.tar.gz", &crabby_core::tar::gzip(&bomb_tar, 0, None));
    assert!(audit.refusals() > 0, "gzip bomb audit: {}", audit.summary());
    // Clean fixtures: no refusals, entries examined counted.
    for (name, bytes) in fixtures() {
        let audit = audit_archive_bytes(name, &bytes);
        assert_eq!(
            audit.refusals(),
            0,
            "{name} clean fixture: {} {:?}",
            audit.summary(),
            audit.findings
        );
        assert!(audit.entries_examined.is_some(), "{name} examined");
    }
    // Doc strict audit must not double-report destination
    // findings now that the byte walk reports them too.
    let doc = ArchiveDoc::open_bytes("x.tar.gz".into(), gz).unwrap();
    let audit = doc.strict_audit();
    let mut seen = std::collections::HashSet::new();
    for f in &audit.findings {
        assert!(
            seen.insert((f.code, f.message.clone())),
            "duplicate finding {} {}",
            f.code,
            f.message
        );
    }
    assert!(audit.refusals() > 0);
}

// ------------------------------------------------------------ aggregate caps

#[test]
fn proof2_aggregate_budgets_surface_everywhere() {
    // Many entries each inside the 16 MiB ratio allowance,
    // together a >100:1 bomb: per-entry checks pass, the
    // whole-archive budget refuses. Health/audit/convert/
    // integrity/extract must agree, none may call it clean.
    let items: Vec<CreateItem> = (0..200)
        .map(|i| item(&format!("f{i:03}.bin"), &vec![0u8; 1024 * 1024]))
        .collect();
    let bytes = zip_of(&items);
    assert!(bytes.len() < 2 * 1024 * 1024, "fixture {}", bytes.len());
    let doc = ArchiveDoc::open_bytes("many.zip".into(), bytes).unwrap();
    assert_eq!(doc.total_unpacked(), 200 * 1024 * 1024);
    assert!(
        !analyze_listing(&doc.entries).is_clean(),
        "health must name the aggregate ratio"
    );
    assert!(doc.strict_audit().refusals() > 0);
    assert!(!doc.convert_plan(None).is_ready());
    assert!(!doc.test_integrity().is_clean());
    let dir = tempdir("aggregate-extract");
    assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&dir);
    // Selecting a small subset is still allowed (the budget
    // judges the selection, not the whole listing).
    assert!(doc.convert_plan(Some(&[0, 1])).is_ready());
    let dir = tempdir("aggregate-subset");
    assert!(doc.extract(&[0], &dir, Overwrite::Fail).is_ok());
    let _ = fs::remove_dir_all(&dir);

    // Declared totals past the 10 GiB / 100k-entry budgets:
    // health and destination audit called these clean.
    let huge = vec![
        entry(
            "a.bin",
            6 * 1024 * 1024 * 1024,
            Some(6 * 1024 * 1024 * 1024),
        ),
        entry(
            "b.bin",
            6 * 1024 * 1024 * 1024,
            Some(6 * 1024 * 1024 * 1024),
        ),
    ];
    assert!(!analyze_listing(&huge).is_clean(), "12 GiB declared");
    assert!(audit_destinations(&huge).refusals() > 0);
    let many: Vec<EntryView> = (0..100_001)
        .map(|i| entry(&format!("f{i}.txt"), 1, Some(1)))
        .collect();
    assert!(!analyze_listing(&many).is_clean(), "100001 entries");
    assert!(audit_destinations(&many).refusals() > 0);
    // Overflow totals stay refused, never wrapped clean.
    let overflow = vec![
        entry("a.bin", u64::MAX - 1, Some(1)),
        entry("b.bin", u64::MAX - 1, Some(1)),
    ];
    assert!(!analyze_listing(&overflow).is_clean());
    assert!(audit_destinations(&overflow).refusals() > 0);
}

#[test]
fn proof2_health_false_clean_shapes() {
    // File-is-parent: extraction/convert refuse, health was
    // clean.
    let entries = vec![entry("docs", 10, Some(10)), entry("docs/a.txt", 1, Some(1))];
    let health = analyze_listing(&entries);
    assert!(!health.is_clean(), "file-is-parent: {}", health.summary());
    // Case-insensitive file-is-parent (Windows/macOS).
    let entries = vec![entry("Docs", 10, Some(10)), entry("docs/a.txt", 1, Some(1))];
    assert!(!analyze_listing(&entries).is_clean());
    let items = vec![item("Docs", b"x"), item("docs/a.txt", b"y")];
    assert!(
        !preflight_create(&items).is_ready(),
        "create must refuse case-insensitive file-is-parent"
    );
    assert!(create_archive(CreateSpec::default(), &items).is_err());
    // Unknown encryption is not clean and not silent in audit.
    let mut unknown = entry("secret.txt", 10, Some(10));
    unknown.encryption = Encryption::Unknown("directory unreadable");
    let health = analyze_listing(std::slice::from_ref(&unknown));
    assert!(!health.is_clean(), "unknown encryption clean");
    assert!(health.summary().contains("unknown"), "{}", health.summary());
    let audit = audit_destinations(std::slice::from_ref(&unknown));
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "unknown encryption silent in audit: {:?}",
        audit.findings
    );
    // Directory carrying data (see dedicated test below).
    let mut dir = entry("docs/", 4096, None);
    dir.is_dir = true;
    assert!(!analyze_listing(&[dir]).is_clean(), "dir with data clean");
    // Over-long component / name: unextractable everywhere.
    let long_comp = entry(&format!("{}.txt", "a".repeat(300)), 1, Some(1));
    assert!(!analyze_listing(&[long_comp]).is_clean());
    assert!(!preflight_create(&[item(&"a".repeat(300), b"x")]).is_ready());
    let long_name = format!("{}/a.txt", "d".repeat(5000));
    assert!(!preflight_create(&[item(&long_name, b"x")]).is_ready());
    assert!(unsafe_entry_name(&long_name));
}

#[test]
fn proof2_unicode_normalization_collisions() {
    // NFC vs NFD spellings are one file on APFS (and collide
    // through Windows normalization in some stacks): health,
    // preflight, strict audit, and extraction judged them
    // distinct, so the second silently replaced the first
    // even under Overwrite::Fail.
    let nfc = "caf\u{00e9}.txt";
    let nfd = "cafe\u{0301}.txt";
    assert_ne!(nfc, nfd);
    let entries = vec![entry(nfc, 1, Some(1)), entry(nfd, 1, Some(1))];
    let health = analyze_listing(&entries);
    assert!(!health.is_clean(), "NFC/NFD health clean");
    assert!(
        !health.case_collisions.is_empty(),
        "NFC/NFD must group: {health:?}"
    );
    assert!(audit_destinations(&entries).refusals() > 0);
    assert!(crate::strict::names_collide_windows(nfc, nfd));
    let items = vec![item(nfc, b"one"), item(nfd, b"two")];
    assert!(!preflight_create(&items).is_ready());
    // A tar carrying both refuses extraction unwritten.
    let tar = tar_of(&[
        (nfc, 0o100644, b'0', "", b"one"),
        (nfd, 0o100644, b'0', "", b"two"),
    ]);
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    assert!(!doc.convert_plan(None).is_ready());
    let dir = tempdir("nfc-extract");
    assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&dir);
    // Distinct names that merely share a base letter do not
    // collide (é vs e is a different file everywhere).
    assert!(!crate::strict::names_collide_windows(
        "caf\u{00e9}.txt",
        "cafe.txt"
    ));
    assert!(preflight_create(&[item("caf\u{00e9}.txt", b"1"), item("cafe.txt", b"2")]).is_ready());
}

// ------------------------------------------------------------ directory-carried data

#[test]
fn proof2_directory_carrying_data_never_silently_dropped() {
    // A tar directory entry declaring 5 data bytes: listing
    // showed a folder, integrity was clean, extraction
    // created the folder and dropped the bytes, convert
    // dropped them too — all reporting success.
    let tar = tar_of(&[
        ("docs/", 0o040755, b'5', "", b"hello"),
        ("docs/a.txt", 0o100644, b'0', "", b"a"),
    ]);
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    assert!(doc.entries[0].is_dir && doc.entries[0].size == 5);
    assert!(!analyze_listing(&doc.entries).is_clean());
    assert!(doc.strict_audit().refusals() > 0);
    assert!(
        !doc.test_integrity().is_clean(),
        "integrity clean over dropped dir data"
    );
    assert!(!doc.convert_plan(None).is_ready(), "convert drops dir data");
    assert!(doc.preview_entry(0, 128).is_err());
    let dir = tempdir("dir-data");
    assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "unwritten");
    let _ = fs::remove_dir_all(&dir);
    // The file entry alone still extracts/converts.
    assert!(doc.convert_plan(Some(&[1])).is_ready());
    // Edit keeping the dir entry is refused by name too.
    let plan = doc.edit_plan(&[crate::EditOp::Delete { index: 1 }]);
    assert!(
        !plan.is_ready(),
        "edit keeps dir-with-data: {}",
        plan.summary()
    );
}

// ------------------------------------------------------------ link classification

#[test]
fn proof2_link_target_windows_stripped_traversal() {
    // `.. ` / `...` components are traversal on Windows
    // (trailing dots/spaces stripped) but classified Internal.
    for target in [".. /.. /etc/passwd", ".../.../etc/passwd", ".. ./../etc"] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Escapes,
            "{target:?}"
        );
    }
    // Entry parent depth must not count `..`/`.` components
    // of the entry's own (already unsafe) name as depth.
    assert_eq!(
        classify_link_target("../a/link", Some("symlink"), "../../etc"),
        LinkEscape::Escapes
    );
    assert_eq!(
        classify_link_target("a/./link", Some("symlink"), "../etc"),
        LinkEscape::Internal
    );
    assert_eq!(
        classify_link_target("a/./link", Some("symlink"), "../../etc"),
        LinkEscape::Escapes
    );
    // Ordinary internal links stay Internal.
    assert_eq!(
        classify_link_target("a/b/link", Some("symlink"), "../c.txt"),
        LinkEscape::Internal
    );
    assert_eq!(
        classify_link_target("a/link", Some("hardlink"), "a/b.txt"),
        LinkEscape::Internal
    );
}

// ------------------------------------------------------------ floods / caps

#[test]
fn proof2_warning_and_problem_floods_capped() {
    // CAB with 200 overlapping entries: one probe warning per
    // overlap (200 warnings, each naming entries) flooded the
    // inspect dialog / agent facade.
    let rows: Vec<(String, u32, u32)> = (0..200).map(|i| (format!("f{i:03}.txt"), 10, 0)).collect();
    let cab = build_cab_rows(&rows, b"0123456789");
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert!(
        doc.probe.warnings.len() <= 64,
        "probe warnings {}",
        doc.probe.warnings.len()
    );
    assert!(
        doc.package_lines().len() <= 64,
        "package lines {}",
        doc.package_lines().len()
    );
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("overlap") || w.contains("more")),
        "{:?}",
        doc.probe.warnings
    );
    // Convert/edit plans: one problem per bad entry, summary
    // joined them all (100k problems -> megabyte summary).
    let tar_entries: Vec<(String, Vec<u8>)> = (0..500)
        .map(|i| (format!("../evil{i}.txt"), b"x".to_vec()))
        .collect();
    let refs: Vec<(&str, u32, u8, &str, &[u8])> = tar_entries
        .iter()
        .map(|(n, d)| (n.as_str(), 0o100644, b'0', "", d.as_slice()))
        .collect();
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar_of(&refs)).unwrap();
    let plan = doc.convert_plan(None);
    assert!(!plan.is_ready());
    assert!(
        plan.problems.len() <= 65,
        "problems {}",
        plan.problems.len()
    );
    assert!(plan.summary().len() <= 8192);
    let edit = doc.edit_plan(&[crate::EditOp::Delete { index: 0 }]);
    assert!(
        edit.problems.len() <= 65,
        "edit problems {}",
        edit.problems.len()
    );
    assert!(edit.summary().len() <= 8192);
    // Listing summary: distinct method strings joined whole.
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), zip_of(&[item("a.txt", b"a")])).unwrap();
    doc.entries = (0..500)
        .map(|i| {
            let mut e = entry(&format!("f{i}.txt"), 1, Some(1));
            e.method = format!("Method {i}\nforged line");
            e.index = i;
            e
        })
        .collect();
    let summary = doc.listing_summary();
    assert!(summary.len() <= 1024, "summary {} chars", summary.len());
    assert!(
        !summary.contains('\n'),
        "summary line injection: {summary:?}"
    );
    // Strict findings: message length capped even for
    // 5000-char entry names.
    let long = entry(&format!("../{}", "a".repeat(5000)), 1, Some(1));
    let audit = audit_destinations(&[long]);
    for f in &audit.findings {
        assert!(f.message.chars().count() <= 600, "{}", f.message.len());
    }
}

/// Minimal stored CAB from (name, size, folder_offset) rows.
fn build_cab_rows(rows: &[(String, u32, u32)], stream: &[u8]) -> Vec<u8> {
    let coff_files = 36 + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let total = data_at + 8 + stream.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&0x80u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(stream);
    assert_eq!(out.len(), total);
    out
}

// ------------------------------------------------------------ zip/tar audit depth

#[test]
fn proof2_zip_audit_aggregate_overlap_and_local_disagreement() {
    // Two CD entries pointing at the same local header/data
    // (aliased bytes, like the CAB overlap round 1 named):
    // audit walked both and called the shape clean apart
    // from the duplicate-name check (names differ here).
    let mut zip = zip_of(&[item("a.txt", b"hello world")]);
    // Clone the CD entry as b.txt pointing at the same local.
    let eocd_at = zip.len() - 22;
    let cd_at = u32::from_le_bytes(zip[eocd_at + 16..eocd_at + 20].try_into().unwrap()) as usize;
    let cd_len = eocd_at - cd_at;
    let mut second = zip[cd_at..eocd_at].to_vec();
    second[46] = b'b';
    let mut forged = zip[..eocd_at].to_vec();
    forged.extend_from_slice(&second);
    let mut eocd = zip[eocd_at..].to_vec();
    eocd[8..10].copy_from_slice(&2u16.to_le_bytes());
    eocd[10..12].copy_from_slice(&2u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&((cd_len * 2) as u32).to_le_bytes());
    forged.extend_from_slice(&eocd);
    zip = forged;
    let audit = audit_archive_bytes("x.zip", &zip);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("overlap") || f.message.contains("alias")),
        "aliased local data unnamed: {:?}",
        audit.findings
    );
    // Local header method/flags disagreeing with the CD: the
    // reader follows one, a checker the other.
    let mut zip = zip_of(&[item("a.txt", b"hello world hello")]);
    zip[8] = 99; // local method := AES, CD still says deflate/stored
    zip[9] = 0;
    let audit = audit_archive_bytes("x.zip", &zip);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("local header") && f.severity == Severity::Refusal),
        "local/CD disagreement unnamed: {:?}",
        audit.findings
    );
    // Aggregate declared size past the total budget
    // (3 x ~4 GiB declared > the 10 GiB extraction budget;
    // 2 x ~4 GiB would still sit inside it).
    let mut zip = zip_of(&[
        item("a.bin", b"x"),
        item("b.bin", b"y"),
        item("c.bin", b"z"),
    ]);
    let eocd_at = zip.len() - 22;
    let cd_at = u32::from_le_bytes(zip[eocd_at + 16..eocd_at + 20].try_into().unwrap()) as usize;
    // Forge both CD uncompressed+compressed sizes to 6 GiB.
    let mut pos = cd_at;
    for _ in 0..3 {
        let nl = u16::from_le_bytes(zip[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let el = u16::from_le_bytes(zip[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let cl = u16::from_le_bytes(zip[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let six_gib = (6u64 * 1024 * 1024 * 1024) as u32; // wraps; use max classic
        let _ = six_gib;
        zip[pos + 20..pos + 24].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        zip[pos + 24..pos + 28].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        pos += 46 + nl + el + cl;
    }
    let audit = audit_archive_bytes("x.zip", &zip);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("aggregate") || f.code.contains("total")),
        "aggregate declared size unnamed: {:?}",
        audit.findings
    );
}

#[test]
fn proof2_tar_audit_pax_and_aggregate_depth() {
    // Duplicate pax keys: last-wins in the audit parser while
    // another reader may take the first — a forged second
    // path= is exactly the checker/extractor split pax
    // strictness exists to prevent.
    // Record lengths include their own digits; iterate to
    // the fixpoint each record declares.
    let fix = |body: &str| {
        let mut len = body.len() + 3;
        loop {
            let text = format!("{len} {body}\n");
            if text.len() == len {
                return text;
            }
            len = text.len();
        }
    };
    let mut data = fix("path=good.txt");
    data.push_str(&fix("path=../evil.txt"));
    assert!(
        parse_pax_records(data.as_bytes()).is_err(),
        "duplicate pax path= accepted"
    );
    // Pax size override disagreeing with the header size.
    let pax = fix("size=999999");
    let tar = {
        let mut out = tar_entry("paxhdr", 0o100644, b'x', "", pax.as_bytes());
        out.extend(tar_entry("a.txt", 0o100644, b'0', "", b"hello"));
        out.extend_from_slice(&[0u8; 1024]);
        out
    };
    let audit = audit_archive_bytes("x.tar", &tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("pax size")),
        "pax size override unnamed: {:?}",
        audit.findings
    );
    // Directory entry carrying data, named by the tar walk.
    let tar = tar_of(&[("docs/", 0o040755, b'5', "", b"hello")]);
    let audit = audit_archive_bytes("x.tar", &tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("directory") && f.message.contains("data")),
        "tar dir data unnamed: {:?}",
        audit.findings
    );
}

// ------------------------------------------------------------ wrapper stream shapes

#[test]
fn proof2_wrapper_concatenation_and_trailing_shapes() {
    // Concatenated gzip members decode as one stream; the
    // listing must show both halves (not silently the first).
    let mut gz = crabby_core::tar::gzip(b"one ", 0, None);
    gz.extend(crabby_core::tar::gzip(b"two\n", 0, None));
    match ArchiveDoc::open_bytes("x.txt.gz".into(), gz) {
        Ok(doc) => {
            assert_eq!(doc.read_entry(0).unwrap(), b"one two\n");
            assert!(
                doc.probe.warnings.iter().any(|w| w.contains("concatenated")
                    || w.contains("multiple")
                    || w.contains("member")),
                "concatenated gzip unnamed: {:?}",
                doc.probe.warnings
            );
        }
        Err(_) => {} // refusing outright is also honest
    }
    // Trailing garbage after a gzip member: refused or named,
    // never silently ignored.
    let mut gz = crabby_core::tar::gzip(b"hello\n", 0, None);
    gz.extend_from_slice(b"TRAILING-GARBAGE");
    match ArchiveDoc::open_bytes("x.txt.gz".into(), gz.clone()) {
        Ok(doc) => assert!(
            doc.probe.warnings.iter().any(|w| w.contains("trailing")),
            "gzip trailing garbage unnamed: {:?}",
            doc.probe.warnings
        ),
        Err(_) => {}
    }
    let audit = audit_archive_bytes("x.txt.gz", &gz);
    assert!(
        audit.refusals() > 0 || audit.warnings() > 0,
        "gzip trailing garbage audits clean: {}",
        audit.summary()
    );
    // zstd skippable frame carrying hidden bytes (the LZ4
    // shape round 1 named; zstd was silent).
    let mut zst = Vec::new();
    zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zst.extend_from_slice(&6u32.to_le_bytes());
    zst.extend_from_slice(b"hidden");
    // A raw/RLE zstd frame is complex to hand-build; the
    // skippable-only stream must at least be named or refused.
    match ArchiveDoc::open_bytes("x.zst".into(), zst.clone()) {
        Ok(doc) => assert!(
            doc.probe.warnings.iter().any(|w| w.contains("skippable")),
            "zstd skippable unnamed: {:?}",
            doc.probe.warnings
        ),
        Err(_) => {}
    }
    let audit = audit_archive_bytes("x.zst", &zst);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("skippable"))
            || audit.refusals() > 0,
        "zstd skippable audits clean: {:?}",
        audit.findings
    );
    // xz/bzip2 concatenated streams decode whole or refuse.
    let tar = tar_of(&[("a.txt", 0o100644, b'0', "", b"a")]);
    let mut xz = crabby_core::xz::encode_xz(&tar, 1 << 20, true).unwrap();
    let second = crabby_core::xz::encode_xz(&tar, 1 << 20, true).unwrap();
    xz.extend_from_slice(&second);
    match ArchiveDoc::open_bytes("x.tar.xz".into(), xz) {
        Ok(doc) => assert_eq!(doc.entries.len(), 2, "both xz streams listed"),
        Err(_) => {}
    }
    let mut bz2 = crate::bzip2_write::encode_bzip2(&tar, 1);
    bz2.extend(crate::bzip2_write::encode_bzip2(&tar, 1));
    match ArchiveDoc::open_bytes("x.tar.bz2".into(), bz2) {
        Ok(doc) => assert_eq!(doc.entries.len(), 2, "both bzip2 streams listed"),
        Err(_) => {}
    }
    // bzip2 trailing garbage refused or named.
    let mut bz2 = crate::bzip2_write::encode_bzip2(b"hello\n", 1);
    bz2.extend_from_slice(b"GARBAGE!");
    match ArchiveDoc::open_bytes("x.bz2".into(), bz2) {
        Ok(doc) => assert!(
            doc.probe.warnings.iter().any(|w| w.contains("trailing")),
            "bzip2 trailing unnamed: {:?}",
            doc.probe.warnings
        ),
        Err(_) => {}
    }
}

// ------------------------------------------------------------ edit depth

#[test]
fn proof2_edit_subtree_equivalence_and_warnings() {
    // Directory spelled `./docs/` with children spelled
    // `docs/a.txt` (the RPM/DEB payload shape): delete/rename
    // of the directory left the children behind, so the
    // "deleted" subtree survived in the output.
    let tar = tar_of(&[
        ("./docs/", 0o040755, b'5', "", b""),
        ("docs/a.txt", 0o100644, b'0', "", b"a"),
        ("docs/sub/b.txt", 0o100644, b'0', "", b"b"),
        ("keep.txt", 0o100644, b'0', "", b"k"),
    ]);
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    let plan = doc.edit_plan(&[crate::EditOp::Delete { index: 0 }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert_eq!(plan.deleted, 3, "subtree delete: {:?}", plan.resulting);
    assert_eq!(plan.resulting.len(), 1);
    let (bytes, _) = doc
        .edit(&[crate::EditOp::Delete { index: 0 }], CreateSpec::default())
        .unwrap();
    let reopened = ArchiveDoc::open_bytes("edited.zip".into(), bytes).unwrap();
    assert_eq!(reopened.entries.len(), 1);
    assert_eq!(reopened.entries[0].name, "keep.txt");
    // Rename the same directory: children follow.
    let plan = doc.edit_plan(&[crate::EditOp::Rename {
        index: 0,
        new_name: "papers".into(),
    }]);
    assert!(plan.is_ready(), "{}", plan.summary());
    assert!(
        plan.resulting.iter().any(|(n, _, _)| n == "papers/a.txt"),
        "renamed children: {:?}",
        plan.resulting
    );
    // Renaming a file to a trailing-slash name turned it into
    // a directory in the output (empty files silently).
    let doc = ArchiveDoc::open_bytes("x.zip".into(), zip_of(&[item("empty.txt", b"")])).unwrap();
    let plan = doc.edit_plan(&[crate::EditOp::Rename {
        index: 0,
        new_name: "now-a-dir/".into(),
    }]);
    assert!(
        !plan.is_ready(),
        "file renamed to dir shape: {}",
        plan.summary()
    );
    // Edit of a package names the dropped metadata like
    // convert does (EditReport.warnings was always empty).
    let doc = sample_deb_archive();
    let (_, report) = doc
        .edit(
            &[crate::EditOp::Rename {
                index: 0,
                new_name: "renamed.txt".into(),
            }],
            CreateSpec::default(),
        )
        .unwrap();
    assert!(
        !report.warnings.is_empty(),
        "edit dropped DEB metadata silently"
    );
}

#[test]
fn proof2_edit_decodes_package_payload_once() {
    // Convert got the payload cache in round 1; edit still
    // re-decoded/re-listed the whole DEB payload per kept
    // entry (quadratic on many-entry packages).
    let payload: Vec<(String, Vec<u8>)> = (0..32)
        .map(|i| (format!("./usr/share/proof/f{i:03}.txt"), vec![b'x'; 512]))
        .collect();
    let refs: Vec<(&str, u32, u8, &str, &[u8])> = payload
        .iter()
        .map(|(n, d)| (n.as_str(), 0o100644, b'0', "", d.as_slice()))
        .collect();
    let control_tar = tar_of(&[(
        "./control",
        0o100644,
        b'0',
        "",
        b"Package: proof2\nVersion: 1.0\nArchitecture: amd64\n".as_slice(),
    )]);
    let data_tar = tar_of(&refs);
    let ar_member = |name: &str, data: &[u8]| {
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
    };
    let mut deb = b"!<arch>\n".to_vec();
    deb.extend(ar_member("debian-binary/", b"2.0\n"));
    deb.extend(ar_member(
        "control.tar.gz/",
        &crabby_core::tar::gzip(&control_tar, 0, None),
    ));
    deb.extend(ar_member(
        "data.tar.gz/",
        &crabby_core::tar::gzip(&data_tar, 0, None),
    ));
    let doc = ArchiveDoc::open_bytes("many.deb".into(), deb).unwrap();
    crate::payload_decode_count(true);
    let (_, report) = doc
        .edit(&[crate::EditOp::Delete { index: 0 }], CreateSpec::default())
        .unwrap();
    assert_eq!(report.verified_entries, 31);
    // DEB payload once + reopened ZIP central directory
    // once (round 7 counts the cached ZIP listing in the
    // same hook); per-entry would be 31+.
    assert!(
        crate::payload_decode_count(false) <= 2,
        "DEB payload decoded {} times for one edit",
        crate::payload_decode_count(false)
    );
}

// ------------------------------------------------------------ agent depth

#[test]
fn proof2_agent_sensitive_read_and_empty_extract() {
    // The agent facade refuses to extract/convert/edit
    // credential-named entries, but read_entry/preview handed
    // their contents straight to the agent under a plain
    // content grant — the denylist was a planting check only.
    let tar = tar_of(&[
        (".env", 0o100644, b'0', "", b"SECRET=1\n"),
        (".ssh/id_rsa", 0o100600, b'0', "", b"key\n"),
        ("notes.txt", 0o100644, b'0', "", b"hi\n"),
    ]);
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    let root = tempdir("agent-sensitive");
    let mut api = AgentApi::new(
        doc,
        Some(root.clone()),
        AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    assert!(api.read_entry(0, 1).is_err(), ".env readable by agent");
    assert!(api.read_entry(1, 1).is_err(), "id_rsa readable by agent");
    assert!(api.preview(0, 128, 1).is_err(), ".env previewable by agent");
    assert_eq!(api.read_entry(2, 1).unwrap(), b"hi\n");
    // Empty explicit selection extracted "successfully" and
    // created the destination.
    let dest = root.join("out");
    assert!(api
        .extract(Some(&[]), &dest, Overwrite::Skip, true, 1)
        .is_err());
    assert!(!dest.exists(), "empty extract created dest");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn proof2_agent_create_source_hardlink_refused() {
    // A hardlink inside the granted root to a file outside it
    // (same filesystem) canonicalizes inside the root, so
    // gate_source passed it and create_archive copied the
    // outside content under a benign name.
    let base = tempdir("agent-hardlink");
    let root = base.join("root");
    fs::create_dir_all(&root).unwrap();
    let outside = base.join("outside-secret.txt");
    fs::write(&outside, b"outside\n").unwrap();
    let link = root.join("benign.txt");
    if fs::hard_link(&outside, &link).is_err() {
        let _ = fs::remove_dir_all(&base);
        return; // filesystem without hardlinks: nothing to pin
    }
    let doc = ArchiveDoc::open_bytes("x.zip".into(), zip_of(&[item("a.txt", b"a")])).unwrap();
    let mut api = AgentApi::new(
        doc,
        Some(root.clone()),
        AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: false,
            require_confirmation: false,
        },
    );
    let out = root.join("created.zip");
    assert!(
        api.create_archive(&[link], &out, CreateSpec::default(), true, 1)
            .is_err(),
        "hardlinked outside file archived"
    );
    assert!(!out.exists());
    let _ = fs::remove_dir_all(&base);
}

// ------------------------------------------------------------ filesystem shapes

#[cfg(unix)]
#[test]
fn proof2_open_path_fifo_refused_not_hung() {
    // open_path/looks_like_archive opened whatever the path
    // was: a FIFO blocked forever before any format check.
    let dir = tempdir("fifo");
    let fifo = dir.join("pipe.zip");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !made {
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(ArchiveDoc::open_path(&path).is_err());
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)),
        Ok(true),
        "open_path on FIFO must refuse promptly"
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(looks_like_archive(&path));
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)),
        Ok(false),
        "looks_like_archive on FIFO must answer promptly"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proof2_converted_name_never_carries_path() {
    // converted_name/edited_name preserved directory
    // components from a hostile display name; callers join
    // the result onto a base directory, so `../../x.zip`
    // escaped it.
    for display in [
        "../../etc/passwd.zip",
        "/abs/path/archive.tar.gz",
        "..\\..\\windows\\evil.zip",
        "a/b/c.zip",
    ] {
        let name = converted_name(display, CreateSpec::default());
        assert!(
            !name.contains('/') && !name.contains('\\'),
            "{display:?} -> {name:?}"
        );
        let edited = crate::edited_name(display, CreateSpec::default());
        assert!(
            !edited.contains('/') && !edited.contains('\\'),
            "{display:?} -> {edited:?}"
        );
    }
    assert_eq!(
        converted_name("archive.tar.gz", CreateSpec::default()),
        "archive-converted.zip"
    );
}

// ------------------------------------------------------------ prefs / queue / query

#[test]
fn proof2_prefs_serialize_never_poisons_next_load() {
    // Public fields let a caller hand serialize duplicate
    // recents or an unknown line with an invalid key; both
    // were written verbatim and the strict parser then
    // failed the whole next load (load_failed, save refused).
    let mut prefs = ArchivePrefs::default();
    prefs.recent = vec![PathBuf::from("/tmp/a.zip"), PathBuf::from("/tmp/a.zip")];
    prefs.unknown_lines = vec![
        "bad key=value".into(),
        "future-setting=on".into(),
        "format=tar".into(),
    ];
    let text = serialize_archive_prefs(&prefs);
    let reparsed = parse_archive_prefs(&text);
    assert!(
        !reparsed.load_failed,
        "serialized prefs poison load:\n{text}"
    );
    assert_eq!(reparsed.recent.len(), 1);
    assert_eq!(reparsed.unknown_lines, vec!["future-setting=on"]);
    // A UTF-8 BOM (Windows editor) must not fail the load.
    let bom = parse_archive_prefs("\u{feff}format=tar\nlevel=fast\n");
    assert!(!bom.load_failed, "BOM prefs failed");
    assert_eq!(bom.spec.format, CreateFormat::Tar);
    // Round-trip stability for ordinary prefs.
    let mut prefs = ArchivePrefs::default();
    prefs.note_opened(Path::new("/tmp/x.zip"));
    prefs.note_opened(Path::new("/tmp/x.zip"));
    assert_eq!(prefs.recent.len(), 1);
    let reparsed = parse_archive_prefs(&serialize_archive_prefs(&prefs));
    assert!(!reparsed.load_failed);
    assert_eq!(reparsed.recent, prefs.recent);
}

#[test]
fn proof2_queue_case_duplicate_and_query_exactness() {
    // Queue marked exact-name duplicates only; `A.txt` +
    // `a.txt` both Ready, then create failed preflight —
    // ready_count was false-ready.
    let dir = tempdir("queue-case");
    fs::write(dir.join("A.txt"), b"one").unwrap();
    fs::write(dir.join("a.txt"), b"two").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[dir.join("A.txt"), dir.join("a.txt")]);
    assert_eq!(queue.ready_count(), 1, "case duplicate both ready");
    let _ = fs::remove_dir_all(&dir);
    // size: tokens compare exactly past f64 integer precision.
    let big = entry("big.bin", 9_007_199_254_740_993, None);
    assert!(entry_matches_query(&big, "size:=9007199254740993"));
    assert!(!entry_matches_query(&big, "size:=9007199254740992"));
    assert!(entry_matches_query(&big, "size:>9007199254740992"));
    // Glob/query shapes stay correct on hostile patterns.
    let e = entry("docs/ReadMe.TXT", 10, None);
    assert!(entry_matches_query(&e, "*.txt"));
    assert!(entry_matches_query(&e, "docs/*.txt"));
    assert!(!entry_matches_query(&e, "*.md"));
    assert!(entry_matches_query(&e, "ext:txt type:file"));
    assert!(!entry_matches_query(&e, "type:dir"));
    let star = entry(&"a".repeat(200), 1, None);
    assert!(!entry_matches_query(&star, "*a*a*a*a*a*a*a*b"));
    assert!(entry_matches_query(&star, "*a*a*a*"));
}

#[test]
fn proof2_preview_bidi_is_binary_not_text() {
    // Preview text classification allowed bidi/zero-width
    // format controls: a preview could render reordered,
    // spoofing what the file says.
    let doc = ArchiveDoc::open_bytes(
        "x.zip".into(),
        zip_of(&[item("a.txt", "safe \u{202e}txt.exe\n".as_bytes())]),
    )
    .unwrap();
    match doc.preview_entry(0, 1024).unwrap() {
        EntryPreview::Binary { .. } => {}
        other => panic!("bidi preview classified as {other:?}"),
    }
    let doc = ArchiveDoc::open_bytes("x.zip".into(), zip_of(&[item("a.txt", b"plain\n")])).unwrap();
    assert!(matches!(
        doc.preview_entry(0, 1024).unwrap(),
        EntryPreview::Text { .. }
    ));
}

// ------------------------------------------------------------ cross-surface invariants

#[test]
fn proof2_cross_surface_invariants_seeded() {
    // For every fixture mutation that opens: convert-ready
    // plus integrity-clean implies convert succeeds and
    // reopens with the planned shape (the plan is
    // listing-only and never decodes, so corrupt entry data
    // is integrity's to name, not the plan's); integrity-clean
    // implies reads match listing and
    // no dir carries data; health-clean implies destination
    // audit has no refusals and convert is ready.
    let mut rng = Lcg(0x5EED2);
    for (name, bytes) in fixtures() {
        for _ in 0..100 {
            let mut mutated = bytes.clone();
            for _ in 0..1 + rng.below(6) {
                let at = rng.below(mutated.len());
                mutated[at] = rng.next() as u8;
            }
            let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), mutated) else {
                continue;
            };
            if doc.total_unpacked() > 1024 * 1024 {
                continue;
            }
            let plan = doc.convert_plan(None);
            if plan.is_ready() {
                let integrity_clean = doc.test_integrity().is_clean();
                match doc.convert(None, CreateSpec::default()) {
                    Ok((converted, report)) => {
                        let reopened =
                            ArchiveDoc::open_bytes("converted.zip".into(), converted).unwrap();
                        assert_eq!(reopened.entries.len(), report.verified_entries);
                        assert!(reopened.test_integrity().is_clean());
                    }
                    Err(e) => assert!(
                        !integrity_clean,
                        "{name}: ready + integrity-clean plan failed convert: {e}"
                    ),
                }
            }
            if doc.test_integrity().is_clean() {
                for entry in &doc.entries {
                    assert!(
                        !entry.is_dir || entry.size == 0,
                        "{name}: clean integrity over dir data"
                    );
                    if !entry.is_dir {
                        let read = doc.read_entry(entry.index).unwrap();
                        assert_eq!(read.len() as u64, entry.size);
                    }
                }
            }
            if analyze_listing(&doc.entries).is_clean() {
                let dest = audit_destinations(&doc.entries);
                assert_eq!(
                    dest.refusals(),
                    0,
                    "{name}: health clean but dest audit refuses: {:?}",
                    dest.findings
                );
            }
        }
    }
}

#[test]
fn proof2_structured_field_forgery() {
    // ZIP: every EOCD field extreme, CD field extremes.
    let zip = zip_of(&[item("a.txt", b"hello")]);
    let eocd_at = zip.len() - 22;
    for at in [4usize, 6, 8, 10, 12, 16, 20] {
        for value in [0xffu8, 0x00] {
            let mut m = zip.clone();
            for i in 0..4 {
                if eocd_at + at + i < m.len() {
                    m[eocd_at + at + i] = value;
                }
            }
            exercise("x.zip", m);
        }
    }
    // TAR: size/mode/typeflag forgeries on the first header
    // (checksum repaired so the walk proceeds).
    let tar = tar_of(&[("a.txt", 0o100644, b'0', "", b"hello")]);
    for (at, value) in [
        (124usize, b'9'),
        (100, b'9'),
        (156, b'2'),
        (156, b'5'),
        (156, 0xff),
    ] {
        let mut m = tar.clone();
        m[at] = value;
        for i in 148..156 {
            m[i] = b' ';
        }
        let sum: u64 = m[..512].iter().map(|&b| b as u64).sum();
        m[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        exercise("x.tar", m);
    }
    // gzip: every flag byte, reserved bits included.
    let gz = crabby_core::tar::gzip(b"hello\n", 0, None);
    for flags in 0..=255u8 {
        let mut m = gz.clone();
        m[3] = flags;
        exercise("x.gz", m);
    }
    // 7z/xz/bz2 magic + structured garbage tails.
    for (name, magic) in [
        ("x.7z", vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]),
        ("x.xz", vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]),
        ("x.bz2", b"BZh9".to_vec()),
        ("x.zst", vec![0x28, 0xb5, 0x2f, 0xfd]),
        ("x.rar", b"Rar!\x1a\x07\x01\x00".to_vec()),
    ] {
        let mut rng = Lcg(0x1234);
        for _ in 0..40 {
            let mut m = magic.clone();
            for _ in 0..rng.below(128) {
                m.push(rng.next() as u8);
            }
            exercise(name, m);
        }
    }
}
