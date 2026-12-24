//! Proof/depth round 11: hostile/false-ready shapes rounds
//! 1-10 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-11 commit/report.

use super::*;
use crate::strict::{
    audit_ar, audit_cpio, audit_destinations, audit_gzip, audit_tar, audit_zip, CreateAudit,
    DestinationAudit, StrictAudit,
};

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

fn tempdir11(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof11-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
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

/// One stored ZIP entry with caller-shaped extras/attrs.
fn manual_zip11(name: &str, central_extra: &[u8], external_attrs: u32, payload: &[u8]) -> Vec<u8> {
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&external_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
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
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn extra11(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn tar_block11(name: &[u8], typeflag: u8, data: &[u8], mutate: &dyn Fn(&mut [u8])) -> Vec<u8> {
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

fn tar11(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn pax_body11(records: &[(&str, &str)]) -> Vec<u8> {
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

fn ar_member11(name: &[u8], data: &[u8]) -> Vec<u8> {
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

fn cpio_entry11(name: &str, mode: u32, rdevmajor: u32, data: &[u8]) -> Vec<u8> {
    let fields = [
        // Plain trailer carries ino 0 (proof19).
        if name == "TRAILER!!!" { 0 } else { 1 },
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        rdevmajor,
        0,
        (name.len() + 1) as u32,
        0,
    ];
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

// ------------------------------------------------------------ forged verdicts

#[test]
fn proof11_forged_count_overflow_never_panics() {
    // Public verdict structs with counts near usize::MAX:
    // `files + directories` overflowed (panic in debug,
    // wrap-to-small in release, where the wrapped sum
    // could pass the caps and read ready/clean).
    let health = ListingHealth {
        files: usize::MAX,
        directories: 1,
        ..Default::default()
    };
    assert!(!health.is_clean(), "overflow health clean");
    assert!(!health.summary().is_empty());
    let pf = CreatePreflight {
        files: usize::MAX,
        directories: 1,
        ..Default::default()
    };
    assert!(!pf.is_ready(), "overflow preflight ready");
    assert!(!pf.summary().is_empty());
    let audit = CreateAudit {
        files: usize::MAX,
        directories: 1,
        total_bytes: Some(0),
        ..Default::default()
    };
    assert!(!audit.is_ready(), "overflow create audit ready");
    let mut dest = DestinationAudit::default();
    dest.totals.entries = 1;
    dest.totals.files = usize::MAX;
    dest.totals.directories = 1;
    assert!(!dest.is_shape_clean(), "overflow destination audit clean");
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        kept: usize::MAX,
        added: 1,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "overflow edit plan ready");
    let plan = ConvertPlan {
        indices: vec![0],
        files: usize::MAX,
        directories: 1,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "overflow convert plan ready");
}

#[test]
fn proof11_forged_summaries_state_a_reason() {
    // A not-ready/not-clean verdict whose problem list is
    // empty (forged/inconsistent) summarized as a bare
    // "Not ready: " / "" — a verdict with no reason.
    let health = ListingHealth {
        files: 1,
        total_unpacked: 10,
        savings_ratio: Some(f64::NAN),
        ..Default::default()
    };
    assert!(!health.is_clean());
    let summary = health.summary();
    assert!(
        summary.len() > 3 && !summary.trim().is_empty(),
        "health summary states no reason: {summary:?}"
    );
    let pf = CreatePreflight {
        files: 1,
        total_bytes: MAX_CREATE_BYTES + 1,
        ..Default::default()
    };
    assert!(!pf.is_ready());
    assert!(
        pf.summary().len() > "Not ready: ".len(),
        "preflight summary states no reason: {:?}",
        pf.summary()
    );
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        ..Default::default()
    };
    assert!(!plan.is_ready());
    assert!(
        plan.summary().len() > "Cannot edit: ".len(),
        "edit summary states no reason: {:?}",
        plan.summary()
    );
    let plan = ConvertPlan {
        indices: vec![0],
        ..Default::default()
    };
    assert!(!plan.is_ready());
    assert!(
        plan.summary().len() > "Cannot convert: ".len(),
        "convert summary states no reason: {:?}",
        plan.summary()
    );
    // An empty kind is not a kind: the summary must not
    // open with a bare colon claiming no findings.
    let audit = StrictAudit::default();
    assert!(
        !audit.summary().starts_with(':'),
        "strict summary with empty kind: {:?}",
        audit.summary()
    );
}

#[test]
fn proof11_truncated_findings_never_ready_or_clean() {
    // Findings past the retention cap were dropped: an
    // audit whose retained findings are all info but
    // which truncated cannot claim ready/clean — the
    // dropped tail is unexamined evidence.
    let audit = CreateAudit {
        files: 1,
        total_bytes: Some(1),
        findings_truncated: true,
        ..Default::default()
    };
    assert!(!audit.is_ready(), "truncated create audit ready");
    let mut dest = DestinationAudit::default();
    dest.totals.entries = 1;
    dest.totals.files = 1;
    dest.totals.total_unpacked = Some(1);
    dest.totals.total_packed_known = Some(1);
    dest.findings_truncated = true;
    assert!(!dest.is_shape_clean(), "truncated destination audit clean");
    // Overflowed declared totals are not a clean shape.
    dest.findings_truncated = false;
    dest.totals.total_unpacked = None;
    assert!(!dest.is_shape_clean(), "overflow totals shape-clean");
    dest.totals.total_unpacked = Some(1);
    dest.totals.dirs_with_data = 1;
    assert!(!dest.is_shape_clean(), "dirs-with-data shape-clean");
    dest.totals.dirs_with_data = 0;
    dest.totals.extreme_ratio = 1;
    assert!(!dest.is_shape_clean(), "extreme-ratio shape-clean");
}

#[test]
fn proof11_edit_plan_resulting_shape_judged() {
    // is_ready judged counts only: a forged plan whose
    // resulting set is unsafe/duplicated/data-carrying
    // or whose total disagrees with its entries read
    // ready.
    let base = EditPlan {
        kept: 1,
        ..Default::default()
    };
    for (resulting, total, why) in [
        (
            vec![("../evil.txt".to_string(), false, 1)],
            1,
            "unsafe name",
        ),
        (
            vec![("CON.txt".to_string(), false, 1)],
            1,
            "windows-hostile",
        ),
        (vec![("a.txt".to_string(), false, 999)], 1, "total mismatch"),
        (vec![("d/".to_string(), true, 5)], 5, "dir carrying data"),
        (
            vec![("a.txt/".to_string(), false, 1)],
            1,
            "folder-shaped file",
        ),
    ] {
        let plan = EditPlan {
            resulting,
            total_unpacked: total,
            ..base.clone()
        };
        assert!(!plan.is_ready(), "edit plan with {why} ready");
    }
    let plan = EditPlan {
        resulting: vec![
            ("Docs/a.txt".into(), false, 1),
            ("docs/A.txt".into(), false, 1),
        ],
        kept: 2,
        total_unpacked: 2,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "edit plan with fold-duplicate ready");
    // Control: an honest plan stays ready.
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        kept: 1,
        total_unpacked: 1,
        ..Default::default()
    };
    assert!(plan.is_ready(), "honest edit plan not ready");
}

#[test]
fn proof11_convert_plan_indices_archive_order() {
    // ConvertPlan documents indices deduplicated in
    // archive order; a forged out-of-order selection is
    // not the plan the converter builds.
    let plan = ConvertPlan {
        indices: vec![2, 0],
        files: 2,
        total_unpacked: 2,
        ..Default::default()
    };
    assert!(!plan.is_ready(), "out-of-order convert plan ready");
    let plan = ConvertPlan {
        indices: vec![0, 2],
        files: 2,
        total_unpacked: 2,
        ..Default::default()
    };
    assert!(plan.is_ready(), "honest convert plan not ready");
}

#[test]
fn proof11_integrity_directory_only_summary_honest() {
    // A report of only directory rows summarized as
    // "Test: 0 OK", which reads as nothing passed.
    let report = IntegrityReport {
        results: vec![
            ("d/".into(), EntryStatus::Directory),
            ("e/".into(), EntryStatus::Directory),
        ],
    };
    let summary = report.summary();
    assert!(
        summary.to_ascii_lowercase().contains("director"),
        "directory-only integrity summary: {summary:?}"
    );
    let report = IntegrityReport {
        results: vec![
            ("a.txt".into(), EntryStatus::Ok),
            ("d/".into(), EntryStatus::Directory),
        ],
    };
    assert!(
        report.summary().contains("1 OK"),
        "mixed integrity summary: {:?}",
        report.summary()
    );
}

#[test]
fn proof11_health_largest_and_savings_consistency() {
    // Forged health: more largest entries than files,
    // unsorted largest, and a savings ratio that does
    // not describe the quoted totals all read clean.
    let mut health = ListingHealth {
        files: 1,
        total_unpacked: 100,
        total_packed_known: 50,
        savings_ratio: Some(0.5),
        largest: vec![("a".into(), 100)],
        ..Default::default()
    };
    assert!(health.is_clean(), "honest health not clean");
    health.largest = vec![("a".into(), 60), ("b".into(), 40)];
    assert!(!health.is_clean(), "largest longer than files clean");
    health.files = 2;
    health.largest = vec![("b".into(), 40), ("a".into(), 60)];
    assert!(!health.is_clean(), "unsorted largest clean");
    health.largest = vec![("a".into(), 60), ("b".into(), 40)];
    health.savings_ratio = Some(-100.0);
    assert!(!health.is_clean(), "savings contradicting totals clean");
    health.savings_ratio = Some(0.99);
    assert!(!health.is_clean(), "inflated savings clean");
}

#[test]
fn proof11_strict_summary_counts_info_findings() {
    // Info findings are findings: the summary claimed
    // "0 refusal(s), 0 warning(s)" and hid them.
    let audit = StrictAudit {
        kind: "zip",
        findings: vec![Finding {
            severity: Severity::Info,
            code: "zip.note",
            message: "encrypted entries present".into(),
        }],
        ..Default::default()
    };
    let summary = audit.summary();
    assert!(
        summary.contains("1 info") || summary.contains("info finding"),
        "strict summary hides info findings: {summary:?}"
    );
}

#[test]
fn proof11_forged_problem_summaries_bounded() {
    // Problem lists are capped where plans are built,
    // but the public structs accept any length: summary
    // joined every problem (10k x 512-char lines).
    let problems: Vec<String> = (0..10_000)
        .map(|i| format!("problem {i} {}", "x".repeat(400)))
        .collect();
    let plan = ConvertPlan {
        problems: problems.clone(),
        ..Default::default()
    };
    assert!(
        plan.summary().len() < 4000,
        "convert summary flood: {}",
        plan.summary().len()
    );
    let plan = EditPlan {
        problems,
        ..Default::default()
    };
    assert!(
        plan.summary().len() < 4000,
        "edit summary flood: {}",
        plan.summary().len()
    );
    let pf = CreatePreflight {
        files: 1,
        problems: (0..10_000)
            .map(|i| CreateProblem::UnsafeName(format!("n{i}{}", "x".repeat(400))))
            .collect(),
        ..Default::default()
    };
    assert!(
        pf.summary().len() < 4000,
        "preflight summary flood: {}",
        pf.summary().len()
    );
}

#[test]
fn proof11_listing_summary_method_flood_bounded() {
    // Method strings are archive-controlled; eight
    // 5000-char methods made a multi-KB one-line summary.
    let bytes = create_archive(CreateSpec::default(), &[item("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = (0..16)
        .map(|i| {
            let mut e = forged_entry(i, &format!("f{i}.txt"), 1);
            e.method = format!("Method{i}{}", "x".repeat(5000));
            e
        })
        .collect();
    let summary = doc.listing_summary();
    assert!(
        summary.len() < 1500,
        "listing summary flood: {} chars",
        summary.len()
    );
    assert!(!summary.contains('\n'));
}

// ------------------------------------------------------------ names / fold / links

#[test]
fn proof11_invisible_format_default_ignorables() {
    // Default-ignorable format characters the shared set
    // missed: Mongolian free variation selectors and
    // variation selectors proper. A name differing only
    // by one is a visual spoof of the plain name.
    for c in [
        '\u{180b}',
        '\u{180c}',
        '\u{180d}',
        '\u{180f}',
        '\u{fe00}',
        '\u{fe0f}',
        '\u{e0101}',
    ] {
        assert!(
            is_invisible_format(c),
            "U+{:04X} not invisible-format",
            c as u32
        );
        let name = format!("evil{c}.txt");
        assert!(unsafe_entry_name(&name), "{name:?} not unsafe");
        assert!(
            matches!(classify_entry_name(&name), NameClass::Unsafe(_)),
            "{name:?} not classified unsafe"
        );
        assert!(
            !preflight_create(&[item(&name, b"x")]).is_ready(),
            "{name:?} preflighted ready"
        );
    }
}

#[test]
fn proof11_fold_cyrillic_and_latin_ext_b() {
    // Canonical decompositions the fold table missed:
    // Cyrillic Extended and Latin Extended-B precomposed
    // letters APFS/NTFS unify with their decomposed
    // spellings.
    let pairs = [
        ("\u{04d0}.txt", "\u{0410}\u{0306}.txt"),  // Ӑ = А + breve
        ("\u{04d2}.txt", "\u{0410}\u{0308}.txt"),  // Ӓ
        ("\u{0450}.txt", "\u{0435}\u{0300}.txt"),  // ѐ = е + grave
        ("\u{045d}.txt", "\u{0438}\u{0300}.txt"),  // ѝ
        ("\u{01de}.txt", "A\u{0308}\u{0304}.txt"), // Ǟ
        ("\u{01e0}.txt", "A\u{0304}\u{0307}.txt"), // Ǡ
        ("\u{01e4}.txt", "G\u{0304}.txt"),         // Ǥ
        ("\u{01e6}.txt", "G\u{030c}.txt"),         // Ǧ
        ("\u{01ea}.txt", "O\u{0328}.txt"),         // Ǫ
        ("\u{01f4}.txt", "G\u{0301}.txt"),         // Ǵ
        ("\u{01f8}.txt", "N\u{0300}.txt"),         // Ǹ
        ("\u{01fa}.txt", "A\u{030a}\u{0301}.txt"), // Ǻ
        ("\u{022a}.txt", "O\u{0308}\u{0304}.txt"), // Ȫ
        ("\u{01ec}.txt", "O\u{0328}\u{0304}.txt"), // Ǭ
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
fn proof11_fold_combining_singletons() {
    // Combining marks with canonical singleton
    // decompositions: grave/acute tone marks, koronis,
    // and dialytika-tonos fold onto their expansions.
    let pairs = [
        ("a\u{0340}.txt", "\u{00e0}.txt"),          // a + tone grave = à
        ("a\u{0341}.txt", "\u{00e1}.txt"),          // a + tone acute = á
        ("\u{03b1}\u{0343}.txt", "\u{1f00}.txt"),   // α + koronis = ἀ
        ("a\u{0344}.txt", "a\u{0308}\u{0301}.txt"), // dialytika tonos
    ];
    for (a, b) in pairs {
        assert!(
            names_collide_windows(a, b),
            "{a:?} vs {b:?} fold apart: {:?} vs {:?}",
            windows_fold(a),
            windows_fold(b)
        );
    }
}

#[test]
fn proof11_link_kind_spelling_hardlink() {
    // Hardlink targets resolve from the root; a kind
    // spelling variant must not demote the target to
    // symlink-relative judging and launder an escape.
    for kind in ["hardlink", "Hardlink", "HARDLINK", "hard link", "hard-link"] {
        assert_eq!(
            classify_link_target("a/link", Some(kind), "../outside"),
            LinkEscape::Escapes,
            "kind {kind:?} judged symlink-relative"
        );
    }
    // Control: a true symlink at the same depth is internal.
    assert_eq!(
        classify_link_target("a/link", Some("symlink"), "../outside"),
        LinkEscape::Internal
    );
}

#[test]
fn proof11_link_parent_dotdot_not_depth() {
    // `..` components in the entry's own parent path are
    // not depth a target can spend: `a/../b/link` lives
    // at depth 1, not 2.
    assert_eq!(
        classify_link_target("a/../b/link", Some("symlink"), "../../outside"),
        LinkEscape::Escapes
    );
    assert_eq!(
        classify_link_target("a/b/../../link", Some("symlink"), "../outside"),
        LinkEscape::Escapes
    );
    assert_eq!(
        classify_link_target("a/b/link", Some("symlink"), "../../outside"),
        LinkEscape::Internal
    );
}

#[test]
fn proof11_link_target_ads_and_control_not_internal() {
    // An ADS colon component or control/bidi bytes in a
    // stored target are not a plain internal path: the
    // classification must not call them Internal.
    for target in [
        "a.txt:evil",
        "dir/a.txt:$DATA",
        "evil\u{202e}txt",
        "a\u{7}b",
        "a\u{fe0f}b",
    ] {
        assert_ne!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Internal,
            "target {target:?} classified internal"
        );
    }
    assert_eq!(
        classify_link_target("link", Some("symlink"), "a.txt"),
        LinkEscape::Internal
    );
}

#[test]
fn proof11_entry_file_name_backslash() {
    // file_name split on '/' only: a backslash-spelled
    // entry displayed its whole path as the file name.
    let mut e = forged_entry(0, "dir\\evil.txt", 1);
    assert_eq!(e.file_name(), "evil.txt");
    e.name = "a/b\\".into();
    assert_eq!(e.file_name(), "b");
    e.name = "a/b.txt".into();
    assert_eq!(e.file_name(), "b.txt");
    e.name = "dir/".into();
    assert_eq!(e.file_name(), "dir");
}

#[test]
fn proof11_duplicate_dir_spellings_not_collision() {
    // Duplicate directory entries dedupe everywhere
    // (proof10); spelling variants of the same folder
    // (`a/` + `a/./`) are the same routine shape, not a
    // case collision refusing the listing.
    let entries = vec![
        forged_entry(0, "a/", 0),
        forged_entry(1, "a/./", 0),
        forged_entry(2, "a/f.txt", 2),
    ];
    let health = analyze_listing(&entries);
    assert!(
        health.case_collisions.is_empty(),
        "duplicate dir spellings collided: {:?}",
        health.case_collisions
    );
    assert!(
        health.is_clean(),
        "duplicate dir spellings not clean: {health:?}"
    );
    let audit = audit_destinations(&entries);
    assert!(
        audit.is_shape_clean(),
        "duplicate dir spellings refused: {:?}",
        audit.findings
    );
    // Control: a file sharing the folder fold still collides.
    let entries = vec![forged_entry(0, "Docs/", 0), forged_entry(1, "docs", 2)];
    assert!(!analyze_listing(&entries).is_clean());
    assert!(!audit_destinations(&entries).is_shape_clean());
}

#[test]
fn proof11_dir_payload_method_spelling() {
    // dir_carries_payload keyed its overhead allowance
    // on the exact method spelling: a forged/lowercase
    // "stored" folder with packed bytes hid its payload.
    for method in ["stored", "STORED", " Stored ", "deflate", "DEFLATE"] {
        let mut e = forged_entry(0, "d/", 0);
        e.method = method.into();
        e.packed_size = Some(10);
        let health = analyze_listing(&[e]);
        assert!(
            !health.dirs_with_data.is_empty(),
            "method {method:?} folder payload hidden"
        );
    }
}

// ------------------------------------------------------------ agent / pax

#[test]
fn proof11_agent_sensitive_ads_stem() {
    use crate::agent::{AgentApi, AgentPermissions};
    // A variation-selector spelling of `.env` is the
    // credential name with an invisible suffix; the
    // gate must judge it so (ADS colon spellings too).
    let dir = tempdir11("agent-ads");
    let secret = b"SECRET=x";
    let doc = ArchiveDoc::open_bytes(
        "proof11.zip".into(),
        manual_zip11(".env\u{fe0f}", &[], 0, secret),
    )
    .unwrap();
    let perms = AgentPermissions {
        can_read: true,
        can_read_content: true,
        can_control: true,
        can_overwrite: true,
        require_confirmation: false,
    };
    let mut api = AgentApi::new(doc, Some(dir.clone()), perms);
    assert!(
        api.read_entry(0, 1).is_err(),
        "agent read VS-spelled .env as benign"
    );
    let extract = api
        .actions()
        .into_iter()
        .find(|a| a.name == "extract")
        .unwrap();
    assert!(
        !extract.allowed,
        "catalog allowed extract of VS-spelled .env"
    );
    assert!(
        api.extract(None, &dir.join("out"), Overwrite::Skip, true, 2)
            .is_err(),
        "agent extracted VS-spelled .env"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof11_pax_value_invisible_and_c1_refused() {
    // Pax values refused ASCII controls but carried
    // C1 controls and bidi/variation format characters
    // into every surface that shows the override.
    for value in ["evil\u{202e}txt", "a\u{85}b", "a\u{fe0f}b", "a\u{180b}b"] {
        let body = pax_body11(&[("comment", value)]);
        assert!(
            parse_pax_records(&body).is_err(),
            "pax value {value:?} accepted"
        );
    }
    let body = pax_body11(&[("comment", "plain text")]);
    assert!(parse_pax_records(&body).is_ok());
}

// ------------------------------------------------------------ format audits

#[test]
fn proof11_tar_uname_gname_and_dev_fields_judged() {
    // uname/gname bytes and devmajor/devminor were not
    // judged: control/bidi/non-UTF-8 owner names and
    // device numbers on a regular file audited clean.
    let clean = tar11(vec![tar_block11(b"a.txt", b'0', b"hi", &|_| {})]);
    assert!(
        !any_non_info(&audit_tar(&clean).findings),
        "clean tar flagged: {:?}",
        audit_tar(&clean).findings
    );
    let evil_uname = tar11(vec![tar_block11(b"a.txt", b'0', b"hi", &|block| {
        block[265..275].copy_from_slice(b"root\x1b[31m\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&evil_uname).findings),
        "control bytes in uname audited clean"
    );
    let bidi_gname = tar11(vec![tar_block11(b"a.txt", b'0', b"hi", &|block| {
        let name = "grp\u{202e}x";
        block[297..297 + name.len()].copy_from_slice(name.as_bytes());
    })]);
    assert!(
        any_non_info(&audit_tar(&bidi_gname).findings),
        "bidi in gname audited clean"
    );
    let dev = tar11(vec![tar_block11(b"a.txt", b'0', b"hi", &|block| {
        block[329..337].copy_from_slice(b"0000001\0");
        block[337..345].copy_from_slice(b"0000003\0");
    })]);
    assert!(
        any_non_info(&audit_tar(&dev).findings),
        "devmajor/devminor on regular file audited clean"
    );
}

#[test]
fn proof11_tar_pax_identity_keys_judged() {
    // Pax uid/gid/uname/gname/hdrcharset overrides were
    // not judged: non-numeric ids, bidi owner names, and
    // a non-UTF-8 charset declaration (readers split on
    // how path bytes decode) audited clean.
    let pax_tar = |records: &[(&str, &str)]| {
        tar11(vec![
            tar_block11(b"pax", b'x', &pax_body11(records), &|_| {}),
            tar_block11(b"a.txt", b'0', b"hi", &|_| {}),
        ])
    };
    for records in [
        vec![("uid", "root")],
        vec![("gid", "-1")],
        vec![("uname", "ro\u{202e}ot")],
        vec![("gname", "grp\u{7}")],
        vec![("hdrcharset", "BINARY")],
        vec![("hdrcharset", "ISO-8859-1")],
    ] {
        let data = pax_tar(&records);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax {records:?} audited clean: {:?}",
            audit_tar(&data).findings
        );
    }
    let data = pax_tar(&[("uid", "1000"), ("uname", "alice"), ("hdrcharset", "UTF-8")]);
    assert!(
        !any_non_info(&audit_tar(&data).findings),
        "honest pax identity flagged: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof11_zip_unknown_unix_mode_type_judged() {
    // An external-attrs mode with an undefined type
    // (not file/dir/link/device/fifo/socket) lists as
    // special in the app but audited clean standalone.
    for mode in [0o030644u32, 0o050644, 0o070644, 0o150644, 0o170644] {
        let data = manual_zip11("a.txt", &[], mode << 16, b"hi");
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "zip mode {mode:o} audited clean: {:?}",
            audit_zip(&data).findings
        );
    }
    let data = manual_zip11("a.txt", &[], 0o100644 << 16, b"hi");
    assert!(
        !any_non_info(&audit_zip(&data).findings),
        "honest zip mode flagged: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof11_zip_unix_extra_shape_judged() {
    // The Info-ZIP Unix extra (0x000d) was a named
    // singleton with no shape judging: a truncated body
    // (not atime+mtime[+uid+gid]) audited clean while
    // readers split on the timestamps/ids it claims.
    for body in [
        &[1u8, 2, 3][..],
        &[0u8; 5][..],
        &[0u8; 9][..],
        &[0u8; 20][..],
    ] {
        let data = manual_zip11("a.txt", &extra11(0x000d, body), 0, b"hi");
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "zip 0x000d body {} bytes audited clean",
            body.len()
        );
    }
    for body in [&[0u8; 8][..], &[0u8; 12][..]] {
        let data = manual_zip11("a.txt", &extra11(0x000d, body), 0, b"hi");
        assert!(
            !any_non_info(&audit_zip(&data).findings),
            "honest zip 0x000d body {} bytes flagged: {:?}",
            body.len(),
            audit_zip(&data).findings
        );
    }
}

#[test]
fn proof11_gzip_header_xfl_os_judged() {
    // XFL/OS header bytes were unjudged: undefined XFL
    // values and unassigned OS ids are shapes readers
    // split on (and a fingerprint smuggling channel).
    let spec = CreateSpec {
        format: CreateFormat::TarGz,
        level: CompressionLevel::Normal,
    };
    let clean = create_archive(spec, &[item("a.txt", b"hi")]).unwrap();
    assert!(
        !any_non_info(&audit_gzip(&clean).findings),
        "clean gzip flagged: {:?}",
        audit_gzip(&clean).findings
    );
    let mut evil = clean.clone();
    evil[8] = 99; // XFL
    assert!(
        any_non_info(&audit_gzip(&evil).findings),
        "undefined gzip XFL audited clean"
    );
    let mut evil = clean;
    evil[9] = 200; // OS, unassigned
    assert!(
        any_non_info(&audit_gzip(&evil).findings),
        "unassigned gzip OS audited clean"
    );
}

#[test]
fn proof11_ar_symbol_table_position_judged() {
    // The symbol table belongs first: a table after
    // regular members is a shape linkers split on
    // (index-first readers miss it, walkers honour it).
    let member = ar_member11(b"a.o/", b"\x7fELFdata");
    // Symbol offset lands on the a.o member header,
    // past the table member itself.
    let table_len = 60 + 12; // header + table data
    let mut table_data = 1u32.to_be_bytes().to_vec();
    table_data.extend_from_slice(&((8 + table_len) as u32).to_be_bytes());
    table_data.extend_from_slice(b"sym\0");
    let table = ar_member11(b"/", &table_data);
    assert_eq!(table.len(), table_len);
    let mut clean = b"!<arch>\n".to_vec();
    clean.extend_from_slice(&table);
    clean.extend_from_slice(&member);
    assert!(
        !any_non_info(&audit_ar(&clean).findings),
        "honest ar symbol table flagged: {:?}",
        audit_ar(&clean).findings
    );
    let mut late = b"!<arch>\n".to_vec();
    late.extend_from_slice(&member);
    late.extend_from_slice(&table);
    assert!(
        audit_ar(&late)
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info && f.code.contains("symbol")),
        "late ar symbol table audited clean: {:?}",
        audit_ar(&late).findings
    );
}

#[test]
fn proof11_cpio_rdev_on_regular_file_judged() {
    // rdevmajor/rdevminor name the device a device node
    // refers to; on a regular file they are forged
    // identity fields no reader agrees on.
    let mut clean = cpio_entry11("a.txt", 0o100644, 0, b"hi");
    clean.extend_from_slice(&cpio_entry11("TRAILER!!!", 0, 0, b""));
    assert!(
        !any_non_info(&audit_cpio(&clean).findings),
        "clean cpio flagged: {:?}",
        audit_cpio(&clean).findings
    );
    let mut evil = cpio_entry11("a.txt", 0o100644, 1, b"hi");
    evil.extend_from_slice(&cpio_entry11("TRAILER!!!", 0, 0, b""));
    assert!(
        any_non_info(&audit_cpio(&evil).findings),
        "rdev on regular cpio file audited clean: {:?}",
        audit_cpio(&evil).findings
    );
    // Control: a character device carries rdev honestly
    // (named special, but not for its rdev fields).
    let mut dev = cpio_entry11("null", 0o020666, 1, b"");
    dev.extend_from_slice(&cpio_entry11("TRAILER!!!", 0, 0, b""));
    assert!(
        audit_cpio(&dev)
            .findings
            .iter()
            .all(|f| !f.code.contains("rdev")),
        "device rdev flagged as forged: {:?}",
        audit_cpio(&dev).findings
    );
}
