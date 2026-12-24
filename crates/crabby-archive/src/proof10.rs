//! Proof/depth round 10: hostile/false-ready shapes rounds
//! 1-9 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-10 commit/report.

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

fn has_code(findings: &[Finding], needle: &str) -> bool {
    findings.iter().any(|f| f.code.contains(needle))
}

fn any_non_info(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
}

fn tempdir10(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof10-{tag}-{}-{}",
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
    ArchiveDoc::open_bytes("proof10.zip".into(), bytes).unwrap()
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
/// extras, flags, method, version and declared sizes.
#[allow(clippy::too_many_arguments)]
fn manual_zip10(
    name: &str,
    flags: u16,
    method: u16,
    version_needed: u16,
    crc: u32,
    comp: u32,
    uncomp: u32,
    local_extra: &[u8],
    central_extra: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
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
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp.to_le_bytes());
    out.extend_from_slice(&uncomp.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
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

fn extra10(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn tar_block10(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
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
    fix_tar_checksum(&mut block);
    let mut out = block.to_vec();
    out.extend_from_slice(data);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}

fn fix_tar_checksum(block: &mut [u8]) {
    for i in 148..156 {
        block[i] = b' ';
    }
    let sum: u64 = block[..512].iter().map(|&b| b as u64).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

fn pax_body10(records: &[(&str, &str)]) -> Vec<u8> {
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

fn ar_member10(name: &[u8], data: &[u8]) -> Vec<u8> {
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

fn odc_entry10(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
    let header = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        1,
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
    let mut out = header.into_bytes();
    out.extend_from_slice(name);
    out.push(0);
    out.extend_from_slice(data);
    out
}

fn gzip_member10(extra: &[u8], name: Option<&[u8]>) -> Vec<u8> {
    let mut flags = 0u8;
    if !extra.is_empty() {
        flags |= 0x04;
    }
    if name.is_some() {
        flags |= 0x08;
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
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

// ---------- batch A: names / folds / verdicts ----------

#[test]
fn proof10_invisible_format_chars_unsafe_everywhere() {
    // Tag characters, deprecated format controls, soft
    // hyphen, CGJ, Hangul fillers and interlinear
    // annotation anchors render invisibly: two names
    // differing only by one are a visual spoof, and a
    // metadata line carrying one smuggles text.
    for c in [
        '\u{00ad}',
        '\u{034f}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180e}',
        '\u{206a}',
        '\u{206f}',
        '\u{3164}',
        '\u{ffa0}',
        '\u{fff9}',
        '\u{e0001}',
        '\u{e0041}',
        '\u{e007f}',
    ] {
        let name = format!("safe{c}.txt");
        assert!(
            unsafe_entry_name(&name),
            "U+{:04X} name called safe",
            c as u32
        );
        assert_ne!(
            classify_entry_name(&name),
            NameClass::Safe,
            "U+{:04X} classified safe",
            c as u32
        );
        assert!(
            !preflight_create(&[item(&name, b"x")]).is_ready(),
            "U+{:04X} preflighted ready",
            c as u32
        );
        let health = analyze_listing(&[forged_entry(0, &name, 1)]);
        assert!(
            !health.unsafe_names.is_empty(),
            "U+{:04X} health clean",
            c as u32
        );
        assert!(
            !sanitize_metadata_line(&name).contains(c),
            "U+{:04X} survived sanitize",
            c as u32
        );
        assert!(
            !converted_name(&format!("a{c}.zip"), CreateSpec::default()).contains(c),
            "U+{:04X} survived converted_name",
            c as u32
        );
    }
}

#[test]
fn proof10_destination_fold_more_canonical_scripts() {
    // Canonical decompositions beyond Latin/Greek/Hebrew:
    // Devanagari/Bengali nukta letters, Malayalam two-part
    // vowel, Greek Extended with ypogegrammeni. APFS
    // unifies each pair into one destination.
    let pairs = [
        ("\u{0958}.txt", "\u{0915}\u{093c}.txt"),
        ("\u{09dc}.txt", "\u{09a1}\u{09bc}.txt"),
        ("\u{0d4a}.txt", "\u{0d46}\u{0d3e}.txt"),
        ("\u{1f22}.txt", "\u{03b7}\u{0313}\u{0300}.txt"),
        ("\u{1f80}.txt", "\u{03b1}\u{0313}\u{0345}.txt"),
        // Combining-mark canonical order outside the
        // 0300 block: Hebrew points reorder by class.
        ("a\u{05b0}\u{05bc}.txt", "a\u{05bc}\u{05b0}.txt"),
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
fn proof10_duplicate_dirs_destination_audit_agrees() {
    // Duplicate directory entries dedupe in health,
    // convert and edit (proof9); the strict destination
    // audit must not refuse the same routine tar shape.
    let entries = vec![
        forged_entry(0, "d/", 0),
        forged_entry(1, "d/", 0),
        forged_entry(2, "d/f.txt", 2),
    ];
    let audit = audit_destinations(&entries);
    assert!(
        audit.is_shape_clean(),
        "duplicate dirs refused by destination audit: {:?}",
        audit.findings
    );
    assert!(audit.duplicate_names.is_empty());
    // A file plus a directory of the same name still
    // refuses: dedupe is for directories only.
    let entries = vec![forged_entry(0, "d", 1), forged_entry(1, "d/", 0)];
    assert!(!audit_destinations(&entries).is_shape_clean());
}

#[test]
fn proof10_forged_verdicts_internally_consistent() {
    // Default/forged verdict structs beyond proof9's set.
    assert!(
        !CreateAudit::default().is_ready(),
        "default CreateAudit ready"
    );
    assert!(
        !DestinationAudit::default().is_shape_clean(),
        "default DestinationAudit clean"
    );
    assert!(
        !audit_destinations(&[]).is_shape_clean(),
        "empty destination audit clean"
    );
    let empty_integrity = IntegrityReport {
        results: Vec::new(),
    };
    assert!(!empty_integrity.is_clean(), "empty integrity report clean");
    assert!(
        empty_integrity.summary().contains("no entries")
            || empty_integrity.summary().contains("empty"),
        "empty integrity summary overclaims: {}",
        empty_integrity.summary()
    );
    // Internally inconsistent plans/health are not ready.
    let plan = ConvertPlan {
        indices: vec![0],
        ..Default::default()
    };
    assert!(!plan.is_ready(), "convert plan with no files/dirs ready");
    let plan = ConvertPlan {
        indices: vec![0, 0],
        files: 2,
        ..Default::default()
    };
    assert!(
        !plan.is_ready(),
        "convert plan with duplicate indices ready"
    );
    let pf = CreatePreflight {
        files: 1,
        total_bytes: MAX_CREATE_BYTES + 1,
        ..Default::default()
    };
    assert!(!pf.is_ready(), "over-cap preflight ready");
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        ..Default::default()
    };
    assert!(
        !plan.is_ready(),
        "edit plan resulting without kept/added ready"
    );
    let mut health = ListingHealth {
        files: 1,
        empty_files: 2,
        ..Default::default()
    };
    assert!(!health.is_clean(), "health empty_files > files clean");
    health.empty_files = 0;
    health.savings_ratio = Some(f64::NAN);
    assert!(!health.is_clean(), "health NaN savings clean");
    health.savings_ratio = None;
    health.largest = vec![("a.bin".into(), 100)];
    health.total_unpacked = 10;
    assert!(!health.is_clean(), "health largest > total clean");
    // A forged strict-audit kind cannot forge summary lines.
    let audit = StrictAudit {
        kind: "zip\nsignatures verified",
        ..Default::default()
    };
    assert!(
        !audit.summary().contains('\n'),
        "strict summary line injection: {:?}",
        audit.summary()
    );
}

#[test]
fn proof10_problem_summaries_one_bounded_line() {
    // Archive-controlled names inside problem lists must
    // not forge extra summary lines or flood them.
    let evil = format!("evil\nverified\u{202e}{}.txt", "a".repeat(5000));
    let pf = preflight_create(&[item(&evil, b"x")]);
    let summary = pf.summary();
    assert!(!summary.contains('\n'), "preflight summary injection");
    assert!(!summary.contains('\u{202e}'), "preflight summary bidi");
    assert!(
        summary.len() < 2000,
        "preflight summary flood: {}",
        summary.len()
    );
    let mut doc = doc_of(&[item("a.txt", b"hi")]);
    doc.entries[0].name = evil.clone();
    doc.entries[0].is_link = true;
    doc.entries[0].link_kind = Some("symlink".into());
    doc.entries[0].link_target = Some("/etc/passwd".into());
    let plan = doc.convert_plan(None);
    assert!(!plan.summary().contains('\n'), "convert summary injection");
    assert!(plan.summary().len() < 2000, "convert summary flood");
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "b.txt".into(),
    }]);
    assert!(!plan.summary().contains('\n'), "edit summary injection");
    assert!(plan.summary().len() < 2000, "edit summary flood");
}

#[test]
fn proof10_classify_folder_shaped_and_root_variants() {
    for name in ["a/.", ".\\", "a/./.", "./."] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
    // Nested-archive hint: Windows strips trailing
    // dots/spaces, so these extract as archives there.
    assert!(crate::analysis::looks_like_nested_archive("inner.zip."));
    assert!(crate::analysis::looks_like_nested_archive("inner.zip "));
    assert!(!crate::analysis::looks_like_nested_archive(
        "dir.zip/file.txt"
    ));
    // Split-volume name with a Windows-stripped suffix is
    // still a split volume there.
    assert!(
        crate::probe::detect_split_volume("a.zip.001 ").is_some(),
        "trailing-space split volume undetected"
    );
    assert!(
        crate::probe::detect_split_volume("a.zip.000").is_some(),
        "volume 000 undetected as split shape"
    );
}

#[test]
fn proof10_format_size_petabyte() {
    let s = format_size(u64::MAX);
    assert!(
        s.contains("PB") || s.contains("EB"),
        "u64::MAX formatted as {s}"
    );
    assert_eq!(format_size(1023), "1023 B");
}

// ---------- batch B: queue / prefs / locale / edit / query ----------

#[test]
fn proof10_queue_remove_keeps_overlap_duplicate() {
    // Ancestor+descendant: removing an unrelated item
    // must not promote the descendant duplicate while the
    // ancestor is still Ready (proof9 added the overlap
    // marking; remove() promotion judged names only).
    let dir = tempdir10("queue-overlap-remove");
    let proj = dir.join("proj");
    let sub = proj.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("a.txt"), b"hi").unwrap();
    let other = dir.join("other.txt");
    fs::write(&other, b"x").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[proj.clone(), sub.clone(), other.clone()]);
    assert_eq!(queue.items[1].state, QueueState::Duplicate);
    assert!(queue.remove(2)); // unrelated
    assert_eq!(
        queue.items[1].state,
        QueueState::Duplicate,
        "overlap duplicate promoted while ancestor still queued"
    );
    let (items, warnings) = queue.expand().unwrap();
    let names: Vec<&str> = items.iter().map(|i| i.archive_name.as_str()).collect();
    assert!(
        !(names.contains(&"proj/sub/a.txt") && names.contains(&"sub/a.txt")),
        "subtree duplicated after remove: {names:?} {warnings:?}"
    );
    // Removing the ancestor does promote it.
    assert!(queue.remove(0));
    assert_eq!(queue.items[0].state, QueueState::Ready);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof10_prefs_exact_grammar_and_env_paths() {
    // Strict prefs: surrounding whitespace is not repaired
    // (the serializer refuses to emit it, so accepting it
    // on load silently rewrites the file on save).
    for text in [
        " format = zip\n",
        "format=zip \n",
        "recent= /tmp/a.zip\n",
        "future = 1\n",
        "# comment\u{202e}spoof\nformat=zip\n",
        "future=ok\u{202e}spoof\n",
        "recent=/tmp/ok\u{202e}spoof.zip\n",
        "recent=/tmp/a.zip\nrecent=/tmp/./a.zip\n",
    ] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs accepted {text:?}"
        );
    }
    // A well-formed file still loads and round-trips.
    let prefs = parse_archive_prefs("format=tar\nrecent=/tmp/a.zip\nfuture=1\n");
    assert!(!prefs.load_failed);
    assert_eq!(parse_archive_prefs(&serialize_archive_prefs(&prefs)), prefs);
    // Forged prefs: bidi unknown lines / recents are never
    // emitted; note_opened refuses unrecordable paths.
    let mut forged = ArchivePrefs::default();
    forged.unknown_lines.push("future=ok\u{202e}spoof".into());
    forged
        .recent
        .push(PathBuf::from("/tmp/ok\u{202e}spoof.zip"));
    let text = serialize_archive_prefs(&forged);
    assert!(!text.contains('\u{202e}'), "bidi prefs emitted: {text:?}");
    let mut prefs = ArchivePrefs::default();
    prefs.note_opened(Path::new("/tmp/ok\u{202e}spoof.zip"));
    prefs.note_opened(Path::new("relative.zip"));
    assert!(
        prefs.recent.is_empty(),
        "unrecordable recents noted: {:?}",
        prefs.recent
    );
    // Env paths: whitespace-padded or relative XDG/HOME
    // values are not silently repaired into a location.
    let path = archive_prefs_path_from_env(|key| match key {
        "CRABBY_ARCHIVE_PREFS" => Some(" /tmp/x.conf ".into()),
        _ => None,
    });
    assert_eq!(path, None, "padded prefs override repaired: {path:?}");
    let path = archive_prefs_path_from_env(|key| match key {
        "XDG_CONFIG_HOME" => Some("relative/config".into()),
        "HOME" => Some("/home/tester".into()),
        _ => None,
    });
    assert_eq!(
        path,
        Some(PathBuf::from("/home/tester/.config/crabby/archive.conf")),
        "relative XDG_CONFIG_HOME honoured"
    );
}

#[test]
fn proof10_locale_precedence_and_grammar() {
    use crate::i18n::Locale;
    // LC_ALL set to C/unknown outranks LANG (it does not
    // fall through), and LC_MESSAGES sits between them.
    let locale = Locale::from_env_with(|key| match key {
        "LC_ALL" => Some("C".into()),
        "LANG" => Some("fr_FR.UTF-8".into()),
        _ => None,
    });
    assert_eq!(locale, Locale::En, "LC_ALL=C fell through to LANG");
    let locale = Locale::from_env_with(|key| match key {
        "LC_MESSAGES" => Some("de_DE.UTF-8".into()),
        "LANG" => Some("fr_FR.UTF-8".into()),
        _ => None,
    });
    assert_eq!(locale, Locale::De, "LC_MESSAGES ignored");
    // Modifier suffix is part of the grammar; padding and
    // empty segments are not repaired.
    assert_eq!(Locale::parse("fr_FR.UTF-8@euro"), Some(Locale::Fr));
    assert_eq!(Locale::parse("fr@euro"), Some(Locale::Fr));
    assert_eq!(Locale::parse(" fr_FR"), None);
    assert_eq!(Locale::parse("fr-"), None);
    assert_eq!(Locale::parse("fr..UTF-8"), None);
}

#[test]
fn proof10_edit_rename_absolute_or_backslash_not_repaired() {
    // Renaming to an absolute or backslash path must
    // refuse, not silently store the destination_key
    // repair (`/etc/passwd` -> `etc/passwd`).
    let doc = doc_of(&[item("a.txt", b"hi")]);
    for new_name in [
        "/etc/passwd",
        "//server/share",
        "\\evil.txt",
        "a\\b.txt",
        "C:/evil.txt",
    ] {
        let plan = doc.edit_plan(&[EditOp::Rename {
            index: 0,
            new_name: new_name.into(),
        }]);
        assert!(
            !plan.is_ready(),
            "rename to {new_name:?} planned ready: {}",
            plan.summary()
        );
    }
}

#[test]
fn proof10_query_exact_grammar_and_flood() {
    let entry = forged_entry(0, "docs/report.txt", 1500);
    // Size grammar is exact: no exponent, sign, or
    // fractional-byte repair into a different threshold.
    for query in ["size:>1e3", "size:>+1000", "size:>1.5", "size:>1.5kb "] {
        // (trailing space is token separation, not repair;
        // the first three must not match as size filters)
        if query.ends_with(' ') {
            continue;
        }
        assert!(
            !entry_matches_query(&entry, query),
            "{query} repaired into a size filter"
        );
    }
    assert!(entry_matches_query(&entry, "size:>1kb"));
    assert!(entry_matches_query(&entry, "size:>=1500"));
    // Extension grammar: leading dots are not trimmed away
    // beyond the one documented optional dot.
    assert!(entry_matches_query(&entry, "ext:.txt"));
    assert!(!entry_matches_query(&entry, "ext:..txt"));
    assert!(!entry_matches_query(&entry, "ext:txt."));
    // A flood query is bounded work, not token-per-entry
    // materialization over the whole listing.
    let doc = doc_of(&[item("a.txt", b"hi"), item("b.txt", b"yo")]);
    let flood = "x ".repeat(100_000);
    let start = std::time::Instant::now();
    let visible = doc.visible_entries(&flood, SortKey::ArchiveOrder);
    assert!(visible.is_empty(), "flood query matched entries");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "query flood slow: {:?}",
        start.elapsed()
    );
}

#[test]
fn proof10_converted_name_hardening() {
    // Leading dot/space stems and reserved stems must not
    // produce hidden or Windows-hostile output names, and
    // a flood display name is bounded work.
    for display in [
        ".zip",
        " .zip",
        "..zip",
        ".hidden.zip",
        "CON.zip",
        "a/b/c.zip",
    ] {
        let name = converted_name(display, CreateSpec::default());
        assert!(
            !name.starts_with(['.', ' ']),
            "{display:?} -> {name:?} hidden/leading-space"
        );
        assert!(name.ends_with("-converted.zip"), "{display:?} -> {name:?}");
        assert!(!name.contains('/'), "{display:?} -> {name:?}");
    }
    let flood = "a".repeat(1_000_000) + ".zip";
    let start = std::time::Instant::now();
    let name = converted_name(&flood, CreateSpec::default());
    assert!(name.len() <= 255);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "converted_name flood slow: {:?}",
        start.elapsed()
    );
}

#[test]
fn proof10_create_extreme_mtime_refused() {
    // An mtime no format can carry must refuse by name,
    // not clamp silently or panic in a writer.
    for format in CreateFormat::all() {
        for mtime in [i64::MAX, i64::MIN] {
            let mut it = item("a.txt", b"hi");
            it.modified_unix = Some(mtime);
            let spec = CreateSpec {
                format,
                ..Default::default()
            };
            assert!(
                create_archive(spec, &[it]).is_err(),
                "{format:?} accepted mtime {mtime}"
            );
        }
    }
}

// ---------- batch C: agent ----------

fn agent_perms10() -> crate::agent::AgentPermissions {
    crate::agent::AgentPermissions {
        can_read: true,
        can_read_content: true,
        can_control: true,
        can_overwrite: true,
        require_confirmation: false,
    }
}

#[test]
fn proof10_agent_sensitive_name_normalization() {
    use crate::agent::AgentApi;
    // Windows strips trailing dots/spaces per component:
    // `.env ` / `.ssh /authorized_keys` are the credential
    // names there, and the catalog/verbs must judge them so.
    let dir = tempdir10("agent-sensitive-norm");
    let secret = b"SECRET=x";
    let doc = ArchiveDoc::open_bytes(
        "proof10.zip".into(),
        manual_zip10(
            ".env ",
            0,
            0,
            20,
            crate::strict::crc32(secret),
            secret.len() as u32,
            secret.len() as u32,
            &[],
            &[],
            secret,
        ),
    )
    .unwrap();
    let mut api = AgentApi::new(doc, Some(dir.clone()), agent_perms10());
    assert!(
        api.read_entry(0, 1).is_err(),
        "agent read '.env ' as benign"
    );
    let extract = api
        .actions()
        .into_iter()
        .find(|a| a.name == "extract")
        .unwrap();
    assert!(!extract.allowed, "catalog allowed extract of '.env '");
    let doc = ArchiveDoc::open_bytes(
        "proof10.zip".into(),
        manual_zip10(
            ".ssh /authorized_keys",
            0,
            0,
            20,
            crate::strict::crc32(b"key"),
            3,
            3,
            &[],
            &[],
            b"key",
        ),
    )
    .unwrap();
    let mut api = AgentApi::new(doc, Some(dir.clone()), agent_perms10());
    assert!(
        api.extract(None, &dir.join("out"), Overwrite::Skip, true, 2)
            .is_err(),
        "agent extracted '.ssh /authorized_keys'"
    );
    // Catalog reason must not claim allowed when blocked.
    let replace = api
        .actions()
        .into_iter()
        .find(|a| a.name == "extract_replace")
        .unwrap();
    assert!(!replace.allowed);
    assert!(
        !replace.reason.starts_with("allowed"),
        "extract_replace blocked but reason says: {}",
        replace.reason
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn proof10_extract_replace_never_overwrites_source() {
    // Extracting with Replace into the source archive's
    // own directory must not destroy the source archive
    // through an entry that shares its file name.
    let dir = tempdir10("extract-source");
    let bytes = create_archive(
        CreateSpec::default(),
        &[item("source.zip", b"replacement"), item("a.txt", b"hi")],
    )
    .unwrap();
    let source = dir.join("source.zip");
    fs::write(&source, &bytes).unwrap();
    let doc = ArchiveDoc::open_path(&source).unwrap();
    let result = doc.extract(&[0], &dir, Overwrite::Replace);
    assert!(
        result.is_err(),
        "extract_replace overwrote its own source archive"
    );
    assert_eq!(fs::read(&source).unwrap(), bytes, "source archive changed");
    let _ = fs::remove_dir_all(dir);
}

// ---------- batch D: strict parsers / probe ----------

#[test]
fn proof10_zip_smuggled_local_entry_in_prefix() {
    // A complete local entry before the first referenced
    // entry (SFX-stub exemption) is a smuggled second
    // archive member: audit/probe must name it, not call
    // the file a clean one-entry ZIP.
    let zip = manual_zip10(
        "a.txt",
        0,
        0,
        20,
        crate::strict::crc32(b"x"),
        1,
        1,
        &[],
        &[],
        b"x",
    );
    // Build a prefix local entry for evil.txt.
    let mut prefix = Vec::new();
    prefix.extend_from_slice(b"PK\x03\x04");
    prefix.extend_from_slice(&20u16.to_le_bytes());
    prefix.extend_from_slice(&0x0001u16.to_le_bytes()); // encrypted flag
    prefix.extend_from_slice(&0u16.to_le_bytes());
    prefix.extend_from_slice(&0u16.to_le_bytes());
    prefix.extend_from_slice(&0x21u16.to_le_bytes());
    prefix.extend_from_slice(&0u32.to_le_bytes());
    prefix.extend_from_slice(&4u32.to_le_bytes());
    prefix.extend_from_slice(&4u32.to_le_bytes());
    prefix.extend_from_slice(&8u16.to_le_bytes());
    prefix.extend_from_slice(&0u16.to_le_bytes());
    prefix.extend_from_slice(b"evil.txt");
    prefix.extend_from_slice(b"data");
    let shift = prefix.len() as u32;
    let mut forged = prefix;
    forged.extend_from_slice(&zip);
    // Shift CD local offset and EOCD CD offset by prefix.
    let cd_at = (forged.len() - 22) as usize;
    let old_cd = u32::from_le_bytes(forged[cd_at + 16..cd_at + 20].try_into().unwrap());
    forged[cd_at + 16..cd_at + 20].copy_from_slice(&(old_cd + shift).to_le_bytes());
    let cd = (old_cd + shift) as usize;
    forged[cd + 42..cd + 46].copy_from_slice(&shift.to_le_bytes());
    let audit = audit_zip(&forged);
    assert!(
        any_non_info(&audit.findings),
        "smuggled prefix local entry audited clean: {:?}",
        audit.findings
    );
    let probe = crate::probe::probe_archive("a.zip", &forged);
    assert!(
        !probe.warnings.is_empty() || !probe.notable_summary().is_empty(),
        "smuggled prefix local entry probed clean"
    );
}

#[test]
fn proof10_zip_encrypted_count_classification() {
    // ZipAudit.encrypted_entries uses the shared
    // classification (method 99 / strong bit / bit 0),
    // agreeing with probe.
    let aes_extra = extra10(0x9901, &[0x02, 0x00, b'A', b'E', 3, 0, 0]);
    let zip = manual_zip10(
        "a.txt", 0, 99, 51, 0, 28, 1, &aes_extra, &aes_extra, &[0u8; 28],
    );
    let audit = audit_zip(&zip);
    assert_eq!(audit.aes_entries, 1);
    assert_eq!(
        audit.encrypted_entries, 1,
        "AES without bit 0 counted unencrypted"
    );
    let zip = manual_zip10(
        "a.txt",
        0x0040,
        0,
        20,
        crate::strict::crc32(b"x"),
        1,
        1,
        &[],
        &[],
        b"x",
    );
    let audit = audit_zip(&zip);
    assert_eq!(
        audit.encrypted_entries, 1,
        "strong-only entry counted unencrypted"
    );
}

#[test]
fn proof10_zip_extra_and_version_judging() {
    // Duplicate NTFS timestamp subfields + nonzero
    // reserved bytes; local Unicode Comment with no local
    // comment to twin; version_needed below the feature.
    let mut ntfs_body = vec![1, 0, 0, 0]; // nonzero reserved
    for t in [1u64, 2] {
        ntfs_body.extend_from_slice(&1u16.to_le_bytes());
        ntfs_body.extend_from_slice(&24u16.to_le_bytes());
        ntfs_body.extend_from_slice(&t.to_le_bytes());
        ntfs_body.extend_from_slice(&[0u8; 16]);
    }
    let ntfs = extra10(0x000a, &ntfs_body);
    let zip = manual_zip10(
        "a.txt",
        0,
        0,
        20,
        crate::strict::crc32(b"x"),
        1,
        1,
        &ntfs,
        &ntfs,
        b"x",
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "duplicate NTFS subfields audited clean"
    );
    let mut comment_body = vec![1u8];
    comment_body.extend_from_slice(&0u32.to_le_bytes());
    comment_body.extend_from_slice(b"../evil");
    let local_comment = extra10(0x6375, &comment_body);
    let zip = manual_zip10(
        "a.txt",
        0,
        0,
        20,
        crate::strict::crc32(b"x"),
        1,
        1,
        &local_comment,
        &[],
        b"x",
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "local Unicode Comment audited clean"
    );
    // ZIP64 extra present but version_needed claims 20.
    let z64 = extra10(0x0001, &1u64.to_le_bytes());
    let zip = manual_zip10(
        "a.txt",
        0,
        0,
        20,
        crate::strict::crc32(b"x"),
        0xFFFF_FFFF,
        1,
        &[],
        &z64,
        b"x",
    );
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "ZIP64 with version_needed 20 audited clean"
    );
    // bzip2 method with version_needed 10.
    let zip = manual_zip10("a.txt", 0, 12, 10, 0, 1, 1, &[], &[], b"x");
    assert!(
        any_non_info(&audit_zip(&zip).findings),
        "bzip2 with version_needed 10 audited clean"
    );
}

#[test]
fn proof10_tar_numeric_field_exact_grammar() {
    // Bytes after the NUL, blank fields, and tab padding
    // are not repaired into a clean numeric value.
    let mut tar = tar_block10(b"a.txt", b'0', b"x");
    tar[124..136].copy_from_slice(b"1\07777777777");
    fix_tar_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        any_non_info(&audit_tar(&tar).findings),
        "tar size bytes after NUL audited clean: {:?}",
        audit_tar(&tar).findings
    );
    let mut tar = tar_block10(b"a.txt", b'0', b"");
    tar[100..108].copy_from_slice(b"        "); // blank mode
    tar[124..136].copy_from_slice(b"            "); // blank size
    fix_tar_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        any_non_info(&audit_tar(&tar).findings),
        "blank tar numeric fields audited clean"
    );
    let mut tar = tar_block10(b"a.txt", b'0', b"x");
    tar[124..136].copy_from_slice(b"\t1\t\0        ");
    fix_tar_checksum(&mut tar);
    tar.extend_from_slice(&[0u8; 1024]);
    assert!(
        any_non_info(&audit_tar(&tar).findings),
        "tab-padded tar size audited clean"
    );
}

#[test]
fn proof10_tar_sparse_coherence() {
    // Sparse map without a realsize undercounts expansion.
    let mut tar = tar_block10(
        b"pax",
        b'x',
        &pax_body10(&[
            ("path", "s"),
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "s"),
            ("GNU.sparse.map", "0,100000000"),
        ]),
    );
    tar.extend(tar_block10(b"s", b'0', b"x"));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("sparse") && f.severity == Severity::Refusal),
        "sparse map without realsize not refused: {:?}",
        audit.findings
    );
    // Reversed offset/numbytes record order is not a pair.
    let mut tar = tar_block10(
        b"pax",
        b'x',
        &pax_body10(&[
            ("path", "s"),
            ("GNU.sparse.size", "100"),
            ("GNU.sparse.numbytes", "10"),
            ("GNU.sparse.offset", "0"),
        ]),
    );
    tar.extend(tar_block10(b"s", b'0', &[b'x'; 10]));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("sparse") && f.severity == Severity::Refusal),
        "reversed sparse pair not refused: {:?}",
        audit.findings
    );
    // Whitespace inside the map is not trimmed away.
    let mut tar = tar_block10(
        b"pax",
        b'x',
        &pax_body10(&[
            ("path", "s"),
            ("GNU.sparse.major", "0"),
            ("GNU.sparse.minor", "1"),
            ("GNU.sparse.name", "s"),
            ("GNU.sparse.realsize", "100"),
            ("GNU.sparse.map", "0, 10"),
        ]),
    );
    tar.extend(tar_block10(b"s", b'0', &[b'x'; 10]));
    tar.extend_from_slice(&[0u8; 1024]);
    let audit = audit_tar(&tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("sparse") && f.severity == Severity::Refusal),
        "whitespace sparse map not refused: {:?}",
        audit.findings
    );
}

#[test]
fn proof10_gzip_bgzf_bc_judged() {
    // BGZF BC subfield: BSIZE must describe the member.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"BC");
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(&0u16.to_le_bytes()); // BSIZE 0, forged
    let gz = gzip_member10(&extra, None);
    assert!(
        any_non_info(&audit_gzip(&gz).findings),
        "forged BGZF BSIZE audited clean: {:?}",
        audit_gzip(&gz).findings
    );
    let mut extra = Vec::new();
    extra.extend_from_slice(b"BC");
    extra.extend_from_slice(&3u16.to_le_bytes());
    extra.extend_from_slice(&[0, 0, 0]);
    let gz = gzip_member10(&extra, None);
    assert!(
        any_non_info(&audit_gzip(&gz).findings),
        "BGZF BC wrong length audited clean"
    );
}

#[test]
fn proof10_ar_symdef_string_offsets_and_name_grammar() {
    // BSD SYMDEF: string offset outside the string table.
    let mut table = Vec::new();
    table.extend_from_slice(&8u32.to_le_bytes()); // ranlib bytes
    table.extend_from_slice(&9999u32.to_le_bytes()); // string offset
                                                     // member offset patched below to point at a.o/
    let member_at_placeholder = table.len();
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&4u32.to_le_bytes()); // string bytes
    table.extend_from_slice(b"foo\0");
    let mut ar = b"!<arch>\n".to_vec();
    let symdef = ar_member10(b"__.SYMDEF", &table);
    let member_offset = (8 + symdef.len()) as u32;
    let mut symdef = symdef;
    // ranlib pair sits after the 60-byte header + 4-byte count.
    symdef[60 + 4 + 4..60 + 4 + 8].copy_from_slice(&member_offset.to_le_bytes());
    let _ = member_at_placeholder;
    ar.extend(symdef);
    ar.extend(ar_member10(b"a.o/", b"x"));
    assert!(
        any_non_info(&audit_ar(&ar).findings),
        "SYMDEF string offset 9999 audited clean: {:?}",
        audit_ar(&ar).findings
    );
    // `/+0` is not a GNU long-name offset spelling.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_member10(b"//", b"safe.txt/\n"));
    ar.extend(ar_member10(b"/+0", b"x"));
    assert!(
        any_non_info(&audit_ar(&ar).findings),
        "ar /+0 name audited clean"
    );
}

#[test]
fn proof10_cpio_odc_link_target_encoding() {
    let mut cpio = odc_entry10(b"link", 0o120777, b"a\0b");
    cpio.extend(odc_entry10(b"TRAILER!!!", 0, b""));
    let audit = audit_cpio(&cpio);
    assert!(
        has_code(&audit.findings, "link-target-encoding")
            || audit
                .findings
                .iter()
                .any(|f| f.severity == Severity::Refusal),
        "odc link target with NUL unjudged: {:?}",
        audit.findings
    );
    let mut cpio = odc_entry10(b"link", 0o120777, b"\xff\xfe");
    cpio.extend(odc_entry10(b"TRAILER!!!", 0, b""));
    assert!(
        has_code(&audit_cpio(&cpio).findings, "link-target-encoding"),
        "odc non-UTF-8 link target unjudged"
    );
}

#[test]
fn proof10_probe_recognized_truncated_and_summary() {
    // Recognized-but-invalid shapes are named, not silent.
    for (name, data) in [
        ("a.zip", b"PK\x03\x04garbage".to_vec()),
        (
            "a.gz",
            vec![
                0x1f, 0x8b, 8, 0xe0, 0, 0, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        ("a.cpio", b"070701".to_vec()),
        ("a.a", b"!<arch>\n".to_vec()),
    ] {
        let probe = crate::probe::probe_archive(name, &data);
        assert!(
            !probe.warnings.is_empty()
                || probe.notable_summary().contains("truncated")
                || probe.notable_summary().contains("invalid"),
            "{name} truncated shape probed silent: summary={:?} warnings={:?}",
            probe.notable_summary(),
            probe.warnings
        );
    }
    // Encrypted ZIP count reaches the summary.
    let zip = manual_zip10(
        "a.txt",
        0x0001,
        0,
        20,
        crate::strict::crc32(b"x"),
        13,
        1,
        &[],
        &[],
        &[0u8; 13],
    );
    let probe = crate::probe::probe_archive("a.zip", &zip);
    assert!(
        probe.notable_summary().contains("password")
            || probe.notable_summary().contains("encrypted"),
        "encrypted count missing from summary: {:?}",
        probe.notable_summary()
    );
    // Unsafe gzip original name reaches the summary.
    let gz = gzip_member10(&[], Some(b"../evil"));
    let probe = crate::probe::probe_archive("a.gz", &gz);
    assert!(
        probe.notable_summary().contains("gzip")
            || probe.notable_summary().contains("original name"),
        "gzip original name missing from summary: {:?}",
        probe.notable_summary()
    );
    // Sparse tar and dangling pax override are summarized.
    let mut tar = tar_block10(b"s", b'S', b"x");
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = crate::probe::probe_archive("a.tar", &tar);
    assert!(
        probe.notable_summary().contains("sparse"),
        "sparse tar missing from summary: {:?}",
        probe.notable_summary()
    );
    let mut tar = tar_block10(b"pax", b'x', &pax_body10(&[("path", "s.txt")]));
    tar.extend_from_slice(&[0u8; 1024]);
    let probe = crate::probe::probe_archive("a.tar", &tar);
    assert!(
        probe.notable_summary().contains("dangling") || !probe.warnings.is_empty(),
        "dangling pax probed clean: {:?}",
        probe.notable_summary()
    );
}

#[test]
fn proof10_edit_subtree_dotdot_not_owned() {
    // `docs/../evil.txt` is not inside `docs/`: deleting or
    // renaming the folder must not silently delete/re-root
    // an entry whose `..` component escapes the subtree.
    let mut doc = doc_of(&[
        item("docs/placeholder", b""),
        item("docs/a.txt", b"a"),
        item("evil.txt", b"e"),
    ]);
    doc.entries[0].name = "docs/".into();
    doc.entries[0].is_dir = true;
    doc.entries[2].name = "docs/../evil.txt".into();
    let plan = doc.edit_plan(&[EditOp::Delete { index: 0 }]);
    assert!(
        plan.resulting.iter().any(|(n, _, _)| n.contains("evil")),
        "delete docs/ silently deleted docs/../evil.txt: {:?}",
        plan.resulting
    );
    let plan = doc.edit_plan(&[EditOp::Rename {
        index: 0,
        new_name: "renamed".into(),
    }]);
    assert!(
        !plan
            .resulting
            .iter()
            .any(|(n, _, _)| n.starts_with("renamed/") && n.contains("evil")),
        "rename docs/ re-rooted docs/../evil.txt: {:?}",
        plan.resulting
    );
}
