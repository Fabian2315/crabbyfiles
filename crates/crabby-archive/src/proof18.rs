//! Proof/depth round 18: hostile/false-ready shapes rounds
//! 1-17 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-18 commit/report.

use super::*;
use crate::strict::{audit_ar, audit_destinations, audit_zip, declared_totals, DestinationAudit};

fn item18(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged18(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc18(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item18("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra18(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}
fn has_code18(findings: &[Finding], needle: &str) -> bool {
    findings.iter().any(|f| f.code.contains(needle))
}
fn tempdir18(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof18-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn agent18(doc: ArchiveDoc) -> crate::agent::AgentApi {
    use crate::agent::{AgentApi, AgentPermissions};
    AgentApi::new(
        doc,
        Some(PathBuf::from("/tmp")),
        AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        },
    )
}
fn action_allowed18(api: &crate::agent::AgentApi, name: &str) -> bool {
    api.actions()
        .iter()
        .find(|a| a.name == name)
        .is_some_and(|a| a.allowed)
}

/// One stored ZIP entry with caller-chosen local/central
/// extras and central external attributes.
fn zip18(local_extra: &[u8], central_extra: &[u8], external_attrs: u32) -> Vec<u8> {
    let name = b"a.txt";
    let payload = b"hi";
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(local_extra);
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
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&external_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);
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

fn ar_member18(name: &str, mtime: u64, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        name,
        mtime,
        0,
        0,
        mode,
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn gzip18(
    flags: u8,
    extra: &[u8],
    name: Option<&[u8]>,
    comment: Option<&[u8]>,
    mtime: u32,
    xfl: u8,
    os: u8,
) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags];
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&[xfl, os]);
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
    // Empty stored deflate block + trailer (crc 0, isize 0).
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}
fn plain_gzip18() -> Vec<u8> {
    gzip18(0, &[], None, None, 0, 0, 255)
}

// ------------------------------------------------------------ strict/probe

#[test]
fn proof18_zip_duplicate_security_extras() {
    // Certificate/policy extras are singletons like the
    // ownership/timestamp extras: two copies are a
    // first-vs-last reader split, not two signature claims
    // the audit merely notes twice.
    let mut central = extra18(0x0014, b"one");
    central.extend(extra18(0x0014, b"two"));
    let mut local = extra18(0x0021, b"one");
    local.extend(extra18(0x0021, b"two"));
    let audit = audit_zip(&zip18(&local, &central, 0));
    assert!(
        has_code18(&audit.findings, "duplicate-extra"),
        "duplicate security extras unjudged: {:?}",
        audit.findings
    );
}

#[test]
fn proof18_zip_security_extra_one_sided_and_disagreeing() {
    // A signature claim present in only one header, or
    // carrying different bodies in each, splits streaming
    // vs directory readers exactly like ownership extras.
    let central_only = audit_zip(&zip18(&[], &extra18(0x0014, b"cert"), 0));
    assert!(
        has_code18(&central_only.findings, "extra-one-sided"),
        "central-only security extra silent: {:?}",
        central_only.findings
    );
    let disagree = audit_zip(&zip18(
        &extra18(0x0014, b"local-cert"),
        &extra18(0x0014, b"central-cert"),
        0,
    ));
    assert!(
        has_code18(&disagree.findings, "extra-local-mismatch"),
        "disagreeing security extras silent: {:?}",
        disagree.findings
    );
}

#[test]
fn proof18_zip_unicode_alternate_extra_one_sided() {
    // Unicode-path / alternate-name extras in only one
    // header: directory readers and streaming readers
    // extract under different names.
    for tag in [0x7075u16, 0x2605, 0x554e] {
        // 0x7075 body: version 1 + CRC of "a.txt" + twin.
        let body = if tag == 0x7075 {
            let mut b = vec![1u8];
            b.extend_from_slice(&crate::strict::crc32(b"a.txt").to_le_bytes());
            b.extend_from_slice(b"a.txt");
            b
        } else {
            b"other.txt".to_vec()
        };
        let audit = audit_zip(&zip18(&extra18(tag, &body), &[], 0));
        assert!(
            has_code18(&audit.findings, "extra-one-sided"),
            "local-only extra {tag:#06x} silent: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof18_probe_zip_security_extra_named() {
    // The probe summary must name the unverified signature
    // claim the strict audit warns on; a plain-looking
    // probe beside a certificate extra is false-ready.
    let probe = crate::probe::probe_archive("x.zip", &zip18(&[], &extra18(0x0014, b"cert"), 0));
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("certificate") || w.contains("signature")),
        "probe silent on security extra: {:?}",
        probe.warnings
    );
}

#[test]
fn proof18_ar_longname_table_duplicate_entries() {
    // Unreferenced duplicate (and fold-duplicate) entries
    // in the GNU long-name table are index content table
    // readers surface; the whole table is judged, so a
    // repeated name must be named like a duplicate symbol.
    let mut data = b"!<arch>\n".to_vec();
    data.extend(ar_member18(
        "//",
        0,
        0,
        b"long-name-one.txt/\nlong-name-one.txt/\nOther-Name.txt/\nother-name.txt/\n",
    ));
    data.extend(ar_member18("a.o/", 1_700_000_000, 0o100644, b"hi"));
    let audit = audit_ar(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("longname") && f.message.contains("duplicate")),
        "duplicate longname table entries unjudged: {:?}",
        audit.findings
    );
}

#[test]
fn proof18_ar_table_mode_mtime_and_empty_longname() {
    // GNU table members claim no owner, mode, or time: a
    // mode/mtime claim on // is forged identity metadata,
    // and an empty long-name table is a table no writer
    // emits (offsets into it resolve nowhere).
    let mut data = b"!<arch>\n".to_vec();
    data.extend(ar_member18("//", 1_700_000_000, 0o100644, b"name.txt/\n"));
    data.extend(ar_member18("a.o/", 1_700_000_000, 0o100644, b"hi"));
    let audit = audit_ar(&data);
    assert!(
        has_code18(&audit.findings, "table-identity"),
        "table mode/mtime identity unjudged: {:?}",
        audit.findings
    );
    let mut empty = b"!<arch>\n".to_vec();
    empty.extend(ar_member18("//", 0, 0, b""));
    empty.extend(ar_member18("a.o/", 1_700_000_000, 0o100644, b"hi"));
    let audit = audit_ar(&empty);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "empty longname table audited clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof18_gzip_probe_later_member_name_comment() {
    // Probe parity with the strict audit: a hostile stored
    // name / control comment in member two is named, not
    // hidden behind a clean first member.
    let mut gz = plain_gzip18();
    gz.extend(gzip18(
        0x08 | 0x10,
        &[],
        Some(b"../evil.txt"),
        Some(b"bad\x01comment"),
        0,
        0,
        255,
    ));
    let probe = crate::probe::probe_archive("x.gz", &gz);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("later") && (w.contains("name") || w.contains("comment"))),
        "probe silent on later-member name/comment: {:?}",
        probe.warnings
    );
    let mut gz = plain_gzip18();
    gz.extend(gzip18(0x08 | 0x10, &[], Some(b""), Some(b""), 0, 0, 255));
    let probe = crate::probe::probe_archive("x.gz", &gz);
    assert!(
        probe.warnings.iter().any(|w| w.contains("later")),
        "probe silent on later-member empty name/comment: {:?}",
        probe.warnings
    );
}

#[test]
fn proof18_gzip_probe_later_member_extra_header() {
    // Later-member extra subfields and header fields get
    // first-member judging in the probe too: duplicate /
    // reserved subfields, undefined XFL, unassigned OS,
    // and MTIME past the signed boundary.
    let mut extra = Vec::new();
    for _ in 0..2 {
        extra.extend_from_slice(b"AB");
        extra.extend_from_slice(&0u16.to_le_bytes());
    }
    extra.extend_from_slice(b"A\0");
    extra.extend_from_slice(&0u16.to_le_bytes());
    let mut gz = plain_gzip18();
    gz.extend(gzip18(0x04, &extra, None, None, i32::MAX as u32 + 1, 7, 99));
    let probe = crate::probe::probe_archive("x.gz", &gz);
    for needle in ["later", "duplicate", "reserved", "XFL", "OS", "MTIME"] {
        assert!(
            probe.warnings.iter().any(|w| w.contains(needle)),
            "probe silent on later-member {needle}: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof18_destination_audit_forged_totals() {
    // Forged totals/lists that no real destination audit
    // produces must not read shape-clean: largest 0 beside
    // a positive total for one file, packed bytes beside
    // every packed size unknown, blank duplicate names,
    // and a one-name "collision" group.
    let base = |totals: crate::strict::DeclaredTotals| DestinationAudit {
        findings: Vec::new(),
        findings_truncated: false,
        duplicate_names: Vec::new(),
        collisions: Vec::new(),
        file_is_parent: Vec::new(),
        totals,
    };
    let totals = |largest: Option<u64>, packed_known: u64, packed_unknown: usize| {
        crate::strict::DeclaredTotals {
            entries: 1,
            files: 1,
            directories: 0,
            total_unpacked: Some(100),
            total_packed_known: Some(packed_known),
            packed_unknown,
            extreme_ratio: 0,
            largest,
            dirs_with_data: 0,
            ..Default::default()
        }
    };
    assert!(
        !base(totals(Some(0), 50, 0)).is_shape_clean(),
        "largest 0 beside total 100 for one file read clean"
    );
    assert!(
        !base(totals(Some(100), 50, 1)).is_shape_clean(),
        "packed bytes beside all-unknown packed read clean"
    );
    let mut blank_dup = base(totals(Some(100), 50, 0));
    blank_dup.duplicate_names = vec![String::new()];
    assert!(!blank_dup.is_shape_clean(), "blank duplicate read clean");
    let mut single_collision = base(totals(Some(100), 50, 0));
    single_collision.collisions = vec![crate::strict::CollisionGroup {
        folded: "a.txt".into(),
        names: vec!["a.txt".into()],
    }];
    assert!(
        !single_collision.is_shape_clean(),
        "one-name collision group read clean"
    );
}

#[test]
fn proof18_destination_audit_lists_bounded() {
    // Destination-audit name lists are retained like
    // findings: capped, with truncation stated, however
    // many duplicate destinations the listing declares.
    let entries: Vec<EntryView> = (0..5_000)
        .map(|i| {
            let mut e = forged18(i, &format!("dup{i}.txt"), 1);
            e.name = format!("dup{}.txt", i / 2);
            e
        })
        .collect();
    let audit = audit_destinations(&entries);
    assert!(
        audit.duplicate_names.len() <= 128,
        "duplicate list flooded: {}",
        audit.duplicate_names.len()
    );
    assert!(
        audit.findings_truncated,
        "capped destination lists did not state truncation"
    );
    assert!(!audit.is_shape_clean());
}

// ------------------------------------------------------------ health/totals

#[test]
fn proof18_health_link_special_totals() {
    // Declared totals describe regular files, as the
    // listing summary already judges: a symlink declaring
    // 1 GiB and a fifo declaring 0 are not file bytes, do
    // not enter largest/savings/extreme-ratio, and the
    // fifo is not an "empty file".
    let mut file = forged18(0, "a.txt", 100);
    file.packed_size = Some(50);
    let mut link = forged18(1, "link", 1 << 30);
    link.packed_size = Some(1);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let mut fifo = forged18(2, "fifo", 0);
    fifo.packed_size = None;
    fifo.special = Some("fifo");
    let health = analyze_listing(&[file, link, fifo]);
    assert_eq!(health.files, 1, "health files: {health:?}");
    assert_eq!(health.total_unpacked, 100, "health total: {health:?}");
    assert_eq!(health.total_packed_known, 50, "health packed: {health:?}");
    assert_eq!(
        health.packed_unknown, 0,
        "health packed_unknown: {health:?}"
    );
    assert_eq!(health.empty_files, 0, "health empty: {health:?}");
    assert!(
        health.extreme_ratio.is_empty(),
        "health extreme: {health:?}"
    );
    assert_eq!(
        health.largest,
        vec![("a.txt".to_string(), 100)],
        "health largest: {health:?}"
    );
    assert_eq!(health.links, 1);
    assert_eq!(health.special, 1);
}

#[test]
fn proof18_declared_and_doc_totals_link_special() {
    // declared_totals and the doc's own file_count /
    // total_unpacked agree with the listing summary:
    // refused kinds are counted as links/specials, never
    // as files or file bytes.
    let mut file = forged18(0, "a.txt", 100);
    file.packed_size = Some(50);
    let mut link = forged18(1, "link", 1 << 30);
    link.packed_size = Some(1);
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let mut fifo = forged18(2, "fifo", 0);
    fifo.packed_size = None;
    fifo.special = Some("fifo");
    let entries = vec![file, link, fifo];
    let totals = declared_totals(&entries);
    assert_eq!(totals.entries, 3);
    assert_eq!(totals.files, 1, "declared files: {totals:?}");
    assert_eq!(
        totals.total_unpacked,
        Some(100),
        "declared total: {totals:?}"
    );
    assert_eq!(
        totals.total_packed_known,
        Some(50),
        "declared packed: {totals:?}"
    );
    assert_eq!(totals.packed_unknown, 0, "declared unknown: {totals:?}");
    assert_eq!(totals.extreme_ratio, 0, "declared extreme: {totals:?}");
    assert_eq!(totals.largest, Some(100), "declared largest: {totals:?}");
    let doc = doc18(entries);
    assert_eq!(doc.file_count(), 1, "doc file_count counted refused kinds");
    assert_eq!(doc.total_unpacked(), 100, "doc total counted refused kinds");
}

#[test]
fn proof18_health_problem_lists_bounded() {
    // Health problem lists are retained bounded like every
    // other problem list, with the truncation stated in
    // the summary; a hostile listing must not clone one
    // name per problem class per entry without bound.
    let entries: Vec<EntryView> = (0..5_000)
        .map(|i| {
            let mut e = forged18(i, &format!("../evil{i}.zip"), 64 * 1024 * 1024);
            e.packed_size = Some(1);
            e
        })
        .collect();
    let health = analyze_listing(&entries);
    for (label, len) in [
        ("unsafe", health.unsafe_names.len()),
        ("nested", health.nested_archives.len()),
        ("extreme", health.extreme_ratio.len()),
    ] {
        assert!(len <= 128, "health {label} list flooded: {len}");
    }
    assert!(!health.is_clean());
    assert!(
        health.summary().contains("truncated"),
        "health summary hid list truncation: {}",
        health.summary()
    );
}

#[test]
fn proof18_convert_edit_totals_refused_and_dir_data() {
    // Plan totals quote bytes that would actually carry
    // over: a refused link's declared size and an added
    // folder's dropped data are not convert/edit bytes.
    let mut link = forged18(0, "link", 1 << 30);
    link.is_link = true;
    link.link_kind = Some("symlink");
    link.link_target = Some("a.txt".into());
    let doc = doc18(vec![link, forged18(1, "a.txt", 2)]);
    let plan = doc.convert_plan(None);
    assert!(!plan.is_ready());
    assert_eq!(
        plan.total_unpacked, 2,
        "convert total counted link bytes: {plan:?}"
    );
    let edit = doc.edit_plan(&[EditOp::Add(CreateItem {
        archive_name: "folder/".into(),
        data: vec![7u8; 500],
        is_dir: true,
        modified_unix: None,
    })]);
    assert!(!edit.is_ready());
    assert_eq!(
        edit.total_unpacked, 2,
        "edit total counted dropped folder data: {edit:?}"
    );
}

// ------------------------------------------------------------ queue

#[test]
fn proof18_queue_overlap_does_not_poison_name_fold() {
    // An overlap-blocked item must not consume its name
    // fold: a later disjoint item with the same leaf name
    // is still ready and expands.
    let dir = tempdir18("fold-poison");
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::write(dir.join("tree/child.txt"), b"inner").unwrap();
    std::fs::create_dir_all(dir.join("other")).unwrap();
    std::fs::write(dir.join("other/child.txt"), b"outer").unwrap();
    let mut queue = DropQueue::new();
    queue.add_paths(&[
        dir.join("tree"),
        dir.join("tree/child.txt"),
        dir.join("other/child.txt"),
    ]);
    // Forged/stale Ready states (the judged_ready surface):
    // the overlap-blocked middle item must not consume
    // the fold the disjoint third item needs.
    for item in &mut queue.items {
        item.state = QueueState::Ready;
    }
    assert_eq!(
        queue.ready_count(),
        2,
        "overlap-blocked item poisoned the fold: {:?}",
        queue.items
    );
    let (items, warnings) = queue.expand().unwrap();
    assert!(
        items.iter().any(|i| i.archive_name == "child.txt"),
        "disjoint same-leaf item did not expand: {items:?} {warnings:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof18_queue_equal_canonical_different_names() {
    // The same source file queued twice under different
    // archive names (forged/stale queue state) is one
    // source, not two ready items expanding duplicate
    // content warning-free.
    let dir = tempdir18("equal-canonical");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let mut queue = DropQueue::new();
    for name in ["x.txt", "y.txt"] {
        queue.items.push(QueueItem {
            path: file.clone(),
            archive_name: name.into(),
            is_dir: false,
            size: 2,
            state: QueueState::Ready,
        });
    }
    assert_eq!(
        queue.ready_count(),
        1,
        "equal canonical source judged ready twice: {:?}",
        queue.items
    );
    let (items, warnings) = queue.expand().unwrap();
    assert_eq!(items.len(), 1, "duplicate source expanded: {items:?}");
    assert!(
        !warnings.is_empty(),
        "duplicate source expansion was warning-free"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ read/extract gates

#[test]
fn proof18_link_fields_read_preview_extract_refuse() {
    // Stored link kind/target beside is_link=false refuse
    // read, preview, and extract exactly as they refuse
    // convert/health/integrity: the bytes behind a link
    // claim are never served as a regular file.
    let mut doc = doc18(vec![forged18(0, "a.txt", 2)]);
    doc.entries[0].link_kind = Some("symlink");
    doc.entries[0].link_target = Some("../etc/passwd".into());
    assert!(doc.read_entry(0).is_err(), "read served link-fields entry");
    assert!(
        doc.preview_entry(0, 16).is_err(),
        "preview served link-fields entry"
    );
    let dir = tempdir18("link-fields");
    let dest = dir.join("out");
    assert!(
        doc.extract(&[0], &dest, Overwrite::Fail).is_err(),
        "extract wrote link-fields entry"
    );
    assert!(!dest.exists(), "refused extract created the destination");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof18_extract_index_flood_refused_up_front() {
    // An index selection past the listing cap refuses by
    // name before any per-index work or destination
    // creation, as convert_plan already refuses it.
    let doc = doc18(vec![forged18(0, "a.txt", 2)]);
    let dir = tempdir18("index-flood");
    let dest = dir.join("out");
    let indices = vec![0usize; MAX_LISTED_ENTRIES + 1];
    let err = doc.extract(&indices, &dest, Overwrite::Fail);
    assert!(err.is_err(), "index flood extracted");
    assert!(
        format!("{:?}", err.err()).contains("too many"),
        "index flood refusal did not name the cap"
    );
    assert!(!dest.exists(), "index flood created the destination");
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ prefs

#[test]
fn proof18_prefs_serialize_unknown_after_invalid_prefix() {
    // The preserved-line cap counts lines actually
    // written: a forged prefix of invalid lines must not
    // silently drop the valid future-build line behind it.
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = (0..MAX_PRESERVED_PREF_LINES)
        .map(|_| "not a prefs line".to_string())
        .collect();
    prefs.unknown_lines.push("future_setting=on".into());
    let text = serialize_archive_prefs(&prefs);
    assert!(
        text.contains("future_setting=on"),
        "valid unknown line dropped behind invalid prefix:\n{text}"
    );
    assert!(!parse_archive_prefs(&text).load_failed);
}

#[test]
fn proof18_prefs_recent_spelling_normalized() {
    // Recents are stored and serialized in normalized
    // spelling: `/tmp/../tmp/a.zip` and `/tmp//a.zip` are
    // `/tmp/a.zip`, not distinct-looking paths carrying
    // parent components into the next load.
    let mut prefs = ArchivePrefs::default();
    prefs.note_opened(Path::new("/tmp/../tmp/a.zip"));
    assert_eq!(
        prefs.recent,
        vec![PathBuf::from("/tmp/a.zip")],
        "note_opened stored unnormalized spelling"
    );
    prefs.recent = vec![PathBuf::from("/tmp//b.zip")];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        text.contains("recent=/tmp/b.zip\n"),
        "serialize wrote unnormalized recent:\n{text}"
    );
}

// ------------------------------------------------------------ agent/query/preflight

#[test]
fn proof18_agent_sensitive_fullwidth_slash() {
    // A fullwidth solidus is a separator spelling other
    // readers/toolchains normalize: `.ssh／authorized_keys`
    // and `x／.env` must not launder credential names past
    // the agent read gate or catalog.
    for name in [".ssh\u{ff0f}authorized_keys", "x\u{ff0f}.env"] {
        let api = agent18(doc18(vec![forged18(0, name, 2)]));
        assert!(
            !action_allowed18(&api, "read_entry"),
            "catalog read allowed sensitive spelling {name:?}"
        );
        assert!(
            !action_allowed18(&api, "convert"),
            "catalog convert allowed sensitive spelling {name:?}"
        );
    }
}

#[test]
fn proof18_query_ext_size_refused_kinds() {
    // ext:/size: are file filters like type:file: a link,
    // special, or payload-carrying folder declaring the
    // size/extension is not a matching file.
    let mut link = forged18(0, "link.txt", 100);
    link.is_link = true;
    link.link_kind = Some("symlink");
    let mut fifo = forged18(1, "fifo.txt", 100);
    fifo.special = Some("fifo");
    let mut dir = forged18(2, "dir.txt/", 100);
    dir.is_dir = true;
    for entry in [&link, &fifo, &dir] {
        assert!(
            !entry_matches_query(entry, "ext:txt"),
            "ext: matched refused kind {}",
            entry.name
        );
        assert!(
            !entry_matches_query(entry, "size:>50"),
            "size: matched refused kind {}",
            entry.name
        );
    }
    assert!(entry_matches_query(&forged18(3, "a.txt", 100), "ext:txt"));
    assert!(entry_matches_query(&forged18(3, "a.txt", 100), "size:>50"));
}

#[test]
fn proof18_preflight_problems_not_duplicated() {
    // One shape, one problem: repeated case variants of
    // one destination and the two over-cap totals must not
    // flood the problem list with duplicates of the same
    // refusal (the suppressed count then lies too).
    let items: Vec<CreateItem> = ["A.txt", "a.txt", "A.TXT", "a.TXT"]
        .iter()
        .map(|name| item18(name, b"x"))
        .collect();
    let pf = preflight_create(&items);
    let collisions = pf
        .problems
        .iter()
        .filter(|p| matches!(p, CreateProblem::CaseCollision(..)))
        .count();
    assert_eq!(collisions, 1, "case collision repeated: {:?}", pf.problems);
    // Duplicate-name problems likewise name each
    // destination once, however many copies follow.
    let items: Vec<CreateItem> = (0..10).map(|_| item18("same.txt", b"x")).collect();
    let pf = preflight_create(&items);
    let duplicates = pf
        .problems
        .iter()
        .filter(|p| matches!(p, CreateProblem::DuplicateName(_)))
        .count();
    assert_eq!(duplicates, 1, "duplicate repeated: {:?}", pf.problems);
}

#[test]
fn proof18_create_duplicate_payload_free_dirs() {
    // Duplicate payload-free directory items dedupe like
    // every other surface (health/convert/edit/extract):
    // create preflight must not refuse the routine tar
    // shape, and the written archive carries the folder
    // once.
    let items = vec![
        CreateItem {
            archive_name: "docs/".into(),
            data: Vec::new(),
            is_dir: true,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "docs/".into(),
            data: Vec::new(),
            is_dir: true,
            modified_unix: None,
        },
        item18("docs/a.txt", b"hi"),
    ];
    let pf = preflight_create(&items);
    assert!(pf.is_ready(), "duplicate dirs refused: {:?}", pf.problems);
    let bytes = create_archive(CreateSpec::default(), &items).unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    assert_eq!(
        doc.entries.iter().filter(|e| e.name == "docs/").count(),
        1,
        "duplicate folder written twice: {:?}",
        doc.entries
    );
}

#[test]
fn proof18_conversion_warnings_unreadable_metadata() {
    // Package/container metadata that cannot be parsed is
    // dropped metadata too: conversion warnings must say
    // so instead of reading as "nothing dropped".
    for format in [ArchiveKind::Deb, ArchiveKind::Rpm] {
        let mut doc = doc18(vec![forged18(0, "a.txt", 2)]);
        doc.format = format;
        let warnings = doc.conversion_warnings(&[0]);
        assert!(
            warnings.iter().any(|w| w.contains("unreadable")),
            "{format:?} metadata failure silent: {warnings:?}"
        );
    }
    // ZIP whose central directory no longer lists: the
    // executable/comment warnings cannot be judged, and
    // that must be named rather than omitted.
    let mut doc = doc18(vec![forged18(0, "a.txt", 2)]);
    doc.data = b"not a zip".to_vec();
    let warnings = doc.conversion_warnings(&[0]);
    assert!(
        warnings.iter().any(|w| w.contains("unreadable")),
        "unlistable ZIP metadata silent: {warnings:?}"
    );
}

#[test]
fn proof18_zip_private_mode_extract_convert_warnings() {
    // A ZIP entry stored 0600 extracts with default
    // permissions and converts without its mode: both
    // widenings are named, as tar private modes already
    // are. Setuid bits likewise.
    for mode in [0o100600u32, 0o104644] {
        let bytes = zip18(&[], &[], mode << 16);
        let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
        let dir = tempdir18("zip-mode");
        let report = doc
            .extract(&[0], &dir.join("out"), Overwrite::Fail)
            .unwrap();
        assert!(
            !report.mode_warnings.is_empty(),
            "ZIP mode {mode:o} widened silently on extract"
        );
        let (_bytes, convert) = doc.convert(None, CreateSpec::default()).unwrap();
        assert!(
            convert
                .warnings
                .iter()
                .any(|w| w.contains("mode") || w.contains("permission")),
            "ZIP mode {mode:o} dropped silently on convert: {:?}",
            convert.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn proof18_prefs_parse_recent_normalized() {
    // A recent spelled with parent/duplicate separators
    // loads as the path it denotes, so the next save does
    // not re-emit the non-canonical spelling.
    let prefs = parse_archive_prefs("recent=/tmp/../tmp/a.zip\nrecent=/tmp//b.zip\n");
    assert!(!prefs.load_failed);
    assert_eq!(
        prefs.recent,
        vec![PathBuf::from("/tmp/a.zip"), PathBuf::from("/tmp/b.zip")],
        "parse stored unnormalized recents"
    );
}

#[test]
fn proof18_queue_promote_equal_canonical_stays_duplicate() {
    // Promotion re-judges canonical identity too: a
    // duplicate naming a source another Ready item still
    // holds does not promote when a third item leaves.
    let dir = tempdir18("promote-equal");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let mut queue = DropQueue::new();
    for (name, state) in [
        ("x.txt", QueueState::Ready),
        ("y.txt", QueueState::Ready),
        ("z.txt", QueueState::Duplicate),
    ] {
        queue.items.push(QueueItem {
            path: file.clone(),
            archive_name: name.into(),
            is_dir: false,
            size: 2,
            state,
        });
    }
    assert!(queue.remove(0));
    assert_eq!(
        queue.items[1].state,
        QueueState::Duplicate,
        "equal-canonical duplicate promoted: {:?}",
        queue.items
    );
    assert_eq!(queue.ready_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof18_health_collision_groups_bounded() {
    // Case-collision groups are retained bounded like the
    // other health lists, with truncation stated.
    let mut entries = Vec::new();
    for i in 0..3_000 {
        entries.push(forged18(i * 2, &format!("Name{i}.txt"), 1));
        entries.push(forged18(i * 2 + 1, &format!("name{i}.txt"), 1));
    }
    let health = analyze_listing(&entries);
    assert!(
        health.case_collisions.len() <= 128,
        "collision groups flooded: {}",
        health.case_collisions.len()
    );
    assert!(
        health.summary().contains("truncated"),
        "health summary hid collision truncation: {}",
        health.summary()
    );
    assert!(!health.is_clean());
}

#[test]
fn proof18_destination_audit_collision_parent_lists_bounded() {
    // Collision groups and file-is-parent lists in the
    // destination audit are capped with truncation
    // stated, like duplicate names and findings.
    let mut entries = Vec::new();
    for i in 0..3_000 {
        entries.push(forged18(i * 3, &format!("Dir{i}"), 1));
        entries.push(forged18(i * 3 + 1, &format!("dir{i}/child.txt"), 1));
        entries.push(forged18(i * 3 + 2, &format!("DIR{i}/other.txt"), 1));
    }
    let audit = audit_destinations(&entries);
    assert!(
        audit.collisions.len() <= 128,
        "destination collisions flooded: {}",
        audit.collisions.len()
    );
    assert!(
        audit.file_is_parent.len() <= 128,
        "file-is-parent list flooded: {}",
        audit.file_is_parent.len()
    );
    assert!(audit.findings_truncated, "truncation not stated");
    assert!(!audit.is_shape_clean());
}

#[test]
fn proof18_ar_empty_symbol_table_named() {
    // A GNU symbol table declaring zero symbols is index
    // metadata no writer emits; it must not audit clean
    // beside real members it fails to index.
    let mut data = b"!<arch>\n".to_vec();
    data.extend(ar_member18("/", 0, 0, &0u32.to_be_bytes()));
    data.extend(ar_member18("a.o/", 1_700_000_000, 0o100644, b"hi"));
    let audit = audit_ar(&data);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "empty symbol table audited clean: {:?}",
        audit.findings
    );
}
