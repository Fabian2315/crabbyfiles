//! Proof/depth round 17: hostile/false-ready shapes rounds
//! 1-16 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-17 commit/report.

use super::*;
use crate::strict::{audit_ar, audit_cpio, audit_tar, audit_zip};

fn item17(name: &str, data: &[u8]) -> CreateItem {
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
fn doc17(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item17("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra17(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}
fn tempdir17(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof17-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn agent17(doc: ArchiveDoc) -> crate::agent::AgentApi {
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
fn action_allowed(api: &crate::agent::AgentApi, name: &str) -> bool {
    api.actions()
        .iter()
        .find(|a| a.name == name)
        .is_some_and(|a| a.allowed)
}

#[derive(Clone)]
struct Zip17 {
    name: String,
    local_name: Option<String>,
    method: u16,
    flags: u16,
    local_flags: Option<u16>,
    payload: Vec<u8>,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    central_usize: Option<u32>,
    central_csize: Option<u32>,
    central_offset: Option<u32>,
    central_disk_start: u16,
}
impl Default for Zip17 {
    fn default() -> Self {
        Self {
            name: "a.txt".into(),
            local_name: None,
            method: 0,
            flags: 0,
            local_flags: None,
            payload: b"hi".to_vec(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            central_usize: None,
            central_csize: None,
            central_offset: None,
            central_disk_start: 0,
        }
    }
}
fn build_zip17(z: &Zip17) -> Vec<u8> {
    let crc = crate::strict::crc32(&z.payload);
    let size = z.payload.len() as u32;
    let local_name = z.local_name.as_deref().unwrap_or(&z.name);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&z.local_flags.unwrap_or(z.flags).to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(local_name.as_bytes());
    out.extend_from_slice(&z.local_extra);
    out.extend_from_slice(&z.payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&z.flags.to_le_bytes());
    out.extend_from_slice(&z.method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&z.central_csize.unwrap_or(size).to_le_bytes());
    out.extend_from_slice(&z.central_usize.unwrap_or(size).to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&z.central_disk_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&z.central_offset.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.central_extra);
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

fn tar_block17(name: &[u8], typeflag: u8, declared: usize, body: &[u8]) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{declared:011o}\0").as_bytes());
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
    out.extend_from_slice(body);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
fn tar17(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body17(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in records {
        let mut len = key.len() + value.len() + 4;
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
fn ar_member17(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        name,
        1_700_000_000u64,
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
fn cpio_newc17(mutate: &dyn Fn(&mut [u32; 13])) -> Vec<u8> {
    let entry = |name: &str, data: &[u8], mutate: &dyn Fn(&mut [u32; 13])| {
        let mut fields = [
            1u32,
            0o100644,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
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
    };
    let mut out = entry("a.txt", b"hi", mutate);
    out.extend_from_slice(&entry("TRAILER!!!", b"", &|f: &mut [u32; 13]| {
        f[1] = 0;
        f[0] = 0;
    }));
    out
}

// ------------------------------------------------------------ probe

#[test]
fn proof17_probe_zip64_local_offset_disagreement() {
    // Central local-offset saturated; the ZIP64 extra carries
    // the real offset (0), where the local header claims
    // encryption the directory denies. Skipping the local
    // cross-check for saturated offsets probed it plain.
    let zip64 = extra17(0x0001, &0u64.to_le_bytes());
    let data = build_zip17(&Zip17 {
        local_flags: Some(0x0001),
        central_extra: zip64,
        central_offset: Some(0xffff_ffff),
        ..Default::default()
    });
    let probe = crate::probe::probe_zip(&data).expect("zip probes");
    assert_ne!(
        probe.encrypted_entries,
        Some(0),
        "ZIP64-offset local encryption claim probed plain: {probe:?}"
    );
    // Honest ZIP64 offset with agreeing local header counts.
    let zip64 = extra17(0x0001, &0u64.to_le_bytes());
    let data = build_zip17(&Zip17 {
        central_extra: zip64,
        central_offset: Some(0xffff_ffff),
        ..Default::default()
    });
    let probe = crate::probe::probe_zip(&data).expect("zip probes");
    assert_eq!(
        probe.encrypted_entries,
        Some(0),
        "honest ZIP64-offset entry probed unknown: {probe:?}"
    );
}

#[test]
fn proof17_probe_zip64_saturated_fields_missing_extra() {
    // A saturated classic field with no (or a short) ZIP64
    // extra carrying its value: the directory description is
    // incomplete, so encryption is unknown, not plain.
    for z in [
        Zip17 {
            central_offset: Some(0xffff_ffff),
            ..Default::default()
        },
        Zip17 {
            central_usize: Some(0xffff_ffff),
            ..Default::default()
        },
        Zip17 {
            central_csize: Some(0xffff_ffff),
            central_extra: extra17(0x0001, &[2, 0, 0]),
            ..Default::default()
        },
        Zip17 {
            central_disk_start: 0xffff,
            ..Default::default()
        },
    ] {
        let data = build_zip17(&z);
        let probe = crate::probe::probe_zip(&data).expect("zip probes");
        assert_eq!(
            probe.encrypted_entries, None,
            "saturated field without ZIP64 value probed plain: {probe:?}"
        );
    }
}

#[test]
fn proof17_probe_zip_disk_start_and_local_name() {
    // Entry claiming to start on another disk, and a local
    // header naming a different entry than the directory:
    // neither directory walk describes this file alone.
    for z in [
        Zip17 {
            central_disk_start: 1,
            ..Default::default()
        },
        Zip17 {
            local_name: Some("evil.txt".into()),
            ..Default::default()
        },
    ] {
        let data = build_zip17(&z);
        let probe = crate::probe::probe_zip(&data).expect("zip probes");
        assert_eq!(
            probe.encrypted_entries, None,
            "disk-start/local-name disagreement probed plain: {probe:?}"
        );
    }
}

#[test]
fn proof17_probe_tar_hostile_longname_pax_size_walk() {
    // pax size=1024 for a file whose header declares 0: the
    // hostile GNU longname after its real data must still be
    // reached by the hostile-longname walk.
    let pax = pax_body17(&[("size", "1024")]);
    let data = tar17(vec![
        tar_block17(b"pax", b'x', pax.len(), &pax),
        tar_block17(b"a.bin", b'0', 0, &[7u8; 1024]),
        tar_block17(b"././@LongLink", b'L', 15, b"../../evil.txt\0"),
        tar_block17(b"b.txt", b'0', 2, b"hi"),
    ]);
    let probe = crate::probe::probe_archive("x.tar", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("hostile")),
        "hostile longname behind pax-sized entry probed clean: {probe:?}"
    );
}

#[test]
fn proof17_probe_tar_hostile_longname_global_pax_size() {
    let pax = pax_body17(&[("size", "1024")]);
    let data = tar17(vec![
        tar_block17(b"global", b'g', pax.len(), &pax),
        tar_block17(b"a.bin", b'0', 0, &[7u8; 1024]),
        tar_block17(b"././@LongLink", b'L', 15, b"../../evil.txt\0"),
        tar_block17(b"b.bin", b'0', 0, &[7u8; 1024]),
    ]);
    let probe = crate::probe::probe_archive("x.tar", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("hostile")),
        "hostile longname behind global-pax-sized entry probed clean: {probe:?}"
    );
}

#[test]
fn proof17_probe_tar_pax_path_linkpath_hostile() {
    for records in [
        vec![("path", "../../evil.txt")],
        vec![("linkpath", "/etc/passwd")],
        vec![("path", "CON.txt")],
    ] {
        let pax = pax_body17(&records);
        let data = tar17(vec![
            tar_block17(b"pax", b'x', pax.len(), &pax),
            tar_block17(b"a.txt", b'0', 2, b"hi"),
        ]);
        let probe = crate::probe::probe_archive("x.tar", &data);
        assert!(
            probe
                .warnings
                .iter()
                .any(|w| w.contains("pax") && (w.contains("hostile") || w.contains("unsafe"))),
            "hostile pax override {records:?} probed clean: {probe:?}"
        );
    }
    // Honest pax path stays warning-free on this axis.
    let pax = pax_body17(&[("path", "dir/a.txt")]);
    let data = tar17(vec![
        tar_block17(b"pax", b'x', pax.len(), &pax),
        tar_block17(b"a.txt", b'0', 2, b"hi"),
    ]);
    let probe = crate::probe::probe_archive("x.tar", &data);
    assert!(
        !probe.warnings.iter().any(|w| w.contains("hostile")),
        "honest pax path warned hostile: {probe:?}"
    );
}

#[test]
fn proof17_probe_forged_polyglot_unknown_container_scheme() {
    use crate::probe::{ArchiveProbe, GzipProbe, SplitVolume, TarProbe, TarVariant, ZipProbe};
    let zip = ZipProbe {
        zip64: false,
        multi_disk: false,
        disk_number: 0,
        entries_total: 1,
        central_dir_size: 51,
        central_dir_offset: 35,
        comment_len: 0,
        encrypted_entries: Some(0),
        aes_entries: Some(0),
        strong_encryption: false,
        strong_encryption_unknown: false,
        directory_disagreement: false,
        security_extras: false,
        local_disagreement: false,
    };
    let tar = TarProbe {
        variant: TarVariant::Ustar,
        headers_scanned: 1,
        bad_checksums: 0,
        pax_headers: 0,
        gnu_longnames: 0,
        sparse_entries: 0,
        truncated: false,
        scan_capped: false,
        trailing_nonzero_bytes: 0,
        malformed_pax_headers: 0,
        missing_end_marker: false,
        short_end_marker: false,
        dangling_overrides: 0,
        bad_magic_headers: 0,
        hostile_entries: 0,
    };
    let gzip = GzipProbe {
        mtime_unix: 0,
        original_name: None,
        comment: None,
        has_extra_field: false,
        header_crc_present: false,
        os_byte: 255,
        name_encoding_unknown: false,
        comment_encoding_unknown: false,
    };
    for probe in [
        ArchiveProbe {
            zip: Some(zip.clone()),
            tar: Some(tar.clone()),
            ..Default::default()
        },
        ArchiveProbe {
            gzip: Some(gzip),
            container: Some("ar"),
            ..Default::default()
        },
        ArchiveProbe {
            container: Some("verified safe container"),
            ..Default::default()
        },
        ArchiveProbe {
            split: Some(SplitVolume {
                scheme: "invented scheme",
                index: Some(2),
                is_first: false,
                base_name: "a.zip".into(),
            }),
            ..Default::default()
        },
        ArchiveProbe {
            split: Some(SplitVolume {
                scheme: "numeric (.001)",
                index: Some(2),
                is_first: false,
                base_name: "dir/a.zip".into(),
            }),
            ..Default::default()
        },
    ] {
        let summary = probe.notable_summary();
        assert!(
            summary.contains("inconsistent") || summary.contains("ambiguous"),
            "forged probe summarized as fact: {summary}"
        );
    }
}

#[test]
fn proof17_probe_forged_tar_variant_pax_counts() {
    use crate::probe::{ArchiveProbe, TarProbe, TarVariant};
    let base = TarProbe {
        variant: TarVariant::Ustar,
        headers_scanned: 2,
        bad_checksums: 0,
        pax_headers: 1,
        gnu_longnames: 0,
        sparse_entries: 0,
        truncated: false,
        scan_capped: false,
        trailing_nonzero_bytes: 0,
        malformed_pax_headers: 0,
        missing_end_marker: false,
        short_end_marker: false,
        dangling_overrides: 0,
        bad_magic_headers: 0,
        hostile_entries: 0,
    };
    for tar in [
        base.clone(),
        TarProbe {
            variant: TarVariant::Gnu,
            ..base.clone()
        },
        TarProbe {
            variant: TarVariant::V7,
            ..base.clone()
        },
        TarProbe {
            headers_scanned: 0,
            pax_headers: 0,
            variant: TarVariant::Ustar,
            ..base.clone()
        },
    ] {
        let probe = ArchiveProbe {
            tar: Some(tar),
            ..Default::default()
        };
        assert!(
            probe.notable_summary().contains("inconsistent"),
            "forged tar variant/counts summarized plainly: {}",
            probe.notable_summary()
        );
    }
}

// ------------------------------------------------------------ queue

#[test]
fn proof17_queue_ready_count_rejudges_forged() {
    let dir = tempdir17("ready-count");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let other = dir.join("b.txt");
    std::fs::write(&other, b"yo").unwrap();
    #[cfg(unix)]
    let link = dir.join("link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let item = |path: PathBuf, name: &str| QueueItem {
        path,
        archive_name: name.into(),
        is_dir: false,
        size: 2,
        state: QueueState::Ready,
    };
    let mut queue = DropQueue::new();
    queue.items.push(item(file.clone(), "a.txt"));
    // Fold duplicate of the first Ready item.
    queue.items.push(item(other.clone(), "A.txt"));
    // Unsafe archive name.
    queue.items.push(item(other.clone(), "../evil.txt"));
    // Missing path.
    queue.items.push(item(dir.join("gone.txt"), "gone.txt"));
    // Windows-hostile name.
    queue.items.push(item(other.clone(), "CON.txt"));
    #[cfg(unix)]
    queue.items.push(item(link, "link.txt"));
    assert_eq!(
        queue.ready_count(),
        1,
        "forged Ready items counted ready: {:?}",
        queue.items
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof17_queue_promotion_rejudges_forged_duplicate() {
    let dir = tempdir17("promote");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let other = dir.join("b.txt");
    std::fs::write(&other, b"yo").unwrap();
    for (path, name) in [
        (other.clone(), "../evil.txt"),
        (dir.join("gone.txt"), "gone.txt"),
        (other.clone(), "CON.txt"),
    ] {
        let mut queue = DropQueue::new();
        queue.items.push(QueueItem {
            path: file.clone(),
            archive_name: "a.txt".into(),
            is_dir: false,
            size: 2,
            state: QueueState::Ready,
        });
        queue.items.push(QueueItem {
            path,
            archive_name: name.into(),
            is_dir: false,
            size: 2,
            state: QueueState::Duplicate,
        });
        assert!(queue.remove(0));
        assert_eq!(
            queue.items[0].state,
            QueueState::Duplicate,
            "forged duplicate {name:?} promoted to Ready"
        );
        assert_eq!(queue.ready_count(), 0);
    }
    // Honest duplicate still promotes.
    let mut queue = DropQueue::new();
    for path in [&file, &other] {
        queue.items.push(QueueItem {
            path: path.clone(),
            archive_name: "a.txt".into(),
            is_dir: false,
            size: 2,
            state: QueueState::Duplicate,
        });
    }
    queue.items[0].state = QueueState::Ready;
    assert!(queue.remove(0));
    assert_eq!(queue.items[0].state, QueueState::Ready);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof17_queue_add_paths_ignores_forged_ready() {
    let dir = tempdir17("add-forged");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let mut queue = DropQueue::new();
    // Forged Ready item: name collides, path does not exist.
    queue.items.push(QueueItem {
        path: dir.join("gone.txt"),
        archive_name: "a.txt".into(),
        is_dir: false,
        size: 2,
        state: QueueState::Ready,
    });
    queue.add_paths(std::slice::from_ref(&file));
    assert_eq!(
        queue.items[1].state,
        QueueState::Ready,
        "real file marked duplicate of a forged Ready item: {:?}",
        queue.items
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------- convert/edit/agent

#[test]
fn proof17_convert_edit_package_wrapper_method_labels() {
    // Deb/Rpm/Lz4 entries carry exact method labels; unknown
    // or misspelled labels are not readable methods a convert
    // or edit plan may call ready.
    for (format, methods) in [
        (
            ArchiveKind::Deb,
            vec!["tar (unknown)", "tar (bzip2)", "tar (gzip) ", "", "gzip"],
        ),
        (ArchiveKind::Rpm, vec!["cpio", "cpio (rpm)", "", "Stored"]),
        (ArchiveKind::Lz4, vec!["lz4", "LZ4 ", "Stored", ""]),
    ] {
        for method in methods {
            let mut entry = forged_entry(0, "a.txt", 2);
            entry.method = method.into();
            let mut doc = doc17(vec![entry]);
            doc.format = format;
            assert!(
                !doc.convert_plan(None).is_ready(),
                "{format:?} method {method:?} convert-planned ready"
            );
            assert!(
                !doc.edit_plan(&[EditOp::Rename {
                    index: 0,
                    new_name: "b.txt".into(),
                }])
                .is_ready(),
                "{format:?} method {method:?} edit-planned ready"
            );
        }
    }
    // The real labels stay ready.
    for (format, method) in [
        (ArchiveKind::Deb, "tar (xz)"),
        (ArchiveKind::Deb, "tar (none)"),
        (ArchiveKind::Rpm, "cpio (rpm payload)"),
        (ArchiveKind::Lz4, "LZ4"),
    ] {
        let mut entry = forged_entry(0, "a.txt", 2);
        entry.method = method.into();
        let mut doc = doc17(vec![entry]);
        doc.format = format;
        assert!(
            doc.convert_plan(None).is_ready(),
            "real {format:?} method {method:?} convert-blocked: {:?}",
            doc.convert_plan(None).problems
        );
    }
}

#[test]
fn proof17_convert_tar_wrapper_container_method_labels() {
    for (format, methods) in [
        (
            ArchiveKind::Core(ArchiveFormat::Tar),
            vec!["Stored", "tar", ""],
        ),
        (
            ArchiveKind::Core(ArchiveFormat::Gzip),
            vec!["gzip ", "GZIP", "Stored"],
        ),
        (ArchiveKind::Core(ArchiveFormat::Xz), vec!["XZ", "lzma"]),
        (
            ArchiveKind::Core(ArchiveFormat::Bzip2),
            vec!["bz2", "BZIP2"],
        ),
        (ArchiveKind::Core(ArchiveFormat::Zstd), vec!["zst", "ZSTD"]),
        (ArchiveKind::Core(ArchiveFormat::Ar), vec!["ar", "copy"]),
        (ArchiveKind::Core(ArchiveFormat::Cpio), vec!["cpio", "newc"]),
        (
            ArchiveKind::Core(ArchiveFormat::Iso),
            vec!["ISO", "iso9660"],
        ),
    ] {
        for method in methods {
            let mut entry = forged_entry(0, "a.txt", 2);
            entry.method = method.into();
            let mut doc = doc17(vec![entry]);
            doc.format = format;
            assert!(
                !doc.convert_plan(None).is_ready(),
                "{format:?} method {method:?} convert-planned ready"
            );
        }
    }
    for (format, method) in [
        (ArchiveKind::Core(ArchiveFormat::Tar), "TAR"),
        (ArchiveKind::Core(ArchiveFormat::Gzip), "gzip"),
        (ArchiveKind::Core(ArchiveFormat::Xz), "xz"),
        (ArchiveKind::Core(ArchiveFormat::Bzip2), "bzip2"),
        (ArchiveKind::Core(ArchiveFormat::Zstd), "zstd"),
        (ArchiveKind::Core(ArchiveFormat::Ar), "Stored"),
        (ArchiveKind::Core(ArchiveFormat::Cpio), "Stored"),
        (ArchiveKind::Core(ArchiveFormat::Iso), "Stored"),
    ] {
        let mut entry = forged_entry(0, "a.txt", 2);
        entry.method = method.into();
        let mut doc = doc17(vec![entry]);
        doc.format = format;
        assert!(
            doc.convert_plan(None).is_ready(),
            "real {format:?} method {method:?} convert-blocked: {:?}",
            doc.convert_plan(None).problems
        );
    }
}

#[test]
fn proof17_agent_catalog_convert_extract_shape_blocked() {
    // Split fragments, file-is-parent, backslash names, and
    // folder-shaped files refuse the whole-archive verbs;
    // the catalog must not call convert/extract allowed.
    let mut split = forged_entry(0, "a.txt", 2);
    split.split = true;
    let cases: Vec<Vec<EntryView>> = vec![
        vec![split],
        vec![forged_entry(0, "a", 2), forged_entry(1, "a/b.txt", 2)],
        vec![forged_entry(0, "dir\\a.txt", 2)],
        vec![{
            let mut e = forged_entry(0, "a.txt/", 2);
            e.is_dir = false;
            e
        }],
    ];
    for entries in cases {
        let api = agent17(doc17(entries));
        assert!(
            !action_allowed(&api, "convert"),
            "catalog convert allowed on refused shape: {:?}",
            api.actions()
        );
        assert!(
            !action_allowed(&api, "extract"),
            "catalog extract allowed on refused shape: {:?}",
            api.actions()
        );
    }
}

#[test]
fn proof17_agent_catalog_root_and_duplicate_dirs_allowed() {
    // Payload-root and duplicate directory entries dedupe in
    // the verbs; the catalog must not false-block them.
    let mut root = forged_entry(0, "./", 0);
    root.is_dir = true;
    root.packed_size = None;
    let mut dup = forged_entry(1, "docs/", 0);
    dup.is_dir = true;
    dup.packed_size = None;
    let mut dup2 = forged_entry(2, "docs/", 0);
    dup2.is_dir = true;
    dup2.packed_size = None;
    let api = agent17(doc17(vec![
        root,
        dup,
        dup2,
        forged_entry(3, "docs/a.txt", 2),
    ]));
    assert!(
        action_allowed(&api, "convert"),
        "catalog convert false-blocked root/duplicate dirs: {:?}",
        api.actions()
    );
    assert!(
        action_allowed(&api, "extract"),
        "catalog extract false-blocked root/duplicate dirs: {:?}",
        api.actions()
    );
}

#[test]
fn proof17_agent_catalog_aggregate_budget_blocked() {
    // Whole-archive budget shapes the verbs refuse: extreme
    // ratio and totals past the extraction/convert caps.
    let mut bomb = forged_entry(0, "bomb.bin", 64 * 1024 * 1024);
    bomb.packed_size = Some(100);
    let huge = forged_entry(0, "huge.bin", MAX_CREATE_BYTES + 1);
    for entry in [bomb, huge] {
        let api = agent17(doc17(vec![entry]));
        assert!(
            !action_allowed(&api, "convert"),
            "catalog convert allowed over budget: {:?}",
            api.actions()
        );
        assert!(
            !action_allowed(&api, "extract"),
            "catalog extract allowed over budget: {:?}",
            api.actions()
        );
    }
}

#[test]
fn proof17_agent_read_preview_verb_gates() {
    // The read/preview verbs must agree with the catalog:
    // refused-kind, split-fragment, and unknown-encryption
    // entries are not disclosed however the listing fields
    // were forged onto readable bytes.
    for mutate in [
        (|e: &mut EntryView| e.link_target = Some("../etc".into())) as fn(&mut EntryView),
        |e: &mut EntryView| e.special = Some("fifo"),
        |e: &mut EntryView| e.split = true,
        |e: &mut EntryView| e.encryption = Encryption::Unknown("forged"),
        |e: &mut EntryView| e.encryption = Encryption::Yes,
    ] {
        let mut doc = doc17(vec![forged_entry(0, "a.txt", 2)]);
        mutate(&mut doc.entries[0]);
        let mut api = agent17(doc);
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read disclosed a gated entry"
        );
        assert!(
            api.preview(0, 16, 0).is_err(),
            "agent preview disclosed a gated entry"
        );
    }
}

#[test]
fn proof17_agent_sensitive_unicode_spellings() {
    // NBSP padding and a fullwidth dot do not launder a
    // credential name past the agent read gate.
    for name in [
        "\u{00a0}.env",
        ".env\u{00a0}",
        "\u{ff0e}env",
        "x/\u{00a0}.env",
    ] {
        let mut doc = doc17(vec![forged_entry(0, name, 2)]);
        doc.entries[0].name = name.into();
        let mut api = agent17(doc);
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read disclosed sensitive spelling {name:?}"
        );
        assert!(
            !action_allowed(&api, "read_entry"),
            "catalog read allowed sensitive spelling {name:?}"
        );
    }
}

#[test]
fn proof17_link_fields_without_is_link_everywhere() {
    // Health, listing summary, destination audit, and edit
    // plan judge a stored link kind/target as a link even
    // when is_link itself is forged false.
    let mut entry = forged_entry(0, "link", 2);
    entry.link_kind = Some("symlink");
    entry.link_target = Some("../etc/passwd".into());
    let health = analyze_listing(std::slice::from_ref(&entry));
    assert_eq!(health.links, 1, "health missed link fields: {health:?}");
    assert_eq!(health.escaping_links.len(), 1);
    assert!(!health.is_clean());
    let doc = doc17(vec![entry.clone(), forged_entry(1, "a.txt", 2)]);
    let summary = doc.listing_summary();
    assert!(
        summary.contains("1 link"),
        "listing summary hid link fields: {summary}"
    );
    let dest = crate::strict::audit_destinations(std::slice::from_ref(&entry));
    assert!(
        any_non_info(&dest.findings) && !dest.is_shape_clean(),
        "destination audit clean beside link fields: {dest:?}"
    );
    assert!(
        !doc.edit_plan(&[EditOp::Rename {
            index: 0,
            new_name: "renamed".into(),
        }])
        .is_ready(),
        "edit plan carried a link-fields entry ready"
    );
}

#[test]
fn proof17_health_nested_archive_extensions() {
    for name in [
        "inner.tar.lz4",
        "inner.zstd",
        "inner.tar.zstd",
        "inner.lzma",
        "inner.ear",
    ] {
        let health = analyze_listing(&[forged_entry(0, name, 2)]);
        assert_eq!(
            health.nested_archives.len(),
            1,
            "{name} not counted nested: {health:?}"
        );
        assert!(!health.is_clean(), "{name} health clean");
    }
}

// ------------------------------------------------------------ strict

#[test]
fn proof17_ar_gnu_sym64_symbol_order() {
    // GNU/SYM64 indexes are sorted for binary-search linkers;
    // an unsorted table splits readers on whether a symbol
    // exists at all.
    for (table_name, wide) in [("/", false), ("/SYM64/", true)] {
        let member_at = 8 + 60 + 24; // header + table body below
        let mut body = Vec::new();
        if wide {
            body.extend_from_slice(&2u64.to_be_bytes());
            body.extend_from_slice(&(member_at as u64).to_be_bytes());
            body.extend_from_slice(&(member_at as u64).to_be_bytes());
        } else {
            body.extend_from_slice(&2u32.to_be_bytes());
            body.extend_from_slice(&(member_at as u32).to_be_bytes());
            body.extend_from_slice(&(member_at as u32).to_be_bytes());
        }
        body.extend_from_slice(b"zeta\0alpha\0");
        // Pad the table body to the 24 bytes member_at assumed
        // is wrong for SYM64; rebuild with the real extent.
        let table = ar_member17(table_name, 0, &body);
        let real_at = 8 + table.len();
        let mut body = Vec::new();
        if wide {
            body.extend_from_slice(&2u64.to_be_bytes());
            body.extend_from_slice(&(real_at as u64).to_be_bytes());
            body.extend_from_slice(&(real_at as u64).to_be_bytes());
        } else {
            body.extend_from_slice(&2u32.to_be_bytes());
            body.extend_from_slice(&(real_at as u32).to_be_bytes());
            body.extend_from_slice(&(real_at as u32).to_be_bytes());
        }
        body.extend_from_slice(b"zeta\0alpha\0");
        let mut data = b"!<arch>\n".to_vec();
        data.extend_from_slice(&ar_member17(table_name, 0, &body));
        data.extend_from_slice(&ar_member17("a.o/", 0o100644, b"hi"));
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "unsorted {table_name} symbol table audited clean"
        );
    }
}

#[test]
fn proof17_ar_bsd_unreferenced_symbol_strings() {
    // BSD table: one ranlib entry referencing "alpha", but
    // the string table also carries an unreferenced symbol.
    let member_body_len = 4 + 8 + 4 + 13;
    let member_at = 8 + 60 + member_body_len + (member_body_len % 2);
    let mut body = Vec::new();
    body.extend_from_slice(&8u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // string offset
    body.extend_from_slice(&(member_at as u32).to_le_bytes());
    body.extend_from_slice(&13u32.to_le_bytes()); // string table size
    body.extend_from_slice(b"alpha\0orphan\0");
    assert_eq!(body.len(), member_body_len);
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(&ar_member17("__.SYMDEF", 0o100644, &body));
    data.extend_from_slice(&ar_member17("a.o/", 0o100644, b"hi"));
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "BSD table with unreferenced symbol audited clean"
    );
}

#[test]
fn proof17_ar_table_header_identity_fields() {
    // GNU symbol/long-name tables carry zero identity fields;
    // a table claiming an owner/mode/mtime is forged index
    // metadata readers split on.
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes());
    let mut data = b"!<arch>\n".to_vec();
    let mut table = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        "/",
        1_700_000_000u64,
        1000,
        1000,
        0o100644,
        body.len()
    )
    .into_bytes();
    table.extend_from_slice(&body);
    data.extend_from_slice(&table);
    data.extend_from_slice(&ar_member17("a.o/", 0o100644, b"hi"));
    assert!(
        any_non_info(&audit_ar(&data).findings),
        "symbol table with identity fields audited clean"
    );
}

#[test]
fn proof17_zip_7875_owner_range_and_security_extras() {
    // 0x7875 ids past the 16-bit owner range truncate in
    // historical readers, as ar/cpio ids already judge.
    let uid_gid = extra17(0x7875, &[1, 3, 0x40, 0xe2, 0x01, 1, 0]);
    let data = build_zip17(&Zip17 {
        local_extra: uid_gid.clone(),
        central_extra: uid_gid,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "0x7875 uid past 16-bit range audited clean"
    );
    // Certificate/encryption-policy extras are security
    // claims directory readers split on honouring.
    for tag in [0x0014u16, 0x0015, 0x0016, 0x0019, 0x0021, 0x0022, 0x0023] {
        let extra = extra17(tag, &[1, 2, 3, 4]);
        let data = build_zip17(&Zip17 {
            local_extra: extra.clone(),
            central_extra: extra,
            ..Default::default()
        });
        assert!(
            any_non_info(&audit_zip(&data).findings),
            "security extra {tag:#06x} audited clean"
        );
    }
}

#[test]
fn proof17_zip_ut_empty_claim() {
    // A UT extra claiming no timestamps at all is an empty
    // metadata claim readers split on.
    let ut = extra17(0x5455, &[0]);
    let data = build_zip17(&Zip17 {
        local_extra: ut.clone(),
        central_extra: ut,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "UT extra claiming no times audited clean"
    );
}

#[test]
fn proof17_tar_pax_uid_gid_range_and_comment_tab() {
    for records in [
        vec![("uid", "100000")],
        vec![("gid", "65535")],
        vec![("comment", "bad\tcomment")],
        vec![("SCHILY.ino", "12345")],
        vec![("SCHILY.nlink", "7")],
    ] {
        let pax = pax_body17(&records);
        let data = tar17(vec![
            tar_block17(b"pax", b'x', pax.len(), &pax),
            tar_block17(b"a.txt", b'0', 2, b"hi"),
        ]);
        assert!(
            any_non_info(&audit_tar(&data).findings),
            "pax {records:?} audited clean"
        );
    }
}

#[test]
fn proof17_cpio_newc_owner_dev_ranges() {
    for mutate in [
        (|f: &mut [u32; 13]| f[2] = 100_000) as fn(&mut [u32; 13]),
        |f: &mut [u32; 13]| f[3] = 65_535,
        |f: &mut [u32; 13]| f[7] = 0x00ff_ffff,
        |f: &mut [u32; 13]| f[8] = 0x00ff_ffff,
        |f: &mut [u32; 13]| {
            f[1] = 0o020644;
            f[9] = 0x00ff_ffff;
        },
        |f: &mut [u32; 13]| {
            f[1] = 0o060644;
            f[10] = 0x00ff_ffff;
        },
    ] {
        let data = cpio_newc17(&mutate);
        assert!(
            any_non_info(&audit_cpio(&data).findings),
            "cpio identity field out of range audited clean"
        );
    }
}

#[test]
fn proof17_cpio_odc_dev_rdev_ranges() {
    // odc dev/rdev are old dev_t values (8-bit major/minor);
    // wider values truncate in historical readers.
    let entry = |name: &str, mode: u32, dev: u32, rdev: u32, data: &[u8]| {
        let mut out = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            dev,
            1,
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
    };
    for (mode, dev, rdev) in [(0o100644, 0o777777, 0), (0o020644, 0, 0o777777)] {
        let mut data = entry("a.txt", mode, dev, rdev, b"hi");
        data.extend_from_slice(&entry("TRAILER!!!", 0, 0, 0, b""));
        assert!(
            any_non_info(&audit_cpio(&data).findings),
            "odc dev/rdev out of range audited clean"
        );
    }
}

// ------------------------------------------------------------ misc

#[test]
fn proof17_prefs_unknown_case_variant_duplicate() {
    let prefs = parse_archive_prefs("Future=1\nfuture=2\n");
    assert!(
        prefs.load_failed,
        "case-variant duplicate unknown prefs keys loaded: {prefs:?}"
    );
    let forged = ArchivePrefs {
        unknown_lines: vec!["Future=1".into(), "future=2".into()],
        ..Default::default()
    };
    let text = serialize_archive_prefs(&forged);
    assert!(
        !text.contains("future=2"),
        "serializer emitted case-variant duplicate unknown key: {text:?}"
    );
    assert!(!parse_archive_prefs(&text).load_failed);
}

#[test]
fn proof17_locale_separator_runs() {
    for text in [
        "fr@a--b",
        "fr@a__b",
        "fr@a-_b",
        "fr_FR.UTF--8",
        "fr_FR.UTF-8--x",
    ] {
        assert_eq!(
            crate::i18n::Locale::parse(text),
            None,
            "locale {text:?} with separator run parsed"
        );
    }
    assert_eq!(
        crate::i18n::Locale::parse("fr_FR.UTF-8@euro"),
        Some(crate::i18n::Locale::Fr)
    );
}

#[test]
fn proof17_query_kind_dir_and_ext_invisible() {
    // type:dir names plain directories, not link/special
    // entries wearing a directory shape.
    let mut link_dir = forged_entry(0, "link/", 0);
    link_dir.is_link = true;
    link_dir.link_kind = Some("symlink");
    assert!(
        !entry_matches_query(&link_dir, "type:dir"),
        "type:dir matched a link directory"
    );
    assert!(entry_matches_query(&link_dir, "type:link"));
    let mut special_dir = forged_entry(0, "dev/", 0);
    special_dir.special = Some("fifo");
    assert!(
        !entry_matches_query(&special_dir, "type:dir"),
        "type:dir matched a special directory"
    );
    // ext: with invisible-format characters is a malformed
    // key token: literal text, not an extension match.
    let entry = forged_entry(0, "a.txt\u{200b}", 2);
    assert!(
        !entry_matches_query(&entry, "ext:txt\u{200b}"),
        "ext: invisible suffix matched as extension"
    );
    let plain = forged_entry(0, "a.txt", 2);
    assert!(entry_matches_query(&plain, "ext:txt"));
}

#[test]
fn proof17_forged_audits_consistency() {
    use crate::strict::{CreateAudit, DeclaredTotals, DestinationAudit, StrictAudit};
    // Destination totals describing no listing: bytes with
    // no files, packed bytes with nothing unpacked.
    let dest = DestinationAudit {
        totals: DeclaredTotals {
            entries: 1,
            files: 0,
            directories: 1,
            total_unpacked: Some(5),
            total_packed_known: Some(5),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(!dest.is_shape_clean(), "forged destination totals clean");
    // Create audit: folder-only with bytes is forged.
    let create = CreateAudit {
        files: 0,
        directories: 1,
        total_bytes: Some(5),
        ..Default::default()
    };
    assert!(!create.is_ready(), "forged create audit ready");
    // Strict audit: examined past the walk cap with no
    // findings, and an invented kind, must not summarize
    // as a clean examined structure.
    for audit in [
        StrictAudit {
            kind: "ZIP",
            entries_examined: Some(crate::strict::MAX_AUDIT_ENTRIES + 1),
            ..Default::default()
        },
        StrictAudit {
            kind: "verified safe",
            entries_examined: Some(1),
            ..Default::default()
        },
    ] {
        let summary = audit.summary();
        assert!(
            summary.contains("inconsistent"),
            "forged strict audit summarized clean: {summary}"
        );
    }
}

#[test]
fn proof17_integrity_forged_report_not_clean() {
    // Results past the listing cap, or naming no entry, did
    // not come from a real integrity walk.
    let over_cap = IntegrityReport {
        results: (0..=MAX_LISTED_ENTRIES)
            .map(|i| (format!("f{i}.txt"), EntryStatus::Ok))
            .collect(),
    };
    assert!(!over_cap.is_clean(), "over-cap integrity report clean");
    assert!(
        over_cap.summary().contains("inconsistent"),
        "over-cap integrity summary plain: {}",
        over_cap.summary()
    );
    let blank = IntegrityReport {
        results: vec![(String::new(), EntryStatus::Ok)],
    };
    assert!(!blank.is_clean(), "blank-name integrity report clean");
    let honest = IntegrityReport {
        results: vec![("a.txt".into(), EntryStatus::Ok)],
    };
    assert!(honest.is_clean());
}
