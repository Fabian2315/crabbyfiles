//! Proof/depth round 16: hostile/false-ready shapes rounds
//! 1-15 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-16 commit/report.

use super::*;
use crate::strict::{audit_ar, audit_cpio, audit_gzip, audit_tar, audit_zip};

fn item16(name: &str, data: &[u8]) -> CreateItem {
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
fn doc16(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item16("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra16(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Clone)]
struct Zip16 {
    name: String,
    method: u16,
    flags: u16,
    local_method: Option<u16>,
    local_flags: Option<u16>,
    payload: Vec<u8>,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    /// Complete local entry smuggled between CD end and EOCD.
    post_cd: Vec<u8>,
}
impl Default for Zip16 {
    fn default() -> Self {
        Self {
            name: "a.txt".into(),
            method: 0,
            flags: 0,
            local_method: None,
            local_flags: None,
            payload: b"hi".to_vec(),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            post_cd: Vec::new(),
        }
    }
}
fn build_zip16(z: &Zip16) -> Vec<u8> {
    let crc = crate::strict::crc32(&z.payload);
    let size = z.payload.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&z.local_flags.unwrap_or(z.flags).to_le_bytes());
    out.extend_from_slice(&z.local_method.unwrap_or(z.method).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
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
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(z.central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(z.name.as_bytes());
    out.extend_from_slice(&z.central_extra);
    let cd_len = out.len() as u32 - cd_at;
    out.extend_from_slice(&z.post_cd);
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
fn local_entry16(name: &str, payload: &[u8]) -> Vec<u8> {
    let crc = crate::strict::crc32(payload);
    let size = payload.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn tar_block16(name: &[u8], typeflag: u8, data: &[u8]) -> Vec<u8> {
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
fn tar16(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn stored_deflate16(data: &[u8]) -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    out.extend_from_slice(data);
    out
}
fn gzip16(flags: u8, extra: &[u8], mtime: u32, xfl: u8, os: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags];
    out.extend_from_slice(&mtime.to_le_bytes());
    out.extend_from_slice(&[xfl, os]);
    if flags & 0x04 != 0 {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    out.extend_from_slice(&stored_deflate16(body));
    out.extend_from_slice(&crate::strict::crc32(body).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out
}
fn ar_member16(uid: u64, gid: u64, data: &[u8]) -> Vec<u8> {
    let mut header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        "a.o/",
        1_700_000_000u64,
        uid,
        gid,
        0o100644,
        data.len()
    )
    .into_bytes();
    header.extend_from_slice(data);
    if data.len() % 2 == 1 {
        header.push(b'\n');
    }
    header
}
fn cpio_newc16(mutate: &dyn Fn(&mut [u32; 13])) -> Vec<u8> {
    // ino,mode,uid,gid,nlink,mtime,size,devmaj,devmin,rdevmaj,rdevmin,namesize,check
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
fn cpio_odc16(uid: u32, gid: u32) -> Vec<u8> {
    let entry = |name: &str, mode: u32, uid: u32, gid: u32, data: &[u8]| {
        let mut out = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0,
            1,
            mode,
            uid,
            gid,
            1,
            0,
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
    let mut out = entry("a.txt", 0o100644, uid, gid, b"hi");
    out.extend_from_slice(&entry("TRAILER!!!", 0, 0, 0, b""));
    out
}
fn agent16(doc: ArchiveDoc) -> crate::agent::AgentApi {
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

// ------------------------------------------------------------ probe

#[test]
fn proof16_probe_gzip_forged_summary_parity() {
    use crate::probe::{ArchiveProbe, GzipProbe};
    let base = GzipProbe {
        mtime_unix: 0,
        original_name: None,
        comment: None,
        has_extra_field: false,
        header_crc_present: false,
        os_byte: 255,
        name_encoding_unknown: false,
        comment_encoding_unknown: false,
    };
    let honest = ArchiveProbe {
        gzip: Some(GzipProbe {
            original_name: Some("a.txt".into()),
            comment: Some("note".into()),
            ..base.clone()
        }),
        ..Default::default()
    };
    assert_eq!(honest.notable_summary(), "", "honest gzip probe flagged");
    for gzip in [
        GzipProbe {
            comment: Some(String::new()),
            ..base.clone()
        },
        GzipProbe {
            comment: Some("bad\u{1b}[31m".into()),
            ..base.clone()
        },
        GzipProbe {
            comment_encoding_unknown: true,
            ..base.clone()
        },
        GzipProbe {
            original_name: Some("dir/CON.txt".into()),
            ..base.clone()
        },
        GzipProbe {
            original_name: Some("a.txt".into()),
            name_encoding_unknown: true,
            ..base.clone()
        },
    ] {
        let probe = ArchiveProbe {
            gzip: Some(gzip),
            ..Default::default()
        };
        assert_ne!(
            probe.notable_summary(),
            "",
            "forged gzip probe summarized clean: {:?}",
            probe.gzip
        );
    }
}

#[test]
fn proof16_probe_tar_forged_impossible_counts() {
    use crate::probe::{ArchiveProbe, TarProbe, TarVariant};
    let forged = ArchiveProbe {
        tar: Some(TarProbe {
            variant: TarVariant::V7,
            headers_scanned: 1,
            bad_checksums: 0,
            pax_headers: 0,
            gnu_longnames: 999,
            sparse_entries: 999,
            truncated: false,
            scan_capped: false,
            trailing_nonzero_bytes: 0,
            malformed_pax_headers: 999,
            missing_end_marker: false,
            short_end_marker: false,
            dangling_overrides: 999,
            bad_magic_headers: 999,
            hostile_entries: 0,
        }),
        ..Default::default()
    };
    let summary = forged.notable_summary();
    assert!(
        summary.contains("inconsistent") && !summary.contains("999"),
        "forged tar probe quoted impossible counts: {summary}"
    );
    // Pax variant with no pax headers is impossible too.
    let mut tar = forged.tar.clone().unwrap();
    tar.variant = TarVariant::Pax;
    tar.gnu_longnames = 0;
    tar.sparse_entries = 0;
    tar.malformed_pax_headers = 0;
    tar.dangling_overrides = 0;
    tar.bad_magic_headers = 0;
    let probe = ArchiveProbe {
        tar: Some(tar),
        ..Default::default()
    };
    assert!(
        probe.notable_summary().contains("inconsistent"),
        "pax variant with zero pax headers clean: {}",
        probe.notable_summary()
    );
}

#[test]
fn proof16_probe_zip_forged_disk_strong_aes() {
    use crate::probe::{ArchiveProbe, ZipProbe};
    let base = ZipProbe {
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
    for zip in [
        ZipProbe {
            disk_number: 2,
            ..base.clone()
        },
        ZipProbe {
            strong_encryption: true,
            ..base.clone()
        },
        ZipProbe {
            aes_entries: None,
            encrypted_entries: Some(1),
            ..base.clone()
        },
        ZipProbe {
            entries_total: 200_000,
            ..base.clone()
        },
        ZipProbe {
            central_dir_size: 0,
            ..base.clone()
        },
    ] {
        let probe = ArchiveProbe {
            zip: Some(zip),
            ..Default::default()
        };
        let summary = probe.notable_summary();
        assert!(
            summary.contains("inconsistent")
                || summary.contains("multi-disk")
                || summary.contains("encryption unknown"),
            "forged zip probe summarized clean: {summary} ({:?})",
            probe.zip
        );
    }
}

#[test]
fn proof16_split_archive_exts_and_forged_index() {
    for name in [
        "a.jar.001",
        "a.apk.002",
        "a.epub.001",
        "a.txz.001",
        "a.tbz2.001",
        "a.war.001",
    ] {
        assert!(
            crate::probe::detect_split_volume(name).is_some(),
            "{name} not detected as split volume"
        );
    }
    // Empty bases are not split sets in any scheme.
    for name in [".zip.001", ".z01", ".r00"] {
        assert!(
            crate::probe::detect_split_volume(name).is_none(),
            "{name} detected with an empty base"
        );
    }
    let forged = crate::probe::ArchiveProbe {
        split: Some(crate::probe::SplitVolume {
            scheme: "numeric (.001)",
            index: Some(0),
            is_first: true,
            base_name: String::new(),
        }),
        ..Default::default()
    };
    assert!(
        forged.notable_summary().contains("inconsistent"),
        "forged split volume summarized plainly: {}",
        forged.notable_summary()
    );
}

#[test]
fn proof16_probe_thin_ar_and_ar_zip_ambiguity() {
    let forged = crate::probe::ArchiveProbe {
        container: Some("thin ar (external members)"),
        ..Default::default()
    };
    assert!(
        forged.needs_other_volumes(),
        "thin ar needs no other files per probe"
    );
    // ar magic plus an empty EOCD: two formats claim it.
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(b"PK\x05\x06");
    data.extend_from_slice(&[0u8; 18]);
    // EOCD cd_offset must point at 8 for a walkable empty dir;
    // patch it (offset field at EOCD+16).
    data[8 + 16..8 + 20].copy_from_slice(&8u32.to_le_bytes());
    let probe = crate::probe::probe_archive("x.a", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("ambiguous") || w.contains("both")),
        "ar+ZIP polyglot probed without ambiguity warning: {probe:?}"
    );
}

#[test]
fn proof16_probe_zip_local_encrypted_central_plain() {
    for z in [
        Zip16 {
            local_flags: Some(0x0001),
            ..Default::default()
        },
        Zip16 {
            local_method: Some(99),
            ..Default::default()
        },
        Zip16 {
            local_extra: extra16(0x0017, &[2, 0, 0, 0, 1, 0, 0, 0]),
            ..Default::default()
        },
    ] {
        let data = build_zip16(&z);
        let probe = crate::probe::probe_zip(&data).expect("zip probes");
        assert_ne!(
            probe.encrypted_entries,
            Some(0),
            "local-only encryption claim probed plain: {probe:?}"
        );
    }
}

#[test]
fn proof16_probe_zip_extra_tiling_and_aes_extra() {
    // Central extra whose first subfield overshoots, hiding
    // a strong-encryption extra behind it.
    let mut central = Vec::new();
    central.extend_from_slice(&0x1234u16.to_le_bytes());
    central.extend_from_slice(&100u16.to_le_bytes());
    central.extend_from_slice(&extra16(0x0017, &[2, 0, 0, 0, 1, 0, 0, 0]));
    let data = build_zip16(&Zip16 {
        central_extra: central,
        ..Default::default()
    });
    let probe = crate::probe::probe_zip(&data).expect("zip probes");
    assert_ne!(
        probe.encrypted_entries,
        Some(0),
        "overshooting central extra probed plain: {probe:?}"
    );
    // Method 0 carrying a WinZip AES extra.
    let aes = extra16(0x9901, &[2, 0, b'A', b'E', 3, 8, 0]);
    let data = build_zip16(&Zip16 {
        central_extra: aes.clone(),
        local_extra: aes,
        ..Default::default()
    });
    let probe = crate::probe::probe_zip(&data).expect("zip probes");
    assert_ne!(
        probe.encrypted_entries,
        Some(0),
        "AES extra on stored entry probed plain: {probe:?}"
    );
    // Method 99 with no AES extra at all.
    let data = build_zip16(&Zip16 {
        method: 99,
        flags: 0x0001,
        ..Default::default()
    });
    let probe = crate::probe::probe_archive("x.zip", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("AES") && (w.contains("missing") || w.contains("malformed"))),
        "method 99 without AES extra probed as ordinary AES: {probe:?}"
    );
}

#[test]
fn proof16_probe_zip_smuggled_post_cd() {
    let data = build_zip16(&Zip16 {
        post_cd: local_entry16("evil.txt", b"payload"),
        ..Default::default()
    });
    let probe = crate::probe::probe_archive("x.zip", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("unreferenced local")),
        "post-CD smuggled local entry probed clean: {probe:?}"
    );
}

#[test]
fn proof16_probe_tar_gnu_longname_hostile() {
    let data = tar16(vec![
        tar_block16(b"././@LongLink", b'L', b"../../evil.txt\0"),
        tar_block16(b"a.txt", b'0', b"hi"),
    ]);
    let probe = crate::probe::probe_archive("x.tar", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("longname") || w.contains("longlink") || w.contains("GNU")),
        "hostile GNU longname probed clean: {probe:?}"
    );
    assert!(
        probe.notable_summary().contains("GNU") || probe.notable_summary().contains("longname"),
        "GNU longname summary plain: {}",
        probe.notable_summary()
    );
}

#[test]
fn proof16_probe_gzip_header_fields_warned() {
    for data in [
        gzip16(0, &[], u32::MAX, 0, 255, b"hi"),
        gzip16(0, &[], 0, 99, 255, b"hi"),
        gzip16(0, &[], 0, 0, 42, b"hi"),
        gzip16(0x04, &[], 0, 0, 255, b"hi"),
    ] {
        let probe = crate::probe::probe_archive("x.gz", &data);
        assert!(
            !probe.warnings.is_empty(),
            "gzip header field shape probed warning-free: {probe:?}"
        );
    }
    let honest = gzip16(0, &[], 1_700_000_000, 0, 3, b"hi");
    let probe = crate::probe::probe_archive("x.gz", &honest);
    assert!(
        probe.warnings.is_empty(),
        "honest gzip probed with warnings: {probe:?}"
    );
}

#[test]
fn proof16_probe_container_truncated_cab_ar() {
    for (name, data) in [
        ("x.cab", b"MSCF".to_vec()),
        ("x.a", b"!<arch>\npartial-member".to_vec()),
    ] {
        let probe = crate::probe::probe_archive(name, &data);
        assert!(
            !probe.warnings.is_empty(),
            "{name} truncated container probed warning-free: {probe:?}"
        );
    }
}

#[test]
fn proof16_probe_tar_short_magic_and_empty_name() {
    let mut short = vec![0u8; 300];
    short[257..263].copy_from_slice(b"ustar\0");
    let probe = crate::probe::probe_archive("x.tar", &short);
    assert!(
        !probe.warnings.is_empty(),
        "short tar-magic file probed warning-free: {probe:?}"
    );
    let data = tar16(vec![tar_block16(b"", b'0', b"")]);
    let probe = crate::probe::probe_archive("x.tar", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("empty")),
        "empty-name tar header probed clean: {probe:?}"
    );
}

// ------------------------------------------------------------ strict

#[test]
fn proof16_ar_uid_gid_sentinel_range() {
    for (uid, gid) in [(65_535u64, 0u64), (0, 999_999)] {
        let mut data = b"!<arch>\n".to_vec();
        data.extend_from_slice(&ar_member16(uid, gid, b"hi"));
        assert!(
            any_non_info(&audit_ar(&data).findings),
            "ar uid/gid {uid}/{gid} audited clean: {:?}",
            audit_ar(&data).findings
        );
    }
}

#[test]
fn proof16_cpio_newc_mtime_mode_range() {
    let data = cpio_newc16(&|f| f[5] = u32::MAX);
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "newc mtime u32::MAX audited clean: {:?}",
        audit_cpio(&data).findings
    );
    let data = cpio_newc16(&|f| f[1] = 0xffff);
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "newc mode past st_mode audited clean: {:?}",
        audit_cpio(&data).findings
    );
    let data = cpio_newc16(&|f| f[0] = u32::MAX);
    assert!(
        any_non_info(&audit_cpio(&data).findings),
        "newc ino -1 sentinel audited clean: {:?}",
        audit_cpio(&data).findings
    );
}

#[test]
fn proof16_cpio_odc_uid_gid_range() {
    for (uid, gid) in [(65_535u32, 0u32), (0, 65_536)] {
        let data = cpio_odc16(uid, gid);
        assert!(
            any_non_info(&audit_cpio(&data).findings),
            "odc uid/gid {uid}/{gid} audited clean: {:?}",
            audit_cpio(&data).findings
        );
    }
}

#[test]
fn proof16_zip_singleton_central_only_local_only() {
    // 0x7875 uid/gid only in the central header.
    let unix_ids = extra16(0x7875, &[1, 2, 0xe8, 0x03, 2, 0xe8, 0x03]);
    let data = build_zip16(&Zip16 {
        central_extra: unix_ids,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "central-only 0x7875 audited clean: {:?}",
        audit_zip(&data).findings
    );
    // NTFS timestamps only in the local header.
    let mut ntfs_body = vec![0u8; 4];
    ntfs_body.extend_from_slice(&1u16.to_le_bytes());
    ntfs_body.extend_from_slice(&24u16.to_le_bytes());
    ntfs_body.extend_from_slice(&[0u8; 24]);
    let data = build_zip16(&Zip16 {
        local_extra: extra16(0x000a, &ntfs_body),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "local-only NTFS extra audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Old Unix uid/gid only centrally.
    let data = build_zip16(&Zip16 {
        central_extra: extra16(0x7855, &[0xe8, 0x03, 0xe8, 0x03]),
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "central-only 0x7855 audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof16_zip_ut_unix_time_range() {
    let mut ut_body = vec![1u8];
    ut_body.extend_from_slice(&u32::MAX.to_le_bytes());
    let ut = extra16(0x5455, &ut_body);
    let data = build_zip16(&Zip16 {
        local_extra: ut.clone(),
        central_extra: ut,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "UT mtime u32::MAX audited clean: {:?}",
        audit_zip(&data).findings
    );
    let mut unix_body = Vec::new();
    unix_body.extend_from_slice(&u32::MAX.to_le_bytes());
    unix_body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    let unix = extra16(0x000d, &unix_body);
    let data = build_zip16(&Zip16 {
        local_extra: unix.clone(),
        central_extra: unix,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "0x000d atime u32::MAX audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof16_zip_7875_uid_wider_than_u32_zero_size() {
    // 5-byte uid 0x1_0000_0000: past the u32 owner field.
    let wide = extra16(0x7875, &[1, 5, 0, 0, 0, 0, 1, 2, 0xe8, 0x03]);
    let data = build_zip16(&Zip16 {
        local_extra: wide.clone(),
        central_extra: wide,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "0x7875 uid past u32 audited clean: {:?}",
        audit_zip(&data).findings
    );
    // Zero-size uid encoding.
    let zero = extra16(0x7875, &[1, 0, 2, 0xe8, 0x03]);
    let data = build_zip16(&Zip16 {
        local_extra: zero.clone(),
        central_extra: zero,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "0x7875 zero-size uid audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof16_zip_asi_sizdev_and_ntfs_epoch_times() {
    // ASi regular file carrying a device number.
    let mut rest = Vec::new();
    rest.extend_from_slice(&0o100644u16.to_be_bytes());
    rest.extend_from_slice(&0x0001_0203u32.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    rest.extend_from_slice(&1000u16.to_be_bytes());
    let mut body = crate::strict::crc32(&rest).to_be_bytes().to_vec();
    body.extend_from_slice(&rest);
    let asi = extra16(0x756e, &body);
    let data = build_zip16(&Zip16 {
        local_extra: asi.clone(),
        central_extra: asi,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "ASi sizdev on regular file audited clean: {:?}",
        audit_zip(&data).findings
    );
    // NTFS FILETIMEs at the 1601 epoch (non-zero but
    // pre-Unix-epoch): readers clamp/wrap them to unset
    // or a negative time. (All-zero is the established
    // unset spelling and stays clean.)
    let mut ntfs_body = vec![0u8; 4];
    ntfs_body.extend_from_slice(&1u16.to_le_bytes());
    ntfs_body.extend_from_slice(&24u16.to_le_bytes());
    for _ in 0..3 {
        ntfs_body.extend_from_slice(&1u64.to_le_bytes());
    }
    let ntfs = extra16(0x000a, &ntfs_body);
    let data = build_zip16(&Zip16 {
        local_extra: ntfs.clone(),
        central_extra: ntfs,
        ..Default::default()
    });
    assert!(
        any_non_info(&audit_zip(&data).findings),
        "NTFS epoch FILETIMEs audited clean: {:?}",
        audit_zip(&data).findings
    );
}

#[test]
fn proof16_tar_pax_devmajor_range_and_uname_control() {
    let pax = |records: &[(&str, &str)]| {
        let mut body = Vec::new();
        for (key, value) in records {
            let mut len = key.len() + value.len() + 3;
            loop {
                let text = format!("{len} {key}={value}\n");
                if text.len() == len {
                    body.extend_from_slice(text.as_bytes());
                    break;
                }
                len = text.len();
            }
        }
        tar16(vec![
            tar_block16(b"pax", b'x', &body),
            tar_block16(b"a.txt", b'0', b"hi"),
        ])
    };
    let data = pax(&[("SCHILY.devmajor", "4294967295")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax devmajor u32::MAX audited clean: {:?}",
        audit_tar(&data).findings
    );
    let data = pax(&[("uname", "root\u{1b}[31m")]);
    assert!(
        any_non_info(&audit_tar(&data).findings),
        "pax uname with escape audited clean: {:?}",
        audit_tar(&data).findings
    );
}

#[test]
fn proof16_gzip_strict_tab_in_name_comment() {
    // Tab was exempted from the control-byte check: a
    // stored name/comment carrying tab repaints columns
    // on every surface that shows it verbatim.
    for (flags, field) in [
        (0x08u8, b"a\tb.txt\0".as_slice()),
        (0x10, b"note\tforged\0"),
    ] {
        let mut data = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];
        data.extend_from_slice(field);
        data.extend_from_slice(&stored_deflate16(b"hi"));
        data.extend_from_slice(&crate::strict::crc32(b"hi").to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        assert!(
            any_non_info(&audit_gzip(&data).findings),
            "gzip tab in header field audited clean: {:?}",
            audit_gzip(&data).findings
        );
    }
}

// ------------------------------------------------------------ lib / agent

#[test]
fn proof16_convert_rar_cab_method_spellings() {
    for (format, method) in [
        (ArchiveKind::Core(ArchiveFormat::Rar), ""),
        (ArchiveKind::Core(ArchiveFormat::Rar), "rar method 5"),
        (ArchiveKind::Core(ArchiveFormat::Rar), "RAR (UNKNOWN)"),
        (ArchiveKind::Cab, "Quantum"),
        (ArchiveKind::Cab, "LZX"),
        (ArchiveKind::Cab, ""),
    ] {
        let mut entry = forged_entry(0, "a.txt", 2);
        entry.method = method.into();
        let mut doc = doc16(vec![entry]);
        doc.format = format;
        let plan = doc.convert_plan(None);
        assert!(
            !plan.is_ready(),
            "convert ready for {format:?} method {method:?}: {plan:?}"
        );
    }
    // Detail spelling variants of the list-only marker.
    let mut entry = forged_entry(0, "a.txt", 2);
    entry.detail = "Lists Only (unsupported)".into();
    let doc = doc16(vec![entry]);
    assert!(
        !doc.convert_plan(None).is_ready(),
        "convert ready for list-only detail variant"
    );
}

#[test]
fn proof16_health_largest_sum_encryption_sum() {
    let mut h = crate::analysis::ListingHealth {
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
        largest: vec![("a.txt".into(), 50)],
        nested_archives: Vec::new(),
        extreme_ratio: Vec::new(),
        windows_hostile: Vec::new(),
        file_is_parent: Vec::new(),
        unknown_encryption: 0,
        dirs_with_data: Vec::new(),
        aggregate_over_budget: false,
        aggregate_ratio_unknown: false,
        lists_truncated: false,
    };
    assert!(!h.is_clean(), "largest sum half the total (one file) clean");
    h.largest = vec![("a.txt".into(), 100)];
    assert!(h.is_clean(), "honest health flagged");
    h.encrypted = 1;
    h.unknown_encryption = 1;
    assert!(!h.is_clean(), "encrypted+unknown past entry count clean");
    assert!(
        h.summary().contains("inconsistent")
            || h.summary().contains("password")
            || h.summary().contains("unknown"),
        "summary hides encryption sum: {}",
        h.summary()
    );
}

#[test]
fn proof16_agent_catalog_extract_convert_unsafe_duplicate() {
    let unsafe_doc = doc16(vec![forged_entry(0, "../evil.txt", 2)]);
    let api = agent16(unsafe_doc);
    for name in ["extract", "convert"] {
        assert!(
            !action_allowed(&api, name),
            "catalog allows {name} on unsafe-name archive"
        );
    }
    let dup_doc = doc16(vec![
        forged_entry(0, "a.txt", 2),
        forged_entry(1, "A.txt", 2),
    ]);
    let api = agent16(dup_doc);
    for name in ["extract", "convert"] {
        assert!(
            !action_allowed(&api, name),
            "catalog allows {name} on colliding archive"
        );
    }
    let mut dir = forged_entry(0, "d/", 10);
    dir.packed_size = Some(10);
    let api = agent16(doc16(vec![dir, forged_entry(1, "a.txt", 2)]));
    assert!(
        !action_allowed(&api, "extract"),
        "catalog allows extract on payload-directory archive"
    );
}

#[test]
fn proof16_query_ext_compound_literal() {
    let entry = forged_entry(0, "notes ext:tar.gz", 2);
    assert!(
        entry_matches_query(&entry, "ext:tar.gz"),
        "ext:tar.gz did not fall back to literal matching"
    );
    let plain = forged_entry(0, "a.tar.gz", 2);
    assert!(
        !entry_matches_query(&plain, "ext:tar.gz") || entry_matches_query(&plain, "ext:gz"),
        "compound ext matching inconsistent"
    );
    assert!(entry_matches_query(&plain, "ext:gz"));
}

#[test]
fn proof16_prefs_unknown_key_separator_runs() {
    for text in ["a..b=1\n", "a.-b=1\n", "a__b=1\n", "future=\n"] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs {text:?} loaded clean"
        );
    }
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = vec!["a..b=1".into(), "future=".into()];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        !text.contains("a..b=1") && !text.contains("future="),
        "serializer emitted separator-run/empty unknown lines: {text:?}"
    );
}

#[test]
fn proof16_locale_variant_order_and_duplicates() {
    use crate::i18n::Locale;
    assert_eq!(Locale::parse("de-CH-1901"), Some(Locale::De));
    assert_eq!(Locale::parse("de-1901-CH"), None, "variant before region");
    assert_eq!(Locale::parse("de-CH-1901-1901"), None, "duplicate variant");
    assert_eq!(Locale::parse("fr-Latn-Latn-FR"), None, "duplicate script");
}

#[test]
fn proof16_edit_plan_report_count_parity() {
    // Renamed and replaced are disjoint kept subsets in a
    // real edit; together past kept is forged.
    let plan = EditPlan {
        resulting: vec![("a.txt".into(), false, 1)],
        kept: 1,
        renamed: 1,
        deleted: 0,
        added: 0,
        replaced: 1,
        total_unpacked: 1,
        encrypted: 0,
        warnings: Vec::new(),
        problems: Vec::new(),
    };
    assert!(!plan.is_ready(), "renamed+replaced past kept ready");
    let report = EditReport {
        kept: 1,
        renamed: 1,
        deleted: 0,
        added: 0,
        replaced: 1,
        bytes_in: 1,
        bytes_out: 100,
        encrypted_decrypted: 0,
        verified_entries: 1,
        warnings: Vec::new(),
    };
    assert!(
        !report
            .summary(CreateFormat::Zip)
            .contains("1 entries verified by reopening"),
        "forged edit report claims verification: {}",
        report.summary(CreateFormat::Zip)
    );
}

#[test]
fn proof16_entry_link_fields_without_is_link() {
    // A stored link target/kind beside is_link=false is a
    // link claim every refused-kind surface must honour.
    for (kind, target) in [
        (Some("symlink"), Some("../../evil".to_string())),
        (None, Some("/etc/passwd".to_string())),
        (Some("hardlink"), None),
    ] {
        let mut entry = forged_entry(0, "a.txt", 2);
        entry.link_kind = kind;
        entry.link_target = target;
        assert!(entry.is_refused_kind(), "link fields not refused kind");
        let doc = doc16(vec![entry]);
        assert!(
            !doc.convert_plan(None).is_ready(),
            "convert ready for link-field entry"
        );
    }
}

#[test]
fn proof16_queue_forged_ready_states() {
    // Forged Ready items whose archive_name is unsafe or
    // whose path is a symlink must not expand warning-free
    // into a create set.
    let dir = std::env::temp_dir().join(format!("crabby-archive-proof16-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hi").unwrap();
    let mut queue = DropQueue::new();
    queue.items.push(QueueItem {
        path: file.clone(),
        archive_name: "../evil.txt".into(),
        is_dir: false,
        size: 2,
        state: QueueState::Ready,
    });
    let (items, warnings) = queue.expand().unwrap();
    assert!(
        items.iter().all(|i| i.archive_name != "../evil.txt") && !warnings.is_empty(),
        "forged ready unsafe queue name expanded clean: {items:?} {warnings:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof16_entry_detail_mode_spellings_convert() {
    // Executable-mode warning parsing: detail spellings a
    // forged listing carries must not hide the warning.
    for detail in ["mode 100755", "Mode 100755", "mode: 100755", "mode 0100755"] {
        let mut entry = forged_entry(0, "tool", 2);
        entry.detail = detail.into();
        let mut doc = doc16(vec![entry]);
        doc.format = ArchiveKind::Core(ArchiveFormat::Tar);
        let warnings = doc.conversion_warnings(&[0]);
        assert!(
            warnings.iter().any(|w| w.contains("executable")),
            "detail {detail:?} hid executable warning: {warnings:?}"
        );
    }
}
