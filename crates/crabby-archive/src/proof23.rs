//! Proof/depth round 23: hostile/false-ready shapes rounds
//! 1-22 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-23 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::probe_archive;
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item23(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged23(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc23(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item23("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir23(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof23-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn23(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent23(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
    crate::agent::AgentApi::new(
        doc,
        Some(dir.to_path_buf()),
        crate::agent::AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: true,
            require_confirmation: false,
        },
    )
}
fn agent_refuses23(names: &[String], tag: &str) {
    let dir = tempdir23(tag);
    for name in names {
        let mut api = agent23(doc23(vec![forged23(0, name, 4)]), &dir);
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read sensitive name {name:?}"
        );
        assert!(
            !api.actions()
                .iter()
                .find(|a| a.name == "read_entry")
                .is_some_and(|a| a.allowed),
            "catalog allowed sensitive name {name:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
/// Sensitive-name fixtures are built from parts at runtime,
/// never written as literal credential-shaped strings.
fn sens23(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ RAR / 7z

fn rar5_block23(header_type: u8, flags: u8, extra: &[u8]) -> Vec<u8> {
    let mut header = Vec::new();
    header.push((2 + extra.len()) as u8);
    header.push(header_type);
    header.push(flags);
    header.extend_from_slice(extra);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}
fn rar5_23(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn vint23(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}
/// RAR5 file header: file flags, unpacked size, attributes,
/// compression info, host OS, name length, name.
fn rar5_file23(
    file_flags: u64,
    unpacked: u64,
    compression: u64,
    host_os: u64,
    name: &[u8],
    name_len: u64,
) -> Vec<u8> {
    let mut fields = Vec::new();
    vint23(&mut fields, file_flags);
    vint23(&mut fields, unpacked);
    vint23(&mut fields, 0); // attributes
    vint23(&mut fields, compression);
    vint23(&mut fields, host_os);
    vint23(&mut fields, name_len);
    fields.extend_from_slice(name);
    rar5_block23(2, 0, &fields)
}

#[test]
fn proof23_rar5_file_header_semantics() {
    let main = rar5_block23(1, 0, &[0; 9]);
    let end = rar5_block23(5, 0, &[0]);
    // Compression info: method field (bits 7-9) value 7 is
    // not a defined method (0 store .. 5 best); version
    // bits and reserved high bits likewise.
    for compression in [7u64 << 7, 1, 1 << 20] {
        let data = rar5_23(vec![
            main.clone(),
            rar5_file23(0, 4, compression, 1, b"a.txt", 5),
            end.clone(),
        ]);
        assert!(
            warn23("x.rar", &data, &["compression", "method"]),
            "rar5 compression info {compression:#x} probed clean: {:?}",
            probe_archive("x.rar", &data).warnings
        );
    }
    // Host OS 9 is unassigned (0 Windows, 1 Unix).
    let data = rar5_23(vec![
        main.clone(),
        rar5_file23(0, 4, 0, 9, b"a.txt", 5),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["host", "operating"]),
        "rar5 host OS 9 probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Name length runs past the header end.
    let data = rar5_23(vec![
        main.clone(),
        rar5_file23(0, 4, 0, 1, b"a.txt", 500),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["name length", "name runs", "truncated"]),
        "rar5 name-length lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // File flags reserved bits (only 0x01 dir, 0x02 mtime,
    // 0x04 crc, 0x08 unknown unpacked size are defined).
    let data = rar5_23(vec![
        main.clone(),
        rar5_file23(0x40, 4, 0, 1, b"a.txt", 5),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["file flags", "reserved"]),
        "rar5 reserved file flags probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Declared unpacked size is a bomb by declaration:
    // 1 GiB unpacked from a header-only archive.
    let data = rar5_23(vec![
        main,
        rar5_file23(0, 1 << 30, 5 << 7, 1, b"a.txt", 5),
        end,
    ]);
    assert!(
        warn23("x.rar", &data, &["declared", "ratio", "unpacked"]),
        "rar5 declared unpacked bomb probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn rar4_block23(header_type: u8, flags: u16, extra: &[u8]) -> Vec<u8> {
    let size = (7 + extra.len()) as u16;
    let mut header = vec![header_type];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&size.to_le_bytes());
    header.extend_from_slice(extra);
    let crc = (crate::strict::crc32(&header) & 0xffff) as u16;
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out
}
fn rar4_23(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
/// RAR4 file header after the common 7 bytes: pack size,
/// unpacked size, host OS, file CRC, DOS time, unpack
/// version, method, name size, attributes, [high pack/unp
/// when flag 0x0100], name.
fn rar4_file23(host_os: u8, unp_ver: u8, method: u8, name: &[u8], name_size: u16) -> Vec<u8> {
    let mut extra = Vec::new();
    extra.extend_from_slice(&0u32.to_le_bytes()); // pack size
    extra.extend_from_slice(&4u32.to_le_bytes()); // unpacked size
    extra.push(host_os);
    extra.extend_from_slice(&0u32.to_le_bytes()); // file crc
    extra.extend_from_slice(&0u32.to_le_bytes()); // dos time
    extra.push(unp_ver);
    extra.push(method);
    extra.extend_from_slice(&name_size.to_le_bytes());
    extra.extend_from_slice(&0u32.to_le_bytes()); // attributes
    extra.extend_from_slice(name);
    rar4_block23(0x74, 0x8000, &extra)
}

#[test]
fn proof23_rar4_file_header_semantics() {
    let main = rar4_block23(0x73, 0, &[0; 14]);
    let end = rar4_block23(0x7b, 0, &[]);
    // Method 0x39 is not store..best (0x30..=0x35).
    let data = rar4_23(vec![
        main.clone(),
        rar4_file23(2, 29, 0x39, b"a.txt", 5),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["method"]),
        "rar4 method 0x39 probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Host OS 9 unassigned; unpack version 99 unknown.
    let data = rar4_23(vec![
        main.clone(),
        rar4_file23(9, 29, 0x30, b"a.txt", 5),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["host", "operating"]),
        "rar4 host OS 9 probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_23(vec![
        main.clone(),
        rar4_file23(2, 99, 0x30, b"a.txt", 5),
        end.clone(),
    ]);
    assert!(
        warn23("x.rar", &data, &["unpack version", "version"]),
        "rar4 unpack version 99 probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Name size runs past the header end.
    let data = rar4_23(vec![main, rar4_file23(2, 29, 0x30, b"a.txt", 500), end]);
    assert!(
        warn23("x.rar", &data, &["name size", "name runs", "truncated"]),
        "rar4 name-size lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof23_sevenzip_inner_property_ids() {
    let build = |next: &[u8]| {
        let mut data = Vec::new();
        data.extend_from_slice(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&(next.len() as u64).to_le_bytes());
        data.extend_from_slice(&crate::strict::crc32(next).to_le_bytes());
        let crc = crate::strict::crc32(&data[12..32]);
        data[8..12].copy_from_slice(&crc.to_le_bytes());
        data.extend_from_slice(next);
        data
    };
    // FilesInfo with an unknown property id 0x7e.
    let data = build(&[0x01, 0x05, 0x01, 0x7e, 0x00, 0x00]);
    assert!(
        warn23("x.7z", &data, &["property", "filesinfo"]),
        "7z unknown FilesInfo property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // StreamsInfo with an unknown sub-structure id 0x7e.
    let data = build(&[0x01, 0x04, 0x7e, 0x00, 0x00]);
    assert!(
        warn23("x.7z", &data, &["streamsinfo", "sub-structure", "property"]),
        "7z unknown StreamsInfo id probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // FilesInfo declaring a billion files in 8 bytes.
    let mut next = vec![0x01, 0x05];
    // 7z uint64: first byte 0xfe = 7 following bytes.
    next.push(0xfe);
    next.extend_from_slice(&1_000_000_000u64.to_le_bytes()[..7]);
    next.push(0x00);
    next.push(0x00);
    let data = build(&next);
    assert!(
        warn23("x.7z", &data, &["files", "count"]),
        "7z billion-file FilesInfo probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Encoded header whose inner id is not StreamsInfo.
    let data = build(&[0x17, 0x7e, 0x00]);
    assert!(
        warn23("x.7z", &data, &["encoded", "streamsinfo", "header id"]),
        "7z encoded header with bad inner id probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ packages / ISO

fn ar_member23(name: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{name:<16}").as_bytes());
    out.extend_from_slice(format!("{:<12}", 0).as_bytes());
    out.extend_from_slice(format!("{:<6}", 0).as_bytes());
    out.extend_from_slice(format!("{:<6}", 0).as_bytes());
    out.extend_from_slice(format!("{:<8}", "100644").as_bytes());
    out.extend_from_slice(format!("{:<10}", body.len()).as_bytes());
    out.extend_from_slice(b"`\n");
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}
fn deb23(members: &[Vec<u8>]) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    for m in members {
        data.extend_from_slice(m);
    }
    data
}

#[test]
fn proof23_deb_trailing_and_underscore_members() {
    let binary = ar_member23("debian-binary/", b"2.0\n");
    let control = ar_member23("control.tar.gz/", b"ctrl");
    let data_m = ar_member23("data.tar.gz/", b"data");
    // Trailing garbage after the last member.
    let mut data = deb23(&[binary.clone(), control.clone(), data_m.clone()]);
    data.extend_from_slice(b"GARBAGEGARBAGE");
    assert!(
        warn23("x.deb", &data, &["trailing", "garbage", "past the last"]),
        "deb trailing garbage probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // An arbitrary underscore member is not a signature.
    let hidden = ar_member23("_payload/", b"hidden");
    let data = deb23(&[binary.clone(), control.clone(), data_m.clone(), hidden]);
    assert!(
        warn23("x.deb", &data, &["unknown member", "_payload"]),
        "deb underscore member probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // Duplicate signature members: readers split on which
    // signature counts.
    let sig = ar_member23("_gpgbuilder/", b"sig!");
    let data = deb23(&[binary, control, data_m, sig.clone(), sig]);
    assert!(
        warn23("x.deb", &data, &["duplicate", "signature"]),
        "deb duplicate signature probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
}

#[test]
fn proof23_rpm_lead_padding_and_name_shape() {
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[10..14].copy_from_slice(b"pkg\0");
    base[78..80].copy_from_slice(&1u16.to_be_bytes());
    base[80..82].copy_from_slice(&5u16.to_be_bytes());
    // Non-zero padding after the name NUL hides bytes.
    let mut data = base.clone();
    data[40] = b'X';
    assert!(
        warn23("x.rpm", &data, &["padding", "name field"]),
        "rpm name padding probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // A slash / leading space in the lead name is not a
    // package name.
    for name in [b"a/b\0".as_slice(), b" pkg".as_slice()] {
        let mut data = base.clone();
        data[10..10 + name.len()].copy_from_slice(name);
        if name.len() < 5 {
            data[10 + name.len()] = 0;
        }
        assert!(
            warn23("x.rpm", &data, &["name"]),
            "rpm lead name {name:?} probed clean: {:?}",
            probe_archive("x.rpm", &data).warnings
        );
    }
}

#[test]
fn proof23_iso_pvd_fields() {
    let build = |mutate: &dyn Fn(&mut Vec<u8>, usize)| {
        let mut data = vec![0u8; 18 * 2048];
        let at = 16 * 2048;
        data[at] = 1;
        data[at + 1..at + 6].copy_from_slice(b"CD001");
        data[at + 6] = 1;
        data[at + 80..at + 84].copy_from_slice(&18u32.to_le_bytes());
        data[at + 84..at + 88].copy_from_slice(&18u32.to_be_bytes());
        data[at + 128..at + 130].copy_from_slice(&2048u16.to_le_bytes());
        data[at + 130..at + 132].copy_from_slice(&2048u16.to_be_bytes());
        data[at + 156] = 34;
        // Terminator at sector 17.
        let term = 17 * 2048;
        data[term] = 255;
        data[term + 1..term + 6].copy_from_slice(b"CD001");
        data[term + 6] = 1;
        mutate(&mut data, at);
        data
    };
    // Zero declared volume size.
    let data = build(&|data, at| {
        data[at + 80..at + 88].copy_from_slice(&[0; 8]);
    });
    assert!(
        warn23("x.iso", &data, &["volume size", "zero"]),
        "iso zero volume size probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Logical block size 1000 is not a power of two.
    let data = build(&|data, at| {
        data[at + 128..at + 130].copy_from_slice(&1000u16.to_le_bytes());
        data[at + 130..at + 132].copy_from_slice(&1000u16.to_be_bytes());
        // Keep the declared byte extent equal to the file.
        let blocks = (18 * 2048 / 1000) as u32;
        data[at + 80..at + 84].copy_from_slice(&blocks.to_le_bytes());
        data[at + 84..at + 88].copy_from_slice(&blocks.to_be_bytes());
    });
    assert!(
        warn23("x.iso", &data, &["block size"]),
        "iso block size 1000 probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Volume set size / sequence both-endian disagreement.
    let data = build(&|data, at| {
        data[at + 120..at + 122].copy_from_slice(&1u16.to_le_bytes());
        data[at + 122..at + 124].copy_from_slice(&2u16.to_be_bytes());
    });
    assert!(
        warn23("x.iso", &data, &["volume set", "sequence", "disagree"]),
        "iso volume set disagreement probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Path table location past the declared volume.
    let data = build(&|data, at| {
        data[at + 140..at + 144].copy_from_slice(&9999u32.to_le_bytes());
    });
    assert!(
        warn23("x.iso", &data, &["path table"]),
        "iso path table past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Terminator descriptor version is not 1.
    let data = build(&|data, _at| {
        data[17 * 2048 + 6] = 9;
    });
    assert!(
        warn23("x.iso", &data, &["terminator", "version"]),
        "iso terminator version 9 probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero unused PVD bytes (offset 72..80).
    let data = build(&|data, at| {
        data[at + 72] = 0xff;
    });
    assert!(
        warn23("x.iso", &data, &["unused", "reserved"]),
        "iso unused-field bytes probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof23_homoglyph_nu_zeta_smallcaps_squared() {
    // Greek Nu/Zeta are Latin N/Z lookalikes the skeleton
    // omitted; small caps and squared letters likewise.
    assert!(
        names_collide_windows("\u{039d}.txt", "N.txt"),
        "Greek Nu / Latin N do not collide"
    );
    assert!(
        names_collide_windows("\u{0396}.txt", "Z.txt"),
        "Greek Zeta / Latin Z do not collide"
    );
    assert_ne!(
        classify_entry_name("\u{039d}UL.txt"),
        NameClass::Safe,
        "Greek-Nu NUL classified safe"
    );
    assert_ne!(
        classify_entry_name("\u{1d04}\u{1d0f}\u{0274}.txt"),
        NameClass::Safe,
        "small-caps CON classified safe"
    );
    assert_ne!(
        classify_entry_name("\u{1f132}\u{1f13e}\u{1f13d}.txt"),
        NameClass::Safe,
        "squared CON classified safe"
    );
    assert_ne!(
        classify_entry_name("COM\u{2474}.txt"),
        NameClass::Safe,
        "parenthesized-digit COM1 classified safe"
    );
    assert!(
        names_collide_windows("\u{1f150}.txt", "a.txt"),
        "negative-circled A / a do not collide"
    );
}

#[test]
fn proof23_full_case_fold_sharp_s() {
    assert!(
        names_collide_windows("stra\u{00df}e.txt", "strasse.txt"),
        "sharp-s / ss do not collide"
    );
    let entry = forged23(0, "stra\u{00df}e.txt", 4);
    assert!(
        entry_matches_query(&entry, "strasse"),
        "query strasse does not match sharp-s entry"
    );
    assert!(
        names_collide_windows("\u{0149}.txt", "\u{02bc}n.txt"),
        "U+0149 / modifier-apostrophe-n do not collide"
    );
}

#[test]
fn proof23_destination_fold_unicode_space_edges() {
    assert!(
        names_collide_windows("a.txt\u{00a0}", "a.txt"),
        "NBSP-edge / plain do not collide"
    );
    assert!(
        names_collide_windows("dir\u{3000}/a.txt", "dir/a.txt"),
        "ideographic-space dir / plain do not collide"
    );
    assert!(
        crate::analysis::subtree_suffix("docs", "docs/..\u{00a0}/evil").is_none(),
        "subtree owns NBSP dotdot entry"
    );
    assert!(
        crate::analysis::subtree_suffix("docs", "docs/\u{2025}/evil").is_none(),
        "subtree owns two-dot-leader entry"
    );
}

#[test]
fn proof23_link_target_smallform_unicode_space() {
    for target in [
        "..\u{fe68}..\u{fe68}etc",
        "..\u{fe52}/..\u{fe52}/etc",
        "\u{2025}/etc",
        "..\u{3000}/..\u{3000}/etc",
        "C\u{fe55}evil",
    ] {
        assert_ne!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Internal,
            "link target {target:?} classified internal"
        );
    }
}

#[test]
fn proof23_nested_archive_more_extensions() {
    for name in [
        "inner.lzo",
        "inner.lz",
        "inner.apkm",
        "inner.xlsm",
        "inner.docm",
        "inner.pptm",
        "inner.odg",
        "inner.xps",
        "inner.toast",
        "inner.cdr",
        "inner.nrg",
        "inner.mdf",
        "inner.par2",
        "inner.r001",
        "inner.z001",
        "inner.zip.part1",
        "inner.sar",
        "inner.har",
        "inner.alz",
        "inner.arc",
        "inner.pak",
        "inner.unitypackage",
        "inner.sparseimage",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof23_windows_planting_names() {
    for name in [
        "desktop.ini",
        "autorun.inf",
        "$Recycle.Bin/evil.txt",
        "System Volume Information/evil.txt",
        "dir/desktop.ini",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

// ------------------------------------------------------------ query / converted / prefs

#[test]
fn proof23_query_fold_spoofed_entries() {
    let entry = forged23(0, "evil\u{200b}.txt", 4);
    assert!(
        entry_matches_query(&entry, "evil.txt"),
        "query misses zero-width entry"
    );
    let entry = forged23(0, "file\u{00a0}.txt", 4);
    assert!(
        entry_matches_query(&entry, "file.txt"),
        "query misses NBSP entry"
    );
    let entry = forged23(0, "a\u{0327}\u{0301}.txt", 4);
    assert!(
        entry_matches_query(&entry, "a\u{0301}\u{0327}"),
        "query misses combining-order entry"
    );
    let entry = forged23(0, "a.txt:stream", 4);
    assert!(
        entry_matches_query(&entry, "ext:txt"),
        "ext: misses ADS entry"
    );
    let entry = forged23(0, "a.txt\u{3000}", 4);
    assert!(
        entry_matches_query(&entry, "ext:txt"),
        "ext: misses ideographic-space edge"
    );
}

#[test]
fn proof23_query_grammar_extensions() {
    let entry = forged23(0, "a.tar.gz", 2048);
    assert!(
        entry_matches_query(&entry, "ext:tar.gz"),
        "ext:tar.gz does not match"
    );
    assert!(
        entry_matches_query(&entry, "size:>1k"),
        "size:>1k does not match 2048"
    );
    assert!(
        entry_matches_query(&entry, "size:>1m") == false,
        "size:>1m matched 2048"
    );
    let big = forged23(0, "big.bin", 2 << 20);
    assert!(
        entry_matches_query(&big, "size:>1m"),
        "size:>1m does not match 2 MiB"
    );
    assert!(
        entry_matches_query(&entry, "size:2kb"),
        "size:2kb (no operator) does not match 2048"
    );
}

#[test]
fn proof23_converted_reserved_cap_overflow() {
    let name = format!("CON.{}.zip", "a".repeat(250));
    let converted = converted_name(&name, CreateSpec::default());
    assert!(
        converted.len() <= 255,
        "converted name is {} bytes: {converted:?}",
        converted.len()
    );
}

#[test]
fn proof23_converted_double_ext_trailing_noise() {
    for name in [
        "a.tar.Z",
        "a.tar.lzo",
        "a.tar.7z",
        "a.zip.001",
        "a.tar.gz ",
        "a.tar.gz.",
    ] {
        let converted = converted_name(name, CreateSpec::default());
        assert_eq!(
            converted, "a-converted.zip",
            "{name:?} converted to {converted:?}"
        );
    }
}

#[test]
fn proof23_prefs_comment_crlf_and_fold_duplicates() {
    assert!(
        parse_archive_prefs("# my note\nformat=tar\n").load_failed,
        "prefs comment silently dropped on save"
    );
    assert!(
        parse_archive_prefs("format=tar\r\n").load_failed,
        "prefs CRLF silently rewritten on save"
    );
    assert!(
        parse_archive_prefs("recent=/tmp/A.zip\nrecent=/tmp/a.zip\n").load_failed,
        "prefs fold-duplicate recents kept"
    );
    assert!(
        parse_archive_prefs("recent=/tmp/a.zip.\nrecent=/tmp/a.zip\n").load_failed,
        "prefs trailing-dot duplicate recents kept"
    );
    assert!(
        parse_archive_prefs("future.key=1\nfuture-key=2\n").load_failed,
        "prefs separator-variant unknown keys kept"
    );
}

// ------------------------------------------------------------ agent

#[test]
fn proof23_agent_parent_pair_normalization() {
    agent_refuses23(
        &[
            sens23(&["gh/hosts", ".yml.bak"]),
            sens23(&["gh/hosts", ".yml."]),
            sens23(&["gh /hosts", ".yml"]),
            sens23(&["\u{ff47}\u{ff48}/hosts", ".yml"]),
            sens23(&[".docker/config", ".json"]),
            sens23(&["gh/./hosts", ".yml"]),
            sens23(&["gh//hosts", ".yml"]),
            sens23(&["docker/config", ".json~"]),
            sens23(&["wireguard/client", ".conf.bak"]),
            sens23(&[".git/config"]),
            sens23(&[".hg/hgrc"]),
            sens23(&[".kube/config"]),
            sens23(&[".aws/credentials"]),
            sens23(&[".cargo/credentials", ".toml"]),
        ],
        "agent-parent-norm",
    );
}

#[test]
fn proof23_agent_sensitive_hyphen_and_suffix_names() {
    agent_refuses23(
        &[
            sens23(&["api", "-key.txt"]),
            sens23(&["access", "-token.json"]),
            sens23(&["auth", "-token.json"]),
            sens23(&["private", "-key"]),
            sens23(&["secret", "-key.txt"]),
            sens23(&["prod.kube", "config"]),
            sens23(&["prod.tf", "state"]),
            sens23(&["my-", "credentials.json"]),
            sens23(&["aws_", "credentials"]),
            sens23(&["nuget", ".config"]),
            sens23(&["local", ".properties"]),
            sens23(&[".mylogin", ".cnf"]),
            sens23(&["adb", "key"]),
            sens23(&[".env", "rc"]),
            sens23(&["credentials", ".json"]),
        ],
        "agent-hyphen",
    );
}

#[test]
fn proof23_agent_sensitive_suffix_laundering() {
    agent_refuses23(
        &[
            sens23(&[".npmrc", ".gz"]),
            sens23(&["auth", ".json.zip"]),
            sens23(&["kube", "config.xz"]),
            sens23(&["secret", ".yaml.7z"]),
            sens23(&["shadow", ".gz"]),
            sens23(&[".npmrc", ".swo"]),
            sens23(&[".npmrc", ".bkp"]),
            sens23(&["#.npmrc", "#"]),
            sens23(&[".npmrc", ".rej"]),
            sens23(&[".npmrc", ".dpkg-old"]),
            sens23(&[".npmrc", ".copy"]),
            sens23(&[".npmrc", ".1"]),
        ],
        "agent-suffix",
    );
}

#[test]
fn proof23_agent_gate_source_descendant_pairs() {
    let dir = tempdir23("agent-source-pair");
    for (parent, leaf) in [
        ("gh", sens23(&["hosts", ".yml"])),
        ("docker", sens23(&["config", ".json"])),
        ("wireguard", "client.conf".to_string()),
    ] {
        let tree = dir.join(format!("tree-{parent}"));
        std::fs::create_dir_all(tree.join(parent)).unwrap();
        std::fs::write(tree.join(parent).join(&leaf), b"x").unwrap();
        let mut api = agent23(doc23(vec![forged23(0, "a.txt", 4)]), &dir);
        let out = dir.join(format!("out-{parent}.zip"));
        assert!(
            api.create_archive(&[tree], &out, CreateSpec::default(), true, 0)
                .is_err(),
            "agent create archived {parent}/{leaf} tree"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof23_agent_extract_dest_composition() {
    let dir = tempdir23("agent-extract-compose");
    for (leaf, dest_name) in [
        (sens23(&["hosts", ".yml"]), "gh"),
        (sens23(&["config", ".json"]), "docker"),
        ("client.conf".to_string(), "wireguard"),
    ] {
        let bytes = create_archive(CreateSpec::default(), &[item23(&leaf, b"x")]).unwrap();
        let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
        let mut api = agent23(doc, &dir);
        let dest = dir.join(dest_name);
        std::fs::create_dir_all(&dest).unwrap();
        assert!(
            api.extract(None, &dest, Overwrite::Fail, true, 0).is_err(),
            "agent extract planted {dest_name}/{leaf}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof23_agent_rename_folder_composition() {
    let dir = tempdir23("agent-rename-compose");
    let leaf = sens23(&["hosts", ".yml"]);
    let bytes = create_archive(
        CreateSpec::default(),
        &[
            CreateItem {
                archive_name: "x/".into(),
                data: Vec::new(),
                is_dir: true,
                modified_unix: None,
            },
            item23(&format!("x/{leaf}"), b"x"),
        ],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    let mut api = agent23(doc, &dir);
    let out = dir.join("edited.zip");
    assert!(
        api.edit(
            &[crate::agent::AgentEditOp::Rename {
                index: 0,
                new_name: "gh/".into(),
            }],
            &out,
            CreateSpec::default(),
            true,
            0,
        )
        .is_err(),
        "agent rename planted gh/{leaf}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ streams / cab / catalog

#[test]
fn proof23_xz_magic_flood_bounded() {
    // A valid stream header repeated: every magic made the
    // padding scan re-walk the file backwards (quadratic)
    // and every reserved-flags magic pushed a warning.
    let mut header = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01];
    let crc = crate::strict::crc32(&header[6..8]);
    header.extend_from_slice(&crc.to_le_bytes());
    let mut data = Vec::new();
    for _ in 0..16000 {
        data.extend_from_slice(&header);
    }
    let start = std::time::Instant::now();
    let probe = probe_archive("x.xz", &data);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "xz magic flood probe took {elapsed:?}"
    );
    assert!(
        probe.warnings.len() <= 64,
        "xz magic flood produced {} warnings",
        probe.warnings.len()
    );
}

fn cab23(rows: &[(&str, u32, u32, u16)], blocks: &[(u16, u16)], compress: u16) -> Vec<u8> {
    let coff_files = 36 + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let stream_len: usize = blocks.iter().map(|(d, _)| 8 + *d as usize).sum();
    let total = data_at + stream_len;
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
    out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
    out.extend_from_slice(&compress.to_le_bytes());
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, attribs) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&attribs.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    for (cb_data, cb_uncomp) in blocks {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cb_data.to_le_bytes());
        out.extend_from_slice(&cb_uncomp.to_le_bytes());
        out.extend_from_slice(&vec![b'C'; *cb_data as usize]);
        if *cb_data >= 2 {
            let at = out.len() - *cb_data as usize;
            out[at] = b'C';
            out[at + 1] = b'K';
        }
    }
    out
}

#[test]
fn proof23_cab_block_count_coff_and_declared_ratio() {
    // Folder claims 5 data blocks; one is present.
    let mut data = cab23(&[("a.txt", 5, 0, 0x80)], &[(5, 5)], 0);
    data[36 + 4..36 + 6].copy_from_slice(&5u16.to_le_bytes());
    assert!(
        warn23("x.cab", &data, &["block count", "data block", "truncated"]),
        "cab block-count lie probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Folder data offset points into the cabinet header.
    let mut data = cab23(&[("a.txt", 5, 0, 0x80)], &[(5, 5)], 0);
    data[36..40].copy_from_slice(&0u32.to_le_bytes());
    assert!(
        warn23("x.cab", &data, &["folder", "offset", "header"]),
        "cab folder offset into header probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Declared uncompressed total past the ratio budget:
    // 513 MSZIP blocks of 32 KiB from a ~5 KiB cabinet.
    let blocks: Vec<(u16, u16)> = (0..513).map(|_| (2, 32768)).collect();
    let data = cab23(&[("a.txt", 513 * 32768, 0, 0x80)], &blocks, 1);
    assert!(
        warn23("x.cab", &data, &["declared", "ratio", "uncompressed"]),
        "cab declared uncompressed bomb probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

#[test]
fn proof23_agent_catalog_subset_honesty() {
    // One sensitive entry must not make the catalog call
    // convert/extract/edit impossible when a clean subset
    // operation succeeds (read/preview already judge the
    // readable subset).
    let dir = tempdir23("agent-catalog-subset");
    let sensitive = sens23(&[".env"]);
    let doc = doc23(vec![forged23(0, &sensitive, 4), forged23(1, "a.txt", 4)]);
    let api = agent23(doc, &dir);
    for action in ["convert", "extract", "edit"] {
        assert!(
            api.actions()
                .iter()
                .find(|a| a.name == action)
                .is_some_and(|a| a.allowed),
            "catalog {action} not allowed despite clean subset: {:?}",
            api.actions()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
