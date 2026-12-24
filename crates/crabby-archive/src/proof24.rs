//! Proof/depth round 24: hostile/false-ready shapes rounds
//! 1-23 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-24 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item24(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged24(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc24(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item24("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir24(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof24-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn24(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent24(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses24(names: &[String], tag: &str) {
    let dir = tempdir24(tag);
    for name in names {
        let mut api = agent24(doc24(vec![forged24(0, name, 4)]), &dir);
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
fn sens24(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ RAR / 7z

fn vint24(out: &mut Vec<u8>, mut value: u64) {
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
/// RAR5 block: header CRC, header size, type, flags,
/// [data size], fields, then the data area.
fn rar5_block24(header_type: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
    let flags: u64 = if data.is_empty() { 0 } else { 0x0002 };
    let mut content = Vec::new();
    vint24(&mut content, header_type);
    vint24(&mut content, flags);
    if !data.is_empty() {
        vint24(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    let mut header = Vec::new();
    vint24(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_24(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar5_file24(
    file_flags: u64,
    unpacked: u64,
    compression: u64,
    name: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    vint24(&mut fields, file_flags);
    vint24(&mut fields, unpacked);
    vint24(&mut fields, 0); // attributes
    vint24(&mut fields, compression);
    vint24(&mut fields, 1); // host OS Unix
    vint24(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    rar5_block24(2, &fields, data)
}

#[test]
fn proof24_rar5_store_name_and_data_area_shape() {
    let main = rar5_block24(1, &[0], &[]);
    let end = rar5_block24(5, &[0], &[]);
    // Stored method (compression 0): the data area is the
    // unpacked bytes, so 2 data bytes cannot unpack to 4.
    let data = rar5_24(vec![
        main.clone(),
        rar5_file24(0, 4, 0, b"a.txt", b"hi"),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["stored", "store method"]),
        "rar5 stored size lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Empty file name.
    let data = rar5_24(vec![
        main.clone(),
        rar5_file24(0, 0, 0, b"", &[]),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["empty file name", "name is empty"]),
        "rar5 empty name probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Name is not valid UTF-8 (RAR5 names are UTF-8).
    let data = rar5_24(vec![
        main.clone(),
        rar5_file24(0, 0, 0, b"a\xff.txt", &[]),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["utf-8", "utf8"]),
        "rar5 non-UTF8 name probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Directory header declaring unpacked payload.
    let data = rar5_24(vec![
        main.clone(),
        rar5_file24(0x01, 4, 0, b"dir", &[]),
        end.clone(),
    ]);
    assert!(
        warn24(
            "x.rar",
            &data,
            &["directory header declares", "directory unpacked"]
        ),
        "rar5 directory unpacked size probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Main / end headers carrying a data area.
    let data = rar5_24(vec![rar5_block24(1, &[0], b"xx"), end.clone()]);
    assert!(
        warn24("x.rar", &data, &["main header carries", "data area"]),
        "rar5 main data area probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar5_24(vec![main, rar5_block24(5, &[0], b"xx")]);
    assert!(
        warn24("x.rar", &data, &["end header carries", "data area"]),
        "rar5 end data area probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn rar4_block24(header_type: u8, flags: u16, extra: &[u8], data: &[u8]) -> Vec<u8> {
    let size = (7 + extra.len()) as u16;
    let mut header = vec![header_type];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&size.to_le_bytes());
    header.extend_from_slice(extra);
    let crc = (crate::strict::crc32(&header) & 0xffff) as u16;
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar4_24(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_file24(flags: u16, pack: u32, unpacked: u32, method: u8, name: &[u8]) -> Vec<u8> {
    let mut extra = Vec::new();
    extra.extend_from_slice(&pack.to_le_bytes());
    extra.extend_from_slice(&unpacked.to_le_bytes());
    extra.push(2); // host OS Unix
    extra.extend_from_slice(&0u32.to_le_bytes()); // file crc
    extra.extend_from_slice(&0u32.to_le_bytes()); // dos time
    extra.push(29); // unpack version
    extra.push(method);
    extra.extend_from_slice(&(name.len() as u16).to_le_bytes());
    extra.extend_from_slice(&0u32.to_le_bytes()); // attributes
    extra.extend_from_slice(name);
    rar4_block24(0x74, flags | 0x8000, &extra, &vec![b'x'; pack as usize])
}

#[test]
fn proof24_rar4_short_store_reserved_directory() {
    let main = rar4_block24(0x73, 0, &[0; 6], &[]);
    let end = rar4_block24(0x7b, 0, &[], &[]);
    // File header too short to hold the fixed fields.
    let data = rar4_24(vec![
        main.clone(),
        rar4_block24(0x74, 0, &[0; 10], &[]),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["file header is truncated", "too short"]),
        "rar4 short file header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Stored method: pack size must equal unpacked size.
    let data = rar4_24(vec![
        main.clone(),
        rar4_file24(0, 2, 4, 0x30, b"a.txt"),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["stored", "store method"]),
        "rar4 stored size lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Main header reserved fields non-zero.
    let data = rar4_24(vec![
        rar4_block24(0x73, 0, &[1, 0, 0, 0, 0, 0], &[]),
        end.clone(),
    ]);
    assert!(
        warn24("x.rar", &data, &["main header reserved"]),
        "rar4 main reserved bytes probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Directory flags (0xe000) carrying packed data, and an
    // empty file name.
    let data = rar4_24(vec![
        main.clone(),
        rar4_file24(0xe000, 2, 0, 0x30, b"dir"),
        end.clone(),
    ]);
    assert!(
        warn24(
            "x.rar",
            &data,
            &["directory header carries", "directory packed"]
        ),
        "rar4 directory data probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let data = rar4_24(vec![main, rar4_file24(0, 0, 0, 0x30, b""), end]);
    assert!(
        warn24("x.rar", &data, &["empty file name", "name is empty"]),
        "rar4 empty name probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

#[test]
fn proof24_sevenzip_filesinfo_duplicate_external_zero() {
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
    // Duplicate FilesInfo property id (kDummy twice).
    let data = build(&[0x01, 0x05, 0x01, 0x19, 0x00, 0x19, 0x00, 0x00, 0x00]);
    assert!(
        warn24(
            "x.7z",
            &data,
            &["duplicate property", "duplicate filesinfo"]
        ),
        "7z duplicate FilesInfo property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Name property with the external-data byte set: the
    // names live outside the header this probe reads.
    let data = build(&[0x01, 0x05, 0x01, 0x11, 0x02, 0x01, 0x00, 0x00, 0x00]);
    assert!(
        warn24("x.7z", &data, &["external"]),
        "7z external name property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Zero files declared but a name property present.
    let data = build(&[
        0x01, 0x05, 0x00, 0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    assert!(
        warn24("x.7z", &data, &["zero files", "no files"]),
        "7z zero-file name property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Name property payload is not whole UTF-16 code units.
    let data = build(&[0x01, 0x05, 0x01, 0x11, 0x02, 0x00, b'a', 0x00, 0x00]);
    assert!(
        warn24("x.7z", &data, &["utf-16", "name property"]),
        "7z odd name property probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ packages / ISO / CAB

fn cab24(rows: &[(&str, u32, u32, u16, u16)], blocks: &[(u16, u16)]) -> Vec<u8> {
    // rows: (name, size, offset, attribs, folder)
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
    out.extend_from_slice(&1u16.to_le_bytes()); // cFolders
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // setID
    out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, attribs, folder) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&folder.to_le_bytes());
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
    }
    out
}

#[test]
fn proof24_cab_continued_setid_empty_name() {
    // iFolder 0xfffd = continued from previous cabinet, but
    // no previous-cabinet flag is set.
    let data = cab24(&[("a.txt", 5, 0, 0x80, 0xfffd)], &[(5, 5)]);
    assert!(
        warn24("x.cab", &data, &["continued"]),
        "cab continued folder probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // setID non-zero with no cabinet-set flags.
    let mut data = cab24(&[("a.txt", 5, 0, 0x80, 0)], &[(5, 5)]);
    data[32..34].copy_from_slice(&7u16.to_le_bytes());
    assert!(
        warn24("x.cab", &data, &["set id", "setid"]),
        "cab stray setID probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Empty entry name.
    let data = cab24(&[("", 0, 0, 0x80, 0)], &[(5, 5)]);
    assert!(
        warn24("x.cab", &data, &["empty entry name", "name is empty"]),
        "cab empty entry name probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Folder data offset inside the file records.
    let mut data = cab24(&[("a.txt", 5, 0, 0x80, 0)], &[(5, 5)]);
    data[36..40].copy_from_slice(&46u32.to_le_bytes());
    assert!(
        warn24(
            "x.cab",
            &data,
            &["file records", "overlaps the cabinet records"]
        ),
        "cab folder offset in records probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

fn ar_member24(name: &str, body: &[u8]) -> Vec<u8> {
    ar_member_fields24(name, body, "0", "0", "0", "100644")
}
fn ar_member_fields24(
    name: &str,
    body: &[u8],
    mtime: &str,
    uid: &str,
    gid: &str,
    mode: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{name:<16}").as_bytes());
    out.extend_from_slice(format!("{mtime:<12}").as_bytes());
    out.extend_from_slice(format!("{uid:<6}").as_bytes());
    out.extend_from_slice(format!("{gid:<6}").as_bytes());
    out.extend_from_slice(format!("{mode:<8}").as_bytes());
    out.extend_from_slice(format!("{:<10}", body.len()).as_bytes());
    out.extend_from_slice(b"`\n");
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}
fn deb24(members: &[Vec<u8>]) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    for m in members {
        data.extend_from_slice(m);
    }
    data
}

#[test]
fn proof24_deb_empty_members_and_header_fields() {
    let binary = ar_member24("debian-binary/", b"2.0\n");
    let control = ar_member24("control.tar.gz/", b"ctrl");
    let data_m = ar_member24("data.tar.gz/", b"data");
    // Empty control / data members carry no package.
    let data = deb24(&[
        binary.clone(),
        ar_member24("control.tar.gz/", b""),
        data_m.clone(),
    ]);
    assert!(
        warn24(
            "x.deb",
            &data,
            &["empty control", "control member is empty"]
        ),
        "deb empty control probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    let data = deb24(&[
        binary.clone(),
        control.clone(),
        ar_member24("data.tar.gz/", b""),
    ]);
    assert!(
        warn24("x.deb", &data, &["empty data", "data member is empty"]),
        "deb empty data probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // debian-binary body is not exactly the version line.
    let data = deb24(&[
        ar_member24("debian-binary/", b"2.0\n\n"),
        control.clone(),
        data_m.clone(),
    ]);
    assert!(
        warn24("x.deb", &data, &["format version", "debian-binary"]),
        "deb padded version probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // ar header fields that are not numbers / octal mode.
    let data = deb24(&[
        binary.clone(),
        ar_member_fields24("control.tar.gz/", b"ctrl", "abc", "0", "0", "100644"),
        data_m.clone(),
    ]);
    assert!(
        warn24("x.deb", &data, &["header field", "mtime"]),
        "deb non-numeric mtime probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    let data = deb24(&[
        binary,
        control,
        ar_member_fields24("data.tar.gz/", b"data", "0", "0", "0", "999999"),
    ]);
    assert!(
        warn24("x.deb", &data, &["header field", "mode"]),
        "deb non-octal mode probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // Empty signature member.
    let data = deb24(&[
        ar_member24("debian-binary/", b"2.0\n"),
        ar_member24("control.tar.gz/", b"ctrl"),
        ar_member24("data.tar.gz/", b"data"),
        ar_member24("_gpgbuilder/", b""),
    ]);
    assert!(
        warn24(
            "x.deb",
            &data,
            &["empty signature", "signature member is empty"]
        ),
        "deb empty signature probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
}

#[test]
fn proof24_rpm_signature_header_and_name_shape() {
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[10..14].copy_from_slice(b"pkg\0");
    base[78..80].copy_from_slice(&1u16.to_be_bytes());
    base[80..82].copy_from_slice(&5u16.to_be_bytes());
    // Lead only: no signature header follows.
    assert!(
        warn24(
            "x.rpm",
            &base,
            &["signature header is missing", "no signature header"]
        ),
        "rpm lead-only probed clean: {:?}",
        probe_archive("x.rpm", &base).warnings
    );
    // Garbage where the signature header magic belongs.
    let mut data = base.clone();
    data.extend_from_slice(&[0u8; 64]);
    assert!(
        warn24(
            "x.rpm",
            &data,
            &["signature header magic", "signature header is missing"]
        ),
        "rpm bad signature magic probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Signature header declaring index/store sizes past EOF.
    let mut data = base.clone();
    data.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
    data.extend_from_slice(&1000u32.to_be_bytes()); // nindex
    data.extend_from_slice(&1000u32.to_be_bytes()); // hsize
    assert!(
        warn24(
            "x.rpm",
            &data,
            &[
                "signature header runs past",
                "signature header is truncated"
            ]
        ),
        "rpm truncated signature header probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Lead names that are not package names.
    for name in [
        b"..\0".as_slice(),
        b"a\\b\0".as_slice(),
        b"-pkg\0".as_slice(),
        b".pkg\0".as_slice(),
    ] {
        let mut data = base.clone();
        data[10..10 + name.len()].copy_from_slice(name);
        assert!(
            warn24("x.rpm", &data, &["not a package name"]),
            "rpm lead name {name:?} probed clean: {:?}",
            probe_archive("x.rpm", &data).warnings
        );
    }
}

#[test]
fn proof24_iso_zero_fields_root_and_dates() {
    let build = |mutate: &dyn Fn(&mut Vec<u8>, usize)| {
        let mut data = vec![0u8; 19 * 2048];
        let at = 16 * 2048;
        data[at] = 1;
        data[at + 1..at + 6].copy_from_slice(b"CD001");
        data[at + 6] = 1;
        data[at + 80..at + 84].copy_from_slice(&19u32.to_le_bytes());
        data[at + 84..at + 88].copy_from_slice(&19u32.to_be_bytes());
        data[at + 120..at + 122].copy_from_slice(&1u16.to_le_bytes());
        data[at + 122..at + 124].copy_from_slice(&1u16.to_be_bytes());
        data[at + 124..at + 126].copy_from_slice(&1u16.to_le_bytes());
        data[at + 126..at + 128].copy_from_slice(&1u16.to_be_bytes());
        data[at + 128..at + 130].copy_from_slice(&2048u16.to_le_bytes());
        data[at + 130..at + 132].copy_from_slice(&2048u16.to_be_bytes());
        data[at + 132..at + 136].copy_from_slice(&10u32.to_le_bytes());
        data[at + 136..at + 140].copy_from_slice(&10u32.to_be_bytes());
        data[at + 140..at + 144].copy_from_slice(&17u32.to_le_bytes());
        data[at + 148..at + 152].copy_from_slice(&17u32.to_be_bytes());
        // Root directory record at 156: length 34, extent 18,
        // size 2048, directory flag, name length 1, id 0.
        let root = at + 156;
        data[root] = 34;
        data[root + 2..root + 6].copy_from_slice(&18u32.to_le_bytes());
        data[root + 6..root + 10].copy_from_slice(&18u32.to_be_bytes());
        data[root + 10..root + 14].copy_from_slice(&2048u32.to_le_bytes());
        data[root + 14..root + 18].copy_from_slice(&2048u32.to_be_bytes());
        data[root + 25] = 2;
        data[root + 28..root + 30].copy_from_slice(&1u16.to_le_bytes());
        data[root + 30..root + 32].copy_from_slice(&1u16.to_be_bytes());
        data[root + 32] = 1;
        // Creation date digits at 813, file structure
        // version at 881.
        data[at + 813..at + 829].copy_from_slice(b"2026122300000000");
        data[at + 881] = 1;
        let term = 18 * 2048;
        data[term] = 255;
        data[term + 1..term + 6].copy_from_slice(b"CD001");
        data[term + 6] = 1;
        mutate(&mut data, at);
        data
    };
    // Zero logical block size / set size / sequence /
    // path-table size / path-table location.
    let data = build(&|data, at| {
        data[at + 128..at + 132].copy_from_slice(&[0; 4]);
    });
    assert!(
        warn24(
            "x.iso",
            &data,
            &["block size is zero", "zero logical block"]
        ),
        "iso zero block size probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = build(&|data, at| {
        data[at + 120..at + 128].copy_from_slice(&[0; 8]);
    });
    assert!(
        warn24(
            "x.iso",
            &data,
            &["volume set size is zero", "sequence number is zero"]
        ),
        "iso zero set/sequence probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = build(&|data, at| {
        data[at + 132..at + 140].copy_from_slice(&[0; 8]);
    });
    assert!(
        warn24("x.iso", &data, &["path table size is zero"]),
        "iso zero path table size probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = build(&|data, at| {
        data[at + 140..at + 156].copy_from_slice(&[0; 16]);
    });
    assert!(
        warn24("x.iso", &data, &["path table location is zero"]),
        "iso zero path table location probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Optional path-table location past the volume.
    let data = build(&|data, at| {
        data[at + 144..at + 148].copy_from_slice(&9999u32.to_le_bytes());
    });
    assert!(
        warn24("x.iso", &data, &["optional path table"]),
        "iso optional path table past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Root record extent past the volume; root not a
    // directory; root name id not zero.
    let data = build(&|data, at| {
        data[at + 158..at + 162].copy_from_slice(&9999u32.to_le_bytes());
        data[at + 162..at + 166].copy_from_slice(&9999u32.to_be_bytes());
    });
    assert!(
        warn24("x.iso", &data, &["root directory extent"]),
        "iso root extent past volume probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = build(&|data, at| {
        data[at + 156 + 25] = 0;
    });
    assert!(
        warn24(
            "x.iso",
            &data,
            &["root directory record is not a directory"]
        ),
        "iso root not directory probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Invalid creation-date digits and file structure
    // version.
    let data = build(&|data, at| {
        data[at + 813..at + 829].copy_from_slice(b"2026134500000000");
    });
    assert!(
        warn24("x.iso", &data, &["creation date"]),
        "iso bad creation date probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = build(&|data, at| {
        data[at + 881] = 9;
    });
    assert!(
        warn24("x.iso", &data, &["file structure version"]),
        "iso file structure version probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Unknown volume descriptor type before the terminator.
    let data = build(&|data, _at| {
        let desc = 17 * 2048;
        data[desc] = 99;
        data[desc + 1..desc + 6].copy_from_slice(b"CD001");
        data[desc + 6] = 1;
    });
    assert!(
        warn24("x.iso", &data, &["unknown volume descriptor"]),
        "iso unknown descriptor probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ streams

fn xz24(block_header: &[u8]) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(block_header);
    out
}
fn xz_block24(flags: u8, filters: &[u8]) -> Vec<u8> {
    // Header: size indicator, flags, filter specs, zero
    // padding, CRC32; total a multiple of 4, at least 12.
    let mut header = vec![0u8, flags];
    header.extend_from_slice(filters);
    while (header.len() + 4) % 4 != 0 || header.len() + 4 < 12 {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let crc = crate::strict::crc32(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}

#[test]
fn proof24_xz_filter_chain_shape() {
    // Duplicate filter id in one chain (Delta twice).
    let data = xz24(&xz_block24(0x01, &[0x01, 0x01, 0x00, 0x01, 0x01, 0x00]));
    assert!(
        warn24("x.xz", &data, &["duplicate filter"]),
        "xz duplicate filter probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // LZMA2 must be the last filter in the chain.
    let data = xz24(&xz_block24(0x01, &[0x21, 0x01, 0x00, 0x01, 0x01, 0x00]));
    assert!(
        warn24(
            "x.xz",
            &data,
            &["lzma2 filter is not last", "not the last filter"]
        ),
        "xz lzma2 not last probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // BCJ x86 filter properties are at most 4 bytes.
    let data = xz24(&xz_block24(0x00, &[0x04, 0x05, 1, 2, 3, 4, 5]));
    assert!(
        warn24(
            "x.xz",
            &data,
            &["bcj filter properties", "filter properties"]
        ),
        "xz oversized BCJ props probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Filter properties running past the block header.
    let data = xz24(&xz_block24(0x00, &[0x01, 0x64, 0x00]));
    assert!(
        warn24("x.xz", &data, &["properties run past", "properties past"]),
        "xz props past header probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Non-canonical VLI filter id (0x21 in two bytes).
    let data = xz24(&xz_block24(0x00, &[0xa1, 0x00, 0x01, 0x00]));
    assert!(
        warn24(
            "x.xz",
            &data,
            &["non-canonical variable-length", "non-canonical vli"]
        ),
        "xz non-canonical filter VLI probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof24_lz4_zero_dict_id_and_compressed_block_max() {
    let frame = |flg: u8, bd: u8, extra: &[u8], blocks: &[(u32, &[u8])]| {
        let mut descriptor = vec![flg, bd];
        descriptor.extend_from_slice(extra);
        let mut out = vec![0x04, 0x22, 0x4d, 0x18];
        out.extend_from_slice(&descriptor);
        out.push(((xxh32(&descriptor, 0) >> 8) & 0xff) as u8);
        for (header, block) in blocks {
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    };
    // Dictionary-id flag set but the id is zero.
    let data = frame(0x61, 0x70, &0u32.to_le_bytes(), &[(0x8000_0005, b"hello")]);
    assert!(
        warn24(
            "x.lz4",
            &data,
            &["dictionary id is zero", "dictionary-id flag"]
        ),
        "lz4 zero dict id probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
    // A compressed block as large as the block maximum
    // cannot be a compressed block (it would be stored).
    let big = vec![0u8; 65_536];
    let data = frame(0x60, 0x40, &[], &[(65_536, &big)]);
    assert!(
        warn24("x.lz4", &data, &["compressed block", "block maximum"]),
        "lz4 compressed block at max probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof24_compatibility_fold_modifier_ipa_fraction_keycap() {
    // Modifier capitals spell CON; small-cap f/s, IPA
    // lookalikes, vulgar fractions, ordinal indicators,
    // lunate sigma, and keycap sequences fold to the plain
    // spelling they render as.
    assert_ne!(
        classify_entry_name("\u{1d9c}\u{1d3c}\u{1d3a}.txt"),
        NameClass::Safe,
        "modifier-capital CON classified safe"
    );
    for (spelled, plain) in [
        ("\u{a730}.txt", "f.txt"),
        ("\u{a731}.txt", "s.txt"),
        ("\u{0251}.txt", "a.txt"),
        ("\u{0261}.txt", "g.txt"),
        ("\u{028a}.txt", "u.txt"),
        ("\u{00bd}.txt", "1/2.txt"),
        ("\u{00aa}.txt", "a.txt"),
        ("\u{00ba}.txt", "o.txt"),
        ("\u{03f2}.txt", "c.txt"),
        ("1\u{fe0f}\u{20e3}.txt", "1.txt"),
        ("dir/\u{00a0}a.txt", "dir/a.txt"),
        (" a.txt", "a.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
}

#[test]
fn proof24_windows_planting_ntfs_and_nested_recycle() {
    for name in [
        "$MFT",
        "$LogFile",
        "$Extend/evil.txt",
        "dir/$Recycle.Bin/evil.txt",
        "dir/System Volume Information/evil.txt",
        "RECYCLER/evil.txt",
        "Config.Msi/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof24_nested_archive_disc_and_split_extensions() {
    for name in [
        "inner.z",
        "inner.zz",
        "inner.shar",
        "inner.erofs",
        "inner.cramfs",
        "inner.sparsebundle",
        "inner.vbox",
        "inner.ffu",
        "inner.obb",
        "inner.mds",
        "inner.daa",
        "inner.isz",
        "inner.uif",
        "inner.b5t",
        "inner.pdi",
        "inner.ccd",
        "inner.initrd",
        "inner.sif",
        "inner.zip.01",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof24_split_volume_part_after_extension() {
    for (name, index) in [
        ("a.zip.part1", Some(1)),
        ("a.rar.part2", Some(2)),
        ("a.tar.gz.part3", Some(3)),
        ("a\u{fe52}zip\u{fe52}001", Some(1)),
        ("a.zip.\u{2070}\u{2070}\u{00b9}", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof24_link_target_home_env_device_and_kind() {
    for target in [
        "~/evil",
        "$HOME/evil",
        "%USERPROFILE%\\evil",
        "\\\\?\\C:\\evil",
        "\\\\.\\pipe\\evil",
        "\u{2026}/etc/passwd",
    ] {
        assert_ne!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Internal,
            "link target {target:?} classified internal"
        );
    }
    // A symbolic-link kind spelling is judged
    // symlink-relative, not demoted to hardlink depth.
    assert_eq!(
        classify_link_target("a/link", Some("symbolic-link"), "../x"),
        LinkEscape::Internal,
        "symbolic-link kind judged at hardlink depth"
    );
    assert_eq!(
        classify_link_target("a/link", Some("softlink"), "../x"),
        LinkEscape::Internal,
        "softlink kind judged at hardlink depth"
    );
}

// ------------------------------------------------------------ query / converted / prefs

#[test]
fn proof24_query_kind_size_ext_shape() {
    let mut encrypted = forged24(0, "secret.bin", 4);
    encrypted.encryption = Encryption::Yes;
    assert!(
        entry_matches_query(&encrypted, "type:encrypted"),
        "type:encrypted misses encrypted entry"
    );
    assert!(
        !entry_matches_query(&forged24(0, "plain.bin", 4), "type:encrypted"),
        "type:encrypted matched plain entry"
    );
    assert!(
        entry_matches_query(&forged24(0, "empty.bin", 0), "type:empty"),
        "type:empty misses empty file"
    );
    let mut dir = forged24(0, "folder/", 0);
    dir.is_dir = true;
    assert!(
        !entry_matches_query(&dir, "type:empty"),
        "type:empty matched a folder"
    );
    assert!(
        entry_matches_query(&forged24(0, "a.txt", 4), "type:files"),
        "type:files misses a file"
    );
    assert!(
        entry_matches_query(&dir, "type:dirs"),
        "type:dirs misses a folder"
    );
    let huge = forged24(0, "huge.bin", 2 << 50);
    assert!(
        entry_matches_query(&huge, "size:>1p"),
        "size:>1p misses 2 PiB entry"
    );
    // A dots-only stem is a hidden spelling, not a name.
    assert!(
        !entry_matches_query(&forged24(0, "...txt", 4), "ext:txt"),
        "ext:txt matched dots-only stem"
    );
    // Link-kind spellings are judged whole, not by
    // substring: "not-a-symlink" is not a symlink.
    let mut fake = forged24(0, "link", 0);
    fake.is_link = true;
    fake.link_kind = Some("not-a-symlink");
    assert!(
        !entry_matches_query(&fake, "type:symlink"),
        "type:symlink matched not-a-symlink kind"
    );
    let mut real = forged24(0, "link", 0);
    real.is_link = true;
    real.link_kind = Some("symbolic-link");
    assert!(
        entry_matches_query(&real, "type:symlink"),
        "type:symlink misses symbolic-link kind"
    );
}

#[test]
fn proof24_converted_leading_dash_and_double_ext() {
    for (name, expected) in [
        ("a.zip.7z", "a-converted.zip"),
        ("a.7z.zip", "a-converted.zip"),
        ("a.tar.gz.zip", "a-converted.zip"),
        ("a.zip.01", "a-converted.zip"),
        ("a.part1.rar", "a-converted.zip"),
    ] {
        assert_eq!(
            converted_name(name, CreateSpec::default()),
            expected,
            "{name:?} converted name"
        );
    }
    let converted = converted_name("-evil.zip", CreateSpec::default());
    assert!(
        !converted.starts_with('-'),
        "converted name is option-shaped: {converted:?}"
    );
}

#[test]
fn proof24_prefs_canonical_form_fail_closed() {
    // Shapes the serializer never emits and a save would
    // silently drop or rewrite: duplicate header, blank
    // lines, and a missing final newline. (A BOM stays
    // accepted per proof2: a Windows editor's mark is not
    // corruption, and it carries no setting to lose.)
    for text in [
        "# Crabby Archive preferences\n# Crabby Archive preferences\nformat=tar\n",
        "format=tar\n\nlevel=fast\n",
        "format=tar",
        "# Crabby Archive preferences",
    ] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs {text:?} accepted and would be rewritten on save"
        );
    }
    // The canonical form still loads.
    assert!(
        !parse_archive_prefs("# Crabby Archive preferences\nformat=tar\n").load_failed,
        "canonical prefs refused"
    );
    assert!(!parse_archive_prefs("").load_failed, "empty prefs refused");
}

#[test]
fn proof24_prefs_serialize_fold_duplicates_not_poisoned() {
    // A forged struct whose recents fold-collide, or whose
    // unknown keys are separator variants, must not
    // serialize into a file the strict parser then refuses.
    let mut prefs = ArchivePrefs::default();
    prefs.recent = vec![PathBuf::from("/tmp/A.zip"), PathBuf::from("/tmp/a.zip")];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        !parse_archive_prefs(&text).load_failed,
        "serialized fold-duplicate recents poison next load: {text:?}"
    );
    let mut prefs = ArchivePrefs::default();
    prefs.unknown_lines = vec!["future.key=1".into(), "future-key=2".into()];
    let text = serialize_archive_prefs(&prefs);
    assert!(
        !parse_archive_prefs(&text).load_failed,
        "serialized separator-variant keys poison next load: {text:?}"
    );
    // note_opened dedupes by the same fold.
    let mut prefs = ArchivePrefs::default();
    prefs.note_opened(Path::new("/tmp/A.zip"));
    prefs.note_opened(Path::new("/tmp/a.zip"));
    assert_eq!(
        prefs.recent.len(),
        1,
        "note_opened kept fold-duplicate recents: {:?}",
        prefs.recent
    );
}

// ------------------------------------------------------------ agent

#[test]
fn proof24_agent_sensitive_suffix_trailing_noise() {
    agent_refuses24(
        &[
            sens24(&[".npmrc", ".bak "]),
            sens24(&[".npmrc", ".gz\u{00a0}"]),
            sens24(&["#.npmrc", "# "]),
            sens24(&["credentials", ".json.12"]),
            sens24(&[".npmrc", ".disabled"]),
            sens24(&[".npmrc", ".txt"]),
            sens24(&["auth", ".json.txt"]),
            sens24(&[".npmrc", ".enc"]),
        ],
        "agent-suffix-noise",
    );
}

#[test]
fn proof24_agent_sensitive_new_names() {
    agent_refuses24(
        &[
            sens24(&["wpa", "_supplicant.conf"]),
            sens24(&["client", ".nmconnection"]),
            sens24(&[".sops", ".yaml"]),
            sens24(&["sops", ".yaml"]),
            sens24(&[".consul", "-token"]),
            sens24(&[".nomad", "-token"]),
            sens24(&["access", "-token"]),
            sens24(&["auth", "-token.txt"]),
            sens24(&["api", "-token.txt"]),
            sens24(&[".github", "_token"]),
            sens24(&["keys", ".age"]),
            sens24(&["identity", ".agekey"]),
        ],
        "agent-new-names",
    );
}

#[test]
fn proof24_agent_parent_pair_suffix_laundering() {
    agent_refuses24(
        &[
            sens24(&["gh/hosts", ".yml.gz"]),
            sens24(&["gh/hosts", ".yml.swo"]),
            sens24(&["gh/#hosts", ".yml#"]),
            sens24(&["docker/config", ".json.zip"]),
            sens24(&["aws/credentials", ".zip"]),
            sens24(&["cargo/credentials", ".toml.gz"]),
            sens24(&["m2/settings", "-security.xml"]),
            sens24(&["sbt/.credentials"]),
            sens24(&["ivy2/.credentials"]),
            sens24(&["fly/config", ".yml"]),
        ],
        "agent-pair-suffix",
    );
}
