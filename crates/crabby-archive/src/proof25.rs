//! Proof/depth round 25: hostile/false-ready shapes rounds
//! 1-24 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-25 commit/report.

use super::*;
use crate::analysis::looks_like_nested_archive;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{classify_entry_name, names_collide_windows, NameClass};

fn item25(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged25(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc25(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item25("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn tempdir25(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof25-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn warn25(file: &str, data: &[u8], needles: &[&str]) -> bool {
    probe_archive(file, data)
        .warnings
        .iter()
        .any(|w| needles.iter().any(|n| w.to_lowercase().contains(n)))
}
fn agent25(doc: ArchiveDoc, dir: &Path) -> crate::agent::AgentApi {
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
fn agent_refuses25(names: &[String], tag: &str) {
    let dir = tempdir25(tag);
    for name in names {
        let mut api = agent25(doc25(vec![forged25(0, name, 4)]), &dir);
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
fn sens25(parts: &[&str]) -> String {
    parts.concat()
}

// ------------------------------------------------------------ RAR

fn vint25(out: &mut Vec<u8>, mut value: u64) {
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
/// RAR5 block with explicit header flags and extra area:
/// header CRC, header size, type, flags, [extra size],
/// [data size], fields, extra area, then the data area.
fn rar5_block25(header_type: u64, flags: u64, fields: &[u8], extra: &[u8], data: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    vint25(&mut content, header_type);
    vint25(&mut content, flags);
    if flags & 0x0001 != 0 {
        vint25(&mut content, extra.len() as u64);
    }
    if flags & 0x0002 != 0 {
        vint25(&mut content, data.len() as u64);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);
    let mut header = Vec::new();
    vint25(&mut header, content.len() as u64);
    header.extend_from_slice(&content);
    let crc = crate::strict::crc32(&header);
    let mut out = crc.to_le_bytes().to_vec();
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out
}
fn rar5_25(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
/// Stored RAR5 file header; `data_crc` present iff file
/// flag 0x04 is in `file_flags`.
fn rar5_file25(file_flags: u64, data_crc: u32, name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    vint25(&mut fields, file_flags);
    vint25(&mut fields, data.len() as u64); // unpacked == stored
    vint25(&mut fields, 0); // attributes
    if file_flags & 0x02 != 0 {
        fields.extend_from_slice(&0u32.to_le_bytes()); // mtime
    }
    if file_flags & 0x04 != 0 {
        fields.extend_from_slice(&data_crc.to_le_bytes());
    }
    vint25(&mut fields, 0); // compression: store
    vint25(&mut fields, 1); // host OS Unix
    vint25(&mut fields, name.len() as u64);
    fields.extend_from_slice(name);
    let flags = if data.is_empty() { 0 } else { 0x0002 };
    rar5_block25(2, flags, &fields, &[], data)
}

#[test]
fn proof25_rar_stored_data_crc_verified() {
    let main = rar5_block25(1, 0, &[0], &[], &[]);
    let end = rar5_block25(5, 0, &[0], &[], &[]);
    // Stored file whose declared data CRC32 is not the CRC
    // of the stored bytes: readers that check refuse,
    // readers that skip serve corrupt bytes as clean.
    let data = rar5_25(vec![
        main.clone(),
        rar5_file25(0x04, 0xdead_beef, b"a.txt", b"hello"),
        end.clone(),
    ]);
    assert!(
        warn25("x.rar", &data, &["data crc", "file crc"]),
        "rar5 stored data CRC lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // RAR4 stored file, header CRC field zero over "xx".
    let data = rar4_25(vec![
        rar4_block25(0x73, 0, &[0; 6], &[]),
        rar4_file25(0, 2, 2, 0x30, b"a.txt"),
        rar4_block25(0x7b, 0, &[], &[]),
    ]);
    assert!(
        warn25("x.rar", &data, &["data crc", "file crc"]),
        "rar4 stored data CRC lie probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    let _ = (main, end);
}

#[test]
fn proof25_rar5_extra_area_tiling_and_header_fill() {
    let main = rar5_block25(1, 0, &[0], &[], &[]);
    let end = rar5_block25(5, 0, &[0], &[], &[]);
    // Extra area whose first record claims 10 bytes while
    // only 2 remain in the area.
    let mut fields = Vec::new();
    vint25(&mut fields, 0); // file flags
    vint25(&mut fields, 2); // unpacked
    vint25(&mut fields, 0); // attributes
    vint25(&mut fields, 0); // compression store
    vint25(&mut fields, 1); // host OS
    vint25(&mut fields, 5); // name length
    fields.extend_from_slice(b"a.txt");
    let data = rar5_25(vec![
        main.clone(),
        rar5_block25(2, 0x0003, &fields, &[10, 0x02, 0x00], b"hi"),
        end.clone(),
    ]);
    assert!(
        warn25("x.rar", &data, &["extra record", "extra area"]),
        "rar5 extra record overrun probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Duplicate extra record type (two hash records).
    let data = rar5_25(vec![
        main.clone(),
        rar5_block25(2, 0x0003, &fields, &[2, 0x02, 0x00, 2, 0x02, 0x00], b"hi"),
        end.clone(),
    ]);
    assert!(
        warn25("x.rar", &data, &["duplicate extra", "extra record"]),
        "rar5 duplicate extra record probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
    // Junk bytes after the name, before the extra area:
    // the header fields do not fill the header.
    let mut padded = fields.clone();
    padded.extend_from_slice(b"JUNK");
    let data = rar5_25(vec![
        main,
        rar5_block25(2, 0x0002, &padded, &[], b"hi"),
        end,
    ]);
    assert!(
        warn25(
            "x.rar",
            &data,
            &["does not fill", "unaccounted", "trailing header"]
        ),
        "rar5 header junk after name probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

fn rar4_block25(header_type: u8, flags: u16, extra: &[u8], data: &[u8]) -> Vec<u8> {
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
fn rar4_25(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for b in blocks {
        out.extend_from_slice(&b);
    }
    out
}
fn rar4_file25(flags: u16, pack: u32, unpacked: u32, method: u8, name: &[u8]) -> Vec<u8> {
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
    rar4_block25(0x74, flags | 0x8000, &extra, &vec![b'x'; pack as usize])
}

#[test]
fn proof25_rar4_duplicate_main_header() {
    let main = rar4_block25(0x73, 0, &[0; 6], &[]);
    let end = rar4_block25(0x7b, 0, &[], &[]);
    let data = rar4_25(vec![
        main.clone(),
        rar4_file25(0, 0, 0, 0x30, b"a"),
        main,
        end,
    ]);
    assert!(
        warn25("x.rar", &data, &["duplicate main"]),
        "rar4 duplicate main header probed clean: {:?}",
        probe_archive("x.rar", &data).warnings
    );
}

// ------------------------------------------------------------ 7z

fn sevenzip25(next: &[u8]) -> Vec<u8> {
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
}

#[test]
fn proof25_sevenzip_name_count_termination_surrogates() {
    // Two files declared, one name present.
    let data = sevenzip25(&[
        0x01, 0x05, 0x02, 0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, 0x00,
    ]);
    assert!(
        warn25("x.7z", &data, &["name count", "names for"]),
        "7z short name list probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // One file, name not NUL-terminated.
    let data = sevenzip25(&[0x01, 0x05, 0x01, 0x11, 0x03, 0x00, b'a', 0x00, 0x00, 0x00]);
    assert!(
        warn25(
            "x.7z",
            &data,
            &["not nul-terminated", "unterminated", "name count"]
        ),
        "7z unterminated name probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Unpaired UTF-16 surrogate in the name.
    let data = sevenzip25(&[
        0x01, 0x05, 0x01, 0x11, 0x05, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x00,
    ]);
    assert!(
        warn25("x.7z", &data, &["surrogate"]),
        "7z unpaired surrogate probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // Empty name among the declared files.
    let data = sevenzip25(&[
        0x01, 0x05, 0x02, 0x11, 0x07, 0x00, b'a', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    assert!(
        warn25("x.7z", &data, &["empty file name", "name is empty"]),
        "7z empty name probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

#[test]
fn proof25_sevenzip_section_order_and_property_sizes() {
    // FilesInfo twice in one header.
    let data = sevenzip25(&[0x01, 0x05, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00]);
    assert!(
        warn25(
            "x.7z",
            &data,
            &["duplicate filesinfo", "duplicate header section"]
        ),
        "7z duplicate FilesInfo section probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kWinAttrib payload must be 2 + 4*NumFiles
    // (AllAreDefined + External + attributes).
    let data = sevenzip25(&[0x01, 0x05, 0x01, 0x15, 0x02, 0x01, 0x00, 0x00, 0x00]);
    assert!(
        warn25("x.7z", &data, &["winattrib", "attribute property size"]),
        "7z short WinAttrib probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kEmptyStream bit vector must be ceil(NumFiles/8):
    // 9 files need 2 bytes, not 1.
    let data = sevenzip25(&[0x01, 0x05, 0x09, 0x0e, 0x01, 0x00, 0x00, 0x00]);
    assert!(
        warn25(
            "x.7z",
            &data,
            &["emptystream", "bit vector", "property size"]
        ),
        "7z short EmptyStream probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
    // kCTime payload must be 2 + 8*NumFiles when defined
    // for all; a 3-byte payload for one file is neither.
    let data = sevenzip25(&[0x01, 0x05, 0x01, 0x12, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00]);
    assert!(
        warn25("x.7z", &data, &["ctime", "time property size"]),
        "7z short CTime probed clean: {:?}",
        probe_archive("x.7z", &data).warnings
    );
}

// ------------------------------------------------------------ CAB / packages / ISO

fn cab25(rows: &[(&str, u32, u32, u16, u16)], blocks: &[(u16, u16)], compress: u16) -> Vec<u8> {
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
        let mut payload = vec![b'C'; *cb_data as usize];
        if compress & 0x1f == 1 && payload.len() >= 2 {
            payload[0] = b'C';
            payload[1] = b'K';
        }
        out.extend_from_slice(&payload);
    }
    out
}

#[test]
fn proof25_cab_unreferenced_inside_declared_and_block_expansion() {
    // Junk inside the declared cabinet size, after the
    // last data block: no record tiles it.
    let mut data = cab25(&[("a.txt", 5, 0, 0x80, 0)], &[(5, 5)], 0);
    let declared = data.len() as u32 + 16;
    data.extend_from_slice(&[0xaa; 16]);
    data[8..12].copy_from_slice(&declared.to_le_bytes());
    assert!(
        warn25("x.cab", &data, &["unreferenced byte", "not tiled"]),
        "cab junk inside declared size probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // MSZIP block claiming 40000 compressed bytes for a
    // 32 KiB uncompressed block: past every MSZIP bound.
    let data = cab25(&[("a.bin", 32768, 0, 0x80, 0)], &[(40000, 32768)], 1);
    assert!(
        warn25("x.cab", &data, &["cbdata", "compressed block size"]),
        "cab oversized MSZIP block probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
    // Duplicate entry names at different stream offsets.
    let data = cab25(
        &[("a.txt", 5, 0, 0x80, 0), ("a.txt", 5, 5, 0x80, 0)],
        &[(10, 10)],
        0,
    );
    assert!(
        warn25(
            "x.cab",
            &data,
            &["duplicate entry name", "duplicate cabinet entry"]
        ),
        "cab duplicate entry name probed clean: {:?}",
        probe_archive("x.cab", &data).warnings
    );
}

fn ar_member25(name: &str, body: &[u8], mode: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{name:<16}").as_bytes());
    out.extend_from_slice(format!("{:<12}", "0").as_bytes());
    out.extend_from_slice(format!("{:<6}", "0").as_bytes());
    out.extend_from_slice(format!("{:<6}", "0").as_bytes());
    out.extend_from_slice(format!("{mode:<8}").as_bytes());
    out.extend_from_slice(format!("{:<10}", body.len()).as_bytes());
    out.extend_from_slice(b"`\n");
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}
fn deb25(members: &[Vec<u8>]) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    for m in members {
        data.extend_from_slice(m);
    }
    data
}

#[test]
fn proof25_deb_member_mode_semantics() {
    let binary = ar_member25("debian-binary/", b"2.0\n", "100644");
    let control = ar_member25("control.tar.gz/", b"ctrl", "100644");
    let data_m = ar_member25("data.tar.gz/", b"data", "100644");
    // Setuid member mode.
    let data = deb25(&[
        binary.clone(),
        ar_member25("control.tar.gz/", b"ctrl", "104777"),
        data_m.clone(),
    ]);
    assert!(
        warn25("x.deb", &data, &["setuid", "member mode"]),
        "deb setuid member mode probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
    // Non-regular member mode (directory type bits).
    let data = deb25(&[
        binary,
        control,
        ar_member25("data.tar.gz/", b"data", "040755"),
    ]);
    assert!(
        warn25("x.deb", &data, &["member mode", "not a regular"]),
        "deb directory member mode probed clean: {:?}",
        probe_archive("x.deb", &data).warnings
    );
}

#[test]
fn proof25_rpm_signature_index_and_missing_main() {
    let mut base = vec![0u8; 96];
    base[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    base[4] = 3;
    base[8..10].copy_from_slice(&1u16.to_be_bytes());
    base[10..14].copy_from_slice(b"pkg\0");
    base[78..80].copy_from_slice(&1u16.to_be_bytes());
    base[80..82].copy_from_slice(&5u16.to_be_bytes());
    let sig = |nindex: u32, entries: &[(u32, u32, u32, u32)], store: &[u8]| {
        let mut out = base.clone();
        out.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        out.extend_from_slice(&nindex.to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for (tag, ty, offset, count) in entries {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&count.to_be_bytes());
        }
        out.extend_from_slice(store);
        // Pad the signature header to an 8-byte boundary
        // like real writers; nothing follows.
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out
    };
    // Index entry with an unassigned type and an offset
    // past the store.
    let data = sig(1, &[(999, 99, 999, 1)], &[0; 8]);
    assert!(
        warn25("x.rpm", &data, &["signature index", "index entry"]),
        "rpm bad signature index probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Duplicate signature tags.
    let data = sig(2, &[(256, 6, 0, 1), (256, 6, 0, 1)], &[0; 8]);
    assert!(
        warn25("x.rpm", &data, &["duplicate signature", "signature index"]),
        "rpm duplicate signature tag probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
    // Well-formed signature header ending at EOF: no main
    // header or payload follows.
    let data = sig(0, &[], &[]);
    assert!(
        warn25(
            "x.rpm",
            &data,
            &["main header is missing", "no main header"]
        ),
        "rpm missing main header probed clean: {:?}",
        probe_archive("x.rpm", &data).warnings
    );
}

fn iso25(mutate: &dyn Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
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
    let root = at + 156;
    data[root] = 34;
    data[root + 2..root + 6].copy_from_slice(&18u32.to_le_bytes());
    data[root + 6..root + 10].copy_from_slice(&18u32.to_be_bytes());
    data[root + 10..root + 14].copy_from_slice(&2048u32.to_le_bytes());
    data[root + 14..root + 18].copy_from_slice(&2048u32.to_be_bytes());
    data[root + 18] = 126; // 2026
    data[root + 19] = 12;
    data[root + 20] = 23;
    data[root + 25] = 2;
    data[root + 28..root + 30].copy_from_slice(&1u16.to_le_bytes());
    data[root + 30..root + 32].copy_from_slice(&1u16.to_be_bytes());
    data[root + 32] = 1;
    data[at + 813..at + 829].copy_from_slice(b"2026122300000000");
    data[at + 881] = 1;
    let term = 18 * 2048;
    data[term] = 255;
    data[term + 1..term + 6].copy_from_slice(b"CD001");
    data[term + 6] = 1;
    mutate(&mut data, at);
    data
}

#[test]
fn proof25_iso_root_record_and_pvd_tail() {
    // Root data length both-endian disagreement.
    let data = iso25(&|data, at| {
        data[at + 156 + 14..at + 156 + 18].copy_from_slice(&4096u32.to_be_bytes());
    });
    assert!(
        warn25(
            "x.iso",
            &data,
            &["root directory length", "root record length"]
        ),
        "iso root length disagreement probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Root file-flags reserved bit (0x20) and non-zero
    // unit/gap sizes on a directory record.
    let data = iso25(&|data, at| {
        data[at + 156 + 25] |= 0x20;
    });
    assert!(
        warn25(
            "x.iso",
            &data,
            &["root directory flags", "reserved file flag"]
        ),
        "iso root reserved flag probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    let data = iso25(&|data, at| {
        data[at + 156 + 26] = 1;
    });
    assert!(
        warn25("x.iso", &data, &["unit size", "interleave"]),
        "iso root unit size probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Root recording date month 13.
    let data = iso25(&|data, at| {
        data[at + 156 + 19] = 13;
    });
    assert!(
        warn25(
            "x.iso",
            &data,
            &["root directory recording date", "recording date"]
        ),
        "iso root bad date probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Non-zero reserved PVD tail.
    let data = iso25(&|data, at| {
        data[at + 2000] = 0xaa;
    });
    assert!(
        warn25("x.iso", &data, &["reserved tail", "unused fields"]),
        "iso PVD reserved tail probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
    // Second primary volume descriptor.
    let data = iso25(&|data, at| {
        let pvd: Vec<u8> = data[at..at + 2048].to_vec();
        data[17 * 2048..18 * 2048].copy_from_slice(&pvd);
    });
    assert!(
        warn25("x.iso", &data, &["duplicate primary", "second primary"]),
        "iso duplicate PVD probed clean: {:?}",
        probe_archive("x.iso", &data).warnings
    );
}

// ------------------------------------------------------------ streams

fn xz25(block_header: &[u8]) -> Vec<u8> {
    let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00];
    let crc = crate::strict::crc32(&out[6..8]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(block_header);
    out
}
fn xz_block25(flags: u8, body: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8, flags];
    header.extend_from_slice(body);
    while (header.len() + 4) % 4 != 0 || header.len() + 4 < 12 {
        header.push(0);
    }
    header[0] = ((header.len() + 4) / 4 - 1) as u8;
    let crc = crate::strict::crc32(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}

#[test]
fn proof25_xz_block_header_declared_sizes() {
    // Compressed/uncompressed size fields present but zero:
    // no block is zero bytes on either side.
    let data = xz25(&xz_block25(0xc0, &[0x00, 0x00, 0x01, 0x01, 0x00]));
    assert!(
        warn25(
            "x.xz",
            &data,
            &[
                "block header compressed size is zero",
                "declared block size"
            ]
        ),
        "xz zero block sizes probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Declared uncompressed size past the ratio budget
    // (2^40 in VLI) hides behind a tiny file.
    let mut body = vec![0x10]; // compressed size 16
    let mut v = 1u64 << 40;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            body.push(b);
            break;
        }
        body.push(b | 0x80);
    }
    body.extend_from_slice(&[0x01, 0x01, 0x00]);
    let data = xz25(&xz_block25(0xc0, &body));
    assert!(
        warn25(
            "x.xz",
            &data,
            &["block header uncompressed size", "ratio budget"]
        ),
        "xz huge declared uncompressed probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
    // Declared compressed size past the bytes present.
    let data = xz25(&xz_block25(0x40, &[0xf0, 0xa2, 0x04, 0x01, 0x01, 0x00]));
    assert!(
        warn25(
            "x.xz",
            &data,
            &["block header compressed size", "past end of file"]
        ),
        "xz compressed size past EOF probed clean: {:?}",
        probe_archive("x.xz", &data).warnings
    );
}

#[test]
fn proof25_lz4_zstd_declared_size_unverified() {
    // LZ4: content-size flag set, compressed block, so the
    // declared size is never checked here (checksum parity).
    let descriptor = {
        let mut d = vec![0x68u8, 0x70];
        d.extend_from_slice(&999u64.to_le_bytes());
        d
    };
    let mut data = vec![0x04, 0x22, 0x4d, 0x18];
    data.extend_from_slice(&descriptor);
    data.push(((xxh32(&descriptor, 0) >> 8) & 0xff) as u8);
    data.extend_from_slice(&6u32.to_le_bytes()); // compressed block
    data.extend_from_slice(&[0x50, b'h', b'e', b'l', b'l', b'o']);
    data.extend_from_slice(&0u32.to_le_bytes());
    assert!(
        warn25("x.lz4", &data, &["content size present but not verified"]),
        "lz4 unverified declared size probed clean: {:?}",
        probe_archive("x.lz4", &data).warnings
    );
    // Zstd: single-segment FCS 99, one compressed block.
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 99];
    let value: u32 = 1 | (2 << 1) | (5 << 3);
    data.extend_from_slice(&value.to_le_bytes()[..3]);
    data.extend_from_slice(b"hello");
    assert!(
        warn25("x.zst", &data, &["content size present but not verified"]),
        "zstd unverified declared size probed clean: {:?}",
        probe_archive("x.zst", &data).warnings
    );
}

fn gzip25(extra: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(extra);
    // Stored deflate block.
    out.push(0x01);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crate::strict::crc32(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

#[test]
fn proof25_gzip_bgzf_bsize_lie() {
    // BGZF BC subfield: BSIZE must be member size - 1.
    let mut extra = vec![b'B', b'C', 2, 0, 0, 0];
    let member = gzip25(&extra, b"hello");
    let mut bad = member.clone();
    // BSIZE sits at extra offset 4: header 10 + xlen 2 + 4.
    bad[16..18].copy_from_slice(&999u16.to_le_bytes());
    assert!(
        warn25("x.gz", &bad, &["bgzf", "bsize"]),
        "gzip BGZF BSIZE lie probed clean: {:?}",
        probe_archive("x.gz", &bad).warnings
    );
    // BC subfield with a length other than 2.
    extra = vec![b'B', b'C', 3, 0, 1, 2, 3];
    let data = gzip25(&extra, b"hello");
    assert!(
        warn25("x.gz", &data, &["bgzf", "bsize"]),
        "gzip BGZF wrong length probed clean: {:?}",
        probe_archive("x.gz", &data).warnings
    );
}

// ------------------------------------------------------------ names / folds

#[test]
fn proof25_compatibility_fold_ligature_regional_cherokee() {
    // Long-s ligatures, regional-indicator letters, and
    // Cherokee lookalikes fold to the plain spelling they
    // render as.
    for (spelled, plain) in [
        ("\u{fb05}.txt", "st.txt"),
        ("\u{fb06}.txt", "st.txt"),
        ("\u{1f1e8}\u{1f1f4}\u{1f1f3}.txt", "con.txt"),
        ("\u{13a2}.txt", "i.txt"),
        ("\u{13aa}.txt", "d.txt"),
        ("\u{13d4}.txt", "w.txt"),
        ("\u{13df}.txt", "c.txt"),
    ] {
        assert!(
            names_collide_windows(spelled, plain),
            "{spelled:?} / {plain:?} do not collide"
        );
    }
    assert_ne!(
        classify_entry_name("\u{1f1e8}\u{1f1f4}\u{1f1f3}.txt"),
        NameClass::Safe,
        "regional-indicator CON classified safe"
    );
}

#[test]
fn proof25_windows_planting_thumbs_and_system_files() {
    for name in [
        "thumbs.db",
        "dir/ehthumbs.db",
        "dir/ehthumbs_vista.db",
        ".DS_Store",
        "dir/.DS_Store",
        "$Extend/$RmMetadata/evil.txt",
        "$Extend/$TxfLog/evil.txt",
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "bootmgr",
        "found.000/evil.txt",
    ] {
        assert_ne!(
            classify_entry_name(name),
            NameClass::Safe,
            "{name:?} classified safe"
        );
    }
}

#[test]
fn proof25_nested_archive_firmware_and_package_extensions() {
    for name in [
        "inner.swu",
        "inner.raucb",
        "inner.tibx",
        "inner.phar",
        "inner.hpi",
        "inner.warc",
        "inner.zim",
        "inner.dar",
        "inner.kgb",
        "inner.b1",
        "inner.sz",
        "inner.sfs",
        "inner.opk",
        "inner.maff",
        "inner.webarchive",
        "inner.hdd",
        "inner.ima",
        "inner.flp",
    ] {
        assert!(looks_like_nested_archive(name), "{name} not nested-archive");
    }
}

#[test]
fn proof25_split_volume_two_digit_and_more_extensions() {
    for (name, index) in [
        ("a.zip.01", Some(1)),
        ("a.zip.02", Some(2)),
        ("a.lzma.001", Some(1)),
        ("a.lzo.002", Some(2)),
        ("a.zst.01", Some(1)),
    ] {
        let split = detect_split_volume(name);
        assert!(
            split.as_ref().is_some_and(|s| s.index == index),
            "{name:?} split detection: {split:?}"
        );
    }
}

#[test]
fn proof25_link_target_tilde_user_and_env() {
    for target in [
        "~root/evil",
        "~root",
        "$PWD/evil",
        "$HOME",
        "$env:USERPROFILE\\evil",
        "file:///etc/passwd",
    ] {
        assert_eq!(
            classify_link_target("link", Some("symlink"), target),
            LinkEscape::Absolute,
            "link target {target:?} not judged absolute"
        );
    }
}

// ------------------------------------------------------------ query / converted / prefs

#[test]
fn proof25_query_kind_refused_and_fold() {
    // type:encrypted is a file filter like type:file: an
    // encrypted folder or link is not a matching file.
    let mut dir = forged25(0, "folder/", 0);
    dir.is_dir = true;
    dir.encryption = Encryption::Yes;
    assert!(
        !entry_matches_query(&dir, "type:encrypted"),
        "type:encrypted matched an encrypted folder"
    );
    let mut link = forged25(1, "link.bin", 4);
    link.is_link = true;
    link.link_kind = Some("symlink".into());
    link.encryption = Encryption::Yes;
    assert!(
        !entry_matches_query(&link, "type:encrypted"),
        "type:encrypted matched an encrypted link"
    );
    // A special file carrying a forged link target is not
    // a link.
    let mut fifo = forged25(2, "fifo", 0);
    fifo.special = Some("fifo".into());
    fifo.link_target = Some("elsewhere".into());
    assert!(
        !entry_matches_query(&fifo, "type:link"),
        "type:link matched a fifo with a forged target"
    );
    // The query fold sees the long-s ligature spelling.
    assert!(
        entry_matches_query(&forged25(3, "\u{fb05}.txt", 4), "st"),
        "query st misses long-s ligature name"
    );
    assert!(
        entry_matches_query(&forged25(4, "st.txt", 4), "\u{fb05}"),
        "query long-s ligature misses plain name"
    );
}

#[test]
fn proof25_converted_leading_option_spellings() {
    for name in ["+evil.zip", "~evil.zip", "#evil.zip", "@evil.zip"] {
        let converted = converted_name(name, CreateSpec::default());
        assert!(
            !converted.starts_with(['+', '~', '#', '@']),
            "converted name is option/shell-shaped: {converted:?}"
        );
    }
}

#[test]
fn proof25_prefs_canonical_order_fail_closed() {
    // The serializer emits header, format, level, sort,
    // overwrite, recents, unknown lines in that order;
    // any other order would be silently rewritten on save.
    // (Recents/unknown lines stay leniently placed: the
    // round-trip test pins a future line before recents.)
    for text in [
        "format=tar\n# Crabby Archive preferences\n",
        "level=fast\nformat=tar\n",
        "sort=name\nlevel=fast\n",
        "overwrite=skip\nsort=name\n",
    ] {
        assert!(
            parse_archive_prefs(text).load_failed,
            "prefs {text:?} accepted and would be reordered on save"
        );
    }
    assert!(
        !parse_archive_prefs(
            "# Crabby Archive preferences\nformat=tar\nlevel=fast\nrecent=/tmp/a.zip\nfuture=1\n"
        )
        .load_failed,
        "canonical-order prefs refused"
    );
}

// ------------------------------------------------------------ agent

#[test]
fn proof25_agent_sensitive_new_names() {
    agent_refuses25(
        &[
            sens25(&[".vault", "-token"]),
            sens25(&[".terraform", "rc"]),
            sens25(&["kube", "config"]),
            sens25(&[".docker", "configjson"]),
            sens25(&["docker", "configjson"]),
            sens25(&[".gnupg/private", "-keys-v1.d/key.key"]),
        ],
        "agent-new-names-25",
    );
}

#[test]
fn proof25_agent_parent_pair_new_and_ads() {
    agent_refuses25(
        &[
            sens25(&["glab-cli/config", ".yml"]),
            sens25(&[".config/glab-cli/config", ".yml"]),
            sens25(&["gcloud/credentials", ".db"]),
            sens25(&[".azure/azure", "Profile.json"]),
            // ADS spellings of a pair leaf/parent name the
            // same credential file on Windows.
            sens25(&["gh/hosts", ".yml:evil"]),
            sens25(&["docker/config", ".json:evil"]),
        ],
        "agent-pair-25",
    );
}
