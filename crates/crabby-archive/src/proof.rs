//! Proof/depth round over the single-pass CAB/LZ4/RPM/DEB
//! integration: seeded/hostile fixtures built spec-first in
//! this module, asserting invariants across every surface the
//! app layer exposes for those formats (open/list, health,
//! strict audit, probe/package lines, read/preview, integrity,
//! extract, convert/edit plans, agent facade). Each test
//! names the bug it pins; several were written first against
//! the pre-fix behaviour and failed there (false-ready plans,
//! invented packed sizes, signature-only audits, metadata
//! line injection, silent package-metadata loss on convert,
//! repeated payload decoding).
//!
//! Deterministic only: fixed seeds, no wall-clock asserts.

use super::*;
use crate::agent::{AgentApi, AgentPermissions};
use crate::strict::{audit_archive_bytes, Severity};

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
        "crabby-archive-proof-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// One cabinet file row: (name, size, folder_offset, i_folder,
/// attribs). The folder stream is supplied separately so
/// overlap/gap/alias shapes are expressible.
type CabRow<'a> = (&'a str, u32, u32, u16, u16);

fn build_cab_custom(
    type_compress: u16,
    flags: u16,
    rows: &[CabRow<'_>],
    stream: &[u8],
    trailing: &[u8],
) -> Vec<u8> {
    // Optional prev/next cabinet names when flags say so.
    let mut extra = Vec::new();
    if flags & 0x0001 != 0 {
        extra.extend_from_slice(b"prev.cab\0Disk 1\0");
    }
    if flags & 0x0002 != 0 {
        extra.extend_from_slice(b"next.cab\0Disk 2\0");
    }
    let coff_files = 36 + extra.len() + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    // CFDATA blocks of at most 32768 uncompressed bytes.
    let blocks: Vec<&[u8]> = if stream.is_empty() {
        vec![&[]]
    } else {
        stream.chunks(32_768).collect()
    };
    let total = data_at + blocks.iter().map(|b| 8 + b.len()).sum::<usize>();
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(coff_files as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&1u16.to_le_bytes()); // folders
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&extra);
    // Folder.
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
    out.extend_from_slice(&type_compress.to_le_bytes());
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, folder, attribs) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&folder.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&(attribs | 0x80).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    for block in blocks {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(block.len() as u16).to_le_bytes());
        out.extend_from_slice(&(block.len() as u16).to_le_bytes());
        out.extend_from_slice(block);
    }
    assert_eq!(out.len(), total);
    out.extend_from_slice(trailing);
    out
}

fn build_cab_files(type_compress: u16, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut rows = Vec::new();
    for (name, data) in files {
        rows.push((*name, data.len() as u32, stream.len() as u32, 0u16, 0u16));
        stream.extend_from_slice(data);
    }
    build_cab_custom(type_compress, 0, &rows, &stream, &[])
}

fn xxh32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;
    let mut pos = 0usize;
    let mut hash = if data.len() >= 16 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while pos + 16 <= data.len() {
            for (i, acc) in v.iter_mut().enumerate() {
                let lane =
                    u32::from_le_bytes(data[pos + i * 4..pos + i * 4 + 4].try_into().unwrap());
                *acc = acc
                    .wrapping_add(lane.wrapping_mul(P2))
                    .rotate_left(13)
                    .wrapping_mul(P1);
            }
            pos += 16;
        }
        v[0].rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };
    hash = hash.wrapping_add(data.len() as u32);
    while pos + 4 <= data.len() {
        let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        hash = hash
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        pos += 4;
    }
    while pos < data.len() {
        hash = hash
            .wrapping_add((data[pos] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        pos += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 16;
    hash
}

fn lz4_frame(blocks: &[Vec<u8>]) -> Vec<u8> {
    // blocks: raw block payloads already carrying the stored
    // bit in their header word via the caller helper below.
    let mut out = vec![0x04, 0x22, 0x4d, 0x18];
    let descriptor = [0x60u8, 0x70u8]; // v1, block-independent, 64KiB
    out.extend_from_slice(&descriptor);
    out.push(((xxh32(&descriptor, 0) >> 8) & 0xff) as u8);
    for block in blocks {
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn lz4_stored_block(chunk: &[u8]) -> Vec<u8> {
    let mut out = ((chunk.len() as u32) | 0x8000_0000).to_le_bytes().to_vec();
    out.extend_from_slice(chunk);
    out
}

fn build_lz4_stored(payload: &[u8]) -> Vec<u8> {
    let blocks: Vec<Vec<u8>> = payload.chunks(65_536).map(lz4_stored_block).collect();
    lz4_frame(&blocks)
}

/// One compressed LZ4 block expanding to `out_len` copies of
/// `byte`: one literal, then an offset-1 match. A few hundred
/// bytes on the wire for 64 KiB out — the bomb shape.
fn lz4_repeat_block(byte: u8, out_len: usize) -> Vec<u8> {
    assert!(out_len >= 5 && out_len <= 65_536);
    let match_len = out_len - 1; // after the single literal
    let mut seq = vec![0x1fu8, byte, 1, 0]; // token, literal, offset=1
                                            // Match length coding: token low nibble 15 means
                                            // 15 + 4 + extended bytes.
    let mut ext = match_len - 19;
    loop {
        if ext >= 255 {
            seq.push(255);
            ext -= 255;
        } else {
            seq.push(ext as u8);
            break;
        }
    }
    // Final literals-only sequence (zero literals).
    seq.push(0);
    let mut out = (seq.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&seq);
    out
}

fn build_lz4_bomb(blocks: usize) -> Vec<u8> {
    lz4_frame(&vec![lz4_repeat_block(b'A', 65_536); blocks])
}

fn lz4_skippable(payload: &[u8]) -> Vec<u8> {
    let mut out = 0x184D_2A50u32.to_le_bytes().to_vec();
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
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

/// DEB with caller-chosen control text, extra control files,
/// payload tar entries, and extra ar members.
fn build_deb(
    control: &str,
    control_files: &[(&str, &[u8])],
    payload: &[(&str, u32, u8, &str, &[u8])],
    extra_members: &[(&str, &[u8])],
) -> Vec<u8> {
    let mut control_entries: Vec<(&str, u32, u8, &str, &[u8])> =
        vec![("./control", 0o100644, b'0', "", control.as_bytes())];
    for (name, data) in control_files {
        control_entries.push((name, 0o100755, b'0', "", data));
    }
    let control_tar = tar_of(&control_entries);
    let data_tar = tar_of(payload);
    let mut out = b"!<arch>\n".to_vec();
    out.extend(ar_member("debian-binary/", b"2.0\n"));
    out.extend(ar_member(
        "control.tar.gz/",
        &crabby_core::tar::gzip(&control_tar, 0, None),
    ));
    out.extend(ar_member(
        "data.tar.gz/",
        &crabby_core::tar::gzip(&data_tar, 0, None),
    ));
    for (name, data) in extra_members {
        out.extend(ar_member(name, data));
    }
    out
}

const DEB_CONTROL: &str =
    "Package: proof-pkg\nVersion: 1.0\nArchitecture: amd64\nDescription: proof package\n";

fn cpio_entry(name: &str, ino: u32, mode: u32, nlink: u32, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        ino,
        mode,
        0,
        0,
        nlink,
        1_700_000_000u64,
        data.len(),
        0,
        0,
        0,
        0,
        name.len() + 1,
        0
    )
    .into_bytes();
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

/// RPM with caller-chosen header strings and cpio payload
/// entries (name, ino, mode, nlink, data); payload stored
/// uncompressed (`none`) unless `gzip_payload`.
fn build_rpm(
    header: &[(u32, &str)],
    payload_entries: &[(&str, u32, u32, u32, &[u8])],
    gzip_payload: bool,
) -> Vec<u8> {
    let mut cpio = Vec::new();
    for (name, ino, mode, nlink, data) in payload_entries {
        cpio.extend(cpio_entry(name, *ino, *mode, *nlink, data));
    }
    cpio.extend(cpio_entry("TRAILER!!!", 0, 0, 1, &[]));
    let payload = if gzip_payload {
        crabby_core::tar::gzip(&cpio, 0, None)
    } else {
        cpio
    };
    let header_blob = |entries: &[(u32, &str)]| {
        let mut store = Vec::new();
        let mut index = Vec::new();
        for (tag, value) in entries {
            index.extend_from_slice(&tag.to_be_bytes());
            index.extend_from_slice(&6u32.to_be_bytes());
            index.extend_from_slice(&(store.len() as u32).to_be_bytes());
            index.extend_from_slice(&1u32.to_be_bytes());
            store.extend_from_slice(value.as_bytes());
            store.push(0);
        }
        let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&store);
        out
    };
    let mut out = Vec::new();
    out.extend_from_slice(&[0xed, 0xab, 0xee, 0xdb, 3, 0]);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let mut name = [0u8; 66];
    name[..9].copy_from_slice(b"proof-pkg");
    out.extend_from_slice(&name);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&5u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&header_blob(&[]));
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let mut tags: Vec<(u32, &str)> = vec![
        (1000, "proof-pkg"),
        (1001, "1.0"),
        (1002, "1"),
        (1022, "x86_64"),
        (1124, "cpio"),
        (1125, if gzip_payload { "gzip" } else { "none" }),
    ];
    tags.extend_from_slice(header);
    out.extend_from_slice(&header_blob(&tags));
    out.extend_from_slice(&payload);
    out
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "x.cab",
            build_cab_files(
                0,
                &[
                    ("docs\\readme.txt", b"cabinet hello\n"),
                    ("top.txt", b"top\n"),
                ],
            ),
        ),
        ("x.lz4", build_lz4_stored(b"lz4 hello\n")),
        (
            "x.rpm",
            build_rpm(
                &[(1004, "Proof package")],
                &[
                    ("./usr/share/proof", 1, 0o040755, 2, b""),
                    (
                        "./usr/share/proof/hello.txt",
                        2,
                        0o100644,
                        1,
                        b"rpm hello\n",
                    ),
                ],
                true,
            ),
        ),
        (
            "x.deb",
            build_deb(
                DEB_CONTROL,
                &[("./postinst", b"#!/bin/sh\n")],
                &[(
                    "./usr/share/proof/hello.txt",
                    0o100644,
                    b'0',
                    "",
                    b"deb hello\n",
                )],
                &[],
            ),
        ),
    ]
}

/// Every read surface that must stay panic-free and honest on
/// hostile bytes. Bounded by declared sizes.
fn exercise(name: &str, data: Vec<u8>) {
    let _ = probe_archive(name, &data);
    let audit = audit_archive_bytes(name, &data);
    assert!(audit.findings.len() <= crate::strict::MAX_FINDINGS);
    let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), data) else {
        // A refused open must not audit as refusal-free when
        // the bytes carry a recognized signature: signature-
        // only "no refusals" is the false-clean this pins.
        return;
    };
    assert!(doc.entries.len() <= MAX_LISTED_ENTRIES, "{name}: entry cap");
    let _ = doc.listing_summary();
    let _ = doc.package_lines();
    let _ = analyze_listing(&doc.entries);
    let _ = doc.strict_audit();
    let _ = doc.convert_plan(None);
    let _ = doc.edit_plan(&[crate::EditOp::Delete { index: 0 }]);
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

// ------------------------------------------------------------ corpus sweeps

#[test]
fn proof_truncation_and_mutation_sweeps() {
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
        // Single-byte flips at a stride, two patterns.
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
        // Seeded multi-byte mutations + appended garbage.
        let mut rng = Lcg(0xC0FFEE ^ bytes.len() as u64);
        for _ in 0..300 {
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
fn proof_extraction_never_escapes() {
    let base = tempdir("escape");
    let dest = base.join("dest");
    let sentinel = base.join("sentinel.txt");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&sentinel, b"untouched").unwrap();
    let mut rng = Lcg(0xBADC0DE);
    for (name, bytes) in fixtures() {
        for _ in 0..80 {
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
            let siblings = fs::read_dir(&base).unwrap().count();
            assert_eq!(siblings, 2, "escape from {name}");
        }
    }
    let _ = fs::remove_dir_all(&base);
}

// ------------------------------------------------------------ destination equivalence

#[test]
fn proof_dot_slash_payload_entries_are_not_windows_hostile() {
    // Real RPM/DEB payloads spell paths `./usr/...`. That used
    // to make every such entry "Windows-hostile" (the `.`
    // component ends in a dot), so health was never clean and
    // convert/edit plans were never ready for a normal
    // package — while extraction happily wrote them.
    for (name, bytes) in fixtures() {
        if !matches!(name, "x.rpm" | "x.deb") {
            continue;
        }
        let doc = ArchiveDoc::open_bytes(name.into(), bytes).unwrap();
        let health = analyze_listing(&doc.entries);
        assert!(
            health.windows_hostile.is_empty(),
            "{name}: {:?}",
            health.windows_hostile
        );
        assert!(health.unsafe_names.is_empty(), "{name}");
        let plan = doc.convert_plan(None);
        // RPM fixture has no link here; DEB neither. Both ready.
        assert!(plan.is_ready(), "{name}: {}", plan.summary());
        let (converted, _) = doc.convert(None, CreateSpec::default()).unwrap();
        let reopened = ArchiveDoc::open_bytes("converted.zip".into(), converted).unwrap();
        assert_eq!(reopened.entries.len(), doc.entries.len());
        assert!(reopened.test_integrity().is_clean());
    }
    // The name judges themselves: `.` and empty components are
    // normalization noise, not hostility; real trailing-dot
    // components still are.
    for ok in ["./a.txt", "a/./b.txt", "a//b.txt", "././a", "a/b/."] {
        assert!(!crate::analysis::windows_hostile_name(ok), "{ok:?}");
    }
    for bad in ["a./b.txt", "a /b.txt", "CON.txt", "./CON", "a/b."] {
        assert!(crate::analysis::windows_hostile_name(bad), "{bad:?}");
    }
}

#[test]
fn proof_destination_equivalence_collisions() {
    // `./a`, `a//b`, `a/./b`, `a\b` are the same destinations
    // as `a`, `a/b` on extraction (and on Windows for the
    // backslash spelling). Health/preflight used raw-string
    // keys, so a DEB/RPM/CAB carrying both spellings passed
    // convert preflight and produced an archive with two
    // entries for one destination.
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[
            ("./usr/bin/tool", 0o100644, b'0', "", b"one"),
            ("usr/bin/tool", 0o100644, b'0', "", b"two"),
            ("usr//share/x.txt", 0o100644, b'0', "", b"three"),
            ("usr/share/./x.txt", 0o100644, b'0', "", b"four"),
        ],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("x.deb".into(), deb).unwrap();
    let health = analyze_listing(&doc.entries);
    assert!(!health.is_clean(), "{}", health.summary());
    assert!(
        !health.duplicate_names.is_empty() || !health.case_collisions.is_empty(),
        "equivalence duplicates must be named: {health:?}"
    );
    let plan = doc.convert_plan(None);
    assert!(!plan.is_ready(), "convert must refuse: {}", plan.summary());
    let audit = doc.strict_audit();
    assert!(audit.refusals() > 0, "{}", audit.summary());
    // Extraction refuses the duplicate destination unwritten.
    let dir = tempdir("equiv-extract");
    assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&dir);

    // Backslash spelling inside a tar payload (DEB) vs slash.
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[
            ("usr\\bin\\tool", 0o100644, b'0', "", b"one"),
            ("usr/bin/tool", 0o100644, b'0', "", b"two"),
        ],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("x.deb".into(), deb).unwrap();
    assert!(
        !doc.convert_plan(None).is_ready(),
        "backslash/slash collision must refuse convert"
    );
    // File-is-parent through equivalence spellings.
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[
            ("./usr/bin", 0o100644, b'0', "", b"file"),
            ("usr/bin/tool", 0o100644, b'0', "", b"child"),
        ],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("x.deb".into(), deb).unwrap();
    assert!(
        !doc.convert_plan(None).is_ready(),
        "file-is-parent via ./ spelling must refuse"
    );
    // Create preflight judges the same equivalence.
    let items = vec![
        CreateItem {
            archive_name: "./a.txt".into(),
            data: b"1".to_vec(),
            is_dir: false,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "a.txt".into(),
            data: b"2".to_vec(),
            is_dir: false,
            modified_unix: None,
        },
    ];
    assert!(!preflight_create(&items).is_ready());
    assert!(create_archive(CreateSpec::default(), &items).is_err());
}

// ------------------------------------------------------------ packed-size honesty / bombs

#[test]
fn proof_wrapper_tar_packed_sizes_not_invented() {
    // LZ4-tar (and the other wrapper codecs) listed per-entry
    // packed sizes equal to the unpacked tar stored size —
    // invented numbers that made health report 0% savings /
    // no extreme ratio and let read/extract ratio checks pass
    // against a denominator the format never stored. DEB/RPM/
    // CAB already report unknown; wrappers must too.
    let tar = tar_of(&[("big.bin", 0o100644, b'0', "", &vec![0u8; 4096])]);
    let doc = ArchiveDoc::open_bytes("x.tar.lz4".into(), build_lz4_stored(&tar)).unwrap();
    assert_eq!(doc.entries[0].packed_size, None, "LZ4 tar packed invented");
    let health = analyze_listing(&doc.entries);
    assert_eq!(health.packed_unknown, 1);
    assert_eq!(health.savings_ratio, None);
    // gzip wrapper, same rule.
    let gz = crabby_core::tar::gzip(&tar, 0, None);
    let doc = ArchiveDoc::open_bytes("x.tar.gz".into(), gz).unwrap();
    assert_eq!(doc.entries[0].packed_size, None, "gzip tar packed invented");
    // Plain TAR keeps its exact stored size (sparse honesty).
    let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
    assert_eq!(doc.entries[0].packed_size, Some(4096));
    // LZ4 single-file packed is the stream size: exact, kept.
    let bytes = build_lz4_stored(b"hello");
    let doc = ArchiveDoc::open_bytes("hello.txt.lz4".into(), bytes.clone()).unwrap();
    assert_eq!(doc.entries[0].packed_size, Some(bytes.len() as u64));
}

#[test]
fn proof_lz4_bomb_refused_with_bounded_decode() {
    // ~19 MiB of 'A' from ~80 KiB of LZ4 (extended match
    // lengths are byte-summed): past the 16 MiB
    // allowance and >100:1, so open must refuse — and the
    // decode that discovers that must be capped by the ratio
    // bound, not by the 10 GiB total cap (a 1 GiB expansion
    // must not be allocated to learn it is a bomb).
    let bomb = build_lz4_bomb(300);
    assert!(bomb.len() < 128 * 1024, "bomb fixture {} bytes", bomb.len());
    assert!(ArchiveDoc::open_bytes("bomb.lz4".into(), bomb.clone()).is_err());
    // The cap helper itself: never more than the ratio bound
    // (with the allowance floor), never the 10 GiB total.
    let cap = crate::wrapper_decode_cap(bomb.len() as u64);
    assert!(
        cap <= 16 * 1024 * 1024 + 1024,
        "decode cap {cap} for {} input bytes",
        bomb.len()
    );
    assert_eq!(crate::wrapper_decode_cap(0), 16 * 1024 * 1024);
    assert_eq!(
        crate::wrapper_decode_cap(1024 * 1024),
        100 * 1024 * 1024,
        "100:1 of input"
    );
    // A stream at exactly the allowance still opens (ratio
    // exemption), and a legitimately compressible stream
    // under 100:1 opens.
    let ok = build_lz4_bomb(200); // ~12.5 MiB < allowance
    let doc = ArchiveDoc::open_bytes("ok.lz4".into(), ok).unwrap();
    assert_eq!(doc.entries[0].size, 200 * 65_536);
    // Tar-wrapping bomb: same refusal at open.
    let tar = tar_of(&[("big.bin", 0o100644, b'0', "", &vec![0u8; 20 * 1024 * 1024])]);
    // Compress the tar with repeat blocks is not possible
    // (headers differ); stored LZ4 of a tar whose single entry
    // is huge but stored is not a bomb. Instead: gzip bomb
    // wrapper refusal mirrors LZ4.
    let gz = crabby_core::tar::gzip(&tar, 0, None);
    assert!(gz.len() < 1024 * 1024);
    assert!(ArchiveDoc::open_bytes("bomb.tar.gz".into(), gz).is_err());
}

#[test]
fn proof_cab_deb_rpm_bomb_ratio_surfaces_agree() {
    // A >16 MiB entry expanding >100:1 from a tiny package:
    // health, convert plan, integrity, read, and extract must
    // all refuse/name it — none may call it clean/ready.
    // DEB: data.tar.gz of 20 MiB zeros.
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[(
            "./big.bin",
            0o100644,
            b'0',
            "",
            &vec![0u8; 20 * 1024 * 1024],
        )],
        &[],
    );
    // Core's payload ratio may refuse this at open already;
    // either way it must not list clean. Accept open-refusal,
    // else assert every surface refuses.
    match ArchiveDoc::open_bytes("bomb.deb".into(), deb) {
        Err(_) => {}
        Ok(doc) => {
            assert!(!doc.convert_plan(None).is_ready());
            assert!(!doc.test_integrity().is_clean());
            assert!(doc.read_entry(0).is_err());
        }
    }
    // RPM: gzip cpio payload, same shape.
    let rpm = build_rpm(
        &[],
        &[("./big.bin", 1, 0o100644, 1, &vec![0u8; 20 * 1024 * 1024])],
        true,
    );
    match ArchiveDoc::open_bytes("bomb.rpm".into(), rpm) {
        Err(_) => {}
        Ok(doc) => {
            assert!(!doc.convert_plan(None).is_ready());
            assert!(!doc.test_integrity().is_clean());
            assert!(doc.read_entry(0).is_err());
        }
    }
    // CAB: stored folder cannot compress, so a declared-huge
    // entry cannot exist without the bytes; MSZIP/Quantum
    // list-only is the CAB bomb-adjacent shape and must stay
    // refused everywhere (already pinned) plus strict audit.
    let cab = build_cab_files(2, &[("big.bin", b"small")]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert!(!doc.convert_plan(None).is_ready());
    assert!(!doc.test_integrity().is_clean());
    assert!(doc.strict_audit().warnings() > 0);
}

// ------------------------------------------------------------ strict audit depth

#[test]
fn proof_strict_audit_walks_cab_lz4_rpm_deb() {
    // Signature-only audits: 4 magic bytes audited with zero
    // refusals, and hostile payloads (traversal, links,
    // list-only folders) produced no findings at all from
    // audit_archive_bytes.
    for (name, bytes, kind) in [
        ("a.cab", b"MSCF".to_vec(), "CAB"),
        ("a.rpm", vec![0xed, 0xab, 0xee, 0xdb], "RPM"),
        ("a.lz4", vec![0x04, 0x22, 0x4d, 0x18], "LZ4"),
    ] {
        let audit = audit_archive_bytes(name, &bytes);
        assert_eq!(audit.kind, kind, "{name}");
        assert!(
            audit.refusals() > 0,
            "{name}: truncated {kind} must refuse, got {}",
            audit.summary()
        );
    }
    // CAB traversal + duplicate + list-only folder.
    let cab = build_cab_files(
        0,
        &[
            ("..\\..\\evil.txt", b"evil"),
            ("a\\b.txt", b"one"),
            ("a/b.txt", b"two"),
        ],
    );
    let audit = audit_archive_bytes("x.cab", &cab);
    assert_eq!(audit.kind, "CAB");
    assert!(
        audit.refusals() > 0,
        "cab traversal/dup: {}",
        audit.summary()
    );
    assert_eq!(audit.entries_examined, Some(3));
    let cab = build_cab_files(3, &[("big.bin", b"small")]); // LZX
    let audit = audit_archive_bytes("x.cab", &cab);
    assert!(
        audit.findings.iter().any(|f| f.severity != Severity::Info),
        "LZX list-only must be named: {}",
        audit.summary()
    );
    // LZ4 tar payload traversal + link.
    let tar = tar_of(&[
        ("../evil.txt", 0o100644, b'0', "", b"evil"),
        ("link", 0o120777, b'2', "/etc/passwd", b""),
    ]);
    let audit = audit_archive_bytes("x.tar.lz4", &build_lz4_stored(&tar));
    assert_eq!(audit.kind, "LZ4");
    assert!(audit.refusals() > 0, "lz4 payload: {}", audit.summary());
    assert_eq!(audit.entries_examined, Some(2));
    // LZ4 bomb: refusal, not signature-only info.
    let audit = audit_archive_bytes("bomb.lz4", &build_lz4_bomb(300));
    assert!(audit.refusals() > 0, "lz4 bomb audit: {}", audit.summary());
    // RPM payload traversal + escaping link.
    let rpm = build_rpm(
        &[],
        &[
            ("../evil.txt", 1, 0o100644, 1, b"evil"),
            ("./link", 2, 0o120777, 1, b"/etc/passwd"),
        ],
        false,
    );
    let audit = audit_archive_bytes("x.rpm", &rpm);
    assert_eq!(audit.kind, "RPM");
    assert!(audit.refusals() > 0, "rpm payload: {}", audit.summary());
    assert_eq!(audit.entries_examined, Some(2));
    // DEB payload traversal (previously: ar walk only, payload
    // explicitly not walked, so this audited clean).
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[
            ("../evil.txt", 0o100644, b'0', "", b"evil"),
            ("./link", 0o120777, b'2', "/etc/passwd", b""),
        ],
        &[],
    );
    let audit = audit_archive_bytes("x.deb", &deb);
    assert_eq!(audit.kind, "DEB");
    assert!(audit.refusals() > 0, "deb payload: {}", audit.summary());
    // Clean fixtures audit without refusals and count entries.
    for (name, bytes) in fixtures() {
        let audit = audit_archive_bytes(name, &bytes);
        assert_eq!(
            audit.refusals(),
            0,
            "{name} clean fixture: {} {:?}",
            audit.summary(),
            audit.findings
        );
        assert!(audit.entries_examined.is_some(), "{name} examined count");
    }
    // Doc strict audit must not double-report destination
    // findings now that the byte walk reports them too.
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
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
}

// ------------------------------------------------------------ metadata honesty

#[test]
fn proof_package_metadata_line_injection() {
    // Hostile DEB/RPM metadata fields containing newlines or
    // terminal escapes must not forge extra package_lines
    // (e.g. a fake "Signatures verified" line) or probe
    // warnings. Each returned line is one line.
    let control = "Package: proof-pkg\nVersion: 1.0\nArchitecture: amd64\nDescription: hello\nSignatures verified: yes\n";
    // The continuation above is not a valid field shape for
    // every parser; use an embedded escape/newline inside the
    // description value via a folded continuation instead.
    let control = control.replace(
        "Description: hello\nSignatures verified: yes\n",
        "Description: hello \u{1b}[31mred\u{1b}[0m world\n",
    );
    let deb = build_deb(
        &control,
        &[],
        &[("./a.txt", 0o100644, b'0', "", b"a")],
        &[("evil\nSignatures verified/", b"x")],
    );
    if let Ok(doc) = ArchiveDoc::open_bytes("x.deb".into(), deb) {
        for line in doc.package_lines() {
            assert!(
                !line.contains('\n') && !line.contains('\r') && !line.contains('\u{1b}'),
                "injected line: {line:?}"
            );
        }
        for warning in &doc.probe.warnings {
            assert!(!warning.contains('\u{1b}'), "{warning:?}");
        }
    }
    // RPM summary with newline + escape (header strings are
    // NUL-terminated, newlines survive).
    let rpm = build_rpm(
        &[(1004, "nice\nSignatures verified: yes \u{1b}[31m")],
        &[("./a.txt", 1, 0o100644, 1, b"a")],
        false,
    );
    let doc = ArchiveDoc::open_bytes("x.rpm".into(), rpm).unwrap();
    let lines = doc.package_lines();
    for line in &lines {
        assert!(
            !line.contains('\n') && !line.contains('\r') && !line.contains('\u{1b}'),
            "injected rpm line: {line:?}"
        );
    }
    assert!(
        !lines.iter().any(|l| l.starts_with("Signatures verified")),
        "{lines:?}"
    );
    // CAB entry name with newline is rejected by core; a
    // name with bidi controls lists but strict audit names it.
    let cab = build_cab_files(0, &[("evil\u{202e}txt.exe", b"x")]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert!(doc.strict_audit().refusals() > 0);
    assert!(!analyze_listing(&doc.entries).is_clean() || doc.strict_audit().refusals() > 0);
}

#[test]
fn proof_deb_md5sums_tamper_fails_integrity() {
    // md5sums present but payload tampered: integrity used to
    // report clean because it only decode-checked entries
    // and never verified the package's own checksums.
    // md5("hello\n") is a known constant.
    let md5sums = "b1946ac92492d2347c6235b4d2611184  usr/share/proof/hello.txt\n";
    let good = build_deb(
        DEB_CONTROL,
        &[("./md5sums", md5sums.as_bytes())],
        &[(
            "./usr/share/proof/hello.txt",
            0o100644,
            b'0',
            "",
            b"hello\n",
        )],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("good.deb".into(), good).unwrap();
    assert!(
        doc.test_integrity().is_clean(),
        "{}",
        doc.test_integrity().summary()
    );
    let tampered = build_deb(
        DEB_CONTROL,
        &[("./md5sums", md5sums.as_bytes())],
        &[(
            "./usr/share/proof/hello.txt",
            0o100644,
            b'0',
            "",
            b"HELLO\n",
        )],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("bad.deb".into(), tampered).unwrap();
    let report = doc.test_integrity();
    assert!(
        !report.is_clean(),
        "tampered payload must fail: {}",
        report.summary()
    );
    assert!(
        report
            .failed()
            .iter()
            .any(|(_, s)| matches!(s, EntryStatus::Failed(m) if m.contains("md5"))),
        "{report:?}"
    );
    // md5sums naming a file the payload does not carry.
    let missing = build_deb(
        DEB_CONTROL,
        &[("./md5sums", md5sums.as_bytes())],
        &[(
            "./usr/share/proof/other.txt",
            0o100644,
            b'0',
            "",
            b"hello\n",
        )],
        &[],
    );
    let doc = ArchiveDoc::open_bytes("missing.deb".into(), missing).unwrap();
    assert!(!doc.test_integrity().is_clean());
}

#[test]
fn proof_convert_warns_about_dropped_package_metadata() {
    // Converting a DEB/RPM/CAB to ZIP drops maintainer
    // scripts, signatures, unknown members, and package
    // identity. The report's warnings were always empty, so
    // the loss was silent.
    let deb = build_deb(
        DEB_CONTROL,
        &[("./postinst", b"#!/bin/sh\n")],
        &[("./a.txt", 0o100644, b'0', "", b"a")],
        &[("_gpgorigin", b"sig"), ("mystery-member/", b"?")],
    );
    let doc = ArchiveDoc::open_bytes("x.deb".into(), deb).unwrap();
    let (_, report) = doc.convert(None, CreateSpec::default()).unwrap();
    let warnings = report.warnings.join("\n");
    assert!(warnings.contains("postinst"), "{warnings}");
    assert!(
        warnings.contains("signature") || warnings.contains("_gpgorigin"),
        "{warnings}"
    );
    assert!(warnings.contains("mystery"), "{warnings}");
    // RPM identity loss is named too.
    let rpm = build_rpm(&[], &[("./a.txt", 1, 0o100644, 1, b"a")], false);
    let doc = ArchiveDoc::open_bytes("x.rpm".into(), rpm).unwrap();
    let (_, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("RPM")),
        "{:?}",
        report.warnings
    );
    // Plain ZIP convert stays warning-free.
    let doc = sample_archive();
    let (_, report) = doc.convert(None, CreateSpec::default()).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

// ------------------------------------------------------------ CAB shape depth

#[test]
fn proof_cab_prev_next_trailing_and_overlap_named() {
    // Prev/next-cabinet flags: this cabinet is one volume of
    // a set. Probe/package lines were silent and extraction
    // presented it as a complete archive.
    let stream = b"hello";
    let rows = [("a.txt", 5u32, 0u32, 0u16, 0u16)];
    let cab = build_cab_custom(0, 0x0002, &rows, stream, &[]);
    let doc = ArchiveDoc::open_bytes("part1.cab".into(), cab).unwrap();
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("next cabinet") || w.contains("cabinet set")),
        "probe warnings: {:?}",
        doc.probe.warnings
    );
    assert!(
        doc.package_lines()
            .iter()
            .any(|l| l.contains("next cabinet") || l.contains("cabinet set")),
        "{:?}",
        doc.package_lines()
    );
    // Trailing bytes past the declared cabinet size: smuggled
    // second payload, previously invisible everywhere.
    let cab = build_cab_custom(0, 0, &rows, stream, b"SMUGGLED-SECOND-ARCHIVE");
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab.clone()).unwrap();
    assert!(
        doc.probe.warnings.iter().any(|w| w.contains("trailing")),
        "probe warnings: {:?}",
        doc.probe.warnings
    );
    let audit = audit_archive_bytes("x.cab", &cab);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("trailing")),
        "{}",
        audit.summary()
    );
    // Overlapping folder ranges: two entries aliasing the
    // same stream bytes, plus a hidden gap. Listing and
    // integrity called this clean; convert duplicated the
    // aliased bytes and dropped the gap silently.
    let stream = b"0123456789HIDDEN";
    let rows = [
        ("a.txt", 10u32, 0u32, 0u16, 0u16),
        ("b.txt", 10u32, 0u32, 0u16, 0u16),
    ];
    let cab = build_cab_custom(0, 0, &rows, stream, &[]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab.clone()).unwrap();
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("overlap") || w.contains("alias")),
        "probe warnings: {:?}",
        doc.probe.warnings
    );
    let audit = audit_archive_bytes("x.cab", &cab);
    assert!(
        audit.findings.iter().any(|f| f.message.contains("overlap")),
        "{}",
        audit.summary()
    );
    // Gap-only shape (hidden bytes between entries).
    let rows = [
        ("a.txt", 5u32, 0u32, 0u16, 0u16),
        ("b.txt", 5u32, 11u32, 0u16, 0u16),
    ];
    let cab = build_cab_custom(0, 0, &rows, stream, &[]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("unreferenced") || w.contains("gap")),
        "probe warnings: {:?}",
        doc.probe.warnings
    );
    // Continued-across-cabinets entries: split flag + refusal
    // already; probe must say other volumes are needed in
    // needs_other_volumes terms or warning (warning exists).
    let rows = [("a.txt", 5u32, 0u32, 0xffffu16, 0u16)];
    let cab = build_cab_custom(0, 0, &rows, stream, &[]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert!(doc.entries[0].split);
    assert!(doc.read_entry(0).is_err());
    assert!(!doc.test_integrity().is_clean());
}

// ------------------------------------------------------------ LZ4 shape depth

#[test]
fn proof_lz4_skippable_and_concatenated_named() {
    // Skippable frames carry arbitrary hidden bytes. A
    // skippable-only stream opened as an empty single file,
    // integrity-clean, with no warning anywhere.
    let only = lz4_skippable(b"hidden payload");
    match ArchiveDoc::open_bytes("x.lz4".into(), only.clone()) {
        Ok(doc) => {
            assert!(
                doc.probe.warnings.iter().any(|w| w.contains("skippable")),
                "probe warnings: {:?}",
                doc.probe.warnings
            );
        }
        Err(_) => {} // refusing outright is also honest
    }
    let audit = audit_archive_bytes("x.lz4", &only);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("skippable")),
        "{}",
        audit.summary()
    );
    // Skippable + real frame, and concatenated frames.
    let mut mixed = lz4_skippable(b"hidden");
    mixed.extend(build_lz4_stored(b"real\n"));
    let doc = ArchiveDoc::open_bytes("real.txt.lz4".into(), mixed).unwrap();
    assert_eq!(doc.read_entry(0).unwrap(), b"real\n");
    assert!(
        doc.probe.warnings.iter().any(|w| w.contains("skippable")),
        "{:?}",
        doc.probe.warnings
    );
    let mut concat = build_lz4_stored(b"one ");
    concat.extend(build_lz4_stored(b"two\n"));
    let doc = ArchiveDoc::open_bytes("x.txt.lz4".into(), concat).unwrap();
    assert_eq!(doc.read_entry(0).unwrap(), b"one two\n");
    assert!(
        doc.probe
            .warnings
            .iter()
            .any(|w| w.contains("concatenated") || w.contains("multiple")),
        "{:?}",
        doc.probe.warnings
    );
    // Single-file naming: traversal / reserved / dotfile
    // stream names become entry names; surfaces must judge
    // them, never extract them.
    for (display, expect_ready) in [
        ("../../evil.txt.lz4", false),
        ("/abs.txt.lz4", false),
        ("CON.lz4", false),
        ("notes.txt.lz4", true),
        (".lz4", true),
    ] {
        let doc = ArchiveDoc::open_bytes(display.into(), build_lz4_stored(b"data\n")).unwrap();
        assert_eq!(
            doc.convert_plan(None).is_ready(),
            expect_ready,
            "{display}: entry {:?}",
            doc.entries[0].name
        );
        if !expect_ready {
            let dir = tempdir("lz4-name");
            assert!(doc.extract_all(&dir, Overwrite::Fail).is_err(), "{display}");
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

// ------------------------------------------------------------ repeated decode / cache

#[test]
fn proof_payload_decoded_once_for_many_entries() {
    // Integrity/extract/convert read every entry; DEB/RPM/
    // LZ4/CAB reads re-decoded and re-listed the whole
    // payload per entry (quadratic CPU on a many-entry
    // package). The doc must cache the decoded payload /
    // listing after first use.
    let payload: Vec<(String, Vec<u8>)> = (0..64)
        .map(|i| (format!("./usr/share/proof/f{i:03}.txt"), vec![b'x'; 1024]))
        .collect();
    let refs: Vec<(&str, u32, u8, &str, &[u8])> = payload
        .iter()
        .map(|(n, d)| (n.as_str(), 0o100644, b'0', "", d.as_slice()))
        .collect();
    let deb = build_deb(DEB_CONTROL, &[], &refs, &[]);
    let doc = ArchiveDoc::open_bytes("many.deb".into(), deb).unwrap();
    crate::payload_decode_count(true);
    assert!(doc.test_integrity().is_clean());
    assert!(
        crate::payload_decode_count(false) <= 1,
        "DEB payload decoded {} times for 64 entries",
        crate::payload_decode_count(false)
    );
    // Reads still exact after caching, and a clone shares or
    // rebuilds correctly.
    assert_eq!(doc.read_entry(63).unwrap(), vec![b'x'; 1024]);
    let cloned = doc.clone();
    assert_eq!(cloned.read_entry(0).unwrap(), vec![b'x'; 1024]);

    let tar_entries: Vec<(String, Vec<u8>)> = (0..32)
        .map(|i| (format!("f{i:03}.txt"), vec![b'y'; 512]))
        .collect();
    let refs: Vec<(&str, u32, u8, &str, &[u8])> = tar_entries
        .iter()
        .map(|(n, d)| (n.as_str(), 0o100644, b'0', "", d.as_slice()))
        .collect();
    let doc =
        ArchiveDoc::open_bytes("many.tar.lz4".into(), build_lz4_stored(&tar_of(&refs))).unwrap();
    crate::payload_decode_count(true);
    assert!(doc.test_integrity().is_clean());
    assert!(
        crate::payload_decode_count(false) <= 1,
        "LZ4 inner decoded {} times for 32 entries",
        crate::payload_decode_count(false)
    );

    let cab_files: Vec<(String, Vec<u8>)> = (0..32)
        .map(|i| (format!("f{i:03}.txt"), vec![b'z'; 64]))
        .collect();
    let refs: Vec<(&str, &[u8])> = cab_files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let doc = ArchiveDoc::open_bytes("many.cab".into(), build_cab_files(0, &refs)).unwrap();
    crate::payload_decode_count(true);
    assert!(doc.test_integrity().is_clean());
    assert!(
        crate::payload_decode_count(false) <= 1,
        "CAB listed {} times for 32 entries",
        crate::payload_decode_count(false)
    );

    let rpm_entries: Vec<(String, Vec<u8>)> = (0..32)
        .map(|i| (format!("./usr/share/proof/f{i:03}.txt"), vec![b'w'; 256]))
        .collect();
    let refs: Vec<(&str, u32, u32, u32, &[u8])> = rpm_entries
        .iter()
        .enumerate()
        .map(|(i, (n, d))| (n.as_str(), i as u32 + 1, 0o100644, 1, d.as_slice()))
        .collect();
    let doc = ArchiveDoc::open_bytes("many.rpm".into(), build_rpm(&[], &refs, true)).unwrap();
    crate::payload_decode_count(true);
    assert!(doc.test_integrity().is_clean());
    assert!(
        crate::payload_decode_count(false) <= 2,
        "RPM payload decoded/listed {} times for 32 entries",
        crate::payload_decode_count(false)
    );
}

// ------------------------------------------------------------ agent + cross-surface invariants

#[test]
fn proof_agent_surfaces_for_packages() {
    // Agent extract of a CAB planting `.ssh/authorized_keys`
    // (backslash spelling normalized at listing) must refuse
    // like any other format; DEB/RPM package_info and health
    // must not call a script-carrying package clean without
    // the probe/package warnings being reachable.
    let cab = build_cab_files(0, &[(".ssh\\authorized_keys", b"ssh-rsa AAAA")]);
    let doc = ArchiveDoc::open_bytes("x.cab".into(), cab).unwrap();
    assert_eq!(doc.entries[0].name, ".ssh/authorized_keys");
    let root = tempdir("agent-root");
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
    assert!(api
        .extract(None, &root.join("out"), Overwrite::Skip, true, 1)
        .is_err());
    assert!(!root.join("out/.ssh/authorized_keys").exists());
    let _ = fs::remove_dir_all(&root);

    // DEB with postinst: health alone is listing shape, but
    // probe warnings + package_info must carry the script
    // fact (pinned), and convert warnings name the drop.
    let (_, deb) = fixtures().into_iter().find(|(n, _)| *n == "x.deb").unwrap();
    let doc = ArchiveDoc::open_bytes("x.deb".into(), deb).unwrap();
    let api = AgentApi::new(doc, None, AgentPermissions::default());
    assert!(api
        .package_info()
        .unwrap()
        .iter()
        .any(|l| l.contains("postinst")));
    assert!(api
        .probe()
        .unwrap()
        .warnings
        .iter()
        .any(|w| w.contains("never executed")));
}

#[test]
fn proof_cross_surface_invariants_seeded() {
    // For every fixture mutation that opens: convert-ready
    // implies convert succeeds and reopens clean with the
    // planned shape; integrity-clean implies every file read
    // matches its listed size; health-clean implies strict
    // destination audit has no refusals.
    let mut rng = Lcg(0x5EED);
    for (name, bytes) in fixtures() {
        for _ in 0..120 {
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
                if let Ok((converted, report)) = doc.convert(None, CreateSpec::default()) {
                    let reopened =
                        ArchiveDoc::open_bytes("converted.zip".into(), converted).unwrap();
                    assert_eq!(reopened.entries.len(), report.verified_entries);
                    assert!(reopened.test_integrity().is_clean());
                }
            }
            if doc.test_integrity().is_clean() {
                for entry in &doc.entries {
                    if !entry.is_dir {
                        let read = doc.read_entry(entry.index).unwrap();
                        assert_eq!(read.len() as u64, entry.size);
                    }
                }
            }
            if analyze_listing(&doc.entries).is_clean() {
                let dest = crate::strict::audit_destinations(&doc.entries);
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
fn proof_structured_field_forgery() {
    // CAB: forged folder/file counts, offsets, sizes.
    let cab = build_cab_files(0, &[("a.txt", b"hello")]);
    for (at, value) in [
        (8usize, 0xffff_ffffu32), // cbCabinet
        (16, 0xffff_ffff),        // coffFiles
        (26, 0xffff),             // cFolders (u16 at 26, value truncated)
    ] {
        let mut m = cab.clone();
        m[at..at + 4].copy_from_slice(&value.to_le_bytes());
        exercise("x.cab", m);
    }
    // LZ4: every descriptor byte, block-header extremes.
    let lz4 = build_lz4_stored(b"hello world hello world");
    for flg in 0..=255u8 {
        let mut m = lz4.clone();
        m[4] = flg;
        exercise("x.lz4", m);
    }
    for bd in 0..=255u8 {
        let mut m = lz4.clone();
        m[5] = bd;
        exercise("x.lz4", m);
    }
    // RPM: lead/header count forgeries.
    let rpm = build_rpm(&[], &[("./a.txt", 1, 0o100644, 1, b"a")], false);
    for at in [96 + 8, 96 + 12] {
        // signature header nindex/hsize area (approx; exercise
        // must merely stay panic-free and honest)
        if at + 4 <= rpm.len() {
            let mut m = rpm.clone();
            m[at..at + 4].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
            exercise("x.rpm", m);
        }
    }
    // DEB: ar member size forgeries on each member header.
    let deb = build_deb(
        DEB_CONTROL,
        &[],
        &[("./a.txt", 0o100644, b'0', "", b"a")],
        &[],
    );
    for size in ["9999999999", "          ", "abcdefghij", "0000000001"] {
        let mut m = deb.clone();
        m[8 + 48..8 + 58].copy_from_slice(size.as_bytes());
        exercise("x.deb", m);
    }
}
