//! Deterministic hostile-input sweeps (Leap-5): truncation and
//! mutation over every format this crate can fixture locally
//! (ZIP, TAR, TAR.GZ, TAR.XZ, 7z, ar/.deb, cpio newc, gzip, xz,
//! encrypted ZIP). No panics, no unbounded allocation: anything
//! that still opens must list within the entry cap, and reads /
//! integrity tests in the sweep are gated on declared sizes so a
//! mutated size field cannot make the sweep itself allocate
//! gigabytes. This is a regression net, not a fuzzer: coverage
//! is deterministic and bounded, and real fuzz-corpus /
//! WinRAR / 7-Zip-binary interop remain owed (see README).

use super::*;
use crate::probe::detect_split_volume;

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let items = vec![
        CreateItem {
            archive_name: "docs".into(),
            data: vec![],
            is_dir: true,
            modified_unix: Some(1_700_000_000),
        },
        CreateItem {
            archive_name: "docs/hello.txt".into(),
            data: b"hello crabby archive ".repeat(20),
            is_dir: false,
            modified_unix: Some(1_700_000_000),
        },
        CreateItem {
            archive_name: "data.bin".into(),
            data: (0..2000u32).map(|i| (i % 251) as u8).collect(),
            is_dir: false,
            modified_unix: None,
        },
    ];
    let mk = |format| {
        create_archive(
            CreateSpec {
                format,
                level: CompressionLevel::Normal,
            },
            &items,
        )
        .unwrap()
    };
    // Minimal cpio newc with one file + trailer.
    let cpio = {
        let mut out = Vec::new();
        let mut entry = |name: &str, data: &[u8]| {
            let namesize = name.len() + 1;
            let header = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1, 0o100644, 0, 0, 1, 1_700_000_000u32, data.len(), 0, 0, 0, 0, namesize, 0
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        };
        entry("hello.txt", b"cpio hello");
        entry("TRAILER!!!", b"");
        out
    };
    // ZipCrypto-encrypted stored entry (same fixture as the
    // agent convert test): password path must fail honestly.
    const HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
    let encrypted_zip: Vec<u8> = (0..HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
        .collect();
    vec![
        ("x.zip", mk(CreateFormat::Zip)),
        ("x.tar", mk(CreateFormat::Tar)),
        ("x.tar.gz", mk(CreateFormat::TarGz)),
        ("x.tar.xz", mk(CreateFormat::TarXz)),
        ("x.7z", mk(CreateFormat::SevenZip)),
        ("x.deb", {
            let doc = sample_deb_archive();
            // Rebuild ar bytes via the sample's known shape is
            // overkill; probe/open the retained bytes indirectly
            // is not possible, so use a minimal ar archive here.
            drop(doc);
            let mut ar = b"!<arch>\n".to_vec();
            let member = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                "debian-binary/", 1_700_000_000u64, 0, 0, 0o100644, 4
            );
            ar.extend_from_slice(member.as_bytes());
            ar.extend_from_slice(b"2.0\n");
            ar
        }),
        ("x.cpio", cpio),
        (
            "x.gz",
            gzip_level(b"single file payload ".repeat(30).as_slice(), 0, None, 6),
        ),
        (
            "x.xz",
            crabby_core::xz::encode_xz(
                b"single file payload ".repeat(30).as_slice(),
                1 << 20,
                true,
            )
            .unwrap(),
        ),
        ("enc.zip", encrypted_zip),
    ]
}

/// Exercise every read-only surface that must be panic-free on
/// hostile bytes. Bounded by declared sizes (see module docs).
fn exercise(name: &str, data: Vec<u8>) {
    let _ = probe_archive(name, &data);
    // Strict audit walks the same hostile bytes through its
    // own parsers; it must be panic-free even where open
    // refuses (round 5 found audit-only overflow panics the
    // sweep could not see).
    let _ = audit_archive_bytes(name, &data);
    let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), data) else {
        return;
    };
    assert!(doc.entries.len() <= MAX_LISTED_ENTRIES, "{name}: entry cap");
    let _ = doc.listing_summary();
    let _ = analyze_listing(&doc.entries);
    let _ = doc.strict_audit();
    let _ = doc.visible_entries("type:file size:>1", SortKey::SizeDesc);
    let _ = doc.convert_plan(None);
    if doc.total_unpacked() <= 2 * 1024 * 1024 {
        let _ = doc.test_integrity();
    }
    for entry in doc.entries.iter().take(8) {
        if !entry.is_dir && entry.size <= 256 * 1024 {
            let _ = doc.read_entry(entry.index);
            let _ = doc.preview_entry(entry.index, 256);
            // Wrong password must fail honestly, never panic or
            // return garbage as success for encrypted entries.
            let _ = doc.read_entry_with_password(entry.index, Some(b"wrong-password"));
        }
    }
}

#[test]
fn hostile_truncation_sweep_no_panics() {
    for (name, bytes) in fixtures() {
        // Every short truncation, then a stride to full length.
        let mut lens: Vec<usize> = (0..bytes.len().min(96)).collect();
        let stride = (bytes.len() / 96).max(1);
        let mut len = 96;
        while len < bytes.len() {
            lens.push(len);
            len += stride;
        }
        for len in lens {
            exercise(name, bytes[..len].to_vec());
        }
        exercise(name, bytes);
    }
}

#[test]
fn hostile_mutation_sweep_no_panics() {
    for (name, bytes) in fixtures() {
        // Single-byte corruption at a stride, two patterns.
        let stride = (bytes.len() / 192).max(1);
        let mut pos = 0;
        while pos < bytes.len() {
            for pattern in [0xffu8, 0x00] {
                let mut mutated = bytes.clone();
                mutated[pos] ^= pattern.max(1);
                if pattern == 0 {
                    mutated[pos] = 0;
                }
                exercise(name, mutated);
            }
            pos += stride;
        }
        // Deterministic multi-byte mutations (LCG, fixed seed).
        let mut state: u64 = 0x2545_f491_4f6c_dd1d ^ (bytes.len() as u64);
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..400 {
            let mut mutated = bytes.clone();
            for _ in 0..1 + next() % 8 {
                let at = next() % mutated.len();
                mutated[at] = next() as u8;
            }
            exercise(name, mutated);
        }
    }
}

#[test]
fn hostile_text_surfaces_no_panics() {
    // Prefs / query / name helpers on hostile text: strict prefs
    // must fail closed, never panic or partially apply.
    let samples = [
        "",
        "=",
        "format",
        "format=",
        "=zip",
        "format=zip\nformat=tar\n",
        "recent=\n",
        "future=\u{1f600}\n",
        "ke y=value\n",
        "level=fast\r\nsort=name\r\n",
        "\u{0}format=zip\n",
    ];
    for sample in samples {
        let prefs = parse_archive_prefs(sample);
        let _ = serialize_archive_prefs(&prefs);
        if prefs.load_failed {
            assert_eq!(prefs.spec, CreateSpec::default(), "{sample:?}");
        }
    }
    let many_unknown: String = (0..200).map(|i| format!("future{i}=x\n")).collect();
    assert!(parse_archive_prefs(&many_unknown).load_failed);
    // Glob/query with pathological patterns stays bounded.
    let doc = sample_archive();
    for query in [
        "*",
        "**",
        "*a*a*a*a*b",
        "size:>999999999999999999gb",
        "ext:",
        "type:",
    ] {
        let _ = doc.visible_entries(query, SortKey::Name);
    }
    for name in [
        "",
        ".",
        "..",
        "ééa",
        "a.zip.999999999999999999999",
        "x.part999999999999.rar",
    ] {
        let _ = detect_split_volume(name);
        let _ = converted_name(name, CreateSpec::default());
        let _ = probe_archive(name, b"garbage");
    }
}
