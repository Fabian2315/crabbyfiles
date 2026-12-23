//! Seeded corpus hostile depth (Archive chunk-4): structured
//! and random mutations over every locally-fixturable format,
//! asserting *invariants* rather than merely "no panic":
//!
//! - a listing never exceeds the entry cap and its declared
//!   totals never wrap (overflow is reported, not hidden);
//! - integrity `is_clean` implies nothing failed *and*
//!   nothing was skipped;
//! - a convert/edit plan that says ready either converts to
//!   bytes that reopen with the planned shape, or fails with
//!   an error — never panics, never reports unverified bytes;
//! - extraction of a mutated archive writes only inside the
//!   destination (a sentinel sibling is never touched);
//! - the strict audit and the probe agree with the listing
//!   on the shapes they both claim (split volumes, counts).
//!
//! Deterministic LCG seeds only: this is a regression net with
//! exact reproducers, not a fuzzer. Real fuzz-corpus and
//! third-party-binary interop remain owed (see README).

use super::*;
use crate::strict::{audit_archive_bytes, audit_destinations, declared_totals};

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

fn item(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: Some(1_700_000_000),
    }
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let items = vec![
        CreateItem {
            archive_name: "docs/".into(),
            data: vec![],
            is_dir: true,
            modified_unix: Some(1_700_000_000),
        },
        item(
            "docs/hello.txt",
            b"hello crabby archive, hello hostile corpus",
        ),
        item(
            "data.bin",
            &(0..300u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        ),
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
    let ar = {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in [
            ("debian-binary/", &b"2.0\n"[..]),
            ("control.tar.xz/", b"nested"),
        ] {
            out.extend(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                    0,
                    0,
                    0,
                    0o100644,
                    data.len()
                )
                .into_bytes(),
            );
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    };
    let cpio = {
        let mut out = Vec::new();
        for (name, mode, data) in [
            ("init", 0o100755u32, &b"#!/bin/sh\n"[..]),
            ("link", 0o120777, b"init"),
            ("TRAILER!!!", 0, b""),
        ] {
            out.extend(
                format!(
                    "070701{:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                    1,
                    0,
                    0,
                    1,
                    1_700_000_000u64,
                    data.len(),
                    0,
                    0,
                    0,
                    0,
                    name.len() + 1,
                    0
                )
                .into_bytes(),
            );
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        out
    };
    vec![
        ("x.zip", mk(CreateFormat::Zip)),
        ("x.tar", mk(CreateFormat::Tar)),
        ("x.tar.gz", mk(CreateFormat::TarGz)),
        ("x.tar.xz", mk(CreateFormat::TarXz)),
        ("x.tar.bz2", mk(CreateFormat::TarBz2)),
        ("x.7z", mk(CreateFormat::SevenZip)),
        ("x.deb", ar),
        ("x.cpio", cpio),
    ]
}

/// Every invariant that must hold for any bytes that open.
fn exercise(name: &str, data: Vec<u8>) {
    let probe = probe_archive(name, &data);
    let audit = audit_archive_bytes(name, &data);
    assert!(audit.findings.len() <= crate::strict::MAX_FINDINGS);
    let Ok(doc) = ArchiveDoc::open_bytes(name.to_string(), data) else {
        return;
    };
    assert!(doc.entries.len() <= MAX_LISTED_ENTRIES, "{name}: entry cap");
    // Probe/listing agreement on split shape.
    if probe.needs_other_volumes() {
        assert!(doc.probe.needs_other_volumes(), "{name}: split agreement");
    }
    let totals = declared_totals(&doc.entries);
    if let Some(total) = totals.total_unpacked {
        assert_eq!(total, doc.total_unpacked(), "{name}: totals agree");
    }
    let dest = audit_destinations(&doc.entries);
    assert_eq!(dest.totals.entries, doc.entries.len());
    let _ = doc.listing_summary();
    let _ = analyze_listing(&doc.entries);
    let _ = doc.strict_audit();
    // Integrity honesty: clean means verified, not skipped.
    if doc.total_unpacked() <= 2 * 1024 * 1024 {
        let report = doc.test_integrity();
        if report.is_clean() {
            assert_eq!(report.skipped_count(), 0, "{name}: clean but skipped");
            assert!(report.failed().is_empty(), "{name}: clean but failed");
        }
        if report.skipped_count() > 0 || !report.failed().is_empty() {
            assert!(!report.is_clean(), "{name}: skipped/failed but clean");
        }
    }
    // Convert honesty: a ready plan converts to reopenable
    // bytes of the planned shape, or errors. Bounded by the
    // plan's own total so a forged size cannot make the
    // corpus allocate.
    let plan = doc.convert_plan(None);
    if plan.is_ready() && plan.total_unpacked <= 1024 * 1024 {
        if let Ok((bytes, report)) = doc.convert(None, CreateSpec::default()) {
            let reopened = ArchiveDoc::open_bytes("converted.zip".into(), bytes)
                .expect("converted bytes reopen");
            assert_eq!(reopened.entries.len(), report.verified_entries);
            assert_eq!(reopened.total_unpacked(), plan.total_unpacked);
            assert!(reopened.test_integrity().is_clean());
        }
    }
    for entry in doc.entries.iter().take(6) {
        if !entry.is_dir && entry.size <= 256 * 1024 {
            if let Ok(bytes) = doc.read_entry(entry.index) {
                assert_eq!(bytes.len() as u64, entry.size, "{name}: read size");
            }
            let _ = doc.preview_entry(entry.index, 128);
        }
    }
}

#[test]
fn corpus_every_byte_truncation_and_flip_small_fixtures() {
    // The two smallest fixtures get exhaustive single-byte
    // treatment; the rest are covered by the seeded sweeps.
    for (name, bytes) in fixtures()
        .into_iter()
        .filter(|(name, _)| matches!(*name, "x.deb" | "x.cpio"))
    {
        for len in 0..=bytes.len() {
            exercise(name, bytes[..len].to_vec());
        }
        for pos in 0..bytes.len() {
            for pattern in [0xffu8, 0x00, 0x80] {
                let mut mutated = bytes.clone();
                mutated[pos] = pattern;
                exercise(name, mutated);
            }
        }
    }
}

#[test]
fn corpus_seeded_mutations_all_formats() {
    for (name, bytes) in fixtures() {
        for seed in [1u64, 0x2545_f491, 0x9e37_79b9, 42] {
            let mut rng = Lcg(seed ^ bytes.len() as u64);
            for _ in 0..250 {
                let mut mutated = bytes.clone();
                // Mix of point mutations, truncations, and
                // appended garbage (smuggling shape).
                match rng.below(4) {
                    0 => {
                        let len = rng.below(mutated.len() + 1);
                        mutated.truncate(len);
                    }
                    1 => {
                        for _ in 0..1 + rng.below(16) {
                            let at = rng.below(mutated.len());
                            mutated[at] = rng.next() as u8;
                        }
                    }
                    2 => {
                        let at = rng.below(mutated.len());
                        let run = 1 + rng.below(32);
                        for i in 0..run {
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
        }
    }
}

#[test]
fn corpus_structured_field_forgery() {
    let fixtures = fixtures();
    let get = |name: &str| fixtures.iter().find(|(n, _)| *n == name).unwrap().1.clone();
    // ZIP: forge EOCD count/size/offset to extremes.
    let zip = get("x.zip");
    let eocd = zip.len() - 22;
    for (offset, value) in [(8usize, 0xffffu16), (10, 0xffff), (8, 0), (10, 0)] {
        let mut m = zip.clone();
        m[eocd + offset..eocd + offset + 2].copy_from_slice(&value.to_le_bytes());
        exercise("x.zip", m);
    }
    for (offset, value) in [
        (12usize, 0xffff_ffffu32),
        (16, 0xffff_ffff),
        (12, 0),
        (16, 0),
        (16, 1),
    ] {
        let mut m = zip.clone();
        m[eocd + offset..eocd + offset + 4].copy_from_slice(&value.to_le_bytes());
        let audit = audit_archive_bytes("x.zip", &m);
        assert!(
            audit.refusals() > 0 || !audit.findings.is_empty(),
            "forged zip field at {offset}={value:#x} must not audit clean"
        );
        exercise("x.zip", m);
    }
    // TAR: forge size fields (octal extremes, base-256) with
    // the checksum repaired, so only the size logic can save us.
    let tar = get("x.tar");
    for size_field in [
        b"77777777777\0".as_slice(),
        b"00000000000\0".as_slice(),
        &[0xffu8; 12],
        &[0x80u8, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        b"not-octal!!\0".as_slice(),
    ] {
        let mut m = tar.clone();
        m[124..136].copy_from_slice(size_field);
        for i in 148..156 {
            m[i] = b' ';
        }
        let sum: u64 = m[..512].iter().map(|&b| b as u64).sum();
        m[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        exercise("x.tar", m);
    }
    // gzip: every flag byte.
    let gz = get("x.tar.gz");
    for flags in 0..=255u8 {
        let mut m = gz.clone();
        m[3] = flags;
        exercise("x.tar.gz", m);
    }
    // ar: forge member size digits.
    let ar = get("x.deb");
    for size in ["9999999999", "          ", "abcdefghij", "0000000001"] {
        let mut m = ar.clone();
        m[8 + 48..8 + 58].copy_from_slice(size.as_bytes());
        exercise("x.deb", m);
    }
    // cpio: forge namesize/filesize hex fields.
    let cpio = get("x.cpio");
    for (at, value) in [
        (6 + 11 * 8, "ffffffff"),
        (6 + 11 * 8, "00000000"),
        (6 + 6 * 8, "ffffffff"),
        (6 + 6 * 8, "zzzzzzzz"),
        (6, "ffffffff"),
    ] {
        let mut m = cpio.clone();
        m[at..at + 8].copy_from_slice(value.as_bytes());
        exercise("x.cpio", m);
    }
}

#[test]
fn corpus_extraction_never_escapes_destination() {
    // Mutated ZIP/TAR extractions: whatever lands, it lands
    // inside dest; the sentinel sibling is never touched and
    // no entry materializes outside.
    let base = std::env::temp_dir().join(format!(
        "crabby-archive-corpus-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let dest = base.join("dest");
    let sentinel = base.join("sentinel.txt");
    fs::create_dir_all(&dest).unwrap();
    fs::write(&sentinel, b"untouched").unwrap();
    let mut rng = Lcg(0xc0ffee);
    for (name, bytes) in fixtures()
        .into_iter()
        .filter(|(name, _)| matches!(*name, "x.zip" | "x.tar"))
    {
        for _ in 0..120 {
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
            // Nothing new beside dest/ and sentinel.txt.
            let siblings: Vec<String> = fs::read_dir(&base)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(siblings.len(), 2, "escape created {siblings:?}");
        }
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn corpus_name_shapes_against_brute_force() {
    // Random listings: duplicate/collision/file-parent
    // findings checked against naive O(n^2) definitions.
    let components = [
        "a", "A", "a.", "a ", "CON", "con.txt", "..", ".", "docs", "Docs", "x.txt", "X.TXT", "é",
        "b",
    ];
    let mut rng = Lcg(12345);
    for _ in 0..300 {
        let n = rng.below(12);
        let mut entries = Vec::new();
        for i in 0..n {
            let depth = 1 + rng.below(3);
            let name = (0..depth)
                .map(|_| components[rng.below(components.len())])
                .collect::<Vec<_>>()
                .join("/");
            let is_dir = rng.below(4) == 0;
            entries.push(EntryView {
                index: i,
                name: if is_dir { format!("{name}/") } else { name },
                size: rng.next() % 1000,
                packed_size: Some(rng.next() % 1000),
                is_dir,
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
            });
        }
        let audit = audit_destinations(&entries);
        // Brute-force duplicates.
        let mut want_dups: Vec<String> = Vec::new();
        for e in &entries {
            let key = e.name.trim_end_matches('/');
            let same: Vec<_> = entries
                .iter()
                .filter(|o| o.name.trim_end_matches('/') == key)
                .collect();
            if same.len() > 1
                && !same.iter().all(|o| o.is_dir && !o.dir_carries_payload())
                && !want_dups.contains(&key.to_string())
            {
                want_dups.push(key.to_string());
            }
        }
        want_dups.sort();
        assert_eq!(audit.duplicate_names, want_dups);
        // Health analysis must agree on duplicates too.
        assert_eq!(analyze_listing(&entries).duplicate_names, want_dups);
        // Fold idempotence + collision symmetry on every pair.
        for a in &entries {
            let fold = crate::strict::windows_fold(&a.name);
            assert_eq!(crate::strict::windows_fold(&fold), fold);
            for b in &entries {
                assert_eq!(
                    crate::strict::names_collide_windows(&a.name, &b.name),
                    crate::strict::names_collide_windows(&b.name, &a.name)
                );
            }
        }
        // Totals vs brute force (small sizes cannot overflow).
        let totals = declared_totals(&entries);
        let want: u64 = entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
        assert_eq!(totals.total_unpacked, Some(want));
    }
}

#[test]
fn corpus_create_preflight_against_brute_force() {
    let names = [
        "a", "A", "a/b", "a/b/c", "docs", "docs/x", "x", "x/y", "con", "b.",
    ];
    let mut rng = Lcg(999);
    for _ in 0..300 {
        let n = rng.below(8);
        let items: Vec<CreateItem> = (0..n)
            .map(|_| CreateItem {
                archive_name: names[rng.below(names.len())].into(),
                data: vec![1, 2, 3],
                is_dir: rng.below(3) == 0,
                modified_unix: None,
            })
            .collect();
        let pf = preflight_create(&items);
        // Brute-force file-is-parent set, on the destination
        // fold preflight judges by: `A` file + `a/b/c` is
        // file-is-parent on case-insensitive filesystems.
        let files: Vec<String> = items
            .iter()
            .filter(|i| !i.is_dir)
            .map(|i| crate::analysis::destination_fold(&i.archive_name))
            .collect();
        let mut want: Vec<String> = Vec::new();
        for item in &items {
            let key = crate::analysis::destination_fold(&item.archive_name);
            for file in &files {
                if key.len() > file.len()
                    && key.starts_with(file.as_str())
                    && key[file.len()..].starts_with('/')
                    && !want.contains(file)
                {
                    want.push(file.clone());
                }
            }
        }
        let got: Vec<String> = pf
            .problems
            .iter()
            .filter_map(|p| match p {
                CreateProblem::FileIsParent(name) => Some(name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(got.len(), want.len(), "{items:?}");
        for name in &want {
            assert!(got.contains(name), "{name} missing from {got:?}");
        }
        // Ready preflight => writer accepts the same set.
        if pf.is_ready() && !items.is_empty() {
            assert!(create_archive(CreateSpec::default(), &items).is_ok());
        }
    }
}
