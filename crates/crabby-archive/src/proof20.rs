//! Proof/depth round 20: hostile/false-ready shapes rounds
//! 1-19 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-20 commit/report.

use super::*;
use crate::probe::{detect_split_volume, probe_archive, ArchiveProbe, SplitVolume, ZipProbe};
use crate::strict::{
    audit_ar, audit_archive_bytes, audit_cpio, audit_gzip, audit_tar, audit_zip,
    classify_entry_name, find_name_collisions, names_collide_windows, NameClass,
};

fn item20(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged20(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc20(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item20("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra20(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}
fn any_non_info20(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
}
fn tempdir20(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof20-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One ZIP entry, caller-chosen name/payload/method/flags/
/// extras/host+attrs/version-needed. CRC and sizes describe
/// the payload unless the caller patches afterwards.
#[allow(clippy::too_many_arguments)]
fn zip20(
    name: &[u8],
    payload: &[u8],
    method: u16,
    flags: u16,
    local_extra: &[u8],
    central_extra: &[u8],
    version_made_by: u16,
    ext_attrs: u32,
    version_needed: u16,
) -> Vec<u8> {
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(local_extra);
    out.extend_from_slice(payload);
    let cd_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&version_made_by.to_le_bytes());
    out.extend_from_slice(&version_needed.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&ext_attrs.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset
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
fn zip_plain20() -> Vec<u8> {
    zip20(b"a.txt", b"hi", 0, 0, &[], &[], 20, 0, 20)
}

fn tar_block20(
    name: &[u8],
    typeflag: u8,
    declared: usize,
    body: &[u8],
    mutate: &dyn Fn(&mut [u8; 512]),
) -> Vec<u8> {
    let mut block = [0u8; 512];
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
    mutate(&mut block);
    let sum: u32 = block.iter().map(|&b| b as u32).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = block.to_vec();
    out.extend_from_slice(body);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}
fn tar20(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax20(records: &[(&str, &str)]) -> Vec<u8> {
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
fn gzip20(flags: u8, name: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags];
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0, 255]);
    if let Some(name) = name {
        out.extend_from_slice(name);
        out.push(0);
    }
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

// ------------------------------------------------------------ ZIP

#[test]
fn proof20_zip_fake_eocd_appended() {
    // A second, empty EOCD appended after the real one
    // (as comment or bare): last-match directory location
    // follows the fake, listing follows the real one, and
    // neither audit nor probe names the ambiguity.
    let mut data = zip_plain20();
    let eocd = data.len() - 22;
    data[eocd + 20..eocd + 22].copy_from_slice(&22u16.to_le_bytes());
    let fake_at = data.len() as u32;
    data.extend_from_slice(b"PK\x05\x06");
    data.extend_from_slice(&[0u8; 8]); // disks + counts zero
    data.extend_from_slice(&0u32.to_le_bytes()); // CD size
    data.extend_from_slice(&fake_at.to_le_bytes()); // CD offset
    data.extend_from_slice(&0u16.to_le_bytes());
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal
                && (f.message.contains("end-of-central") || f.message.contains("EOCD"))),
        "fake appended EOCD not refused: {:?}",
        audit.findings
    );
    let probe = probe_archive("x.zip", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("EOCD") || w.contains("end-of-central") || w.contains("ambiguous")),
        "fake appended EOCD probed plain: {:?}",
        probe.warnings
    );
    // Bare appended fake (real EOCD comment length zero).
    let mut data = zip_plain20();
    let fake_at = data.len() as u32;
    data.extend_from_slice(b"PK\x05\x06");
    data.extend_from_slice(&[0u8; 8]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&fake_at.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal
                && (f.message.contains("end-of-central") || f.message.contains("EOCD"))),
        "bare fake EOCD not refused: {:?}",
        audit.findings
    );
    let probe = probe_archive("x.zip", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("EOCD") || w.contains("end-of-central") || w.contains("ambiguous")),
        "bare fake EOCD probed plain: {:?}",
        probe.warnings
    );
    // The whole-archive audit must not quote the fake
    // directory's zero entries beside a one-entry listing.
    let audit = audit_archive_bytes("x.zip", &data);
    assert!(
        audit.entries_examined == Some(1) || any_non_info20(&audit.findings),
        "fake EOCD audit walked {:?} entries clean: {:?}",
        audit.entries_examined,
        audit.findings
    );
    let probe = probe_archive("x.zip", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("ambiguous")),
        "fake EOCD probe quoted zero entries: {:?}",
        probe.zip
    );
}

#[test]
fn proof20_zip_sfx_executable_prefix() {
    // MZ/ELF stub prepended with adjusted offsets: a
    // self-extracting executable audits/probes as a plain
    // ZIP and conversion drops the stub silently.
    for magic in [&b"MZ"[..], &b"\x7fELF"[..]] {
        let zip = zip_plain20();
        let mut data = magic.to_vec();
        data.resize(64, 0);
        data.extend_from_slice(&zip);
        // Shift CD local offset (CD at 64+37) and EOCD CD offset.
        let cd = 64 + 37;
        data[cd + 42..cd + 46].copy_from_slice(&64u32.to_le_bytes());
        let eocd = data.len() - 22;
        let cd_off = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) + 64;
        data[eocd + 16..eocd + 20].copy_from_slice(&cd_off.to_le_bytes());
        let audit = audit_zip(&data);
        assert!(
            any_non_info20(&audit.findings),
            "executable prefix {magic:?} audited clean: {:?}",
            audit.findings
        );
        let probe = probe_archive("x.zip", &data);
        assert!(
            probe
                .warnings
                .iter()
                .any(|w| w.contains("prefix") || w.contains("stub") || w.contains("executable")),
            "executable prefix {magic:?} probed plain: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof20_zip_symlink_target_escape() {
    // Unix symlink entry whose stored payload target is
    // absolute/escaping: only a generic link warning, no
    // escaping judgement like tar links get.
    for target in [&b"/etc/passwd"[..], b"../../etc/passwd"] {
        let data = zip20(
            b"link",
            target,
            0,
            0,
            &[],
            &[],
            (3 << 8) | 20,
            0o120777 << 16,
            20,
        );
        let audit = audit_zip(&data);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.severity == Severity::Refusal
                    && (f.message.contains("escaping") || f.message.contains("absolute"))),
            "symlink target {target:?} not refused as escaping: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof20_zip_unreadable_methods_and_aes_actual() {
    // Methods this app cannot decode (bzip2/LZMA/PPMd/
    // Zstandard) with garbage payloads audit clean; an
    // AES entry whose actual method is bzip2 is
    // convert-ready on its "AES" label alone.
    for method in [9u16, 12, 14, 93, 95] {
        let data = zip20(b"a.txt", b"not-a-stream!", method, 0, &[], &[], 20, 0, 46);
        let audit = audit_zip(&data);
        assert!(
            any_non_info20(&audit.findings),
            "unreadable method {method} audited clean: {:?}",
            audit.findings
        );
    }
    let mut aes_body = 2u16.to_le_bytes().to_vec();
    aes_body.extend_from_slice(b"AE");
    aes_body.push(1);
    aes_body.extend_from_slice(&12u16.to_le_bytes());
    let aes = extra20(0x9901, &aes_body);
    let payload = [7u8; 29];
    let data = zip20(b"a.txt", &payload, 99, 0x0001, &aes, &aes, 20, 0, 51);
    let audit = audit_zip(&data);
    assert!(
        any_non_info20(&audit.findings),
        "AES actual-method bzip2 audited clean: {:?}",
        audit.findings
    );
    if let Ok(doc) = ArchiveDoc::open_bytes("x.zip".into(), data) {
        assert!(
            !doc.convert_plan(None).is_ready(),
            "AES actual-method bzip2 convert-ready: {:?}",
            doc.convert_plan(None).problems
        );
    }
}

#[test]
fn proof20_zip_stored_crc_mismatch() {
    // Stored payload whose bytes do not match the CRC in
    // both headers audits clean; read/integrity fail only
    // later, after a clean verdict was quoted.
    let mut data = zip20(b"a.txt", b"hello", 0, 0, &[], &[], 20, 0, 20);
    let wrong = crate::strict::crc32(b"world");
    data[14..18].copy_from_slice(&wrong.to_le_bytes());
    let cd = 30 + 5 + 5;
    data[cd + 16..cd + 20].copy_from_slice(&wrong.to_le_bytes());
    let audit = audit_zip(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal && f.message.contains("CRC")),
        "stored CRC mismatch not refused: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_zip_identity_extras_more_tags() {
    // AV-info, OS/2 EA, IBM S/390, POSZIP and alignment
    // extras are identity/host claims like the tags
    // rounds 18-19 judged; duplicates/one-sided copies
    // split readers the same way.
    for tag in [0x0007u16, 0x0009, 0x0065, 0x0066, 0x4690, 0xa11e] {
        let extra = extra20(tag, b"claim");
        let audit = audit_zip(&zip20(b"a.txt", b"hi", 0, 0, &extra, &extra, 20, 0, 20));
        assert!(
            any_non_info20(&audit.findings),
            "extra {tag:#06x} unjudged: {:?}",
            audit.findings
        );
        let mut dup = extra20(tag, b"one");
        dup.extend(extra20(tag, b"two"));
        let audit = audit_zip(&zip20(b"a.txt", b"hi", 0, 0, &dup, &dup, 20, 0, 20));
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.code.contains("duplicate-extra")),
            "duplicate extra {tag:#06x} silent: {:?}",
            audit.findings
        );
        let audit = audit_zip(&zip20(b"a.txt", b"hi", 0, 0, &[], &extra, 20, 0, 20));
        assert!(
            audit.findings.iter().any(|f| f.code.contains("one-sided")),
            "central-only extra {tag:#06x} silent: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof20_zip_cross_extra_owner_timestamp_disagreement() {
    // Owner extras disagreeing root-vs-1000 and timestamp
    // extras disagreeing epoch-vs-2023 within one header:
    // each extra is shape-judged alone, precedence splits
    // readers on identity and time.
    let mut extras = Vec::new();
    // 0x7875: version 1, uid size 2 uid 1000, gid size 2 gid 1000.
    extras.extend(extra20(0x7875, &[1, 2, 0xe8, 0x03, 2, 0xe8, 0x03]));
    // 0x7855: uid 0, gid 0.
    extras.extend(extra20(0x7855, &[0, 0, 0, 0]));
    // 0x5455 UT: flags 1, mtime 1700000000.
    let mut ut = vec![1u8];
    ut.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    extras.extend(extra20(0x5455, &ut));
    // 0x000a NTFS: reserved + tag 1 size 24, three FILETIMEs
    // at the Unix epoch (116444736000000000).
    let mut ntfs = vec![0u8; 4];
    ntfs.extend_from_slice(&1u16.to_le_bytes());
    ntfs.extend_from_slice(&24u16.to_le_bytes());
    for _ in 0..3 {
        ntfs.extend_from_slice(&116_444_736_000_000_000u64.to_le_bytes());
    }
    extras.extend(extra20(0x000a, &ntfs));
    let audit = audit_zip(&zip20(b"a.txt", b"hi", 0, 0, &extras, &extras, 20, 0, 20));
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info && f.message.contains("disagree")),
        "cross-extra owner/timestamp disagreement clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_probe_zip_local_header_disagreement() {
    // Local CRC/sizes patched away from the central
    // directory: audit refuses, probe reports plain
    // unencrypted with no warning.
    let mut data = zip20(b"a.txt", b"hello", 0, 0, &[], &[], 20, 0, 20);
    data[14..18].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    data[18..22].copy_from_slice(&999u32.to_le_bytes());
    data[22..26].copy_from_slice(&999u32.to_le_bytes());
    let probe = probe_archive("x.zip", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("local") && (w.contains("disagree") || w.contains("mismatch"))),
        "local/central disagreement probed plain: {:?}",
        probe.warnings
    );
}

// ------------------------------------------------------------ TAR

#[test]
fn proof20_tar_second_global_clears_hostile_first() {
    // A second global pax header replaces the first
    // wholesale in the walk, so a hostile first global
    // (path/size/owner) vanishes instead of dangling.
    for records in [
        vec![("path", "../evil.txt")],
        vec![("size", "9999999999")],
        vec![("uname", "root")],
    ] {
        let first = pax20(&records);
        let second = pax20(&[("comment", "hi")]);
        let data = tar20(vec![
            tar_block20(b"global", b'g', first.len(), &first, &|_| {}),
            tar_block20(b"global", b'g', second.len(), &second, &|_| {}),
            tar_block20(b"a.txt", b'0', 0, b"", &|b| {
                b[108..116].copy_from_slice(b"0001750\0");
            }),
        ]);
        let audit = audit_tar(&data);
        assert!(
            any_non_info20(&audit.findings),
            "second global cleared hostile first {records:?}: {:?}",
            audit.findings
        );
        let probe = probe_archive("x.tar", &data);
        assert!(
            !probe.warnings.is_empty(),
            "second global cleared hostile first {records:?} in probe: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof20_tar_global_supersedes_gnu_hostile() {
    // Safe global path/linkpath silently supersedes a
    // hostile GNU longname/longlink (order-dependent:
    // the reverse order warns dangling).
    let global = pax20(&[("path", "safe.txt")]);
    let longname = b"../evil.txt\0";
    let data = tar20(vec![
        tar_block20(b"global", b'g', global.len(), &global, &|_| {}),
        tar_block20(b"././@LongLink", b'L', longname.len(), longname, &|_| {}),
        tar_block20(b"placeholder", b'0', 0, b"", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "global path superseded hostile longname clean: {:?}",
        audit.findings
    );
    let global = pax20(&[("linkpath", "safe-target")]);
    let longlink = b"/etc/passwd\0";
    let data = tar20(vec![
        tar_block20(b"global", b'g', global.len(), &global, &|_| {}),
        tar_block20(b"././@LongLink", b'K', longlink.len(), longlink, &|_| {}),
        tar_block20(b"link", b'2', 0, b"", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "global linkpath superseded hostile longlink clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_tar_unsafe_underlying_header_hidden_by_override() {
    // Safe pax/GNU override over an unsafe underlying
    // header name/linkname: only the effective identity
    // is judged, the superseded hostile one is silent.
    let pax = pax20(&[("path", "safe.txt")]);
    let data = tar20(vec![
        tar_block20(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block20(b"../evil.txt", b'0', 0, b"", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "unsafe underlying name hidden by pax clean: {:?}",
        audit.findings
    );
    let longname = b"safe.txt\0";
    let data = tar20(vec![
        tar_block20(b"././@LongLink", b'L', longname.len(), longname, &|_| {}),
        tar_block20(b"../evil.txt", b'0', 0, b"", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "unsafe underlying name hidden by longname clean: {:?}",
        audit.findings
    );
    let pax = pax20(&[("linkpath", "safe-target")]);
    let data = tar20(vec![
        tar_block20(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block20(b"link", b'2', 0, b"", &|b| {
            b[157..168].copy_from_slice(b"/etc/passwd");
        }),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "unsafe underlying linkname hidden by pax clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_tar_old_gnu_sparse_prefix_and_map() {
    // Old GNU sparse (S): the ustar prefix region is
    // sparse-map space, not a name prefix — two same-name
    // sparse entries read as distinct; a sparse chunk
    // past realsize and a dangling isextended are silent.
    let sparse = |prefix: u8| {
        tar_block20(b"s.bin", b'S', 2, b"hi", &move |b| {
            b[345] = prefix;
            // Sparse map: offset 0, numbytes 2 (octal fields
            // at 386..398 and 398..410), realsize at 483.
            b[386..398].copy_from_slice(b"00000000000\0");
            b[398..410].copy_from_slice(b"00000000002\0");
            b[483..495].copy_from_slice(b"00000000002\0");
        })
    };
    let data = tar20(vec![sparse(b'a'), sparse(b'b')]);
    let audit = audit_tar(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.message.contains("duplicate") || f.message.contains("more than once")),
        "sparse prefix misread hid duplicate: {:?}",
        audit.findings
    );
    let data = tar20(vec![tar_block20(b"s.bin", b'S', 2, b"hi", &|b| {
        // Chunk offset 90 (octal 132) numbytes 50 (octal 62),
        // realsize 100 (octal 144), isextended set, no
        // extension block follows.
        b[386..398].copy_from_slice(b"00000000132\0");
        b[398..410].copy_from_slice(b"00000000062\0");
        b[482] = 1;
        b[483..495].copy_from_slice(b"00000000144\0");
    })]);
    let audit = audit_tar(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal
                && (f.message.contains("sparse") || f.message.contains("extended"))),
        "impossible sparse map not refused: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_tar_pax_sparse10_map_unvalidated() {
    // Pax sparse 1.0 carries its map in the entry body;
    // a chunk past realsize is never parsed.
    let pax = pax20(&[
        ("GNU.sparse.major", "1"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "s.bin"),
        ("GNU.sparse.realsize", "100"),
    ]);
    let body = b"0\n1000\n\nhi";
    let data = tar20(vec![
        tar_block20(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block20(b"dummy", b'0', body.len(), body, &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity == Severity::Refusal && f.message.contains("sparse")),
        "pax sparse 1.0 impossible map not refused: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_tar_sun_pax_keys() {
    // Solaris SUN.holes / SUN.devmajor / SUN.devminor are
    // sparse/device identity claims like SCHILY.*; they
    // fall through as unknown keys.
    let pax = pax20(&[
        ("SUN.holes", "0,100000000"),
        ("SUN.devmajor", "1"),
        ("SUN.devminor", "3"),
    ]);
    let data = tar20(vec![
        tar_block20(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block20(b"a.txt", b'0', 2, b"hi", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "SUN.* pax keys unjudged: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_probe_tar_plain_hostile_entries() {
    // Plain hostile tar entries (no override involved)
    // probe as a clean "TAR (ustar)": traversal name,
    // absolute symlink, device, duplicates, setuid,
    // unknown typeflag, multivolume/dump-dir shapes,
    // later empty name, empty GNU longlink.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "traversal",
            tar20(vec![tar_block20(b"../evil.txt", b'0', 0, b"", &|_| {})]),
        ),
        (
            "absolute symlink",
            tar20(vec![tar_block20(b"link", b'2', 0, b"", &|b| {
                b[157..168].copy_from_slice(b"/etc/passwd");
            })]),
        ),
        (
            "char device",
            tar20(vec![tar_block20(b"dev", b'3', 0, b"", &|b| {
                b[329..337].copy_from_slice(b"0000001\0");
                b[337..345].copy_from_slice(b"0000003\0");
            })]),
        ),
        (
            "duplicate",
            tar20(vec![
                tar_block20(b"a.txt", b'0', 0, b"", &|_| {}),
                tar_block20(b"a.txt", b'0', 0, b"", &|_| {}),
            ]),
        ),
        (
            "setuid",
            tar20(vec![tar_block20(b"a.txt", b'0', 0, b"", &|b| {
                b[100..108].copy_from_slice(b"0004755\0");
            })]),
        ),
        (
            "unknown typeflag",
            tar20(vec![tar_block20(b"a.txt", b'Z', 0, b"", &|_| {})]),
        ),
        (
            "multivolume",
            tar20(vec![tar_block20(b"a.txt", b'M', 2, b"hi", &|_| {})]),
        ),
        (
            "dump dir",
            tar20(vec![tar_block20(b"d/", b'D', 10, b"N../evil\0\0", &|_| {})]),
        ),
        (
            "later empty name",
            tar20(vec![
                tar_block20(b"a.txt", b'0', 0, b"", &|_| {}),
                tar_block20(b"", b'0', 0, b"", &|_| {}),
            ]),
        ),
        (
            "empty longlink",
            tar20(vec![
                tar_block20(b"././@LongLink", b'K', 1, b"\0", &|_| {}),
                tar_block20(b"link", b'2', 0, b"", &|_| {}),
            ]),
        ),
    ];
    for (label, data) in cases {
        let probe = probe_archive("x.tar", &data);
        assert!(
            !probe.warnings.is_empty(),
            "plain hostile tar ({label}) probed clean: {:?}",
            probe.warnings
        );
    }
}

// ------------------------------------------------------------ streams

fn xxh32_20(data: &[u8]) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;
    let mut pos = 0usize;
    let mut hash = if data.len() >= 16 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u32.wrapping_sub(P1)];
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
        P5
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

/// LZ4 frame: FLG/BD, optional content-size/dict-id fields
/// (in descriptor order), stored blocks, EndMark, optional
/// per-block and content checksums appended by caller shape.
fn lz4_20(flg: u8, bd: u8, extra: &[u8], blocks: &[&[u8]], tail: &[u8]) -> Vec<u8> {
    let mut descriptor = vec![flg, bd];
    descriptor.extend_from_slice(extra);
    let mut out = vec![0x04, 0x22, 0x4d, 0x18];
    out.extend_from_slice(&descriptor);
    out.push(((xxh32_20(&descriptor) >> 8) & 0xff) as u8);
    for block in blocks {
        out.extend_from_slice(&((block.len() as u32) | 0x8000_0000).to_le_bytes());
        out.extend_from_slice(block);
        if flg & 0x10 != 0 {
            out.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(tail);
    out
}

#[test]
fn proof20_lz4_truncated_frame_silent() {
    // Truncated LZ4 frames (bare magic, descriptor then
    // EOF, stored block cut short) probe clean.
    let good = lz4_20(0x60, 0x70, &[], &[b"hello"], &[]);
    for cut in [4usize, 7, good.len() - 6] {
        let probe = probe_archive("x.lz4", &good[..cut]);
        assert!(
            probe.warnings.iter().any(|w| w.contains("truncated")),
            "lz4 cut at {cut} probed clean: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof20_lz4_block_max_and_content_size() {
    // Stored block past the BD block-max, and a declared
    // content size the blocks do not sum to, walk clean.
    let big = vec![b'A'; 65_537];
    let data = lz4_20(0x60, 0x40, &[], &[&big], &[]);
    let probe = probe_archive("x.lz4", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("block")),
        "lz4 block past BD max probed clean: {:?}",
        probe.warnings
    );
    let data = lz4_20(0x68, 0x70, &0u64.to_le_bytes(), &[b"hello"], &[]);
    let probe = probe_archive("x.lz4", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("content size")),
        "lz4 content-size mismatch probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_lz4_dict_id_and_checksums() {
    // Dictionary-id frames need an external dictionary;
    // block/content checksums are skipped unverified.
    let data = lz4_20(0x61, 0x70, &0x1122_3344u32.to_le_bytes(), &[b"hello"], &[]);
    let probe = probe_archive("x.lz4", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("dictionary")),
        "lz4 dictionary id probed clean: {:?}",
        probe.warnings
    );
    let data = lz4_20(0x70, 0x70, &[], &[b"hello"], &[]);
    let probe = probe_archive("x.lz4", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("checksum")),
        "lz4 bad block checksum probed clean: {:?}",
        probe.warnings
    );
    let data = lz4_20(0x64, 0x70, &[], &[b"hello"], &0xdead_beefu32.to_le_bytes());
    let probe = probe_archive("x.lz4", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("checksum")),
        "lz4 bad content checksum probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_zstd_truncated_frame_silent() {
    // A zstd frame cut mid-block (past the truncated-
    // magic threshold) and one cut mid-checksum probe
    // clean.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    let value: u32 = 1 | (100u32 << 3);
    frame.extend_from_slice(&value.to_le_bytes()[..3]);
    frame.extend_from_slice(&[0u8; 10]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("truncated")),
        "zstd mid-block truncation probed clean: {:?}",
        probe.warnings
    );
    // Checksum flag set, only 2 of 4 checksum bytes.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x00];
    frame.extend_from_slice(&[0x01, 0x00, 0x00]);
    frame.extend_from_slice(&[0xaa, 0xbb]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("truncated")),
        "zstd mid-checksum truncation probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_zstd_fcs_dict_window_claims() {
    // Frame-content-size the blocks do not sum to, a
    // dictionary id needing an external dictionary, and
    // a raw block past the declared window walk clean.
    // FCS flag 2 (u32 stored value = size - 256).
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x80, 0x00];
    frame.extend_from_slice(&9744u32.to_le_bytes());
    frame.extend_from_slice(&[0x01, 0x00, 0x00]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("content size")),
        "zstd FCS mismatch probed clean: {:?}",
        probe.warnings
    );
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x01, 0x00, 0x42];
    frame.extend_from_slice(&[0x01, 0x00, 0x00]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("dictionary")),
        "zstd dictionary id probed clean: {:?}",
        probe.warnings
    );
    // Window descriptor 0 = 1 KiB window; 64 KiB raw block.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    let value: u32 = 1 | (65_536u32 << 3);
    frame.extend_from_slice(&value.to_le_bytes()[..3]);
    frame.extend_from_slice(&vec![0u8; 65_536]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("window")),
        "zstd block past window probed clean: {:?}",
        probe.warnings
    );
}

fn xz_bytes20() -> Vec<u8> {
    let spec = CreateSpec {
        format: CreateFormat::TarXz,
        ..CreateSpec::default()
    };
    create_archive(spec, &[item20("a.txt", b"hi")]).unwrap()
}

#[test]
fn proof20_xz_header_crc_and_footer_disagreement() {
    // Flipped header CRC (stream never counted), footer
    // check-type disagreeing with the header, and a
    // backward size that does not describe the index all
    // probe clean.
    let mut data = xz_bytes20();
    data[8] ^= 0xff;
    let probe = probe_archive("x.xz", &data);
    assert!(
        !probe.warnings.is_empty(),
        "xz bad header CRC probed clean: {:?}",
        probe.warnings
    );
    let mut data = xz_bytes20();
    let n = data.len();
    data[n - 3] = if data[n - 3] == 1 { 4 } else { 1 };
    let crc = crate::strict::crc32(&data[n - 8..n - 2]);
    data[n - 12..n - 8].copy_from_slice(&crc.to_le_bytes());
    let probe = probe_archive("x.xz", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("footer") || w.contains("disagree")),
        "xz footer/header disagreement probed clean: {:?}",
        probe.warnings
    );
    let mut data = xz_bytes20();
    let n = data.len();
    let backward = u32::from_le_bytes(data[n - 8..n - 4].try_into().unwrap()) + 1;
    data[n - 8..n - 4].copy_from_slice(&backward.to_le_bytes());
    let crc = crate::strict::crc32(&data[n - 8..n - 2]);
    data[n - 12..n - 8].copy_from_slice(&crc.to_le_bytes());
    let probe = probe_archive("x.xz", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("footer") || w.contains("backward")),
        "xz backward-size lie probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_xz_fake_footer_evasion() {
    // Trailing garbage ending in a forged footer record:
    // the reverse footer scan finds the forgery first and
    // the garbage is unnamed.
    let mut data = xz_bytes20();
    let flags = [data[6], data[7]];
    data.extend_from_slice(b"garbage!");
    let mut footer = Vec::new();
    footer.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
    footer.extend_from_slice(&0u32.to_le_bytes()); // backward size
    footer.extend_from_slice(&flags);
    footer.extend_from_slice(b"YZ");
    let crc = crate::strict::crc32(&footer[4..10]);
    footer[..4].copy_from_slice(&crc.to_le_bytes());
    data.extend_from_slice(&footer);
    let probe = probe_archive("x.xz", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("trailing") || w.contains("footer")),
        "xz fake-footer trailing garbage probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_bzip2_level_and_randomised() {
    // BZh0 (invalid level) and the deprecated randomised-
    // block bit probe clean.
    let mut data = crate::bzip2_write::encode_bzip2(b"", 9);
    data[3] = b'0';
    let probe = probe_archive("x.bz2", &data);
    assert!(
        !probe.warnings.is_empty(),
        "bzip2 level 0 probed clean: {:?}",
        probe.warnings
    );
    let mut data = crate::bzip2_write::encode_bzip2(b"hi", 9);
    // Block magic (48 bits) + block CRC (32 bits) after the
    // 4-byte header: randomised bit is byte 14's top bit.
    data[14] |= 0x80;
    let probe = probe_archive("x.bz2", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("random")),
        "bzip2 randomised block probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_bzip2_zero_trailing() {
    // Zero trailing bytes after a bzip2 stream are a
    // hidden region (unlike xz, no padding is defined).
    let mut data = crate::bzip2_write::encode_bzip2(b"hi", 9);
    data.extend_from_slice(&[0u8; 64]);
    let probe = probe_archive("x.bz2", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("trailing")),
        "bzip2 zero trailing probed clean: {:?}",
        probe.warnings
    );
}

/// One cabinet: rows (name, size, folder_offset, attribs),
/// one stored folder stream.
fn cab20(rows: &[(&str, u32, u32, u16)], stream: &[u8]) -> Vec<u8> {
    let coff_files = 36 + 8;
    let files_len: usize = rows.iter().map(|(n, ..)| 16 + n.len() + 1).sum();
    let data_at = coff_files + files_len;
    let total = data_at + 8 + stream.len();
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
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // set id
    out.extend_from_slice(&0u16.to_le_bytes()); // cabinet index
    out.extend_from_slice(&(data_at as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // data blocks
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
    let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
    for (name, size, offset, attribs) in rows {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&(attribs | 0x80).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // data checksum
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
    out.extend_from_slice(stream);
    assert_eq!(out.len(), total);
    out
}

#[test]
fn proof20_cab_header_metadata_unjudged() {
    // Reserved fields, version, cabinet index without
    // set flags, CFDATA checksum, DOS date, and reserved
    // attribute bits are never read.
    let base = cab20(&[("a.txt", 5, 0, 0)], b"hello");
    let mut mutations: Vec<(&str, Vec<u8>)> = Vec::new();
    for (label, at, bytes) in [
        ("reserved1", 4usize, &0xdead_beefu32.to_le_bytes()[..]),
        ("reserved2", 12, &0xdead_beefu32.to_le_bytes()[..]),
        ("reserved3", 20, &0xdead_beefu32.to_le_bytes()[..]),
        ("version", 24, &[99u8, 99][..]),
        ("cabinet index", 34, &3u16.to_le_bytes()[..]),
    ] {
        let mut data = base.clone();
        data[at..at + bytes.len()].copy_from_slice(bytes);
        mutations.push((label, data));
    }
    // CFDATA checksum: data block starts at 44 + 22 = 66.
    let mut data = base.clone();
    data[66..70].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    mutations.push(("data checksum", data));
    // CFFILE DOS date month 13 (record at 44, date at +10).
    let mut data = base.clone();
    let bad_date: u16 = ((2023 - 1980) << 9) | (13 << 5) | 14;
    data[54..56].copy_from_slice(&bad_date.to_le_bytes());
    mutations.push(("dos date", data));
    mutations.push((
        "reserved attribs",
        cab20(&[("a.txt", 5, 0, 0x8000)], b"hello"),
    ));
    for (label, data) in mutations {
        let probe = probe_archive("x.cab", &data);
        assert!(
            !probe.warnings.is_empty(),
            "cab {label} mutation probed clean: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof20_cab_extent_gap_and_count() {
    // Entry extent past the folder stream, unreferenced
    // structure bytes, and cFiles=0 hiding a file record
    // all read clean.
    let data = cab20(&[("a.txt", 100, 0, 0)], b"hi");
    let probe = probe_archive("x.cab", &data);
    assert!(
        !probe.warnings.is_empty(),
        "cab entry past folder stream probed clean: {:?}",
        probe.warnings
    );
    // 64 hidden bytes between file records and data.
    let mut data = cab20(&[("a.txt", 5, 0, 0)], b"hello");
    let insert_at = 44 + 22;
    let tail = data.split_off(insert_at);
    data.extend_from_slice(&[0x41u8; 64]);
    data.extend_from_slice(&tail);
    let total = data.len() as u32;
    data[8..12].copy_from_slice(&total.to_le_bytes());
    let coff = u32::from_le_bytes(data[36..40].try_into().unwrap()) + 64;
    data[36..40].copy_from_slice(&coff.to_le_bytes());
    let probe = probe_archive("x.cab", &data);
    assert!(
        !probe.warnings.is_empty(),
        "cab unreferenced structure bytes probed clean: {:?}",
        probe.warnings
    );
    let mut data = cab20(&[("a.txt", 5, 0, 0)], b"hello");
    data[28..30].copy_from_slice(&0u16.to_le_bytes());
    let probe = probe_archive("x.cab", &data);
    assert!(
        !probe.warnings.is_empty(),
        "cab cFiles=0 hiding a record probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_cab_probe_hostile_duplicate_entries() {
    // Probe's cabinet arm counts list-only entries only;
    // hostile/duplicate names probe clean (ar/cpio parity
    // was round 19).
    let data = cab20(
        &[("../evil.txt", 2, 0, 0), ("../evil.txt", 2, 2, 0)],
        b"hiyo",
    );
    let probe = probe_archive("x.cab", &data);
    assert!(
        !probe.warnings.is_empty(),
        "cab hostile duplicate entries probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_gzip_later_member_ftext_and_encoding() {
    // Later-member FTEXT and non-ASCII stored-name
    // encoding split: first member judged in round 19,
    // later members hide both.
    let mut data = gzip20(0, None);
    data.extend_from_slice(&gzip20(0x01, None));
    let audit = audit_gzip(&data);
    assert!(
        audit.findings.iter().any(|f| f.code.contains("ftext")),
        "later-member FTEXT unnamed: {:?}",
        audit.findings
    );
    let mut data = gzip20(0, None);
    data.extend_from_slice(&gzip20(0x08, Some("caf\u{e9}.txt".as_bytes())));
    let probe = probe_archive("x.gz", &data);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("ISO-8859") || w.contains("encoding")),
        "later-member non-ASCII name encoding probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof20_ar_cpio_mtime_i32_boundary() {
    // ar mtime past i32::MAX and odc mtime at 2^31 wrap
    // in signed readers; gzip/newc already warn there.
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            "a.txt/", "3000000000", 0, 0, 0o100644u32, 2
        )
        .as_bytes(),
    );
    data.extend_from_slice(b"hi");
    let audit = audit_ar(&data);
    assert!(
        any_non_info20(&audit.findings),
        "ar mtime past i32 clean: {:?}",
        audit.findings
    );
    let odc = |name: &str, mode: u32, mtime: u64, body: &[u8]| {
        let mut out = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0,
            1,
            mode,
            0,
            0,
            1,
            0,
            mtime,
            name.len() + 1,
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(body);
        out
    };
    let mut data = odc("a.txt", 0o100644, 1 << 31, b"hi");
    data.extend_from_slice(&odc("TRAILER!!!", 0, 0, b""));
    let audit = audit_cpio(&data);
    assert!(
        any_non_info20(&audit.findings),
        "odc mtime at 2^31 clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof20_sevenzip_rar_trailing_and_header() {
    // Appended payload after the 7z/RAR end, and 7z
    // version/start-header-CRC lies, probe clean: no
    // shape walker exists for either format.
    let spec = CreateSpec {
        format: CreateFormat::SevenZip,
        ..CreateSpec::default()
    };
    let seven = create_archive(spec, &[item20("a.txt", b"hi")]).unwrap();
    let mut data = seven.clone();
    data.extend_from_slice(b"SMUGGLED-SECOND-ARCHIVE");
    let probe = probe_archive("x.7z", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("trailing")),
        "7z appended payload probed clean: {:?}",
        probe.warnings
    );
    let mut data = seven.clone();
    data[6] = 99;
    data[7] = 99;
    let probe = probe_archive("x.7z", &data);
    assert!(
        !probe.warnings.is_empty(),
        "7z version 99.99 probed clean: {:?}",
        probe.warnings
    );
    let mut data = seven;
    data[8] ^= 0xff;
    let probe = probe_archive("x.7z", &data);
    assert!(
        !probe.warnings.is_empty(),
        "7z start-header CRC lie probed clean: {:?}",
        probe.warnings
    );
    // Minimal RAR5: main + stored file + end blocks.
    fn vint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    fn block(header_type: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
        let flags = if data.is_empty() { 0 } else { 0x0002 };
        let mut body = Vec::new();
        vint(&mut body, header_type);
        vint(&mut body, flags);
        if flags != 0 {
            vint(&mut body, data.len() as u64);
        }
        body.extend_from_slice(fields);
        let mut size_and_body = Vec::new();
        vint(&mut size_and_body, body.len() as u64);
        size_and_body.extend_from_slice(&body);
        let mut out = crate::strict::crc32(&size_and_body).to_le_bytes().to_vec();
        out.extend_from_slice(&size_and_body);
        out.extend_from_slice(data);
        out
    }
    let mut fields = Vec::new();
    vint(&mut fields, 0x0004);
    vint(&mut fields, 4);
    vint(&mut fields, 0o100644);
    fields.extend_from_slice(&crate::strict::crc32(b"good").to_le_bytes());
    vint(&mut fields, 0);
    vint(&mut fields, 1);
    vint(&mut fields, 8);
    fields.extend_from_slice(b"good.txt");
    let mut rar = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar.extend_from_slice(&block(1, &[0], &[]));
    rar.extend_from_slice(&block(2, &fields, b"good"));
    rar.extend_from_slice(&block(5, &[0], &[]));
    rar.extend_from_slice(b"SMUGGLED-SECOND-ARCHIVE");
    let probe = probe_archive("x.rar", &rar);
    assert!(
        probe.warnings.iter().any(|w| w.contains("trailing")),
        "RAR appended payload probed clean: {:?}",
        probe.warnings
    );
}

// ------------------------------------------------------------ names / analysis

#[test]
fn proof20_fullwidth_destination_collisions() {
    // Plain fullwidth separator/dot/colon spellings are
    // safe-looking alone but collide with the ASCII
    // destination other toolchains normalize them to.
    for (a, b) in [
        ("dir\u{ff0f}evil.txt", "dir/evil.txt"),
        ("dir\u{ff3c}evil.txt", "dir/evil.txt"),
        ("a\u{ff0e}txt", "a.txt"),
        ("a.txt\u{ff1a}evil", "a.txt"),
    ] {
        let health = analyze_listing(&[forged20(0, a, 2), forged20(1, b, 2)]);
        assert!(
            !health.is_clean(),
            "fullwidth collision {a:?} vs {b:?} clean: {health:?}"
        );
        let pf = preflight_create(&[item20(a, b"hi"), item20(b, b"hi")]);
        assert!(
            !pf.is_ready(),
            "fullwidth collision {a:?} vs {b:?} create-ready"
        );
        assert!(
            !matches!(classify_entry_name(a), NameClass::Safe),
            "fullwidth spelling {a:?} classified Safe"
        );
    }
}

#[test]
fn proof20_destination_fold_more_decompositions() {
    // Precomposed forms the fold table omits collide
    // with their decomposed spellings on APFS/NTFS.
    for (a, b) in [
        ("\u{01d5}.txt", "\u{00dc}\u{0304}.txt"),
        ("\u{0622}.txt", "\u{0627}\u{0653}.txt"),
        ("\u{1fb1}.txt", "\u{03b1}\u{0304}.txt"),
        ("\u{04c1}.txt", "\u{0416}\u{0306}.txt"),
    ] {
        assert!(
            names_collide_windows(a, b),
            "decomposition pair {a:?} vs {b:?} folds apart"
        );
        assert!(
            !find_name_collisions([a, b]).is_empty(),
            "decomposition pair {a:?} vs {b:?} no collision group"
        );
    }
}

#[test]
fn proof20_invisible_format_more_cf() {
    // Arabic/Syriac/Brahmi format controls (Cf) are
    // default-ignorable spoof characters like the set
    // already judged.
    for c in [
        '\u{0600}',
        '\u{0605}',
        '\u{070f}',
        '\u{0890}',
        '\u{0891}',
        '\u{08e2}',
        '\u{110bd}',
        '\u{110cd}',
    ] {
        assert!(
            is_invisible_format(c),
            "U+{:04X} not invisible-format",
            c as u32
        );
        let name = format!("evil{c}.txt");
        assert!(unsafe_entry_name(&name), "{name:?} judged safe");
        assert!(
            matches!(classify_entry_name(&name), NameClass::Unsafe(_)),
            "{name:?} not Unsafe"
        );
    }
}

#[test]
fn proof20_classify_backslash_and_spelling_noise() {
    // A plain backslash path (and //, /./ spelling
    // noise) classifies Safe while health/preflight
    // refuse the same names.
    for name in ["dir\\evil.txt", "a//b.txt", "a/./b.txt"] {
        assert!(
            !matches!(classify_entry_name(name), NameClass::Safe),
            "{name:?} classified Safe"
        );
    }
}

#[test]
fn proof20_nested_and_split_extensions_more() {
    // Split-volume fragments and modern containers are
    // nested-archive hints; the split extension list
    // lags the same formats.
    for name in [
        "inner.zip.001",
        "inner.z01",
        "inner.r00",
        "inner.tar.br",
        "inner.docx",
        "inner.zipx",
        "inner.ipa",
        "inner.vsix",
        "inner.crx",
        "inner.xpi",
        "inner.appimage",
        "inner.qcow2",
    ] {
        assert!(
            crate::analysis::looks_like_nested_archive(name),
            "nested archive {name:?} not hinted"
        );
    }
    for name in ["a.tar.br.001", "a.docx.001", "a.zipx.001", "a.ipa.001"] {
        assert!(
            detect_split_volume(name).is_some(),
            "split volume {name:?} not detected"
        );
    }
}

#[test]
fn proof20_split_volume_fullwidth_spellings() {
    // Fullwidth dot/digit/letter spellings of split
    // names probe as ordinary archives.
    for name in [
        "a\u{ff0e}zip\u{ff0e}001",
        "a.zip.\u{ff10}\u{ff10}\u{ff11}",
        "a\u{ff0e}part\u{ff11}\u{ff0e}rar",
        "a.r\u{ff10}\u{ff10}",
        "a.z\u{ff10}\u{ff11}",
        "a.zip.001\u{00a0}",
    ] {
        assert!(
            detect_split_volume(name).is_some(),
            "split spelling {name:?} not detected"
        );
        assert!(
            probe_archive(name, b"").needs_other_volumes(),
            "split spelling {name:?} needs no other volumes"
        );
    }
}

#[test]
fn proof20_agent_sensitive_fullwidth_punct() {
    // Credential names with fullwidth colon/underscore/
    // hyphen read through the agent gate. Names are
    // runtime-constructed from parts.
    let env = format!(".{}", "env");
    let names = [
        format!("{env}\u{ff1a}evil"),
        format!("{env}\u{ff3f}prod"),
        format!("id\u{ff3f}rsa"),
        format!(".git\u{ff0d}credentials"),
        format!(".ssh\u{ff1a}evil"),
    ];
    let dir = tempdir20("agent-sensitive");
    for name in &names {
        let doc = doc20(vec![forged20(0, name, 4)]);
        let mut api = crate::agent::AgentApi::new(
            doc,
            Some(dir.clone()),
            crate::agent::AgentPermissions {
                can_read: true,
                can_read_content: true,
                can_control: true,
                can_overwrite: true,
                require_confirmation: false,
            },
        );
        assert!(
            api.read_entry(0, 0).is_err(),
            "agent read sensitive spelling {name:?}"
        );
        assert!(
            !api.actions()
                .iter()
                .find(|a| a.name == "read_entry")
                .is_some_and(|a| a.allowed),
            "catalog allowed sensitive spelling {name:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof20_edit_duplicate_payload_free_dir() {
    // Adding/renaming in a duplicate payload-free
    // directory: plan not-ready with no problem named
    // (an inconsistent summary), though create preflight
    // treats the same shape as ready.
    let bytes = create_archive(
        CreateSpec::default(),
        &[
            CreateItem {
                archive_name: "d/".into(),
                data: Vec::new(),
                is_dir: true,
                modified_unix: None,
            },
            item20("d/a.txt", b"hi"),
            CreateItem {
                archive_name: "x/".into(),
                data: Vec::new(),
                is_dir: true,
                modified_unix: None,
            },
        ],
    )
    .unwrap();
    let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    let add = crate::edit::EditOp::Add(CreateItem {
        archive_name: "d/".into(),
        data: Vec::new(),
        is_dir: true,
        modified_unix: None,
    });
    let plan = doc.edit_plan(&[add]);
    assert!(
        plan.is_ready() || !plan.problems.is_empty(),
        "duplicate-dir add not-ready with no problem: {:?}",
        plan.summary()
    );
    let x_index = doc.entries.iter().position(|e| e.name == "x/").unwrap();
    let rename = crate::edit::EditOp::Rename {
        index: x_index,
        new_name: "d".into(),
    };
    let plan = doc.edit_plan(&[rename]);
    assert!(
        plan.is_ready() || !plan.problems.is_empty(),
        "duplicate-dir rename not-ready with no problem: {:?}",
        plan.summary()
    );
}

#[test]
fn proof20_probe_summary_forged_security_and_split() {
    // Forged probe facts the summary never re-judges:
    // security extras with no warning, and split schemes
    // whose index/is_first are impossible for the scheme.
    let probe = ArchiveProbe {
        zip: Some(ZipProbe {
            zip64: false,
            multi_disk: false,
            disk_number: 0,
            entries_total: 1,
            central_dir_size: 51,
            central_dir_offset: 37,
            comment_len: 0,
            encrypted_entries: Some(0),
            aes_entries: Some(0),
            strong_encryption: false,
            strong_encryption_unknown: false,
            directory_disagreement: false,
            security_extras: true,
            local_disagreement: false,
        }),
        ..Default::default()
    };
    let summary = probe.notable_summary();
    assert!(
        summary.contains("signature") || summary.contains("security"),
        "security-extra probe summarized plain: {summary:?}"
    );
    for split in [
        SplitVolume {
            scheme: "legacy RAR (.rNN)",
            index: Some(1),
            is_first: true,
            base_name: "a".into(),
        },
        SplitVolume {
            scheme: "numeric (.001)",
            index: None,
            is_first: true,
            base_name: "a.zip".into(),
        },
    ] {
        let probe = ArchiveProbe {
            split: Some(split),
            ..Default::default()
        };
        let summary = probe.notable_summary();
        assert!(
            summary.contains("inconsistent"),
            "impossible split summarized plain: {summary:?}"
        );
    }
}

#[test]
fn proof20_converted_name_fullwidth_illegal() {
    // Fullwidth illegal characters and Unicode-space
    // stems survive into output names callers join onto
    // a directory; a fullwidth-dot extension is kept.
    let spec = CreateSpec::default();
    for name in [
        "a\u{ff1a}b.zip",
        "a\u{ff1c}b\u{ff1e}.zip",
        "a\u{ff5c}b.zip",
        "a\u{ff1f}b.zip",
        "a\u{ff0a}b.zip",
        "a\u{ff02}b.zip",
    ] {
        let out = converted_name(name, spec);
        assert!(
            !out.chars().any(|c| ('\u{ff01}'..='\u{ff5e}').contains(&c)),
            "converted name kept fullwidth illegal from {name:?}: {out:?}"
        );
    }
    for name in ["\u{00a0}a.zip", "a\u{00a0}.zip"] {
        let out = converted_name(name, spec);
        assert!(
            !out.starts_with('\u{00a0}') && !out.contains('\u{00a0}'),
            "converted name kept NBSP from {name:?}: {out:?}"
        );
    }
    let out = converted_name("a\u{ff0e}zip", spec);
    assert_eq!(
        out, "a-converted.zip",
        "fullwidth-dot extension kept: {out:?}"
    );
}

#[test]
fn proof20_query_name_folding() {
    // Query matching does not share the destination
    // fold: fullwidth-dot extension, long-s, final
    // sigma, ff ligature, and fullwidth letters hide
    // entries from the filter.
    for (name, query) in [
        ("a\u{ff0e}txt", "ext:txt"),
        ("\u{017f}sh.txt", "ssh"),
        ("\u{03c3}.txt", "\u{03c2}"),
        ("\u{fb00}.txt", "ff"),
        ("\u{ff21}.txt", "a.txt"),
    ] {
        let entry = forged20(0, name, 2);
        assert!(
            entry_matches_query(&entry, query),
            "query {query:?} hid {name:?}"
        );
    }
}

#[test]
fn proof20_listing_summary_forged_facts() {
    // Forged volume count, blank method, and unknown
    // encryption on an exempt directory are quoted as
    // established facts.
    let mut dir = forged20(0, "d/", 0);
    dir.encryption = Encryption::Unknown("forged");
    let mut file = forged20(1, "a.txt", 2);
    file.method = String::new();
    let mut doc = doc20(vec![dir, file]);
    doc.volume_count = 999;
    let summary = doc.listing_summary();
    assert!(
        !summary.contains("999")
            && !summary.contains("methods  (")
            && !summary.to_lowercase().contains("unknown encryption"),
        "summary quoted forged facts: {summary:?}"
    );
}
