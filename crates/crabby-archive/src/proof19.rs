//! Proof/depth round 19: hostile/false-ready shapes rounds
//! 1-18 did not reach. Tests were written first against the
//! pre-fix behaviour; the seeded-fail count is recorded in
//! the round-19 commit/report.

use super::*;
use crate::probe::{detect_split_volume, probe_archive};
use crate::strict::{
    audit_ar, audit_archive_bytes, audit_cpio, audit_gzip, audit_tar, audit_zip,
    classify_entry_name, find_name_collisions, NameClass,
};

fn item19(name: &str, data: &[u8]) -> CreateItem {
    CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: None,
    }
}
fn forged19(index: usize, name: &str, size: u64) -> EntryView {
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
fn doc19(entries: Vec<EntryView>) -> ArchiveDoc {
    let bytes = create_archive(CreateSpec::default(), &[item19("a.txt", b"hi")]).unwrap();
    let mut doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
    doc.entries = entries;
    doc
}
fn extra19(tag: u16, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}
fn any_non_info19(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity != Severity::Info)
}
fn tempdir19(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crabby-archive-proof19-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One stored ZIP entry with caller-chosen local/central
/// extras, method, and flags (same in both headers).
fn zip19(local_extra: &[u8], central_extra: &[u8], method: u16, flags: u16) -> Vec<u8> {
    let name = b"a.txt";
    let payload = b"hi";
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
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
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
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
    out.extend_from_slice(&0u32.to_le_bytes());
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

/// A complete local entry (for smuggled-prefix shapes) with
/// caller-chosen name/method/version, then the clean
/// referenced entry, directory, and EOCD.
fn zip_smuggled19(name: &[u8], method: u16, version: u16) -> Vec<u8> {
    let payload = b"hi";
    let crc = crate::strict::crc32(payload);
    let mut out = Vec::new();
    // Smuggled prefix entry: complete extent, unreferenced.
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x21u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(payload);
    // Referenced clean entry.
    let local_at = out.len() as u32;
    let clean = zip19(&[], &[], 0, 0);
    // Splice: clean local entry + payload, then its CD/EOCD
    // with the local offset and CD offset shifted.
    let clean_local_len = 30 + 5 + 2;
    out.extend_from_slice(&clean[..clean_local_len]);
    let cd_at = out.len() as u32;
    let mut cd = clean[clean_local_len..clean_local_len + 46 + 5].to_vec();
    cd[42..46].copy_from_slice(&local_at.to_le_bytes());
    out.extend_from_slice(&cd);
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

fn tar_block19(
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
fn tar19(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = blocks.into_iter().flatten().collect();
    out.extend_from_slice(&[0u8; 1024]);
    out
}
fn pax_body19(records: &[(&str, &str)]) -> Vec<u8> {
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
fn ar_raw19(name_field: &str, size: usize, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
        name_field, 1_700_000_000u64, 0, 0, 0o644u32, size
    )
    .into_bytes();
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}
fn cpio_newc19(entries: &[(&str, &[u8], [u32; 13])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, fields) in entries {
        let mut fields = *fields;
        fields[6] = data.len() as u32;
        fields[11] = name.len() as u32 + 1;
        let start = out.len();
        out.extend_from_slice(b"070701");
        for field in fields {
            out.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while (out.len() - start) % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while (out.len() - start) % 4 != 0 {
            out.push(0);
        }
    }
    out
}
fn cpio_fields19(ino: u32, nlink: u32) -> [u32; 13] {
    [ino, 0o100644, 0, 0, nlink, 0, 0, 3, 5, 0, 0, 0, 0]
}
fn cpio_trailer19(ino: u32) -> (&'static str, &'static [u8], [u32; 13]) {
    ("TRAILER!!!", b"", [ino, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
}
fn gzip19(flags: u8, name: Option<&[u8]>, comment: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags];
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0, 255]);
    if let Some(name) = name {
        out.extend_from_slice(name);
        out.push(0);
    }
    if let Some(comment) = comment {
        out.extend_from_slice(comment);
        out.push(0);
    }
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

// ------------------------------------------------------------ strict/probe

#[test]
fn proof19_zip_identity_security_extras_unjudged() {
    // Windows security descriptor, patch descriptor,
    // record-management, encrypted-CD, and ZipIt
    // alternate-name extras are identity/security claims
    // like the certificate extras: identical in both
    // headers, they still must not read as a plain entry.
    for tag in [0x4453u16, 0x000f, 0x0018, 0x0020, 0x2705, 0x2805] {
        let extra = extra19(tag, b"claim");
        let audit = audit_zip(&zip19(&extra, &extra, 0, 0));
        assert!(
            any_non_info19(&audit.findings),
            "extra {tag:#06x} unjudged: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof19_zip_identity_extra_duplicate_and_one_sided() {
    // The same tags are singletons: duplicates and
    // one-sided copies split first-vs-last and
    // streaming-vs-directory readers.
    let mut dup = extra19(0x4453, b"one");
    dup.extend(extra19(0x4453, b"two"));
    let audit = audit_zip(&zip19(&dup, &dup, 0, 0));
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.code.contains("duplicate-extra")),
        "duplicate security-descriptor extra silent: {:?}",
        audit.findings
    );
    let audit = audit_zip(&zip19(&[], &extra19(0x0020, b"claim"), 0, 0));
    assert!(
        audit.findings.iter().any(|f| f.code.contains("one-sided")),
        "central-only encrypted-CD extra silent: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_probe_aes_extra_shape_and_disagreement() {
    // Method 99 with a seven-byte AE extra whose vendor
    // version/strength/actual-method are nonsense, or
    // whose local and central strengths disagree: strict
    // refuses, probe must not report plain AES.
    let aes = |version: u16, strength: u8, actual: u16| {
        let mut body = version.to_le_bytes().to_vec();
        body.extend_from_slice(b"AE");
        body.push(strength);
        body.extend_from_slice(&actual.to_le_bytes());
        extra19(0x9901, &body)
    };
    for (local, central) in [
        (aes(9, 3, 8), aes(9, 3, 8)),
        (aes(2, 9, 8), aes(2, 9, 8)),
        (aes(2, 3, 99), aes(2, 3, 99)),
        (aes(2, 1, 8), aes(2, 3, 8)),
    ] {
        let probe = probe_archive("x.zip", &zip19(&local, &central, 99, 0x0001));
        assert!(
            probe
                .warnings
                .iter()
                .any(|w| w.contains("AES") && (w.contains("malformed") || w.contains("disagree"))),
            "malformed/disagreeing AES extra probed plain: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof19_zip_smuggled_prefix_hostile_name() {
    // A complete unreferenced local entry before the
    // referenced one, named with a control byte: the
    // smuggled-entry scan skipped it for its name and the
    // prefix region got no unreferenced-bytes warning.
    let data = zip_smuggled19(b"evil\x01.txt", 0, 20);
    let audit = audit_zip(&data);
    assert!(
        any_non_info19(&audit.findings),
        "smuggled control-name entry clean: {:?}",
        audit.findings
    );
    let probe = probe_archive("x.zip", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("smuggled")),
        "smuggled control-name entry not probed: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_zip_smuggled_prefix_unassigned_method() {
    // Same evasion via an unassigned method / impossible
    // version-needed: streaming readers still see a
    // complete entry header in unreferenced bytes.
    for (method, version) in [(77u16, 20u16), (0, 200)] {
        let data = zip_smuggled19(b"evil.txt", method, version);
        let audit = audit_zip(&data);
        assert!(
            any_non_info19(&audit.findings),
            "smuggled method {method} version {version} clean: {:?}",
            audit.findings
        );
        let probe = probe_archive("x.zip", &data);
        assert!(
            probe.warnings.iter().any(|w| w.contains("smuggled")),
            "smuggled method {method} version {version} not probed: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof19_tar_pax_owner_split_across_headers() {
    // Pax uname=root beside the following entry's uid
    // 1000 (and the mirror) is an owner-identity split;
    // judging each half against the dummy header hid it.
    let pax = pax_body19(&[("uname", "root")]);
    let data = tar19(vec![
        tar_block19(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block19(b"a.txt", b'0', 0, b"", &|b| {
            b[108..116].copy_from_slice(b"0001750\0");
        }),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "pax uname/root vs entry uid 1000 clean: {:?}",
        audit.findings
    );
    let pax = pax_body19(&[("uid", "1000")]);
    let data = tar19(vec![
        tar_block19(b"pax", b'x', pax.len(), &pax, &|_| {}),
        tar_block19(b"a.txt", b'0', 0, b"", &|b| {
            b[265..269].copy_from_slice(b"root");
        }),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "pax uid 1000 vs entry uname root clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_tar_global_pax_owner_split() {
    // The global-header spelling of the same split.
    let pax = pax_body19(&[("gname", "root")]);
    let data = tar19(vec![
        tar_block19(b"global", b'g', pax.len(), &pax, &|_| {}),
        tar_block19(b"a.txt", b'0', 0, b"", &|b| {
            b[116..124].copy_from_slice(b"0001750\0");
        }),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "global pax gname/root vs entry gid 1000 clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_tar_volume_header_hostile_identity() {
    // A volume header's name/linkname are archive identity
    // other readers surface; a hostile one was info-only.
    let data = tar19(vec![
        tar_block19(b"../evil", b'V', 0, b"", &|b| {
            b[157..168].copy_from_slice(b"/etc/passwd");
        }),
        tar_block19(b"a.txt", b'0', 0, b"", &|_| {}),
    ]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "hostile volume header clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_probe_tar_volume_does_not_consume_global_size() {
    // Strict: a global size override applies to the next
    // regular entry, not a volume header. Probe applied
    // it to the V header and landed mid-entry.
    let pax = pax_body19(&[("size", "512")]);
    let mut data = tar19(vec![
        tar_block19(b"global", b'g', pax.len(), &pax, &|_| {}),
        tar_block19(b"vol", b'V', 0, b"", &|_| {}),
        tar_block19(b"a.txt", b'0', 0, &[b'x'; 512], &|_| {}),
    ]);
    let probe = probe_archive("x.tar", &data);
    let tar = probe.tar.expect("tar probes");
    assert!(
        tar.bad_checksums == 0 && !tar.truncated,
        "probe consumed global size at volume header: {tar:?} {:?}",
        probe.warnings
    );
    // And a hostile pax override after the volume header
    // is still reached.
    let hostile = pax_body19(&[("path", "../evil.txt")]);
    data = tar19(vec![
        tar_block19(b"global", b'g', pax.len(), &pax, &|_| {}),
        tar_block19(b"vol", b'V', 0, b"", &|_| {}),
        tar_block19(b"a.txt", b'0', 0, &[b'x'; 512], &|_| {}),
        tar_block19(b"pax", b'x', hostile.len(), &hostile, &|_| {}),
        tar_block19(b"b.txt", b'0', 0, b"", &|_| {}),
    ]);
    let probe = probe_archive("x.tar", &data);
    assert!(
        probe.warnings.iter().any(|w| w.contains("hostile")),
        "hostile override after volume header missed: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_tar_base256_small_fields() {
    // Base-256 for mode/uid values that fit octal: readers
    // split on signed/unsigned and on which fields may use
    // it at all.
    let data = tar19(vec![tar_block19(b"a.txt", b'0', 0, b"", &|b| {
        // mode field: base-256 0o644.
        b[100..108].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0x01, 0xa4]);
        // uid field: base-256 1000.
        b[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0x03, 0xe8]);
    })]);
    let audit = audit_tar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "base-256 small mode/uid clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_tar_pax_schily_identity_keys() {
    // star/SCHILY device-identity and dump-directory keys
    // are privilege/identity metadata honouring extractors
    // apply or surface, like the xattr/ACL keys judged.
    for (key, value) in [("SCHILY.dev", "1,3"), ("SCHILY.dir", "Y../evil")] {
        let pax = pax_body19(&[(key, value)]);
        let data = tar19(vec![
            tar_block19(b"pax", b'x', pax.len(), &pax, &|_| {}),
            tar_block19(b"a.txt", b'0', 0, b"", &|_| {}),
        ]);
        let audit = audit_tar(&data);
        assert!(
            any_non_info19(&audit.findings),
            "pax {key} clean: {:?}",
            audit.findings
        );
    }
}

#[test]
fn proof19_gzip_ftext_and_nonascii_name_encoding() {
    // FTEXT claims text-mode translation; a non-ASCII
    // stored name is ISO-8859-1 per RFC 1952 but UTF-8 to
    // modern writers — readers render different names.
    let audit = audit_gzip(&gzip19(0x01, None, None));
    assert!(
        any_non_info19(&audit.findings),
        "FTEXT gzip clean: {:?}",
        audit.findings
    );
    let audit = audit_gzip(&gzip19(0x08, Some("caf\u{e9}.txt".as_bytes()), None));
    assert!(
        any_non_info19(&audit.findings),
        "non-ASCII gzip stored name clean: {:?}",
        audit.findings
    );
    let probe = probe_archive("x.gz", &gzip19(0x01, None, None));
    assert!(
        probe.warnings.iter().any(|w| w.contains("FTEXT")),
        "FTEXT not probed: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_ar_hash_name_internal_space() {
    // `#foo bar/` is not a BSD #1/ name; space-splitting
    // and trim-based readers name different members.
    let mut data = b"!<arch>\n".to_vec();
    data.extend(ar_raw19("#foo bar/", 2, b"hi"));
    let audit = audit_ar(&data);
    assert!(
        any_non_info19(&audit.findings),
        "ar # name with internal space clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_cpio_trailer_inode_residual() {
    // Trailer identity checks covered uid/gid/nlink/dev
    // but not ino, in either variant.
    let data = cpio_newc19(&[("a.txt", b"hi", cpio_fields19(1, 1)), cpio_trailer19(7)]);
    let audit = audit_cpio(&data);
    assert!(
        any_non_info19(&audit.findings),
        "newc trailer ino residual clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_cpio_inode_reuse_single_link() {
    // Two regular entries sharing dev+ino are the hardlink
    // identity shape even when each claims nlink=1;
    // ino-keying readers alias the contents.
    let data = cpio_newc19(&[
        ("a.txt", b"hi", cpio_fields19(9, 1)),
        ("b.txt", b"yo", cpio_fields19(9, 1)),
        cpio_trailer19(0),
    ]);
    let audit = audit_cpio(&data);
    assert!(
        any_non_info19(&audit.findings),
        "cpio inode reuse with nlink=1 clean: {:?}",
        audit.findings
    );
}

#[test]
fn proof19_probe_ar_cpio_hostile_structure() {
    // Probe labelled ar/cpio containers without naming
    // structures strict audit refuses.
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_raw19("../evil/", 2, b"hi"));
    ar.extend(ar_raw19("../evil/", 2, b"hi"));
    let probe = probe_archive("x.a", &ar);
    assert!(
        !probe.warnings.is_empty(),
        "hostile/duplicate ar probed clean: {probe:?}"
    );
    // newc with a hostile name and no trailer.
    let cpio = cpio_newc19(&[("../evil.txt", b"hi", cpio_fields19(1, 1))]);
    let probe = probe_archive("x.cpio", &cpio);
    assert!(
        !probe.warnings.is_empty(),
        "hostile trailer-less cpio probed clean: {probe:?}"
    );
    // ar size spelled with a leading '+': probe's extent
    // walk accepted what strict decimal judging refuses.
    let mut ar = b"!<arch>\n".to_vec();
    let mut member = ar_raw19("a.txt/", 2, b"hi");
    member[48] = b'+';
    ar.extend(member);
    let probe = probe_archive("x.a", &ar);
    assert!(
        !probe.warnings.is_empty(),
        "ar +size probed clean: {probe:?}"
    );
}

// ------------------------------------------------------------ names / listing

#[test]
fn proof19_fullwidth_traversal_name_unsafe() {
    // Fullwidth solidus/backslash/dot/colon are separator
    // and drive spellings other toolchains normalize; the
    // agent sensitive gate learned this in proof18, the
    // name classifier did not.
    for name in [
        "..\u{ff0f}evil.txt",
        "\u{ff0f}etc\u{ff0f}passwd",
        "\u{ff0e}\u{ff0e}\u{ff0f}evil.txt",
        "C\u{ff1a}evil.txt",
        "a\u{ff3c}..\u{ff3c}evil.txt",
    ] {
        assert!(unsafe_entry_name(name), "fullwidth name {name:?} safe");
        assert!(
            matches!(classify_entry_name(name), NameClass::Unsafe(_)),
            "fullwidth name {name:?} classified safe"
        );
        let health = analyze_listing(&[forged19(0, name, 2)]);
        assert!(!health.is_clean(), "fullwidth name {name:?} health clean");
        assert!(
            !preflight_create(&[item19(name, b"hi")]).is_ready(),
            "fullwidth name {name:?} preflight ready"
        );
    }
}

#[test]
fn proof19_fullwidth_link_target_classify() {
    // Same spellings in a stored link target classified
    // Internal.
    for target in [
        "..\u{ff0f}..\u{ff0f}etc",
        "\u{ff0f}etc\u{ff0f}passwd",
        "\u{ff0e}\u{ff0e}\u{ff3c}\u{ff0e}\u{ff0e}\u{ff3c}etc",
    ] {
        let class = classify_link_target("a/link", Some("symlink"), target);
        assert!(
            class.escapes(),
            "fullwidth link target {target:?} classified {class:?}"
        );
    }
}

#[test]
fn proof19_converted_name_fullwidth_separator() {
    // Output names are joined onto a directory: a
    // fullwidth separator in the display name must not
    // survive as a path spelling other tools normalize.
    let spec = CreateSpec::default();
    for display in ["dir\u{ff0f}evil.zip", "dir\u{ff3c}evil.zip"] {
        let out = converted_name(display, spec);
        assert!(
            !out.contains(['\u{ff0f}', '\u{ff3c}']) && out.starts_with("evil"),
            "converted name kept fullwidth path {display:?} -> {out:?}"
        );
        let edited = crate::edit::edited_name(display, spec);
        assert!(
            !edited.contains(['\u{ff0f}', '\u{ff3c}']),
            "edited name kept fullwidth path {display:?} -> {edited:?}"
        );
    }
    let entry = forged19(0, "dir\u{ff0f}evil.txt", 2);
    assert_eq!(entry.file_name(), "evil.txt");
}

#[test]
fn proof19_nested_archive_extensions_and_fullwidth_dot() {
    // Nested-archive hint missed common container
    // spellings and the fullwidth-dot spelling.
    for name in [
        "inner.whl",
        "inner.cbz",
        "inner.cbr",
        "inner.nupkg",
        "inner.crate",
        "inner.gem",
        "inner.msi",
        "inner.xar",
        "inner.wim",
        "inner.ova",
        "inner.tbz",
        "inner.tlz",
        "inner\u{ff0e}zip",
    ] {
        assert!(
            crate::analysis::looks_like_nested_archive(name),
            "nested archive {name:?} not hinted"
        );
    }
}

#[test]
fn proof19_split_volume_archive_extensions() {
    // Split detection's extension list lagged the nested
    // list: these sets probed as ordinary names.
    for name in [
        "a.ear.001",
        "a.zstd.001",
        "a.whl.002",
        "a.cbz.001",
        "a.tbz.001",
        "a.nupkg.001",
    ] {
        assert!(
            detect_split_volume(name).is_some(),
            "split volume {name:?} not detected"
        );
    }
}

#[test]
fn proof19_find_name_collisions_trailing_slash() {
    // `a` and `a/` are one destination; the exact-repeat
    // skip trimmed the slash before comparing, so the
    // pair vanished instead of colliding.
    let groups = find_name_collisions(["a", "a/"]);
    assert!(
        !groups.is_empty(),
        "a vs a/ produced no collision group: {groups:?}"
    );
    let groups = find_name_collisions(["docs", "docs/", "other.txt"]);
    assert!(
        groups.iter().any(|g| g.names.len() >= 2),
        "docs vs docs/ produced no collision group: {groups:?}"
    );
}

#[test]
fn proof19_dir_payload_method_synonyms() {
    // Stored synonyms and deflate64 earned the generic
    // 64-byte overhead allowance and hid folder payload.
    for method in ["Method 0", "Uncompressed", "Store", "None", "deflate64"] {
        let mut entry = forged19(0, "d/", 0);
        entry.packed_size = Some(64);
        entry.method = method.into();
        let health = analyze_listing(&[entry]);
        assert!(
            !health.dirs_with_data.is_empty() && !health.is_clean(),
            "folder payload under method {method:?} clean: {health:?}"
        );
    }
}

#[test]
fn proof19_listing_summary_refused_dir_counts() {
    // A refused-kind directory counted as a folder, and
    // solid/split/encrypted counts included directories:
    // the summary quoted shapes no reader can extract.
    let mut entry = forged19(0, "d/", 0);
    entry.special = Some("fifo");
    entry.solid = true;
    entry.split = true;
    entry.encryption = Encryption::Yes;
    let summary = doc19(vec![entry]).listing_summary();
    assert!(
        !summary.contains("1 folder")
            && !summary.contains("1 solid")
            && !summary.contains("split across volumes")
            && !summary.contains("password-protected"),
        "summary quoted refused-dir shapes: {summary:?}"
    );
}

#[test]
fn proof19_query_ext_trailing_dot_space() {
    // Windows strips trailing dots/spaces: `a.txt.` and
    // `a.txt ` extract as a.txt, so ext:txt must see
    // them instead of hiding them from the filter.
    for name in ["a.txt.", "a.txt ", "dir/a.txt. "] {
        let entry = forged19(0, name, 2);
        assert!(
            entry_matches_query(&entry, "ext:txt"),
            "ext:txt hid {name:?}"
        );
    }
}

#[test]
fn proof19_invisible_format_egyptian_controls() {
    // Egyptian hieroglyph format controls (U+13430..) are
    // default-ignorable like the tag/bidi set already
    // judged; a name carrying one is a visual spoof.
    assert!(is_invisible_format('\u{13430}'));
    assert!(unsafe_entry_name("evil\u{13430}.txt"));
    assert!(matches!(
        classify_entry_name("evil\u{13430}.txt"),
        NameClass::Unsafe(_)
    ));
}

#[test]
fn proof19_prefs_relative_override_refused() {
    // XDG/HOME relative values are ignored (cwd-dependent
    // persistence); the explicit override accepted a
    // relative path and depended on the launch cwd.
    let path = archive_prefs_path_from_env(|key| match key {
        "CRABBY_ARCHIVE_PREFS" => Some("relative/archive.conf".into()),
        _ => None,
    });
    assert_eq!(path, None, "relative prefs override accepted: {path:?}");
}

#[test]
fn proof19_agent_sensitive_fullwidth_letters_and_backslash() {
    // Credential names in fullwidth letters, or behind a
    // backslash component, read through the agent gate.
    // Names are runtime-constructed from parts.
    let stem = format!(".{}", "env");
    let fullwidth = format!(
        ".{}",
        "env"
            .chars()
            .map(|c| char::from_u32(c as u32 - 'a' as u32 + 0xff41).unwrap())
            .collect::<String>()
    );
    let dir = tempdir19("agent-sensitive");
    for name in [fullwidth.as_str(), &format!("x\\{stem}")] {
        // Forged listing: the create path itself now
        // refuses some of these spellings, but an opened
        // hostile archive can still carry them.
        let doc = doc19(vec![forged19(0, name, 4)]);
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

// ------------------------------------------------------------ stream shapes

#[test]
fn proof19_bzip2_empty_concatenated_and_trailing() {
    // Empty bzip2 streams carry only the EOS magic, so
    // concatenated empties counted zero streams; trailing
    // garbage after a stream was likewise silent.
    let empty = crate::bzip2_write::encode_bzip2(b"", 9);
    let mut doubled = empty.clone();
    doubled.extend_from_slice(&empty);
    let probe = probe_archive("x.bz2", &doubled);
    assert!(
        probe.warnings.iter().any(|w| w.contains("concatenated")),
        "concatenated empty bzip2 probed clean: {:?}",
        probe.warnings
    );
    let mut trailing = crate::bzip2_write::encode_bzip2(b"hi", 9);
    trailing.extend_from_slice(b"garbage!");
    let probe = probe_archive("x.bz2", &trailing);
    assert!(
        probe.warnings.iter().any(|w| w.contains("trailing")),
        "bzip2 trailing garbage probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_xz_invalid_stream_flags_and_trailing() {
    // A stream header with reserved flag bytes / an
    // unassigned check type, and trailing garbage after a
    // real stream, probed clean (only concatenation was
    // counted, by magic+CRC alone).
    let header = |flags: [u8; 2]| {
        let mut out = vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];
        out.extend_from_slice(&flags);
        out.extend_from_slice(&crate::strict::crc32(&flags).to_le_bytes());
        out
    };
    for flags in [[0x01, 0x01], [0x00, 0x02], [0x00, 0x0f]] {
        let probe = probe_archive("x.xz", &header(flags));
        assert!(
            probe
                .warnings
                .iter()
                .any(|w| w.contains("xz") || w.contains("stream")),
            "xz flags {flags:?} probed clean: {:?}",
            probe.warnings
        );
    }
    // Real xz stream (tar.xz bytes) plus trailing garbage.
    let spec = CreateSpec {
        format: CreateFormat::TarXz,
        ..CreateSpec::default()
    };
    let mut bytes = create_archive(spec, &[item19("a.txt", b"hi")]).unwrap();
    bytes.extend_from_slice(b"garbage!");
    let probe = probe_archive("x.xz", &bytes);
    assert!(
        probe.warnings.iter().any(|w| w.contains("trailing")),
        "xz trailing garbage probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_cab_zero_declared_and_reserved_flags() {
    // Declared size 0 dodged every size warning (all
    // guarded on >0), and reserved flag bits were silent.
    let mut cab = vec![0u8; 36];
    cab[..4].copy_from_slice(b"MSCF");
    // cbCabinet = 0 at 8..12; flags reserved bit at 30..32.
    cab[30] = 0x08;
    let probe = probe_archive("x.cab", &cab);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("cabinet") && (w.contains("zero") || w.contains("reserved"))),
        "zero-size/reserved-flag cabinet probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_lz4_reserved_header_fields() {
    // FLG version/reserved bits, BD reserved bits, and a
    // wrong header checksum walked as a clean frame.
    let frame = |flg: u8, bd: u8, hc: u8| {
        let mut out = vec![0x04, 0x22, 0x4d, 0x18, flg, bd, hc];
        out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        out
    };
    // Valid FLG: version 01, block independence set.
    let good_flg = 0x40 | 0x20;
    for (flg, bd, hc) in [
        (0x20, 0x70, 0),            // version 00
        (good_flg | 0x02, 0x70, 0), // reserved FLG bit
        (good_flg, 0x71, 0),        // reserved BD bits
        (good_flg, 0x70, 0xff),     // header checksum (almost surely wrong)
    ] {
        let probe = probe_archive("x.lz4", &frame(flg, bd, hc));
        assert!(
            probe.warnings.iter().any(|w| w.contains("LZ4")
                && (w.contains("reserved") || w.contains("checksum") || w.contains("version"))),
            "lz4 flg {flg:#04x} bd {bd:#04x} hc {hc:#04x} probed clean: {:?}",
            probe.warnings
        );
    }
}

#[test]
fn proof19_zstd_reserved_descriptor_and_oversized_block() {
    // Descriptor reserved bit set, and a block claiming
    // more than the 128 KiB block maximum, walked clean.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x08, 0x00];
    frame.extend_from_slice(&[0x01, 0x00, 0x00]); // last raw block, size 0
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe.warnings.iter().any(|w| w.contains("reserved")),
        "zstd reserved descriptor bit probed clean: {:?}",
        probe.warnings
    );
    // Raw block size 200_000 (> 128 KiB max), last bit set.
    let value: u32 = 1 | (200_000u32 << 3);
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00];
    frame.extend_from_slice(&value.to_le_bytes()[..3]);
    frame.extend_from_slice(&vec![0u8; 200_000]);
    let probe = probe_archive("x.zst", &frame);
    assert!(
        probe
            .warnings
            .iter()
            .any(|w| w.contains("block") && (w.contains("maximum") || w.contains("oversized"))),
        "zstd oversized block probed clean: {:?}",
        probe.warnings
    );
}

#[test]
fn proof19_probe_truncated_magic_warnings() {
    // Bare magics for 7z/RAR/xz/bzip2/zstd/CAB/RPM probed
    // with no warning at all (strict audit refuses them
    // as truncated signatures).
    for (name, data) in [
        ("x.7z", &[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c][..]),
        ("x.rar", b"Rar!\x1a\x07\x01\x00"),
        ("x.xz", &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00][..]),
        ("x.bz2", b"BZh9"),
        ("x.zst", &[0x28, 0xb5, 0x2f, 0xfd][..]),
        ("x.cab", b"MSCF"),
        ("x.rpm", &[0xed, 0xab, 0xee, 0xdb][..]),
    ] {
        let probe = probe_archive(name, data);
        assert!(
            !probe.warnings.is_empty(),
            "truncated {name} magic probed clean: {probe:?}"
        );
    }
}

#[test]
fn proof19_audit_extension_content_mismatch() {
    // A tar wearing a .zip name (and vice versa) audited
    // as its content kind with no mismatch finding; the
    // name is what callers and other tools judge by.
    let tar_spec = CreateSpec {
        format: CreateFormat::Tar,
        ..CreateSpec::default()
    };
    let tar = create_archive(tar_spec, &[item19("a.txt", b"hi")]).unwrap();
    let audit = audit_archive_bytes("x.zip", &tar);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info && f.message.contains("name")),
        "tar named .zip audited without mismatch: {:?}",
        audit.findings
    );
    let zip = create_archive(CreateSpec::default(), &[item19("a.txt", b"hi")]).unwrap();
    let audit = audit_archive_bytes("x.tar", &zip);
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.severity != Severity::Info && f.message.contains("name")),
        "zip named .tar audited without mismatch: {:?}",
        audit.findings
    );
}
