//! Structural probing of an archive file *before* (and independently
//! of) listing it: ZIP64 / multi-disk ZIP directories, split-volume
//! naming, TAR variant (v7 / ustar / GNU / pax) with header-checksum
//! verification, and the gzip member header.
//!
//! Why this exists: `crabby-core`'s listers answer "entries or an
//! error". When the answer is an error the user still deserves to
//! know *what* they handed us — a ZIP64 archive, volume 3 of a split
//! set, a pax tar with a corrupt header — instead of a bare
//! "unsupported". Probing never decodes entry data, never trusts a
//! declared size for allocation, and bounds every walk, so it is safe
//! on hostile input. It also never *upgrades* a verdict: a probe that
//! looks clean does not make an archive extractable, and encrypted /
//! split / multi-disk findings are reported, not worked around.

/// A split-archive volume identified from the file name alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitVolume {
    /// Naming scheme, e.g. `"numeric (.001)"`, `"RAR part"`.
    pub scheme: &'static str,
    /// 1-based volume index when the name carries one.
    pub index: Option<u32>,
    /// True when this volume is the one extraction must start from.
    pub is_first: bool,
    /// File name with the volume suffix removed (the set's base).
    pub base_name: String,
}

const ARCHIVE_EXTS: [&str; 63] = [
    "zip", "7z", "rar", "tar", "gz", "xz", "bz2", "zst", "zstd", "tgz", "cbz", "cbr", "iso", "deb",
    "cpio", "cab", "rpm", "lz4", "ar", "jar", "war", "ear", "apk", "epub", "txz", "tbz2", "tbz",
    "tlz", "dmg", "img", "whl", "nupkg", "crate", "gem", "msi", "xar", "wim", "ova", "br", "docx",
    "zipx", "ipa", "tzst", "tlz4", "zpaq", "ace", "arj", "lzh", "vhdx", "vmdk", "snupkg", "appx",
    "msix", "xapk", "egg", "conda", "snap", "pkg", "esd", "squashfs", "box", "lzma", "lzo",
];

pub(crate) fn has_archive_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ARCHIVE_EXTS
        .iter()
        .any(|e| lower.ends_with(&format!(".{e}")))
}

/// Detect split-volume naming: `name.zip.001`, `name.7z.002`,
/// `name.part1.rar`, legacy RAR `name.r00`, spanned ZIP `name.z01`
/// (where `name.zip` itself is the *last* volume). Returns `None`
/// for ordinary names — including a plain `name.001` with no archive
/// extension in front of it, which is just as likely to be something
/// else entirely.
/// Parse a volume index without overflow: `None` for zero or a
/// value too large to represent (the name is still a split
/// volume; only the exact index is unknown, never "not split").
fn volume_index(digits: &str) -> Option<Option<u32>> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        // Volume 0 does not exist as an index, but the
        // shape is still a split volume (a forged/renamed
        // set member), never an ordinary archive name.
        return Some(None);
    }
    Some(trimmed.parse::<u32>().ok())
}

pub fn detect_split_volume(file_name: &str) -> Option<SplitVolume> {
    // Windows strips trailing dots/spaces per component:
    // `a.zip.001 ` is volume 1 there.
    // Fullwidth dot/digit/letter spellings and Unicode
    // trailing spaces are the volume name other
    // toolchains normalize; judge the normalized form.
    let normalized: String = file_name
        .chars()
        .map(|c| match c {
            '\u{ff0e}' | '\u{fe52}' | '\u{2024}' => '.',
            '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xff10 + '0' as u32).unwrap_or(c),
            '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + 'A' as u32).unwrap_or(c),
            '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + 'a' as u32).unwrap_or(c),
            '\u{2070}' => '0',
            '\u{00b9}' => '1',
            '\u{00b2}' => '2',
            '\u{00b3}' => '3',
            '\u{2074}'..='\u{2079}' => char::from_u32(c as u32 - 0x2074 + '4' as u32).unwrap_or(c),
            '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => ' ',
            _ => c,
        })
        .collect();
    let name = normalized
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&normalized)
        .trim_end_matches([' ', '.']);
    let lower = name.to_ascii_lowercase();

    // name.partN.rar
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(pos) = stem.rfind(".part") {
            if pos == 0 {
                return None; // no base name: not a split set
            }
            let digits = &stem[pos + 5..];
            if let Some(index) = volume_index(digits) {
                return Some(SplitVolume {
                    scheme: "RAR part (.partN.rar)",
                    index,
                    is_first: index == Some(1),
                    base_name: name[..pos].to_string(),
                });
            }
        }
    }
    // name.partN.<archive-ext> (split ZIP/7z sets use the
    // RAR part spelling too; only .rar was recognized).
    if let Some((stem, ext)) = lower.rsplit_once('.') {
        if ext != "rar" && has_archive_ext(&lower) {
            if let Some(pos) = stem.rfind(".part") {
                if pos > 0 {
                    if let Some(index) = volume_index(&stem[pos + 5..]) {
                        return Some(SplitVolume {
                            scheme: "part (.partN.<archive>)",
                            index,
                            is_first: index == Some(1),
                            base_name: name[..pos].to_string(),
                        });
                    }
                }
            }
        }
    }
    // name.<archive-ext>.partN (part suffix after the
    // extension, the mirror of .partN.<archive-ext>).
    if let Some(pos) = lower.rfind(".part") {
        if pos > 0 && has_archive_ext(&lower[..pos]) {
            if let Some(index) = volume_index(&lower[pos + 5..]) {
                return Some(SplitVolume {
                    scheme: "part (<archive>.partN)",
                    index,
                    is_first: index == Some(1),
                    base_name: name[..pos].to_string(),
                });
            }
        }
    }
    // name.rNNN / name.zNNN (three-digit legacy/spanned
    // spellings some splitters emit).
    if lower.len() > 5 && lower.is_char_boundary(lower.len() - 5) {
        let (stem, ext) = lower.split_at(lower.len() - 5);
        if (ext.starts_with(".r") || ext.starts_with(".z"))
            && ext[2..].bytes().all(|b| b.is_ascii_digit())
            && !stem.is_empty()
        {
            if let Some(index) = volume_index(&ext[2..]) {
                let index = if ext.starts_with(".r") {
                    index.map(|n| n + 1)
                } else {
                    index
                };
                return Some(SplitVolume {
                    scheme: if ext.starts_with(".r") {
                        "legacy RAR (.rNNN)"
                    } else {
                        "spanned ZIP (.zNNN)"
                    },
                    index,
                    is_first: index == Some(1),
                    base_name: name[..name.len() - 5].to_string(),
                });
            }
        }
    }
    // name.rNN (legacy RAR: .rar is volume 1, .r00 volume 2, ...)
    // Byte-index slicing must respect char boundaries: a hostile
    // or merely non-ASCII file name (e.g. "ééa") used to panic
    // here via split_at inside a multi-byte character.
    if lower.len() > 4 && lower.is_char_boundary(lower.len() - 4) {
        let (stem, ext) = lower.split_at(lower.len() - 4);
        if ext.starts_with(".r") && ext[2..].bytes().all(|b| b.is_ascii_digit()) && !stem.is_empty()
        {
            let n: u32 = ext[2..].parse().ok()?;
            return Some(SplitVolume {
                scheme: "legacy RAR (.rNN)",
                index: Some(n + 2),
                is_first: false,
                base_name: name[..name.len() - 4].to_string(),
            });
        }
        // name.zNN (spanned ZIP: .z01 is volume 1, .zip is last)
        if ext.starts_with(".z") && ext[2..].bytes().all(|b| b.is_ascii_digit()) && !stem.is_empty()
        {
            if let Some(index) = volume_index(&ext[2..]) {
                return Some(SplitVolume {
                    scheme: "spanned ZIP (.zNN)",
                    index,
                    is_first: index == Some(1),
                    base_name: name[..name.len() - 4].to_string(),
                });
            }
        }
    }
    // name.<archive-ext>.NNN (7-Zip / generic numeric split)
    if let Some((stem, digits)) = lower.rsplit_once('.') {
        // The base before the archive extension must be a
        // name: `.zip.001` is an extension with a volume
        // suffix, not a split set (as `.part1.rar`).
        let base_ok = stem
            .rsplit_once('.')
            .is_some_and(|(base, _)| !base.is_empty());
        if digits.len() >= 2 && base_ok && has_archive_ext(stem) {
            if let Some(index) = volume_index(digits) {
                return Some(SplitVolume {
                    scheme: "numeric (.001)",
                    index,
                    is_first: index == Some(1),
                    base_name: name[..stem.len()].to_string(),
                });
            }
        }
    }
    None
}

/// ZIP end-of-central-directory facts, including the ZIP64 records
/// when present. Counts/sizes are `u64` because that is the point of
/// ZIP64; `None` means the directory could not be located at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipProbe {
    pub zip64: bool,
    /// Directory spans multiple disks: this file alone is incomplete.
    pub multi_disk: bool,
    pub disk_number: u32,
    pub entries_total: u64,
    pub central_dir_size: u64,
    pub central_dir_offset: u64,
    pub comment_len: usize,
    /// Entries core classifies as encrypted (method 99 AES,
    /// flag bit 6 strong, or flag bit 0 traditional),
    /// counted by walking the directory with a hard cap. `None` when
    /// the directory cannot be walked (e.g. it starts on an earlier
    /// disk) — unknown is reported as unknown, never as zero.
    pub encrypted_entries: Option<usize>,
    /// Entries using method 99 (WinZip AES) among those walked.
    pub aes_entries: Option<usize>,
    /// Flag bit 6 (strong encryption) seen on any walked entry.
    pub strong_encryption: bool,
    /// Strong-encryption state could not be established
    /// (directory not walked); `strong_encryption` is then
    /// meaningless and must not be read as "not strong".
    pub strong_encryption_unknown: bool,
    /// Classic EOCD fields (unsaturated, so they carry real
    /// values) disagree with the ZIP64 record: readers split
    /// on which directory description counts, so encryption
    /// state is reported unknown and the audit refuses.
    pub directory_disagreement: bool,
    /// A certificate/policy extra (0x0014/15/16/19/21/22/23)
    /// was seen on a walked entry: a signature claim this
    /// probe does not verify, named rather than plain.
    pub security_extras: bool,
    /// A walked entry's local header (CRC/sizes/version/
    /// DOS time) disagrees with its central record:
    /// streaming and directory readers split.
    pub local_disagreement: bool,
}

/// Cap on central-directory entries walked during a probe. Listing
/// has its own limits in core; the probe only needs a bounded sample
/// to answer "is anything encrypted", and says so via
/// `encrypted_entries` being a count of walked entries.
const MAX_PROBE_CD_ENTRIES: u64 = 100_000;

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    // Checked: declared offsets may sit near usize::MAX,
    // where `o + 2` overflowed (panic on forged EOCD).
    d.get(o..o.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64le(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o.checked_add(8)?)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Locate the classic EOCD record (last match whose comment length
/// lands exactly on EOF, so a signature inside file data or inside
/// the comment itself is not mistaken for the record).
pub(crate) fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let start = data.len().saturating_sub(22 + 65536);
    (start..=data.len() - 22).rev().find(|&i| {
        &data[i..i + 4] == b"PK\x05\x06"
            && u16le(data, i + 20).map(|c| i + 22 + c as usize) == Some(data.len())
    })
}

/// Count geometrically plausible EOCD records in the
/// search window: signature, comment landing on EOF or
/// on another candidate, and a central directory that
/// ends where the record begins. Two or more means the
/// directory description is ambiguous (a forged empty
/// EOCD appended after the real one is the shape).
pub(crate) fn eocd_candidates(data: &[u8]) -> usize {
    if data.len() < 22 {
        return 0;
    }
    let start = data.len().saturating_sub(22 + 65536);
    let mut candidates: Vec<usize> = Vec::new();
    for i in start..=data.len() - 22 {
        if &data[i..i + 4] != b"PK\x05\x06" {
            continue;
        }
        let Some(comment_len) = u16le(data, i + 20) else {
            continue;
        };
        let comment_end = i + 22 + comment_len as usize;
        if comment_end > data.len() {
            continue;
        }
        let cd_size = u32le(data, i + 12).unwrap_or(0) as usize;
        let cd_offset = u32le(data, i + 16).unwrap_or(0) as usize;
        let geometry_ok = cd_offset
            .checked_add(cd_size)
            .is_some_and(|end| end == i || (cd_size == 0 && cd_offset == i));
        if geometry_ok {
            candidates.push(i);
        }
    }
    candidates
        .iter()
        .filter(|&&i| {
            let comment_end = i + 22 + u16le(data, i + 20).unwrap_or(0) as usize;
            comment_end == data.len() || candidates.contains(&comment_end)
        })
        .count()
}

pub fn probe_zip(data: &[u8]) -> Option<ZipProbe> {
    let eocd = find_eocd(data)?;
    let mut disk_number = u16le(data, eocd + 4)? as u32;
    let mut cd_disk = u16le(data, eocd + 6)? as u32;
    let mut entries_this_disk = u16le(data, eocd + 8)? as u64;
    let mut entries_total = u16le(data, eocd + 10)? as u64;
    let mut cd_size = u32le(data, eocd + 12)? as u64;
    let mut cd_offset = u32le(data, eocd + 16)? as u64;
    let comment_len = u16le(data, eocd + 20)? as usize;
    let saturated = entries_total == 0xFFFF
        || entries_this_disk == 0xFFFF
        || cd_size == 0xFFFF_FFFF
        || cd_offset == 0xFFFF_FFFF
        || disk_number == 0xFFFF
        || cd_disk == 0xFFFF;

    let classic = (
        disk_number,
        cd_disk,
        entries_this_disk,
        entries_total,
        cd_size,
        cd_offset,
    );
    let mut directory_disagreement = false;
    // ZIP64 locator sits immediately before the classic EOCD.
    let mut zip64 = false;
    if eocd >= 20 && &data[eocd - 20..eocd - 16] == b"PK\x06\x07" {
        let loc = eocd - 20;
        // Locator: disk holding the ZIP64 record + total disks.
        // Either saying "more than this disk" is multi-disk even
        // when the record itself claims disk 0.
        let locator_disk = u32le(data, loc + 4)?;
        let locator_total_disks = u32le(data, loc + 16)?;
        if locator_disk != 0 || locator_total_disks > 1 {
            disk_number = disk_number.max(locator_disk).max(1);
        }
        if locator_total_disks == 0 {
            // A locator claiming zero disks is forged;
            // readers honouring it fail or split.
            directory_disagreement = true;
        }
        let record_offset = usize::try_from(u64le(data, loc + 8)?).unwrap_or(usize::MAX);
        // The record normally sits right before the locator, but its
        // declared offset is authoritative; accept either, verified
        // by signature, and never follow an out-of-range offset.
        // The record must also be shaped like one: declared
        // size covering the fixed fields and ending at or
        // before the locator. A signature with a bogus size
        // is a forged record; its counts are not trusted
        // (the saturated branch then reports unknown).
        // A shaped record merely adjacent to the locator
        // while the locator points elsewhere is a decoy:
        // locator-honouring readers follow the declared
        // offset and fail, so the substitution is reported
        // as disagreement (encryption unknown), never a
        // silent repair.
        let adjacent = loc.saturating_sub(56);
        let record = [record_offset, adjacent].into_iter().find(|&o| {
            o.checked_add(4).and_then(|end| data.get(o..end)) == Some(b"PK\x06\x06".as_slice())
                && u64le(data, o + 4).is_some_and(|size| {
                    size >= 44
                        && (o as u64)
                            .checked_add(12)
                            .and_then(|start| start.checked_add(size))
                            .is_some_and(|end| end <= loc as u64)
                })
        });
        if record.is_some_and(|rec| rec != record_offset) {
            directory_disagreement = true;
        }
        if record.is_none() {
            // Locator present but no shaped ZIP64 record
            // where it points (or adjacent): the directory
            // description cannot be trusted as classic.
            directory_disagreement = true;
            zip64 = true;
        }
        if let Some(rec) = record {
            zip64 = true;
            // The record must end exactly at the locator;
            // a gap or overlap is smuggled/aliased bytes.
            if u64le(data, rec + 4).is_some_and(|size| {
                (rec as u64)
                    .checked_add(12)
                    .and_then(|v| v.checked_add(size))
                    .is_none_or(|end| end != loc as u64)
            }) {
                directory_disagreement = true;
            }
            // Record version fields: needed must cover
            // ZIP64 (45) within the assigned spec range,
            // made-by host/spec within assigned values; a
            // forged version splits readers honouring the
            // claim from readers honouring the bytes.
            let made_by = u16le(data, rec + 12).unwrap_or(0);
            let needed = u16le(data, rec + 14).unwrap_or(0);
            if !(45..=63).contains(&needed) || made_by & 0xff > 63 || made_by >> 8 > 30 {
                directory_disagreement = true;
            }
            let record_values = (
                u32le(data, rec + 16)?,
                u32le(data, rec + 20)?,
                u64le(data, rec + 24)?,
                u64le(data, rec + 32)?,
                u64le(data, rec + 40)?,
                u64le(data, rec + 48)?,
            );
            // An unsaturated classic field carries a real
            // value; if the record contradicts it, readers
            // split on which description counts. Saturated
            // fields defer to the record, as designed.
            directory_disagreement |= (classic.0 != 0xFFFF && classic.0 != record_values.0)
                || (classic.1 != 0xFFFF && classic.1 != record_values.1)
                || (classic.2 != 0xFFFF && classic.2 != record_values.2)
                || (classic.3 != 0xFFFF && classic.3 != record_values.3)
                || (classic.4 != 0xFFFF_FFFF && classic.4 != record_values.4)
                || (classic.5 != 0xFFFF_FFFF && classic.5 != record_values.5);
            disk_number = disk_number.max(record_values.0);
            cd_disk = record_values.1;
            entries_this_disk = record_values.2;
            entries_total = record_values.3;
            cd_size = record_values.4;
            cd_offset = record_values.5;
        }
    }
    if saturated && !zip64 {
        // Saturated classic fields with no readable ZIP64 record:
        // the real values are unknowable from this file.
        return Some(ZipProbe {
            zip64: true,
            multi_disk: disk_number != 0 || cd_disk != 0 || entries_this_disk != entries_total,
            disk_number,
            entries_total,
            central_dir_size: cd_size,
            central_dir_offset: cd_offset,
            comment_len,
            encrypted_entries: None,
            aes_entries: None,
            strong_encryption: false,
            strong_encryption_unknown: true,
            directory_disagreement,
            security_extras: false,
            local_disagreement: false,
        });
    }

    // Fewer entries on this disk than in total means the rest
    // live on other disks, whatever the disk numbers claim.
    let multi_disk = disk_number != 0 || cd_disk != 0 || entries_this_disk != entries_total;
    // Walk the central directory only when it lies inside this file.
    let (mut encrypted, mut aes, mut strong) = (None, None, false);
    let mut security_extras = false;
    let mut local_disagreement = false;
    if !multi_disk && !directory_disagreement && entries_total <= MAX_PROBE_CD_ENTRIES {
        if let Ok(mut pos) = usize::try_from(cd_offset) {
            let mut enc = 0usize;
            let mut aes_n = 0usize;
            let mut walked = 0u64;
            let mut ok = true;
            while walked < entries_total.min(MAX_PROBE_CD_ENTRIES) {
                if pos.checked_add(4).and_then(|end| data.get(pos..end))
                    != Some(b"PK\x01\x02".as_slice())
                {
                    ok = false;
                    break;
                }
                let (Some(flags), Some(method), Some(nl), Some(el), Some(cl)) = (
                    u16le(data, pos + 8),
                    u16le(data, pos + 10),
                    u16le(data, pos + 28),
                    u16le(data, pos + 30),
                    u16le(data, pos + 32),
                ) else {
                    ok = false;
                    break;
                };
                // Core's classification, exactly: method 99
                // is WinZip AES (even with bit 6 set), else
                // bit 6 is strong, else bit 0 traditional.
                // Counting bit 0 alone missed AES-without-
                // bit-0 and strong-only entries, and calling
                // AES+bit6 "strong" warned unsupported for a
                // decryptable entry.
                // Per-entry boolean: flag/AES/strong-extra
                // claims about one entry count once.
                let mut entry_encrypted = false;
                if method == 99 {
                    entry_encrypted = true;
                    aes_n += 1;
                } else if flags & 0x0040 != 0 {
                    entry_encrypted = true;
                    strong = true;
                } else if flags & 0x0001 != 0 {
                    entry_encrypted = true;
                }
                // Strong-encryption header extra (0x0017)
                // is an encryption claim even with bit 6
                // clear; flag-only counting called it plain.
                // The extra field must tile exactly: an
                // overshooting subfield can hide a strong/
                // AES extra behind it, and a WinZip AES
                // extra (0x9901) must agree with method 99
                // in both directions.
                let extra_claims = |extra: &[u8]| -> Option<(bool, bool, bool)> {
                    let mut strong_extra = false;
                    let mut aes_extra = false;
                    let mut security_extra = false;
                    let mut at = 0usize;
                    while at < extra.len() {
                        let tag = u16le(extra, at)?;
                        let len = u16le(extra, at + 2)? as usize;
                        let body = extra.get(at + 4..at + 4 + len)?;
                        match tag {
                            0x0017 => strong_extra = true,
                            0x0014 | 0x0015 | 0x0016 | 0x0019 | 0x0021 | 0x0022 | 0x0023
                            | 0x4453 | 0x000f | 0x0018 | 0x0020 => security_extra = true,
                            0x9901 => {
                                // Shape, not just presence:
                                // vendor version 1/2, strength
                                // 1..=3, actual method not 99.
                                if body.len() != 7
                                    || &body[2..4] != b"AE"
                                    || !matches!(u16le(body, 0), Some(1 | 2))
                                    || !matches!(body[4], 1..=3)
                                    || u16le(body, 5) == Some(99)
                                {
                                    return None;
                                }
                                aes_extra = true;
                            }
                            _ => {}
                        }
                        at += 4 + len;
                    }
                    Some((strong_extra, aes_extra, security_extra))
                };
                let central_name = data.get(pos + 46..pos + 46 + nl as usize);
                let central_extra = {
                    let extra_at = pos + 46 + nl as usize;
                    data.get(extra_at..extra_at + el as usize)
                };
                // Saturated classic fields carry their real
                // values in the ZIP64 extra, in order
                // (usize, csize, local offset, disk start).
                // A saturated field with no/short extra, or
                // an entry starting on another disk, means
                // this directory does not describe this file
                // alone: encryption unknown, never plain.
                // The saturated local offset in particular
                // must be resolved and cross-checked, not
                // skipped (proof17 candidate).
                let classic = [
                    u32le(data, pos + 24).unwrap_or(0),
                    u32le(data, pos + 20).unwrap_or(0),
                    u32le(data, pos + 42).unwrap_or(0xffff_ffff),
                ];
                let disk_start = u16le(data, pos + 34).unwrap_or(0xffff);
                let need = [
                    classic[0] == 0xffff_ffff,
                    classic[1] == 0xffff_ffff,
                    classic[2] == 0xffff_ffff,
                    disk_start == 0xffff,
                ];
                let mut zip64_values = [None; 4];
                if let Some(extra) = central_extra {
                    let mut at = 0usize;
                    while at + 4 <= extra.len() {
                        let (Some(tag), Some(len)) =
                            (u16le(extra, at), u16le(extra, at + 2).map(|v| v as usize))
                        else {
                            break;
                        };
                        if tag == 0x0001 {
                            if let Some(body) = extra.get(at + 4..at + 4 + len) {
                                let mut off = 0usize;
                                for (i, wanted) in need.iter().enumerate() {
                                    if *wanted {
                                        zip64_values[i] = if i == 3 {
                                            u32le(body, off).map(|v| v as u64)
                                        } else {
                                            u64le(body, off)
                                        };
                                        off += if i == 3 { 4 } else { 8 };
                                    }
                                }
                            }
                        }
                        at += 4 + len;
                    }
                }
                if need
                    .iter()
                    .zip(zip64_values.iter())
                    .any(|(wanted, value)| *wanted && value.is_none())
                    || (disk_start != 0xffff && disk_start != 0)
                    || zip64_values[3].is_some_and(|disk| disk != 0)
                {
                    ok = false;
                }
                {
                    let extra = central_extra;
                    match extra.and_then(extra_claims) {
                        Some((strong_extra, aes_extra, security_extra)) => {
                            security_extras |= security_extra;
                            if strong_extra && method != 99 {
                                entry_encrypted = true;
                                strong = true;
                            }
                            if aes_extra && method != 99 {
                                ok = false;
                            }
                        }
                        None => ok = false,
                    }
                }
                // The local header is what streaming readers
                // honour: its flags/method/encryption extras
                // must agree with the directory, or the
                // encryption count is unknown, not plain.
                {
                    let local = if need[2] {
                        zip64_values[2]
                    } else {
                        Some(classic[2] as u64)
                    };
                    if let Some(local) = local.and_then(|v| usize::try_from(v).ok()) {
                        let local_head = (
                            data.get(local..local + 4),
                            u16le(data, local + 6),
                            u16le(data, local + 8),
                            u16le(data, local + 26),
                            u16le(data, local + 28),
                        );
                        match local_head {
                            (
                                Some(b"PK\x03\x04"),
                                Some(local_flags),
                                Some(local_method),
                                Some(lnl),
                                Some(lel),
                            ) => {
                                if local_flags != flags || local_method != method {
                                    ok = false;
                                    local_disagreement = true;
                                }
                                // CRC/sizes/version/DOS time:
                                // descriptor entries may carry
                                // zero local CRC/sizes, and
                                // saturated fields carry ZIP64
                                // values; anything else must
                                // agree with the directory.
                                {
                                    let descriptor = flags & 0x0008 != 0;
                                    let central_crc = u32le(data, pos + 16);
                                    let local_crc = u32le(data, local + 14);
                                    let local_comp = u32le(data, local + 18);
                                    let local_uncomp = u32le(data, local + 22);
                                    let field_differs =
                                        |local_v: Option<u32>, central_v: u32| -> bool {
                                            local_v.is_some_and(|v| {
                                                v != central_v
                                                    && v != 0xffff_ffff
                                                    && !(descriptor && v == 0)
                                            })
                                        };
                                    if field_differs(local_crc, central_crc.unwrap_or(0))
                                        || field_differs(local_comp, classic[1])
                                        || field_differs(local_uncomp, classic[0])
                                        || u16le(data, local + 4) != u16le(data, pos + 6)
                                        || u16le(data, local + 10) != u16le(data, pos + 12)
                                        || u16le(data, local + 12) != u16le(data, pos + 14)
                                    {
                                        local_disagreement = true;
                                        ok = false;
                                    }
                                }
                                // The local name is the name
                                // streaming readers extract;
                                // a different name than the
                                // directory's is a split.
                                let local_name = data.get(local + 30..local + 30 + lnl as usize);
                                if local_name.is_none() || local_name != central_name {
                                    ok = false;
                                }
                                if local_flags & 0x0040 != 0 && local_method != 99 {
                                    strong = true;
                                }
                                let extra_at = local + 30 + lnl as usize;
                                let extra = data.get(extra_at..extra_at + lel as usize);
                                match extra.and_then(extra_claims) {
                                    Some((strong_extra, aes_extra, security_extra)) => {
                                        security_extras |= security_extra;
                                        if strong_extra && method != 99 {
                                            strong = true;
                                            if !entry_encrypted {
                                                ok = false;
                                            }
                                        }
                                        if aes_extra && method != 99 {
                                            ok = false;
                                        }
                                    }
                                    None => ok = false,
                                }
                            }
                            _ => ok = false,
                        }
                    }
                }
                if entry_encrypted {
                    enc += 1;
                }
                match pos.checked_add(46 + nl as usize + el as usize + cl as usize) {
                    Some(next) => pos = next,
                    None => {
                        ok = false;
                        break;
                    }
                }
                walked += 1;
            }
            // The walked directory must end exactly where the
            // declared CD size says, inside this file and before
            // the EOCD: a forged count/offset/size that walks a
            // decoy directory must report unknown, not a clean
            // encrypted count.
            let extent_ok = cd_offset
                .checked_add(cd_size)
                .is_some_and(|end| end == pos as u64 && end <= eocd as u64);
            if ok && extent_ok {
                encrypted = Some(enc);
                aes = Some(aes_n);
            }
        }
    }
    Some(ZipProbe {
        zip64,
        multi_disk,
        disk_number,
        entries_total,
        central_dir_size: cd_size,
        central_dir_offset: cd_offset,
        comment_len,
        encrypted_entries: encrypted,
        aes_entries: aes,
        strong_encryption: strong,
        strong_encryption_unknown: encrypted.is_none(),
        directory_disagreement,
        security_extras,
        local_disagreement,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarVariant {
    /// Pre-POSIX: no magic at offset 257.
    V7,
    Ustar,
    Gnu,
    /// ustar magic plus pax extended headers (typeflag x/g).
    Pax,
}

impl TarVariant {
    pub fn label(self) -> &'static str {
        match self {
            TarVariant::V7 => "TAR (v7)",
            TarVariant::Ustar => "TAR (ustar)",
            TarVariant::Gnu => "TAR (GNU)",
            TarVariant::Pax => "TAR (pax)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarProbe {
    pub variant: TarVariant,
    pub headers_scanned: usize,
    /// Headers whose stored checksum does not match the computed
    /// one (signed and unsigned sums both accepted, per historical
    /// practice). Non-zero means corruption or not-really-tar.
    pub bad_checksums: usize,
    pub pax_headers: usize,
    pub gnu_longnames: usize,
    /// GNU sparse entries (typeflag S): listed size is the stored
    /// size; expanded size lives in the sparse map.
    pub sparse_entries: usize,
    /// Data ended mid-header or mid-entry.
    pub truncated: bool,
    /// Scan stopped at the header cap: later headers were not
    /// examined, so counts are a prefix, not a verdict.
    pub scan_capped: bool,
    /// Non-zero bytes after the end-of-archive zero blocks:
    /// appended entries some readers would still see.
    pub trailing_nonzero_bytes: usize,
    /// Pax (`x`) headers whose records did not parse: the
    /// overrides they claimed cannot be trusted or walked.
    pub malformed_pax_headers: usize,
    /// No end-of-archive zero blocks at all (exact EOF
    /// after the last entry): the stream may be truncated,
    /// as the strict audit's tar.no-end-marker warns.
    pub missing_end_marker: bool,
    /// A single zero block where two are required.
    pub short_end_marker: bool,
    /// Pax/GNU override headers with no following entry:
    /// the override names nothing (dangling).
    pub dangling_overrides: usize,
    /// Headers whose magic/version is neither empty (v7)
    /// nor exact ustar/GNU: layout readers split, and the
    /// variant label must not read clean.
    pub bad_magic_headers: usize,
    /// Plain entries the strict audit refuses/warns on
    /// (unsafe/duplicate/empty names, escaping links,
    /// special/unknown/multivolume typeflags, setuid
    /// modes, hostile dump-dir markers, empty GNU
    /// longname/longlink bodies, replaced global pax):
    /// the probe label must not read clean beside them.
    pub hostile_entries: usize,
}

const MAX_PROBE_TAR_HEADERS: usize = 8192;

fn tar_octal(field: &[u8]) -> Option<u64> {
    // Base-256 (GNU) sizes have the high bit of the first byte set.
    if field.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            // checked_shl only rejects shift amounts;
            // bits shifted out wrapped 2^88 to 0.
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    // Exact grammar, no trim/repair: optional leading
    // spaces, at least one octal digit, then only spaces
    // and/or NUL terminators. Blank fields, tabs, and
    // bytes smuggled after the NUL are not values other
    // readers agree on. (Checksum "%06o\\0 " and size
    // "%011o\\0" both fit.)
    let mut i = 0usize;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    let start = i;
    while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
        i += 1;
    }
    if i == start {
        return None;
    }
    if field[i..].iter().any(|&b| b != b' ' && b != 0) {
        return None;
    }
    // A digit after terminator padding is a second value.
    let digits = std::str::from_utf8(&field[start..i]).ok()?;
    u64::from_str_radix(digits, 8).ok()
}

fn tar_checksum_ok(block: &[u8]) -> bool {
    let Some(stored) = tar_octal(&block[148..156]) else {
        return false;
    };
    let unsigned: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                0x20
            } else {
                b as u64
            }
        })
        .sum();
    let signed: i64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                0x20
            } else {
                b as i8 as i64
            }
        })
        .sum();
    stored == unsigned || stored as i64 == signed
}

/// Walk tar headers (bounded). `None` when the first block is not a
/// plausible tar header at all.
pub fn probe_tar(data: &[u8]) -> Option<TarProbe> {
    if data.len() < 512 || data[..512].iter().all(|&b| b == 0) {
        return None;
    }
    let magic = &data[257..263];
    let mut variant = if magic == b"ustar\0" {
        TarVariant::Ustar
    } else if magic == b"ustar " {
        TarVariant::Gnu
    } else if tar_checksum_ok(&data[..512]) {
        TarVariant::V7
    } else {
        return None;
    };
    let mut probe = TarProbe {
        variant,
        headers_scanned: 0,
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
    let mut pending_override = false;
    let mut pos = 0usize;
    let mut pending_pax_size: Option<u64> = None;
    // Global pax (`g`) size applies to every following
    // entry until overridden, as in core and the strict
    // audit; walking the header size instead reported
    // corruption on a clean global-pax shape.
    let mut global_pax_size: Option<u64> = None;
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut global_claims = false;
    let mut global_applied = true;
    loop {
        if probe.headers_scanned >= MAX_PROBE_TAR_HEADERS {
            probe.scan_capped = true;
            break;
        }
        let Some(block) = data.get(pos..pos + 512) else {
            // Clean end is two zero blocks; running out exactly at a
            // block boundary after at least one header is tolerated
            // by readers, anything else is truncation.
            if pos != data.len() {
                probe.truncated = true;
            } else if probe.headers_scanned > 0 {
                probe.missing_end_marker = true;
            }
            break;
        };
        if block.iter().all(|&b| b == 0) {
            if data.len() - pos < 1024 {
                probe.short_end_marker = true;
            }
            probe.trailing_nonzero_bytes = data[pos..].iter().filter(|&&b| b != 0).count();
            break;
        }
        if !tar_checksum_ok(block) {
            probe.bad_checksums += 1;
            // Offsets past a corrupt header cannot be trusted.
            break;
        }
        probe.headers_scanned += 1;
        {
            let magic = &block[257..263];
            let version = &block[263..265];
            let honest = (magic == b"ustar\0" && version == b"00")
                || (magic == b"ustar " && version == b" \0")
                || block[257..265].iter().all(|&b| b == 0);
            if !honest {
                probe.bad_magic_headers += 1;
            }
        }
        {
            // Plain hostile entries: the probe must not
            // label a traversal/device/setuid/duplicate
            // tar clean while the audit refuses it.
            let typeflag = block[156];
            let raw_name = crate::strict::tar_cstr(&block[0..100]);
            let prefix = if block[257..263].starts_with(b"ustar") && typeflag != b'S' {
                crate::strict::tar_cstr(&block[345..500])
            } else {
                String::new()
            };
            let name = if prefix.is_empty() {
                raw_name
            } else {
                format!("{prefix}/{raw_name}")
            };
            let mut hostile = false;
            if matches!(typeflag, b'3' | b'4' | b'6' | b'M' | b'7') {
                hostile = true;
            }
            if !matches!(
                typeflag,
                b'0' | 0
                    | b'1'
                    | b'2'
                    | b'3'
                    | b'4'
                    | b'5'
                    | b'6'
                    | b'7'
                    | b'D'
                    | b'S'
                    | b'x'
                    | b'g'
                    | b'L'
                    | b'K'
                    | b'N'
                    | b'V'
                    | b'M'
            ) {
                hostile = true;
            }
            if !matches!(typeflag, b'x' | b'g' | b'L' | b'K' | b'N' | b'V') {
                if name.is_empty() && !matches!(typeflag, b'5' | b'D') {
                    hostile = true;
                }
                if name.is_empty() {
                    hostile = true;
                }
                if crate::unsafe_entry_name(&name) {
                    hostile = true;
                }
                if !seen_names.insert(name.trim_end_matches('/').to_string()) {
                    hostile = true;
                }
                if tar_octal(&block[100..108]).is_some_and(|mode| mode & 0o6000 != 0) {
                    hostile = true;
                }
                let link = crate::strict::tar_cstr(&block[157..257]);
                if matches!(typeflag, b'1' | b'2')
                    && crate::classify_link_target(
                        &name,
                        Some(if typeflag == b'1' {
                            "hardlink"
                        } else {
                            "symlink"
                        }),
                        &link,
                    )
                    .escapes()
                {
                    hostile = true;
                }
                global_applied = true;
            }
            if typeflag == b'D' {
                let size = tar_octal(&block[124..136]).unwrap_or(0);
                if let Some(body) = usize::try_from(size)
                    .ok()
                    .and_then(|size| data.get(pos + 512..pos + 512 + size))
                {
                    let text = String::from_utf8_lossy(body);
                    if text.split('\0').any(|line| {
                        line.len() > 1
                            && (line[1..].starts_with("../")
                                || line[1..].starts_with('/')
                                || &line[1..] == "..")
                    }) {
                        hostile = true;
                    }
                }
            }
            if matches!(typeflag, b'L' | b'K' | b'N') {
                let size = tar_octal(&block[124..136]).unwrap_or(0);
                if let Some(body) = usize::try_from(size)
                    .ok()
                    .and_then(|size| data.get(pos + 512..pos + 512 + size))
                {
                    if body.first() == Some(&0) || body.is_empty() {
                        hostile = true;
                    }
                }
            }
            if hostile {
                probe.hostile_entries += 1;
            }
        }
        match block[156] {
            b'x' | b'L' | b'K' | b'N' => pending_override = true,
            b'g' | b'V' => {}
            _ => pending_override = false,
        }
        match block[156] {
            b'x' | b'g' => {
                probe.pax_headers += 1;
                variant = TarVariant::Pax;
            }
            b'L' | b'K' | b'N' => {
                probe.gnu_longnames += 1;
                if variant != TarVariant::Pax {
                    variant = TarVariant::Gnu;
                }
            }
            b'S' => probe.sparse_entries += 1,
            _ => {}
        }
        let Some(header_size) = tar_octal(&block[124..136]) else {
            probe.truncated = true;
            break;
        };
        // A pax size override is the authoritative extent
        // for the next real entry (the audit learned this
        // in round 3); walking by the header size landed
        // inside the data and reported corruption.
        let is_override = matches!(block[156], b'x' | b'g' | b'L' | b'K' | b'N');
        if matches!(block[156], b'x' | b'g') {
            // Checked: a base-256 header size near u64::MAX
            // overflowed this slice arithmetic (panic).
            let body_range = usize::try_from(header_size).ok().and_then(|size| {
                let start = pos.checked_add(512)?;
                let end = start.checked_add(size)?;
                Some(start..end)
            });
            // A new x replaces the pending override whole:
            // a stale size from an earlier x walked the
            // next entry by an extent core never applies.
            // A g replaces the global override the same way,
            // and a malformed g counts exactly like a
            // malformed x.
            let slot = if block[156] == b'x' {
                &mut pending_pax_size
            } else {
                &mut global_pax_size
            };
            *slot = None;
            if let Some(body) = body_range.and_then(|range| data.get(range)) {
                match crate::strict::parse_pax_records(body) {
                    Ok(records) => {
                        if block[156] == b'g' {
                            if global_claims && !global_applied {
                                probe.hostile_entries += 1;
                            }
                            global_claims = records.keys().any(|k| k != "comment");
                            global_applied = false;
                        }
                        if let Some(sz) = records.get("size") {
                            *slot = crate::strict::pax_u64(sz);
                            if slot.is_none() {
                                probe.malformed_pax_headers += 1;
                            }
                        }
                    }
                    Err(_) => probe.malformed_pax_headers += 1,
                }
            } else if header_size > 0 {
                // The claimed pax body is not in the file:
                // the override cannot be trusted or walked.
                probe.malformed_pax_headers += 1;
            }
        }
        // A volume header consumes no override, as in
        // the strict audit: applying a global size to it
        // landed the walk inside the following entry.
        let size = if is_override || block[156] == b'V' {
            header_size
        } else {
            pending_pax_size
                .take()
                .or(global_pax_size)
                .unwrap_or(header_size)
        };
        let padded = size.div_ceil(512).saturating_mul(512);
        let Some(next) = (pos as u64)
            .checked_add(512)
            .and_then(|p| p.checked_add(padded))
        else {
            probe.truncated = true;
            break;
        };
        if next > data.len() as u64 {
            probe.truncated = true;
            break;
        }
        pos = next as usize;
    }
    if pending_override {
        probe.dangling_overrides = 1;
    }
    probe.variant = variant;
    Some(probe)
}

/// The first gzip member's header. Multi-member streams cannot be
/// counted without inflating, so that is deliberately not claimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GzipProbe {
    pub mtime_unix: u32,
    pub original_name: Option<String>,
    pub comment: Option<String>,
    pub has_extra_field: bool,
    pub header_crc_present: bool,
    /// OS byte: 3 = Unix, 7 = Mac, 10 = Windows NTFS, 255 = unknown.
    pub os_byte: u8,
    /// Stored name/comment bytes were not valid UTF-8
    /// (the strings above are lossy renderings).
    pub name_encoding_unknown: bool,
    pub comment_encoding_unknown: bool,
}

/// Bitwise CRC-32 (IEEE), bounded by the header sizes probed
/// here; no table allocation on hostile input.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub fn probe_gzip(data: &[u8]) -> Option<GzipProbe> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return None;
    }
    let flags = data[3];
    // Reserved flag bits must be zero (RFC 1952); a stream
    // setting them is not a gzip member we can describe.
    if flags & 0xe0 != 0 {
        return None;
    }
    let mtime = u32le(data, 4)?;
    let mut pos = 10usize;
    let mut has_extra = false;
    if flags & 0x04 != 0 {
        has_extra = true;
        let xlen = u16le(data, pos)? as usize;
        pos += 2;
        // Extra field must lie inside the data.
        if pos.checked_add(xlen).is_none_or(|end| end > data.len()) {
            return None;
        }
        pos += xlen;
    }
    let read_cstr = |pos: &mut usize| -> Option<Option<(String, bool)>> {
        let start = *pos;
        while *pos < data.len() && data[*pos] != 0 {
            *pos += 1;
            if *pos - start > 4096 {
                return None;
            }
        }
        if *pos >= data.len() {
            return None;
        }
        let encoding_unknown = std::str::from_utf8(&data[start..*pos]).is_err();
        let s = String::from_utf8_lossy(&data[start..*pos]).into_owned();
        *pos += 1;
        Some(Some((s, encoding_unknown)))
    };
    let (original_name, name_encoding_unknown) = if flags & 0x08 != 0 {
        match read_cstr(&mut pos)? {
            Some((name, unknown)) => (Some(name), unknown),
            None => (None, false),
        }
    } else {
        (None, false)
    };
    let (comment, comment_encoding_unknown) = if flags & 0x10 != 0 {
        match read_cstr(&mut pos)? {
            Some((comment, unknown)) => (Some(comment), unknown),
            None => (None, false),
        }
    } else {
        (None, false)
    };
    if flags & 0x02 != 0 {
        // Header CRC16 = low half of CRC-32 over the header so
        // far; verify it instead of merely noting its presence.
        let stored = u16le(data, pos)?;
        if stored != crc32(&data[..pos]) as u16 {
            return None;
        }
        pos += 2;
    }
    // A member needs at least one deflate byte plus the 8-byte
    // CRC32/ISIZE trailer after the header; a header alone is
    // truncated, not a describable gzip member.
    if data.len() < pos + 9 {
        return None;
    }
    Some(GzipProbe {
        mtime_unix: mtime,
        original_name,
        comment,
        has_extra_field: has_extra,
        header_crc_present: flags & 0x02 != 0,
        os_byte: data[9],
        name_encoding_unknown,
        comment_encoding_unknown,
    })
}

/// Everything the probe could establish, plus plain-language
/// warnings. A warning is a fact about the file, not a refusal —
/// the caller decides (extraction refuses multi-disk/split input;
/// listing may still be useful).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveProbe {
    pub split: Option<SplitVolume>,
    pub zip: Option<ZipProbe>,
    pub tar: Option<TarProbe>,
    pub gzip: Option<GzipProbe>,
    /// Legacy container kind when recognized by magic:
    /// `"ar"`, `"cpio (newc)"`, `"cpio (odc)"`, `"ISO 9660"`,
    /// `"thin ar (external members)"`, `"DEB package"`,
    /// `"RPM package"`, `"Microsoft Cabinet"`, `"LZ4 stream"`.
    pub container: Option<&'static str>,
    pub warnings: Vec<String>,
}

impl ArchiveProbe {
    /// True when this file alone cannot be extracted because other
    /// volumes are required.
    pub fn needs_other_volumes(&self) -> bool {
        // A forged probe denying multi-disk beside a
        // non-zero disk number still needs other volumes.
        self.zip
            .as_ref()
            .is_some_and(|z| z.multi_disk || z.disk_number != 0)
            || self.split.is_some()
            || self.container == Some("thin ar (external members)")
    }

    /// Short suffix for the status bar, empty when nothing notable.
    pub fn notable_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(z) = &self.zip {
            if z.zip64 {
                parts.push("ZIP64".to_string());
            }
            if z.multi_disk || z.disk_number != 0 {
                parts.push(format!("multi-disk (disk {})", z.disk_number as u64 + 1));
            }
            // Geometry/flag contradictions a real probe
            // cannot produce: counts past the walk cap
            // quoted as walked, entries with no directory,
            // classic-range values without ZIP64, a
            // comment longer than the EOCD field, strong
            // encryption beside zero encrypted entries,
            // AES/encrypted presence disagreeing.
            let zip_inconsistent = (z.entries_total > MAX_PROBE_CD_ENTRIES
                && z.encrypted_entries.is_some())
                || (z.entries_total > 0
                    && z.central_dir_size == 0
                    && z.encrypted_entries.is_some())
                || z.comment_len > 0xffff
                || (!z.zip64
                    && (z.entries_total > 0xffff
                        || z.central_dir_size > 0xffff_ffff
                        || z.central_dir_offset > 0xffff_ffff
                        || z.disk_number > 0xffff))
                || (z.strong_encryption && z.encrypted_entries == Some(0))
                || z.aes_entries.is_none() != z.encrypted_entries.is_none();
            if zip_inconsistent {
                parts.push("inconsistent ZIP probe".to_string());
            }
            if z.strong_encryption {
                parts.push("strong encryption".to_string());
            }
            if z.security_extras {
                parts.push("unverified signature/security extra".to_string());
            }
            if z.directory_disagreement {
                parts.push("ZIP directory disagreement".to_string());
            }
            let encrypted_consistent = !zip_inconsistent
                && z.encrypted_entries.is_some_and(|n| {
                    !z.strong_encryption_unknown
                        && n as u64 <= z.entries_total
                        && z.aes_entries.is_none_or(|aes| aes <= n)
                });
            if z.encrypted_entries.is_none() || !encrypted_consistent {
                parts.push("encryption unknown".to_string());
            }
            if let Some(n) = z.encrypted_entries.filter(|_| encrypted_consistent) {
                if n > 0 {
                    parts.push(format!(
                        "{n} encrypted/password-protected entr{}",
                        if n == 1 { "y" } else { "ies" }
                    ));
                }
            }
        }
        if let Some(s) = &self.split {
            // Index 0, is_first contradicting the index, an
            // empty base/scheme: no real detection produces
            // these, and quoting them plainly is false-ready.
            let split_inconsistent = s.index == Some(0)
                || s.base_name.is_empty()
                || s.base_name.contains(['/', '\\'])
                || s.base_name
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
                || !matches!(
                    s.scheme,
                    "RAR part (.partN.rar)"
                        | "legacy RAR (.rNN)"
                        | "spanned ZIP (.zNN)"
                        | "numeric (.001)"
                )
                || (s.is_first && s.index.is_some_and(|i| i != 1))
                || (!s.is_first && s.index == Some(1))
                // Scheme-impossible facts: legacy RAR
                // volumes start at index 2 (.rar is 1,
                // .r00 is 2), and an unknown index cannot
                // establish first-volume status.
                || (s.scheme == "legacy RAR (.rNN)" && s.index.is_some_and(|i| i < 2))
                || (s.is_first && s.index.is_none());
            if split_inconsistent {
                parts.push("inconsistent split volume".to_string());
            } else {
                parts.push(match s.index {
                    Some(i) => format!("split volume {i}"),
                    None => "split volume".to_string(),
                });
            }
        }
        if let Some(c) = self.container {
            // Public field: never embed it raw in a
            // one-line summary, and an invented container
            // label is not a fact a real probe produced.
            if matches!(
                c,
                "ar" | "cpio (newc)"
                    | "cpio (odc)"
                    | "ISO 9660"
                    | "thin ar (external members)"
                    | "DEB package"
                    | "RPM package"
                    | "Microsoft Cabinet"
                    | "LZ4 stream"
            ) {
                parts.push(crate::sanitize_metadata_line(c));
            } else {
                parts.push("inconsistent container probe".to_string());
            }
        }
        // Mutually exclusive format claims in one forged
        // probe are a polyglot, however clean each part
        // reads alone (probe_archive warns the same way).
        {
            let claims = [
                self.zip.is_some(),
                self.tar.is_some(),
                self.gzip.is_some(),
                self.container.is_some(),
            ]
            .iter()
            .filter(|c| **c)
            .count();
            if claims > 1 {
                parts.push("ambiguous multi-format probe".to_string());
            }
        }
        if let Some(t) = &self.tar {
            parts.push(t.variant.label().to_string());
            // Counts a real bounded walk cannot produce
            // (subsets past the headers scanned, dangling
            // past one, capped scan not at the cap, pax
            // variant with no pax headers, both end-marker
            // shapes at once) are not quoted as facts.
            let tar_inconsistent = t.malformed_pax_headers > t.pax_headers
                || t.pax_headers > t.headers_scanned
                || t.gnu_longnames > t.headers_scanned
                || t.sparse_entries > t.headers_scanned
                || t.bad_magic_headers > t.headers_scanned
                || t.hostile_entries > t.headers_scanned
                || t.bad_checksums > t.headers_scanned + 1
                || t.dangling_overrides > 1
                || (t.scan_capped && t.headers_scanned != MAX_PROBE_TAR_HEADERS)
                || (t.missing_end_marker && t.short_end_marker)
                || (t.variant == TarVariant::Pax && t.pax_headers == 0)
                // Pax headers always upgrade the variant;
                // a ustar/GNU/v7 label beside them, or a
                // zero-header scan with no bad checksum to
                // explain it, is not a real walk.
                || (t.variant != TarVariant::Pax && t.pax_headers > 0)
                || (t.headers_scanned == 0 && t.bad_checksums == 0);
            if tar_inconsistent {
                parts.push("inconsistent tar probe".to_string());
            } else {
                if t.malformed_pax_headers > 0 {
                    parts.push(format!(
                        "{} malformed pax header(s)",
                        t.malformed_pax_headers
                    ));
                }
                if t.bad_checksums > 0 {
                    parts.push(format!("{} bad header checksum(s)", t.bad_checksums));
                }
                if t.truncated {
                    parts.push("truncated".to_string());
                }
                if t.scan_capped {
                    parts.push("header scan capped".to_string());
                }
                if t.trailing_nonzero_bytes > 0 {
                    parts.push("data after end-of-archive marker".to_string());
                }
                if t.missing_end_marker || t.short_end_marker {
                    parts.push("missing/short end-of-archive marker".to_string());
                }
                if t.bad_magic_headers > 0 {
                    parts.push("bad tar header magic/version".to_string());
                }
                if t.sparse_entries > 0 {
                    parts.push(format!(
                        "{} sparse entr{}",
                        t.sparse_entries,
                        if t.sparse_entries == 1 { "y" } else { "ies" }
                    ));
                }
                if t.dangling_overrides > 0 {
                    parts.push("dangling pax/GNU override".to_string());
                }
                if t.hostile_entries > 0 {
                    parts.push(format!(
                        "{} hostile tar entr{}",
                        t.hostile_entries,
                        if t.hostile_entries == 1 { "y" } else { "ies" }
                    ));
                }
                if t.gnu_longnames > 0 {
                    parts.push(format!(
                        "{} GNU longname/longlink header(s)",
                        t.gnu_longnames
                    ));
                }
            }
        }
        if let Some(g) = &self.gzip {
            // Summary parity with probe_archive/strict
            // audit: a forged/restored probe must not read
            // clean beside findings derivation would warn.
            match &g.original_name {
                Some(name) if name.is_empty() => parts.push("gzip empty original name".to_string()),
                Some(name) if crate::unsafe_entry_name(name) => {
                    parts.push("gzip unsafe original name".to_string())
                }
                Some(name) if name.contains(['/', '\\']) => {
                    parts.push("gzip original name with directory components".to_string())
                }
                Some(name) if crate::analysis::windows_hostile_name(name) => {
                    parts.push("gzip Windows-hostile original name".to_string())
                }
                _ => {}
            }
            if g.name_encoding_unknown {
                parts.push("gzip original name encoding unknown".to_string());
            }
            match &g.comment {
                Some(comment) if comment.is_empty() => parts.push("gzip empty comment".to_string()),
                Some(comment)
                    if comment
                        .chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c)) =>
                {
                    parts.push("gzip comment with control/format characters".to_string())
                }
                _ => {}
            }
            if g.comment_encoding_unknown {
                parts.push("gzip comment encoding unknown".to_string());
            }
            if g.mtime_unix > i32::MAX as u32 {
                parts.push("gzip MTIME past signed 32-bit boundary".to_string());
            }
            if (19..=254).contains(&g.os_byte) {
                parts.push("gzip unassigned OS id".to_string());
            }
        }
        // Warnings are findings, not decoration: a summary
        // that drops them (smuggled entries, list-only
        // cabinet entries, unverified signatures) reads
        // clean beside them. Bounded and sanitized; the
        // tail is counted, never silently dropped.
        if !self.warnings.is_empty() {
            let shown: Vec<String> = self
                .warnings
                .iter()
                .take(2)
                .map(|w| {
                    let clean = crate::sanitize_metadata_line(w);
                    if clean.chars().count() > 128 {
                        clean.chars().take(128).collect::<String>() + "…"
                    } else {
                        clean
                    }
                })
                .collect();
            let mut text = format!("warning(s): {}", shown.join("; "));
            if self.warnings.len() > shown.len() {
                text.push_str(&format!(
                    "; +{} more warning(s)",
                    self.warnings.len() - shown.len()
                ));
            }
            parts.push(text);
        }
        parts.join(", ")
    }
}

/// A parseable ZIP local-header entry at `at` whose whole
/// extent stays within `limit`. Version/method/flags/name
/// hostility do not exempt it: a complete header+extent in
/// unreferenced bytes is the smuggled shape however hostile
/// its fields (streaming readers still see the entry),
/// while a non-ZIP SFX stub has no such header+extent.
pub(crate) fn parseable_local_entry(data: &[u8], at: usize, limit: usize) -> Option<String> {
    if data.get(at..at + 4) != Some(b"PK\x03\x04".as_slice()) {
        return None;
    }
    let flags = u16le(data, at + 6)?;
    let comp = u32le(data, at + 18)?;
    let nl = u16le(data, at + 26)? as usize;
    let el = u16le(data, at + 28)? as usize;
    if nl == 0 || nl > 4096 {
        return None;
    }
    let name_at = at.checked_add(30)?;
    let name = data.get(name_at..name_at.checked_add(nl)?)?;
    let data_at = name_at.checked_add(nl)?.checked_add(el)?;
    if data_at > limit {
        return None;
    }
    // With a data descriptor or saturated sizes the extent
    // is not in the header; the header itself fitting the
    // unreferenced region is already the smuggled shape.
    if flags & 0x0008 == 0 && comp != 0xffff_ffff {
        if data_at
            .checked_add(comp as usize)
            .is_none_or(|end| end > limit)
        {
            return None;
        }
    }
    Some(String::from_utf8_lossy(name).into_owned())
}

/// First parseable local entry inside any of `regions`
/// (byte ranges no directory entry references).
pub(crate) fn smuggled_local_in(
    data: &[u8],
    regions: &[(usize, usize)],
    limit: usize,
) -> Option<(usize, String)> {
    for &(start, end) in regions {
        let end = end.min(data.len()).min(limit);
        if start >= end {
            continue;
        }
        let mut at = start;
        while at + 4 <= end {
            if &data[at..at + 4] == b"PK\x03\x04" {
                if let Some(name) = parseable_local_entry(data, at, limit) {
                    // Header must lie inside the region.
                    if at + 30 <= end {
                        return Some((at, name));
                    }
                }
            }
            at += 1;
        }
    }
    None
}

/// Walk the directory's local extents and scan the
/// unreferenced regions before the central directory for
/// a complete local entry. `None` when extents cannot be
/// established exactly (multi-disk, ZIP64 sizes, missing
/// local headers) — unknown is not claimed either way.
fn smuggled_zip_local(data: &[u8], z: &ZipProbe) -> Option<(usize, String)> {
    if z.multi_disk || z.directory_disagreement || z.entries_total > MAX_PROBE_CD_ENTRIES {
        return None;
    }
    let cd_start = usize::try_from(z.central_dir_offset).ok()?;
    if cd_start > data.len() {
        return None;
    }
    let mut pos = cd_start;
    let mut extents: Vec<(usize, usize)> = Vec::new();
    for _ in 0..z.entries_total {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return None;
        }
        let flags = u16le(data, pos + 8)?;
        let comp = u32le(data, pos + 20)?;
        let nl = u16le(data, pos + 28)? as usize;
        let el = u16le(data, pos + 30)? as usize;
        let cl = u16le(data, pos + 32)? as usize;
        let local = u32le(data, pos + 42)? as usize;
        if comp == 0xffff_ffff || local == 0xffff_ffff {
            return None;
        }
        let lnl = u16le(data, local + 26)? as usize;
        let lel = u16le(data, local + 28)? as usize;
        let mut end = local.checked_add(30 + lnl + lel + comp as usize)?;
        if flags & 0x0008 != 0 {
            end = end.checked_add(16)?;
        }
        if end > cd_start {
            return None;
        }
        extents.push((local, end));
        pos = pos.checked_add(46 + nl + el + cl)?;
    }
    extents.sort_unstable();
    let mut regions: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for (start, end) in extents {
        if start > cursor {
            regions.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < cd_start {
        regions.push((cursor, cd_start));
    }
    if let Some(found) = smuggled_local_in(data, &regions, cd_start) {
        return Some(found);
    }
    // Between the central directory's end and the EOCD
    // (ZIP64 record/locator aside) no local entry may
    // hide either: streaming readers extract it, the
    // directory never names it. An empty directory at
    // offset 0 makes the whole prefix that gap.
    let gap_end = find_eocd(data).unwrap_or(data.len());
    if pos < gap_end {
        return smuggled_local_in(data, &[(pos, gap_end)], data.len());
    }
    None
}

/// A method-99 entry without a well-formed WinZip AES
/// extra, or an AES extra on a non-AES method: the
/// directory claim cannot be decrypted as described.
fn zip_aes_extra_mismatch(data: &[u8], z: &ZipProbe) -> bool {
    fn aes_body(extra: &[u8]) -> Option<Option<&[u8]>> {
        // Outer None: extra does not tile. Inner: AES body.
        let mut found = None;
        let mut at = 0usize;
        while at < extra.len() {
            let tag = u16le(extra, at)?;
            let len = u16le(extra, at + 2)? as usize;
            let body = extra.get(at + 4..at + 4 + len)?;
            if tag == 0x9901 {
                found = Some(body);
            }
            at += 4 + len;
        }
        Some(found)
    }
    fn aes_shape_ok(body: &[u8]) -> bool {
        body.len() == 7
            && &body[2..4] == b"AE"
            && matches!(u16le(body, 0), Some(1 | 2))
            && matches!(body[4], 1..=3)
            && u16le(body, 5) != Some(99)
    }
    if z.multi_disk || z.entries_total > MAX_PROBE_CD_ENTRIES {
        return false;
    }
    let Ok(mut pos) = usize::try_from(z.central_dir_offset) else {
        return false;
    };
    for _ in 0..z.entries_total {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return false;
        }
        let (Some(method), Some(nl), Some(el), Some(cl)) = (
            u16le(data, pos + 10),
            u16le(data, pos + 28),
            u16le(data, pos + 30),
            u16le(data, pos + 32),
        ) else {
            return false;
        };
        let extra_at = pos + 46 + nl as usize;
        let Some(extra) = data.get(extra_at..extra_at + el as usize) else {
            return false;
        };
        let central = aes_body(extra);
        match central {
            Some(Some(body)) if !aes_shape_ok(body) => return true,
            Some(body) if body.is_some() != (method == 99) => return true,
            None => return true,
            _ => {}
        }
        // Local/central AES bodies must agree: strength or
        // actual-method disagreement splits readers on how
        // the entry decrypts.
        if let Some(local) = u32le(data, pos + 42).filter(|&o| o != 0xffff_ffff) {
            let local = local as usize;
            if data.get(local..local + 4) == Some(b"PK\x03\x04".as_slice()) {
                if let (Some(lnl), Some(lel)) = (u16le(data, local + 26), u16le(data, local + 28)) {
                    let at = local + 30 + lnl as usize;
                    if let Some(local_extra) = data.get(at..at + lel as usize) {
                        match (central, aes_body(local_extra)) {
                            (Some(c), Some(l)) if c != l => return true,
                            (_, Some(Some(body))) if !aes_shape_ok(body) => return true,
                            _ => {}
                        }
                    }
                }
            }
        }
        let Some(next) = pos.checked_add(46 + nl as usize + el as usize + cl as usize) else {
            return false;
        };
        pos = next;
    }
    false
}

/// Hostile destination/target claims in tar override
/// headers (bounded walk; a header whose checksum or
/// extent cannot be trusted stops it). Returns
/// `(gnu_longname_hostile, pax_override_hostile)`. The
/// walk is pax-size aware exactly as `probe_tar` is:
/// walking by header size alone landed inside a
/// pax-sized entry's data and never reached the hostile
/// override behind it. Pax `path`/`linkpath` overrides
/// are judged here too, not only GNU longname bodies.
fn tar_hostile_overrides(data: &[u8]) -> (bool, bool) {
    let mut gnu_hostile = false;
    let mut pax_hostile = false;
    let mut pos = 0usize;
    let mut pending_pax_size: Option<u64> = None;
    let mut global_pax_size: Option<u64> = None;
    for _ in 0..MAX_PROBE_TAR_HEADERS {
        let Some(block) = data.get(pos..pos + 512) else {
            break;
        };
        if block.iter().all(|&b| b == 0) || !tar_checksum_ok(block) {
            break;
        }
        let Some(header_size) = tar_octal(&block[124..136]) else {
            break;
        };
        let body_at = pos + 512;
        let body = usize::try_from(header_size)
            .ok()
            .and_then(|size| data.get(body_at..body_at.saturating_add(size)));
        let is_override = matches!(block[156], b'x' | b'g' | b'L' | b'K' | b'N');
        if matches!(block[156], b'x' | b'g') {
            let slot = if block[156] == b'x' {
                &mut pending_pax_size
            } else {
                &mut global_pax_size
            };
            *slot = None;
            if let Some(body) = body {
                if let Ok(records) = crate::strict::parse_pax_records(body) {
                    if let Some(sz) = records.get("size") {
                        *slot = crate::strict::pax_u64(sz);
                    }
                    for key in ["path", "GNU.sparse.name"] {
                        if let Some(name) = records.get(key) {
                            if name.is_empty()
                                || crate::unsafe_entry_name(name)
                                || crate::analysis::windows_hostile_name(
                                    &crate::analysis::destination_key(name),
                                )
                            {
                                pax_hostile = true;
                            }
                        }
                    }
                    if let Some(target) = records.get("linkpath") {
                        if target.is_empty()
                            || crate::classify_link_target("a", Some("symlink"), target).escapes()
                            || target
                                .chars()
                                .any(|c| c.is_control() || crate::is_invisible_format(c))
                        {
                            pax_hostile = true;
                        }
                    }
                }
            }
        }
        if matches!(block[156], b'L' | b'K' | b'N') {
            if let Some(body) = body {
                let text = body.split(|&b| b == 0).next().unwrap_or(body);
                let embedded = body[text.len()..].iter().any(|&b| b != 0);
                let hostile = embedded || std::str::from_utf8(text).is_err() || {
                    let text = String::from_utf8_lossy(text);
                    if block[156] == b'K' {
                        crate::classify_link_target("a", Some("symlink"), &text).escapes()
                    } else {
                        crate::unsafe_entry_name(&text)
                            || crate::analysis::windows_hostile_name(&text)
                    }
                };
                if hostile {
                    gnu_hostile = true;
                }
            }
        }
        let size = if is_override || block[156] == b'V' {
            header_size
        } else {
            pending_pax_size
                .take()
                .or(global_pax_size)
                .unwrap_or(header_size)
        };
        let padded = size.div_ceil(512).saturating_mul(512);
        let Some(next) = (pos as u64)
            .checked_add(512)
            .and_then(|p| p.checked_add(padded))
        else {
            break;
        };
        if next > data.len() as u64 {
            break;
        }
        pos = next as usize;
    }
    (gnu_hostile, pax_hostile)
}

/// Probe `data` under display name `file_name` (the name is only
/// used for split-volume detection). Pure and bounded; safe on
/// arbitrary bytes.
pub fn probe_archive(file_name: &str, data: &[u8]) -> ArchiveProbe {
    let mut probe = ArchiveProbe {
        split: detect_split_volume(file_name),
        ..Default::default()
    };
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
        || data.starts_with(b"PK\x06\x06")
        // Self-extracting/prepended-stub ZIP: no PK magic at 0,
        // but a well-formed EOCD still ends the file.
        || find_eocd(data).is_some()
    {
        probe.zip = probe_zip(data);
    }
    // A forged EOCD inside tar payload must not suppress
    // the tar verdict: probe tar whenever the first block
    // is a plausible tar header, ZIP finding or not.
    probe.tar = probe_tar(data);
    probe.gzip = probe_gzip(data);
    probe.container = if crabby_core::deb::is_deb(data) {
        Some("DEB package")
    } else if crabby_core::rpm::is_rpm(data) {
        Some("RPM package")
    } else if crabby_core::cab::is_cab(data) {
        Some("Microsoft Cabinet")
    } else if crabby_core::lz4::is_lz4(data) {
        Some("LZ4 stream")
    } else if data.starts_with(b"!<thin>\n") {
        Some("thin ar (external members)")
    } else if data.starts_with(b"!<arch>\n") {
        Some("ar")
    } else if data.starts_with(b"070701") || data.starts_with(b"070702") {
        Some("cpio (newc)")
    } else if data.starts_with(b"070707") {
        Some("cpio (odc)")
    } else if crabby_core::containers::is_iso(data) {
        Some("ISO 9660")
    } else {
        None
    };
    if probe.container == Some("thin ar (external members)") {
        probe.warnings.push(
            "thin ar archive: members are external files and cannot be listed from this image"
                .into(),
        );
    }
    // Mutually exclusive format claims (ZIP+TAR, ar+ZIP,
    // gzip+container, ...): the file is a polyglot and
    // neither verdict is clean, whatever pair it is.
    {
        let claims = [
            probe.zip.is_some(),
            probe.tar.is_some(),
            probe.gzip.is_some(),
            probe.container.is_some(),
        ]
        .iter()
        .filter(|c| **c)
        .count();
        if claims > 1 {
            probe.warnings.push(
                "multiple archive formats claim this file; it is ambiguous/forged and no verdict is clean"
                    .into(),
            );
            if let Some(z) = &mut probe.zip {
                z.directory_disagreement = true;
                z.encrypted_entries = None;
                z.aes_entries = None;
                z.strong_encryption_unknown = true;
            }
        }
    }

    // Package honesty at probe time (before listing): scripts
    // are never executed and signatures are never verified
    // here, and the probe says so instead of letting a clean
    // listing imply either.
    if probe.container == Some("DEB package") {
        match crabby_core::deb::deb_info(data) {
            Ok(info) => {
                if !info.maintainer_scripts.is_empty() {
                    probe.warnings.push(format!(
                        "maintainer scripts present ({}); listed only, never executed",
                        info.maintainer_scripts.join(", ")
                    ));
                }
                if !info.unverified_signatures.is_empty() {
                    probe.warnings.push(format!(
                        "package signatures present but not verified (no keyring): {}",
                        info.unverified_signatures.join(", ")
                    ));
                }
            }
            Err(e) => probe
                .warnings
                .push(format!("DEB package metadata unreadable: {e}")),
        }
    }
    if probe.container == Some("RPM package") {
        match crabby_core::rpm::rpm_info(data) {
            Ok(info) => {
                if !info.unverified_signatures.is_empty() {
                    probe.warnings.push(format!(
                        "package signatures present but not verified (no keyring): {}",
                        info.unverified_signatures.join(", ")
                    ));
                }
            }
            Err(e) => probe
                .warnings
                .push(format!("RPM package metadata unreadable: {e}")),
        }
    }
    if probe.container == Some("Microsoft Cabinet") {
        match crabby_core::cab::list_cab(data) {
            Err(e) => probe
                .warnings
                .push(format!("cabinet metadata unreadable: {e}")),
            Ok(listed) => {
                // Hostile/duplicate entry names are probe
                // facts too (ar/cpio parity).
                {
                    let mut seen = std::collections::HashSet::new();
                    for e in &listed {
                        if crate::analysis::unsafe_entry_name(&e.name) {
                            probe
                                .warnings
                                .push(format!("cabinet entry {:?} has an unsafe name", e.name));
                            break;
                        }
                        if !seen.insert(crate::analysis::destination_fold(&e.name)) {
                            probe.warnings.push(format!(
                                "cabinet entry {:?} duplicates an earlier entry",
                                e.name
                            ));
                            break;
                        }
                    }
                }
                let list_only = listed
                    .iter()
                    .filter(|e| e.unsupported_reason().is_some())
                    .count();
                if list_only > 0 {
                    probe.warnings.push(format!(
                    "{list_only} cabinet entr{} list only (Quantum/LZX or continued across cabinets)",
                    if list_only == 1 { "y" } else { "ies" }
                ));
                }
            }
        }
    }

    if let Some(s) = &probe.split {
        if s.is_first {
            probe.warnings.push(format!(
                "first volume of a split set ({}); later volumes are needed to extract",
                s.scheme
            ));
        } else {
            probe.warnings.push(format!(
                "split volume {} ({}); open volume 1 of '{}' instead",
                s.index.map(|i| i.to_string()).unwrap_or_else(|| "?".into()),
                s.scheme,
                s.base_name
            ));
        }
    }
    if crate::probe::eocd_candidates(data) >= 2 {
        probe.warnings.push(
            "multiple end-of-central-directory (EOCD) records; the ZIP directory is ambiguous"
                .into(),
        );
    }
    if (data.starts_with(b"MZ") || data.starts_with(b"\x7fELF") || data.starts_with(b"#!"))
        && find_eocd(data).is_some()
    {
        probe.warnings.push(
            "executable stub prefix before the ZIP data (self-extracting archive); the prefix is not part of the archive"
                .into(),
        );
    }
    if let Some(z) = &probe.zip {
        if z.zip64 {
            probe
                .warnings
                .push("ZIP64 directory: entry count or sizes exceed classic ZIP limits".into());
        }
        if z.multi_disk {
            probe
                .warnings
                .push("multi-disk ZIP: the central directory starts on another disk".into());
        }
        if z.strong_encryption {
            probe
                .warnings
                .push("strong encryption flag set; decryption is not supported".into());
        }
        if z.security_extras {
            probe.warnings.push(
                "certificate/policy extra present; the signature claim is not verified here".into(),
            );
        }
        if z.directory_disagreement {
            probe.warnings.push(
                "classic directory record disagrees with the ZIP64 record; encryption state unknown"
                    .into(),
            );
        }
        if z.local_disagreement {
            probe.warnings.push(
                "local header disagrees with the central directory (CRC/sizes/version/time mismatch)"
                    .into(),
            );
        }
        if z.encrypted_entries.is_none()
            && (z.entries_total > 0 || z.central_dir_size > 0)
            && !z.multi_disk
        {
            // The directory could not be walked (over the
            // probe cap, or forged extents): encryption state
            // is unknown, and saying nothing beside the other
            // findings read as "not encrypted".
            probe
                .warnings
                .push("encryption state unknown: central directory could not be walked".into());
        }
        if let Some(n) = z.encrypted_entries {
            if n > 0 {
                probe.warnings.push(format!(
                    "{n} password-protected entr{} (traditional ZIP password / WinZip AES decrypt with password; strong not supported)",
                    if n == 1 { "y" } else { "ies" }
                ));
            }
        }
    }
    if let Some(t) = &probe.tar {
        if t.bad_checksums > 0 {
            probe
                .warnings
                .push("tar header checksum mismatch: archive is corrupt or not really tar".into());
        }
        if t.truncated {
            probe
                .warnings
                .push("tar data ends mid-entry: archive is truncated".into());
        }
        if t.scan_capped {
            probe
                .warnings
                .push("tar header scan hit its cap; later entries were not examined".into());
        }
        if t.trailing_nonzero_bytes > 0 {
            probe.warnings.push(format!(
                "{} non-zero byte(s) after the tar end-of-archive marker (appended data)",
                t.trailing_nonzero_bytes
            ));
        }
        if t.malformed_pax_headers > 0 {
            probe.warnings.push(format!(
                "{} malformed pax header(s): claimed overrides cannot be trusted",
                t.malformed_pax_headers
            ));
        }
        if t.missing_end_marker {
            probe
                .warnings
                .push("tar has no end-of-archive marker: the stream may be truncated".into());
        }
        if t.short_end_marker {
            probe
                .warnings
                .push("tar end-of-archive marker is a single zero block, not two".into());
        }
        if t.bad_magic_headers > 0 {
            probe.warnings.push(
                "tar header magic/version is neither v7 nor exact ustar/GNU; readers split on the header layout"
                    .into(),
            );
        }
        if t.hostile_entries > 0 {
            probe.warnings.push(format!(
                "{} hostile tar entr{} (unsafe/duplicate name, escaping link, special/unknown typeflag, or setuid mode)",
                t.hostile_entries,
                if t.hostile_entries == 1 { "y" } else { "ies" }
            ));
        }
        if t.sparse_entries > 0 {
            probe.warnings.push(format!(
                "{} GNU sparse entr{}: expanded size exceeds stored size",
                t.sparse_entries,
                if t.sparse_entries == 1 { "y" } else { "ies" }
            ));
        }
    }
    if probe.gzip.is_some() {
        // Concatenated/truncated/trailing member shapes are
        // probe facts too, not only open-path warnings.
        probe.warnings.extend(crate::gzip_shape_warnings(data));
    }
    // Standalone probe names the other stream/package
    // shapes too (CAB set/trailing, LZ4/zstd skippable and
    // concatenated frames, xz/bzip2 concatenation), not
    // only the opened doc that merges them later.
    if let Some(kind) = crate::ArchiveKind::detect(data) {
        for warning in crate::shape_warnings(kind, data) {
            if !probe.warnings.contains(&warning) {
                probe.warnings.push(warning);
            }
        }
    }
    if let Some(g) = &probe.gzip {
        // Audit parity: path/Windows-hostile/control/empty/
        // non-UTF-8 stored name and comment shapes are
        // probe facts, not only strict-audit findings.
        if let Some(name) = &g.original_name {
            if name.is_empty() {
                probe
                    .warnings
                    .push("gzip original-name flag set but the stored name is empty".into());
            } else if crate::unsafe_entry_name(name) {
                probe.warnings.push(format!(
                    "gzip stored original name {name:?} is unsafe; it must not be used as an extraction path"
                ));
            } else if name.contains(['/', '\\']) {
                probe.warnings.push(format!(
                    "gzip stored original name {name:?} carries directory components"
                ));
            } else if crate::analysis::windows_hostile_name(name) {
                probe.warnings.push(format!(
                    "gzip stored original name {name:?} is Windows-hostile"
                ));
            }
        }
        if g.name_encoding_unknown {
            probe
                .warnings
                .push("gzip stored original name is not valid UTF-8".into());
        }
        if let Some(comment) = &g.comment {
            if comment.is_empty() {
                probe
                    .warnings
                    .push("gzip comment flag set but the stored comment is empty".into());
            } else if comment
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                probe
                    .warnings
                    .push("gzip stored comment contains control/format characters".into());
            }
        }
        if g.comment_encoding_unknown {
            probe
                .warnings
                .push("gzip stored comment is not valid UTF-8".into());
        }
    }
    if let Some(g) = &probe.gzip {
        // Header fields strict audit judges are probe
        // facts too: empty extra, undefined XFL, unassigned
        // OS id, MTIME past the signed boundary.
        if data.get(3).is_some_and(|flags| flags & 0x04 != 0) && u16le(data, 10) == Some(0) {
            probe
                .warnings
                .push("gzip FEXTRA flag set but the extra field is empty".into());
        }
        if data.get(3).is_some_and(|flags| flags & 0x01 != 0) {
            probe
                .warnings
                .push("gzip FTEXT flag set; text-mode readers may translate the payload".into());
        }
        if data.get(8).is_some_and(|xfl| !matches!(xfl, 0 | 2 | 4)) {
            probe.warnings.push("gzip undefined XFL value".into());
        }
        if (19..=254).contains(&g.os_byte) {
            probe.warnings.push("gzip unassigned OS id".into());
        }
        if g.mtime_unix > i32::MAX as u32 {
            probe
                .warnings
                .push("gzip MTIME is past the signed 32-bit boundary".into());
        }
    }
    if let Some(z) = &probe.zip {
        if zip_aes_extra_mismatch(data, z) {
            probe
                .warnings
                .push("WinZip AES extra missing/malformed for the directory method claim".into());
        }
    }
    if probe.tar.is_some() {
        let (gnu_hostile, pax_hostile) = tar_hostile_overrides(data);
        if gnu_hostile {
            probe
                .warnings
                .push("GNU longname/longlink header names a hostile destination/target".into());
        }
        if pax_hostile {
            probe
                .warnings
                .push("pax path/linkpath override names a hostile destination/target".into());
        }
        if data.len() >= 512 && data[..100].iter().all(|&b| b == 0) {
            probe
                .warnings
                .push("tar header with an empty entry name".into());
        }
    }
    // Recognized-but-truncated/invalid shapes are named,
    // not silent: a bare magic with no readable structure
    // is not a clean empty archive.
    if (data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
        || data.starts_with(b"PK\x06\x06"))
        && probe.zip.is_none()
    {
        probe.warnings.push(
            "ZIP signature present but no readable end-of-central-directory: truncated or invalid ZIP"
                .into(),
        );
    }
    if data.starts_with(&[0x1f, 0x8b]) && probe.gzip.is_none() {
        probe
            .warnings
            .push("gzip signature present but the member header is truncated or invalid".into());
    }
    if (data.starts_with(b"070701") || data.starts_with(b"070702")) && data.len() < 110 {
        probe
            .warnings
            .push("cpio (newc) signature present but the header is truncated".into());
    }
    if data.starts_with(b"070707") && data.len() < 76 {
        probe
            .warnings
            .push("cpio (odc) signature present but the header is truncated".into());
    }
    if data == b"!<arch>\n" || data == b"!<thin>\n" {
        probe
            .warnings
            .push("ar signature with no members: empty or truncated archive".into());
    }
    if (data.starts_with(b"!<arch>\n") || data.starts_with(b"!<thin>\n")) && data.len() > 8 {
        // Walk member extents: a partial header/body is a
        // truncated archive, not a clean container label.
        let mut pos = 8usize;
        let mut truncated = false;
        while pos < data.len() {
            let Some(header) = data.get(pos..pos + 60) else {
                truncated = true;
                break;
            };
            if &header[58..60] != b"`\n" {
                truncated = true;
                break;
            }
            let size_text = String::from_utf8_lossy(&header[48..58]);
            let Ok(size) = size_text.trim_matches(' ').parse::<usize>() else {
                truncated = true;
                break;
            };
            let Some(next) = pos
                .checked_add(60)
                .and_then(|p| p.checked_add(size))
                .map(|p| p + (size % 2))
            else {
                truncated = true;
                break;
            };
            if next > data.len() {
                truncated = true;
                break;
            }
            pos = next;
        }
        if truncated {
            probe
                .warnings
                .push("ar member table is truncated or malformed".into());
        }
    }
    if data.len() < 512
        && data.len() >= 263
        && (&data[257..263] == b"ustar\0" || &data[257..263] == b"ustar ")
    {
        probe
            .warnings
            .push("tar magic present but the header block is truncated".into());
    }
    if (512..1024).contains(&data.len()) && data.iter().all(|&b| b == 0) {
        probe
            .warnings
            .push("single zero block: tar end-of-archive marker is short".into());
    }
    if let Some(t) = &probe.tar {
        if t.dangling_overrides > 0 {
            probe
                .warnings
                .push("dangling pax/GNU override header with no following entry".into());
        }
    }
    // ar/cpio container labels name hostile structure the
    // strict audit refuses, not only truncation: duplicate
    // or hostile member names, malformed fields, a missing
    // trailer. Bounded: first finding only.
    if matches!(probe.container, Some("ar" | "thin ar (external members)")) {
        let audit = crate::strict::audit_ar(data);
        if let Some(finding) = audit
            .findings
            .iter()
            .find(|f| f.severity != crate::Severity::Info)
        {
            probe
                .warnings
                .push(format!("ar structure: {}", finding.message));
        }
    }
    if matches!(probe.container, Some("cpio (newc)" | "cpio (odc)")) {
        let audit = crate::strict::audit_cpio(data);
        if let Some(finding) = audit
            .findings
            .iter()
            .find(|f| f.severity != crate::Severity::Info)
        {
            probe
                .warnings
                .push(format!("cpio structure: {}", finding.message));
        }
    }
    // An ar whose members claim to be a DEB but whose
    // layout is not (debian-binary not first) never
    // reaches the DEB container label; judge the layout.
    if probe.container == Some("ar") {
        for warning in crate::deb_shape_warnings(data) {
            if !probe.warnings.contains(&warning) {
                probe.warnings.push(warning);
            }
        }
    }
    // Bare/truncated magics for the remaining formats are
    // named, as strict audit names truncated signatures.
    for (magic, label, min_len) in [
        (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c][..], "7z", 32usize),
        (b"Rar!\x1a\x07\x00", "RAR", 32),
        (b"Rar!\x1a\x07\x01\x00", "RAR", 32),
        (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00][..], "xz", 32),
        (&[0x28, 0xb5, 0x2f, 0xfd][..], "zstd", 18),
        (b"MSCF", "CAB", 36),
        (&[0xed, 0xab, 0xee, 0xdb][..], "RPM", 96),
    ] {
        if data.starts_with(magic) && data.len() < min_len {
            probe.warnings.push(format!(
                "{label} signature present but the archive is truncated"
            ));
        }
    }
    if data.starts_with(b"BZh")
        && data.get(3).is_some_and(|b| (b'1'..=b'9').contains(b))
        && data.len() < 14
    {
        probe
            .warnings
            .push("bzip2 signature present but the stream is truncated".into());
    }
    if data.starts_with(b"BZh") && data.get(3).is_some_and(|b| !(b'1'..=b'9').contains(b)) {
        probe.warnings.push(
            "bzip2 signature with an invalid block-size level digit; no reader accepts it".into(),
        );
    }
    // Complete local entries in regions the directory does
    // not reference (SFX prefix, gaps): a smuggled second
    // payload streaming readers would extract.
    if let Some(z) = &probe.zip {
        if let Some((at, name)) = smuggled_zip_local(data, z) {
            probe.warnings.push(format!(
                "unreferenced local ZIP entry {name:?} at offset {at} (smuggled entry no directory record names)"
            ));
        }
    }
    // Name/content mismatch is a probe fact too: a tar
    // wearing a .zip name must not probe as plain tar.
    {
        let lower = file_name
            .rsplit(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
            .next()
            .unwrap_or(file_name)
            .replace('\u{ff0e}', ".")
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();
        let expected = [
            (".tar.gz", "gzip"),
            (".tgz", "gzip"),
            (".tar.xz", "xz"),
            (".txz", "xz"),
            (".tar.bz2", "bzip2"),
            (".tbz2", "bzip2"),
            (".tar.zst", "zstd"),
            (".tar.zstd", "zstd"),
            (".tzst", "zstd"),
            (".tar.lz4", "LZ4"),
            (".tlz4", "LZ4"),
            (".zip", "ZIP"),
            (".jar", "ZIP"),
            (".docx", "ZIP"),
            (".tar", "TAR"),
            (".gz", "gzip"),
            (".xz", "xz"),
            (".bz2", "bzip2"),
            (".zst", "zstd"),
            (".7z", "7z"),
            (".rar", "RAR"),
            (".deb", "DEB"),
            (".rpm", "RPM"),
            (".cab", "CAB"),
            (".iso", "ISO"),
            (".cpio", "cpio"),
            (".lz4", "LZ4"),
        ]
        .iter()
        .find(|(ext, _)| lower.ends_with(ext))
        .map(|(_, kind)| *kind);
        let actual = if probe.zip.is_some() {
            Some("ZIP")
        } else if probe.tar.is_some() {
            Some("TAR")
        } else if probe.gzip.is_some() {
            Some("gzip")
        } else {
            match probe.container {
                Some("DEB package") => Some("DEB"),
                Some("RPM package") => Some("RPM"),
                Some("Microsoft Cabinet") => Some("CAB"),
                Some("LZ4 stream") => Some("LZ4"),
                Some("ar") | Some("thin ar (external members)") => Some("ar"),
                Some("cpio (newc)") | Some("cpio (odc)") => Some("cpio"),
                Some("ISO 9660") => Some("ISO"),
                _ => crate::ArchiveKind::detect(data).map(|k| k.label()),
            }
        };
        if let (Some(expected), Some(actual)) = (expected, actual) {
            // Wrapper labels: a .tar.gz is gzip content,
            // a .gz of tar is still gzip; only a plain
            // kind disagreement is a mismatch.
            let agrees = expected == actual;
            if !agrees {
                probe.warnings.push(format!(
                    "file name {file_name:?} claims {expected} but the content is {actual}; readers judging by name and by content split"
                ));
            }
        }
    }
    // Warnings embed archive-controlled names (maintainer
    // scripts, signatures): one warning is one bounded line
    // for every caller, not only the open path that used to
    // sanitize after the fact.
    probe.warnings = probe
        .warnings
        .iter()
        .map(|w| crate::sanitize_metadata_line(w))
        .collect();
    probe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_volume_names() {
        let v = detect_split_volume("backup.zip.001").unwrap();
        assert!(v.is_first && v.index == Some(1) && v.base_name == "backup.zip");
        let v = detect_split_volume("backup.7z.003").unwrap();
        assert!(!v.is_first && v.index == Some(3));
        let v = detect_split_volume("movie.part2.rar").unwrap();
        assert_eq!(
            (v.index, v.is_first, v.base_name.as_str()),
            (Some(2), false, "movie")
        );
        let v = detect_split_volume("movie.r00").unwrap();
        assert_eq!(v.index, Some(2));
        let v = detect_split_volume("spanned.z01").unwrap();
        assert!(v.is_first);
        // Ordinary names are not split volumes.
        assert!(detect_split_volume("archive.zip").is_none());
        assert!(detect_split_volume("notes.001").is_none());
        assert!(detect_split_volume("photo.rar").is_none());
        assert!(detect_split_volume("a.partx.rar").is_none());
        // Non-ASCII names must not panic on byte-boundary slicing.
        assert!(detect_split_volume("\u{e9}\u{e9}a").is_none());
        assert!(detect_split_volume("caf\u{e9}.zip.001").unwrap().is_first);
    }

    #[test]
    fn container_probe() {
        assert_eq!(probe_archive("lib.a", b"!<arch>\n").container, Some("ar"));
        assert_eq!(
            probe_archive("x.cpio", b"070701").container,
            Some("cpio (newc)")
        );
        assert_eq!(
            probe_archive("x.cpio", b"070707").container,
            Some("cpio (odc)")
        );
        let thin = probe_archive("lib.a", b"!<thin>\n");
        assert!(thin.warnings.iter().any(|w| w.contains("thin ar")));
        assert!(detect_split_volume("image.iso.002").is_some());
    }

    fn zip64_fixture() -> Vec<u8> {
        // Minimal ZIP64: no local entries, CD at offset 0 with 0
        // entries in the ZIP64 record, classic EOCD saturated.
        let mut d = Vec::new();
        // ZIP64 EOCD record (56 bytes) at offset 0.
        d.extend_from_slice(b"PK\x06\x06");
        d.extend_from_slice(&44u64.to_le_bytes()); // record size - 12
        d.extend_from_slice(&45u16.to_le_bytes());
        d.extend_from_slice(&45u16.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes()); // disk
        d.extend_from_slice(&0u32.to_le_bytes()); // cd disk
        d.extend_from_slice(&70_000u64.to_le_bytes()); // entries this disk
        d.extend_from_slice(&70_000u64.to_le_bytes()); // entries total
        d.extend_from_slice(&0u64.to_le_bytes()); // cd size
        d.extend_from_slice(&0u64.to_le_bytes()); // cd offset
                                                  // Locator (20 bytes).
        d.extend_from_slice(b"PK\x06\x07");
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u64.to_le_bytes()); // record offset
        d.extend_from_slice(&1u32.to_le_bytes()); // total disks
                                                  // Classic EOCD, saturated.
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0xFFFFu16.to_le_bytes());
        d.extend_from_slice(&0xFFFFu16.to_le_bytes());
        d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        d.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d
    }

    #[test]
    fn zip64_directory_is_read_not_guessed() {
        let data = zip64_fixture();
        let z = probe_zip(&data).expect("eocd found");
        assert!(z.zip64 && !z.multi_disk);
        assert_eq!(z.entries_total, 70_000);
        let probe = probe_archive("big.zip", &data);
        assert!(probe.warnings.iter().any(|w| w.contains("ZIP64")));
        // Summary names the warnings too (proof13), not
        // only the selected probe fields.
        let summary = probe.notable_summary();
        assert!(
            summary.starts_with("ZIP64, encryption unknown, warning(s): ")
                && summary.contains("ZIP64 directory"),
            "notable summary: {summary:?}"
        );
    }

    #[test]
    fn multi_disk_zip_needs_other_volumes() {
        let mut d = Vec::new();
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&2u16.to_le_bytes()); // disk 2 (0-based)
        d.extend_from_slice(&0u16.to_le_bytes()); // cd starts disk 0
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&5u16.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        let probe = probe_archive("span.zip", &d);
        assert!(probe.zip.as_ref().unwrap().multi_disk);
        assert!(probe.needs_other_volumes());
        // Directory is on another disk: encryption is unknown.
        assert_eq!(probe.zip.unwrap().encrypted_entries, None);
    }

    fn tar_block(name: &str, size: u64, typeflag: u8, magic: &[u8; 6]) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..name.len()].copy_from_slice(name.as_bytes());
        let size_s = format!("{size:011o}\0");
        b[124..136].copy_from_slice(size_s.as_bytes());
        b[156] = typeflag;
        b[257..263].copy_from_slice(magic);
        for i in 148..156 {
            b[i] = b' ';
        }
        let sum: u64 = b.iter().map(|&x| x as u64).sum();
        let chk = format!("{sum:06o}\0 ");
        b[148..156].copy_from_slice(chk.as_bytes());
        b
    }

    #[test]
    fn tar_variants_and_checksum() {
        // ustar file + zero blocks.
        let mut d = tar_block("a.txt", 3, b'0', b"ustar\0");
        d.extend_from_slice(&[b'x'; 512]);
        d.extend_from_slice(&[0u8; 1024]);
        let t = probe_tar(&d).unwrap();
        assert_eq!(t.variant, TarVariant::Ustar);
        assert_eq!(
            (t.headers_scanned, t.bad_checksums, t.truncated),
            (1, 0, false)
        );

        // pax header upgrades the variant.
        let mut d = tar_block("pax", 0, b'x', b"ustar\0");
        d.extend(tar_block("a.txt", 0, b'0', b"ustar\0"));
        d.extend_from_slice(&[0u8; 1024]);
        let t = probe_tar(&d).unwrap();
        assert_eq!(t.variant, TarVariant::Pax);
        assert_eq!(t.pax_headers, 1);

        // GNU magic + longname.
        let mut d = tar_block("././@LongLink", 0, b'L', b"ustar ");
        d.extend_from_slice(&[0u8; 1024]);
        let t = probe_tar(&d).unwrap();
        assert_eq!(t.variant, TarVariant::Gnu);
        assert_eq!(t.gnu_longnames, 1);

        // Corrupt second header: counted, walk stops.
        let mut d = tar_block("a.txt", 0, b'0', b"ustar\0");
        let mut bad = tar_block("b.txt", 0, b'0', b"ustar\0");
        bad[0] = b'Z';
        d.extend(bad);
        let t = probe_tar(&d).unwrap();
        assert_eq!(t.bad_checksums, 1);
        assert_eq!(t.headers_scanned, 1);

        // Declared size runs past EOF: truncated, no panic.
        let d = tar_block("big.bin", 1 << 30, b'0', b"ustar\0");
        assert!(probe_tar(&d).unwrap().truncated);

        // Random bytes are not tar.
        assert!(probe_tar(&[7u8; 1024]).is_none());
    }

    #[test]
    fn gzip_header_fields() {
        let mut d = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
        d.extend_from_slice(b"inner.tar\0");
        d.extend_from_slice(&[0u8; 9]); // deflate byte + trailer
        let g = probe_gzip(&d).unwrap();
        assert_eq!(g.original_name.as_deref(), Some("inner.tar"));
        assert_eq!(g.os_byte, 3);
        assert!(probe_gzip(b"not gzip at all......").is_none());
    }

    #[test]
    fn probe_is_safe_on_garbage() {
        for data in [&b""[..], b"PK", &[0xffu8; 600], b"PK\x05\x06"] {
            let p = probe_archive("x.zip.002", data);
            assert!(p.needs_other_volumes()); // name alone says so
        }
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;

    #[test]
    fn split_volume_huge_index_still_split() {
        for name in [
            "x.part99999999999999999999.rar",
            "x.zip.99999999999999999999",
            "x.part00000000000000000002.rar",
        ] {
            let v = detect_split_volume(name).unwrap_or_else(|| panic!("{name}"));
            assert!(!v.is_first, "{name}");
        }
        assert_eq!(
            detect_split_volume("x.part00000000000000000002.rar")
                .unwrap()
                .index,
            Some(2)
        );
        // Volume 0: split shape, unknown index.
        assert_eq!(detect_split_volume("x.part0.rar").unwrap().index, None);
        assert_eq!(detect_split_volume("x.zip.000").unwrap().index, None);
    }

    #[test]
    fn zip_entries_this_disk_mismatch_is_multi_disk() {
        // Disk numbers claim single-disk; entry counts disagree.
        let mut d = Vec::new();
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&0u16.to_le_bytes()); // disk 0
        d.extend_from_slice(&0u16.to_le_bytes()); // cd disk 0
        d.extend_from_slice(&1u16.to_le_bytes()); // entries this disk
        d.extend_from_slice(&5u16.to_le_bytes()); // entries total
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        let probe = probe_archive("span.zip", &d);
        assert!(probe.zip.as_ref().unwrap().multi_disk);
        assert!(probe.needs_other_volumes());
    }

    #[test]
    fn zip_forged_cd_size_encryption_unknown_not_zero() {
        // Real zip, then lie about the CD size: the walk no
        // longer ends where declared, so encryption is unknown.
        let bytes = crate::create_archive(
            crate::CreateSpec::default(),
            &[crate::CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let z = probe_zip(&bytes).unwrap();
        assert_eq!(z.encrypted_entries, Some(0));
        let mut forged = bytes.clone();
        let eocd = forged.len() - 22;
        forged[eocd + 12..eocd + 16].copy_from_slice(&4u32.to_le_bytes());
        let z = probe_zip(&forged).unwrap();
        assert_eq!(z.encrypted_entries, None);
        assert_eq!(z.aes_entries, None);
    }

    #[test]
    fn sfx_zip_is_probed() {
        let bytes = crate::create_archive(
            crate::CreateSpec::default(),
            &[crate::CreateItem {
                archive_name: "a.txt".into(),
                data: b"hi".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let mut sfx = b"MZ fake stub bytes....".to_vec();
        sfx.extend_from_slice(&bytes);
        let probe = probe_archive("setup.exe", &sfx);
        assert!(probe.zip.is_some(), "prepended-stub zip must probe");
    }

    #[test]
    fn tar_trailing_data_and_scan_cap_are_distinct() {
        fn block(name: &str) -> Vec<u8> {
            let mut b = vec![0u8; 512];
            b[..name.len()].copy_from_slice(name.as_bytes());
            b[124..136].copy_from_slice(b"00000000000\0");
            b[156] = b'0';
            b[257..263].copy_from_slice(b"ustar\0");
            for i in 148..156 {
                b[i] = b' ';
            }
            let sum: u64 = b.iter().map(|&x| x as u64).sum();
            b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            b
        }
        let mut d = block("a.txt");
        d.extend_from_slice(&[0u8; 1024]);
        d.extend(block("smuggled.txt"));
        let t = probe_tar(&d).unwrap();
        assert!(t.trailing_nonzero_bytes > 0);
        assert!(!t.truncated);
        assert!(probe_archive("x.tar", &d)
            .warnings
            .iter()
            .any(|w| w.contains("end-of-archive")));

        // Over the header cap: capped, not "truncated".
        let mut d = Vec::new();
        for i in 0..(MAX_PROBE_TAR_HEADERS + 5) {
            d.extend(block(&format!("f{i}.txt")));
        }
        d.extend_from_slice(&[0u8; 1024]);
        let t = probe_tar(&d).unwrap();
        assert!(t.scan_capped);
        assert!(!t.truncated);
    }

    #[test]
    fn gzip_reserved_flags_and_header_crc() {
        let mut d = vec![0x1f, 0x8b, 8, 0x80, 0, 0, 0, 0, 0, 3];
        d.extend_from_slice(&[0u8; 9]);
        assert!(probe_gzip(&d).is_none(), "reserved flag bit");
        // Header-only member (no body/trailer room).
        let d = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 4, 5, 6, 7, 8];
        assert!(probe_gzip(&d).is_none(), "truncated member");
        // FHCRC wrong.
        let mut d = vec![0x1f, 0x8b, 8, 0x02, 0, 0, 0, 0, 0, 3, 0, 0];
        d.extend_from_slice(&[0u8; 9]);
        assert!(probe_gzip(&d).is_none(), "bad header crc");
        let crc = crc32(&d[..10]) as u16;
        d[10..12].copy_from_slice(&crc.to_le_bytes());
        assert!(probe_gzip(&d).is_some());
    }
}
