//! Partition-table (GPT/MBR), fstab, preferences and i18n models.
//! Pure parsers over bytes/text: reading a device header is opt-in
//! and read-only; nothing here writes to a disk.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TablePartition {
    pub index: u32,
    pub type_name: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub name: String,
    pub unique_guid: Option<String>,
    pub bootable: bool,
}
impl TablePartition {
    pub fn sectors(&self) -> u64 {
        if self.last_lba < self.first_lba {
            0
        } else {
            (self.last_lba - self.first_lba).saturating_add(1)
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionTable {
    pub kind: &'static str, // "GPT" | "MBR" | "hybrid"
    pub disk_guid: Option<String>,
    pub partitions: Vec<TablePartition>,
    pub header_crc_ok: Option<bool>,
    pub entries_crc_ok: Option<bool>,
    pub warnings: Vec<String>,
}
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
/// Format a 16-byte GPT GUID (mixed-endian) as text.
pub fn guid_string(b: &[u8]) -> String {
    guid_str(b)
}
fn guid_str(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(b[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(b[6..8].try_into().unwrap());
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{}",
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    )
}
pub fn gpt_type_name(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery",
        "21686148-6449-6E6F-744E-656564454649" => "BIOS Boot",
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => "Linux root (x86-64)",
        "B921B045-1DF0-41C3-AF44-4C6F280D3FAE" => "Linux home",
        "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => "Linux /var",
        _ => "Unknown type",
    }
}
pub fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "Empty",
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0e => "FAT16",
        0x07 => "NTFS/exFAT",
        0x0b | 0x0c => "FAT32",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8e => "Linux LVM",
        0xee => "GPT protective",
        0xef => "EFI System",
        0xfd => "Linux RAID",
        _ => "Unknown type",
    }
}
fn overlap_warnings(parts: &[TablePartition], kind: &str) -> Vec<String> {
    let mut sorted: Vec<&TablePartition> =
        parts.iter().filter(|p| p.last_lba >= p.first_lba).collect();
    sorted.sort_by_key(|p| p.first_lba);
    let mut out = Vec::new();
    for w in sorted.windows(2) {
        if w[1].first_lba <= w[0].last_lba {
            out.push(format!(
                "{kind} partitions #{} and #{} overlap ({}..{} vs {}..{})",
                w[0].index,
                w[1].index,
                w[0].first_lba,
                w[0].last_lba,
                w[1].first_lba,
                w[1].last_lba
            ));
        }
    }
    out
}
/// Parse a partition table from the first bytes of a device/image.
/// `sector_size` is 512 unless known otherwise. GPT entries are read
/// from the entry array included in `data` (caller supplies enough
/// bytes, typically 64 KiB); truncated arrays yield a warning.
pub fn parse_partition_table(data: &[u8], sector_size: usize) -> Option<PartitionTable> {
    if data.len() < 512 || !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
        return None;
    }
    if data[510] != 0x55 || data[511] != 0xaa {
        return None;
    }
    let mut mbr_parts = Vec::new();
    let mut mbr_warnings: Vec<String> = Vec::new();
    let mut protective = false;
    let mut bootable_count = 0usize;
    for i in 0..4 {
        let e = &data[446 + i * 16..446 + (i + 1) * 16];
        let ty = e[4];
        if ty == 0 {
            // Ghost entry (proof143): type-0 slot carrying data
            // (boot flag/CHS/LBA) is not a clean empty slot.
            if e.iter().any(|b| *b != 0) {
                mbr_warnings.push(format!(
                    "MBR entry {} has type 0 but carries data (ghost/empty slot is not clean)",
                    i + 1
                ));
            }
            continue;
        }
        if ty == 0xee {
            protective = true;
        }
        let first = u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64;
        let count = u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64;
        if e[0] == 0x80 {
            bootable_count += 1;
        }
        if ty == 0xee && first != 1 {
            mbr_warnings.push(format!(
                "GPT protective MBR entry {} starts at LBA {first}, not 1",
                i + 1
            ));
        }
        if e[0] != 0 && e[0] != 0x80 {
            mbr_warnings.push(format!(
                "MBR entry {} has invalid boot flag {:#04x}",
                i + 1,
                e[0]
            ));
        }
        if count == 0 || first == 0 {
            mbr_warnings.push(format!(
                "MBR entry {} has zero start/count (first={first} count={count}); skipped",
                i + 1
            ));
            if ty == 0xee { /* protective flag already recorded */ }
            continue;
        }
        mbr_parts.push(TablePartition {
            index: i as u32 + 1,
            type_name: mbr_type_name(ty).into(),
            first_lba: first,
            last_lba: first + count.saturating_sub(1),
            name: String::new(),
            unique_guid: None,
            bootable: e[0] == 0x80,
        });
    }
    if bootable_count > 1 {
        mbr_warnings.push(format!("{bootable_count} MBR entries marked bootable"));
    }
    let hdr_off = sector_size;
    if data.len() >= hdr_off + 92 && &data[hdr_off..hdr_off + 8] == b"EFI PART" {
        let h = &data[hdr_off..];
        let header_size = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
        let stored_crc = u32::from_le_bytes(h[16..20].try_into().unwrap());
        let mut warnings = mbr_warnings.clone();
        if h[20..24].iter().any(|b| *b != 0) {
            warnings.push("GPT header reserved bytes are nonzero".into());
        }
        let revision = u32::from_le_bytes(h[8..12].try_into().unwrap());
        if revision != 0x0001_0000 {
            warnings.push(format!(
                "GPT header revision {revision:#010x} is not 1.0 (0x00010000)"
            ));
        }
        let my_lba = u64::from_le_bytes(h[24..32].try_into().unwrap());
        let alternate_lba = u64::from_le_bytes(h[32..40].try_into().unwrap());
        if my_lba != 1 {
            warnings.push(format!("GPT primary header my-LBA is {my_lba}, not 1"));
        }
        if alternate_lba == 0 || alternate_lba == my_lba {
            warnings.push(format!(
                "GPT alternate LBA {alternate_lba} does not name a distinct backup header"
            ));
        }
        if h[56..72].iter().all(|&b| b == 0) {
            warnings.push("GPT disk GUID is all zero".into());
        }
        let header_crc_ok =
            if (92..=sector_size).contains(&header_size) && data.len() >= hdr_off + header_size {
                let mut hdr = h[..header_size].to_vec();
                hdr[16..20].copy_from_slice(&[0; 4]);
                let ok = crc32(&hdr) == stored_crc;
                if !ok {
                    warnings.push("GPT header CRC mismatch".into());
                }
                Some(ok)
            } else {
                warnings.push(format!(
                    "GPT header size {header_size} out of range; CRC not trusted"
                ));
                Some(false)
            };
        let first_usable = u64::from_le_bytes(h[40..48].try_into().unwrap());
        let last_usable = u64::from_le_bytes(h[48..56].try_into().unwrap());
        if first_usable > last_usable {
            warnings.push(format!(
                "GPT usable range {first_usable}..{last_usable} is inverted"
            ));
        }
        let entries_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
        let num = u32::from_le_bytes(h[80..84].try_into().unwrap()) as usize;
        let entry_size = u32::from_le_bytes(h[84..88].try_into().unwrap()) as usize;
        let stored_ecrc = u32::from_le_bytes(h[88..92].try_into().unwrap());
        // Caps before any allocation/looping on hostile counts.
        let shape_ok =
            num <= 4096 && (128..=4096).contains(&entry_size) && entry_size.is_power_of_two();
        if !shape_ok {
            warnings.push(format!(
                "GPT entry shape refused (count={num} entry_size={entry_size})"
            ));
        }
        let start = usize::try_from(entries_lba)
            .ok()
            .and_then(|l| l.checked_mul(sector_size));
        let need = num.checked_mul(entry_size);
        let end = match (start, need) {
            (Some(s), Some(n)) => s.checked_add(n),
            _ => None,
        };
        if let Some(s) = start {
            if s < hdr_off + sector_size {
                warnings.push("GPT entry array overlaps MBR/header sectors".into());
            }
        }
        if shape_ok && entries_lba <= last_usable {
            let entry_sectors = (num as u64)
                .saturating_mul(entry_size as u64)
                .div_ceil(sector_size as u64);
            let entries_end = entries_lba.saturating_add(entry_sectors).saturating_sub(1);
            if entries_end >= first_usable {
                warnings.push("GPT entry array overlaps the usable partition range".into());
            }
        }
        let entries_crc_ok = match (shape_ok, start, end) {
            (true, Some(s), Some(e)) if data.len() >= e => {
                let ok = crc32(&data[s..e]) == stored_ecrc;
                if !ok {
                    warnings.push("GPT entries CRC mismatch".into());
                }
                Some(ok)
            }
            (true, _, _) => {
                warnings.push("GPT entry array truncated in supplied bytes".into());
                None
            }
            _ => None,
        };
        let mut parts = Vec::new();
        if shape_ok {
            if let Some(start) = start {
                for i in 0..num {
                    let Some(off) = i.checked_mul(entry_size).and_then(|o| start.checked_add(o))
                    else {
                        break;
                    };
                    if off.checked_add(128).is_none_or(|e| e > data.len()) {
                        break;
                    }
                    let e = &data[off..off + 128];
                    if e[0..16].iter().all(|&b| b == 0) {
                        // Ghost entry (proof143): unused type GUID
                        // with data elsewhere is not a clean slot.
                        if e[16..128].iter().any(|&b| b != 0) {
                            warnings.push(format!(
                                "GPT entry {} has unused type GUID but carries data (ghost/empty slot is not clean)",
                                i + 1
                            ));
                        }
                        continue;
                    }
                    if e[16..32].iter().all(|&b| b == 0) {
                        warnings.push(format!("GPT entry {} unique GUID is all zero", i + 1));
                    }
                    let attrs = u64::from_le_bytes(e[48..56].try_into().unwrap());
                    if attrs & !0xf000_0000_0000_0007 != 0 {
                        warnings.push(format!(
                            "GPT entry {} has reserved attribute bits set ({attrs:#018x})",
                            i + 1
                        ));
                    }
                    {
                        let units: Vec<u16> = e[56..128]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if let Some(nul) = units.iter().position(|&u| u == 0) {
                            if units[nul + 1..].iter().any(|&u| u != 0) {
                                warnings.push(format!(
                                    "GPT entry {} name has data after its NUL terminator",
                                    i + 1
                                ));
                            }
                        }
                        let name_units_check: Vec<u16> =
                            units.iter().copied().take_while(|&u| u != 0).collect();
                        if char::decode_utf16(name_units_check.iter().copied()).any(|r| r.is_err())
                        {
                            warnings.push(format!(
                                "GPT entry {} name has unpaired UTF-16 surrogates",
                                i + 1
                            ));
                        }
                    }
                    let tg = guid_str(&e[0..16]);
                    let name_units: Vec<u16> = e[56..128]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
                    let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
                    if first_lba == 0 || last_lba < first_lba {
                        warnings.push(format!(
                            "GPT entry {} has invalid range {first_lba}..{last_lba}",
                            i + 1
                        ));
                    } else if first_lba < first_usable || last_lba > last_usable {
                        warnings.push(format!(
                            "GPT entry {} range {first_lba}..{last_lba} outside usable {first_usable}..{last_usable}", i + 1));
                    }
                    parts.push(TablePartition {
                        index: i as u32 + 1,
                        type_name: gpt_type_name(&tg).into(),
                        first_lba,
                        last_lba,
                        name: crate::sanitize_untrusted(&String::from_utf16_lossy(&name_units), 36),
                        unique_guid: Some(guid_str(&e[16..32])),
                        bootable: false,
                    });
                }
            }
        }
        warnings.extend(overlap_warnings(&parts, "GPT"));
        let mut seen_guids: Vec<&str> = Vec::new();
        for part in &parts {
            if let Some(g) = part.unique_guid.as_deref() {
                if seen_guids.contains(&g) {
                    warnings.push(format!("GPT duplicate unique GUID {g}"));
                } else {
                    seen_guids.push(g);
                }
            }
        }
        let hybrid = mbr_parts.iter().any(|p| p.type_name != "GPT protective");
        if !protective {
            warnings.push("GPT without protective MBR entry".into());
        }
        return Some(PartitionTable {
            kind: if hybrid { "hybrid" } else { "GPT" },
            disk_guid: Some(guid_str(&h[56..72])),
            partitions: parts,
            header_crc_ok,
            entries_crc_ok,
            warnings,
        });
    }
    if protective {
        return None;
    } // protective MBR but no readable GPT header
    mbr_warnings.extend(overlap_warnings(&mbr_parts, "MBR"));
    Some(PartitionTable {
        kind: "MBR",
        disk_guid: None,
        partitions: mbr_parts,
        header_crc_ok: None,
        entries_crc_ok: None,
        warnings: mbr_warnings,
    })
}
/// Read-only header probe of a device path (never writes). Errors are
/// honest strings (permission, not a device, short read).
pub fn probe_partition_table(path: &str) -> Result<PartitionTable, String> {
    use std::io::Read;
    // Open nonblocking first, then fstat the opened file: a path
    // swapped to a FIFO between stat and open must not block, and
    // only regular files / block devices are probed.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).map_err(|e| format!("open {path}: {e}"))?;
    {
        let md = f.metadata().map_err(|e| format!("stat {path}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt as _;
            let ft = md.file_type();
            if !(ft.is_file() || ft.is_block_device()) {
                return Err(format!("{path} is not a regular file or block device"));
            }
        }
        #[cfg(not(unix))]
        if !md.is_file() {
            return Err(format!("{path} is not a regular file"));
        }
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) => return Err(format!("read {path}: {e}")),
        }
    }
    buf.truncate(n);
    parse_partition_table(&buf, 512)
        .ok_or_else(|| format!("no MBR/GPT signature in first {n} bytes of {path}"))
}

// ---------- fstab ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FstabEntry {
    pub spec: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
    pub dump: u32,
    pub pass: u32,
}
impl FstabEntry {
    pub fn is_swap(&self) -> bool {
        self.fs_type == "swap"
    }
    pub fn nofail(&self) -> bool {
        self.options.iter().any(|o| o == "nofail")
    }
    pub fn read_only(&self) -> bool {
        // Last ro/rw wins, matching mount option application order.
        self.options
            .iter()
            .filter(|o| matches!(o.as_str(), "ro" | "rw"))
            .last()
            .map(String::as_str)
            == Some("ro")
    }
}
pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut out: Vec<FstabEntry> = Vec::new();
    for line in text.lines().take(4096) {
        // '#' starts a comment only at a field boundary (start of
        // line or after ASCII whitespace); inside a spec it is data.
        let mut cut = line.len();
        for (i, c) in line.char_indices() {
            if c == '#' && (i == 0 || matches!(line.as_bytes()[i - 1], b' ' | b'\t')) {
                cut = i;
                break;
            }
        }
        let line = line[..cut].trim_matches(|c| c == ' ' || c == '\t');
        if line.is_empty() {
            continue;
        }
        // fstab fields are separated by ASCII space/tab only; NBSP
        // and other Unicode spaces stay inside a field and then
        // fail the cleanliness check below.
        let f: Vec<&str> = line
            .split(|c| c == ' ' || c == '\t')
            .filter(|x| !x.is_empty())
            .collect();
        if !(3..=6).contains(&f.len()) {
            continue;
        }
        if f.iter().any(|field| {
            field.chars().any(|c| {
                c.is_control()
                    || (c.is_whitespace() && c != ' ')
                    || crate::sanitize_untrusted(&c.to_string(), 1).is_empty()
            })
        }) {
            continue;
        }
        // Present dump/pass must be canonical small numbers;
        // junk must not silently become 0 (fsck order matters).
        let dump = match f.get(4) {
            None => 0,
            Some(s) => match crate::canonical_u64(s).filter(|v| *v <= 1) {
                Some(v) => v as u32,
                None => continue,
            },
        };
        let pass = match f.get(5) {
            None => 0,
            Some(s) => match crate::canonical_u64(s).filter(|v| *v <= 2) {
                Some(v) => v as u32,
                None => continue,
            },
        };
        let spec = unescape_octal(f[0]);
        let mount_point = unescape_octal(f[1]);
        // Decoded escapes must not mint control/format characters
        // (a decoded newline in a mount point is never legitimate).
        if [&spec, &mount_point].iter().any(|v| {
            v.chars().any(|c| {
                (c.is_control() && c != ' ')
                    || crate::sanitize_untrusted(&c.to_string(), 1).is_empty()
            })
        }) {
            continue;
        }
        // Filesystem type is a kernel name (ext4, nfs4, fuse.sshfs,
        // ntfs-3g), never shell-shaped junk; paths are clean
        // absolute paths with no traversal/dot components.
        let fs_ok = !f[2].is_empty()
            && f[2].len() <= 64
            && f[2]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && f[2].bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b'+' | b'-')
            });
        let mount_ok = mount_point == "none"
            || (mount_point.starts_with('/')
                && !mount_point.contains("//")
                && (mount_point.len() == 1 || !mount_point.ends_with('/'))
                && !mount_point.split('/').any(|c| c == "." || c == ".."));
        if !fs_ok
            || spec.is_empty()
            || spec.len() > 4096
            || mount_point.len() > 4096
            || !mount_ok
            || (f[2] != "swap" && mount_point == "none" && spec != "tmpfs")
        {
            continue;
        }
        let options: Vec<String> = match f.get(3) {
            None => Vec::new(),
            Some(s) => {
                let opts: Vec<&str> = s.split(',').collect();
                // Never silently truncate: a dropped trailing
                // ro/nofail changes mount semantics.
                if opts.len() > 64
                    || opts.iter().any(|o| o.is_empty() || o.len() > 256)
                    || opts.iter().enumerate().any(|(i, o)| opts[..i].contains(o))
                {
                    continue;
                }
                opts.iter().map(|o| o.to_string()).collect()
            }
        };
        // First entry for a mount point wins; a later duplicate
        // must not shadow it (swap/none may repeat).
        if mount_point != "none"
            && f[2] != "swap"
            && out
                .iter()
                .any(|e: &FstabEntry| e.mount_point == mount_point)
        {
            continue;
        }
        out.push(FstabEntry {
            spec,
            mount_point,
            fs_type: f[2].into(),
            options,
            dump,
            pass,
        });
    }
    out
}
fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len() + 0
            && i + 4 <= b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = b[i + 1..i + 4]
                .iter()
                .fold(0u32, |a, c| a * 8 + (c - b'0') as u32);
            // Only fstab escapes (space/tab/newline/backslash)
            // decode; \057 etc. stay literal, never mint a slash.
            if matches!(v, 0o040 | 0o011 | 0o012 | 0o134) {
                out.push(v as u8);
            } else {
                out.extend_from_slice(&b[i..i + 4]);
            }
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
pub fn read_fstab() -> Vec<FstabEntry> {
    use std::io::Read;
    let Ok(f) = std::fs::File::open("/etc/fstab") else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if f.take(256 * 1024).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    parse_fstab(&String::from_utf8_lossy(&buf))
}

// ---------- prefs + i18n ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskPrefs {
    pub theme: String,
    pub locale: String,
    pub selected_disk: Option<String>,
    pub show_pseudo: bool,
}
impl Default for DiskPrefs {
    fn default() -> Self {
        Self {
            theme: "glass".into(),
            locale: "en".into(),
            selected_disk: None,
            show_pseudo: false,
        }
    }
}
impl DiskPrefs {
    pub fn serialize(&self) -> String {
        fn clean(s: &str) -> String {
            s.chars().filter(|c| !c.is_control()).take(128).collect()
        }
        format!(
            "theme={}\nlocale={}\nselected_disk={}\nshow_pseudo={}\n",
            clean(&self.theme),
            clean(&self.locale),
            clean(self.selected_disk.as_deref().unwrap_or("")),
            self.show_pseudo
        )
    }
    pub fn parse(text: &str) -> Self {
        let mut p = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        // Exact writer shape only (proof168): LF lines, no
        // trim-repair of padded/CRLF/BOM keys or values.
        for line in text.split('\n').take(64) {
            if let Some((k, v)) = line.split_once('=') {
                // First wins: appended rows cannot flip a pref.
                if seen.contains(&k) {
                    continue;
                }
                seen.push(k);
                match k {
                    "theme" if ["light", "dark", "glass"].contains(&v) => p.theme = v.into(),
                    "locale" if ["en", "fr", "de", "es"].contains(&v) => p.locale = v.into(),
                    "selected_disk" if crate::clean_device_name(v) => {
                        p.selected_disk = Some(v.into())
                    }
                    "show_pseudo" if matches!(v, "true" | "false") => p.show_pseudo = v == "true",
                    _ => {}
                }
            }
        }
        p
    }
    fn base() -> Option<std::path::PathBuf> {
        if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
            let p = std::path::PathBuf::from(x);
            if p.is_absolute() {
                return Some(p);
            }
        }
        let home = std::path::PathBuf::from(std::env::var("HOME").ok()?);
        home.is_absolute().then(|| home.join(".config"))
    }
    pub fn path() -> std::path::PathBuf {
        Self::base().unwrap_or_default().join("crabby/diskmgr.conf")
    }
    pub fn load() -> Self {
        use std::io::Read;
        let Some(_) = Self::base() else {
            return Self::default();
        };
        let Ok(f) = std::fs::File::open(Self::path()) else {
            return Self::default();
        };
        let mut buf = Vec::new();
        if f.take(64 * 1024).read_to_end(&mut buf).is_err() {
            return Self::default();
        }
        Self::parse(&String::from_utf8_lossy(&buf))
    }
    pub fn save(&self) -> std::io::Result<()> {
        use std::io::Write;
        if Self::base().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no absolute XDG_CONFIG_HOME/HOME for prefs",
            ));
        }
        let p = Self::path();
        let dir = p.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "prefs path has no parent")
        })?;
        std::fs::create_dir_all(dir)?;
        // Atomic replace via unique temp in same dir, 0600 on Unix;
        // never follows a planted symlink at the final path.
        let tmp = dir.join(format!(
            ".diskmgr.conf.tmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        let write = f
            .write_all(self.serialize().as_bytes())
            .and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &p).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }
}
/// Locales with a GUI-chrome catalog, in cycle order.
pub const LOCALES: [&str; 4] = ["en", "fr", "de", "es"];

/// Every chrome label key. The completeness test asserts
/// each resolves non-empty in every locale, so a new key
/// cannot ship English-only by accident.
pub const LABEL_KEYS: &[&str] = &[
    "title",
    "window_title",
    "disks",
    "volumes",
    "free",
    "refresh",
    "subtitle",
    "total_capacity",
    "across_disks",
    "mounted_volumes",
    "root_free",
    "root_unavailable",
    "partitions",
    "unallocated",
    "disk_io_health",
    "health_attention",
    "health_signals",
    "health_unknown_line",
    "no_disks",
    "partition_count",
    "partition_one",
    "more_disks",
    "select_disk",
    "removable",
    "read_only",
    "system_disk",
    "health",
    "health_unknown_short",
    "health_attention_short",
    "health_signals_short",
    "col_partition",
    "col_filesystem",
    "col_size",
    "col_used",
    "col_free",
    "col_mount",
    "unknown",
    "not_mounted",
    "more_partitions",
    "sort_line",
    "free_of",
    "usage_unavailable",
    "more_volumes",
    "no_volumes",
    "on_disk",
    "filesystem_unknown",
    "label_word",
    "mounted_at",
    "free_used",
    "no_disk_selected",
    "mount_btn",
    "unmount_btn",
    "check_btn",
    "label_btn",
    "format_btn",
    "delete_btn",
    "dangerous",
    "risk",
    "permission",
    "new_label",
    "type_exactly",
    "setlabel_note",
    "disabled_note",
    "cancel",
    "disabled_suffix",
    "status_initial",
    "refreshed",
    "select_first",
    "cancelled",
    "does_not_apply",
    "refused",
    "volumes_sorted",
    "language",
    "action_refresh",
    "action_mount",
    "action_unmount",
    "action_check_filesystem",
    "action_change_label",
    "action_format",
    "action_create_partition",
    "action_delete_partition",
    "action_resize_partition",
    "risk_readonly",
    "risk_safe",
    "risk_caution",
    "risk_destructive",
    "perm_allowed",
    "perm_confirm",
    "perm_denied",
    "perm_notimpl",
    "kind_physical",
    "kind_virtual",
    "kind_pmem",
    "kind_devmapper",
    "kind_loop",
    "kind_unknown",
    "media_hdd",
    "media_ssd",
    "media_unknown",
    "sort_used_pct",
    "sort_size",
    "sort_free",
    "sort_mount",
    "expl_destructive",
    "expl_mount",
    "expl_unmount",
    "expl_check",
    "expl_label",
    "perm_disabled_why",
];

/// Normalise a locale tag to a catalog locale: the first
/// two ASCII letters, lowercased (`fr-FR` -> `fr`);
/// anything unknown falls back to English. Never panics
/// on multibyte input.
pub fn normalize_locale(locale: &str) -> &'static str {
    let prefix: String = locale
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_lowercase();
    match prefix.as_str() {
        "fr" => "fr",
        "de" => "de",
        "es" => "es",
        _ => "en",
    }
}

/// Next locale in the GUI cycle (en -> fr -> de -> es -> en).
pub fn next_locale(locale: &str) -> &'static str {
    match normalize_locale(locale) {
        "en" => "fr",
        "fr" => "de",
        "de" => "es",
        _ => "en",
    }
}

/// Chrome label for `key` in `locale`. Unknown keys return
/// empty (callers only pass [`LABEL_KEYS`]); unknown locales
/// fall back to English. Templates carry `{name}` slots
/// filled by [`label_filled`]; data values (device names,
/// labels, mount points) are never translated.
pub fn label(locale: &str, key: &str) -> &'static str {
    match (normalize_locale(locale), key) {
        ("fr", "title") => "Gestion des disques",
        ("fr", "window_title") => "Gestion des disques Crabby",
        ("fr", "disks") => "Disques",
        ("fr", "free") => "libre",
        ("fr", "refresh") => "Actualiser",
        ("fr", "subtitle") => "{disks} disques  ·  {parts} partitions  ·  {vols} volumes montés  ·  {cap} de capacité totale",
        ("fr", "total_capacity") => "CAPACITÉ TOTALE",
        ("fr", "across_disks") => "sur {n} disques",
        ("fr", "mounted_volumes") => "VOLUMES MONTÉS",
        ("fr", "root_free") => "racine : {free} libres sur {total} ({pct} % utilisés)",
        ("fr", "root_unavailable") => "utilisation du volume racine indisponible",
        ("fr", "unallocated") => "{size} non alloués sur les disques partitionnés",
        ("fr", "disk_io_health") => "E/S DISQUE  ·  SANTÉ DU LECTEUR",
        ("fr", "health_attention") => "lecture / écriture · santé à surveiller : {name} ({detail})",
        ("fr", "health_signals") => "lecture/écriture · signaux sur {n} disques, sans SMART",
        ("fr", "health_unknown_line") => "lecture / écriture · santé inconnue ; journaux SMART/NVMe non lus",
        ("fr", "no_disks") => "Aucun disque trouvé.",
        ("fr", "more_disks") => "+ {n} disques de plus (voir --once)",
        ("fr", "select_disk") => "Sélectionnez un disque pour voir ses partitions.",
        ("fr", "removable") => "Amovible",
        ("fr", "read_only") => "Lecture seule",
        ("fr", "system_disk") => "Disque système",
        ("fr", "health") => "Santé : {v}",
        ("fr", "health_unknown_short") => "Inconnue",
        ("fr", "health_signals_short") => "Signaux seulement",
        ("fr", "col_filesystem") => "Système de fichiers",
        ("fr", "col_size") => "Taille",
        ("fr", "col_used") => "Utilisé",
        ("fr", "col_free") => "Libre",
        ("fr", "col_mount") => "Point de montage",
        ("fr", "unknown") => "inconnu",
        ("fr", "not_mounted") => "non monté",
        ("fr", "more_partitions") => "+ {n} partitions de plus (voir --once)",
        ("fr", "sort_line") => "{used} utilisés sur {total} ({pct} %) · tri : {sort} (cliquer pour changer)",
        ("fr", "free_of") => "{free} libres sur {total} ({pct} %)",
        ("fr", "usage_unavailable") => "utilisation indisponible",
        ("fr", "more_volumes") => "+ {n} volumes de plus (voir --once)",
        ("fr", "no_volumes") => "Aucun volume monté signalé.",
        ("fr", "on_disk") => "sur",
        ("fr", "filesystem_unknown") => "système de fichiers inconnu",
        ("fr", "label_word") => "étiquette",
        ("fr", "mounted_at") => "monté sur {pts}",
        ("fr", "free_used") => "{free} libres ({pct} % utilisés)",
        ("fr", "no_disk_selected") => "Aucun disque sélectionné.",
        ("fr", "mount_btn") => "Monter...",
        ("fr", "unmount_btn") => "Démonter...",
        ("fr", "check_btn") => "Vérifier...",
        ("fr", "label_btn") => "Étiquette...",
        ("fr", "format_btn") => "Formater...",
        ("fr", "delete_btn") => "Supprimer la partition...",
        ("fr", "dangerous") => "DANGEREUX",
        ("fr", "risk") => "Risque",
        ("fr", "permission") => "Autorisation",
        ("fr", "new_label") => "Nouvelle étiquette du système de fichiers :",
        ("fr", "type_exactly") => "Saisissez exactement {id} pour activer le bouton :",
        ("fr", "setlabel_note") => "Passe par UDisks2 SetLabel ; polkit décide. Les limites d'étiquette sont validées avant toute exécution.",
        ("fr", "disabled_note") => "L'exécution est désactivée dans cette version : la confirmation est refusée et journalisée, rien n'est effacé.",
        ("fr", "cancel") => "Annuler",
        ("fr", "disabled_suffix") => "(désactivé)",
        ("fr", "status_initial") => "Les actions destructrices sont désactivées dans cette version. Monter/démonter passe par udisksctl.",
        ("fr", "refreshed") => "Actualisé",
        ("fr", "select_first") => "Sélectionnez d'abord un disque ou une partition",
        ("fr", "cancelled") => "Annulé",
        ("fr", "does_not_apply") => "{action} ne s'applique pas à {target}",
        ("fr", "refused") => "{action} refusé : {why}",
        ("fr", "volumes_sorted") => "Volumes triés par {sort}",
        ("fr", "language") => "Langue",
        ("fr", "action_refresh") => "Actualiser",
        ("fr", "action_mount") => "Monter",
        ("fr", "action_unmount") => "Démonter",
        ("fr", "action_check_filesystem") => "Vérifier le système de fichiers",
        ("fr", "action_change_label") => "Changer l'étiquette",
        ("fr", "action_format") => "Formater",
        ("fr", "action_create_partition") => "Créer une partition",
        ("fr", "action_delete_partition") => "Supprimer la partition",
        ("fr", "action_resize_partition") => "Redimensionner la partition",
        ("fr", "risk_readonly") => "Lecture seule",
        ("fr", "risk_safe") => "Sûr",
        ("fr", "risk_caution") => "Prudence",
        ("fr", "risk_destructive") => "DANGEREUX - détruit les données",
        ("fr", "perm_allowed") => "Autorisé",
        ("fr", "perm_confirm") => "Confirmation requise",
        ("fr", "perm_denied") => "Refusé : {why}",
        ("fr", "perm_notimpl") => "Non implémenté : {why}",
        ("fr", "kind_physical") => "Disque physique",
        ("fr", "kind_virtual") => "Disque virtuel",
        ("fr", "kind_pmem") => "Mémoire persistante",
        ("fr", "kind_loop") => "Périphérique loop",
        ("fr", "kind_unknown") => "Disque",
        ("fr", "media_hdd") => "HDD (rotatif)",
        ("fr", "media_unknown") => "Type de support inconnu",
        ("fr", "sort_used_pct") => "% utilisés",
        ("fr", "sort_size") => "Taille",
        ("fr", "sort_free") => "Libre",
        ("fr", "sort_mount") => "Montage",
        ("de", "title") => "Datenträgerverwaltung",
        ("de", "window_title") => "Crabby Datenträgerverwaltung",
        ("de", "disks") => "Datenträger",
        ("de", "free") => "frei",
        ("de", "refresh") => "Aktualisieren",
        ("de", "subtitle") => "{disks} Datenträger  ·  {parts} Partitionen  ·  {vols} eingehängte Volumes  ·  {cap} Gesamtkapazität",
        ("de", "total_capacity") => "GESAMTKAPAZITÄT",
        ("de", "across_disks") => "auf {n} Datenträgern",
        ("de", "mounted_volumes") => "EINGEHÄNGTE VOLUMES",
        ("de", "root_free") => "Root: {free} frei von {total} ({pct} % belegt)",
        ("de", "root_unavailable") => "Belegung des Root-Volumes nicht verfügbar",
        ("de", "partitions") => "PARTITIONEN",
        ("de", "unallocated") => "{size} nicht zugeordnet auf partitionierten Datenträgern",
        ("de", "disk_io_health") => "DATENTRÄGER-E/A  ·  LAUFWERKSZUSTAND",
        ("de", "health_attention") => "Lesen / Schreiben · Zustand beachten: {name} ({detail})",
        ("de", "health_signals") => "Lesen/Schreiben · Signale auf {n} Datenträgern, kein SMART",
        ("de", "health_unknown_line") => "Lesen / Schreiben · Zustand unbekannt; SMART/NVMe-Protokolle nicht gelesen",
        ("de", "no_disks") => "Keine Datenträger gefunden.",
        ("de", "partition_count") => "{n} Partitionen",
        ("de", "partition_one") => "1 Partition",
        ("de", "more_disks") => "+ {n} weitere Datenträger (siehe --once)",
        ("de", "select_disk") => "Wählen Sie einen Datenträger, um seine Partitionen zu sehen.",
        ("de", "removable") => "Wechselmedium",
        ("de", "read_only") => "Schreibgeschützt",
        ("de", "system_disk") => "Systemdatenträger",
        ("de", "health") => "Zustand: {v}",
        ("de", "health_unknown_short") => "Unbekannt",
        ("de", "health_attention_short") => "Beachten",
        ("de", "health_signals_short") => "Nur Signale",
        ("de", "col_filesystem") => "Dateisystem",
        ("de", "col_size") => "Größe",
        ("de", "col_used") => "Belegt",
        ("de", "col_free") => "Frei",
        ("de", "col_mount") => "Einhängepunkt",
        ("de", "unknown") => "unbekannt",
        ("de", "not_mounted") => "nicht eingehängt",
        ("de", "more_partitions") => "+ {n} weitere Partitionen (siehe --once)",
        ("de", "sort_line") => "{used} belegt von {total} ({pct} %) · Sortierung: {sort} (Klick zum Ändern)",
        ("de", "free_of") => "{free} frei von {total} ({pct} %)",
        ("de", "usage_unavailable") => "Belegung nicht verfügbar",
        ("de", "more_volumes") => "+ {n} weitere Volumes (siehe --once)",
        ("de", "no_volumes") => "Keine eingehängten Volumes gemeldet.",
        ("de", "on_disk") => "auf",
        ("de", "filesystem_unknown") => "Dateisystem unbekannt",
        ("de", "label_word") => "Bezeichnung",
        ("de", "mounted_at") => "eingehängt unter {pts}",
        ("de", "free_used") => "{free} frei ({pct} % belegt)",
        ("de", "no_disk_selected") => "Kein Datenträger ausgewählt.",
        ("de", "mount_btn") => "Einhängen...",
        ("de", "unmount_btn") => "Aushängen...",
        ("de", "check_btn") => "Prüfen...",
        ("de", "label_btn") => "Bezeichnung...",
        ("de", "format_btn") => "Formatieren...",
        ("de", "delete_btn") => "Partition löschen...",
        ("de", "dangerous") => "GEFÄHRLICH",
        ("de", "risk") => "Risiko",
        ("de", "permission") => "Berechtigung",
        ("de", "new_label") => "Neue Dateisystem-Bezeichnung:",
        ("de", "type_exactly") => "Geben Sie genau {id} ein, um die Schaltfläche zu aktivieren:",
        ("de", "setlabel_note") => "Läuft über UDisks2 SetLabel; polkit entscheidet. Bezeichnungsgrenzen werden vor jeder Ausführung geprüft.",
        ("de", "disabled_note") => "Die Ausführung ist in dieser Version deaktiviert: Bestätigen wird abgelehnt und protokolliert, nichts wird gelöscht.",
        ("de", "cancel") => "Abbrechen",
        ("de", "disabled_suffix") => "(deaktiviert)",
        ("de", "status_initial") => "Zerstörerische Aktionen sind in dieser Version deaktiviert. Ein-/Aushängen nutzt udisksctl.",
        ("de", "refreshed") => "Aktualisiert",
        ("de", "select_first") => "Wählen Sie zuerst einen Datenträger oder eine Partition",
        ("de", "cancelled") => "Abgebrochen",
        ("de", "does_not_apply") => "{action} gilt nicht für {target}",
        ("de", "refused") => "{action} abgelehnt: {why}",
        ("de", "volumes_sorted") => "Volumes sortiert nach {sort}",
        ("de", "language") => "Sprache",
        ("de", "action_refresh") => "Aktualisieren",
        ("de", "action_mount") => "Einhängen",
        ("de", "action_unmount") => "Aushängen",
        ("de", "action_check_filesystem") => "Dateisystem prüfen",
        ("de", "action_change_label") => "Bezeichnung ändern",
        ("de", "action_format") => "Formatieren",
        ("de", "action_create_partition") => "Partition erstellen",
        ("de", "action_delete_partition") => "Partition löschen",
        ("de", "action_resize_partition") => "Partition vergrößern/verkleinern",
        ("de", "risk_readonly") => "Schreibgeschützt",
        ("de", "risk_safe") => "Sicher",
        ("de", "risk_caution") => "Vorsicht",
        ("de", "risk_destructive") => "GEFÄHRLICH - zerstört Daten",
        ("de", "perm_allowed") => "Erlaubt",
        ("de", "perm_confirm") => "Bestätigung erforderlich",
        ("de", "perm_denied") => "Abgelehnt: {why}",
        ("de", "perm_notimpl") => "Nicht implementiert: {why}",
        ("de", "kind_physical") => "Physischer Datenträger",
        ("de", "kind_virtual") => "Virtueller Datenträger",
        ("de", "kind_pmem") => "Persistenter Speicher",
        ("de", "kind_devmapper") => "Device-Mapper",
        ("de", "kind_loop") => "Loop-Gerät",
        ("de", "kind_unknown") => "Datenträger",
        ("de", "media_hdd") => "HDD (rotierend)",
        ("de", "media_ssd") => "SSD / Flash",
        ("de", "media_unknown") => "Medientyp unbekannt",
        ("de", "sort_used_pct") => "Belegt %",
        ("de", "sort_size") => "Größe",
        ("de", "sort_free") => "Frei",
        ("de", "sort_mount") => "Einhängepunkt",
        ("es", "title") => "Administración de discos",
        ("es", "window_title") => "Administración de discos Crabby",
        ("es", "disks") => "Discos",
        ("es", "volumes") => "Volúmenes",
        ("es", "free") => "libre",
        ("es", "refresh") => "Actualizar",
        ("es", "subtitle") => "{disks} discos  ·  {parts} particiones  ·  {vols} volúmenes montados  ·  {cap} de capacidad total",
        ("es", "total_capacity") => "CAPACIDAD TOTAL",
        ("es", "across_disks") => "en {n} discos",
        ("es", "mounted_volumes") => "VOLÚMENES MONTADOS",
        ("es", "root_free") => "raíz: {free} libres de {total} ({pct}% usado)",
        ("es", "root_unavailable") => "uso del volumen raíz no disponible",
        ("es", "partitions") => "PARTICIONES",
        ("es", "unallocated") => "{size} sin asignar en discos particionados",
        ("es", "disk_io_health") => "E/S DE DISCO  ·  SALUD DE LA UNIDAD",
        ("es", "health_attention") => "lectura / escritura · atención de salud: {name} ({detail})",
        ("es", "health_signals") => "lectura/escritura · señales en {n} discos, sin SMART",
        ("es", "health_unknown_line") => "lectura / escritura · salud desconocida; registros SMART/NVMe no leídos",
        ("es", "no_disks") => "No se encontraron discos.",
        ("es", "partition_count") => "{n} particiones",
        ("es", "partition_one") => "1 partición",
        ("es", "more_disks") => "+ {n} discos más (ver --once)",
        ("es", "select_disk") => "Seleccione un disco para ver sus particiones.",
        ("es", "removable") => "Extraíble",
        ("es", "read_only") => "Solo lectura",
        ("es", "system_disk") => "Disco del sistema",
        ("es", "health") => "Salud: {v}",
        ("es", "health_unknown_short") => "Desconocida",
        ("es", "health_attention_short") => "Atención",
        ("es", "health_signals_short") => "Solo señales",
        ("es", "col_partition") => "Partición",
        ("es", "col_filesystem") => "Sistema de archivos",
        ("es", "col_size") => "Tamaño",
        ("es", "col_used") => "Usado",
        ("es", "col_free") => "Libre",
        ("es", "col_mount") => "Punto de montaje",
        ("es", "unknown") => "desconocido",
        ("es", "not_mounted") => "no montado",
        ("es", "more_partitions") => "+ {n} particiones más (ver --once)",
        ("es", "sort_line") => "{used} usados de {total} ({pct}%) · orden: {sort} (clic para cambiar)",
        ("es", "free_of") => "{free} libres de {total} ({pct}%)",
        ("es", "usage_unavailable") => "uso no disponible",
        ("es", "more_volumes") => "+ {n} volúmenes más (ver --once)",
        ("es", "no_volumes") => "No se informaron volúmenes montados.",
        ("es", "on_disk") => "en",
        ("es", "filesystem_unknown") => "sistema de archivos desconocido",
        ("es", "label_word") => "etiqueta",
        ("es", "mounted_at") => "montado en {pts}",
        ("es", "free_used") => "{free} libres ({pct}% usado)",
        ("es", "no_disk_selected") => "Ningún disco seleccionado.",
        ("es", "mount_btn") => "Montar...",
        ("es", "unmount_btn") => "Desmontar...",
        ("es", "check_btn") => "Comprobar...",
        ("es", "label_btn") => "Etiqueta...",
        ("es", "format_btn") => "Formatear...",
        ("es", "delete_btn") => "Eliminar partición...",
        ("es", "dangerous") => "PELIGROSO",
        ("es", "risk") => "Riesgo",
        ("es", "permission") => "Permiso",
        ("es", "new_label") => "Nueva etiqueta del sistema de archivos:",
        ("es", "type_exactly") => "Escriba exactamente {id} para activar el botón:",
        ("es", "setlabel_note") => "Se ejecuta mediante UDisks2 SetLabel; polkit decide. Los límites de etiqueta se validan antes de ejecutar nada.",
        ("es", "disabled_note") => "La ejecución está deshabilitada en esta versión: confirmar se rechaza y se audita, no se borra nada.",
        ("es", "cancel") => "Cancelar",
        ("es", "disabled_suffix") => "(deshabilitado)",
        ("es", "status_initial") => "Las acciones destructivas están deshabilitadas en esta versión. Montar/desmontar usa udisksctl.",
        ("es", "refreshed") => "Actualizado",
        ("es", "select_first") => "Seleccione primero un disco o una partición",
        ("es", "cancelled") => "Cancelado",
        ("es", "does_not_apply") => "{action} no se aplica a {target}",
        ("es", "refused") => "{action} rechazado: {why}",
        ("es", "volumes_sorted") => "Volúmenes ordenados por {sort}",
        ("es", "language") => "Idioma",
        ("es", "action_refresh") => "Actualizar",
        ("es", "action_mount") => "Montar",
        ("es", "action_unmount") => "Desmontar",
        ("es", "action_check_filesystem") => "Comprobar sistema de archivos",
        ("es", "action_change_label") => "Cambiar etiqueta",
        ("es", "action_format") => "Formatear",
        ("es", "action_create_partition") => "Crear partición",
        ("es", "action_delete_partition") => "Eliminar partición",
        ("es", "action_resize_partition") => "Redimensionar partición",
        ("es", "risk_readonly") => "Solo lectura",
        ("es", "risk_safe") => "Seguro",
        ("es", "risk_caution") => "Precaución",
        ("es", "risk_destructive") => "PELIGROSO - destruye datos",
        ("es", "perm_allowed") => "Permitido",
        ("es", "perm_confirm") => "Requiere confirmación",
        ("es", "perm_denied") => "Denegado: {why}",
        ("es", "perm_notimpl") => "No implementado: {why}",
        ("es", "kind_physical") => "Disco físico",
        ("es", "kind_virtual") => "Disco virtual",
        ("es", "kind_pmem") => "Memoria persistente",
        ("es", "kind_loop") => "Dispositivo loop",
        ("es", "kind_unknown") => "Disco",
        ("es", "media_hdd") => "HDD (rotacional)",
        ("es", "media_unknown") => "Tipo de medio desconocido",
        ("es", "sort_used_pct") => "% usado",
        ("es", "sort_size") => "Tamaño",
        ("es", "sort_free") => "Libre",
        ("es", "sort_mount") => "Montaje",
        ("fr", "expl_destructive") => "{action} {target} détruirait définitivement les données. L'action est protégée par une confirmation saisie et n'est pas exécutée par cette version.",
        ("fr", "expl_mount") => "Monter {target} via udisksctl (polkit décide, point de montage choisi par udisks).",
        ("fr", "expl_unmount") => "Démonter {target} via udisksctl (polkit décide). Les fichiers ouverts le bloqueront.",
        ("fr", "expl_check") => "Vérification de cohérence en lecture seule de {target} via UDisks2 Check (polkit décide). La réparation n'est jamais lancée automatiquement.",
        ("fr", "expl_label") => "Renommer l'étiquette du système de fichiers de {target} via UDisks2 SetLabel (polkit décide).",
        ("fr", "perm_disabled_why") => "les actions destructrices sont désactivées par défaut dans la gestion des disques Crabby",
        ("de", "expl_destructive") => "{action} {target} würde Daten endgültig zerstören. Die Aktion ist durch eine eingegebene Bestätigung gesichert und wird von dieser Version nicht ausgeführt.",
        ("de", "expl_mount") => "{target} über udisksctl einhängen (polkit entscheidet, Einhängepunkt von udisks gewählt).",
        ("de", "expl_unmount") => "{target} über udisksctl aushängen (polkit entscheidet). Offene Dateien blockieren dies.",
        ("de", "expl_check") => "Schreibgeschützte Konsistenzprüfung von {target} über UDisks2 Check (polkit entscheidet). Reparatur läuft nie automatisch.",
        ("de", "expl_label") => "Dateisystem-Bezeichnung von {target} über UDisks2 SetLabel umbenennen (polkit entscheidet).",
        ("de", "perm_disabled_why") => "zerstörerische Aktionen sind in der Crabby Datenträgerverwaltung standardmäßig deaktiviert",
        ("es", "expl_destructive") => "{action} {target} destruiría datos permanentemente. Está protegido por una confirmación escrita y esta versión no lo ejecuta.",
        ("es", "expl_mount") => "Montar {target} mediante udisksctl (polkit decide, punto de montaje elegido por udisks).",
        ("es", "expl_unmount") => "Desmontar {target} mediante udisksctl (polkit decide). Los archivos abiertos lo bloquearán.",
        ("es", "expl_check") => "Comprobación de coherencia de solo lectura de {target} mediante UDisks2 Check (polkit decide). La reparación nunca se ejecuta automáticamente.",
        ("es", "expl_label") => "Renombrar la etiqueta del sistema de archivos de {target} mediante UDisks2 SetLabel (polkit decide).",
        ("es", "perm_disabled_why") => "las acciones destructivas están deshabilitadas por defecto en la administración de discos Crabby",
        (_, "title") => "Disk Management",
        (_, "window_title") => "Crabby Disk Management",
        (_, "disks") => "Disks",
        (_, "volumes") => "Volumes",
        (_, "free") => "free",
        (_, "refresh") => "Refresh",
        (_, "subtitle") => "{disks} disks  ·  {parts} partitions  ·  {vols} mounted volumes  ·  {cap} total capacity",
        (_, "total_capacity") => "TOTAL CAPACITY",
        (_, "across_disks") => "across {n} disks",
        (_, "mounted_volumes") => "MOUNTED VOLUMES",
        (_, "root_free") => "root: {free} free of {total} ({pct}% used)",
        (_, "root_unavailable") => "root volume usage unavailable",
        (_, "partitions") => "PARTITIONS",
        (_, "unallocated") => "{size} unallocated on partitioned disks",
        (_, "disk_io_health") => "DISK I/O  ·  DRIVE HEALTH",
        (_, "health_attention") => "read / write · health attention: {name} ({detail})",
        (_, "health_signals") => "read/write · signals on {n} disks, no SMART",
        (_, "health_unknown_line") => "read / write · health unknown; SMART/NVMe logs not read",
        (_, "no_disks") => "No disks found.",
        (_, "partition_count") => "{n} partitions",
        (_, "partition_one") => "1 partition",
        (_, "more_disks") => "+ {n} more disks (see --once)",
        (_, "select_disk") => "Select a disk to see its partitions.",
        (_, "removable") => "Removable",
        (_, "read_only") => "Read-only",
        (_, "system_disk") => "System disk",
        (_, "health") => "Health: {v}",
        (_, "health_unknown_short") => "Unknown",
        (_, "health_attention_short") => "Attention",
        (_, "health_signals_short") => "Signals only",
        (_, "col_partition") => "Partition",
        (_, "col_filesystem") => "Filesystem",
        (_, "col_size") => "Size",
        (_, "col_used") => "Used",
        (_, "col_free") => "Free",
        (_, "col_mount") => "Mount point",
        (_, "unknown") => "unknown",
        (_, "not_mounted") => "not mounted",
        (_, "more_partitions") => "+ {n} more partitions (see --once)",
        (_, "sort_line") => "{used} used of {total} ({pct}%) · sort: {sort} (click to change)",
        (_, "free_of") => "{free} free of {total} ({pct}%)",
        (_, "usage_unavailable") => "usage unavailable",
        (_, "more_volumes") => "+ {n} more volumes (see --once)",
        (_, "no_volumes") => "No mounted volumes reported.",
        (_, "on_disk") => "on",
        (_, "filesystem_unknown") => "filesystem unknown",
        (_, "label_word") => "label",
        (_, "mounted_at") => "mounted at {pts}",
        (_, "free_used") => "{free} free ({pct}% used)",
        (_, "no_disk_selected") => "No disk selected.",
        (_, "mount_btn") => "Mount...",
        (_, "unmount_btn") => "Unmount...",
        (_, "check_btn") => "Check...",
        (_, "label_btn") => "Label...",
        (_, "format_btn") => "Format...",
        (_, "delete_btn") => "Delete partition...",
        (_, "dangerous") => "DANGEROUS",
        (_, "risk") => "Risk",
        (_, "permission") => "Permission",
        (_, "new_label") => "New filesystem label:",
        (_, "type_exactly") => "Type {id} exactly to enable the button:",
        (_, "setlabel_note") => "Runs via UDisks2 SetLabel; polkit decides. Label limits are validated before anything runs.",
        (_, "disabled_note") => "Execution is disabled in this build: confirming is refused and audited, nothing is erased.",
        (_, "cancel") => "Cancel",
        (_, "disabled_suffix") => "(disabled)",
        (_, "status_initial") => "Destructive actions are disabled in this build. Mount/unmount use udisksctl.",
        (_, "refreshed") => "Refreshed",
        (_, "select_first") => "Select a disk or partition first",
        (_, "cancelled") => "Cancelled",
        (_, "does_not_apply") => "{action} does not apply to {target}",
        (_, "refused") => "{action} refused: {why}",
        (_, "volumes_sorted") => "Volumes sorted by {sort}",
        (_, "language") => "Language",
        (_, "action_refresh") => "Refresh",
        (_, "action_mount") => "Mount",
        (_, "action_unmount") => "Unmount",
        (_, "action_check_filesystem") => "Check filesystem",
        (_, "action_change_label") => "Change label",
        (_, "action_format") => "Format",
        (_, "action_create_partition") => "Create partition",
        (_, "action_delete_partition") => "Delete partition",
        (_, "action_resize_partition") => "Resize partition",
        (_, "risk_readonly") => "Read-only",
        (_, "risk_safe") => "Safe",
        (_, "risk_caution") => "Caution",
        (_, "risk_destructive") => "DANGEROUS - destroys data",
        (_, "perm_allowed") => "Allowed",
        (_, "perm_confirm") => "Requires confirmation",
        (_, "perm_denied") => "Denied: {why}",
        (_, "perm_notimpl") => "Not implemented: {why}",
        (_, "kind_physical") => "Physical disk",
        (_, "kind_virtual") => "Virtual disk",
        (_, "kind_pmem") => "Persistent memory",
        (_, "kind_devmapper") => "Device mapper",
        (_, "kind_loop") => "Loop device",
        (_, "kind_unknown") => "Disk",
        (_, "media_hdd") => "HDD (rotational)",
        (_, "media_ssd") => "SSD / flash",
        (_, "media_unknown") => "Media type unknown",
        (_, "sort_used_pct") => "Used %",
        (_, "sort_size") => "Size",
        (_, "sort_free") => "Free",
        (_, "sort_mount") => "Mount",
        (_, "expl_destructive") => "{action} {target} would permanently destroy data. It is gated behind a typed confirmation and is not executed by this build.",
        (_, "expl_mount") => "Mount {target} via udisksctl (polkit decides, mount point chosen by udisks).",
        (_, "expl_unmount") => "Unmount {target} via udisksctl (polkit decides). Open files will block it.",
        (_, "expl_check") => "Read-only filesystem consistency check of {target} via UDisks2 Check (polkit decides). Repair is never run automatically.",
        (_, "expl_label") => "Rename the filesystem label of {target} via UDisks2 SetLabel (polkit decides).",
        (_, "perm_disabled_why") => "destructive actions are disabled by default in Crabby Disk Management",
        _ => "",
    }
}

/// [`label`] with `{name}` slots replaced by `args`. A slot
/// with no matching arg is left visible (a catalog bug the
/// completeness test catches), never silently dropped; arg
/// values are inserted verbatim, so a device named
/// `{free}` cannot be re-expanded.
pub fn label_filled(locale: &str, key: &str, args: &[(&str, &str)]) -> String {
    let template = label(locale, key);
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(close_rel) = rest[open..].find('}') else {
            break;
        };
        let name = &rest[open + 1..open + close_rel];
        match args.iter().find(|(n, _)| *n == name) {
            Some((_, value)) => {
                out.push_str(&rest[..open]);
                out.push_str(value);
                rest = &rest[open + close_rel + 1..];
            }
            None => {
                out.push_str(&rest[..=open]);
                rest = &rest[open + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(crate) fn gpt_image() -> Vec<u8> {
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let h = 512;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        img[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
        img[h + 48..h + 56].copy_from_slice(&100000u64.to_le_bytes());
        img[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        // EFI System GUID bytes (little-endian fields)
        let esp = [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b,
        ];
        let e = 1024;
        img[e..e + 16].copy_from_slice(&esp);
        img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&4095u64.to_le_bytes());
        for (i, u) in "E\u{202e}S\u{7}P".encode_utf16().enumerate() {
            img[e + 56 + i * 2..e + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let ecrc = crc32(&img[1024..1024 + 128 * 128]);
        img[h + 88..h + 92].copy_from_slice(&ecrc.to_le_bytes());
        let mut hdr = img[h..h + 92].to_vec();
        hdr[16..20].copy_from_slice(&[0; 4]);
        let hcrc = crc32(&hdr);
        img[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());
        img
    }
    #[test]
    fn gpt_parse_crc_and_names() {
        let t = parse_partition_table(&gpt_image(), 512).unwrap();
        assert_eq!(t.kind, "GPT");
        assert_eq!(t.header_crc_ok, Some(true));
        assert_eq!(t.entries_crc_ok, Some(true));
        assert_eq!(t.partitions.len(), 1);
        assert_eq!(t.partitions[0].type_name, "EFI System");
        assert_eq!(t.partitions[0].name, "ESP");
        assert_eq!(t.partitions[0].sectors(), 2048);
    }
    #[test]
    fn gpt_corrupt_crc_detected() {
        let mut img = gpt_image();
        img[1024 + 60] ^= 0xff;
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.entries_crc_ok, Some(false));
    }
    #[test]
    fn mbr_parse() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446] = 0x80;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&100000u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.kind, "MBR");
        assert!(t.partitions[0].bootable);
        assert_eq!(t.partitions[0].type_name, "Linux");
        assert!(parse_partition_table(&[0u8; 512], 512).is_none());
    }
    #[test]
    fn fstab_parse() {
        let e = parse_fstab("# c\nUUID=abc / ext4 defaults 0 1\n/dev/sda2 none swap sw 0 0\nLABEL=My\\040Disk /mnt/my\\040disk vfat ro,nofail 0 2\nbad line\n");
        assert_eq!(e.len(), 3);
        assert_eq!(e[2].mount_point, "/mnt/my disk");
        assert!(e[2].nofail() && e[2].read_only());
        assert!(e[1].is_swap());
    }
    #[test]
    fn hostile_gpt_shapes_do_not_panic_or_allocate() {
        // Huge entry count/size, overflowing LBA math, bad header size.
        let mut img = gpt_image();
        img[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        img[512 + 80..512 + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        img[512 + 84..512 + 88].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(t.partitions.is_empty());
        assert_eq!(t.entries_crc_ok, None);
        assert!(t.warnings.iter().any(|w| w.contains("shape refused")));
        let mut img = gpt_image();
        img[512 + 12..512 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.header_crc_ok, Some(false));
        // Invalid range + overlap flagged; sectors() saturates.
        let mut img = gpt_image();
        img[1024 + 32..1024 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(t.warnings.iter().any(|w| w.contains("invalid range")));
        assert_eq!(t.partitions[0].sectors(), 0);
        assert!(parse_partition_table(&gpt_image(), 1000).is_none());
        assert!(parse_partition_table(&[0u8; 100], 512).is_none());
    }
    #[test]
    fn mbr_zero_count_and_overlap_flagged() {
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&100u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0u32.to_le_bytes());
        img[462 + 4] = 0x83;
        img[462 + 8..462 + 12].copy_from_slice(&200u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&100u32.to_le_bytes());
        img[478 + 4] = 0x07;
        img[478 + 8..478 + 12].copy_from_slice(&250u32.to_le_bytes());
        img[478 + 12..478 + 16].copy_from_slice(&100u32.to_le_bytes());
        let t = parse_partition_table(&img, 512).unwrap();
        assert_eq!(t.partitions.len(), 2);
        assert!(t.warnings.iter().any(|w| w.contains("zero start/count")));
        assert!(t.warnings.iter().any(|w| w.contains("overlap")));
    }
    #[test]
    fn prefs_and_i18n() {
        let p = DiskPrefs::parse(
            "theme=dark\nlocale=fr\nselected_disk=nvme0n1\nshow_pseudo=true\njunk=1\n",
        );
        assert_eq!(DiskPrefs::parse(&p.serialize()), p);
        assert_eq!(label("fr-FR", "title"), "Gestion des disques");
        assert_eq!(label("xx", "disks"), "Disks");
        assert_eq!(label("\u{20ac}\u{20ac}", "disks"), "Disks"); // no char-boundary panic
        let bad = DiskPrefs::parse("locale=fr\nselected_disk=evil\ntheme=dark\n");
        assert_eq!(bad.locale, "fr");
        let inj = DiskPrefs {
            locale: "fr\ntheme=light".into(),
            ..Default::default()
        };
        assert_eq!(DiskPrefs::parse(&inj.serialize()).theme, "glass");
    }
}

#[cfg(test)]
mod chunk3_probe_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn probe_refuses_fifo_without_blocking_and_sanitizes_gpt_name() {
        let dir = std::env::temp_dir().join(format!("crabby-diskmgr-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(probe_partition_table(fifo.to_str().unwrap()).is_err());
        }
        assert!(probe_partition_table(dir.to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_fstab_and_prefs_strict() {
        assert!(parse_fstab("UUID=x / ext4 rw,ro 0 1\n")
            .first()
            .is_some_and(|e| e.read_only()));
        assert!(parse_fstab("UUID=x / ext4 ro,rw 0 1\n")
            .first()
            .is_some_and(|e| !e.read_only()));
        assert!(parse_fstab("UUID=x / ext4 defaults junk 1\n").is_empty());
        assert!(parse_fstab("UUID=x / ext4 defaults 0 1 extra\n").is_empty());
        assert!(parse_fstab(r"UUID=x /mnt/\057etc ext4 defaults 0 1")
            .first()
            .is_some_and(|e| e.mount_point == r"/mnt/\057etc"));
        assert!(parse_fstab("UUID=x relative ext4 defaults 0 1\n").is_empty());
        // First wins: appended rows cannot flip prefs.
        let p = DiskPrefs::parse("theme=dark\ntheme=light\nshow_pseudo=true\nshow_pseudo=false\nselected_disk=sda\nselected_disk=sdb\n");
        assert_eq!(p.theme, "dark");
        assert!(p.show_pseudo);
        assert_eq!(p.selected_disk.as_deref(), Some("sda"));
        assert_eq!(DiskPrefs::parse("show_pseudo=yes\n").show_pseudo, false);
        assert!(DiskPrefs::parse("selected_disk=../evil\n")
            .selected_disk
            .is_none());
        assert!(DiskPrefs::parse("selected_disk=a\u{200b}b\n")
            .selected_disk
            .is_none());
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_fstab_strict() {
        // >64 options: trailing ro must not be silently truncated away.
        let opts = std::iter::repeat_n("defaults", 64)
            .chain(["ro"])
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_fstab(&format!("UUID=x / ext4 {opts} 0 1\n")).is_empty());
        // NBSP is not an fstab field separator.
        assert!(parse_fstab("UUID=x\u{a0}/ ext4 defaults 0 1\n").is_empty());
        // Format/control chars in fields, decoded newline in mount point.
        assert!(parse_fstab("UUID=x /mnt/\u{202e}evil ext4 defaults 0 1\n").is_empty());
        assert!(parse_fstab(r"UUID=x /mnt/a\012b ext4 defaults 0 1").is_empty());
        // Duplicate mount point: second must not shadow first.
        let e = parse_fstab("UUID=a /data ext4 defaults 0 2\nUUID=b /data xfs defaults 0 2\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].spec, "UUID=a");
    }
    #[test]
    fn proof55_gpt_header_identity_warnings() {
        // Fixture header has revision/my/alt/guids zeroed: must warn.
        let t = parse_partition_table(&super::tests::gpt_image(), 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("revision")),
            "{:?}",
            t.warnings
        );
        assert!(
            t.warnings.iter().any(|w| w.contains("disk GUID")),
            "{:?}",
            t.warnings
        );
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_ghost_entries_and_gpt_reserved_warn() {
        // MBR type-0 entry carrying data is not a clean empty slot.
        let mut img = vec![0u8; 512];
        img[510] = 0x55;
        img[511] = 0xaa;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        img[462 + 8] = 9; // second slot: type 0 but nonzero
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("empty") || w.contains("ghost")),
            "{:?}",
            t.warnings
        );
        // GPT: reserved header bytes + type-zero entry with data.
        let mut img = super::tests::gpt_image();
        img[512 + 20] = 1;
        img[1024 + 128 + 32] = 7; // second entry: type GUID zero, first_lba junk
        let t = parse_partition_table(&img, 512).unwrap();
        assert!(
            t.warnings.iter().any(|w| w.contains("reserved")),
            "{:?}",
            t.warnings
        );
        assert!(
            t.warnings
                .iter()
                .any(|w| w.contains("empty") || w.contains("ghost")),
            "{:?}",
            t.warnings
        );
        assert_eq!(t.partitions.len(), 1);
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_disk_prefs_no_trim_repair() {
        assert_eq!(
            DiskPrefs::parse("theme=dark\nlocale=fr\nselected_disk=sda\nshow_pseudo=true\n").theme,
            "dark"
        );
        for bad in [
            " theme=dark\n",
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            "theme=dark\r\n",
            "\u{feff}theme=dark\n",
            "theme=dark\u{200b}\n",
            "\u{00a0}theme=dark\n",
        ] {
            assert_eq!(DiskPrefs::parse(bad), DiskPrefs::default(), "{bad:?}");
        }
        assert_eq!(DiskPrefs::parse("show_pseudo= true\n").show_pseudo, false);
        assert!(DiskPrefs::parse("selected_disk= sda\n")
            .selected_disk
            .is_none());
    }

    #[test]
    fn label_catalog_complete_in_every_locale() {
        fn slots(t: &str) -> Vec<&str> {
            let mut v = Vec::new();
            let mut rest = t;
            while let Some(o) = rest.find('{') {
                let Some(c) = rest[o..].find('}') else { break };
                v.push(&rest[o + 1..o + c]);
                rest = &rest[o + c + 1..];
            }
            v.sort_unstable();
            v
        }
        assert!(LABEL_KEYS.len() >= 100, "chrome catalog shrank");
        for key in LABEL_KEYS {
            let en = label("en", key);
            assert!(!en.is_empty(), "missing en label for {key}");
            for loc in LOCALES {
                let v = label(loc, key);
                assert!(!v.is_empty(), "missing {loc} label for {key}");
                assert_eq!(slots(v), slots(en), "slot mismatch {loc}/{key}");
                assert!(
                    !v.chars().any(|c| c.is_control()),
                    "control char in {loc}/{key}"
                );
            }
        }
        // Unknown key/locale behaviour is defined, never a panic.
        assert_eq!(label("fr", "no_such_key"), "");
        assert_eq!(label("xx", "disks"), "Disks");
        assert_eq!(label("", "disks"), "Disks");
        assert_eq!(normalize_locale("fr-FR"), "fr");
        assert_eq!(normalize_locale("DE"), "de");
        assert_eq!(normalize_locale("\u{20ac}\u{20ac}"), "en");
        // Cycle visits every locale and returns.
        let mut loc = "en";
        for want in ["fr", "de", "es", "en"] {
            loc = next_locale(loc);
            assert_eq!(loc, want);
        }
        assert_eq!(next_locale("garbage"), "fr");
    }
    #[test]
    fn label_filled_inserts_data_verbatim() {
        // A hostile device name that looks like a slot is data,
        // never re-expanded; a missing arg stays visible.
        assert_eq!(
            label_filled("en", "type_exactly", &[("id", "{id}")]),
            "Type {id} exactly to enable the button:"
        );
        assert_eq!(
            label_filled("de", "more_disks", &[("n", "3")]),
            "+ 3 weitere Datenträger (siehe --once)"
        );
        assert!(label_filled("fr", "more_disks", &[]).contains("{n}"));
        assert_eq!(label_filled("fr", "cancel", &[]), "Annuler");
    }
}
