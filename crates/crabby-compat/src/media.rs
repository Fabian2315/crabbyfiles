//! Install-media (ISO image) inspection.
//!
//! Real parts: [`inspect_iso`] opens a user-supplied `.iso` file
//! read-only and parses the ISO9660 volume descriptor set (primary
//! volume descriptor at sector 16, supplementary/Joliet and El
//! Torito boot-record descriptors after it), then walks the root
//! directory records with hard bounds. It reports the volume
//! label, the declared volume size versus the actual file size
//! (a truncated download is named as such), whether the image
//! carries an El Torito boot record, and the top-level entries —
//! including the `setup.exe` / `sources` / `bootmgr` / `efi`
//! markers that identify Windows install media.
//!
//! Honest limits: nothing is downloaded, mounted, extracted, or
//! executed, and no licensing or authenticity claim is made — a
//! structurally valid ISO can still be the wrong or a tampered
//! image. Only the root directory is listed (bounded), file
//! contents are never read, and Rock Ridge / UDF-only images
//! (no ISO9660 primary descriptor) are refused rather than
//! guessed at.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// ISO9660 logical sector size; volume descriptors start at
/// sector 16.
pub const ISO_SECTOR_BYTES: u64 = 2048;
const FIRST_DESCRIPTOR_SECTOR: u64 = 16;
/// Bound the descriptor scan: a real set is a handful of sectors.
const MAX_DESCRIPTOR_SECTORS: u64 = 32;
/// Bound the root-directory walk so a hostile image cannot make
/// inspection allocate or loop without limit.
const MAX_ROOT_DIR_BYTES: u64 = 1024 * 1024;
const MAX_ROOT_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsoEntry {
    /// Name as stored, with the `;1` version suffix and a
    /// trailing `.` stripped (`SETUP.EXE`, `SOURCES`).
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    /// Extent (logical block) the entry's data starts at.
    pub extent: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsoInspection {
    pub path: PathBuf,
    pub file_size_bytes: u64,
    /// Volume identifier from the primary descriptor, trimmed.
    pub volume_label: String,
    /// System identifier from the primary descriptor, trimmed
    /// (often empty or `WIN32` on Windows media).
    pub system_id: String,
    pub logical_block_bytes: u32,
    /// Declared volume size: volume space size × logical block.
    pub declared_size_bytes: u64,
    /// A supplementary volume descriptor (Joliet) is present.
    pub joliet: bool,
    /// An El Torito boot-record descriptor is present.
    pub bootable: bool,
    /// Bounded root-directory listing (`.`/`..` omitted).
    pub root_entries: Vec<IsoEntry>,
    /// Top-level markers identifying Windows install media,
    /// e.g. `setup.exe`, `sources`, `bootmgr`, `efi`.
    pub windows_markers: Vec<&'static str>,
    pub warnings: Vec<String>,
}

impl IsoInspection {
    /// True when the root listing carries the markers of Windows
    /// install media. This is a structural hint for choosing a
    /// VM install source, not an authenticity claim.
    pub fn looks_like_windows_install_media(&self) -> bool {
        self.windows_markers.contains(&"setup.exe") && self.windows_markers.contains(&"sources")
    }
}

fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Both-endian fields store little-endian first, then the same
/// value big-endian; a mismatch means a corrupt/hostile image.
fn both_u16(b: &[u8], what: &str) -> Result<u16, String> {
    let le = le_u16(&b[0..2]);
    let be = u16::from_be_bytes([b[2], b[3]]);
    if le != be {
        return Err(format!("{what} both-endian mismatch ({le} vs {be})"));
    }
    Ok(le)
}

fn both_u32(b: &[u8], what: &str) -> Result<u32, String> {
    let le = le_u32(&b[0..4]);
    let be = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    if le != be {
        return Err(format!("{what} both-endian mismatch ({le} vs {be})"));
    }
    Ok(le)
}

/// Descriptor text fields are space-padded ASCII; control bytes
/// are rendered as `?` so a hostile label cannot inject terminal
/// escapes into CLI output.
fn clean_text(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if c == 0 {
                ' ' // NUL padding in some writers; trimmed below
            } else if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_sector(file: &mut File, sector: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(sector * ISO_SECTOR_BYTES))
        .map_err(|e| format!("cannot seek to sector {sector}: {e}"))?;
    let mut buf = vec![0u8; ISO_SECTOR_BYTES as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("cannot read sector {sector} (truncated image?): {e}"))?;
    Ok(buf)
}

struct PrimaryDescriptor {
    volume_label: String,
    system_id: String,
    logical_block_bytes: u32,
    declared_size_bytes: u64,
    root_extent: u32,
    root_size_bytes: u32,
}

fn parse_primary(sector: &[u8]) -> Result<PrimaryDescriptor, String> {
    // Both-endian numeric fields (offsets per ISO9660 8.4).
    let volume_space = both_u32(&sector[80..88], "volume space size")?;
    let volume_set = both_u16(&sector[120..124], "volume set size")?;
    let sequence = both_u16(&sector[124..128], "volume sequence number")?;
    if volume_set == 0 || sequence == 0 || sequence > volume_set {
        return Err(format!(
            "volume sequence {sequence} of set size {volume_set} is impossible"
        ));
    }
    let logical_block = both_u16(&sector[128..132], "logical block size")? as u32;
    if logical_block == 0 || !logical_block.is_power_of_two() {
        return Err(format!(
            "logical block size {logical_block} is not a power of two"
        ));
    }
    // Root directory record at offset 156 (34 bytes).
    let root = &sector[156..190];
    if root[0] < 34 {
        return Err(format!(
            "root directory record length {} is below the 34-byte minimum",
            root[0]
        ));
    }
    let root_extent = both_u32(&root[2..10], "root directory extent")?;
    let root_size = both_u32(&root[10..18], "root directory size")?;
    if root[32] != 1 || root[33] != 0 {
        return Err("root directory record does not carry the '.' name".into());
    }
    if root[25] & 0x02 == 0 {
        return Err("root directory record is not flagged as a directory".into());
    }
    Ok(PrimaryDescriptor {
        volume_label: clean_text(&sector[40..72]),
        system_id: clean_text(&sector[8..40]),
        logical_block_bytes: logical_block,
        declared_size_bytes: volume_space as u64 * logical_block as u64,
        root_extent,
        root_size_bytes: root_size,
    })
}

/// Parse bounded root-directory records. Records never cross a
/// logical-block boundary; zero padding fills the rest of a block.
fn parse_root_entries(data: &[u8], block_bytes: usize) -> Result<Vec<IsoEntry>, String> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let rec_len = data[pos] as usize;
        if rec_len == 0 {
            // Padding to the next block boundary.
            let next = (pos / block_bytes + 1) * block_bytes;
            if next <= pos || next > data.len() {
                break;
            }
            pos = next;
            continue;
        }
        if rec_len < 34 {
            return Err(format!(
                "directory record at {pos} has length {rec_len}, below the 34-byte minimum"
            ));
        }
        if pos + rec_len > data.len() {
            return Err(format!(
                "directory record at {pos} overruns the root directory ({rec_len} bytes)"
            ));
        }
        if pos % block_bytes + rec_len > block_bytes {
            return Err(format!(
                "directory record at {pos} crosses a logical-block boundary"
            ));
        }
        let rec = &data[pos..pos + rec_len];
        // Both-endian extent/size and volume sequence: a
        // mismatch is a corrupt/hostile record, not a choice
        // of which half to believe.
        let extent = both_u32(&rec[2..10], "directory record extent")?;
        let size = both_u32(&rec[10..18], "directory record size")?;
        let _seq = both_u16(&rec[28..32], "directory record volume sequence")?;
        if rec[25] & !0x9e != 0 {
            return Err(format!(
                "directory record at {pos} carries reserved flag bits {:#04x}",
                rec[25]
            ));
        }
        let name_len = rec[32] as usize;
        if name_len == 0 || 33 + name_len > rec_len {
            return Err(format!(
                "directory record at {pos} name length {name_len} overruns its record"
            ));
        }
        let raw_name = &rec[33..33 + name_len];
        // "." and ".." are stored as single bytes 0x00 / 0x01.
        if raw_name != [0] && raw_name != [1] {
            let mut name = clean_text(raw_name);
            if let Some(stripped) = name.rsplit_once(';') {
                if stripped.1.chars().all(|c| c.is_ascii_digit()) && !stripped.1.is_empty() {
                    name = stripped.0.to_string();
                }
            }
            if let Some(stripped) = name.strip_suffix('.') {
                name = stripped.to_string();
            }
            if !name.is_empty() {
                if entries
                    .iter()
                    .any(|e: &IsoEntry| e.name.eq_ignore_ascii_case(&name))
                {
                    return Err(format!(
                        "root directory lists {name} twice; refusing to guess which entry is real"
                    ));
                }
                entries.push(IsoEntry {
                    name,
                    is_dir: rec[25] & 0x02 != 0,
                    size_bytes: size as u64,
                    extent,
                });
                if entries.len() > MAX_ROOT_ENTRIES {
                    return Err(format!(
                        "root directory lists more than {MAX_ROOT_ENTRIES} entries; refusing"
                    ));
                }
            }
        }
        pos += rec_len;
    }
    Ok(entries)
}

/// Marker name and whether it must be a directory: `sources`
/// and `efi` are directories, the rest are files. A marker
/// whose record contradicts its type (or carries zero bytes)
/// is a name without the thing it names.
const WINDOWS_MARKERS: &[(&str, bool)] = &[
    ("setup.exe", false),
    ("sources", true),
    ("bootmgr", false),
    ("efi", true),
    ("autorun.inf", false),
];

/// Inspect a user-supplied ISO image read-only. Refuses (Err)
/// anything that is not a structurally valid ISO9660 image;
/// recoverable oddities come back as warnings.
pub fn inspect_iso(path: &Path) -> Result<IsoInspection, String> {
    let mut file = crate::textfmt::open_regular_file(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let file_size = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .len();
    if file_size < (FIRST_DESCRIPTOR_SECTOR + 1) * ISO_SECTOR_BYTES {
        return Err(format!(
            "{} is {file_size} bytes; an ISO9660 image holds volume descriptors at sector 16 ({} bytes in)",
            path.display(),
            FIRST_DESCRIPTOR_SECTOR * ISO_SECTOR_BYTES
        ));
    }

    let mut primary: Option<PrimaryDescriptor> = None;
    let mut joliet = false;
    let mut supplementary_without_joliet = false;
    let mut boot_catalog_lba: Option<u32> = None;
    let mut terminated = false;
    for sector_no in FIRST_DESCRIPTOR_SECTOR..FIRST_DESCRIPTOR_SECTOR + MAX_DESCRIPTOR_SECTORS {
        if (sector_no + 1) * ISO_SECTOR_BYTES > file_size {
            break;
        }
        let sector = read_sector(&mut file, sector_no)?;
        if &sector[1..6] != b"CD001" {
            if sector_no == FIRST_DESCRIPTOR_SECTOR {
                return Err(format!(
                    "{} has no ISO9660 primary volume descriptor (CD001) at sector 16; \
                     UDF-only or non-ISO images are not guessed at",
                    path.display()
                ));
            }
            break;
        }
        // Descriptor version is 1 for every ISO9660 volume
        // descriptor; anything else is not a set we can read.
        if sector[6] != 1 {
            return Err(format!(
                "volume descriptor at sector {sector_no} has version {}, not 1",
                sector[6]
            ));
        }
        match sector[0] {
            0 => {
                // Boot record; El Torito names itself at offset
                // 7 and points at the boot catalog (LBA at
                // 0x47). The string alone is not bootability:
                // the catalog is validated below.
                if clean_text(&sector[7..39]).starts_with("EL TORITO SPECIFICATION")
                    && boot_catalog_lba.is_none()
                {
                    boot_catalog_lba = Some(le_u32(&sector[0x47..0x4b]));
                }
            }
            1 => {
                if primary.is_some() {
                    return Err(
                        "volume descriptor set carries two primary descriptors;                          refusing to guess which volume this is"
                            .into(),
                    );
                }
                primary = Some(parse_primary(&sector)?);
            }
            2 => {
                // Joliet is a supplementary descriptor whose
                // escape sequences (offset 88) name a UCS-2
                // level: %/@, %/C, or %/E. Any other
                // supplementary descriptor is not Joliet.
                if matches!(&sector[88..91], b"%/@" | b"%/C" | b"%/E") {
                    joliet = true;
                } else {
                    supplementary_without_joliet = true;
                }
            }
            3 => {} // volume partition descriptor: noted, not used
            255 => {
                terminated = true;
                break;
            }
            other => {
                return Err(format!(
                    "unknown volume descriptor type {other} at sector {sector_no}"
                ));
            }
        }
    }
    let primary = primary.ok_or_else(|| {
        format!(
            "{} has no ISO9660 primary volume descriptor in its descriptor set",
            path.display()
        )
    })?;

    let mut warnings = Vec::new();
    if !terminated {
        warnings.push("volume descriptor set has no terminator within the bounded scan".into());
    }
    if primary.logical_block_bytes as u64 != ISO_SECTOR_BYTES {
        warnings.push(format!(
            "logical block size is {} bytes, not the usual {ISO_SECTOR_BYTES}",
            primary.logical_block_bytes
        ));
    }
    if file_size < primary.declared_size_bytes {
        warnings.push(format!(
            "file is {file_size} bytes but the volume declares {} bytes; \
             the image looks truncated (incomplete download/copy)",
            primary.declared_size_bytes
        ));
    } else if file_size > primary.declared_size_bytes {
        warnings.push(format!(
            "file is {file_size} bytes, {} bytes beyond the declared volume size {}",
            file_size - primary.declared_size_bytes,
            primary.declared_size_bytes
        ));
    }
    if supplementary_without_joliet && !joliet {
        warnings.push(
            "supplementary volume descriptor carries no Joliet escape sequences;              not counted as Joliet"
                .into(),
        );
    }
    // Bootability is the catalog, not the string: the catalog
    // sector must hold a validation entry (header 1, known
    // platform, word checksum zero, 0x55AA key) followed by a
    // bootable (0x88) initial/default entry.
    let bootable = match boot_catalog_lba {
        None => {
            warnings.push(
                "no El Torito boot record: this image cannot boot a VM as install media".into(),
            );
            false
        }
        Some(lba) => {
            let catalog = if lba == 0 || (lba as u64 + 1) * ISO_SECTOR_BYTES > file_size {
                None
            } else {
                read_sector(&mut file, lba as u64).ok()
            };
            let valid = catalog.as_ref().is_some_and(|c| {
                let checksum: u16 = (0..16)
                    .map(|i| le_u16(&c[i * 2..i * 2 + 2]))
                    .fold(0u16, u16::wrapping_add);
                c[0] == 1
                    && matches!(c[1], 0 | 1 | 2 | 0xef)
                    && checksum == 0
                    && c[30] == 0x55
                    && c[31] == 0xaa
                    && c[32] == 0x88
            });
            if !valid {
                warnings.push(format!(
                    "El Torito boot catalog at sector {lba} is missing or invalid;                      this image cannot boot a VM as install media"
                ));
            }
            valid
        }
    };

    // Root directory: bounded read at the declared extent.
    let root_bytes = primary.root_size_bytes as u64;
    if root_bytes == 0 || root_bytes > MAX_ROOT_DIR_BYTES {
        return Err(format!(
            "root directory size {root_bytes} is outside the accepted 1..={MAX_ROOT_DIR_BYTES} range"
        ));
    }
    let root_offset = primary.root_extent as u64 * primary.logical_block_bytes as u64;
    if root_offset + root_bytes > file_size {
        return Err(format!(
            "root directory at byte {root_offset} ({root_bytes} bytes) lies beyond the {file_size}-byte file"
        ));
    }
    file.seek(SeekFrom::Start(root_offset))
        .map_err(|e| format!("cannot seek to root directory: {e}"))?;
    let mut root_data = vec![0u8; root_bytes as usize];
    file.read_exact(&mut root_data)
        .map_err(|e| format!("cannot read root directory: {e}"))?;
    let root_entries = parse_root_entries(&root_data, primary.logical_block_bytes as usize)?;

    // A marker whose data extent lies beyond the file is a
    // name without contents (truncated or forged listing): it
    // does not count toward Windows-media identification.
    let block = primary.logical_block_bytes as u64;
    for entry in &root_entries {
        let start = entry.extent as u64 * block;
        if start.saturating_add(entry.size_bytes) > file_size {
            warnings.push(format!(
                "root entry {} at extent {} ({} bytes) lies beyond the {file_size}-byte file",
                entry.name, entry.extent, entry.size_bytes
            ));
        }
    }
    let mut windows_markers: Vec<&'static str> = Vec::new();
    for &(marker, want_dir) in WINDOWS_MARKERS {
        let Some(entry) = root_entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(marker))
        else {
            continue;
        };
        if entry.is_dir != want_dir || entry.size_bytes == 0 {
            warnings.push(format!(
                "root entry {} is a {} of {} bytes, not the {} Windows-media marker {marker}; \
                 it does not count toward identification",
                entry.name,
                if entry.is_dir { "directory" } else { "file" },
                entry.size_bytes,
                if want_dir { "directory" } else { "file" },
            ));
            continue;
        }
        if (entry.extent as u64 * block).saturating_add(entry.size_bytes) <= file_size {
            windows_markers.push(marker);
        }
    }
    if windows_markers.is_empty() {
        warnings.push(
            "no Windows install-media markers (setup.exe/sources/bootmgr/efi) in the root listing"
                .into(),
        );
    }

    Ok(IsoInspection {
        path: path.to_path_buf(),
        file_size_bytes: file_size,
        volume_label: primary.volume_label,
        system_id: primary.system_id,
        logical_block_bytes: primary.logical_block_bytes,
        declared_size_bytes: primary.declared_size_bytes,
        joliet,
        bootable,
        root_entries,
        windows_markers,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn both32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&v.to_be_bytes());
    }

    fn both16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn dir_record(name: &[u8], extent: u32, size: u32, is_dir: bool) -> Vec<u8> {
        let name_len = name.len();
        let mut len = 33 + name_len;
        if len % 2 == 1 {
            len += 1;
        }
        let mut rec = vec![0u8; len];
        rec[0] = len as u8;
        rec[2..6].copy_from_slice(&extent.to_le_bytes());
        rec[6..10].copy_from_slice(&extent.to_be_bytes());
        rec[10..14].copy_from_slice(&size.to_le_bytes());
        rec[14..18].copy_from_slice(&size.to_be_bytes());
        rec[25] = if is_dir { 0x02 } else { 0x00 };
        rec[28..30].copy_from_slice(&1u16.to_le_bytes());
        rec[30..32].copy_from_slice(&1u16.to_be_bytes());
        rec[32] = name_len as u8;
        rec[33..33 + name_len].copy_from_slice(name);
        rec
    }

    /// Build a minimal fixture ISO: 20 sectors, PVD at 16,
    /// optional El Torito boot record at 17, terminator, root
    /// directory at sector 19.
    fn fixture_iso(tag: &str, bootable: bool, declared_sectors: u32) -> PathBuf {
        let sectors = 20u32;
        let mut img = vec![0u8; sectors as usize * 2048];
        let pvd = 16 * 2048;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        img[pvd + 6] = 1;
        img[pvd + 8..pvd + 13].copy_from_slice(b"WIN32");
        let label = b"CCSA_X64FRE_EN-US_DV9";
        img[pvd + 40..pvd + 40 + label.len()].copy_from_slice(label);
        both32(&mut img, pvd + 80, declared_sectors);
        both16(&mut img, pvd + 120, 1);
        both16(&mut img, pvd + 124, 1);
        both16(&mut img, pvd + 128, 2048);
        let root_rec = dir_record(&[0], 19, 2048, true);
        img[pvd + 156..pvd + 156 + root_rec.len()].copy_from_slice(&root_rec);

        let mut next = 17usize;
        if bootable {
            let br = next * 2048;
            img[br] = 0;
            img[br + 1..br + 6].copy_from_slice(b"CD001");
            img[br + 6] = 1;
            img[br + 7..br + 7 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
            img[br + 0x47..br + 0x4b].copy_from_slice(&14u32.to_le_bytes());
            // Boot catalog at sector 14: validation entry
            // (platform 0, checksum zeroed, 0x55AA) + bootable
            // initial entry.
            let cat = 14 * 2048;
            img[cat] = 1;
            img[cat + 30] = 0x55;
            img[cat + 31] = 0xaa;
            let sum: u16 = (0..16)
                .map(|i| u16::from_le_bytes([img[cat + i * 2], img[cat + i * 2 + 1]]))
                .fold(0u16, u16::wrapping_add);
            let fix = 0u16.wrapping_sub(sum);
            img[cat + 28..cat + 30].copy_from_slice(&fix.to_le_bytes());
            img[cat + 32] = 0x88;
            next += 1;
        }
        let term = next * 2048;
        img[term] = 255;
        img[term + 1..term + 6].copy_from_slice(b"CD001");
        img[term + 6] = 1;

        let root = 19 * 2048;
        let mut pos = root;
        for rec in [
            dir_record(&[0], 19, 2048, true),
            dir_record(&[1], 19, 2048, true),
            dir_record(b"SETUP.EXE;1", 10, 1000, false),
            dir_record(b"SOURCES", 11, 2048, true),
            dir_record(b"BOOTMGR.;1", 12, 1000, false),
            dir_record(b"EFI", 13, 2048, true),
        ] {
            img[pos..pos + rec.len()].copy_from_slice(&rec);
            pos += rec.len();
        }

        let path = std::env::temp_dir().join(format!(
            "crabby-compat-iso-{tag}-{}.iso",
            std::process::id()
        ));
        let mut f = File::create(&path).unwrap();
        f.write_all(&img).unwrap();
        path
    }

    #[test]
    fn windows_install_media_fixture() {
        let path = fixture_iso("win", true, 20);
        let got = inspect_iso(&path).unwrap();
        assert_eq!(got.volume_label, "CCSA_X64FRE_EN-US_DV9");
        assert_eq!(got.system_id, "WIN32");
        assert!(got.bootable);
        assert!(!got.joliet);
        assert_eq!(got.declared_size_bytes, 20 * 2048);
        assert!(got.warnings.is_empty(), "{:?}", got.warnings);
        let names: Vec<&str> = got.root_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["SETUP.EXE", "SOURCES", "BOOTMGR", "EFI"]);
        assert!(got.root_entries[1].is_dir);
        assert_eq!(got.root_entries[0].size_bytes, 1000);
        assert!(got.looks_like_windows_install_media());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncated_and_unbootable_warn() {
        // Declares 5000 sectors, file holds 20; no boot record.
        let path = fixture_iso("trunc", false, 5000);
        let got = inspect_iso(&path).unwrap();
        assert!(!got.bootable);
        assert!(
            got.warnings.iter().any(|w| w.contains("truncated")),
            "{:?}",
            got.warnings
        );
        assert!(
            got.warnings.iter().any(|w| w.contains("El Torito")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn non_iso_and_tiny_files_refused() {
        let path =
            std::env::temp_dir().join(format!("crabby-compat-iso-junk-{}.iso", std::process::id()));
        std::fs::write(&path, vec![0xABu8; 40 * 2048]).unwrap();
        let err = inspect_iso(&path).unwrap_err();
        assert!(err.contains("CD001"), "{err}");
        std::fs::write(&path, b"tiny").unwrap();
        let err = inspect_iso(&path).unwrap_err();
        assert!(err.contains("sector 16"), "{err}");
        let _ = std::fs::remove_file(&path);
        assert!(inspect_iso(Path::new("/nonexistent/nope.iso")).is_err());
    }

    #[test]
    fn hostile_directory_record_refused() {
        let path = fixture_iso("hostile", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        // Corrupt the first real entry's record length below minimum.
        let root = 19 * 2048;
        let dot = dir_record(&[0], 19, 2048, true).len();
        let dotdot = dir_record(&[1], 19, 2048, true).len();
        img[root + dot + dotdot] = 10;
        std::fs::write(&path, &img).unwrap();
        let err = inspect_iso(&path).unwrap_err();
        assert!(err.contains("below the 34-byte minimum"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn both_endian_mismatch_refused() {
        let path = fixture_iso("endian", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        img[16 * 2048 + 84] ^= 0xFF; // big-endian half of volume space size
        std::fs::write(&path, &img).unwrap();
        let err = inspect_iso(&path).unwrap_err();
        assert!(err.contains("both-endian mismatch"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof12_boot_catalog_and_joliet_escape_walked() {
        // El Torito string with a zeroed boot-catalog pointer:
        // not bootable, and the reason is named.
        let path = fixture_iso("p12boot", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        img[17 * 2048 + 0x47..17 * 2048 + 0x4b].copy_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, &img).unwrap();
        let got = inspect_iso(&path).unwrap();
        assert!(!got.bootable, "zero catalog pointer claimed bootable");
        assert!(
            got.warnings.iter().any(|w| w.contains("boot catalog")),
            "{:?}",
            got.warnings
        );
        // Supplementary descriptor without Joliet escape sequences.
        let mut img = std::fs::read(&path).unwrap();
        let supp = 18 * 2048;
        img[supp] = 2;
        std::fs::write(&path, &img).unwrap();
        let got = inspect_iso(&path).unwrap();
        assert!(
            !got.joliet,
            "supplementary descriptor without escapes claimed Joliet"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof12_marker_extent_beyond_image_not_windows_media() {
        let path = fixture_iso("p12marker", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        // SETUP.EXE record: after dot/dotdot records in root.
        let root = 19 * 2048;
        let off =
            root + dir_record(&[0], 19, 2048, true).len() + dir_record(&[1], 19, 2048, true).len();
        img[off + 2..off + 6].copy_from_slice(&30u32.to_le_bytes());
        img[off + 6..off + 10].copy_from_slice(&30u32.to_be_bytes());
        std::fs::write(&path, &img).unwrap();
        let got = inspect_iso(&path).unwrap();
        assert!(
            !got.windows_markers.contains(&"setup.exe"),
            "{:?}",
            got.windows_markers
        );
        assert!(!got.looks_like_windows_install_media());
        assert!(
            got.warnings.iter().any(|w| w.contains("beyond")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof20_marker_type_and_size_contradictions_not_windows_media() {
        // SETUP.EXE as a zero-size directory and SOURCES as a
        // zero-size file: names alone must not identify media.
        let path = fixture_iso("p20marker", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        let root = 19 * 2048;
        let setup =
            root + dir_record(&[0], 19, 2048, true).len() + dir_record(&[1], 19, 2048, true).len();
        img[setup + 25] = 0x02; // directory flag on setup.exe
        img[setup + 10..setup + 18].copy_from_slice(&[0; 8]); // size 0, both-endian
        let sources = setup + dir_record(b"SETUP.EXE;1", 10, 1000, false).len();
        img[sources + 25] = 0x00; // file flag on sources
        img[sources + 10..sources + 18].copy_from_slice(&[0; 8]);
        std::fs::write(&path, &img).unwrap();
        let got = inspect_iso(&path).unwrap();
        assert!(
            !got.windows_markers.contains(&"setup.exe"),
            "{:?}",
            got.windows_markers
        );
        assert!(
            !got.windows_markers.contains(&"sources"),
            "{:?}",
            got.windows_markers
        );
        assert!(!got.looks_like_windows_install_media());
        assert!(
            got.warnings.iter().any(|w| w.contains("SETUP.EXE")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof12_descriptor_version_duplicate_pvd_and_record_shape_refused() {
        let path = fixture_iso("p12desc", true, 20);
        let mut img = std::fs::read(&path).unwrap();
        img[16 * 2048 + 6] = 2; // descriptor version
        std::fs::write(&path, &img).unwrap();
        assert!(inspect_iso(&path).is_err(), "descriptor version 2 accepted");
        // Duplicate primary descriptor in place of the boot record.
        let mut img = std::fs::read(&fixture_iso("p12dup", true, 20)).unwrap();
        img[17 * 2048] = 1;
        std::fs::write(&path, &img).unwrap();
        assert!(inspect_iso(&path).is_err(), "duplicate PVD accepted");
        // Directory record both-endian extent mismatch.
        let mut img = std::fs::read(&fixture_iso("p12be", true, 20)).unwrap();
        let root = 19 * 2048;
        let off =
            root + dir_record(&[0], 19, 2048, true).len() + dir_record(&[1], 19, 2048, true).len();
        img[off + 6] ^= 0xff;
        std::fs::write(&path, &img).unwrap();
        assert!(
            inspect_iso(&path).is_err(),
            "dir record both-endian mismatch accepted"
        );
        // Record crossing a logical-block boundary.
        let mut data = vec![0u8; 128];
        let r1 = dir_record(b"AAAAAAAAAA", 1, 1, false);
        data[..r1.len()].copy_from_slice(&r1);
        let r2 = dir_record(b"BBBBBB", 1, 1, false);
        assert!(r1.len() < 64 && r1.len() + r2.len() > 64);
        data[r1.len()..r1.len() + r2.len()].copy_from_slice(&r2);
        assert!(
            parse_root_entries(&data, 64).is_err(),
            "block-crossing record accepted"
        );
        let _ = std::fs::remove_file(&path);
    }
}
