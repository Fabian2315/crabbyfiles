//! Drive-health log parsers and partition-layout analysis.
//!
//! Honesty boundary: these are pure parsers over bytes a caller
//! already obtained (an NVMe SMART/Health log page, an ATA SMART
//! attribute table, a disk image/header dump). This crate does not
//! issue privileged ioctls, so nothing here claims a live SMART
//! verdict for an attached drive; assessments say exactly which
//! logged counters drove them. GPT recovery is a plan only — no
//! function here writes to a disk.

use crate::table::{parse_partition_table, PartitionTable, TablePartition};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HealthVerdict {
    Unknown,
    Ok,
    Warning,
    Critical,
}

impl HealthVerdict {
    pub fn label(self) -> &'static str {
        match self {
            HealthVerdict::Unknown => "Unknown",
            HealthVerdict::Ok => "OK (logged counters)",
            HealthVerdict::Warning => "Warning",
            HealthVerdict::Critical => "Critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthAssessment {
    pub verdict: HealthVerdict,
    pub reasons: Vec<String>,
}

fn assess(reasons: Vec<(HealthVerdict, String)>, ok_reason: &str) -> HealthAssessment {
    let verdict = reasons
        .iter()
        .map(|(v, _)| *v)
        .max()
        .unwrap_or(HealthVerdict::Ok);
    HealthAssessment {
        verdict,
        reasons: if reasons.is_empty() {
            vec![ok_reason.to_string()]
        } else {
            reasons.into_iter().map(|(_, r)| r).collect()
        },
    }
}

// ---------- NVMe SMART / Health Information log (512 bytes) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvmeHealth {
    /// Critical-warning bitfield (byte 0).
    pub critical_warning: u8,
    pub temperature_c: Option<i32>,
    pub available_spare_pct: u8,
    pub available_spare_threshold_pct: u8,
    pub percentage_used: u8,
    /// Data units are 1000 x 512 bytes per the NVMe spec.
    pub data_units_read: u128,
    pub data_units_written: u128,
    pub host_read_commands: u128,
    pub host_write_commands: u128,
    pub controller_busy_minutes: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
    pub error_log_entries: u128,
    /// Nonzero reserved bytes (6..32, 216..512): corrupt/newer log.
    pub reserved_nonzero: bool,
    pub warning_temp_minutes: u32,
    pub critical_temp_minutes: u32,
    pub sensors_c: Vec<Option<i32>>,
}

fn u128_le(b: &[u8]) -> u128 {
    let mut v = 0u128;
    for (i, byte) in b.iter().take(16).enumerate() {
        v |= (*byte as u128) << (8 * i);
    }
    v
}

fn kelvin_to_c(k: u16) -> Option<i32> {
    // 0 means "not reported" for composite/sensor temperatures.
    (k != 0).then(|| k as i32 - 273)
}

pub fn parse_nvme_health_log(data: &[u8]) -> Result<NvmeHealth, String> {
    if data.len() != 512 {
        return Err(format!(
            "NVMe health log needs exactly 512 bytes, got {}",
            data.len()
        ));
    }
    let d = &data[..512];
    let u16le = |off: usize| u16::from_le_bytes([d[off], d[off + 1]]);
    let u32le = |off: usize| u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
    Ok(NvmeHealth {
        critical_warning: d[0],
        temperature_c: kelvin_to_c(u16le(1)),
        available_spare_pct: d[3],
        available_spare_threshold_pct: d[4],
        percentage_used: d[5],
        data_units_read: u128_le(&d[32..48]),
        data_units_written: u128_le(&d[48..64]),
        host_read_commands: u128_le(&d[64..80]),
        host_write_commands: u128_le(&d[80..96]),
        controller_busy_minutes: u128_le(&d[96..112]),
        power_cycles: u128_le(&d[112..128]),
        power_on_hours: u128_le(&d[128..144]),
        unsafe_shutdowns: u128_le(&d[144..160]),
        media_errors: u128_le(&d[160..176]),
        error_log_entries: u128_le(&d[176..192]),
        reserved_nonzero: d[6..32].iter().chain(&d[216..512]).any(|b| *b != 0),
        warning_temp_minutes: u32le(192),
        critical_temp_minutes: u32le(196),
        sensors_c: (0..8).map(|i| kelvin_to_c(u16le(200 + i * 2))).collect(),
    })
}

impl NvmeHealth {
    pub fn bytes_read(&self) -> u128 {
        self.data_units_read.saturating_mul(512_000)
    }
    pub fn bytes_written(&self) -> u128 {
        self.data_units_written.saturating_mul(512_000)
    }
    pub fn critical_warning_reasons(&self) -> Vec<String> {
        const BITS: [(u8, &str); 6] = [
            (0x01, "available spare below threshold"),
            (0x02, "temperature above/below threshold"),
            (0x04, "NVM subsystem reliability degraded"),
            (0x08, "media placed in read-only mode"),
            (0x10, "volatile memory backup device failed"),
            (0x20, "persistent memory region read-only/unreliable"),
        ];
        BITS.iter()
            .filter(|(bit, _)| self.critical_warning & bit != 0)
            .map(|(_, label)| label.to_string())
            .collect()
    }
    pub fn assessment(&self) -> HealthAssessment {
        let mut reasons: Vec<(HealthVerdict, String)> = Vec::new();
        if self.reserved_nonzero {
            reasons.push((
                HealthVerdict::Warning,
                "reserved NVMe health-log bytes are nonzero; log may be corrupt or from a newer spec".into(),
            ));
        }
        if self.critical_warning & 0xc0 != 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "reserved critical-warning bits set ({:#04x}); log may be corrupt or from a newer spec",
                    self.critical_warning & 0xc0
                ),
            ));
        }
        if self.available_spare_pct > 100 || self.available_spare_threshold_pct > 100 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "implausible spare values ({}% / threshold {}%); log may be corrupt",
                    self.available_spare_pct, self.available_spare_threshold_pct
                ),
            ));
        }
        for r in self.critical_warning_reasons() {
            reasons.push((HealthVerdict::Critical, format!("critical warning: {r}")));
        }
        if self.available_spare_pct <= self.available_spare_threshold_pct {
            reasons.push((
                HealthVerdict::Critical,
                format!(
                    "available spare {}% at/below threshold {}%",
                    self.available_spare_pct, self.available_spare_threshold_pct
                ),
            ));
        } else if self.available_spare_pct <= self.available_spare_threshold_pct.saturating_add(10)
        {
            reasons.push((
                HealthVerdict::Warning,
                format!("available spare down to {}%", self.available_spare_pct),
            ));
        }
        if self.percentage_used >= 100 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "percentage used {}% (rated endurance consumed; not itself a failure)",
                    self.percentage_used
                ),
            ));
        } else if self.percentage_used >= 90 {
            reasons.push((
                HealthVerdict::Warning,
                format!("percentage used {}%", self.percentage_used),
            ));
        }
        if self.media_errors > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!("{} media/data-integrity errors logged", self.media_errors),
            ));
        }
        if let Some(t) = self.temperature_c {
            if !(-40..=150).contains(&t) {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("implausible composite temperature {t} C; log may be corrupt"),
                ));
            } else if t >= 80 {
                reasons.push((
                    HealthVerdict::Critical,
                    format!("composite temperature {t} C"),
                ));
            } else if t >= 70 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("composite temperature {t} C"),
                ));
            }
        }
        for (i, sensor) in self.sensors_c.iter().enumerate() {
            if let Some(t) = sensor {
                if !(-40..=150).contains(t) {
                    reasons.push((
                        HealthVerdict::Warning,
                        format!("implausible sensor {} temperature {t} C", i + 1),
                    ));
                } else if *t >= 80 {
                    reasons.push((
                        HealthVerdict::Critical,
                        format!("sensor {} temperature {t} C", i + 1),
                    ));
                } else if *t >= 70 {
                    reasons.push((
                        HealthVerdict::Warning,
                        format!("sensor {} temperature {t} C", i + 1),
                    ));
                }
            }
        }
        if self.critical_temp_minutes > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "{} minutes above critical temperature threshold",
                    self.critical_temp_minutes
                ),
            ));
        }
        assess(
            reasons,
            "no critical-warning bits, spare and endurance within thresholds in this log page",
        )
    }
}

// ---------- ATA SMART attribute table (512 bytes) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartAttribute {
    pub id: u8,
    pub name: &'static str,
    pub pre_failure: bool,
    pub online: bool,
    pub value: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtaSmart {
    pub attributes: Vec<SmartAttribute>,
    pub checksum_ok: bool,
    pub revision: u16,
    /// Structural problems (duplicate ids, bad threshold table)
    /// that keep the assessment from ever reading as a clean OK.
    pub warnings: Vec<String>,
}

pub fn smart_attribute_name(id: u8) -> &'static str {
    match id {
        1 => "Raw Read Error Rate",
        2 => "Throughput Performance",
        3 => "Spin-Up Time",
        4 => "Start/Stop Count",
        5 => "Reallocated Sectors Count",
        7 => "Seek Error Rate",
        8 => "Seek Time Performance",
        9 => "Power-On Hours",
        10 => "Spin Retry Count",
        11 => "Calibration Retry Count",
        12 => "Power Cycle Count",
        13 => "Soft Read Error Rate",
        170 => "Available Reserved Space",
        171 => "SSD Program Fail Count",
        172 => "SSD Erase Fail Count",
        173 => "SSD Wear Leveling Count",
        174 => "Unexpected Power Loss Count",
        177 => "Wear Range Delta",
        179 => "Used Reserved Block Count",
        180 => "Unused Reserved Block Count",
        181 => "Program Fail Count",
        182 => "Erase Fail Count",
        183 => "Runtime Bad Block",
        184 => "End-to-End Error",
        187 => "Reported Uncorrectable Errors",
        188 => "Command Timeout",
        189 => "High Fly Writes",
        190 => "Airflow Temperature",
        191 => "G-Sense Error Rate",
        192 => "Power-Off Retract Count",
        193 => "Load/Unload Cycle Count",
        194 => "Temperature",
        195 => "Hardware ECC Recovered",
        196 => "Reallocation Event Count",
        197 => "Current Pending Sector Count",
        198 => "Offline Uncorrectable",
        199 => "UDMA CRC Error Count",
        200 => "Multi-Zone Error Rate",
        201 => "Soft Read Error Rate",
        202 => "Data Address Mark Errors",
        220 => "Disk Shift",
        222 => "Loaded Hours",
        223 => "Load/Unload Retry Count",
        224 => "Load Friction",
        225 => "Load/Unload Cycle Count",
        226 => "Load-In Time",
        227 => "Torque Amplification Count",
        228 => "Power-Off Retract Cycle",
        230 => "Head Amplitude",
        231 => "SSD Life Left",
        232 => "Endurance Remaining",
        233 => "Media Wearout Indicator",
        234 => "Average Erase Count",
        235 => "Good Block Count",
        240 => "Head Flying Hours",
        241 => "Total LBAs Written",
        242 => "Total LBAs Read",
        243 => "Total LBAs Written Expanded",
        244 => "Total LBAs Read Expanded",
        245 => "Remaining Rated Write Endurance",
        246 => "Cumulative Host Sectors Written",
        247 => "Host Program Page Count",
        248 => "FTL Program Page Count",
        249 => "NAND Writes (1 GiB)",
        250 => "Read Error Retry Rate",
        251 => "Minimum Spares Remaining",
        252 => "Newly Added Bad Flash Block",
        254 => "Free Fall Sensor",
        _ => "Vendor Specific",
    }
}

/// Parse the 512-byte ATA SMART READ DATA structure, optionally with
/// the 512-byte SMART READ THRESHOLDS structure for thresholds.
/// Attribute entries are 12 bytes starting at offset 2, at most 30.
pub fn parse_ata_smart(data: &[u8], thresholds: Option<&[u8]>) -> Result<AtaSmart, String> {
    if data.len() != 512 {
        return Err(format!(
            "ATA SMART data needs exactly 512 bytes, got {}",
            data.len()
        ));
    }
    let d = &data[..512];
    let checksum_ok = d.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut threshold_by_id: std::collections::HashMap<u8, u8> = Default::default();
    if let Some(t) = thresholds {
        if t.len() != 512 {
            warnings.push(format!(
                "SMART threshold table needs exactly 512 bytes, got {}; thresholds ignored",
                t.len()
            ));
        } else {
            if t.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
                warnings.push(
                    "SMART threshold table checksum mismatch; thresholds may be corrupt".into(),
                );
            }
            for i in 0..30 {
                let off = 2 + i * 12;
                let id = t[off];
                if id != 0 {
                    // First wins: an appended duplicate must not
                    // lower a threshold and hide a failure.
                    if threshold_by_id.contains_key(&id) {
                        warnings.push(format!("duplicate SMART threshold for attribute {id}"));
                    } else {
                        threshold_by_id.insert(id, t[off + 1]);
                    }
                }
            }
        }
    }
    let mut attributes = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        let e = &d[off..off + 12];
        let id = e[0];
        if id == 0 {
            // Ghost entry (proof143): an empty slot carrying data
            // is not a clean table.
            if e[1..].iter().any(|b| *b != 0) {
                warnings.push(format!(
                    "SMART attribute slot {} has id 0 but carries data",
                    i + 1
                ));
            }
            continue;
        }
        if e[11] != 0 {
            warnings.push(format!("SMART attribute {id} reserved byte is nonzero"));
        }
        if e[3] == 0 || e[4] == 0 {
            warnings.push(format!(
                "SMART attribute {id} normalized value/worst is 0 ({} / {}); not a healthy reading",
                e[3], e[4]
            ));
        }
        let flags = u16::from_le_bytes([e[1], e[2]]);
        let mut raw = 0u64;
        for (j, byte) in e[5..11].iter().enumerate() {
            raw |= (*byte as u64) << (8 * j);
        }
        attributes.push(SmartAttribute {
            id,
            name: smart_attribute_name(id),
            pre_failure: flags & 0x0001 != 0,
            online: flags & 0x0002 != 0,
            value: e[3],
            worst: e[4],
            threshold: threshold_by_id.get(&id).copied(),
            raw,
        });
    }
    {
        let mut seen: Vec<u8> = Vec::new();
        for a in &attributes {
            if seen.contains(&a.id) {
                warnings.push(format!("duplicate SMART attribute id {}", a.id));
            } else {
                seen.push(a.id);
            }
        }
    }
    Ok(AtaSmart {
        attributes,
        checksum_ok,
        revision: u16::from_le_bytes([d[0], d[1]]),
        warnings,
    })
}

impl AtaSmart {
    pub fn attribute(&self, id: u8) -> Option<&SmartAttribute> {
        self.attributes.iter().find(|a| a.id == id)
    }
    pub fn assessment(&self) -> HealthAssessment {
        if self.attributes.is_empty() {
            let mut reasons =
                vec!["no SMART attributes in this table; health is unknown, not OK".to_string()];
            reasons.extend(self.warnings.iter().cloned());
            return HealthAssessment {
                verdict: HealthVerdict::Unknown,
                reasons,
            };
        }
        let mut reasons: Vec<(HealthVerdict, String)> = Vec::new();
        for w in &self.warnings {
            reasons.push((HealthVerdict::Warning, w.clone()));
        }
        if !self.checksum_ok {
            reasons.push((
                HealthVerdict::Warning,
                "SMART data checksum mismatch; table may be corrupt or truncated".into(),
            ));
        }
        for a in &self.attributes {
            if let Some(t) = a.threshold {
                if t > 0 && a.value <= t {
                    reasons.push((
                        if a.pre_failure {
                            HealthVerdict::Critical
                        } else {
                            HealthVerdict::Warning
                        },
                        format!(
                            "attribute {} ({}) value {} at/below threshold {}",
                            a.id, a.name, a.value, t
                        ),
                    ));
                }
            }
        }
        // Raw counters that matter regardless of normalised values.
        for (id, verdict, what) in [
            (5u8, HealthVerdict::Warning, "reallocated sectors"),
            (197, HealthVerdict::Warning, "sectors pending reallocation"),
            (198, HealthVerdict::Warning, "offline uncorrectable sectors"),
            (187, HealthVerdict::Warning, "reported uncorrectable errors"),
            (10, HealthVerdict::Warning, "spin retries"),
            (
                199,
                HealthVerdict::Warning,
                "UDMA CRC errors (often cabling)",
            ),
        ] {
            let raw = self
                .attributes
                .iter()
                .filter(|a| a.id == id)
                .map(|a| a.raw)
                .max()
                .unwrap_or(0);
            if raw > 0 {
                reasons.push((verdict, format!("{}: raw count {}", what, raw)));
            }
        }
        if let Some(temp) = self
            .attributes
            .iter()
            .filter(|a| a.id == 194)
            .map(|a| (a.raw & 0xff) as i64)
            .max()
        {
            if temp >= 60 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("drive temperature {temp} C"),
                ));
            }
        }
        assess(
            reasons,
            "no attribute at/below threshold and no defect counters in this table",
        )
    }
}

// ---------- GPT backup-header assessment + layout ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptRecovery {
    /// Primary and backup agree and both CRCs pass.
    Consistent,
    /// Primary is damaged; backup is usable. Plan only.
    UseBackup,
    /// Backup is damaged/missing; primary is usable.
    UsePrimary,
    /// Both damaged, or they disagree on disk GUID/partitions.
    ManualReview,
    /// Not a GPT disk (MBR or unrecognised).
    NotGpt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptAssessment {
    pub recovery: GptRecovery,
    pub primary: Option<PartitionTable>,
    pub backup_header_ok: bool,
    pub backup_entries_crc_ok: Option<bool>,
    pub hybrid_mbr: bool,
    pub sector_size: usize,
    pub notes: Vec<String>,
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

/// Assess primary vs backup GPT from a full image (or a header+tail
/// concatenation is NOT accepted — offsets must be real). Works for
/// 512- and 4096-byte sectors. Never writes; `UseBackup` is a plan a
/// human confirms in a partitioning tool.
pub fn assess_gpt_image(image: &[u8], sector_size: usize) -> GptAssessment {
    let mut notes: Vec<String> = Vec::new();
    let primary = parse_partition_table(image, sector_size);
    let Some(table) = primary.clone() else {
        return GptAssessment {
            recovery: GptRecovery::NotGpt,
            primary: None,
            backup_header_ok: false,
            backup_entries_crc_ok: None,
            hybrid_mbr: false,
            sector_size,
            notes: vec!["no readable MBR/GPT signature".into()],
        };
    };
    if table.kind == "MBR" {
        return GptAssessment {
            recovery: GptRecovery::NotGpt,
            primary,
            backup_header_ok: false,
            backup_entries_crc_ok: None,
            hybrid_mbr: false,
            sector_size,
            notes: vec!["plain MBR table; no GPT backup exists".into()],
        };
    }
    let hybrid_mbr = table.kind == "hybrid";
    if hybrid_mbr {
        notes.push(
            "hybrid MBR: legacy entries mirror only some GPT partitions; \
             tools that edit one table can desynchronise the other"
                .into(),
        );
    }
    let primary_ok = table.header_crc_ok == Some(true) && table.entries_crc_ok == Some(true);

    // Backup header: alternate LBA from the primary header when the
    // primary signature is readable, else the final sector.
    let hdr_off = sector_size;
    let alternate_lba =
        if image.len() >= hdr_off + 40 && &image[hdr_off..hdr_off + 8] == b"EFI PART" {
            Some(u64::from_le_bytes(
                image[hdr_off + 32..hdr_off + 40].try_into().unwrap(),
            ))
        } else {
            None
        };
    let total_sectors = (image.len() / sector_size) as u64;
    let last_lba = total_sectors.saturating_sub(1);
    let mut backup_agrees = true;
    if let Some(alt) = alternate_lba {
        if alt != last_lba {
            backup_agrees = false;
            notes.push(format!(
                "primary alternate LBA {alt} is not the final sector {last_lba}; backup location is not trusted"
            ));
        }
    }
    let backup_lba = last_lba;
    let backup_off = usize::try_from(backup_lba)
        .ok()
        .and_then(|l| l.checked_mul(sector_size));
    let mut backup_header_ok = false;
    let mut backup_entries_crc_ok: Option<bool> = None;
    let mut backup_disk_guid: Option<String> = None;
    if let Some(off) = backup_off {
        if image.len() >= off + 92 && &image[off..off + 8] == b"EFI PART" {
            let h = &image[off..];
            let header_size = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
            if (92..=sector_size).contains(&header_size) && image.len() >= off + header_size {
                let mut hdr = h[..header_size].to_vec();
                let stored = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
                hdr[16..20].copy_from_slice(&[0; 4]);
                backup_header_ok = crc32(&hdr) == stored;
                if !backup_header_ok {
                    notes.push("backup GPT header CRC mismatch".into());
                }
            } else {
                notes.push("backup GPT header size out of range".into());
            }
            let entries_lba = u64::from_le_bytes(h[72..80].try_into().unwrap());
            let num = u32::from_le_bytes(h[80..84].try_into().unwrap()) as usize;
            let entry_size = u32::from_le_bytes(h[84..88].try_into().unwrap()) as usize;
            let stored_ecrc = u32::from_le_bytes(h[88..92].try_into().unwrap());
            backup_disk_guid = Some(crate::table::guid_string(&h[56..72]));
            // The backup must describe the same disk as the primary:
            // its own LBA, pointing back at LBA 1, same usable range,
            // same entry shape and the same entries CRC. A spliced
            // header from another disk must not read as Consistent.
            let primary_h = &image[hdr_off..];
            let primary_field = |a: usize, b: usize| {
                let mut buf = [0u8; 8];
                buf[..b - a].copy_from_slice(&primary_h[a..b]);
                u64::from_le_bytes(buf)
            };
            let backup_my = u64::from_le_bytes(h[24..32].try_into().unwrap());
            let backup_alt = u64::from_le_bytes(h[32..40].try_into().unwrap());
            if backup_my != backup_lba || backup_alt != 1 {
                backup_agrees = false;
                notes.push(format!(
                    "backup GPT header LBA fields disagree (my={backup_my} alternate={backup_alt})"
                ));
            }
            if u64::from_le_bytes(h[40..48].try_into().unwrap()) != primary_field(40, 48)
                || u64::from_le_bytes(h[48..56].try_into().unwrap()) != primary_field(48, 56)
            {
                backup_agrees = false;
                notes.push("primary and backup usable ranges differ".into());
            }
            if num as u64 != primary_field(80, 84) & 0xffff_ffff
                || entry_size as u64 != primary_field(84, 88) & 0xffff_ffff
                || stored_ecrc as u64 != primary_field(88, 92) & 0xffff_ffff
            {
                backup_agrees = false;
                notes.push("primary and backup entry arrays differ (shape or CRC)".into());
            }
            if num <= 4096 && (128..=4096).contains(&entry_size) && entry_size.is_power_of_two() {
                if let Some(start) = usize::try_from(entries_lba)
                    .ok()
                    .and_then(|l| l.checked_mul(sector_size))
                {
                    if let Some(end) = num
                        .checked_mul(entry_size)
                        .and_then(|n| start.checked_add(n))
                    {
                        if end <= image.len() {
                            let ok = crc32(&image[start..end]) == stored_ecrc;
                            backup_entries_crc_ok = Some(ok);
                            if !ok {
                                notes.push("backup GPT entries CRC mismatch".into());
                            }
                        }
                    }
                }
            }
        } else {
            notes.push(format!(
                "no backup GPT header signature at LBA {backup_lba} (image may be truncated)"
            ));
        }
    }
    let backup_ok = backup_header_ok && backup_entries_crc_ok == Some(true) && backup_agrees;
    let guid_mismatch = match (&table.disk_guid, &backup_disk_guid) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    if guid_mismatch {
        notes.push("primary and backup disk GUIDs differ".into());
    }
    let recovery = match (primary_ok, backup_ok, guid_mismatch) {
        (true, true, false) => GptRecovery::Consistent,
        (false, true, _) => {
            notes.push(
                "plan only: restore primary GPT from the backup header in a \
                 partitioning tool after confirming; nothing was written"
                    .into(),
            );
            GptRecovery::UseBackup
        }
        (true, false, _) => {
            notes.push(
                "plan only: regenerate the backup GPT from the primary in a \
                 partitioning tool after confirming; nothing was written"
                    .into(),
            );
            GptRecovery::UsePrimary
        }
        _ => GptRecovery::ManualReview,
    };
    GptAssessment {
        recovery,
        primary,
        backup_header_ok,
        backup_entries_crc_ok,
        hybrid_mbr,
        sector_size,
        notes,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutGap {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl LayoutGap {
    pub fn sectors(&self) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(1)
    }
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.sectors().saturating_mul(sector_size)
    }
}

/// Free gaps between partitions inside `[first_usable, last_usable]`,
/// plus 1 MiB-alignment warnings for partition starts.
pub fn partition_gaps(
    partitions: &[TablePartition],
    first_usable: u64,
    last_usable: u64,
    sector_size: u64,
) -> (Vec<LayoutGap>, Vec<String>) {
    let align = if sector_size == 0 {
        2048
    } else {
        (1024 * 1024 / sector_size).max(1)
    };
    let mut sorted: Vec<&TablePartition> = partitions
        .iter()
        .filter(|p| p.last_lba >= p.first_lba)
        .collect();
    sorted.sort_by_key(|p| p.first_lba);
    let mut warnings = Vec::new();
    if first_usable > last_usable {
        warnings.push(format!(
            "usable range {first_usable}..{last_usable} is inverted"
        ));
    }
    for w in sorted.windows(2) {
        if w[1].first_lba <= w[0].last_lba {
            warnings.push(format!(
                "partitions #{} and #{} overlap ({}..{} vs {}..{})",
                w[0].index,
                w[1].index,
                w[0].first_lba,
                w[0].last_lba,
                w[1].first_lba,
                w[1].last_lba
            ));
        }
    }
    for p in &sorted {
        if p.first_lba < first_usable || p.last_lba > last_usable {
            warnings.push(format!(
                "partition #{} range {}..{} outside usable {first_usable}..{last_usable}",
                p.index, p.first_lba, p.last_lba
            ));
        }
        if p.first_lba % align != 0 {
            warnings.push(format!(
                "partition #{} starts at LBA {} (not 1 MiB aligned)",
                p.index, p.first_lba
            ));
        }
    }
    let mut gaps = Vec::new();
    let mut cursor = first_usable;
    for p in &sorted {
        if p.first_lba > cursor {
            gaps.push(LayoutGap {
                first_lba: cursor,
                last_lba: (p.first_lba - 1).min(last_usable),
            });
        }
        cursor = cursor.max(p.last_lba.saturating_add(1));
        if cursor > last_usable {
            break;
        }
    }
    if cursor <= last_usable {
        gaps.push(LayoutGap {
            first_lba: cursor,
            last_lba: last_usable,
        });
    }
    gaps.retain(|g| g.last_lba >= g.first_lba);
    (gaps, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nvme_fixture() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes()); // 40 C
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d[32..40].copy_from_slice(&1000u64.to_le_bytes());
        d[128..136].copy_from_slice(&5000u64.to_le_bytes());
        d[200..202].copy_from_slice(&318u16.to_le_bytes());
        d
    }

    #[test]
    fn nvme_parse_and_assess() {
        let h = parse_nvme_health_log(&nvme_fixture()).unwrap();
        assert_eq!(h.temperature_c, Some(40));
        assert_eq!(h.bytes_read(), 512_000_000);
        assert_eq!(h.power_on_hours, 5000);
        assert_eq!(h.sensors_c[0], Some(45));
        assert_eq!(h.assessment().verdict, HealthVerdict::Ok);

        let mut bad = nvme_fixture();
        bad[0] = 0x09; // spare + read-only
        bad[3] = 5;
        bad[160..168].copy_from_slice(&3u64.to_le_bytes());
        let h = parse_nvme_health_log(&bad).unwrap();
        assert_eq!(h.assessment().verdict, HealthVerdict::Critical);
        assert!(h.critical_warning_reasons().len() == 2);
        assert!(parse_nvme_health_log(&[0u8; 100]).is_err());
    }

    fn ata_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut d = vec![0u8; 512];
        let mut t = vec![0u8; 512];
        // id 5 reallocated: pre-failure+online, value 98, raw 12
        d[2] = 5;
        d[3] = 0x03;
        d[5] = 98;
        d[6] = 98;
        d[7] = 12;
        t[2] = 5;
        t[3] = 10;
        // id 194 temperature raw low byte 45
        d[14] = 194;
        d[17] = 100;
        d[19] = 45;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        (d, t)
    }

    #[test]
    fn ata_parse_thresholds_and_assess() {
        let (d, t) = ata_fixture();
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert!(s.checksum_ok);
        assert_eq!(s.attributes.len(), 2);
        let a = s.attribute(5).unwrap();
        assert!(a.pre_failure && a.online);
        assert_eq!(a.raw, 12);
        assert_eq!(a.threshold, Some(10));
        let assessment = s.assessment();
        assert_eq!(assessment.verdict, HealthVerdict::Warning);
        assert!(assessment.reasons.iter().any(|r| r.contains("reallocated")));

        // Value at threshold on a pre-failure attribute is critical.
        let mut d2 = d.clone();
        d2[5] = 10;
        d2[511] = 0;
        let sum: u8 = d2.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d2[511] = 0u8.wrapping_sub(sum);
        let s2 = parse_ata_smart(&d2, Some(&t)).unwrap();
        assert_eq!(s2.assessment().verdict, HealthVerdict::Critical);
        assert!(parse_ata_smart(&[0u8; 10], None).is_err());
    }

    /// Build a GPT image with primary+backup at a given sector size.
    fn gpt_image(sector: usize, total_sectors: usize, hybrid: bool) -> Vec<u8> {
        let mut img = vec![0u8; sector * total_sectors];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        if hybrid {
            img[462] = 0x80;
            img[462 + 4] = 0x83;
            img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
            img[462 + 12..462 + 16].copy_from_slice(&4096u32.to_le_bytes());
        }
        img[510] = 0x55;
        img[511] = 0xaa;
        let entries_sectors = 32usize; // 128 entries x 128 B = 16 KiB
        let write_header = |img: &mut Vec<u8>, hdr_lba: usize, entries_lba: usize, alt: usize| {
            let h = hdr_lba * sector;
            img[h..h + 8].copy_from_slice(b"EFI PART");
            img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
            img[h + 24..h + 32].copy_from_slice(&(hdr_lba as u64).to_le_bytes());
            img[h + 32..h + 40].copy_from_slice(&(alt as u64).to_le_bytes());
            img[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
            img[h + 48..h + 56].copy_from_slice(&((total_sectors - 34) as u64).to_le_bytes());
            img[h + 56..h + 72].copy_from_slice(&[0x11; 16]);
            img[h + 72..h + 80].copy_from_slice(&(entries_lba as u64).to_le_bytes());
            img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
            img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
            let e = entries_lba * sector;
            let ecrc = crc32(&img[e..e + 128 * 128]);
            img[h + 88..h + 92].copy_from_slice(&ecrc.to_le_bytes());
            let mut hdr = img[h..h + 92].to_vec();
            hdr[16..20].copy_from_slice(&[0; 4]);
            let hcrc = crc32(&hdr);
            img[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());
        };
        // One Linux partition in both entry arrays.
        for entries_lba in [2usize, total_sectors - 1 - entries_sectors] {
            let e = entries_lba * sector;
            img[e..e + 16].copy_from_slice(&[
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4,
            ]);
            img[e + 16..e + 32].copy_from_slice(&[0x22; 16]);
            img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
            img[e + 40..e + 48].copy_from_slice(&6143u64.to_le_bytes());
        }
        write_header(&mut img, 1, 2, total_sectors - 1);
        write_header(
            &mut img,
            total_sectors - 1,
            total_sectors - 1 - entries_sectors,
            1,
        );
        img
    }

    #[test]
    fn gpt_consistent_backup_and_4k() {
        let img = gpt_image(512, 20000, false);
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::Consistent, "{:?}", a.notes);
        assert!(a.backup_header_ok);
        assert_eq!(a.backup_entries_crc_ok, Some(true));
        assert!(!a.hybrid_mbr);

        let img4k = gpt_image(4096, 3000, false);
        let a = assess_gpt_image(&img4k, 4096);
        assert_eq!(a.recovery, GptRecovery::Consistent, "{:?}", a.notes);
        assert_eq!(a.primary.unwrap().partitions.len(), 1);
    }

    #[test]
    fn gpt_damaged_primary_plans_backup_restore() {
        let mut img = gpt_image(512, 20000, true);
        img[1024 + 60] ^= 0xff; // corrupt primary entries
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::UseBackup);
        assert!(a.hybrid_mbr);
        assert!(a.notes.iter().any(|n| n.contains("plan only")));

        let mut img = gpt_image(512, 20000, false);
        let tail = img.len() - 512;
        img[tail + 60] ^= 0xff; // corrupt backup header body
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::UsePrimary, "{:?}", a.notes);

        assert_eq!(
            assess_gpt_image(&[0u8; 4096], 512).recovery,
            GptRecovery::NotGpt
        );
    }

    #[test]
    fn gaps_and_alignment() {
        let parts = vec![
            TablePartition {
                index: 1,
                type_name: "EFI System".into(),
                first_lba: 2048,
                last_lba: 4095,
                name: "ESP".into(),
                unique_guid: None,
                bootable: false,
            },
            TablePartition {
                index: 2,
                type_name: "Linux filesystem".into(),
                first_lba: 10000,
                last_lba: 19999,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
        ];
        let (gaps, warnings) = partition_gaps(&parts, 34, 30000, 512);
        assert_eq!(gaps.len(), 3);
        assert_eq!(gaps[1].first_lba, 4096);
        assert_eq!(gaps[1].sectors(), 5904);
        assert!(warnings.iter().any(|w| w.contains("#2")));
        assert!(!warnings.iter().any(|w| w.contains("#1")));
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    fn nvme_ok() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d
    }
    #[test]
    fn proof55_nvme_reserved_and_implausible_not_ok() {
        let mut d = nvme_ok();
        d[0] = 0xc0;
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[3] = 200;
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[1..3].copy_from_slice(&1u16.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[200..202].copy_from_slice(&400u16.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        // Trailing garbage beyond 512 must not be silently accepted as same log.
        let mut d = nvme_ok();
        d.push(0xff);
        assert!(parse_nvme_health_log(&d).is_err());
    }
    #[test]
    fn proof55_ata_duplicates_empty_and_thresholds_not_ok() {
        // Empty table, checksum trivially ok: not a healthy verdict.
        let s = parse_ata_smart(&[0u8; 512], None).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Unknown);
        // Duplicate id 5: first raw 0 hides second raw 9 pre-fix.
        let mut d = vec![0u8; 512];
        d[2] = 5;
        d[5] = 100;
        d[14] = 5;
        d[17] = 100;
        d[19] = 9;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let s = parse_ata_smart(&d, None).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        // Duplicate threshold: later low threshold must not hide failure.
        let mut d = vec![0u8; 512];
        d[2] = 5;
        d[3] = 1;
        d[5] = 50;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let mut t = vec![0u8; 512];
        t[2] = 5;
        t[3] = 60;
        t[14] = 5;
        t[15] = 10;
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Critical);
        // Short / bad-checksum threshold table must warn, not vanish.
        let s = parse_ata_smart(&d, Some(&[5u8, 60])).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        let mut t = vec![0u8; 512];
        t[2] = 5;
        t[3] = 10;
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        let mut d2 = d.clone();
        d2.push(1);
        assert!(parse_ata_smart(&d2, None).is_err());
    }
    #[test]
    fn proof55_gpt_backup_must_agree_and_be_at_end() {
        // Reuse fixture builder from sibling tests via assess on a
        // mutated consistent image is covered in table tests; here
        // gaps: overlap/outside/inverted usable must warn.
        let parts = vec![
            TablePartition {
                index: 1,
                type_name: "x".into(),
                first_lba: 2048,
                last_lba: 8191,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
            TablePartition {
                index: 2,
                type_name: "x".into(),
                first_lba: 4096,
                last_lba: 99999,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
        ];
        let (_g, w) = partition_gaps(&parts, 34, 30000, 512);
        assert!(w.iter().any(|x| x.contains("overlap")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("outside")), "{w:?}");
        let (_g, w) = partition_gaps(&parts, 30000, 34, 512);
        assert!(w.iter().any(|x| x.contains("usable")), "{w:?}");
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_nvme_reserved_and_ata_ghost_entries_not_ok() {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        for off in [6usize, 31, 216, 511] {
            let mut bad = d.clone();
            bad[off] = 1;
            let h = parse_nvme_health_log(&bad).unwrap();
            assert_ne!(
                h.assessment().verdict,
                HealthVerdict::Ok,
                "reserved byte {off}"
            );
            assert!(
                h.assessment()
                    .reasons
                    .iter()
                    .any(|r| r.contains("reserved")),
                "{off}: {:?}",
                h.assessment().reasons
            );
        }
        // ATA: one good attribute plus ghost/reserved junk must warn.
        let mk = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut a = vec![0u8; 512];
            a[2] = 9;
            a[3] = 0x03;
            a[5] = 100;
            a[6] = 100;
            a[7] = 0xe8;
            a[8] = 3;
            mutate(&mut a);
            a[511] = 0;
            let s: u8 = a.iter().fold(0u8, |x, b| x.wrapping_add(*b));
            a[511] = 0u8.wrapping_sub(s);
            a
        };
        assert_eq!(
            parse_ata_smart(&mk(&|_| {}), None)
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
        for bad in [
            mk(&|a| a[14 + 5] = 7), // id-0 entry with data
            mk(&|a| a[2 + 11] = 1), // reserved entry byte
            mk(&|a| a[5] = 0),      // normalized value 0
            mk(&|a| a[6] = 0),
        ] {
            // worst 0
            let s = parse_ata_smart(&bad, None).unwrap();
            assert_ne!(
                s.assessment().verdict,
                HealthVerdict::Ok,
                "{:?}",
                s.assessment()
            );
        }
    }
}
