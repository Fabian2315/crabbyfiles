//! Install-relevant hardware inventory (Leap 6): storage,
//! network, display and input devices from PCI sysfs facts,
//! with driver-binding verdicts.
//!
//! Why: an installer that cannot tell whether the target
//! machine's NVMe controller, Wi-Fi card or GPU has a bound
//! kernel driver will happily plan an install that boots to
//! no disk, no network or a black screen. This module is the
//! read-only detection half: pure classification over
//! sysfs-style facts (fixture-tested) plus one impure reader
//! for `/sys/bus/pci/devices` on Linux. It never loads
//! modules, never writes sysfs, and never claims a device
//! "works" — a bound driver is reported as bound, with the
//! honest limit that firmware blobs (e.g. Wi-Fi) can still
//! be missing from the image.

/// PCI facts for one device, as read from
/// `/sys/bus/pci/devices/<addr>/` (`vendor`, `device`,
/// `class`, `driver` symlink target basename).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciFacts {
    pub address: String,
    pub vendor: u16,
    pub device: u16,
    /// PCI class code, 24-bit (`0x010802` = NVMe storage).
    pub class: u32,
    /// Bound driver name, `None` when unbound.
    pub driver: Option<String>,
}

/// Install-relevant device categories. Everything else is
/// `Other` and never blocks an install plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Storage,
    NetworkWired,
    NetworkWireless,
    Display,
    Audio,
    Bluetooth,
    Input,
    Other,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Storage => "storage",
            Category::NetworkWired => "network (wired)",
            Category::NetworkWireless => "network (wireless)",
            Category::Display => "display",
            Category::Audio => "audio",
            Category::Bluetooth => "bluetooth",
            Category::Input => "input",
            Category::Other => "other",
        }
    }
    /// Categories where an unbound driver can strand the
    /// installed system (no disk / no network / no picture).
    pub fn install_critical(self) -> bool {
        matches!(
            self,
            Category::Storage
                | Category::NetworkWired
                | Category::NetworkWireless
                | Category::Display
        )
    }
}

/// Classify by PCI base/sub class. Wireless is network
/// class with subclass 0x80 (other) is *not* assumed
/// wireless; only the well-known wireless subclasses and
/// the dedicated wireless base class count, so an unknown
/// network device is reported wired/other honestly rather
/// than guessed.
pub fn categorize(class: u32) -> Category {
    let base = (class >> 16) & 0xff;
    let sub = (class >> 8) & 0xff;
    match (base, sub) {
        (0x01, _) => Category::Storage,
        (0x02, 0x00) => Category::NetworkWired,
        // 0x0280 in class-code terms: network/other is where
        // most Wi-Fi controllers live, but so do oddball
        // devices; the dedicated wireless controller base
        // class 0x0d is unambiguous.
        (0x0d, 0x11) => Category::Bluetooth,
        (0x0d, _) => Category::NetworkWireless,
        (0x02, _) => Category::NetworkWired,
        (0x03, _) => Category::Display,
        // Only 0401 (audio device) / 0403 (HD audio) are
        // audio; 0400 is video capture, 0402 telephony and
        // 0480 other multimedia -- not Audio.
        (0x04, 0x01) | (0x04, 0x03) => Category::Audio,
        (0x09, _) | (0x0c, 0x03) => Category::Input, // input devices + USB host
        _ => Category::Other,
    }
}

/// Class 0x0280 (network/other) is where most Wi-Fi
/// controllers live, but the class alone does not prove it.
/// Only vendors whose 0280 parts are overwhelmingly Wi-Fi
/// get the wireless label; anything else stays wired/other
/// rather than guessed.
pub fn categorize_device(vendor: u16, class: u32) -> Category {
    let base = (class >> 16) & 0xff;
    let sub = (class >> 8) & 0xff;
    if (base, sub) == (0x02, 0x80)
        && matches!(
            vendor,
            0x8086 // Intel
            | 0x14e4 // Broadcom
            | 0x168c | 0x17cb // Qualcomm Atheros
            | 0x10ec // Realtek
            | 0x14c3 // MediaTek
        )
    {
        return Category::NetworkWireless;
    }
    categorize(class)
}

/// Debian package that ships the firmware blob a bound
/// driver typically needs, if one is well known. A hint
/// for the report/image contents — presence of the package
/// in the image is checked by validate-distro.sh, and a
/// bound driver plus package still does not prove the
/// device works on real hardware.
pub fn firmware_package_hint(driver: &str) -> Option<&'static str> {
    Some(match driver {
        "iwlwifi" => "firmware-iwlwifi",
        "rtw88_pci" | "rtw89_pci" | "rtl8xxxu" | "r8169" => "firmware-realtek",
        "ath9k" | "ath10k_pci" | "ath11k_pci" | "ath12k" => "firmware-atheros",
        "brcmfmac" | "brcmsmac" => "firmware-brcm80211",
        "amdgpu" | "radeon" => "firmware-amd-graphics",
        "i915" | "nouveau" | "xe" => "firmware-misc-nonfree",
        // Generic snd_hda_intel needs no SOF blob; only the
        // SOF driver maps to the signed SOF firmware package.
        "sof-audio-pci-intel-tgl" => "firmware-sof-signed",
        "btusb" | "btintel" | "btbcm" => "firmware-misc-nonfree",
        _ => return None,
    })
}

/// Parsed PCI modalias (`pci:v00008086d00002723sv...bc02sc80i00`),
/// the string udev matches drivers against. Pure + hostile-
/// input tolerant: oversized, non-ASCII or malformed input
/// yields `None`, never a panic or a guessed device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Modalias {
    pub vendor: u16,
    pub device: u16,
    pub base_class: u8,
    pub sub_class: u8,
}

pub fn parse_modalias(text: &str) -> Option<Modalias> {
    // Kernel spelling only, plus its single trailing newline:
    // trim() repaired padded/NBSP/CRLF text into a device.
    let t = text.strip_suffix('\n').unwrap_or(text);
    if t.len() > 128 || !t.is_ascii() {
        return None;
    }
    let rest = t.strip_prefix("pci:v")?;
    fn field<'a>(s: &'a str, width: usize) -> Option<(u32, &'a str)> {
        let (head, tail) = s.split_at_checked(width)?;
        // Lowercase hex only, as the kernel prints it:
        // from_str_radix also accepts uppercase and a leading
        // '+' ("+0008086" is not a vendor field).
        if !head
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        u32::from_str_radix(head, 16).ok().map(|v| (v, tail))
    }
    // Vendor/device are u16 in 8-hex-digit fields: a value
    // above 0xFFFF (e.g. v00018086) is malformed, never
    // truncated into a guessed 0x8086.
    fn id_field<'a>(s: &'a str) -> Option<(u16, &'a str)> {
        let (v, tail) = field(s, 8)?;
        u16::try_from(v).ok().map(|v| (v, tail))
    }
    let (vendor, rest) = id_field(rest)?;
    let rest = rest.strip_prefix('d')?;
    let (device, rest) = id_field(rest)?;
    // Fixed offsets only: optional sv/sd pair, then bc/sc,
    // then optional i<prog-if>. Searching for "bc" would
    // match inside the sv/sd hex fields.
    let rest = match rest.strip_prefix("sv") {
        Some(r) => {
            let (_subvendor, r) = id_field(r)?;
            let r = r.strip_prefix("sd")?;
            let (_subdevice, r) = id_field(r)?;
            r
        }
        None => rest,
    };
    let rest = rest.strip_prefix("bc")?;
    let (base, rest) = field(rest, 2)?;
    let rest = rest.strip_prefix("sc")?;
    let (sub, rest) = field(rest, 2)?;
    // Trailing prog-if is the only permitted tail.
    match rest {
        "" => {}
        r => {
            let r = r.strip_prefix('i')?;
            let (_prog_if, tail) = field(r, 2)?;
            if !tail.is_empty() {
                return None;
            }
        }
    }
    // 0x0000/0xffff are not vendors (0xffff is the all-ones
    // read of a removed device) and base class 0x00/0xff is
    // unclassified/unassigned: none may categorise as a
    // known, non-blocking device.
    if vendor == 0 || vendor == 0xffff || base == 0 || base == 0xff {
        return None;
    }
    Some(Modalias {
        vendor,
        device,
        base_class: base as u8,
        sub_class: sub as u8,
    })
}

impl Modalias {
    pub fn category(self) -> Category {
        categorize_device(
            self.vendor,
            ((self.base_class as u32) << 16) | ((self.sub_class as u32) << 8),
        )
    }
}

/// One inventoried device with its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventoried {
    pub facts: PciFacts,
    pub category: Category,
    /// Human verdict; never claims more than "driver bound".
    pub verdict: String,
    /// True when install-critical and no driver is bound:
    /// the plan must warn before promising a working system.
    pub blocks_confident_install: bool,
}

/// A bound-driver name as sysfs spells it (`nvme`,
/// `snd_hda_intel`, `sof-audio-pci-intel-tgl`, `vfio-pci`).
/// An empty, oversize or path-like "driver" is not a bound
/// driver: treating `Some("")` as bound laundered an
/// unbound install-critical device into a confident plan.
fn valid_driver_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['.', '-'])
        && !s.ends_with(['.', '-'])
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// PCI address as sysfs spells it (`0000:00:02.0`): domain,
/// bus, slot (<= 0x1f) and function (<= 7), all hex.
fn valid_pci_address(s: &str) -> bool {
    let mut parts = s.split(':');
    let (Some(domain), Some(bus), Some(slot_fn), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let hex = |v: &str, len: usize| {
        v.len() == len
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let Some((slot, function)) = slot_fn.split_once('.') else {
        return false;
    };
    hex(domain, 4)
        && hex(bus, 2)
        && hex(slot, 2)
        && hex(function, 1)
        && u8::from_str_radix(slot, 16).is_ok_and(|v| v <= 0x1f)
        && u8::from_str_radix(function, 16).is_ok_and(|v| v <= 7)
}

pub fn inventory(devices: &[PciFacts]) -> Vec<Inventoried> {
    // Duplicate addresses with differing facts are
    // conflicting evidence: neither copy may vouch for the
    // device (e.g. one bound, one unbound, order decides).
    let mut first_at: std::collections::HashMap<&str, &PciFacts> = std::collections::HashMap::new();
    let mut conflicting: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for d in devices {
        match first_at.get(d.address.as_str()) {
            None => {
                first_at.insert(d.address.as_str(), d);
            }
            Some(prev) if *prev != d => {
                conflicting.insert(d.address.as_str());
            }
            _ => {}
        }
    }
    devices
        .iter()
        .map(|d| {
            let category = categorize_device(d.vendor, d.class);
            let base_class = (d.class >> 16) & 0xff;
            let identity_ok = valid_pci_address(&d.address)
                && d.vendor != 0
                && d.vendor != 0xffff
                && base_class != 0
                && base_class != 0xff
                && d.class <= 0x00ff_ffff
                && !conflicting.contains(d.address.as_str());
            let driver = d.driver.as_deref().filter(|s| valid_driver_name(s));
            let (verdict, blocks) = if !identity_ok {
                (
                    "DEVICE IDENTITY UNREADABLE OR CONFLICTING: cannot prove what                      this device is or whether a driver is bound"
                        .into(),
                    true,
                )
            } else {
                match (driver, category.install_critical()) {
                    (Some(driver), _) => (
                        match firmware_package_hint(driver) {
                            Some(pkg) => format!(
                                "driver bound: {driver} (firmware package: {pkg}; \
                                 blob presence/function not verified)"
                            ),
                            None => format!(
                                "driver bound: {driver} (firmware blobs, if any, not verified)"
                            ),
                        },
                        false,
                    ),
                    (None, true) => (
                        "NO DRIVER BOUND: installed system may lack this device; \
                         check kernel/firmware support before installing"
                            .into(),
                        true,
                    ),
                    (None, false) => {
                        ("no driver bound (not install-critical)".into(), false)
                    }
                }
            };
            Inventoried {
                facts: d.clone(),
                category,
                verdict,
                blocks_confident_install: blocks,
            }
        })
        .collect()
}

/// Parse a sysfs hex value (`0x8086\n`) into u32. At most
/// eight hex digits: a wider spelling is not a sysfs u32
/// attribute, however small its value.
pub fn parse_sysfs_hex(text: &str) -> Option<u32> {
    let t = text.strip_suffix('\n').unwrap_or(text).strip_prefix("0x")?;
    if t.is_empty()
        || t.len() > 8
        || !t
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u32::from_str_radix(t, 16).ok()
}

/// PCI facts from sysfs attribute texts, or `None` when any
/// value is out of its field's range: vendor/device are u16
/// and class is 24-bit, so `0x18086` must refuse rather than
/// truncate into a guessed Intel `0x8086` (the modalias
/// parser already refuses exactly this).
pub fn pci_facts_from_texts(
    address: String,
    vendor: &str,
    device: &str,
    class: &str,
    driver: Option<String>,
) -> Option<PciFacts> {
    if !valid_pci_address(&address) {
        return None;
    }
    let vendor = u16::try_from(parse_sysfs_hex(vendor)?).ok()?;
    let class = parse_sysfs_hex(class).filter(|c| *c <= 0x00ff_ffff)?;
    let base_class = (class >> 16) & 0xff;
    // All-ones / zero vendor and unclassified class are the
    // signature of a removed or unreadable device, not a
    // known non-critical one.
    if vendor == 0 || vendor == 0xffff || base_class == 0 || base_class == 0xff {
        return None;
    }
    Some(PciFacts {
        address,
        vendor,
        device: u16::try_from(parse_sysfs_hex(device)?).ok()?,
        class,
        driver: driver.filter(|s| valid_driver_name(s)),
    })
}

/// Firmware facts for the boot story: UEFI vs BIOS and
/// whether Secure Boot state is even readable. We report
/// presence, never toggle anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareFacts {
    pub uefi: bool,
    /// SecureBoot EFI variable present (value not trusted
    /// here: reading it needs the variable format, and the
    /// installer must not claim a Secure Boot story it has
    /// not verified).
    pub secure_boot_var_present: bool,
    /// Parsed SecureBoot value when the efivar was readable
    /// (4 attribute bytes + 1 value byte). `None` = unknown;
    /// never guessed from presence alone.
    pub secure_boot_enabled: Option<bool>,
    /// TPM major version from sysfs (1 or 2), `None` when no
    /// TPM is visible. Presence only: no attestation claim.
    pub tpm_major: Option<u8>,
}

/// Parse an efivars file body: 4 little-endian attribute
/// bytes followed by the value. SecureBoot/SetupMode carry
/// exactly one value byte (0/1); anything else is hostile
/// or a different variable and yields `None`.
pub fn parse_efivar_bool(bytes: &[u8]) -> Option<bool> {
    // Attributes (LE u32) must carry NON_VOLATILE |
    // BOOTSERVICE_ACCESS | RUNTIME_ACCESS (0x7) and no bits
    // outside the known attribute mask: a planted file with
    // zero/garbage attributes and a 0 value byte must not
    // report "SecureBoot disabled" as fact.
    let [a0, a1, a2, a3, value] = bytes else {
        return None;
    };
    let attrs = u32::from_le_bytes([*a0, *a1, *a2, *a3]);
    if attrs & 0x7 != 0x7 || attrs & !0x77 != 0 {
        return None;
    }
    match value {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Exact efivars filename for SecureBoot under the EFI
/// global-variable GUID. A same-name variable under any
/// other GUID is a different variable and must never flip
/// the reported Secure Boot state.
pub const SECURE_BOOT_EFIVAR_NAME: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8f";

pub fn is_secure_boot_efivar(name: &str) -> bool {
    name == SECURE_BOOT_EFIVAR_NAME
}

/// Read an efivar bool with a hard cap: at most 6 bytes are
/// read (4 attribute + 1 value + 1 to prove oversize), so
/// a hostile/huge file is rejected by the exact-length
/// check without ever being read whole.
pub fn read_efivar_bool<R: std::io::Read>(reader: R) -> Option<bool> {
    use std::io::Read as _;
    let mut buf = Vec::with_capacity(6);
    reader.take(6).read_to_end(&mut buf).ok()?;
    parse_efivar_bool(&buf)
}

/// Parse `/sys/class/tpm/tpm0/tpm_version_major` ("2\n").
/// Only 1/2 are real; anything else is unknown, not a TPM.
pub fn parse_tpm_major(text: &str) -> Option<u8> {
    match text.strip_suffix('\n').unwrap_or(text) {
        "1" => Some(1),
        "2" => Some(2),
        _ => None,
    }
}

pub fn firmware_verdict(f: &FirmwareFacts) -> String {
    let tpm = match f.tpm_major {
        Some(v @ (1 | 2)) => {
            format!("; TPM {v}.0 present (presence only, no attestation)")
        }
        // A version outside 1/2 is unreadable evidence, not
        // a "TPM 3.0" claim.
        Some(_) => "; TPM version unreadable".into(),
        None => "; no TPM visible".into(),
    };
    // Inconsistent facts (a SecureBoot value without UEFI
    // or without the variable) are unverified, never
    // silently resolved in whichever direction reads best.
    let base: String = match (f.uefi, f.secure_boot_var_present, f.secure_boot_enabled) {
        (true, true, Some(true)) => "UEFI; SecureBoot ENABLED (read-only efivar; \
                                      shim signing is Debian's, Crabby binaries unsigned)"
            .into(),
        (true, true, Some(false)) => "UEFI; SecureBoot variable present and disabled".into(),
        (true, true, None) => "UEFI; SecureBoot variable present (value unreadable, \
                                state unverified)"
            .into(),
        (true, false, None) => "UEFI; no SecureBoot variable visible".into(),
        (false, false, None) => "BIOS/legacy boot; GRUB to MBR, no Secure Boot".into(),
        _ => "firmware facts inconsistent; Secure Boot state unverified".into(),
    };
    format!("{base}{tpm}")
}

/// Read-only live inventory (Linux). Empty + note elsewhere.
pub struct HardwareReport {
    pub devices: Vec<Inventoried>,
    pub firmware: FirmwareFacts,
    pub note: String,
}

pub fn probe_hardware() -> HardwareReport {
    #[cfg(target_os = "linux")]
    {
        let mut facts = Vec::new();
        {
            for e in crate::capped_dir_entries(std::path::Path::new("/sys/bus/pci/devices"), 4096) {
                let address = e.file_name().to_string_lossy().into_owned();
                let base = format!("/sys/bus/pci/devices/{address}");
                let read = |p: &str| {
                    crate::read_bounded_text_capped(
                        std::path::Path::new(&format!("{base}/{p}")),
                        4096,
                    )
                    .unwrap_or_default()
                };
                let driver = std::fs::read_link(format!("{base}/driver"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
                if let Some(fact) = pci_facts_from_texts(
                    address,
                    &read("vendor"),
                    &read("device"),
                    &read("class"),
                    driver,
                ) {
                    facts.push(fact);
                }
            }
        }
        facts.sort_by(|a, b| a.address.cmp(&b.address));
        // Read-only: find the SecureBoot efivar and parse its
        // value byte; never write efivars.
        let sb_path =
            crate::capped_dir_entries(std::path::Path::new("/sys/firmware/efi/efivars"), 4096)
                .into_iter()
                .find(|e| is_secure_boot_efivar(&e.file_name().to_string_lossy()))
                .map(|e| e.path());
        let firmware = FirmwareFacts {
            uefi: std::path::Path::new("/sys/firmware/efi").is_dir(),
            secure_boot_var_present: sb_path.is_some(),
            // Non-blocking regular-file open: a fifo planted
            // at the efivar path refuses, never blocks.
            secure_boot_enabled: sb_path
                .and_then(|p| crate::open_regular_file(&p).ok())
                .and_then(read_efivar_bool),
            tpm_major: crate::read_bounded_text_capped(
                std::path::Path::new("/sys/class/tpm/tpm0/tpm_version_major"),
                4096,
            )
            .ok()
            .and_then(|t| parse_tpm_major(&t)),
        };
        let devices = inventory(&facts);
        let blocking = devices
            .iter()
            .filter(|d| d.blocks_confident_install)
            .count();
        HardwareReport {
            note: format!(
                "probed {} PCI device(s) read-only; {} install-critical device(s) without a bound driver{}",
                devices.len(),
                blocking,
                if devices.len() >= 4096 {
                    "; PCI listing hit the entry cap and may be truncated"
                } else {
                    ""
                }
            ),
            devices,
            firmware,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        HardwareReport {
            devices: Vec::new(),
            firmware: FirmwareFacts {
                uefi: false,
                secure_boot_var_present: false,
                secure_boot_enabled: None,
                tpm_major: None,
            },
            note: "hardware probing is Linux-only in this prototype".into(),
        }
    }
}

pub fn render_report(report: &HardwareReport) -> String {
    let mut out = format!(
        "{}\nfirmware: {}\n",
        report.note,
        firmware_verdict(&report.firmware)
    );
    for d in &report.devices {
        if d.category == Category::Other && !d.blocks_confident_install {
            continue; // keep the install report focused
        }
        // Address/verdict are sysfs-derived: control
        // characters must not forge extra report lines.
        let clean = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect()
        };
        out.push_str(&format!(
            "{} {:04x}:{:04x} {} — {}\n",
            clean(&d.facts.address),
            d.facts.vendor,
            d.facts.device,
            d.category.label(),
            clean(&d.verdict)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(class: u32, driver: Option<&str>) -> PciFacts {
        PciFacts {
            address: "0000:00:00.0".into(),
            vendor: 0x8086,
            device: 0x1234,
            class,
            driver: driver.map(|s| s.to_string()),
        }
    }

    #[test]
    fn categories_from_class_codes() {
        assert_eq!(categorize(0x010802), Category::Storage); // NVMe
        assert_eq!(categorize(0x010601), Category::Storage); // SATA AHCI
        assert_eq!(categorize(0x020000), Category::NetworkWired);
        assert_eq!(categorize(0x0d2000), Category::NetworkWireless);
        assert_eq!(categorize(0x030000), Category::Display); // VGA
        assert_eq!(categorize(0x0c0330), Category::Input); // USB xHCI host
        assert_eq!(categorize(0x060000), Category::Other); // host bridge
    }

    #[test]
    fn unbound_critical_device_blocks_confidence() {
        let mut display = dev(0x030000, Some("i915"));
        display.address = "0000:00:02.0".into();
        let inv = inventory(&[dev(0x010802, None), display]);
        assert!(inv[0].blocks_confident_install);
        assert!(inv[0].verdict.contains("NO DRIVER BOUND"));
        assert!(!inv[1].blocks_confident_install);
        assert!(inv[1].verdict.contains("firmware-misc-nonfree"));
    }

    #[test]
    fn unbound_other_device_is_not_a_blocker() {
        let inv = inventory(&[dev(0x060000, None)]);
        assert!(!inv[0].blocks_confident_install);
    }

    #[test]
    fn sysfs_hex_parsing() {
        assert_eq!(parse_sysfs_hex("0x8086\n"), Some(0x8086));
        assert_eq!(parse_sysfs_hex("8086"), None);
        assert_eq!(parse_sysfs_hex("0xzz"), None);
        assert_eq!(parse_sysfs_hex(""), None);
        assert_eq!(parse_sysfs_hex("0x0000000008086"), None);
        // Out-of-field values refuse whole, never truncate:
        // 0x18086 is not Intel, 0x1010802 is not NVMe class.
        let ok = pci_facts_from_texts(
            "0000:00:02.0".into(),
            "0x8086\n",
            "0x2723\n",
            "0x028000\n",
            None,
        )
        .unwrap();
        assert_eq!((ok.vendor, ok.device, ok.class), (0x8086, 0x2723, 0x028000));
        for (v, d, c) in [
            ("0x18086", "0x2723", "0x028000"),
            ("0x8086", "0x12723", "0x028000"),
            ("0x8086", "0x2723", "0x1028000"),
        ] {
            assert!(
                pci_facts_from_texts("0000:00:02.0".into(), v, d, c, None).is_none(),
                "{v} {d} {c}"
            );
        }
    }

    #[test]
    fn firmware_verdicts_are_honest() {
        let uefi_sb = FirmwareFacts {
            uefi: true,
            secure_boot_var_present: true,
            secure_boot_enabled: None,
            tpm_major: None,
        };
        assert!(firmware_verdict(&uefi_sb).contains("unverified"));
        let bios = FirmwareFacts {
            uefi: false,
            secure_boot_var_present: false,
            secure_boot_enabled: None,
            tpm_major: None,
        };
        assert!(firmware_verdict(&bios).contains("BIOS"));
    }

    #[test]
    fn audio_and_bluetooth_categories() {
        assert_eq!(categorize(0x040300), Category::Audio); // HD audio
        assert_eq!(categorize(0x040100), Category::Audio); // audio device
        assert_eq!(categorize(0x040000), Category::Other); // video capture
        assert_eq!(categorize(0x040200), Category::Other); // telephony
        assert_eq!(categorize(0x048000), Category::Other); // other multimedia
        assert_eq!(categorize(0x0d1100), Category::Bluetooth);
        assert!(!Category::Audio.install_critical());
        assert!(!Category::Bluetooth.install_critical());
    }

    #[test]
    fn wifi_0280_needs_known_vendor() {
        assert_eq!(
            categorize_device(0x8086, 0x028000),
            Category::NetworkWireless
        );
        assert_eq!(
            categorize_device(0x14c3, 0x028000),
            Category::NetworkWireless
        );
        // Unknown vendor at 0280 is not guessed wireless.
        assert_eq!(categorize_device(0x9999, 0x028000), Category::NetworkWired);
        assert_eq!(categorize_device(0x8086, 0x020000), Category::NetworkWired);
    }

    #[test]
    fn firmware_hints_by_driver() {
        assert_eq!(firmware_package_hint("iwlwifi"), Some("firmware-iwlwifi"));
        assert_eq!(
            firmware_package_hint("amdgpu"),
            Some("firmware-amd-graphics")
        );
        assert_eq!(firmware_package_hint("nvme"), None);
        // Generic HDA needs no SOF blob; only SOF maps to it.
        assert_eq!(firmware_package_hint("snd_hda_intel"), None);
        assert_eq!(
            firmware_package_hint("sof-audio-pci-intel-tgl"),
            Some("firmware-sof-signed")
        );
        assert_eq!(firmware_package_hint(""), None);
        assert_eq!(firmware_package_hint("../../etc/passwd"), None);
        let inv = inventory(&[dev(0x028000, Some("iwlwifi"))]);
        assert!(inv[0].verdict.contains("firmware-iwlwifi"));
        assert!(!inv[0].blocks_confident_install);
    }

    #[test]
    fn modalias_parsing_hostile_tolerant() {
        let m = parse_modalias("pci:v00008086d00002723sv00008086sd00000000bc02sc80i00").unwrap();
        assert_eq!((m.vendor, m.device), (0x8086, 0x2723));
        assert_eq!(m.category(), Category::NetworkWireless);
        assert_eq!(parse_modalias(""), None);
        assert_eq!(parse_modalias("usb:v8086"), None);
        assert_eq!(parse_modalias("pci:vZZZZZZZZd00002723bc02sc80"), None);
        assert_eq!(parse_modalias("pci:v00008086d00002723"), None); // no bc
        assert_eq!(parse_modalias(&"pci:v".repeat(100)), None); // oversized
        assert_eq!(parse_modalias("pci:v00008086d00002723bc02sc8"), None);
        assert_eq!(
            parse_modalias("pci:v00008086d00002723bc02sc80i00\u{1f600}"),
            None
        );
    }

    #[test]
    fn efivar_bool_parsing() {
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0, 1]), Some(true));
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0, 0]), Some(false));
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0]), None);
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0, 2]), None);
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0, 1, 1]), None);
        assert_eq!(parse_efivar_bool(&[]), None);
    }

    #[test]
    fn modalias_rejects_oversized_ids_and_bc_in_sv_sd() {
        // v00018086 must not truncate to vendor 0x8086.
        assert_eq!(
            parse_modalias("pci:v00018086d00002723sv00008086sd00000000bc02sc80i00"),
            None
        );
        assert_eq!(
            parse_modalias("pci:v00008086d00012723sv00008086sd00000000bc02sc80i00"),
            None
        );
        assert_eq!(
            parse_modalias("pci:v00008086d00002723sv00018086sd00000000bc02sc80i00"),
            None
        );
        // "bc" inside sv/sd hex is data, not the bc marker:
        // this valid modalias was falsely rejected by find().
        let m = parse_modalias("pci:v00008086d00002723sv0000bc86sd0000bc00bc02sc80i00").unwrap();
        assert_eq!(
            (m.vendor, m.device, m.base_class, m.sub_class),
            (0x8086, 0x2723, 0x02, 0x80)
        );
        // Fixed offsets: junk between fields, missing sd,
        // and trailing garbage are all rejected.
        assert_eq!(parse_modalias("pci:v00008086d00002723xxbc02sc80"), None);
        assert_eq!(
            parse_modalias("pci:v00008086d00002723sv00008086bc02sc80i00"),
            None
        );
        assert_eq!(
            parse_modalias("pci:v00008086d00002723bc02sc80i00junk"),
            None
        );
        assert_eq!(parse_modalias("pci:v00008086d00002723bc02sc80x00"), None);
        // No sv/sd pair and no prog-if remain acceptable.
        assert!(parse_modalias("pci:v00008086d00002723bc02sc80").is_some());
    }

    #[test]
    fn secure_boot_efivar_name_and_capped_read() {
        assert!(is_secure_boot_efivar(
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8f"
        ));
        // Same name, wrong GUID; prefixes/suffixes; case.
        assert!(!is_secure_boot_efivar(
            "SecureBoot-00000000-0000-0000-0000-000000000000"
        ));
        assert!(!is_secure_boot_efivar("SecureBoot-"));
        assert!(!is_secure_boot_efivar(
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8f.bak"
        ));
        assert!(!is_secure_boot_efivar(
            "secureboot-8be4df61-93ca-11d2-aa0d-00e098032b8f"
        ));
        assert!(!is_secure_boot_efivar(
            "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8f"
        ));
        // Capped read: exact 5 bytes parse, oversized input
        // is rejected (never truncated into acceptance).
        assert_eq!(read_efivar_bool(&[7u8, 0, 0, 0, 1][..]), Some(true));
        assert_eq!(read_efivar_bool(&[7u8, 0, 0, 0, 0][..]), Some(false));
        assert_eq!(read_efivar_bool(&[7u8, 0, 0, 0, 1, 1][..]), None);
        let huge = vec![1u8; 1_000_000];
        assert_eq!(read_efivar_bool(&huge[..]), None);
        assert_eq!(read_efivar_bool(&[][..]), None);
    }

    #[test]
    fn empty_or_hostile_driver_is_not_bound() {
        let drivers: Vec<String> = vec![
            String::new(),
            " ".into(),
            "../../etc/passwd".into(),
            "nvme\nforged".into(),
            "x".repeat(65),
        ];
        for driver in &drivers {
            let inv = inventory(&[dev(0x010802, Some(driver))]);
            assert!(inv[0].blocks_confident_install, "{driver:?}");
            assert!(inv[0].verdict.contains("NO DRIVER BOUND"));
        }
        // Same through the sysfs-text constructor.
        let f = pci_facts_from_texts(
            "0000:01:00.0".into(),
            "0x144d",
            "0xa808",
            "0x010802",
            Some(String::new()),
        )
        .unwrap();
        assert_eq!(f.driver, None);
    }

    #[test]
    fn invalid_pci_identity_blocks_and_refuses() {
        // All-ones vendor / unclassified class / malformed
        // address: unreadable device, never "other, fine".
        for (v, c) in [
            ("0xffff", "0x010802"),
            ("0x0000", "0x010802"),
            ("0x8086", "0xffffff"),
            ("0x8086", "0x000000"),
        ] {
            assert!(
                pci_facts_from_texts("0000:00:02.0".into(), v, "0x2723", c, None).is_none(),
                "{v} {c}"
            );
        }
        for addr in ["", "../00:02.0", "0000:00:20.0", "0000:00:02.8", "0:0:2.0"] {
            assert!(
                pci_facts_from_texts(addr.into(), "0x8086", "0x2723", "0x028000", None).is_none(),
                "{addr}"
            );
        }
        let mut ghost = dev(0xffffff, Some("nvme"));
        ghost.vendor = 0xffff;
        let inv = inventory(&[ghost]);
        assert!(inv[0].blocks_confident_install);
        assert!(inv[0].verdict.contains("UNREADABLE"));
        // Modalias agrees.
        assert_eq!(parse_modalias("pci:v0000ffffd00002723bc02sc80i00"), None);
        assert_eq!(parse_modalias("pci:v00000000d00002723bc02sc80i00"), None);
        assert_eq!(parse_modalias("pci:v00008086d00002723bcffsc80i00"), None);
        assert_eq!(parse_modalias("pci:v00008086d00002723bc00sc80i00"), None);
    }

    #[test]
    fn duplicate_address_conflict_blocks_both() {
        let bound = dev(0x010802, Some("nvme"));
        let unbound = dev(0x010802, None);
        let inv = inventory(&[bound.clone(), unbound]);
        assert!(inv.iter().all(|d| d.blocks_confident_install));
        // Identical duplicates are not a conflict.
        let inv = inventory(&[bound.clone(), bound]);
        assert!(inv.iter().all(|d| !d.blocks_confident_install));
    }

    #[test]
    fn efivar_attributes_and_firmware_consistency() {
        // Zero/garbage attributes are not a SecureBoot fact.
        assert_eq!(parse_efivar_bool(&[0, 0, 0, 0, 0]), None);
        assert_eq!(parse_efivar_bool(&[0xff, 0xff, 0, 0, 1]), None);
        assert_eq!(parse_efivar_bool(&[7, 0, 0, 0, 1]), Some(true));
        // Value without UEFI/variable is inconsistent, and
        // TPM 3 is unreadable, not a claim.
        let f = FirmwareFacts {
            uefi: false,
            secure_boot_var_present: false,
            secure_boot_enabled: Some(true),
            tpm_major: Some(3),
        };
        let v = firmware_verdict(&f);
        assert!(v.contains("inconsistent"), "{v}");
        assert!(v.contains("TPM version unreadable"), "{v}");
        assert!(!v.contains("TPM 3.0"));
    }

    #[test]
    fn tpm_and_secureboot_verdicts() {
        assert_eq!(parse_tpm_major("2\n"), Some(2));
        assert_eq!(parse_tpm_major("1"), Some(1));
        assert_eq!(parse_tpm_major("3"), None);
        assert_eq!(parse_tpm_major(""), None);
        assert_eq!(parse_tpm_major("2; rm -rf /"), None);
        let f = FirmwareFacts {
            uefi: true,
            secure_boot_var_present: true,
            secure_boot_enabled: Some(true),
            tpm_major: Some(2),
        };
        let v = firmware_verdict(&f);
        assert!(v.contains("SecureBoot ENABLED"));
        assert!(v.contains("TPM 2.0"));
        assert!(v.contains("unsigned"));
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_sysfs_canonical_spelling_only() {
        // trim() repaired padded/NBSP/CRLF sysfs text and
        // from_str_radix accepted uppercase hex the kernel
        // never prints: a planted attribute spelling verified
        // as the real device. Only the kernel spelling (plus
        // its single trailing newline) is evidence.
        let good = "pci:v0000144dd0000a808bc01sc08i02";
        assert!(parse_modalias(good).is_some());
        assert!(parse_modalias(&format!("{good}\n")).is_some());
        for bad in [
            format!(" {good}"),
            format!("{good} "),
            format!("\u{a0}{good}"),
            format!("{good}\r\n"),
            format!("{good}\n\n"),
            "pci:v0000144Dd0000A808bc01sc08i02".to_string(),
        ] {
            assert_eq!(parse_modalias(&bad), None, "{bad:?}");
        }
        assert_eq!(parse_sysfs_hex("0xabcd\n"), Some(0xabcd));
        for bad in [" 0xabcd", "0xabcd ", "0xabcd\r\n", "0Xabcd", "0xABCD"] {
            assert_eq!(parse_sysfs_hex(bad), None, "{bad:?}");
        }
        assert_eq!(parse_tpm_major("2\n"), Some(2));
        for bad in [" 2", "2 ", "2\r\n", "2\n\n", "\u{a0}2"] {
            assert_eq!(parse_tpm_major(bad), None, "{bad:?}");
        }
        // Uppercase PCI address is not the sysfs spelling.
        assert!(
            pci_facts_from_texts("0000:0A:02.0".into(), "0x8086", "0x2723", "0x028000", None)
                .is_none()
        );
        // Driver names ending in '.'/'-' or carrying ".." are
        // not bound-driver names.
        for driver in ["nvme.", "nvme-", "a..b"] {
            let f = pci_facts_from_texts(
                "0000:01:00.0".into(),
                "0x144d",
                "0xa808",
                "0x010802",
                Some(driver.into()),
            )
            .unwrap();
            assert_eq!(f.driver, None, "{driver}");
        }
    }
}
