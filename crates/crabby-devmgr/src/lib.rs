//! Crabby Device Manager — core logic (no GUI, no new dependencies).
//!
//! Enumerates hardware devices, groups them into Windows-Device-Manager
//! style categories, and exposes a semantic agent API
//! ([`DeviceManager::list_devices`], [`DeviceManager::get_device`],
//! [`DeviceManager::search`], [`DeviceManager::perform_action`]) with
//! permission gating, mandatory confirmation for destructive actions, an
//! audit log, and undo where an inverse action exists.
//!
//! Platform honesty:
//! - Linux: real enumeration from `/sys` (PCI, USB, net, block, input,
//!   DRM, sound, power, thermal, DMI) and `/proc/cpuinfo` (+ ALSA cards).
//!   Enable/disable/uninstall/rescan write the documented sysfs control
//!   files (`enable`, `authorized`, `remove`, `rescan`) and surface the
//!   OS error verbatim (e.g. permission denied when not root).
//! - Windows: real enumeration via SetupAPI/CfgMgr32 FFI, with
//!   enable/disable/remove (`SetupDiCallClassInstaller`) and rescan
//!   (`CM_Reenumerate_DevNode`); see `winmac`.
//! - macOS: real enumeration via `system_profiler` parsing; actions
//!   are not implemented (no IOKit mutation) and say so.
//!   Both are cross-checked for windows-gnu / macos-arm64 and
//!   parser-tested, but not yet run on real hardware.
//! - "Update driver" is not implemented on any platform yet (there is no
//!   driver-store integration); it reports that instead of pretending.

use std::collections::BTreeMap;

pub mod bundle;
pub mod diagnosis;
pub mod inventory;
pub use bundle::{
    accessibility_tree, announcement, export_csv, export_text, is_problem, problem_devices,
    A11yNode, Locale, Prefs,
};
mod winmac;
pub use diagnosis::{
    diagnose, health_summary, Diagnosis, DriverUpdateState, HealthSummary, Severity,
};
pub mod problem;
pub use inventory::{
    compare_driver_versions, diff_inventories, export_inventory_csv, export_inventory_json,
    parse_driver_date, problem_code, problem_code_devices, stale_drivers, status_counts,
    DeviceChange, DriverAge, InventoryDiff, ProblemCode,
};
pub use problem::{
    assess_device, assess_devices, find_duplicates, known_problem_codes, lookup_problem_code,
    plan_driver_change, remediation_plan, reported_problem_code, AssessmentSource,
    DriverChangeKind, DriverChangeOptions, DriverChangePlan, DriverDate, DriverSnapshot,
    DriverVersion, DuplicateGroup, DuplicateReason, PlanStep, PlanVerdict, ProblemAssessment,
    ProblemCodeInfo, ProblemCodeLookup, RemediationCounts, RemediationGroup, RemediationKind,
    RemediationPlan, UsualFix,
};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
pub use winmac::{parse_system_profiler, status_from_devnode, windows_class_to_category};

// ---------- categories & status ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Processors,
    Display,
    Network,
    Storage,
    Usb,
    Input,
    Audio,
    Power,
    System,
    Firmware,
    Other,
}

impl Category {
    pub fn all() -> [Category; 11] {
        [
            Category::Processors,
            Category::Display,
            Category::Network,
            Category::Storage,
            Category::Usb,
            Category::Input,
            Category::Audio,
            Category::Power,
            Category::System,
            Category::Firmware,
            Category::Other,
        ]
    }
    pub fn label(self) -> &'static str {
        match self {
            Category::Processors => "Processors",
            Category::Display => "Display adapters",
            Category::Network => "Network adapters",
            Category::Storage => "Disk drives",
            Category::Usb => "Universal Serial Bus controllers",
            Category::Input => "Human Interface Devices",
            Category::Audio => "Sound, video and game controllers",
            Category::Power => "Batteries",
            Category::System => "System devices",
            Category::Firmware => "Firmware",
            Category::Other => "Other devices",
        }
    }
    pub fn short_label(self) -> &'static str {
        match self {
            Category::Processors => "Processors",
            Category::Display => "Display",
            Category::Network => "Network",
            Category::Storage => "Storage",
            Category::Usb => "USB",
            Category::Input => "Input",
            Category::Audio => "Audio",
            Category::Power => "Power",
            Category::System => "System",
            Category::Firmware => "Firmware",
            Category::Other => "Other",
        }
    }
    pub fn parse(s: &str) -> Option<Category> {
        let s = s.to_ascii_lowercase();
        Category::all().into_iter().find(|c| {
            c.short_label().to_ascii_lowercase() == s || c.label().to_ascii_lowercase() == s
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Driver bound / device present and usable.
    Working,
    /// Present, but no driver is bound to it.
    NoDriver,
    /// Present but disabled (sysfs `enable`/`authorized` is 0).
    Disabled,
    /// Present, state could not be determined.
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Working => "Working properly",
            Status::NoDriver => "No driver",
            Status::Disabled => "Disabled",
            Status::Unknown => "Unknown",
        }
    }
    pub fn short_label(self) -> &'static str {
        match self {
            Status::Working => "Working",
            Status::NoDriver => "No driver",
            Status::Disabled => "Disabled",
            Status::Unknown => "Unknown",
        }
    }
}

// ---------- device ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    /// Stable id, e.g. `pci:0000:00:03.0`, `net:eth0`, `cpu:0`.
    pub id: String,
    pub name: String,
    pub category: Category,
    pub status: Status,
    pub manufacturer: Option<String>,
    pub driver: Option<String>,
    /// Bus/source: "pci", "usb", "net", "block", "cpu", "input", ...
    pub bus: String,
    /// Human location, e.g. "PCI bus 0, device 3, function 0".
    pub location: String,
    pub sysfs_path: Option<String>,
    /// Ordered detail rows for the properties pane / agent API.
    pub properties: Vec<(String, String)>,
}

impl Device {
    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    /// Every whitespace-separated query token must appear somewhere in
    /// the device's searchable text (case-insensitive).
    pub fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        let mut hay = format!(
            "{} {} {} {} {} {} {} {}",
            self.id,
            self.name,
            self.category.label(),
            self.status.label(),
            self.manufacturer.as_deref().unwrap_or(""),
            self.driver.as_deref().unwrap_or(""),
            self.bus,
            self.location
        )
        .to_ascii_lowercase();
        for (k, v) in &self.properties {
            hay.push(' ');
            hay.push_str(&k.to_ascii_lowercase());
            hay.push(' ');
            hay.push_str(&v.to_ascii_lowercase());
        }
        q.split_whitespace().all(|tok| hay.contains(tok))
    }
    pub fn summary(&self) -> String {
        format!(
            "{} [{}] {} — driver: {}",
            self.name,
            self.category.short_label(),
            self.status.label(),
            self.driver.as_deref().unwrap_or("none")
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct DeviceFilter {
    pub category: Option<Category>,
    pub status: Option<Status>,
    pub query: String,
}

impl DeviceFilter {
    pub fn accepts(&self, d: &Device) -> bool {
        self.category.map_or(true, |c| c == d.category)
            && self.status.map_or(true, |s| s == d.status)
            && d.matches(&self.query)
    }
}

pub fn filter_devices<'a>(devices: &'a [Device], filter: &DeviceFilter) -> Vec<&'a Device> {
    devices.iter().filter(|d| filter.accepts(d)).collect()
}

pub fn category_counts(devices: &[Device]) -> Vec<(Category, usize)> {
    let mut map: BTreeMap<Category, usize> = BTreeMap::new();
    for d in devices {
        *map.entry(d.category).or_default() += 1;
    }
    Category::all()
        .into_iter()
        .filter_map(|c| map.get(&c).map(|n| (c, *n)))
        .collect()
}

fn sort_devices(devices: &mut [Device]) {
    devices.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.id.cmp(&b.id))
    });
}

// ---------- pure parsing helpers (unit-tested) ----------

pub fn parse_hex_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    // from_str_radix accepts a leading '+'; hex ids never carry a sign.
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// PCI vendor id -> vendor name for common vendors (subset; unknown
/// vendors render as `Vendor 0xXXXX` rather than a guessed name).
pub fn pci_vendor_name(vendor: u32) -> String {
    let name = match vendor {
        0x8086 | 0x8087 => "Intel",
        0x1022 | 0x1002 => "AMD",
        0x10de => "NVIDIA",
        0x1af4 | 0x1b36 => "Red Hat",
        0x14e4 => "Broadcom",
        0x10ec => "Realtek",
        0x168c | 0x17cb => "Qualcomm",
        0x1234 => "QEMU",
        0x15ad => "VMware",
        0x80ee => "VirtualBox",
        0x1d0f => "Amazon",
        0x1414 => "Microsoft",
        0x1a03 => "ASPEED",
        0x1028 => "Dell",
        0x103c => "HP",
        0x17aa => "Lenovo",
        0x1043 => "ASUS",
        0x1458 => "Gigabyte",
        0x1462 => "MSI",
        0x1c5c => "SK hynix",
        0x144d => "Samsung",
        0x15b7 => "SanDisk",
        0x1987 => "Phison",
        0x1e0f => "KIOXIA",
        0x1344 => "Micron",
        0x1e4b => "Crucial",
        0x1106 => "VIA",
        0x1969 => "Qualcomm Atheros",
        0x1c2c => "Silicon Motion",
        0x106b => "Apple",
        _ => return format!("Vendor 0x{vendor:04x}"),
    };
    name.to_string()
}

/// Modern virtio PCI device id (0x1040 + virtio type) -> description.
pub fn virtio_device_name(device: u32) -> Option<&'static str> {
    Some(match device {
        0x1000 | 0x1041 => "Virtio network adapter",
        0x1001 | 0x1042 => "Virtio storage controller",
        0x1003 | 0x1043 => "Virtio console",
        0x1005 | 0x1044 => "Virtio entropy device",
        0x1045 => "Virtio memory balloon",
        0x1048 => "Virtio SCSI controller",
        0x1049 => "Virtio 9p transport",
        0x1050 => "Virtio GPU",
        0x1052 => "Virtio input device",
        0x1053 => "Virtio socket device",
        0x1054 => "Virtio crypto device",
        0x1057 => "Virtio IOMMU",
        0x1058 => "Virtio memory device",
        0x1059 => "Virtio sound device",
        0x105a => "Virtio filesystem device",
        0x105b => "Virtio persistent memory device",
        _ => return None,
    })
}

/// PCI class code (24-bit) -> (category, description).
pub fn pci_class_info(class: u32) -> (Category, &'static str) {
    let base = (class >> 16) & 0xff;
    let sub = (class >> 8) & 0xff;
    match (base, sub) {
        (0x01, 0x01) => (Category::Storage, "IDE controller"),
        (0x01, 0x06) => (Category::Storage, "SATA controller"),
        (0x01, 0x08) => (Category::Storage, "NVMe controller"),
        (0x01, _) => (Category::Storage, "Mass storage controller"),
        (0x02, 0x00) => (Category::Network, "Ethernet controller"),
        (0x02, 0x07) => (Category::Network, "InfiniBand controller"),
        (0x02, _) => (Category::Network, "Network controller"),
        (0x03, 0x00) => (Category::Display, "VGA compatible controller"),
        (0x03, 0x02) => (Category::Display, "3D controller"),
        (0x03, _) => (Category::Display, "Display controller"),
        (0x04, 0x01) => (Category::Audio, "Audio device"),
        (0x04, _) => (Category::Audio, "Multimedia controller"),
        (0x05, _) => (Category::System, "Memory controller"),
        (0x06, 0x00) => (Category::System, "Host bridge"),
        (0x06, 0x04) => (Category::System, "PCI bridge"),
        (0x06, _) => (Category::System, "Bridge device"),
        (0x07, _) => (Category::Other, "Communication controller"),
        (0x08, _) => (Category::System, "System peripheral"),
        (0x09, _) => (Category::Input, "Input device controller"),
        (0x0c, 0x03) => (Category::Usb, "USB controller"),
        (0x0c, _) => (Category::Other, "Serial bus controller"),
        (0x0d, _) => (Category::Network, "Wireless controller"),
        (0x0e, _) => (Category::Other, "Intelligent controller"),
        (0x10, _) => (Category::Other, "Encryption controller"),
        (0x11, _) => (Category::Other, "Signal processing controller"),
        (0xff, _) => (Category::Other, "Unclassified device"),
        _ => (Category::Other, "PCI device"),
    }
}

/// "0000:00:03.0" -> "PCI bus 0, device 3, function 0"
pub fn pci_location(address: &str) -> String {
    // Canonical sysfs form only: DDDD:BB:DD.F, hex, device <= 31,
    // function <= 7. Junk fields must not mint a clean-looking
    // "bus 0, device 0" location; they fall back to the raw text.
    let parts: Vec<&str> = address.split(|c| c == ':' || c == '.').collect();
    let field = |s: &str, width: usize| -> Option<u32> {
        if s.len() != width || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(s, 16).ok()
    };
    if parts.len() == 4 {
        if let (Some(_domain), Some(bus), Some(device), Some(function)) = (
            field(parts[0], 4),
            field(parts[1], 2),
            field(parts[2], 2).filter(|d| *d <= 31),
            field(parts[3], 1).filter(|f| *f <= 7),
        ) {
            return format!("PCI bus {bus}, device {device}, function {function}");
        }
    }
    format!("PCI {address}")
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuInfo {
    pub index: u32,
    pub model: String,
    pub vendor: String,
    pub mhz: Option<f64>,
    pub cache: String,
    pub cores: Option<u32>,
    pub microcode: String,
    pub flags: usize,
}

fn canonical_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

pub fn parse_cpuinfo(text: &str) -> Vec<CpuInfo> {
    let mut cpus: Vec<CpuInfo> = Vec::new();
    let mut cur: Option<CpuInfo> = None;
    let mut seen: Vec<&str> = Vec::new();
    let mut index_ok = true;
    for line in text.lines().take(262_144).chain(std::iter::once("")) {
        let line = line.trim_matches(|c| c == ' ' || c == '\t');
        if line.is_empty() {
            if let Some(c) = cur.take() {
                // A block whose processor index was non-canonical,
                // or a duplicate index, is not a second CPU that
                // silently shares cpu:0's identity.
                if index_ok
                    && !c.model.is_empty()
                    && cpus.len() < 8192
                    && !cpus.iter().any(|x: &CpuInfo| x.index == c.index)
                {
                    cpus.push(c);
                }
            }
            seen.clear();
            index_ok = true;
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (
            k.trim_matches(|c| c == ' ' || c == '\t'),
            v.trim_matches(|c| c == ' ' || c == '\t'),
        );
        // First occurrence of each key wins; a repeated key later
        // in the block cannot rewrite the model/index already read.
        if seen.contains(&k) {
            continue;
        }
        seen.push(k);
        let c = cur.get_or_insert_with(CpuInfo::default);
        match k {
            "processor" => match canonical_u32(v) {
                Some(i) => c.index = i,
                None => index_ok = false,
            },
            "model name" | "Model" | "Hardware" => {
                if c.model.is_empty() {
                    c.model = sanitize_untrusted(v, 256);
                }
            }
            "vendor_id" => {
                c.vendor = sanitize_untrusted(
                    match v {
                        "AuthenticAMD" => "AMD",
                        "GenuineIntel" => "Intel",
                        other => other,
                    },
                    256,
                )
            }
            "cpu MHz" => {
                // Plain decimal only: inf/NaN/signs/exponents are
                // not a clock speed, and absurd values are junk.
                let shape_ok = {
                    let (i, f) = match v.split_once('.') {
                        Some((i, f)) => (i, Some(f)),
                        None => (v, None),
                    };
                    !i.is_empty()
                        && i.bytes().all(|b| b.is_ascii_digit())
                        && !(i.len() > 1 && i.starts_with('0'))
                        && f.is_none_or(|f| {
                            !f.is_empty() && f.len() <= 6 && f.bytes().all(|b| b.is_ascii_digit())
                        })
                };
                c.mhz = shape_ok
                    .then(|| v.parse::<f64>().ok())
                    .flatten()
                    .filter(|m| m.is_finite() && *m > 0.0 && *m <= 20_000.0);
            }
            "cache size" => c.cache = sanitize_untrusted(v, 256),
            "cpu cores" => {
                c.cores = canonical_u32(v).filter(|n| (1..=65_536).contains(n));
            }
            "microcode" => c.microcode = sanitize_untrusted(v, 256),
            "flags" | "Features" => {
                let mut uniq: Vec<&str> = Vec::new();
                for f in v.split_ascii_whitespace().take(4096) {
                    if !uniq.contains(&f) {
                        uniq.push(f);
                    }
                }
                c.flags = uniq.len();
            }
            _ => {}
        }
    }
    cpus
}

/// ALSA `/proc/asound/cards` first lines:
/// ` 0 [PCH            ]: HDA-Intel - HDA Intel PCH`
pub fn parse_asound_cards(text: &str) -> Vec<(u32, String, String)> {
    let mut out: Vec<(u32, String, String)> = Vec::new();
    for line in text.lines().take(8192) {
        let t = line.trim_start_matches(|c| c == ' ' || c == '\t');
        let Some((num, rest)) = t.split_once(' ') else {
            continue;
        };
        // Canonical card index only (`+0`/`00` are not ALSA's
        // spelling), and a duplicate index never shadows the first.
        let Some(idx) = canonical_u32(num) else {
            continue;
        };
        if out.iter().any(|(i, _, _)| *i == idx) || out.len() >= 1024 {
            continue;
        }
        if rest
            .trim_start_matches(|c| c == ' ' || c == '\t')
            .starts_with('[')
        {
            if let Some((_, after)) = rest.split_once("]:") {
                let after = after.trim_matches(|c| c == ' ' || c == '\t');
                let (driver, name) = match after.split_once(" - ") {
                    Some((d, n)) => (
                        sanitize_untrusted(d.trim_matches(|c| c == ' ' || c == '\t'), 256),
                        sanitize_untrusted(n.trim_matches(|c| c == ' ' || c == '\t'), 256),
                    ),
                    None => (String::new(), sanitize_untrusted(after, 256)),
                };
                if !name.is_empty() {
                    out.push((idx, name, driver));
                }
            }
        }
    }
    out
}

// ---------- enumeration ----------

fn read_trim(path: &Path) -> Option<String> {
    // Bounded + sanitized: sysfs strings are untrusted (USB/DMI
    // descriptors can carry control/bidi chars and be huge in a
    // fixture/hostile tree); cap at 64KiB read, 512 chars kept.
    read_bounded_text(path, 64 * 1024)
        .map(|s| sanitize_untrusted(s.trim().trim_matches('\0').trim(), 512))
        .filter(|s| !s.is_empty())
}

fn list_sorted(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .take(8192)
                .map(|e| sanitize_untrusted(&e.file_name().to_string_lossy(), 256))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn driver_of(device_dir: &Path) -> Option<String> {
    let target = std::fs::read_link(device_dir.join("driver")).ok()?;
    target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
}

fn driver_version(sys: &Path, driver: &Option<String>) -> Option<String> {
    let d = driver.as_ref()?;
    read_trim(&sys.join("module").join(d.replace('-', "_")).join("version"))
}
fn props(pairs: Vec<(&str, Option<String>)>) -> Vec<(String, String)> {
    pairs
        .into_iter()
        .filter_map(|(k, v)| v.filter(|s| !s.is_empty()).map(|v| (k.to_string(), v)))
        .collect()
}

/// Enumerate from explicit sys/proc roots (fixture-testable).
pub fn enumerate_from(sys: &Path, proc_: &Path) -> Vec<Device> {
    let mut out = Vec::new();
    enumerate_cpus(proc_, &mut out);
    enumerate_pci(sys, &mut out);
    enumerate_usb(sys, &mut out);
    enumerate_net(sys, &mut out);
    enumerate_block(sys, &mut out);
    enumerate_input(sys, &mut out);
    enumerate_drm(sys, &mut out);
    enumerate_sound(sys, proc_, &mut out);
    enumerate_power(sys, &mut out);
    enumerate_thermal(sys, &mut out);
    enumerate_bluetooth(sys, &mut out);
    enumerate_dmi(sys, &mut out);
    sort_devices(&mut out);
    out
}

/// Enumerate the host. Linux reads real `/sys` + `/proc`; Windows
/// uses SetupAPI; macOS parses `system_profiler`.
pub fn enumerate_devices() -> Vec<Device> {
    #[cfg(target_os = "linux")]
    {
        enumerate_from(Path::new("/sys"), Path::new("/proc"))
    }
    #[cfg(windows)]
    {
        let mut devices = winmac::enumerate_windows();
        sort_devices(&mut devices);
        devices
    }
    #[cfg(target_os = "macos")]
    {
        let mut devices = winmac::enumerate_macos();
        sort_devices(&mut devices);
        devices
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

pub fn platform_note() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux: devices enumerated live from /sys and /proc."
    }
    #[cfg(windows)]
    {
        "Windows: devices enumerated live via SetupAPI/CfgMgr32 (unverified on hardware)."
    }
    #[cfg(target_os = "macos")]
    {
        "macOS: devices enumerated via system_profiler (unverified on hardware); actions are not implemented."
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        "Device enumeration is not implemented on this platform yet."
    }
}

fn enumerate_bluetooth(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/bluetooth");
    for name in list_sorted(&base) {
        if !name.starts_with("hci") || name.contains(':') {
            continue;
        }
        let dir = base.join(&name);
        let address = read_trim(&dir.join("address"));
        let driver = driver_of(&dir);
        out.push(Device {
            id: format!("bluetooth:{name}"),
            name: format!("Bluetooth adapter {name}"),
            category: Category::Network,
            // Presence in sysfs is not proof the adapter works; only a
            // bound driver earns Working (adapter up/down is not read).
            status: if driver.is_some() {
                Status::Working
            } else {
                Status::NoDriver
            },
            manufacturer: None,
            driver: driver.clone(),
            bus: "bluetooth".into(),
            location: format!("Bluetooth {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Address", address),
                ("Driver version", driver_version(sys, &driver)),
            ]),
        });
    }
}
fn enumerate_cpus(proc_: &Path, out: &mut Vec<Device>) {
    let Some(text) = read_bounded_text(&proc_.join("cpuinfo"), 4 * 1024 * 1024) else {
        return;
    };
    let cpus = parse_cpuinfo(&text);
    let total = cpus.len();
    for cpu in cpus {
        let mut p = vec![
            ("Logical processor", Some(cpu.index.to_string())),
            ("Logical processors total", Some(total.to_string())),
        ];
        if let Some(mhz) = cpu.mhz {
            p.push(("Current speed", Some(format!("{:.2} GHz", mhz / 1000.0))));
        }
        p.push(("Cache", Some(cpu.cache.clone())));
        p.push(("Cores per socket", cpu.cores.map(|c| c.to_string())));
        p.push(("Microcode", Some(cpu.microcode.clone())));
        if cpu.flags > 0 {
            p.push(("Feature flags", Some(cpu.flags.to_string())));
        }
        out.push(Device {
            id: format!("cpu:{}", cpu.index),
            name: sanitize_untrusted(&cpu.model, 256),
            category: Category::Processors,
            status: Status::Working,
            manufacturer: (!cpu.vendor.is_empty()).then(|| sanitize_untrusted(&cpu.vendor, 256)),
            driver: None,
            bus: "cpu".into(),
            location: format!("Processor {}", cpu.index),
            sysfs_path: None,
            properties: props(p),
        });
    }
}

fn enumerate_pci(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("bus/pci/devices");
    for addr in list_sorted(&base) {
        let dir = base.join(&addr);
        let vendor = read_trim(&dir.join("vendor"))
            .and_then(|s| parse_hex_u32(&s))
            .unwrap_or(0);
        let device = read_trim(&dir.join("device"))
            .and_then(|s| parse_hex_u32(&s))
            .unwrap_or(0);
        let class = read_trim(&dir.join("class"))
            .and_then(|s| parse_hex_u32(&s))
            .unwrap_or(0);
        let (category, desc) = pci_class_info(class);
        let vendor_name = pci_vendor_name(vendor);
        let name = if vendor == 0x1af4 {
            match virtio_device_name(device) {
                Some(v) => format!("{vendor_name} {v}"),
                None => format!("{vendor_name} {desc}"),
            }
        } else {
            format!("{vendor_name} {desc}")
        };
        let driver = driver_of(&dir);
        let enabled = read_trim(&dir.join("enable"));
        // Host bridges etc. report enable=0 with no driver bound; that
        // is "no driver", not a user-disabled device.
        let status = if enabled.as_deref() == Some("0") && driver.is_some() {
            Status::Disabled
        } else if driver.is_some() {
            Status::Working
        } else {
            Status::NoDriver
        };
        let subsystem = match (
            read_trim(&dir.join("subsystem_vendor")),
            read_trim(&dir.join("subsystem_device")),
        ) {
            (Some(v), Some(d)) => Some(format!("{v}:{d}")),
            _ => None,
        };
        out.push(Device {
            id: format!("pci:{addr}"),
            name,
            category,
            status,
            manufacturer: Some(vendor_name),
            driver: driver.clone(),
            bus: "pci".into(),
            location: pci_location(&addr),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("PCI address", Some(addr.clone())),
                (
                    "Vendor / device ID",
                    Some(format!("{vendor:04x}:{device:04x}")),
                ),
                ("Class code", Some(format!("{class:06x}"))),
                ("Subsystem", subsystem),
                ("IRQ", read_trim(&dir.join("irq"))),
                ("Modalias", read_trim(&dir.join("modalias"))),
                ("Enabled (sysfs)", enabled),
                ("Revision", read_trim(&dir.join("revision"))),
                ("Driver version", driver_version(sys, &driver)),
            ]),
        });
    }
}

fn enumerate_usb(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("bus/usb/devices");
    for name in list_sorted(&base) {
        if name.contains(':') {
            continue; // interface, not a device
        }
        let dir = base.join(&name);
        let Some(vid) = read_trim(&dir.join("idVendor")) else {
            continue;
        };
        let pid = read_trim(&dir.join("idProduct")).unwrap_or_default();
        let product = read_trim(&dir.join("product"));
        let manufacturer = read_trim(&dir.join("manufacturer"));
        let authorized = read_trim(&dir.join("authorized"));
        let status = if authorized.as_deref() == Some("0") {
            Status::Disabled
        } else {
            Status::Working
        };
        out.push(Device {
            id: format!("usb:{name}"),
            name: product
                .clone()
                .unwrap_or_else(|| format!("USB device {vid}:{pid}")),
            category: Category::Usb,
            status,
            manufacturer,
            driver: driver_of(&dir),
            bus: "usb".into(),
            location: format!("USB {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Vendor / product ID", Some(format!("{vid}:{pid}"))),
                ("Serial", read_trim(&dir.join("serial"))),
                (
                    "Speed",
                    read_trim(&dir.join("speed")).map(|s| format!("{s} Mbit/s")),
                ),
                ("Device class", read_trim(&dir.join("bDeviceClass"))),
                ("Authorized (sysfs)", authorized),
            ]),
        });
    }
}

fn enumerate_net(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/net");
    for name in list_sorted(&base) {
        let dir = base.join(&name);
        let operstate = read_trim(&dir.join("operstate"));
        let speed = read_trim(&dir.join("speed")).filter(|s| s != "-1");
        let driver = driver_of(&dir.join("device"));
        out.push(Device {
            id: format!("net:{name}"),
            name: format!("Network interface {name}"),
            category: Category::Network,
            status: Status::Working,
            manufacturer: None,
            driver,
            bus: "net".into(),
            location: format!("Interface {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("MAC address", read_trim(&dir.join("address"))),
                ("Link state", operstate),
                ("Speed", speed.map(|s| format!("{s} Mbit/s"))),
                ("Duplex", read_trim(&dir.join("duplex"))),
                ("MTU", read_trim(&dir.join("mtu"))),
                (
                    "Type",
                    read_trim(&dir.join("type")).map(|t| match t.as_str() {
                        "1" => "Ethernet".to_string(),
                        "772" => "Loopback".to_string(),
                        other => other.to_string(),
                    }),
                ),
            ]),
        });
    }
}

fn enumerate_block(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/block");
    for name in list_sorted(&base) {
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
            continue; // virtual devices, not physical disks
        }
        let dir = base.join(&name);
        if dir.join("partition").exists() {
            continue; // partitions are volumes, not disk drives
        }
        let sectors: u64 = read_trim(&dir.join("size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let model = read_trim(&dir.join("device/model"));
        let vendor = read_trim(&dir.join("device/vendor"));
        let rotational = read_trim(&dir.join("queue/rotational"));
        let kind = match rotational.as_deref() {
            Some("0") => "Solid state / virtual disk",
            Some("1") => "Rotational disk",
            _ => "Disk drive",
        };
        let driver = driver_of(&dir.join("device"));
        let display = match (&vendor, &model) {
            (Some(v), Some(m)) => format!("{v} {m}"),
            (None, Some(m)) => m.clone(),
            _ if driver.as_deref().map_or(false, |d| d.contains("virtio")) => {
                format!("Virtio disk {name}")
            }
            _ if name.starts_with("pmem") => format!("Persistent memory {name}"),
            _ => format!("{kind} {name}"),
        };
        out.push(Device {
            id: format!("block:{name}"),
            name: display,
            category: Category::Storage,
            status: Status::Working,
            manufacturer: vendor,
            driver,
            bus: "block".into(),
            location: format!("/dev/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/{name}"))),
                (
                    "Capacity",
                    (sectors > 0).then(|| human_bytes(sectors.saturating_mul(512))),
                ),
                ("Media type", Some(kind.to_string())),
                ("Model", model),
                ("Serial", read_trim(&dir.join("device/serial"))),
                ("Removable", read_trim(&dir.join("removable"))),
                ("Read-only", read_trim(&dir.join("ro"))),
            ]),
        });
    }
}

fn enumerate_input(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/input");
    for name in list_sorted(&base) {
        if !name.starts_with("event") {
            continue;
        }
        let dir = base.join(&name);
        let dev = dir.join("device");
        let Some(dev_name) = read_trim(&dev.join("name")) else {
            continue;
        };
        out.push(Device {
            id: format!("input:{name}"),
            name: dev_name,
            category: Category::Input,
            status: Status::Working,
            manufacturer: None,
            driver: driver_of(&dev),
            bus: "input".into(),
            location: format!("/dev/input/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/input/{name}"))),
                ("Physical path", read_trim(&dev.join("phys"))),
                ("Unique ID", read_trim(&dev.join("uniq"))),
                (
                    "Vendor / product ID",
                    match (
                        read_trim(&dev.join("id/vendor")),
                        read_trim(&dev.join("id/product")),
                    ) {
                        (Some(v), Some(p)) => Some(format!("{v}:{p}")),
                        _ => None,
                    },
                ),
            ]),
        });
    }
}

fn enumerate_drm(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/drm");
    for name in list_sorted(&base) {
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let dir = base.join(&name);
        let driver = driver_of(&dir.join("device"));
        let mut connectors = Vec::new();
        for conn in list_sorted(&base) {
            if conn.starts_with(&format!("{name}-")) {
                if let Some(st) = read_trim(&base.join(&conn).join("status")) {
                    connectors.push(format!("{conn}: {st}"));
                }
            }
        }
        out.push(Device {
            id: format!("drm:{name}"),
            name: format!("Display adapter {name}"),
            category: Category::Display,
            status: if driver.is_some() {
                Status::Working
            } else {
                Status::NoDriver
            },
            manufacturer: None,
            driver,
            bus: "drm".into(),
            location: format!("/dev/dri/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/dri/{name}"))),
                (
                    "Connectors",
                    (!connectors.is_empty()).then(|| connectors.join(", ")),
                ),
            ]),
        });
    }
}

fn enumerate_sound(sys: &Path, proc_: &Path, out: &mut Vec<Device>) {
    if let Some(text) = read_bounded_text(&proc_.join("asound/cards"), 256 * 1024) {
        let cards = parse_asound_cards(&text);
        if !cards.is_empty() {
            for (idx, name, driver) in cards {
                out.push(Device {
                    id: format!("sound:card{idx}"),
                    name: sanitize_untrusted(&name, 256),
                    category: Category::Audio,
                    status: Status::Working,
                    manufacturer: None,
                    driver: (!driver.is_empty()).then(|| sanitize_untrusted(&driver, 256)),
                    bus: "sound".into(),
                    location: format!("ALSA card {idx}"),
                    sysfs_path: Some(
                        sys.join(format!("class/sound/card{idx}"))
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    properties: props(vec![("ALSA card", Some(idx.to_string()))]),
                });
            }
            return;
        }
    }
    let base = sys.join("class/sound");
    for name in list_sorted(&base) {
        if !name.starts_with("card") {
            continue;
        }
        let dir = base.join(&name);
        let id = read_trim(&dir.join("id")).unwrap_or_else(|| name.clone());
        out.push(Device {
            id: format!("sound:{name}"),
            name: format!("Audio device {id}"),
            category: Category::Audio,
            status: Status::Working,
            manufacturer: None,
            driver: driver_of(&dir.join("device")),
            bus: "sound".into(),
            location: format!("ALSA {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![("Card ID", Some(id))]),
        });
    }
}

fn enumerate_power(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/power_supply");
    for name in list_sorted(&base) {
        let dir = base.join(&name);
        let kind = read_trim(&dir.join("type")).unwrap_or_else(|| "Power supply".into());
        let model = read_trim(&dir.join("model_name"));
        out.push(Device {
            id: format!("power:{name}"),
            name: model.clone().unwrap_or_else(|| format!("{kind} {name}")),
            category: Category::Power,
            status: Status::Working,
            manufacturer: read_trim(&dir.join("manufacturer")),
            driver: None,
            bus: "power".into(),
            location: name.clone(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Type", Some(kind)),
                (
                    "Charge",
                    read_trim(&dir.join("capacity")).map(|c| format!("{c}%")),
                ),
                ("State", read_trim(&dir.join("status"))),
                ("Model", model),
                ("Serial", read_trim(&dir.join("serial_number"))),
            ]),
        });
    }
}

fn enumerate_thermal(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/thermal");
    for name in list_sorted(&base) {
        if !name.starts_with("thermal_zone") {
            continue;
        }
        let dir = base.join(&name);
        let kind = read_trim(&dir.join("type")).unwrap_or_else(|| name.clone());
        let temp = read_trim(&dir.join("temp"))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|milli| format!("{:.1} °C", milli as f64 / 1000.0));
        out.push(Device {
            id: format!("thermal:{name}"),
            name: format!("Thermal zone {kind}"),
            category: Category::System,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "thermal".into(),
            location: name.clone(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Sensor type", Some(kind)),
                ("Temperature", temp),
                ("Policy", read_trim(&dir.join("policy"))),
            ]),
        });
    }
}

fn enumerate_dmi(sys: &Path, out: &mut Vec<Device>) {
    let dir = sys.join("class/dmi/id");
    let vendor = read_trim(&dir.join("sys_vendor"));
    let product = read_trim(&dir.join("product_name"));
    if vendor.is_none() && product.is_none() {
        return;
    }
    let name = match (&vendor, &product) {
        (Some(v), Some(p)) if !p.to_ascii_lowercase().contains(&v.to_ascii_lowercase()) => {
            format!("{v} {p}")
        }
        (Some(v), Some(p)) => {
            let _ = v;
            p.clone()
        }
        (Some(v), None) => v.clone(),
        (None, Some(p)) => p.clone(),
        _ => unreachable!(),
    };
    out.push(Device {
        id: "system:dmi".into(),
        name,
        category: Category::System,
        status: Status::Working,
        manufacturer: vendor,
        driver: None,
        bus: "dmi".into(),
        location: "System board".into(),
        sysfs_path: Some(dir.to_string_lossy().into_owned()),
        properties: props(vec![
            ("Product", product),
            ("Product version", read_trim(&dir.join("product_version"))),
            ("Product family", read_trim(&dir.join("product_family"))),
            ("Board", read_trim(&dir.join("board_name"))),
            ("BIOS vendor", read_trim(&dir.join("bios_vendor"))),
            ("BIOS version", read_trim(&dir.join("bios_version"))),
            ("BIOS date", read_trim(&dir.join("bios_date"))),
            // Deliberately no product_serial: serials stay out of the UI,
            // screenshots and agent output by default.
        ]),
    });
    if let Some(bios) = read_trim(&dir.join("bios_version")) {
        out.push(Device {
            id: "firmware:bios".into(),
            name: format!(
                "{} firmware {}",
                read_trim(&dir.join("bios_vendor")).unwrap_or_else(|| "System".into()),
                bios
            ),
            category: Category::Firmware,
            status: Status::Working,
            manufacturer: read_trim(&dir.join("bios_vendor")),
            driver: None,
            bus: "dmi".into(),
            location: "System firmware".into(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Version", Some(bios)),
                ("Release date", read_trim(&dir.join("bios_date"))),
            ]),
        });
    }
}

// ---------- semantic agent API: actions, permissions, audit, undo ----------

/// Shared suite permission level (crabby-agent-types) under the
/// historical name. Device actions use ReadOnly < Operator < Admin;
/// the shared `Deny`/`ReadWrite` levels simply order around them.
pub type Permission = crabby_agent_types::PermissionLevel;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Enable,
    Disable,
    Uninstall,
    UpdateDriver,
    /// Global: rescan buses for hardware changes (no device id).
    Rescan,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Enable => "Enable device",
            Action::Disable => "Disable device",
            Action::Uninstall => "Uninstall device",
            Action::UpdateDriver => "Update driver",
            Action::Rescan => "Scan for hardware changes",
        }
    }
    pub fn required_permission(self) -> Permission {
        match self {
            Action::Enable | Action::Disable | Action::Rescan => Permission::Operator,
            Action::Uninstall | Action::UpdateDriver => Permission::Admin,
        }
    }
    pub fn needs_confirmation(self) -> bool {
        matches!(
            self,
            Action::Disable | Action::Uninstall | Action::UpdateDriver
        )
    }
    pub fn inverse(self) -> Option<Action> {
        match self {
            Action::Enable => Some(Action::Disable),
            Action::Disable => Some(Action::Enable),
            // A removed PCI/USB device comes back on bus rescan.
            Action::Uninstall => Some(Action::Rescan),
            Action::UpdateDriver | Action::Rescan => None,
        }
    }
}

/// Whether `action` makes sense for `device` at all (before permission
/// and confirmation checks). Err carries the human reason.
pub fn can_perform(device: &Device, action: Action) -> Result<(), String> {
    match action {
        Action::Enable if device.status != Status::Disabled => {
            Err(format!("{} is not disabled", device.name))
        }
        Action::Disable if device.status == Status::Disabled => {
            Err(format!("{} is already disabled", device.name))
        }
        Action::Disable
            if matches!(
                device.category,
                Category::Processors | Category::Firmware | Category::System
            ) =>
        {
            Err(format!(
                "{} devices cannot be disabled from Device Manager",
                device.category.short_label()
            ))
        }
        Action::Uninstall if !matches!(device.bus.as_str(), "pci" | "usb") => Err(format!(
            "uninstall is only supported for PCI/USB devices, not {} devices",
            device.bus
        )),
        Action::Rescan => Err("rescan is a global action, not a per-device action".into()),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    NotFound(String),
    PermissionDenied {
        needed: Permission,
        have: Permission,
    },
    ConfirmationRequired(Action),
    NotApplicable(String),
    NotImplemented(String),
    Failed(String),
}

impl std::fmt::Display for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionError::NotFound(id) => write!(f, "no device with id {id:?}"),
            ActionError::PermissionDenied { needed, have } => write!(
                f,
                "permission denied: needs {}, actor has {}",
                needed.label(),
                have.label()
            ),
            ActionError::ConfirmationRequired(a) => {
                write!(f, "{} requires explicit confirmation", a.label())
            }
            ActionError::NotApplicable(m) => write!(f, "{m}"),
            ActionError::NotImplemented(m) => write!(f, "not implemented: {m}"),
            ActionError::Failed(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for ActionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: Action,
    pub device_id: Option<String>,
    pub message: String,
    pub undoable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub actor: String,
    pub permission: Permission,
    pub action: Action,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub result: Result<String, String>,
}

impl AuditEntry {
    /// Project onto the shared audit shape for suite-wide trails.
    pub fn to_shared(&self, at_unix: i64) -> crabby_agent_types::AuditEntry {
        let (ok, detail) = match &self.result {
            Ok(m) => (true, m.clone()),
            Err(m) => (false, m.clone()),
        };
        let mut entry =
            crabby_agent_types::AuditEntry::new(at_unix, self.action.label(), detail, ok, "");
        entry.seq = self.seq;
        entry.actor = self.actor.clone();
        entry.target = self.device_id.clone().unwrap_or_default();
        entry
    }
}

impl From<ActionError> for crabby_agent_types::AgentError {
    fn from(e: ActionError) -> Self {
        use crabby_agent_types::AgentError as E;
        match e {
            ActionError::NotFound(id) => E::NotFound {
                path: std::path::PathBuf::from(id),
            },
            ActionError::PermissionDenied { needed, have } => E::PermissionDenied {
                reason: format!("needs {}, actor has {}", needed.label(), have.label()),
            },
            ActionError::ConfirmationRequired(a) => E::ConfirmationRequired {
                action: a.label().to_string(),
            },
            ActionError::NotApplicable(m) => E::InvalidInput { reason: m },
            ActionError::NotImplemented(m) => E::NotImplemented { reason: m },
            ActionError::Failed(m) => E::Io { reason: m },
        }
    }
}

/// Executes an already-authorized, already-confirmed action. The real
/// implementation is [`SystemExecutor`]; tests inject a fake.
pub trait ActionExecutor: Send {
    fn execute(&mut self, device: Option<&Device>, action: Action) -> Result<String, ActionError>;
}

pub struct SystemExecutor;

impl ActionExecutor for SystemExecutor {
    fn execute(&mut self, device: Option<&Device>, action: Action) -> Result<String, ActionError> {
        if action == Action::UpdateDriver {
            return Err(ActionError::NotImplemented(
                "driver update needs a driver-store backend, which does not exist yet; \
                 install drivers through your OS package manager"
                    .into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            linux_execute(device, action)
        }
        #[cfg(windows)]
        {
            winmac::execute_windows(device, action)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = device;
            Err(ActionError::NotImplemented(
                "device actions are not implemented on macOS (enumeration via system_profiler is read-only; no IOKit mutation)".into(),
            ))
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            let _ = device;
            Err(ActionError::NotImplemented(platform_note().into()))
        }
    }
}

#[cfg(target_os = "linux")]
fn sysfs_write(path: &Path, value: &str, what: &str) -> Result<String, ActionError> {
    std::fs::write(path, value).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            ActionError::Failed(format!(
                "permission denied writing {} ({} needs root/elevated privileges)",
                path.display(),
                what
            ))
        } else {
            ActionError::Failed(format!("writing {} failed: {e}", path.display()))
        }
    })?;
    Ok(format!("{what}: wrote {value:?} to {}", path.display()))
}

#[cfg(target_os = "linux")]
fn linux_execute(device: Option<&Device>, action: Action) -> Result<String, ActionError> {
    if action == Action::Rescan {
        return sysfs_write(Path::new("/sys/bus/pci/rescan"), "1", "PCI bus rescan");
    }
    let device = device.ok_or_else(|| ActionError::NotFound("<none>".into()))?;
    let base = device
        .sysfs_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| {
            ActionError::NotImplemented(format!("{} has no sysfs control path", device.name))
        })?;
    // The control-file write below must stay inside the real sysfs
    // device tree. `sysfs_path` normally comes from enumeration, but
    // `with_devices` accepts caller-supplied records; without this
    // check a crafted record could point enable/remove/authorized
    // writes at any same-named file the process can write (which,
    // when elevated for device control, is a privilege boundary).
    // Enumeration paths are /sys/bus/{pci,usb}/devices/<id>, whose
    // canonical form is under /sys/devices.
    let base = std::fs::canonicalize(&base)
        .map_err(|e| ActionError::Failed(format!("sysfs path {}: {e}", base.display())))?;
    if !base.starts_with("/sys/devices") {
        return Err(ActionError::Failed(format!(
            "refusing sysfs control write outside /sys/devices: {}",
            base.display()
        )));
    }
    let (file, value): (&str, &str) = match (device.bus.as_str(), action) {
        ("pci", Action::Enable) => ("enable", "1"),
        ("pci", Action::Disable) => ("enable", "0"),
        ("pci", Action::Uninstall) => ("remove", "1"),
        ("usb", Action::Enable) => ("authorized", "1"),
        ("usb", Action::Disable) => ("authorized", "0"),
        ("usb", Action::Uninstall) => ("remove", "1"),
        (bus, _) => {
            return Err(ActionError::NotImplemented(format!(
                "{} for {bus} devices on Linux (only PCI/USB sysfs control files are wired up)",
                action.label()
            )))
        }
    };
    sysfs_write(
        &base.join(file),
        value,
        &format!("{} {}", action.label(), device.name),
    )
}

struct UndoRecord {
    device_id: Option<String>,
    inverse: Action,
    description: String,
}

pub struct DeviceManager {
    devices: Vec<Device>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    undo_stack: Vec<UndoRecord>,
    undo_dropped: u64,
    executor: Box<dyn ActionExecutor>,
    seq: u64,
}

impl DeviceManager {
    pub fn new(executor: Box<dyn ActionExecutor>) -> Self {
        Self {
            devices: enumerate_devices(),
            audit: Vec::new(),
            audit_dropped: 0,
            undo_stack: Vec::new(),
            undo_dropped: 0,
            executor,
            seq: 0,
        }
    }
    /// Manager over a fixed device list (tests, previews, agents that
    /// enumerated elsewhere).
    pub fn with_devices(devices: Vec<Device>, executor: Box<dyn ActionExecutor>) -> Self {
        let mut devices = devices;
        sort_devices(&mut devices);
        Self {
            devices,
            audit: Vec::new(),
            audit_dropped: 0,
            undo_stack: Vec::new(),
            undo_dropped: 0,
            executor,
            seq: 0,
        }
    }
    pub fn system() -> Self {
        Self::new(Box::new(SystemExecutor))
    }

    pub fn refresh(&mut self) -> usize {
        self.devices = enumerate_devices();
        self.devices.len()
    }
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }
    pub fn list_devices(&self, filter: &DeviceFilter) -> Vec<&Device> {
        filter_devices(&self.devices, filter)
    }
    pub fn get_device(&self, id: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }
    pub fn search(&self, query: &str) -> Vec<&Device> {
        self.devices.iter().filter(|d| d.matches(query)).collect()
    }
    pub fn category_counts(&self) -> Vec<(Category, usize)> {
        category_counts(&self.devices)
    }
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }
    /// Older audit entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }
    /// Older undo records dropped by the retention cap.
    pub fn undo_dropped(&self) -> u64 {
        self.undo_dropped
    }
    fn push_undo(&mut self, rec: UndoRecord) {
        self.undo_stack.push(rec);
        if self.undo_stack.len() > AUDIT_CAP {
            let excess = self.undo_stack.len() - AUDIT_CAP;
            self.undo_stack.drain(..excess);
            self.undo_dropped += excess as u64;
        }
    }
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    fn record(
        &mut self,
        actor: &str,
        permission: Permission,
        action: Action,
        device: Option<&Device>,
        result: &Result<String, ActionError>,
    ) {
        self.seq += 1;
        self.audit.push(AuditEntry {
            seq: self.seq,
            actor: cap_audit_field(actor),
            permission,
            action,
            device_id: device.map(|d| cap_audit_field(&d.id)),
            device_name: device.map(|d| cap_audit_field(&d.name)),
            result: result
                .clone()
                .map(|m| cap_audit_field(&m))
                .map_err(|e| cap_audit_field(&e.to_string())),
        });
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            self.audit.drain(..excess);
            self.audit_dropped += excess as u64;
        }
    }

    /// Authorize + confirm + execute one action. Every attempt —
    /// including denied ones — lands in the audit log.
    pub fn perform_action(
        &mut self,
        actor: &str,
        permission: Permission,
        device_id: Option<&str>,
        action: Action,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        let device = match device_id {
            Some(id) => match self.get_device(id).cloned() {
                Some(d) => Some(d),
                None => {
                    let err = ActionError::NotFound(id.to_string());
                    self.record(actor, permission, action, None, &Err(err.clone()));
                    return Err(err);
                }
            },
            None => None,
        };
        let result = self.authorize_and_run(permission, device.as_ref(), action, confirmed);
        self.record(
            actor,
            permission,
            action,
            device.as_ref(),
            &result
                .as_ref()
                .map(|o| o.message.clone())
                .map_err(|e| e.clone()),
        );
        if result.is_ok() {
            // Keep the cached snapshot consistent with the action just
            // performed (callers may also refresh() for ground truth).
            if let Some(id) = device_id {
                match action {
                    Action::Disable => {
                        if let Some(d) = self.devices.iter_mut().find(|d| d.id == id) {
                            d.status = Status::Disabled;
                        }
                    }
                    Action::Enable => {
                        if let Some(d) = self.devices.iter_mut().find(|d| d.id == id) {
                            d.status = if d.driver.is_some() {
                                Status::Working
                            } else {
                                Status::NoDriver
                            };
                        }
                    }
                    Action::Uninstall => self.devices.retain(|d| d.id != id),
                    _ => {}
                }
            }
        }
        if let Ok(outcome) = &result {
            if outcome.undoable {
                if let Some(inverse) = action.inverse() {
                    self.push_undo(UndoRecord {
                        device_id: device_id.map(|s| cap_audit_field(s)),
                        inverse,
                        description: cap_audit_field(&format!(
                            "undo {} {}",
                            action.label(),
                            device
                                .as_ref()
                                .map(|d| d.name.as_str())
                                .unwrap_or("(global)")
                        )),
                    });
                }
            }
        }
        result
    }

    fn authorize_and_run(
        &mut self,
        permission: Permission,
        device: Option<&Device>,
        action: Action,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        let needed = action.required_permission();
        if permission < needed {
            return Err(ActionError::PermissionDenied {
                needed,
                have: permission,
            });
        }
        if action.needs_confirmation() && !confirmed {
            return Err(ActionError::ConfirmationRequired(action));
        }
        match (action, device) {
            (Action::Rescan, _) => {}
            (_, Some(d)) => can_perform(d, action).map_err(ActionError::NotApplicable)?,
            (_, None) => {
                return Err(ActionError::NotApplicable(format!(
                    "{} needs a device id",
                    action.label()
                )))
            }
        }
        let message = self.executor.execute(device, action)?;
        Ok(ActionOutcome {
            action,
            device_id: device.map(|d| d.id.clone()),
            message,
            undoable: action.inverse().is_some(),
        })
    }

    /// Undo the most recent undoable action (disable→enable,
    /// enable→disable, uninstall→rescan). Requires operator permission.
    pub fn undo_last(
        &mut self,
        actor: &str,
        permission: Permission,
    ) -> Result<ActionOutcome, ActionError> {
        let Some(rec) = self.undo_stack.pop() else {
            return Err(ActionError::NotApplicable("nothing to undo".into()));
        };
        // The inverse of an uninstall is a global rescan.
        let target = if rec.inverse == Action::Rescan {
            None
        } else {
            rec.device_id.as_deref()
        };
        match self.perform_action(actor, permission, target, rec.inverse, true) {
            Ok(mut outcome) => {
                outcome.message = format!("{}: {}", rec.description, outcome.message);
                // perform_action pushed its own inverse; an undo should
                // not itself become the next undo target.
                self.undo_stack.pop();
                Ok(outcome)
            }
            Err(e) => {
                self.undo_stack.push(rec);
                Err(e)
            }
        }
    }
}

// ---------- JSON (agent-facing, hand-rolled, no dependencies) ----------

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_opt(v: &Option<String>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".into(),
    }
}

pub fn device_to_json(d: &Device) -> String {
    let props: Vec<String> = d
        .properties
        .iter()
        .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
        .collect();
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"category\":\"{}\",\"status\":\"{}\",\
         \"manufacturer\":{},\"driver\":{},\"bus\":\"{}\",\"location\":\"{}\",\
         \"properties\":{{{}}}}}",
        json_escape(&d.id),
        json_escape(&d.name),
        d.category.label(),
        d.status.label(),
        json_opt(&d.manufacturer),
        json_opt(&d.driver),
        json_escape(&d.bus),
        json_escape(&d.location),
        props.join(",")
    )
}

pub fn devices_to_json(devices: &[&Device]) -> String {
    let items: Vec<String> = devices.iter().map(|d| device_to_json(d)).collect();
    format!("[{}]", items.join(","))
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && (*c as u32 & 0xffff) < 0xfffe
                && !matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        })
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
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
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let (stdout, t1) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, t2) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--once=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
            vec!["--help", "-h"],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    pub search: String,
    pub category: Option<Category>,
    pub help: bool,
    pub locale: Option<Locale>,
    pub problems_only: bool,
    pub export: Option<String>,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--problems" => "--problems",
            "--locale" => "--locale",
            "--export" => "--export",
            "--theme" => "--theme",
            "--render" => "--render",
            "--search" => "--search",
            "--category" => "--category",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--problems" => {
                no_value(&inline, "--problems")?;
                a.problems_only = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale = Some(Locale::parse(&v).ok_or(format!("unknown locale {v:?}"))?);
            }
            "--export" => {
                let v = take_value(inline, &mut it, "--export")?;
                if v != "csv" && v != "text" {
                    return Err(format!("unknown export {v:?}"));
                }
                a.export = Some(v);
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--search" => a.search = take_value(inline, &mut it, "--search")?,
            "--category" => {
                let v = take_value(inline, &mut it, "--category")?;
                a.category = Some(Category::parse(&v).ok_or(format!("unknown category {v:?}"))?);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Device Manager — hardware devices on the Crabby UI engine

Usage: crabby-devmgr [--theme light|dark|glass] [--render out.png]
                     [--once] [--json] [--search <query>]
                     [--category <name>]

  --theme <name>     Start in Light, Dark or Glass (default: glass;
                     env CRABBY_DEVMGR_THEME works too)
  --render <path>    Render one frame headlessly to a PNG and exit
                     (env CRABBY_DEVMGR_RENDER works too)
  --once             Print a one-shot device table to stdout and exit
  --json             With --once: print devices as JSON (agent API)
  --search <query>   Filter --once output / initial GUI search
  --category <name>  Filter --once output (e.g. network, storage)
  --locale <code>    Chrome labels en|fr|de|es (device names untranslated)
  --problems         Only devices needing attention
  --export csv|text  Print inventory export and exit
  --help             This text

In the window: type to search, click a category to filter, Up/Down to
select, F5 refreshes. Enable/Disable/Uninstall ask first; uninstall
needs administrator permission. Linux enumerates /sys + /proc live;
Windows/macOS backends are planned and report honestly until then.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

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

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using stored
/// (uncompressed) DEFLATE blocks — larger than a compressed PNG but
/// dependency-free and readable by every decoder.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut raw = Vec::with_capacity(h * (1 + w * 3));
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, name: &str, cat: Category, status: Status, bus: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: cat,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("acme_drv".into()),
            bus: bus.into(),
            location: "Slot 1".into(),
            sysfs_path: Some("/sys/fake".into()),
            properties: vec![("Vendor / device ID".into(), "1234:5678".into())],
        }
    }

    #[derive(Default)]
    struct FakeExecutor {
        calls: Vec<(Option<String>, Action)>,
        fail: bool,
    }
    impl ActionExecutor for FakeExecutor {
        fn execute(
            &mut self,
            device: Option<&Device>,
            action: Action,
        ) -> Result<String, ActionError> {
            self.calls.push((device.map(|d| d.id.clone()), action));
            if self.fail {
                Err(ActionError::Failed("boom".into()))
            } else {
                Ok(format!("did {}", action.label()))
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_execute_refuses_sysfs_path_outside_device_tree() {
        // Caller-supplied device record pointing at a temp dir with a
        // same-named control file: must refuse, file untouched.
        let dir = std::env::temp_dir().join(format!("crabby-devmgr-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("enable"), "keep").unwrap();
        let mut d = dev(
            "pci:0000:00:01.0",
            "Fake",
            Category::Network,
            Status::Working,
            "pci",
        );
        d.sysfs_path = Some(dir.display().to_string());
        let err = linux_execute(Some(&d), Action::Disable).unwrap_err();
        assert!(err.to_string().contains("outside /sys/devices"), "{err}");
        assert_eq!(std::fs::read_to_string(dir.join("enable")).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pci_class_and_vendor_decoding() {
        assert_eq!(pci_class_info(0x020000).0, Category::Network);
        assert_eq!(pci_class_info(0x030000).0, Category::Display);
        assert_eq!(pci_class_info(0x010802).1, "NVMe controller");
        assert_eq!(pci_class_info(0x0c0330).0, Category::Usb);
        assert_eq!(pci_class_info(0x060000).1, "Host bridge");
        assert_eq!(pci_vendor_name(0x8086), "Intel");
        assert_eq!(pci_vendor_name(0x1af4), "Red Hat");
        assert_eq!(pci_vendor_name(0x9999), "Vendor 0x9999");
        assert_eq!(virtio_device_name(0x1041), Some("Virtio network adapter"));
        assert_eq!(virtio_device_name(0x9999), None);
        assert_eq!(
            pci_location("0000:00:03.0"),
            "PCI bus 0, device 3, function 0"
        );
        assert_eq!(parse_hex_u32("0x8086"), Some(0x8086));
        assert_eq!(parse_hex_u32("zz"), None);
    }

    #[test]
    fn proof116_pci_location_refuses_junk() {
        // Junk fields must not mint a clean-looking bus/device 0.
        for bad in [
            "0000:00:zz.0",
            "0000:00:20.0", // device 32 > 31
            "0000:00:03.8", // function 8 > 7
            "0:0:3.0",      // non-canonical widths
            "+000:00:03.0",
            "0000:000:03.0",
            "0000:00:03.00",
            "0000:00:03",
            "0000:00:03.0.1",
        ] {
            assert_eq!(pci_location(bad), format!("PCI {bad}"), "{bad}");
        }
        assert_eq!(
            pci_location("0000:ff:1f.7"),
            "PCI bus 255, device 31, function 7"
        );
    }

    #[test]
    fn human_bytes_scales() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(8 * 1024 * 1024 * 1024), "8.0 GB");
        assert_eq!(human_bytes(2 * 1024u64.pow(4)), "2.0 TB");
    }

    #[test]
    fn cpuinfo_parsing() {
        let text = "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 9D25\ncpu MHz\t\t: 1497.750\ncache size\t: 1024 KB\ncpu cores\t: 4\nmicrocode\t: 0x1000065\nflags\t\t: fpu vme de pse\n\nprocessor\t: 1\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 9D25\n\n";
        let cpus = parse_cpuinfo(text);
        assert_eq!(cpus.len(), 2);
        assert_eq!(cpus[0].vendor, "AMD");
        assert_eq!(cpus[0].model, "AMD EPYC 9D25");
        assert_eq!(cpus[0].cores, Some(4));
        assert_eq!(cpus[0].flags, 4);
        assert_eq!(cpus[1].index, 1);
    }

    #[test]
    fn asound_cards_parsing() {
        let text = " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH at 0xf7f34000 irq 168\n 1 [NVidia         ]: HDA-Intel - HDA NVidia\n";
        let cards = parse_asound_cards(text);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0], (0, "HDA Intel PCH".into(), "HDA-Intel".into()));
        assert_eq!(cards[1].1, "HDA NVidia");
    }

    #[test]
    fn search_and_filter() {
        let devices = vec![
            dev(
                "pci:1",
                "Intel Ethernet controller",
                Category::Network,
                Status::Working,
                "pci",
            ),
            dev(
                "pci:2",
                "NVIDIA 3D controller",
                Category::Display,
                Status::NoDriver,
                "pci",
            ),
            dev(
                "cpu:0",
                "AMD EPYC",
                Category::Processors,
                Status::Working,
                "cpu",
            ),
        ];
        assert!(devices[0].matches("intel ethernet"));
        assert!(devices[0].matches("1234:5678"));
        assert!(!devices[0].matches("intel nvidia"));
        assert!(devices[0].matches(""));
        let f = DeviceFilter {
            category: Some(Category::Network),
            ..Default::default()
        };
        assert_eq!(filter_devices(&devices, &f).len(), 1);
        let f = DeviceFilter {
            status: Some(Status::NoDriver),
            ..Default::default()
        };
        assert_eq!(filter_devices(&devices, &f)[0].id, "pci:2");
        let counts = category_counts(&devices);
        assert_eq!(counts[0], (Category::Processors, 1));
        assert_eq!(counts.len(), 3);
        assert_eq!(Category::parse("network"), Some(Category::Network));
        assert_eq!(Category::parse("bogus"), None);
    }

    #[test]
    fn action_gating_permissions_and_confirmation() {
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let mut mgr = DeviceManager::with_devices(vec![nic], Box::new(FakeExecutor::default()));
        // Read-only cannot disable, and the attempt is audited.
        let err = mgr
            .perform_action(
                "agent",
                Permission::ReadOnly,
                Some("pci:1"),
                Action::Disable,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::PermissionDenied { .. }));
        // Operator without confirmation is refused.
        let err = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Disable,
                false,
            )
            .unwrap_err();
        assert_eq!(err, ActionError::ConfirmationRequired(Action::Disable));
        // Operator cannot uninstall (admin only).
        let err = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Uninstall,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::PermissionDenied { .. }));
        // Unknown device.
        let err = mgr
            .perform_action(
                "agent",
                Permission::Admin,
                Some("pci:nope"),
                Action::Disable,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::NotFound(_)));
        assert_eq!(mgr.audit_log().len(), 4);
        assert!(mgr.audit_log().iter().all(|e| e.result.is_err()));
        // Confirmed operator disable succeeds and is undoable.
        let out = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Disable,
                true,
            )
            .unwrap();
        assert!(out.undoable);
        assert!(mgr.can_undo());
        assert_eq!(mgr.audit_log().len(), 5);
        assert!(mgr.audit_log()[4].result.is_ok());
    }

    #[test]
    fn undo_runs_inverse_once() {
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let mut mgr = DeviceManager::with_devices(vec![nic], Box::new(FakeExecutor::default()));
        mgr.perform_action(
            "a",
            Permission::Operator,
            Some("pci:1"),
            Action::Disable,
            true,
        )
        .unwrap();
        let out = mgr.undo_last("a", Permission::Operator).unwrap();
        assert_eq!(out.action, Action::Enable);
        assert!(!mgr.can_undo());
        assert!(mgr.undo_last("a", Permission::Operator).is_err());
    }

    #[test]
    fn can_perform_rules() {
        let cpu = dev("cpu:0", "CPU", Category::Processors, Status::Working, "cpu");
        assert!(can_perform(&cpu, Action::Disable).is_err());
        assert!(can_perform(&cpu, Action::Uninstall).is_err());
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        assert!(can_perform(&nic, Action::Enable).is_err()); // not disabled
        assert!(can_perform(&nic, Action::Disable).is_ok());
        assert!(can_perform(&nic, Action::Uninstall).is_ok());
        let off = dev("pci:2", "NIC2", Category::Network, Status::Disabled, "pci");
        assert!(can_perform(&off, Action::Enable).is_ok());
        assert!(can_perform(&off, Action::Disable).is_err());
    }

    #[test]
    fn update_driver_is_honest_not_implemented() {
        let mut ex = SystemExecutor;
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let err = ex.execute(Some(&nic), Action::UpdateDriver).unwrap_err();
        assert!(matches!(err, ActionError::NotImplemented(_)));
    }

    #[test]
    fn json_escaping_and_shape() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let d = dev(
            "pci:1",
            "NIC \"Pro\"",
            Category::Network,
            Status::Working,
            "pci",
        );
        let json = devices_to_json(&[&d]);
        assert!(json.starts_with("[{\"id\":\"pci:1\""));
        assert!(json.contains("NIC \\\"Pro\\\""));
        assert!(json.contains("\"category\":\"Network adapters\""));
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(
            [
                "--theme",
                "dark",
                "--once",
                "--json",
                "--search=virtio",
                "--category",
                "network",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.json);
        assert_eq!(a.search, "virtio");
        assert_eq!(a.category, Some(Category::Network));
        assert!(parse_args(["--bogus".to_string()].into_iter()).is_err());
        assert!(parse_args(["--theme".to_string()].into_iter()).is_err());
    }

    #[test]
    fn png_signature_and_size() {
        let px = vec![0xff112233u32; 4 * 3];
        let png = encode_png_argb(&px, 4, 3);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    // Linux sysfs fixture: PCI addresses contain ':' which is not a
    // valid Windows filename, and the enumeration under test is the
    // Linux backend, so this fixture only runs on Unix.
    #[cfg(unix)]
    #[test]
    fn enumerate_from_fixture() {
        let root =
            std::env::temp_dir().join(format!("crabby-devmgr-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("sys");
        let proc_ = root.join("proc");
        let pci = sys.join("bus/pci/devices/0000:00:03.0");
        std::fs::create_dir_all(&pci).unwrap();
        std::fs::create_dir_all(&proc_).unwrap();
        for (f, v) in [
            ("vendor", "0x1af4\n"),
            ("device", "0x1041\n"),
            ("class", "0x020000\n"),
            ("enable", "1\n"),
            ("irq", "24\n"),
        ] {
            std::fs::write(pci.join(f), v).unwrap();
        }
        #[cfg(unix)]
        {
            let drv = sys.join("bus/pci/drivers/virtio-pci");
            std::fs::create_dir_all(&drv).unwrap();
            std::os::unix::fs::symlink(&drv, pci.join("driver")).unwrap();
        }
        let net = sys.join("class/net/eth0");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(net.join("address"), "52:54:00:12:34:56\n").unwrap();
        std::fs::write(net.join("operstate"), "up\n").unwrap();
        std::fs::write(
            proc_.join("cpuinfo"),
            "processor : 0\nvendor_id : GenuineIntel\nmodel name : Intel Core i7\n\n",
        )
        .unwrap();

        let devices = enumerate_from(&sys, &proc_);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(devices.len(), 3);
        let nic = devices.iter().find(|d| d.id == "pci:0000:00:03.0").unwrap();
        assert_eq!(nic.name, "Red Hat Virtio network adapter");
        assert_eq!(nic.category, Category::Network);
        #[cfg(unix)]
        {
            assert_eq!(nic.driver.as_deref(), Some("virtio-pci"));
            assert_eq!(nic.status, Status::Working);
        }
        assert_eq!(nic.property("IRQ"), Some("24"));
        let iface = devices.iter().find(|d| d.id == "net:eth0").unwrap();
        assert_eq!(iface.property("MAC address"), Some("52:54:00:12:34:56"));
        assert!(devices.iter().any(|d| d.category == Category::Processors));
    }

    #[test]
    fn host_enumeration_is_sorted_and_consistent() {
        // Linux reads /sys, macOS system_profiler, Windows PnP;
        // other hosts must honestly return nothing, not fakes.
        let devices = enumerate_devices();
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            assert!(!devices.is_empty(), "host should enumerate devices");
            let mut ids: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
            let n = ids.len();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), n, "device ids must be unique");
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        assert!(devices.is_empty());
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_and_undo_caps_with_dropped_count() {
        let mut mgr = DeviceManager::with_devices(vec![], Box::new(SystemExecutor));
        let long = "x".repeat(5000);
        for _ in 0..(AUDIT_CAP + 7) {
            mgr.record(
                &long,
                Permission::Operator,
                Action::Rescan,
                None,
                &Ok(long.clone()),
            );
        }
        assert_eq!(mgr.audit_log().len(), AUDIT_CAP);
        assert_eq!(mgr.audit_dropped(), 7);
        assert_eq!(mgr.audit_log()[0].seq, 8);
        assert!(mgr.audit_log()[0].actor.chars().count() <= AUDIT_FIELD_CAP);
        for _ in 0..(AUDIT_CAP + 3) {
            mgr.push_undo(UndoRecord {
                device_id: None,
                inverse: Action::Rescan,
                description: long.clone(),
            });
        }
        assert_eq!(mgr.undo_stack.len(), AUDIT_CAP);
        assert_eq!(mgr.undo_dropped(), 3);
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn usb_dmi_strings_sanitized_and_reads_capped() {
        let root =
            std::env::temp_dir().join(format!("crabby-devmgr-sanitize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let usb = root.join("sys/bus/usb/devices/1-1");
        let dmi = root.join("sys/class/dmi/id");
        std::fs::create_dir_all(&usb).unwrap();
        std::fs::create_dir_all(&dmi).unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "5678\n").unwrap();
        std::fs::write(
            usb.join("product"),
            format!("Evil\u{1b}[31m\u{202e}Name{}", "x".repeat(5000)),
        )
        .unwrap();
        std::fs::write(dmi.join("sys_vendor"), "Vend\u{7}or\u{2066}\n").unwrap();
        std::fs::write(dmi.join("product_name"), "Box\u{202e}evil\n").unwrap();
        let devices = enumerate_from(&root.join("sys"), &root.join("proc"));
        let _ = std::fs::remove_dir_all(&root);
        let u = devices.iter().find(|d| d.id == "usb:1-1").unwrap();
        assert!(
            !u.name.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{:?}",
            u.name
        );
        assert!(u.name.chars().count() <= 512);
        let d = devices.iter().find(|d| d.id == "system:dmi").unwrap();
        assert!(
            !d.name
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{2066}')),
            "{:?}",
            d.name
        );
    }
    #[test]
    fn proof38_hex_and_sanitize_format_chars() {
        assert_eq!(super::parse_hex_u32("+8086"), None);
        assert_eq!(super::parse_hex_u32("0x+86"), None);
        assert_eq!(super::parse_hex_u32(""), None);
        assert_eq!(super::parse_hex_u32("0x"), None);
        assert_eq!(
            super::sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d\u{061c}e", 99),
            "abcde"
        );
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    fn dev_with_code(v: &str) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Fake".into(),
            category: Category::Other,
            status: Status::NoDriver,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: String::new(),
            sysfs_path: None,
            properties: vec![("Problem code".into(), v.into())],
        }
    }
    #[test]
    fn proof90_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_untrusted(
                "a\u{034f}b\u{17b4}c\u{2061}d\u{2800}e\u{fe0f}f\u{e0100}g\u{115f}h\u{ffa0}i",
                99
            ),
            "abcdefghi"
        );
    }
    #[test]
    fn proof90_cpuinfo_and_asound_hostile() {
        let text = "processor\t: 0\nmodel name\t: Real CPU\nmodel name\t: Evil CPU\ncpu MHz\t\t: inf\ncpu cores\t: +4\n\nprocessor\t: 0\nmodel name\t: Duplicate CPU\n\nprocessor\t: +2\nmodel name\t: Plus CPU\n\n";
        let cpus = parse_cpuinfo(text);
        assert_eq!(cpus.len(), 1, "{cpus:?}");
        assert_eq!(cpus[0].model, "Real CPU");
        assert_eq!(cpus[0].mhz, None);
        assert_eq!(cpus[0].cores, None);
        let cards = parse_asound_cards(
            "+0 [PCH]: drv - Plus\n0 [PCH]: drv - Real\n0 [X]: drv - Dup\n1 [Y]: drv\u{202e} - Evil\u{034f}Name\n",
        );
        assert_eq!(
            cards,
            vec![
                (0, "Real".to_string(), "drv".to_string()),
                (1, "EvilName".to_string(), "drv".to_string())
            ]
        );
    }
    #[test]
    fn proof90_problem_code_and_version_strict() {
        for bad in [
            "0x+1c",
            "0x 1c",
            "28 (unclosed",
            "028",
            "Code  28",
            "\u{a0}28",
            "28\u{034f}",
        ] {
            assert_eq!(
                problem::reported_problem_code(&dev_with_code(bad)),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("Code 28")),
            Some(28)
        );
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("0x1c")),
            Some(28)
        );
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("28 (drivers not installed)")),
            Some(28)
        );
        assert!(problem::DriverVersion::parse(&format!("1.2.3{}", "a".repeat(100))).is_none());
        assert!(problem::DriverVersion::parse(&format!("1.2+{}", "b".repeat(200))).is_none());
        assert!(!problem::DriverVersion::parse("0.0a").unwrap().is_zero());
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_sanitize_untrusted_interlinear_anchors() {
        for c in ['\u{fff9}', '\u{fffa}', '\u{fffb}'] {
            assert_eq!(
                sanitize_untrusted(&format!("a{c}b"), 64),
                "ab",
                "U+{:04X}",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab", "{c:?}");
        }
    }
}
