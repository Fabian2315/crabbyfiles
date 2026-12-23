//! VFIO / GPU-passthrough *planning*: IOMMU-group probing from an
//! injectable sysfs root and a validated passthrough plan (QEMU
//! `vfio-pci` device fragments plus host preparation/restore steps).
//!
//! Honest scope: probing and planning never unbind a host driver,
//! write to sysfs, load a module, or start QEMU. The guarded
//! executor ([`execute_vfio_steps`]) performs prepare/restore
//! steps only after re-validating every step's exact shape
//! against an allowlist, and only when a caller explicitly asks;
//! the original-driver record is persisted first so restore can
//! rebind what prepare took. Real passthrough (IOMMU hardware,
//! ACS behaviour, guest driver reset quirks) is unproven until
//! run on a real host; executor evidence is fixture sysfs trees.
//!
//! The rules that matter and are enforced here:
//! - An IOMMU group cannot be split: every non-bridge device in a
//!   requested device's group must be passed through together, or
//!   the plan is refused naming the missing siblings.
//! - The boot VGA (the host's own display) is never passed through.
//! - PCI bridges in a group are exempt: they stay on the host and
//!   need no `vfio-pci` device fragment.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// PCI address `domain:bus:slot.function`, all hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciAddress {
    pub domain: u16,
    pub bus: u8,
    pub slot: u8,
    pub function: u8,
}

impl PciAddress {
    /// Parse `0000:01:00.0` or the short `01:00.0` (domain 0).
    /// Slot must be < 32 and function < 8, as on real hardware.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (domain, rest) = match text.split(':').collect::<Vec<_>>().as_slice() {
            [bus, slot_fn] => (0u16, format!("{bus}:{slot_fn}")),
            [domain, bus, slot_fn] => {
                let domain = parse_hex::<u16>(domain)
                    .ok_or_else(|| format!("bad PCI domain in {text:?}"))?;
                (domain, format!("{bus}:{slot_fn}"))
            }
            _ => return Err(format!("bad PCI address {text:?}")),
        };
        let (bus, slot_fn) = rest
            .split_once(':')
            .ok_or_else(|| format!("bad PCI address {text:?}"))?;
        let (slot, function) = slot_fn
            .split_once('.')
            .ok_or_else(|| format!("PCI address {text:?} has no function"))?;
        let bus = parse_hex::<u8>(bus).ok_or_else(|| format!("bad PCI bus in {text:?}"))?;
        let slot = parse_hex::<u8>(slot).ok_or_else(|| format!("bad PCI slot in {text:?}"))?;
        let function =
            parse_hex::<u8>(function).ok_or_else(|| format!("bad PCI function in {text:?}"))?;
        if slot >= 32 {
            return Err(format!("PCI slot {slot} out of range in {text:?}"));
        }
        if function >= 8 {
            return Err(format!("PCI function {function} out of range in {text:?}"));
        }
        Ok(Self {
            domain,
            bus,
            slot,
            function,
        })
    }

    /// QEMU `host=` form: short when the domain is 0.
    pub fn qemu_host(self) -> String {
        if self.domain == 0 {
            format!("{:02x}:{:02x}.{}", self.bus, self.slot, self.function)
        } else {
            format!(
                "{:04x}:{:02x}:{:02x}.{}",
                self.domain, self.bus, self.slot, self.function
            )
        }
    }
}

impl std::fmt::Display for PciAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{}",
            self.domain, self.bus, self.slot, self.function
        )
    }
}

fn parse_hex<T>(text: &str) -> Option<T>
where
    T: TryFrom<u32>,
{
    if text.is_empty() || text.len() > 4 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    T::try_from(u32::from_str_radix(text, 16).ok()?).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDevice {
    pub address: PciAddress,
    pub vendor_id: u16,
    pub device_id: u16,
    /// Full 24-bit class code (base/sub/programming-interface).
    pub class_code: u32,
    /// Currently bound host driver, if any (`vfio-pci` included).
    pub driver: Option<String>,
    /// The host's boot display; never passable.
    pub boot_vga: bool,
}

impl PciDevice {
    pub fn class_base(&self) -> u8 {
        (self.class_code >> 16) as u8
    }
    /// Bridges (class base 0x06) stay on the host; a group does not
    /// need them passed through.
    pub fn is_bridge(&self) -> bool {
        self.class_base() == 0x06
    }
    pub fn is_display(&self) -> bool {
        self.class_base() == 0x03
    }
    pub fn describe(&self) -> String {
        format!(
            "{} {:04x}:{:04x} class {:06x}{}",
            self.address,
            self.vendor_id,
            self.device_id,
            self.class_code,
            match &self.driver {
                Some(d) => format!(" driver={d}"),
                None => " driver=none".to_string(),
            }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IommuGroup {
    pub id: u32,
    pub devices: Vec<PciDevice>,
}

/// Probe `<sysfs>/kernel/iommu_groups/*/devices/*`, fail-closed.
///
/// A missing `iommu_groups` directory means no IOMMU groups are
/// exposed (IOMMU off or unsupported) and yields an empty list,
/// never a guess. Everything else that prevents a *complete*
/// picture is an error, not a silent truncation or fallback:
/// group/device counts over the caps, unparseable group/device
/// entries, duplicate groups/devices, vendor/device/class
/// attributes that are missing, unreadable, non-hex, or out of
/// range (vendor/device must fit u16 without truncation, class
/// must be 24-bit), a `boot_vga` attribute that is
/// unreadable/a fifo/not `0`/`1`, or *missing* on a VGA-class
/// device (missing is only the normal case for devices that
/// cannot be the boot display), and a driver name that fails
/// [`driver_name_safe`]. Planning from a partial group picture
/// is how a sibling device gets split from its group or the
/// boot display gets passed through, so none of it is guessed.
pub fn probe_iommu_groups_checked(sysfs_root: &Path) -> Result<Vec<IommuGroup>, String> {
    const MAX_GROUPS: usize = 4096;
    const MAX_DEVICES_PER_GROUP: usize = 256;
    const MAX_ATTR_BYTES: u64 = 4096;
    let root = sysfs_root.join("kernel/iommu_groups");
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "cannot read IOMMU groups {}: {e}; refusing to plan from an incomplete probe",
                root.display()
            ))
        }
    };
    let mut groups: Vec<IommuGroup> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read IOMMU group entry: {e}"))?;
        if groups.len() >= MAX_GROUPS {
            return Err(format!(
                "more than {MAX_GROUPS} IOMMU groups; probe would be incomplete, refusing"
            ));
        }
        let id = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(|| {
                format!(
                    "unparseable IOMMU group entry {:?}; refusing an incomplete probe",
                    entry.file_name()
                )
            })?;
        if groups.iter().any(|g| g.id == id) {
            return Err(format!("IOMMU group {id} probed twice; refusing"));
        }
        let devices_dir = entry.path().join("devices");
        let dev_entries = std::fs::read_dir(&devices_dir).map_err(|e| {
            format!(
                "cannot read devices of IOMMU group {id} ({}): {e}; refusing an incomplete probe",
                devices_dir.display()
            )
        })?;
        let mut devices: Vec<PciDevice> = Vec::new();
        for dev in dev_entries {
            let dev = dev.map_err(|e| format!("cannot read device entry in group {id}: {e}"))?;
            if devices.len() >= MAX_DEVICES_PER_GROUP {
                return Err(format!(
                    "IOMMU group {id} has more than {MAX_DEVICES_PER_GROUP} devices; \
                     probe would be incomplete, refusing"
                ));
            }
            let address = dev
                .file_name()
                .to_str()
                .and_then(|n| PciAddress::parse(n).ok())
                .ok_or_else(|| {
                    format!(
                        "unparseable device entry {:?} in IOMMU group {id}; refusing an incomplete probe",
                        dev.file_name()
                    )
                })?;
            if devices.iter().any(|d| d.address == address)
                || groups
                    .iter()
                    .any(|g| g.devices.iter().any(|d| d.address == address))
            {
                return Err(format!("device {address} probed twice; refusing"));
            }
            let dir = dev.path();
            // Attr reads are bounded: a fifo or huge planted attr
            // under the sysfs root would otherwise hang the probe
            // or load whole. Real sysfs attrs are a few bytes.
            // Exact sysfs spelling: `0x` + fixed-width lowercase
            // hex + one LF. Padded, bare, uppercase, short, CR
            // or unterminated attrs are not kernel evidence.
            let read_hex = |name: &str, width: usize| -> Result<u32, String> {
                let text = crate::textfmt::read_bounded_text(&dir.join(name), MAX_ATTR_BYTES)
                    .map_err(|e| {
                        format!("device {address} {name} attribute unreadable: {e}; unplannable")
                    })?;
                let digits = text
                    .strip_suffix('\n')
                    .and_then(|t| t.strip_prefix("0x"))
                    .filter(|d| {
                        d.len() == width
                            && d.bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                    .ok_or_else(|| {
                        format!(
                            "device {address} {name} attribute {text:?} is not exact sysfs hex; unplannable"
                        )
                    })?;
                u32::from_str_radix(digits, 16).map_err(|_| {
                    format!("device {address} {name} attribute {text:?} is not hex; unplannable")
                })
            };
            let vendor_id = read_hex("vendor", 4)? as u16;
            let device_id = read_hex("device", 4)? as u16;
            let class_code = read_hex("class", 6)?;
            let driver = match std::fs::read_link(dir.join("driver")) {
                Ok(target) => {
                    let name = target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            format!("device {address} driver link has no usable name; unplannable")
                        })?;
                    if !driver_name_safe(&name) {
                        return Err(format!(
                            "device {address} driver name {name:?} is unsafe; unplannable"
                        ));
                    }
                    Some(name)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(format!(
                        "device {address} driver link unreadable: {e}; unplannable"
                    ))
                }
            };
            // Missing boot_vga is normal for devices that cannot
            // be the boot display (network, 3D controllers, ...).
            // A VGA-class device (0300xx) always carries the
            // attribute in real sysfs, so its absence there is an
            // incomplete picture, not proof of not-boot-display.
            // Present-but-unreadable (fifo, oversized, garbage)
            // likewise means we cannot prove this is not the boot
            // display, so the device is unplannable.
            let boot_vga =
                match crate::textfmt::read_bounded_text(&dir.join("boot_vga"), MAX_ATTR_BYTES) {
                    Ok(text) => match text.as_str() {
                        "1\n" => true,
                        "0\n" => false,
                        other => {
                            return Err(format!(
                            "device {address} boot_vga attribute {other:?} is not 0/1; unplannable"
                        ))
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if class_code >> 8 == 0x0300 {
                            return Err(format!(
                                "device {address} is VGA-class but has no boot_vga \
                                 attribute; cannot prove it is not the boot display, \
                                 unplannable"
                            ));
                        }
                        false
                    }
                    Err(e) => {
                        return Err(format!(
                            "device {address} boot_vga attribute unreadable: {e}; unplannable"
                        ))
                    }
                };
            devices.push(PciDevice {
                address,
                vendor_id,
                device_id,
                class_code,
                driver,
                boot_vga,
            });
        }
        devices.sort_by_key(|d| d.address);
        groups.push(IommuGroup { id, devices });
    }
    groups.sort_by_key(|g| g.id);
    Ok(groups)
}

/// Compatibility wrapper over [`probe_iommu_groups_checked`]:
/// an incomplete/hostile probe yields no groups at all (so
/// planning refuses every device) rather than a partial picture.
/// Callers that can surface the reason should use the checked
/// form.
pub fn probe_iommu_groups(sysfs_root: &Path) -> Vec<IommuGroup> {
    probe_iommu_groups_checked(sysfs_root).unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VfioStep {
    /// argv only, never a shell; planned, not executed here.
    Command(Vec<String>),
    /// A sysfs write a privileged executor would perform.
    WriteFile {
        path: String,
        contents: String,
    },
    Note(String),
}

impl VfioStep {
    pub fn describe(&self) -> String {
        match self {
            Self::Command(argv) => format!("run: {}", argv.join(" ")),
            Self::WriteFile { path, contents } => {
                format!("write {contents:?} to {path}")
            }
            Self::Note(text) => format!("note: {text}"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PassthroughRequest {
    pub devices: Vec<PciAddress>,
    /// Device to mark `x-vga=on` (primary GPU); must be requested
    /// and a display-class device.
    pub primary_gpu: Option<PciAddress>,
    /// Optional option-ROM file per device (absolute path).
    pub romfiles: BTreeMap<PciAddress, PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassthroughPlan {
    pub devices: Vec<PciDevice>,
    /// QEMU arguments, e.g. `-device vfio-pci,host=01:00.0`.
    pub qemu_args: Vec<String>,
    pub prepare_steps: Vec<VfioStep>,
    pub restore_steps: Vec<VfioStep>,
    /// Devices prepare would actually move, with the host driver
    /// each was bound to (`None` = unbound). Persisted before
    /// executing prepare so restore can rebind the originals;
    /// devices already on `vfio-pci` are excluded (restore must
    /// leave them alone).
    pub recorded_drivers: Vec<(PciAddress, Option<String>)>,
    pub warnings: Vec<String>,
}

/// Validate a passthrough request against probed IOMMU groups and
/// build the plan. All problems are collected, not just the first.
pub fn plan_passthrough(
    request: &PassthroughRequest,
    groups: &[IommuGroup],
) -> Result<PassthroughPlan, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if request.devices.is_empty() {
        errors.push("no devices requested for passthrough".into());
    }
    let mut requested: Vec<PciAddress> = Vec::new();
    for addr in &request.devices {
        if requested.contains(addr) {
            errors.push(format!("device {addr} requested twice"));
        } else {
            requested.push(*addr);
        }
    }
    let find = |addr: PciAddress| -> Option<(&IommuGroup, &PciDevice)> {
        groups
            .iter()
            .find_map(|g| g.devices.iter().find(|d| d.address == addr).map(|d| (g, d)))
    };
    let mut devices: Vec<PciDevice> = Vec::new();
    for addr in &requested {
        match find(*addr) {
            None => errors.push(format!(
                "device {addr} is in no IOMMU group (IOMMU off, or wrong address)"
            )),
            Some((group, device)) => {
                if device.class_code > 0xff_ffff {
                    errors.push(format!(
                        "device {addr} class code {:#x} is not 24-bit; refusing",
                        device.class_code
                    ));
                }
                if let Some(driver) = &device.driver {
                    if !driver_name_safe(driver) {
                        errors.push(format!(
                            "device {addr} driver name {driver:?} is unsafe; refusing"
                        ));
                    }
                }
                if device.boot_vga {
                    errors.push(format!(
                        "device {addr} is the host boot VGA; refusing to pass through the host display"
                    ));
                }
                if device.is_bridge() {
                    errors.push(format!(
                        "device {addr} is a PCI bridge; bridges stay on the host and are not passed through"
                    ));
                }
                // Whole-group rule: non-bridge siblings must come too.
                let missing: Vec<String> = group
                    .devices
                    .iter()
                    .filter(|d| !d.is_bridge() && !requested.contains(&d.address))
                    .map(|d| d.address.to_string())
                    .collect();
                if !missing.is_empty() {
                    errors.push(format!(
                        "IOMMU group {} cannot be split: also request {}",
                        group.id,
                        missing.join(", ")
                    ));
                }
                devices.push(device.clone());
            }
        }
    }
    if let Some(primary) = request.primary_gpu {
        match devices.iter().find(|d| d.address == primary) {
            None => errors.push(format!(
                "primary GPU {primary} is not in the requested devices"
            )),
            Some(d) if !d.is_display() => errors.push(format!(
                "primary GPU {primary} is not a display-class device (class {:06x})",
                d.class_code
            )),
            Some(_) => warnings.push(
                "x-vga=on makes the guest treat this as its primary GPU; it needs OVMF firmware and the host must not be using the device".into(),
            ),
        }
    }
    for (addr, rom) in &request.romfiles {
        if !requested.contains(addr) {
            errors.push(format!("romfile given for unrequested device {addr}"));
        }
        if !rom.is_absolute() {
            errors.push(format!(
                "romfile for {addr} must be an absolute path: {}",
                rom.display()
            ));
        }
        if rom.to_string_lossy().contains(',') {
            errors.push(format!(
                "romfile path for {addr} contains a comma, which QEMU argument parsing would split: {}",
                rom.display()
            ));
        } else if rom.is_absolute() && !rom.is_file() {
            warnings.push(format!(
                "romfile for {addr} does not exist yet: {}",
                rom.display()
            ));
        }
    }
    if !errors.is_empty() {
        // Deduplicate whole-group errors repeated per sibling.
        errors.sort();
        errors.dedup();
        return Err(errors);
    }
    devices.sort_by_key(|d| d.address);

    // QEMU device fragments. A slot with several requested
    // functions needs multifunction=on on function 0.
    let mut qemu_args: Vec<String> = Vec::new();
    for device in &devices {
        let mut frag = format!("vfio-pci,host={}", device.address.qemu_host());
        let siblings = devices
            .iter()
            .filter(|d| {
                d.address.domain == device.address.domain
                    && d.address.bus == device.address.bus
                    && d.address.slot == device.address.slot
            })
            .count();
        if siblings > 1 && device.address.function == 0 {
            frag.push_str(",multifunction=on");
        }
        if request.primary_gpu == Some(device.address) {
            frag.push_str(",x-vga=on");
        }
        if let Some(rom) = request.romfiles.get(&device.address) {
            frag.push_str(&format!(",romfile={}", rom.display()));
        }
        qemu_args.push("-device".into());
        qemu_args.push(frag);
    }

    // Preparation: load vfio-pci, then per device point
    // driver_override at vfio-pci and rebind. Restore reverses it
    // (clear override, rebind to the original driver when known).
    let mut prepare_steps = vec![VfioStep::Command(vec![
        "modprobe".into(),
        "vfio-pci".into(),
    ])];
    let mut recorded_drivers: Vec<(PciAddress, Option<String>)> = Vec::new();
    for device in &devices {
        let sysfs = format!("/sys/bus/pci/devices/{}", device.address);
        match device.driver.as_deref() {
            Some("vfio-pci") => {
                prepare_steps.push(VfioStep::Note(format!(
                    "{} is already bound to vfio-pci",
                    device.address
                )));
            }
            other => {
                if let Some(driver) = other {
                    warnings.push(format!(
                        "{} is bound to host driver {driver}; the host loses it while the VM runs",
                        device.address
                    ));
                }
                prepare_steps.push(VfioStep::WriteFile {
                    path: format!("{sysfs}/driver_override"),
                    contents: "vfio-pci".into(),
                });
                if other.is_some() {
                    prepare_steps.push(VfioStep::WriteFile {
                        path: format!("{sysfs}/driver/unbind"),
                        contents: device.address.to_string(),
                    });
                }
                prepare_steps.push(VfioStep::WriteFile {
                    path: "/sys/bus/pci/drivers/vfio-pci/bind".into(),
                    contents: device.address.to_string(),
                });
                recorded_drivers.push((device.address, other.map(str::to_string)));
            }
        }
    }
    let restore_steps = restore_steps_for(&recorded_drivers);
    Ok(PassthroughPlan {
        devices,
        qemu_args,
        prepare_steps,
        restore_steps,
        recorded_drivers,
        warnings,
    })
}

/// Restore steps for devices prepare moved: clear the override,
/// unbind from `vfio-pci`, rebind the recorded original driver
/// (or note there was none). Built from the persisted record, not
/// a fresh probe — after prepare every device reports `vfio-pci`.
/// Validate a recorded-driver list (restore/save share this):
/// non-empty, capped, no duplicates, no `vfio-pci` (prepare
/// never records devices it did not move), driver names safe.
fn validate_recorded(recorded: &[(PciAddress, Option<String>)]) -> Result<(), String> {
    const MAX_DEVICES: usize = 256;
    if recorded.is_empty() {
        return Err("recorded driver list is empty".into());
    }
    if recorded.len() > MAX_DEVICES {
        return Err(format!(
            "recorded driver list holds {} devices (max {MAX_DEVICES})",
            recorded.len()
        ));
    }
    for (i, (addr, driver)) in recorded.iter().enumerate() {
        if recorded[..i].iter().any(|(a, _)| a == addr) {
            return Err(format!("recorded driver list records {addr} twice"));
        }
        match driver {
            Some(name) if name == "vfio-pci" => {
                return Err(format!(
                    "recorded driver list records {addr} as originally on vfio-pci; refusing"
                ))
            }
            Some(name) if !driver_name_safe(name) => {
                return Err(format!(
                    "recorded driver name {name:?} for {addr} is unsafe; refusing"
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Checked form of [`restore_steps_for`].
pub fn restore_steps_for_checked(
    recorded: &[(PciAddress, Option<String>)],
) -> Result<Vec<VfioStep>, String> {
    validate_recorded(recorded)?;
    let mut steps = Vec::new();
    for (addr, driver) in recorded {
        let sysfs = format!("/sys/bus/pci/devices/{addr}");
        steps.push(VfioStep::WriteFile {
            path: format!("{sysfs}/driver_override"),
            contents: String::new(),
        });
        steps.push(VfioStep::WriteFile {
            path: format!("{sysfs}/driver/unbind"),
            contents: addr.to_string(),
        });
        match driver {
            Some(driver) => steps.push(VfioStep::WriteFile {
                path: format!("/sys/bus/pci/drivers/{driver}/bind"),
                contents: addr.to_string(),
            }),
            None => steps.push(VfioStep::Note(format!(
                "{addr} had no host driver; nothing to rebind on restore"
            ))),
        }
    }
    Ok(steps)
}

pub fn restore_steps_for(recorded: &[(PciAddress, Option<String>)]) -> Vec<VfioStep> {
    match restore_steps_for_checked(recorded) {
        Ok(steps) => steps,
        // Fail closed within the infallible signature: a single
        // step the executor's allowlist refuses, so an invalid
        // record can never execute as a partial restore. Prefer
        // restore_steps_for_checked to surface the reason.
        Err(reason) => vec![VfioStep::Command(vec![
            "modprobe".into(),
            format!("invalid-restore-record: {reason}"),
        ])],
    }
}

/// Driver names become sysfs path components
/// (`/sys/bus/pci/drivers/<name>/bind`) and TAB-separated state
/// fields, so: start alphanumeric, then `[A-Za-z0-9_.-]`, no
/// `..`, no trailing dot — TAB/newline/`/`/leading `-`/`.` can
/// never appear.
fn driver_name_safe(name: &str) -> bool {
    name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !name.contains("..")
        && !name.ends_with('.')
}

/// Render the prepared-state record: one `addr<TAB>driver` line
/// per moved device (`-` = was unbound).
pub fn render_prepared_state(recorded: &[(PciAddress, Option<String>)]) -> String {
    let mut out = String::from("# crabbyfiles vfio prepared state v1\n");
    for (addr, driver) in recorded {
        out.push_str(&format!("{addr}\t{}\n", driver.as_deref().unwrap_or("-")));
    }
    out
}

/// Parse a prepared-state record. Strict: unknown shapes,
/// duplicates, unsafe driver names, and a recorded `vfio-pci`
/// (prepare never records devices it did not move) are refused.
pub fn parse_prepared_state(text: &str) -> Result<Vec<(PciAddress, Option<String>)>, String> {
    const MAX_DEVICES: usize = 256;
    let mut recorded: Vec<(PciAddress, Option<String>)> = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (addr, driver) = line
            .split_once('\t')
            .ok_or_else(|| format!("state line {} is not addr<TAB>driver", lineno + 1))?;
        let addr =
            PciAddress::parse(addr).map_err(|e| format!("state line {}: {e}", lineno + 1))?;
        if recorded.iter().any(|(a, _)| *a == addr) {
            return Err(format!("state records {addr} twice"));
        }
        let driver = match driver {
            "-" => None,
            "vfio-pci" => {
                return Err(format!(
                    "state records {addr} as originally on vfio-pci; refusing"
                ))
            }
            name if driver_name_safe(name) => Some(name.to_string()),
            name => {
                return Err(format!(
                    "state line {}: unsafe driver name {name:?}",
                    lineno + 1
                ))
            }
        };
        recorded.push((addr, driver));
        if recorded.len() > MAX_DEVICES {
            return Err(format!("state records more than {MAX_DEVICES} devices"));
        }
    }
    if recorded.is_empty() {
        return Err("state records no devices".into());
    }
    Ok(recorded)
}

/// Persist the prepared-state record before executing prepare.
/// Refuses to overwrite an existing file: a leftover record means
/// a previous prepare was never restored, and clobbering it would
/// lose the original-driver mapping. Atomic temp+rename, 0600.
pub fn save_prepared_state(
    path: &Path,
    recorded: &[(PciAddress, Option<String>)],
) -> std::io::Result<()> {
    // Save is a gate too: an invalid record (duplicates,
    // vfio-pci, unsafe driver name, over-cap, empty) must not
    // be persisted for a later restore to execute, and the
    // serialized form must fit the load cap.
    validate_recorded(recorded)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let text = render_prepared_state(recorded);
    if text.len() as u64 > 64 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vfio state exceeds the 64 KiB load cap; refusing to save",
        ));
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "vfio state file already exists; restore the previous prepare first",
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    // The temp+rename write must land where the spelled path
    // says: a symlinked parent component would redirect the
    // state record into the link target (same guard as the
    // text-store saves and socket binds).
    crate::detection::refuse_symlinked_dir_components(dir, "vfio state directory")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vfio-state".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Cleanup removes only the temp file this call created
    // (identity-pinned at creation).
    let mut created: Option<(u64, u64)> = None;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = file.metadata() {
                created = Some((meta.dev(), meta.ino()));
            }
        }
        #[cfg(not(unix))]
        {
            created = Some((0, 0));
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() {
        if let Some(identity) = created {
            #[cfg(unix)]
            let still_ours = {
                use std::os::unix::fs::MetadataExt;
                std::fs::symlink_metadata(&tmp)
                    .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == identity)
                    .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let still_ours = {
                let _ = identity;
                true
            };
            if still_ours {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
    write
}

/// Load a prepared-state record (64 KiB cap, non-UTF-8 refused,
/// symlinked state file refused).
pub fn load_prepared_state(path: &Path) -> Result<Vec<(PciAddress, Option<String>)>, String> {
    load_prepared_state_with_identity(path).map(|(recorded, _identity)| recorded)
}

/// Identity of a prepared-state file incarnation:
/// `(dev, ino, ctime, ctime_nsec, mtime, mtime_nsec, len,
/// mode)`. `(dev, ino)` alone is not enough: filesystems
/// such as ext4 promptly reuse a freed inode for the next
/// file created in the same directory, so a foreign file
/// swapped onto the state path can carry the very inode we
/// read. The nanosecond timestamps/length/mode of the file
/// actually read distinguish that incarnation; a later touch
/// of our own state file likewise leaves it in place, which
/// is the safe direction.
pub type PreparedStateIdentity = (u64, u64, i64, i64, i64, i64, u64, u32);

#[cfg(unix)]
fn prepared_state_identity(meta: &std::fs::Metadata) -> PreparedStateIdentity {
    use std::os::unix::fs::MetadataExt;
    (
        meta.dev(),
        meta.ino(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.len(),
        meta.mode(),
    )
}

/// [`load_prepared_state`] plus the identity of the file
/// incarnation actually read, so a caller that deletes the
/// state file after a successful restore can prove the path
/// still names that incarnation (see
/// [`remove_prepared_state_if_unchanged`]) instead of deleting
/// whatever was swapped onto the path during the restore.
/// `None` only where the platform exposes no identity.
pub fn load_prepared_state_with_identity(
    path: &Path,
) -> Result<
    (
        Vec<(PciAddress, Option<String>)>,
        Option<PreparedStateIdentity>,
    ),
    String,
> {
    const MAX_STATE_BYTES: u64 = 64 * 1024;
    // Restore executes sysfs writes from this record, so it
    // must be read from where the spelled path says, not
    // through a symlinked parent component.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::detection::refuse_symlinked_dir_components(parent, "vfio state directory")?;
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read vfio state {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "vfio state {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_STATE_BYTES {
        return Err(format!(
            "vfio state {} exceeds {MAX_STATE_BYTES} bytes",
            path.display()
        ));
    }
    // Open without following a final symlink and without
    // blocking on a fifo swapped in after the stat above;
    // oversize is proven by reading cap+1 bytes, not metadata.
    let mut file = open_state_no_follow(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            format!("vfio state {} is not a regular file", path.display())
        } else {
            format!("cannot read vfio state {}: {e}", path.display())
        }
    })?;
    // Prove the opened handle is the inode just stat'ed: a
    // regular file swapped in between is not the record the
    // size/mode gates above approved.
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot stat vfio state {}: {e}", path.display()))?;
    #[cfg(unix)]
    let identity = {
        if prepared_state_identity(&opened) != prepared_state_identity(&meta) {
            return Err(format!(
                "vfio state {} changed while opening; refusing",
                path.display()
            ));
        }
        Some(prepared_state_identity(&opened))
    };
    #[cfg(not(unix))]
    let identity = {
        let _ = &opened;
        None
    };
    use std::io::Read;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read vfio state {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(format!(
            "vfio state {} exceeds {MAX_STATE_BYTES} bytes",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("vfio state {} is not valid UTF-8", path.display()))?;
    Ok((parse_prepared_state(&text)?, identity))
}

/// Remove a prepared-state file only while it still names
/// the inode [`load_prepared_state_with_identity`] read.
/// Returns `Ok(true)` when removed, `Ok(false)` when the
/// path now names something else (or nothing) and was left
/// exactly as found — a foreign file swapped onto the state
/// path during a long restore is not ours to delete. A
/// symlinked parent component likewise leaves it in place.
pub fn remove_prepared_state_if_unchanged(
    path: &Path,
    identity: Option<PreparedStateIdentity>,
) -> Result<bool, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::detection::refuse_symlinked_dir_components(parent, "vfio state directory")?;
    }
    #[cfg(unix)]
    {
        let Some(identity) = identity else {
            return Ok(false);
        };
        match std::fs::symlink_metadata(path) {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && meta.is_file()
                    && prepared_state_identity(&meta) == identity =>
            {
                std::fs::remove_file(path)
                    .map(|()| true)
                    .map_err(|e| format!("cannot remove vfio state {}: {e}", path.display()))
            }
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("cannot stat vfio state {}: {e}", path.display())),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = identity;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("cannot remove vfio state {}: {e}", path.display())),
        }
    }
}

/// Open the state file without following a final symlink or
/// blocking on a fifo (stat-then-open swap window, same shape
/// as the spice ticket reader). O_NOFOLLOW/O_NONBLOCK values:
/// Linux 0o400000/0o4000, macOS/BSD 0x0100/0x0004; other
/// platforms fall back to the symlink_metadata check in
/// [`load_prepared_state`].
fn open_state_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004;
        opts.custom_flags(FLAGS);
    }
    let file = opts.open(path).map_err(|e| {
        // ELOOP: a symlink was swapped in after the stat.
        if matches!(e.raw_os_error(), Some(40) | Some(62)) {
            // ELOOP: Linux 40, macOS/BSD 62
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "symlinked state file")
        } else {
            e
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state file is not a regular file",
        ));
    }
    Ok(file)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VfioExecReport {
    /// Descriptions of steps actually performed, in order.
    pub completed: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfioExecError {
    pub completed: Vec<String>,
    pub message: String,
}

impl std::fmt::Display for VfioExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

enum ValidatedStep {
    Modprobe(PathBuf),
    Write {
        root: PathBuf,
        rel: String,
        target: PathBuf,
        contents: String,
        describe: String,
    },
    Note(String),
}

/// Check every intermediate component of `root/<rel>` before a
/// sysfs write. Real sysfs has exactly two symlinks on these
/// paths: `bus/pci/devices/<addr>` (to the device's real
/// directory under `devices/pci.../`) and
/// `bus/pci/devices/<addr>/driver` (to `bus/pci/drivers/<name>`).
/// Those two are allowed only when their canonical target stays
/// under the canonical sysfs root and names the same device /
/// a safe driver under `drivers/`. Every other intermediate
/// component must be a plain directory: a symlinked `bus`,
/// `pci`, `devices`, `drivers`, or `drivers/<name>` would
/// redirect a privileged write outside the tree the plan named.
/// The final component must be a regular non-symlink file.
fn check_sysfs_target(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = rel.split('/').collect();
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|e| format!("sysfs root {} unavailable: {e}", root.display()))?;
    let mut current = root.to_path_buf();
    for (index, part) in parts.iter().enumerate() {
        current.push(part);
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|e| format!("sysfs target {} unavailable: {e}", current.display()))?;
        let last = index + 1 == parts.len();
        if last {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write through symlinked {}",
                    current.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!("sysfs target {} is not a file", current.display()));
            }
            break;
        }
        // Allowed-symlink positions: devices/<addr> and its
        // driver link, in the devices/<addr>/... shapes.
        let device_link = parts.len() >= 5
            && parts[0] == "bus"
            && parts[1] == "pci"
            && parts[2] == "devices"
            && index == 3;
        let driver_link = device_link_shape(&parts) && index == 4 && *part == "driver";
        if meta.file_type().is_symlink() {
            if !device_link && !driver_link {
                return Err(format!(
                    "refusing sysfs write through symlinked intermediate component {}",
                    current.display()
                ));
            }
            let canonical = std::fs::canonicalize(&current)
                .map_err(|e| format!("sysfs link {} cannot be resolved: {e}", current.display()))?;
            if !canonical.starts_with(&canonical_root) {
                return Err(format!(
                    "sysfs link {} resolves outside the sysfs root ({}); refusing",
                    current.display(),
                    canonical.display()
                ));
            }
            if device_link && canonical.file_name().and_then(|n| n.to_str()) != Some(parts[3]) {
                return Err(format!(
                    "sysfs device link {} resolves to a different device ({}); refusing",
                    current.display(),
                    canonical.display()
                ));
            }
            if driver_link {
                let name_ok = canonical
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(driver_name_safe);
                let parent_ok = canonical
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    == Some("drivers");
                if !name_ok || !parent_ok {
                    return Err(format!(
                        "sysfs driver link {} resolves outside bus/pci/drivers ({}); refusing",
                        current.display(),
                        canonical.display()
                    ));
                }
            }
            if !canonical.is_dir() {
                return Err(format!(
                    "sysfs component {} does not resolve to a directory",
                    current.display()
                ));
            }
        } else if !meta.is_dir() {
            return Err(format!(
                "sysfs component {} is not a directory; refusing",
                current.display()
            ));
        }
    }
    Ok(current)
}

fn device_link_shape(parts: &[&str]) -> bool {
    parts.len() >= 5 && parts[0] == "bus" && parts[1] == "pci" && parts[2] == "devices"
}

/// Write one validated sysfs target: re-check the component
/// chain (swap window since preflight), then open guarded
/// (see [`open_sysfs_target`]) and write.
fn write_sysfs_target(root: &Path, rel: &str, target: &Path, payload: &str) -> Result<(), String> {
    use std::io::Write;
    check_sysfs_target(root, rel)?;
    let mut file = open_sysfs_target(target)?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("write {} failed: {e}", target.display()))
}

/// Open a checked sysfs target for writing. The component
/// check and this open are separate steps, so the final
/// component can be swapped in between: the open itself is
/// O_NOFOLLOW|O_NONBLOCK on Unix, so a swapped-in symlink
/// refuses (ELOOP) and a swapped-in fifo refuses (ENXIO)
/// instead of blocking the executor forever before the
/// regular-file re-check could run — the same shape as
/// `textfmt::open_store_file`. O_NONBLOCK is a no-op for
/// regular files and sysfs attributes.
fn open_sysfs_target(target: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        opts.custom_flags(FLAGS);
    }
    let file = opts
        .open(target)
        .map_err(|e| format!("write {} failed: {e}", target.display()))?;
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(format!("sysfs target {} is not a file", target.display()));
    }
    Ok(file)
}

/// Re-validate one planned step against the executor allowlist.
/// A hand-built or tampered plan must not turn the executor into
/// an arbitrary file-write / command-run primitive: the only
/// command is exactly `modprobe vfio-pci` (resolved to a probed
/// absolute executable), and the only writes are the three sysfs
/// shapes prepare/restore generate, with contents pinned to the
/// device in the path.
fn validate_step(
    step: &VfioStep,
    sysfs_root: &Path,
    path_dirs: &[PathBuf],
) -> Result<ValidatedStep, String> {
    match step {
        VfioStep::Note(text) => Ok(ValidatedStep::Note(text.clone())),
        VfioStep::Command(argv) => {
            if argv.len() != 2 || argv[0] != "modprobe" || argv[1] != "vfio-pci" {
                return Err(format!(
                    "refusing command step {argv:?}: only `modprobe vfio-pci` is allowed"
                ));
            }
            for dir in path_dirs {
                // Absolute search dirs only (a relative dir would
                // resolve against whatever cwd the executor
                // happens to run in), and the binary itself must
                // be a regular non-symlink executable.
                if !dir.is_absolute() {
                    continue;
                }
                let candidate = dir.join("modprobe");
                let executable = std::fs::symlink_metadata(&candidate)
                    .map(|m| {
                        if m.file_type().is_symlink() || !m.is_file() {
                            return false;
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            m.permissions().mode() & 0o111 != 0
                        }
                        #[cfg(not(unix))]
                        {
                            true
                        }
                    })
                    .unwrap_or(false);
                if executable {
                    return Ok(ValidatedStep::Modprobe(candidate));
                }
            }
            Err("modprobe not found executable in the searched directories".into())
        }
        VfioStep::WriteFile { path, contents } => {
            let rel = path
                .strip_prefix("/sys/")
                .ok_or_else(|| format!("refusing write outside /sys: {path}"))?;
            let parts: Vec<&str> = rel.split('/').collect();
            let addr_in_path = |s: &str| PciAddress::parse(s).ok();
            let contents_addr = PciAddress::parse(contents).ok();
            let allowed = match parts.as_slice() {
                ["bus", "pci", "devices", addr, "driver_override"] => {
                    addr_in_path(addr).is_some() && (contents == "vfio-pci" || contents.is_empty())
                }
                ["bus", "pci", "devices", addr, "driver", "unbind"] => {
                    matches!((addr_in_path(addr), contents_addr), (Some(a), Some(c)) if a == c)
                }
                ["bus", "pci", "drivers", driver, "bind"] => {
                    driver_name_safe(driver) && contents_addr.is_some()
                }
                _ => false,
            };
            if !allowed {
                return Err(format!(
                    "refusing sysfs write {contents:?} to {path}: not a prepare/restore shape"
                ));
            }
            let target = check_sysfs_target(sysfs_root, rel)?;
            Ok(ValidatedStep::Write {
                root: sysfs_root.to_path_buf(),
                rel: rel.to_string(),
                target,
                contents: contents.clone(),
                describe: step.describe(),
            })
        }
    }
}

/// Execute prepare/restore steps. Every step is re-validated
/// (shape allowlist + target checks) before anything runs, so a
/// bad step late in the list cannot leave earlier devices moved.
/// Writes go under `sysfs_root` (real `/sys` in production, a
/// fixture tree in tests). On failure the completed steps are
/// reported so the caller can attempt the inverse plan.
pub fn execute_vfio_steps(
    steps: &[VfioStep],
    sysfs_root: &Path,
    path_dirs: &[PathBuf],
) -> Result<VfioExecReport, VfioExecError> {
    // Prepare/restore for the 256-device cap needs at most
    // 1 + 3*256 steps; anything beyond is not a plan we built.
    const MAX_VFIO_STEPS: usize = 1024;
    if steps.len() > MAX_VFIO_STEPS {
        return Err(VfioExecError {
            completed: Vec::new(),
            message: format!("refusing {} VFIO steps (max {MAX_VFIO_STEPS})", steps.len()),
        });
    }
    let mut validated = Vec::with_capacity(steps.len());
    for step in steps {
        match validate_step(step, sysfs_root, path_dirs) {
            Ok(v) => validated.push(v),
            Err(message) => {
                return Err(VfioExecError {
                    completed: Vec::new(),
                    message,
                })
            }
        }
    }
    let mut report = VfioExecReport::default();
    for step in validated {
        let result: Result<String, String> = match step {
            ValidatedStep::Note(text) => Ok(format!("note: {text}")),
            ValidatedStep::Modprobe(binary) => {
                run_modprobe(&binary).map(|()| format!("run: {} vfio-pci", binary.display()))
            }
            ValidatedStep::Write {
                root,
                rel,
                target,
                contents,
                describe,
            } => {
                // Clearing driver_override needs an actual write
                // for the kernel store handler to run; a bare
                // newline is the empty value sysfs accepts.
                let payload = if contents.is_empty() { "\n" } else { &contents };
                write_sysfs_target(&root, &rel, &target, payload).map(|()| describe)
            }
        };
        match result {
            Ok(done) => report.completed.push(done),
            Err(message) => {
                return Err(VfioExecError {
                    completed: report.completed,
                    message,
                })
            }
        }
    }
    Ok(report)
}

fn run_modprobe(binary: &Path) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(binary)
        .arg("vfio-pci")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        // Null, not piped: nothing drains a pipe here, so a
        // modprobe writing more than the pipe buffer to stderr
        // would block until the timeout kill.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {} failed: {e}", binary.display()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!("modprobe vfio-pci exited with {status}"));
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("modprobe vfio-pci timed out after 30s".into());
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(format!("waiting on modprobe failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn addr(s: &str) -> PciAddress {
        PciAddress::parse(s).unwrap()
    }

    fn device(address: &str, class_code: u32, driver: Option<&str>) -> PciDevice {
        PciDevice {
            address: addr(address),
            vendor_id: 0x10de,
            device_id: 0x2684,
            class_code,
            driver: driver.map(str::to_string),
            boot_vga: false,
        }
    }

    /// GPU + its audio function in group 12, a bridge alongside,
    /// and an unrelated NIC in group 13.
    fn groups() -> Vec<IommuGroup> {
        vec![
            IommuGroup {
                id: 12,
                devices: vec![
                    device("0000:01:00.0", 0x030000, Some("nvidia")),
                    device("0000:01:00.1", 0x040300, Some("snd_hda_intel")),
                    device("0000:00:01.0", 0x060400, Some("pcieport")),
                ],
            },
            IommuGroup {
                id: 13,
                devices: vec![device("0000:02:00.0", 0x020000, None)],
            },
        ]
    }

    #[test]
    fn pci_address_parsing() {
        assert_eq!(addr("01:00.0"), addr("0000:01:00.0"));
        assert_eq!(addr("0000:01:00.0").to_string(), "0000:01:00.0");
        assert_eq!(addr("0000:01:00.0").qemu_host(), "01:00.0");
        assert_eq!(addr("0001:01:00.0").qemu_host(), "0001:01:00.0");
        for bad in [
            "",
            "01:00",
            "01:20.0",
            "01:00.8",
            "zz:00.0",
            "1:2:3:4.5",
            "01:00.0.1",
        ] {
            assert!(PciAddress::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn whole_group_enforced_bridges_exempt() {
        let req = PassthroughRequest {
            devices: vec![addr("01:00.0")],
            ..Default::default()
        };
        let err = plan_passthrough(&req, &groups()).unwrap_err();
        assert_eq!(err.len(), 1, "{err:?}");
        assert!(err[0].contains("cannot be split") && err[0].contains("0000:01:00.1"));

        let req = PassthroughRequest {
            devices: vec![addr("01:00.0"), addr("01:00.1")],
            primary_gpu: Some(addr("01:00.0")),
            ..Default::default()
        };
        let plan = plan_passthrough(&req, &groups()).unwrap();
        assert_eq!(
            plan.qemu_args,
            vec![
                "-device",
                "vfio-pci,host=01:00.0,multifunction=on,x-vga=on",
                "-device",
                "vfio-pci,host=01:00.1",
            ]
        );
        // modprobe + override/unbind/bind per device; warnings name
        // both host drivers being taken away.
        assert_eq!(plan.prepare_steps.len(), 1 + 3 + 3);
        assert!(plan.warnings.iter().any(|w| w.contains("nvidia")));
        assert!(plan.warnings.iter().any(|w| w.contains("snd_hda_intel")));
        // Restore rebinds the original drivers.
        assert!(plan
            .restore_steps
            .iter()
            .any(|s| s.describe().contains("/drivers/nvidia/bind")));
    }

    #[test]
    fn refusals() {
        let mut g = groups();
        g[0].devices[0].boot_vga = true;
        let req = PassthroughRequest {
            devices: vec![addr("01:00.0"), addr("01:00.1")],
            ..Default::default()
        };
        let err = plan_passthrough(&req, &g).unwrap_err();
        assert!(err.iter().any(|e| e.contains("boot VGA")), "{err:?}");

        // Unknown, duplicate, bridge, empty, bad primary, bad romfile.
        let cases: Vec<PassthroughRequest> = vec![
            PassthroughRequest::default(),
            PassthroughRequest {
                devices: vec![addr("03:00.0")],
                ..Default::default()
            },
            PassthroughRequest {
                devices: vec![addr("02:00.0"), addr("02:00.0")],
                ..Default::default()
            },
            PassthroughRequest {
                devices: vec![addr("00:01.0")],
                ..Default::default()
            },
            PassthroughRequest {
                devices: vec![addr("02:00.0")],
                primary_gpu: Some(addr("02:00.0")),
                ..Default::default()
            },
            PassthroughRequest {
                devices: vec![addr("02:00.0")],
                romfiles: [(addr("02:00.0"), PathBuf::from("relative.rom"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        ];
        for req in cases {
            assert!(plan_passthrough(&req, &groups()).is_err(), "{req:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn already_vfio_and_driverless_devices() {
        let g = vec![IommuGroup {
            id: 1,
            devices: vec![
                device("0000:05:00.0", 0x030000, Some("vfio-pci")),
                device("0000:06:00.0", 0x020000, None),
            ],
        }];
        // Separate groups would be cleaner, but same-group also
        // proves both step shapes in one plan.
        let req = PassthroughRequest {
            devices: vec![addr("05:00.0"), addr("06:00.0")],
            romfiles: [(addr("05:00.0"), PathBuf::from("/opt/gpu.rom"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let plan = plan_passthrough(&req, &g).unwrap();
        assert!(plan.qemu_args[1].ends_with(",romfile=/opt/gpu.rom"));
        assert!(plan
            .prepare_steps
            .iter()
            .any(|s| s.describe().contains("already bound")));
        // Driverless: override + bind, no unbind in prepare.
        let unbinds = plan
            .prepare_steps
            .iter()
            .filter(|s| s.describe().contains("driver/unbind"))
            .count();
        assert_eq!(unbinds, 0);
        assert!(plan.warnings.iter().any(|w| w.contains("does not exist")));
    }

    #[cfg(unix)]
    #[test]
    fn prepared_state_refuses_symlinked_parent_and_load_swaps() {
        let root = fixture_dir("vfio-state-guard");
        let recorded = vec![(addr("01:00.0"), Some("nvidia".to_string()))];
        // Save through a symlinked parent component refuses and
        // writes nothing into the link target.
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(save_prepared_state(&link.join("state.txt"), &recorded).is_err());
        assert!(!target.join("state.txt").exists());
        // Load through the symlinked parent refuses too, even
        // when a valid record sits in the target.
        std::fs::write(target.join("state.txt"), render_prepared_state(&recorded)).unwrap();
        assert!(load_prepared_state(&link.join("state.txt")).is_err());
        // Plain parent still saves and loads.
        let state = root.join("state.txt");
        save_prepared_state(&state, &recorded).unwrap();
        assert_eq!(load_prepared_state(&state).unwrap(), recorded);
        // Load refuses a symlinked state file (victim intact)
        // and a fifo instead of blocking on it.
        let victim = root.join("victim.txt");
        std::fs::write(&victim, render_prepared_state(&recorded)).unwrap();
        let state_link = root.join("state-link.txt");
        std::os::unix::fs::symlink(&victim, &state_link).unwrap();
        assert!(load_prepared_state(&state_link).is_err());
        let fifo = root.join("state.fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if made {
            assert!(load_prepared_state(&fifo).is_err());
        }
        // Removal after restore deletes only the inode that
        // was read: a foreign file swapped onto the state
        // path in between survives, the unchanged state goes.
        let (loaded, identity) = load_prepared_state_with_identity(&state).unwrap();
        assert_eq!(loaded, recorded);
        std::fs::remove_file(&state).unwrap();
        std::fs::write(&state, "foreign").unwrap();
        assert_eq!(
            remove_prepared_state_if_unchanged(&state, identity).unwrap(),
            false
        );
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "foreign");
        std::fs::remove_file(&state).unwrap();
        save_prepared_state(&state, &recorded).unwrap();
        let (_loaded, identity) = load_prepared_state_with_identity(&state).unwrap();
        assert_eq!(
            remove_prepared_state_if_unchanged(&state, identity).unwrap(),
            true
        );
        assert!(!state.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_sysfs_fixture() {
        let root = fixture_dir("vfio");
        let dev = root.join("kernel/iommu_groups/12/devices/0000:01:00.0");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("vendor"), "0x10de\n").unwrap();
        std::fs::write(dev.join("device"), "0x2684\n").unwrap();
        std::fs::write(dev.join("class"), "0x030000\n").unwrap();
        std::fs::write(dev.join("boot_vga"), "1\n").unwrap();
        let drivers = root.join("bus/pci/drivers/nvidia");
        std::fs::create_dir_all(&drivers).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&drivers, dev.join("driver")).unwrap();
        // (Junk entries are fatal to the checked probe; see
        // probe_fail_closed_on_incomplete_picture.)

        let groups = probe_iommu_groups(&root);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].id, 12);
        let d = &groups[0].devices[0];
        assert_eq!(d.vendor_id, 0x10de);
        assert!(d.is_display() && d.boot_vga);
        #[cfg(unix)]
        assert_eq!(d.driver.as_deref(), Some("nvidia"));
        // No IOMMU tree at all: empty, honest.
        assert!(probe_iommu_groups(&root.join("nowhere")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_hostile_attr_files_do_not_hang_or_load() {
        // A fifo or oversized planted attr under the sysfs root
        // must not hang the probe or load whole — and now fails
        // closed: the checked probe errors (unplannable) and the
        // wrapper yields no groups, instead of fallback values
        // that would let planning proceed on a guess.
        let root = fixture_dir("vfio-hostile-attrs");
        let dev = root.join("kernel/iommu_groups/3/devices/0000:02:00.0");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("vendor"), "0x8086\n").unwrap();
        std::fs::write(dev.join("device"), "0x".repeat(8192)).unwrap();
        std::fs::write(dev.join("class"), "0x020000\n").unwrap();
        #[cfg(unix)]
        {
            let made = std::process::Command::new("mkfifo")
                .arg(dev.join("boot_vga"))
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            assert!(made, "mkfifo fixture");
        }
        #[cfg(not(unix))]
        std::fs::write(dev.join("boot_vga"), "1".repeat(8192)).unwrap();

        let err = probe_iommu_groups_checked(&root).unwrap_err();
        assert!(err.contains("unplannable"), "{err}");
        assert!(probe_iommu_groups(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn plant_probe_device(root: &Path, group: u32, addr: &str) -> PathBuf {
        let dev = root.join(format!("kernel/iommu_groups/{group}/devices/{addr}"));
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("vendor"), "0x10de\n").unwrap();
        std::fs::write(dev.join("device"), "0x2684\n").unwrap();
        std::fs::write(dev.join("class"), "0x030000\n").unwrap();
        std::fs::write(dev.join("boot_vga"), "0\n").unwrap();
        dev
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_fail_closed_on_incomplete_picture() {
        // Out-of-range vendor (would truncate as u16), class
        // beyond 24 bits, garbage boot_vga, unsafe driver name,
        // junk group entry: each is a completeness error.
        for tag in ["vendor", "class", "boot", "driver", "junk"] {
            let root = fixture_dir(&format!("vfio-probe-{tag}"));
            let dev = plant_probe_device(&root, 1, "0000:01:00.0");
            match tag {
                "vendor" => std::fs::write(dev.join("vendor"), "0x110de\n").unwrap(),
                "class" => std::fs::write(dev.join("class"), "0x1030000\n").unwrap(),
                "boot" => std::fs::write(dev.join("boot_vga"), "yes\n").unwrap(),
                "driver" => {
                    #[cfg(unix)]
                    std::os::unix::fs::symlink("../../drivers/..evil", dev.join("driver")).unwrap();
                    #[cfg(not(unix))]
                    std::fs::write(dev.join("class"), "0xzz\n").unwrap();
                }
                _ => {
                    std::fs::create_dir_all(root.join("kernel/iommu_groups/junk/devices")).unwrap();
                }
            }
            assert!(
                probe_iommu_groups_checked(&root).is_err(),
                "{tag} must fail closed"
            );
            assert!(probe_iommu_groups(&root).is_empty(), "{tag}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // Missing boot_vga on a non-VGA device still probes fine.
        let root = fixture_dir("vfio-probe-ok");
        let dev = plant_probe_device(&root, 1, "0000:01:00.0");
        std::fs::write(dev.join("class"), "0x020000\n").unwrap();
        std::fs::remove_file(dev.join("boot_vga")).unwrap();
        let groups = probe_iommu_groups_checked(&root).unwrap();
        assert_eq!(groups.len(), 1);
        assert!(!groups[0].devices[0].boot_vga);
        let _ = std::fs::remove_dir_all(&root);

        // Device-cap truncation is an error, not a partial group.
        let root = fixture_dir("vfio-probe-cap");
        for n in 0..257u32 {
            plant_probe_device(&root, 1, &format!("0000:{:02x}:{:02x}.0", n / 32, n % 32));
        }
        let err = probe_iommu_groups_checked(&root).unwrap_err();
        assert!(err.contains("incomplete"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn executor_refuses_symlinked_intermediates_and_bad_modprobe() {
        use crate::detection::testutil::make_exe;
        let root = fixture_dir("vfio-exec-links");
        let sysfs = root.join("sys");
        let dev = sysfs.join("bus/pci/devices/0000:01:00.0");
        std::fs::create_dir_all(dev.join("driver")).unwrap();
        std::fs::write(dev.join("driver_override"), "untouched").unwrap();
        std::fs::write(dev.join("driver/unbind"), "").unwrap();
        let bin = root.join("bin");
        make_exe(&bin.join("modprobe"));
        let write_step = VfioStep::WriteFile {
            path: "/sys/bus/pci/devices/0000:01:00.0/driver_override".into(),
            contents: "vfio-pci".into(),
        };
        // Plain tree writes fine.
        execute_vfio_steps(std::slice::from_ref(&write_step), &sysfs, &[bin.clone()]).unwrap();
        assert_eq!(
            std::fs::read_to_string(dev.join("driver_override")).unwrap(),
            "vfio-pci"
        );
        std::fs::write(dev.join("driver_override"), "untouched").unwrap();

        // Symlinked intermediate (devices -> outside) refuses,
        // victim untouched.
        let outside = root.join("outside");
        std::fs::create_dir_all(outside.join("0000:01:00.0")).unwrap();
        std::fs::write(outside.join("0000:01:00.0/driver_override"), "victim").unwrap();
        std::fs::remove_dir_all(sysfs.join("bus/pci/devices")).unwrap();
        std::os::unix::fs::symlink(&outside, sysfs.join("bus/pci/devices")).unwrap();
        assert!(
            execute_vfio_steps(std::slice::from_ref(&write_step), &sysfs, &[bin.clone()]).is_err()
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("0000:01:00.0/driver_override")).unwrap(),
            "victim"
        );
        std::fs::remove_file(sysfs.join("bus/pci/devices")).unwrap();

        // Real-sysfs shape: devices/<addr> symlink to the real
        // device dir under the root is allowed...
        let real_dev = sysfs.join("devices/pci0000:00/0000:01:00.0");
        std::fs::create_dir_all(&real_dev).unwrap();
        std::fs::write(real_dev.join("driver_override"), "untouched").unwrap();
        std::fs::create_dir_all(sysfs.join("bus/pci/devices")).unwrap();
        std::os::unix::fs::symlink(&real_dev, sysfs.join("bus/pci/devices/0000:01:00.0")).unwrap();
        execute_vfio_steps(std::slice::from_ref(&write_step), &sysfs, &[bin.clone()]).unwrap();
        assert_eq!(
            std::fs::read_to_string(real_dev.join("driver_override")).unwrap(),
            "vfio-pci"
        );
        // ...but a device link naming a different device refuses.
        let other_dev = sysfs.join("devices/pci0000:00/0000:02:00.0");
        std::fs::create_dir_all(&other_dev).unwrap();
        std::fs::write(other_dev.join("driver_override"), "victim").unwrap();
        std::fs::remove_file(sysfs.join("bus/pci/devices/0000:01:00.0")).unwrap();
        std::os::unix::fs::symlink(&other_dev, sysfs.join("bus/pci/devices/0000:01:00.0")).unwrap();
        assert!(
            execute_vfio_steps(std::slice::from_ref(&write_step), &sysfs, &[bin.clone()]).is_err()
        );
        assert_eq!(
            std::fs::read_to_string(other_dev.join("driver_override")).unwrap(),
            "victim"
        );

        // modprobe: relative search dir and symlinked binary refuse.
        let cmd = vec![VfioStep::Command(vec![
            "modprobe".into(),
            "vfio-pci".into(),
        ])];
        assert!(execute_vfio_steps(&cmd, &sysfs, &[PathBuf::from("relative/bin")]).is_err());
        let link_bin = root.join("link-bin");
        std::fs::create_dir_all(&link_bin).unwrap();
        std::os::unix::fs::symlink(bin.join("modprobe"), link_bin.join("modprobe")).unwrap();
        assert!(execute_vfio_steps(&cmd, &sysfs, &[link_bin]).is_err());
        // Steps cap.
        let many = vec![VfioStep::Note("x".into()); 1025];
        assert!(execute_vfio_steps(&many, &sysfs, &[bin]).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_and_save_validate_recorded_drivers() {
        let root = fixture_dir("vfio-restore-validate");
        for recorded in [
            vec![
                (addr("01:00.0"), Some("nvidia".to_string())),
                (addr("01:00.0"), Some("nouveau".to_string())),
            ],
            vec![(addr("01:00.0"), Some("vfio-pci".to_string()))],
            vec![(addr("01:00.0"), Some("../evil".to_string()))],
            vec![(addr("01:00.0"), Some("bad\tname".to_string()))],
            vec![(addr("01:00.0"), Some("bad\nname".to_string()))],
            vec![],
        ] {
            assert!(
                restore_steps_for_checked(&recorded).is_err(),
                "{recorded:?}"
            );
            // Infallible form fails closed: executor refuses it.
            let steps = restore_steps_for(&recorded);
            assert!(
                execute_vfio_steps(&steps, &root, &[]).is_err(),
                "{recorded:?}"
            );
            assert!(
                save_prepared_state(&root.join("state.txt"), &recorded).is_err(),
                "{recorded:?}"
            );
            assert!(!root.join("state.txt").exists());
        }
        // Plan refuses an unsafe hand-built driver name / class.
        let mut g = groups();
        g[0].devices[0].driver = Some("../evil".into());
        let req = PassthroughRequest {
            devices: vec![addr("01:00.0"), addr("01:00.1")],
            ..Default::default()
        };
        assert!(plan_passthrough(&req, &g).is_err());
        let mut g = groups();
        g[0].devices[0].class_code = 0x103_0000;
        assert!(plan_passthrough(&req, &g).is_err());

        // Pre-existing temp path survives a failed save.
        let recorded = vec![(addr("01:00.0"), Some("nvidia".to_string()))];
        let tmp = root.join(format!(".state.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, b"planted").unwrap();
        assert!(save_prepared_state(&root.join("state.txt"), &recorded).is_err());
        assert_eq!(std::fs::read(&tmp).unwrap(), b"planted");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn executor_prepare_restore_and_hostile_refusals() {
        use crate::detection::testutil::make_exe;
        let root = fixture_dir("vfio-exec");
        let sysfs = root.join("sys");
        for addr in ["0000:01:00.0", "0000:01:00.1"] {
            let dev = sysfs.join(format!("bus/pci/devices/{addr}"));
            std::fs::create_dir_all(dev.join("driver")).unwrap();
            std::fs::write(dev.join("driver_override"), "").unwrap();
            std::fs::write(dev.join("driver/unbind"), "").unwrap();
        }
        for driver in ["vfio-pci", "nvidia", "snd_hda_intel"] {
            let dir = sysfs.join(format!("bus/pci/drivers/{driver}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bind"), "").unwrap();
        }
        let bin = root.join("bin");
        make_exe(&bin.join("modprobe"));
        let path_dirs = vec![bin];

        let req = PassthroughRequest {
            devices: vec![addr("01:00.0"), addr("01:00.1")],
            ..Default::default()
        };
        let plan = plan_passthrough(&req, &groups()).unwrap();
        assert_eq!(plan.recorded_drivers.len(), 2);

        // State persists before prepare and refuses overwrite.
        let state = root.join("vfio-state.txt");
        save_prepared_state(&state, &plan.recorded_drivers).unwrap();
        assert!(save_prepared_state(&state, &plan.recorded_drivers).is_err());
        let recorded = load_prepared_state(&state).unwrap();
        assert_eq!(recorded, plan.recorded_drivers);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let report = execute_vfio_steps(&plan.prepare_steps, &sysfs, &path_dirs).unwrap();
        assert_eq!(report.completed.len(), plan.prepare_steps.len());
        let dev0 = sysfs.join("bus/pci/devices/0000:01:00.0");
        assert_eq!(
            std::fs::read_to_string(dev0.join("driver_override")).unwrap(),
            "vfio-pci"
        );
        assert_eq!(
            std::fs::read_to_string(dev0.join("driver/unbind")).unwrap(),
            "0000:01:00.0"
        );
        assert_eq!(
            std::fs::read_to_string(sysfs.join("bus/pci/drivers/vfio-pci/bind")).unwrap(),
            "0000:01:00.1"
        );

        // Restore is rebuilt from the record, not a fresh probe.
        let restore = restore_steps_for(&recorded);
        execute_vfio_steps(&restore, &sysfs, &path_dirs).unwrap();
        assert_eq!(
            std::fs::read_to_string(dev0.join("driver_override")).unwrap(),
            "\n"
        );
        assert_eq!(
            std::fs::read_to_string(sysfs.join("bus/pci/drivers/nvidia/bind")).unwrap(),
            "0000:01:00.0"
        );

        // Hostile hand-built plans: preflight refuses before any
        // write, even when a valid write comes first.
        std::fs::write(dev0.join("driver_override"), "untouched").unwrap();
        for hostile in [
            vec![
                VfioStep::WriteFile {
                    path: "/sys/bus/pci/devices/0000:01:00.0/driver_override".into(),
                    contents: "vfio-pci".into(),
                },
                VfioStep::Command(vec!["modprobe".into(), "evil".into()]),
            ],
            vec![VfioStep::WriteFile {
                path: "/etc/passwd".into(),
                contents: "x".into(),
            }],
            vec![VfioStep::WriteFile {
                path: "/sys/bus/pci/devices/0000:01:00.0/driver_override".into(),
                contents: "nvidia".into(),
            }],
            vec![VfioStep::WriteFile {
                path: "/sys/bus/pci/devices/0000:01:00.0/driver/unbind".into(),
                contents: "0000:01:00.1".into(),
            }],
            vec![VfioStep::WriteFile {
                path: "/sys/bus/pci/drivers/../../etc/bind".into(),
                contents: "0000:01:00.0".into(),
            }],
        ] {
            let err = execute_vfio_steps(&hostile, &sysfs, &path_dirs).unwrap_err();
            assert!(err.completed.is_empty(), "{err:?}");
            assert_eq!(
                std::fs::read_to_string(dev0.join("driver_override")).unwrap(),
                "untouched"
            );
        }

        // State parser refusals.
        for bad in [
            "0000:01:00.0 vfio-pci\n",
            "0000:01:00.0\tvfio-pci\n",
            "0000:01:00.0\tnvidia\n0000:01:00.0\tnvidia\n",
            "0000:01:00.0\t../evil\n",
            "# only a header\n",
        ] {
            assert!(parse_prepared_state(bad).is_err(), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The component check and the open are separate steps, so
    /// the final component can be swapped in between: a fifo
    /// must refuse at open, never block the (privileged)
    /// executor, and a symlink must refuse, victim intact.
    #[cfg(unix)]
    #[test]
    fn sysfs_open_refuses_fifo_and_symlink_swap() {
        let root = fixture_dir("vfio-open-swap");
        let fifo = root.join("driver_override");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(open_sysfs_target(&fifo).is_err());
        std::fs::remove_file(&fifo).unwrap();
        let victim = root.join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let link = root.join("bind");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(open_sysfs_target(&link).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        // A plain regular file still opens.
        assert!(open_sysfs_target(&victim).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn plant(root: &Path, class: &str, boot_vga: Option<&str>) -> PathBuf {
        let dev = root.join("kernel/iommu_groups/1/devices/0000:01:00.0");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("vendor"), "0x10de\n").unwrap();
        std::fs::write(dev.join("device"), "0x2684\n").unwrap();
        std::fs::write(dev.join("class"), format!("{class}\n")).unwrap();
        if let Some(v) = boot_vga {
            std::fs::write(dev.join("boot_vga"), format!("{v}\n")).unwrap();
        }
        dev
    }

    #[test]
    fn proof23_vga_class_missing_boot_vga_is_unplannable() {
        // Seeded: a VGA-class (0300xx) device with no boot_vga
        // attribute probed as proven-not-boot-display and was
        // passable. Missing is only the normal case for devices
        // that cannot be the boot display.
        let root = fixture_dir("vfio-proof23-vga-missing");
        plant(&root, "0x030000", None);
        let err = probe_iommu_groups_checked(&root).unwrap_err();
        assert!(err.contains("boot_vga"), "{err}");
        assert!(probe_iommu_groups(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);

        // 3D controller (0302xx, the usual dGPU class) and
        // network devices legitimately have no boot_vga.
        for (tag, class) in [("3d", "0x030200"), ("net", "0x020000")] {
            let root = fixture_dir(&format!("vfio-proof23-{tag}-missing"));
            plant(&root, class, None);
            let groups = probe_iommu_groups_checked(&root).unwrap();
            assert!(!groups[0].devices[0].boot_vga, "{tag}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // VGA with explicit boot_vga=0 still probes.
        let root = fixture_dir("vfio-proof23-vga-zero");
        plant(&root, "0x030000", Some("0"));
        assert_eq!(probe_iommu_groups_checked(&root).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    #[test]
    fn proof145_sysfs_attrs_exact() {
        for (tag, vendor, class, boot) in [
            ("pad-vendor", " 0x10de\n", "0x030000\n", "0\n"),
            ("bare-vendor", "10de\n", "0x030000\n", "0\n"),
            ("upper-vendor", "0x10DE\n", "0x030000\n", "0\n"),
            ("short-vendor", "0xde\n", "0x030000\n", "0\n"),
            ("crlf-vendor", "0x10de\r\n", "0x030000\n", "0\n"),
            ("nonl-vendor", "0x10de", "0x030000\n", "0\n"),
            ("short-class", "0x10de\n", "0x30000\n", "0\n"),
            ("pad-boot", "0x10de\n", "0x030000\n", " 0\n"),
            ("crlf-boot", "0x10de\n", "0x030000\n", "0\r\n"),
            ("nonl-boot", "0x10de\n", "0x030000\n", "0"),
        ] {
            let root = fixture_dir(&format!("vfio-proof145-{tag}"));
            let dev = root.join("kernel/iommu_groups/1/devices/0000:01:00.0");
            std::fs::create_dir_all(&dev).unwrap();
            std::fs::write(dev.join("vendor"), vendor).unwrap();
            std::fs::write(dev.join("device"), "0x2684\n").unwrap();
            std::fs::write(dev.join("class"), class).unwrap();
            std::fs::write(dev.join("boot_vga"), boot).unwrap();
            assert!(probe_iommu_groups_checked(&root).is_err(), "{tag} accepted");
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
