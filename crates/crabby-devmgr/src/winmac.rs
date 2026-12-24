//! Windows SetupAPI/CfgMgr32 + macOS `system_profiler` backends.
//!
//! Windows enumerates present devices through direct FFI declarations
//! against `setupapi`/`cfgmgr32` (no `windows` crate, no C compiled —
//! the platform crate's approach), including enable/disable/remove via
//! `SetupDiCallClassInstaller` and rescan via `CM_Reenumerate_DevNode`.
//! macOS parses `system_profiler` text output (the supported,
//! unprivileged inventory tool; IOKit mutation is not attempted, so
//! actions there stay honestly unimplemented).
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and their parsers/mappings are fixture-tested
//! on Linux, but neither has been **run on real Windows/macOS
//! hardware** yet. OS errors surface verbatim.

#[cfg(windows)]
use crate::{Action, ActionError};
use crate::{Category, Device, Status};

// ---------- pure mappings / parsers ----------

/// Windows device setup class name -> Device Manager category.
pub fn windows_class_to_category(class: &str) -> Category {
    match class {
        "Processor" => Category::Processors,
        "Display" => Category::Display,
        "Net" | "Bluetooth" | "Modem" => Category::Network,
        "DiskDrive" | "CDROM" | "Volume" | "SCSIAdapter" | "HDC" | "FloppyDisk" => {
            Category::Storage
        }
        "USB" | "USBDevice" => Category::Usb,
        "HIDClass" | "Keyboard" | "Mouse" | "Image" | "Camera" | "Biometric" => Category::Input,
        "MEDIA" | "AudioEndpoint" | "Sound" => Category::Audio,
        "Battery" => Category::Power,
        "Firmware" => Category::Firmware,
        "System" | "Computer" | "ACPI" | "Ports" | "Monitor" => Category::System,
        _ => Category::Other,
    }
}

/// CfgMgr32 devnode status/problem -> [`Status`].
/// DN_STARTED=0x0008, DN_HAS_PROBLEM=0x0400. Problem codes:
/// 22 = disabled, 28 = drivers not installed, 10 = cannot start,
/// 43 = stopped by Windows because it reported problems.
pub fn status_from_devnode(status: u32, problem: u32) -> Status {
    const DN_STARTED: u32 = 0x0008;
    const DN_HAS_PROBLEM: u32 = 0x0400;
    if problem == 22 {
        return Status::Disabled;
    }
    if problem == 28 {
        return Status::NoDriver;
    }
    if status & DN_HAS_PROBLEM != 0 || problem != 0 {
        return Status::Unknown;
    }
    if status & DN_STARTED != 0 {
        Status::Working
    } else {
        Status::Unknown
    }
}

fn profiler_category(header: &str) -> Category {
    let h = header.to_ascii_lowercase();
    if h.contains("hardware") {
        Category::System
    } else if h.contains("display") || h.contains("graphics") {
        Category::Display
    } else if h.contains("usb") {
        Category::Usb
    } else if h.contains("network")
        || h.contains("ethernet")
        || h.contains("wi-fi")
        || h.contains("bluetooth")
    {
        Category::Network
    } else if h.contains("storage")
        || h.contains("nvme")
        || h.contains("sata")
        || h.contains("disc")
    {
        Category::Storage
    } else if h.contains("audio") {
        Category::Audio
    } else if h.contains("power") || h.contains("battery") {
        Category::Power
    } else if h.contains("camera") {
        Category::Input
    } else if h.contains("thunderbolt") || h.contains("pci") {
        Category::System
    } else {
        Category::Other
    }
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Parse `system_profiler` text output (one or several data types).
///
/// Format: a data-type header at column 0 (`USB:`), device entries
/// indented 4 spaces ending in `:` (`    USB 3.1 Bus:`), properties
/// indented deeper (`      Host Controller Driver: AppleT8103USBXHCI`),
/// and nested devices (USB tree) indented further. Every entry becomes
/// a [`Device`]; its direct `Key: Value` children become properties.
/// The Hardware overview entry is renamed from its Model Name and a
/// synthetic processor device is derived from its Chip/Cores rows.
pub fn parse_system_profiler(text: &str) -> Vec<Device> {
    struct Entry {
        indent: usize,
        section: usize,
        name: String,
        category: Category,
        props: Vec<(String, String)>,
    }
    // Canonical text only (proof131): exact ASCII-space indentation,
    // no padding/format/control repair into a Working device.
    fn clean(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 512
            && !s.starts_with(' ')
            && !s.ends_with(' ')
            && !s.contains("  ")
            && s.chars().all(|c| !c.is_whitespace() || c == ' ')
            && crate::sanitize_untrusted(s, 513) == s
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut category: Option<Category> = None;
    let mut section_id = 0usize;
    for raw in text.lines().take(65_536) {
        if raw.is_empty() {
            continue;
        }
        if raw.len() > 4096 || raw.contains('\r') {
            if !raw.starts_with("    ") {
                category = None;
            }
            continue;
        }
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        let line = &raw[indent..];
        if indent < 4 {
            // Data-type header at column 0, e.g. "Hardware:" / "USB:".
            // Anything else at shallow indent invalidates the section
            // until the next canonical header.
            category = if indent == 0 {
                line.strip_suffix(':')
                    .filter(|name| clean(name) && !name.contains(':'))
                    .map(profiler_category)
            } else {
                None
            };
            section_id += 1;
            continue;
        }
        let Some(cat) = category else { continue };
        if indent % 2 != 0 || line.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        if let Some(name) = line.strip_suffix(':') {
            if clean(name) && !name.contains(':') && !slug(name).is_empty() && entries.len() < 4096
            {
                entries.push(Entry {
                    indent,
                    section: section_id,
                    name: name.to_string(),
                    category: cat,
                    props: Vec::new(),
                });
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(": ") {
            if clean(key) && !key.contains(':') && clean(value) {
                // Attach to the nearest preceding entry exactly one
                // level up; deeper/shallower rows are another writer.
                if let Some(entry) = entries
                    .iter_mut()
                    .rev()
                    .find(|e| e.indent + 2 == indent && e.section == section_id)
                {
                    if entry.props.len() < 256 {
                        entry.props.push((key.to_string(), value.to_string()));
                    }
                }
            }
        }
    }

    let mut devices: Vec<Device> = Vec::new();
    for entry in entries {
        // Container headers with no properties and generic names
        // (e.g. "USB Device Tree:") are structure, not devices.
        let generic = matches!(
            entry.name.as_str(),
            "USB Device Tree" | "Device Tree" | "Volumes" | "Controllers"
        );
        if generic && entry.props.is_empty() {
            continue;
        }
        // Duplicate keys poison the key: neither copy is identity.
        let get = |k: &str| {
            let mut hits = entry.props.iter().filter(|(key, _)| key == k);
            match (hits.next(), hits.next()) {
                (Some((_, v)), None) => Some(v.clone()),
                _ => None,
            }
        };
        let present = |k: &str| entry.props.iter().any(|(key, _)| key == k);
        let mut name = entry.name.clone();
        let mut cat = entry.category;
        if name == "Hardware Overview" {
            if let Some(model) = get("Model Name").filter(|m| !slug(m).is_empty()) {
                name = model;
            }
            // Derive the processor as its own device, like the
            // Processors category on Windows/Linux.
            let chip = if present("Chip") {
                get("Chip")
            } else {
                get("Processor Name")
            };
            if let Some(chip) = chip.filter(|c| !slug(c).is_empty()) {
                let mut props = vec![("Chip".to_string(), chip.clone())];
                if let Some(cores) = get("Total Number of Cores") {
                    props.push(("Total Number of Cores".into(), cores));
                }
                if let Some(speed) = get("Processor Speed") {
                    props.push(("Processor Speed".into(), speed));
                }
                devices.push(Device {
                    id: format!("mac:cpu:{}", slug(&chip)),
                    name: chip,
                    category: Category::Processors,
                    status: Status::Working,
                    manufacturer: Some("Apple".into()),
                    driver: None,
                    bus: "system_profiler".into(),
                    location: "Hardware Overview".into(),
                    sysfs_path: None,
                    properties: props,
                });
            }
        }
        if let Some(kind) = get("Type") {
            if kind.to_ascii_lowercase().contains("display") {
                cat = Category::Display;
            }
        }
        let manufacturer = if present("Manufacturer") {
            get("Manufacturer")
        } else {
            get("Vendor")
        };
        let driver = if present("Host Controller Driver") {
            get("Host Controller Driver")
        } else {
            get("Driver")
        };
        devices.push(Device {
            id: format!(
                "mac:{}:{}",
                cat.short_label().to_ascii_lowercase(),
                slug(&name)
            ),
            name,
            category: cat,
            // system_profiler only lists present, working hardware;
            // it does not report driver problems, so Working here
            // means "enumerated by the OS", nothing stronger.
            status: Status::Working,
            manufacturer,
            driver,
            bus: "system_profiler".into(),
            location: entry.name.clone(),
            sysfs_path: None,
            properties: entry.props,
        });
    }
    // De-duplicate ids (same model twice) with a suffix.
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for d in &mut devices {
        let n = seen.entry(d.id.clone()).or_default();
        *n += 1;
        if *n > 1 {
            d.id = format!("{}#{}", d.id, n);
        }
    }
    devices
}

// ---------- macOS execution ----------

#[cfg(target_os = "macos")]
pub(crate) fn enumerate_macos() -> Vec<Device> {
    // One invocation, several data types. If it fails entirely we
    // return empty and platform_note explains; never fabricated.
    let out = crate::run_bounded_cmd(
        "system_profiler",
        &[
            "SPHardwareDataType",
            "SPDisplaysDataType",
            "SPUSBDataType",
            "SPNetworkDataType",
            "SPNVMeDataType",
            "SPSerialATADataType",
            "SPStorageDataType",
            "SPAudioDataType",
            "SPPowerDataType",
            "SPBluetoothDataType",
            "SPCameraDataType",
            "SPThunderboltDataType",
        ],
        std::time::Duration::from_secs(30),
        8 * 1024 * 1024,
    );
    match out {
        Ok(o) if o.success() => parse_system_profiler(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

// ---------- Windows SetupAPI execution (FFI, no crates) ----------

#[cfg(windows)]
mod ffi {
    pub const DIGCF_PRESENT: u32 = 0x0000_0002;
    pub const DIGCF_ALLCLASSES: u32 = 0x0000_0004;
    pub const SPDRP_DEVICEDESC: u32 = 0x0000_0000;
    pub const SPDRP_HARDWAREID: u32 = 0x0000_0001;
    pub const SPDRP_SERVICE: u32 = 0x0000_0004;
    pub const SPDRP_CLASS: u32 = 0x0000_0007;
    pub const SPDRP_CLASSGUID: u32 = 0x0000_0008;
    pub const SPDRP_DRIVER: u32 = 0x0000_0009;
    pub const SPDRP_MFG: u32 = 0x0000_000B;
    pub const SPDRP_FRIENDLYNAME: u32 = 0x0000_000C;
    pub const SPDRP_LOCATION_INFORMATION: u32 = 0x0000_000D;
    pub const DIF_REMOVE: u32 = 0x0000_0005;
    pub const DIF_PROPERTYCHANGE: u32 = 0x0000_0012;
    pub const DICS_ENABLE: u32 = 0x0000_0001;
    pub const DICS_DISABLE: u32 = 0x0000_0002;
    pub const DICS_FLAG_GLOBAL: u32 = 0x0000_0001;
    pub const DI_REMOVEDEVICE_GLOBAL: u32 = 0x0000_0001;
    pub const CR_SUCCESS: u32 = 0x0000_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpDevInfoData {
        pub cb_size: u32,
        pub class_guid: [u8; 16],
        pub dev_inst: u32,
        pub reserved: usize,
    }

    impl SpDevInfoData {
        pub fn new() -> Self {
            SpDevInfoData {
                cb_size: std::mem::size_of::<SpDevInfoData>() as u32,
                class_guid: [0; 16],
                dev_inst: 0,
                reserved: 0,
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpClassInstallHeader {
        pub cb_size: u32,
        pub install_function: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpPropChangeParams {
        pub header: SpClassInstallHeader,
        pub state_change: u32,
        pub scope: u32,
        pub hw_profile: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpRemoveDeviceParams {
        pub header: SpClassInstallHeader,
        pub scope: u32,
        pub hw_profile: u32,
    }

    #[link(name = "setupapi")]
    extern "system" {
        pub fn SetupDiGetClassDevsW(
            class_guid: *const u8,
            enumerator: *const u16,
            hwnd_parent: isize,
            flags: u32,
        ) -> isize;
        pub fn SetupDiEnumDeviceInfo(
            dev_info_set: isize,
            index: u32,
            dev_info_data: *mut SpDevInfoData,
        ) -> i32;
        pub fn SetupDiGetDeviceRegistryPropertyW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            property: u32,
            property_reg_data_type: *mut u32,
            property_buffer: *mut u8,
            property_buffer_size: u32,
            required_size: *mut u32,
        ) -> i32;
        pub fn SetupDiGetDeviceInstanceIdW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            device_instance_id: *mut u16,
            device_instance_id_size: u32,
            required_size: *mut u32,
        ) -> i32;
        pub fn SetupDiSetClassInstallParamsW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            class_install_params: *const SpClassInstallHeader,
            class_install_params_size: u32,
        ) -> i32;
        pub fn SetupDiCallClassInstaller(
            install_function: u32,
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
        ) -> i32;
        pub fn SetupDiDestroyDeviceInfoList(dev_info_set: isize) -> i32;
    }

    #[link(name = "cfgmgr32")]
    extern "system" {
        pub fn CM_Get_DevNode_Status(
            status: *mut u32,
            problem_number: *mut u32,
            dev_inst: u32,
            flags: u32,
        ) -> u32;
        pub fn CM_Reenumerate_DevNode(dev_inst: u32, flags: u32) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

#[cfg(windows)]
fn last_error() -> u32 {
    unsafe { ffi::GetLastError() }
}

#[cfg(windows)]
struct DevInfoSet(isize);

#[cfg(windows)]
impl Drop for DevInfoSet {
    fn drop(&mut self) {
        if self.0 != -1 && self.0 != 0 {
            unsafe { ffi::SetupDiDestroyDeviceInfoList(self.0) };
        }
    }
}

#[cfg(windows)]
fn open_dev_info_set() -> Result<DevInfoSet, String> {
    let handle = unsafe {
        ffi::SetupDiGetClassDevsW(
            std::ptr::null(),
            std::ptr::null(),
            0,
            ffi::DIGCF_PRESENT | ffi::DIGCF_ALLCLASSES,
        )
    };
    if handle == -1 {
        Err(format!(
            "SetupDiGetClassDevsW failed (Win32 error {})",
            last_error()
        ))
    } else {
        Ok(DevInfoSet(handle))
    }
}

/// Read one SPDRP_* string property. REG_MULTI_SZ values (hardware
/// ids) are joined with "; ". None when the property is absent.
#[cfg(windows)]
fn device_property(
    set: &DevInfoSet,
    data: &mut ffi::SpDevInfoData,
    property: u32,
) -> Option<String> {
    let mut required: u32 = 0;
    unsafe {
        ffi::SetupDiGetDeviceRegistryPropertyW(
            set.0,
            data,
            property,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut required,
        );
    }
    if required == 0 || required > 65_536 {
        return None;
    }
    let mut buf = vec![0u8; required as usize];
    let ok = unsafe {
        ffi::SetupDiGetDeviceRegistryPropertyW(
            set.0,
            data,
            property,
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            required,
            &mut required,
        )
    };
    if ok == 0 {
        return None;
    }
    let wide: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let parts: Vec<String> = wide
        .split(|&c| c == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf16_lossy(p))
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

#[cfg(windows)]
fn device_instance_id(set: &DevInfoSet, data: &mut ffi::SpDevInfoData) -> Option<String> {
    let mut required: u32 = 0;
    unsafe {
        ffi::SetupDiGetDeviceInstanceIdW(set.0, data, std::ptr::null_mut(), 0, &mut required);
    }
    if required == 0 || required > 8192 {
        return None;
    }
    let mut buf = vec![0u16; required as usize];
    let ok = unsafe {
        ffi::SetupDiGetDeviceInstanceIdW(set.0, data, buf.as_mut_ptr(), required, &mut required)
    };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(windows)]
pub(crate) fn enumerate_windows() -> Vec<Device> {
    let Ok(set) = open_dev_info_set() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    // Cap: a pathological driver store should not hang the UI.
    for index in 0..4096u32 {
        let mut data = ffi::SpDevInfoData::new();
        if unsafe { ffi::SetupDiEnumDeviceInfo(set.0, index, &mut data) } == 0 {
            break; // ERROR_NO_MORE_ITEMS or a real failure: stop either way
        }
        let instance = device_instance_id(&set, &mut data)
            .unwrap_or_else(|| format!("devnode-{}", data.dev_inst));
        let class = device_property(&set, &mut data, ffi::SPDRP_CLASS).unwrap_or_default();
        let friendly = device_property(&set, &mut data, ffi::SPDRP_FRIENDLYNAME);
        let desc = device_property(&set, &mut data, ffi::SPDRP_DEVICEDESC);
        let name = friendly
            .clone()
            .or(desc.clone())
            .unwrap_or_else(|| instance.clone());
        let manufacturer = device_property(&set, &mut data, ffi::SPDRP_MFG);
        let service = device_property(&set, &mut data, ffi::SPDRP_SERVICE);
        let location =
            device_property(&set, &mut data, ffi::SPDRP_LOCATION_INFORMATION).unwrap_or_default();
        let (mut dn_status, mut problem) = (0u32, 0u32);
        let cr =
            unsafe { ffi::CM_Get_DevNode_Status(&mut dn_status, &mut problem, data.dev_inst, 0) };
        let status = if cr == ffi::CR_SUCCESS {
            status_from_devnode(dn_status, problem)
        } else {
            Status::Unknown
        };
        let mut properties = vec![
            ("Instance ID".to_string(), instance.clone()),
            ("Class".to_string(), class.clone()),
        ];
        if let Some(v) = device_property(&set, &mut data, ffi::SPDRP_CLASSGUID) {
            properties.push(("Class GUID".into(), v));
        }
        if let Some(v) = device_property(&set, &mut data, ffi::SPDRP_HARDWAREID) {
            properties.push(("Hardware IDs".into(), v));
        }
        if let Some(v) = device_property(&set, &mut data, ffi::SPDRP_DRIVER) {
            properties.push(("Driver key".into(), v));
        }
        if problem != 0 {
            properties.push(("Problem code".into(), problem.to_string()));
        }
        // Bus = first component of the instance id (PCI\..., USB\...).
        let bus = instance
            .split('\\')
            .next()
            .unwrap_or("windows")
            .to_ascii_lowercase();
        devices.push(Device {
            id: format!("win:{instance}"),
            name,
            category: windows_class_to_category(&class),
            status,
            manufacturer,
            driver: service,
            bus,
            location,
            sysfs_path: None,
            properties,
        });
    }
    devices
}

#[cfg(windows)]
pub(crate) fn execute_windows(
    device: Option<&Device>,
    action: Action,
) -> Result<String, ActionError> {
    if action == Action::Rescan {
        // DevInst 0 is the root devnode; re-enumerating it rescans
        // the whole device tree (what Device Manager's button does).
        let cr = unsafe { ffi::CM_Reenumerate_DevNode(0, 0) };
        return if cr == ffi::CR_SUCCESS {
            Ok("Hardware rescan requested via CM_Reenumerate_DevNode".into())
        } else {
            Err(ActionError::Failed(format!(
                "CM_Reenumerate_DevNode failed (CONFIGRET {cr}); administrator privileges are usually required"
            )))
        };
    }
    let device = device.ok_or_else(|| ActionError::NotFound("<none>".into()))?;
    let instance = device.id.strip_prefix("win:").ok_or_else(|| {
        ActionError::NotApplicable(format!("{} is not a Windows device id", device.id))
    })?;
    let set = open_dev_info_set().map_err(ActionError::Failed)?;
    // Re-find the devnode by instance id in a fresh device info set.
    let mut found: Option<ffi::SpDevInfoData> = None;
    for index in 0..4096u32 {
        let mut data = ffi::SpDevInfoData::new();
        if unsafe { ffi::SetupDiEnumDeviceInfo(set.0, index, &mut data) } == 0 {
            break;
        }
        if device_instance_id(&set, &mut data).as_deref() == Some(instance) {
            found = Some(data);
            break;
        }
    }
    let mut data = found.ok_or_else(|| ActionError::NotFound(instance.to_string()))?;
    let (function, params_ok) = match action {
        Action::Enable | Action::Disable => {
            let params = ffi::SpPropChangeParams {
                header: ffi::SpClassInstallHeader {
                    cb_size: std::mem::size_of::<ffi::SpClassInstallHeader>() as u32,
                    install_function: ffi::DIF_PROPERTYCHANGE,
                },
                state_change: if action == Action::Enable {
                    ffi::DICS_ENABLE
                } else {
                    ffi::DICS_DISABLE
                },
                scope: ffi::DICS_FLAG_GLOBAL,
                hw_profile: 0,
            };
            let ok = unsafe {
                ffi::SetupDiSetClassInstallParamsW(
                    set.0,
                    &mut data,
                    &params.header,
                    std::mem::size_of::<ffi::SpPropChangeParams>() as u32,
                )
            };
            (ffi::DIF_PROPERTYCHANGE, ok != 0)
        }
        Action::Uninstall => {
            let params = ffi::SpRemoveDeviceParams {
                header: ffi::SpClassInstallHeader {
                    cb_size: std::mem::size_of::<ffi::SpClassInstallHeader>() as u32,
                    install_function: ffi::DIF_REMOVE,
                },
                scope: ffi::DI_REMOVEDEVICE_GLOBAL,
                hw_profile: 0,
            };
            let ok = unsafe {
                ffi::SetupDiSetClassInstallParamsW(
                    set.0,
                    &mut data,
                    &params.header,
                    std::mem::size_of::<ffi::SpRemoveDeviceParams>() as u32,
                )
            };
            (ffi::DIF_REMOVE, ok != 0)
        }
        Action::UpdateDriver | Action::Rescan => unreachable!("handled above / by caller"),
    };
    if !params_ok {
        return Err(ActionError::Failed(format!(
            "SetupDiSetClassInstallParamsW failed (Win32 error {}); administrator privileges are usually required",
            last_error()
        )));
    }
    if unsafe { ffi::SetupDiCallClassInstaller(function, set.0, &mut data) } == 0 {
        return Err(ActionError::Failed(format!(
            "{} {} failed (Win32 error {}); administrator privileges are usually required",
            action.label(),
            device.name,
            last_error()
        )));
    }
    Ok(format!(
        "{}: {} done via SetupAPI",
        action.label(),
        device.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_and_status_mappings() {
        assert_eq!(windows_class_to_category("Display"), Category::Display);
        assert_eq!(windows_class_to_category("Net"), Category::Network);
        assert_eq!(windows_class_to_category("DiskDrive"), Category::Storage);
        assert_eq!(windows_class_to_category("USB"), Category::Usb);
        assert_eq!(windows_class_to_category("HIDClass"), Category::Input);
        assert_eq!(windows_class_to_category("MEDIA"), Category::Audio);
        assert_eq!(windows_class_to_category("Battery"), Category::Power);
        assert_eq!(windows_class_to_category("Processor"), Category::Processors);
        assert_eq!(windows_class_to_category("Whatever"), Category::Other);

        assert_eq!(status_from_devnode(0x8, 0), Status::Working);
        assert_eq!(status_from_devnode(0x400, 22), Status::Disabled);
        assert_eq!(status_from_devnode(0x400, 28), Status::NoDriver);
        assert_eq!(status_from_devnode(0x400, 43), Status::Unknown);
        assert_eq!(status_from_devnode(0, 0), Status::Unknown);
    }

    #[test]
    fn system_profiler_fixture() {
        let text = "\
Hardware:

    Hardware Overview:

      Model Name: MacBook Air
      Model Identifier: Mac14,2
      Chip: Apple M2
      Total Number of Cores: 8 (4 performance and 4 efficiency)
      Memory: 16 GB

Graphics/Displays:

    Apple M2:

      Chipset Model: Apple M2
      Type: GPU
      Total Number of Cores: 8
      Vendor: Apple (0x106b)

USB:

    USB 3.1 Bus:

      Host Controller Driver: AppleT8103USBXHCI
      PCI Device ID: 0x0000

        USB Keyboard:

          Product ID: 0x024f
          Vendor ID: 0x05ac (Apple Inc.)
          Manufacturer: Apple Inc.

NVMe Express:

    APPLE SSD AP0512Z:

      Capacity: 500.28 GB (500,277,792,768 bytes)
      Model: APPLE SSD AP0512Z
";
        let devices = parse_system_profiler(text);
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"MacBook Air"), "{names:?}");
        assert!(names.contains(&"Apple M2"), "{names:?}");
        assert!(names.contains(&"USB Keyboard"), "{names:?}");
        assert!(names.contains(&"APPLE SSD AP0512Z"), "{names:?}");

        let cpu = devices
            .iter()
            .find(|d| d.category == Category::Processors)
            .expect("processor derived from hardware overview");
        assert_eq!(cpu.name, "Apple M2");

        let kb = devices.iter().find(|d| d.name == "USB Keyboard").unwrap();
        assert_eq!(kb.category, Category::Usb);
        assert_eq!(kb.manufacturer.as_deref(), Some("Apple Inc."));
        assert_eq!(kb.property("Product ID"), Some("0x024f"));

        let ssd = devices
            .iter()
            .find(|d| d.name == "APPLE SSD AP0512Z")
            .unwrap();
        assert_eq!(ssd.category, Category::Storage);

        // Ids are unique.
        let mut ids: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), devices.len());
    }
}

#[cfg(test)]
mod proof131_tests {
    use super::*;

    #[test]
    fn proof131_profiler_structure_canonical() {
        // No valid section: an entry alone mints no Working device.
        assert!(
            parse_system_profiler("    USB Keyboard:\n\n      Product ID: 0x024f\n").is_empty()
        );
        for bad_section in [
            "USB",
            "USB::",
            "USB :",
            "USB: ",
            "\u{feff}USB:",
            "US\u{200b}B:",
            " USB:",
        ] {
            let text = format!("{bad_section}\n\n    USB Keyboard:\n\n      Product ID: 0x024f\n");
            assert!(parse_system_profiler(&text).is_empty(), "{bad_section:?}");
        }
        for bad_entry in [
            "\tUSB Keyboard:",
            "\u{00a0}USB Keyboard:",
            "  USB Keyboard:",
            "   USB Keyboard:",
            "     USB Keyboard:",
            "    USB Keyboard :",
            "    USB Keyboard::",
            "    USB Keyboard: ",
            "    :",
            "    USB\u{202e}Keyboard:",
            "    !!!:",
        ] {
            let text = format!("USB:\n\n{bad_entry}\n\n      Product ID: 0x024f\n");
            assert!(parse_system_profiler(&text).is_empty(), "{bad_entry:?}");
        }
        // Pins: CRLF line endings and the ordinary fixture shape.
        let ok = parse_system_profiler(
            "USB:\r\n\r\n    USB Keyboard:\r\n\r\n      Product ID: 0x024f\r\n",
        );
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "USB Keyboard");
        // Doubled CR is not a line ending system_profiler emits.
        assert!(parse_system_profiler("USB:\r\r\n\n    USB Keyboard:\n").is_empty());
    }

    #[test]
    fn proof131_profiler_property_identity() {
        // Padded / unspaced / format-bearing properties are not
        // repaired into identity: no derived CPU, no manufacturer.
        for bad_prop in [
            "      Chip : Apple M2",
            "      Chip:Apple M2",
            "      Chip:\tApple M2",
            "      Chip:  Apple M2",
            "      Chip: Apple M2 ",
            "      Chip: Apple\u{200b} M2",
            "      Chip: \u{200b}",
            "      Chip: !!!",
        ] {
            let text = format!(
                "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n{bad_prop}\n"
            );
            let devices = parse_system_profiler(&text);
            assert!(
                devices.iter().all(|d| d.category != Category::Processors),
                "{bad_prop:?}: {devices:?}"
            );
        }
        // Duplicate property keys poison the key, identical or not.
        let dup = parse_system_profiler(
            "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n      Chip: Apple M2\n      Chip: Apple M2\n",
        );
        assert!(
            dup.iter().all(|d| d.category != Category::Processors),
            "{dup:?}"
        );
        // Format-spoofed model/manufacturer/type do not take effect.
        let spoof = parse_system_profiler(
            "Hardware:\n\n    Hardware Overview:\n\n      Model Name: Mac\u{202e}Book\n      Manufacturer: Apple\u{200b} Inc.\n      Type: Display\u{200b}\n",
        );
        assert_eq!(spoof.len(), 1);
        assert_eq!(spoof[0].name, "Hardware Overview");
        assert_eq!(spoof[0].manufacturer, None);
        assert_eq!(spoof[0].category, Category::System);
    }
}
