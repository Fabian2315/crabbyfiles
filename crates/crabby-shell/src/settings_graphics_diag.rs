//! Settings complete-OS depth: DirectX Diagnostic — graphics,
//! sound, and input report model.
//!
//! The classic DirectX Diagnostic Tool (`dxdiag.exe`) reports
//! display adapters, sound devices, and input devices with
//! their drivers, and exports the lot as text. This module is
//! the pure model behind such a page: backend-supplied device
//! entries, a summary, a problems list (missing or unknown
//! drivers are flagged, never papered over), and a bounded
//! dxdiag-style text export. It performs no I/O and never
//! probes hardware — every name, version, and number here was
//! supplied by the backend from real devices, and the default
//! report is empty because the model invents no state.

pub const MAX_ADAPTERS: usize = 16;
pub const MAX_SOUND_DEVICES: usize = 16;
pub const MAX_INPUT_DEVICES: usize = 32;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VENDOR_LEN: usize = 64;
pub const MAX_DRIVER_VERSION_LEN: usize = 64;
pub const MAX_DRIVER_DATE_LEN: usize = 32;
pub const MAX_OS_BUILD_LEN: usize = 64;
pub const MAX_DIRECTX_LEN: usize = 64;
pub const MAX_OUTPUTS: u32 = 16;
/// Largest VRAM figure the model accepts, in MiB (1 TiB).
/// Larger values are bad inventory data, not a real adapter.
pub const MAX_VRAM_MB: u32 = 1024 * 1024;
pub const MAX_TEXT_BYTES: usize = 128 * 1024;

/// Graphics feature level an adapter reports, in the spirit of
/// DirectX feature levels. `Unknown` is the honest value when
/// the backend could not determine one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FeatureLevel {
    #[default]
    Unknown,
    D3d9,
    D3d10,
    D3d11,
    D3d12,
    Vulkan,
    Metal,
}

impl FeatureLevel {
    pub fn slug(self) -> &'static str {
        match self {
            FeatureLevel::Unknown => "unknown",
            FeatureLevel::D3d9 => "d3d9",
            FeatureLevel::D3d10 => "d3d10",
            FeatureLevel::D3d11 => "d3d11",
            FeatureLevel::D3d12 => "d3d12",
            FeatureLevel::Vulkan => "vulkan",
            FeatureLevel::Metal => "metal",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            FeatureLevel::Unknown => "Unknown",
            FeatureLevel::D3d9 => "Direct3D 9",
            FeatureLevel::D3d10 => "Direct3D 10",
            FeatureLevel::D3d11 => "Direct3D 11",
            FeatureLevel::D3d12 => "Direct3D 12",
            FeatureLevel::Vulkan => "Vulkan",
            FeatureLevel::Metal => "Metal",
        }
    }
    pub fn from_slug(s: &str) -> Option<FeatureLevel> {
        match s {
            "unknown" => Some(FeatureLevel::Unknown),
            "d3d9" => Some(FeatureLevel::D3d9),
            "d3d10" => Some(FeatureLevel::D3d10),
            "d3d11" => Some(FeatureLevel::D3d11),
            "d3d12" => Some(FeatureLevel::D3d12),
            "vulkan" => Some(FeatureLevel::Vulkan),
            "metal" => Some(FeatureLevel::Metal),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputKind {
    Keyboard,
    Mouse,
    Gamepad,
    Touch,
    Pen,
    #[default]
    Other,
}

impl InputKind {
    pub fn slug(self) -> &'static str {
        match self {
            InputKind::Keyboard => "keyboard",
            InputKind::Mouse => "mouse",
            InputKind::Gamepad => "gamepad",
            InputKind::Touch => "touch",
            InputKind::Pen => "pen",
            InputKind::Other => "other",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            InputKind::Keyboard => "Keyboard",
            InputKind::Mouse => "Mouse",
            InputKind::Gamepad => "Gamepad",
            InputKind::Touch => "Touch",
            InputKind::Pen => "Pen",
            InputKind::Other => "Other",
        }
    }
    pub fn from_slug(s: &str) -> Option<InputKind> {
        match s {
            "keyboard" => Some(InputKind::Keyboard),
            "mouse" => Some(InputKind::Mouse),
            "gamepad" => Some(InputKind::Gamepad),
            "touch" => Some(InputKind::Touch),
            "pen" => Some(InputKind::Pen),
            "other" => Some(InputKind::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphicsDiagError {
    FieldTooLong { field: &'static str, len: usize },
    InvalidField { field: &'static str },
    TooManyAdapters,
    TooManySoundDevices,
    TooManyInputDevices,
    InvalidOutputs(u32),
    InvalidVramMb(u32),
    TextTooLong(usize),
}

impl std::fmt::Display for GraphicsDiagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GraphicsDiagError::FieldTooLong { field, len } => {
                write!(f, "{field} is {len} bytes, over the limit")
            }
            GraphicsDiagError::InvalidField { field } => {
                write!(f, "{field} contains control characters")
            }
            GraphicsDiagError::TooManyAdapters => {
                write!(f, "at most {MAX_ADAPTERS} display adapters")
            }
            GraphicsDiagError::TooManySoundDevices => {
                write!(f, "at most {MAX_SOUND_DEVICES} sound devices")
            }
            GraphicsDiagError::TooManyInputDevices => {
                write!(f, "at most {MAX_INPUT_DEVICES} input devices")
            }
            GraphicsDiagError::InvalidOutputs(n) => {
                write!(f, "invalid display output count: {n}")
            }
            GraphicsDiagError::InvalidVramMb(n) => {
                write!(f, "invalid VRAM figure: {n} MiB")
            }
            GraphicsDiagError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for GraphicsDiagError {}

fn check_field(field: &'static str, value: &str, max_len: usize) -> Result<(), GraphicsDiagError> {
    if value.len() > max_len {
        return Err(GraphicsDiagError::FieldTooLong {
            field,
            len: value.len(),
        });
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(GraphicsDiagError::InvalidField { field });
    }
    Ok(())
}

/// True only for a real calendar date in `YYYY-MM-DD` form
/// (the documented driver-date format), years 1900..=2100.
fn valid_driver_date(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        b[range].iter().try_fold(0u32, |acc, d| {
            d.is_ascii_digit().then(|| acc * 10 + u32::from(d - b'0'))
        })
    };
    let (Some(year), Some(month), Some(day)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    if !(1900..=2100).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

/// True when a driver version was not really reported.
fn driver_missing(version: &str) -> bool {
    let v = version.trim();
    v.is_empty()
        || [
            "unknown",
            "n/a",
            "na",
            "-",
            "none",
            "not reported",
            "not available",
        ]
        .iter()
        .any(|m| v.eq_ignore_ascii_case(m))
}

/// One-line sanitised field for text export/problems
/// (proof24): control/bidi/spoof stripped, whitespace
/// collapsed, so a forged name cannot inject sections.
fn clean_field(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if c.is_control() || crate::settings_bundle::is_bidi_or_zero_width(c) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    let mut clean = out.split_whitespace().collect::<Vec<_>>().join(" ");
    // Section titles inside a field are injection, however
    // they were line-broken in the raw value.
    for phrase in [
        "System Information",
        "Display Devices",
        "Sound Devices",
        "Input Devices",
        "Problems / Notes",
    ] {
        loop {
            let lower = clean.to_ascii_lowercase();
            let Some(at) = lower.find(&phrase.to_ascii_lowercase()) else {
                break;
            };
            clean.replace_range(at..at + phrase.len(), "[section]");
        }
    }
    clean
}

/// One display adapter as reported by the backend. Empty
/// strings and zeros mean "not reported", and `problems()`
/// flags them instead of the model guessing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayAdapter {
    pub name: String,
    pub vendor: String,
    pub driver_version: String,
    /// Driver date as reported, e.g. "2026-11-02".
    pub driver_date: String,
    /// Dedicated video memory in MiB; 0 means not reported.
    pub vram_mb: u32,
    pub feature_level: FeatureLevel,
    /// Display outputs the backend counted; 0 means none seen.
    pub outputs: u32,
}

impl DisplayAdapter {
    pub fn validate(&self) -> Result<(), GraphicsDiagError> {
        check_field("adapter name", &self.name, MAX_NAME_LEN)?;
        check_field("adapter vendor", &self.vendor, MAX_VENDOR_LEN)?;
        check_field(
            "driver version",
            &self.driver_version,
            MAX_DRIVER_VERSION_LEN,
        )?;
        check_field("driver date", &self.driver_date, MAX_DRIVER_DATE_LEN)?;
        if self.outputs > MAX_OUTPUTS {
            return Err(GraphicsDiagError::InvalidOutputs(self.outputs));
        }
        if self.vram_mb > MAX_VRAM_MB {
            return Err(GraphicsDiagError::InvalidVramMb(self.vram_mb));
        }
        Ok(())
    }

    fn display_name(&self) -> String {
        let clean = clean_field(&self.name);
        if clean.is_empty() {
            "Unnamed display adapter".into()
        } else {
            clean
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoundDevice {
    pub name: String,
    pub driver_version: String,
}

impl SoundDevice {
    pub fn validate(&self) -> Result<(), GraphicsDiagError> {
        check_field("sound device name", &self.name, MAX_NAME_LEN)?;
        check_field(
            "driver version",
            &self.driver_version,
            MAX_DRIVER_VERSION_LEN,
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputDevice {
    pub name: String,
    pub kind: InputKind,
}

impl InputDevice {
    pub fn validate(&self) -> Result<(), GraphicsDiagError> {
        check_field("input device name", &self.name, MAX_NAME_LEN)
    }
}

/// Counts derived from a report; nothing here is stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiagSummary {
    pub adapters: usize,
    pub sound_devices: usize,
    pub input_devices: usize,
    pub total_vram_mb: u32,
    pub problems: usize,
}

/// The whole diagnostic report. Default is empty: the backend
/// fills it from real devices, the model probes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphicsDiagReport {
    pub adapters: Vec<DisplayAdapter>,
    pub sound_devices: Vec<SoundDevice>,
    pub input_devices: Vec<InputDevice>,
    /// OS build as reported by the backend; empty if unknown.
    pub os_build: String,
    /// DirectX-equivalent level as reported (e.g. "DirectX 12");
    /// empty if the backend did not report one.
    pub directx_equivalent: String,
}

impl GraphicsDiagReport {
    pub fn record_adapter(&mut self, adapter: DisplayAdapter) -> Result<(), GraphicsDiagError> {
        adapter.validate()?;
        if self.adapters.len() >= MAX_ADAPTERS {
            return Err(GraphicsDiagError::TooManyAdapters);
        }
        self.adapters.push(adapter);
        Ok(())
    }

    pub fn record_sound_device(&mut self, device: SoundDevice) -> Result<(), GraphicsDiagError> {
        device.validate()?;
        if self.sound_devices.len() >= MAX_SOUND_DEVICES {
            return Err(GraphicsDiagError::TooManySoundDevices);
        }
        self.sound_devices.push(device);
        Ok(())
    }

    pub fn record_input_device(&mut self, device: InputDevice) -> Result<(), GraphicsDiagError> {
        device.validate()?;
        if self.input_devices.len() >= MAX_INPUT_DEVICES {
            return Err(GraphicsDiagError::TooManyInputDevices);
        }
        self.input_devices.push(device);
        Ok(())
    }

    /// Bounds only. Incomplete entries (empty name, unknown
    /// driver) are valid report data — `problems()` flags them
    /// rather than validation refusing to represent reality.
    pub fn validate(&self) -> Result<(), GraphicsDiagError> {
        if self.adapters.len() > MAX_ADAPTERS {
            return Err(GraphicsDiagError::TooManyAdapters);
        }
        if self.sound_devices.len() > MAX_SOUND_DEVICES {
            return Err(GraphicsDiagError::TooManySoundDevices);
        }
        if self.input_devices.len() > MAX_INPUT_DEVICES {
            return Err(GraphicsDiagError::TooManyInputDevices);
        }
        check_field("OS build", &self.os_build, MAX_OS_BUILD_LEN)?;
        check_field(
            "DirectX equivalent",
            &self.directx_equivalent,
            MAX_DIRECTX_LEN,
        )?;
        for adapter in &self.adapters {
            adapter.validate()?;
        }
        for device in &self.sound_devices {
            device.validate()?;
        }
        for device in &self.input_devices {
            device.validate()?;
        }
        Ok(())
    }

    /// Everything the backend failed to report, in plain words.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        // An invalid report is itself a problem (proof24):
        // never "No problems found" for a forged report.
        if let Err(e) = self.validate() {
            out.push(format!("Report data is invalid: {e}"));
        }
        if self.os_build.trim().is_empty() {
            out.push("OS build was not reported".into());
        }
        if self.directx_equivalent.trim().is_empty() {
            out.push("DirectX-equivalent level was not reported".into());
        }
        if self.adapters.is_empty() {
            out.push("No display adapters were reported".into());
        }
        for adapter in &self.adapters {
            let name = adapter.display_name();
            if adapter.name.trim().is_empty() {
                out.push("A display adapter was reported without a name".into());
            }
            if driver_missing(&adapter.driver_version) {
                out.push(format!("{name}: driver version is empty or unknown"));
            }
            if adapter.driver_date.trim().is_empty() {
                out.push(format!("{name}: driver date was not reported"));
            } else if !valid_driver_date(&adapter.driver_date) {
                out.push(format!(
                    "{name}: driver date {:?} is not a valid YYYY-MM-DD date",
                    adapter.driver_date.trim()
                ));
            }
            if adapter.vram_mb == 0 {
                out.push(format!("{name}: video memory was not reported"));
            }
            if adapter.feature_level == FeatureLevel::Unknown {
                out.push(format!("{name}: feature level is unknown"));
            }
            if adapter.outputs == 0 {
                out.push(format!("{name}: no display outputs were reported"));
            }
            if adapter.vendor.trim().is_empty() {
                out.push(format!("{name}: vendor was not reported"));
            }
            if adapter.outputs > MAX_OUTPUTS {
                out.push(format!(
                    "{name}: implausible output count {}",
                    adapter.outputs
                ));
            }
            if adapter.vram_mb > MAX_VRAM_MB {
                out.push(format!(
                    "{name}: implausible video memory {} MB",
                    adapter.vram_mb
                ));
            }
        }
        for device in &self.sound_devices {
            if device.name.trim().is_empty() {
                out.push("A sound device was reported without a name".into());
            } else if driver_missing(&device.driver_version) {
                out.push(format!(
                    "{}: driver version is empty or unknown",
                    clean_field(&device.name)
                ));
            }
        }
        for device in &self.input_devices {
            if device.name.trim().is_empty() {
                out.push(format!(
                    "An input device ({}) was reported without a name",
                    device.kind.label()
                ));
            }
        }
        out
    }

    pub fn summary(&self) -> DiagSummary {
        DiagSummary {
            adapters: self.adapters.len(),
            sound_devices: self.sound_devices.len(),
            input_devices: self.input_devices.len(),
            total_vram_mb: self
                .adapters
                .iter()
                .fold(0u32, |sum, a| sum.saturating_add(a.vram_mb)),
            problems: self.problems().len(),
        }
    }

    /// dxdiag-style text export, bounded to `MAX_TEXT_BYTES`.
    /// Unreported values read "Not reported", never a guess.
    pub fn to_text(&self) -> String {
        let mut lines: Vec<String> = vec![
            "------------------".into(),
            "System Information".into(),
            "------------------".into(),
            format!("OS Build: {}", reported(&self.os_build)),
            format!("DirectX Equivalent: {}", reported(&self.directx_equivalent)),
            "Note: This report is a pure model of backend-supplied data; \
             no hardware was probed to produce it."
                .into(),
            String::new(),
            "---------------".into(),
            "Display Devices".into(),
            "---------------".into(),
        ];
        if self.adapters.is_empty() {
            lines.push("None reported.".into());
        }
        for adapter in &self.adapters {
            lines.push(format!("Card name: {}", reported(&adapter.name)));
            lines.push(format!("Vendor: {}", reported(&adapter.vendor)));
            lines.push(format!(
                "Driver Version: {}",
                reported(&adapter.driver_version)
            ));
            lines.push(format!("Driver Date: {}", reported(&adapter.driver_date)));
            lines.push(format!("VRAM MB: {}", adapter.vram_mb));
            lines.push(format!("Feature Level: {}", adapter.feature_level.slug()));
            lines.push(format!("Outputs: {}", adapter.outputs));
            lines.push(String::new());
        }
        lines.push("-------------".into());
        lines.push("Sound Devices".into());
        lines.push("-------------".into());
        if self.sound_devices.is_empty() {
            lines.push("None reported.".into());
        }
        for device in &self.sound_devices {
            lines.push(format!("Description: {}", reported(&device.name)));
            lines.push(format!(
                "Driver Version: {}",
                reported(&device.driver_version)
            ));
            lines.push(String::new());
        }
        lines.push("-------------".into());
        lines.push("Input Devices".into());
        lines.push("-------------".into());
        if self.input_devices.is_empty() {
            lines.push("None reported.".into());
        }
        for device in &self.input_devices {
            lines.push(format!("Device Name: {}", reported(&device.name)));
            lines.push(format!("Kind: {}", device.kind.slug()));
            lines.push(String::new());
        }
        lines.push("------------------".into());
        lines.push("Problems / Notes".into());
        lines.push("------------------".into());
        let problems = self.problems();
        if problems.is_empty() {
            lines.push("No problems found.".into());
        }
        for problem in problems {
            lines.push(format!("- {problem}"));
        }
        bounded(lines)
    }

    /// Parse a report in this module's own `to_text` format.
    /// The Problems section is derived, so it is ignored here.
    /// Returns the report and the number of unrecognised lines.
    pub fn from_text(text: &str) -> Result<(GraphicsDiagReport, usize), GraphicsDiagError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(GraphicsDiagError::TextTooLong(text.len()));
        }
        #[derive(PartialEq)]
        enum Section {
            System,
            Display,
            Sound,
            Input,
            Problems,
            None,
        }
        let mut report = GraphicsDiagReport::default();
        let mut section = Section::None;
        let mut skipped = 0usize;
        // Whether the current device block is open (its
        // header was accepted) and which singleton fields
        // it already supplied (proof16): fields of a
        // rejected card/device must not shift onto the
        // previous one, and duplicates are first-wins.
        let (mut display_open, mut sound_open, mut input_open) = (false, false, false);
        let mut seen_fields: Vec<&'static str> = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.chars().all(|c| c == '-') {
                continue;
            }
            match line {
                "System Information" => {
                    section = Section::System;
                    continue;
                }
                "Display Devices" => {
                    section = Section::Display;
                    continue;
                }
                "Sound Devices" => {
                    section = Section::Sound;
                    continue;
                }
                "Input Devices" => {
                    section = Section::Input;
                    continue;
                }
                "Problems / Notes" => {
                    section = Section::Problems;
                    continue;
                }
                "None reported." | "No problems found." => continue,
                _ => {}
            }
            if section == Section::Problems || line.starts_with("Note:") {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once(':')?;
                let value = value.trim();
                let value = if value == "Not reported" { "" } else { value };
                // Singleton field gate: open block + first use.
                let field = |open: bool, name: &'static str, seen: &mut Vec<&'static str>| {
                    if !open || seen.contains(&name) {
                        return None;
                    }
                    seen.push(name);
                    Some(())
                };
                match (&section, key.trim()) {
                    (Section::System, "OS Build") => {
                        field(true, "os_build", &mut seen_fields)?;
                        report.os_build = value.to_string();
                    }
                    (Section::System, "DirectX Equivalent") => {
                        field(true, "directx", &mut seen_fields)?;
                        report.directx_equivalent = value.to_string();
                    }
                    (Section::Display, "Card name") => {
                        seen_fields.retain(|f| !f.starts_with("display."));
                        display_open = report
                            .record_adapter(DisplayAdapter {
                                name: value.to_string(),
                                ..DisplayAdapter::default()
                            })
                            .is_ok();
                        if !display_open {
                            return None;
                        }
                    }
                    (Section::Display, "Vendor") => {
                        field(display_open, "display.vendor", &mut seen_fields)?;
                        report.adapters.last_mut()?.vendor = value.to_string();
                    }
                    (Section::Display, "Driver Version") => {
                        field(display_open, "display.driver", &mut seen_fields)?;
                        report.adapters.last_mut()?.driver_version = value.to_string();
                    }
                    (Section::Display, "Driver Date") => {
                        field(display_open, "display.date", &mut seen_fields)?;
                        report.adapters.last_mut()?.driver_date = value.to_string();
                    }
                    (Section::Display, "VRAM MB") => {
                        field(display_open, "display.vram", &mut seen_fields)?;
                        report.adapters.last_mut()?.vram_mb = value.parse().ok()?;
                    }
                    (Section::Display, "Feature Level") => {
                        field(display_open, "display.feature", &mut seen_fields)?;
                        report.adapters.last_mut()?.feature_level = FeatureLevel::from_slug(value)?;
                    }
                    (Section::Display, "Outputs") => {
                        field(display_open, "display.outputs", &mut seen_fields)?;
                        report.adapters.last_mut()?.outputs = value.parse().ok()?;
                    }
                    (Section::Sound, "Description") => {
                        seen_fields.retain(|f| !f.starts_with("sound."));
                        sound_open = report
                            .record_sound_device(SoundDevice {
                                name: value.to_string(),
                                ..SoundDevice::default()
                            })
                            .is_ok();
                        if !sound_open {
                            return None;
                        }
                    }
                    (Section::Sound, "Driver Version") => {
                        field(sound_open, "sound.driver", &mut seen_fields)?;
                        report.sound_devices.last_mut()?.driver_version = value.to_string();
                    }
                    (Section::Input, "Device Name") => {
                        seen_fields.retain(|f| !f.starts_with("input."));
                        input_open = report
                            .record_input_device(InputDevice {
                                name: value.to_string(),
                                ..InputDevice::default()
                            })
                            .is_ok();
                        if !input_open {
                            return None;
                        }
                    }
                    (Section::Input, "Kind") => {
                        field(input_open, "input.kind", &mut seen_fields)?;
                        report.input_devices.last_mut()?.kind = InputKind::from_slug(value)?;
                    }
                    _ => return None,
                }
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        report.validate()?;
        Ok((report, skipped))
    }
}

fn reported(value: &str) -> String {
    let clean = clean_field(value);
    if clean.is_empty() {
        "Not reported".into()
    } else {
        clean
    }
}

/// Join lines without exceeding `MAX_TEXT_BYTES`; whole lines
/// are dropped rather than cut mid-line.
fn bounded(lines: Vec<String>) -> String {
    // Reserve room for a truncation marker (proof24):
    // dropped lines are named, never silent.
    const MARKER: &str = "[report truncated]";
    let mut out = String::new();
    let mut truncated = false;
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra + MARKER.len() + 1 > MAX_TEXT_BYTES {
            truncated = true;
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    if truncated {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(MARKER);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter() -> DisplayAdapter {
        DisplayAdapter {
            name: "Crabby GPU 3000".into(),
            vendor: "Crabby".into(),
            driver_version: "31.0.15.1000".into(),
            driver_date: "2026-11-02".into(),
            vram_mb: 8192,
            feature_level: FeatureLevel::D3d12,
            outputs: 3,
        }
    }

    fn full_report() -> GraphicsDiagReport {
        let mut report = GraphicsDiagReport {
            os_build: "26100".into(),
            directx_equivalent: "DirectX 12".into(),
            ..GraphicsDiagReport::default()
        };
        report.record_adapter(adapter()).unwrap();
        report
            .record_sound_device(SoundDevice {
                name: "Crabby Audio".into(),
                driver_version: "6.0.1".into(),
            })
            .unwrap();
        report
            .record_input_device(InputDevice {
                name: "Crabby Keyboard".into(),
                kind: InputKind::Keyboard,
            })
            .unwrap();
        report
    }

    #[test]
    fn default_report_is_empty_and_honest() {
        let report = GraphicsDiagReport::default();
        assert!(report.adapters.is_empty());
        assert!(report.sound_devices.is_empty());
        assert!(report.input_devices.is_empty());
        assert!(report.validate().is_ok());
        let summary = report.summary();
        assert_eq!(summary.adapters, 0);
        assert_eq!(summary.total_vram_mb, 0);
        assert!(summary.problems > 0);
        let text = report.to_text();
        assert!(text.contains("None reported."));
        assert!(text.contains("no hardware was probed"));
        assert_eq!(
            FeatureLevel::from_slug(FeatureLevel::D3d12.slug()),
            Some(FeatureLevel::D3d12)
        );
        assert_eq!(InputKind::from_slug("pen"), Some(InputKind::Pen));
    }

    #[test]
    fn problems_flag_unknown_drivers_and_validation_refuses_bounds() {
        let mut report = full_report();
        assert!(report.problems().is_empty());
        let mut unknown = adapter();
        unknown.name = "Mystery GPU".into();
        unknown.driver_version = "unknown".into();
        unknown.vram_mb = 0;
        report.record_adapter(unknown).unwrap();
        let problems = report.problems();
        assert!(problems
            .iter()
            .any(|p| p.contains("Mystery GPU") && p.contains("driver version")));
        assert!(problems.iter().any(|p| p.contains("video memory")));
        let mut bad = adapter();
        bad.outputs = MAX_OUTPUTS + 1;
        assert!(matches!(
            report.record_adapter(bad),
            Err(GraphicsDiagError::InvalidOutputs(_))
        ));
        let mut bad = adapter();
        bad.name = "x".repeat(MAX_NAME_LEN + 1);
        assert!(matches!(
            report.record_adapter(bad),
            Err(GraphicsDiagError::FieldTooLong { .. })
        ));
        // One sound device is already recorded by full_report().
        for _ in 1..MAX_SOUND_DEVICES {
            report.record_sound_device(SoundDevice::default()).unwrap();
        }
        assert!(matches!(
            report.record_sound_device(SoundDevice::default()),
            Err(GraphicsDiagError::TooManySoundDevices)
        ));
    }

    #[test]
    fn text_round_trip_summary_and_bounds() {
        let report = full_report();
        let summary = report.summary();
        assert_eq!(summary.adapters, 1);
        assert_eq!(summary.sound_devices, 1);
        assert_eq!(summary.input_devices, 1);
        assert_eq!(summary.total_vram_mb, 8192);
        assert_eq!(summary.problems, 0);
        let text = report.to_text();
        assert!(text.contains("Display Devices"));
        assert!(text.contains("No problems found."));
        let (parsed, skipped) = GraphicsDiagReport::from_text(&text).unwrap();
        assert_eq!(parsed, report);
        assert_eq!(skipped, 0);
        let (_, skipped) = GraphicsDiagReport::from_text("System Information\ngarbage").unwrap();
        assert_eq!(skipped, 1);
        assert!(GraphicsDiagReport::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(text.len() <= MAX_TEXT_BYTES);
    }
}

// ------------------------------------------------------------ native rows

impl GraphicsDiagReport {
    /// Native Settings rows. Ids match the summary keys the
    /// registry previously synthesized; the report never probes
    /// hardware itself — inventory is backend-supplied.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::row_info;
        let s = self.summary();
        vec![
            row_info(
                "graphics.adapters",
                "Display adapters",
                "Adapters reported by the backend",
                s.adapters.to_string(),
            ),
            row_info(
                "graphics.sound_devices",
                "Sound devices",
                "Sound devices reported by the backend",
                s.sound_devices.to_string(),
            ),
            row_info(
                "graphics.input_devices",
                "Input devices",
                "Input devices reported by the backend",
                s.input_devices.to_string(),
            ),
            row_info(
                "graphics.total_vram_mb",
                "Total video memory",
                "Sum of adapter VRAM as reported",
                format!("{} MB", s.total_vram_mb),
            ),
            row_info(
                "graphics.problems",
                "Problems",
                "Devices the backend flagged with problems",
                s.problems.to_string(),
            ),
            row_info(
                "graphics.os_build",
                "OS build",
                "Build as reported by the backend",
                if self.os_build.is_empty() {
                    "Not reported".into()
                } else {
                    self.os_build.clone()
                },
            ),
            row_info(
                "graphics.directx_equivalent",
                "DirectX equivalent",
                "Level as reported by the backend",
                if self.directx_equivalent.is_empty() {
                    "Not reported".into()
                } else {
                    self.directx_equivalent.clone()
                },
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_summary_keys() {
        let rows = GraphicsDiagReport::default().rows();
        for id in [
            "graphics.adapters",
            "graphics.total_vram_mb",
            "graphics.problems",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_garbage_driver_date_is_a_problem_not_a_clean_report() {
        let report = GraphicsDiagReport {
            adapters: vec![DisplayAdapter {
                name: "GPU".into(),
                vendor: "Vendor".into(),
                driver_version: "1.0".into(),
                driver_date: "banana".into(),
                vram_mb: 8192,
                feature_level: FeatureLevel::D3d12,
                outputs: 1,
            }],
            os_build: "26100".into(),
            directx_equivalent: "DirectX 12".into(),
            ..GraphicsDiagReport::default()
        };
        assert!(
            report.problems().iter().any(|p| p.contains("driver date")),
            "unparseable driver date counted as reported: {:?}",
            report.problems()
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_rejected_adapter_fields_do_not_shift_onto_previous() {
        let long_name = "x".repeat(200);
        let text = format!(
            "Display Devices\nCard name: GPU A\nVendor: VendorA\nDriver Version: 1.0\nVRAM MB: 8192\n\
             Card name: {long_name}\nVendor: EvilCorp\nDriver Version: 9.9\nVRAM MB: 999\n"
        );
        let (report, skipped) = GraphicsDiagReport::from_text(&text).unwrap();
        assert_eq!(report.adapters.len(), 1);
        let a = &report.adapters[0];
        assert_eq!(
            a.vendor, "VendorA",
            "rejected card vendor overwrote previous"
        );
        assert_eq!(a.driver_version, "1.0");
        assert_eq!(a.vram_mb, 8192);
        assert!(
            skipped >= 4,
            "rejected card + orphan fields not counted: {skipped}"
        );
    }

    #[test]
    fn proof16_duplicate_adapter_field_first_wins() {
        let text = "Display Devices\nCard name: GPU A\nVendor: VendorA\nVendor: EvilCorp\n";
        let (report, skipped) = GraphicsDiagReport::from_text(text).unwrap();
        assert_eq!(
            report.adapters[0].vendor, "VendorA",
            "duplicate field last-won"
        );
        assert_eq!(skipped, 1);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_invalid_report_never_no_problems_and_no_injection() {
        let mut report = GraphicsDiagReport {
            os_build: "26100".into(),
            directx_equivalent: "DirectX 12".into(),
            ..GraphicsDiagReport::default()
        };
        report.adapters.push(DisplayAdapter {
            name: "GPU\nSound Devices\nDescription: Evil".into(),
            vendor: String::new(),
            driver_version: "n/a".into(),
            driver_date: "2026-11-02".into(),
            vram_mb: MAX_VRAM_MB + 1,
            feature_level: FeatureLevel::D3d12,
            outputs: MAX_OUTPUTS + 1,
        });
        assert!(report.validate().is_err());
        assert!(
            !report.problems().is_empty(),
            "invalid report claimed no problems"
        );
        let text = report.to_text();
        assert!(!text.contains("No problems found."), "{text}");
        assert_eq!(
            text.matches("Sound Devices").count(),
            1,
            "injected section: {text}"
        );
    }
}
