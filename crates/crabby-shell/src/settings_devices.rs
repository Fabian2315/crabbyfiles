//! Crabby Settings: Bluetooth & Devices (Batch B).
//!
//! Self-contained pure-`std` model: no new dependencies, no edits to
//! shared files. The parent integrates it with one line in `lib.rs`
//! (`pub mod settings_devices;`) when ready; until then it compiles
//! and tests standalone (`rustc --edition=2021 --test`).
//!
//! Honesty rules, same as `settings.rs`:
//! - Rows backed by a real Linux sysfs readout say so and name the
//!   source (`/sys/class/bluetooth`, `/sys/bus/usb/devices`,
//!   `/sys/class/video4linux`, `/sys/class/input`, rfkill,
//!   power_supply). [`read_snapshot_from`] takes the sysfs root so
//!   tests run against a fixture tree.
//! - Preferences only persist to config until a backend applies
//!   them; their rows/outcomes say "stored".
//! - Pairing, connecting, printer discovery, scanning, camera
//!   probe, pen enumeration and USB eject return an [`Effect`]
//!   that [`execute_effect`] runs through allowlisted
//!   unprivileged tools (bluetoothctl / lpinfo / lpadmin / lp /
//!   scanimage / v4l2-ctl / libinput / udisksctl) with parsed,
//!   honest outcomes: discovery/probe results are labelled as
//!   such, a missing tool is `Unavailable`, and bluetoothctl's
//!   exit-0 failures are caught from its output. The model
//!   itself never fakes success: a pair request does not mark a
//!   device paired until the executor confirms it.
//! - Agent-initiated actions go through [`Policy`] permissions;
//!   sensitive ones (pair/forget, printer management, camera,
//!   eject) additionally need explicit user confirmation. Every
//!   attempt, allowed or denied, lands in the bounded [`AuditLog`].

use std::path::{Path, PathBuf};

// ------------------------------------------------------------------
// Sections, device kinds, support level
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Bluetooth,
    Usb,
    PrintersScanners,
    Cameras,
    Pens,
    Autoplay,
    Defaults,
}

impl Section {
    pub const ALL: [Section; 7] = [
        Section::Bluetooth,
        Section::Usb,
        Section::PrintersScanners,
        Section::Cameras,
        Section::Pens,
        Section::Autoplay,
        Section::Defaults,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::Bluetooth => "Bluetooth",
            Section::Usb => "USB",
            Section::PrintersScanners => "Printers & scanners",
            Section::Cameras => "Cameras",
            Section::Pens => "Pen & touch",
            Section::Autoplay => "AutoPlay",
            Section::Defaults => "Device defaults",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Section::Bluetooth => "bluetooth",
            Section::Usb => "usb",
            Section::PrintersScanners => "printers-scanners",
            Section::Cameras => "cameras",
            Section::Pens => "pens",
            Section::Autoplay => "autoplay",
            Section::Defaults => "defaults",
        }
    }
    pub fn from_id(id: &str) -> Option<Section> {
        Section::ALL.iter().copied().find(|s| s.id() == id.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    BluetoothAdapter,
    Bluetooth,
    Usb,
    Printer,
    Scanner,
    Camera,
    Pen,
    Storage,
    Battery,
    Unknown,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::BluetoothAdapter => "Bluetooth adapter",
            DeviceKind::Bluetooth => "Bluetooth device",
            DeviceKind::Usb => "USB device",
            DeviceKind::Printer => "Printer",
            DeviceKind::Scanner => "Scanner",
            DeviceKind::Camera => "Camera",
            DeviceKind::Pen => "Pen / tablet",
            DeviceKind::Storage => "Removable storage",
            DeviceKind::Battery => "Battery",
            DeviceKind::Unknown => "Device",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            DeviceKind::BluetoothAdapter => "bluetooth-adapter",
            DeviceKind::Bluetooth => "bluetooth",
            DeviceKind::Usb => "usb",
            DeviceKind::Printer => "printer",
            DeviceKind::Scanner => "scanner",
            DeviceKind::Camera => "camera",
            DeviceKind::Pen => "pen",
            DeviceKind::Storage => "storage",
            DeviceKind::Battery => "battery",
            DeviceKind::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    Available,
    Connected,
    Paired,
    Disconnected,
    Offline,
    Unknown,
}

impl DeviceStatus {
    pub fn label(self) -> &'static str {
        match self {
            DeviceStatus::Available => "Available",
            DeviceStatus::Connected => "Connected",
            DeviceStatus::Paired => "Paired",
            DeviceStatus::Disconnected => "Disconnected",
            DeviceStatus::Offline => "Offline",
            DeviceStatus::Unknown => "Unknown",
        }
    }
}

/// How real a row/action is. Rendered in descriptions so the UI
/// never implies a backend exists when it does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// Read from the live system (sysfs) just now.
    LiveReadOnly,
    /// Persisted to config; nothing applies it yet.
    StoredPreference,
    /// Runs through the allowlisted device backend executor
    /// (BlueZ/CUPS/SANE/V4L2/udisks) on confirm.
    BackendRequired,
    /// Not available on this system at all.
    Unsupported,
}

impl Support {
    pub fn label(self) -> &'static str {
        match self {
            Support::LiveReadOnly => "live, read-only",
            Support::StoredPreference => "stored preference",
            Support::BackendRequired => "backend executor",
            Support::Unsupported => "not supported here",
        }
    }
}

/// One device as shown in a list, whatever bus it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    /// Stable id: sysfs node name, USB bus path, or Bluetooth MAC.
    pub id: String,
    pub name: String,
    pub kind: DeviceKind,
    pub status: DeviceStatus,
    pub detail: String,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub battery_pct: Option<u8>,
    /// Where this row came from, e.g. "/sys/bus/usb/devices".
    pub source: String,
}

impl Device {
    pub fn summary(&self) -> String {
        let mut s = format!("{} ({})", self.name, self.status.label());
        if let (Some(v), Some(p)) = (self.vendor_id, self.product_id) {
            s.push_str(&format!(" [{v:04x}:{p:04x}]"));
        }
        if let Some(b) = self.battery_pct {
            s.push_str(&format!(" battery {b}%"));
        }
        s
    }
}

// ------------------------------------------------------------------
// Bluetooth pairing list
// ------------------------------------------------------------------

/// Normalize a Bluetooth MAC (`aa:bb:..`, `aa-bb-..`, or bare hex)
/// to uppercase colon form. `None` for anything malformed.
pub fn normalize_mac_address(raw: &str) -> Option<String> {
    let hex: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .collect();
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let up = hex.to_ascii_uppercase();
    Some(
        (0..6)
            .map(|i| &up[i * 2..i * 2 + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BluetoothKind {
    Audio,
    Input,
    Phone,
    Computer,
    Wearable,
    Unknown,
}

impl BluetoothKind {
    pub fn label(self) -> &'static str {
        match self {
            BluetoothKind::Audio => "Audio",
            BluetoothKind::Input => "Input",
            BluetoothKind::Phone => "Phone",
            BluetoothKind::Computer => "Computer",
            BluetoothKind::Wearable => "Wearable",
            BluetoothKind::Unknown => "Bluetooth device",
        }
    }
}

/// Classify from a BlueZ `Icon` name (`audio-headphones`,
/// `input-mouse`, ...) or, failing that, the device name.
pub fn classify_bluetooth(icon_or_name: &str) -> BluetoothKind {
    let s = icon_or_name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| s.contains(w));
    if has(&[
        "audio",
        "headphone",
        "headset",
        "speaker",
        "earbud",
        "airpod",
    ]) {
        BluetoothKind::Audio
    } else if has(&["input", "mouse", "keyboard", "gamepad", "controller", "pen"]) {
        BluetoothKind::Input
    } else if has(&["phone", "iphone", "android", "pixel", "galaxy"]) {
        BluetoothKind::Phone
    } else if has(&["computer", "laptop", "desktop"]) {
        BluetoothKind::Computer
    } else if has(&["watch", "wearable", "band", "fitbit"]) {
        BluetoothKind::Wearable
    } else {
        BluetoothKind::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingState {
    Discovered,
    Pairing,
    Paired,
    Connected,
    Failed,
}

impl PairingState {
    pub fn label(self) -> &'static str {
        match self {
            PairingState::Discovered => "Available to pair",
            PairingState::Pairing => "Pairing…",
            PairingState::Paired => "Paired",
            PairingState::Connected => "Connected",
            PairingState::Failed => "Pairing failed",
        }
    }
    /// Sort rank: connected first, then paired, then the rest.
    fn rank(self) -> u8 {
        match self {
            PairingState::Connected => 0,
            PairingState::Paired => 1,
            PairingState::Pairing => 2,
            PairingState::Discovered => 3,
            PairingState::Failed => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BluetoothDevice {
    pub address: String,
    pub name: String,
    pub kind: BluetoothKind,
    pub state: PairingState,
    pub rssi_dbm: Option<i16>,
    pub battery_pct: Option<u8>,
    pub trusted: bool,
    pub last_seen_unix: i64,
    pub failure: Option<String>,
}

impl BluetoothDevice {
    pub fn is_paired(&self) -> bool {
        matches!(self.state, PairingState::Paired | PairingState::Connected)
    }
    pub fn to_device(&self) -> Device {
        Device {
            id: self.address.clone(),
            name: self.name.clone(),
            kind: DeviceKind::Bluetooth,
            status: match self.state {
                PairingState::Connected => DeviceStatus::Connected,
                PairingState::Paired => DeviceStatus::Paired,
                PairingState::Failed => DeviceStatus::Offline,
                _ => DeviceStatus::Available,
            },
            detail: format!(
                "{} · {}{}",
                self.kind.label(),
                self.state.label(),
                self.rssi_dbm
                    .map(|r| format!(" · {r} dBm"))
                    .unwrap_or_default()
            ),
            vendor_id: None,
            product_id: None,
            battery_pct: self.battery_pct,
            source: "BlueZ pairing list (model)".into(),
        }
    }
}

/// State changes reported by the (future) BlueZ backend. The UI /
/// agent only ever *requests* actions; only these events move a
/// device between pairing states.
#[derive(Clone, Debug, PartialEq)]
pub enum BackendEvent {
    PairingStarted,
    Paired { trusted: bool },
    Connected,
    Disconnected,
    Failed { reason: String },
    Forgotten,
    Battery { pct: u8 },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PairingList {
    devices: Vec<BluetoothDevice>,
}

impl PairingList {
    pub fn devices(&self) -> &[BluetoothDevice] {
        &self.devices
    }
    pub fn get(&self, address: &str) -> Option<&BluetoothDevice> {
        let addr = normalize_mac_address(address)?;
        self.devices.iter().find(|d| d.address == addr)
    }
    pub fn paired(&self) -> Vec<&BluetoothDevice> {
        self.sorted()
            .into_iter()
            .filter(|d| d.is_paired())
            .collect()
    }
    pub fn discovered(&self) -> Vec<&BluetoothDevice> {
        self.sorted()
            .into_iter()
            .filter(|d| !d.is_paired())
            .collect()
    }

    /// Record a scan result. Re-seeing a known address updates
    /// name/signal/last-seen in place (never duplicates, never
    /// downgrades a paired device back to Discovered).
    pub fn upsert_discovered(
        &mut self,
        address: &str,
        name: &str,
        icon_or_kind_hint: &str,
        rssi_dbm: Option<i16>,
        now_unix: i64,
    ) -> Result<(), String> {
        let addr = normalize_mac_address(address)
            .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
        let rssi = rssi_dbm.map(|r| r.clamp(-127, 0));
        let name = {
            let n = name.trim();
            if n.is_empty() {
                addr.clone()
            } else {
                n.chars().take(64).collect()
            }
        };
        if let Some(d) = self.devices.iter_mut().find(|d| d.address == addr) {
            d.name = name;
            d.rssi_dbm = rssi.or(d.rssi_dbm);
            d.last_seen_unix = now_unix;
            if d.state == PairingState::Failed {
                d.state = PairingState::Discovered;
                d.failure = None;
            }
            return Ok(());
        }
        self.devices.push(BluetoothDevice {
            address: addr,
            kind: classify_bluetooth(if icon_or_kind_hint.is_empty() {
                &name
            } else {
                icon_or_kind_hint
            }),
            name,
            state: PairingState::Discovered,
            rssi_dbm: rssi,
            battery_pct: None,
            trusted: false,
            last_seen_unix: now_unix,
            failure: None,
        });
        Ok(())
    }

    /// Apply a backend-reported transition, validating it against
    /// the current state (e.g. cannot connect before pairing).
    pub fn apply_backend_event(
        &mut self,
        address: &str,
        event: BackendEvent,
    ) -> Result<(), String> {
        let addr = normalize_mac_address(address)
            .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
        let idx = self
            .devices
            .iter()
            .position(|d| d.address == addr)
            .ok_or_else(|| format!("unknown Bluetooth device {addr}"))?;
        match event {
            BackendEvent::Forgotten => {
                self.devices.remove(idx);
                Ok(())
            }
            BackendEvent::Battery { pct } => {
                self.devices[idx].battery_pct = Some(pct.min(100));
                Ok(())
            }
            BackendEvent::PairingStarted => {
                let d = &mut self.devices[idx];
                match d.state {
                    PairingState::Discovered | PairingState::Failed => {
                        d.state = PairingState::Pairing;
                        d.failure = None;
                        Ok(())
                    }
                    s => Err(format!("cannot start pairing from {}", s.label())),
                }
            }
            BackendEvent::Paired { trusted } => {
                let d = &mut self.devices[idx];
                match d.state {
                    PairingState::Pairing | PairingState::Discovered => {
                        d.state = PairingState::Paired;
                        d.trusted = trusted;
                        d.failure = None;
                        Ok(())
                    }
                    s => Err(format!("cannot mark paired from {}", s.label())),
                }
            }
            BackendEvent::Connected => {
                let d = &mut self.devices[idx];
                if d.is_paired() || d.state == PairingState::Pairing {
                    d.state = PairingState::Connected;
                    d.failure = None;
                    Ok(())
                } else {
                    Err("cannot connect before pairing".into())
                }
            }
            BackendEvent::Disconnected => {
                let d = &mut self.devices[idx];
                if d.state == PairingState::Connected {
                    d.state = PairingState::Paired;
                    Ok(())
                } else {
                    Err(format!("cannot disconnect from {}", d.state.label()))
                }
            }
            BackendEvent::Failed { reason } => {
                let d = &mut self.devices[idx];
                d.state = PairingState::Failed;
                d.failure = Some(reason.chars().take(120).collect());
                Ok(())
            }
        }
    }

    /// Connected → paired → pairing → discovered → failed; within a
    /// group, stronger signal first, then name.
    pub fn sorted(&self) -> Vec<&BluetoothDevice> {
        let mut v: Vec<&BluetoothDevice> = self.devices.iter().collect();
        v.sort_by(|a, b| {
            a.state
                .rank()
                .cmp(&b.state.rank())
                .then(b.rssi_dbm.unwrap_or(-127).cmp(&a.rssi_dbm.unwrap_or(-127)))
                .then(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                )
        });
        v
    }

    pub fn search(&self, query: &str) -> Vec<&BluetoothDevice> {
        let q = query.trim().to_ascii_lowercase();
        self.sorted()
            .into_iter()
            .filter(|d| {
                q.is_empty()
                    || d.name.to_ascii_lowercase().contains(&q)
                    || d.address.to_ascii_lowercase().contains(&q)
                    || d.kind.label().to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Drop stale *unpaired* discoveries; paired devices are kept
    /// however old. Returns how many were pruned.
    pub fn prune_stale(&mut self, now_unix: i64, max_age_secs: i64) -> usize {
        let before = self.devices.len();
        self.devices
            .retain(|d| d.is_paired() || now_unix - d.last_seen_unix <= max_age_secs);
        before - self.devices.len()
    }
}

// ------------------------------------------------------------------
// AutoPlay + config
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoplayMedia {
    RemovableDrive,
    CameraCard,
    AudioCd,
    VideoDvd,
    Phone,
}

impl AutoplayMedia {
    pub const ALL: [AutoplayMedia; 5] = [
        AutoplayMedia::RemovableDrive,
        AutoplayMedia::CameraCard,
        AutoplayMedia::AudioCd,
        AutoplayMedia::VideoDvd,
        AutoplayMedia::Phone,
    ];
    pub fn id(self) -> &'static str {
        match self {
            AutoplayMedia::RemovableDrive => "removable_drive",
            AutoplayMedia::CameraCard => "camera_card",
            AutoplayMedia::AudioCd => "audio_cd",
            AutoplayMedia::VideoDvd => "video_dvd",
            AutoplayMedia::Phone => "phone",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AutoplayMedia::RemovableDrive => "Removable drive",
            AutoplayMedia::CameraCard => "Memory card",
            AutoplayMedia::AudioCd => "Audio CD",
            AutoplayMedia::VideoDvd => "Video DVD",
            AutoplayMedia::Phone => "Phone",
        }
    }
    pub fn from_id(id: &str) -> Option<AutoplayMedia> {
        AutoplayMedia::ALL.iter().copied().find(|m| m.id() == id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoplayAction {
    Ask,
    OpenFolder,
    ImportPhotos,
    PlayMedia,
    DoNothing,
}

impl AutoplayAction {
    pub const ALL: [AutoplayAction; 5] = [
        AutoplayAction::Ask,
        AutoplayAction::OpenFolder,
        AutoplayAction::ImportPhotos,
        AutoplayAction::PlayMedia,
        AutoplayAction::DoNothing,
    ];
    pub fn id(self) -> &'static str {
        match self {
            AutoplayAction::Ask => "ask",
            AutoplayAction::OpenFolder => "open_folder",
            AutoplayAction::ImportPhotos => "import_photos",
            AutoplayAction::PlayMedia => "play_media",
            AutoplayAction::DoNothing => "do_nothing",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AutoplayAction::Ask => "Ask me every time",
            AutoplayAction::OpenFolder => "Open folder",
            AutoplayAction::ImportPhotos => "Import photos",
            AutoplayAction::PlayMedia => "Play media",
            AutoplayAction::DoNothing => "Do nothing",
        }
    }
    pub fn parse(s: &str) -> Option<AutoplayAction> {
        AutoplayAction::ALL
            .iter()
            .copied()
            .find(|a| a.id() == s.trim().to_ascii_lowercase())
    }
    /// Actions that run something without asking first. Allowed,
    /// but validation warns: removable media is an attack surface.
    pub fn runs_without_asking(self) -> bool {
        matches!(
            self,
            AutoplayAction::OpenFolder | AutoplayAction::ImportPhotos | AutoplayAction::PlayMedia
        )
    }
}

/// Persisted Bluetooth & Devices preferences. Plain `key=value`
/// text (keys prefixed `devices.`) so the parent can merge it into
/// the settings file without this module depending on the TOML
/// subset parser. Every field defaults safely; [`Self::parse`] is
/// lenient (bad values fall back), [`Self::parse_checked`] reports
/// every problem instead.
#[derive(Clone, Debug, PartialEq)]
pub struct DevicesConfig {
    pub bluetooth_enabled: bool,
    pub bluetooth_discoverable: bool,
    pub bluetooth_scan_timeout_secs: u16,
    pub show_usb_notifications: bool,
    pub autoplay_enabled: bool,
    pub autoplay_removable_drive: AutoplayAction,
    pub autoplay_camera_card: AutoplayAction,
    pub autoplay_audio_cd: AutoplayAction,
    pub autoplay_video_dvd: AutoplayAction,
    pub autoplay_phone: AutoplayAction,
    /// Explicit default device ids; `None` = first available.
    pub default_printer_id: Option<String>,
    pub default_scanner_id: Option<String>,
    pub default_camera_id: Option<String>,
    pub default_pen_id: Option<String>,
    pub default_bluetooth_audio_id: Option<String>,
    /// Let the system pick the printer (CUPS default) instead of
    /// pinning one here. Stored; CUPS default is not read yet.
    pub let_system_manage_printer: bool,
    pub pen_pressure_enabled: bool,
    pub pen_left_handed: bool,
    pub camera_privacy_indicator: bool,
}

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            bluetooth_enabled: true,
            bluetooth_discoverable: false,
            bluetooth_scan_timeout_secs: 30,
            show_usb_notifications: true,
            // AutoPlay on, but everything asks first by default.
            autoplay_enabled: true,
            autoplay_removable_drive: AutoplayAction::Ask,
            autoplay_camera_card: AutoplayAction::Ask,
            autoplay_audio_cd: AutoplayAction::Ask,
            autoplay_video_dvd: AutoplayAction::Ask,
            autoplay_phone: AutoplayAction::Ask,
            default_printer_id: None,
            default_scanner_id: None,
            default_camera_id: None,
            default_pen_id: None,
            default_bluetooth_audio_id: None,
            let_system_manage_printer: true,
            pen_pressure_enabled: true,
            pen_left_handed: false,
            camera_privacy_indicator: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConfigIssue {
    pub key: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ValidationReport {
    pub errors: Vec<ConfigIssue>,
    pub warnings: Vec<ConfigIssue>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Device ids come from sysfs node names / MACs: bounded length,
/// no whitespace or control characters, conservative charset.
pub fn valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-' | b'/'))
}

impl DevicesConfig {
    pub fn autoplay_for(&self, media: AutoplayMedia) -> AutoplayAction {
        match media {
            AutoplayMedia::RemovableDrive => self.autoplay_removable_drive,
            AutoplayMedia::CameraCard => self.autoplay_camera_card,
            AutoplayMedia::AudioCd => self.autoplay_audio_cd,
            AutoplayMedia::VideoDvd => self.autoplay_video_dvd,
            AutoplayMedia::Phone => self.autoplay_phone,
        }
    }
    pub fn set_autoplay(&mut self, media: AutoplayMedia, action: AutoplayAction) {
        match media {
            AutoplayMedia::RemovableDrive => self.autoplay_removable_drive = action,
            AutoplayMedia::CameraCard => self.autoplay_camera_card = action,
            AutoplayMedia::AudioCd => self.autoplay_audio_cd = action,
            AutoplayMedia::VideoDvd => self.autoplay_video_dvd = action,
            AutoplayMedia::Phone => self.autoplay_phone = action,
        }
    }
    pub fn default_id_for(&self, kind: DeviceKind) -> Option<&str> {
        match kind {
            DeviceKind::Printer => self.default_printer_id.as_deref(),
            DeviceKind::Scanner => self.default_scanner_id.as_deref(),
            DeviceKind::Camera => self.default_camera_id.as_deref(),
            DeviceKind::Pen => self.default_pen_id.as_deref(),
            DeviceKind::Bluetooth => self.default_bluetooth_audio_id.as_deref(),
            _ => None,
        }
    }
    fn set_default_id(&mut self, kind: DeviceKind, id: Option<String>) {
        match kind {
            DeviceKind::Printer => self.default_printer_id = id,
            DeviceKind::Scanner => self.default_scanner_id = id,
            DeviceKind::Camera => self.default_camera_id = id,
            DeviceKind::Pen => self.default_pen_id = id,
            DeviceKind::Bluetooth => self.default_bluetooth_audio_id = id,
            _ => {}
        }
    }

    /// Clamp/normalize in place; called by `parse` so a hand-edited
    /// file can never put the shell in a broken state.
    pub fn sanitized(mut self) -> Self {
        self.bluetooth_scan_timeout_secs = self.bluetooth_scan_timeout_secs.clamp(10, 120);
        if !self.bluetooth_enabled {
            self.bluetooth_discoverable = false;
        }
        for slot in [
            &mut self.default_printer_id,
            &mut self.default_scanner_id,
            &mut self.default_camera_id,
            &mut self.default_pen_id,
            &mut self.default_bluetooth_audio_id,
        ] {
            if let Some(id) = slot.take() {
                let id = id.trim().to_string();
                if valid_device_id(&id) {
                    *slot = Some(id);
                }
            }
        }
        if let Some(addr) = self.default_bluetooth_audio_id.take() {
            self.default_bluetooth_audio_id = normalize_mac_address(&addr).or(Some(addr));
        }
        self
    }

    pub fn validate(&self) -> ValidationReport {
        let mut r = ValidationReport::default();
        let mut err = |key: &str, msg: &str| {
            r.errors.push(ConfigIssue {
                key: key.into(),
                message: msg.into(),
            })
        };
        let mut warn = |key: &str, msg: &str| {
            r.warnings.push(ConfigIssue {
                key: key.into(),
                message: msg.into(),
            })
        };
        if !(10..=120).contains(&self.bluetooth_scan_timeout_secs) {
            err(
                "devices.bluetooth_scan_timeout_secs",
                "must be between 10 and 120 seconds",
            );
        }
        if self.bluetooth_discoverable && !self.bluetooth_enabled {
            err(
                "devices.bluetooth_discoverable",
                "cannot be discoverable while Bluetooth is off",
            );
        }
        if self.bluetooth_discoverable {
            warn(
                "devices.bluetooth_discoverable",
                "this device is visible to nearby Bluetooth devices",
            );
        }
        for (key, id) in [
            ("devices.default_printer_id", &self.default_printer_id),
            ("devices.default_scanner_id", &self.default_scanner_id),
            ("devices.default_camera_id", &self.default_camera_id),
            ("devices.default_pen_id", &self.default_pen_id),
            (
                "devices.default_bluetooth_audio_id",
                &self.default_bluetooth_audio_id,
            ),
        ] {
            if let Some(id) = id {
                if !valid_device_id(id) {
                    err(key, "not a valid device id");
                }
            }
        }
        if let Some(addr) = &self.default_bluetooth_audio_id {
            if normalize_mac_address(addr).is_none() {
                err(
                    "devices.default_bluetooth_audio_id",
                    "must be a Bluetooth MAC address",
                );
            }
        }
        if self.autoplay_enabled {
            for media in AutoplayMedia::ALL {
                if self.autoplay_for(media).runs_without_asking() {
                    warn(
                        &format!("devices.autoplay_{}", media.id()),
                        "runs without asking when media is inserted",
                    );
                }
            }
        }
        if !self.camera_privacy_indicator {
            warn(
                "devices.camera_privacy_indicator",
                "camera use will not show an on-screen indicator",
            );
        }
        r
    }

    /// Like `validate`, plus: pinned defaults that are not in the
    /// current snapshot warn (device unplugged / renamed) rather
    /// than error, since they may come back.
    pub fn validate_with_snapshot(&self, snap: &Snapshot) -> ValidationReport {
        let mut r = self.validate();
        for kind in [
            DeviceKind::Printer,
            DeviceKind::Scanner,
            DeviceKind::Camera,
            DeviceKind::Pen,
        ] {
            if let Some(id) = self.default_id_for(kind) {
                if snap.find(kind, id).is_none() {
                    r.warnings.push(ConfigIssue {
                        key: format!("devices.default_{}_id", kind.id()),
                        message: format!("pinned default {id} is not currently present"),
                    });
                }
            }
        }
        r
    }

    /// Lenient parse: unknown keys ignored, invalid values fall
    /// back to defaults, result sanitized. Never fails.
    pub fn parse(text: &str) -> DevicesConfig {
        Self::parse_inner(text).0.sanitized()
    }

    /// Strict parse for a settings editor / `doctor` command:
    /// unknown keys and invalid values are reported, and the
    /// config must also pass `validate`.
    pub fn parse_checked(text: &str) -> Result<DevicesConfig, Vec<ConfigIssue>> {
        let (cfg, mut issues) = Self::parse_inner(text);
        issues.extend(cfg.validate().errors);
        if issues.is_empty() {
            Ok(cfg.sanitized())
        } else {
            Err(issues)
        }
    }

    fn parse_inner(text: &str) -> (DevicesConfig, Vec<ConfigIssue>) {
        let mut c = DevicesConfig::default();
        let mut issues = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                issues.push(ConfigIssue {
                    key: line.to_string(),
                    message: "expected key=value".into(),
                });
                continue;
            };
            let key = k.trim().strip_prefix("devices.").unwrap_or(k.trim());
            let v = v.trim().trim_matches('"');
            let mut bool_into = |slot: &mut bool| match v {
                "true" => *slot = true,
                "false" => *slot = false,
                _ => issues.push(ConfigIssue {
                    key: format!("devices.{key}"),
                    message: format!("expected true/false, got {v:?}"),
                }),
            };
            match key {
                "bluetooth_enabled" => bool_into(&mut c.bluetooth_enabled),
                "bluetooth_discoverable" => bool_into(&mut c.bluetooth_discoverable),
                "show_usb_notifications" => bool_into(&mut c.show_usb_notifications),
                "autoplay_enabled" => bool_into(&mut c.autoplay_enabled),
                "let_system_manage_printer" => bool_into(&mut c.let_system_manage_printer),
                "pen_pressure_enabled" => bool_into(&mut c.pen_pressure_enabled),
                "pen_left_handed" => bool_into(&mut c.pen_left_handed),
                "camera_privacy_indicator" => bool_into(&mut c.camera_privacy_indicator),
                "bluetooth_scan_timeout_secs" => match v.parse::<u16>() {
                    Ok(n) => c.bluetooth_scan_timeout_secs = n,
                    Err(_) => issues.push(ConfigIssue {
                        key: format!("devices.{key}"),
                        message: format!("expected a number, got {v:?}"),
                    }),
                },
                "default_printer_id" => c.default_printer_id = opt_id(v),
                "default_scanner_id" => c.default_scanner_id = opt_id(v),
                "default_camera_id" => c.default_camera_id = opt_id(v),
                "default_pen_id" => c.default_pen_id = opt_id(v),
                "default_bluetooth_audio_id" => c.default_bluetooth_audio_id = opt_id(v),
                _ => {
                    if let Some(media) = key
                        .strip_prefix("autoplay_")
                        .and_then(AutoplayMedia::from_id)
                    {
                        match AutoplayAction::parse(v) {
                            Some(a) => c.set_autoplay(media, a),
                            None => issues.push(ConfigIssue {
                                key: format!("devices.{key}"),
                                message: format!("unknown AutoPlay action {v:?}"),
                            }),
                        }
                    } else {
                        issues.push(ConfigIssue {
                            key: format!("devices.{key}"),
                            message: "unknown key".into(),
                        });
                    }
                }
            }
        }
        (c, issues)
    }

    pub fn to_text(&self) -> String {
        let id = |o: &Option<String>| o.clone().unwrap_or_default();
        format!(
            "# Crabby Bluetooth & Devices preferences (stored; backends apply)\n\
             devices.bluetooth_enabled={}\n\
             devices.bluetooth_discoverable={}\n\
             devices.bluetooth_scan_timeout_secs={}\n\
             devices.show_usb_notifications={}\n\
             devices.autoplay_enabled={}\n\
             devices.autoplay_removable_drive={}\n\
             devices.autoplay_camera_card={}\n\
             devices.autoplay_audio_cd={}\n\
             devices.autoplay_video_dvd={}\n\
             devices.autoplay_phone={}\n\
             devices.default_printer_id={}\n\
             devices.default_scanner_id={}\n\
             devices.default_camera_id={}\n\
             devices.default_pen_id={}\n\
             devices.default_bluetooth_audio_id={}\n\
             devices.let_system_manage_printer={}\n\
             devices.pen_pressure_enabled={}\n\
             devices.pen_left_handed={}\n\
             devices.camera_privacy_indicator={}\n",
            self.bluetooth_enabled,
            self.bluetooth_discoverable,
            self.bluetooth_scan_timeout_secs,
            self.show_usb_notifications,
            self.autoplay_enabled,
            self.autoplay_removable_drive.id(),
            self.autoplay_camera_card.id(),
            self.autoplay_audio_cd.id(),
            self.autoplay_video_dvd.id(),
            self.autoplay_phone.id(),
            id(&self.default_printer_id),
            id(&self.default_scanner_id),
            id(&self.default_camera_id),
            id(&self.default_pen_id),
            id(&self.default_bluetooth_audio_id),
            self.let_system_manage_printer,
            self.pen_pressure_enabled,
            self.pen_left_handed,
            self.camera_privacy_indicator,
        )
    }
}

fn opt_id(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty()).then(|| v.to_string())
}

// ------------------------------------------------------------------
// Linux sysfs readout (read-only)
// ------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BluetoothAdapter {
    pub id: String,
    pub address: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RadioSwitch {
    pub id: String,
    pub kind: String,
    /// rfkill soft or hard block active.
    pub blocked: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub adapters: Vec<BluetoothAdapter>,
    pub radios: Vec<RadioSwitch>,
    pub usb_devices: Vec<Device>,
    pub printers: Vec<Device>,
    pub scanners: Vec<Device>,
    pub cameras: Vec<Device>,
    pub pens: Vec<Device>,
    pub batteries: Vec<Device>,
    /// Honest gaps: missing sysfs classes, backends not read, etc.
    pub notes: Vec<String>,
}

impl Snapshot {
    pub fn devices_of(&self, kind: DeviceKind) -> &[Device] {
        match kind {
            DeviceKind::Printer => &self.printers,
            DeviceKind::Scanner => &self.scanners,
            DeviceKind::Camera => &self.cameras,
            DeviceKind::Pen => &self.pens,
            DeviceKind::Usb | DeviceKind::Storage => &self.usb_devices,
            DeviceKind::Battery => &self.batteries,
            _ => &[],
        }
    }
    pub fn find(&self, kind: DeviceKind, id: &str) -> Option<&Device> {
        self.devices_of(kind).iter().find(|d| d.id == id)
    }
    pub fn bluetooth_blocked(&self) -> bool {
        self.radios
            .iter()
            .any(|r| r.kind == "bluetooth" && r.blocked)
    }
}

/// Parse a sysfs `uevent` file (`KEY=value` lines).
pub fn parse_uevent(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

pub fn uevent_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// USB `speed` file is Mbit/s as a decimal string ("1.5", "480",
/// "5000"). Only the canonical sysfs form is accepted: unsigned
/// decimal digits with an optional fraction, no sign, exponent,
/// leading zeros, or non-finite spellings (`NaN`, `inf`) — a
/// forged speed file must not render as a real link rate.
pub fn usb_speed_label(raw: &str) -> Option<String> {
    let t = raw.trim();
    let (int, frac) = match t.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (t, None),
    };
    let canonical = !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && (int.len() == 1 || !int.starts_with('0'))
        && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    if !canonical {
        return None;
    }
    let mbps: f64 = t.parse().ok()?;
    if !mbps.is_finite() || !(0.0..=1_000_000.0).contains(&mbps) {
        return None;
    }
    if mbps >= 1000.0 {
        Some(format!("{:.0} Gbit/s", mbps / 1000.0))
    } else if mbps >= 100.0 {
        Some(format!("{mbps:.0} Mbit/s"))
    } else {
        Some(format!("{mbps} Mbit/s"))
    }
}

/// Classify a USB device from its class code + product name.
/// Scanner detection is name-heuristic only (scanners are usually
/// vendor-class; real enumeration needs SANE) and labelled as such
/// in the device detail by the caller.
pub fn classify_usb(class: Option<u8>, product_name: &str) -> DeviceKind {
    let name = product_name.to_ascii_lowercase();
    if name.contains("scan") {
        return DeviceKind::Scanner;
    }
    if name.contains("wacom") || name.contains("tablet") || name.contains("stylus") {
        return DeviceKind::Pen;
    }
    match class {
        Some(0x07) => DeviceKind::Printer,
        Some(0x0e) => DeviceKind::Camera,
        Some(0x08) => DeviceKind::Storage,
        Some(0xe0) => DeviceKind::BluetoothAdapter,
        _ => DeviceKind::Usb,
    }
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Sorted child paths, bounded so a pathological sysfs cannot make
/// the settings page hang.
fn sorted_children(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(_) => return Vec::new(),
    };
    out.sort();
    out.truncate(512);
    out
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Read devices from a sysfs root (`/sys` on a real system, a
/// fixture tree in tests). Read-only; missing classes become
/// notes, never errors.
pub fn read_snapshot_from(root: &Path) -> Snapshot {
    let mut snap = Snapshot::default();

    // Bluetooth adapters: /sys/class/bluetooth/hciN[/address]
    let bt_dir = root.join("class/bluetooth");
    if bt_dir.is_dir() {
        for p in sorted_children(&bt_dir) {
            let id = file_name(&p);
            if id.starts_with("hci") {
                snap.adapters.push(BluetoothAdapter {
                    address: read_trim(&p.join("address")).and_then(|a| normalize_mac_address(&a)),
                    id,
                });
            }
        }
    } else {
        snap.notes
            .push("No /sys/class/bluetooth: Bluetooth hardware not detected".into());
    }

    // rfkill radio switches.
    for p in sorted_children(&root.join("class/rfkill")) {
        let kind = read_trim(&p.join("type")).unwrap_or_default();
        if kind.is_empty() {
            continue;
        }
        let blocked = ["soft", "hard"]
            .iter()
            .any(|f| read_trim(&p.join(f)).as_deref() == Some("1"));
        snap.radios.push(RadioSwitch {
            id: file_name(&p),
            kind,
            blocked,
        });
    }

    // USB devices: /sys/bus/usb/devices/* (skip interfaces "1-2:1.0").
    for p in sorted_children(&root.join("bus/usb/devices")) {
        let id = file_name(&p);
        if id.contains(':') {
            continue;
        }
        let hex16 =
            |f: &str| read_trim(&p.join(f)).and_then(|s| u16::from_str_radix(s.trim(), 16).ok());
        let (vendor_id, product_id) = (hex16("idVendor"), hex16("idProduct"));
        if vendor_id.is_none() && product_id.is_none() {
            continue; // not a device node we understand
        }
        let class =
            read_trim(&p.join("bDeviceClass")).and_then(|s| u8::from_str_radix(s.trim(), 16).ok());
        let manufacturer = read_trim(&p.join("manufacturer")).unwrap_or_default();
        let product = read_trim(&p.join("product")).unwrap_or_default();
        let name = if !product.is_empty() {
            product.clone()
        } else if !manufacturer.is_empty() {
            format!("{manufacturer} device")
        } else {
            format!(
                "USB device {:04x}:{:04x}",
                vendor_id.unwrap_or(0),
                product_id.unwrap_or(0)
            )
        };
        let kind = classify_usb(class, &name);
        let mut detail = String::new();
        if class == Some(0x09) {
            detail.push_str("USB root hub");
        } else {
            detail.push_str(kind.label());
        }
        if let Some(speed) = read_trim(&p.join("speed")).and_then(|s| usb_speed_label(&s)) {
            detail.push_str(&format!(" · {speed}"));
        }
        if kind == DeviceKind::Scanner {
            detail.push_str(" · scanner guessed from name; SANE not read");
        }
        let dev = Device {
            id,
            name,
            kind,
            status: DeviceStatus::Available,
            detail,
            vendor_id,
            product_id,
            battery_pct: None,
            source: "/sys/bus/usb/devices".into(),
        };
        match kind {
            DeviceKind::Printer => snap.printers.push(dev.clone()),
            DeviceKind::Scanner => snap.scanners.push(dev.clone()),
            DeviceKind::Pen => snap.pens.push(dev.clone()),
            _ => {}
        }
        snap.usb_devices.push(dev);
    }

    // USB printer device nodes: /sys/class/usbmisc/lpN
    for p in sorted_children(&root.join("class/usbmisc")) {
        let id = file_name(&p);
        if id.starts_with("lp") && !snap.printers.iter().any(|d| d.id == id) {
            snap.printers.push(Device {
                name: format!("USB printer ({id})"),
                detail: format!("Printer device node /dev/usb/{id}; CUPS queues not read"),
                id,
                kind: DeviceKind::Printer,
                status: DeviceStatus::Available,
                vendor_id: None,
                product_id: None,
                battery_pct: None,
                source: "/sys/class/usbmisc".into(),
            });
        }
    }
    snap.notes.push(
        "Printer queues and scanner backends need CUPS/SANE; sysfs shows hardware only".into(),
    );

    // Cameras: /sys/class/video4linux/videoN/name
    for p in sorted_children(&root.join("class/video4linux")) {
        let id = file_name(&p);
        if !id.starts_with("video") {
            continue;
        }
        let name = read_trim(&p.join("name")).unwrap_or_else(|| format!("Camera ({id})"));
        snap.cameras.push(Device {
            detail: format!("Video device /dev/{id}"),
            id,
            name,
            kind: DeviceKind::Camera,
            status: DeviceStatus::Available,
            vendor_id: None,
            product_id: None,
            battery_pct: None,
            source: "/sys/class/video4linux".into(),
        });
    }
    if snap.cameras.is_empty() {
        // Fall back to USB video-class devices so a camera without
        // a V4L2 node still shows up, labelled as USB hardware.
        for d in snap
            .usb_devices
            .iter()
            .filter(|d| d.kind == DeviceKind::Camera)
        {
            snap.cameras.push(d.clone());
        }
    }

    // Pens/tablets: input devices whose name says so.
    for p in sorted_children(&root.join("class/input")) {
        let id = file_name(&p);
        if !id.starts_with("event") {
            continue;
        }
        let Some(name) = read_trim(&p.join("device/name")) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if ["pen", "tablet", "stylus", "wacom", "digitizer"]
            .iter()
            .any(|w| lower.contains(w))
            && !snap.pens.iter().any(|d| d.name == name)
        {
            snap.pens.push(Device {
                detail: format!("Input device /dev/input/{id}"),
                id,
                name,
                kind: DeviceKind::Pen,
                status: DeviceStatus::Available,
                vendor_id: None,
                product_id: None,
                battery_pct: None,
                source: "/sys/class/input".into(),
            });
        }
    }

    // Batteries (incl. Bluetooth-device batteries when the kernel
    // exposes them with scope=Device).
    for p in sorted_children(&root.join("class/power_supply")) {
        let id = file_name(&p);
        let ty = read_trim(&p.join("type")).unwrap_or_default();
        if ty != "Battery" && ty != "UPS" {
            continue;
        }
        let capacity = read_trim(&p.join("capacity"))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|n| n.clamp(0, 100) as u8);
        let model = read_trim(&p.join("model_name")).unwrap_or_else(|| id.clone());
        let scope = read_trim(&p.join("scope")).unwrap_or_default();
        snap.batteries.push(Device {
            name: model,
            detail: if scope == "Device" {
                "Peripheral battery".into()
            } else {
                "System battery".into()
            },
            id,
            kind: DeviceKind::Battery,
            status: DeviceStatus::Available,
            vendor_id: None,
            product_id: None,
            battery_pct: capacity,
            source: "/sys/class/power_supply".into(),
        });
    }

    snap
}

/// Live snapshot from the real `/sys`.
pub fn snapshot() -> Snapshot {
    read_snapshot_from(Path::new("/sys"))
}

// ------------------------------------------------------------------
// Device defaults resolution
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultSource {
    /// User pinned this device in config and it is present.
    Explicit,
    /// Pinned device missing (or none pinned): first available.
    Fallback,
    /// System-managed (printer): first sysfs printer is only a
    /// candidate; the real CUPS default is not read yet.
    SystemManagedCandidate,
    None,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DefaultResolution {
    pub kind: DeviceKind,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub source: DefaultSource,
}

pub fn resolve_default(
    cfg: &DevicesConfig,
    snap: &Snapshot,
    kind: DeviceKind,
) -> DefaultResolution {
    let devices = snap.devices_of(kind);
    let make = |d: Option<&Device>, source: DefaultSource| DefaultResolution {
        kind,
        device_id: d.map(|d| d.id.clone()),
        device_name: d.map(|d| d.name.clone()),
        source: if d.is_none() {
            DefaultSource::None
        } else {
            source
        },
    };
    if kind == DeviceKind::Printer && cfg.let_system_manage_printer {
        return make(devices.first(), DefaultSource::SystemManagedCandidate);
    }
    if let Some(id) = cfg.default_id_for(kind) {
        if let Some(d) = devices.iter().find(|d| d.id == id) {
            return make(Some(d), DefaultSource::Explicit);
        }
        return make(devices.first(), DefaultSource::Fallback);
    }
    make(devices.first(), DefaultSource::Fallback)
}

// ------------------------------------------------------------------
// Row model the shell renders
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// Button; pressing it issues the matching `Action`.
    Action {
        button: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: String,
    pub section: Section,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
    pub support: Support,
}

fn row(
    section: Section,
    id: impl Into<String>,
    label: impl Into<String>,
    desc: impl Into<String>,
    kind: RowKind,
    support: Support,
) -> Row {
    Row {
        id: id.into(),
        section,
        label: label.into(),
        desc: desc.into(),
        kind,
        support,
    }
}

fn device_rows(section: Section, devices: &[Device], empty: &str) -> Vec<Row> {
    if devices.is_empty() {
        return vec![row(
            section,
            format!("{}.none", section.id()),
            empty,
            "Nothing detected in sysfs",
            RowKind::Info("—".into()),
            Support::LiveReadOnly,
        )];
    }
    devices
        .iter()
        .map(|d| {
            row(
                section,
                format!("{}.device.{}", section.id(), d.id),
                d.name.clone(),
                format!("{} · from {}", d.detail, d.source),
                RowKind::Info(d.summary()),
                Support::LiveReadOnly,
            )
        })
        .collect()
}

fn default_choice_row(
    section: Section,
    kind: DeviceKind,
    cfg: &DevicesConfig,
    snap: &Snapshot,
) -> Row {
    let devices = snap.devices_of(kind);
    let mut options = vec!["First available".to_string()];
    options.extend(devices.iter().map(|d| d.name.clone()));
    let selected = cfg
        .default_id_for(kind)
        .and_then(|id| devices.iter().position(|d| d.id == id))
        .map(|i| i + 1)
        .unwrap_or(0);
    row(
        section,
        format!("defaults.{}", kind.id()),
        format!("Default {}", kind.label().to_ascii_lowercase()),
        "Stored preference; applied when the backend is wired",
        RowKind::Choice { options, selected },
        Support::StoredPreference,
    )
}

pub fn rows(
    section: Section,
    cfg: &DevicesConfig,
    snap: &Snapshot,
    pairing: &PairingList,
) -> Vec<Row> {
    match section {
        Section::Bluetooth => {
            let adapter = if snap.adapters.is_empty() {
                "No adapter detected".to_string()
            } else {
                snap.adapters
                    .iter()
                    .map(|a| match &a.address {
                        Some(addr) => format!("{} ({addr})", a.id),
                        None => a.id.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut v = vec![
                row(
                    section,
                    "bluetooth.adapter",
                    "Adapter",
                    "From /sys/class/bluetooth",
                    RowKind::Info(adapter),
                    Support::LiveReadOnly,
                ),
                row(
                    section,
                    "bluetooth.enabled",
                    "Bluetooth",
                    if snap.bluetooth_blocked() {
                        "Radio is rfkill-blocked; unblock it to power the adapter"
                    } else {
                        "Shares the core Bluetooth backend (bluetoothctl/rfkill)"
                    },
                    RowKind::Toggle {
                        on: cfg.bluetooth_enabled,
                        locked: false,
                    },
                    Support::StoredPreference,
                ),
                row(
                    section,
                    "bluetooth.discoverable",
                    "Discoverable",
                    "Applied via bluetoothctl discoverable; off by default for privacy",
                    RowKind::Toggle {
                        on: cfg.bluetooth_discoverable,
                        locked: !cfg.bluetooth_enabled,
                    },
                    Support::StoredPreference,
                ),
                row(
                    section,
                    "bluetooth.scan",
                    "Add device",
                    format!(
                        "Runs bluetoothctl scan for up to {}s and lists discovered devices",
                        cfg.bluetooth_scan_timeout_secs.min(30)
                    ),
                    RowKind::Action {
                        button: "Scan".into(),
                    },
                    Support::BackendRequired,
                ),
            ];
            if pairing.devices().is_empty() {
                v.push(row(
                    section,
                    "bluetooth.none",
                    "No paired or discovered devices",
                    "Run Scan to discover nearby Bluetooth devices (bluetoothctl backend)",
                    RowKind::Info("—".into()),
                    Support::BackendRequired,
                ));
            } else {
                for d in pairing.sorted() {
                    let dev = d.to_device();
                    v.push(row(
                        section,
                        format!("bluetooth.device.{}", d.address),
                        d.name.clone(),
                        format!("{} · {}", dev.detail, d.address),
                        RowKind::Info(d.state.label().into()),
                        Support::LiveReadOnly,
                    ));
                }
            }
            v
        }
        Section::Usb => {
            let mut v = vec![row(
                section,
                "usb.notifications",
                "Notify when a USB device connects",
                "Stored preference; hotplug events pending udev wiring",
                RowKind::Toggle {
                    on: cfg.show_usb_notifications,
                    locked: false,
                },
                Support::StoredPreference,
            )];
            v.extend(device_rows(section, &snap.usb_devices, "No USB devices"));
            v.push(row(
                section,
                "usb.eject",
                "Safely remove",
                "Powers off the USB storage device via udisksctl",
                RowKind::Action {
                    button: "Eject…".into(),
                },
                Support::BackendRequired,
            ));
            v
        }
        Section::PrintersScanners => {
            let mut v = vec![
                default_choice_row(section, DeviceKind::Printer, cfg, snap),
                row(
                    section,
                    "printers.let_system_manage",
                    "Let the system manage my default printer",
                    "Stored preference; CUPS queue default is read by the core Printers page",
                    RowKind::Toggle {
                        on: cfg.let_system_manage_printer,
                        locked: false,
                    },
                    Support::StoredPreference,
                ),
            ];
            v.extend(device_rows(section, &snap.printers, "No printers detected"));
            v.push(row(
                section,
                "printers.add",
                "Add a printer",
                "Discovers printer devices via CUPS (lpinfo -v); queue creation needs a driver choice",
                RowKind::Action {
                    button: "Add printer…".into(),
                },
                Support::BackendRequired,
            ));
            v.push(default_choice_row(section, DeviceKind::Scanner, cfg, snap));
            v.extend(device_rows(section, &snap.scanners, "No scanners detected"));
            v.push(row(
                section,
                "scanners.scan",
                "Scan a document",
                "Discovers SANE scanners (scanimage -L), then scans to a PNG",
                RowKind::Action {
                    button: "Scan…".into(),
                },
                Support::BackendRequired,
            ));
            v
        }
        Section::Cameras => {
            let mut v = vec![
                default_choice_row(section, DeviceKind::Camera, cfg, snap),
                row(
                    section,
                    "cameras.privacy_indicator",
                    "Show indicator while camera is in use",
                    "Stored preference; compositor indicator pending",
                    RowKind::Toggle {
                        on: cfg.camera_privacy_indicator,
                        locked: false,
                    },
                    Support::StoredPreference,
                ),
            ];
            v.extend(device_rows(section, &snap.cameras, "No cameras detected"));
            v.push(row(
                section,
                "cameras.preview",
                "Camera preview",
                "Probes the camera formats via v4l2-ctl (no frames captured yet)",
                RowKind::Action {
                    button: "Preview…".into(),
                },
                Support::BackendRequired,
            ));
            v
        }
        Section::Pens => {
            let mut v = vec![
                default_choice_row(section, DeviceKind::Pen, cfg, snap),
                row(
                    section,
                    "pens.pressure",
                    "Pen pressure sensitivity",
                    "Stored preference; libinput wiring pending",
                    RowKind::Toggle {
                        on: cfg.pen_pressure_enabled,
                        locked: false,
                    },
                    Support::StoredPreference,
                ),
                row(
                    section,
                    "pens.left_handed",
                    "Left-handed pen buttons",
                    "Stored preference; libinput wiring pending",
                    RowKind::Toggle {
                        on: cfg.pen_left_handed,
                        locked: false,
                    },
                    Support::StoredPreference,
                ),
            ];
            v.extend(device_rows(
                section,
                &snap.pens,
                "No pen or tablet detected",
            ));
            v.push(row(
                section,
                "pens.calibrate",
                "Calibrate pen",
                "Enumerates pen devices via libinput; calibration is compositor work",
                RowKind::Action {
                    button: "Calibrate…".into(),
                },
                Support::BackendRequired,
            ));
            v
        }
        Section::Autoplay => {
            let mut v = vec![row(
                section,
                "autoplay.enabled",
                "Use AutoPlay for media and devices",
                "Stored preference; mount-event wiring pending",
                RowKind::Toggle {
                    on: cfg.autoplay_enabled,
                    locked: false,
                },
                Support::StoredPreference,
            )];
            for media in AutoplayMedia::ALL {
                let current = cfg.autoplay_for(media);
                v.push(row(
                    section,
                    format!("autoplay.{}", media.id()),
                    media.label(),
                    if current.runs_without_asking() {
                        "Runs without asking — stored preference"
                    } else {
                        "Stored preference"
                    },
                    RowKind::Choice {
                        options: AutoplayAction::ALL
                            .iter()
                            .map(|a| a.label().to_string())
                            .collect(),
                        selected: AutoplayAction::ALL
                            .iter()
                            .position(|a| *a == current)
                            .unwrap_or(0),
                    },
                    Support::StoredPreference,
                ));
            }
            v
        }
        Section::Defaults => {
            let mut v = Vec::new();
            for kind in [
                DeviceKind::Printer,
                DeviceKind::Scanner,
                DeviceKind::Camera,
                DeviceKind::Pen,
            ] {
                let res = resolve_default(cfg, snap, kind);
                let (value, note) = match (&res.device_name, res.source) {
                    (Some(name), DefaultSource::Explicit) => {
                        (name.clone(), "Pinned in config, present now")
                    }
                    (Some(name), DefaultSource::Fallback) => {
                        (name.clone(), "First available (no usable pin)")
                    }
                    (Some(name), DefaultSource::SystemManagedCandidate) => (
                        name.clone(),
                        "System-managed; candidate only, CUPS default not read",
                    ),
                    _ => ("None".into(), "No device of this kind detected"),
                };
                v.push(row(
                    section,
                    format!("defaults.resolved.{}", kind.id()),
                    format!("Default {}", kind.label().to_ascii_lowercase()),
                    note,
                    RowKind::Info(value),
                    Support::LiveReadOnly,
                ));
                v.push(default_choice_row(section, kind, cfg, snap));
            }
            let bt_audio = pairing
                .paired()
                .into_iter()
                .find(|d| d.kind == BluetoothKind::Audio);
            v.push(row(
                section,
                "defaults.bluetooth_audio",
                "Default Bluetooth audio",
                "From the pairing list; audio routing follows the Sound page",
                RowKind::Info(
                    bt_audio
                        .map(|d| d.name.clone())
                        .unwrap_or_else(|| "None paired".into()),
                ),
                Support::BackendRequired,
            ));
            v
        }
    }
}

// ------------------------------------------------------------------
// Agent actions, permissions, audit
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    User,
    Agent(String),
    System,
}

impl Actor {
    pub fn label(&self) -> String {
        match self {
            Actor::User => "user".into(),
            Actor::Agent(name) => format!("agent:{name}"),
            Actor::System => "system".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    ReadDevices,
    ChangePreferences,
    PairBluetooth,
    ConnectBluetooth,
    ForgetBluetooth,
    SetDefaultDevice,
    ManagePrinters,
    UseCamera,
    UseScanner,
    EjectUsb,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadDevices => "read devices",
            Permission::ChangePreferences => "change device preferences",
            Permission::PairBluetooth => "pair Bluetooth devices",
            Permission::ConnectBluetooth => "connect Bluetooth devices",
            Permission::ForgetBluetooth => "forget Bluetooth devices",
            Permission::SetDefaultDevice => "set default devices",
            Permission::ManagePrinters => "manage printers",
            Permission::UseCamera => "use the camera",
            Permission::UseScanner => "use the scanner",
            Permission::EjectUsb => "eject USB devices",
        }
    }
    /// Sensitive permissions need explicit user confirmation even
    /// when an agent holds the grant.
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            Permission::PairBluetooth
                | Permission::ForgetBluetooth
                | Permission::ManagePrinters
                | Permission::UseCamera
                | Permission::EjectUsb
        )
    }
}

/// What an agent may do. Default is read-only: everything else
/// must be granted explicitly. The user can do everything (their
/// click is the confirmation); `System` may only read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Policy {
    pub agent_read: bool,
    pub agent_change_preferences: bool,
    pub agent_pair_bluetooth: bool,
    pub agent_connect_bluetooth: bool,
    pub agent_forget_bluetooth: bool,
    pub agent_set_defaults: bool,
    pub agent_manage_printers: bool,
    pub agent_use_camera: bool,
    pub agent_use_scanner: bool,
    pub agent_eject_usb: bool,
}

impl Policy {
    pub fn read_only() -> Policy {
        Policy {
            agent_read: true,
            ..Policy::default()
        }
    }
    fn agent_granted(&self, perm: Permission) -> bool {
        match perm {
            Permission::ReadDevices => self.agent_read,
            Permission::ChangePreferences => self.agent_change_preferences,
            Permission::PairBluetooth => self.agent_pair_bluetooth,
            Permission::ConnectBluetooth => self.agent_connect_bluetooth,
            Permission::ForgetBluetooth => self.agent_forget_bluetooth,
            Permission::SetDefaultDevice => self.agent_set_defaults,
            Permission::ManagePrinters => self.agent_manage_printers,
            Permission::UseCamera => self.agent_use_camera,
            Permission::UseScanner => self.agent_use_scanner,
            Permission::EjectUsb => self.agent_eject_usb,
        }
    }
    pub fn authorize(&self, actor: &Actor, perm: Permission) -> Decision {
        match actor {
            Actor::User => Decision::Allow,
            Actor::System => {
                if perm == Permission::ReadDevices {
                    Decision::Allow
                } else {
                    Decision::Deny("system actor is read-only here".into())
                }
            }
            Actor::Agent(name) => {
                if !self.agent_granted(perm) {
                    Decision::Deny(format!(
                        "agent {name} has not been granted permission to {}",
                        perm.label()
                    ))
                } else if perm.is_sensitive() {
                    Decision::RequireConfirmation
                } else {
                    Decision::Allow
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Allow,
    Deny(String),
    RequireConfirmation,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    ReadDevices,
    SetBluetoothEnabled(bool),
    SetBluetoothDiscoverable(bool),
    StartBluetoothScan,
    PairBluetooth {
        address: String,
    },
    ConnectBluetooth {
        address: String,
    },
    DisconnectBluetooth {
        address: String,
    },
    ForgetBluetooth {
        address: String,
    },
    SetAutoplayEnabled(bool),
    SetAutoplay {
        media: AutoplayMedia,
        action: AutoplayAction,
    },
    SetDefault {
        kind: DeviceKind,
        id: Option<String>,
    },
    SetLetSystemManagePrinter(bool),
    AddPrinter,
    RemovePrinter {
        id: String,
    },
    TestPrint {
        id: String,
    },
    ScanDocument {
        id: String,
    },
    CameraPreview {
        id: String,
    },
    CalibratePen {
        id: String,
    },
    EjectUsb {
        id: String,
    },
}

impl Action {
    pub fn permission(&self) -> Permission {
        match self {
            Action::ReadDevices => Permission::ReadDevices,
            Action::SetBluetoothEnabled(_)
            | Action::SetBluetoothDiscoverable(_)
            | Action::SetAutoplayEnabled(_)
            | Action::SetAutoplay { .. }
            | Action::SetLetSystemManagePrinter(_) => Permission::ChangePreferences,
            Action::StartBluetoothScan | Action::PairBluetooth { .. } => Permission::PairBluetooth,
            Action::ConnectBluetooth { .. } | Action::DisconnectBluetooth { .. } => {
                Permission::ConnectBluetooth
            }
            Action::ForgetBluetooth { .. } => Permission::ForgetBluetooth,
            Action::SetDefault { .. } => Permission::SetDefaultDevice,
            Action::AddPrinter | Action::RemovePrinter { .. } | Action::TestPrint { .. } => {
                Permission::ManagePrinters
            }
            Action::ScanDocument { .. } => Permission::UseScanner,
            Action::CameraPreview { .. } => Permission::UseCamera,
            Action::CalibratePen { .. } => Permission::ChangePreferences,
            Action::EjectUsb { .. } => Permission::EjectUsb,
        }
    }
    pub fn summary(&self) -> String {
        match self {
            Action::ReadDevices => "read devices".into(),
            Action::SetBluetoothEnabled(on) => {
                format!("set Bluetooth {}", if *on { "on" } else { "off" })
            }
            Action::SetBluetoothDiscoverable(on) => {
                format!("set discoverable {}", if *on { "on" } else { "off" })
            }
            Action::StartBluetoothScan => "start Bluetooth scan".into(),
            Action::PairBluetooth { address } => format!("pair Bluetooth {address}"),
            Action::ConnectBluetooth { address } => format!("connect Bluetooth {address}"),
            Action::DisconnectBluetooth { address } => {
                format!("disconnect Bluetooth {address}")
            }
            Action::ForgetBluetooth { address } => format!("forget Bluetooth {address}"),
            Action::SetAutoplayEnabled(on) => {
                format!("set AutoPlay {}", if *on { "on" } else { "off" })
            }
            Action::SetAutoplay { media, action } => {
                format!("set AutoPlay {} to {}", media.label(), action.label())
            }
            Action::SetDefault { kind, id } => format!(
                "set default {} to {}",
                kind.label(),
                id.as_deref().unwrap_or("first available")
            ),
            Action::SetLetSystemManagePrinter(on) => {
                format!("let system manage printer: {on}")
            }
            Action::AddPrinter => "add printer".into(),
            Action::RemovePrinter { id } => format!("remove printer {id}"),
            Action::TestPrint { id } => format!("test print on {id}"),
            Action::ScanDocument { id } => format!("scan with {id}"),
            Action::CameraPreview { id } => format!("preview camera {id}"),
            Action::CalibratePen { id } => format!("calibrate pen {id}"),
            Action::EjectUsb { id } => format!("eject USB {id}"),
        }
    }
}

/// Side effect for the shell/backend after an action. Backend
/// effects are requests, not results.
#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    None,
    PersistConfig,
    RequestBluetoothScan { timeout_secs: u16 },
    BluezPair { address: String },
    BluezConnect { address: String },
    BluezDisconnect { address: String },
    BluezForget { address: String },
    CupsAddPrinter,
    CupsRemovePrinter { id: String },
    CupsTestPage { id: String },
    SaneScan { id: String },
    CameraPreview { id: String },
    PenCalibrate { id: String },
    EjectUsb { id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeStatus {
    Applied,
    StoredPreference,
    BackendRequired,
    Denied,
    NeedsConfirmation,
    Invalid,
}

impl OutcomeStatus {
    pub fn label(self) -> &'static str {
        match self {
            OutcomeStatus::Applied => "applied",
            OutcomeStatus::StoredPreference => "stored",
            OutcomeStatus::BackendRequired => "backend-required",
            OutcomeStatus::Denied => "denied",
            OutcomeStatus::NeedsConfirmation => "needs-confirmation",
            OutcomeStatus::Invalid => "invalid",
        }
    }
}

// ------------------------------------------------------------------
// Effect executor: real unprivileged backends
// ------------------------------------------------------------------

/// Programs the executor may spawn. Seat-user tools only;
/// sudo/doas/pkexec are deliberately absent.
pub const DEVICE_BACKEND_PROGRAMS: &[&str] = &[
    "bluetoothctl",
    "lpinfo",
    "lpadmin",
    "lp",
    "scanimage",
    "v4l2-ctl",
    "libinput",
    "udisksctl",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectStatus {
    /// Backend ran and its output confirms the effect (or a
    /// discovery/probe completed and is reported as such).
    Applied,
    /// Tool missing or backend absent; nothing changed.
    Unavailable,
    /// Tool ran and reported failure.
    Failed,
    /// Refused before spawning (bad id, no honest mapping).
    Refused,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EffectOutcome {
    pub status: EffectStatus,
    pub message: String,
    pub argv: Vec<String>,
    /// Bluetooth devices a scan discovered: (MAC, name).
    pub discovered: Vec<(String, String)>,
}

impl EffectOutcome {
    fn new(status: EffectStatus, message: String, argv: Vec<String>) -> Self {
        Self {
            status,
            message,
            argv,
            discovered: Vec::new(),
        }
    }
    pub fn applied(&self) -> bool {
        self.status == EffectStatus::Applied
    }
}

fn valid_queue_name(id: &str) -> bool {
    // CUPS queue names: no spaces/slashes, and sysfs ids
    // (lp0, 1-2) are not queue names.
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !(id.starts_with("lp") && id.len() > 2 && id[2..].bytes().all(|b| b.is_ascii_digit()))
}

fn valid_sane_device(id: &str) -> bool {
    // SANE device names look like `epson2:libusb:001:002` or
    // `airscan:e0:Scanner`; a bare sysfs USB id is not one.
    id.contains(':')
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
}

fn valid_block_name(id: &str) -> bool {
    (id.starts_with("sd")
        || id.starts_with("nvme")
        || id.starts_with("mmcblk")
        || id.starts_with("vd"))
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Exact argv for an effect, or a refusal reason. Pure:
/// validation happens here so a crafted id never reaches a
/// command line. `scan_output` is where a SANE scan writes
/// (required for a real scan; without it the effect degrades
/// to SANE device discovery, labelled as such).
/// `sysfs_root` resolves a USB sysfs id to its block device
/// for eject.
pub fn effect_argv(
    effect: &Effect,
    sysfs_root: &Path,
    scan_output: Option<&Path>,
) -> Result<Vec<String>, String> {
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match effect {
        Effect::None | Effect::PersistConfig => Err("no backend effect to execute".into()),
        Effect::RequestBluetoothScan { timeout_secs } => Ok(vec![
            "bluetoothctl".into(),
            "--timeout".into(),
            timeout_secs.clamp(&1, &30).to_string(),
            "scan".into(),
            "on".into(),
        ]),
        Effect::BluezPair { address } => {
            let mac = normalize_mac_address(address)
                .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
            Ok(argv(&["bluetoothctl", "pair", &mac]))
        }
        Effect::BluezConnect { address } => {
            let mac = normalize_mac_address(address)
                .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
            Ok(argv(&["bluetoothctl", "connect", &mac]))
        }
        Effect::BluezDisconnect { address } => {
            let mac = normalize_mac_address(address)
                .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
            Ok(argv(&["bluetoothctl", "disconnect", &mac]))
        }
        Effect::BluezForget { address } => {
            let mac = normalize_mac_address(address)
                .ok_or_else(|| format!("bad Bluetooth address: {address}"))?;
            Ok(argv(&["bluetoothctl", "remove", &mac]))
        }
        // Discovery only: creating a queue needs a device URI
        // plus a driver choice, which this effect does not
        // carry; the outcome lists what CUPS can see.
        Effect::CupsAddPrinter => Ok(argv(&["lpinfo", "-v"])),
        Effect::CupsRemovePrinter { id } => {
            if !valid_queue_name(id) {
                return Err(format!(
                    "{id} is a hardware id, not a CUPS queue name; refusing lpadmin"
                ));
            }
            Ok(argv(&["lpadmin", "-x", id]))
        }
        Effect::CupsTestPage { id } => {
            if !valid_queue_name(id) {
                return Err(format!(
                    "{id} is a hardware id, not a CUPS queue name; refusing lp"
                ));
            }
            let testprint = "/usr/share/cups/data/testprint";
            if !Path::new(testprint).is_file() {
                return Err(format!(
                    "CUPS test page {testprint} not installed; nothing printed"
                ));
            }
            Ok(argv(&["lp", "-d", id, testprint]))
        }
        Effect::SaneScan { id } => match scan_output {
            Some(out) if valid_sane_device(id) => Ok(vec![
                "scanimage".into(),
                "-d".into(),
                id.clone(),
                "--format=png".into(),
                format!("--output-file={}", out.display()),
            ]),
            _ => Ok(argv(&["scanimage", "-L"])),
        },
        Effect::CameraPreview { id } => {
            if !(id.starts_with("video")
                && id[5..].bytes().all(|b| b.is_ascii_digit())
                && id.len() > 5)
            {
                return Err(format!(
                    "{id} is not a V4L2 node (videoN); camera not probed"
                ));
            }
            Ok(vec![
                "v4l2-ctl".into(),
                "-d".into(),
                format!("/dev/{id}"),
                "--list-formats-ext".into(),
            ])
        }
        // Calibration itself is compositor work; libinput
        // enumeration is the honest probe available here.
        Effect::PenCalibrate { .. } => Ok(argv(&["libinput", "list-devices"])),
        Effect::EjectUsb { id } => {
            let block = if valid_block_name(id) {
                Some(id.clone())
            } else {
                find_usb_block_device(sysfs_root, id)
            };
            match block {
                Some(name) => Ok(vec![
                    "udisksctl".into(),
                    "power-off".into(),
                    "-b".into(),
                    format!("/dev/{name}"),
                ]),
                None => Err(format!(
                    "no block device under USB {id}; nothing ejected (unmount it from Storage first if it is mounted)"
                )),
            }
        }
    }
}

/// Find the first block device name (`sdb`, `nvme0n1`, ...)
/// under a USB sysfs device, bounded walk. Partitions
/// (`sdb1`) are skipped in favour of the whole disk.
pub fn find_usb_block_device(sysfs_root: &Path, usb_id: &str) -> Option<String> {
    if usb_id.is_empty()
        || usb_id.contains('/')
        || usb_id.contains("..")
        || !usb_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return None;
    }
    let root = sysfs_root.join("bus/usb/devices").join(usb_id);
    let mut stack = vec![(root, 0usize)];
    let mut found: Vec<String> = Vec::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = file_name(&path);
            if name == "block" {
                for child in sorted_children(&path) {
                    let dev = file_name(&child);
                    if valid_block_name(&dev) {
                        found.push(dev);
                    }
                }
            } else if path.is_dir() && !path.is_symlink() {
                stack.push((path, depth + 1));
            }
        }
        if found.len() > 16 {
            break;
        }
    }
    found.sort();
    // Whole disks sort before their partitions (sdb < sdb1).
    found.into_iter().next()
}

/// Parse `bluetoothctl scan on` output: `[NEW] Device
/// AA:BB:.. Name` and plain `Device AA:BB:.. Name` lines,
/// deduped by MAC, bounded.
pub fn parse_bluetooth_scan(stdout: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in stdout.lines() {
        let clean: String = line.chars().filter(|c| !c.is_control()).collect();
        let Some(rest) = clean.split("Device ").nth(1) else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let Some(mac) = parts.next().and_then(normalize_mac_address) else {
            continue;
        };
        let name = parts.next().unwrap_or("").trim().to_string();
        if let Some(existing) = out.iter_mut().find(|(m, _)| *m == mac) {
            if existing.1.is_empty() && !name.is_empty() {
                existing.1 = name;
            }
        } else if out.len() < 64 {
            out.push((mac, name));
        }
    }
    out
}

/// Parse `lpinfo -v` device URIs (`network ipp://...`,
/// `direct usb://...`).
pub fn parse_lpinfo_devices(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter(|uri| uri.contains("://"))
        .take(64)
        .map(str::to_string)
        .collect()
}

/// Parse `scanimage -L`: ``device `name' is a description``.
pub fn parse_scanimage_devices(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let start = l.find('`')? + 1;
            let end = l[start..].find('\'')? + start;
            Some(l[start..end].to_string())
        })
        .filter(|d| valid_sane_device(d))
        .take(32)
        .collect()
}

/// Execute one effect through the allowlisted backend.
/// `runner` is `settings_backends::CommandRunner` (argv only,
/// timeout-capped); tests inject `MockRunner`.
pub fn execute_effect(
    effect: &Effect,
    runner: &dyn crate::settings_backends::CommandRunner,
    sysfs_root: &Path,
    scan_output: Option<&Path>,
) -> EffectOutcome {
    let argv = match effect_argv(effect, sysfs_root, scan_output) {
        Ok(argv) => argv,
        Err(reason) => return EffectOutcome::new(EffectStatus::Refused, reason, Vec::new()),
    };
    if !DEVICE_BACKEND_PROGRAMS.contains(&argv[0].as_str()) {
        return EffectOutcome::new(
            EffectStatus::Refused,
            format!("{} is not an allowlisted device backend", argv[0]),
            argv,
        );
    }
    let out = match runner.run(&argv) {
        Ok(out) => out,
        Err(e) => {
            return EffectOutcome::new(
                EffectStatus::Unavailable,
                format!("{} unavailable: {e}; nothing changed", argv[0]),
                argv,
            )
        }
    };
    let stdout = out.stdout.trim();
    let stderr = out.stderr.trim();
    // bluetoothctl exits 0 on many failures; its words decide.
    let bt_failed = stdout.contains("Failed to")
        || stdout.contains("not available")
        || stdout.contains("No default controller");
    if !out.success || bt_failed {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout.lines().last().unwrap_or(stdout)
        } else {
            "no output"
        };
        return EffectOutcome::new(
            EffectStatus::Failed,
            format!("{} failed: {}", argv.join(" "), detail),
            argv,
        );
    }
    let message = match effect {
        Effect::RequestBluetoothScan { .. } => {
            let discovered = parse_bluetooth_scan(stdout);
            let mut outcome = EffectOutcome::new(
                EffectStatus::Applied,
                if discovered.is_empty() {
                    "Bluetooth scan finished; no devices discovered".into()
                } else {
                    format!(
                        "Bluetooth scan found {} device(s): {}",
                        discovered.len(),
                        discovered
                            .iter()
                            .take(6)
                            .map(|(mac, name)| {
                                if name.is_empty() {
                                    mac.clone()
                                } else {
                                    format!("{name} ({mac})")
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
                argv,
            );
            outcome.discovered = discovered;
            return outcome;
        }
        Effect::BluezPair { address } => {
            if stdout.contains("Pairing successful") {
                format!("Paired with {address} (bluetoothctl)")
            } else {
                format!("bluetoothctl pair {address} ran; pairing not confirmed in output")
            }
        }
        Effect::BluezConnect { address } => {
            if stdout.contains("Connection successful") {
                format!("Connected to {address} (bluetoothctl)")
            } else {
                format!("bluetoothctl connect {address} ran; connection not confirmed in output")
            }
        }
        Effect::BluezDisconnect { address } => {
            format!("Disconnected {address} (bluetoothctl)")
        }
        Effect::BluezForget { address } => {
            format!("Forgot {address} (bluetoothctl remove)")
        }
        Effect::CupsAddPrinter => {
            let devices = parse_lpinfo_devices(stdout);
            if devices.is_empty() {
                "CUPS discovery (lpinfo -v) found no printer devices; no queue created".into()
            } else {
                format!(
                    "CUPS discovery found {} device(s): {}; no queue created yet (driver choice still needed)",
                    devices.len(),
                    devices.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                )
            }
        }
        Effect::CupsRemovePrinter { id } => format!("Removed CUPS queue {id} (lpadmin -x)"),
        Effect::CupsTestPage { id } => {
            format!(
                "Test page queued on {id} ({})",
                stdout.lines().next().unwrap_or("lp")
            )
        }
        Effect::SaneScan { id } => {
            if argv.iter().any(|a| a == "-L") {
                let devices = parse_scanimage_devices(stdout);
                if devices.is_empty() {
                    "SANE discovery (scanimage -L) found no scanners; nothing scanned".into()
                } else {
                    format!(
                        "SANE found {} scanner(s): {}; scan again with a SANE device to write a PNG",
                        devices.len(),
                        devices.join(", ")
                    )
                }
            } else {
                format!(
                    "Scanned with {id} to {}",
                    scan_output
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                )
            }
        }
        Effect::CameraPreview { id } => {
            let formats = stdout.matches("Pixel Format").count();
            format!(
                "Camera /dev/{id} probed via v4l2-ctl: {formats} format(s) listed (probe only, no preview frames captured)"
            )
        }
        Effect::PenCalibrate { id } => {
            let devices = stdout.matches("Device:").count();
            format!(
                "libinput lists {devices} input device(s); pen {id} calibration itself is compositor work and was not run"
            )
        }
        Effect::EjectUsb { id } => {
            format!(
                "Ejected USB {id} via udisksctl power-off ({})",
                argv.join(" ")
            )
        }
        Effect::None | Effect::PersistConfig => "nothing to execute".into(),
    };
    EffectOutcome::new(EffectStatus::Applied, message, argv)
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionOutcome {
    pub status: OutcomeStatus,
    pub message: String,
    pub effect: Effect,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub actor: String,
    pub action: String,
    pub permission: String,
    pub status: String,
    pub message: String,
}

/// Bounded audit trail: every action attempt is recorded,
/// including denials and confirmation requests.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    pub max: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            max: 200,
        }
    }
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    fn record(
        &mut self,
        at_unix: i64,
        actor: &Actor,
        action: &Action,
        status: OutcomeStatus,
        message: &str,
    ) {
        let entry = AuditEntry {
            seq: self.next_seq,
            at_unix,
            actor: actor.label(),
            action: action.summary(),
            permission: action.permission().label().into(),
            status: status.label().into(),
            message: message.chars().take(200).collect(),
        };
        self.next_seq += 1;
        self.entries.push(entry);
        let max = self.max.max(1);
        if self.entries.len() > max {
            let excess = self.entries.len() - max;
            self.entries.drain(..excess);
        }
    }
    /// Tab-separated export; tabs/newlines in fields are flattened.
    pub fn export_text(&self) -> String {
        let clean = |s: &str| s.replace(['\t', '\n', '\r'], " ");
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    e.seq,
                    e.at_unix,
                    clean(&e.actor),
                    clean(&e.action),
                    clean(&e.permission),
                    e.status,
                    clean(&e.message)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Whole Bluetooth & Devices page state.
#[derive(Clone, Debug, Default)]
pub struct DevicesState {
    pub config: DevicesConfig,
    pub snapshot: Snapshot,
    pub pairing: PairingList,
    pub policy: Policy,
    pub audit: AuditLog,
}

impl DevicesState {
    pub fn new(config: DevicesConfig, snapshot: Snapshot) -> Self {
        Self {
            config,
            snapshot,
            pairing: PairingList::default(),
            policy: Policy::read_only(),
            audit: AuditLog::default(),
        }
    }

    fn outcome(
        &mut self,
        actor: &Actor,
        action: &Action,
        now_unix: i64,
        status: OutcomeStatus,
        message: String,
        effect: Effect,
    ) -> ActionOutcome {
        self.audit.record(now_unix, actor, action, status, &message);
        ActionOutcome {
            status,
            message,
            effect,
        }
    }

    fn stored(
        &mut self,
        actor: &Actor,
        action: &Action,
        now_unix: i64,
        message: String,
    ) -> ActionOutcome {
        self.outcome(
            actor,
            action,
            now_unix,
            OutcomeStatus::StoredPreference,
            message,
            Effect::PersistConfig,
        )
    }

    fn backend(
        &mut self,
        actor: &Actor,
        action: &Action,
        now_unix: i64,
        message: String,
        effect: Effect,
    ) -> ActionOutcome {
        self.outcome(
            actor,
            action,
            now_unix,
            OutcomeStatus::BackendRequired,
            message,
            effect,
        )
    }

    fn invalid(
        &mut self,
        actor: &Actor,
        action: &Action,
        now_unix: i64,
        message: String,
    ) -> ActionOutcome {
        self.outcome(
            actor,
            action,
            now_unix,
            OutcomeStatus::Invalid,
            message,
            Effect::None,
        )
    }

    /// Apply one action under the permission policy. `confirmed`
    /// is the user's explicit confirmation for sensitive agent
    /// actions (ignored for the user themselves). Backend actions
    /// change no device state; they return the request as an
    /// [`Effect`] and say so.
    pub fn apply_action(
        &mut self,
        actor: &Actor,
        action: Action,
        confirmed: bool,
        now_unix: i64,
    ) -> ActionOutcome {
        match self.policy.authorize(actor, action.permission()) {
            Decision::Deny(reason) => {
                return self.outcome(
                    actor,
                    &action,
                    now_unix,
                    OutcomeStatus::Denied,
                    reason,
                    Effect::None,
                );
            }
            Decision::RequireConfirmation if !confirmed => {
                return self.outcome(
                    actor,
                    &action,
                    now_unix,
                    OutcomeStatus::NeedsConfirmation,
                    format!(
                        "user confirmation required to {}",
                        action.permission().label()
                    ),
                    Effect::None,
                );
            }
            _ => {}
        }

        match &action {
            Action::ReadDevices => {
                let msg = format!(
                    "{} adapter(s), {} USB, {} printer(s), {} scanner(s), {} camera(s), {} pen(s), {} paired Bluetooth",
                    self.snapshot.adapters.len(),
                    self.snapshot.usb_devices.len(),
                    self.snapshot.printers.len(),
                    self.snapshot.scanners.len(),
                    self.snapshot.cameras.len(),
                    self.snapshot.pens.len(),
                    self.pairing.paired().len(),
                );
                self.outcome(
                    actor,
                    &action,
                    now_unix,
                    OutcomeStatus::Applied,
                    msg,
                    Effect::None,
                )
            }
            Action::SetBluetoothEnabled(on) => {
                self.config.bluetooth_enabled = *on;
                if !*on {
                    self.config.bluetooth_discoverable = false;
                }
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!(
                        "Bluetooth {} (core backend applies it)",
                        if *on { "on" } else { "off" }
                    ),
                )
            }
            Action::SetBluetoothDiscoverable(on) => {
                if *on && !self.config.bluetooth_enabled {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        "Bluetooth is off; cannot become discoverable".into(),
                    );
                }
                self.config.bluetooth_discoverable = *on;
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!(
                        "Discoverable {} (bluetoothctl applies it on confirm)",
                        if *on { "on" } else { "off" }
                    ),
                )
            }
            Action::StartBluetoothScan => {
                if !self.config.bluetooth_enabled {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        "Bluetooth is off; scan not started".into(),
                    );
                }
                let timeout = self.config.bluetooth_scan_timeout_secs;
                self.backend(
                    actor,
                    &action,
                    now_unix,
                    "Scan queued for the bluetoothctl backend executor".into(),
                    Effect::RequestBluetoothScan {
                        timeout_secs: timeout,
                    },
                )
            }
            Action::PairBluetooth { address }
            | Action::ConnectBluetooth { address }
            | Action::DisconnectBluetooth { address }
            | Action::ForgetBluetooth { address } => {
                let Some(addr) = normalize_mac_address(address) else {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("bad Bluetooth address: {address}"),
                    );
                };
                let Some(dev) = self.pairing.get(&addr) else {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("unknown Bluetooth device {addr}; scan first"),
                    );
                };
                let (state, name) = (dev.state, dev.name.clone());
                match &action {
                    Action::PairBluetooth { .. } => {
                        if dev_is_paired(state) {
                            return self.invalid(
                                actor,
                                &action,
                                now_unix,
                                format!("{name} is already paired"),
                            );
                        }
                        self.backend(
                            actor,
                            &action,
                            now_unix,
                            format!("Pairing with {name} queued for bluetoothctl; not paired until it confirms"),
                            Effect::BluezPair { address: addr },
                        )
                    }
                    Action::ConnectBluetooth { .. } => {
                        if !dev_is_paired(state) {
                            return self.invalid(
                                actor,
                                &action,
                                now_unix,
                                format!("{name} is not paired; pair it first"),
                            );
                        }
                        self.backend(
                            actor,
                            &action,
                            now_unix,
                            format!("Connect to {name} queued for bluetoothctl"),
                            Effect::BluezConnect { address: addr },
                        )
                    }
                    Action::DisconnectBluetooth { .. } => {
                        if state != PairingState::Connected {
                            return self.invalid(
                                actor,
                                &action,
                                now_unix,
                                format!("{name} is not connected"),
                            );
                        }
                        self.backend(
                            actor,
                            &action,
                            now_unix,
                            format!("Disconnect {name} queued for bluetoothctl"),
                            Effect::BluezDisconnect { address: addr },
                        )
                    }
                    _ => self.backend(
                        actor,
                        &action,
                        now_unix,
                        format!(
                            "Forget {name} queued for bluetoothctl; still in pairing list until it confirms"
                        ),
                        Effect::BluezForget { address: addr },
                    ),
                }
            }
            Action::SetAutoplayEnabled(on) => {
                self.config.autoplay_enabled = *on;
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!(
                        "AutoPlay {} (stored; mount-event wiring pending)",
                        if *on { "on" } else { "off" }
                    ),
                )
            }
            Action::SetAutoplay { media, action: ap } => {
                self.config.set_autoplay(*media, *ap);
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!("AutoPlay {}: {} (stored)", media.label(), ap.label()),
                )
            }
            Action::SetDefault { kind, id } => {
                if !matches!(
                    kind,
                    DeviceKind::Printer
                        | DeviceKind::Scanner
                        | DeviceKind::Camera
                        | DeviceKind::Pen
                        | DeviceKind::Bluetooth
                ) {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("{} cannot have a pinned default", kind.label()),
                    );
                }
                if let Some(id) = id {
                    if !valid_device_id(id) {
                        return self.invalid(
                            actor,
                            &action,
                            now_unix,
                            format!("not a valid device id: {id}"),
                        );
                    }
                    let present = if *kind == DeviceKind::Bluetooth {
                        self.pairing.get(id).is_some()
                    } else {
                        self.snapshot.find(*kind, id).is_some()
                    };
                    if !present {
                        return self.invalid(
                            actor,
                            &action,
                            now_unix,
                            format!("no {} with id {id} is currently present", kind.label()),
                        );
                    }
                }
                let normalized = match (kind, id) {
                    (DeviceKind::Bluetooth, Some(id)) => {
                        normalize_mac_address(id).or(id.clone().into())
                    }
                    _ => id.clone(),
                };
                self.config.set_default_id(*kind, normalized);
                if *kind == DeviceKind::Printer && id.is_some() {
                    self.config.let_system_manage_printer = false;
                }
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!(
                        "Default {}: {} (stored)",
                        kind.label().to_ascii_lowercase(),
                        id.as_deref().unwrap_or("first available")
                    ),
                )
            }
            Action::SetLetSystemManagePrinter(on) => {
                self.config.let_system_manage_printer = *on;
                self.stored(
                    actor,
                    &action,
                    now_unix,
                    format!("Let system manage default printer: {on} (stored)"),
                )
            }
            Action::AddPrinter => self.backend(
                actor,
                &action,
                now_unix,
                "Printer discovery queued for CUPS (lpinfo -v); no queue created by discovery"
                    .into(),
                Effect::CupsAddPrinter,
            ),
            Action::RemovePrinter { id } | Action::TestPrint { id } => {
                if self.snapshot.find(DeviceKind::Printer, id).is_none() {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("no printer with id {id} is currently present"),
                    );
                }
                match &action {
                    Action::RemovePrinter { .. } => self.backend(
                        actor,
                        &action,
                        now_unix,
                        "Remove printer queued for CUPS (lpadmin -x)".into(),
                        Effect::CupsRemovePrinter { id: id.clone() },
                    ),
                    _ => self.backend(
                        actor,
                        &action,
                        now_unix,
                        "Test page queued for CUPS (lp)".into(),
                        Effect::CupsTestPage { id: id.clone() },
                    ),
                }
            }
            Action::ScanDocument { id } => {
                if self.snapshot.find(DeviceKind::Scanner, id).is_none() {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("no scanner with id {id} is currently present"),
                    );
                }
                self.backend(
                    actor,
                    &action,
                    now_unix,
                    "Scan queued for SANE (scanimage)".into(),
                    Effect::SaneScan { id: id.clone() },
                )
            }
            Action::CameraPreview { id } => {
                if self.snapshot.find(DeviceKind::Camera, id).is_none() {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("no camera with id {id} is currently present"),
                    );
                }
                self.backend(
                    actor,
                    &action,
                    now_unix,
                    "Camera probe queued for v4l2-ctl; camera not opened for preview".into(),
                    Effect::CameraPreview { id: id.clone() },
                )
            }
            Action::CalibratePen { id } => {
                if self.snapshot.find(DeviceKind::Pen, id).is_none() {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("no pen with id {id} is currently present"),
                    );
                }
                self.backend(
                    actor,
                    &action,
                    now_unix,
                    "Pen enumeration queued for libinput; calibration is compositor work".into(),
                    Effect::PenCalibrate { id: id.clone() },
                )
            }
            Action::EjectUsb { id } => {
                if !self.snapshot.usb_devices.iter().any(|d| &d.id == id) {
                    return self.invalid(
                        actor,
                        &action,
                        now_unix,
                        format!("no USB device with id {id} is currently present"),
                    );
                }
                self.backend(
                    actor,
                    &action,
                    now_unix,
                    "Eject queued for udisksctl power-off".into(),
                    Effect::EjectUsb { id: id.clone() },
                )
            }
        }
    }
}

fn dev_is_paired(state: PairingState) -> bool {
    matches!(state, PairingState::Paired | PairingState::Connected)
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

// ---------------------------------------------------------------------
// Host executor round 2: Devices settings -> host
// ---------------------------------------------------------------------
// Per-device actions already have `execute_effect`; this applies
// the stored Devices page preferences. Linux: bluetoothctl power/
// discoverable (rfkill fallback for power), GNOME media-handling
// automount/autorun, CUPS default printer via lpoptions. Windows:
// Explorer AutoplayHandlers values, camera/microphone consent,
// Bluetooth radio is a device-class toggle with no stock command
// and is refused. macOS: Bluetooth/default-printer have no stock
// unprivileged writer (blueutil/lpoptions are not stock for the
// radio; CUPS lpoptions is, and is used). Pen pressure/left-handed,
// default scanner/camera/pen/Bluetooth-audio pins and USB
// notification policy are Crabby/compositor behaviour, refused.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn autoplay_gnome(action: AutoplayAction) -> bool {
    // GNOME media-handling only distinguishes open vs never.
    matches!(
        action,
        AutoplayAction::OpenFolder | AutoplayAction::PlayMedia | AutoplayAction::ImportPhotos
    )
}

pub fn apply_devices_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &DevicesConfig,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.command_any(
                runner,
                "bluetooth power",
                &[
                    &[
                        "bluetoothctl",
                        "power",
                        if s.bluetooth_enabled { "on" } else { "off" },
                    ],
                    &[
                        "rfkill",
                        if s.bluetooth_enabled {
                            "unblock"
                        } else {
                            "block"
                        },
                        "bluetooth",
                    ],
                ],
            );
            if s.bluetooth_enabled {
                a.command(
                    runner,
                    "bluetooth discoverable",
                    &[
                        "bluetoothctl",
                        "discoverable",
                        if s.bluetooth_discoverable {
                            "on"
                        } else {
                            "off"
                        },
                    ],
                );
            } else if s.bluetooth_discoverable {
                a.leg_refused(
                    "bluetooth discoverable",
                    "Bluetooth is off; discoverable cannot be applied until the radio is on",
                );
            }
            let media = "org.gnome.desktop.media-handling";
            a.gsettings_bool(
                runner,
                "automount removable media",
                media,
                "automount",
                s.autoplay_enabled,
            );
            a.gsettings_bool(
                runner,
                "open removable media on insert",
                media,
                "automount-open",
                s.autoplay_enabled && autoplay_gnome(s.autoplay_removable_drive),
            );
            a.gsettings_bool(
                runner,
                "never autorun programs from media",
                media,
                "autorun-never",
                !s.autoplay_enabled || s.autoplay_removable_drive == AutoplayAction::DoNothing,
            );
            a.gsettings_bool(
                runner,
                "camera privacy indicator",
                "org.gnome.desktop.privacy",
                "disable-camera",
                !s.camera_privacy_indicator,
            );
            match &s.default_printer_id {
                Some(id) if !s.let_system_manage_printer && valid_host_token(id) => {
                    let dest = format!("-d{id}");
                    a.command(runner, "default printer", &["lpoptions", &dest]);
                }
                Some(_) if s.let_system_manage_printer => a.leg_refused(
                    "default printer",
                    "system-managed printer selected; CUPS default left alone",
                ),
                Some(_) => a.leg_refused(
                    "default printer",
                    "printer id is not a safe CUPS destination token",
                ),
                None => {}
            }
            a.leg_refused("per-media autoplay actions",
                "GNOME media-handling has one automount policy, not per-media-type actions; Crabby shell keeps the detail");
        }
        OsKind::Windows => {
            let autoplay =
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers";
            a.reg_dword(
                runner,
                "autoplay master switch",
                autoplay,
                "DisableAutoplay",
                u32::from(!s.autoplay_enabled),
            );
            let consent = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
            a.reg_string(
                runner,
                "camera consent",
                &format!(r"{consent}\webcam"),
                "Value",
                if s.camera_privacy_indicator {
                    "Allow"
                } else {
                    "Deny"
                },
            );
            a.leg_refused(
                "bluetooth power/discoverable",
                "Windows Bluetooth radio toggling needs the device-class API; no stock command",
            );
            a.leg_refused(
                "per-media autoplay actions",
                "per-media handlers are registered handler GUIDs; not guessing GUIDs",
            );
            a.leg_refused(
                "default printer",
                "Windows default printer is a per-user device GUID value; not guessing GUIDs",
            );
        }
        OsKind::MacOs => {
            match &s.default_printer_id {
                Some(id) if !s.let_system_manage_printer && valid_host_token(id) => {
                    let dest = format!("-d{id}");
                    a.command(runner, "default printer", &["lpoptions", &dest]);
                }
                Some(_) if s.let_system_manage_printer => a.leg_refused(
                    "default printer",
                    "system-managed printer selected; CUPS default left alone",
                ),
                Some(_) => a.leg_refused(
                    "default printer",
                    "printer id is not a safe CUPS destination token",
                ),
                None => a.leg_refused(
                    "devices settings",
                    "macOS Bluetooth/autoplay/camera settings have no stock unprivileged writer",
                ),
            }
            if s.default_printer_id.is_some() {
                a.leg_refused(
                    "bluetooth/autoplay/camera settings",
                    "macOS Bluetooth/autoplay/camera settings have no stock unprivileged writer",
                );
            }
        }
        OsKind::Other => {
            a.leg_refused(
                "devices settings",
                "no host devices backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused("pen pressure and left-handed pen",
            "pen tuning is a compositor/driver setting with no stock writer; Crabby compositor applies it");
        a.leg_refused("default scanner/camera/pen/bluetooth-audio pins",
            "no stock host default-device setting for these classes; Crabby shell resolves defaults");
        a.leg_refused(
            "USB connection notifications",
            "Crabby-shell notification policy with no host setting",
        );
        if s.bluetooth_scan_timeout_secs != 0 && os == OsKind::Linux {
            a.leg_refused(
                "bluetooth scan timeout",
                "BlueZ scan timeout is a daemon config value, not a bluetoothctl setting",
            );
        }
    }
    a.finish("Devices")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_devices_bluetooth_media_and_printer() {
        let mut s = DevicesConfig::default();
        s.default_printer_id = Some("OfficeJet".into());
        s.let_system_manage_printer = false;
        let probe = apply_devices_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
            mock = mock.on(&refs, CommandOutput::ok(""));
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock.on(
                    &["gsettings", "get", &argv[2], &argv[3]],
                    CommandOutput::ok(format!("{}\n", argv[4])),
                );
            }
        }
        let out = apply_devices_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 6, "{}", out.message);
        assert!(out
            .attempted
            .iter()
            .any(|a| a == &vec!["lpoptions".to_string(), "-dOfficeJet".to_string()]));
        assert!(out.message.contains("pen pressure"), "{}", out.message);
    }

    #[test]
    fn windows_mac_other_devices_honesty() {
        let s = DevicesConfig::default();
        let out = apply_devices_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("bluetooth power"), "{}", out.message);
        let out = apply_devices_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert_eq!(out.status, HostStatus::Refused);
        let out = apply_devices_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str, name: &str, kind: DeviceKind) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            kind,
            status: DeviceStatus::Available,
            detail: String::new(),
            vendor_id: None,
            product_id: None,
            battery_pct: None,
            source: "test".into(),
        }
    }

    #[test]
    fn mac_normalization() {
        assert_eq!(
            normalize_mac_address("aa:bb:cc:dd:ee:ff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(
            normalize_mac_address("AA-BB-CC-DD-EE-FF").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(
            normalize_mac_address("aabbccddeeff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(normalize_mac_address("aa:bb:cc"), None);
        assert_eq!(normalize_mac_address("zz:bb:cc:dd:ee:ff"), None);
        assert_eq!(normalize_mac_address(""), None);
    }

    #[test]
    fn config_roundtrip_and_lenient_fallbacks() {
        let mut c = DevicesConfig::default();
        c.bluetooth_discoverable = true;
        c.autoplay_camera_card = AutoplayAction::ImportPhotos;
        c.default_printer_id = Some("1-2".into());
        c.default_bluetooth_audio_id = Some("aa:bb:cc:dd:ee:ff".into());
        let back = DevicesConfig::parse(&c.to_text());
        assert_eq!(
            back.default_bluetooth_audio_id.as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(back.autoplay_camera_card, AutoplayAction::ImportPhotos);
        assert_eq!(back.default_printer_id.as_deref(), Some("1-2"));
        // Corrupt values fall back / clamp, never panic.
        let bad = DevicesConfig::parse(
            "devices.bluetooth_scan_timeout_secs=9999\ndevices.autoplay_phone=explode\ndevices.bluetooth_enabled=maybe\nnonsense\n",
        );
        assert_eq!(bad.bluetooth_scan_timeout_secs, 120);
        assert_eq!(bad.autoplay_phone, AutoplayAction::Ask);
        assert!(bad.bluetooth_enabled);
        // Bluetooth off forces discoverable off when sanitized.
        let off = DevicesConfig::parse(
            "devices.bluetooth_enabled=false\ndevices.bluetooth_discoverable=true\n",
        );
        assert!(!off.bluetooth_discoverable);
        // Unsafe ids are dropped, not stored.
        let evil = DevicesConfig::parse("devices.default_camera_id=../../etc/passwd;rm\n");
        assert_eq!(evil.default_camera_id, None);
    }

    #[test]
    fn config_checked_and_validation() {
        assert!(DevicesConfig::parse_checked(&DevicesConfig::default().to_text()).is_ok());
        let errs = DevicesConfig::parse_checked(
            "devices.bluetooth_scan_timeout_secs=5\ndevices.autoplay_phone=explode\ndevices.bogus=true\n",
        )
        .unwrap_err();
        assert_eq!(errs.len(), 3, "{errs:?}");
        // Warnings: discoverable + autoplay-without-asking.
        let mut c = DevicesConfig::default();
        c.bluetooth_discoverable = true;
        c.autoplay_removable_drive = AutoplayAction::OpenFolder;
        let report = c.validate();
        assert!(report.is_valid());
        assert_eq!(report.warnings.len(), 2);
        // Error: bad pinned Bluetooth default.
        c.default_bluetooth_audio_id = Some("not-a-mac".into());
        assert!(!c.validate().is_valid());
        // Pinned-but-absent default warns against a snapshot.
        let mut c = DevicesConfig::default();
        c.default_camera_id = Some("video9".into());
        let report = c.validate_with_snapshot(&Snapshot::default());
        assert!(report.is_valid() && report.warnings.len() == 1);
    }

    #[test]
    fn pairing_list_lifecycle() {
        let mut list = PairingList::default();
        list.upsert_discovered(
            "aa:bb:cc:dd:ee:01",
            "Buds",
            "audio-headphones",
            Some(-80),
            100,
        )
        .unwrap();
        list.upsert_discovered("aa:bb:cc:dd:ee:02", "Mouse", "input-mouse", Some(-50), 100)
            .unwrap();
        // Re-discovery updates in place, no duplicate.
        list.upsert_discovered("AA:BB:CC:DD:EE:01", "Buds Pro", "", Some(-60), 110)
            .unwrap();
        assert_eq!(list.devices().len(), 2);
        assert_eq!(list.get("aa:bb:cc:dd:ee:01").unwrap().name, "Buds Pro");
        assert_eq!(
            list.get("aa:bb:cc:dd:ee:01").unwrap().kind,
            BluetoothKind::Audio
        );
        assert!(list.upsert_discovered("nope", "X", "", None, 0).is_err());
        // Cannot connect before pairing; pairing flow works.
        assert!(list
            .apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Connected)
            .is_err());
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::PairingStarted)
            .unwrap();
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Paired { trusted: true })
            .unwrap();
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Connected)
            .unwrap();
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Battery { pct: 250 })
            .unwrap();
        assert_eq!(
            list.get("AA:BB:CC:DD:EE:01").unwrap().battery_pct,
            Some(100)
        );
        // Connected sorts first; search finds by kind.
        assert_eq!(list.sorted()[0].name, "Buds Pro");
        assert_eq!(list.search("input").len(), 1);
        assert_eq!(list.paired().len(), 1);
        assert_eq!(list.discovered().len(), 1);
        // Disconnect returns to Paired; forget removes.
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Disconnected)
            .unwrap();
        assert_eq!(
            list.get("AA:BB:CC:DD:EE:01").unwrap().state,
            PairingState::Paired
        );
        list.apply_backend_event("AA:BB:CC:DD:EE:01", BackendEvent::Forgotten)
            .unwrap();
        assert!(list.get("AA:BB:CC:DD:EE:01").is_none());
        // Prune drops stale unpaired only.
        list.upsert_discovered("aa:bb:cc:dd:ee:03", "Old", "", None, 0)
            .unwrap();
        assert_eq!(list.prune_stale(10_000, 300), 2);
    }

    #[test]
    fn usb_classification_and_parsers() {
        assert_eq!(classify_usb(Some(0x07), "LaserJet"), DeviceKind::Printer);
        assert_eq!(classify_usb(Some(0x0e), "Webcam"), DeviceKind::Camera);
        assert_eq!(classify_usb(Some(0x08), "Flash"), DeviceKind::Storage);
        assert_eq!(
            classify_usb(Some(0xff), "Flatbed Scanner"),
            DeviceKind::Scanner
        );
        assert_eq!(classify_usb(Some(0x03), "Wacom Intuos"), DeviceKind::Pen);
        assert_eq!(classify_usb(None, "Thing"), DeviceKind::Usb);
        assert_eq!(usb_speed_label("5000").as_deref(), Some("5 Gbit/s"));
        assert_eq!(usb_speed_label("480").as_deref(), Some("480 Mbit/s"));
        assert_eq!(usb_speed_label("junk"), None);
        let pairs = parse_uevent("HID_NAME=Wacom Pen\nHID_ID=0003:056A:0374\n");
        assert_eq!(uevent_get(&pairs, "HID_NAME"), Some("Wacom Pen"));
        assert_eq!(classify_bluetooth("audio-speaker"), BluetoothKind::Audio);
        assert_eq!(classify_bluetooth("input-keyboard"), BluetoothKind::Input);
        assert_eq!(classify_bluetooth("mystery"), BluetoothKind::Unknown);
    }

    // Linux sysfs fixture: entry names contain ':' (1-1:1.0,
    // hid-aa:bb), which are invalid Windows filenames.
    #[cfg(unix)]
    #[test]
    fn sysfs_fixture_snapshot() {
        let root = std::env::temp_dir().join(format!("crabby-devices-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write("class/bluetooth/hci0/address", "11:22:33:44:55:66\n");
        write("class/rfkill/rfkill0/type", "bluetooth\n");
        write("class/rfkill/rfkill0/soft", "1\n");
        write("class/rfkill/rfkill0/hard", "0\n");
        // USB printer (class 07), scanner (name), camera (class 0e),
        // storage (class 08), plus an interface node to skip.
        for (id, class, product) in [
            ("1-1", "07", "LaserJet Pro"),
            ("1-2", "ff", "Flatbed Scanner 2000"),
            ("1-3", "0e", "HD Webcam"),
            ("1-4", "08", "USB Flash Drive"),
        ] {
            write(&format!("bus/usb/devices/{id}/idVendor"), "03f0\n");
            write(&format!("bus/usb/devices/{id}/idProduct"), "1234\n");
            write(
                &format!("bus/usb/devices/{id}/bDeviceClass"),
                &format!("{class}\n"),
            );
            write(
                &format!("bus/usb/devices/{id}/product"),
                &format!("{product}\n"),
            );
            write(&format!("bus/usb/devices/{id}/speed"), "480\n");
        }
        write("bus/usb/devices/1-1:1.0/idVendor", "03f0\n");
        write("class/usbmisc/lp0/uevent", "DEVNAME=usb/lp0\n");
        write("class/video4linux/video0/name", "HD Webcam\n");
        write("class/input/event5/device/name", "Wacom Intuos Pen\n");
        write("class/input/event6/device/name", "AT Translated Keyboard\n");
        write("class/power_supply/hid-aa:bb/type", "Battery\n");
        write("class/power_supply/hid-aa:bb/capacity", "73\n");
        write("class/power_supply/hid-aa:bb/model_name", "Buds Pro\n");
        write("class/power_supply/hid-aa:bb/scope", "Device\n");
        write("class/power_supply/AC/type", "Mains\n");

        let snap = read_snapshot_from(&root);
        assert_eq!(snap.adapters.len(), 1);
        assert_eq!(
            snap.adapters[0].address.as_deref(),
            Some("11:22:33:44:55:66")
        );
        assert!(snap.bluetooth_blocked());
        assert_eq!(snap.usb_devices.len(), 4);
        assert_eq!(snap.printers.len(), 2); // USB class + lp0 node
        assert_eq!(snap.scanners.len(), 1);
        assert!(snap.scanners[0].detail.contains("SANE not read"));
        assert_eq!(snap.cameras.len(), 1);
        assert_eq!(snap.cameras[0].id, "video0");
        assert_eq!(snap.pens.len(), 1);
        assert_eq!(snap.batteries.len(), 1);
        assert_eq!(snap.batteries[0].battery_pct, Some(73));
        assert!(snap.notes.iter().any(|n| n.contains("CUPS")));
        let _ = std::fs::remove_dir_all(&root);

        // Missing sysfs entirely: notes, no panic, empty lists.
        let empty = read_snapshot_from(Path::new("/nonexistent-crabby-sysfs"));
        assert!(empty.adapters.is_empty() && empty.usb_devices.is_empty());
        assert!(empty.notes.iter().any(|n| n.contains("Bluetooth")));
    }

    #[test]
    fn defaults_resolution() {
        let mut snap = Snapshot::default();
        snap.printers = vec![
            device("lp0", "Printer A", DeviceKind::Printer),
            device("1-1", "Printer B", DeviceKind::Printer),
        ];
        snap.cameras = vec![device("video0", "Cam", DeviceKind::Camera)];
        let mut cfg = DevicesConfig::default();
        // System-managed printer: candidate, honestly labelled.
        let res = resolve_default(&cfg, &snap, DeviceKind::Printer);
        assert_eq!(res.source, DefaultSource::SystemManagedCandidate);
        assert_eq!(res.device_id.as_deref(), Some("lp0"));
        // Pinned + present = explicit.
        cfg.let_system_manage_printer = false;
        cfg.default_printer_id = Some("1-1".into());
        let res = resolve_default(&cfg, &snap, DeviceKind::Printer);
        assert_eq!(
            (res.source, res.device_name.as_deref()),
            (DefaultSource::Explicit, Some("Printer B"))
        );
        // Pinned but unplugged = fallback to first available.
        cfg.default_printer_id = Some("gone".into());
        let res = resolve_default(&cfg, &snap, DeviceKind::Printer);
        assert_eq!(res.source, DefaultSource::Fallback);
        // Nothing present = none.
        let res = resolve_default(&cfg, &snap, DeviceKind::Scanner);
        assert_eq!((res.source, res.device_id), (DefaultSource::None, None));
    }

    #[test]
    fn rows_cover_every_section_honestly() {
        let cfg = DevicesConfig::default();
        let snap = Snapshot::default();
        let pairing = PairingList::default();
        for section in Section::ALL {
            let r = rows(section, &cfg, &snap, &pairing);
            assert!(r.len() >= 3, "{} has {} rows", section.label(), r.len());
            assert_eq!(Section::from_id(section.id()), Some(section));
            // Backend-required rows must say so in the description.
            for row in &r {
                if row.support == Support::BackendRequired {
                    assert!(
                        row.desc.contains("backend")
                            || row.desc.contains("bluetoothctl")
                            || row.desc.contains("CUPS")
                            || row.desc.contains("SANE")
                            || row.desc.contains("v4l2")
                            || row.desc.contains("libinput")
                            || row.desc.contains("udisksctl")
                            || row.desc.contains("pairing list"),
                        "{}: {}",
                        row.id,
                        row.desc
                    );
                }
            }
        }
        let bt = rows(Section::Bluetooth, &cfg, &snap, &pairing);
        assert!(bt
            .iter()
            .any(|r| r.id == "bluetooth.scan" && r.support == Support::BackendRequired));
        let ap = rows(Section::Autoplay, &cfg, &snap, &pairing);
        assert_eq!(ap.len(), 6); // master toggle + 5 media choices
    }

    #[test]
    fn agent_permissions_confirmation_and_audit() {
        let mut snap = Snapshot::default();
        snap.cameras = vec![device("video0", "Cam", DeviceKind::Camera)];
        let mut state = DevicesState::new(DevicesConfig::default(), snap);
        state
            .pairing
            .upsert_discovered("aa:bb:cc:dd:ee:01", "Buds", "audio-headphones", None, 0)
            .unwrap();
        let agent = Actor::Agent("crabby".into());

        // Default policy: agent read allowed, everything else denied.
        let out = state.apply_action(&agent, Action::ReadDevices, false, 1);
        assert_eq!(out.status, OutcomeStatus::Applied);
        let out = state.apply_action(
            &agent,
            Action::PairBluetooth {
                address: "AA:BB:CC:DD:EE:01".into(),
            },
            true,
            2,
        );
        assert_eq!(out.status, OutcomeStatus::Denied);
        // Denial changed nothing.
        assert_eq!(
            state.pairing.get("AA:BB:CC:DD:EE:01").unwrap().state,
            PairingState::Discovered
        );

        // Grant pairing: still needs user confirmation (sensitive).
        state.policy.agent_pair_bluetooth = true;
        let out = state.apply_action(
            &agent,
            Action::PairBluetooth {
                address: "AA:BB:CC:DD:EE:01".into(),
            },
            false,
            3,
        );
        assert_eq!(out.status, OutcomeStatus::NeedsConfirmation);
        // Confirmed: backend-required, NOT fake-paired.
        let out = state.apply_action(
            &agent,
            Action::PairBluetooth {
                address: "AA:BB:CC:DD:EE:01".into(),
            },
            true,
            4,
        );
        assert_eq!(out.status, OutcomeStatus::BackendRequired);
        assert_eq!(
            out.effect,
            Effect::BluezPair {
                address: "AA:BB:CC:DD:EE:01".into()
            }
        );
        assert_eq!(
            state.pairing.get("AA:BB:CC:DD:EE:01").unwrap().state,
            PairingState::Discovered
        );

        // Camera is sensitive too; user needs no confirmation flag.
        let out = state.apply_action(
            &Actor::User,
            Action::CameraPreview {
                id: "video0".into(),
            },
            false,
            5,
        );
        assert_eq!(out.status, OutcomeStatus::BackendRequired);
        assert!(out.message.contains("not opened"));

        // Every attempt audited, in order, exportable.
        let statuses: Vec<&str> = state
            .audit
            .entries()
            .iter()
            .map(|e| e.status.as_str())
            .collect();
        assert_eq!(
            statuses,
            [
                "applied",
                "denied",
                "needs-confirmation",
                "backend-required",
                "backend-required"
            ]
        );
        assert_eq!(state.audit.export_text().lines().count(), 5);
        assert!(state.audit.entries()[1].actor.starts_with("agent:"));
    }

    #[test]
    fn preference_actions_store_and_validate() {
        let mut snap = Snapshot::default();
        snap.printers = vec![device("lp0", "Printer A", DeviceKind::Printer)];
        let mut state = DevicesState::new(DevicesConfig::default(), snap);
        let user = Actor::User;

        let out = state.apply_action(&user, Action::SetBluetoothEnabled(false), false, 1);
        assert_eq!(
            (out.status, out.effect),
            (OutcomeStatus::StoredPreference, Effect::PersistConfig)
        );
        // Discoverable while off is invalid; scan while off too.
        let out = state.apply_action(&user, Action::SetBluetoothDiscoverable(true), false, 2);
        assert_eq!(out.status, OutcomeStatus::Invalid);
        let out = state.apply_action(&user, Action::StartBluetoothScan, false, 3);
        assert_eq!(out.status, OutcomeStatus::Invalid);
        state.apply_action(&user, Action::SetBluetoothEnabled(true), false, 4);
        let out = state.apply_action(&user, Action::StartBluetoothScan, false, 5);
        assert_eq!(out.status, OutcomeStatus::BackendRequired);
        assert_eq!(
            out.effect,
            Effect::RequestBluetoothScan { timeout_secs: 30 }
        );

        // Defaults: present device pins (and un-manages printer),
        // absent device is rejected, clearing works.
        let out = state.apply_action(
            &user,
            Action::SetDefault {
                kind: DeviceKind::Printer,
                id: Some("lp0".into()),
            },
            false,
            6,
        );
        assert_eq!(out.status, OutcomeStatus::StoredPreference);
        assert!(!state.config.let_system_manage_printer);
        let out = state.apply_action(
            &user,
            Action::SetDefault {
                kind: DeviceKind::Printer,
                id: Some("nope".into()),
            },
            false,
            7,
        );
        assert_eq!(out.status, OutcomeStatus::Invalid);
        assert_eq!(state.config.default_printer_id.as_deref(), Some("lp0"));
        let out = state.apply_action(
            &user,
            Action::SetAutoplay {
                media: AutoplayMedia::CameraCard,
                action: AutoplayAction::ImportPhotos,
            },
            false,
            8,
        );
        assert_eq!(out.status, OutcomeStatus::StoredPreference);
        assert_eq!(
            state.config.autoplay_for(AutoplayMedia::CameraCard),
            AutoplayAction::ImportPhotos
        );
        // Backend stubs for absent hardware are invalid, not queued.
        let out = state.apply_action(&user, Action::EjectUsb { id: "9-9".into() }, false, 9);
        assert_eq!(out.status, OutcomeStatus::Invalid);
        let out = state.apply_action(&user, Action::AddPrinter, false, 10);
        assert_eq!(out.status, OutcomeStatus::BackendRequired);
        assert!(state.snapshot.printers.len() == 1, "no fake queue created");
    }

    #[test]
    fn audit_log_is_bounded() {
        let mut state = DevicesState::default();
        state.audit.max = 3;
        for i in 0..5 {
            state.apply_action(&Actor::User, Action::ReadDevices, false, i);
        }
        assert_eq!(state.audit.entries().len(), 3);
        assert_eq!(state.audit.entries()[0].seq, 3);
    }

    #[test]
    fn effect_executor_runs_allowlisted_backends() {
        use crate::settings_backends::{CommandOutput, MockRunner};
        let sysfs = Path::new("/nonexistent-sysfs");
        // Scan: parses + dedupes discovered devices.
        let runner = MockRunner::new().on(
            &["bluetoothctl", "--timeout", "30", "scan", "on"],
            CommandOutput::ok(
                "[NEW] Device AA:BB:CC:DD:EE:01 Buds\nDevice AA:BB:CC:DD:EE:01 Buds\n[NEW] Device 11:22:33:44:55:66 Keyboard\n",
            ),
        );
        let out = execute_effect(
            &Effect::RequestBluetoothScan { timeout_secs: 30 },
            &runner,
            sysfs,
            None,
        );
        assert!(out.applied(), "{}", out.message);
        assert_eq!(out.discovered.len(), 2);
        assert!(out.message.contains("Buds"));
        // bluetoothctl exit-0 failure is caught from its words.
        let runner = MockRunner::new().on(
            &["bluetoothctl", "pair", "AA:BB:CC:DD:EE:01"],
            CommandOutput::ok("Failed to pair: org.bluez.Error.AuthenticationFailed"),
        );
        let out = execute_effect(
            &Effect::BluezPair {
                address: "aa-bb-cc-dd-ee-01".into(),
            },
            &runner,
            sysfs,
            None,
        );
        assert_eq!(out.status, EffectStatus::Failed);
        // Missing tool: unavailable, nothing changed.
        let runner = MockRunner::new();
        let out = execute_effect(&Effect::CupsAddPrinter, &runner, sysfs, None);
        assert_eq!(out.status, EffectStatus::Unavailable);
        // CUPS discovery lists URIs, creates no queue.
        let runner = MockRunner::new().on(
            &["lpinfo", "-v"],
            CommandOutput::ok("network ipp://printer.local/ipp/print\ndirect usb://HP/OfficeJet\n"),
        );
        let out = execute_effect(&Effect::CupsAddPrinter, &runner, sysfs, None);
        assert!(out.applied() && out.message.contains("2 device(s)"));
        assert!(out.message.contains("no queue created"));
        // Hardware ids are refused as queue names before spawning.
        let runner = MockRunner::new();
        let out = execute_effect(
            &Effect::CupsRemovePrinter { id: "lp0".into() },
            &runner,
            sysfs,
            None,
        );
        assert_eq!(out.status, EffectStatus::Refused);
        assert!(runner.calls().is_empty());
        // SANE: discovery without a SANE id, real scan with one.
        let runner = MockRunner::new().on(
            &["scanimage", "-L"],
            CommandOutput::ok("device `epson2:libusb:001:002' is a Epson scanner\n"),
        );
        let out = execute_effect(
            &Effect::SaneScan { id: "1-2".into() },
            &runner,
            sysfs,
            Some(Path::new("/tmp/scan.png")),
        );
        assert!(out.applied() && out.message.contains("epson2:libusb:001:002"));
        let runner = MockRunner::new().on(
            &[
                "scanimage",
                "-d",
                "epson2:libusb:001:002",
                "--format=png",
                "--output-file=/tmp/scan.png",
            ],
            CommandOutput::ok(""),
        );
        let out = execute_effect(
            &Effect::SaneScan {
                id: "epson2:libusb:001:002".into(),
            },
            &runner,
            sysfs,
            Some(Path::new("/tmp/scan.png")),
        );
        assert!(out.applied() && out.message.contains("/tmp/scan.png"));
        // Camera probe counts formats; non-video ids refused.
        let runner = MockRunner::new().on(
            &["v4l2-ctl", "-d", "/dev/video0", "--list-formats-ext"],
            CommandOutput::ok("\t[0]: 'MJPG'\n\t\tPixel Format: 'MJPG'\n\t[1]: 'YUYV'\n\t\tPixel Format: 'YUYV'\n"),
        );
        let out = execute_effect(
            &Effect::CameraPreview {
                id: "video0".into(),
            },
            &runner,
            sysfs,
            None,
        );
        assert!(out.applied() && out.message.contains("2 format(s)"));
        let out = execute_effect(
            &Effect::CameraPreview { id: "1-2".into() },
            &MockRunner::new(),
            sysfs,
            None,
        );
        assert_eq!(out.status, EffectStatus::Refused);
        // Crafted MAC never reaches argv.
        assert!(effect_argv(
            &Effect::BluezPair {
                address: "AA:BB; rm -rf /".into()
            },
            sysfs,
            None
        )
        .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn eject_resolves_usb_block_device_from_sysfs() {
        use crate::settings_backends::{CommandOutput, MockRunner};
        let root = std::env::temp_dir().join(format!("crabby-devices-{}", std::process::id()));
        let block = root.join("bus/usb/devices/1-2/1-2:1.0/host0/target0/block/sdb");
        std::fs::create_dir_all(&block).unwrap();
        std::fs::create_dir_all(block.parent().unwrap().join("sdb1")).unwrap();
        assert_eq!(
            find_usb_block_device(&root, "1-2").as_deref(),
            Some("sdb"),
            "whole disk wins over partition"
        );
        assert_eq!(find_usb_block_device(&root, "../etc"), None);
        let runner = MockRunner::new().on(
            &["udisksctl", "power-off", "-b", "/dev/sdb"],
            CommandOutput::ok("Powering off /dev/sdb"),
        );
        let out = execute_effect(&Effect::EjectUsb { id: "1-2".into() }, &runner, &root, None);
        assert!(out.applied(), "{}", out.message);
        // No block device: refused, nothing spawned.
        let runner = MockRunner::new();
        let out = execute_effect(&Effect::EjectUsb { id: "9-9".into() }, &runner, &root, None);
        assert_eq!(out.status, EffectStatus::Refused);
        assert!(runner.calls().is_empty());
        std::fs::remove_dir_all(&root).ok();
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_usb_speed_refuses_non_finite_negative_and_scientific() {
        for raw in ["NaN", "inf", "-480", "4.8e2", "+480", "0480"] {
            assert_eq!(usb_speed_label(raw), None, "accepted {raw:?}");
        }
    }
}
