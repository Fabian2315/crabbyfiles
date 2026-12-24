//! Windows / macOS settings backends: the non-Linux half of
//! [`crate::settings_backends`], under the same honesty contract.
//!
//! What is real here (stock OS tools only, argv form, validated
//! values, plan/apply separation identical to the Linux module):
//!
//! - **Volume/mute**: macOS `osascript` (`set volume output volume`);
//!   Windows a fixed PowerShell template driving the CoreAudio
//!   `IAudioEndpointVolume` COM interface (Windows ships no volume
//!   CLI). The script is a compile-time constant; the only
//!   interpolated values are a clamped integer percent and a bool
//!   literal, so no user text ever reaches the script.
//! - **Brightness**: Windows WMI (`WmiMonitorBrightnessMethods` via
//!   PowerShell, fixed template + integer). macOS has no stock CLI
//!   that sets an exact level, so it stays stored-only with that
//!   reason instead of faking it with brightness key codes.
//! - **Wi-Fi**: macOS `networksetup -setairportpower <dev>` (device
//!   discovered from `-listallhardwareports`); Windows
//!   `netsh interface set interface name=<adapter>` (adapter name
//!   read from `netsh wlan show interfaces`, strictly validated).
//! - **Bluetooth**: `blueutil` on macOS when the user installed it;
//!   otherwise stored-only (neither OS ships a stock Bluetooth
//!   power CLI). **Airplane mode**: stored-only on both (no stock,
//!   documented CLI; registry/defaults hacks are unreliable).
//! - **Time zone**: Windows `tzutil /s` (IANA names mapped through
//!   the table below; unmapped zones are refused, not guessed),
//!   macOS `systemsetup -settimezone` (admin-mediated, fails
//!   honestly unprivileged). Reads: `tzutil /g`,
//!   `systemsetup -gettimezone`.
//! - **Locale**: macOS `defaults write NSGlobalDomain AppleLocale /
//!   AppleLanguages`; Windows `Set-Culture` (fixed template,
//!   validated tag). Reads: `defaults read`, `Get-Culture`.
//! - **Sleep timeout**: Windows `powercfg /change
//!   standby-timeout-ac`, macOS `pmset -a sleep`.
//! - **Battery / display reads**: `pmset -g batt` and
//!   `system_profiler SPDisplaysDataType` on macOS; `Win32_Battery`
//!   / `Win32_VideoController` CIM queries on Windows. Display
//!   *mode setting* stays stored-only on both (no stock exact CLI).
//! - **Default apps**: Windows protects `UserChoice` with a hash,
//!   so Crabby cannot set defaults directly; the real, honest
//!   action is opening `ms-settings:defaultapps`
//!   ([`plan_open_default_apps_settings`]). macOS: `duti` when
//!   installed, else stored-only.
//!
//! Everything is parser/plan pure and unit-tested with fixtures and
//! [`MockRunner`]. None of it has run on a real Windows or Mac yet;
//! the parsers follow the tools' documented output shapes and the
//! plans are exact argv, but first-run verification on those OSes
//! is still owed (same caveat as the UIA/NSAccessibility bridges).

use crate::settings_backends::{
    plan_airplane, plan_bluetooth, plan_set_timezone, plan_volume, plan_wifi, read_audio_state,
    read_radio_state, read_time_locale, tool_in_dirs, valid_timezone, AudioState, BackendPlan,
    BatteryDetail, Capabilities, CommandRunner, DisplayOutput, RadioState, TimeLocaleState,
};
use crate::settings_display::Platform;
use std::path::PathBuf;

/// Which stock tools exist. Probed from PATH exactly like the Linux
/// [`Capabilities`]; `.exe` spellings are accepted on Windows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolCaps {
    // Windows
    pub powershell: bool,
    pub netsh: bool,
    pub tzutil: bool,
    pub powercfg: bool,
    // macOS
    pub osascript: bool,
    pub networksetup: bool,
    pub systemsetup: bool,
    pub defaults: bool,
    pub pmset: bool,
    pub system_profiler: bool,
    /// Not stock; only planned when the user installed it.
    pub blueutil: bool,
    /// Not stock; only planned when the user installed it.
    pub duti: bool,
    // Linux tools, for the unified `*_for` entry points.
    pub linux: Capabilities,
}

impl ToolCaps {
    pub fn probe(dirs: &[PathBuf]) -> Self {
        let has = |t: &str| tool_in_dirs(t, dirs) || tool_in_dirs(&format!("{t}.exe"), dirs);
        Self {
            powershell: has("powershell") || has("pwsh"),
            netsh: has("netsh"),
            tzutil: has("tzutil"),
            powercfg: has("powercfg"),
            osascript: has("osascript"),
            networksetup: has("networksetup"),
            systemsetup: has("systemsetup"),
            defaults: has("defaults"),
            pmset: has("pmset"),
            system_profiler: has("system_profiler"),
            blueutil: has("blueutil"),
            duti: has("duti"),
            linux: Capabilities::probe(dirs),
        }
    }
    /// All tools present; test fixture.
    pub fn all() -> Self {
        Self {
            powershell: true,
            netsh: true,
            tzutil: true,
            powercfg: true,
            osascript: true,
            networksetup: true,
            systemsetup: true,
            defaults: true,
            pmset: true,
            system_profiler: true,
            blueutil: true,
            duti: true,
            linux: Capabilities {
                wpctl: true,
                pactl: true,
                amixer: true,
                nmcli: true,
                rfkill: true,
                xrandr: true,
                wlr_randr: true,
                xdg_mime: true,
                timedatectl: true,
                localectl: true,
                upower: true,
                ip: true,
                gsettings: true,
                powerprofilesctl: true,
                bluetoothctl: true,
                lpoptions: true,
                xset: true,
            },
        }
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn plan(
    id: &'static str,
    label: String,
    alternatives: Vec<(&'static str, Vec<Vec<String>>)>,
    confirmation_required: bool,
) -> BackendPlan {
    BackendPlan {
        id,
        label,
        alternatives,
        confirmation_required,
    }
}

/// Why a setting can only be stored on this platform, when no real
/// backend exists. `None` means a backend plan should exist (tool
/// presence permitting). UI/agent suffixes use this so "stored"
/// always carries the actual reason, never a bare stub message.
pub fn stored_reason(platform: Platform, id: &str) -> Option<&'static str> {
    match (platform, id) {
        (Platform::MacOs, "display.brightness") => {
            Some("macOS has no stock CLI for exact brightness; preference stored")
        }
        (Platform::Windows, "network.airplane") | (Platform::MacOs, "network.airplane") => {
            Some("no stock airplane-mode CLI on this OS; preference stored")
        }
        (Platform::Windows, "bluetooth.enabled") => {
            Some("Windows has no stock Bluetooth power CLI; preference stored")
        }
        (Platform::MacOs, "bluetooth.enabled") => {
            Some("needs blueutil (not installed); preference stored")
        }
        (Platform::Windows, "display.resolution") | (Platform::MacOs, "display.resolution") => {
            Some("no stock CLI sets an exact display mode on this OS; preference stored")
        }
        (Platform::Windows, "default_apps.browser")
        | (Platform::Windows, "default_apps.mail")
        | (Platform::Windows, "default_apps.files") => Some(
            "Windows protects default-app choices (UserChoice hash); \
             use Settings > Default apps",
        ),
        (Platform::MacOs, "default_apps.browser")
        | (Platform::MacOs, "default_apps.mail")
        | (Platform::MacOs, "default_apps.files") => {
            Some("needs duti (not installed); preference stored")
        }
        (Platform::Windows, "display.night_light") | (Platform::MacOs, "display.night_light") => {
            Some("no stock night-light CLI on this OS; preference stored")
        }
        (Platform::Windows, "sound.system_sounds") | (Platform::MacOs, "sound.system_sounds") => {
            Some("no stock system-sounds CLI on this OS; preference stored")
        }
        (Platform::Windows, "network.metered") | (Platform::MacOs, "network.metered") => {
            Some("metered state is per-network on this OS with no stock CLI; preference stored")
        }
        (Platform::Windows, "power.battery_saver") => Some(
            "Windows battery saver has no stock CLI (powercfg schemes vary); preference stored",
        ),
        (Platform::Windows, "printers.duplex") | (Platform::Windows, "printers.color") => {
            Some("no stock printer-defaults CLI on Windows; preference stored")
        }
        (Platform::Windows, "bluetooth.discoverable") => {
            Some("Windows has no stock Bluetooth discoverable CLI; preference stored")
        }
        (Platform::MacOs, "bluetooth.discoverable") => {
            Some("needs blueutil (not installed); preference stored")
        }
        (Platform::Windows, "time.keyboard_layout") | (Platform::MacOs, "time.keyboard_layout") => {
            Some("no stock CLI switches the keyboard layout exactly; preference stored")
        }
        (Platform::Linux, "power.sleep") => {
            Some("needs gsettings (GNOME power settings); preference stored")
        }
        (Platform::Linux, "power.screen_off") => Some("needs gsettings or xset; preference stored"),
        (Platform::Linux, "display.night_light") | (Platform::Linux, "sound.system_sounds") => {
            Some("needs gsettings (GNOME session settings); preference stored")
        }
        (Platform::Linux, "network.metered") => {
            Some("needs nmcli with an active connection; preference stored")
        }
        (Platform::Linux, "power.battery_saver") => {
            Some("needs powerprofilesctl; preference stored")
        }
        (Platform::Linux, "bluetooth.discoverable") => {
            Some("needs bluetoothctl (BlueZ); preference stored")
        }
        (Platform::Windows, "printers.default") => {
            Some("no stock default-printer CLI on Windows; preference stored")
        }
        (Platform::Linux, "printers.default") | (Platform::MacOs, "printers.default") => {
            Some("needs lpoptions (CUPS); preference stored")
        }
        (Platform::Linux, "printers.duplex") | (Platform::Linux, "printers.color") => {
            Some("needs lpoptions (CUPS); preference stored")
        }
        (Platform::MacOs, "printers.duplex") | (Platform::MacOs, "printers.color") => {
            Some("needs lpoptions (CUPS); preference stored")
        }
        (Platform::MacOs, "power.lid_action") => {
            Some("macOS has no stock lid-close-action CLI; preference stored")
        }
        (Platform::Windows, "power.lid_action") => {
            Some("needs powercfg, and lock-on-lid-close has no powercfg value; preference stored")
        }
        (Platform::Windows, "accounts.lock_after")
        | (Platform::Windows, "accounts.require_password_on_wake") => {
            Some("no stock lock-policy CLI on Windows; preference stored")
        }
        (Platform::Windows, "privacy.location") | (Platform::MacOs, "privacy.location") => {
            Some("no stock location-services CLI on this OS; preference stored")
        }
        (Platform::Windows, "accessibility.reduce_motion")
        | (Platform::Windows, "accessibility.large_cursor")
        | (Platform::MacOs, "accessibility.large_cursor")
        | (Platform::Windows, "accessibility.sticky_keys")
        | (Platform::MacOs, "accessibility.sticky_keys")
        | (Platform::Windows, "accessibility.screen_reader")
        | (Platform::MacOs, "accessibility.screen_reader") => {
            Some("no stock CLI sets this accessibility option exactly; preference stored")
        }
        (
            Platform::Linux,
            "power.lid_action"
            | "accounts.lock_after"
            | "accounts.require_password_on_wake"
            | "privacy.location"
            | "accessibility.reduce_motion"
            | "accessibility.large_cursor"
            | "accessibility.sticky_keys"
            | "accessibility.screen_reader",
        ) => Some("needs gsettings (GNOME session settings); preference stored"),
        (Platform::MacOs, "accounts.lock_after")
        | (Platform::MacOs, "accounts.require_password_on_wake")
        | (Platform::MacOs, "accessibility.reduce_motion") => {
            Some("needs the defaults tool; preference stored")
        }
        (Platform::Other, _) => Some("no backend for this platform; preference stored"),
        _ => None,
    }
}

// ---------- Windows PowerShell fixed templates ----------

/// CoreAudio endpoint-volume interop. Fixed template: `%PCT%` is a
/// clamped integer, `%MUTE%` is `true`/`false`, `%MODE%` is
/// `set`/`get`. Nothing else is ever substituted.
///
/// Vtable order follows the SDK headers: `IMMDeviceEnumerator`
/// (GetDefaultAudioEndpoint is the 2nd method), `IMMDevice`
/// (Activate is the 1st), `IAudioEndpointVolume`
/// (SetMasterVolumeLevelScalar 5th, GetMasterVolumeLevelScalar 7th,
/// SetMute 12th, GetMute 13th). Unused slots are placeholder
/// methods so the offsets are exact.
const WIN_VOLUME_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceEnumerator {
    int _EnumAudioEndpoints();
    int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice device);
    int _GetDevice();
}
[Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDevice {
    int Activate(ref Guid iid, int clsCtx, IntPtr activationParams,
        [MarshalAs(UnmanagedType.IUnknown)] out object iface);
}
[Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioEndpointVolume {
    int _RegisterControlChangeNotify();
    int _UnregisterControlChangeNotify();
    int _GetChannelCount();
    int _SetMasterVolumeLevel();
    int SetMasterVolumeLevelScalar(float level, Guid eventContext);
    int _GetMasterVolumeLevel();
    int GetMasterVolumeLevelScalar(out float level);
    int _SetChannelVolumeLevel();
    int _SetChannelVolumeLevelScalar();
    int _GetChannelVolumeLevel();
    int _GetChannelVolumeLevelScalar();
    int SetMute([MarshalAs(UnmanagedType.Bool)] bool mute, Guid eventContext);
    int GetMute([MarshalAs(UnmanagedType.Bool)] out bool mute);
}
[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
class MMDeviceEnumerator {}
public static class CrabbyAudio {
    static IAudioEndpointVolume Endpoint() {
        var enumerator = (IMMDeviceEnumerator)(new MMDeviceEnumerator());
        IMMDevice device;
        // eRender = 0, eMultimedia = 1
        Marshal.ThrowExceptionForHR(enumerator.GetDefaultAudioEndpoint(0, 1, out device));
        Guid iid = typeof(IAudioEndpointVolume).GUID;
        object iface;
        // CLSCTX_ALL = 23
        Marshal.ThrowExceptionForHR(device.Activate(ref iid, 23, IntPtr.Zero, out iface));
        return (IAudioEndpointVolume)iface;
    }
    public static void Set(float level, bool mute) {
        var ep = Endpoint();
        Marshal.ThrowExceptionForHR(ep.SetMute(mute, Guid.Empty));
        Marshal.ThrowExceptionForHR(ep.SetMasterVolumeLevelScalar(level, Guid.Empty));
    }
    public static string Get() {
        var ep = Endpoint();
        float level; bool mute;
        Marshal.ThrowExceptionForHR(ep.GetMasterVolumeLevelScalar(out level));
        Marshal.ThrowExceptionForHR(ep.GetMute(out mute));
        return ((int)Math.Round(level * 100)).ToString() + " " + mute.ToString();
    }
}
'@
if ('%MODE%' -eq 'set') { [CrabbyAudio]::Set(%PCT% / 100.0, $%MUTE%) } else { [CrabbyAudio]::Get() }
"#;

fn win_volume_script(mode: &str, pct: u8, muted: bool) -> String {
    WIN_VOLUME_SCRIPT
        .replace("%MODE%", mode)
        .replace("%PCT%", &pct.min(100).to_string())
        .replace("%MUTE%", if muted { "true" } else { "false" })
}

/// Read-back argv for the Windows volume write: the same
/// fixed template in `get` mode, so the apply engine can
/// verify a `Set(...)` script without duplicating it.
pub fn win_volume_get_argv() -> Vec<String> {
    powershell_argv(&win_volume_script("get", 0, false))
}

/// Read-back argv for the Windows brightness write.
pub fn win_brightness_get_argv() -> Vec<String> {
    powershell_argv(
        "(Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightness).CurrentBrightness",
    )
}

/// Read-back argv for the Windows `Set-Culture` write.
pub fn win_culture_get_argv() -> Vec<String> {
    powershell_argv("(Get-Culture).Name")
}

fn powershell_argv(script: &str) -> Vec<String> {
    argv(&[
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ])
}

/// Our fixed get-script prints `"<pct> <True|False>"`.
pub fn parse_win_volume(text: &str) -> Option<(u8, bool)> {
    // Exact "<pct> <True|False>" shape (proof18): over-range
    // clamps, signed spellings and trailing junk are not a
    // read-back.
    let mut f = text.split_whitespace();
    let raw = f.next()?;
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    let pct: i64 = raw.parse().ok()?;
    if !(0..=100).contains(&pct) {
        return None;
    }
    let muted = match f.next()?.to_ascii_lowercase().as_str() {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    if f.next().is_some() {
        return None;
    }
    Some((pct as u8, muted))
}

/// `osascript -e 'get volume settings'` ->
/// `output volume:60, input volume:50, alert volume:100, output muted:false`
/// (`output volume:missing value` when no output device).
pub fn parse_osascript_volume(text: &str) -> Option<(u8, bool)> {
    // Exactly one output volume (0..=100, canonical) and
    // exactly one output muted (true|false), both present
    // (proof18): duplicates last-won, garbage muted
    // defaulted unmuted, and >100 clamped before.
    let mut pct: Option<i64> = None;
    let mut muted: Option<bool> = None;
    for part in text.split(',') {
        let (k, v) = part.split_once(':')?;
        match k.trim() {
            "output volume" => {
                if pct.is_some() {
                    return None;
                }
                let raw = v.trim();
                if raw.is_empty()
                    || !raw.bytes().all(|b| b.is_ascii_digit())
                    || (raw.len() > 1 && raw.starts_with('0'))
                {
                    return None;
                }
                let p: i64 = raw.parse().ok()?;
                if !(0..=100).contains(&p) {
                    return None;
                }
                pct = Some(p);
            }
            "output muted" => {
                if muted.is_some() {
                    return None;
                }
                muted = Some(match v.trim() {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                });
            }
            _ => {}
        }
    }
    Some((pct? as u8, muted?))
}

// ---------- volume ----------

pub fn plan_volume_for(platform: Platform, caps: &ToolCaps, pct: u8, muted: bool) -> BackendPlan {
    let pct = pct.min(100);
    match platform {
        Platform::Linux => plan_volume(&caps.linux, pct, muted),
        Platform::MacOs => plan(
            "sound.volume",
            if muted {
                "Mute output".into()
            } else {
                format!("Volume {pct}%")
            },
            if caps.osascript {
                vec![(
                    "osascript",
                    vec![argv(&[
                        "osascript",
                        "-e",
                        &format!("set volume output volume {pct}"),
                        "-e",
                        &format!(
                            "set volume output muted {}",
                            if muted { "true" } else { "false" }
                        ),
                    ])],
                )]
            } else {
                Vec::new()
            },
            false,
        ),
        Platform::Windows => plan(
            "sound.volume",
            if muted {
                "Mute output".into()
            } else {
                format!("Volume {pct}%")
            },
            if caps.powershell {
                vec![(
                    "powershell",
                    vec![powershell_argv(&win_volume_script("set", pct, muted))],
                )]
            } else {
                Vec::new()
            },
            false,
        ),
        Platform::Other => plan("sound.volume", format!("Volume {pct}%"), Vec::new(), false),
    }
}

pub fn read_audio_state_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<AudioState> {
    match platform {
        Platform::Linux => read_audio_state(runner, &caps.linux),
        Platform::MacOs if caps.osascript => {
            let out = runner
                .run(&argv(&["osascript", "-e", "get volume settings"]))
                .ok()?;
            let (pct, muted) = out.success.then(|| parse_osascript_volume(&out.stdout))??;
            Some(AudioState {
                pct,
                muted,
                backend: "osascript",
            })
        }
        Platform::Windows if caps.powershell => {
            let out = runner.run(&win_volume_get_argv()).ok()?;
            let (pct, muted) = out.success.then(|| parse_win_volume(&out.stdout))??;
            Some(AudioState {
                pct,
                muted,
                backend: "powershell",
            })
        }
        _ => None,
    }
}

// ---------- brightness ----------

/// WMI brightness set; fixed template, integer percent only.
/// Never plans 0 (same black-panel guard as the sysfs path).
pub fn plan_brightness_for(platform: Platform, caps: &ToolCaps, pct: u8) -> BackendPlan {
    let pct = pct.clamp(1, 100);
    match platform {
        // Linux brightness is the sysfs write in settings_backends
        // (apply_brightness), not a command plan.
        Platform::Linux | Platform::Other => plan(
            "display.brightness",
            format!("Brightness {pct}%"),
            Vec::new(),
            false,
        ),
        Platform::MacOs => plan(
            "display.brightness",
            format!("Brightness {pct}%"),
            Vec::new(),
            false,
        ),
        Platform::Windows => plan(
            "display.brightness",
            format!("Brightness {pct}%"),
            if caps.powershell {
                vec![(
                    "powershell",
                    vec![powershell_argv(&format!(
                        "$ErrorActionPreference='Stop'; \
                         Get-CimInstance -Namespace root/WMI \
                         -ClassName WmiMonitorBrightnessMethods | \
                         Invoke-CimMethod -MethodName WmiSetBrightness \
                         -Arguments @{{Timeout=0; Brightness={pct}}}"
                    ))],
                )]
            } else {
                Vec::new()
            },
            false,
        ),
    }
}

/// `(Get-CimInstance -Namespace root/WMI -ClassName
/// WmiMonitorBrightness).CurrentBrightness` prints a bare integer.
pub fn parse_win_brightness(text: &str) -> Option<u8> {
    // Lone canonical integer token in range (proof18):
    // scanning for any integer read "error 404" as 100%.
    let mut f = text.split_whitespace();
    let raw = f.next()?;
    if f.next().is_some()
        || raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    let v: i64 = raw.parse().ok()?;
    (0..=100).contains(&v).then_some(v as u8)
}

pub fn read_brightness_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<u8> {
    if platform != Platform::Windows || !caps.powershell {
        return None;
    }
    let out = runner.run(&win_brightness_get_argv()).ok()?;
    out.success.then(|| parse_win_brightness(&out.stdout))?
}

// ---------- radios ----------

/// `networksetup -listallhardwareports` blocks:
/// `Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: ...`.
/// Returns the Wi-Fi/AirPort device (en0 on most Macs, but not all).
pub fn parse_networksetup_wifi_device(text: &str) -> Option<String> {
    let mut wifi_block = false;
    for line in text.lines() {
        let l = line.trim();
        if let Some(port) = l.strip_prefix("Hardware Port:") {
            let p = port.trim();
            wifi_block = p == "Wi-Fi" || p == "AirPort";
        } else if wifi_block {
            if let Some(dev) = l.strip_prefix("Device:") {
                let dev = dev.trim();
                if valid_device(dev) {
                    return Some(dev.to_string());
                }
            }
        }
    }
    None
}

fn valid_device(dev: &str) -> bool {
    !dev.is_empty() && dev.len() <= 16 && dev.chars().all(|c| c.is_ascii_alphanumeric())
}

/// `networksetup -getairportpower en0` ->
/// `Wi-Fi Power (en0): On`.
pub fn parse_networksetup_airport_power(text: &str) -> Option<bool> {
    let v = text.rsplit(':').next()?.trim().to_ascii_lowercase();
    match v.as_str() {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// `netsh wlan show interfaces`: `Name : Wi-Fi`, `State : connected`,
/// and on newer Windows `Radio status : Hardware On / Software On`
/// continuation lines. Returns (adapter name, radio on if known).
pub fn parse_netsh_wlan(text: &str) -> (Option<String>, Option<bool>) {
    let mut name = None;
    let mut radio = None;
    let mut in_radio = false;
    for line in text.lines() {
        let l = line.trim();
        if let Some((k, v)) = l.split_once(':') {
            match k.trim() {
                "Name" if name.is_none() => {
                    let v = v.trim();
                    if valid_adapter_name(v) {
                        name = Some(v.to_string());
                    }
                    in_radio = false;
                }
                "Radio status" => {
                    in_radio = true;
                    // Off is sticky (proof24): a duplicate
                    // contradictory header cannot turn a
                    // reported-off radio back on.
                    if v.contains("Software Off") || v.contains("Hardware Off") {
                        radio = Some(false);
                    } else if v.contains("Software On") && radio != Some(false) {
                        radio = Some(true);
                    }
                }
                "State" => {
                    in_radio = false;
                    if radio.is_none() {
                        radio = Some(v.trim() == "connected");
                    }
                }
                _ => {
                    if in_radio && (l.contains("Software Off") || l.contains("Hardware Off")) {
                        radio = Some(false);
                    } else if in_radio && l.contains("Software On") && radio != Some(false) {
                        radio = Some(true);
                    }
                }
            }
        } else if in_radio && l.contains("Software Off") {
            radio = Some(false);
        }
    }
    (name, radio)
}

/// Adapter names enter a netsh argv value (`name=<adapter>`), so
/// they are restricted to a conservative charset (letters incl.
/// localized names, digits, space, `-`, `_`, `.`); anything with
/// quotes/control/shell metacharacters is refused.
pub fn valid_adapter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        && name.trim() == name
}

pub fn plan_wifi_for(
    platform: Platform,
    caps: &ToolCaps,
    on: bool,
    device_or_adapter: Option<&str>,
) -> BackendPlan {
    let label = format!("Wi-Fi {}", if on { "on" } else { "off" });
    match platform {
        Platform::Linux => plan_wifi(&caps.linux, on),
        Platform::MacOs => {
            let dev = device_or_adapter.filter(|d| valid_device(d));
            plan(
                "network.wifi",
                label,
                match (caps.networksetup, dev) {
                    (true, Some(dev)) => vec![(
                        "networksetup",
                        vec![argv(&[
                            "networksetup",
                            "-setairportpower",
                            dev,
                            if on { "on" } else { "off" },
                        ])],
                    )],
                    _ => Vec::new(),
                },
                true,
            )
        }
        Platform::Windows => {
            let adapter = device_or_adapter.filter(|a| valid_adapter_name(a));
            plan(
                "network.wifi",
                label,
                match (caps.netsh, adapter) {
                    (true, Some(adapter)) => vec![(
                        "netsh",
                        vec![argv(&[
                            "netsh",
                            "interface",
                            "set",
                            "interface",
                            &format!("name={adapter}"),
                            if on {
                                "admin=enabled"
                            } else {
                                "admin=disabled"
                            },
                        ])],
                    )],
                    _ => Vec::new(),
                },
                true,
            )
        }
        Platform::Other => plan("network.wifi", label, Vec::new(), true),
    }
}

pub fn plan_airplane_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    match platform {
        Platform::Linux => plan_airplane(&caps.linux, on),
        _ => plan(
            "network.airplane",
            format!("Airplane mode {}", if on { "on" } else { "off" }),
            Vec::new(),
            true,
        ),
    }
}

pub fn plan_bluetooth_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Bluetooth {}", if on { "on" } else { "off" });
    match platform {
        Platform::Linux => plan_bluetooth(&caps.linux, on),
        Platform::MacOs => plan(
            "bluetooth.enabled",
            label,
            if caps.blueutil {
                vec![(
                    "blueutil",
                    vec![argv(&["blueutil", "--power", if on { "1" } else { "0" }])],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        _ => plan("bluetooth.enabled", label, Vec::new(), true),
    }
}

/// Discover the Wi-Fi device/adapter name a Wi-Fi plan needs.
/// macOS: `networksetup -listallhardwareports`; Windows:
/// `netsh wlan show interfaces`. Linux plans need neither.
pub fn wifi_device_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<String> {
    match platform {
        Platform::MacOs if caps.networksetup => {
            let out = runner
                .run(&argv(&["networksetup", "-listallhardwareports"]))
                .ok()?;
            out.success
                .then(|| parse_networksetup_wifi_device(&out.stdout))?
        }
        Platform::Windows if caps.netsh => {
            let out = runner
                .run(&argv(&["netsh", "wlan", "show", "interfaces"]))
                .ok()?;
            out.success.then(|| parse_netsh_wlan(&out.stdout).0)?
        }
        _ => None,
    }
}

pub fn read_radio_state_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<RadioState> {
    match platform {
        Platform::Linux => read_radio_state(runner, &caps.linux),
        Platform::MacOs if caps.networksetup => {
            let dev = wifi_device_for(platform, runner, caps)?;
            let out = runner
                .run(&argv(&["networksetup", "-getairportpower", &dev]))
                .ok()?;
            let wifi = out
                .success
                .then(|| parse_networksetup_airport_power(&out.stdout))??;
            Some(RadioState {
                wifi: Some(wifi),
                ..Default::default()
            })
        }
        Platform::Windows if caps.netsh => {
            let out = runner
                .run(&argv(&["netsh", "wlan", "show", "interfaces"]))
                .ok()?;
            if !out.success {
                return None;
            }
            let (_, radio) = parse_netsh_wlan(&out.stdout);
            radio.map(|wifi| RadioState {
                wifi: Some(wifi),
                ..Default::default()
            })
        }
        _ => None,
    }
}

// ---------- battery / display reads ----------

/// `pmset -g batt`:
/// `Now drawing from 'AC Power'\n -InternalBattery-0 (id=...) 87%; charging; 1:23 remaining present: true`
pub fn parse_pmset_batt(text: &str) -> Option<BatteryDetail> {
    let ac_online = if text.contains("AC Power") {
        Some(true)
    } else if text.contains("Battery Power") {
        Some(false)
    } else {
        None
    };
    for line in text.lines() {
        let l = line.trim().trim_start_matches('-');
        let Some(pct_at) = l.find('%') else { continue };
        // Canonical integer percent only (proof24):
        // 250% is not 100, 87.5% is not 5.
        let before = &l[..pct_at];
        let token = before
            .rsplit(|c: char| c.is_whitespace() || c == '(')
            .next()?;
        if token.is_empty()
            || !token.bytes().all(|b| b.is_ascii_digit())
            || (token.len() > 1 && token.starts_with('0'))
        {
            return None;
        }
        let pct: i64 = token.parse().ok()?;
        if !(0..=100).contains(&pct) {
            return None;
        }
        let name = l
            .split_whitespace()
            .next()
            .unwrap_or("InternalBattery")
            .to_string();
        let status = l[pct_at..]
            .split(';')
            .nth(1)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown".into());
        return Some(BatteryDetail {
            name,
            pct: Some(pct as u8),
            status,
            health_pct: None,
            cycle_count: None,
            ac_online,
        });
    }
    None
}

/// Fixed CIM query printing `Name|EstimatedChargeRemaining|BatteryStatus`.
/// BatteryStatus: 1 discharging, 2 AC, 3 fully charged, 6 charging,
/// 7 charging+high, 8 charging+low, 9 charging+critical.
pub fn parse_win_battery(text: &str) -> Option<BatteryDetail> {
    let line = text.lines().find(|l| l.contains('|'))?;
    let mut f = line.split('|');
    let name = f.next()?.trim().to_string();
    let pct: i64 = f.next()?.trim().parse().ok()?;
    let code: i64 = f.next()?.trim().parse().unwrap_or(0);
    let (status, ac) = match code {
        1 => ("Discharging", Some(false)),
        2 => ("AC power", Some(true)),
        3 => ("Fully charged", Some(true)),
        6..=9 => ("Charging", Some(true)),
        _ => ("Unknown", None),
    };
    Some(BatteryDetail {
        name: if name.is_empty() {
            "Battery".into()
        } else {
            name
        },
        pct: Some(pct.clamp(0, 100) as u8),
        status: status.into(),
        health_pct: None,
        cycle_count: None,
        ac_online: ac,
    })
}

pub fn read_battery_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<BatteryDetail> {
    match platform {
        Platform::MacOs if caps.pmset => {
            let out = runner.run(&argv(&["pmset", "-g", "batt"])).ok()?;
            out.success.then(|| parse_pmset_batt(&out.stdout))?
        }
        Platform::Windows if caps.powershell => {
            let out = runner
                .run(&powershell_argv(
                    "Get-CimInstance Win32_Battery | Select-Object -First 1 | \
                     ForEach-Object { \"$($_.Name)|$($_.EstimatedChargeRemaining)|$($_.BatteryStatus)\" }",
                ))
                .ok()?;
            out.success.then(|| parse_win_battery(&out.stdout))?
        }
        _ => None,
    }
}

/// `system_profiler SPDisplaysDataType` (text form): display blocks
/// with `Resolution: 3024 x 1964 Retina` / `UI Looks like: ...` and
/// `Main Display: Yes`. Name is the block header (`Color LCD:` /
/// model name) at the shallowest indent under `Displays:`.
pub fn parse_system_profiler_displays(text: &str) -> Vec<DisplayOutput> {
    let mut out: Vec<DisplayOutput> = Vec::new();
    let mut in_displays = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let l = line.trim();
        if l == "Displays:" {
            in_displays = true;
            continue;
        }
        if !in_displays {
            continue;
        }
        if let Some(rest) = l.strip_prefix("Resolution:") {
            if let Some(cur) = out.last_mut() {
                let mode = rest
                    .trim()
                    .split_whitespace()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("");
                // "3024x1964" after removing spaces around x.
                let mode = mode.replace('x', "x");
                if mode.contains('x') {
                    cur.current_mode = Some(mode.clone());
                    if !cur.modes.contains(&mode) {
                        cur.modes.push(mode);
                    }
                }
            }
            continue;
        }
        // Display block header: ends with ':' and is indented less
        // than its property lines (8 spaces in profiler output).
        if indent <= 8 && l.ends_with(':') && !l.contains(' ') || (indent == 8 && l.ends_with(':'))
        {
            let name = l.trim_end_matches(':').trim();
            if !name.is_empty()
                && name != "Displays"
                && !matches!(
                    name,
                    "Chipset Model" | "Type" | "Bus" | "VRAM (Total)" | "Vendor" | "Metal Support"
                )
            {
                out.push(DisplayOutput {
                    name: name.to_string(),
                    connected: true,
                    current_mode: None,
                    current_refresh: None,
                    modes: Vec::new(),
                });
            }
        }
    }
    out.retain(|d| d.current_mode.is_some());
    out
}

/// Fixed CIM query printing `Name|Width|Height|RefreshRate` per
/// active video controller.
pub fn parse_win_displays(text: &str) -> Vec<DisplayOutput> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split('|');
            let name = f.next()?.trim().to_string();
            let w: u32 = f.next()?.trim().parse().ok()?;
            let h: u32 = f.next()?.trim().parse().ok()?;
            if name.is_empty() || w == 0 || h == 0 {
                return None;
            }
            let refresh = f
                .next()
                .and_then(|r| r.trim().parse::<u32>().ok())
                .filter(|r| *r > 0)
                .map(|r| r.to_string());
            let mode = format!("{w}x{h}");
            Some(DisplayOutput {
                name,
                connected: true,
                current_mode: Some(mode.clone()),
                current_refresh: refresh,
                modes: vec![mode],
            })
        })
        .collect()
}

pub fn read_display_outputs_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Vec<DisplayOutput> {
    match platform {
        Platform::MacOs if caps.system_profiler => runner
            .run(&argv(&["system_profiler", "SPDisplaysDataType"]))
            .ok()
            .filter(|o| o.success)
            .map(|o| parse_system_profiler_displays(&o.stdout))
            .unwrap_or_default(),
        Platform::Windows if caps.powershell => runner
            .run(&powershell_argv(
                "Get-CimInstance Win32_VideoController | \
                 Where-Object { $_.CurrentHorizontalResolution } | \
                 ForEach-Object { \"$($_.Name)|$($_.CurrentHorizontalResolution)|$($_.CurrentVerticalResolution)|$($_.CurrentRefreshRate)\" }",
            ))
            .ok()
            .filter(|o| o.success)
            .map(|o| parse_win_displays(&o.stdout))
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

// ---------- time zone / locale ----------

/// IANA -> Windows time-zone ids for the zones Crabby's catalog
/// offers most; unmapped zones are refused rather than guessed
/// (a wrong offset is worse than a stored preference).
pub const IANA_TO_WINDOWS_TZ: &[(&str, &str)] = &[
    ("UTC", "UTC"),
    ("Europe/London", "GMT Standard Time"),
    ("Europe/Dublin", "GMT Standard Time"),
    ("Europe/Lisbon", "GMT Standard Time"),
    ("Europe/Paris", "Romance Standard Time"),
    ("Europe/Berlin", "W. Europe Standard Time"),
    ("Europe/Madrid", "Romance Standard Time"),
    ("Europe/Rome", "W. Europe Standard Time"),
    ("Europe/Amsterdam", "W. Europe Standard Time"),
    ("Europe/Brussels", "Romance Standard Time"),
    ("Europe/Vienna", "W. Europe Standard Time"),
    ("Europe/Stockholm", "W. Europe Standard Time"),
    ("Europe/Warsaw", "Central European Standard Time"),
    ("Europe/Prague", "Central Europe Standard Time"),
    ("Europe/Budapest", "Central Europe Standard Time"),
    ("Europe/Athens", "GTB Standard Time"),
    ("Europe/Bucharest", "GTB Standard Time"),
    ("Europe/Helsinki", "FLE Standard Time"),
    ("Europe/Kyiv", "FLE Standard Time"),
    ("Europe/Kiev", "FLE Standard Time"),
    ("Europe/Istanbul", "Turkey Standard Time"),
    ("Europe/Moscow", "Russian Standard Time"),
    ("Africa/Cairo", "Egypt Standard Time"),
    ("Africa/Lagos", "W. Central Africa Standard Time"),
    ("Africa/Johannesburg", "South Africa Standard Time"),
    ("Asia/Dubai", "Arabian Standard Time"),
    ("Asia/Karachi", "Pakistan Standard Time"),
    ("Asia/Kolkata", "India Standard Time"),
    ("Asia/Calcutta", "India Standard Time"),
    ("Asia/Dhaka", "Bangladesh Standard Time"),
    ("Asia/Bangkok", "SE Asia Standard Time"),
    ("Asia/Jakarta", "SE Asia Standard Time"),
    ("Asia/Singapore", "Singapore Standard Time"),
    ("Asia/Shanghai", "China Standard Time"),
    ("Asia/Hong_Kong", "China Standard Time"),
    ("Asia/Taipei", "Taipei Standard Time"),
    ("Asia/Manila", "Singapore Standard Time"),
    ("Asia/Tokyo", "Tokyo Standard Time"),
    ("Asia/Seoul", "Korea Standard Time"),
    ("Australia/Perth", "W. Australia Standard Time"),
    ("Australia/Adelaide", "Cen. Australia Standard Time"),
    ("Australia/Sydney", "AUS Eastern Standard Time"),
    ("Australia/Melbourne", "AUS Eastern Standard Time"),
    ("Australia/Brisbane", "E. Australia Standard Time"),
    ("Pacific/Auckland", "New Zealand Standard Time"),
    ("America/New_York", "Eastern Standard Time"),
    ("America/Toronto", "Eastern Standard Time"),
    ("America/Chicago", "Central Standard Time"),
    ("America/Winnipeg", "Central Standard Time"),
    ("America/Denver", "Mountain Standard Time"),
    ("America/Phoenix", "US Mountain Standard Time"),
    ("America/Los_Angeles", "Pacific Standard Time"),
    ("America/Vancouver", "Pacific Standard Time"),
    ("America/Anchorage", "Alaskan Standard Time"),
    ("Pacific/Honolulu", "Hawaiian Standard Time"),
    ("America/Mexico_City", "Central Standard Time (Mexico)"),
    ("America/Bogota", "SA Pacific Standard Time"),
    ("America/Lima", "SA Pacific Standard Time"),
    ("America/Santiago", "Pacific SA Standard Time"),
    ("America/Sao_Paulo", "E. South America Standard Time"),
    ("America/Argentina/Buenos_Aires", "Argentina Standard Time"),
    ("Atlantic/Reykjavik", "Greenwich Standard Time"),
];

pub fn windows_tz_for_iana(zone: &str) -> Option<&'static str> {
    IANA_TO_WINDOWS_TZ
        .iter()
        .find(|(iana, _)| *iana == zone)
        .map(|(_, win)| *win)
}

pub fn iana_for_windows_tz(win: &str) -> Option<&'static str> {
    IANA_TO_WINDOWS_TZ
        .iter()
        .find(|(_, w)| *w == win.trim())
        .map(|(iana, _)| *iana)
}

pub fn plan_timezone_for(
    platform: Platform,
    caps: &ToolCaps,
    zone: &str,
) -> Result<BackendPlan, String> {
    if !valid_timezone(zone) {
        return Err(format!("invalid time zone: {zone}"));
    }
    Ok(match platform {
        Platform::Linux => plan_set_timezone(&caps.linux, zone)?,
        Platform::MacOs => plan(
            "time.timezone",
            format!("Time zone {zone}"),
            if caps.systemsetup {
                vec![(
                    "systemsetup",
                    vec![argv(&["systemsetup", "-settimezone", zone])],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Windows => {
            let win = windows_tz_for_iana(zone)
                .ok_or_else(|| format!("no Windows time-zone mapping for {zone}"))?;
            plan(
                "time.timezone",
                format!("Time zone {zone}"),
                if caps.tzutil {
                    vec![("tzutil", vec![argv(&["tzutil", "/s", win])])]
                } else {
                    Vec::new()
                },
                true,
            )
        }
        Platform::Other => plan(
            "time.timezone",
            format!("Time zone {zone}"),
            Vec::new(),
            true,
        ),
    })
}

/// `systemsetup -gettimezone` -> `Time Zone: America/New_York`.
pub fn parse_systemsetup_timezone(text: &str) -> Option<String> {
    let v = text.trim().strip_prefix("Time Zone:")?.trim();
    valid_timezone(v).then(|| v.to_string())
}

/// `tzutil /g` prints the Windows id; map back to IANA when known,
/// else surface the Windows id itself (honest, not invented).
pub fn parse_tzutil(text: &str) -> Option<String> {
    let v = text.trim();
    if v.is_empty() {
        return None;
    }
    Some(
        iana_for_windows_tz(v)
            .map(str::to_string)
            .unwrap_or_else(|| v.to_string()),
    )
}

/// BCP-47-ish tag shape for locale plans: `en`, `en-US`,
/// `zh-Hans-CN`. Strict charset; enters argv / a fixed template.
pub fn valid_locale_tag(tag: &str) -> bool {
    let parts: Vec<&str> = tag.split('-').collect();
    (1..=3).contains(&parts.len())
        && parts[0].len() >= 2
        && parts[0].len() <= 3
        && parts[0].chars().all(|c| c.is_ascii_lowercase())
        && parts[1..]
            .iter()
            .all(|p| (2..=4).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Bare language tags from the Settings catalog (`es`, `hi`, ...)
/// get their canonical default region so `localectl`/`Set-Culture`
/// receive a locale that actually exists (`es_ES.UTF-8`, not
/// `es.UTF-8`). Tags that already carry a region pass through.
pub fn normalize_locale_tag(tag: &str) -> String {
    if tag.contains('-') {
        return tag.to_string();
    }
    let region = match tag {
        "en" => "US",
        "es" => "ES",
        "fr" => "FR",
        "de" => "DE",
        "hi" => "IN",
        "ja" => "JP",
        "ar" => "SA",
        "ru" => "RU",
        "pt" => "BR",
        "zh" => "CN",
        "ko" => "KR",
        "it" => "IT",
        "nl" => "NL",
        "pl" => "PL",
        "tr" => "TR",
        "id" => "ID",
        _ => return tag.to_string(),
    };
    format!("{tag}-{region}")
}

pub fn plan_locale_for(
    platform: Platform,
    caps: &ToolCaps,
    tag: &str,
) -> Result<BackendPlan, String> {
    if !valid_locale_tag(tag) {
        return Err(format!("invalid locale tag: {tag}"));
    }
    let normalized = normalize_locale_tag(tag);
    let tag = normalized.as_str();
    // macOS AppleLocale uses underscore form (en_US).
    let apple = tag.replace('-', "_");
    Ok(match platform {
        Platform::MacOs => plan(
            "time.locale",
            format!("Locale {tag}"),
            if caps.defaults {
                vec![(
                    "defaults",
                    vec![
                        argv(&[
                            "defaults",
                            "write",
                            "NSGlobalDomain",
                            "AppleLocale",
                            "-string",
                            &apple,
                        ]),
                        argv(&[
                            "defaults",
                            "write",
                            "NSGlobalDomain",
                            "AppleLanguages",
                            "-array",
                            tag,
                        ]),
                    ],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Windows => plan(
            "time.locale",
            format!("Locale {tag}"),
            if caps.powershell {
                vec![(
                    "powershell",
                    vec![powershell_argv(&format!(
                        "$ErrorActionPreference='Stop'; Set-Culture -CultureInfo {tag}"
                    ))],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        // Linux locale setting is localectl set-locale, admin/polkit
        // mediated; plan it the same gated way.
        Platform::Linux => plan(
            "time.locale",
            format!("Locale {tag}"),
            if caps.linux.localectl {
                vec![(
                    "localectl",
                    vec![argv(&[
                        "localectl",
                        "set-locale",
                        &format!("LANG={apple}.UTF-8"),
                    ])],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Other => plan("time.locale", format!("Locale {tag}"), Vec::new(), true),
    })
}

pub fn read_time_locale_for(
    platform: Platform,
    runner: &dyn CommandRunner,
    caps: &ToolCaps,
) -> Option<TimeLocaleState> {
    match platform {
        Platform::Linux => read_time_locale(runner, &caps.linux),
        Platform::MacOs => {
            let mut st = TimeLocaleState::default();
            if caps.systemsetup {
                if let Ok(out) = runner.run(&argv(&["systemsetup", "-gettimezone"])) {
                    if out.success {
                        st.timezone = parse_systemsetup_timezone(&out.stdout);
                    }
                }
            }
            if caps.defaults {
                if let Ok(out) = runner.run(&argv(&[
                    "defaults",
                    "read",
                    "NSGlobalDomain",
                    "AppleLocale",
                ])) {
                    if out.success {
                        let v = out.stdout.trim().replace('_', "-");
                        if valid_locale_tag(&v) {
                            st.locale = Some(v);
                        }
                    }
                }
            }
            (st.timezone.is_some() || st.locale.is_some()).then_some(st)
        }
        Platform::Windows => {
            let mut st = TimeLocaleState::default();
            if caps.tzutil {
                if let Ok(out) = runner.run(&argv(&["tzutil", "/g"])) {
                    if out.success {
                        st.timezone = parse_tzutil(&out.stdout);
                    }
                }
            }
            if caps.powershell {
                if let Ok(out) = runner.run(&win_culture_get_argv()) {
                    if out.success {
                        let v = out.stdout.trim();
                        if valid_locale_tag(v) {
                            st.locale = Some(v.to_string());
                        }
                    }
                }
            }
            (st.timezone.is_some() || st.locale.is_some()).then_some(st)
        }
        Platform::Other => None,
    }
}

// ---------- sleep timeout / default apps ----------

/// System sleep timeout in minutes (0 = never). Confirmation-gated:
/// system-wide power policy.
pub fn plan_sleep_timeout_for(platform: Platform, caps: &ToolCaps, minutes: u32) -> BackendPlan {
    let minutes = minutes.min(24 * 60);
    let label = if minutes == 0 {
        "Sleep: never".to_string()
    } else {
        format!("Sleep after {minutes} min")
    };
    match platform {
        Platform::Windows => plan(
            "power.sleep_timeout",
            label,
            if caps.powercfg {
                vec![(
                    "powercfg",
                    vec![
                        argv(&[
                            "powercfg",
                            "/change",
                            "standby-timeout-ac",
                            &minutes.to_string(),
                        ]),
                        argv(&[
                            "powercfg",
                            "/change",
                            "standby-timeout-dc",
                            &minutes.to_string(),
                        ]),
                    ],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::MacOs => plan(
            "power.sleep_timeout",
            label,
            if caps.pmset {
                vec![(
                    "pmset",
                    vec![argv(&["pmset", "-a", "sleep", &minutes.to_string()])],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Linux => plan(
            "power.sleep_timeout",
            label,
            if caps.linux.gsettings {
                // GNOME settings-daemon power plugin (user-level
                // dconf): type + timeout for AC and battery.
                let secs = (minutes * 60).to_string();
                let kind = if minutes == 0 { "nothing" } else { "suspend" };
                let base = "org.gnome.settings-daemon.plugins.power";
                vec![(
                    "gsettings",
                    vec![
                        argv(&["gsettings", "set", base, "sleep-inactive-ac-type", kind]),
                        argv(&["gsettings", "set", base, "sleep-inactive-ac-timeout", &secs]),
                        argv(&[
                            "gsettings",
                            "set",
                            base,
                            "sleep-inactive-battery-type",
                            kind,
                        ]),
                        argv(&[
                            "gsettings",
                            "set",
                            base,
                            "sleep-inactive-battery-timeout",
                            &secs,
                        ]),
                    ],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Other => plan("power.sleep_timeout", label, Vec::new(), true),
    }
}

/// The honest Windows default-apps action: open the OS page where
/// the user can actually change them. Applying a default directly
/// is blocked by the UserChoice hash; pretending otherwise would
/// be a fake success.
pub fn plan_open_default_apps_settings(platform: Platform) -> BackendPlan {
    match platform {
        Platform::Windows => plan(
            "default_apps.open_settings",
            "Open Windows Default apps settings".into(),
            vec![(
                "explorer",
                vec![argv(&["explorer.exe", "ms-settings:defaultapps"])],
            )],
            false,
        ),
        Platform::MacOs => plan(
            "default_apps.open_settings",
            "Open macOS Settings".into(),
            vec![(
                "open",
                vec![argv(&[
                    "open",
                    "x-apple.systempreferences:com.apple.preference.general",
                ])],
            )],
            false,
        ),
        _ => plan(
            "default_apps.open_settings",
            "Open default apps settings".into(),
            Vec::new(),
            false,
        ),
    }
}

/// macOS default-browser via `duti` when installed. Bundle ids are
/// strictly validated; confirmation-gated.
pub fn plan_default_browser_mac(caps: &ToolCaps, bundle_id: &str) -> Result<BackendPlan, String> {
    let valid = !bundle_id.is_empty()
        && bundle_id.len() <= 128
        && bundle_id.contains('.')
        && bundle_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !bundle_id.starts_with('.')
        && !bundle_id.contains("..");
    if !valid {
        return Err(format!("invalid bundle id: {bundle_id}"));
    }
    Ok(plan(
        "default_apps.browser",
        format!("Default browser: {bundle_id}"),
        if caps.duti {
            vec![(
                "duti",
                vec![
                    argv(&["duti", "-s", bundle_id, "http"]),
                    argv(&["duti", "-s", bundle_id, "https"]),
                ],
            )]
        } else {
            Vec::new()
        },
        true,
    ))
}

// ---------- screen-off / session toggles / printer defaults ----------

fn bool_word(on: bool) -> &'static str {
    if on {
        "true"
    } else {
        "false"
    }
}

/// Screen-off (display sleep) timeout in minutes, 0 = never.
/// Confirmation-gated like the sleep timeout.
pub fn plan_screen_off_for(platform: Platform, caps: &ToolCaps, minutes: u32) -> BackendPlan {
    let minutes = minutes.min(24 * 60);
    let label = if minutes == 0 {
        "Screen off: never".to_string()
    } else {
        format!("Screen off after {minutes} min")
    };
    match platform {
        Platform::Windows => plan(
            "power.screen_off",
            label,
            if caps.powercfg {
                vec![(
                    "powercfg",
                    vec![
                        argv(&[
                            "powercfg",
                            "/change",
                            "monitor-timeout-ac",
                            &minutes.to_string(),
                        ]),
                        argv(&[
                            "powercfg",
                            "/change",
                            "monitor-timeout-dc",
                            &minutes.to_string(),
                        ]),
                    ],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::MacOs => plan(
            "power.screen_off",
            label,
            if caps.pmset {
                vec![(
                    "pmset",
                    vec![argv(&["pmset", "-a", "displaysleep", &minutes.to_string()])],
                )]
            } else {
                Vec::new()
            },
            true,
        ),
        Platform::Linux => {
            let secs = minutes * 60;
            let mut alts: Vec<(&'static str, Vec<Vec<String>>)> = Vec::new();
            if caps.linux.gsettings {
                alts.push((
                    "gsettings",
                    vec![argv(&[
                        "gsettings",
                        "set",
                        "org.gnome.desktop.session",
                        "idle-delay",
                        &format!("uint32 {secs}"),
                    ])],
                ));
            }
            if caps.linux.xset {
                alts.push((
                    "xset",
                    vec![argv(&["xset", "dpms", "0", "0", &secs.to_string()])],
                ));
            }
            plan("power.screen_off", label, alts, true)
        }
        Platform::Other => plan("power.screen_off", label, Vec::new(), true),
    }
}

/// Night light: GNOME color plugin on Linux; no stock CLI on
/// Windows/macOS (stored-only with that reason).
pub fn plan_night_light_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let alts = if platform == Platform::Linux && caps.linux.gsettings {
        vec![(
            "gsettings",
            vec![argv(&[
                "gsettings",
                "set",
                "org.gnome.settings-daemon.plugins.color",
                "night-light-enabled",
                bool_word(on),
            ])],
        )]
    } else {
        Vec::new()
    };
    plan(
        "display.night_light",
        format!("Night light {}", if on { "on" } else { "off" }),
        alts,
        true,
    )
}

/// System (event) sounds: GNOME sound schema on Linux.
pub fn plan_system_sounds_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let alts = if platform == Platform::Linux && caps.linux.gsettings {
        vec![(
            "gsettings",
            vec![argv(&[
                "gsettings",
                "set",
                "org.gnome.desktop.sound",
                "event-sounds",
                bool_word(on),
            ])],
        )]
    } else {
        Vec::new()
    };
    plan(
        "sound.system_sounds",
        format!("System sounds {}", if on { "on" } else { "off" }),
        alts,
        true,
    )
}

/// One GNOME gsettings write set as a confirmation-gated plan
/// (empty alternatives when gsettings is absent, so the caller
/// reports stored-only with [`stored_reason`]).
fn gsettings_plan(
    id: &'static str,
    label: String,
    caps: &ToolCaps,
    steps: Vec<Vec<String>>,
) -> BackendPlan {
    let alts = if caps.linux.gsettings {
        vec![("gsettings", steps)]
    } else {
        Vec::new()
    };
    plan(id, label, alts, true)
}

fn gset(schema: &str, key: &str, value: &str) -> Vec<String> {
    argv(&["gsettings", "set", schema, key, value])
}

/// Lid-close action. Linux: GNOME power plugin (AC + battery).
/// Windows: powercfg LIDACTION (0 nothing, 1 sleep, 2 hibernate;
/// "lock" has no powercfg value and stays stored). macOS: no stock
/// CLI. Unknown actions are refused, never guessed.
pub fn plan_lid_action_for(
    platform: Platform,
    caps: &ToolCaps,
    action: &str,
) -> Result<BackendPlan, String> {
    let (gnome, win) = match action {
        "sleep" => ("suspend", Some("1")),
        "lock" => ("blank", None),
        "hibernate" => ("hibernate", Some("2")),
        "nothing" => ("nothing", Some("0")),
        other => return Err(format!("unknown lid action: {other}")),
    };
    let label = format!("Lid close: {action}");
    Ok(match platform {
        Platform::Linux => {
            let base = "org.gnome.settings-daemon.plugins.power";
            gsettings_plan(
                "power.lid_action",
                label,
                caps,
                vec![
                    gset(base, "lid-close-ac-action", gnome),
                    gset(base, "lid-close-battery-action", gnome),
                ],
            )
        }
        Platform::Windows => {
            let alts = match (caps.powercfg, win) {
                (true, Some(v)) => vec![(
                    "powercfg",
                    vec![
                        argv(&[
                            "powercfg",
                            "/SETACVALUEINDEX",
                            "SCHEME_CURRENT",
                            "SUB_BUTTONS",
                            "LIDACTION",
                            v,
                        ]),
                        argv(&[
                            "powercfg",
                            "/SETDCVALUEINDEX",
                            "SCHEME_CURRENT",
                            "SUB_BUTTONS",
                            "LIDACTION",
                            v,
                        ]),
                        argv(&["powercfg", "/SETACTIVE", "SCHEME_CURRENT"]),
                    ],
                )],
                _ => Vec::new(),
            };
            plan("power.lid_action", label, alts, true)
        }
        _ => plan("power.lid_action", label, Vec::new(), true),
    })
}

/// Lock-screen delay in minutes (0 = never lock automatically).
/// Linux: GNOME screensaver lock-enabled + lock-delay (seconds
/// after the screensaver activates). macOS: askForPassword +
/// askForPasswordDelay. Windows: stored-only.
pub fn plan_lock_after_for(platform: Platform, caps: &ToolCaps, minutes: u32) -> BackendPlan {
    let minutes = minutes.min(24 * 60);
    let secs = (minutes * 60).to_string();
    let label = if minutes == 0 {
        "Lock screen: never".to_string()
    } else {
        format!("Lock screen after {minutes} min")
    };
    match platform {
        Platform::Linux => gsettings_plan(
            "accounts.lock_after",
            label,
            caps,
            vec![
                gset(
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                    bool_word(minutes > 0),
                ),
                gset(
                    "org.gnome.desktop.screensaver",
                    "lock-delay",
                    &format!("uint32 {secs}"),
                ),
            ],
        ),
        Platform::MacOs => {
            let alts = if caps.defaults {
                vec![(
                    "defaults",
                    vec![
                        argv(&[
                            "defaults",
                            "write",
                            "com.apple.screensaver",
                            "askForPassword",
                            "-int",
                            if minutes > 0 { "1" } else { "0" },
                        ]),
                        argv(&[
                            "defaults",
                            "write",
                            "com.apple.screensaver",
                            "askForPasswordDelay",
                            "-int",
                            &secs,
                        ]),
                    ],
                )]
            } else {
                Vec::new()
            };
            plan("accounts.lock_after", label, alts, true)
        }
        _ => plan("accounts.lock_after", label, Vec::new(), true),
    }
}

/// Require password on wake: GNOME screensaver lock-enabled /
/// macOS askForPassword. Windows: stored-only.
pub fn plan_require_password_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Require password on wake {}", if on { "on" } else { "off" });
    match platform {
        Platform::Linux => gsettings_plan(
            "accounts.require_password_on_wake",
            label,
            caps,
            vec![gset(
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                bool_word(on),
            )],
        ),
        Platform::MacOs => {
            let alts = if caps.defaults {
                vec![(
                    "defaults",
                    vec![argv(&[
                        "defaults",
                        "write",
                        "com.apple.screensaver",
                        "askForPassword",
                        "-int",
                        if on { "1" } else { "0" },
                    ])],
                )]
            } else {
                Vec::new()
            };
            plan("accounts.require_password_on_wake", label, alts, true)
        }
        _ => plan("accounts.require_password_on_wake", label, Vec::new(), true),
    }
}

/// Location services master switch: GNOME location schema on
/// Linux; no stock CLI on Windows/macOS.
pub fn plan_location_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Location access {}", if on { "on" } else { "off" });
    if platform == Platform::Linux {
        gsettings_plan(
            "privacy.location",
            label,
            caps,
            vec![gset("org.gnome.system.location", "enabled", bool_word(on))],
        )
    } else {
        plan("privacy.location", label, Vec::new(), true)
    }
}

/// Reduce motion: GNOME interface animations (inverse) on Linux,
/// macOS universal-access reduceMotion; Windows stored-only.
pub fn plan_reduce_motion_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Reduce motion {}", if on { "on" } else { "off" });
    match platform {
        Platform::Linux => gsettings_plan(
            "accessibility.reduce_motion",
            label,
            caps,
            vec![gset(
                "org.gnome.desktop.interface",
                "enable-animations",
                bool_word(!on),
            )],
        ),
        Platform::MacOs => {
            let alts = if caps.defaults {
                vec![(
                    "defaults",
                    vec![argv(&[
                        "defaults",
                        "write",
                        "com.apple.universalaccess",
                        "reduceMotion",
                        "-bool",
                        bool_word(on),
                    ])],
                )]
            } else {
                Vec::new()
            };
            plan("accessibility.reduce_motion", label, alts, true)
        }
        _ => plan("accessibility.reduce_motion", label, Vec::new(), true),
    }
}

/// Large cursor: GNOME cursor-size 48 vs the 24 default.
pub fn plan_large_cursor_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Large cursor {}", if on { "on" } else { "off" });
    if platform == Platform::Linux {
        gsettings_plan(
            "accessibility.large_cursor",
            label,
            caps,
            vec![gset(
                "org.gnome.desktop.interface",
                "cursor-size",
                if on { "48" } else { "24" },
            )],
        )
    } else {
        plan("accessibility.large_cursor", label, Vec::new(), true)
    }
}

/// Sticky keys: GNOME a11y keyboard schema.
pub fn plan_sticky_keys_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Sticky keys {}", if on { "on" } else { "off" });
    if platform == Platform::Linux {
        gsettings_plan(
            "accessibility.sticky_keys",
            label,
            caps,
            vec![gset(
                "org.gnome.desktop.a11y.keyboard",
                "stickykeys-enable",
                bool_word(on),
            )],
        )
    } else {
        plan("accessibility.sticky_keys", label, Vec::new(), true)
    }
}

/// Screen reader: GNOME a11y applications schema (the session
/// starts/stops the configured reader, e.g. Orca).
pub fn plan_screen_reader_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let label = format!("Screen reader {}", if on { "on" } else { "off" });
    if platform == Platform::Linux {
        gsettings_plan(
            "accessibility.screen_reader",
            label,
            caps,
            vec![gset(
                "org.gnome.desktop.a11y.applications",
                "screen-reader-enabled",
                bool_word(on),
            )],
        )
    } else {
        plan("accessibility.screen_reader", label, Vec::new(), true)
    }
}

/// Parse `nmcli -t -f NAME,TYPE connection show --active` and
/// return the first non-loopback connection name. nmcli escapes
/// `:` and `\` inside fields with a backslash in terse mode.
pub fn parse_nmcli_active_connection(out: &str) -> Option<String> {
    for line in out.lines() {
        // Split on the last unescaped ':' (TYPE never contains one).
        let mut split = None;
        let bytes = line.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] == b':' && (i == 0 || bytes[i - 1] != b'\\') {
                split = Some(i);
            }
        }
        let Some(i) = split else { continue };
        let (name, kind) = (&line[..i], &line[i + 1..]);
        if kind.trim() == "loopback" || name.is_empty() {
            continue;
        }
        let name = name.replace("\\:", ":").replace("\\\\", "\\");
        if valid_connection_name(&name) {
            return Some(name);
        }
    }
    None
}

fn valid_connection_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name.chars().all(|c| !c.is_control())
}

/// Metered flag on the active NetworkManager connection.
pub fn plan_metered_for(
    platform: Platform,
    caps: &ToolCaps,
    connection: Option<&str>,
    on: bool,
) -> BackendPlan {
    let alts = match (platform, connection) {
        (Platform::Linux, Some(conn)) if caps.linux.nmcli && valid_connection_name(conn) => {
            vec![(
                "nmcli",
                vec![argv(&[
                    "nmcli",
                    "connection",
                    "modify",
                    conn,
                    "connection.metered",
                    if on { "yes" } else { "no" },
                ])],
            )]
        }
        _ => Vec::new(),
    };
    plan(
        "network.metered",
        format!("Metered connection {}", if on { "on" } else { "off" }),
        alts,
        true,
    )
}

/// Battery saver: power-profiles-daemon on Linux, Low Power Mode
/// via pmset on macOS (fails honestly where unsupported).
pub fn plan_battery_saver_for(platform: Platform, caps: &ToolCaps, on: bool) -> BackendPlan {
    let alts = match platform {
        Platform::Linux if caps.linux.powerprofilesctl => vec![(
            "powerprofilesctl",
            vec![argv(&[
                "powerprofilesctl",
                "set",
                if on { "power-saver" } else { "balanced" },
            ])],
        )],
        Platform::MacOs if caps.pmset => vec![(
            "pmset",
            vec![argv(&[
                "pmset",
                "-a",
                "lowpowermode",
                if on { "1" } else { "0" },
            ])],
        )],
        _ => Vec::new(),
    };
    plan(
        "power.battery_saver",
        format!("Battery saver {}", if on { "on" } else { "off" }),
        alts,
        true,
    )
}

/// Bluetooth discoverable: BlueZ `bluetoothctl` on Linux,
/// `blueutil --discoverable` on macOS when installed.
pub fn plan_bluetooth_discoverable_for(
    platform: Platform,
    caps: &ToolCaps,
    on: bool,
) -> BackendPlan {
    let alts = match platform {
        Platform::Linux if caps.linux.bluetoothctl => vec![(
            "bluetoothctl",
            vec![argv(&[
                "bluetoothctl",
                "discoverable",
                if on { "on" } else { "off" },
            ])],
        )],
        Platform::MacOs if caps.blueutil => vec![(
            "blueutil",
            vec![argv(&[
                "blueutil",
                "--discoverable",
                if on { "1" } else { "0" },
            ])],
        )],
        _ => Vec::new(),
    };
    plan(
        "bluetooth.discoverable",
        format!("Bluetooth discoverable {}", if on { "on" } else { "off" }),
        alts,
        true,
    )
}

/// CUPS printer default option (`sides`, `print-color-mode`) via
/// `lpoptions` for the chosen (or system default) printer.
/// Key/value are allowlisted; the printer name is validated.
pub fn plan_printer_option_for(
    platform: Platform,
    caps: &ToolCaps,
    printer: Option<&str>,
    key: &str,
    value: &str,
) -> Result<BackendPlan, String> {
    let allowed: &[(&str, &[&str])] = &[
        ("sides", &["one-sided", "two-sided-long-edge"]),
        ("print-color-mode", &["color", "monochrome"]),
    ];
    let Some((_, values)) = allowed.iter().find(|(k, _)| *k == key) else {
        return Err(format!("printer option not allowlisted: {key}"));
    };
    if !values.contains(&value) {
        return Err(format!(
            "printer option value not allowlisted: {key}={value}"
        ));
    }
    if let Some(pr) = printer {
        if pr.is_empty()
            || pr.len() > 128
            || pr.starts_with('-')
            || pr.chars().any(|c| c.is_control())
        {
            return Err(format!("invalid printer name: {pr}"));
        }
    }
    let has_lpoptions =
        matches!(platform, Platform::Linux | Platform::MacOs) && caps.linux.lpoptions;
    let alts = if has_lpoptions {
        let mut args: Vec<String> = vec!["lpoptions".into()];
        if let Some(pr) = printer {
            args.push("-p".into());
            args.push(pr.to_string());
        }
        args.push("-o".into());
        args.push(format!("{key}={value}"));
        vec![("lpoptions", vec![args])]
    } else {
        Vec::new()
    };
    Ok(plan(
        "printers.option",
        format!("Printer {key}={value}"),
        alts,
        true,
    ))
}

/// Keyboard layout via `localectl set-x11-keymap` (admin/polkit
/// mediated, fails honestly unprivileged). Catalog id `uk` maps
/// to the xkb layout `gb`.
pub fn plan_keyboard_layout_for(
    platform: Platform,
    caps: &ToolCaps,
    layout: &str,
) -> Result<BackendPlan, String> {
    if layout.len() < 2 || layout.len() > 3 || !layout.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(format!("invalid keyboard layout: {layout}"));
    }
    let xkb = if layout == "uk" { "gb" } else { layout };
    let alts = if platform == Platform::Linux && caps.linux.localectl {
        vec![(
            "localectl",
            vec![argv(&["localectl", "set-x11-keymap", xkb])],
        )]
    } else {
        Vec::new()
    };
    Ok(plan(
        "time.keyboard_layout",
        format!("Keyboard layout {xkb}"),
        alts,
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_backends::{execute_plan, ApplyOutcome, CommandOutput, MockRunner};

    #[test]
    fn mac_volume_plan_and_parse() {
        let caps = ToolCaps::all();
        let p = plan_volume_for(Platform::MacOs, &caps, 60, true);
        assert_eq!(p.alternatives[0].0, "osascript");
        assert_eq!(
            p.alternatives[0].1[0],
            argv(&[
                "osascript",
                "-e",
                "set volume output volume 60",
                "-e",
                "set volume output muted true"
            ])
        );
        assert_eq!(
            parse_osascript_volume(
                "output volume:60, input volume:50, alert volume:100, output muted:true"
            ),
            Some((60, true))
        );
        assert_eq!(
            parse_osascript_volume("output volume:missing value, output muted:false"),
            None
        );
        let runner = MockRunner::new().on(
            &["osascript", "-e", "get volume settings"],
            CommandOutput::ok(
                "output volume:25, input volume:50, alert volume:100, output muted:false",
            ),
        );
        let st = read_audio_state_for(Platform::MacOs, &runner, &caps).unwrap();
        assert_eq!((st.pct, st.muted, st.backend), (25, false, "osascript"));
    }

    #[test]
    fn win_volume_script_is_fixed_template_with_clamped_ints() {
        let caps = ToolCaps::all();
        let p = plan_volume_for(Platform::Windows, &caps, 250, false);
        let script = &p.alternatives[0].1[0][6];
        assert!(
            script.contains("[CrabbyAudio]::Set(100 / 100.0, $false)"),
            "{script}"
        );
        assert!(!script.contains("%PCT%") && !script.contains("%MODE%"));
        assert_eq!(parse_win_volume("60 False"), Some((60, false)));
        assert_eq!(parse_win_volume("0 True"), Some((0, true)));
        assert_eq!(parse_win_volume("garbage"), None);
        // No powershell -> empty plan -> stored, never fake-applied.
        let mut none = ToolCaps::all();
        none.powershell = false;
        let p = plan_volume_for(Platform::Windows, &none, 50, false);
        assert!(matches!(
            execute_plan(&MockRunner::new(), &p, true),
            ApplyOutcome::StoredOnly { .. }
        ));
    }

    #[test]
    fn brightness_win_real_mac_stored_with_reason() {
        let caps = ToolCaps::all();
        let win = plan_brightness_for(Platform::Windows, &caps, 0);
        assert!(win.alternatives[0].1[0][6].contains("Brightness=1"));
        let mac = plan_brightness_for(Platform::MacOs, &caps, 50);
        assert!(mac.alternatives.is_empty());
        assert!(stored_reason(Platform::MacOs, "display.brightness")
            .unwrap()
            .contains("no stock CLI"));
        assert_eq!(parse_win_brightness("80\r\n"), Some(80));
    }

    #[test]
    fn wifi_device_discovery_and_plans() {
        let ports = "Hardware Port: Ethernet\nDevice: en1\nEthernet Address: aa:bb\n\n\
                     Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: cc:dd\n";
        assert_eq!(
            parse_networksetup_wifi_device(ports).as_deref(),
            Some("en0")
        );
        assert_eq!(
            parse_networksetup_airport_power("Wi-Fi Power (en0): Off"),
            Some(false)
        );
        let caps = ToolCaps::all();
        let mac = plan_wifi_for(Platform::MacOs, &caps, false, Some("en0"));
        assert_eq!(
            mac.alternatives[0].1[0],
            argv(&["networksetup", "-setairportpower", "en0", "off"])
        );
        assert!(mac.confirmation_required);
        // Bad device names never enter argv.
        assert!(plan_wifi_for(Platform::MacOs, &caps, true, Some("en0;rm"))
            .alternatives
            .is_empty());
        assert!(plan_wifi_for(Platform::MacOs, &caps, true, None)
            .alternatives
            .is_empty());

        let wlan = "There is 1 interface on the system:\n\n    Name                   : Wi-Fi\n    State                  : disconnected\n    Radio status           : Hardware On\n                             Software Off\n";
        let (name, radio) = parse_netsh_wlan(wlan);
        assert_eq!(name.as_deref(), Some("Wi-Fi"));
        assert_eq!(radio, Some(false));
        let win = plan_wifi_for(Platform::Windows, &caps, true, name.as_deref());
        assert_eq!(
            win.alternatives[0].1[0],
            argv(&[
                "netsh",
                "interface",
                "set",
                "interface",
                "name=Wi-Fi",
                "admin=enabled"
            ])
        );
        assert!(!valid_adapter_name("Wi-Fi\"; evil"));
        assert!(valid_adapter_name("WLAN 2"));
    }

    #[test]
    fn airplane_and_bluetooth_honesty() {
        let caps = ToolCaps::all();
        for platform in [Platform::Windows, Platform::MacOs] {
            assert!(plan_airplane_for(platform, &caps, true)
                .alternatives
                .is_empty());
            assert!(stored_reason(platform, "network.airplane").is_some());
        }
        // mac Bluetooth is real only with blueutil installed.
        assert_eq!(
            plan_bluetooth_for(Platform::MacOs, &caps, true).alternatives[0].1[0],
            argv(&["blueutil", "--power", "1"])
        );
        let mut no_blue = ToolCaps::all();
        no_blue.blueutil = false;
        assert!(plan_bluetooth_for(Platform::MacOs, &no_blue, true)
            .alternatives
            .is_empty());
        assert!(plan_bluetooth_for(Platform::Windows, &caps, true)
            .alternatives
            .is_empty());
    }

    #[test]
    fn battery_and_display_parsers() {
        let batt = parse_pmset_batt(
            "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123) 87%; discharging; 4:12 remaining present: true\n",
        )
        .unwrap();
        assert_eq!(batt.pct, Some(87));
        assert_eq!(batt.status, "discharging");
        assert_eq!(batt.ac_online, Some(false));

        let win = parse_win_battery("DELL 1234|64|6").unwrap();
        assert_eq!((win.pct, win.status.as_str()), (Some(64), "Charging"));

        let displays = parse_system_profiler_displays(
            "Graphics/Displays:\n\n    Apple M1:\n\n      Chipset Model: Apple M1\n      Displays:\n        Color LCD:\n          Resolution: 3024 x 1964 Retina\n          Main Display: Yes\n",
        );
        assert_eq!(displays.len(), 1);
        assert_eq!(displays[0].name, "Color LCD");
        assert_eq!(displays[0].current_mode.as_deref(), Some("3024x1964"));

        let win_displays = parse_win_displays("DELL U2720Q|3840|2160|60\nBad|0|0|0\n");
        assert_eq!(win_displays.len(), 1);
        assert_eq!(win_displays[0].label(), "DELL U2720Q 3840x2160@60Hz");
    }

    #[test]
    fn timezone_mapping_and_plans() {
        let caps = ToolCaps::all();
        assert_eq!(
            windows_tz_for_iana("America/New_York"),
            Some("Eastern Standard Time")
        );
        assert_eq!(
            iana_for_windows_tz("India Standard Time"),
            Some("Asia/Kolkata")
        );
        let win = plan_timezone_for(Platform::Windows, &caps, "Asia/Kolkata").unwrap();
        assert_eq!(
            win.alternatives[0].1[0],
            argv(&["tzutil", "/s", "India Standard Time"])
        );
        // Unmapped zone: refused, not guessed.
        assert!(plan_timezone_for(Platform::Windows, &caps, "Antarctica/Troll").is_err());
        let mac = plan_timezone_for(Platform::MacOs, &caps, "Europe/Paris").unwrap();
        assert_eq!(
            mac.alternatives[0].1[0],
            argv(&["systemsetup", "-settimezone", "Europe/Paris"])
        );
        assert_eq!(
            parse_systemsetup_timezone("Time Zone: Europe/Paris"),
            Some("Europe/Paris".into())
        );
        assert_eq!(
            parse_tzutil("Eastern Standard Time"),
            Some("America/New_York".into())
        );
        assert_eq!(
            parse_tzutil("Customized Time Zone"),
            Some("Customized Time Zone".into())
        );
    }

    #[test]
    fn locale_sleep_and_default_apps_plans() {
        let caps = ToolCaps::all();
        let mac = plan_locale_for(Platform::MacOs, &caps, "pt-BR").unwrap();
        assert_eq!(
            mac.alternatives[0].1[0],
            argv(&[
                "defaults",
                "write",
                "NSGlobalDomain",
                "AppleLocale",
                "-string",
                "pt_BR"
            ])
        );
        assert!(plan_locale_for(Platform::MacOs, &caps, "en;rm -rf").is_err());
        assert!(valid_locale_tag("zh-Hans-CN"));
        assert!(!valid_locale_tag("ENGLISH"));

        let win_sleep = plan_sleep_timeout_for(Platform::Windows, &caps, 30);
        assert_eq!(win_sleep.alternatives[0].1.len(), 2);
        let mac_sleep = plan_sleep_timeout_for(Platform::MacOs, &caps, 0);
        assert_eq!(
            mac_sleep.alternatives[0].1[0],
            argv(&["pmset", "-a", "sleep", "0"])
        );

        let open = plan_open_default_apps_settings(Platform::Windows);
        assert_eq!(
            open.alternatives[0].1[0],
            argv(&["explorer.exe", "ms-settings:defaultapps"])
        );
        assert!(stored_reason(Platform::Windows, "default_apps.browser")
            .unwrap()
            .contains("UserChoice"));
        let duti = plan_default_browser_mac(&caps, "org.mozilla.firefox").unwrap();
        assert_eq!(duti.alternatives[0].1.len(), 2);
        assert!(plan_default_browser_mac(&caps, "not a bundle").is_err());
    }

    #[test]
    fn read_paths_use_mock_runner() {
        let caps = ToolCaps::all();
        let runner = MockRunner::new()
            .on(
                &["systemsetup", "-gettimezone"],
                CommandOutput::ok("Time Zone: Asia/Kolkata"),
            )
            .on(
                &["defaults", "read", "NSGlobalDomain", "AppleLocale"],
                CommandOutput::ok("hi_IN"),
            );
        let st = read_time_locale_for(Platform::MacOs, &runner, &caps).unwrap();
        assert_eq!(st.timezone.as_deref(), Some("Asia/Kolkata"));
        assert_eq!(st.locale.as_deref(), Some("hi-IN"));

        let runner = MockRunner::new()
            .on(
                &["networksetup", "-listallhardwareports"],
                CommandOutput::ok("Hardware Port: Wi-Fi\nDevice: en0\n"),
            )
            .on(
                &["networksetup", "-getairportpower", "en0"],
                CommandOutput::ok("Wi-Fi Power (en0): On"),
            );
        let radio = read_radio_state_for(Platform::MacOs, &runner, &caps).unwrap();
        assert_eq!(radio.wifi, Some(true));
    }

    #[test]
    fn system_plan_rows_plans_and_gates() {
        let caps = ToolCaps::all();
        // Sleep: Linux gsettings, never = type nothing.
        let sleep = plan_sleep_timeout_for(Platform::Linux, &caps, 30);
        assert!(sleep.confirmation_required);
        assert_eq!(sleep.alternatives[0].0, "gsettings");
        assert!(sleep.alternatives[0].1[1].contains(&"1800".to_string()));
        let never = plan_sleep_timeout_for(Platform::Linux, &caps, 0);
        assert!(never.alternatives[0].1[0].contains(&"nothing".to_string()));
        // Screen off: gsettings idle-delay first, xset fallback.
        let off = plan_screen_off_for(Platform::Linux, &caps, 10);
        assert_eq!(off.alternatives.len(), 2);
        assert!(off.alternatives[0].1[0].contains(&"uint32 600".to_string()));
        assert_eq!(
            off.alternatives[1].1[0],
            argv(&["xset", "dpms", "0", "0", "600"])
        );
        let win = plan_screen_off_for(Platform::Windows, &caps, 15);
        assert_eq!(win.alternatives[0].1.len(), 2);
        // Session toggles: Linux real, Windows stored-only w/ reason.
        assert!(!plan_night_light_for(Platform::Linux, &caps, true)
            .alternatives
            .is_empty());
        assert!(plan_night_light_for(Platform::Windows, &caps, true)
            .alternatives
            .is_empty());
        assert!(stored_reason(Platform::Windows, "display.night_light").is_some());
        assert!(!plan_system_sounds_for(Platform::Linux, &caps, false)
            .alternatives
            .is_empty());
        // Metered: needs a validated active connection.
        assert_eq!(
            parse_nmcli_active_connection("lo:loopback\nHome WiFi:802-11-wireless\n").as_deref(),
            Some("Home WiFi")
        );
        assert_eq!(
            parse_nmcli_active_connection("Cafe\\:5G:802-11-wireless\n").as_deref(),
            Some("Cafe:5G")
        );
        let metered = plan_metered_for(Platform::Linux, &caps, Some("Home WiFi"), true);
        assert!(metered.alternatives[0].1[0].contains(&"yes".to_string()));
        assert!(plan_metered_for(Platform::Linux, &caps, None, true)
            .alternatives
            .is_empty());
        assert!(
            plan_metered_for(Platform::Linux, &caps, Some("-evil"), true)
                .alternatives
                .is_empty()
        );
        // Battery saver / discoverable.
        assert_eq!(
            plan_battery_saver_for(Platform::Linux, &caps, true).alternatives[0].1[0],
            argv(&["powerprofilesctl", "set", "power-saver"])
        );
        assert!(plan_battery_saver_for(Platform::Windows, &caps, true)
            .alternatives
            .is_empty());
        assert_eq!(
            plan_bluetooth_discoverable_for(Platform::Linux, &caps, true).alternatives[0].1[0],
            argv(&["bluetoothctl", "discoverable", "on"])
        );
        // Printer options: allowlist only.
        let pr = plan_printer_option_for(
            Platform::Linux,
            &caps,
            Some("Laser"),
            "sides",
            "two-sided-long-edge",
        )
        .unwrap();
        assert_eq!(
            pr.alternatives[0].1[0],
            argv(&[
                "lpoptions",
                "-p",
                "Laser",
                "-o",
                "sides=two-sided-long-edge"
            ])
        );
        assert!(plan_printer_option_for(Platform::Linux, &caps, None, "sides", "evil").is_err());
        assert!(
            plan_printer_option_for(Platform::Linux, &caps, Some("-p"), "sides", "one-sided")
                .is_err()
        );
        assert!(plan_printer_option_for(
            Platform::Windows,
            &caps,
            None,
            "print-color-mode",
            "monochrome"
        )
        .unwrap()
        .alternatives
        .is_empty());
        // Keyboard: uk -> gb, injection refused.
        let kb = plan_keyboard_layout_for(Platform::Linux, &caps, "uk").unwrap();
        assert_eq!(
            kb.alternatives[0].1[0],
            argv(&["localectl", "set-x11-keymap", "gb"])
        );
        assert!(plan_keyboard_layout_for(Platform::Linux, &caps, "us;rm").is_err());
        // Locale: bare tags normalize to a real region.
        assert_eq!(normalize_locale_tag("hi"), "hi-IN");
        assert_eq!(normalize_locale_tag("pt-br"), "pt-br");
        let loc = plan_locale_for(Platform::Linux, &caps, "es").unwrap();
        assert!(loc.alternatives[0].1[0].contains(&"LANG=es_ES.UTF-8".to_string()));
        // Lid / lock / location / a11y rows bound 2026-12-16.
        let lid = plan_lid_action_for(Platform::Linux, &caps, "sleep").unwrap();
        assert!(lid.confirmation_required);
        assert_eq!(lid.alternatives[0].1.len(), 2);
        assert!(lid.alternatives[0].1[0].contains(&"suspend".to_string()));
        let lid_win = plan_lid_action_for(Platform::Windows, &caps, "hibernate").unwrap();
        assert_eq!(lid_win.alternatives[0].1.len(), 3);
        // Lock has no powercfg value: stored, with the reason.
        assert!(plan_lid_action_for(Platform::Windows, &caps, "lock")
            .unwrap()
            .alternatives
            .is_empty());
        assert!(stored_reason(Platform::Windows, "power.lid_action").is_some());
        assert!(plan_lid_action_for(Platform::Linux, &caps, "explode").is_err());
        let lock = plan_lock_after_for(Platform::Linux, &caps, 15);
        assert!(lock.alternatives[0].1[1].contains(&"uint32 900".to_string()));
        let never = plan_lock_after_for(Platform::MacOs, &caps, 0);
        assert!(never.alternatives[0].1[0].contains(&"0".to_string()));
        assert!(plan_lock_after_for(Platform::Windows, &caps, 5)
            .alternatives
            .is_empty());
        assert!(!plan_require_password_for(Platform::MacOs, &caps, true)
            .alternatives
            .is_empty());
        assert!(!plan_location_for(Platform::Linux, &caps, false)
            .alternatives
            .is_empty());
        assert!(plan_location_for(Platform::MacOs, &caps, true)
            .alternatives
            .is_empty());
        // Reduce motion inverts enable-animations.
        let rm = plan_reduce_motion_for(Platform::Linux, &caps, true);
        assert!(rm.alternatives[0].1[0].contains(&"false".to_string()));
        assert!(!plan_reduce_motion_for(Platform::MacOs, &caps, true)
            .alternatives
            .is_empty());
        let cur = plan_large_cursor_for(Platform::Linux, &caps, true);
        assert!(cur.alternatives[0].1[0].contains(&"48".to_string()));
        assert!(!plan_sticky_keys_for(Platform::Linux, &caps, true)
            .alternatives
            .is_empty());
        assert!(!plan_screen_reader_for(Platform::Linux, &caps, true)
            .alternatives
            .is_empty());
        assert!(plan_screen_reader_for(Platform::Windows, &caps, true)
            .alternatives
            .is_empty());
        assert!(stored_reason(Platform::Linux, "accessibility.sticky_keys").is_some());
        // Unconfirmed execution refuses and runs nothing.
        let runner = MockRunner::new();
        let out = execute_plan(&runner, &sleep, false);
        assert_eq!(out, ApplyOutcome::NeedsConfirmation);
        assert!(runner.calls().is_empty());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_platform_volume_brightness_refuse_forged_readbacks() {
        assert_eq!(parse_win_volume("101 True"), None);
        assert_eq!(parse_win_volume("50 True trailing"), None);
        assert_eq!(parse_win_volume("+50 True"), None);
        assert_eq!(
            parse_osascript_volume("output volume:101, output muted:false"),
            None
        );
        assert_eq!(
            parse_osascript_volume("output volume:10, output volume:90, output muted:true"),
            None,
            "duplicate output volume last-won"
        );
        assert_eq!(
            parse_osascript_volume("output volume:10, output muted:banana"),
            None
        );
        assert_eq!(parse_osascript_volume("output volume:10"), None);
        assert_eq!(parse_win_brightness("error 404"), None);
        assert_eq!(parse_win_brightness("101"), None);
        assert_eq!(parse_win_brightness("50 60"), None);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_netsh_duplicate_radio_and_pmset_percent() {
        let text = "Name : Wi-Fi\nRadio status : Hardware Off / Software Off\nRadio status : Hardware On / Software On\nState : disconnected\n";
        let (_, radio) = parse_netsh_wlan(text);
        assert_eq!(radio, Some(false), "second Radio status overwrote off");
        let batt = parse_pmset_batt(
            "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1) 250%; charging; 1:23 remaining present: true\n",
        );
        assert!(
            batt.is_none() || batt.as_ref().unwrap().pct.is_none(),
            "250% clamped to full: {batt:?}"
        );
        let batt = parse_pmset_batt(
            "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1) 87.5%; discharging; 1:23 remaining present: true\n",
        );
        assert!(
            batt.is_none() || batt.as_ref().unwrap().pct != Some(5),
            "87.5% read as 5%: {batt:?}"
        );
    }
}
