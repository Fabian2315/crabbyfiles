//! Quick Settings model: the tray panel's toggle tiles + sliders,
//! wired to real backends where the shell has them.
//!
//! Tiles are derived from [`Settings`] each frame (single source
//! of truth, persisted to settings.toml). Toggling returns the
//! settings `apply` id; the shell executes the returned
//! [`Effect`](crate::settings::Effect) against a real backend and
//! reports honestly whether it applied or is only stored:
//! - Wi-Fi / airplane / Bluetooth: `nmcli radio` (NetworkManager),
//!   falling back to `rfkill` for airplane/Bluetooth.
//! - Mute/volume: `wpctl` (PipeWire) then `pactl` (PulseAudio).
//! - Brightness: `/sys/class/backlight` write.
//! - Night light / Do Not Disturb: shell-internal (DND really
//!   suppresses notification toasts via the D-Bus server).

use crate::settings::Settings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tile {
    Wifi,
    Bluetooth,
    Airplane,
    NightLight,
    DoNotDisturb,
    Muted,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileState {
    pub tile: Tile,
    pub label: &'static str,
    pub detail: String,
    pub on: bool,
    /// settings::apply id for Action::Toggle.
    pub apply_id: &'static str,
}

pub fn tiles(s: &Settings, interfaces_up: usize) -> Vec<TileState> {
    vec![
        TileState {
            tile: Tile::Wifi,
            label: "Wi-Fi",
            detail: if s.airplane_mode {
                "Off (airplane mode)".into()
            } else if s.wifi {
                format!("{interfaces_up} interface(s) up")
            } else {
                "Off".into()
            },
            on: s.wifi && !s.airplane_mode,
            apply_id: "network.wifi_radio",
        },
        TileState {
            tile: Tile::Bluetooth,
            label: "Bluetooth",
            detail: if s.airplane_mode {
                "Off (airplane mode)".into()
            } else if s.bluetooth_enabled {
                "On".into()
            } else {
                "Off".into()
            },
            on: s.bluetooth_enabled && !s.airplane_mode,
            apply_id: "network.bluetooth",
        },
        TileState {
            tile: Tile::Airplane,
            label: "Airplane mode",
            detail: if s.airplane_mode {
                "Radios off".into()
            } else {
                "Off".into()
            },
            on: s.airplane_mode,
            apply_id: "network.airplane_radio",
        },
        TileState {
            tile: Tile::NightLight,
            label: "Night light",
            detail: if s.night_light { "On" } else { "Off" }.into(),
            on: s.night_light,
            apply_id: "display.night_light",
        },
        TileState {
            tile: Tile::DoNotDisturb,
            label: "Do not disturb",
            detail: if s.do_not_disturb {
                "Alerts silenced".into()
            } else {
                "Off".into()
            },
            on: s.do_not_disturb,
            apply_id: "notifications.dnd",
        },
        TileState {
            tile: Tile::Muted,
            label: "Mute",
            detail: if s.muted {
                "Muted".into()
            } else {
                format!("Volume {}%", s.volume_pct.min(100))
            },
            on: s.muted,
            apply_id: "sound.muted",
        },
    ]
}

/// Backend command plans (argv lists, tried in order until one
/// succeeds) so the wiring is testable without the tools present.
pub fn wifi_commands(on: bool) -> Vec<Vec<String>> {
    vec![vec![
        "nmcli".into(),
        "radio".into(),
        "wifi".into(),
        if on { "on" } else { "off" }.into(),
    ]]
}
pub fn bluetooth_commands(on: bool) -> Vec<Vec<String>> {
    vec![
        vec![
            "nmcli".into(),
            "radio".into(),
            "bluetooth".into(),
            if on { "on" } else { "off" }.into(),
        ],
        vec![
            "rfkill".into(),
            if on { "unblock" } else { "block" }.into(),
            "bluetooth".into(),
        ],
    ]
}
pub fn airplane_commands(on: bool) -> Vec<Vec<String>> {
    // nmcli radio all covers wifi+wwan; rfkill all is the fallback.
    vec![
        vec![
            "nmcli".into(),
            "radio".into(),
            "all".into(),
            if on { "off" } else { "on" }.into(),
        ],
        vec![
            "rfkill".into(),
            if on { "block" } else { "unblock" }.into(),
            "all".into(),
        ],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{apply, Action, Effect};

    #[test]
    fn tiles_reflect_settings_and_airplane() {
        let mut s = Settings::default();
        let t = tiles(&s, 1);
        assert_eq!(t.len(), 6);
        assert!(t[0].on && t[0].detail.contains("1 interface"));
        s.airplane_mode = true;
        let t = tiles(&s, 0);
        assert!(!t[0].on && t[0].detail.contains("airplane"));
        assert!(t[2].on);
    }

    #[test]
    fn tile_apply_ids_drive_settings() {
        let mut s = Settings::default();
        let (effect, status) = apply(&mut s, "notifications.dnd", Action::Toggle);
        assert_eq!(effect, Effect::DoNotDisturb);
        assert!(s.do_not_disturb && status.contains("on"));
        let (effect, _) = apply(&mut s, "network.airplane_radio", Action::Toggle);
        assert_eq!(effect, Effect::Airplane);
        assert!(s.airplane_mode && !s.wifi && !s.bluetooth_enabled);
        // Turning Wi-Fi back on clears airplane mode.
        let (effect, _) = apply(&mut s, "network.wifi_radio", Action::Toggle);
        assert_eq!(effect, Effect::Wifi);
        assert!(s.wifi && !s.airplane_mode);
        assert_eq!(wifi_commands(true)[0], ["nmcli", "radio", "wifi", "on"]);
        assert_eq!(airplane_commands(true)[0][3], "off");
        assert_eq!(bluetooth_commands(false)[1][0], "rfkill");
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_tiles_airplane_bluetooth_and_forged_volume() {
        let mut s = Settings::default();
        s.airplane_mode = true;
        s.bluetooth_enabled = true;
        s.volume_pct = 250;
        s.muted = false;
        let t = tiles(&s, 0);
        let bt = t.iter().find(|x| x.tile == Tile::Bluetooth).unwrap();
        assert!(!bt.on);
        assert_eq!(bt.detail, "Off (airplane mode)");
        let mute = t.iter().find(|x| x.tile == Tile::Muted).unwrap();
        assert_eq!(mute.detail, "Volume 100%");
    }
}
