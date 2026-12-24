//! Quick Settings Leap-5 depth: editable tile layout, expanded
//! tile catalog, availability honesty, slider model, panel
//! header/footer, and a Settings consistency check.
//!
//! `quick` models the six fixed tiles the panel originally
//! rendered; the shell panel now renders this module (persisted
//! layout, edit mode, keyboard focus, sliders, footer, health).
//! What was missing around them: the user cannot choose or
//! reorder tiles (Windows Quick Settings edit mode), common
//! toggles (battery saver, game mode, accessibility) have no
//! tile at all, a tile whose hardware is absent or whose radio
//! is suppressed by airplane mode looks identical to a working
//! one, the volume/brightness sliders have no keyboard/step
//! model, and contradictory stored settings (airplane mode with
//! Wi-Fi stored on, battery saver on the performance plan,
//! sleep before screen-off) are never surfaced anywhere.
//!
//! This module is that layer. Every tile is wired to a real
//! `settings::apply` id (tests drive each one and assert the
//! stored field flips; the default six are pinned against
//! `quick::tiles` so the two models cannot drift), every
//! deep-link parses back through `settings_registry`, and
//! toggling a tile that cannot take effect (no battery, no
//! Bluetooth hardware, Bluetooth suppressed by airplane mode)
//! is refused with the reason instead of silently storing a
//! preference that shows as off. Pure std, no process
//! execution: effects are returned for the integrator, exactly
//! like `quick`. Persistence is a bounded line format; corrupt
//! or unknown lines are skipped, never fatal.

use std::path::{Path, PathBuf};

use crate::core::SessionAction;
use crate::settings::{self, Action, Category, Effect, Settings, Snapshot};
use crate::settings_registry;

pub const MAX_VISIBLE_TILES: usize = 12;
pub const LAYOUT_HEADER: &str = "crabby-quick-settings\t1";
/// Quick-panel brightness floor: the Settings slider may go to
/// 0, but a one-drag black screen with no visible way back is a
/// trap, so the panel slider stops here.
pub const BRIGHTNESS_FLOOR_PCT: u8 = 5;
pub const SLIDER_STEP_PCT: i32 = 5;
pub const SLIDER_PAGE_STEP_PCT: i32 = 20;

// ------------------------------------------------------------------ tiles

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TileKind {
    Wifi,
    Bluetooth,
    Airplane,
    NightLight,
    DoNotDisturb,
    Muted,
    BatterySaver,
    GameMode,
    MeteredConnection,
    HighContrast,
    ReduceMotion,
    LargeCursor,
}

impl TileKind {
    pub const ALL: [TileKind; 12] = [
        TileKind::Wifi,
        TileKind::Bluetooth,
        TileKind::Airplane,
        TileKind::NightLight,
        TileKind::DoNotDisturb,
        TileKind::Muted,
        TileKind::BatterySaver,
        TileKind::GameMode,
        TileKind::MeteredConnection,
        TileKind::HighContrast,
        TileKind::ReduceMotion,
        TileKind::LargeCursor,
    ];

    /// The six tiles the panel has always shown, in order.
    pub const DEFAULT_VISIBLE: [TileKind; 6] = [
        TileKind::Wifi,
        TileKind::Bluetooth,
        TileKind::Airplane,
        TileKind::NightLight,
        TileKind::DoNotDisturb,
        TileKind::Muted,
    ];

    pub fn id(self) -> &'static str {
        match self {
            TileKind::Wifi => "wifi",
            TileKind::Bluetooth => "bluetooth",
            TileKind::Airplane => "airplane",
            TileKind::NightLight => "night-light",
            TileKind::DoNotDisturb => "do-not-disturb",
            TileKind::Muted => "mute",
            TileKind::BatterySaver => "battery-saver",
            TileKind::GameMode => "game-mode",
            TileKind::MeteredConnection => "metered-connection",
            TileKind::HighContrast => "high-contrast",
            TileKind::ReduceMotion => "reduce-motion",
            TileKind::LargeCursor => "large-cursor",
        }
    }

    pub fn from_id(id: &str) -> Option<TileKind> {
        TileKind::ALL.iter().copied().find(|k| k.id() == id.trim())
    }

    pub fn label(self) -> &'static str {
        match self {
            TileKind::Wifi => "Wi-Fi",
            TileKind::Bluetooth => "Bluetooth",
            TileKind::Airplane => "Airplane mode",
            TileKind::NightLight => "Night light",
            TileKind::DoNotDisturb => "Do not disturb",
            TileKind::Muted => "Mute",
            TileKind::BatterySaver => "Battery saver",
            TileKind::GameMode => "Game mode",
            TileKind::MeteredConnection => "Metered connection",
            TileKind::HighContrast => "High contrast",
            TileKind::ReduceMotion => "Reduce motion",
            TileKind::LargeCursor => "Large cursor",
        }
    }

    /// `settings::apply` id for `Action::Toggle`. Wi-Fi,
    /// Bluetooth and airplane keep the radio aliases `quick`
    /// uses, because those carry the cross-field semantics
    /// (airplane clears the radios; Wi-Fi on exits airplane).
    pub fn apply_id(self) -> &'static str {
        match self {
            TileKind::Wifi => "network.wifi_radio",
            TileKind::Bluetooth => "network.bluetooth",
            TileKind::Airplane => "network.airplane_radio",
            TileKind::NightLight => "display.night_light",
            TileKind::DoNotDisturb => "notifications.dnd",
            TileKind::Muted => "sound.muted",
            TileKind::BatterySaver => "power.battery_saver",
            TileKind::GameMode => "gaming.game_mode",
            TileKind::MeteredConnection => "network.metered",
            TileKind::HighContrast => "accessibility.high_contrast",
            TileKind::ReduceMotion => "accessibility.reduce_motion",
            TileKind::LargeCursor => "accessibility.large_cursor",
        }
    }

    /// Canonical Settings row id (deep-link target).
    pub fn row_id(self) -> &'static str {
        match self {
            TileKind::Wifi => "network.wifi",
            TileKind::Bluetooth => "bluetooth.enabled",
            TileKind::Airplane => "network.airplane",
            _ => self.apply_id(),
        }
    }

    pub fn category(self) -> Category {
        match self {
            TileKind::Wifi | TileKind::Airplane | TileKind::MeteredConnection => Category::Network,
            TileKind::Bluetooth => Category::Bluetooth,
            TileKind::NightLight => Category::Display,
            TileKind::DoNotDisturb | TileKind::Muted => Category::Sound,
            TileKind::BatterySaver => Category::Power,
            TileKind::GameMode => Category::Gaming,
            TileKind::HighContrast | TileKind::ReduceMotion | TileKind::LargeCursor => {
                Category::Accessibility
            }
        }
    }

    pub fn deep_link(self) -> String {
        settings_registry::deep_link(self.category(), self.row_id())
    }

    pub fn default_visible(self) -> bool {
        TileKind::DEFAULT_VISIBLE.contains(&self)
    }

    /// Whether the underlying write is confirmation-gated in
    /// Settings (system-plan / sensitive classification). The
    /// integrator decides whether a panel tap confirms; the
    /// flag is surfaced so it cannot be lost by accident.
    pub fn requires_confirmation(self) -> bool {
        settings::id_requires_confirmation(self.row_id())
            || settings::id_requires_confirmation(self.apply_id())
    }

    fn stored_on(self, s: &Settings) -> bool {
        match self {
            TileKind::Wifi => s.wifi,
            TileKind::Bluetooth => s.bluetooth_enabled,
            TileKind::Airplane => s.airplane_mode,
            TileKind::NightLight => s.night_light,
            TileKind::DoNotDisturb => s.do_not_disturb,
            TileKind::Muted => s.muted,
            TileKind::BatterySaver => s.battery_saver,
            TileKind::GameMode => s.game_mode,
            TileKind::MeteredConnection => s.metered_connection,
            TileKind::HighContrast => s.high_contrast,
            TileKind::ReduceMotion => s.reduce_motion,
            TileKind::LargeCursor => s.large_cursor,
        }
    }
}

// ---------------------------------------------------------------- context

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatteryState {
    pub pct: u8,
    pub charging: bool,
}

/// What the host actually knows about the machine right now.
/// `None` means "not probed / unknown" and is reported as such;
/// it is never rendered as present or absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PanelContext {
    pub interfaces_up: usize,
    pub bluetooth_present: Option<bool>,
    /// `None` = no battery detected (desktop) or not probed;
    /// `battery_probed` distinguishes the two honestly.
    pub battery: Option<BatteryState>,
    pub battery_probed: bool,
    pub on_ac: Option<bool>,
}

impl PanelContext {
    /// Build the context from the shell's live system snapshot.
    /// Probing honesty: on Linux the snapshot reads
    /// `/sys/class/bluetooth` and `/sys/class/power_supply`, so an
    /// empty adapter list / absent battery is a probed absence.
    /// On other platforms those sysfs paths do not exist and the
    /// snapshot carries no equivalent probe, so presence stays
    /// unknown (`None` / not probed) instead of being reported
    /// as absent hardware.
    pub fn from_snapshot(snap: &Snapshot) -> PanelContext {
        let probed = snap.is_linux();
        PanelContext {
            interfaces_up: snap.interfaces.iter().filter(|(_, st)| st == "up").count(),
            bluetooth_present: if probed {
                Some(!snap.bluetooth_adapters.is_empty())
            } else if snap.bluetooth_adapters.is_empty() {
                None
            } else {
                Some(true)
            },
            battery: snap.battery.as_ref().map(|(_, pct, status)| BatteryState {
                pct: (*pct).min(100),
                charging: status.eq_ignore_ascii_case("charging"),
            }),
            battery_probed: probed || snap.battery.is_some(),
            on_ac: snap.ac_online,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// Usable, but the detail line must carry the caveat.
    Degraded(String),
    /// Toggling cannot take effect; refused with this reason.
    Unavailable(String),
}

impl Availability {
    pub fn is_actionable(&self) -> bool {
        !matches!(self, Availability::Unavailable(_))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileView {
    pub kind: TileKind,
    pub label: &'static str,
    pub detail: String,
    pub on: bool,
    pub availability: Availability,
    pub apply_id: &'static str,
    pub deep_link: String,
    pub requires_confirmation: bool,
}

pub fn tile_view(kind: TileKind, s: &Settings, ctx: &PanelContext) -> TileView {
    let (on, detail, availability) = match kind {
        TileKind::Wifi => {
            if s.airplane_mode {
                (
                    false,
                    "Off (airplane mode)".into(),
                    Availability::Degraded("Turning Wi-Fi on exits airplane mode".into()),
                )
            } else if s.wifi && ctx.interfaces_up == 0 {
                (
                    true,
                    "On, no interface up".into(),
                    Availability::Degraded("Radio is on but no network interface is up".into()),
                )
            } else if s.wifi {
                (
                    true,
                    format!("{} interface(s) up", ctx.interfaces_up),
                    Availability::Available,
                )
            } else {
                (false, "Off".into(), Availability::Available)
            }
        }
        TileKind::Bluetooth => match ctx.bluetooth_present {
            Some(false) => (
                false,
                "No Bluetooth hardware".into(),
                Availability::Unavailable("No Bluetooth hardware detected".into()),
            ),
            _ if s.airplane_mode => (
                false,
                "Off (airplane mode)".into(),
                Availability::Unavailable(
                    "Bluetooth is suppressed by airplane mode; turn airplane mode off first".into(),
                ),
            ),
            None => (
                s.bluetooth_enabled,
                if s.bluetooth_enabled {
                    "On (hardware not probed)".into()
                } else {
                    "Off (hardware not probed)".into()
                },
                Availability::Degraded("Bluetooth hardware not probed".into()),
            ),
            Some(true) => (
                s.bluetooth_enabled,
                if s.bluetooth_enabled { "On" } else { "Off" }.into(),
                Availability::Available,
            ),
        },
        TileKind::Airplane => (
            s.airplane_mode,
            if s.airplane_mode {
                "Radios off".into()
            } else {
                "Off".into()
            },
            Availability::Available,
        ),
        TileKind::BatterySaver => match (ctx.battery, ctx.battery_probed) {
            (None, true) => (
                false,
                "No battery detected".into(),
                Availability::Unavailable("No battery detected on this device".into()),
            ),
            (None, false) => (
                s.battery_saver,
                "Battery not probed".into(),
                Availability::Degraded("Battery state not probed".into()),
            ),
            (Some(b), _) => (
                s.battery_saver,
                if s.battery_saver {
                    format!("On, battery {}%", b.pct.min(100))
                } else if b.charging {
                    format!("Off, charging at {}%", b.pct.min(100))
                } else {
                    format!("Off, battery {}%", b.pct.min(100))
                },
                Availability::Available,
            ),
        },
        TileKind::Muted => (
            s.muted,
            if s.muted {
                "Muted".into()
            } else {
                format!("Volume {}%", s.volume_pct.min(100))
            },
            Availability::Available,
        ),
        TileKind::DoNotDisturb => (
            s.do_not_disturb,
            if s.do_not_disturb {
                "Alerts silenced".into()
            } else {
                "Off".into()
            },
            Availability::Available,
        ),
        _ => {
            let on = kind.stored_on(s);
            (
                on,
                if on { "On" } else { "Off" }.into(),
                Availability::Available,
            )
        }
    };
    TileView {
        kind,
        label: kind.label(),
        detail,
        on,
        availability,
        apply_id: kind.apply_id(),
        deep_link: kind.deep_link(),
        requires_confirmation: kind.requires_confirmation(),
    }
}

/// Toggle a tile through the real Settings path. Refuses (and
/// changes nothing) when the tile is unavailable in this
/// context, so a tap can never store a preference that the
/// panel then shows as off with no explanation.
pub fn toggle_tile(
    kind: TileKind,
    s: &mut Settings,
    ctx: &PanelContext,
) -> Result<(Effect, String), String> {
    if let Availability::Unavailable(reason) = tile_view(kind, s, ctx).availability {
        return Err(reason);
    }
    Ok(settings::apply(s, kind.apply_id(), Action::Toggle))
}

// ----------------------------------------------------------------- layout

/// User-chosen visible tiles, in panel order (edit mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TileLayout {
    visible: Vec<TileKind>,
}

impl Default for TileLayout {
    fn default() -> Self {
        Self {
            visible: TileKind::DEFAULT_VISIBLE.to_vec(),
        }
    }
}

impl TileLayout {
    pub fn visible(&self) -> &[TileKind] {
        &self.visible
    }

    /// Tiles not currently shown, in catalog order (edit-mode
    /// "add" list).
    pub fn addable(&self) -> Vec<TileKind> {
        TileKind::ALL
            .iter()
            .copied()
            .filter(|k| !self.visible.contains(k))
            .collect()
    }

    pub fn show(&mut self, kind: TileKind) -> Result<(), String> {
        if self.visible.contains(&kind) {
            return Err(format!("{} is already shown", kind.label()));
        }
        if self.visible.len() >= MAX_VISIBLE_TILES {
            return Err(format!("At most {MAX_VISIBLE_TILES} tiles can be shown"));
        }
        self.visible.push(kind);
        Ok(())
    }

    /// Hiding the last tile is refused: an empty panel with no
    /// visible way back into edit mode is a trap.
    pub fn hide(&mut self, kind: TileKind) -> Result<(), String> {
        let Some(pos) = self.visible.iter().position(|k| *k == kind) else {
            return Err(format!("{} is not shown", kind.label()));
        };
        if self.visible.len() == 1 {
            return Err("At least one tile must stay visible".into());
        }
        self.visible.remove(pos);
        Ok(())
    }

    pub fn move_tile(&mut self, kind: TileKind, to_index: usize) -> Result<(), String> {
        let Some(pos) = self.visible.iter().position(|k| *k == kind) else {
            return Err(format!("{} is not shown", kind.label()));
        };
        if to_index >= self.visible.len() {
            return Err("Target position is outside the panel".into());
        }
        let tile = self.visible.remove(pos);
        self.visible.insert(to_index, tile);
        Ok(())
    }

    pub fn reset(&mut self) {
        *self = TileLayout::default();
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from(LAYOUT_HEADER);
        out.push('\n');
        for kind in &self.visible {
            out.push_str("tile\t");
            out.push_str(kind.id());
            out.push('\n');
        }
        out
    }

    /// Bounded, forgiving load: unknown/duplicate tiles and
    /// corrupt lines are skipped; an empty or headerless file
    /// falls back to the default six rather than an empty
    /// panel. A file with a valid header and at least one known
    /// tile is honoured as written.
    pub fn from_text(text: &str) -> TileLayout {
        // Scan past junk lines (proof25): a junk prefix must
        // not hide the real tiles. Still bounded.
        let mut lines = text.lines().take(4096);
        if lines.next() != Some(LAYOUT_HEADER) {
            return TileLayout::default();
        }
        let mut visible: Vec<TileKind> = Vec::new();
        for line in lines {
            let Some(id) = line.strip_prefix("tile\t") else {
                continue;
            };
            if let Some(kind) = TileKind::from_id(id) {
                if !visible.contains(&kind) && visible.len() < MAX_VISIBLE_TILES {
                    visible.push(kind);
                }
            }
        }
        if visible.is_empty() {
            TileLayout::default()
        } else {
            TileLayout { visible }
        }
    }

    /// Atomic save: unique create-new temp beside the target,
    /// fsync, rename. A crash mid-save leaves the previous
    /// layout intact instead of a truncated file that would
    /// silently fall back to the default six.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    pub fn load_from(path: &Path) -> TileLayout {
        // Bounded read enforced while reading (the file is
        // tiny by construction), not after slurping it whole.
        let text = crate::core::read_text_bounded(path, 4096);
        if text.is_empty() {
            TileLayout::default()
        } else {
            TileLayout::from_text(&text)
        }
    }
}

pub fn tile_layout_path(data_dir: &Path) -> PathBuf {
    data_dir.join("quick-settings-tiles.txt")
}

/// Grid shape for `count` tiles in a panel `width_px` wide:
/// tiles are at least ~112px with an 8px gap, 2..=6 columns.
pub fn grid_shape(count: usize, width_px: u32) -> (usize, usize) {
    if count == 0 {
        return (0, 0);
    }
    let cols = (width_px.saturating_add(8) / 120).clamp(2, 6) as usize;
    let cols = cols.min(count);
    (cols, count.div_ceil(cols))
}

// ---------------------------------------------------------------- sliders

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliderKind {
    Volume,
    Brightness,
}

impl SliderKind {
    pub const ALL: [SliderKind; 2] = [SliderKind::Volume, SliderKind::Brightness];

    pub fn label(self) -> &'static str {
        match self {
            SliderKind::Volume => "Volume",
            SliderKind::Brightness => "Brightness",
        }
    }

    pub fn apply_id(self) -> &'static str {
        match self {
            SliderKind::Volume => "sound.volume",
            SliderKind::Brightness => "display.brightness",
        }
    }

    pub fn floor_pct(self) -> u8 {
        match self {
            SliderKind::Volume => 0,
            SliderKind::Brightness => BRIGHTNESS_FLOOR_PCT,
        }
    }

    pub fn pct(self, s: &Settings) -> u8 {
        match self {
            SliderKind::Volume => s.volume_pct.min(100),
            // The panel floor applies to the shown value too
            // (proof25), not only to drags.
            SliderKind::Brightness => s.brightness_pct.clamp(BRIGHTNESS_FLOOR_PCT, 100),
        }
    }

    pub fn clamp_pct(self, pct: i32) -> u8 {
        pct.clamp(self.floor_pct() as i32, 100) as u8
    }

    /// Pointer position (0.0..=1.0 across the track) to percent.
    /// Non-finite input reads as the floor, never a panic.
    pub fn pct_from_fraction(self, fraction: f32) -> u8 {
        if !fraction.is_finite() {
            return self.floor_pct();
        }
        self.clamp_pct((fraction.clamp(0.0, 1.0) * 100.0).round() as i32)
    }

    pub fn fraction_from_pct(self, pct: u8) -> f32 {
        self.clamp_pct(pct as i32) as f32 / 100.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliderKey {
    Left,
    Right,
    PageDown,
    PageUp,
    Home,
    End,
}

pub fn slider_adjust(kind: SliderKind, current_pct: u8, key: SliderKey) -> u8 {
    let cur = kind.clamp_pct(current_pct as i32) as i32;
    let next = match key {
        SliderKey::Left => cur - SLIDER_STEP_PCT,
        SliderKey::Right => cur + SLIDER_STEP_PCT,
        SliderKey::PageDown => cur - SLIDER_PAGE_STEP_PCT,
        SliderKey::PageUp => cur + SLIDER_PAGE_STEP_PCT,
        SliderKey::Home => kind.floor_pct() as i32,
        SliderKey::End => 100,
    };
    kind.clamp_pct(next)
}

/// Apply a slider value through the real Settings stepper
/// (volume above 0 unmutes there; brightness is floored here).
pub fn apply_slider(kind: SliderKind, s: &mut Settings, pct: u8) -> Option<Effect> {
    settings::set_stepper_value(s, kind.apply_id(), kind.clamp_pct(pct as i32))
}

#[derive(Clone, Debug, PartialEq)]
pub struct SliderView {
    pub kind: SliderKind,
    pub label: &'static str,
    pub pct: u8,
    pub detail: String,
    pub apply_id: &'static str,
}

pub fn slider_view(kind: SliderKind, s: &Settings) -> SliderView {
    let pct = kind.pct(s);
    SliderView {
        kind,
        label: kind.label(),
        pct,
        detail: match kind {
            SliderKind::Volume if s.muted => format!("Muted (volume {pct}%)"),
            _ => format!("{pct}%"),
        },
        apply_id: kind.apply_id(),
    }
}

// ------------------------------------------------------------------ panel

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FooterAction {
    OpenSettings,
    Lock,
    Power,
}

impl FooterAction {
    pub const ALL: [FooterAction; 3] = [
        FooterAction::OpenSettings,
        FooterAction::Lock,
        FooterAction::Power,
    ];

    pub fn id(self) -> &'static str {
        match self {
            FooterAction::OpenSettings => "open-settings",
            FooterAction::Lock => "lock",
            FooterAction::Power => "power",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FooterAction::OpenSettings => "All settings",
            FooterAction::Lock => "Lock",
            FooterAction::Power => "Power",
        }
    }

    /// Session action the host runs, if any. Power maps to the
    /// confirm-gated shut-down plan; the host shows the full
    /// session menu from `core::SessionAction::ALL`.
    pub fn session_action(self) -> Option<SessionAction> {
        match self {
            FooterAction::OpenSettings => None,
            FooterAction::Lock => Some(SessionAction::Lock),
            FooterAction::Power => Some(SessionAction::ShutDown),
        }
    }

    pub fn requires_confirm(self) -> bool {
        self.session_action().is_some_and(|a| a.requires_confirm())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Panel {
    pub header: String,
    /// Modes currently suppressing/changing behaviour, for the
    /// panel header chips (empty = nothing special active).
    pub active_modes: Vec<&'static str>,
    pub tiles: Vec<TileView>,
    pub sliders: Vec<SliderView>,
    pub footer: Vec<FooterAction>,
}

pub fn build_panel(s: &Settings, ctx: &PanelContext, layout: &TileLayout) -> Panel {
    let header = match (ctx.battery, ctx.battery_probed, ctx.on_ac) {
        (Some(b), _, _) => format!(
            "Battery {}%{}",
            b.pct.min(100),
            if b.charging { ", charging" } else { "" }
        ),
        (None, true, Some(true)) => "Plugged in, no battery".into(),
        (None, true, _) => "No battery detected".into(),
        (None, false, _) => "Battery state unknown".into(),
    };
    let mut active_modes = Vec::new();
    if s.airplane_mode {
        active_modes.push("Airplane mode");
    }
    if s.do_not_disturb {
        active_modes.push("Do not disturb");
    }
    if s.night_light {
        active_modes.push("Night light");
    }
    if s.battery_saver {
        active_modes.push("Battery saver");
    }
    if s.game_mode {
        active_modes.push("Game mode");
    }
    Panel {
        header,
        active_modes,
        tiles: layout
            .visible()
            .iter()
            .map(|k| tile_view(*k, s, ctx))
            .collect(),
        sliders: SliderKind::ALL.iter().map(|k| slider_view(*k, s)).collect(),
        footer: FooterAction::ALL.to_vec(),
    }
}

// ------------------------------------------------------- settings health

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthSeverity {
    Info,
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HealthFinding {
    pub id: &'static str,
    pub severity: HealthSeverity,
    pub message: String,
    /// Settings page that fixes it; parses via the registry.
    pub deep_link: String,
}

/// Cross-field consistency check over the stored core settings.
/// Individual modules validate their own pages; nothing checked
/// that the fields agree with each other, so an imported or
/// hand-edited file could hold airplane mode with Wi-Fi stored
/// on, sleep before screen-off, or auto-login beside
/// require-password-on-wake with no surface ever saying so.
/// Findings only: this never rewrites a setting.
pub fn settings_health(s: &Settings, ctx: &PanelContext) -> Vec<HealthFinding> {
    let mut out = Vec::new();
    let mut push = |id, severity, message: String, cat: Category, row: &str| {
        out.push(HealthFinding {
            id,
            severity,
            message,
            deep_link: settings_registry::deep_link(cat, row),
        });
    };
    if s.airplane_mode && (s.wifi || s.bluetooth_enabled) {
        push(
            "airplane-radios-stored-on",
            HealthSeverity::Warning,
            "Airplane mode is on but Wi-Fi or Bluetooth is stored as on; \
             the radios stay off until airplane mode is turned off"
                .into(),
            Category::Network,
            "network.airplane",
        );
    }
    if s.battery_saver && s.power_plan == "performance" {
        push(
            "battery-saver-performance-plan",
            HealthSeverity::Warning,
            "Battery saver is on while the performance power plan is selected; \
             the two pull in opposite directions"
                .into(),
            Category::Power,
            "power.battery_saver",
        );
    }
    if s.game_mode && s.battery_saver {
        push(
            "game-mode-battery-saver",
            HealthSeverity::Info,
            "Game mode and battery saver are both on; battery saver may \
             limit the performance game mode asks for"
                .into(),
            Category::Gaming,
            "gaming.game_mode",
        );
    }
    if s.sleep_min > 0 && s.screen_off_min > 0 && s.sleep_min < s.screen_off_min {
        push(
            "sleep-before-screen-off",
            HealthSeverity::Warning,
            format!(
                "The device sleeps after {} min but the screen turns off \
                 after {} min, so the screen-off step never happens",
                s.sleep_min, s.screen_off_min
            ),
            Category::Power,
            "power.sleep",
        );
    }
    if s.lock_after_min > 0 && s.sleep_min > 0 && s.lock_after_min > s.sleep_min {
        push(
            "lock-after-sleep",
            HealthSeverity::Info,
            format!(
                "Auto-lock is set to {} min but sleep happens at {} min; \
                 whether the session locks depends on require-password-on-wake",
                s.lock_after_min, s.sleep_min
            ),
            Category::Users,
            "accounts.lock_after",
        );
    }
    if s.auto_login && s.require_password_on_wake {
        push(
            "auto-login-require-password",
            HealthSeverity::Info,
            "Automatic login is on while a password is required on wake; \
             sign-in is skipped at boot but not after sleep"
                .into(),
            Category::Users,
            "accounts.auto_login",
        );
    }
    if s.brightness_pct == 0 {
        push(
            "brightness-zero",
            HealthSeverity::Warning,
            "Stored brightness is 0%; the display may appear off".into(),
            Category::Display,
            "display.brightness",
        );
    }
    if ctx.battery_probed && ctx.battery.is_none() && s.battery_saver {
        push(
            "battery-saver-no-battery",
            HealthSeverity::Info,
            "Battery saver is stored on but no battery was detected".into(),
            Category::Power,
            "power.battery_saver",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quick;

    fn ctx() -> PanelContext {
        PanelContext {
            interfaces_up: 1,
            bluetooth_present: Some(true),
            battery: Some(BatteryState {
                pct: 72,
                charging: false,
            }),
            battery_probed: true,
            on_ac: Some(false),
        }
    }

    #[test]
    fn default_six_match_quick_tiles() {
        let s = Settings::default();
        let legacy = quick::tiles(&s, 1);
        assert_eq!(legacy.len(), TileKind::DEFAULT_VISIBLE.len());
        for (kind, old) in TileKind::DEFAULT_VISIBLE.iter().zip(&legacy) {
            let view = tile_view(*kind, &s, &ctx());
            assert_eq!(view.label, old.label, "{kind:?}");
            assert_eq!(view.on, old.on, "{kind:?}");
            assert_eq!(view.apply_id, old.apply_id, "{kind:?}");
        }
    }

    #[test]
    fn every_tile_toggle_flips_stored_field() {
        for kind in TileKind::ALL {
            let mut s = Settings::default();
            let before = kind.stored_on(&s);
            let (_, status) = toggle_tile(kind, &mut s, &ctx())
                .unwrap_or_else(|e| panic!("{kind:?} refused: {e}"));
            assert_ne!(kind.stored_on(&s), before, "{kind:?}");
            assert!(!status.contains("Unknown"), "{kind:?}: {status}");
            // No tile may be a sensitive write.
            assert!(!settings::is_sensitive(kind.row_id()), "{kind:?}");
            assert!(!settings::is_sensitive(kind.apply_id()), "{kind:?}");
        }
    }

    #[test]
    fn tile_deep_links_parse_back() {
        for kind in TileKind::ALL {
            let (cat, row) = settings_registry::parse_deep_link(&kind.deep_link())
                .unwrap_or_else(|| panic!("{kind:?} link does not parse"));
            assert_eq!(cat, Some(kind.category()), "{kind:?}");
            assert_eq!(row, kind.row_id(), "{kind:?}");
            // The row must actually exist on that page, or the
            // panel's right-click/O deep link would dead-end.
            let rows = settings::rows(kind.category(), &Settings::default(), &Snapshot::default());
            assert!(
                rows.iter().any(|r| r.id == kind.row_id()),
                "{kind:?} row {} missing from {:?}",
                kind.row_id(),
                kind.category()
            );
        }
    }

    #[test]
    fn unavailable_tiles_refuse_without_changing_settings() {
        // No Bluetooth hardware.
        let mut s = Settings::default();
        let mut c = ctx();
        c.bluetooth_present = Some(false);
        let before = s.clone();
        assert!(toggle_tile(TileKind::Bluetooth, &mut s, &c).is_err());
        assert_eq!(s, before);
        // Bluetooth suppressed by airplane mode: stored-on would
        // show as off, so it is refused with the reason.
        s.airplane_mode = true;
        s.bluetooth_enabled = false;
        let err = toggle_tile(TileKind::Bluetooth, &mut s, &ctx()).unwrap_err();
        assert!(err.contains("airplane"), "{err}");
        assert!(!s.bluetooth_enabled);
        // Wi-Fi under airplane is the documented exit path.
        s.wifi = false;
        toggle_tile(TileKind::Wifi, &mut s, &ctx()).unwrap();
        assert!(s.wifi && !s.airplane_mode);
        // Battery saver with a probed-absent battery.
        let mut c = ctx();
        c.battery = None;
        let mut s = Settings::default();
        assert!(toggle_tile(TileKind::BatterySaver, &mut s, &c).is_err());
        assert!(!s.battery_saver);
        // Unprobed battery is degraded, not refused, and says so.
        c.battery_probed = false;
        let view = tile_view(TileKind::BatterySaver, &s, &c);
        assert!(matches!(view.availability, Availability::Degraded(_)));
        toggle_tile(TileKind::BatterySaver, &mut s, &c).unwrap();
        assert!(s.battery_saver);
    }

    #[test]
    fn wifi_on_without_interface_is_degraded_not_fake_connected() {
        let s = Settings::default();
        let mut c = ctx();
        c.interfaces_up = 0;
        let view = tile_view(TileKind::Wifi, &s, &c);
        assert!(view.on);
        assert!(view.detail.contains("no interface up"), "{}", view.detail);
        assert!(matches!(view.availability, Availability::Degraded(_)));
    }

    #[test]
    fn layout_edit_roundtrip_and_guards() {
        let mut layout = TileLayout::default();
        assert_eq!(layout.visible(), TileKind::DEFAULT_VISIBLE);
        assert_eq!(layout.addable().len(), 6);
        layout.show(TileKind::BatterySaver).unwrap();
        assert!(layout.show(TileKind::BatterySaver).is_err());
        layout.move_tile(TileKind::BatterySaver, 0).unwrap();
        assert_eq!(layout.visible()[0], TileKind::BatterySaver);
        assert!(layout.move_tile(TileKind::BatterySaver, 99).is_err());
        layout.hide(TileKind::Muted).unwrap();
        assert!(layout.hide(TileKind::Muted).is_err());
        let text = layout.to_text();
        assert_eq!(TileLayout::from_text(&text), layout);
        layout.reset();
        assert_eq!(layout, TileLayout::default());
        // Last tile cannot be hidden.
        let mut single = TileLayout::from_text(&format!("{LAYOUT_HEADER}\ntile\twifi\n"));
        assert_eq!(single.visible(), [TileKind::Wifi]);
        assert!(single.hide(TileKind::Wifi).is_err());
    }

    #[test]
    fn layout_load_skips_corrupt_and_falls_back() {
        assert_eq!(TileLayout::from_text(""), TileLayout::default());
        assert_eq!(TileLayout::from_text("garbage"), TileLayout::default());
        let text = format!(
            "{LAYOUT_HEADER}\ntile\tgame-mode\ntile\tnope\ntile\tgame-mode\njunk\ntile\tmute\n"
        );
        assert_eq!(
            TileLayout::from_text(&text).visible(),
            [TileKind::GameMode, TileKind::Muted]
        );
        // Header with no known tile: default, never empty.
        assert_eq!(
            TileLayout::from_text(&format!("{LAYOUT_HEADER}\ntile\tnope\n")),
            TileLayout::default()
        );
    }

    #[test]
    fn grid_shape_bounds() {
        assert_eq!(grid_shape(0, 400), (0, 0));
        assert_eq!(grid_shape(6, 360), (3, 2));
        assert_eq!(grid_shape(6, 2000), (6, 1));
        assert_eq!(grid_shape(12, 100), (2, 6));
        assert_eq!(grid_shape(1, 2000), (1, 1));
    }

    #[test]
    fn slider_keys_fraction_and_floor() {
        assert_eq!(slider_adjust(SliderKind::Volume, 60, SliderKey::Right), 65);
        assert_eq!(
            slider_adjust(SliderKind::Volume, 60, SliderKey::PageDown),
            40
        );
        assert_eq!(slider_adjust(SliderKind::Volume, 3, SliderKey::Left), 0);
        assert_eq!(
            slider_adjust(SliderKind::Brightness, 10, SliderKey::Home),
            5
        );
        assert_eq!(
            slider_adjust(SliderKind::Brightness, 98, SliderKey::End),
            100
        );
        assert_eq!(SliderKind::Brightness.pct_from_fraction(0.0), 5);
        assert_eq!(SliderKind::Volume.pct_from_fraction(0.5), 50);
        assert_eq!(SliderKind::Volume.pct_from_fraction(f32::NAN), 0);
        assert_eq!(SliderKind::Volume.pct_from_fraction(2.0), 100);
        assert!((SliderKind::Volume.fraction_from_pct(25) - 0.25).abs() < f32::EPSILON);
    }

    #[test]
    fn apply_slider_wires_through_settings() {
        let mut s = Settings::default();
        s.muted = true;
        assert_eq!(
            apply_slider(SliderKind::Volume, &mut s, 40),
            Some(Effect::Volume)
        );
        assert_eq!(s.volume_pct, 40);
        assert!(!s.muted, "volume above 0 unmutes");
        assert_eq!(
            apply_slider(SliderKind::Brightness, &mut s, 0),
            Some(Effect::Brightness)
        );
        assert_eq!(s.brightness_pct, BRIGHTNESS_FLOOR_PCT);
    }

    #[test]
    fn panel_header_modes_and_footer() {
        let mut s = Settings::default();
        s.do_not_disturb = true;
        s.night_light = true;
        let panel = build_panel(&s, &ctx(), &TileLayout::default());
        assert_eq!(panel.header, "Battery 72%");
        assert_eq!(panel.active_modes, ["Do not disturb", "Night light"]);
        assert_eq!(panel.tiles.len(), 6);
        assert_eq!(panel.sliders.len(), 2);
        assert!(!FooterAction::Lock.requires_confirm());
        assert!(FooterAction::Power.requires_confirm());
        assert_eq!(FooterAction::OpenSettings.session_action(), None);
        // Unknown battery is stated, not invented.
        let panel = build_panel(&s, &PanelContext::default(), &TileLayout::default());
        assert_eq!(panel.header, "Battery state unknown");
    }

    #[test]
    fn settings_health_flags_contradictions_only() {
        let s = Settings::default();
        assert!(settings_health(&s, &ctx()).is_empty());
        let mut s = Settings::default();
        s.airplane_mode = true; // wifi/bluetooth still stored on
        s.battery_saver = true;
        s.power_plan = "performance".into();
        s.sleep_min = 5;
        s.screen_off_min = 10;
        s.auto_login = true; // require_password_on_wake defaults true
        s.brightness_pct = 0;
        let findings = settings_health(&s, &ctx());
        let ids: Vec<&str> = findings.iter().map(|f| f.id).collect();
        assert!(ids.contains(&"airplane-radios-stored-on"), "{ids:?}");
        assert!(ids.contains(&"battery-saver-performance-plan"), "{ids:?}");
        assert!(ids.contains(&"sleep-before-screen-off"), "{ids:?}");
        assert!(ids.contains(&"auto-login-require-password"), "{ids:?}");
        assert!(ids.contains(&"brightness-zero"), "{ids:?}");
        for f in &findings {
            let (cat, row) =
                settings_registry::parse_deep_link(&f.deep_link).unwrap_or_else(|| panic!("{f:?}"));
            let cat = cat.unwrap_or_else(|| panic!("{f:?} has no category"));
            let rows = settings::rows(cat, &s, &Snapshot::default());
            assert!(
                rows.iter().any(|r| r.id == row),
                "{f:?} row {row} missing from {cat:?}"
            );
        }
        // 0 = never: no false positives from disabled timeouts.
        let mut s = Settings::default();
        s.sleep_min = 0;
        s.screen_off_min = 30;
        s.lock_after_min = 0;
        assert!(settings_health(&s, &ctx()).is_empty());
    }
    #[test]
    fn context_from_snapshot_is_honest_about_probing() {
        let mut snap = Snapshot {
            platform: "Linux",
            interfaces: vec![
                ("wlan0".into(), "up".into()),
                ("eth0".into(), "down".into()),
            ],
            battery: Some(("BAT0".into(), 140, "Charging".into())),
            ac_online: Some(true),
            ..Snapshot::default()
        };
        let c = PanelContext::from_snapshot(&snap);
        assert_eq!(c.interfaces_up, 1);
        // Linux sysfs was read: no adapter dir = probed absence.
        assert_eq!(c.bluetooth_present, Some(false));
        assert_eq!(
            c.battery,
            Some(BatteryState {
                pct: 100,
                charging: true
            })
        );
        assert!(c.battery_probed);
        assert_eq!(c.on_ac, Some(true));
        // Non-Linux: empty lists are "not probed", never absent.
        snap.platform = "Windows";
        snap.battery = None;
        let c = PanelContext::from_snapshot(&snap);
        assert_eq!(c.bluetooth_present, None);
        assert_eq!(c.battery, None);
        assert!(!c.battery_probed);
        snap.bluetooth_adapters = vec!["hci0".into()];
        assert_eq!(
            PanelContext::from_snapshot(&snap).bluetooth_present,
            Some(true)
        );
    }

    #[test]
    fn layout_save_is_atomic_and_roundtrips() {
        let dir =
            std::env::temp_dir().join(format!("crabby-quick-layout-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = tile_layout_path(&dir);
        let mut layout = TileLayout::default();
        layout.show(TileKind::GameMode).unwrap();
        layout.save_to(&path).unwrap();
        assert_eq!(TileLayout::load_from(&path), layout);
        // Overwrite in place; no temp litter remains.
        layout.hide(TileKind::GameMode).unwrap();
        layout.save_to(&path).unwrap();
        assert_eq!(TileLayout::load_from(&path), TileLayout::default());
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["quick-settings-tiles.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_grid_slider_floor_and_layout_junk_prefix() {
        assert_eq!(grid_shape(12, u32::MAX), (6, 2));
        let mut s = Settings::default();
        s.brightness_pct = 0;
        assert_eq!(SliderKind::Brightness.pct(&s), BRIGHTNESS_FLOOR_PCT);
        // Junk lines before the real tiles must not hide them.
        let mut text = String::from(LAYOUT_HEADER);
        text.push('\n');
        for _ in 0..200 {
            text.push_str("junk\n");
        }
        text.push_str("tile\twifi\n");
        assert_eq!(TileLayout::from_text(&text).visible(), [TileKind::Wifi]);
    }
}
