//! Quick-settings model: toggles, sliders, battery / power
//! profile, mutation plans and the calendar-flyout date math.
//!
//! Honesty rules baked into the model:
//! - System mutations (Wi-Fi, Bluetooth, airplane, brightness,
//!   volume, power profile) never run directly. They produce a
//!   [`MutationPlan`] that a human (or a confirmed agent call)
//!   must approve; the backend executor then runs the exact
//!   unprivileged argv chain with fallbacks and read-back
//!   verification, and the model folds only on success. Nothing
//!   here invokes sudo.
//! - Local preferences (Do Not Disturb, night light, dark mode)
//!   are Crabby-owned state and apply immediately, with undo.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Toggle {
    Wifi,
    Bluetooth,
    Airplane,
    DoNotDisturb,
    NightLight,
    DarkMode,
}

impl Toggle {
    pub const ALL: [Toggle; 6] = [
        Toggle::Wifi,
        Toggle::Bluetooth,
        Toggle::Airplane,
        Toggle::DoNotDisturb,
        Toggle::NightLight,
        Toggle::DarkMode,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Toggle::Wifi => "wifi",
            Toggle::Bluetooth => "bluetooth",
            Toggle::Airplane => "airplane",
            Toggle::DoNotDisturb => "dnd",
            Toggle::NightLight => "night-light",
            Toggle::DarkMode => "dark-mode",
        }
    }
    pub fn from_id(s: &str) -> Option<Toggle> {
        Toggle::ALL.into_iter().find(|t| t.id() == s)
    }
    pub fn label(self) -> &'static str {
        match self {
            Toggle::Wifi => "Wi-Fi",
            Toggle::Bluetooth => "Bluetooth",
            Toggle::Airplane => "Airplane mode",
            Toggle::DoNotDisturb => "Do Not Disturb",
            Toggle::NightLight => "Night light",
            Toggle::DarkMode => "Dark mode",
        }
    }
    /// System toggles need a plan + confirmation; Crabby-local
    /// preferences apply immediately.
    pub fn is_system(self) -> bool {
        matches!(self, Toggle::Wifi | Toggle::Bluetooth | Toggle::Airplane)
    }
    pub fn detail(self, on: bool) -> &'static str {
        match (self, on) {
            (Toggle::Wifi, true) => "Radio on",
            (Toggle::Wifi, false) => "Radio off",
            (Toggle::Bluetooth, true) => "Adapter on",
            (Toggle::Bluetooth, false) => "Adapter off",
            (Toggle::Airplane, true) => "All radios off",
            (Toggle::Airplane, false) => "Radios allowed",
            (Toggle::DoNotDisturb, true) => "Banners silenced",
            (Toggle::DoNotDisturb, false) => "Banners shown",
            (Toggle::NightLight, true) => "Warm tint on",
            (Toggle::NightLight, false) => "Warm tint off",
            (Toggle::DarkMode, true) => "Dark theme",
            (Toggle::DarkMode, false) => "Light theme",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slider {
    Brightness,
    Volume,
}

impl Slider {
    pub fn id(self) -> &'static str {
        match self {
            Slider::Brightness => "brightness",
            Slider::Volume => "volume",
        }
    }
    pub fn from_id(s: &str) -> Option<Slider> {
        match s {
            "brightness" => Some(Slider::Brightness),
            "volume" => Some(Slider::Volume),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Slider::Brightness => "Brightness",
            Slider::Volume => "Volume",
        }
    }
    /// Lowest value the UI will plan: a fully black panel or a
    /// silent-but-unmuted output is a trap, so brightness floors
    /// at 5% and mute is its own explicit toggle.
    pub fn floor(self) -> u8 {
        match self {
            Slider::Brightness => 5,
            Slider::Volume => 0,
        }
    }
    pub fn clamp(self, v: i32) -> u8 {
        v.clamp(self.floor() as i32, 100) as u8
    }
    /// Snap a raw value to the nearest multiple of `step`
    /// (keyboard increments, scroll-wheel detents, coarse drag
    /// snapping), then clamp to the allowed range. A step of 0
    /// or 1 means "no snapping". Ties round away from the floor
    /// so e.g. 52 with step 5 becomes 50 and 53 becomes 55, while
    /// the endpoints floor/100 always stay reachable exactly.
    pub fn quantize(self, v: i32, step: u8) -> u8 {
        let clamped = self.clamp(v);
        if step <= 1 {
            return clamped;
        }
        let step = step as i32;
        let base = self.floor() as i32;
        // Snap on a grid anchored at the floor so brightness
        // (floor 5) snaps 5,10,15,... and volume 0,5,10,...
        let rel = clamped as i32 - base;
        let snapped = base + ((rel + step / 2) / step) * step;
        self.clamp(snapped)
    }
    /// Value after `steps` detents of `step_size` percent from
    /// `current`, saturating instead of overflowing on hostile
    /// deltas (a stuck scroll wheel must not wrap the volume).
    pub fn stepped(self, current: u8, steps: i32, step_size: u8) -> u8 {
        let delta = steps.saturating_mul(step_size.max(1) as i32);
        self.clamp((current as i32).saturating_add(delta))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerProfile {
    PowerSaver,
    Balanced,
    Performance,
}

impl PowerProfile {
    pub const ALL: [PowerProfile; 3] = [
        PowerProfile::PowerSaver,
        PowerProfile::Balanced,
        PowerProfile::Performance,
    ];
    pub fn id(self) -> &'static str {
        match self {
            PowerProfile::PowerSaver => "power-saver",
            PowerProfile::Balanced => "balanced",
            PowerProfile::Performance => "performance",
        }
    }
    pub fn from_id(s: &str) -> Option<PowerProfile> {
        PowerProfile::ALL.into_iter().find(|p| p.id() == s)
    }
    pub fn label(self) -> &'static str {
        match self {
            PowerProfile::PowerSaver => "Power saver",
            PowerProfile::Balanced => "Balanced",
            PowerProfile::Performance => "Performance",
        }
    }
    pub fn detail(self) -> &'static str {
        match self {
            PowerProfile::PowerSaver => "Caps clocks, dims sooner",
            PowerProfile::Balanced => "Everyday default",
            PowerProfile::Performance => "Full clocks, fans up",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Battery {
    pub percent: u8,
    pub charging: bool,
    pub plugged: bool,
    /// Minutes remaining estimate, when the source provides one.
    pub minutes_left: Option<u32>,
    pub source: String,
}

impl Battery {
    pub fn label(&self) -> String {
        // Forged percent >100 is unknown, not clamped to a
        // plausible full battery (proof18).
        if self.percent > 100 {
            return "Battery level unknown".into();
        }
        let state = if self.charging {
            "Charging"
        } else if self.plugged {
            "Plugged in, not charging"
        } else {
            "On battery"
        };
        // An implausible estimate (zero, or beyond a week)
        // is omitted, not labelled (proof19).
        let minutes_left = self.minutes_left.filter(|m| (1..=7 * 24 * 60).contains(m));
        match minutes_left {
            Some(m) if !self.charging => {
                format!(
                    "{}% - {state}, about {}",
                    self.percent.min(100),
                    fmt_minutes(m)
                )
            }
            Some(m) => format!(
                "{}% - {state}, full in about {}",
                self.percent.min(100),
                fmt_minutes(m)
            ),
            None => format!("{}% - {state}", self.percent.min(100)),
        }
    }
    pub fn is_low(&self) -> bool {
        !self.plugged && self.percent <= 20
    }
}

pub fn fmt_minutes(m: u32) -> String {
    if m < 60 {
        format!("{m} min")
    } else {
        format!("{} h {:02} min", m / 60, m % 60)
    }
}

/// One planned, confirmable change. `command` is shown to the
/// user verbatim; the backend executor runs the matching argv
/// chain (`backend::argv_chain_for_change`) on confirm.
#[derive(Clone, Debug, PartialEq)]
pub struct MutationPlan {
    pub title: String,
    pub summary: String,
    pub steps: Vec<String>,
    pub command: String,
    pub reversible: String,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Toggle(Toggle, bool),
    Slider(Slider, u8),
    Muted(bool),
    PowerProfile(PowerProfile),
}

impl Change {
    pub fn describe(&self) -> String {
        match self {
            Change::Toggle(t, on) => format!("{} {}", t.label(), if *on { "on" } else { "off" }),
            Change::Slider(s, v) => format!("{} {}%", s.label(), (*v).min(100)),
            Change::Muted(m) => {
                if *m {
                    "Mute output".into()
                } else {
                    "Unmute output".into()
                }
            }
            Change::PowerProfile(p) => format!("Power profile: {}", p.label()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct QuickState {
    pub wifi: bool,
    pub bluetooth: bool,
    pub airplane: bool,
    pub dnd: bool,
    pub night_light: bool,
    pub dark_mode: bool,
    pub brightness: u8,
    pub volume: u8,
    pub muted: bool,
    pub power_profile: PowerProfile,
    pub battery: Option<Battery>,
    /// Optional daily window during which night light should be
    /// on. Planning only: evaluating a schedule never mutates
    /// state by itself; the shell decides when to apply it.
    pub night_schedule: Option<DaySchedule>,
    /// Optional daily window during which Do Not Disturb should
    /// be on. Same planning-only contract as `night_schedule`.
    pub dnd_schedule: Option<DaySchedule>,
    /// Wi-Fi/Bluetooth state saved when airplane mode turned on,
    /// restored when it turns off (standard shell behaviour).
    saved_radios: Option<(bool, bool)>,
}

impl Default for QuickState {
    fn default() -> Self {
        Self {
            wifi: true,
            bluetooth: false,
            airplane: false,
            dnd: false,
            night_light: false,
            dark_mode: false,
            brightness: 70,
            volume: 45,
            muted: false,
            power_profile: PowerProfile::Balanced,
            battery: None,
            night_schedule: None,
            dnd_schedule: None,
            saved_radios: None,
        }
    }
}

impl QuickState {
    pub fn get(&self, t: Toggle) -> bool {
        match t {
            Toggle::Wifi => self.wifi,
            Toggle::Bluetooth => self.bluetooth,
            Toggle::Airplane => self.airplane,
            Toggle::DoNotDisturb => self.dnd,
            Toggle::NightLight => self.night_light,
            Toggle::DarkMode => self.dark_mode,
        }
    }
    fn set_raw(&mut self, t: Toggle, on: bool) {
        match t {
            Toggle::Wifi => self.wifi = on,
            Toggle::Bluetooth => self.bluetooth = on,
            Toggle::Airplane => self.airplane = on,
            Toggle::DoNotDisturb => self.dnd = on,
            Toggle::NightLight => self.night_light = on,
            Toggle::DarkMode => self.dark_mode = on,
        }
    }
    pub fn slider(&self, s: Slider) -> u8 {
        // Fields are public, so a hand-built/hostile state can
        // hold 200%; consumers through this accessor see the
        // clamped value the panel can actually represent.
        s.clamp(match s {
            Slider::Brightness => self.brightness,
            Slider::Volume => self.volume,
        } as i32)
    }

    /// Build the confirmable plan for a system change. Returns
    /// None when the change is a no-op. Plans never contain sudo:
    /// the real backends (NetworkManager / BlueZ / rfkill via
    /// logind, logind SetBrightness, PipeWire, power-profiles-
    /// daemon) are all unprivileged D-Bus calls for the seat user.
    pub fn plan(&self, change: Change) -> Option<MutationPlan> {
        self.plan_inner(change, false)
    }

    /// Plan even when the change equals the model value. For
    /// enforce-model reconciliation and undo, hardware (not the
    /// model) is what differs: a model-equal change is exactly
    /// the one that must run, and `plan` returning None there
    /// made EnforceModel a silent no-op.
    pub fn plan_forced(&self, change: Change) -> Option<MutationPlan> {
        self.plan_inner(change, true)
    }

    fn plan_inner(&self, change: Change, force: bool) -> Option<MutationPlan> {
        let (title, summary, steps, command, reversible) = match &change {
            Change::Toggle(t, on) => {
                // No no-op success from incoherent state
                // (proof24): airplane on with a radio on is
                // not "already set" for that radio.
                let incoherent = self.airplane && (self.wifi || self.bluetooth);
                if self.get(*t) == *on && !force && !incoherent {
                    return None;
                }
                let verb = if *on { "Turn on" } else { "Turn off" };
                let (steps, command) = match t {
                    Toggle::Wifi => (
                        vec![
                            format!(
                                "Ask NetworkManager to {} the Wi-Fi radio",
                                if *on { "enable" } else { "disable" }
                            ),
                            "Existing Wi-Fi connections drop when turning off".into(),
                        ],
                        format!("nmcli radio wifi {}", if *on { "on" } else { "off" }),
                    ),
                    Toggle::Bluetooth => (
                        vec![
                            format!(
                                "Ask BlueZ to {} the adapter",
                                if *on { "power" } else { "unpower" }
                            ),
                            "Paired devices disconnect when turning off".into(),
                        ],
                        format!("bluetoothctl power {}", if *on { "on" } else { "off" }),
                    ),
                    Toggle::Airplane => (
                        vec![
                            if *on {
                                "Block Wi-Fi and Bluetooth radios (rfkill), remembering their current state".into()
                            } else {
                                "Unblock radios and restore the Wi-Fi/Bluetooth state from before airplane mode".into()
                            },
                            "Wired networking is unaffected".into(),
                        ],
                        format!("rfkill {} all", if *on { "block" } else { "unblock" }),
                    ),
                    _ => (vec!["Apply Crabby-local preference".into()], String::new()),
                };
                (
                    format!("{verb} {}", t.label()),
                    format!(
                        "{} is currently {}.",
                        t.label(),
                        if self.get(*t) { "on" } else { "off" }
                    ),
                    steps,
                    command,
                    format!(
                        "Undo restores {} {}.",
                        t.label(),
                        if self.get(*t) { "on" } else { "off" }
                    ),
                )
            }
            Change::Slider(s, v) => {
                let v = s.clamp(*v as i32);
                // Raw forged percent (>100) clamps for display
                // but is not "already set" (proof24).
                let raw = match s {
                    Slider::Brightness => self.brightness,
                    Slider::Volume => self.volume,
                };
                if raw == v && !(*s == Slider::Volume && self.muted && v > 0) && !force {
                    return None;
                }
                let (steps, command) = match s {
                    Slider::Brightness => (
                        vec![
                            "Ask logind to set the backlight (SetBrightness, unprivileged for the active seat)".into(),
                            format!("Panel goes from {}% to {v}%", self.slider(Slider::Brightness)),
                        ],
                        format!("brightnessctl set {v}%  (via logind in the real backend)"),
                    ),
                    Slider::Volume => (
                        vec![
                            "Ask PipeWire/WirePlumber to set the default sink volume".into(),
                            format!("Output goes from {}% to {v}%", self.slider(Slider::Volume)),
                        ],
                        format!("wpctl set-volume @DEFAULT_AUDIO_SINK@ {v}%"),
                    ),
                };
                (
                    format!("Set {} to {v}%", s.label().to_lowercase()),
                    format!("{} is currently {}%.", s.label(), self.slider(*s)),
                    steps,
                    command,
                    format!("Undo restores {}%.", self.slider(*s)),
                )
            }
            Change::Muted(m) => {
                if self.muted == *m && !force {
                    return None;
                }
                (
                    if *m {
                        "Mute output".into()
                    } else {
                        "Unmute output".into()
                    },
                    format!("Volume stays at {}%.", self.slider(Slider::Volume)),
                    vec!["Ask PipeWire/WirePlumber to toggle sink mute".into()],
                    format!(
                        "wpctl set-mute @DEFAULT_AUDIO_SINK@ {}",
                        if *m { "1" } else { "0" }
                    ),
                    "Undo toggles mute back.".into(),
                )
            }
            Change::PowerProfile(p) => {
                if self.power_profile == *p && !force {
                    return None;
                }
                (
                    format!("Switch to {}", p.label()),
                    format!(
                        "Current profile: {}. {}",
                        self.power_profile.label(),
                        p.detail()
                    ),
                    vec![
                        "Ask power-profiles-daemon to activate the profile".into(),
                        "CPU governor and platform profile follow the daemon".into(),
                    ],
                    format!("powerprofilesctl set {}", p.id()),
                    format!("Undo restores {}.", self.power_profile.label()),
                )
            }
        };
        let change = match change {
            Change::Slider(s, v) => Change::Slider(s, s.clamp(v as i32)),
            other => other,
        };
        Some(MutationPlan {
            title,
            summary,
            steps,
            command,
            reversible,
            change,
        })
    }

    /// Fold a confirmed, backend-applied change into the model.
    /// Hardware is the backend executor's job; this only records
    /// the resulting state. Returns the inverse change for undo.
    pub fn apply(&mut self, change: &Change) -> Change {
        match change {
            Change::Toggle(t, on) => {
                let prev = self.get(*t);
                match (t, on) {
                    (Toggle::Airplane, true) => {
                        if !self.airplane {
                            self.saved_radios = Some((self.wifi, self.bluetooth));
                        }
                        self.wifi = false;
                        self.bluetooth = false;
                        self.airplane = true;
                    }
                    (Toggle::Airplane, false) => {
                        self.airplane = false;
                        if let Some((w, b)) = self.saved_radios.take() {
                            self.wifi = w;
                            self.bluetooth = b;
                        }
                    }
                    (Toggle::Wifi, true) | (Toggle::Bluetooth, true) => {
                        // Turning a radio on exits airplane mode.
                        self.airplane = false;
                        self.saved_radios = None;
                        self.set_raw(*t, true);
                    }
                    _ => self.set_raw(*t, *on),
                }
                Change::Toggle(*t, prev)
            }
            Change::Slider(s, v) => {
                let prev = self.slider(*s);
                let v = s.clamp(*v as i32);
                match s {
                    Slider::Brightness => self.brightness = v,
                    Slider::Volume => {
                        self.volume = v;
                        if v > 0 {
                            self.muted = false;
                        }
                    }
                }
                Change::Slider(*s, prev)
            }
            Change::Muted(m) => {
                let prev = self.muted;
                self.muted = *m;
                Change::Muted(prev)
            }
            Change::PowerProfile(p) => {
                let prev = self.power_profile;
                self.power_profile = *p;
                Change::PowerProfile(prev)
            }
        }
    }
}

/// One undoable step: the inverse change to run through the
/// backend plus the pre-change state. The inverse alone does
/// not restore side effects (airplane exit clearing saved
/// radios, volume clearing mute), so undo restores the fields
/// `apply` can touch from `prior` after the backend succeeds.
#[derive(Clone, Debug, PartialEq)]
pub struct UndoEntry {
    pub inverse: Change,
    pub prior: QuickState,
}

impl QuickState {
    /// Restore every field `apply` can touch from `prior`
    /// (battery/schedules are observations/preferences undo
    /// must not rewind).
    pub fn restore_undo_fields(&mut self, prior: &QuickState) {
        self.wifi = prior.wifi;
        self.bluetooth = prior.bluetooth;
        self.airplane = prior.airplane;
        self.dnd = prior.dnd;
        self.night_light = prior.night_light;
        self.dark_mode = prior.dark_mode;
        self.brightness = prior.brightness;
        self.volume = prior.volume;
        self.muted = prior.muted;
        self.power_profile = prior.power_profile;
        self.saved_radios = prior.saved_radios;
    }

    /// Radio state saved when airplane mode turned on (persisted so
    /// turning airplane off after a restart restores it too).
    pub fn saved_radios(&self) -> Option<(bool, bool)> {
        self.saved_radios
    }
    pub fn set_saved_radios(&mut self, saved: Option<(bool, bool)>) {
        self.saved_radios = saved;
    }
    /// Raw setters for the persistence loader only: they bypass
    /// plan/confirm because restoring your own saved settings is
    /// not a new system change. Invariants are repaired after load.
    pub fn set_persisted_toggle(&mut self, t: Toggle, on: bool) {
        self.set_raw(t, on);
    }
    pub fn set_persisted_slider(&mut self, s: Slider, v: u8) {
        match s {
            Slider::Brightness => self.brightness = s.clamp(v as i32),
            Slider::Volume => self.volume = s.clamp(v as i32),
        }
    }

    /// Enforce cross-toggle invariants, returning repair notes.
    /// The one hard invariant: airplane mode on means both radios
    /// off (their pre-airplane state is remembered for restore).
    pub fn repair_invariants(&mut self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.airplane && (self.wifi || self.bluetooth) {
            if self.saved_radios.is_none() {
                self.saved_radios = Some((self.wifi, self.bluetooth));
            }
            self.wifi = false;
            self.bluetooth = false;
            notes.push(
                "Airplane mode was on with radios enabled; radios turned off                  (previous radio state remembered)"
                    .into(),
            );
        }
        if !self.airplane && self.saved_radios.is_some() {
            // Saved radios only mean something while airplane
            // is on. Clearing is a repair, not silent loss:
            // the load must not report clean (proof20).
            self.saved_radios = None;
            notes.push("Saved radio state without airplane mode was discarded".into());
        }
        let b = Slider::Brightness.clamp(self.brightness as i32);
        if b != self.brightness {
            self.brightness = b;
            notes.push("Brightness clamped to the allowed range".into());
        }
        let v = Slider::Volume.clamp(self.volume as i32);
        if v != self.volume {
            self.volume = v;
            notes.push("Volume clamped to the allowed range".into());
        }
        notes
    }

    /// True when a radio toggle is currently blocked by airplane
    /// mode (the tile should render disabled-with-reason, and
    /// turning it on is the gesture that exits airplane mode).
    pub fn radio_blocked(&self, t: Toggle) -> bool {
        self.airplane && matches!(t, Toggle::Wifi | Toggle::Bluetooth)
    }

    /// Detail line for a toggle tile that reflects interdependencies.
    pub fn effective_detail(&self, t: Toggle) -> String {
        if self.radio_blocked(t) {
            return "Off (airplane mode)".into();
        }
        let base = t.detail(self.get(t));
        if t.is_system() {
            format!("{base} (system backend)")
        } else {
            base.to_string()
        }
    }

    /// Keyboard step for a slider (e.g. +/- keys, scroll wheel):
    /// returns the change to plan, or None at the limit. Stepping
    /// volume up from muted unmutes via the normal apply path.
    pub fn step_slider(&self, s: Slider, delta: i32) -> Option<Change> {
        let next = s.clamp((self.slider(s) as i32).saturating_add(delta));
        if next == self.slider(s) && !(s == Slider::Volume && self.muted && delta > 0) {
            None
        } else {
            Some(Change::Slider(s, next))
        }
    }

    /// Power-profile suggestion from battery state. Suggestion
    /// only: the model never switches profiles on its own, and the
    /// UI must present this as a recommendation, not an action
    /// already taken. None when no battery readout exists (desktop
    /// / VM) or the current profile already fits.
    pub fn suggested_power_profile(&self) -> Option<(PowerProfile, &'static str)> {
        let battery = self.battery.as_ref()?;
        if !battery.plugged && battery.percent <= 20 {
            if self.power_profile != PowerProfile::PowerSaver {
                return Some((
                    PowerProfile::PowerSaver,
                    "Battery is low and unplugged; power saver extends runtime",
                ));
            }
            return None;
        }
        if battery.plugged && self.power_profile == PowerProfile::PowerSaver {
            return Some((
                PowerProfile::Balanced,
                "Plugged in; balanced restores full responsiveness",
            ));
        }
        None
    }

    /// One-line status summary for the panel header / tray tooltip.
    pub fn summary_line(&self) -> String {
        let mut parts = Vec::new();
        if self.airplane {
            parts.push("Airplane mode".to_string());
        } else {
            parts.push(if self.wifi { "Wi-Fi on" } else { "Wi-Fi off" }.to_string());
            if self.bluetooth {
                parts.push("Bluetooth on".to_string());
            }
        }
        if self.dnd {
            parts.push("Do Not Disturb".to_string());
        }
        // Forged out-of-range percents are unknown, not
        // clamped into plausible readings (proof22),
        // matching the agent snapshot.
        if (Slider::Brightness.floor()..=100).contains(&self.brightness) {
            parts.push(format!("Brightness {}%", self.brightness));
        } else {
            parts.push("Brightness unknown".to_string());
        }
        parts.push(if self.muted {
            "Muted".to_string()
        } else if self.volume <= 100 {
            format!("Volume {}%", self.volume)
        } else {
            "Volume unknown".to_string()
        });
        if let Some(b) = &self.battery {
            parts.push(b.label());
        }
        parts.join(" - ")
    }
}

// ---------- calendar flyout date math (proleptic Gregorian) ----------

pub const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
pub const WEEKDAYS_SHORT: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
pub const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}
pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    // Clamp to the civil_from_unix range so era products
    // cannot overflow on hostile years.
    let y = y.clamp(-100_000, 100_000);
    let m = m.clamp(1, 12);
    let d = d.clamp(1, 31);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
/// 0 = Sunday .. 6 = Saturday.
pub fn weekday(y: i64, m: u32, d: u32) -> u32 {
    (days_from_civil(y, m, d) + 4).rem_euclid(7) as u32
}
pub fn add_months(y: i64, m: u32, delta: i64) -> (i64, u32) {
    let total = y
        .saturating_mul(12)
        .saturating_add(m as i64 - 1)
        .saturating_add(delta);
    (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub weekday: u32,
}

pub fn civil_from_unix(unix_secs: i64, offset_min: i32) -> Civil {
    // Clamp to roughly +/- 100k years: far beyond any real clock,
    // and keeps every intermediate product overflow-free even
    // for i64::MIN/MAX inputs from a broken RTC or hostile file.
    let unix_secs = unix_secs.clamp(-3_155_760_000_000, 3_155_760_000_000);
    let offset_min = offset_min.clamp(-24 * 60, 24 * 60);
    let local = unix_secs + offset_min as i64 * 60;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    // civil_from_days (Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    Civil {
        year: if m <= 2 { y + 1 } else { y },
        month: m,
        day: d,
        hour: (secs / 3600) as u32,
        minute: ((secs % 3600) / 60) as u32,
        second: (secs % 60) as u32,
        weekday: (days + 4).rem_euclid(7) as u32,
    }
}

impl Civil {
    pub fn time_label(&self, hour12: bool) -> String {
        if hour12 {
            let h = match self.hour % 12 {
                0 => 12,
                h => h,
            };
            format!(
                "{h}:{:02} {}",
                self.minute,
                if self.hour < 12 { "AM" } else { "PM" }
            )
        } else {
            format!("{:02}:{:02}", self.hour, self.minute)
        }
    }
    pub fn date_long(&self) -> String {
        // Guard every index: a Civil built by hand (or from a
        // hostile timestamp) must never panic the flyout.
        let weekday = WEEKDAYS
            .get(self.weekday as usize)
            .copied()
            .unwrap_or("Unknown");
        let month = MONTHS
            .get((self.month.saturating_sub(1)) as usize)
            .copied()
            .unwrap_or("Unknown");
        format!("{weekday}, {month} {} {}", self.day, self.year)
    }
}

/// One cell of the 6x7 month grid; `in_month` false for the
/// leading/trailing days borrowed from neighbouring months.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalCell {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub in_month: bool,
}

pub fn month_grid(year: i64, month: u32) -> Vec<CalCell> {
    // Normalize out-of-range months (0, 13, ...) instead of
    // producing a grid for a month that does not exist.
    let (year, month) = add_months(year, 1, month as i64 - 1);
    let first_wd = weekday(year, month, 1) as i64;
    let start = days_from_civil(year, month, 1) - first_wd;
    (0..42)
        .map(|i| {
            let days = start + i;
            let c = civil_from_unix(days.saturating_mul(86_400), 0);
            CalCell {
                year: c.year,
                month: c.month,
                day: c.day,
                in_month: c.month == month,
            }
        })
        .collect()
}

// ---------- toggle groups ----------

/// Logical grouping of the toggle tiles, for section headers in
/// the panel and for master ("all radios") style gestures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ToggleGroup {
    /// Wi-Fi, Bluetooth, airplane: the system radios.
    Radios,
    /// Do Not Disturb: attention preferences.
    Focus,
    /// Night light, dark mode: display preferences.
    Display,
}

impl ToggleGroup {
    pub const ALL: [ToggleGroup; 3] = [
        ToggleGroup::Radios,
        ToggleGroup::Focus,
        ToggleGroup::Display,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ToggleGroup::Radios => "Radios",
            ToggleGroup::Focus => "Focus",
            ToggleGroup::Display => "Display",
        }
    }
    pub fn toggles(self) -> &'static [Toggle] {
        match self {
            ToggleGroup::Radios => &[Toggle::Wifi, Toggle::Bluetooth, Toggle::Airplane],
            ToggleGroup::Focus => &[Toggle::DoNotDisturb],
            ToggleGroup::Display => &[Toggle::NightLight, Toggle::DarkMode],
        }
    }
}

impl Toggle {
    pub fn group(self) -> ToggleGroup {
        match self {
            Toggle::Wifi | Toggle::Bluetooth | Toggle::Airplane => ToggleGroup::Radios,
            Toggle::DoNotDisturb => ToggleGroup::Focus,
            Toggle::NightLight | Toggle::DarkMode => ToggleGroup::Display,
        }
    }
}

/// Aggregate state of a toggle group, for a group header switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupState {
    AllOn,
    AllOff,
    Mixed,
}

impl QuickState {
    pub fn group_state(&self, group: ToggleGroup) -> GroupState {
        let mut any_on = false;
        let mut any_off = false;
        for t in group.toggles() {
            // Airplane mode is the inverse of the radios it
            // controls; counting it literally would make the
            // Radios group read "mixed" in both steady states.
            let on = if *t == Toggle::Airplane {
                !self.airplane
            } else {
                self.get(*t)
            };
            any_on |= on;
            any_off |= !on;
        }
        match (any_on, any_off) {
            (true, false) => GroupState::AllOn,
            (false, true) => GroupState::AllOff,
            _ => GroupState::Mixed,
        }
    }

    /// Changes a group master switch would need, in a safe order
    /// (airplane released before radios are turned on; radios
    /// remembered via airplane when turning the group off).
    /// Empty when the group already matches `on`. Each change
    /// still goes through plan/confirm individually for system
    /// toggles; this only computes the set.
    pub fn group_master_changes(&self, group: ToggleGroup, on: bool) -> Vec<Change> {
        let mut out = Vec::new();
        match group {
            ToggleGroup::Radios => {
                if on {
                    if self.airplane {
                        out.push(Change::Toggle(Toggle::Airplane, false));
                    }
                    // Saved radios only restore via an
                    // airplane-off transition (proof22):
                    // with airplane already off, nothing
                    // restores them, so plan the radio
                    // changes explicitly.
                    let saved = if self.airplane {
                        self.saved_radios
                    } else {
                        None
                    };
                    if !self.wifi && saved.map(|(w, _)| !w).unwrap_or(true) {
                        out.push(Change::Toggle(Toggle::Wifi, true));
                    }
                    if !self.bluetooth && saved.map(|(_, b)| !b).unwrap_or(true) {
                        out.push(Change::Toggle(Toggle::Bluetooth, true));
                    }
                } else if !self.airplane && (self.wifi || self.bluetooth) {
                    // One airplane change remembers both radios,
                    // instead of two radio changes losing them.
                    out.push(Change::Toggle(Toggle::Airplane, true));
                } else if self.airplane && (self.wifi || self.bluetooth) {
                    // Forged airplane-on with a radio still on
                    // (proof23): empty would claim radios already
                    // off, and an airplane-on change no-ops in
                    // plan(), so name the radios explicitly.
                    if self.wifi {
                        out.push(Change::Toggle(Toggle::Wifi, false));
                    }
                    if self.bluetooth {
                        out.push(Change::Toggle(Toggle::Bluetooth, false));
                    }
                }
            }
            ToggleGroup::Focus | ToggleGroup::Display => {
                for t in group.toggles() {
                    if self.get(*t) != on {
                        out.push(Change::Toggle(*t, on));
                    }
                }
            }
        }
        out
    }

    /// Quantized slider step for keyboard/scroll input: move by
    /// `steps` detents of `step_size`, snapping to the detent
    /// grid. None when already at the limit (and not the
    /// unmute-by-stepping-up volume case).
    pub fn step_slider_quantized(&self, s: Slider, steps: i32, step_size: u8) -> Option<Change> {
        let raw = s.stepped(self.slider(s), steps, step_size);
        let next = if steps == 0 {
            self.slider(s)
        } else {
            s.quantize(raw as i32, step_size)
        };
        if next == self.slider(s) && !(s == Slider::Volume && self.muted && steps > 0) {
            None
        } else {
            Some(Change::Slider(s, next))
        }
    }
}

// ---------- daily schedules (night light / Do Not Disturb) ----------

/// A daily active window in minutes since local midnight.
/// `start > end` wraps past midnight (19:00-07:00 night light);
/// `start == end` is an empty window (never active), which is
/// how a disabled schedule is represented if one is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaySchedule {
    pub start_min: u16,
    pub end_min: u16,
}

pub const MINUTES_PER_DAY: u16 = 24 * 60;

impl DaySchedule {
    /// Construct. Out-of-range minutes are an empty schedule
    /// (proof175): wrapping 1440/1500 to 00:00-01:00 minted an
    /// active window nobody set.
    pub fn new(start_min: u32, end_min: u32) -> DaySchedule {
        if start_min >= MINUTES_PER_DAY as u32 || end_min >= MINUTES_PER_DAY as u32 {
            return DaySchedule {
                start_min: 0,
                end_min: 0,
            };
        }
        DaySchedule {
            start_min: start_min as u16,
            end_min: end_min as u16,
        }
    }
    /// Parse "HH:MM" (24-hour). Rejects anything else, including
    /// "24:00", seconds, signs and non-ASCII digits.
    pub fn parse_hhmm(s: &str) -> Option<u16> {
        let (h, m) = s.split_once(':')?;
        if h.len() != 2 || m.len() != 2 {
            return None;
        }
        if !h.bytes().all(|b| b.is_ascii_digit()) || !m.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let h: u16 = h.parse().ok()?;
        let m: u16 = m.parse().ok()?;
        if h >= 24 || m >= 60 {
            return None;
        }
        Some(h * 60 + m)
    }
    pub fn fmt_hhmm(min: u16) -> String {
        if min >= MINUTES_PER_DAY {
            return "--:--".to_string();
        }
        format!("{:02}:{:02}", min / 60, min % 60)
    }
    /// In-range window only: a hand-built out-of-range field is
    /// empty, never wrap-repaired into a real window.
    fn normalized(&self) -> Option<(u16, u16)> {
        (self.start_min < MINUTES_PER_DAY && self.end_min < MINUTES_PER_DAY)
            .then_some((self.start_min, self.end_min))
    }
    pub fn is_empty(&self) -> bool {
        match self.normalized() {
            Some((start, end)) => start == end,
            None => true,
        }
    }
    pub fn wraps_midnight(&self) -> bool {
        matches!(self.normalized(), Some((start, end)) if start > end)
    }
    /// Active at `minute`. An out-of-range minute is a broken
    /// clock reading, not a wrap into the day. The start minute
    /// is active, the end minute is not, so adjacent windows
    /// tile without overlap.
    pub fn is_active(&self, minute: u32) -> bool {
        if self.is_empty() || minute >= MINUTES_PER_DAY as u32 {
            return false;
        }
        let m = minute as u16;
        let Some((start, end)) = self.normalized() else {
            return false;
        };
        if self.wraps_midnight() {
            m >= start || m < end
        } else {
            m >= start && m < end
        }
    }
    /// Length of the active window in minutes (0 when empty).
    pub fn duration_min(&self) -> u16 {
        let Some((start, end)) = self.normalized() else {
            return 0;
        };
        if start == end {
            0
        } else if start > end {
            MINUTES_PER_DAY - start + end
        } else {
            end - start
        }
    }
    /// Minutes from `minute` until the active state flips, and
    /// the state it flips to. None for an empty schedule, which
    /// never flips. Always in 1..=1440 when Some.
    pub fn next_transition(&self, minute: u32) -> Option<(u16, bool)> {
        if self.is_empty() || minute >= MINUTES_PER_DAY as u32 {
            return None;
        }
        let m = minute as u16;
        let until = |target: u16| -> u16 {
            let d = (target as i32 - m as i32).rem_euclid(MINUTES_PER_DAY as i32) as u16;
            if d == 0 {
                MINUTES_PER_DAY
            } else {
                d
            }
        };
        let (start, end) = self.normalized()?;
        if self.is_active(m as u32) {
            Some((until(end), false))
        } else {
            Some((until(start), true))
        }
    }
    pub fn label(&self) -> String {
        if self.is_empty() {
            "Off".to_string()
        } else {
            let (start, end) = self.normalized().unwrap_or((0, 0));
            format!("{}-{}", Self::fmt_hhmm(start), Self::fmt_hhmm(end))
        }
    }
}

/// What the schedules say should be on at a minute of day.
/// `None` means "no schedule; leave the manual setting alone".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduleStatus {
    pub night_light: Option<bool>,
    pub dnd: Option<bool>,
    /// Minutes until either schedule next flips, if any does.
    pub next_change_in_min: Option<u16>,
}

impl QuickState {
    pub fn schedule_status(&self, minute_of_day: u32) -> ScheduleStatus {
        // Broken clock: no opinion, never a wrapped flip.
        if minute_of_day >= MINUTES_PER_DAY as u32 {
            return ScheduleStatus {
                night_light: None,
                dnd: None,
                next_change_in_min: None,
            };
        }
        let night = self
            .night_schedule
            .filter(|s| !s.is_empty())
            .map(|s| s.is_active(minute_of_day));
        let dnd = self
            .dnd_schedule
            .filter(|s| !s.is_empty())
            .map(|s| s.is_active(minute_of_day));
        let next = [self.night_schedule, self.dnd_schedule]
            .into_iter()
            .flatten()
            .filter_map(|s| s.next_transition(minute_of_day))
            .map(|(in_min, _)| in_min)
            .min();
        ScheduleStatus {
            night_light: night,
            dnd,
            next_change_in_min: next,
        }
    }

    /// Local-preference changes needed to match the schedules at
    /// `minute_of_day`. Planning only: the caller decides whether
    /// a schedule may override a manual toggle, and applying the
    /// returned changes is still an explicit, undoable step.
    pub fn schedule_changes(&self, minute_of_day: u32) -> Vec<Change> {
        let status = self.schedule_status(minute_of_day);
        let mut out = Vec::new();
        if let Some(want) = status.night_light {
            if want != self.night_light {
                out.push(Change::Toggle(Toggle::NightLight, want));
            }
        }
        if let Some(want) = status.dnd {
            if want != self.dnd {
                out.push(Change::Toggle(Toggle::DoNotDisturb, want));
            }
        }
        out
    }
}

// ---------- accessibility / focus-order model ----------

/// Role of a focusable panel element, mirroring the switch /
/// slider / radio semantics a screen reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Switch,
    Slider,
    Radio,
    Button,
    Status,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Switch => "switch",
            AccessRole::Slider => "slider",
            AccessRole::Radio => "radio button",
            AccessRole::Button => "button",
            AccessRole::Status => "status",
        }
    }
}

/// One node of the panel's accessibility tree, in focus order.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessNode {
    /// Stable id ("toggle:wifi", "slider:volume", ...).
    pub id: String,
    pub role: AccessRole,
    /// Announced name, e.g. "Wi-Fi".
    pub label: String,
    /// Announced value/state, e.g. "on", "45 percent", "muted".
    pub value: String,
    /// Extra context, e.g. why a radio is unavailable.
    pub detail: String,
    pub enabled: bool,
    /// Whether this node takes keyboard focus (status text does
    /// not, but is still announced).
    pub focusable: bool,
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    pub fn announcement(&self) -> String {
        let mut out = format!("{}, {}, {}", self.label, self.role.label(), self.value);
        if !self.detail.is_empty() {
            out.push_str(". ");
            out.push_str(&self.detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

impl QuickState {
    /// Accessibility tree for the Quick Settings panel in visual
    /// (and therefore focus) order: status line, toggle groups
    /// in order, sliders, mute, then power-profile radios.
    /// Radios blocked by airplane mode stay focusable so their
    /// reason can be discovered, but are marked unavailable.
    pub fn accessibility_tree(&self) -> Vec<AccessNode> {
        let mut nodes = vec![AccessNode {
            id: "status:summary".into(),
            role: AccessRole::Status,
            label: "Quick Settings".into(),
            value: self.summary_line(),
            detail: String::new(),
            enabled: true,
            focusable: false,
        }];
        for group in ToggleGroup::ALL {
            for t in group.toggles() {
                let blocked = self.radio_blocked(*t);
                nodes.push(AccessNode {
                    id: format!("toggle:{}", t.id()),
                    role: AccessRole::Switch,
                    label: t.label().into(),
                    value: if self.get(*t) { "on" } else { "off" }.into(),
                    detail: if blocked {
                        "Turned off by airplane mode; turning it on exits airplane mode".into()
                    } else if *t == Toggle::NightLight {
                        match self.night_schedule {
                            Some(s) if !s.is_empty() => {
                                format!("Scheduled {}", s.label())
                            }
                            _ => String::new(),
                        }
                    } else if *t == Toggle::DoNotDisturb {
                        match self.dnd_schedule {
                            Some(s) if !s.is_empty() => {
                                format!("Scheduled {}", s.label())
                            }
                            _ => String::new(),
                        }
                    } else {
                        String::new()
                    },
                    enabled: !blocked,
                    focusable: true,
                });
            }
        }
        for s in [Slider::Brightness, Slider::Volume] {
            nodes.push(AccessNode {
                id: format!("slider:{}", s.id()),
                role: AccessRole::Slider,
                label: s.label().into(),
                value: {
                    let raw = match s {
                        Slider::Brightness => self.brightness,
                        Slider::Volume => self.volume,
                    };
                    if (s.floor()..=100).contains(&raw) {
                        format!("{raw} percent")
                    } else {
                        "unknown".to_string()
                    }
                },
                detail: if s == Slider::Volume && self.muted {
                    "Output is muted".into()
                } else if s == Slider::Brightness {
                    format!("Minimum {} percent", s.floor())
                } else {
                    String::new()
                },
                enabled: true,
                focusable: true,
            });
        }
        nodes.push(AccessNode {
            id: "toggle:muted".into(),
            role: AccessRole::Switch,
            label: "Mute".into(),
            value: if self.muted { "on" } else { "off" }.into(),
            detail: if self.volume <= 100 {
                format!("Volume stays at {} percent", self.volume)
            } else {
                "Volume unknown".to_string()
            },
            enabled: true,
            focusable: true,
        });
        for p in PowerProfile::ALL {
            nodes.push(AccessNode {
                id: format!("profile:{}", p.id()),
                role: AccessRole::Radio,
                label: p.label().into(),
                value: if self.power_profile == p {
                    "selected"
                } else {
                    "not selected"
                }
                .into(),
                detail: p.detail().into(),
                enabled: true,
                focusable: true,
            });
        }
        if let Some(b) = &self.battery {
            nodes.push(AccessNode {
                id: "status:battery".into(),
                role: AccessRole::Status,
                label: "Battery".into(),
                value: b.label(),
                detail: if b.is_low() {
                    "Battery is low".into()
                } else {
                    String::new()
                },
                enabled: true,
                focusable: false,
            });
        }
        nodes
    }
}

/// Next focusable node id after `current` in `nodes`, wrapping
/// at both ends. `forward` false moves backwards. An unknown or
/// non-focusable `current` starts from the first (or last, when
/// moving backwards) focusable node. None when nothing is
/// focusable.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    let focusable: Vec<&AccessNode> = nodes.iter().filter(|n| n.focusable).collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
    };
    Some(focusable[idx].id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airplane_saves_and_restores_radios() {
        let mut s = QuickState {
            wifi: true,
            bluetooth: true,
            ..Default::default()
        };
        s.apply(&Change::Toggle(Toggle::Airplane, true));
        assert!(s.airplane && !s.wifi && !s.bluetooth);
        s.apply(&Change::Toggle(Toggle::Airplane, false));
        assert!(!s.airplane && s.wifi && s.bluetooth);
    }

    #[test]
    fn radio_on_exits_airplane() {
        let mut s = QuickState::default();
        s.apply(&Change::Toggle(Toggle::Airplane, true));
        s.apply(&Change::Toggle(Toggle::Wifi, true));
        assert!(s.wifi && !s.airplane);
    }

    #[test]
    fn plans_are_noop_aware_and_never_sudo() {
        let s = QuickState::default();
        assert!(s.plan(Change::Toggle(Toggle::Wifi, true)).is_none());
        for change in [
            Change::Toggle(Toggle::Wifi, false),
            Change::Toggle(Toggle::Bluetooth, true),
            Change::Toggle(Toggle::Airplane, true),
            Change::Slider(Slider::Brightness, 30),
            Change::Slider(Slider::Volume, 80),
            Change::Muted(true),
            Change::PowerProfile(PowerProfile::Performance),
        ] {
            let plan = s.plan(change).expect("plan");
            assert!(!plan.command.contains("sudo"), "{}", plan.command);
            assert!(!plan.steps.is_empty());
            assert!(!plan.reversible.is_empty());
        }
    }

    #[test]
    fn slider_clamps_and_volume_unmutes() {
        assert_eq!(Slider::Brightness.clamp(0), 5);
        assert_eq!(Slider::Brightness.clamp(250), 100);
        assert_eq!(Slider::Volume.clamp(-3), 0);
        let mut s = QuickState {
            muted: true,
            ..Default::default()
        };
        let inv = s.apply(&Change::Slider(Slider::Volume, 60));
        assert!(!s.muted && s.volume == 60);
        assert_eq!(inv, Change::Slider(Slider::Volume, 45));
    }

    #[test]
    fn undo_inverse_restores() {
        let mut s = QuickState::default();
        let inv = s.apply(&Change::PowerProfile(PowerProfile::PowerSaver));
        s.apply(&inv);
        assert_eq!(s.power_profile, PowerProfile::Balanced);
    }

    #[test]
    fn battery_labels() {
        let b = Battery {
            percent: 82,
            charging: false,
            plugged: false,
            minutes_left: Some(245),
            source: "test".into(),
        };
        assert_eq!(b.label(), "82% - On battery, about 4 h 05 min");
        assert!(!b.is_low());
        let low = Battery {
            percent: 12,
            ..b.clone()
        };
        assert!(low.is_low());
    }

    #[test]
    fn calendar_december_2026() {
        // 2026-12-15 was a Tuesday.
        assert_eq!(weekday(2026, 12, 15), 2);
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        let grid = month_grid(2026, 12);
        assert_eq!(grid.len(), 42);
        // Dec 1 2026 is a Tuesday, so grid starts Sun Nov 29.
        assert_eq!(
            (grid[0].month, grid[0].day, grid[0].in_month),
            (11, 29, false)
        );
        assert_eq!(
            (grid[2].month, grid[2].day, grid[2].in_month),
            (12, 1, true)
        );
        assert_eq!(add_months(2026, 12, 1), (2027, 1));
        assert_eq!(add_months(2026, 1, -1), (2025, 12));
    }

    #[test]
    fn civil_roundtrip() {
        // 2026-12-15 17:05:30 at UTC-5.
        let c = civil_from_unix(1_797_372_330, -300);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.minute),
            (2026, 12, 15, 17, 5)
        );
        assert_eq!(c.time_label(true), "5:05 PM");
        assert_eq!(c.date_long(), "Tuesday, December 15 2026");
    }
    #[test]
    fn interdependencies_detail_step_and_suggestion() {
        let mut state = QuickState::default();
        state.apply(&Change::Toggle(Toggle::Bluetooth, true));
        state.apply(&Change::Toggle(Toggle::Airplane, true));
        assert!(state.radio_blocked(Toggle::Wifi));
        assert_eq!(state.effective_detail(Toggle::Wifi), "Off (airplane mode)");
        assert!(state
            .effective_detail(Toggle::Airplane)
            .contains("system backend"));
        assert_eq!(state.effective_detail(Toggle::NightLight), "Warm tint off");
        assert!(state.summary_line().contains("Airplane mode"));

        // Slider stepping clamps and reports no-op at the limit.
        state.brightness = 98;
        assert_eq!(
            state.step_slider(Slider::Brightness, 10),
            Some(Change::Slider(Slider::Brightness, 100))
        );
        state.brightness = 100;
        assert_eq!(state.step_slider(Slider::Brightness, 10), None);
        // Stepping volume up while muted is a real change (unmute).
        state.muted = true;
        state.volume = 100;
        assert_eq!(
            state.step_slider(Slider::Volume, 5),
            Some(Change::Slider(Slider::Volume, 100))
        );

        // Battery-driven suggestion is advisory and state-aware.
        assert_eq!(state.suggested_power_profile(), None); // no battery readout
        state.battery = Some(Battery {
            percent: 12,
            charging: false,
            plugged: false,
            minutes_left: Some(40),
            source: "test".into(),
        });
        let (profile, why) = state.suggested_power_profile().unwrap();
        assert_eq!(profile, PowerProfile::PowerSaver);
        assert!(why.contains("low"));
        state.apply(&Change::PowerProfile(PowerProfile::PowerSaver));
        assert_eq!(state.suggested_power_profile(), None);
        state.battery.as_mut().unwrap().plugged = true;
        assert_eq!(
            state.suggested_power_profile().unwrap().0,
            PowerProfile::Balanced
        );
    }

    #[test]
    fn repair_invariants_fixes_airplane_and_sliders() {
        let mut state = QuickState {
            airplane: true,
            wifi: true,
            brightness: 0,
            ..QuickState::default()
        };
        let notes = state.repair_invariants();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(!state.wifi);
        assert_eq!(state.saved_radios(), Some((true, false)));
        assert_eq!(state.brightness, Slider::Brightness.floor());
        // Clean state repairs nothing.
        assert!(QuickState::default().repair_invariants().is_empty());
    }
    #[test]
    fn slider_quantize_and_stepped_saturate() {
        assert_eq!(Slider::Volume.quantize(52, 5), 50);
        assert_eq!(Slider::Volume.quantize(53, 5), 55);
        assert_eq!(Slider::Volume.quantize(97, 5), 95);
        assert_eq!(Slider::Volume.quantize(98, 5), 100);
        assert_eq!(Slider::Volume.quantize(42, 0), 42);
        assert_eq!(Slider::Volume.quantize(42, 1), 42);
        // Brightness grid anchors at the 5% floor.
        assert_eq!(Slider::Brightness.quantize(0, 10), 5);
        assert_eq!(Slider::Brightness.quantize(12, 10), 15);
        assert_eq!(Slider::Brightness.quantize(250, 10), 100);
        // Hostile deltas saturate instead of wrapping.
        assert_eq!(Slider::Volume.stepped(50, i32::MAX, 10), 100);
        assert_eq!(Slider::Volume.stepped(50, i32::MIN, 10), 0);
        assert_eq!(Slider::Brightness.stepped(50, i32::MIN, 10), 5);
        let mut s = QuickState::default();
        assert_eq!(
            s.step_slider(Slider::Volume, i32::MAX),
            Some(Change::Slider(Slider::Volume, 100))
        );
        s.volume = 52;
        assert_eq!(
            s.step_slider_quantized(Slider::Volume, 1, 5),
            Some(Change::Slider(Slider::Volume, 55))
        );
        assert_eq!(s.step_slider_quantized(Slider::Volume, 0, 5), None);
        s.volume = 100;
        assert_eq!(s.step_slider_quantized(Slider::Volume, 1, 5), None);
        s.muted = true;
        assert_eq!(
            s.step_slider_quantized(Slider::Volume, 1, 5),
            Some(Change::Slider(Slider::Volume, 100)),
            "stepping up while muted unmutes"
        );
    }

    #[test]
    fn plan_stores_clamped_slider_change() {
        let s = QuickState::default();
        let plan = s.plan(Change::Slider(Slider::Volume, 250)).unwrap();
        assert_eq!(plan.change, Change::Slider(Slider::Volume, 100));
        assert!(plan.title.contains("100%"), "{}", plan.title);
        let plan = s.plan(Change::Slider(Slider::Brightness, 0)).unwrap();
        assert_eq!(plan.change, Change::Slider(Slider::Brightness, 5));
    }

    #[test]
    fn toggle_groups_and_master_changes() {
        let mut s = QuickState::default(); // wifi on, bt off, airplane off
        assert_eq!(s.group_state(ToggleGroup::Radios), GroupState::Mixed);
        assert_eq!(s.group_state(ToggleGroup::Display), GroupState::AllOff);
        assert_eq!(Toggle::Wifi.group(), ToggleGroup::Radios);
        assert_eq!(Toggle::DoNotDisturb.group(), ToggleGroup::Focus);
        // Group off = one airplane change that remembers radios.
        assert_eq!(
            s.group_master_changes(ToggleGroup::Radios, false),
            vec![Change::Toggle(Toggle::Airplane, true)]
        );
        s.apply(&Change::Toggle(Toggle::Airplane, true));
        assert_eq!(s.group_state(ToggleGroup::Radios), GroupState::AllOff);
        // Saved radios were (wifi on, bt off): master-on releases
        // airplane and turns Bluetooth on, wifi comes back itself.
        assert_eq!(
            s.group_master_changes(ToggleGroup::Radios, true),
            vec![
                Change::Toggle(Toggle::Airplane, false),
                Change::Toggle(Toggle::Bluetooth, true),
            ]
        );
        for change in s.group_master_changes(ToggleGroup::Radios, true) {
            s.apply(&change);
        }
        assert_eq!(s.group_state(ToggleGroup::Radios), GroupState::AllOn);
        assert!(s.group_master_changes(ToggleGroup::Radios, true).is_empty());
        // Local groups expand per-toggle, skipping no-ops.
        assert_eq!(
            s.group_master_changes(ToggleGroup::Display, true),
            vec![
                Change::Toggle(Toggle::NightLight, true),
                Change::Toggle(Toggle::DarkMode, true),
            ]
        );
        s.apply(&Change::Toggle(Toggle::DarkMode, true));
        assert_eq!(
            s.group_master_changes(ToggleGroup::Display, true),
            vec![Change::Toggle(Toggle::NightLight, true)]
        );
    }

    #[test]
    fn day_schedule_wraps_and_transitions() {
        let night = DaySchedule::new(19 * 60, 7 * 60);
        assert!(night.wraps_midnight());
        assert_eq!(night.duration_min(), 12 * 60);
        assert!(night.is_active(19 * 60));
        assert!(night.is_active(0));
        assert!(night.is_active(6 * 60 + 59));
        assert!(!night.is_active(7 * 60));
        assert!(!night.is_active(12 * 60));
        assert_eq!(night.next_transition(18 * 60), Some((60, true)));
        assert_eq!(night.next_transition(19 * 60), Some((12 * 60, false)));
        assert_eq!(night.next_transition(6 * 60), Some((60, false)));
        assert_eq!(night.label(), "19:00-07:00");
        let work = DaySchedule::new(9 * 60, 17 * 60);
        assert!(!work.wraps_midnight());
        assert!(work.is_active(9 * 60) && !work.is_active(17 * 60));
        assert_eq!(work.next_transition(17 * 60), Some((16 * 60, true)));
        // Empty schedule never active, never transitions.
        let empty = DaySchedule::new(600, 600);
        assert!(empty.is_empty() && !empty.is_active(600));
        assert_eq!(empty.next_transition(600), None);
        assert_eq!(empty.label(), "Off");
        // Out-of-range minutes are empty, never wrap-repaired
        // (proof175).
        assert!(DaySchedule::new(1440, 1500).is_empty());
        assert!(!night.is_active(1440 + 20 * 60));
        // HH:MM parsing rejects hostile shapes.
        assert_eq!(DaySchedule::parse_hhmm("07:05"), Some(425));
        for bad in [
            "24:00", "7:05", "07:60", "07:5", "-1:00", "ab:cd", "0705", "07:05:00", "",
        ] {
            assert_eq!(DaySchedule::parse_hhmm(bad), None, "{bad}");
        }
    }

    #[test]
    fn schedule_status_and_changes_are_planning_only() {
        let mut s = QuickState {
            night_schedule: Some(DaySchedule::new(19 * 60, 7 * 60)),
            dnd_schedule: Some(DaySchedule::new(22 * 60, 8 * 60)),
            ..Default::default()
        };
        let status = s.schedule_status(23 * 60);
        assert_eq!(status.night_light, Some(true));
        assert_eq!(status.dnd, Some(true));
        assert_eq!(status.next_change_in_min, Some(8 * 60));
        // Planning does not mutate; changes list what would flip.
        assert_eq!(
            s.schedule_changes(23 * 60),
            vec![
                Change::Toggle(Toggle::NightLight, true),
                Change::Toggle(Toggle::DoNotDisturb, true),
            ]
        );
        assert!(!s.night_light && !s.dnd);
        s.night_light = true;
        s.dnd = true;
        assert!(s.schedule_changes(23 * 60).is_empty());
        assert_eq!(
            s.schedule_changes(12 * 60),
            vec![
                Change::Toggle(Toggle::NightLight, false),
                Change::Toggle(Toggle::DoNotDisturb, false),
            ]
        );
        // No schedules: no opinion, no changes.
        let plain = QuickState::default();
        assert_eq!(plain.schedule_status(0).night_light, None);
        assert_eq!(plain.schedule_status(0).next_change_in_min, None);
        assert!(plain.schedule_changes(0).is_empty());
    }

    #[test]
    fn accessibility_tree_and_focus_order() {
        let mut s = QuickState {
            night_schedule: Some(DaySchedule::new(19 * 60, 7 * 60)),
            battery: Some(Battery {
                percent: 15,
                charging: false,
                plugged: false,
                minutes_left: Some(50),
                source: "test".into(),
            }),
            ..Default::default()
        };
        s.apply(&Change::Toggle(Toggle::Airplane, true));
        let tree = s.accessibility_tree();
        assert_eq!(tree[0].id, "status:summary");
        assert!(!tree[0].focusable);
        let wifi = tree.iter().find(|n| n.id == "toggle:wifi").unwrap();
        assert_eq!(wifi.role, AccessRole::Switch);
        assert_eq!(wifi.value, "off");
        assert!(!wifi.enabled && wifi.focusable, "blocked but discoverable");
        assert!(
            wifi.announcement().contains("airplane"),
            "{}",
            wifi.announcement()
        );
        assert!(wifi.announcement().contains("Unavailable"));
        let night = tree.iter().find(|n| n.id == "toggle:night-light").unwrap();
        assert!(night.detail.contains("19:00-07:00"), "{}", night.detail);
        let volume = tree.iter().find(|n| n.id == "slider:volume").unwrap();
        assert_eq!(volume.value, "45 percent");
        let battery = tree.iter().find(|n| n.id == "status:battery").unwrap();
        assert!(battery.detail.contains("low"));
        // Focus walks focusable nodes only and wraps both ways.
        let first = next_focus(&tree, None, true).unwrap();
        assert_eq!(first, "toggle:wifi");
        let last = next_focus(&tree, None, false).unwrap();
        assert_eq!(last, "profile:performance");
        assert_eq!(next_focus(&tree, Some(&last), true).unwrap(), first);
        assert_eq!(next_focus(&tree, Some(&first), false).unwrap(), last);
        // Unknown current restarts deterministically.
        assert_eq!(next_focus(&tree, Some("nope"), true).unwrap(), first);
        assert_eq!(next_focus(&[], None, true), None);
        // Every focusable id is unique.
        let mut ids: Vec<&str> = tree
            .iter()
            .filter(|n| n.focusable)
            .map(|n| n.id.as_str())
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), tree.iter().filter(|n| n.focusable).count());
    }

    #[test]
    fn depth_extreme_date_and_schedule_fields_do_not_panic() {
        let _ = weekday(i64::MAX, 1, 1);
        let _ = weekday(i64::MIN, 12, 31);
        assert_eq!(month_grid(i64::MAX, u32::MAX).len(), 42);
        assert_eq!(days_in_month(2026, 13), 0);
        let sched = DaySchedule {
            start_min: 5000,
            end_min: 0,
        };
        assert!(sched.duration_min() <= MINUTES_PER_DAY);
        let _ = sched.is_active(0);
        let _ = sched.next_transition(0);
        assert_eq!(sched.label(), "Off");
        // Empty schedule is no opinion, not forced off.
        let mut state = QuickState::default();
        state.night_light = true;
        state.night_schedule = Some(DaySchedule::new(600, 600));
        assert_eq!(state.schedule_status(700).night_light, None);
        assert!(state.schedule_changes(700).is_empty());
        // Re-applying airplane-on must not destroy saved radios.
        let mut state = QuickState::default();
        state.apply(&Change::Toggle(Toggle::Airplane, true));
        let saved = state.saved_radios();
        state.apply(&Change::Toggle(Toggle::Airplane, true));
        assert_eq!(state.saved_radios(), saved);
    }

    #[test]
    fn hostile_dates_and_battery_do_not_panic() {
        for ts in [i64::MIN, i64::MAX, -1, 0] {
            let c = civil_from_unix(ts, i32::MAX);
            assert!((1..=12).contains(&c.month));
            assert!(c.hour < 24 && c.minute < 60);
            let _ = c.date_long();
        }
        let weird = Civil {
            year: 2026,
            month: 0,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 99,
        };
        assert!(weird.date_long().contains("Unknown"));
        // Out-of-range months normalize to a real grid.
        assert_eq!(month_grid(2026, 13), month_grid(2027, 1));
        assert_eq!(month_grid(2026, 0), month_grid(2025, 12));
        let b = Battery {
            percent: 250,
            charging: false,
            plugged: false,
            minutes_left: None,
            source: "test".into(),
        };
        assert!(b.label().contains("unknown"), "{}", b.label());
        assert!(!b.is_low());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_accessibility_never_announces_impossible_percents() {
        let mut s = QuickState::default();
        s.brightness = 255;
        s.volume = 200;
        s.muted = true;
        for node in s.accessibility_tree() {
            assert!(
                !node.value.contains("255")
                    && !node.value.contains("200")
                    && !node.detail.contains("200"),
                "impossible percent announced: {} = {:?} / {:?}",
                node.id,
                node.value,
                node.detail
            );
        }
    }
}

#[cfg(test)]
mod proof175_tests {
    use super::*;
    #[test]
    fn proof175_schedule_out_of_range_never_wrap_repairs() {
        // 1440/1500 wrapping to 00:00-01:00 minted an active
        // schedule nobody set; out-of-range is empty/off.
        let wrapped = DaySchedule::new(1440, 1500);
        assert!(wrapped.is_empty());
        assert_eq!(wrapped.label(), "Off");
        assert!(!wrapped.is_active(30));
        assert_eq!(wrapped.next_transition(30), None);
        let hand = DaySchedule {
            start_min: 5000,
            end_min: 0,
        };
        assert!(hand.is_empty() && hand.label() == "Off" && !hand.is_active(0));
        // A broken clock minute (>=1440) is no opinion, not a
        // wrap into the day that flips night light/DND on.
        let night = DaySchedule::new(19 * 60, 7 * 60);
        assert!(!night.is_active(1440 + 20 * 60));
        assert_eq!(night.next_transition(1440), None);
        let mut s = QuickState::default();
        s.night_schedule = Some(night);
        assert_eq!(s.schedule_status(1440 + 20 * 60).night_light, None);
        assert!(s.schedule_changes(1440 + 20 * 60).is_empty());
        // In-range behaviour unchanged.
        assert!(night.is_active(20 * 60) && night.label() == "19:00-07:00");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_plan_text_never_prints_impossible_percents() {
        let mut s = QuickState::default();
        s.brightness = 255;
        s.volume = 200;
        s.muted = false;
        for change in [
            Change::Slider(Slider::Brightness, 30),
            Change::Slider(Slider::Volume, 30),
            Change::Muted(true),
        ] {
            let plan = s.plan(change).expect("plan");
            let text = format!(
                "{} {} {:?} {} {}",
                plan.title, plan.summary, plan.steps, plan.command, plan.reversible
            );
            assert!(
                !text.contains("255") && !text.contains("200"),
                "impossible percent in plan text: {text}"
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_battery_label_implausible_estimate_is_omitted() {
        // A forged minutes_left far beyond a week (or zero
        // while charging) is not an estimate to label.
        let battery = Battery {
            percent: 50,
            charging: false,
            plugged: false,
            minutes_left: Some(100_000),
            source: "test".into(),
        };
        let label = battery.label();
        assert!(!label.contains("about"), "implausible estimate: {label}");
        let battery = Battery {
            minutes_left: Some(0),
            charging: true,
            plugged: true,
            ..battery
        };
        let label = battery.label();
        assert!(!label.contains("about"), "zero estimate: {label}");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_summary_forged_sliders_unknown_not_clamped() {
        let mut s = QuickState::default();
        s.brightness = 255;
        s.volume = 200;
        s.muted = false;
        let line = s.summary_line();
        assert!(!line.contains("100%"), "clamped reading: {line}");
        assert!(
            line.to_lowercase().contains("unknown"),
            "not unknown: {line}"
        );
        s.brightness = 0;
        assert!(
            !s.summary_line().contains("Brightness 5%"),
            "floor repaired: {}",
            s.summary_line()
        );
    }
    #[test]
    fn proof22_saved_radios_ignored_when_airplane_off() {
        let mut s = QuickState::default();
        s.wifi = false;
        s.bluetooth = false;
        s.airplane = false;
        s.set_saved_radios(Some((true, true)));
        let changes = s.group_master_changes(ToggleGroup::Radios, true);
        assert!(
            changes.contains(&Change::Toggle(Toggle::Wifi, true)),
            "{changes:?}"
        );
        assert!(
            changes.contains(&Change::Toggle(Toggle::Bluetooth, true)),
            "{changes:?}"
        );
    }
    #[test]
    fn proof22_schedule_status_minute_does_not_wrap() {
        // DaySchedule fields/minutes normalize by design
        // (pinned spec); the status surface must not wrap
        // a broken minute-of-day into a real time, matching
        // the agent/reconcile refusal.
        let mut s = QuickState::default();
        s.night_schedule = Some(DaySchedule::new(19 * 60, 7 * 60));
        assert_eq!(s.schedule_status(2640).night_light, None);
        assert!(s.schedule_changes(2640).is_empty());
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_group_master_radios_off_forged_airplane_on_radio_on() {
        let mut s = QuickState::default();
        s.airplane = true;
        s.wifi = true;
        let changes = s.group_master_changes(ToggleGroup::Radios, false);
        assert!(
            changes.contains(&Change::Toggle(Toggle::Wifi, false)),
            "radios-off claimed already matched with wifi on: {changes:?}"
        );
    }
}
