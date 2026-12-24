//! Real Linux backends behind Settings rows: plan/apply separated.
//!
//! Honesty contract (same as `settings`): a row may claim "applied"
//! only when a backend here actually ran and succeeded. When the
//! platform tool is absent or fails, the outcome is
//! [`ApplyOutcome::StoredOnly`] with the reason, never a fake success.
//!
//! Safety rules:
//! - Commands are argv arrays only. Nothing here builds a shell
//!   string, and user-controlled values (desktop ids, output names,
//!   modes, time zones) are validated before they enter an argv.
//! - Writes are planned first ([`BackendPlan`]) and executed second
//!   ([`execute_plan`]). Plans flagged `confirmation_required` refuse
//!   to run unless the caller passes `confirmed = true` (the UI/agent
//!   confirmation gate in `settings::confirmation_for`).
//! - Reads are pure parsers over tool output / sysfs text, so tests
//!   use fixtures and a [`MockRunner`] instead of real hardware.
//! - No telemetry, no network access. `nmcli`/`rfkill`/`wpctl` etc.
//!   are the platform's own interfaces, run locally with a timeout.
//!
//! Slices: audio volume/mute (wpctl -> pactl -> amixer), backlight
//! brightness (sysfs), Wi-Fi/airplane/Bluetooth radios (nmcli ->
//! rfkill), battery detail (power_supply sysfs + UPower text),
//! display modes (xrandr / wlr-randr read, gated mode-set plan),
//! default apps (xdg-mime), time zone / locale (timedatectl /
//! localectl read, gated set-timezone plan).

use std::path::{Path, PathBuf};
use std::time::Duration;

// ---------- command runner (argv only, injectable for tests) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            success: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }
    pub fn fail(stderr: impl Into<String>) -> Self {
        Self {
            success: false,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Runs one argv (program + args, never a shell). `Err` means the
/// program could not be started at all (absent, not executable).
pub trait CommandRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, String>;
}

/// Real runner: spawns argv directly, caps captured output, and
/// kills the child after `timeout` so a hung tool cannot hang
/// Settings. Stdout/stderr go to temp-free pipes via `output()`
/// polling on a helper thread-free loop.
pub struct SystemRunner {
    pub timeout: Duration,
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(1500),
        }
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, String> {
        let (program, args) = argv.split_first().ok_or("empty argv")?;
        let mut child = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("{program}: {e}"))?;
        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("{program}: timed out"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("{program}: {e}")),
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("{program}: {e}"))?;
        let cap = |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]).into_owned();
        Ok(CommandOutput {
            success: out.status.success(),
            stdout: cap(&out.stdout),
            stderr: cap(&out.stderr),
        })
    }
}

/// Test runner: maps an exact argv (joined with spaces for fixture
/// readability) to a canned result and records every call. Unmapped
/// argv behaves like a missing tool.
#[derive(Default)]
pub struct MockRunner {
    pub responses: std::collections::HashMap<String, Result<CommandOutput, String>>,
    pub calls: std::cell::RefCell<Vec<Vec<String>>>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn on(mut self, argv: &[&str], out: CommandOutput) -> Self {
        self.responses.insert(argv.join(" "), Ok(out));
        self
    }
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.borrow().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, String> {
        self.calls.borrow_mut().push(argv.to_vec());
        self.responses
            .get(&argv.join(" "))
            .cloned()
            .unwrap_or_else(|| Err(format!("{}: not found (mock)", argv[0])))
    }
}

/// Is `tool` an executable file in any of `dirs`? Pure PATH lookup;
/// callers pass [`path_dirs`] in production and fixture dirs in tests.
pub fn tool_in_dirs(tool: &str, dirs: &[PathBuf]) -> bool {
    if tool.is_empty() || tool.contains('/') {
        return false;
    }
    dirs.iter().any(|d| {
        let p = d.join(tool);
        p.is_file() && is_executable(&p)
    })
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
#[cfg(not(unix))]
fn is_executable(_p: &Path) -> bool {
    true
}

pub fn path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|v| std::env::split_paths(&v).collect())
        .unwrap_or_default()
}

/// Which backend tools exist on this machine. Drives honest row
/// descriptions ("applied via wpctl" vs "stored; no audio backend").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub wpctl: bool,
    pub pactl: bool,
    pub amixer: bool,
    pub nmcli: bool,
    pub rfkill: bool,
    pub xrandr: bool,
    pub wlr_randr: bool,
    pub xdg_mime: bool,
    pub timedatectl: bool,
    pub localectl: bool,
    pub upower: bool,
    pub ip: bool,
    pub gsettings: bool,
    pub powerprofilesctl: bool,
    pub bluetoothctl: bool,
    pub lpoptions: bool,
    pub xset: bool,
}

impl Capabilities {
    pub fn probe(dirs: &[PathBuf]) -> Self {
        let has = |t: &str| tool_in_dirs(t, dirs);
        Self {
            wpctl: has("wpctl"),
            pactl: has("pactl"),
            amixer: has("amixer"),
            nmcli: has("nmcli"),
            rfkill: has("rfkill"),
            xrandr: has("xrandr"),
            wlr_randr: has("wlr-randr"),
            xdg_mime: has("xdg-mime"),
            timedatectl: has("timedatectl"),
            localectl: has("localectl"),
            upower: has("upower"),
            ip: has("ip"),
            gsettings: has("gsettings"),
            powerprofilesctl: has("powerprofilesctl"),
            bluetoothctl: has("bluetoothctl"),
            lpoptions: has("lpoptions"),
            xset: has("xset"),
        }
    }
    pub fn audio_backend(&self) -> Option<&'static str> {
        if self.wpctl {
            Some("wpctl")
        } else if self.pactl {
            Some("pactl")
        } else if self.amixer {
            Some("amixer")
        } else {
            None
        }
    }
    pub fn radio_backend(&self) -> Option<&'static str> {
        if self.nmcli {
            Some("nmcli")
        } else if self.rfkill {
            Some("rfkill")
        } else {
            None
        }
    }
}

// ---------- plan / apply ----------

/// One planned backend write: ordered alternatives (each a sequence
/// of argv steps that must all succeed), tried until one alternative
/// fully succeeds. Planning never executes anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendPlan {
    pub id: &'static str,
    pub label: String,
    /// (backend name, argv steps) in preference order.
    pub alternatives: Vec<(&'static str, Vec<Vec<String>>)>,
    pub confirmation_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// A backend ran and every step exited successfully.
    Applied { via: &'static str },
    /// No backend could apply it; the preference is only stored.
    StoredOnly { reason: String },
    /// Refused: plan needs confirmation the caller did not give.
    NeedsConfirmation,
}

impl ApplyOutcome {
    pub fn applied(&self) -> bool {
        matches!(self, ApplyOutcome::Applied { .. })
    }
    /// Honest status suffix, e.g. " (applied via wpctl)".
    pub fn suffix(&self) -> String {
        match self {
            ApplyOutcome::Applied { via } => format!(" (applied via {via})"),
            ApplyOutcome::StoredOnly { reason } => format!(" (stored; {reason})"),
            ApplyOutcome::NeedsConfirmation => " (not applied; confirmation required)".into(),
        }
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Execute a plan. Confirmation-gated plans refuse unconfirmed.
/// Alternatives whose tool is absent (spawn error) or fails fall
/// through to the next; only total failure yields `StoredOnly`.
pub fn execute_plan(
    runner: &dyn CommandRunner,
    plan: &BackendPlan,
    confirmed: bool,
) -> ApplyOutcome {
    if plan.confirmation_required && !confirmed {
        return ApplyOutcome::NeedsConfirmation;
    }
    if plan.alternatives.is_empty() {
        return ApplyOutcome::StoredOnly {
            reason: "no backend available".into(),
        };
    }
    let mut last_reason = String::new();
    for (via, steps) in &plan.alternatives {
        // A vacuous alternative ran no backend at all; it can
        // never count as applied.
        if steps.is_empty() || steps.iter().any(|step| step.is_empty()) {
            last_reason = format!("{via} plan has no steps; nothing ran");
            continue;
        }
        let mut ok = true;
        for step in steps {
            match runner.run(step) {
                Ok(out) if out.success => {}
                Ok(out) => {
                    let msg = out.stderr.trim();
                    last_reason = if msg.is_empty() {
                        format!("{via} failed")
                    } else {
                        format!("{via}: {}", msg.lines().next().unwrap_or(msg))
                    };
                    ok = false;
                    break;
                }
                Err(e) => {
                    last_reason = format!("{via} unavailable ({e})");
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return ApplyOutcome::Applied { via };
        }
    }
    ApplyOutcome::StoredOnly {
        reason: if last_reason.is_empty() {
            "backend unavailable".into()
        } else {
            last_reason
        },
    }
}

// ---------- audio: volume / mute ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioState {
    pub pct: u8,
    pub muted: bool,
    pub backend: &'static str,
}

impl AudioState {
    pub fn label(&self) -> String {
        if self.muted {
            format!("Muted ({}% via {})", self.pct, self.backend)
        } else {
            format!("{}% via {}", self.pct, self.backend)
        }
    }
}

/// `wpctl get-volume @DEFAULT_AUDIO_SINK@` -> "Volume: 0.60" or
/// "Volume: 0.60 [MUTED]".
pub fn parse_wpctl_volume(text: &str) -> Option<(u8, bool)> {
    // Exact readback shape: `Volume: 0.60` / `Volume: 0.60
    // [MUTED]` (optional trailing newline). Over-range is
    // refused, never clamped into a false 100%.
    let text = text.strip_suffix('\n').unwrap_or(text);
    let (value, muted) = match text.strip_suffix(" [MUTED]") {
        Some(v) => (v, true),
        None => (text, false),
    };
    let frac = value.strip_prefix("Volume: ")?;
    let (whole, digits) = frac.split_once('.')?;
    if !matches!(whole, "0" | "1")
        || digits.is_empty()
        || digits.len() > 4
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value: f64 = frac.parse().ok()?;
    if !(0.0..=1.0).contains(&value) {
        return None;
    }
    Some((((value * 100.0).round()) as u8, muted))
}

/// `pactl get-sink-volume @DEFAULT_SINK@` "NN%" and
/// `pactl get-sink-mute` "Mute: yes|no".
pub fn parse_pactl_volume(volume_text: &str, mute_text: &str) -> Option<(u8, bool)> {
    let muted = match mute_text.strip_suffix('\n').unwrap_or(mute_text) {
        "Mute: yes" => true,
        "Mute: no" => false,
        _ => return None,
    };
    if !volume_text.starts_with("Volume: ") {
        return None;
    }
    // Every channel percent must agree and be in range;
    // an over-range or conflicting channel is not a readout.
    let mut pct: Option<u8> = None;
    for token in volume_text.split_whitespace() {
        if let Some(num) = token.strip_suffix('%') {
            if num.is_empty()
                || !num.bytes().all(|b| b.is_ascii_digit())
                || (num.len() > 1 && num.starts_with('0'))
            {
                return None;
            }
            let value: u32 = num.parse().ok()?;
            if value > 100 {
                return None;
            }
            match pct {
                None => pct = Some(value as u8),
                Some(prev) if prev != value as u8 => return None,
                _ => {}
            }
        }
    }
    Some((pct?, muted))
}

/// `amixer sget Master` -> "... [60%] [on]" / "[off]" when muted.
pub fn parse_amixer_volume(text: &str) -> Option<(u8, bool)> {
    // Exactly one percent and exactly one on/off marker:
    // both markers (or an over-range percent) is ambiguous.
    let mut pct: Option<u8> = None;
    let mut state: Option<bool> = None; // muted
    for seg in text.split('[').skip(1) {
        let Some(inner) = seg.split(']').next() else {
            continue;
        };
        if let Some(num) = inner.strip_suffix('%') {
            if num.is_empty()
                || !num.bytes().all(|b| b.is_ascii_digit())
                || (num.len() > 1 && num.starts_with('0'))
            {
                return None;
            }
            let value: u32 = num.parse().ok()?;
            if value > 100 {
                return None;
            }
            match pct {
                None => pct = Some(value as u8),
                Some(prev) if prev != value as u8 => return None,
                _ => {}
            }
        } else if inner == "on" || inner == "off" {
            let muted = inner == "off";
            match state {
                None => state = Some(muted),
                Some(prev) if prev != muted => return None,
                _ => {}
            }
        }
    }
    Some((pct?, state?))
}

/// Read live volume/mute from the first backend that answers.
pub fn read_audio_state(runner: &dyn CommandRunner, caps: &Capabilities) -> Option<AudioState> {
    if caps.wpctl {
        if let Ok(out) = runner.run(&argv(&["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"])) {
            if out.success {
                if let Some((pct, muted)) = parse_wpctl_volume(&out.stdout) {
                    return Some(AudioState {
                        pct,
                        muted,
                        backend: "wpctl",
                    });
                }
            }
        }
    }
    if caps.pactl {
        let vol = runner.run(&argv(&["pactl", "get-sink-volume", "@DEFAULT_SINK@"]));
        let mute = runner.run(&argv(&["pactl", "get-sink-mute", "@DEFAULT_SINK@"]));
        if let (Ok(v), Ok(m)) = (vol, mute) {
            if v.success && m.success {
                if let Some((pct, muted)) = parse_pactl_volume(&v.stdout, &m.stdout) {
                    return Some(AudioState {
                        pct,
                        muted,
                        backend: "pactl",
                    });
                }
            }
        }
    }
    if caps.amixer {
        if let Ok(out) = runner.run(&argv(&["amixer", "sget", "Master"])) {
            if out.success {
                if let Some((pct, muted)) = parse_amixer_volume(&out.stdout) {
                    return Some(AudioState {
                        pct,
                        muted,
                        backend: "amixer",
                    });
                }
            }
        }
    }
    None
}

/// Volume+mute write plan. Only backends present in `caps` are
/// planned, so an absent tool is an honest empty plan, not a spawn
/// failure discovered later. Not confirmation-gated (routine,
/// reversible, same as the existing UI steppers).
pub fn plan_volume(caps: &Capabilities, pct: u8, muted: bool) -> BackendPlan {
    let pct = pct.min(100);
    let mut alternatives = Vec::new();
    if caps.wpctl {
        alternatives.push((
            "wpctl",
            vec![
                argv(&[
                    "wpctl",
                    "set-mute",
                    "@DEFAULT_AUDIO_SINK@",
                    if muted { "1" } else { "0" },
                ]),
                argv(&[
                    "wpctl",
                    "set-volume",
                    "@DEFAULT_AUDIO_SINK@",
                    &format!("{pct}%"),
                ]),
            ],
        ));
    }
    if caps.pactl {
        alternatives.push((
            "pactl",
            vec![
                argv(&[
                    "pactl",
                    "set-sink-mute",
                    "@DEFAULT_SINK@",
                    if muted { "1" } else { "0" },
                ]),
                argv(&[
                    "pactl",
                    "set-sink-volume",
                    "@DEFAULT_SINK@",
                    &format!("{pct}%"),
                ]),
            ],
        ));
    }
    if caps.amixer {
        alternatives.push((
            "amixer",
            vec![argv(&[
                "amixer",
                "sset",
                "Master",
                &format!("{pct}%"),
                if muted { "mute" } else { "unmute" },
            ])],
        ));
    }
    BackendPlan {
        id: "sound.volume",
        label: if muted {
            "Mute output".into()
        } else {
            format!("Volume {pct}%")
        },
        alternatives,
        confirmation_required: false,
    }
}

// ---------- brightness: backlight sysfs ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backlight {
    pub device: String,
    pub pct: u8,
    pub raw: u64,
    pub max: u64,
    pub writable: bool,
}

fn read_u64(path: &Path) -> Option<u64> {
    // Canonical sysfs decimal only (proof19): signed or
    // leading-zero spellings are not a reading.
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// First backlight under `root` (production: `/sys/class/backlight`;
/// tests: a fixture tree). Sorted for determinism.
pub fn read_backlight(root: &Path) -> Option<Backlight> {
    let mut names: Vec<_> = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let dir = root.join(&name);
        let (Some(raw), Some(max)) = (
            read_u64(&dir.join("brightness")),
            read_u64(&dir.join("max_brightness")),
        ) else {
            continue;
        };
        if max == 0 {
            continue;
        }
        let pct = crate::settings::backlight_pct(raw, max)?;
        // Writable probe without changing the value: open append.
        let writable = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("brightness"))
            .is_ok();
        return Some(Backlight {
            device: name,
            pct,
            raw,
            max,
            writable,
        });
    }
    None
}

/// Raw sysfs value for `pct`. Never 0: a fully black panel can be
/// unrecoverable without a second display, so 0% maps to the
/// dimmest nonzero step (documented in the row description).
pub fn brightness_raw(pct: u8, max: u64) -> u64 {
    let v = (max as u128 * pct.min(100) as u128 + 50) / 100;
    (v as u64).clamp(1, max.max(1))
}

/// Apply brightness under `root` and verify by reading back.
/// `StoredOnly` when there is no device or the write is refused
/// (common: sysfs backlight is root/video-group only).
pub fn apply_brightness(root: &Path, pct: u8) -> ApplyOutcome {
    let Some(bl) = read_backlight(root) else {
        return ApplyOutcome::StoredOnly {
            reason: "no backlight device".into(),
        };
    };
    let want = brightness_raw(pct, bl.max);
    let path = root.join(&bl.device).join("brightness");
    match std::fs::write(&path, want.to_string()) {
        Ok(()) => match read_u64(&path) {
            Some(got) if got == want => ApplyOutcome::Applied { via: "backlight" },
            // Some drivers quantize; accept any nonzero read-back
            // within one percent step of the request.
            Some(got) if got > 0 && got.abs_diff(want) <= (bl.max / 100).max(1) => {
                ApplyOutcome::Applied { via: "backlight" }
            }
            _ => ApplyOutcome::StoredOnly {
                reason: "backlight write did not take effect".into(),
            },
        },
        Err(e) => ApplyOutcome::StoredOnly {
            reason: format!("backlight not writable ({e})"),
        },
    }
}

// ---------- network radios ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RadioState {
    pub wifi: Option<bool>,
    pub wwan: Option<bool>,
    pub bluetooth_soft_blocked: Option<bool>,
    pub airplane: Option<bool>,
}

/// `nmcli radio` table:
/// ```text
/// WIFI-HW  WIFI     WWAN-HW  WWAN
/// enabled  enabled  enabled  disabled
/// ```
/// Also accepts `nmcli -t radio` colon form when present.
pub fn parse_nmcli_radio(text: &str) -> RadioState {
    let mut st = RadioState::default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() >= 2 && lines[0].contains("WIFI") {
        let heads: Vec<&str> = lines[0].split_whitespace().collect();
        let vals: Vec<&str> = lines[1].split_whitespace().collect();
        let mut seen_wifi = false;
        let mut seen_wwan = false;
        for (h, v) in heads.iter().zip(vals.iter()) {
            // Only the tool's own vocabulary is definite state;
            // any other value is unknown, never read as "off".
            let on = match *v {
                "enabled" => Some(true),
                "disabled" => Some(false),
                _ => None,
            };
            match *h {
                "WIFI" if !seen_wifi => {
                    seen_wifi = true;
                    st.wifi = on;
                }
                "WWAN" if !seen_wwan => {
                    seen_wwan = true;
                    st.wwan = on;
                }
                _ => {}
            }
        }
    }
    if let (Some(w), wwan) = (st.wifi, st.wwan) {
        st.airplane = Some(!w && wwan != Some(true));
    }
    st
}

/// `rfkill list` blocks; reports whether any wlan/bluetooth device
/// is soft-blocked (first block per type wins). Only `yes`/`no`
/// are definite: a garbage soft/hard value is unknown state, and
/// a hard-blocked wlan never reads as on.
pub fn parse_rfkill(text: &str) -> RadioState {
    // Outer None = not seen yet; inner None = seen but garbage.
    let mut wlan_soft: Option<Option<bool>> = None;
    let mut wlan_hard: Option<Option<bool>> = None;
    let mut bt_soft: Option<Option<bool>> = None;
    let mut kind = "";
    let mut kind_is_first_block = false;
    let mut seen_kinds: Vec<&str> = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        let header = if l.contains(": wlan") || l.ends_with("Wireless LAN") {
            Some("wlan")
        } else if l.contains(": bluetooth") || l.ends_with("Bluetooth") {
            Some("bluetooth")
        } else {
            None
        };
        if let Some(k) = header {
            kind = k;
            kind_is_first_block = !seen_kinds.contains(&k);
            if kind_is_first_block {
                seen_kinds.push(k);
            }
            continue;
        }
        if !kind_is_first_block {
            continue;
        }
        let parse_blocked = |v: &str| match v.trim() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        };
        if let Some(v) = l.strip_prefix("Soft blocked:") {
            match kind {
                "wlan" if wlan_soft.is_none() => wlan_soft = Some(parse_blocked(v)),
                "bluetooth" if bt_soft.is_none() => bt_soft = Some(parse_blocked(v)),
                _ => {}
            }
        } else if let Some(v) = l.strip_prefix("Hard blocked:") {
            if kind == "wlan" && wlan_hard.is_none() {
                wlan_hard = Some(parse_blocked(v));
            }
        }
    }
    let mut st = RadioState::default();
    st.wifi = match (wlan_soft, wlan_hard) {
        // Hard-blocked is definitely off whatever soft says.
        (_, Some(Some(true))) => Some(false),
        (Some(Some(soft)), Some(Some(false))) => Some(!soft),
        // Soft known but hard state missing/garbage: the radio
        // could still be hard-blocked, so "on" is not definite;
        // soft-blocked alone is definitely off.
        (Some(Some(true)), _) => Some(false),
        _ => None,
    };
    st.bluetooth_soft_blocked = bt_soft.flatten();
    st
}

/// `ip -brief addr` -> (interface, state) pairs, loopback excluded.
pub fn parse_ip_brief(text: &str) -> Vec<(String, String)> {
    // Loopback aliases (lo0, lo:0) excluded and duplicate
    // interfaces first-wins (proof24).
    let is_loopback = |name: &str| {
        if name == "lo" {
            return true;
        }
        let Some(rest) = name.strip_prefix("lo") else {
            return false;
        };
        let digits = rest.strip_prefix(':').unwrap_or(rest);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    };
    let mut seen: Vec<String> = Vec::new();
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let name = f.next()?.split('@').next()?.to_string();
            let state = f.next()?.to_string();
            if is_loopback(&name) || seen.contains(&name) {
                return None;
            }
            seen.push(name.clone());
            Some((name, state))
        })
        .collect()
}

pub fn read_radio_state(runner: &dyn CommandRunner, caps: &Capabilities) -> Option<RadioState> {
    if caps.nmcli {
        if let Ok(out) = runner.run(&argv(&["nmcli", "radio"])) {
            if out.success {
                let st = parse_nmcli_radio(&out.stdout);
                if st.wifi.is_some() {
                    return Some(st);
                }
            }
        }
    }
    if caps.rfkill {
        if let Ok(out) = runner.run(&argv(&["rfkill", "list"])) {
            if out.success {
                let st = parse_rfkill(&out.stdout);
                if st.wifi.is_some() || st.bluetooth_soft_blocked.is_some() {
                    return Some(st);
                }
            }
        }
    }
    None
}

fn radio_plan(
    id: &'static str,
    label: String,
    caps: &Capabilities,
    nmcli_args: &[&str],
    rfkill_args: &[&str],
) -> BackendPlan {
    let mut alternatives = Vec::new();
    if caps.nmcli {
        alternatives.push(("nmcli", vec![argv(nmcli_args)]));
    }
    if caps.rfkill {
        alternatives.push(("rfkill", vec![argv(rfkill_args)]));
    }
    BackendPlan {
        id,
        label,
        alternatives,
        // Radio toggles can drop connectivity: always confirm.
        confirmation_required: true,
    }
}

pub fn plan_wifi(caps: &Capabilities, on: bool) -> BackendPlan {
    radio_plan(
        "network.wifi",
        format!("Wi-Fi {}", if on { "on" } else { "off" }),
        caps,
        &["nmcli", "radio", "wifi", if on { "on" } else { "off" }],
        &["rfkill", if on { "unblock" } else { "block" }, "wlan"],
    )
}

pub fn plan_airplane(caps: &Capabilities, on: bool) -> BackendPlan {
    radio_plan(
        "network.airplane",
        format!("Airplane mode {}", if on { "on" } else { "off" }),
        caps,
        &["nmcli", "radio", "all", if on { "off" } else { "on" }],
        &["rfkill", if on { "block" } else { "unblock" }, "all"],
    )
}

pub fn plan_bluetooth(caps: &Capabilities, on: bool) -> BackendPlan {
    radio_plan(
        "bluetooth.enabled",
        format!("Bluetooth {}", if on { "on" } else { "off" }),
        caps,
        &["nmcli", "radio", "bluetooth", if on { "on" } else { "off" }],
        &["rfkill", if on { "unblock" } else { "block" }, "bluetooth"],
    )
}

// ---------- power / battery ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatteryDetail {
    pub name: String,
    pub pct: Option<u8>,
    pub status: String,
    pub health_pct: Option<u8>,
    pub cycle_count: Option<u64>,
    pub ac_online: Option<bool>,
}

impl BatteryDetail {
    pub fn label(&self) -> String {
        let mut s = match self.pct {
            Some(p) => format!("{}: {p}% ({})", self.name, self.status),
            None => format!("{} ({})", self.name, self.status),
        };
        if let Some(h) = self.health_pct {
            s.push_str(&format!(", health {h}%"));
        }
        if let Some(c) = self.cycle_count {
            s.push_str(&format!(", {c} cycles"));
        }
        s
    }
}

/// Detailed battery read from a power_supply root (fixture-friendly).
/// Health = energy_full / energy_full_design (or charge_* pair).
pub fn read_battery_detail(root: &Path) -> Option<BatteryDetail> {
    let mut names: Vec<_> = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut detail: Option<BatteryDetail> = None;
    let mut ac_online = None;
    let mut ac_conflict = false;
    for name in names {
        let dir = root.join(&name);
        let kind = std::fs::read_to_string(dir.join("type")).unwrap_or_default();
        match kind.trim() {
            "Battery" if detail.is_none() => {
                let ratio = |full: &str, design: &str| -> Option<u8> {
                    let (f, d) = (read_u64(&dir.join(full))?, read_u64(&dir.join(design))?);
                    if d == 0 {
                        return None;
                    }
                    // Health past 100% is incoherent, not
                    // clamped to a perfect battery (proof19).
                    let pct = (f as u128 * 100) / d as u128;
                    (pct <= 100).then_some(pct as u8)
                };
                detail = Some(BatteryDetail {
                    name: std::fs::read_to_string(dir.join("model_name"))
                        .map(|m| m.trim().to_string())
                        .ok()
                        .filter(|m| !m.is_empty())
                        .unwrap_or_else(|| name.clone()),
                    // Capacity past 100 is unknown, not
                    // clamped to full (proof19).
                    pct: read_u64(&dir.join("capacity"))
                        .filter(|v| *v <= 100)
                        .map(|v| v as u8),
                    status: std::fs::read_to_string(dir.join("status"))
                        .map(|s| s.trim().to_string())
                        .ok()
                        .filter(|s| {
                            matches!(
                                s.as_str(),
                                "Charging" | "Discharging" | "Full" | "Not charging" | "Unknown"
                            )
                        })
                        .unwrap_or_else(|| "Unknown".into()),
                    health_pct: ratio("energy_full", "energy_full_design")
                        .or_else(|| ratio("charge_full", "charge_full_design")),
                    cycle_count: read_u64(&dir.join("cycle_count")).filter(|c| *c > 0),
                    ac_online: None,
                });
            }
            "Mains" => {
                // Only canonical 0/1, and conflicting Mains
                // entries are ambiguous (proof19).
                let value = match read_u64(&dir.join("online")) {
                    Some(0) => Some(false),
                    Some(1) => Some(true),
                    _ => None,
                };
                match (ac_online, value) {
                    (Some(prev), Some(v)) if prev != v => {
                        ac_online = None;
                        // Poison: a later entry must not
                        // resurrect a definite answer.
                        // (Encoded by clearing and relying on
                        // the conflict flag below.)
                        ac_conflict = true;
                    }
                    (None, Some(v)) if !ac_conflict => ac_online = Some(v),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if let Some(d) = &mut detail {
        d.ac_online = ac_online;
    }
    detail
}

/// `upower -i /org/freedesktop/UPower/devices/battery_BAT0` text.
pub fn parse_upower(text: &str) -> Option<BatteryDetail> {
    // Duplicate keys are ambiguous, and percentages are
    // canonical 0..=100 with a single % (proof19): 250%,
    // inf% and 55%% must not clamp/cast into a reading.
    let get = |key: &str| -> Option<Option<String>> {
        let mut found: Option<String> = None;
        for l in text.lines() {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            if k.trim() == key {
                if found.is_some() {
                    return None;
                }
                found = Some(v.trim().to_string());
            }
        }
        Some(found)
    };
    let percent = |raw: &str| -> Option<u8> {
        let digits = raw.strip_suffix('%')?;
        let (whole, frac) = match digits.split_once('.') {
            Some((w, f)) => (w, Some(f)),
            None => (digits, None),
        };
        if whole.is_empty()
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || (whole.len() > 1 && whole.starts_with('0'))
            || frac.is_some_and(|f| {
                f.is_empty() || f.len() > 2 || !f.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return None;
        }
        let value: f64 = digits.parse().ok()?;
        (0.0..=100.0).contains(&value).then_some(value as u8)
    };
    let pct = percent(&get("percentage")??)?;
    Some(BatteryDetail {
        name: get("model")?.unwrap_or_else(|| "Battery".into()),
        pct: Some(pct),
        status: get("state")?.unwrap_or_else(|| "Unknown".into()),
        health_pct: match get("capacity")? {
            Some(v) => Some(percent(&v)?),
            None => None,
        },
        cycle_count: None,
        ac_online: None,
    })
}

// ---------- display modes ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayOutput {
    pub name: String,
    pub connected: bool,
    /// Current mode e.g. "1920x1080", when active.
    pub current_mode: Option<String>,
    pub current_refresh: Option<String>,
    pub modes: Vec<String>,
}

impl DisplayOutput {
    pub fn label(&self) -> String {
        match (&self.current_mode, &self.current_refresh) {
            (Some(m), Some(r)) => format!("{} {m}@{r}Hz", self.name),
            (Some(m), None) => format!("{} {m}", self.name),
            _ => format!(
                "{} ({})",
                self.name,
                if self.connected {
                    "connected, off"
                } else {
                    "disconnected"
                }
            ),
        }
    }
}

/// `xrandr --query`: output headers plus indented mode lines; the
/// active refresh carries a `*`.
pub fn parse_xrandr(text: &str) -> Vec<DisplayOutput> {
    let mut out: Vec<DisplayOutput> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            let mut f = line.split_whitespace();
            let (Some(name), Some(state)) = (f.next(), f.next()) else {
                continue;
            };
            if state != "connected" && state != "disconnected" {
                continue;
            }
            out.push(DisplayOutput {
                name: name.to_string(),
                connected: state == "connected",
                current_mode: None,
                current_refresh: None,
                modes: Vec::new(),
            });
        } else if let Some(cur) = out.last_mut() {
            let mut f = line.split_whitespace();
            let Some(mode) = f.next() else { continue };
            if !mode.contains('x') {
                continue;
            }
            if !cur.modes.iter().any(|m| m == mode) {
                cur.modes.push(mode.to_string());
            }
            for rate in f {
                // Active rate is marked `60.00*`, preferred `60.00+`,
                // both together `60.00*+`.
                if rate.contains('*') {
                    cur.current_mode = Some(mode.to_string());
                    cur.current_refresh = Some(rate.trim_end_matches(['*', '+']).to_string());
                }
            }
        }
    }
    out
}

/// `wlr-randr` output blocks with `Modes:` lines; current marked.
pub fn parse_wlr_randr(text: &str) -> Vec<DisplayOutput> {
    let mut out: Vec<DisplayOutput> = Vec::new();
    let mut in_modes = false;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) && !line.trim().is_empty() {
            let name = line.split_whitespace().next().unwrap_or("").to_string();
            if !name.is_empty() {
                out.push(DisplayOutput {
                    name,
                    connected: true,
                    current_mode: None,
                    current_refresh: None,
                    modes: Vec::new(),
                });
                in_modes = false;
            }
            continue;
        }
        let l = line.trim();
        if l.starts_with("Modes:") {
            in_modes = true;
            continue;
        }
        if l.contains(':') && !l.contains("Hz") {
            in_modes = false;
        }
        if in_modes {
            if let Some(cur) = out.last_mut() {
                // "1920x1080 px, 60.000000 Hz (preferred, current)"
                let mode = l.split_whitespace().next().unwrap_or("");
                if mode.contains('x') {
                    if !cur.modes.iter().any(|m| m == mode) {
                        cur.modes.push(mode.to_string());
                    }
                    if l.contains("current") {
                        cur.current_mode = Some(mode.to_string());
                        cur.current_refresh = l
                            .split(',')
                            .nth(1)
                            .and_then(|s| s.split_whitespace().next())
                            .map(|r| {
                                r.trim_end_matches("Hz")
                                    .trim()
                                    .trim_end_matches('0')
                                    .trim_end_matches('.')
                                    .to_string()
                            });
                    }
                }
            }
        }
    }
    out
}

/// Read outputs: wlr-randr on Wayland, xrandr on X11. Caller gates
/// on the session env so headless snapshots never spawn either.
pub fn read_display_outputs(
    runner: &dyn CommandRunner,
    caps: &Capabilities,
    wayland: bool,
) -> Vec<DisplayOutput> {
    if wayland && caps.wlr_randr {
        if let Ok(out) = runner.run(&argv(&["wlr-randr"])) {
            if out.success {
                return parse_wlr_randr(&out.stdout);
            }
        }
    }
    if caps.xrandr {
        if let Ok(out) = runner.run(&argv(&["xrandr", "--query"])) {
            if out.success {
                return parse_xrandr(&out.stdout);
            }
        }
    }
    Vec::new()
}

fn valid_token(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Mode-set plan (xrandr). Confirmation-gated: a bad mode can blank
/// the screen. Output/mode/rate are strictly validated; the mode
/// must be one the output actually advertised when `known` is given.
pub fn plan_display_mode(
    caps: &Capabilities,
    output: &str,
    mode: &str,
    rate: Option<&str>,
    known: Option<&DisplayOutput>,
) -> Result<BackendPlan, String> {
    if !valid_token(output, "-_") {
        return Err(format!("invalid output name: {output}"));
    }
    let (w, h) = mode
        .split_once('x')
        .ok_or_else(|| format!("invalid mode: {mode}"))?;
    // Canonical dimensions only (proof19): signed or
    // leading-zero spellings are not a mode.
    let dim = |v: &str| -> Option<u32> {
        if v.is_empty()
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse::<u32>().ok().filter(|n| (1..=16384).contains(n))
    };
    if dim(w).is_none() || dim(h).is_none() {
        return Err(format!("invalid mode: {mode}"));
    }
    if let Some(k) = known {
        if k.name != output || !k.modes.iter().any(|m| m == mode) {
            return Err(format!("{mode} is not an advertised mode of {output}"));
        }
    }
    let mut steps = vec!["xrandr", "--output", output, "--mode", mode];
    if let Some(r) = rate {
        // Canonical plain decimal in a plausible range
        // (proof19): NaN/inf/scientific/signed spellings
        // passed the old <= 0 check into the xrandr plan.
        let (whole, frac) = match r.split_once('.') {
            Some((w, f)) => (w, Some(f)),
            None => (r, None),
        };
        let plain = !whole.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && !(whole.len() > 1 && whole.starts_with('0'))
            && frac.is_none_or(|f| {
                !f.is_empty() && f.len() <= 3 && f.bytes().all(|b| b.is_ascii_digit())
            });
        let value = if plain { r.parse::<f64>().ok() } else { None };
        if value.is_none_or(|v| !v.is_finite() || !(0.0 < v && v <= 1000.0)) {
            return Err(format!("invalid refresh rate: {r}"));
        }
        steps.push("--rate");
        steps.push(r);
    }
    Ok(BackendPlan {
        id: "display.mode",
        label: format!("{output} {mode}"),
        alternatives: if caps.xrandr {
            vec![("xrandr", vec![argv(&steps)])]
        } else {
            Vec::new()
        },
        confirmation_required: true,
    })
}

// ---------- default apps (xdg-mime) ----------

/// MIME types Crabby may set defaults for. Anything else is refused
/// at plan time, so a stray id can never rewrite arbitrary handlers.
pub const SETTABLE_MIMES: &[&str] = &[
    "x-scheme-handler/http",
    "x-scheme-handler/https",
    "x-scheme-handler/mailto",
    "inode/directory",
    "text/plain",
    "application/pdf",
    "image/png",
    "image/jpeg",
];

pub fn valid_desktop_id(id: &str) -> bool {
    let stem = id.strip_suffix(".desktop").unwrap_or(id);
    valid_token(stem, "-_.") && !stem.starts_with('.') && !stem.contains("..")
}

/// `xdg-mime query default <mime>` prints the desktop id or nothing.
pub fn parse_xdg_mime_query(text: &str) -> Option<String> {
    let v = text.trim();
    (!v.is_empty() && valid_desktop_id(v)).then(|| v.to_string())
}

pub fn read_default_app(
    runner: &dyn CommandRunner,
    caps: &Capabilities,
    mime: &str,
) -> Option<String> {
    if !caps.xdg_mime || !SETTABLE_MIMES.contains(&mime) {
        return None;
    }
    let out = runner
        .run(&argv(&["xdg-mime", "query", "default", mime]))
        .ok()?;
    out.success.then(|| parse_xdg_mime_query(&out.stdout))?
}

/// Default-app write plan via xdg-mime (which writes the user's
/// mimeapps.list). Confirmation-gated, allowlisted MIME only.
pub fn plan_default_app(
    caps: &Capabilities,
    mime: &str,
    desktop_id: &str,
) -> Result<BackendPlan, String> {
    if !SETTABLE_MIMES.contains(&mime) {
        return Err(format!("refusing to set default for {mime}"));
    }
    if !valid_desktop_id(desktop_id) {
        return Err(format!("invalid desktop id: {desktop_id}"));
    }
    let desktop = if desktop_id.ends_with(".desktop") {
        desktop_id.to_string()
    } else {
        format!("{desktop_id}.desktop")
    };
    Ok(BackendPlan {
        id: "default_apps.set",
        label: format!("Default for {mime}: {desktop}"),
        alternatives: if caps.xdg_mime {
            vec![(
                "xdg-mime",
                vec![argv(&["xdg-mime", "default", &desktop, mime])],
            )]
        } else {
            Vec::new()
        },
        confirmation_required: true,
    })
}

// ---------- time zone / locale ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeLocaleState {
    pub timezone: Option<String>,
    pub ntp: Option<bool>,
    pub locale: Option<String>,
    pub keymap: Option<String>,
}

/// `timedatectl show` KEY=VALUE lines.
pub fn parse_timedatectl_show(text: &str) -> TimeLocaleState {
    let mut st = TimeLocaleState::default();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Timezone" if !v.trim().is_empty() => st.timezone = Some(v.trim().into()),
                "NTP" => st.ntp = Some(v.trim() == "yes"),
                _ => {}
            }
        }
    }
    st
}

/// `localectl status` indented "System Locale: LANG=..." /
/// "VC Keymap: us" lines.
pub fn parse_localectl(text: &str) -> TimeLocaleState {
    let mut st = TimeLocaleState::default();
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("System Locale:") {
            st.locale = rest
                .split_whitespace()
                .find_map(|t| t.strip_prefix("LANG="))
                .map(str::to_string);
        } else if let Some(rest) = l.strip_prefix("VC Keymap:") {
            let v = rest.trim();
            if !v.is_empty() && v != "n/a" {
                st.keymap = Some(v.to_string());
            }
        }
    }
    st
}

pub fn read_time_locale(
    runner: &dyn CommandRunner,
    caps: &Capabilities,
) -> Option<TimeLocaleState> {
    let mut st = TimeLocaleState::default();
    let mut any = false;
    if caps.timedatectl {
        if let Ok(out) = runner.run(&argv(&["timedatectl", "show"])) {
            if out.success {
                let t = parse_timedatectl_show(&out.stdout);
                st.timezone = t.timezone;
                st.ntp = t.ntp;
                any = true;
            }
        }
    }
    if caps.localectl {
        if let Ok(out) = runner.run(&argv(&["localectl", "status"])) {
            if out.success {
                let l = parse_localectl(&out.stdout);
                st.locale = l.locale;
                st.keymap = l.keymap;
                any = true;
            }
        }
    }
    any.then_some(st)
}

/// IANA zone shape: `Area/City` (optionally deeper), safe charset.
/// `UTC` and `Etc/...` included; no `..`, no leading slash.
pub fn valid_timezone(zone: &str) -> bool {
    if zone == "UTC" {
        return true;
    }
    let parts: Vec<&str> = zone.split('/').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| valid_token(p, "-_+") && !p.starts_with('.'))
}

/// Set-time-zone plan. Confirmation-gated and admin-mediated:
/// timedatectl goes through polkit, so an unprivileged run fails
/// honestly instead of Crabby escalating on its own.
pub fn plan_set_timezone(caps: &Capabilities, zone: &str) -> Result<BackendPlan, String> {
    if !valid_timezone(zone) {
        return Err(format!("invalid time zone: {zone}"));
    }
    Ok(BackendPlan {
        id: "time.timezone",
        label: format!("Time zone {zone}"),
        alternatives: if caps.timedatectl {
            vec![(
                "timedatectl",
                vec![argv(&["timedatectl", "set-timezone", zone])],
            )]
        } else {
            Vec::new()
        },
        confirmation_required: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps_all() -> Capabilities {
        Capabilities {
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
        }
    }

    fn fixture_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backends-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn audio_parsers_and_fallback_order() {
        assert_eq!(parse_wpctl_volume("Volume: 0.60\n"), Some((60, false)));
        assert_eq!(parse_wpctl_volume("Volume: 0.25 [MUTED]"), Some((25, true)));
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 39321 /  60% / -13.29 dB", "Mute: yes"),
            Some((60, true))
        );
        assert_eq!(
            parse_amixer_volume("  Front Left: Playback 40 [63%] [-20.00dB] [on]"),
            Some((63, false))
        );
        assert_eq!(
            parse_amixer_volume("  Mono: Playback 0 [0%] [off]"),
            Some((0, true))
        );
        // wpctl absent in caps -> plan starts at pactl, then amixer.
        let mut caps = caps_all();
        caps.wpctl = false;
        let plan = plan_volume(&caps, 40, false);
        assert_eq!(plan.alternatives[0].0, "pactl");
        assert_eq!(plan.alternatives[1].0, "amixer");
        // No audio tool at all -> honest stored-only, nothing runs.
        let plan = plan_volume(&Capabilities::default(), 40, false);
        let mock = MockRunner::new();
        let out = execute_plan(&mock, &plan, true);
        assert!(matches!(out, ApplyOutcome::StoredOnly { .. }));
        assert!(mock.calls().is_empty());
        assert!(out.suffix().contains("stored"));
    }

    #[test]
    fn execute_plan_falls_through_and_gates_confirmation() {
        let caps = caps_all();
        // Wi-Fi plan needs confirmation; unconfirmed runs nothing.
        let plan = plan_wifi(&caps, false);
        let mock = MockRunner::new();
        assert_eq!(
            execute_plan(&mock, &plan, false),
            ApplyOutcome::NeedsConfirmation
        );
        assert!(mock.calls().is_empty());
        // nmcli fails, rfkill succeeds -> applied via rfkill.
        let mock = MockRunner::new()
            .on(
                &["nmcli", "radio", "wifi", "off"],
                CommandOutput::fail("Error: NetworkManager is not running"),
            )
            .on(&["rfkill", "block", "wlan"], CommandOutput::ok(""));
        let out = execute_plan(&mock, &plan, true);
        assert_eq!(out, ApplyOutcome::Applied { via: "rfkill" });
        assert_eq!(mock.calls().len(), 2);
        // Both fail -> stored-only naming the last backend.
        let mock = MockRunner::new();
        let out = execute_plan(&mock, &plan, true);
        match out {
            ApplyOutcome::StoredOnly { reason } => assert!(reason.contains("rfkill")),
            other => panic!("expected stored-only, got {other:?}"),
        }
    }

    #[test]
    fn read_audio_state_uses_first_answering_backend() {
        let caps = caps_all();
        let mock = MockRunner::new().on(
            &["amixer", "sget", "Master"],
            CommandOutput::ok("  Mono: Playback 32 [50%] [on]"),
        );
        // wpctl/pactl unmapped in mock = missing -> amixer answers.
        let st = read_audio_state(&mock, &caps).unwrap();
        assert_eq!((st.pct, st.muted, st.backend), (50, false, "amixer"));
        assert!(read_audio_state(&MockRunner::new(), &caps).is_none());
    }

    #[test]
    fn brightness_fixture_round_trip_and_floor() {
        let root = fixture_dir("backlight");
        let dev = root.join("intel_backlight");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("brightness"), "500").unwrap();
        std::fs::write(dev.join("max_brightness"), "1000").unwrap();
        let bl = read_backlight(&root).unwrap();
        assert_eq!((bl.pct, bl.device.as_str()), (50, "intel_backlight"));
        assert_eq!(brightness_raw(0, 1000), 1, "never fully black");
        assert_eq!(brightness_raw(100, 1000), 1000);
        let out = apply_brightness(&root, 25);
        assert_eq!(out, ApplyOutcome::Applied { via: "backlight" });
        assert_eq!(
            std::fs::read_to_string(dev.join("brightness")).unwrap(),
            "250"
        );
        // Empty root -> honest stored-only.
        let empty = fixture_dir("backlight-empty");
        assert!(matches!(
            apply_brightness(&empty, 50),
            ApplyOutcome::StoredOnly { .. }
        ));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn radio_and_ip_parsers() {
        let st = parse_nmcli_radio(
            "WIFI-HW  WIFI     WWAN-HW  WWAN\nenabled  disabled enabled  disabled\n",
        );
        assert_eq!(st.wifi, Some(false));
        assert_eq!(st.airplane, Some(true));
        let st = parse_rfkill(
            "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n\
             1: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: no\n",
        );
        assert_eq!(st.wifi, Some(false));
        assert_eq!(st.bluetooth_soft_blocked, Some(false));
        let ifaces = parse_ip_brief("lo UNKNOWN 127.0.0.1/8\nwlan0 UP 192.168.1.5/24\neth0 DOWN\n");
        assert_eq!(
            ifaces,
            [
                ("wlan0".into(), "UP".into()),
                ("eth0".into(), "DOWN".into())
            ]
        );
        // Airplane plan argv is exact and gated.
        let plan = plan_airplane(&caps_all(), true);
        assert!(plan.confirmation_required);
        assert_eq!(plan.alternatives[0].1[0], ["nmcli", "radio", "all", "off"]);
        assert_eq!(plan.alternatives[1].1[0], ["rfkill", "block", "all"]);
    }

    #[test]
    fn battery_detail_fixture_and_upower() {
        let root = fixture_dir("power");
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        for (k, v) in [
            ("type", "Battery"),
            ("capacity", "73"),
            ("status", "Discharging"),
            ("model_name", "DELL 451-B"),
            ("energy_full", "40000000"),
            ("energy_full_design", "50000000"),
            ("cycle_count", "212"),
        ] {
            std::fs::write(bat.join(k), v).unwrap();
        }
        let ac = root.join("AC");
        std::fs::create_dir_all(&ac).unwrap();
        std::fs::write(ac.join("type"), "Mains").unwrap();
        std::fs::write(ac.join("online"), "0").unwrap();
        let d = read_battery_detail(&root).unwrap();
        assert_eq!(d.pct, Some(73));
        assert_eq!(d.health_pct, Some(80));
        assert_eq!(d.cycle_count, Some(212));
        assert_eq!(d.ac_online, Some(false));
        assert!(d.label().contains("health 80%"));
        let _ = std::fs::remove_dir_all(&root);

        let d = parse_upower(
            "  model:              DELL 451-B\n  state:              discharging\n  \
             percentage:         73%\n  capacity:           80.5%\n",
        )
        .unwrap();
        assert_eq!((d.pct, d.health_pct), (Some(73), Some(80)));
    }

    #[test]
    fn display_parsers_and_mode_plan_validation() {
        let outs = parse_xrandr(
            "Screen 0: minimum 8 x 8, current 1920 x 1080\n\
             HDMI-1 connected primary 1920x1080+0+0 (normal) 527mm x 296mm\n   \
             1920x1080     60.00*+  59.94\n   1280x720      60.00\n\
             DP-1 disconnected (normal)\n",
        );
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].current_mode.as_deref(), Some("1920x1080"));
        assert_eq!(outs[0].current_refresh.as_deref(), Some("60.00"));
        assert_eq!(outs[0].modes.len(), 2);
        assert!(!outs[1].connected);

        let outs = parse_wlr_randr(
            "HDMI-A-1 \"Dell\"\n  Enabled: yes\n  Modes:\n    \
             1920x1080 px, 60.000000 Hz (preferred, current)\n    \
             1280x720 px, 60.000000 Hz\n",
        );
        assert_eq!(outs[0].current_mode.as_deref(), Some("1920x1080"));
        assert_eq!(outs[0].current_refresh.as_deref(), Some("60"));

        let caps = caps_all();
        let known = parse_xrandr(
            "HDMI-1 connected 1920x1080+0+0\n   1920x1080 60.00*\n   1280x720 60.00\n",
        )
        .remove(0);
        let plan =
            plan_display_mode(&caps, "HDMI-1", "1280x720", Some("60"), Some(&known)).unwrap();
        assert!(plan.confirmation_required);
        assert_eq!(
            plan.alternatives[0].1[0],
            ["xrandr", "--output", "HDMI-1", "--mode", "1280x720", "--rate", "60"]
        );
        // Unadvertised mode / injection-shaped names are refused.
        assert!(plan_display_mode(&caps, "HDMI-1", "9999x9999", None, Some(&known)).is_err());
        assert!(plan_display_mode(&caps, "HDMI-1; rm -rf /", "1280x720", None, None).is_err());
        assert!(plan_display_mode(&caps, "HDMI-1", "1280x720", Some("fast"), None).is_err());
    }

    #[test]
    fn default_app_and_timezone_plans_validate() {
        let caps = caps_all();
        let plan = plan_default_app(&caps, "x-scheme-handler/http", "firefox").unwrap();
        assert!(plan.confirmation_required);
        assert_eq!(
            plan.alternatives[0].1[0],
            [
                "xdg-mime",
                "default",
                "firefox.desktop",
                "x-scheme-handler/http"
            ]
        );
        assert!(plan_default_app(&caps, "application/x-executable", "firefox").is_err());
        assert!(plan_default_app(&caps, "text/plain", "../evil").is_err());
        assert_eq!(
            parse_xdg_mime_query("firefox.desktop\n").as_deref(),
            Some("firefox.desktop")
        );
        assert_eq!(parse_xdg_mime_query(""), None);

        let plan = plan_set_timezone(&caps, "America/New_York").unwrap();
        assert!(plan.confirmation_required);
        assert_eq!(
            plan.alternatives[0].1[0],
            ["timedatectl", "set-timezone", "America/New_York"]
        );
        for bad in ["../etc/passwd", "/etc/localtime", "America", "A B/C", ""] {
            assert!(plan_set_timezone(&caps, bad).is_err(), "{bad}");
        }
        assert!(valid_timezone("UTC"));
        assert!(valid_timezone("America/Argentina/Buenos_Aires"));
    }

    #[test]
    fn time_locale_parsers() {
        let st = parse_timedatectl_show("Timezone=America/New_York\nNTP=yes\nLocalRTC=no\n");
        assert_eq!(st.timezone.as_deref(), Some("America/New_York"));
        assert_eq!(st.ntp, Some(true));
        let st = parse_localectl(
            "   System Locale: LANG=en_US.UTF-8\n       VC Keymap: us\n      X11 Layout: us\n",
        );
        assert_eq!(st.locale.as_deref(), Some("en_US.UTF-8"));
        assert_eq!(st.keymap.as_deref(), Some("us"));
    }

    #[test]
    fn tool_detection_uses_given_dirs_only() {
        let dir = fixture_dir("bin");
        let tool = dir.join("wpctl");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let caps = Capabilities::probe(std::slice::from_ref(&dir));
        assert!(caps.wpctl);
        assert!(!caps.nmcli);
        assert_eq!(caps.audio_backend(), Some("wpctl"));
        assert_eq!(caps.radio_backend(), None);
        assert!(!tool_in_dirs("../wpctl", &[dir.clone()]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------- host executor core (shared by Settings surfaces) ----------
//
// The model-only Settings surfaces (input, accessibility, time &
// language, multitasking, privacy, search, storage, apps) apply to
// the host through this accumulator: every leg is one stock
// unprivileged argv from an allowlist, GNOME legs are read back and
// verified, Windows/macOS legs trust the tool exit code (same
// precedent as personalization), and legs with no honest stock
// command are recorded as refused with the reason instead of being
// silently dropped or faked. Never sudo, never a shell string.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostStatus {
    /// Every leg applied.
    Applied,
    /// Some legs applied, others refused/failed (message lists both).
    Partial,
    /// No leg applied and at least one tool was tried and failed.
    Unavailable,
    /// No leg was even attempted: every leg is honestly impossible
    /// through a stock unprivileged command on this OS.
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostOutcome {
    pub status: HostStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
    pub applied_legs: usize,
    pub total_legs: usize,
}

impl HostOutcome {
    pub fn applied(&self) -> bool {
        self.status == HostStatus::Applied
    }
    pub fn any_applied(&self) -> bool {
        self.applied_legs > 0
    }
}

/// Programs any Settings host executor may spawn. Runtime-checked in
/// [`HostApply::run`], not just debug-asserted, so a future caller
/// cannot widen the surface by accident.
pub const HOST_BACKEND_PROGRAMS: &[&str] = &[
    "gsettings",
    "kwriteconfig6",
    "kwriteconfig5",
    "reg",
    "defaults",
    "timedatectl",
    "localectl",
    "tzutil",
    "setxkbmap",
    "xset",
    "xdg-mime",
    "xdg-settings",
    "xdg-user-dirs-update",
    "gio",
    "tracker3",
    "systemctl",
    "mdutil",
    "df",
    "lsblk",
    "diskutil",
    "fsutil",
    "duti",
    "flatpak",
    "winget",
    "osascript",
    // Round 2 (notifications/power/personalization/sound/display/
    // devices/gaming/accounts/system-update): each is further
    // restricted by the runtime guards in `HostApply::run`.
    "powercfg",
    "wpctl",
    "pactl",
    "powerprofilesctl",
    "bluetoothctl",
    "rfkill",
    "xrandr",
    "lpoptions",
    "launchctl",
];

/// A token safe to place in an argv for a host tool: bounded, no
/// leading dash (option injection), no whitespace/control/quotes.
pub fn valid_host_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
}

/// An absolute path safe for argv / GVariant string contexts.
pub fn valid_host_path(s: &str) -> bool {
    (s.starts_with('/') || (s.len() > 3 && s.as_bytes()[1] == b':'))
        && s.len() <= 1024
        && !s.chars().any(|c| c.is_control() || c == '\'' || c == '"')
}

fn host_last_line(text: &str) -> String {
    let t = text.trim();
    if t.is_empty() {
        "no output".into()
    } else {
        t.lines().last().unwrap_or(t).trim().to_string()
    }
}

/// Does a `gsettings get` answer match the value we set? Handles
/// quoted strings, `@as []` empty arrays, and float formatting
/// (`0.5` set vs `0.50000000000000004` read back, etc.).
pub fn host_value_matches(want: &str, got: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches("@as ")
            .trim()
            .trim_matches('\'')
            .trim()
            .to_string()
    };
    let (w, g) = (norm(want), norm(got));
    if w == g {
        return true;
    }
    match (w.parse::<f64>(), g.parse::<f64>()) {
        (Ok(a), Ok(b)) => (a - b).abs() < 1e-6,
        _ => false,
    }
}

/// Parse `reg query <key> /v <name>` output for the value column.
pub fn parse_reg_query_value(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(name) {
            let rest = rest.trim();
            for ty in ["REG_DWORD", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY"] {
                if let Some(v) = rest.strip_prefix(ty) {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

/// Accumulates executor legs. See module comment above.
#[derive(Default)]
pub struct HostApply {
    attempted: Vec<Vec<String>>,
    applied: Vec<String>,
    refused: Vec<String>,
    failed: Vec<String>,
}

impl HostApply {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attempted(&self) -> &[Vec<String>] {
        &self.attempted
    }

    /// Spawn one allowlisted argv. Non-allowlisted programs are
    /// refused before anything runs.
    pub fn run(
        &mut self,
        runner: &dyn CommandRunner,
        argv: &[&str],
    ) -> Result<CommandOutput, String> {
        if argv.is_empty() || !HOST_BACKEND_PROGRAMS.contains(&argv[0]) {
            return Err(format!(
                "{} is not an allowlisted host backend program",
                argv.first().copied().unwrap_or("<empty>")
            ));
        }
        // Privilege guard: systemctl is only ever for the user
        // manager; system units need admin and are refused here so
        // no caller can widen it.
        if argv[0] == "systemctl" && !argv.contains(&"--user") {
            return Err("systemctl without --user refused (privileged)".into());
        }
        // Round-2 guards: these tools can do privileged/destructive
        // things, so only the unprivileged settings verbs pass.
        let verb_ok = match argv[0] {
            "powercfg" => matches!(
                argv.get(1).copied(),
                Some("/change" | "/query" | "/getactivescheme" | "/list")
            ),
            "wpctl" => matches!(
                argv.get(1).copied(),
                Some("set-mute" | "set-volume" | "set-default" | "get-volume" | "status")
            ),
            "pactl" => matches!(
                argv.get(1).copied(),
                Some(
                    "set-sink-mute"
                        | "set-source-mute"
                        | "set-sink-volume"
                        | "set-source-volume"
                        | "set-default-sink"
                        | "set-default-source"
                        | "info"
                        | "list"
                )
            ),
            "powerprofilesctl" => matches!(argv.get(1).copied(), Some("set" | "get" | "list")),
            "bluetoothctl" => matches!(
                argv.get(1).copied(),
                Some("power" | "discoverable" | "show" | "devices")
            ),
            "rfkill" => {
                matches!(argv.get(1).copied(), Some("block" | "unblock" | "list"))
                    && argv
                        .get(2)
                        .is_none_or(|d| matches!(*d, "bluetooth" | "wifi" | "wlan"))
            }
            "xrandr" => !argv
                .iter()
                .any(|a| matches!(*a, "--newmode" | "--addmode" | "--delmode" | "--rmmode")),
            "lpoptions" => argv.get(1).is_some_and(|a| a.starts_with("-d")),
            "launchctl" => matches!(argv.get(1).copied(), Some("setenv" | "unsetenv" | "getenv")),
            _ => true,
        };
        if !verb_ok {
            return Err(format!(
                "{} {:?} is not an allowed unprivileged settings verb",
                argv[0],
                argv.get(1).copied().unwrap_or("")
            ));
        }
        let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        self.attempted.push(owned.clone());
        runner.run(&owned)
    }

    pub fn leg_applied(&mut self, label: impl Into<String>) {
        self.applied.push(label.into());
    }
    pub fn leg_refused(&mut self, label: &str, reason: &str) {
        self.refused.push(format!("{label}: {reason}"));
    }
    pub fn leg_failed(&mut self, label: &str, reason: &str) {
        self.failed.push(format!("{label}: {reason}"));
    }

    /// One plain command leg: applied iff it exits successfully.
    pub fn command(&mut self, runner: &dyn CommandRunner, label: &str, argv: &[&str]) {
        match self.run(runner, argv) {
            Ok(out) if out.success => self.leg_applied(label),
            Ok(out) => self.leg_failed(label, &host_last_line(&out.stderr)),
            Err(e) => self.leg_failed(label, &e),
        }
    }

    /// Try alternatives in order; applied iff any one succeeds.
    pub fn command_any(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        alternatives: &[&[&str]],
    ) {
        let mut last = "no alternative".to_string();
        for argv in alternatives {
            match self.run(runner, argv) {
                Ok(out) if out.success => {
                    self.leg_applied(label);
                    return;
                }
                Ok(out) => last = host_last_line(&out.stderr),
                Err(e) => last = e,
            }
        }
        self.leg_failed(label, &last);
    }

    /// GNOME leg with read-back verification.
    pub fn gsettings(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        schema: &str,
        key: &str,
        value: &str,
    ) {
        match self.run(runner, &["gsettings", "set", schema, key, value]) {
            Ok(out) if out.success => match self.run(runner, &["gsettings", "get", schema, key]) {
                Ok(back) if back.success && host_value_matches(value, &back.stdout) => {
                    self.leg_applied(label)
                }
                Ok(back) => self.leg_failed(
                    label,
                    &format!(
                        "read-back mismatch: wanted {value}, got {}",
                        back.stdout.trim()
                    ),
                ),
                Err(e) => self.leg_failed(label, &format!("read-back unavailable: {e}")),
            },
            Ok(out) => self.leg_failed(label, &host_last_line(&out.stderr)),
            Err(e) => self.leg_failed(label, &e),
        }
    }

    pub fn gsettings_bool(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        schema: &str,
        key: &str,
        value: bool,
    ) {
        self.gsettings(
            runner,
            label,
            schema,
            key,
            if value { "true" } else { "false" },
        );
    }

    /// Windows HKCU DWORD leg (exit-code trusted, per precedent).
    pub fn reg_dword(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        key: &str,
        name: &str,
        value: u32,
    ) {
        let v = value.to_string();
        self.command(
            runner,
            label,
            &[
                "reg",
                "add",
                key,
                "/v",
                name,
                "/t",
                "REG_DWORD",
                "/d",
                &v,
                "/f",
            ],
        );
    }

    pub fn reg_string(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        key: &str,
        name: &str,
        value: &str,
    ) {
        if value.chars().any(|c| c.is_control()) {
            self.leg_refused(label, "value contains control characters");
            return;
        }
        self.command(
            runner,
            label,
            &[
                "reg", "add", key, "/v", name, "/t", "REG_SZ", "/d", value, "/f",
            ],
        );
    }

    pub fn reg_delete(&mut self, runner: &dyn CommandRunner, label: &str, key: &str, name: &str) {
        // Deleting an absent value exits non-zero; that state is
        // already the desired one, so report it as applied with the
        // label saying so rather than a spurious failure.
        match self.run(runner, &["reg", "delete", key, "/v", name, "/f"]) {
            Ok(out) if out.success => self.leg_applied(label),
            Ok(_) => self.leg_applied(format!("{label} (already absent)")),
            Err(e) => self.leg_failed(label, &e),
        }
    }

    /// macOS `defaults write <domain> <key> -<type> <value>` leg.
    pub fn defaults(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        domain: &str,
        key: &str,
        ty: &str,
        value: &str,
    ) {
        if value.chars().any(|c| c.is_control()) {
            self.leg_refused(label, "value contains control characters");
            return;
        }
        self.command(
            runner,
            label,
            &["defaults", "write", domain, key, ty, value],
        );
    }

    pub fn defaults_bool(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        domain: &str,
        key: &str,
        value: bool,
    ) {
        self.defaults(
            runner,
            label,
            domain,
            key,
            "-bool",
            if value { "true" } else { "false" },
        );
    }

    /// macOS `defaults delete <domain> <key>`; an absent key is
    /// already the desired state (same precedent as `reg_delete`).
    pub fn defaults_delete(
        &mut self,
        runner: &dyn CommandRunner,
        label: &str,
        domain: &str,
        key: &str,
    ) {
        match self.run(runner, &["defaults", "delete", domain, key]) {
            Ok(out) if out.success => self.leg_applied(label),
            Ok(_) => self.leg_applied(format!("{label} (already absent)")),
            Err(e) => self.leg_failed(label, &e),
        }
    }

    pub fn finish(self, what: &str) -> HostOutcome {
        let total = self.applied.len() + self.refused.len() + self.failed.len();
        let status = if total > 0 && self.applied.len() == total {
            HostStatus::Applied
        } else if !self.applied.is_empty() {
            HostStatus::Partial
        } else if self.failed.is_empty() {
            HostStatus::Refused
        } else {
            HostStatus::Unavailable
        };
        let mut message = format!("{what}: {}/{} host legs applied", self.applied.len(), total);
        if !self.applied.is_empty() {
            message.push_str(&format!(" [{}]", self.applied.join(", ")));
        }
        let mut not_applied = self.refused.clone();
        not_applied.extend(self.failed.iter().cloned());
        if !not_applied.is_empty() {
            message.push_str(&format!("; not applied: {}", not_applied.join("; ")));
        }
        HostOutcome {
            status,
            message,
            attempted: self.attempted,
            applied_legs: self.applied.len(),
            total_legs: total,
        }
    }
}

#[cfg(test)]
mod host_core_tests {
    use super::*;

    #[test]
    fn allowlist_and_privilege_guards_refuse_before_spawn() {
        let mock = MockRunner::new();
        let mut a = HostApply::new();
        assert!(a.run(&mock, &["sudo", "true"]).is_err());
        assert!(a.run(&mock, &["systemctl", "enable", "x"]).is_err());
        assert!(a.attempted().is_empty());
        assert!(mock.calls().is_empty());
    }

    #[test]
    fn gsettings_leg_requires_read_back_match() {
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.interface",
                    "clock-format",
                    "24h",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.interface",
                    "clock-format",
                ],
                CommandOutput::ok("'12h'\n"),
            );
        let mut a = HostApply::new();
        a.gsettings(
            &mock,
            "clock format",
            "org.gnome.desktop.interface",
            "clock-format",
            "24h",
        );
        let out = a.finish("Time");
        assert_eq!(out.status, HostStatus::Unavailable);
        assert!(
            out.message.contains("read-back mismatch"),
            "{}",
            out.message
        );
    }

    #[test]
    fn finish_statuses_are_honest() {
        let mut a = HostApply::new();
        a.leg_refused("timezone", "needs administrator");
        assert_eq!(a.finish("Time").status, HostStatus::Refused);

        let mock = MockRunner::new().on(&["tzutil", "/s", "UTC"], CommandOutput::ok(""));
        let mut a = HostApply::new();
        a.command(&mock, "timezone", &["tzutil", "/s", "UTC"]);
        a.leg_refused("ntp", "needs administrator");
        let out = a.finish("Time");
        assert_eq!(out.status, HostStatus::Partial);
        assert_eq!((out.applied_legs, out.total_legs), (1, 2));
        assert!(out.any_applied() && !out.applied());
    }

    #[test]
    fn value_matching_and_reg_parse() {
        assert!(host_value_matches("true", "true\n"));
        assert!(host_value_matches("24h", "'24h'"));
        assert!(host_value_matches("0.5", "0.50000000000000004"));
        assert!(host_value_matches("@as []", "[]"));
        assert!(!host_value_matches("true", "false"));
        let text = "\r\nHKEY_CURRENT_USER\\Control Panel\\Mouse\r\n    SwapMouseButtons    REG_SZ    1\r\n";
        assert_eq!(
            parse_reg_query_value(text, "SwapMouseButtons").as_deref(),
            Some("1")
        );
        assert_eq!(parse_reg_query_value(text, "Nope"), None);
        assert!(valid_host_token("en-US"));
        assert!(!valid_host_token("-rf"));
        assert!(!valid_host_token("a b"));
        assert!(valid_host_path("/home/ros/Documents"));
        assert!(!valid_host_path("relative/path"));
        assert!(!valid_host_path("/tmp/it's"));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_volume_readback_exact_shape() {
        assert_eq!(parse_wpctl_volume("Volume: 0.60\n"), Some((60, false)));
        assert_eq!(
            parse_wpctl_volume("Volume: 1.50"),
            None,
            "over-range clamped"
        );
        assert_eq!(parse_wpctl_volume("junk 1.0 [MUTED] Volume: 0.10"), None);
        assert_eq!(parse_wpctl_volume("Volume: 0.60 [MUTED] extra"), None);
        assert_eq!(parse_wpctl_volume("Volume: nan"), None);
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 1 / 150% / 0 dB", "Mute: no"),
            None,
            "pactl over-range clamped"
        );
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 1 / 60% / 0 dB", "junk Mute: yes"),
            None
        );
        assert_eq!(
            parse_amixer_volume("Front Left: Playback 1 [150%] [off] [on]"),
            None
        );
        assert_eq!(
            parse_amixer_volume("Front Left: Playback 1 [60%] [off] [on]"),
            None
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_vacuous_plan_must_not_report_applied() {
        // An alternative with no steps ran no backend at all; it
        // must not report Applied (the verified-success outcome).
        let plan = BackendPlan {
            id: "proof15.vacuous",
            label: "vacuous".into(),
            alternatives: vec![("nmcli", Vec::new())],
            confirmation_required: false,
        };
        let outcome = execute_plan(&MockRunner::new(), &plan, true);
        assert!(
            !outcome.applied(),
            "empty-steps alternative reported applied: {outcome:?}"
        );
    }

    #[test]
    fn proof15_radio_parsers_garbage_values_not_definite() {
        // Garbage tool values are unknown state, never a definite
        // on/off: nmcli "bogus" is neither enabled nor disabled.
        let st = parse_nmcli_radio(
            "WIFI-HW  WIFI     WWAN-HW  WWAN\nenabled  bogus    enabled  bogus\n",
        );
        assert_eq!(st.wifi, None, "nmcli bogus wifi read as definite: {st:?}");
        assert_eq!(st.wwan, None, "nmcli bogus wwan read as definite: {st:?}");
        assert_eq!(st.airplane, None, "airplane derived from garbage: {st:?}");
        // rfkill "Soft blocked: maybe" is likewise unknown.
        let st = parse_rfkill(
            "0: phy0: Wireless LAN\n\tSoft blocked: maybe\n\tHard blocked: no\n\
             1: hci0: Bluetooth\n\tSoft blocked: maybe\n\tHard blocked: no\n",
        );
        assert_eq!(st.wifi, None, "rfkill maybe wifi read as definite: {st:?}");
        assert_eq!(
            st.bluetooth_soft_blocked, None,
            "rfkill maybe bluetooth read as definite: {st:?}"
        );
        // Soft-unblocked but hard-blocked must not read as on.
        let st = parse_rfkill("0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: yes\n");
        assert_ne!(st.wifi, Some(true), "hard-blocked wifi read as on: {st:?}");
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_upower_forged_percent_is_not_clamped() {
        // 250% / inf / NaN percentages clamped or cast into
        // plausible battery readings.
        for pct in ["250%", "inf%", "-5%", "55%%"] {
            let text = format!("model: BAT0\nstate: discharging\npercentage: {pct}\n");
            assert!(
                parse_upower(&text).map(|b| b.pct) != Some(Some(100)),
                "forged percentage {pct} clamped to 100"
            );
            assert!(
                parse_upower(&text).is_none() || parse_upower(&text).unwrap().pct.is_none(),
                "forged percentage {pct} accepted"
            );
        }
    }

    #[test]
    fn proof19_display_mode_nan_or_inf_rate_refused() {
        // NaN <= 0 is false and inf > 0, so both passed the
        // refresh-rate check into the xrandr plan.
        let caps = Capabilities::default();
        for rate in ["NaN", "inf", "1e9", "+60", "060"] {
            assert!(
                plan_display_mode(&caps, "HDMI-1", "1920x1080", Some(rate), None).is_err(),
                "rate {rate} accepted"
            );
        }
        assert!(plan_display_mode(&caps, "HDMI-1", "1920x1080", Some("59.94"), None).is_ok());
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_ip_brief_loopback_aliases_and_dupes() {
        let ifaces = parse_ip_brief("lo UNKNOWN 127.0.0.1/8\nlo0 UP 127.0.0.1/8\nlo:0 UP 127.0.0.1/8\nwlan0 UP 192.168.1.5/24\nwlan0 DOWN\n");
        assert_eq!(
            ifaces,
            vec![("wlan0".to_string(), "UP".to_string())],
            "{ifaces:?}"
        );
    }
}
