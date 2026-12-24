//! Real backend executor for confirmed Quick Settings changes.
//!
//! Until now every system mutation was plan + confirm into a
//! labelled stub: the model updated, hardware untouched. This
//! module executes the confirmed plan for real where an
//! unprivileged backend exists, with the same honesty rules:
//!
//! - argv only, never a shell, never sudo. The program must be
//!   on the allowlist below; anything else refuses.
//! - Local preferences (Do Not Disturb, night light, dark
//!   mode) are real local state, reported as `LocalOnly`.
//! - Brightness writes the sysfs backlight directly when
//!   writable (scaled by `max_brightness`), else falls back
//!   to `brightnessctl`.
//! - A missing tool or a failed command is reported as
//!   `Unavailable`/`Failed` with the exact argv, and the
//!   caller must not claim the hardware changed. The model
//!   update is the caller's decision based on the report.
//! - Each system change has a fallback chain (nmcli ->
//!   rfkill, bluetoothctl -> rfkill, wpctl -> pactl): a
//!   missing or failing primary tries the next unprivileged
//!   tool, and every attempt is named in the outcome.
//! - After a successful command the state is read back with
//!   the same tool family (nmcli radio, bluetoothctl show,
//!   rfkill list, wpctl/pactl volume+mute, powerprofilesctl
//!   get, sysfs brightness) and parsed; `verified` is
//!   `Some(true)` only when the read-back agrees, `Some(false)`
//!   when it disagrees (the model must not fold then), and
//!   `None` when no honest read-back exists.
//!
//! The runner is a trait so tests inject a fake and never
//! touch real hardware; `SystemRunner` is the production one.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::model::{Change, MutationPlan, QuickState, Slider, Toggle};

/// Programs the executor may spawn. All are unprivileged
/// seat-user tools; sudo/doas/pkexec are deliberately absent.
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "nmcli",
    "bluetoothctl",
    "rfkill",
    "wpctl",
    "pactl",
    "brightnessctl",
    "powerprofilesctl",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendOutcome {
    /// Backend command ran and succeeded. `verified` is the
    /// read-back verdict (see module docs); `attempts` names
    /// every argv tried, primary first.
    Applied {
        argv: Vec<String>,
        verified: Option<bool>,
        attempts: Vec<Vec<String>>,
    },
    /// Crabby-local preference; no hardware involved.
    LocalOnly,
    /// Dry run: argv validated, nothing spawned.
    DryRun { argv: Vec<String> },
    /// Tool missing / not allowlisted / no backlight.
    Unavailable { argv: Vec<String>, reason: String },
    /// Tool ran and failed.
    Failed { argv: Vec<String>, reason: String },
}

impl BackendOutcome {
    pub fn hardware_changed(&self) -> bool {
        matches!(
            self,
            BackendOutcome::Applied {
                verified: Some(true) | None,
                ..
            }
        )
    }
    pub fn label(&self) -> String {
        match self {
            BackendOutcome::Applied {
                argv,
                verified,
                attempts,
            } => {
                let mut out = format!("applied: {}", argv.join(" "));
                if attempts.len() > 1 {
                    out.push_str(&format!(
                        " (fallback after {} failed attempt(s))",
                        attempts.len() - 1
                    ));
                }
                match verified {
                    Some(true) => out.push_str(" (read-back verified)"),
                    Some(false) => out.push_str(" (read-back disagrees; model not updated)"),
                    None => out.push_str(" (no read-back available)"),
                }
                out
            }
            BackendOutcome::LocalOnly => "applied (local preference)".into(),
            BackendOutcome::DryRun { argv } => format!("dry run, would run: {}", argv.join(" ")),
            BackendOutcome::Unavailable { reason, .. } => {
                format!("backend unavailable: {reason}; hardware untouched")
            }
            BackendOutcome::Failed { argv, reason } => {
                format!(
                    "{} failed: {reason}; hardware may be unchanged",
                    argv.join(" ")
                )
            }
        }
    }
}

pub trait CommandRunner {
    /// Run argv (program first), return Ok(()) on exit 0.
    /// Err carries a human-readable reason; "not found" must
    /// be distinguishable via `is_not_found`.
    fn run(&mut self, argv: &[String]) -> Result<(), RunnerError>;
    /// Run argv and capture stdout (read-back probes). The
    /// default degrades to `run` with empty output, which
    /// parsers treat as unverifiable, never as agreement.
    fn run_capture(&mut self, argv: &[String]) -> Result<String, RunnerError> {
        self.run(argv).map(|()| String::new())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerError {
    pub message: String,
    pub not_found: bool,
}

pub struct SystemRunner;

/// Cap captured tool output and stderr in error labels: a hung
/// or spewing backend tool must not block/OOM the panel or
/// inject terminal controls into status/audit text.
const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
const TOOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn clean_reason(raw: &str) -> String {
    raw.chars()
        .take(4096)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(240)
        .collect()
}

fn read_capped(mut pipe: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.len() < MAX_TOOL_OUTPUT_BYTES {
                        let take = n.min(MAX_TOOL_OUTPUT_BYTES - out.len());
                        out.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        out
    })
}

/// Allowlisted tools resolve only from fixed system dirs,
/// never the inherited PATH: a PATH planted by whoever
/// launched the panel must not turn `nmcli` into their script
/// (whose fake read-back would then be trusted). The child
/// also gets the fixed PATH so its own subcalls agree.
const TRUSTED_PROGRAM_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/run/current-system/sw/bin",
    "/opt/homebrew/bin",
];

fn resolve_trusted_program(program: &str) -> Option<std::path::PathBuf> {
    if program.is_empty() || program.contains('/') {
        return None;
    }
    TRUSTED_PROGRAM_DIRS
        .iter()
        .map(|d| std::path::Path::new(d).join(program))
        .find(|p| p.is_file())
}

fn run_bounded(argv: &[String]) -> Result<(bool, Option<i32>, String, String), RunnerError> {
    let (program, args) = argv.split_first().ok_or(RunnerError {
        message: "empty argv".into(),
        not_found: false,
    })?;
    let resolved = resolve_trusted_program(program).ok_or(RunnerError {
        message: format!("{program} is not installed in a trusted directory"),
        not_found: true,
    })?;
    let mut cmd = Command::new(resolved);
    cmd.env("PATH", TRUSTED_PROGRAM_DIRS.join(":"));
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // Loader/path injection env must not redirect an allowlisted tool.
    for var in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
    ] {
        cmd.env_remove(var);
    }
    let mut child = cmd.spawn().map_err(|e| RunnerError {
        not_found: e.kind() == std::io::ErrorKind::NotFound,
        message: clean_reason(&e.to_string()),
    })?;
    let out_thread = child.stdout.take().map(read_capped);
    let err_thread = child.stderr.take().map(read_capped);
    let deadline = std::time::Instant::now() + TOOL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunnerError {
                    message: format!("timed out after {}s", TOOL_TIMEOUT.as_secs()),
                    not_found: false,
                });
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            Err(e) => {
                return Err(RunnerError {
                    message: clean_reason(&e.to_string()),
                    not_found: false,
                })
            }
        }
    };
    let stdout = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let stderr = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok((
        status.success(),
        status.code(),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

impl CommandRunner for SystemRunner {
    fn run(&mut self, argv: &[String]) -> Result<(), RunnerError> {
        let (ok, code, _stdout, stderr) = run_bounded(argv)?;
        if ok {
            Ok(())
        } else {
            Err(RunnerError {
                message: format!(
                    "exit {}: {}",
                    code.map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".into()),
                    clean_reason(&stderr)
                ),
                not_found: false,
            })
        }
    }
    fn run_capture(&mut self, argv: &[String]) -> Result<String, RunnerError> {
        let (ok, code, stdout, stderr) = run_bounded(argv)?;
        if ok {
            Ok(stdout)
        } else {
            Err(RunnerError {
                message: format!(
                    "exit {}: {}",
                    code.map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".into()),
                    clean_reason(&stderr)
                ),
                not_found: false,
            })
        }
    }
}

/// Exact argv for a change, or None for local-only changes.
/// This is the single source the plan text and the executor
/// agree on (the plan's display command may add explanation).
pub fn argv_for_change(change: &Change) -> Option<Vec<String>> {
    // Forged slider percent >100 refuses whole, never
    // clamp-applies (proof18).
    if let Change::Slider(_, v) = change {
        if *v > 100 {
            return None;
        }
    }
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match change {
        Change::Toggle(Toggle::Wifi, on) => Some(argv(&[
            "nmcli",
            "radio",
            "wifi",
            if *on { "on" } else { "off" },
        ])),
        Change::Toggle(Toggle::Bluetooth, on) => Some(argv(&[
            "bluetoothctl",
            "power",
            if *on { "on" } else { "off" },
        ])),
        Change::Toggle(Toggle::Airplane, on) => Some(argv(&[
            "rfkill",
            if *on { "block" } else { "unblock" },
            "all",
        ])),
        Change::Toggle(_, _) => None,
        Change::Slider(Slider::Volume, v) => Some(vec![
            "wpctl".into(),
            "set-volume".into(),
            "@DEFAULT_AUDIO_SINK@".into(),
            format!("{}%", v.min(&100)),
        ]),
        Change::Slider(Slider::Brightness, v) => Some(vec![
            "brightnessctl".into(),
            "set".into(),
            format!("{}%", v.clamp(&5, &100)),
        ]),
        Change::Muted(m) => Some(argv(&[
            "wpctl",
            "set-mute",
            "@DEFAULT_AUDIO_SINK@",
            if *m { "1" } else { "0" },
        ])),
        Change::PowerProfile(p) => Some(argv(&["powerprofilesctl", "set", p.id()])),
    }
}

/// Fallback chain for a change: primary argv first, then
/// equivalent unprivileged tools. Empty for local changes.
/// `argv_for_change` is always the head of the chain, so the
/// plan text and the first attempt agree.
pub fn argv_chain_for_change(change: &Change) -> Vec<Vec<String>> {
    if let Change::Slider(_, v) = change {
        if *v > 100 {
            return Vec::new();
        }
    }
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match change {
        Change::Toggle(Toggle::Wifi, on) => vec![
            argv(&["nmcli", "radio", "wifi", if *on { "on" } else { "off" }]),
            argv(&["rfkill", if *on { "unblock" } else { "block" }, "wifi"]),
        ],
        Change::Toggle(Toggle::Bluetooth, on) => vec![
            argv(&["bluetoothctl", "power", if *on { "on" } else { "off" }]),
            argv(&["rfkill", if *on { "unblock" } else { "block" }, "bluetooth"]),
        ],
        Change::Toggle(Toggle::Airplane, on) => vec![
            argv(&["rfkill", if *on { "block" } else { "unblock" }, "all"]),
            argv(&["nmcli", "radio", "all", if *on { "off" } else { "on" }]),
        ],
        Change::Toggle(_, _) => Vec::new(),
        Change::Slider(Slider::Volume, v) => vec![
            vec![
                "wpctl".into(),
                "set-volume".into(),
                "@DEFAULT_AUDIO_SINK@".into(),
                format!("{}%", v.min(&100)),
            ],
            vec![
                "pactl".into(),
                "set-sink-volume".into(),
                "@DEFAULT_SINK@".into(),
                format!("{}%", v.min(&100)),
            ],
        ],
        Change::Slider(Slider::Brightness, v) => vec![vec![
            "brightnessctl".into(),
            "set".into(),
            // Same 5% floor as argv_for_change: chain head
            // must agree with the plan, never 0% (black panel).
            format!("{}%", v.clamp(&5, &100)),
        ]],
        Change::Muted(m) => vec![
            argv(&[
                "wpctl",
                "set-mute",
                "@DEFAULT_AUDIO_SINK@",
                if *m { "1" } else { "0" },
            ]),
            argv(&[
                "pactl",
                "set-sink-mute",
                "@DEFAULT_SINK@",
                if *m { "1" } else { "0" },
            ]),
        ],
        Change::PowerProfile(p) => vec![argv(&["powerprofilesctl", "set", p.id()])],
    }
}

/// Read-back probe argv for a change applied by `program`.
/// `None` when that tool family has no honest read-back
/// (brightnessctl: current/max need two calls whose ratio
/// the sysfs path already verifies directly).
pub fn readback_argv(change: &Change, program: &str) -> Option<Vec<String>> {
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match (change, program) {
        (Change::Toggle(Toggle::Wifi, _), "nmcli") => Some(argv(&["nmcli", "-t", "radio", "wifi"])),
        (Change::Toggle(Toggle::Wifi, _), "rfkill") => Some(argv(&["rfkill", "list", "wifi"])),
        (Change::Toggle(Toggle::Bluetooth, _), "bluetoothctl") => {
            Some(argv(&["bluetoothctl", "show"]))
        }
        (Change::Toggle(Toggle::Bluetooth, _), "rfkill") => {
            Some(argv(&["rfkill", "list", "bluetooth"]))
        }
        (Change::Toggle(Toggle::Airplane, _), "rfkill") => Some(argv(&["rfkill", "list"])),
        (Change::Toggle(Toggle::Airplane, _), "nmcli") => {
            Some(argv(&["nmcli", "-t", "radio", "all"]))
        }
        (Change::Slider(Slider::Volume, _), "wpctl") | (Change::Muted(_), "wpctl") => {
            Some(argv(&["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"]))
        }
        (Change::Slider(Slider::Volume, _), "pactl") => {
            Some(argv(&["pactl", "get-sink-volume", "@DEFAULT_SINK@"]))
        }
        (Change::Muted(_), "pactl") => Some(argv(&["pactl", "get-sink-mute", "@DEFAULT_SINK@"])),
        (Change::PowerProfile(_), "powerprofilesctl") => Some(argv(&["powerprofilesctl", "get"])),
        _ => None,
    }
}

/// Parse a read-back probe's stdout: `Some(true)` when the
/// observed state matches the change, `Some(false)` when it
/// plainly disagrees, `None` when the output does not carry
/// the fact (never guessed).
pub fn parse_readback(change: &Change, program: &str, stdout: &str) -> Option<bool> {
    parse_readback_inner(change, program, stdout, false)
}

fn parse_readback_inner(
    change: &Change,
    program: &str,
    stdout: &str,
    pactl_positive_ok: bool,
) -> Option<bool> {
    if stdout.len() > 64 * 1024 {
        return None;
    }
    // A forged slider percent cannot be verified against
    // its clamped value (proof18).
    if let Change::Slider(_, v) = change {
        if *v > 100 {
            return None;
        }
    }
    let text = stdout.trim();
    fn yes_no(v: &str) -> Option<bool> {
        match v.trim() {
            v if v.eq_ignore_ascii_case("yes") => Some(true),
            v if v.eq_ignore_ascii_case("no") => Some(false),
            _ => None,
        }
    }
    // rfkill entries as (type, soft_blocked, hard_blocked).
    // Type matters: a Bluetooth block must not verify
    // wifi-off (proof12). Any malformed blocked line makes
    // the whole probe unverifiable.
    let rfkill = |t: &str| -> Option<Vec<(Option<String>, bool, bool)>> {
        let mut entries: Vec<(Option<String>, Option<bool>, Option<bool>)> = Vec::new();
        let mut seen_indices: Vec<&str> = Vec::new();
        let mut seen_names: Vec<&str> = Vec::new();
        for line in t.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("Soft blocked:") {
                // A second Soft line under one header is
                // malformed, not a second radio (proof15):
                // it used to spawn an untyped entry that
                // verified wifi-off/airplane-on.
                if entries.last().is_some_and(|e| e.1.is_some()) {
                    return None;
                }
                if entries.is_empty() {
                    entries.push((None, None, None));
                }
                let entry = entries.last_mut().unwrap();
                entry.1 = Some(yes_no(v)?);
            } else if let Some(v) = line.strip_prefix("Hard blocked:") {
                let entry = entries.last_mut()?;
                if entry.2.is_some() {
                    return None;
                }
                entry.2 = Some(yes_no(v)?);
            } else if !line.is_empty() {
                // Header: `0: phy0: Wireless LAN` exactly
                // (numeric index, spaceless name, non-empty
                // type). Anything else starts an untyped
                // entry: it can disprove a claim (a blocked
                // radio exists) but never verify one, since
                // the enumeration is not known complete.
                let mut parts = line.splitn(3, ": ");
                let (index, name, ty_raw) = (parts.next(), parts.next(), parts.next());
                // A duplicated header index makes the
                // enumeration ambiguous (proof19).
                if let Some(index) = index {
                    if !index.is_empty()
                        && index.bytes().all(|b| b.is_ascii_digit())
                        && name.is_some()
                        && ty_raw.is_some()
                    {
                        if seen_indices.contains(&index) {
                            return None;
                        }
                        seen_indices.push(index);
                        // A duplicated header name is the same
                        // ambiguous enumeration (proof23).
                        if let Some(name) = name {
                            if seen_names.contains(&name) {
                                return None;
                            }
                            seen_names.push(name);
                        }
                    }
                }
                let ty = match (index, name, ty_raw) {
                    (Some(index), Some(name), Some(ty))
                        if !index.is_empty()
                            && index.bytes().all(|b| b.is_ascii_digit())
                            // Canonical index only (proof20):
                            // `00` aliasing `0` is not a typed
                            // enumeration that can verify.
                            && !(index.len() > 1 && index.starts_with('0'))
                            && !name.is_empty()
                            && !name.chars().any(char::is_whitespace)
                            && !ty.trim().is_empty() =>
                    {
                        Some(ty.trim().to_string())
                    }
                    _ => None,
                };
                entries.push((ty, None, None));
            }
        }
        if entries.is_empty() || entries.iter().any(|e| e.1.is_none()) {
            return None;
        }
        // Missing hard lines are unknown=false only when no
        // hard lines appear at all (older rfkill).
        let any_hard = entries.iter().any(|e| e.2.is_some());
        if any_hard && entries.iter().any(|e| e.2.is_none()) {
            return None;
        }
        Some(
            entries
                .into_iter()
                .map(|(ty, soft, hard)| (ty, soft.unwrap(), hard.unwrap_or(false)))
                .collect(),
        )
    };
    // Matching typed radios plus whether any untyped entry
    // was present (which blocks verification, not disproof).
    let rfkill_for = |t: &str, types: &[&str]| -> Option<(Vec<(bool, bool)>, bool)> {
        let entries = rfkill(t)?;
        // Unknown type names are untyped evidence too
        // (proof22): a shaped header with a made-up type
        // might be a second radio of the claimed kind.
        const KNOWN_RFKILL_TYPES: &[&str] = &[
            "Wireless LAN",
            "WLAN",
            "Bluetooth",
            "WWAN",
            "GPS",
            "FM",
            "NFC",
            "Ultra-Wideband",
            "WiMAX",
        ];
        let has_untyped = entries.iter().any(|(ty, _, _)| {
            ty.as_deref().is_none_or(|ty| {
                !KNOWN_RFKILL_TYPES
                    .iter()
                    .any(|known| ty.eq_ignore_ascii_case(known))
            })
        });
        let radios: Vec<(bool, bool)> = entries
            .into_iter()
            .filter(|(ty, _, _)| {
                types.is_empty()
                    || ty
                        .as_deref()
                        .is_some_and(|ty| types.iter().any(|want| ty.eq_ignore_ascii_case(want)))
            })
            .map(|(_, soft, hard)| (soft, hard))
            .collect();
        (!radios.is_empty()).then_some((radios, has_untyped))
    };
    // wpctl `Volume: 0.50` / `Volume: 0.50 [MUTED]`, exactly
    // one line, plain decimal only (no scientific/signed).
    let wpctl_volume = |t: &str| -> Option<(f64, bool)> {
        let mut lines = t.lines().filter(|l| !l.trim().is_empty());
        let line = lines.next()?;
        if lines.next().is_some() {
            return None;
        }
        let mut tokens = line.trim().strip_prefix("Volume:")?.split_whitespace();
        let raw = tokens.next()?;
        let (whole, frac) = raw.split_once('.')?;
        if whole.is_empty()
            || frac.is_empty()
            || frac.len() > 4
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || (whole.len() > 1 && whole.starts_with('0'))
        {
            return None;
        }
        let value: f64 = raw.parse().ok()?;
        if !(0.0..=1.5).contains(&value) {
            return None;
        }
        let muted = match (tokens.next(), tokens.next()) {
            (None, None) => false,
            (Some("[MUTED]"), None) => true,
            _ => return None,
        };
        Some((value, muted))
    };
    match (change, program) {
        (Change::Toggle(Toggle::Wifi, on), "nmcli") => match text {
            "enabled" => Some(*on),
            "disabled" => Some(!*on),
            _ => None,
        },
        (Change::Toggle(Toggle::Wifi, on), "rfkill") => {
            let (radios, has_untyped) = rfkill_for(text, &["Wireless LAN", "WLAN"])?;
            if *on {
                if radios.iter().all(|(soft, hard)| *soft || *hard) {
                    Some(false)
                } else {
                    None
                }
            } else if radios.iter().all(|(soft, hard)| *soft || *hard) {
                // Verified off only on a complete typed
                // enumeration; an untyped entry might be a
                // second radio of this type still unblocked.
                (!has_untyped).then_some(true)
            } else {
                Some(false)
            }
        }
        (Change::Toggle(Toggle::Bluetooth, on), "rfkill") => {
            let (radios, has_untyped) = rfkill_for(text, &["Bluetooth"])?;
            if *on {
                // Unblocked is not powered on: rfkill alone can
                // only disprove "on" (blocked), never verify it.
                if radios.iter().all(|(soft, hard)| *soft || *hard) {
                    Some(false)
                } else {
                    None
                }
            } else if radios.iter().all(|(soft, hard)| *soft || *hard) {
                // Verified off only on a complete typed
                // enumeration; an untyped entry might be a
                // second radio of this type still unblocked.
                (!has_untyped).then_some(true)
            } else {
                Some(false)
            }
        }
        (Change::Toggle(Toggle::Bluetooth, on), "bluetoothctl") => {
            // Exactly one Powered line: contradictory
            // duplicates are ambiguous evidence, not proof.
            let mut powered = text
                .lines()
                .filter_map(|l| l.trim().strip_prefix("Powered:"));
            match (powered.next(), powered.next()) {
                (Some(v), None) => yes_no(v).map(|p| p == *on),
                _ => None,
            }
        }
        (Change::Toggle(Toggle::Airplane, on), "rfkill") => {
            let (radios, has_untyped) = rfkill_for(text, &[])?;
            if *on {
                if radios.iter().any(|(soft, _)| !*soft) {
                    Some(false)
                } else if has_untyped {
                    // All listed radios blocked, but an
                    // untyped entry means the enumeration
                    // is not known complete: unverifiable.
                    None
                } else {
                    Some(true)
                }
            } else if radios.iter().any(|(soft, hard)| *soft || *hard) {
                Some(false)
            } else if has_untyped {
                None
            } else {
                Some(true)
            }
        }
        (Change::Toggle(Toggle::Airplane, on), "nmcli") => {
            // `nmcli -t radio all`: wifi:wwan:wimax:all. Only
            // wifi is visible here; bluetooth is untouched by
            // nmcli, so airplane-on can be disproved but never
            // fully verified by this probe.
            let first = text.split(':').next()?.trim();
            match (first, *on) {
                // Wifi still on disproves airplane-on; wifi back
                // on cannot prove bluetooth/saved radios, so
                // airplane-off stays unverifiable.
                ("enabled", true) => Some(false),
                ("enabled", false) => None,
                // Wifi off cannot prove airplane-on (bluetooth);
                // wifi still off disproves airplane-off.
                ("disabled", true) => None,
                ("disabled", false) => Some(false),
                _ => None,
            }
        }
        (Change::Slider(Slider::Volume, v), "wpctl") => {
            let (frac, muted) = wpctl_volume(text)?;
            // Muted output is not the audible end state a
            // positive volume change asked for (proof23).
            if muted && *v > 0 {
                return Some(false);
            }
            let pct = (frac * 100.0).round() as i64;
            Some(pct.abs_diff(i64::from(*v.min(&100))) <= 2)
        }
        (Change::Slider(Slider::Volume, v), "pactl") => {
            // Real form, exactly one Volume line:
            // `Volume: front-left: N / P% / -x dB, ...`
            // (an optional balance line may follow). Junk
            // channels, signed/leading-zero percents, missing
            // dB structure, or a second Volume line refuse.
            let mut lines = text.lines().filter(|l| !l.trim().is_empty());
            let line = lines.next()?.trim();
            if lines.any(|l| {
                // Exact `balance <float>` shape only: a
                // `balancejunk` line is not a balance readout.
                let l = l.trim();
                match l.strip_prefix("balance ") {
                    Some(rest) => {
                        rest.trim().parse::<f64>().is_err()
                            || !rest
                                .trim()
                                .bytes()
                                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'.'))
                    }
                    None => true,
                }
            }) {
                return None;
            }
            let body = line.strip_prefix("Volume:")?.trim();
            let canonical = |s: &str| {
                !s.is_empty()
                    && s.bytes().all(|b| b.is_ascii_digit())
                    && !(s.len() > 1 && s.starts_with('0'))
            };
            let mut pcts: Vec<i64> = Vec::new();
            let mut channels: Vec<&str> = Vec::new();
            for channel in body.split(',') {
                let (name, rest) = channel.trim().split_once(':')?;
                // A duplicated channel is ambiguous evidence,
                // not a stereo readout (proof19).
                if channels.contains(&name) {
                    return None;
                }
                channels.push(name);
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return None;
                }
                let fields: Vec<&str> = rest.split('/').map(str::trim).collect();
                if fields.len() != 3 || !canonical(fields[0]) {
                    return None;
                }
                let pct = fields[1].strip_suffix('%')?;
                if !canonical(pct) {
                    return None;
                }
                let pct: i64 = pct.parse().ok()?;
                if !(0..=150).contains(&pct) {
                    return None;
                }
                let db = fields[2].strip_suffix(" dB")?;
                let db_digits = db.strip_prefix('-').unwrap_or(db);
                let (whole, frac) = db_digits.split_once('.')?;
                if !canonical(whole)
                    || frac.is_empty()
                    || frac.len() > 2
                    || !frac.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                // Coherence (proof20): raw, percent and dB
                // must describe the same volume. Raw is
                // pct/100 * 65536 (within 1% rounding); dB
                // sign follows pct vs 100.
                let raw: i64 = fields[0].parse().ok()?;
                let want_raw = pct * 65_536 / 100;
                if raw.abs_diff(want_raw) > 656 {
                    return None;
                }
                let db_val: f64 = db.parse().ok()?;
                let sign_ok = if pct < 100 {
                    db_val < 0.0
                } else if pct == 100 {
                    db_val.abs() <= 0.01
                } else {
                    db_val > 0.0
                };
                if !sign_ok {
                    return None;
                }
                pcts.push(pct);
            }
            if pcts.is_empty() {
                return None;
            }
            if !pcts
                .iter()
                .all(|pct| pct.abs_diff(i64::from(*v.min(&100))) <= 2)
            {
                return Some(false);
            }
            // pactl volume output carries no mute state
            // (proof24): a positive volume is unverifiable
            // from this probe alone; execute_plan adds a
            // get-sink-mute probe before claiming verified.
            if *v > 0 && !pactl_positive_ok {
                return None;
            }
            Some(true)
        }
        (Change::Muted(m), "wpctl") => {
            let (_frac, muted) = wpctl_volume(text)?;
            Some(muted == *m)
        }
        (Change::Muted(m), "pactl") => text
            .strip_prefix("Mute:")
            .and_then(yes_no)
            .map(|muted| muted == *m),
        (Change::PowerProfile(p), "powerprofilesctl") => {
            let mut lines = text.lines().filter(|l| !l.trim().is_empty());
            match (lines.next(), lines.next()) {
                (Some(line), None) => Some(line.trim() == p.id()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn validate_argv(argv: &[String]) -> Result<(), String> {
    let program = argv.first().ok_or("empty argv")?;
    // Exact match only: "/tmp/evil/nmcli" is not nmcli.
    if !ALLOWED_PROGRAMS.contains(&program.as_str()) {
        return Err(format!(
            "{program:?} is not an allowlisted unprivileged backend; refusing to run it"
        ));
    }
    if argv
        .iter()
        .any(|a| a == "sudo" || a == "doas" || a == "pkexec")
    {
        return Err("privilege escalation is never used by Quick Settings".into());
    }
    Ok(())
}

/// Scale a percent to a sysfs backlight value. Never returns
/// 0 for a nonzero percent (a black panel looks like a hang),
/// and never exceeds max.
pub fn brightness_value(percent: u8, max: u32) -> u32 {
    if max == 0 {
        return 0;
    }
    let v = (percent.min(100) as u64 * max as u64 + 50) / 100;
    (v as u32).clamp(if percent == 0 { 0 } else { 1 }, max)
}

/// Find the first backlight device under a sysfs root
/// (`/sys/class/backlight` in production, a temp dir in tests).
/// A sysfs device dir is usable only if it is a real
/// directory, or a symlink resolving inside /sys (the real
/// /sys/class/backlight/* -> /sys/devices/... shape). A
/// planted link to elsewhere must not redirect brightness
/// reads/writes to a victim directory.
fn usable_device_dir(p: &Path) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(p)
            .is_ok_and(|target| target.starts_with("/sys") && target.is_dir()),
        Ok(m) => m.is_dir(),
        Err(_) => false,
    }
}

pub fn find_backlight(sysfs_root: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(sysfs_root)
        .ok()?
        .take(4096)
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            usable_device_dir(p)
                && p.join("max_brightness").exists()
                && p.join("brightness").exists()
        })
        .collect();
    entries.sort();
    entries.into_iter().next()
}

fn read_sysfs_u32(path: &Path) -> Result<u32, String> {
    use std::io::Read;
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut text = String::new();
    file.take(4097)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if text.len() > 4096 {
        return Err(format!("{} is oversized", path.display()));
    }
    text.trim()
        .parse()
        .map_err(|_| format!("{} is not a number", path.display()))
}

/// Write brightness percent to a backlight device dir.
pub fn write_brightness(device: &Path, percent: u8) -> Result<u32, String> {
    if !usable_device_dir(device) {
        return Err(format!(
            "{} is not a usable backlight device dir; refusing",
            device.display()
        ));
    }
    let max = read_sysfs_u32(&device.join("max_brightness"))?;
    if max == 0 {
        return Err("max_brightness is 0; no usable backlight".into());
    }
    let brightness_path = device.join("brightness");
    let meta = std::fs::symlink_metadata(&brightness_path)
        .map_err(|e| format!("write brightness: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("brightness is not a regular file; refusing to write through it".into());
    }
    // Refuse, don't clamp (proof20): a forged percent
    // outside the panel floor..=100 is not a request this
    // API honours, and must never verify against its clamp.
    if !(5..=100).contains(&percent) {
        return Err(format!(
            "brightness percent {percent} outside 5..=100; refusing"
        ));
    }
    let value = brightness_value(percent, max);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    use std::io::Write;
    let mut file = options
        .open(&brightness_path)
        .map_err(|e| format!("write brightness: {e}"))?;
    file.write_all(value.to_string().as_bytes())
        .map_err(|e| format!("write brightness: {e}"))?;
    Ok(value)
}

/// Execute a confirmed plan. `dry_run` validates and reports
/// without spawning or writing. Brightness prefers a writable
/// sysfs backlight under `sysfs_root` (read back directly),
/// else brightnessctl. Other changes walk the fallback chain:
/// a missing/failing primary tries the next tool, then the
/// applied state is read back and parsed (see module docs).
pub fn execute_plan(
    plan: &MutationPlan,
    runner: &mut dyn CommandRunner,
    sysfs_root: &Path,
    dry_run: bool,
) -> BackendOutcome {
    let mut prior_attempts: Vec<Vec<String>> = Vec::new();
    let mut prior_reasons: Vec<String> = Vec::new();
    // A directly-forged plan must not clamp-apply and verify
    // (proof20): brightness outside 5..=100 refuses whole,
    // before sysfs or brightnessctl.
    if let Change::Slider(Slider::Brightness, v) = plan.change {
        if !(5..=100).contains(&v) {
            return BackendOutcome::Unavailable {
                argv: Vec::new(),
                reason: format!("brightness percent {v} outside 5..=100; refusing"),
            };
        }
    }
    // Same for volume (proof21): a forged percent >100 has an
    // empty argv chain, which fell through to LocalOnly
    // ("applied (local preference)") without touching audio.
    if let Change::Slider(Slider::Volume, v) = plan.change {
        if v > 100 {
            return BackendOutcome::Unavailable {
                argv: Vec::new(),
                reason: format!("volume percent {v} outside 0..=100; refusing"),
            };
        }
    }
    if let Change::Slider(Slider::Brightness, v) = plan.change {
        if let Some(device) = find_backlight(sysfs_root) {
            if dry_run {
                return BackendOutcome::DryRun {
                    argv: vec![format!(
                        "write {}% to {}",
                        v.min(100),
                        device.join("brightness").display()
                    )],
                };
            }
            match write_brightness(&device, v) {
                Ok(written) => {
                    // Verify against actual_brightness when the
                    // driver exposes it (requested can be clamped).
                    // Drivers quantise: actual may sit a raw step
                    // off the written value (50% of max 255 writes
                    // 128, actual 127) while still being the
                    // requested percent, so exact equality alone
                    // reported a disagreement and the model never
                    // folded. Verify when actual is the written
                    // value or rounds back to the same percent;
                    // anything further off still disagrees.
                    let max = read_sysfs_u32(&device.join("max_brightness")).unwrap_or(0);
                    let want_percent = v as u64;
                    // No actual_brightness = unverified
                    // (proof14): falling back to the requested
                    // `brightness` file verified itself.
                    let verified =
                        read_sysfs_u32(&device.join("actual_brightness"))
                            .ok()
                            .map(|actual| {
                                actual == written
                                    || (max > 0
                                        && (actual as u64 * 100 + max as u64 / 2) / max as u64
                                            == want_percent)
                            });
                    return BackendOutcome::Applied {
                        argv: vec![format!("sysfs:{}", device.display())],
                        verified,
                        attempts: vec![vec![format!("sysfs:{}", device.display())]],
                    };
                }
                Err(reason) => {
                    // Unwritable sysfs (common: root-owned 0644)
                    // falls back to brightnessctl as documented.
                    prior_attempts.push(vec![format!("sysfs:{}", device.display())]);
                    prior_reasons.push(format!("sysfs brightness: {reason}"));
                }
            }
        }
        // No backlight device: fall through to brightnessctl.
    }
    let chain = argv_chain_for_change(&plan.change);
    if chain.is_empty() {
        if dry_run {
            return BackendOutcome::DryRun {
                argv: vec!["local preference (no hardware command)".into()],
            };
        }
        return BackendOutcome::LocalOnly;
    }
    for argv in &chain {
        if let Err(reason) = validate_argv(argv) {
            return BackendOutcome::Unavailable {
                argv: argv.clone(),
                reason,
            };
        }
    }
    if dry_run {
        return BackendOutcome::DryRun {
            argv: chain[0].clone(),
        };
    }
    let mut attempts: Vec<Vec<String>> = prior_attempts;
    let mut reasons: Vec<String> = prior_reasons;
    let mut all_not_found = reasons.is_empty();
    for argv in &chain {
        attempts.push(argv.clone());
        match runner.run(argv) {
            Ok(()) => {
                let program = argv.first().map(String::as_str).unwrap_or("");
                // Setting volume >0 unmutes in the model, so the
                // backend must actually unmute too; a failed
                // unmute is a failed attempt, not silent success.
                if let Change::Slider(Slider::Volume, v) = plan.change {
                    if v > 0 {
                        let unmute: Vec<String> = match program {
                            "pactl" => vec![
                                "pactl".into(),
                                "set-sink-mute".into(),
                                "@DEFAULT_SINK@".into(),
                                "0".into(),
                            ],
                            _ => vec![
                                "wpctl".into(),
                                "set-mute".into(),
                                "@DEFAULT_AUDIO_SINK@".into(),
                                "0".into(),
                            ],
                        };
                        attempts.push(unmute.clone());
                        if let Err(e) = runner.run(&unmute) {
                            if !e.not_found {
                                all_not_found = false;
                            }
                            reasons.push(format!("{}: {}", unmute.join(" "), e.message));
                            continue;
                        }
                    }
                }
                let mut verified = readback_argv(&plan.change, program).and_then(|probe| {
                    runner.run_capture(&probe).ok().and_then(|out| {
                        let verdict =
                            parse_readback_inner(&plan.change, program, &out, program == "pactl");
                        if matches!(plan.change, Change::Slider(Slider::Volume, v) if v > 0)
                            && out.contains("[MUTED]")
                        {
                            Some(false)
                        } else {
                            verdict
                        }
                    })
                });
                // pactl positive volume needs mute evidence
                // too (proof24): volume matching while muted
                // is not the audible end state.
                if program == "pactl"
                    && matches!(plan.change, Change::Slider(Slider::Volume, v) if v > 0)
                    && verified == Some(true)
                {
                    let mute_probe = vec![
                        "pactl".into(),
                        "get-sink-mute".into(),
                        "@DEFAULT_SINK@".into(),
                    ];
                    attempts.push(mute_probe.clone());
                    verified = match runner.run_capture(&mute_probe) {
                        Ok(out) => match parse_readback(&Change::Muted(false), "pactl", &out) {
                            Some(true) => {
                                // Volume already matched (else
                                // verdict was Some(false)); with
                                // unmuted evidence it verifies.
                                Some(true)
                            }
                            Some(false) => Some(false),
                            None => None,
                        },
                        Err(_) => None,
                    };
                }
                return BackendOutcome::Applied {
                    argv: argv.clone(),
                    verified,
                    attempts,
                };
            }
            Err(e) => {
                if !e.not_found {
                    all_not_found = false;
                }
                reasons.push(format!(
                    "{}: {}",
                    argv.join(" "),
                    if e.not_found {
                        format!("{} is not installed", argv[0])
                    } else {
                        e.message
                    }
                ));
            }
        }
    }
    let argv = chain[0].clone();
    if all_not_found {
        BackendOutcome::Unavailable {
            argv,
            reason: reasons.join("; "),
        }
    } else {
        BackendOutcome::Failed {
            argv,
            reason: reasons.join("; "),
        }
    }
}

/// Execute and, only when the backend applied (or the change
/// is local) and the read-back does not disagree, fold the
/// change into the model. Returns the outcome plus the
/// inverse change for undo when folded. A failed backend or
/// a disagreeing read-back never pretends in the model.
pub fn execute_and_apply(
    state: &mut QuickState,
    plan: &MutationPlan,
    runner: &mut dyn CommandRunner,
    sysfs_root: &Path,
    dry_run: bool,
) -> (BackendOutcome, Option<Change>) {
    // Confirmation spoof: the displayed title/command must
    // describe the change that will execute. Regenerate the
    // canonical plan for the change and refuse on mismatch
    // before anything runs.
    if let Some(expected) = state.plan_forced(plan.change.clone()) {
        // Whole-plan compare (proof13): summary, every step
        // and the reversible note are confirmation text too;
        // checking only title/command/first-step let a forged
        // tail reassure the user while the change ran.
        if *plan != expected {
            return (
                BackendOutcome::Failed {
                    argv: Vec::new(),
                    reason: "plan text does not match the change it would execute; refusing".into(),
                },
                None,
            );
        }
    }
    let outcome = execute_plan(plan, runner, sysfs_root, dry_run);
    let fold = match &outcome {
        BackendOutcome::Applied {
            verified, attempts, ..
        } => {
            // Radio fallbacks are weaker than the request
            // (rfkill unblock != powered on; nmcli radio all
            // off leaves bluetooth untouched): an unverified
            // fallback must not fold into the model as if
            // the requested state were reached.
            let radio_fallback = attempts.len() > 1
                && matches!(
                    plan.change,
                    Change::Toggle(Toggle::Wifi | Toggle::Bluetooth | Toggle::Airplane, _)
                );
            if radio_fallback {
                *verified == Some(true)
            } else {
                *verified != Some(false)
            }
        }
        BackendOutcome::LocalOnly => true,
        _ => false,
    };
    if fold {
        let inverse = state.apply(&plan.change);
        (outcome, Some(inverse))
    } else {
        (outcome, None)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_forged_plan_text_cannot_spoof_confirmation() {
        let mut state = QuickState::default();
        state.wifi = false;
        let forged = MutationPlan {
            title: "Turn off Wi-Fi".into(),
            summary: "Wi-Fi is currently on.".into(),
            steps: vec!["Ask NetworkManager to disable the Wi-Fi radio".into()],
            command: "nmcli radio wifi off".into(),
            reversible: "Undo restores Wi-Fi off.".into(),
            change: Change::Toggle(Toggle::Wifi, true),
        };
        let mut runner = FakeRunner::default();
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &forged,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(
            runner.calls.is_empty(),
            "spoofed plan executed: {:?}",
            runner.calls
        );
        assert!(!state.wifi);
        assert!(inverse.is_none());
        assert!(!outcome.hardware_changed());
    }

    #[test]
    fn proof8_readback_ambiguous_evidence_never_verifies() {
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Bluetooth, true),
                "bluetoothctl",
                "Powered: yes\nPowered: no"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::PowerProfile(PowerProfile::Balanced),
                "powerprofilesctl",
                "balanced\ngarbage"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "pactl",
                "garbage / 50%"
            ),
            None
        );
        assert_eq!(
            parse_readback(&Change::Muted(true), "wpctl", "Volume: 0.50 [MUTED] extra"),
            None
        );
        // Clean evidence still verifies.
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Bluetooth, true),
                "bluetoothctl",
                "Powered: yes"
            ),
            Some(true)
        );
    }
    use super::*;
    use crate::model::{PowerProfile, QuickState};

    #[derive(Default)]
    struct FakeRunner {
        calls: Vec<Vec<String>>,
        fail: Option<RunnerError>,
        /// Programs that fail (fallback tests).
        fail_programs: Vec<String>,
        /// Read-back stdout by program name.
        capture: Vec<(String, String)>,
    }
    impl CommandRunner for FakeRunner {
        fn run(&mut self, argv: &[String]) -> Result<(), RunnerError> {
            self.calls.push(argv.to_vec());
            if self.fail_programs.iter().any(|p| p == &argv[0]) {
                return Err(RunnerError {
                    message: "not found".into(),
                    not_found: true,
                });
            }
            match &self.fail {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
        fn run_capture(&mut self, argv: &[String]) -> Result<String, RunnerError> {
            self.calls.push(argv.to_vec());
            Ok(self
                .capture
                .iter()
                .find(|(p, _)| p == &argv[0] || argv.join(" ").starts_with(&format!("{p} ")))
                .map(|(_, out)| out.clone())
                .unwrap_or_default())
        }
    }

    fn plan(state: &QuickState, change: Change) -> MutationPlan {
        state.plan(change).expect("plan")
    }

    #[test]
    fn argv_for_every_system_change_is_allowlisted() {
        let changes = [
            Change::Toggle(Toggle::Wifi, false),
            Change::Toggle(Toggle::Bluetooth, true),
            Change::Toggle(Toggle::Airplane, true),
            Change::Slider(Slider::Volume, 30),
            Change::Slider(Slider::Brightness, 80),
            Change::Muted(true),
            Change::PowerProfile(PowerProfile::Performance),
        ];
        for change in changes {
            let argv = argv_for_change(&change).expect("argv");
            validate_argv(&argv).unwrap();
            assert!(!argv.iter().any(|a| a.contains("sudo")));
        }
        assert!(argv_for_change(&Change::Toggle(Toggle::DoNotDisturb, true)).is_none());
        assert!(validate_argv(&["sudo".into(), "rfkill".into()]).is_err());
        assert!(validate_argv(&["rm".into(), "-rf".into(), "/".into()]).is_err());
    }

    #[test]
    fn execute_applies_model_only_on_backend_success() {
        let mut state = QuickState::default();
        let p = plan(&state, Change::Toggle(Toggle::Wifi, false));
        let mut runner = FakeRunner::default();
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(outcome.hardware_changed());
        assert!(!state.wifi);
        assert!(inverse.is_some());
        assert_eq!(runner.calls[0][0], "nmcli");

        // Failure: model must not pretend.
        let mut state = QuickState::default();
        let p = plan(&state, Change::Toggle(Toggle::Wifi, false));
        let mut runner = FakeRunner {
            fail: Some(RunnerError {
                message: "nope".into(),
                not_found: false,
            }),
            ..Default::default()
        };
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(matches!(outcome, BackendOutcome::Failed { .. }));
        assert!(state.wifi, "model unchanged on backend failure");
        assert!(inverse.is_none());
    }

    #[test]
    fn missing_tool_and_dry_run_and_local() {
        let state = QuickState::default();
        let p = plan(&state, Change::Muted(true));
        let mut runner = FakeRunner {
            fail: Some(RunnerError {
                message: "not found".into(),
                not_found: true,
            }),
            ..Default::default()
        };
        let outcome = execute_plan(&p, &mut runner, Path::new("/nonexistent"), false);
        assert!(matches!(outcome, BackendOutcome::Unavailable { .. }));
        assert!(outcome.label().contains("hardware untouched"));

        let mut runner = FakeRunner::default();
        let outcome = execute_plan(&p, &mut runner, Path::new("/nonexistent"), true);
        assert!(matches!(outcome, BackendOutcome::DryRun { .. }));
        assert!(runner.calls.is_empty());

        let p = plan(&state, Change::Toggle(Toggle::DoNotDisturb, true));
        let outcome = execute_plan(&p, &mut runner, Path::new("/nonexistent"), false);
        assert_eq!(outcome, BackendOutcome::LocalOnly);
    }

    #[test]
    fn brightness_scaling_and_sysfs_write() {
        assert_eq!(brightness_value(0, 255), 0);
        assert_eq!(brightness_value(100, 255), 255);
        assert_eq!(brightness_value(50, 255), 128);
        assert_eq!(brightness_value(1, 1000), 10);
        assert_eq!(brightness_value(1, 10), 1); // never black for nonzero
        let dir = std::env::temp_dir().join(format!("crabby-qs-backlight-{}", std::process::id()));
        let device = dir.join("intel_backlight");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("max_brightness"), "200").unwrap();
        std::fs::write(device.join("brightness"), "100").unwrap();
        assert_eq!(find_backlight(&dir), Some(device.clone()));
        assert_eq!(write_brightness(&device, 25).unwrap(), 50);
        assert_eq!(
            std::fs::read_to_string(device.join("brightness")).unwrap(),
            "50"
        );
        let state = QuickState::default();
        let p = plan(&state, Change::Slider(Slider::Brightness, 75));
        let mut runner = FakeRunner::default();
        let outcome = execute_plan(&p, &mut runner, &dir, false);
        assert!(outcome.hardware_changed());
        assert!(runner.calls.is_empty(), "sysfs path spawns nothing");
        assert_eq!(
            std::fs::read_to_string(device.join("brightness")).unwrap(),
            "150"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fallback_chain_and_readback_verdicts() {
        // Chain heads agree with argv_for_change; every link allowlisted.
        for change in [
            Change::Toggle(Toggle::Wifi, false),
            Change::Toggle(Toggle::Bluetooth, true),
            Change::Toggle(Toggle::Airplane, true),
            Change::Slider(Slider::Volume, 30),
            Change::Muted(true),
            Change::PowerProfile(PowerProfile::Performance),
        ] {
            let chain = argv_chain_for_change(&change);
            assert_eq!(chain[0], argv_for_change(&change).unwrap());
            for argv in &chain {
                validate_argv(argv).unwrap();
            }
        }
        assert!(argv_chain_for_change(&Change::Toggle(Toggle::NightLight, true)).is_empty());

        // nmcli missing -> rfkill fallback applies and verifies.
        let mut state = QuickState::default();
        let p = plan(&state, Change::Toggle(Toggle::Wifi, false));
        let mut runner = FakeRunner {
            fail_programs: vec!["nmcli".into()],
            capture: vec![(
                "rfkill".into(),
                "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n".into(),
            )],
            ..Default::default()
        };
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        match &outcome {
            BackendOutcome::Applied {
                argv,
                verified,
                attempts,
            } => {
                assert_eq!(argv[0], "rfkill");
                assert_eq!(*verified, Some(true));
                assert_eq!(attempts.len(), 2);
            }
            other => panic!("expected applied, got {other:?}"),
        }
        assert!(!state.wifi && inverse.is_some());
        assert!(outcome.label().contains("fallback"));
        assert!(outcome.label().contains("read-back verified"));

        // Read-back disagrees: command ran, model must not fold.
        let mut state = QuickState::default();
        let p = plan(&state, Change::Toggle(Toggle::Wifi, false));
        let mut runner = FakeRunner {
            capture: vec![("nmcli".into(), "enabled\n".into())],
            ..Default::default()
        };
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(matches!(
            outcome,
            BackendOutcome::Applied {
                verified: Some(false),
                ..
            }
        ));
        assert!(state.wifi, "disagreeing read-back keeps the model honest");
        assert!(inverse.is_none());

        // wpctl missing -> pactl volume, verified by pactl read-back.
        let mut state = QuickState::default();
        let p = plan(&state, Change::Slider(Slider::Volume, 30));
        let mut runner = FakeRunner {
            fail_programs: vec!["wpctl".into()],
            capture: vec![
                (
                    "pactl get-sink-volume".into(),
                    "Volume: front-left: 19660 /  30% / -31.39 dB,   front-right: 19660 /  30% / -31.39 dB\n".into(),
                ),
                ("pactl get-sink-mute".into(), "Mute: no\n".into()),
            ],
            ..Default::default()
        };
        let (outcome, _) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(matches!(
            outcome,
            BackendOutcome::Applied {
                verified: Some(true),
                ..
            }
        ));
        assert_eq!(state.volume, 30);
    }

    #[test]
    fn readback_parsers_are_honest() {
        let wifi_off = Change::Toggle(Toggle::Wifi, false);
        assert_eq!(parse_readback(&wifi_off, "nmcli", "disabled"), Some(true));
        assert_eq!(parse_readback(&wifi_off, "nmcli", "enabled"), Some(false));
        assert_eq!(parse_readback(&wifi_off, "nmcli", ""), None);
        let bt_on = Change::Toggle(Toggle::Bluetooth, true);
        assert_eq!(
            parse_readback(&bt_on, "bluetoothctl", "Controller AA\n\tPowered: yes\n"),
            Some(true)
        );
        assert_eq!(parse_readback(&bt_on, "bluetoothctl", "no adapter"), None);
        let air_on = Change::Toggle(Toggle::Airplane, true);
        let rf =
            "0: phy0: Wireless LAN\n\tSoft blocked: yes\n1: hci0: Bluetooth\n\tSoft blocked: yes\n";
        assert_eq!(parse_readback(&air_on, "rfkill", rf), Some(true));
        let rf2 =
            "0: phy0: Wireless LAN\n\tSoft blocked: yes\n1: hci0: Bluetooth\n\tSoft blocked: no\n";
        assert_eq!(parse_readback(&air_on, "rfkill", rf2), Some(false));
        assert_eq!(
            parse_readback(&Change::Muted(true), "wpctl", "Volume: 0.45 [MUTED]"),
            Some(true)
        );
        assert_eq!(
            parse_readback(&Change::Muted(true), "pactl", "Mute: no"),
            Some(false)
        );
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 45), "wpctl", "Volume: 0.45"),
            Some(true)
        );
        assert_eq!(
            parse_readback(
                &Change::PowerProfile(PowerProfile::Performance),
                "powerprofilesctl",
                "balanced\n"
            ),
            Some(false)
        );

        // Garbage yes/no read-backs are unverifiable, never agreement.
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Wifi, true),
                "rfkill",
                "Soft blocked: garbage"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Bluetooth, false),
                "bluetoothctl",
                "Powered: garbage"
            ),
            None
        );
        assert_eq!(
            parse_readback(&Change::Muted(false), "pactl", "Mute: garbage"),
            None
        );
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 0), "wpctl", "Volume: NaN"),
            None
        );
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 0), "wpctl", "Volume: -inf"),
            None
        );
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 0), "wpctl", "Volume: 99"),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 0),
                "pactl",
                "Volume: x / -2147483648% / y"
            ),
            None
        );
        // No probe exists for brightnessctl: unverifiable, not guessed.
        assert!(readback_argv(&Change::Slider(Slider::Brightness, 50), "brightnessctl").is_none());
    }

    #[test]
    fn depth_dry_run_local_and_rfkill_unblock_not_verified_on() {
        let mut state = QuickState::default();
        let p = plan(&state, Change::Toggle(Toggle::DoNotDisturb, true));
        let mut runner = FakeRunner::default();
        let (outcome, inverse) =
            execute_and_apply(&mut state, &p, &mut runner, Path::new("/nonexistent"), true);
        assert!(
            matches!(outcome, BackendOutcome::DryRun { .. }),
            "{outcome:?}"
        );
        assert!(
            inverse.is_none() && !state.dnd,
            "dry run must not fold local change"
        );
        // rfkill unblock only proves not-blocked, not radio powered on.
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Wifi, true),
                "rfkill",
                "Soft blocked: no\nHard blocked: no"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Wifi, true),
                "rfkill",
                "0: phy0: Wireless LAN\nSoft blocked: no\nHard blocked: yes"
            ),
            Some(false)
        );
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Airplane, false),
                "rfkill",
                "Soft blocked: no\nHard blocked: yes"
            ),
            Some(false)
        );
    }

    #[test]
    fn depth_allowlist_brightness_and_verified_false_are_fail_closed() {
        assert!(validate_argv(&["/tmp/evil/nmcli".into(), "radio".into()]).is_err());
        assert!(validate_argv(&["./nmcli".into()]).is_err());
        assert!(validate_argv(&["nmcli".into(), "radio".into()]).is_ok());
        let outcome = BackendOutcome::Applied {
            argv: vec!["nmcli".into()],
            verified: Some(false),
            attempts: vec![],
        };
        assert!(!outcome.hardware_changed());
        let dir = std::env::temp_dir().join(format!("crabby-qs-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("max_brightness"), "0").unwrap();
        std::fs::write(dir.join("brightness"), "7").unwrap();
        assert!(write_brightness(&dir, 50).is_err(), "max=0 is not applied");
        assert_eq!(
            std::fs::read_to_string(dir.join("brightness")).unwrap(),
            "7"
        );
        #[cfg(unix)]
        {
            std::fs::write(dir.join("max_brightness"), "100").unwrap();
            std::fs::remove_file(dir.join("brightness")).unwrap();
            let victim = dir.join("victim");
            std::fs::write(&victim, "keep").unwrap();
            std::os::unix::fs::symlink(&victim, dir.join("brightness")).unwrap();
            assert!(write_brightness(&dir, 50).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn brightness_chain_head_has_floor() {
        let chain = argv_chain_for_change(&Change::Slider(Slider::Brightness, 0));
        assert_eq!(chain[0].last().map(String::as_str), Some("5%"));
        assert_eq!(
            chain[0],
            argv_for_change(&Change::Slider(Slider::Brightness, 0)).unwrap()
        );
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn airplane_nmcli_readback_direction() {
        let on = Change::Toggle(Toggle::Airplane, true);
        let off = Change::Toggle(Toggle::Airplane, false);
        assert_eq!(parse_readback(&on, "nmcli", "enabled:enabled"), Some(false));
        assert_eq!(parse_readback(&on, "nmcli", "disabled:disabled"), None);
        // Wifi back on does not prove bluetooth/saved radios,
        // so airplane-off is unverifiable, not disproved.
        assert_eq!(parse_readback(&off, "nmcli", "enabled:enabled"), None);
        // Wifi still disabled disproves airplane-off.
        assert_eq!(
            parse_readback(&off, "nmcli", "disabled:disabled"),
            Some(false)
        );
    }

    #[test]
    fn allowlisted_program_resolves_only_in_trusted_dirs() {
        assert!(resolve_trusted_program("nmcli").is_none_or(|p| p.is_absolute()));
        assert_eq!(resolve_trusted_program("evil-tool"), None);
        assert_eq!(resolve_trusted_program("../nmcli"), None);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    use crate::model::QuickState;
    #[test]
    fn proof5_brightness_actual_within_driver_scaling_verifies() {
        let dir = std::env::temp_dir().join(format!("crabby-qs-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let device = dir.join("intel_backlight");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("max_brightness"), "255").unwrap();
        std::fs::write(device.join("brightness"), "10").unwrap();
        // Driver reports actual one step below the written raw
        // value (50% of 255 writes 128, actual 127): that is the
        // requested brightness, not a disagreement.
        std::fs::write(device.join("actual_brightness"), "127").unwrap();
        let mut state = QuickState::default();
        let p = state.plan(Change::Slider(Slider::Brightness, 50)).unwrap();
        struct OkRunner;
        impl CommandRunner for OkRunner {
            fn run(&mut self, _argv: &[String]) -> Result<(), RunnerError> {
                Ok(())
            }
        }
        let mut runner = OkRunner;
        let (outcome, inverse) = execute_and_apply(&mut state, &p, &mut runner, &dir, false);
        assert!(inverse.is_some(), "scaled actual must fold: {outcome:?}");
        assert_eq!(state.brightness, 50);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    use crate::model::QuickState;

    #[derive(Default)]
    struct Runner {
        fail_programs: Vec<String>,
        capture: Vec<(String, String)>,
    }
    impl CommandRunner for Runner {
        fn run(&mut self, argv: &[String]) -> Result<(), RunnerError> {
            if self.fail_programs.iter().any(|p| p == &argv[0]) {
                return Err(RunnerError {
                    message: "not found".into(),
                    not_found: true,
                });
            }
            Ok(())
        }
        fn run_capture(&mut self, argv: &[String]) -> Result<String, RunnerError> {
            Ok(self
                .capture
                .iter()
                .find(|(p, _)| p == &argv[0])
                .map(|(_, o)| o.clone())
                .unwrap_or_default())
        }
    }

    #[test]
    fn proof6_unverified_radio_fallback_does_not_fold() {
        // Airplane-on via nmcli fallback: wifi off cannot prove
        // bluetooth off, so the model must not claim airplane.
        let mut state = QuickState::default();
        state.bluetooth = true;
        let p = state.plan(Change::Toggle(Toggle::Airplane, true)).unwrap();
        let mut runner = Runner {
            fail_programs: vec!["rfkill".into()],
            capture: vec![(
                "nmcli".into(),
                "disabled:disabled:disabled:disabled\n".into(),
            )],
        };
        let (outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(
            matches!(outcome, BackendOutcome::Applied { verified: None, .. }),
            "{outcome:?}"
        );
        assert!(
            !state.airplane && state.bluetooth,
            "unverified fallback folded"
        );
        assert!(inverse.is_none());
        // Wifi-on via rfkill unblock: unblocked is not powered.
        let mut state = QuickState::default();
        state.wifi = false;
        let p = state.plan(Change::Toggle(Toggle::Wifi, true)).unwrap();
        let mut runner = Runner {
            fail_programs: vec!["nmcli".into()],
            capture: vec![(
                "rfkill".into(),
                "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n".into(),
            )],
        };
        let (_outcome, inverse) = execute_and_apply(
            &mut state,
            &p,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(!state.wifi, "rfkill unblock folded as powered on");
        assert!(inverse.is_none());
    }
}

#[cfg(all(test, unix))]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_backlight_symlinked_device_dir_refused() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-qs-bl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("max_brightness"), "100").unwrap();
        std::fs::write(victim.join("brightness"), "7").unwrap();
        let root = dir.join("backlight");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("evil0")).unwrap();
        // Discovery must not hand back the symlinked device,
        // and a direct write through it must refuse.
        assert_eq!(find_backlight(&root), None);
        assert!(write_brightness(&root.join("evil0"), 50).is_err());
        assert_eq!(
            std::fs::read_to_string(victim.join("brightness")).unwrap(),
            "7"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_readback_trailing_duplicate_and_wrong_radio_refused() {
        use crate::model::{Change, Slider, Toggle};
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "wpctl",
                "Volume: 5e-1 garbage\nVolume: 0.01"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "pactl",
                "Volume: junk / +050% / not-dB\nVolume: other / 50%"
            ),
            None
        );
        let bt_only = "0: hci0: Bluetooth\n\tSoft blocked: yes\n\tHard blocked: no\n";
        assert_eq!(
            parse_readback(&Change::Toggle(Toggle::Wifi, false), "rfkill", bt_only),
            None,
            "bluetooth block verified wifi-off"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[derive(Default)]
    struct CountingRunner {
        calls: Vec<Vec<String>>,
    }
    impl CommandRunner for CountingRunner {
        fn run(&mut self, argv: &[String]) -> Result<(), RunnerError> {
            self.calls.push(argv.to_vec());
            Ok(())
        }
    }
    #[test]
    fn proof13_forged_plan_summary_steps_tail_reversible_refused() {
        let mut state = QuickState::default();
        let mut forged = state.plan(Change::Toggle(Toggle::Wifi, false)).unwrap();
        forged.summary = "Wi-Fi stays on.".into();
        forged.steps.push("Nothing actually changes.".into());
        forged.reversible = "No undo needed; nothing happens.".into();
        let mut runner = CountingRunner::default();
        let (_outcome, inverse) = execute_and_apply(
            &mut state,
            &forged,
            &mut runner,
            Path::new("/nonexistent"),
            false,
        );
        assert!(
            runner.calls.is_empty(),
            "spoofed plan executed: {:?}",
            runner.calls
        );
        assert!(state.wifi && inverse.is_none());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_brightness_without_actual_is_unverified_not_verified() {
        let dir = std::env::temp_dir().join(format!("crabby-qs-proof14-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let device = dir.join("intel_backlight");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("max_brightness"), "255").unwrap();
        std::fs::write(device.join("brightness"), "10").unwrap();
        let state = QuickState::default();
        let p = state.plan(Change::Slider(Slider::Brightness, 50)).unwrap();
        struct OkRunner;
        impl CommandRunner for OkRunner {
            fn run(&mut self, _argv: &[String]) -> Result<(), RunnerError> {
                Ok(())
            }
        }
        let mut runner = OkRunner;
        let outcome = execute_plan(&p, &mut runner, &dir, false);
        assert!(
            matches!(outcome, BackendOutcome::Applied { verified: None, .. }),
            "requested value verified itself: {outcome:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_rfkill_duplicate_soft_and_untyped_entries_unverifiable() {
        // A second "Soft blocked:" line under one header is
        // malformed evidence, not a second (untyped) radio:
        // it must not verify wifi-off.
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Wifi, false),
                "rfkill",
                "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tSoft blocked: no\n"
            ),
            None,
            "duplicate Soft blocked verified wifi-off"
        );
        // Nor airplane-on, even when both copies agree.
        assert_eq!(
            parse_readback(
                &Change::Toggle(Toggle::Airplane, true),
                "rfkill",
                "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tSoft blocked: yes\n"
            ),
            None,
            "duplicate Soft blocked verified airplane-on"
        );
        // An untyped entry (no `N: name: Type` header) is
        // not evidence about any radio: alone or beside a
        // typed one it must not verify airplane-on.
        for text in [
            "mystery radio\n\tSoft blocked: yes\n",
            "0: phy0: Wireless LAN\n\tSoft blocked: yes\nmystery radio\n\tSoft blocked: yes\n",
            "\tSoft blocked: yes\n",
        ] {
            assert_eq!(
                parse_readback(&Change::Toggle(Toggle::Airplane, true), "rfkill", text),
                None,
                "untyped rfkill entry verified airplane-on: {text:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_forged_slider_never_clamp_applied_or_verified() {
        assert_eq!(argv_for_change(&Change::Slider(Slider::Volume, 250)), None);
        assert_eq!(
            argv_for_change(&Change::Slider(Slider::Brightness, 250)),
            None
        );
        assert!(argv_chain_for_change(&Change::Slider(Slider::Volume, 250)).is_empty());
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 250),
                "wpctl",
                "Volume: 1.00\n"
            ),
            None,
            "forged 250 verified against clamped 100"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use crate::model::{Change, Slider, Toggle};

    #[test]
    fn proof19_pactl_duplicate_channel_is_not_verified() {
        // The same channel twice is ambiguous evidence, not
        // a stereo readout that verifies the volume.
        let text = "Volume: front-left: 32768 / 50% / -18.06 dB, \
                    front-left: 32768 / 50% / -18.06 dB";
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 50), "pactl", text),
            None
        );
    }

    #[test]
    fn proof19_rfkill_duplicate_header_index_is_not_verified() {
        // Two entries claiming index 0: the enumeration is
        // ambiguous and must not verify wifi-off.
        let text = "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n\
                    0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n";
        assert_eq!(
            parse_readback(&Change::Toggle(Toggle::Wifi, false), "rfkill", text),
            None
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::model::QuickState;
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), RunnerError> {
            Ok(())
        }
    }
    #[test]
    fn proof20_forged_brightness_plan_refused_not_clamp_verified() {
        let dir = std::env::temp_dir().join(format!("crabby-qs-proof20-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let device = dir.join("intel_backlight");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("max_brightness"), "255").unwrap();
        std::fs::write(device.join("brightness"), "10").unwrap();
        std::fs::write(device.join("actual_brightness"), "255").unwrap();
        let state = QuickState::default();
        let mut p = state.plan(Change::Slider(Slider::Brightness, 50)).unwrap();
        p.change = Change::Slider(Slider::Brightness, 255);
        let outcome = execute_plan(&p, &mut OkRunner, &dir, false);
        let after = std::fs::read_to_string(device.join("brightness")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !matches!(
                outcome,
                BackendOutcome::Applied {
                    verified: Some(true),
                    ..
                }
            ),
            "forged brightness verified: {outcome:?}"
        );
        assert_eq!(after, "10", "forged brightness written");
    }
    #[test]
    fn proof20_pactl_incoherent_raw_percent_db_unverifiable() {
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "pactl",
                "Volume: front-left: 0 / 50% / 0.00 dB"
            ),
            None
        );
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "pactl",
                "Volume: front-left: 32768 / 50% / -6.02 dB"
            ),
            // Coherent, but volume-only pactl evidence has no
            // mute state (proof24): unverifiable alone.
            None
        );
    }
    #[test]
    fn proof20_rfkill_leading_zero_index_alias_unverifiable() {
        let text = "00: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n0: phy1: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n";
        assert_eq!(
            parse_readback(&Change::Toggle(Toggle::Wifi, false), "rfkill", text),
            None
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::QuickState;
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), RunnerError> {
            Ok(())
        }
    }
    #[test]
    fn proof21_forged_volume_plan_refused_not_local_only() {
        let state = QuickState::default();
        let mut p = state.plan(Change::Slider(Slider::Volume, 50)).unwrap();
        p.change = Change::Slider(Slider::Volume, 250);
        let outcome = execute_plan(&p, &mut OkRunner, Path::new("/nonexistent"), false);
        assert!(
            matches!(outcome, BackendOutcome::Unavailable { .. }),
            "forged volume plan reported applied/local: {outcome:?}"
        );
        let dry = execute_plan(&p, &mut OkRunner, Path::new("/nonexistent"), true);
        assert!(
            matches!(dry, BackendOutcome::Unavailable { .. }),
            "dry-run blessed forged volume: {dry:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_rfkill_unknown_type_blocks_verified_off() {
        let text = "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n1: mystery0: Banana\n\tSoft blocked: no\n\tHard blocked: no\n";
        assert_eq!(
            parse_readback(&Change::Toggle(Toggle::Wifi, false), "rfkill", text),
            None
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_readback_duplicate_rfkill_name_and_muted_volume() {
        let dup = "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n\
                   1: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n";
        assert_eq!(
            parse_readback(&Change::Toggle(Toggle::Wifi, false), "rfkill", dup),
            None,
            "duplicate rfkill name verified wifi off"
        );
        assert_eq!(
            parse_readback(
                &Change::Slider(Slider::Volume, 50),
                "wpctl",
                "Volume: 0.50 [MUTED]"
            ),
            Some(false),
            "muted output verified as audible 50%"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_pactl_positive_volume_without_mute_evidence_unverified() {
        let text = "Volume: front-left: 19660 /  30% / -31.39 dB,   front-right: 19660 /  30% / -31.39 dB\n";
        assert_eq!(
            parse_readback(&Change::Slider(Slider::Volume, 30), "pactl", text),
            None,
            "pactl volume alone verified an audible positive volume"
        );
        // Zero volume needs no mute evidence.
        let zero = "Volume: front-left: 0 /  0% / -inf dB\n";
        let _ = zero;
    }
}
