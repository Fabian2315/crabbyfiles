//! Real host readout, honestly labelled.
//!
//! What is actually read from the machine (Linux): session
//! environment (`DISPLAY`, `WAYLAND_DISPLAY`, `XDG_SESSION_TYPE`,
//! `XDG_CURRENT_DESKTOP`), connected DRM outputs from
//! `/sys/class/drm` (status + first mode), and a scan of
//! `/proc/*/comm` for known compositor/window-manager processes.
//!
//! The control channels wired on top of that readout:
//!
//! * X11: EWMH on the root window — `ewmh` lists real
//!   windows read-only, `ewmh_control` sends gated
//!   focus/move/restate/desktop/close requests (a request to
//!   the WM, never a kill) via `--control`.
//! * Wayland: `wayland_toplevels` enumerates and (gated)
//!   controls toplevels via
//!   `wlr-foreign-toplevel-management-unstable-v1` (wlroots:
//!   sway, Hyprland, labwc) and lists/activates workspaces
//!   via `ext-workspace-v1`, via `--wayland-list-windows`,
//!   `--wayland-control`, `--wayland-list-workspaces` and
//!   `--wayland-activate-workspace`; the GUI lists real
//!   toplevels when the global is offered. GNOME/Mutter
//!   exposes neither global to arbitrary clients (it needs a
//!   shell extension), so those readouts honestly error
//!   there; KWin offers ext-workspace but not the zwlr
//!   toplevel manager.
//! * Windows/macOS: Win32 `EnumWindows`/`SetWindowPos` and
//!   the macOS Accessibility API remain unwired paths.
//!
//! Where no real channel answers, the window model is
//! exactly that: a model, and the UI says so.

use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    X11,
    Wayland,
    /// Neither DISPLAY nor WAYLAND_DISPLAY: headless / TTY / VM.
    None,
    /// Non-Linux host; session detection is not implemented.
    OtherOs,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            SessionKind::X11 => "X11",
            SessionKind::Wayland => "Wayland",
            SessionKind::None => "No graphical session detected",
            SessionKind::OtherOs => "Non-Linux host (not probed)",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DrmOutput {
    pub connector: String,
    pub connected: bool,
    pub mode: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionProbe {
    pub kind: SessionKind,
    pub display: Option<String>,
    pub wayland_display: Option<String>,
    pub desktop: Option<String>,
    pub compositor: Option<String>,
    pub drm_outputs: Vec<DrmOutput>,
}

impl SessionProbe {
    /// One-line honest summary for the status bar / sidebar.
    pub fn summary(&self) -> String {
        let mut parts = vec![self.kind.label().to_string()];
        // Desktop/compositor are environment-controlled
        // text (proof22): sanitise/cap like every other
        // summary surface, never interpolate raw.
        if let Some(d) = &self.desktop {
            let d = crate::shell::sanitize_display_text(d, 64);
            if !d.is_empty() {
                parts.push(d);
            }
        }
        if let Some(c) = &self.compositor {
            let c = crate::shell::sanitize_display_text(c, 64);
            if !c.is_empty() {
                parts.push(format!("compositor: {c}"));
            }
        }
        let connected = self.drm_outputs.iter().filter(|o| o.connected).count();
        if !self.drm_outputs.is_empty() {
            parts.push(format!("{connected} DRM output(s) connected"));
        }
        parts.join(" · ")
    }

    /// The control channel that applies on this host and
    /// its current status. X11/EWMH and Wayland
    /// foreign-toplevel/ext-workspace listing and gated
    /// control are wired (CLI; the GUI lists real Wayland
    /// toplevels when offered but does not drive control).
    pub fn control_path(&self) -> &'static str {
        match self.kind {
            SessionKind::X11 => {
                "Real windows via X11/EWMH: --list-windows lists them, gated --control (dry-run default) focuses/moves/restates/closes. Canvas is a model of them."
            }
            SessionKind::Wayland => {
                "Real toplevels via zwlr-foreign-toplevel (--wayland-list-windows, gated --wayland-control) and workspaces via ext-workspace when the compositor offers them; GUI lists them, labelled. GNOME/Mutter offers neither global."
            }
            SessionKind::None => {
                "Model only. No graphical session on this host; nothing to control."
            }
            SessionKind::OtherOs => {
                "Model only. Control path: Win32 EnumWindows/SetWindowPos or macOS Accessibility — not wired yet."
            }
        }
    }
}

/// Classify from environment pairs (pure, testable).
pub fn classify(
    env: &dyn Fn(&str) -> Option<String>,
) -> (SessionKind, Option<String>, Option<String>) {
    // Whitespace/control/spoof-only display names are not
    // evidence of a session (proof22).
    let valid_display = |s: String| -> Option<String> {
        let t = s.trim();
        (!t.is_empty() && crate::shell::sanitize_display_text(t, 128) == t).then(|| t.to_string())
    };
    let display = env("DISPLAY").and_then(valid_display);
    let wayland = env("WAYLAND_DISPLAY").and_then(valid_display);
    let session = env("XDG_SESSION_TYPE").unwrap_or_default();
    let kind = if session.eq_ignore_ascii_case("wayland") || wayland.is_some() {
        SessionKind::Wayland
    } else if session.eq_ignore_ascii_case("x11") || display.is_some() {
        SessionKind::X11
    } else {
        SessionKind::None
    };
    (kind, display, wayland)
}

pub fn parse_mode(s: &str) -> Option<(u32, u32)> {
    // Canonical DRM mode spelling, plausible extents only.
    let first = s.lines().next()?.trim();
    let (w, h) = first.split_once('x')?;
    let canonical = |v: &str| -> Option<u32> {
        if v.is_empty()
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok().filter(|n| (1..=16_384).contains(n))
    };
    Some((canonical(w)?, canonical(h)?))
}

const COMPOSITORS: &[&str] = &[
    "sway",
    "Hyprland",
    "labwc",
    "wayfire",
    "river",
    "kwin_wayland",
    "kwin_x11",
    "mutter",
    "gnome-shell",
    "openbox",
    "i3",
    "bspwm",
    "awesome",
    "dwm",
    "xfwm4",
    "marco",
    "cinnamon",
    "weston",
    "crabby-shell",
];

pub fn known_compositor(comm: &str) -> Option<&'static str> {
    COMPOSITORS.iter().find(|c| **c == comm.trim()).copied()
}

fn read_drm(root: &Path) -> Vec<DrmOutput> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // card0-HDMI-A-1 style entries carry status/modes.
        if !name.starts_with("card") || !name.contains('-') {
            continue;
        }
        let dir = entry.path();
        let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
        let modes = std::fs::read_to_string(dir.join("modes")).unwrap_or_default();
        out.push(DrmOutput {
            connector: name,
            connected: status.trim() == "connected",
            mode: parse_mode(&modes),
        });
    }
    out.sort_by(|a, b| a.connector.cmp(&b.connector));
    out
}

fn scan_compositor(proc_root: &Path) -> Option<String> {
    let entries = std::fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            if let Some(c) = known_compositor(&comm) {
                return Some(c.to_string());
            }
        }
    }
    None
}

/// Probe the real host. Read-only; safe anywhere.
pub fn probe_host() -> SessionProbe {
    if !cfg!(target_os = "linux") {
        return SessionProbe {
            kind: SessionKind::OtherOs,
            display: None,
            wayland_display: None,
            desktop: None,
            compositor: None,
            drm_outputs: Vec::new(),
        };
    }
    let (kind, display, wayland_display) = classify(&|k| std::env::var(k).ok());
    SessionProbe {
        kind,
        display,
        wayland_display,
        desktop: std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|s| !s.is_empty()),
        compositor: scan_compositor(Path::new("/proc")),
        drm_outputs: read_drm(Path::new("/sys/class/drm")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn classify_sessions() {
        assert_eq!(classify(&env(&[("DISPLAY", ":0")])).0, SessionKind::X11);
        assert_eq!(
            classify(&env(&[("WAYLAND_DISPLAY", "wayland-1"), ("DISPLAY", ":0")])).0,
            SessionKind::Wayland,
            "XWayland DISPLAY must not mask a Wayland session"
        );
        assert_eq!(
            classify(&env(&[("XDG_SESSION_TYPE", "tty")])).0,
            SessionKind::None
        );
        assert_eq!(classify(&env(&[])).0, SessionKind::None);
    }

    #[test]
    fn parse_modes_and_compositors() {
        assert_eq!(parse_mode("1920x1080\n1280x720\n"), Some((1920, 1080)));
        assert_eq!(parse_mode(""), None);
        assert_eq!(parse_mode("garbage"), None);
        assert_eq!(known_compositor("sway\n"), Some("sway"));
        assert_eq!(known_compositor("bash"), None);
    }

    #[test]
    fn control_path_names_wired_channels() {
        let probe = |kind| SessionProbe {
            kind,
            display: None,
            wayland_display: None,
            desktop: None,
            compositor: None,
            drm_outputs: Vec::new(),
        };
        assert!(probe(SessionKind::X11).control_path().contains("--control"));
        let wayland = probe(SessionKind::Wayland).control_path();
        assert!(wayland.contains("--wayland-list-windows"));
        assert!(wayland.contains("--wayland-control"));
        assert!(wayland.contains("ext-workspace"));
        assert!(wayland.contains("GNOME/Mutter offers neither"));
    }

    #[test]
    fn probe_host_is_honest_and_never_panics() {
        let probe = probe_host();
        // Every path names its real channel or admits the
        // model; none claims the wired X11/Wayland paths
        // are still unwired.
        assert!(!probe.control_path().is_empty());
        assert!(
            probe.control_path().contains("EWMH")
                || probe.control_path().contains("zwlr-foreign-toplevel")
                || probe.control_path().contains("nothing to control")
                || probe.control_path().contains("not wired yet")
        );
        assert!(!probe.summary().is_empty());
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_mode_canonical() {
        assert_eq!(parse_mode("1920x1080\n1280x720\n"), Some((1920, 1080)));
        assert_eq!(parse_mode("+1920x1080"), None);
        assert_eq!(parse_mode("01920x1080"), None);
        assert_eq!(parse_mode("1920x01080"), None);
        assert_eq!(parse_mode("0x1080"), None);
        assert_eq!(parse_mode("1920x0"), None);
        assert_eq!(parse_mode("99999x99999"), None);
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_summary_sanitises_and_classify_refuses_blank_display() {
        let probe = SessionProbe {
            kind: SessionKind::Wayland,
            display: None,
            wayland_display: None,
            desktop: Some(format!("GNOME\u{202e}{}", "x".repeat(10_000))),
            compositor: Some("sway\u{1b}[31m".into()),
            drm_outputs: vec![],
        };
        let s = probe.summary();
        assert!(
            !s.contains('\u{202e}') && !s.contains('\u{1b}'),
            "raw spoof in {s:?}"
        );
        assert!(
            s.chars().count() < 300,
            "unbounded summary {}",
            s.chars().count()
        );
        let (kind, display, wayland) = classify(&|k| match k {
            "DISPLAY" => Some(" \u{202e}".into()),
            "WAYLAND_DISPLAY" => Some(" ".into()),
            _ => None,
        });
        assert_eq!(kind, SessionKind::None);
        assert_eq!(display, None);
        assert_eq!(wayland, None);
    }
}
