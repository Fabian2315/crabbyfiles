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

fn canonical_number(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

/// A real X display name: `[host]:display[.screen]` with
/// canonical numbers. Padded, format-spoofed or free-text
/// values are not a session and are never handed back as one.
fn valid_x_display(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let Some((host, rest)) = s.split_once(':') else {
        return false;
    };
    if rest.contains(':')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || host.contains("..")
    {
        return false;
    }
    match rest.split_once('.') {
        Some((display, screen)) => {
            !screen.contains('.') && canonical_number(display) && canonical_number(screen)
        }
        None => canonical_number(rest),
    }
}

/// A real Wayland display: a plain socket name (`wayland-1`,
/// resolved under XDG_RUNTIME_DIR) or an absolute socket path.
/// Relative paths, padding and format chars name no socket
/// this probe may claim.
fn valid_wayland_display(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    if let Some(path) = s.strip_prefix('/') {
        return !path.is_empty()
            && !s.ends_with('/')
            && s.bytes().all(|b| b.is_ascii_graphic())
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
    }
    s != "."
        && s != ".."
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// `XDG_CURRENT_DESKTOP` is a colon-separated list of desktop
/// names; anything padded, empty-component or format-spoofed
/// is dropped rather than printed in the status summary.
fn valid_desktop(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.split(':').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

/// Classify from environment pairs (pure, testable). A kind
/// is claimed only when its display socket is actually
/// named and well-formed: `XDG_SESSION_TYPE` alone (or a
/// padded/malformed display value) must not fabricate a
/// control channel. Both valid means Wayland with XWayland.
pub fn classify(
    env: &dyn Fn(&str) -> Option<String>,
) -> (SessionKind, Option<String>, Option<String>) {
    let display = env("DISPLAY").filter(|s| valid_x_display(s));
    let wayland = env("WAYLAND_DISPLAY").filter(|s| valid_wayland_display(s));
    let kind = if wayland.is_some() {
        SessionKind::Wayland
    } else if display.is_some() {
        SessionKind::X11
    } else {
        SessionKind::None
    };
    (kind, display, wayland)
}

pub fn parse_mode(s: &str) -> Option<(u32, u32)> {
    // DRM modes are canonical "WxH" lines: no sign, leading
    // zeros, spaces, zero or implausible dimensions.
    let first = s.lines().next()?;
    let (w, h) = first.split_once('x')?;
    let dim = |v: &str| -> Option<u32> {
        if v.is_empty()
            || v.len() > 5
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        let n: u32 = v.parse().ok()?;
        (1..=16_384).contains(&n).then_some(n)
    };
    Some((dim(w)?, dim(h)?))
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
    // /proc/<pid>/comm is the name plus exactly one newline.
    // A padded or format-spoofed spelling is a different
    // process name, not this compositor.
    let name = comm.strip_suffix('\n').unwrap_or(comm);
    COMPOSITORS.iter().find(|c| **c == name).copied()
}

/// DRM connector directory: `card<N>-<connector>` with a
/// canonical card number (render nodes carry no outputs).
fn valid_connector_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("card") else {
        return false;
    };
    let Some((card, connector)) = rest.split_once('-') else {
        return false;
    };
    canonical_number(card)
        && !connector.is_empty()
        && connector
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !connector.starts_with('-')
        && !connector.ends_with('-')
}

/// The kernel writes exactly `connected\n` / `disconnected\n`.
fn drm_connected(status: &str) -> bool {
    matches!(status, "connected" | "connected\n")
}

/// A /proc pid directory name: canonical decimal, >= 1.
fn canonical_proc_pid(name: &str) -> bool {
    canonical_number(name) && name != "0"
}

fn read_drm(root: &Path) -> Vec<DrmOutput> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // card0-HDMI-A-1 style entries carry status/modes.
        if !valid_connector_name(&name) {
            continue;
        }
        let dir = entry.path();
        let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
        let modes = std::fs::read_to_string(dir.join("modes")).unwrap_or_default();
        out.push(DrmOutput {
            connector: name,
            connected: drm_connected(&status),
            mode: parse_mode(&modes),
        });
    }
    out.sort_by(|a, b| a.connector.cmp(&b.connector));
    out.dedup_by(|a, b| a.connector == b.connector);
    out
}

fn scan_compositor(proc_root: &Path) -> Option<String> {
    let entries = std::fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !canonical_proc_pid(&name) {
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
            .filter(|s| valid_desktop(s)),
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
    #[test]
    fn proof62_mode_canonical_plausible_only() {
        for bad in [
            "0x1080",
            "1920x0",
            "+1920x1080",
            "01920x1080",
            "1920x01080",
            "99999x99999",
            "1920x1080junk",
            " 1920x1080",
            "1920 x1080",
        ] {
            assert_eq!(parse_mode(bad), None, "{bad}");
        }
        assert_eq!(parse_mode("1920x1080\n"), Some((1920, 1080)));
    }

    #[test]
    fn proof123_session_env_no_false_ready() {
        // Padded / format-spoofed / malformed display names are
        // not a graphical session, and are not handed back.
        for bad in [
            " :0",
            ":0 ",
            ": 0",
            ":",
            ":01",
            ":0.01",
            "host name:0",
            "\u{202e}:0",
            ":0\n",
            "x".repeat(300).as_str(),
        ] {
            let (kind, display, _) = classify(&env(&[("DISPLAY", bad)]));
            assert_eq!((kind, display), (SessionKind::None, None), "{bad:?}");
        }
        for bad in [
            " wayland-1",
            "wayland-1 ",
            "wayland 1",
            "../wayland-1",
            "a/b",
            ".",
            "..",
            "\u{feff}wayland-1",
            "/run/user/1000/",
        ] {
            let (kind, _, wayland) = classify(&env(&[("WAYLAND_DISPLAY", bad)]));
            assert_eq!((kind, wayland), (SessionKind::None, None), "{bad:?}");
        }
        // Session type alone, with no display socket named,
        // must not claim a control channel exists.
        assert_eq!(
            classify(&env(&[("XDG_SESSION_TYPE", "wayland")])).0,
            SessionKind::None
        );
        assert_eq!(
            classify(&env(&[("XDG_SESSION_TYPE", "x11")])).0,
            SessionKind::None
        );
        // Valid spellings still classify (pins).
        assert_eq!(
            classify(&env(&[("DISPLAY", "host.example:10.0")])).0,
            SessionKind::X11
        );
        assert_eq!(
            classify(&env(&[("WAYLAND_DISPLAY", "/run/user/1000/wayland-1")])).0,
            SessionKind::Wayland
        );
    }
    #[test]
    fn proof123_compositor_drm_desktop_canonical() {
        assert_eq!(known_compositor("sway"), Some("sway"));
        for bad in [" sway", "sway ", "sway\n\n", "sway\r\n", "sway\u{200b}\n"] {
            assert_eq!(known_compositor(bad), None, "{bad:?}");
        }
        assert!(valid_desktop("ubuntu:GNOME"));
        for bad in [
            " GNOME",
            "GNOME ",
            "GNOME:",
            ":GNOME",
            "GNOME::KDE",
            "GNO ME",
            "GNOME\u{202e}",
            "",
        ] {
            assert!(!valid_desktop(bad), "{bad:?}");
        }
        assert!(valid_connector_name("card0-HDMI-A-1"));
        for bad in [
            "card-HDMI-A-1",
            "card01-HDMI-A-1",
            "card0-",
            "card0-HDMI A",
            "renderD128",
            "card0\u{200b}-HDMI-A-1",
        ] {
            assert!(!valid_connector_name(bad), "{bad:?}");
        }
        assert!(drm_connected("connected\n"));
        for bad in [
            " connected\n",
            "connected \n",
            "connected\n\n",
            "Connected\n",
        ] {
            assert!(!drm_connected(bad), "{bad:?}");
        }
        assert!(canonical_proc_pid("1"));
        for bad in ["", "0", "001", "+1", " 1", "1 "] {
            assert!(!canonical_proc_pid(bad), "{bad:?}");
        }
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
