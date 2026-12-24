//! Alt-Tab switcher presentation controller (shell side).
//!
//! The window/MRU/workspace model lives in `crabby-wm` and the
//! shell adapter in [`crate::workspaces`]; this module is the
//! layer between that model and the pixels: given an owned
//! snapshot of windows plus the MRU order, it owns one switcher
//! session end to end.
//!
//! What it adds over the raw `AltTabSession`:
//! - **Scopes**: all windows, current-workspace only, or one
//!   app's windows (the Alt+` same-app cycle), switchable
//!   mid-session without losing the selection when possible.
//! - **Type-to-filter**: typing narrows by title/app substring
//!   (case-insensitive), Backspace widens, Esc clears the
//!   filter before it cancels the session (two-stage Esc).
//! - **Grouping**: tiles can group by app (one tile per app
//!   with a window count, expanding to that app's windows) or
//!   stay flat MRU, matching Windows vs GNOME habits.
//! - **Keyboard model**: Tab/Shift+Tab cycle, arrows move in
//!   the laid-out grid, Home/End/PageUp/PageDown jump, Enter
//!   commits, Delete/W closes the selected window (intent),
//!   M minimizes (intent), digits 1-9 jump directly.
//! - **Quick-switch**: a tap shorter than the hold threshold
//!   commits the previous window immediately without ever
//!   showing the strip (the classic Alt-Tab tap); a longer
//!   hold shows the strip and release commits.
//! - **Layout geometry**: pure tile-grid math (columns from
//!   viewport width, wrapped rows, centered strip rect) so
//!   the renderer and hit-testing share one source, in any
//!   theme; Light/Dark/Glass only change paint, not geometry.
//! - **Intents, not actions**: commit/close/minimize are
//!   returned as [`SwitcherIntent`] values for the shell to
//!   execute through the WM model; nothing here moves real
//!   windows, and labels say so where the UI surfaces them.
//!
//! Honest limits: thumbnails are descriptors (app + title +
//! state), not captured pixels; live window previews need the
//! compositor channel ([`probe_thumbnail_channel`] is the
//! honest gate, [`AltTabPrefs`] carries the user's
//! multitasking preferences into the session). No telemetry;
//! filter text never leaves the session.

use crate::workspaces::WindowEntry;

pub const MAX_WINDOWS: usize = 256;
pub const MAX_FILTER_CHARS: usize = 64;
/// Hold Alt shorter than this and release = quick-switch tap.
pub const QUICK_SWITCH_MS: u64 = 180;
/// Compact tile size: thumbnails off, and the floor the
/// thumbnail geometry scales from. With thumbnails on, the
/// user's `thumbnail_width_px` drives the real tile size
/// (see [`TileGeometry`]); these constants alone no longer
/// decide the strip.
pub const TILE_W: f32 = 176.0;
pub const TILE_H: f32 = 124.0;
/// Inset between a tile's edge and its preview plate.
pub const PLATE_INSET: f32 = 8.0;
/// Plate height when thumbnails are off (icon + app only).
pub const COMPACT_PLATE_H: f32 = 44.0;
pub const TILE_GAP: f32 = 10.0;
pub const STRIP_PAD: f32 = 14.0;
/// Header band (title + scope/grouping chips) above the tiles.
pub const STRIP_HEADER_H: f32 = 46.0;
/// Footer band (status line + hints) below the tiles.
pub const STRIP_FOOTER_H: f32 = 50.0;
/// Most tile rows the strip ever shows at once; longer lists
/// window around the selection (see `visible_window`) instead
/// of growing off-screen.
pub const MAX_STRIP_ROWS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitcherScope {
    All,
    CurrentWorkspace,
    /// Only windows of this app id (Alt+` behaviour).
    App,
}

impl SwitcherScope {
    pub fn id(self) -> &'static str {
        match self {
            SwitcherScope::All => "all",
            SwitcherScope::CurrentWorkspace => "workspace",
            SwitcherScope::App => "app",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "all" => Some(SwitcherScope::All),
            "workspace" => Some(SwitcherScope::CurrentWorkspace),
            "app" => Some(SwitcherScope::App),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SwitcherScope::All => "All windows",
            SwitcherScope::CurrentWorkspace => "This workspace",
            SwitcherScope::App => "This app",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitcherGrouping {
    Flat,
    ByApp,
}

impl SwitcherGrouping {
    pub fn id(self) -> &'static str {
        match self {
            SwitcherGrouping::Flat => "flat",
            SwitcherGrouping::ByApp => "by-app",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "flat" => Some(SwitcherGrouping::Flat),
            "by-app" => Some(SwitcherGrouping::ByApp),
            _ => None,
        }
    }
}

/// Tile order, mirroring the multitasking `alt_tab.order`
/// preference. `Creation` is snapshot order (the workspace
/// model appends new windows last, so oldest first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitcherOrder {
    Mru,
    Alphabetical,
    Creation,
}

impl SwitcherOrder {
    pub fn id(self) -> &'static str {
        match self {
            SwitcherOrder::Mru => "mru",
            SwitcherOrder::Alphabetical => "alphabetical",
            SwitcherOrder::Creation => "creation",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "mru" => Some(SwitcherOrder::Mru),
            "alphabetical" => Some(SwitcherOrder::Alphabetical),
            "creation" => Some(SwitcherOrder::Creation),
            _ => None,
        }
    }
}

/// Persistable switcher preferences (scope/grouping survive
/// restarts; the session itself never does). The multitasking
/// fields (`order`, `wrap_around`, `show_thumbnails`,
/// `thumbnail_width_px`) are overlaid from Settings at
/// session start via [`AltTabPrefs::apply_to`]; they also
/// round-trip in the prefs file so a strip opened before
/// Settings loads still honours the last known values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitcherPrefs {
    pub scope: SwitcherScope,
    pub grouping: SwitcherGrouping,
    pub include_minimized: bool,
    pub quick_switch_ms: u64,
    pub order: SwitcherOrder,
    pub wrap_around: bool,
    pub show_thumbnails: bool,
    pub thumbnail_width_px: u32,
}

impl Default for SwitcherPrefs {
    fn default() -> Self {
        Self {
            scope: SwitcherScope::All,
            grouping: SwitcherGrouping::Flat,
            include_minimized: true,
            quick_switch_ms: QUICK_SWITCH_MS,
            order: SwitcherOrder::Mru,
            wrap_around: true,
            show_thumbnails: true,
            thumbnail_width_px: 220,
        }
    }
}

impl SwitcherPrefs {
    /// `key=value` lines; unknown keys ignored, bad values
    /// fall back to defaults field by field (never all-or-
    /// nothing, so one corrupt line cannot reset everything).
    pub fn to_text(&self) -> String {
        format!(
            "scope={}\ngrouping={}\ninclude_minimized={}\nquick_switch_ms={}\norder={}\nwrap_around={}\nshow_thumbnails={}\nthumbnail_width_px={}\n",
            self.scope.id(),
            self.grouping.id(),
            self.include_minimized,
            // Canonical export (proof25): forged values
            // clamp to the parser's ranges.
            self.quick_switch_ms.min(2_000),
            self.order.id(),
            self.wrap_around,
            self.show_thumbnails,
            self.thumbnail_width_px.clamp(96, 480)
        )
    }
    pub fn from_text(text: &str) -> Self {
        // First valid value per key wins (proof25): an
        // appended duplicate must not flip a preference, a
        // malformed first line must not block a valid one,
        // and numbers are canonical decimal only.
        fn canonical(v: &str) -> bool {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && (v.len() == 1 || !v.starts_with('0'))
        }
        let mut p = SwitcherPrefs::default();
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines().take(64) {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            if seen.contains(&k) {
                continue;
            }
            let applied = match (k, v) {
                ("scope", v) => SwitcherScope::from_id(v).map(|s| p.scope = s).is_some(),
                ("grouping", v) => SwitcherGrouping::from_id(v)
                    .map(|g| p.grouping = g)
                    .is_some(),
                ("include_minimized", "true") => {
                    p.include_minimized = true;
                    true
                }
                ("include_minimized", "false") => {
                    p.include_minimized = false;
                    true
                }
                ("quick_switch_ms", v) if canonical(v) => match v.parse::<u64>() {
                    Ok(ms) => {
                        p.quick_switch_ms = ms.min(2_000);
                        true
                    }
                    Err(_) => false,
                },
                ("order", v) => SwitcherOrder::from_id(v).map(|o| p.order = o).is_some(),
                ("wrap_around", "true") => {
                    p.wrap_around = true;
                    true
                }
                ("wrap_around", "false") => {
                    p.wrap_around = false;
                    true
                }
                ("show_thumbnails", "true") => {
                    p.show_thumbnails = true;
                    true
                }
                ("show_thumbnails", "false") => {
                    p.show_thumbnails = false;
                    true
                }
                ("thumbnail_width_px", v) if canonical(v) => match v.parse::<u32>() {
                    Ok(px) => {
                        p.thumbnail_width_px = px.clamp(96, 480);
                        true
                    }
                    Err(_) => false,
                },
                _ => false,
            };
            if applied {
                seen.push(k);
            }
        }
        p
    }
}

/// Where switcher prefs persist beside the other shell state.
pub fn prefs_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("switcher-prefs.txt")
}

impl SwitcherPrefs {
    pub fn load_from(path: &std::path::Path) -> Self {
        SwitcherPrefs::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
    /// Atomic-ish save (temp + rename) so a crash mid-write
    /// keeps the previous prefs.
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        crate::atomic_write_private(path, self.to_text().as_bytes())
    }
}

/// Whether a tile may show a live window preview. Live
/// thumbnails need a compositor window-capture channel; the
/// shell does not have one today (the portal screenshot path
/// is full-screen and consent-gated, not per-window live), so
/// the gate stays closed and tiles render honest descriptors
/// (app, title, state) instead of fake previews. The gate is
/// a value, not a comment, so the renderer and tests share
/// the decision and it flips in exactly one place when a
/// compositor channel lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailAvailability {
    Live,
    DescriptorOnly { reason: &'static str },
}

impl ThumbnailAvailability {
    pub fn is_live(self) -> bool {
        matches!(self, ThumbnailAvailability::Live)
    }
    pub fn label(self) -> &'static str {
        match self {
            ThumbnailAvailability::Live => "Live preview",
            ThumbnailAvailability::DescriptorOnly { reason } => reason,
        }
    }
}

/// Decide thumbnail availability. `compositor_channel` is
/// true only when a real per-window capture channel is
/// connected; `show_thumbnails` is the user's multitasking
/// preference. Either one off means descriptor tiles, with
/// the reason labelled in the strip footer.
pub fn thumbnail_availability(
    compositor_channel: bool,
    show_thumbnails: bool,
) -> ThumbnailAvailability {
    if !show_thumbnails {
        ThumbnailAvailability::DescriptorOnly {
            reason: "Thumbnails off in Settings; showing window details",
        }
    } else if !compositor_channel {
        ThumbnailAvailability::DescriptorOnly {
            reason: "Live previews need a compositor capture channel; showing window details",
        }
    } else {
        ThumbnailAvailability::Live
    }
}

/// Whether a real per-window live-preview channel is
/// connected, and if not, why not in words the strip footer
/// can show verbatim. This is a probed value, never a
/// hardcoded `false` at the render site: the shell passes
/// the display facts it actually has and the gate answers
/// honestly for each.
///
/// Today no backend qualifies: the Wayland portal screenshot
/// path is full-screen / interactive-picker and
/// consent-gated (not per-window live), the X11 grab path
/// captures by XID while switcher tiles are workspace-model
/// windows with no XID mapping, and the Crabby WM model
/// carries no pixel buffers. When one of those grows a real
/// per-window channel, it flips here and nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailChannel {
    Connected { via: &'static str },
    Unavailable { reason: &'static str },
}

impl ThumbnailChannel {
    pub fn is_connected(self) -> bool {
        matches!(self, ThumbnailChannel::Connected { .. })
    }
    pub fn reason(self) -> &'static str {
        match self {
            ThumbnailChannel::Connected { via } => via,
            ThumbnailChannel::Unavailable { reason } => reason,
        }
    }
}

/// Display facts the shell can honestly report. Pure input
/// so the gate is unit-testable without a display server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThumbnailProbe {
    pub wayland_display: bool,
    pub x11_display: bool,
    /// A Crabby compositor/WM pixel channel is attached
    /// AND completed its handshake. Nothing sets this
    /// today; it exists so the flip is a wiring change,
    /// not a redesign. A socket file merely existing is
    /// `compositor_socket_present`, never this.
    pub crabby_compositor: bool,
    /// `CRABBY_COMPOSITOR_SOCKET` names a path that exists.
    /// Presence alone proves nothing about the peer, so it
    /// only sharpens the unavailable reason.
    pub compositor_socket_present: bool,
    /// Switcher window ids map to X11 XIDs the grab path
    /// can capture. False today (workspace-model ids).
    pub x11_window_mapping: bool,
}

pub fn probe_thumbnail_channel(probe: ThumbnailProbe) -> ThumbnailChannel {
    if probe.crabby_compositor {
        ThumbnailChannel::Connected {
            via: "Crabby compositor",
        }
    } else if probe.x11_display && probe.x11_window_mapping {
        ThumbnailChannel::Connected {
            via: "X11 window capture",
        }
    } else if probe.compositor_socket_present {
        ThumbnailChannel::Unavailable {
            reason: "Live previews need a compositor capture channel; a compositor socket is present but no capture handshake is implemented yet. Showing window details",
        }
    } else if probe.wayland_display {
        ThumbnailChannel::Unavailable {
            reason: "Live previews need a compositor capture channel; the Wayland portal only offers consent-gated screenshots. Showing window details",
        }
    } else if probe.x11_display {
        ThumbnailChannel::Unavailable {
            reason: "Live previews need a compositor capture channel; switcher windows have no X11 capture mapping yet. Showing window details",
        }
    } else {
        ThumbnailChannel::Unavailable {
            reason: "Live previews need a compositor capture channel; showing window details",
        }
    }
}

/// Availability from the probed channel plus the user's
/// `alt_tab.show_thumbnails` preference. Preference off wins
/// over channel state, and the label says which gate closed.
pub fn thumbnail_availability_for(
    channel: ThumbnailChannel,
    show_thumbnails: bool,
) -> ThumbnailAvailability {
    if !show_thumbnails {
        ThumbnailAvailability::DescriptorOnly {
            reason: "Thumbnails off in Settings; showing window details",
        }
    } else {
        match channel {
            ThumbnailChannel::Connected { .. } => ThumbnailAvailability::Live,
            ThumbnailChannel::Unavailable { reason } => {
                ThumbnailAvailability::DescriptorOnly { reason }
            }
        }
    }
}

/// Largest frame the thumbnail channel will ever accept
/// (480px plate at 2x, 16:9, with headroom). A peer
/// offering more is refused, not downscaled silently:
/// unbounded frames are a memory-exhaustion vector from a
/// socket peer.
pub const MAX_THUMBNAIL_WIDTH: u32 = 960;
pub const MAX_THUMBNAIL_HEIGHT: u32 = 540;
pub const MAX_THUMBNAIL_BYTES: usize = (MAX_THUMBNAIL_WIDTH * MAX_THUMBNAIL_HEIGHT * 4) as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailPixelFormat {
    Argb8888,
    Xrgb8888,
}

impl ThumbnailPixelFormat {
    pub fn bytes_per_pixel(self) -> usize {
        4
    }
}

/// One frame offered by a compositor channel. Descriptor
/// only: pixel bytes travel with the transport that does
/// not exist yet, so validation is over the claim (window,
/// size, stride, byte count) and acceptance requires a
/// connected channel. Nothing here fabricates pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThumbnailFrame {
    pub window_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: usize,
    pub format: ThumbnailPixelFormat,
    pub byte_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailReject {
    ChannelUnavailable,
    WrongWindow,
    Empty,
    Oversized,
    StrideTooSmall,
    ByteCountMismatch,
}

impl ThumbnailReject {
    pub fn reason(self) -> &'static str {
        match self {
            ThumbnailReject::ChannelUnavailable => "no compositor capture channel connected",
            ThumbnailReject::WrongWindow => "frame is for a different window",
            ThumbnailReject::Empty => "frame has zero size",
            ThumbnailReject::Oversized => "frame exceeds the thumbnail size cap",
            ThumbnailReject::StrideTooSmall => "frame stride is smaller than one row",
            ThumbnailReject::ByteCountMismatch => "frame byte count does not match stride x height",
        }
    }
}

/// Gate + validate one offered frame for `expected_window`.
/// The channel check comes first: while no compositor
/// channel is connected every frame is refused, however
/// well-formed, so a stray peer can never inject previews
/// the UI would label live.
pub fn accept_thumbnail_frame(
    channel: ThumbnailChannel,
    frame: ThumbnailFrame,
    expected_window: u64,
) -> Result<ThumbnailFrame, ThumbnailReject> {
    if !channel.is_connected() {
        return Err(ThumbnailReject::ChannelUnavailable);
    }
    if frame.window_id != expected_window {
        return Err(ThumbnailReject::WrongWindow);
    }
    if frame.width == 0 || frame.height == 0 {
        return Err(ThumbnailReject::Empty);
    }
    if frame.width > MAX_THUMBNAIL_WIDTH || frame.height > MAX_THUMBNAIL_HEIGHT {
        return Err(ThumbnailReject::Oversized);
    }
    let row = frame.width as usize * frame.format.bytes_per_pixel();
    if frame.stride_bytes < row {
        return Err(ThumbnailReject::StrideTooSmall);
    }
    let want = frame
        .stride_bytes
        .checked_mul(frame.height as usize)
        .ok_or(ThumbnailReject::Oversized)?;
    if want > MAX_THUMBNAIL_BYTES + frame.height as usize * 64 {
        return Err(ThumbnailReject::Oversized);
    }
    if frame.byte_len != want {
        return Err(ThumbnailReject::ByteCountMismatch);
    }
    Ok(frame)
}

/// Config-document keys for the multitasking Alt-Tab rows
/// (extension overrides in the shared settings file).
pub const ALT_TAB_EXT_PREFIX: &str = "ext.multitasking.alt_tab.";
pub const SHOW_THUMBNAILS_KEY: &str = "ext.multitasking.alt_tab.show_thumbnails";

/// The user's multitasking Alt-Tab preferences, parsed from
/// extension-override values (`on`/`off` toggles, choice
/// labels, stepper text) exactly as Settings stores them.
/// Defaults mirror `settings_multitasking::AltTabSettings`;
/// unparseable overrides fall back field by field, never
/// all-or-nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltTabPrefs {
    pub enabled: bool,
    pub scope: SwitcherScope,
    pub order: SwitcherOrder,
    pub show_thumbnails: bool,
    pub thumbnail_width_px: u32,
    pub delay_ms: u32,
    pub wrap_around: bool,
    pub include_minimized: bool,
}

impl Default for AltTabPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: SwitcherScope::All,
            order: SwitcherOrder::Mru,
            show_thumbnails: true,
            thumbnail_width_px: 220,
            delay_ms: 0,
            wrap_around: true,
            include_minimized: true,
        }
    }
}

fn override_bool(v: Option<&str>, default: bool) -> bool {
    match v.map(str::trim) {
        Some("on" | "true") => true,
        Some("off" | "false") => false,
        _ => default,
    }
}

impl AltTabPrefs {
    /// `get` resolves a full config key to its stored string
    /// (the shell passes `load_config_file().get_string`).
    pub fn from_overrides<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Self {
        let d = AltTabPrefs::default();
        let key = |name: &str| format!("{ALT_TAB_EXT_PREFIX}{name}");
        let scope = match get(&key("scope")).map(str::trim) {
            Some("All desktops") => SwitcherScope::All,
            Some("Current desktop") => SwitcherScope::CurrentWorkspace,
            Some("Current app") => SwitcherScope::App,
            _ => d.scope,
        };
        let order = match get(&key("order")).map(str::trim) {
            Some("Most recent") => SwitcherOrder::Mru,
            Some("Alphabetical") => SwitcherOrder::Alphabetical,
            Some("Oldest first") => SwitcherOrder::Creation,
            _ => d.order,
        };
        // Stepper overrides persist as display text ("220 px",
        // "250 ms"); accept a bare number too.
        let stepper = |name: &str, default: u32| -> u32 {
            get(&key(name))
                .and_then(|v| {
                    v.trim().split_whitespace().next().and_then(|n| {
                        // Canonical decimal only (proof25).
                        let ok = !n.is_empty()
                            && n.bytes().all(|b| b.is_ascii_digit())
                            && (n.len() == 1 || !n.starts_with('0'));
                        ok.then(|| n.parse::<u32>().ok()).flatten()
                    })
                })
                .unwrap_or(default)
        };
        Self {
            enabled: override_bool(get(&key("enabled")), d.enabled),
            scope,
            order,
            show_thumbnails: override_bool(get(SHOW_THUMBNAILS_KEY), d.show_thumbnails),
            thumbnail_width_px: stepper("thumbnail_width_px", d.thumbnail_width_px).clamp(96, 480),
            delay_ms: stepper("delay_ms", d.delay_ms).min(1_000),
            wrap_around: override_bool(get(&key("wrap_around")), d.wrap_around),
            include_minimized: override_bool(get(&key("include_minimized")), d.include_minimized),
        }
    }

    /// Overlay onto persisted switcher prefs for one session.
    /// Grouping stays strip-owned (chip); a non-zero delay
    /// becomes the hold threshold, zero keeps the tap
    /// threshold so a quick Alt-Tab still quick-switches.
    pub fn apply_to(&self, prefs: &mut SwitcherPrefs) {
        prefs.scope = self.scope;
        prefs.order = self.order;
        prefs.wrap_around = self.wrap_around;
        prefs.show_thumbnails = self.show_thumbnails;
        // Clamp forged overlay values as the parsers do
        // (proof25).
        prefs.thumbnail_width_px = self.thumbnail_width_px.clamp(96, 480);
        prefs.include_minimized = self.include_minimized;
        if self.delay_ms > 0 {
            prefs.quick_switch_ms = u64::from(self.delay_ms.min(1_000));
        }
    }
}

/// One tile in the strip. In ByApp grouping a tile stands for
/// several windows of one app; `window_id` is the app's most
/// recent window (what commit focuses) and `group_ids` lists
/// every window behind the tile, MRU order.
#[derive(Clone, Debug, PartialEq)]
pub struct SwitcherTile {
    pub window_id: u64,
    pub title: String,
    pub app: String,
    pub workspace: Option<usize>,
    /// True only for genuinely sticky windows. `workspace:
    /// None` with `sticky: false` is an orphan (unknown
    /// workspace id in the snapshot), shown nowhere -- the
    /// label must not claim it is on all workspaces.
    pub sticky: bool,
    pub minimized: bool,
    pub urgent: bool,
    pub group_ids: Vec<u64>,
}

impl SwitcherTile {
    pub fn group_count(&self) -> usize {
        self.group_ids.len().max(1)
    }
    /// Screen-reader / tooltip label, state included.
    pub fn a11y_label(&self, position: usize, total: usize) -> String {
        let mut s = format!(
            "{}, {}, {} of {}",
            self.title,
            self.app,
            position.saturating_add(1),
            total
        );
        if self.group_count() > 1 {
            s.push_str(&format!(", {} windows", self.group_count()));
        }
        if self.minimized {
            s.push_str(", minimized");
        }
        if self.urgent {
            s.push_str(", needs attention");
        }
        match self.workspace {
            Some(ws) => s.push_str(&format!(", workspace {}", ws + 1)),
            None if self.sticky => s.push_str(", on all workspaces"),
            None => s.push_str(", workspace unknown"),
        }
        s
    }
}

/// What the shell should do after a key/click. The controller
/// never touches the WM model itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitcherIntent {
    /// Keep the strip open (selection/filter changed).
    Stay,
    /// Focus this window and close the strip.
    Commit(u64),
    /// Close the strip, focus unchanged.
    Cancel,
    /// Close this window; strip stays open, tile removed.
    CloseWindow(u64),
    /// Minimize this window; strip stays open.
    MinimizeWindow(u64),
    /// Expand a ByApp tile into that app's windows.
    ExpandApp(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitcherKey {
    Tab,
    ShiftTab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Escape,
    Backspace,
    Delete,
    Char(char),
    Digit(u8),
    /// Alt released: commit if the strip was shown, or
    /// quick-switch if this was a tap.
    ModifierReleased,
}

/// One live switcher session over a window snapshot.
#[derive(Clone, Debug)]
pub struct SwitcherSession {
    windows: Vec<WindowEntry>,
    mru: Vec<u64>,
    current_workspace: usize,
    focused: Option<u64>,
    prefs: SwitcherPrefs,
    scope: SwitcherScope,
    scope_app: Option<String>,
    filter: String,
    /// Window selected before filtering began, restored
    /// when the filter clears (Esc / backspace to empty) so
    /// clearing a filter never jumps the selection.
    pre_filter_selected: Option<u64>,
    tiles: Vec<SwitcherTile>,
    selected: usize,
    opened_at_ms: u64,
    strip_shown: bool,
    cols: usize,
    /// Last viewport width the renderer reported, so a
    /// live geometry reload can recompute columns without
    /// waiting for the next key/frame.
    viewport_w: f32,
    /// Scope was chosen in-session (Alt+` or the strip
    /// chip); a Settings reload must not clobber it.
    scope_locked: bool,
}

/// What a live preference reload did to an open strip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LivePrefsOutcome {
    pub geometry_changed: bool,
    pub tiles_changed: bool,
    /// Multitasking switcher turned off in Settings; the
    /// shell closes the strip.
    pub disabled: bool,
    /// No tiles survive the new prefs (e.g. minimized
    /// excluded and everything left is minimized).
    pub empty: bool,
}

impl SwitcherSession {
    /// Begin a session. `reverse` (Shift held) lands on the
    /// least-recent window, matching Alt+Shift+Tab. Returns
    /// None when there is nothing to switch to.
    pub fn begin(
        windows: Vec<WindowEntry>,
        mru: Vec<u64>,
        current_workspace: usize,
        focused: Option<u64>,
        prefs: SwitcherPrefs,
        reverse: bool,
        now_ms: u64,
    ) -> Option<Self> {
        // Hostile snapshot: duplicate window ids are one
        // window (first report wins) in every order/grouping,
        // and duplicate/closed MRU ids collapse. Without
        // this, Creation/Alphabetical order and ByApp groups
        // carried the same window twice and quick-switch
        // could commit the focused window itself.
        let mut seen: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        let mut windows: Vec<WindowEntry> = windows
            .into_iter()
            .filter(|w| seen.insert(w.id))
            .take(MAX_WINDOWS)
            .collect();
        windows.shrink_to_fit();
        let live: std::collections::BTreeSet<u64> = windows.iter().map(|w| w.id).collect();
        let mut mru_seen: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        let mru: Vec<u64> = mru
            .into_iter()
            .filter(|id| live.contains(id) && mru_seen.insert(*id))
            .collect();
        let scope_app = focused
            .and_then(|id| windows.iter().find(|w| w.id == id))
            .map(|w| w.app.clone());
        let mut s = SwitcherSession {
            windows,
            mru,
            current_workspace,
            focused,
            prefs,
            scope: prefs.scope,
            scope_app,
            filter: String::new(),
            pre_filter_selected: None,
            tiles: Vec::new(),
            selected: 0,
            opened_at_ms: now_ms,
            strip_shown: false,
            cols: 1,
            viewport_w: 0.0,
            scope_locked: false,
        };
        s.rebuild_tiles();
        if s.tiles.is_empty() {
            return None;
        }
        // First Tab lands on the previous window (MRU index 1
        // in tile terms: the first tile that is not focused),
        // reverse lands on the least recent.
        s.selected = if reverse {
            s.tiles.len() - 1
        } else {
            s.tiles
                .iter()
                .position(|t| !s.focused.is_some_and(|f| t.group_ids.contains(&f)))
                .unwrap_or(0)
        };
        Some(s)
    }

    fn in_scope(&self, w: &WindowEntry) -> bool {
        if !self.prefs.include_minimized && w.minimized {
            return false;
        }
        match self.scope {
            SwitcherScope::All => true,
            SwitcherScope::CurrentWorkspace => {
                w.sticky || w.workspace == Some(self.current_workspace)
            }
            SwitcherScope::App => self.scope_app.as_deref() == Some(w.app.as_str()),
        }
    }

    fn matches_filter(&self, w: &WindowEntry) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let f = self.filter.to_lowercase();
        w.title.to_lowercase().contains(&f) || w.app.to_lowercase().contains(&f)
    }

    fn rebuild_tiles(&mut self) {
        // Order per the multitasking preference. MRU: most
        // recent first, windows missing from MRU (newly
        // launched) append in snapshot order. Creation:
        // snapshot order (oldest first). Alphabetical: app,
        // then title, case-insensitive, MRU as tiebreak.
        let mut ordered: Vec<&WindowEntry> = Vec::new();
        match self.prefs.order {
            SwitcherOrder::Mru => {
                for id in &self.mru {
                    if let Some(w) = self.windows.iter().find(|w| w.id == *id) {
                        if !ordered.iter().any(|o| o.id == w.id) {
                            ordered.push(w);
                        }
                    }
                }
                for w in &self.windows {
                    if !ordered.iter().any(|o| o.id == w.id) {
                        ordered.push(w);
                    }
                }
            }
            SwitcherOrder::Creation => ordered.extend(self.windows.iter()),
            SwitcherOrder::Alphabetical => {
                ordered.extend(self.windows.iter());
                let mru_pos =
                    |id: u64| self.mru.iter().position(|m| *m == id).unwrap_or(usize::MAX);
                ordered.sort_by(|a, b| {
                    a.app
                        .to_lowercase()
                        .cmp(&b.app.to_lowercase())
                        .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
                        .then(mru_pos(a.id).cmp(&mru_pos(b.id)))
                });
            }
        }
        let visible: Vec<&WindowEntry> = ordered
            .into_iter()
            .filter(|w| self.in_scope(w) && self.matches_filter(w))
            .collect();
        self.tiles = match self.prefs.grouping {
            SwitcherGrouping::Flat => visible
                .iter()
                .map(|w| SwitcherTile {
                    window_id: w.id,
                    title: w.title.clone(),
                    app: w.app.clone(),
                    workspace: w.workspace,
                    sticky: w.sticky,
                    minimized: w.minimized,
                    urgent: w.urgent,
                    group_ids: vec![w.id],
                })
                .collect(),
            SwitcherGrouping::ByApp => {
                // Group key is the trimmed app id, so padded
                // reports of one app stay one tile. Windows
                // with no app id are orphans: each gets its
                // own tile instead of merging unrelated
                // windows into one phantom app group.
                let mut tiles: Vec<SwitcherTile> = Vec::new();
                for w in visible {
                    let key = w.app.trim();
                    let existing = if key.is_empty() {
                        None
                    } else {
                        tiles.iter_mut().find(|t| t.app.trim() == key)
                    };
                    if let Some(t) = existing {
                        if !t.group_ids.contains(&w.id) {
                            t.group_ids.push(w.id);
                        }
                        t.urgent |= w.urgent;
                    } else {
                        tiles.push(SwitcherTile {
                            window_id: w.id,
                            title: w.title.clone(),
                            app: w.app.clone(),
                            workspace: w.workspace,
                            sticky: w.sticky,
                            minimized: w.minimized,
                            urgent: w.urgent,
                            group_ids: vec![w.id],
                        });
                    }
                }
                tiles
            }
        };
        if self.selected >= self.tiles.len() {
            self.selected = self.tiles.len().saturating_sub(1);
        }
    }

    pub fn tiles(&self) -> &[SwitcherTile] {
        &self.tiles
    }
    pub fn selected(&self) -> usize {
        self.selected
    }
    pub fn selected_tile(&self) -> Option<&SwitcherTile> {
        self.tiles.get(self.selected)
    }
    pub fn filter(&self) -> &str {
        &self.filter
    }
    pub fn scope(&self) -> SwitcherScope {
        self.scope
    }
    pub fn strip_shown(&self) -> bool {
        self.strip_shown
    }
    pub fn prefs(&self) -> SwitcherPrefs {
        self.prefs
    }
    pub fn grouping(&self) -> SwitcherGrouping {
        self.prefs.grouping
    }
    /// Switch grouping mid-session (strip chip), keeping the
    /// selection on the same window when possible. Returns
    /// the prefs to persist.
    pub fn set_grouping(&mut self, grouping: SwitcherGrouping) -> SwitcherPrefs {
        let keep = self.selected_tile().map(|t| t.window_id);
        self.prefs.grouping = grouping;
        self.rebuild_tiles();
        if let Some(id) = keep {
            if let Some(pos) = self.tiles.iter().position(|t| t.group_ids.contains(&id)) {
                self.selected = pos;
            }
        }
        self.prefs
    }
    /// Record a minimize the shell executed, so the tile
    /// state stays truthful without rebuilding the session.
    pub fn mark_minimized(&mut self, id: u64) {
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
            w.minimized = true;
        }
        self.rebuild_tiles();
    }
    /// Tile index window `[start, end)` that fits `max_tiles`
    /// and always contains the selection, page-aligned so
    /// cycling does not scroll one tile at a time.
    pub fn visible_window(&self, max_tiles: usize) -> (usize, usize) {
        visible_window(self.selected, self.tiles.len(), max_tiles)
    }

    /// Renderer reports viewport width; geometry + arrow
    /// navigation share the resulting column count.
    pub fn set_viewport_width(&mut self, width: f32) {
        self.viewport_w = width;
        self.cols = TileGeometry::from_prefs(self.prefs).columns_for_width(width, self.tiles.len());
    }
    /// Geometry the renderer/hit-testing should use now.
    pub fn geometry(&self) -> TileGeometry {
        TileGeometry::from_prefs(self.prefs)
    }
    /// Apply reloaded multitasking preferences to this
    /// OPEN strip: thumbnail width/on-off resize the tiles
    /// live, order/include-minimized rebuild the tile list
    /// keeping the selection on the same window, wrap and
    /// delay take effect for the next key. Grouping, the
    /// type-to-filter text, strip-shown state and an
    /// in-session scope choice survive; scope follows
    /// Settings only when the user has not overridden it
    /// in this session. `enabled=false` is reported, not
    /// acted on here: closing is the shell's call.
    pub fn apply_live_prefs(&mut self, alt: &AltTabPrefs) -> LivePrefsOutcome {
        let old_geometry = self.geometry();
        let old_tiles: Vec<u64> = self.tiles.iter().map(|t| t.window_id).collect();
        let keep = self.selected_tile().map(|t| t.window_id);
        alt.apply_to(&mut self.prefs);
        if !self.scope_locked {
            self.scope = alt.scope;
        }
        self.rebuild_tiles();
        if let Some(id) = keep {
            if let Some(pos) = self.tiles.iter().position(|t| t.group_ids.contains(&id)) {
                self.selected = pos;
            }
        }
        if self.viewport_w > 0.0 {
            let w = self.viewport_w;
            self.set_viewport_width(w);
        }
        let new_geometry = self.geometry();
        LivePrefsOutcome {
            geometry_changed: old_geometry != new_geometry,
            tiles_changed: old_tiles != self.tiles.iter().map(|t| t.window_id).collect::<Vec<_>>(),
            disabled: !alt.enabled,
            empty: self.tiles.is_empty(),
        }
    }
    pub fn columns(&self) -> usize {
        self.cols.max(1)
    }

    /// Mark the strip visible (hold threshold passed or a
    /// second Tab arrived). Before this, release = tap.
    pub fn mark_shown(&mut self) {
        self.strip_shown = true;
    }

    /// Change scope mid-session, keeping the selection on the
    /// same window when it survives the scope change.
    pub fn set_scope(&mut self, scope: SwitcherScope) {
        let keep = self.selected_tile().map(|t| t.window_id);
        self.scope = scope;
        self.scope_locked = true;
        self.rebuild_tiles();
        if let Some(id) = keep {
            if let Some(pos) = self.tiles.iter().position(|t| t.group_ids.contains(&id)) {
                self.selected = pos;
            }
        }
    }

    /// Restore the pre-filter selection after the filter
    /// clears; falls back to the clamped index when that
    /// window is gone.
    fn restore_pre_filter_selection(&mut self) {
        if let Some(id) = self.pre_filter_selected.take() {
            if let Some(pos) = self.tiles.iter().position(|t| t.group_ids.contains(&id)) {
                self.selected = pos;
            }
        }
    }

    /// Expand a grouped tile: scope narrows to that app and
    /// grouping flattens for the rest of the session.
    pub fn expand_selected_app(&mut self) -> SwitcherIntent {
        let Some(tile) = self.selected_tile().cloned() else {
            return SwitcherIntent::Stay;
        };
        if tile.group_count() <= 1 {
            return SwitcherIntent::Commit(tile.window_id);
        }
        self.scope_app = Some(tile.app.clone());
        self.scope = SwitcherScope::App;
        self.scope_locked = true;
        self.prefs.grouping = SwitcherGrouping::Flat;
        self.rebuild_tiles();
        self.selected = 0;
        SwitcherIntent::ExpandApp(tile.window_id)
    }

    fn cycle(&mut self, forward: bool) {
        if self.tiles.is_empty() {
            return;
        }
        self.strip_shown = true;
        self.selected = if self.prefs.wrap_around {
            if forward {
                (self.selected + 1) % self.tiles.len()
            } else {
                (self.selected + self.tiles.len() - 1) % self.tiles.len()
            }
        } else if forward {
            (self.selected + 1).min(self.tiles.len() - 1)
        } else {
            self.selected.saturating_sub(1)
        };
    }

    /// Feed one key. `now_ms` drives quick-switch timing.
    pub fn handle_key(&mut self, key: SwitcherKey, now_ms: u64) -> SwitcherIntent {
        match key {
            SwitcherKey::Tab => {
                self.cycle(true);
                SwitcherIntent::Stay
            }
            SwitcherKey::ShiftTab => {
                self.cycle(false);
                SwitcherIntent::Stay
            }
            SwitcherKey::Right => {
                self.cycle(true);
                SwitcherIntent::Stay
            }
            SwitcherKey::Left => {
                self.cycle(false);
                SwitcherIntent::Stay
            }
            SwitcherKey::Down => {
                let t = self.selected + self.columns();
                if t < self.tiles.len() {
                    self.selected = t;
                }
                SwitcherIntent::Stay
            }
            SwitcherKey::Up => {
                self.selected = self.selected.saturating_sub(self.columns());
                SwitcherIntent::Stay
            }
            SwitcherKey::Home => {
                self.selected = 0;
                SwitcherIntent::Stay
            }
            SwitcherKey::End => {
                self.selected = self.tiles.len().saturating_sub(1);
                SwitcherIntent::Stay
            }
            SwitcherKey::PageDown => {
                let step = self.columns() * 2;
                self.selected = (self.selected + step).min(self.tiles.len().saturating_sub(1));
                SwitcherIntent::Stay
            }
            SwitcherKey::PageUp => {
                let step = self.columns() * 2;
                self.selected = self.selected.saturating_sub(step);
                SwitcherIntent::Stay
            }
            SwitcherKey::Digit(d) if (1..=9).contains(&d) => {
                let idx = (d - 1) as usize;
                if idx < self.tiles.len() {
                    self.selected = idx;
                }
                SwitcherIntent::Stay
            }
            SwitcherKey::Digit(_) => SwitcherIntent::Stay,
            SwitcherKey::Char(c) => {
                // W closes, M minimizes only when not filtering
                // (otherwise they are filter text).
                if self.filter.is_empty() && (c == 'w' || c == 'W') {
                    return self.close_selected();
                }
                if self.filter.is_empty() && (c == 'm' || c == 'M') {
                    return match self.selected_tile() {
                        Some(t) => SwitcherIntent::MinimizeWindow(t.window_id),
                        None => SwitcherIntent::Stay,
                    };
                }
                if !c.is_control() && self.filter.chars().count() < MAX_FILTER_CHARS {
                    if self.filter.is_empty() {
                        self.pre_filter_selected = self.selected_tile().map(|t| t.window_id);
                    }
                    self.filter.push(c);
                    self.strip_shown = true;
                    self.rebuild_tiles();
                    self.selected = 0;
                }
                SwitcherIntent::Stay
            }
            SwitcherKey::Backspace => {
                self.filter.pop();
                self.rebuild_tiles();
                if self.filter.is_empty() {
                    self.restore_pre_filter_selection();
                } else {
                    self.selected = 0;
                }
                SwitcherIntent::Stay
            }
            SwitcherKey::Delete => self.close_selected(),
            SwitcherKey::Enter => match self.selected_tile() {
                Some(t)
                    if t.group_count() > 1 && self.prefs.grouping == SwitcherGrouping::ByApp =>
                {
                    self.expand_selected_app()
                }
                Some(t) => SwitcherIntent::Commit(t.window_id),
                None => SwitcherIntent::Cancel,
            },
            SwitcherKey::Escape => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    self.rebuild_tiles();
                    self.restore_pre_filter_selection();
                    SwitcherIntent::Stay
                } else {
                    SwitcherIntent::Cancel
                }
            }
            SwitcherKey::ModifierReleased => {
                let held = now_ms.saturating_sub(self.opened_at_ms);
                if !self.strip_shown && held <= self.prefs.quick_switch_ms {
                    // Tap: previous window, strip never shown.
                    match self.selected_tile() {
                        Some(t) => SwitcherIntent::Commit(t.window_id),
                        None => SwitcherIntent::Cancel,
                    }
                } else if self.strip_shown {
                    match self.selected_tile() {
                        Some(t) => SwitcherIntent::Commit(t.window_id),
                        None => SwitcherIntent::Cancel,
                    }
                } else {
                    // Held past threshold but renderer never
                    // marked shown: treat as shown-then-release.
                    match self.selected_tile() {
                        Some(t) => SwitcherIntent::Commit(t.window_id),
                        None => SwitcherIntent::Cancel,
                    }
                }
            }
        }
    }

    fn close_selected(&mut self) -> SwitcherIntent {
        let Some(tile) = self.selected_tile().cloned() else {
            return SwitcherIntent::Stay;
        };
        let id = tile.window_id;
        self.windows.retain(|w| w.id != id);
        self.mru.retain(|m| *m != id);
        let keep = self.selected;
        self.rebuild_tiles();
        self.selected = keep.min(self.tiles.len().saturating_sub(1));
        // Always report the close, even for the last tile:
        // the shell executes it, then closes the strip when
        // no tiles remain. Returning Cancel here would lose
        // the close entirely.
        SwitcherIntent::CloseWindow(id)
    }

    /// Click a tile: first click selects, click on the
    /// selected tile commits (matches taskbar thumbnails).
    pub fn click_tile(&mut self, index: usize) -> SwitcherIntent {
        if index >= self.tiles.len() {
            return SwitcherIntent::Stay;
        }
        if index == self.selected {
            SwitcherIntent::Commit(self.tiles[index].window_id)
        } else {
            self.selected = index;
            SwitcherIntent::Stay
        }
    }

    /// Status line for the strip footer.
    pub fn status_line(&self) -> String {
        let mut s = format!(
            "{}: {} window{}",
            self.scope.label(),
            self.tiles.len(),
            if self.tiles.len() == 1 { "" } else { "s" }
        );
        if !self.filter.is_empty() {
            s.push_str(&format!(" matching \"{}\"", self.filter));
        }
        if let Some(t) = self.selected_tile() {
            s.push_str(&format!(
                " - {}",
                t.a11y_label(self.selected, self.tiles.len())
            ));
        }
        s
    }
}

/// Tile geometry derived from the multitasking thumbnail
/// preferences. This is the single source the strip layout,
/// renderer, arrow navigation (via column count) and
/// hit-testing all read, so the Settings thumbnail-width
/// stepper visibly resizes tiles instead of being a stored
/// number nothing honours.
///
/// With thumbnails on, the preview plate is exactly
/// `thumbnail_width_px` wide (clamped to the Settings range
/// 96..=480) and 16:9 tall, bounded so a 480px preference
/// stays a strip rather than a wall; the tile adds the
/// plate inset plus title/meta bands under the plate. With
/// thumbnails off the tile collapses to the compact
/// icon+title size and the width preference does not apply
/// (the footer label says thumbnails are off).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TileGeometry {
    pub tile_w: f32,
    pub tile_h: f32,
    /// Preview plate size inside the tile (inset
    /// [`PLATE_INSET`] on the top/sides).
    pub plate_w: f32,
    pub plate_h: f32,
    pub show_thumbnails: bool,
}

impl TileGeometry {
    pub fn from_prefs(prefs: SwitcherPrefs) -> TileGeometry {
        if !prefs.show_thumbnails {
            return TileGeometry {
                tile_w: TILE_W,
                tile_h: PLATE_INSET + COMPACT_PLATE_H + 58.0,
                plate_w: TILE_W - PLATE_INSET * 2.0,
                plate_h: COMPACT_PLATE_H,
                show_thumbnails: false,
            };
        }
        let plate_w = prefs.thumbnail_width_px.clamp(96, 480) as f32;
        // 16:9 plate, floored so small widths still read as a
        // preview and capped so the largest preference keeps
        // at least one full row plus header/footer on a
        // short viewport.
        let plate_h = (plate_w * 9.0 / 16.0).clamp(54.0, 200.0);
        TileGeometry {
            tile_w: plate_w + PLATE_INSET * 2.0,
            // Plate + title baseline band + meta band.
            tile_h: PLATE_INSET + plate_h + 58.0,
            plate_w,
            plate_h,
            show_thumbnails: true,
        }
    }

    /// Shrink (never grow) so one tile always fits inside
    /// the viewport width: a 480px thumbnail preference on a
    /// 400px-wide display must not push the tile off-strip
    /// or make hit-testing disagree with the clipped paint.
    /// Plate height scales with the shrunk width.
    pub fn fit_viewport(self, viewport_w: f32) -> TileGeometry {
        let max_tile_w = (viewport_w - STRIP_PAD * 2.0).max(96.0);
        if self.tile_w <= max_tile_w {
            return self;
        }
        let plate_w = (max_tile_w - PLATE_INSET * 2.0).max(80.0);
        let plate_h = if self.show_thumbnails {
            (plate_w * 9.0 / 16.0).clamp(48.0, 200.0)
        } else {
            self.plate_h
        };
        TileGeometry {
            tile_w: plate_w + PLATE_INSET * 2.0,
            tile_h: PLATE_INSET + plate_h + 58.0,
            plate_w,
            plate_h,
            show_thumbnails: self.show_thumbnails,
        }
    }

    /// Columns that fit a viewport at this tile width,
    /// capped by tile count and a sane maximum.
    pub fn columns_for_width(&self, viewport_w: f32, tiles: usize) -> usize {
        if tiles == 0 {
            return 1;
        }
        let geo = self.fit_viewport(viewport_w);
        let usable = (viewport_w - STRIP_PAD * 2.0).max(geo.tile_w);
        let fit = ((usable + TILE_GAP) / (geo.tile_w + TILE_GAP)).floor() as usize;
        fit.clamp(1, 8).min(tiles)
    }

    /// Rows that fit a viewport height under the
    /// header/footer at this tile height, capped at
    /// [`MAX_STRIP_ROWS`], at least one.
    pub fn rows_for_height(&self, viewport_h: f32) -> usize {
        let usable = viewport_h - STRIP_HEADER_H - STRIP_FOOTER_H - STRIP_PAD * 2.0 - 32.0;
        let fit = ((usable + TILE_GAP) / (self.tile_h + TILE_GAP)).floor();
        if fit.is_finite() && fit >= 1.0 {
            (fit as usize).min(MAX_STRIP_ROWS)
        } else {
            1
        }
    }

    /// Centered strip rect (x, y, w, h) for `visible_tiles`
    /// at `cols`, header and footer bands included.
    pub fn strip_rect(
        &self,
        viewport_w: f32,
        viewport_h: f32,
        visible_tiles: usize,
        cols: usize,
    ) -> (f32, f32, f32, f32) {
        let cols = cols.max(1).min(visible_tiles.max(1));
        let rows = visible_tiles.div_ceil(cols).max(1);
        let w = STRIP_PAD * 2.0 + cols as f32 * self.tile_w + (cols - 1) as f32 * TILE_GAP;
        let h = STRIP_HEADER_H
            + STRIP_FOOTER_H
            + STRIP_PAD
            + rows as f32 * self.tile_h
            + (rows - 1) as f32 * TILE_GAP;
        (
            ((viewport_w - w) / 2.0).max(0.0),
            ((viewport_h - h) / 2.0).max(0.0),
            w.min(viewport_w),
            h.min(viewport_h),
        )
    }

    /// Tile rect relative to the strip origin, for the tile
    /// at position `index` inside the visible window.
    pub fn tile_rect(&self, index: usize, cols: usize) -> (f32, f32, f32, f32) {
        let cols = cols.max(1);
        let (col, row) = (index % cols, index / cols);
        (
            STRIP_PAD + col as f32 * (self.tile_w + TILE_GAP),
            STRIP_HEADER_H + row as f32 * (self.tile_h + TILE_GAP),
            self.tile_w,
            self.tile_h,
        )
    }

    /// Hit-test a point relative to the strip origin. The
    /// gap between tiles and the header/footer bands are
    /// not tiles, at any thumbnail width.
    pub fn tile_at(&self, x: f32, y: f32, tiles: usize, cols: usize) -> Option<usize> {
        (0..tiles).find(|&i| {
            let (tx, ty, tw, th) = self.tile_rect(i, cols);
            x >= tx && x < tx + tw && y >= ty && y < ty + th
        })
    }

    /// Title/meta baselines relative to a tile's top edge:
    /// under the plate, inside the tile at every size.
    pub fn title_baseline(&self) -> f32 {
        PLATE_INSET + self.plate_h + 24.0
    }
    pub fn meta_baseline(&self) -> f32 {
        PLATE_INSET + self.plate_h + 44.0
    }
}

impl Default for TileGeometry {
    fn default() -> Self {
        TileGeometry::from_prefs(SwitcherPrefs::default())
    }
}

/// Columns at the default thumbnail geometry. Prefer
/// [`TileGeometry::columns_for_width`] with the session's
/// real preferences; this wrapper keeps older callers and
/// tests honest about which geometry they assumed.
pub fn columns_for_width(viewport_w: f32, tiles: usize) -> usize {
    TileGeometry::default().columns_for_width(viewport_w, tiles)
}

/// Page-aligned tile window containing `selected`.
pub fn visible_window(selected: usize, tiles: usize, max_tiles: usize) -> (usize, usize) {
    if tiles == 0 || max_tiles == 0 {
        return (0, 0);
    }
    let max_tiles = max_tiles.min(tiles);
    let page = selected.min(tiles - 1) / max_tiles;
    let start = (page * max_tiles).min(tiles - max_tiles);
    (start, start + max_tiles)
}

/// Rows at the default thumbnail geometry.
pub fn rows_for_height(viewport_h: f32) -> usize {
    TileGeometry::default().rows_for_height(viewport_h)
}

/// Strip rect at the default thumbnail geometry.
pub fn strip_rect(
    viewport_w: f32,
    viewport_h: f32,
    visible_tiles: usize,
    cols: usize,
) -> (f32, f32, f32, f32) {
    TileGeometry::default().fit_viewport(viewport_w).strip_rect(
        viewport_w,
        viewport_h,
        visible_tiles,
        cols,
    )
}

/// Tile rect at the default thumbnail geometry.
pub fn tile_rect(index: usize, cols: usize) -> (f32, f32, f32, f32) {
    TileGeometry::default().tile_rect(index, cols)
}

/// Hit-test at the default thumbnail geometry.
pub fn tile_at(x: f32, y: f32, tiles: usize, cols: usize) -> Option<usize> {
    TileGeometry::default().tile_at(x, y, tiles, cols)
}

/// Full strip layout shared by the renderer and hit-testing:
/// one source for rect, columns, tile geometry and the
/// visible window, so a click can never land on a different
/// tile than drawn, at any thumbnail width.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StripLayout {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub cols: usize,
    pub start: usize,
    pub end: usize,
    /// Geometry actually used (thumbnail preference, shrunk
    /// to the viewport when needed). The renderer paints
    /// plates/titles from this, never from constants.
    pub geometry: TileGeometry,
}

impl StripLayout {
    pub fn for_session(session: &SwitcherSession, viewport_w: f32, viewport_h: f32) -> StripLayout {
        let geometry = TileGeometry::from_prefs(session.prefs()).fit_viewport(viewport_w);
        let cols = geometry.columns_for_width(viewport_w, session.tiles().len());
        let max_tiles = cols * geometry.rows_for_height(viewport_h);
        let (start, end) = session.visible_window(max_tiles);
        let (x, y, w, h) = geometry.strip_rect(viewport_w, viewport_h, end - start, cols);
        StripLayout {
            x,
            y,
            w,
            h,
            cols,
            start,
            end,
            geometry,
        }
    }
    /// Absolute rect of visible position `pos` (0-based in
    /// the window; tile index is `start + pos`).
    pub fn tile_abs(&self, pos: usize) -> (f32, f32, f32, f32) {
        let (tx, ty, tw, th) = self.geometry.tile_rect(pos, self.cols);
        (self.x + tx, self.y + ty, tw, th)
    }
    /// Tile index at an absolute point, if any.
    pub fn tile_index_at(&self, px: f32, py: f32) -> Option<usize> {
        self.geometry
            .tile_at(px - self.x, py - self.y, self.end - self.start, self.cols)
            .map(|pos| self.start + pos)
    }
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win(id: u64, title: &str, app: &str, ws: Option<usize>) -> WindowEntry {
        WindowEntry {
            id,
            title: title.into(),
            app: app.into(),
            workspace: ws,
            sticky: ws.is_none(),
            minimized: false,
            urgent: false,
        }
    }
    fn session(prefs: SwitcherPrefs) -> SwitcherSession {
        let windows = vec![
            win(1, "Files - Home", "crabbyfiles", Some(0)),
            win(2, "Terminal", "terminal", Some(0)),
            win(3, "Docs - Crabby", "browser", Some(1)),
            win(4, "Files - Downloads", "crabbyfiles", Some(0)),
            win(5, "Mail", "mail", None),
        ];
        // MRU: 1 focused, then 2, 3, 4, 5.
        SwitcherSession::begin(
            windows,
            vec![1, 2, 3, 4, 5],
            0,
            Some(1),
            prefs,
            false,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn first_tab_lands_on_previous_and_cycles() {
        let mut s = session(SwitcherPrefs::default());
        assert_eq!(s.selected_tile().unwrap().window_id, 2);
        assert_eq!(s.handle_key(SwitcherKey::Tab, 1_100), SwitcherIntent::Stay);
        assert_eq!(s.selected_tile().unwrap().window_id, 3);
        s.handle_key(SwitcherKey::ShiftTab, 1_100);
        assert_eq!(s.selected_tile().unwrap().window_id, 2);
        // Wrap around both ends.
        for _ in 0..4 {
            s.handle_key(SwitcherKey::Tab, 1_100);
        }
        assert_eq!(s.selected_tile().unwrap().window_id, 1);
        assert_eq!(
            s.handle_key(SwitcherKey::Enter, 1_200),
            SwitcherIntent::Commit(1)
        );
    }

    #[test]
    fn quick_tap_commits_previous_without_showing() {
        let mut s = session(SwitcherPrefs::default());
        assert!(!s.strip_shown());
        assert_eq!(
            s.handle_key(SwitcherKey::ModifierReleased, 1_100),
            SwitcherIntent::Commit(2)
        );
        // After cycling, release commits the selection.
        let mut s = session(SwitcherPrefs::default());
        s.handle_key(SwitcherKey::Tab, 1_050);
        assert!(s.strip_shown());
        assert_eq!(
            s.handle_key(SwitcherKey::ModifierReleased, 1_400),
            SwitcherIntent::Commit(3)
        );
    }

    #[test]
    fn reverse_begin_lands_on_least_recent() {
        let windows = vec![win(1, "A", "a", Some(0)), win(2, "B", "b", Some(0))];
        let s = SwitcherSession::begin(
            windows,
            vec![1, 2],
            0,
            Some(1),
            SwitcherPrefs::default(),
            true,
            0,
        )
        .unwrap();
        assert_eq!(s.selected_tile().unwrap().window_id, 2);
        assert!(SwitcherSession::begin(
            vec![],
            vec![],
            0,
            None,
            SwitcherPrefs::default(),
            false,
            0
        )
        .is_none());
    }

    #[test]
    fn scopes_filter_windows() {
        let mut prefs = SwitcherPrefs::default();
        prefs.scope = SwitcherScope::CurrentWorkspace;
        let s = session(prefs);
        let ids: Vec<u64> = s.tiles().iter().map(|t| t.window_id).collect();
        assert_eq!(ids, vec![1, 2, 4, 5]); // ws0 + sticky, MRU order
        let mut s = session(SwitcherPrefs::default());
        s.set_scope(SwitcherScope::App);
        let ids: Vec<u64> = s.tiles().iter().map(|t| t.window_id).collect();
        assert_eq!(ids, vec![1, 4]); // crabbyfiles windows only
    }

    #[test]
    fn type_to_filter_and_two_stage_escape() {
        let mut s = session(SwitcherPrefs::default());
        let before = s.selected_tile().unwrap().window_id;
        for c in "files".chars() {
            s.handle_key(SwitcherKey::Char(c), 1_100);
        }
        assert_eq!(s.tiles().len(), 2);
        assert_eq!(
            s.handle_key(SwitcherKey::Escape, 1_100),
            SwitcherIntent::Stay
        );
        assert_eq!(s.tiles().len(), 5);
        // Clearing the filter restores the pre-filter selection.
        assert_eq!(s.selected_tile().unwrap().window_id, before);
        assert_eq!(
            s.handle_key(SwitcherKey::Escape, 1_100),
            SwitcherIntent::Cancel
        );
        // Backspace widens.
        let mut s = session(SwitcherPrefs::default());
        for c in "mailx".chars() {
            s.handle_key(SwitcherKey::Char(c), 1_100);
        }
        assert_eq!(s.tiles().len(), 0);
        s.handle_key(SwitcherKey::Backspace, 1_100);
        assert_eq!(s.tiles().len(), 1);
    }

    #[test]
    fn grouping_and_expand() {
        let mut prefs = SwitcherPrefs::default();
        prefs.grouping = SwitcherGrouping::ByApp;
        let mut s = session(prefs);
        assert_eq!(s.tiles().len(), 4);
        let files = s.tiles().iter().find(|t| t.app == "crabbyfiles").unwrap();
        assert_eq!(files.group_ids, vec![1, 4]);
        // Select the grouped tile and Enter expands it.
        let idx = s
            .tiles()
            .iter()
            .position(|t| t.app == "crabbyfiles")
            .unwrap();
        s.click_tile(idx);
        assert!(matches!(
            s.handle_key(SwitcherKey::Enter, 1_100),
            SwitcherIntent::ExpandApp(1)
        ));
        assert_eq!(s.tiles().len(), 2);
        assert_eq!(s.scope(), SwitcherScope::App);
    }

    #[test]
    fn close_and_minimize_intents() {
        let mut s = session(SwitcherPrefs::default());
        assert_eq!(
            s.handle_key(SwitcherKey::Char('m'), 1_100),
            SwitcherIntent::MinimizeWindow(2)
        );
        assert_eq!(
            s.handle_key(SwitcherKey::Delete, 1_100),
            SwitcherIntent::CloseWindow(2)
        );
        assert_eq!(s.tiles().len(), 4);
        assert!(s.tiles().iter().all(|t| t.window_id != 2));
    }

    #[test]
    fn grid_navigation_and_geometry() {
        let mut s = session(SwitcherPrefs::default());
        s.set_viewport_width(800.0);
        // Default 220px thumbnails: 236px tiles, 3 across.
        assert_eq!(s.columns(), 3);
        s.handle_key(SwitcherKey::Home, 0);
        s.handle_key(SwitcherKey::Down, 0);
        assert_eq!(s.selected(), 3);
        s.handle_key(SwitcherKey::Up, 0);
        assert_eq!(s.selected(), 0);
        s.handle_key(SwitcherKey::Digit(3), 0);
        assert_eq!(s.selected(), 2);
        let (x, y, w, h) = strip_rect(1920.0, 1080.0, 5, 4);
        assert!(x > 0.0 && y > 0.0 && w < 1920.0 && h < 1080.0);
        let (tx, ty, _, _) = tile_rect(4, 4);
        assert_eq!(tile_at(tx + 5.0, ty + 5.0, 5, 4), Some(4));
        assert_eq!(tile_at(0.0, 0.0, 5, 4), None); // header band
        assert_eq!(columns_for_width(320.0, 5), 1);
        assert_eq!(columns_for_width(4000.0, 20), 8);
    }

    #[test]
    fn prefs_round_trip_and_corruption_tolerance() {
        let prefs = SwitcherPrefs {
            scope: SwitcherScope::CurrentWorkspace,
            grouping: SwitcherGrouping::ByApp,
            include_minimized: false,
            quick_switch_ms: 250,
            order: SwitcherOrder::Alphabetical,
            wrap_around: false,
            show_thumbnails: false,
            thumbnail_width_px: 320,
        };
        assert_eq!(SwitcherPrefs::from_text(&prefs.to_text()), prefs);
        let bad = SwitcherPrefs::from_text("scope=nope\nquick_switch_ms=99999\ngarbage\n");
        assert_eq!(bad.scope, SwitcherScope::All);
        assert_eq!(bad.quick_switch_ms, 2_000);
    }

    #[test]
    fn minimized_exclusion_and_status_line() {
        let mut windows = vec![win(1, "A", "a", Some(0)), win(2, "B", "b", Some(0))];
        windows[1].minimized = true;
        let mut prefs = SwitcherPrefs::default();
        prefs.include_minimized = false;
        let s = SwitcherSession::begin(windows, vec![1, 2], 0, Some(1), prefs, false, 0).unwrap();
        assert_eq!(s.tiles().len(), 1);
        assert!(s.status_line().contains("All windows: 1 window"));
        assert!(s.tiles()[0].a11y_label(0, 1).contains("workspace 1"));
    }
    #[test]
    fn strip_layout_windows_and_hit_tests() {
        // 30 windows, narrow viewport: layout windows around
        // the selection and hit-testing agrees with drawing.
        let windows: Vec<WindowEntry> = (1..=30)
            .map(|i| win(i, &format!("Window {i}"), "app", Some(0)))
            .collect();
        let mru: Vec<u64> = (1..=30).collect();
        let mut s =
            SwitcherSession::begin(windows, mru, 0, Some(1), SwitcherPrefs::default(), false, 0)
                .unwrap();
        s.set_viewport_width(800.0);
        for _ in 0..20 {
            s.handle_key(SwitcherKey::Tab, 0);
        }
        let layout = StripLayout::for_session(&s, 800.0, 600.0);
        assert!(layout.start <= s.selected() && s.selected() < layout.end);
        assert!(layout.end - layout.start <= layout.cols * MAX_STRIP_ROWS);
        assert!(layout.x >= 0.0 && layout.y >= 0.0);
        assert!(layout.x + layout.w <= 800.0 + 0.1);
        assert!(layout.y + layout.h <= 600.0 + 0.1);
        let pos = s.selected() - layout.start;
        let (tx, ty, tw, th) = layout.tile_abs(pos);
        assert_eq!(
            layout.tile_index_at(tx + tw / 2.0, ty + th / 2.0),
            Some(s.selected())
        );
        // Header band is not a tile.
        assert_eq!(layout.tile_index_at(layout.x + 20.0, layout.y + 10.0), None);
        assert_eq!(visible_window(0, 5, 10), (0, 5));
        assert_eq!(visible_window(9, 10, 4), (6, 10));
        assert_eq!(rows_for_height(800.0), 3);
        assert_eq!(rows_for_height(300.0), 1);
    }

    #[test]
    fn closing_last_tile_still_reports_close() {
        let windows = vec![win(1, "Only", "app", Some(0))];
        let mut s = SwitcherSession::begin(
            windows,
            vec![1],
            0,
            Some(1),
            SwitcherPrefs::default(),
            false,
            0,
        )
        .unwrap();
        assert_eq!(
            s.handle_key(SwitcherKey::Delete, 0),
            SwitcherIntent::CloseWindow(1)
        );
        assert!(s.tiles().is_empty());
    }

    #[test]
    fn thumbnail_gate_is_honest() {
        assert!(thumbnail_availability(true, true).is_live());
        let no_channel = thumbnail_availability(false, true);
        assert!(!no_channel.is_live());
        assert!(no_channel.label().contains("compositor"));
        let off = thumbnail_availability(true, false);
        assert!(!off.is_live());
        assert!(off.label().contains("off in Settings"));
    }

    #[test]
    fn thumbnail_channel_probe_is_honest() {
        let none = probe_thumbnail_channel(ThumbnailProbe::default());
        assert!(!none.is_connected());
        assert!(none.reason().contains("compositor capture channel"));
        let wayland = probe_thumbnail_channel(ThumbnailProbe {
            wayland_display: true,
            ..Default::default()
        });
        assert!(!wayland.is_connected());
        assert!(wayland.reason().contains("portal"));
        let x11 = probe_thumbnail_channel(ThumbnailProbe {
            x11_display: true,
            ..Default::default()
        });
        assert!(!x11.is_connected());
        assert!(x11.reason().contains("X11"));
        let crabby = probe_thumbnail_channel(ThumbnailProbe {
            crabby_compositor: true,
            ..Default::default()
        });
        assert!(crabby.is_connected());
        // Preference off wins even with a live channel; on
        // with no channel labels the channel, not the pref.
        assert!(!thumbnail_availability_for(crabby, false).is_live());
        assert!(thumbnail_availability_for(crabby, true).is_live());
        let gated = thumbnail_availability_for(wayland, true);
        assert!(!gated.is_live());
        assert!(gated.label().contains("portal"));
    }

    #[test]
    fn alt_tab_prefs_parse_overrides() {
        let store: std::collections::HashMap<&str, &str> = [
            ("ext.multitasking.alt_tab.enabled", "on"),
            ("ext.multitasking.alt_tab.scope", "Current desktop"),
            ("ext.multitasking.alt_tab.order", "Alphabetical"),
            ("ext.multitasking.alt_tab.show_thumbnails", "off"),
            ("ext.multitasking.alt_tab.thumbnail_width_px", "320 px"),
            ("ext.multitasking.alt_tab.delay_ms", "250 ms"),
            ("ext.multitasking.alt_tab.wrap_around", "off"),
            ("ext.multitasking.alt_tab.include_minimized", "false"),
        ]
        .into_iter()
        .collect();
        let prefs = AltTabPrefs::from_overrides(|k| store.get(k).copied());
        assert_eq!(prefs.scope, SwitcherScope::CurrentWorkspace);
        assert_eq!(prefs.order, SwitcherOrder::Alphabetical);
        assert!(!prefs.show_thumbnails);
        assert_eq!(prefs.thumbnail_width_px, 320);
        assert_eq!(prefs.delay_ms, 250);
        assert!(!prefs.wrap_around);
        assert!(!prefs.include_minimized);
        let mut sp = SwitcherPrefs::default();
        prefs.apply_to(&mut sp);
        assert_eq!(sp.quick_switch_ms, 250);
        assert!(!sp.show_thumbnails);
        // Garbage overrides fall back field by field.
        let bad = AltTabPrefs::from_overrides(|_| Some("banana"));
        assert_eq!(bad, AltTabPrefs::default());
        let none = AltTabPrefs::from_overrides(|_| None);
        assert_eq!(none, AltTabPrefs::default());
    }

    #[test]
    fn order_and_wrap_preferences_drive_session() {
        let windows = vec![
            win(1, "Zeta", "beta", Some(0)),
            win(2, "Alpha", "alpha", Some(0)),
            win(3, "Mid", "beta", Some(0)),
        ];
        let mut prefs = SwitcherPrefs::default();
        prefs.order = SwitcherOrder::Alphabetical;
        let s = SwitcherSession::begin(windows.clone(), vec![3, 1, 2], 0, Some(3), prefs, false, 0)
            .unwrap();
        let ids: Vec<u64> = s.tiles().iter().map(|t| t.window_id).collect();
        assert_eq!(ids, vec![2, 3, 1]);
        prefs.order = SwitcherOrder::Creation;
        let s = SwitcherSession::begin(windows.clone(), vec![3, 1, 2], 0, Some(3), prefs, false, 0)
            .unwrap();
        let ids: Vec<u64> = s.tiles().iter().map(|t| t.window_id).collect();
        assert_eq!(ids, vec![1, 2, 3]);
        // Wrap off: cycling stops at both ends.
        prefs.order = SwitcherOrder::Mru;
        prefs.wrap_around = false;
        let mut s =
            SwitcherSession::begin(windows, vec![1, 2, 3], 0, Some(1), prefs, false, 0).unwrap();
        s.handle_key(SwitcherKey::End, 0);
        s.handle_key(SwitcherKey::Tab, 0);
        assert_eq!(s.selected(), 2);
        s.handle_key(SwitcherKey::Home, 0);
        s.handle_key(SwitcherKey::ShiftTab, 0);
        assert_eq!(s.selected(), 0);
    }

    #[test]
    fn live_prefs_resize_open_strip_and_keep_selection() {
        let mut s = session(SwitcherPrefs::default());
        s.set_viewport_width(1280.0);
        s.mark_shown();
        let before_cols = s.columns();
        let selected = s.selected_tile().unwrap().window_id;
        // External edit: much wider thumbnails.
        let alt = AltTabPrefs {
            thumbnail_width_px: 480,
            ..AltTabPrefs::default()
        };
        let out = s.apply_live_prefs(&alt);
        assert!(out.geometry_changed && !out.disabled && !out.empty);
        assert_eq!(s.geometry().plate_w, 480.0);
        assert!(s.columns() < before_cols, "wider tiles, fewer columns");
        assert_eq!(s.selected_tile().unwrap().window_id, selected);
        assert!(s.strip_shown());
        // Thumbnails off live: compact geometry.
        let alt = AltTabPrefs {
            show_thumbnails: false,
            ..AltTabPrefs::default()
        };
        let out = s.apply_live_prefs(&alt);
        assert!(out.geometry_changed);
        assert_eq!(s.geometry().tile_w, TILE_W);
        // Order change rebuilds tiles, selection follows window.
        let alt = AltTabPrefs {
            order: SwitcherOrder::Alphabetical,
            ..AltTabPrefs::default()
        };
        let out = s.apply_live_prefs(&alt);
        assert!(out.tiles_changed);
        assert_eq!(s.selected_tile().unwrap().window_id, selected);
        // Disabled is reported for the shell to close on.
        let alt = AltTabPrefs {
            enabled: false,
            ..AltTabPrefs::default()
        };
        assert!(s.apply_live_prefs(&alt).disabled);
    }

    #[test]
    fn live_prefs_respect_in_session_scope_and_filter() {
        let mut s = session(SwitcherPrefs::default());
        s.set_scope(SwitcherScope::App);
        for c in "files".chars() {
            s.handle_key(SwitcherKey::Char(c), 1_100);
        }
        let alt = AltTabPrefs {
            scope: SwitcherScope::CurrentWorkspace,
            thumbnail_width_px: 320,
            ..AltTabPrefs::default()
        };
        s.apply_live_prefs(&alt);
        assert_eq!(s.scope(), SwitcherScope::App, "Alt+` scope survives reload");
        assert_eq!(s.filter(), "files");
        assert!(s.tiles().iter().all(|t| t.app == "crabbyfiles"));
        // Unlocked scope follows Settings.
        let mut s = session(SwitcherPrefs::default());
        s.apply_live_prefs(&alt);
        assert_eq!(s.scope(), SwitcherScope::CurrentWorkspace);
    }

    #[test]
    fn thumbnail_frame_gate_and_validation() {
        let frame = ThumbnailFrame {
            window_id: 7,
            width: 320,
            height: 180,
            stride_bytes: 320 * 4,
            format: ThumbnailPixelFormat::Argb8888,
            byte_len: 320 * 4 * 180,
        };
        let gated = probe_thumbnail_channel(ThumbnailProbe {
            wayland_display: true,
            ..Default::default()
        });
        assert_eq!(
            accept_thumbnail_frame(gated, frame, 7),
            Err(ThumbnailReject::ChannelUnavailable)
        );
        // Socket present without handshake: still gated, sharper reason.
        let sock = probe_thumbnail_channel(ThumbnailProbe {
            compositor_socket_present: true,
            wayland_display: true,
            ..Default::default()
        });
        assert!(!sock.is_connected());
        assert!(sock.reason().contains("socket is present"));
        // X11 connects only with a window mapping.
        assert!(!probe_thumbnail_channel(ThumbnailProbe {
            x11_display: true,
            ..Default::default()
        })
        .is_connected());
        let x11 = probe_thumbnail_channel(ThumbnailProbe {
            x11_display: true,
            x11_window_mapping: true,
            ..Default::default()
        });
        assert!(x11.is_connected());
        assert_eq!(accept_thumbnail_frame(x11, frame, 7), Ok(frame));
        assert_eq!(
            accept_thumbnail_frame(x11, frame, 8),
            Err(ThumbnailReject::WrongWindow)
        );
        let mut bad = frame;
        bad.width = MAX_THUMBNAIL_WIDTH + 1;
        assert_eq!(
            accept_thumbnail_frame(x11, bad, 7),
            Err(ThumbnailReject::Oversized)
        );
        let mut bad = frame;
        bad.stride_bytes = 100;
        assert_eq!(
            accept_thumbnail_frame(x11, bad, 7),
            Err(ThumbnailReject::StrideTooSmall)
        );
        let mut bad = frame;
        bad.byte_len -= 4;
        assert_eq!(
            accept_thumbnail_frame(x11, bad, 7),
            Err(ThumbnailReject::ByteCountMismatch)
        );
        let mut bad = frame;
        bad.height = 0;
        assert_eq!(
            accept_thumbnail_frame(x11, bad, 7),
            Err(ThumbnailReject::Empty)
        );
    }

    #[test]
    fn thumbnail_width_drives_tile_geometry() {
        let geo = |px: u32, show: bool| {
            TileGeometry::from_prefs(SwitcherPrefs {
                thumbnail_width_px: px,
                show_thumbnails: show,
                ..SwitcherPrefs::default()
            })
        };
        // Plate is exactly the preferred width; tile adds inset.
        let d = geo(220, true);
        assert_eq!(d.plate_w, 220.0);
        assert_eq!(d.tile_w, 236.0);
        assert!((d.plate_h - 123.75).abs() < 0.01);
        assert!(d.title_baseline() < d.meta_baseline());
        assert!(d.meta_baseline() < d.tile_h);
        // Wider preference -> wider/taller tiles, fewer columns,
        // fewer rows; narrower -> the opposite.
        let wide = geo(480, true);
        let narrow = geo(96, true);
        assert!(wide.tile_w > d.tile_w && d.tile_w > narrow.tile_w);
        assert!(wide.tile_h > d.tile_h && d.tile_h > narrow.tile_h);
        assert!(wide.columns_for_width(1280.0, 20) < narrow.columns_for_width(1280.0, 20));
        assert!(wide.rows_for_height(800.0) <= narrow.rows_for_height(800.0));
        // Out-of-range prefs clamp to the Settings range.
        assert_eq!(geo(10, true).plate_w, 96.0);
        assert_eq!(geo(9_999, true).plate_w, 480.0);
        // Thumbnails off collapses to compact and ignores width.
        let off = geo(480, false);
        assert_eq!(off.tile_w, TILE_W);
        assert!(off.tile_h < d.tile_h);
        assert_eq!(off, geo(96, false));
        // A huge preference on a narrow display shrinks to fit
        // instead of overflowing the strip.
        let fit = wide.fit_viewport(400.0);
        assert!(fit.tile_w <= 400.0 - STRIP_PAD * 2.0 + 0.01);
        assert!(fit.plate_w < wide.plate_w);
        assert_eq!(wide.fit_viewport(1920.0), wide);
    }

    #[test]
    fn strip_layout_hit_tests_at_thumbnail_widths() {
        for px in [96u32, 220, 320, 480] {
            let prefs = SwitcherPrefs {
                thumbnail_width_px: px,
                ..SwitcherPrefs::default()
            };
            let s = session(prefs);
            let layout = StripLayout::for_session(&s, 1280.0, 800.0);
            assert_eq!(layout.geometry.plate_w, px as f32, "px={px}");
            assert!(layout.x >= 0.0 && layout.x + layout.w <= 1280.0 + 0.1);
            assert!(layout.y >= 0.0 && layout.y + layout.h <= 800.0 + 0.1);
            // Every visible tile hit-tests to itself at its
            // centre and just inside its corners; the gap
            // between tiles hits nothing.
            for pos in 0..(layout.end - layout.start) {
                let (tx, ty, tw, th) = layout.tile_abs(pos);
                assert_eq!(tw, layout.geometry.tile_w);
                assert_eq!(th, layout.geometry.tile_h);
                assert_eq!(
                    layout.tile_index_at(tx + tw / 2.0, ty + th / 2.0),
                    Some(layout.start + pos),
                    "px={px} pos={pos}"
                );
                assert_eq!(
                    layout.tile_index_at(tx + 1.0, ty + 1.0),
                    Some(layout.start + pos)
                );
                assert_eq!(
                    layout.tile_index_at(tx + tw - 1.0, ty + th - 1.0),
                    Some(layout.start + pos)
                );
            }
            if layout.cols > 1 {
                let (tx, ty, tw, th) = layout.tile_abs(0);
                assert_eq!(
                    layout.tile_index_at(tx + tw + TILE_GAP / 2.0, ty + th / 2.0),
                    None,
                    "gap must not hit a tile at px={px}"
                );
            }
            // Header/footer bands are never tiles.
            assert_eq!(layout.tile_index_at(layout.x + 20.0, layout.y + 10.0), None);
            assert_eq!(
                layout.tile_index_at(layout.x + 20.0, layout.y + layout.h - 10.0),
                None
            );
        }
        // Arrow navigation uses the same column count the
        // layout draws: wide thumbnails move Down by fewer.
        let mut wide = session(SwitcherPrefs {
            thumbnail_width_px: 480,
            ..SwitcherPrefs::default()
        });
        wide.set_viewport_width(1280.0);
        assert_eq!(wide.columns(), 2);
        wide.handle_key(SwitcherKey::Home, 0);
        wide.handle_key(SwitcherKey::Down, 0);
        assert_eq!(wide.selected(), 2);
    }

    #[test]
    fn grouping_switch_keeps_selection_and_prefs() {
        let mut s = session(SwitcherPrefs::default());
        // Selected is window 2 (terminal); grouping must keep it.
        let prefs = s.set_grouping(SwitcherGrouping::ByApp);
        assert_eq!(prefs.grouping, SwitcherGrouping::ByApp);
        assert_eq!(s.selected_tile().unwrap().window_id, 2);
        s.mark_minimized(2);
        assert!(s.selected_tile().unwrap().minimized);
    }

    #[test]
    fn lane5_hostile_snapshot_duplicates_orphans_grouping() {
        // Duplicate ids, duplicate/closed MRU, orphan workspace,
        // padded + empty app ids, in Creation order + ByApp
        // (the orders that previously duplicated tiles).
        let mut orphan = win(6, "Orphan", "", None);
        orphan.sticky = false;
        let windows = vec![
            win(1, "Files A", " files ", Some(0)),
            win(1, "Files A copy", "files", Some(0)),
            win(2, "Files B", "files", Some(0)),
            win(3, "NoApp A", "", Some(0)),
            orphan,
        ];
        let prefs = SwitcherPrefs {
            grouping: SwitcherGrouping::ByApp,
            order: SwitcherOrder::Creation,
            ..SwitcherPrefs::default()
        };
        let s = SwitcherSession::begin(windows, vec![2, 2, 999, 1], 0, Some(2), prefs, false, 0)
            .unwrap();
        // files group (1,2) + two separate no-app tiles.
        assert_eq!(s.tiles().len(), 3);
        assert_eq!(s.tiles()[0].group_ids, vec![1, 2]);
        assert_eq!(s.tiles()[1].group_ids, vec![3]);
        assert_eq!(s.tiles()[2].group_ids, vec![6]);
        // Focused 2 is inside the files group, so the first
        // selection is the next tile, not its own group.
        assert_eq!(s.selected_tile().unwrap().window_id, 3);
        // Orphan label is honest; sticky label unchanged.
        assert!(s.tiles()[2].a11y_label(2, 3).contains("workspace unknown"));
        let sticky = session(SwitcherPrefs::default());
        let mail = sticky.tiles().iter().find(|t| t.window_id == 5).unwrap();
        assert!(mail.a11y_label(0, 1).contains("on all workspaces"));
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_prefs_first_valid_canonical_and_forged_overlay() {
        let p = SwitcherPrefs::from_text("scope=workspace\nscope=app\n");
        assert_eq!(p.scope, SwitcherScope::CurrentWorkspace);
        let p = SwitcherPrefs::from_text(
            "scope=bogus\nscope=app\nquick_switch_ms=0250\nthumbnail_width_px=+300\n",
        );
        assert_eq!(p.scope, SwitcherScope::App);
        assert_eq!(p.quick_switch_ms, QUICK_SWITCH_MS);
        assert_eq!(p.thumbnail_width_px, 220);
        // Forged prefs export canonicalised.
        let mut forged = SwitcherPrefs::default();
        forged.quick_switch_ms = 99_999;
        forged.thumbnail_width_px = 0;
        let text = forged.to_text();
        assert!(text.contains("quick_switch_ms=2000"), "{text}");
        assert!(text.contains("thumbnail_width_px=96"), "{text}");
        // Forged overlay clamps like the parser does.
        let alt = AltTabPrefs {
            thumbnail_width_px: 0,
            delay_ms: 99_999,
            ..Default::default()
        };
        let mut prefs = SwitcherPrefs::default();
        alt.apply_to(&mut prefs);
        assert_eq!(prefs.thumbnail_width_px, 96);
        assert_eq!(prefs.quick_switch_ms, 1000);
        // Non-canonical stepper text falls back, never parses loose.
        let alt = AltTabPrefs::from_overrides(|k| {
            if k.ends_with("thumbnail_width_px") {
                Some("+300 px")
            } else {
                None
            }
        });
        assert_eq!(alt.thumbnail_width_px, 220);
        // a11y label at forged extremes does not overflow.
        let tile = SwitcherTile {
            window_id: 1,
            title: "T".into(),
            app: "A".into(),
            workspace: None,
            sticky: false,
            minimized: false,
            urgent: false,
            group_ids: vec![],
        };
        assert!(tile.a11y_label(usize::MAX, usize::MAX).contains("of"));
    }
}
