//! One tab's session: a profile shell on a real PTY feeding the
//! shared VT grid. Unix `forkpty`, Windows ConPTY (dynamically
//! loaded, so pre-1809 Windows reports honestly), stub elsewhere.
//! Adapted from the CrabbyFiles embedded terminal's PTY layer,
//! generalised from a fixed shell to program + args.
//!
//! Leap-2 session depth: custom (renamed) tab titles that OSC
//! titles no longer override, background activity/bell
//! tracking for the tab strip, respawn snapshots for
//! reopen-closed/duplicate-tab, and transcript /
//! last-command-output extraction for copy and export.
//!
//! Leap-6 host/input depth: the incremental mode tracker
//! (`crate::input`) runs over PTY output alongside the OSC
//! shell scanner, so DEC private modes (mouse/focus/sync),
//! kitty keyboard flags, modifyOtherKeys, notifications,
//! progress and dynamic colours are tracked per pane and
//! answered where the protocol has a reply channel.

use crate::announce::{AnnounceCategory, Announcer, Politeness};
use crate::bookmarks::BookmarkSet;
use crate::color_scheme::Rgb;
use crate::core::TermGrid;
use crate::host_osc::{
    parse_notification, parse_pointer_shape, parse_progress, HostColors, Notification,
    NotificationAssembler, NotificationGate, Progress,
};
use crate::input::{
    encode_focus, encode_mouse, InputModes, ModeEvent, ModeTracker, MouseEvent, MouseTracking,
    SyncOutput,
};
use crate::keyboard::{
    encode_modify_other_keys, encode_report, FunctionalKey, KeyEventType, KeyMods, KeyReport,
    KittyFlags, KittyStack, ModifyOtherKeys, ModifyOtherKeysCommand,
};
use crate::profiles::{ProfileKind, ResolvedProfile};
use crate::shell_integration::ShellIntegration;
use platform::{Key, Modifiers};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Geometry caps: the renderer is trusted, but a hand-built or
/// agent-driven size must not turn into a cols*rows allocation
/// (or overflow) in the grid. 1024x512 cells is far past any
/// real pane (an 8K-wide window at minimum font is ~800 cols).
pub const MAX_COLS: usize = 1024;
pub const MAX_ROWS: usize = 512;
/// PTY output drained per `poll`: a `yes`-style flood must not
/// monopolise one frame; the rest stays queued for the next
/// poll (the main loop polls every 50 ms). The reader channel
/// is likewise bounded, so a tab nobody polls applies
/// backpressure to the child instead of queueing without limit.
pub const MAX_POLL_BYTES: usize = 1024 * 1024;
const PTY_CHANNEL_CHUNKS: usize = 128;
/// Input waiting for a child that is not reading. Past this,
/// excess input is dropped rather than blocking the UI on a
/// full PTY buffer or growing without bound.
pub const MAX_WRITE_QUEUE: usize = 4 * 1024 * 1024;
/// Clipboard paste accepted in one go (truncated on a char
/// boundary past this; see README).
pub const MAX_PASTE_BYTES: usize = 1024 * 1024;
/// Largest OSC payload scanned for shell integration. OSC 7
/// percent-encoding can triple a 4 KiB cwd, so this is well
/// past the old 4 KiB scan cap that silently dropped long
/// directory reports. Must equal shell_integration's
/// `MAX_PAYLOAD_BYTES` dispatch cap — a payload scanned here
/// but refused there is a silent drop (asserted in tests).
const MAX_OSC_PAYLOAD: usize = 16 * 1024;
/// Output in a tab's first moments (the shell's startup
/// prompt after restore/duplicate) does not count as
/// background activity; only output after this age raises the
/// tab-strip activity/bell indicator.
pub const ACTIVITY_GRACE_MS: u64 = 1500;
/// Transcript export/copy cap. Scrollback itself is bounded
/// (2,000 lines), so this only bites at extreme grid widths;
/// the most recent lines are kept and truncation is reported.
pub const MAX_TRANSCRIPT_BYTES: usize = 4 * 1024 * 1024;
/// Desktop notifications queued per pane for the window to
/// drain. Past this the oldest is dropped: program output
/// must not accumulate unbounded host requests.
pub const MAX_PENDING_NOTIFICATIONS: usize = 16;

/// Everything needed to respawn a tab like this one: profile,
/// working directory and titles. Honest scope: the running
/// process, its state and the scrollback do not come back —
/// reopen/duplicate start a fresh shell in the same place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabSnapshot {
    pub kind: ProfileKind,
    pub cwd: PathBuf,
    /// Display title at snapshot time (for status notices).
    pub title: String,
    /// User-renamed title, restored as a custom title so the
    /// new shell's OSC titles do not override it either.
    pub custom_title: Option<String>,
}

/// Extracted plain text (transcript or one command's output),
/// with the bounds that were applied stated, not hidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedText {
    pub text: String,
    pub lines: usize,
    /// True when older lines were dropped to fit
    /// [`MAX_TRANSCRIPT_BYTES`].
    pub truncated: bool,
}

/// Join `lines[start..=end]` (clamped), trimming trailing
/// blank lines, keeping the most recent lines within the byte
/// cap. Control characters other than tab are stripped: grid
/// cells should not hold any, but an export file must never
/// carry escape bytes from hostile output.
fn extract_lines(lines: &[String], start: usize, end: usize) -> ExtractedText {
    if lines.is_empty() || start >= lines.len() {
        return ExtractedText {
            text: String::new(),
            lines: 0,
            truncated: false,
        };
    }
    let end = end.min(lines.len() - 1);
    let mut slice: Vec<String> = lines[start..=end]
        .iter()
        .map(|line| {
            line.chars()
                .filter(|&c| (c == '\t' || !c.is_control()) && !crate::proof3::is_spoof_format(c))
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect();
    while slice.last().is_some_and(|l| l.is_empty()) {
        slice.pop();
    }
    let mut truncated = false;
    let mut bytes: usize = slice.iter().map(|l| l.len() + 1).sum();
    while bytes > MAX_TRANSCRIPT_BYTES && slice.len() > 1 {
        bytes -= slice[0].len() + 1;
        slice.remove(0);
        truncated = true;
    }
    // A single line wider than the cap (hostile grid width)
    // keeps its tail on a char boundary.
    if bytes > MAX_TRANSCRIPT_BYTES {
        if let Some(line) = slice.first_mut() {
            let excess = line.len() + 1 - MAX_TRANSCRIPT_BYTES;
            let mut cut = excess.min(line.len());
            while cut < line.len() && !line.is_char_boundary(cut) {
                cut += 1;
            }
            *line = line[cut..].to_string();
            truncated = true;
        }
    }
    ExtractedText {
        lines: slice.len(),
        text: slice.join("\n"),
        truncated,
    }
}

fn clamp_geometry(cols: usize, rows: usize) -> (usize, usize) {
    (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS))
}

/// An image placement (sixel or kitty) intersecting the
/// visible window. `row` is the window row of the image top
/// (may be negative or past the bottom when partly scrolled
/// out; clip when drawing). Pixels are row-major, `None`
/// transparent, shared by `Arc` so a frame does not copy
/// them. Kitty placements carry a cell-box size (`disp_cols`/
/// `disp_rows`; `None` = native pixels, the sixel case), an
/// in-cell pixel offset and a z-index (negative = under text).
#[derive(Clone)]
pub struct ImageView {
    pub col: usize,
    pub row: isize,
    pub width: usize,
    pub height: usize,
    pub pixels: std::sync::Arc<[Option<foundation::Color>]>,
    pub disp_cols: Option<usize>,
    pub disp_rows: Option<usize>,
    pub offset_x: usize,
    pub offset_y: usize,
    pub z: i32,
}

#[derive(Clone, Copy)]
pub struct CellView {
    pub ch: char,
    pub fg: foundation::Color,
    pub bg: foundation::Color,
    pub bold: bool,
}

/// This machine's hostname, best-effort and cached, for
/// deciding whether a shell-reported cwd (OSC 7 names its
/// host) is local or belongs to an SSH remote. `None` when it
/// cannot be determined; the caller then cannot prove a report
/// remote and adopts it as before.
fn local_hostname() -> Option<&'static str> {
    static HOSTNAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    HOSTNAME
        .get_or_init(|| {
            for var in ["HOSTNAME", "COMPUTERNAME"] {
                if let Ok(value) = std::env::var(var) {
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .as_deref()
}

/// Program/cwd text bound for the status bar or the grid:
/// control and spoof-format characters neutralised and the
/// length capped, so a hostile program name, argument or
/// directory cannot inject escapes into host chrome or a
/// fake title into the grid's own message (proof round 7).
fn sanitize_spawn_text(text: &str) -> String {
    text.chars()
        .filter(|c| !crate::proof3::is_spoof_format(*c))
        .take(512)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub struct TabSession {
    pub kind: ProfileKind,
    pub(crate) grid: TermGrid,
    pty: Option<pty::PtySession>,
    pub scroll_offset: usize,
    pub cwd: PathBuf,
    pub status: String,
    pub exited: bool,
    last_size: (usize, usize),
    /// OSC 133/7 shell-integration state, fed by scanning PTY
    /// output before the grid consumes it (the grid itself only
    /// handles OSC titles).
    pub shell: ShellIntegration,
    /// Partial OSC sequence carried across PTY read chunks.
    osc_carry: Vec<u8>,
    /// Inside an over-cap OSC string that has not terminated
    /// yet: bytes are string content, not ground text, until
    /// BEL / ST / an aborting ESC.
    osc_overflow: bool,
    /// Inside a DCS/APC/PM/SOS string across chunks: payload
    /// bytes are not ground text (proof round 6).
    osc_in_string: bool,
    /// Inside a CSI sequence: an `ESC ]` there is CSI
    /// parameter/final bytes to the grid, not an OSC.
    osc_in_csi: bool,
    /// Input not yet accepted by the PTY (child not reading).
    /// Drained on `poll` and on every new write attempt; on
    /// Unix the master is non-blocking so this never stalls
    /// the UI thread.
    write_queue: VecDeque<u8>,
    /// Child process exit observed via waitpid/WaitForSingleObject
    /// (output may still be draining; `exited` is only set once
    /// the drain runs dry or EOF arrives).
    child_exited: bool,
    started: Instant,
    /// User-renamed title (Leap-2). While set, OSC titles from
    /// the program do not change the tab label.
    custom_title: Option<String>,
    /// Output arrived while this tab was not being looked at
    /// (the window clears it for the active/visible pane).
    unseen_output: bool,
    /// A standalone BEL arrived unseen (OSC terminators and
    /// string payloads do not count; see `BellScanner`).
    unseen_bell: bool,
    bell_scanner: BellScanner,
    /// Leap-6 input/host state (see module docs).
    pub input_modes: InputModes,
    pub kitty: KittyStack,
    pub modify_other_keys: ModifyOtherKeys,
    pub sync_output: SyncOutput,
    pub progress: Option<Progress>,
    pub announcer: Announcer,
    pub host_colors: HostColors,
    pub pointer_shape: Option<String>,
    mode_tracker: ModeTracker,
    notification_assembler: NotificationAssembler,
    notification_gate: NotificationGate,
    notifications: VecDeque<Notification>,
    /// Scrollback bookmarks (absolute lines, re-anchored when
    /// scrollback trims; see `bookmarks.rs`).
    pub bookmarks: BookmarkSet,
}

impl TabSession {
    /// Spawn `resolved` in `cwd`. `None` (profile not installed)
    /// still yields a tab whose grid explains what is missing and
    /// how to get it — never a silent shell substitution.
    pub fn spawn(
        kind: ProfileKind,
        resolved: Option<ResolvedProfile>,
        cwd: &Path,
        cols: usize,
        rows: usize,
    ) -> Self {
        // The resolved profile is what actually spawns;
        // storing a mismatched caller kind made snapshot()
        // respawn a different shell (proof25).
        let kind = resolved.as_ref().map(|p| p.kind).unwrap_or(kind);
        let (cols, rows) = clamp_geometry(cols, rows);
        // A restored cwd may have been deleted since the session
        // file was written. Spawn in the nearest existing
        // ancestor and report that, instead of the child
        // silently landing in the app's cwd while the status
        // bar claims the vanished directory.
        let cwd_buf = cwd
            .ancestors()
            .find(|p| p.is_dir())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| cwd.to_path_buf());
        let cwd = cwd_buf.as_path();
        let mut grid = TermGrid::new(cols, rows);
        let (pty, status, exited) = match resolved {
            Some(profile) => match pty::PtySession::spawn(&profile, cwd, cols, rows) {
                Ok(session) => (
                    Some(session),
                    format!(
                        "{} · {}",
                        sanitize_spawn_text(&profile.display()),
                        sanitize_spawn_text(&cwd.display().to_string())
                    ),
                    false,
                ),
                Err(e) => {
                    grid.feed(
                        format!(
                            "\x1b[1;31mCrabby Terminal\x1b[0m\r\nCould not start {}: {}\r\n",
                            sanitize_spawn_text(&profile.display()),
                            sanitize_spawn_text(&e.to_string())
                        )
                        .as_bytes(),
                    );
                    (None, format!("{} failed to start", kind.label()), true)
                }
            },
            None => {
                let hint = match kind {
                    ProfileKind::PowerShell => "Install PowerShell 7 (pwsh) and reopen this tab.",
                    ProfileKind::Bash => {
                        "Install bash (Git for Windows or WSL on Windows) and reopen this tab."
                    }
                };
                grid.feed(
                    format!(
                        "\x1b[1;33m{}\x1b[0m is not installed on this machine.\r\n{hint}\r\n",
                        kind.label()
                    )
                    .as_bytes(),
                );
                (None, format!("{} not installed", kind.label()), true)
            }
        };
        Self {
            kind,
            grid,
            pty,
            scroll_offset: 0,
            cwd: cwd.to_path_buf(),
            status,
            exited,
            last_size: (0, 0),
            shell: ShellIntegration::new(),
            osc_carry: Vec::new(),
            osc_overflow: false,
            osc_in_string: false,
            osc_in_csi: false,
            write_queue: VecDeque::new(),
            child_exited: false,
            started: Instant::now(),
            custom_title: None,
            unseen_output: false,
            unseen_bell: false,
            bell_scanner: BellScanner::default(),
            input_modes: InputModes::new(),
            kitty: KittyStack::new(),
            modify_other_keys: ModifyOtherKeys::OFF,
            sync_output: SyncOutput::new(),
            progress: None,
            announcer: Announcer::new(),
            // Pane foreground from the shared grid; the pane
            // surface is dark in every chrome theme. The
            // window may correct both via `set_default_colors`.
            host_colors: HostColors::new(Rgb::new(214, 222, 235), Rgb::new(16, 18, 24)),
            pointer_shape: None,
            mode_tracker: ModeTracker::new(),
            notification_assembler: NotificationAssembler::new(),
            notification_gate: NotificationGate::new(),
            notifications: VecDeque::new(),
            bookmarks: BookmarkSet::new(),
        }
    }

    /// Renderer-reported cell size in pixels (zoom-aware):
    /// stored in the grid for XTWINOPS 14/16 answers and
    /// pushed to the PTY winsize pixel fields, so a zoom
    /// change is visible to graphics clients even when the
    /// cell count happens not to change.
    pub fn set_cell_pixel_size(&mut self, w: usize, h: usize) {
        if self.grid.cell_pixel_size() == (w.clamp(1, 512), h.clamp(1, 512)) {
            return;
        }
        self.grid.set_cell_pixel_size(w, h);
        if let Some(pty) = &self.pty {
            let (cw, ch) = self.grid.cell_pixel_size();
            pty.resize(
                self.grid.cols,
                self.grid.rows,
                self.grid.cols * cw,
                self.grid.rows * ch,
            );
        }
    }
    pub fn cell_pixel_size(&self) -> (usize, usize) {
        self.grid.cell_pixel_size()
    }
    /// Feed query bytes (DA/DSR/XTWINOPS) through the grid and
    /// return the replies instead of writing them to the PTY.
    /// Screenshot QA uses this to show real replies; the live
    /// path is `feed_output`, which writes them back.
    pub fn probe_responses(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.grid.feed(bytes);
        self.grid.take_responses()
    }
    pub fn cols(&self) -> usize {
        self.grid.cols
    }
    pub fn rows(&self) -> usize {
        self.grid.rows
    }
    pub fn cursor(&self) -> (usize, usize, bool) {
        (
            self.grid.cursor_x,
            self.grid.cursor_y,
            self.grid.cursor_visible,
        )
    }
    pub fn scrollback_len(&self) -> usize {
        self.grid.scrollback_len()
    }
    /// Total scrollback lines the grid has dropped (cap
    /// eviction + ED 3 clear). Diff around `poll` to learn how
    /// far absolute line indices (selection, find) shifted.
    pub fn dropped_scrollback_lines(&self) -> usize {
        self.grid.dropped_scrollback_lines()
    }
    /// Visible row as owned cell views (the grid type itself is
    /// `pub(crate)` in the included module).
    pub fn visible_line(&self, offset: usize, row: usize) -> Option<Vec<CellView>> {
        // A stale offset (scrollback trimmed since it was set)
        // clamps to the oldest retained line instead of
        // rendering blank padding.
        let offset = offset.min(self.grid.scrollback_len());
        self.grid.visible_line(offset, row).map(|line| {
            line.iter()
                .map(|c| CellView {
                    ch: c.ch,
                    fg: c.fg,
                    bg: c.bg,
                    bold: c.bold,
                })
                .collect()
        })
    }
    /// Image placements (sixel + kitty, z-sorted) visible at
    /// scroll `offset`.
    pub fn visible_images(&self, offset: usize) -> Vec<ImageView> {
        let offset = offset.min(self.grid.scrollback_len());
        self.grid
            .visible_images(offset)
            .into_iter()
            .map(|v| ImageView {
                col: v.col,
                row: v.row,
                width: v.image.width,
                height: v.image.height,
                pixels: std::sync::Arc::clone(&v.image.pixels),
                disp_cols: v.disp_cols,
                disp_rows: v.disp_rows,
                offset_x: v.offset_x,
                offset_y: v.offset_y,
                z: v.z,
            })
            .collect()
    }
    pub fn image_count(&self) -> usize {
        self.grid.image_count()
    }
    pub fn title(&self) -> String {
        if let Some(custom) = &self.custom_title {
            return custom.clone();
        }
        // OSC titles are untrusted program output: strip control
        // characters (they would otherwise reach tab labels,
        // a11y names and logs verbatim) and cap the length.
        let cleaned: String = self
            .grid
            .title
            .chars()
            .filter(|c| !crate::proof3::is_spoof_format(*c))
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(256)
            .collect();
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            self.kind.label().to_string()
        } else {
            cleaned.to_string()
        }
    }

    /// The user-renamed title, if any.
    pub fn custom_title(&self) -> Option<&str> {
        self.custom_title.as_deref()
    }

    /// Rename the tab, or clear the rename with `None`/blank
    /// (OSC titles take over again). The name goes through the
    /// same sanitizer as OSC titles — a rename is typed text,
    /// but it reaches the same labels/a11y names and the
    /// session file. Returns the stored title, if any.
    pub fn set_custom_title(&mut self, title: Option<&str>) -> Option<&str> {
        self.custom_title = title.and_then(|raw| {
            if raw.trim().is_empty() {
                return None;
            }
            let cleaned = crate::tabs::sanitize_tab_title(raw, "");
            // sanitize falls back to "Terminal" when nothing
            // printable survives; that means no usable name,
            // i.e. clear — unless the user literally typed it.
            if cleaned == "Terminal" && raw.trim() != "Terminal" {
                None
            } else {
                Some(cleaned)
            }
        });
        self.custom_title.as_deref()
    }

    /// Respawn snapshot for reopen-closed / duplicate-tab.
    pub fn snapshot(&self) -> TabSnapshot {
        TabSnapshot {
            kind: self.kind,
            cwd: self.cwd.clone(),
            title: self.title(),
            custom_title: self.custom_title.clone(),
        }
    }

    /// Whether unseen output is waiting in this tab.
    pub fn has_unseen_output(&self) -> bool {
        self.unseen_output
    }
    /// Whether an unseen bell rang in this tab.
    pub fn has_unseen_bell(&self) -> bool {
        self.unseen_bell
    }
    /// The user is looking at this tab now; clear activity.
    pub fn mark_seen(&mut self) {
        self.unseen_output = false;
        self.unseen_bell = false;
    }

    /// The whole scrollback + live screen as plain text,
    /// trailing blank lines trimmed, most-recent lines kept
    /// within [`MAX_TRANSCRIPT_BYTES`].
    pub fn transcript(&self) -> ExtractedText {
        let lines = self.search_lines();
        if lines.is_empty() {
            return ExtractedText {
                text: String::new(),
                lines: 0,
                truncated: false,
            };
        }
        extract_lines(&lines, 0, lines.len() - 1)
    }

    /// The most recent finished command's output (shell
    /// integration OSC 133 output range), or the running
    /// command's output so far. `None` when the shell reports
    /// no marks or the command produced no output lines yet —
    /// the caller says so instead of copying nothing silently.
    /// The returned exit code is the finished command's, when
    /// the shell reported one.
    pub fn last_command_output(&self) -> Option<(ExtractedText, Option<i32>, bool)> {
        let lines = self.search_lines();
        if let Some(block) = self.shell.last_finished() {
            if let Some((start, end)) = block.output_range() {
                let text = extract_lines(&lines, start, end);
                if !text.text.is_empty() {
                    return Some((text, block.exit_code, false));
                }
            }
        }
        if let Some(block) = self.shell.running_block() {
            if let Some(start) = block.output_line {
                if !lines.is_empty() {
                    let text = extract_lines(&lines, start, lines.len() - 1);
                    if !text.text.is_empty() {
                        return Some((text, None, true));
                    }
                }
            }
        }
        None
    }

    /// Write the transcript to a fresh file in `dir`
    /// (`crabby-terminal-transcript-<unix-seconds>.txt`, `-1`,
    /// `-2`, … when taken; never overwrites), owner-only on
    /// Unix because scrollback can hold secrets. Returns the
    /// path and whether older lines were truncated away.
    pub fn export_transcript(&self, dir: &Path) -> Result<(PathBuf, bool), String> {
        if !dir.is_dir() {
            return Err(format!("{} is not a directory", dir.display()));
        }
        let transcript = self.transcript();
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut body = String::new();
        if transcript.truncated {
            body.push_str("[older scrollback lines truncated to fit the export cap]\n");
        }
        body.push_str(&transcript.text);
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        for attempt in 0..100u32 {
            let name = if attempt == 0 {
                format!("crabby-terminal-transcript-{secs}.txt")
            } else {
                format!("crabby-terminal-transcript-{secs}-{attempt}.txt")
            };
            let path = dir.join(name);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    use std::io::Write;
                    file.write_all(body.as_bytes())
                        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                    return Ok((path, transcript.truncated));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("cannot create {}: {e}", path.display()));
                }
            }
        }
        Err("could not find a free transcript file name".to_string())
    }

    /// Drain PTY output; sync grid+PTY size. True when changed.
    /// At most `MAX_POLL_BYTES` is fed per call; a flooding
    /// child leaves the rest queued (bounded channel) for the
    /// next poll instead of freezing the frame or growing
    /// memory without limit.
    pub fn poll(&mut self, cols: usize, rows: usize) -> bool {
        let mut dirty = false;
        if cols > 0 && rows > 0 {
            let (cols, rows) = clamp_geometry(cols, rows);
            if (cols, rows) != self.last_size {
                self.last_size = (cols, rows);
                self.grid.resize(cols, rows);
                self.scroll_offset = self.scroll_offset.min(self.grid.scrollback_len());
                if let Some(pty) = &self.pty {
                    let (cw, ch) = self.grid.cell_pixel_size();
                    pty.resize(cols, rows, cols * cw, rows * ch);
                }
                dirty = true;
            }
        }
        // Drain first (borrow rules), then feed.
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut eof = false;
        if let Some(pty) = &mut self.pty {
            let (taken, hit_eof) = take_poll_chunks(&pty.rx);
            chunks = taken;
            eof = hit_eof;
            if pty.poll_exited() && !self.child_exited {
                self.child_exited = true;
                dirty = true;
            }
        }
        let drained = !chunks.is_empty();
        for bytes in &chunks {
            self.feed_output(bytes);
            dirty = true;
        }
        // Child exit with nothing left to drain is final even
        // without EOF (a grandchild can hold the PTY open
        // forever; waiting for EOF would leave the tab claiming
        // a live shell and dirtying every poll).
        if (eof || (self.child_exited && !drained)) && !self.exited {
            self.exited = true;
            if self.started.elapsed().as_millis() as u64 >= ACTIVITY_GRACE_MS {
                self.unseen_output = true;
            }
            self.status = format!("{} exited", self.kind.label());
            dirty = true;
        }
        if self.flush_write_queue() {
            dirty = true;
        }
        dirty
    }

    /// Queue input for the PTY, atomically: a write that
    /// does not fit whole under `MAX_WRITE_QUEUE` queues
    /// nothing and returns 0 (proof24). Queueing a prefix
    /// and flushing before senders compared lengths meant
    /// a refused send still executed its first line / half
    /// an escape sequence in the shell. Returns bytes
    /// queued (`bytes.len()` or 0); senders reporting
    /// success must check this (proof round 6).
    fn queue_write(&mut self, bytes: &[u8]) -> usize {
        let room = MAX_WRITE_QUEUE.saturating_sub(self.write_queue.len());
        if bytes.len() > room {
            return 0;
        }
        self.write_queue.extend(bytes.iter().copied());
        bytes.len()
    }

    /// Push queued input at the PTY. True when bytes moved.
    /// With no PTY (missing profile / failed spawn) the queue
    /// is discarded: there is nowhere for it to go.
    fn flush_write_queue(&mut self) -> bool {
        if self.write_queue.is_empty() {
            return false;
        }
        let Some(pty) = &self.pty else {
            self.write_queue.clear();
            return false;
        };
        // Write from a contiguous slice; rotate once up front
        // rather than copying per partial write.
        let buf = self.write_queue.make_contiguous();
        let len = buf.len();
        let written = pty.write(buf);
        self.write_queue.drain(..written.min(len));
        written > 0
    }

    /// Feed raw PTY output: scan for OSC shell-integration
    /// sequences first (marks + cwd), then hand the bytes to
    /// the grid. Mark lines are absolute (scrollback + cursor
    /// row) at the start of the chunk, advanced by newlines
    /// preceding each sequence inside the chunk — exact for the
    /// common case of a prompt emitted at a line start,
    /// approximate mid-chunk when output scrolls (documented
    /// in shell_integration.rs). After the grid consumes the
    /// chunk, shell marks and a scrolled-up viewport are
    /// re-anchored by however many lines scrollback dropped.
    pub fn feed_output(&mut self, bytes: &[u8]) {
        // Background activity/bell for the tab strip. The
        // scanner runs on the raw chunk (its state carries
        // across chunks); startup output inside the grace
        // window does not raise the indicator.
        let bell = self.bell_scanner.scan(bytes);
        if !bytes.is_empty() && self.started.elapsed().as_millis() as u64 >= ACTIVITY_GRACE_MS {
            self.unseen_output = true;
            if bell {
                self.unseen_bell = true;
            }
        }
        self.track_input_modes(bytes);
        let mut buf = std::mem::take(&mut self.osc_carry);
        buf.extend_from_slice(bytes);
        let base_line = self.grid.scrollback_len() + self.grid.cursor_y;
        let now_ms = self.started.elapsed().as_millis() as u64;
        scan_osc(
            &buf,
            base_line,
            now_ms,
            &mut self.shell,
            &mut self.osc_carry,
            &mut self.osc_overflow,
            &mut self.osc_in_string,
            &mut self.osc_in_csi,
        );

        let retained_before = self.grid.scrollback_len();
        let dropped_before = self.grid.dropped_scrollback_lines();
        let total_before = retained_before + dropped_before;
        self.grid.feed(bytes);
        let retained_after = self.grid.scrollback_len();
        let dropped_delta = self
            .grid
            .dropped_scrollback_lines()
            .saturating_sub(dropped_before);
        if dropped_delta > 0 {
            // Prompt marks are absolute lines; without this they
            // drift by every evicted/cleared line and gutter
            // dots / jump-to-prompt land on the wrong text.
            self.shell.on_scrollback_trim(dropped_delta);
            self.bookmarks.on_lines_dropped(dropped_delta);
        }
        if self.scroll_offset > 0 {
            let total_after = retained_after + self.grid.dropped_scrollback_lines();
            if dropped_delta > total_after.saturating_sub(total_before) {
                // More dropped than pushed: ED 3 cleared the
                // scrollback the user was reading. Snap to the
                // live screen instead of pointing the offset at
                // unrelated new lines.
                self.scroll_offset = 0;
            } else {
                // Keep the same lines in view as new output
                // pushes scrollback up (eviction at the cap is
                // absorbed by the clamp to retained lines).
                let pushed = total_after.saturating_sub(total_before);
                self.scroll_offset = self
                    .scroll_offset
                    .saturating_add(pushed)
                    .min(retained_after);
            }
        }
        // Kitty graphics replies / DA / DSR / XTWINOPS answers
        // go back to the program that asked, in stream order
        // behind any input already queued.
        let responses = self.grid.take_responses();
        if !responses.is_empty() {
            self.queue_write(&responses);
            self.flush_write_queue();
        }
        // Adopt the shell-reported cwd only when it was reported
        // for this machine (an SSH session's OSC 7 names the
        // remote host) and is an absolute, control-free, bounded
        // path: OSC 7 is program output, and a relative or
        // crafted report must not redirect session restore / new
        // tabs or inject into the status bar.
        if self.shell.cwd_is_local(local_hostname()) {
            if let Some(cwd) = &self.shell.cwd {
                if adoptable_cwd(cwd) {
                    let cwd = PathBuf::from(cwd);
                    if cwd != self.cwd {
                        self.cwd = cwd;
                        if !self.exited {
                            self.status = format!(
                                "{} \u{b7} {}",
                                self.kind.label(),
                                sanitize_spawn_text(&self.cwd.display().to_string())
                            );
                        }
                    }
                }
            }
        }
    }

    /// Leap-6: consume mode/host events from one output chunk.
    /// Responses (kitty query, DECRQM, colour query,
    /// modifyOtherKeys query) are queued to the PTY in stream
    /// order; notifications/progress/announcements are stored
    /// for the window to drain.
    fn track_input_modes(&mut self, bytes: &[u8]) {
        let now_ms = self.started.elapsed().as_millis() as u64;
        let mut responses: Vec<u8> = Vec::new();
        for event in self.mode_tracker.feed(bytes) {
            match event {
                ModeEvent::DecMode { mode, set } => {
                    self.input_modes.apply_dec_mode(mode, set);
                    if mode == 2026 {
                        if set {
                            self.sync_output.begin(now_ms);
                        } else {
                            self.sync_output.end();
                        }
                    }
                }
                ModeEvent::DecrqmQuery { mode } => {
                    responses.extend_from_slice(&self.input_modes.decrqm_response(mode));
                }
                ModeEvent::Kitty(command) => {
                    if let Some(response) = self.kitty.apply(command) {
                        responses.extend_from_slice(&response);
                    }
                }
                ModeEvent::ModifyOtherKeys(command) => match command {
                    ModifyOtherKeysCommand::Set(level) => {
                        self.modify_other_keys = level;
                        self.input_modes.modify_other_keys = level.level();
                    }
                    ModifyOtherKeysCommand::Query => {
                        responses.extend_from_slice(&self.modify_other_keys.query_response());
                    }
                },
                ModeEvent::KeypadApplication(on) => {
                    self.input_modes.keypad_application = on;
                }
                ModeEvent::FullReset => {
                    self.input_modes.reset();
                    self.kitty.reset();
                    self.modify_other_keys = ModifyOtherKeys::OFF;
                    self.sync_output.reset();
                    self.progress = None;
                    self.host_colors.reset_all();
                }
                ModeEvent::Osc(payload) => {
                    self.handle_host_osc(&payload, now_ms, &mut responses);
                }
            }
        }
        if !responses.is_empty() {
            self.queue_write(&responses);
            self.flush_write_queue();
        }
    }

    fn handle_host_osc(&mut self, payload: &str, now_ms: u64, responses: &mut Vec<u8>) {
        if let Some(progress) = parse_progress(payload) {
            self.progress = if progress.is_active() {
                Some(progress)
            } else {
                None
            };
            return;
        }
        // Shared OSC grammar: `099;…` is the multipart
        // notification the classifiers say it is and must
        // reach the assembler, not the single-shot parser.
        let notification = if let Some(rest) = crate::proof2::split_osc_command(payload)
            .filter(|(command, _)| *command == 99)
            .map(|(_, rest)| rest)
        {
            self.notification_assembler.feed_osc99(rest)
        } else {
            parse_notification(payload)
        };
        if let Some(notification) = notification {
            self.announcer.announce(
                &notification.summary(),
                Politeness::Polite,
                AnnounceCategory::Notification,
                now_ms,
            );
            if self.notifications.len() >= MAX_PENDING_NOTIFICATIONS {
                self.notifications.pop_front();
            }
            self.notifications.push_back(notification);
            return;
        }
        if let Some(shape) = parse_pointer_shape(payload) {
            if shape != "?" {
                self.pointer_shape = Some(shape);
            }
            return;
        }
        let color_responses = self.host_colors.apply_payload(payload);
        responses.extend_from_slice(&color_responses);
    }

    /// Drain queued desktop notifications through the policy
    /// gate. `focused` is whether this pane is the one the
    /// user is looking at; refused notifications are dropped
    /// (and counted in the gate), never queued for later.
    pub fn drain_notifications(&mut self, focused: bool, now_ms: u64) -> Vec<Notification> {
        let mut allowed = Vec::new();
        while let Some(notification) = self.notifications.pop_front() {
            if self
                .notification_gate
                .evaluate(&notification, focused, now_ms)
                .is_ok()
            {
                allowed.push(notification);
            }
        }
        allowed
    }

    pub fn pending_notifications(&self) -> usize {
        self.notifications.len()
    }

    /// Correct the default dynamic colours (OSC 10/11 query
    /// answers) to the window's actual pane colours.
    pub fn set_default_colors(&mut self, foreground: Rgb, background: Rgb) {
        self.host_colors.set_defaults(foreground, background);
    }

    /// One-line input/host summary for status and diagnostics.
    pub fn input_summary(&self) -> String {
        let kitty = self.kitty.current();
        if kitty.is_empty() {
            self.input_modes.summary()
        } else {
            format!(
                "{}, kitty-keyboard [{}]",
                self.input_modes.summary(),
                kitty.names().join(" ")
            )
        }
    }

    /// Whether input can actually reach a child: a PTY
    /// exists and the child has not exited. Mode negotiation
    /// alone (feed_output on a missing-profile tab) must not
    /// make senders report success for bytes that are
    /// discarded — the UI tells the user "Pasted" on
    /// paste_text's Some.
    fn can_send(&self) -> bool {
        self.pty.is_some() && !self.exited && !self.child_exited
    }

    /// Send one mouse event to the program, encoded under
    /// the modes it requested. False when the program did
    /// not ask for this class of event, or there is no live
    /// PTY to send it to.
    pub fn send_mouse(&mut self, event: &MouseEvent) -> bool {
        if !self.can_send() {
            return false;
        }
        let Some(bytes) = encode_mouse(&self.input_modes, event) else {
            return false;
        };
        let queued = self.queue_write(&bytes);
        self.flush_write_queue();
        queued == bytes.len()
    }

    /// Send a focus in/out report when the program enabled
    /// DECSET 1004. False when it did not ask.
    pub fn send_focus(&mut self, focused: bool) -> bool {
        if !self.can_send() {
            return false;
        }
        let Some(bytes) = encode_focus(&self.input_modes, focused) else {
            return false;
        };
        let queued = self.queue_write(&bytes);
        self.flush_write_queue();
        queued == bytes.len()
    }

    /// Whether the program asked for mouse reports (DECSET
    /// 1000/1002/1003). The window routes pointer events to
    /// the program then, keeping Shift as the selection
    /// bypass (the xterm convention).
    pub fn wants_mouse(&self) -> bool {
        self.input_modes.mouse_tracking != MouseTracking::Off
    }

    /// Whether wheel events should become cursor keys:
    /// alternate screen + DECSET 1007, and no mouse tracking
    /// (tracking wins when both are on, as in xterm).
    pub fn wants_alternate_scroll(&self) -> bool {
        self.input_modes.alternate_screen
            && self.input_modes.alternate_scroll
            && !self.wants_mouse()
    }

    /// Send `count` wheel-as-cursor-key presses (bounded by
    /// the caller). Honours DECCKM application cursor mode.
    /// True only when every press was queued for a live
    /// PTY: a dead tab (or a full write queue) must not
    /// swallow the wheel event as handled, or the caller
    /// never falls back to scrolling scrollback (proof
    /// round 8; the other senders learned this in rounds
    /// 5/6, this one and `send_text` were missed).
    pub fn send_wheel_keys(&mut self, down: bool, count: usize) -> bool {
        // Over-cap counts are refused whole, not truncated
        // to 64 while reporting success (proof22).
        if count == 0 || count > 64 || !self.can_send() {
            return false;
        }
        let key = if down { Key::Down } else { Key::Up };
        let mut all_queued = true;
        for _ in 0..count {
            if let Some(bytes) = encode_key(key, Modifiers::default(), &self.input_modes) {
                if self.queue_write(&bytes) != bytes.len() {
                    all_queued = false;
                }
            } else {
                all_queued = false;
            }
        }
        self.flush_write_queue();
        all_queued
    }

    /// Settings-panel notification switch: when off, queued
    /// notifications are dropped at drain time (counted as
    /// refused by the gate), never presented.
    pub fn set_notifications_enabled(&mut self, enabled: bool) {
        self.notification_gate.enabled = enabled;
    }

    pub fn notifications_enabled(&self) -> bool {
        self.notification_gate.enabled
    }

    /// Next accessibility announcement due now, on this
    /// session's own clock (the clock `feed_output` stamps
    /// announcements with).
    pub fn next_announcement(&mut self) -> Option<crate::announce::Announcement> {
        let now_ms = self.started.elapsed().as_millis() as u64;
        self.announcer.next(now_ms)
    }

    /// Key-release report for programs that negotiated kitty
    /// event-type reporting (flag 0b00010). Legacy encoding
    /// cannot express releases, so without the flag this
    /// sends nothing and returns false — never a fake press.
    pub fn send_key_release(&mut self, key: Key, mods: Modifiers) -> bool {
        if mods.meta || !self.can_send() {
            return false;
        }
        let flags = self.kitty.current();
        if !flags.contains(KittyFlags::REPORT_EVENT_TYPES) {
            return false;
        }
        let key_mods = KeyMods {
            shift: mods.shift,
            alt: mods.alt,
            ctrl: mods.ctrl,
            ..KeyMods::NONE
        };
        let codepoint = match key {
            Key::Char(c) => c.to_ascii_lowercase() as u32,
            Key::Space => ' ' as u32,
            Key::Enter => FunctionalKey::Enter.codepoint(),
            Key::Tab => FunctionalKey::Tab.codepoint(),
            Key::Backspace => FunctionalKey::Backspace.codepoint(),
            Key::Escape => FunctionalKey::Escape.codepoint(),
            _ => return false,
        };
        let mut report = KeyReport::new(codepoint, key_mods);
        report.event = KeyEventType::Release;
        let Some(bytes) = encode_report(&report, flags) else {
            return false;
        };
        let queued = self.queue_write(&bytes);
        self.flush_write_queue();
        queued == bytes.len()
    }

    /// Whether the foreground program in this pane enabled
    /// bracketed paste (DECSET 2004, tracked by the VT grid).
    pub fn bracketed_paste(&self) -> bool {
        self.grid.bracketed_paste
    }

    /// Paste clipboard text into this pane: wrapped in
    /// ESC[200~..ESC[201~ only when bracketed paste is on,
    /// otherwise the safe sanitized plain paste (newlines act as
    /// Enter). Returns `Some(bracketed)` when something was
    /// sent, `None` for a paste that sanitized to nothing.
    /// Input past `MAX_PASTE_BYTES` is refused whole
    /// (proof24): truncating and still returning `Some`
    /// claimed "Pasted" for a cut paste.
    pub fn paste_text(&mut self, text: &str) -> Option<bool> {
        if !self.can_send() || text.len() > MAX_PASTE_BYTES {
            return None;
        }
        let bracketed = self.grid.bracketed_paste;
        let prepared = crate::selection::prepare_paste(text, bracketed);
        if prepared.is_empty() {
            return None;
        }
        if self.send_text(&prepared) {
            Some(bracketed)
        } else {
            None
        }
    }

    /// True when every byte was queued for a live PTY;
    /// false when there is no live PTY to send to (missing
    /// profile / exited child — the queue would only be
    /// discarded by the flush) or the write queue was full
    /// and some/all of the text was dropped. Empty text is
    /// vacuously sent. A refused send does not snap the
    /// viewport to the live screen either.
    pub fn send_text(&mut self, text: &str) -> bool {
        if text.is_empty() {
            return true;
        }
        if !self.can_send() {
            return false;
        }
        self.scroll_offset = 0;
        let queued = self.queue_write(text.as_bytes());
        self.flush_write_queue();
        queued == text.len()
    }

    /// Key event to PTY bytes (printable text arrives via
    /// `send_text`). Shift+PageUp/Down scrolls scrollback.
    /// Modifiers are encoded xterm-style (`CSI 1;5C` for
    /// Ctrl+Right, `CSI 3;2~` for Shift+Delete, ESC prefix
    /// for Alt) instead of being silently dropped; Meta
    /// (Cmd/Win) combos are the app's, never the child's.
    pub fn send_key(&mut self, key: Key, mods: Modifiers) -> bool {
        if mods.meta {
            return false;
        }
        if mods.shift && !mods.ctrl && !mods.alt {
            match key {
                Key::PageUp => {
                    self.scroll_offset = self
                        .scroll_offset
                        .saturating_add(self.grid.rows)
                        .min(self.grid.scrollback_len());
                    return true;
                }
                Key::PageDown => {
                    self.scroll_offset = self.scroll_offset.saturating_sub(self.grid.rows);
                    return true;
                }
                _ => {}
            }
        }
        // Shift+PageUp/Down above is local scroll and stays
        // available without a PTY; byte-sending keys do not
        // report success when there is nowhere to send.
        if !self.can_send() {
            return false;
        }
        if let Some(bytes) = self.encode_negotiated_key(key, mods) {
            self.scroll_offset = 0;
            // The negotiated path must check the queue cap
            // like the legacy path below: a full queue
            // dropping the report is not a sent key.
            let queued = self.queue_write(&bytes);
            self.flush_write_queue();
            return queued == bytes.len();
        }
        let Some(bytes) = encode_key(key, mods, &self.input_modes) else {
            return false;
        };
        self.scroll_offset = 0;
        let queued = self.queue_write(&bytes);
        self.flush_write_queue();
        queued == bytes.len()
    }

    /// Kitty-keyboard / modifyOtherKeys encoding for the keys
    /// legacy encoding cannot express unambiguously (modified
    /// character keys, Enter/Tab/Backspace/Escape under
    /// report-all). Functional keys keep their legacy CSI
    /// forms, which are already unambiguous for presses; the
    /// platform layer does not deliver release events here.
    /// `None` falls through to the legacy encoder.
    fn encode_negotiated_key(&self, key: Key, mods: Modifiers) -> Option<Vec<u8>> {
        let flags = self.kitty.current();
        if flags.is_empty() && !self.modify_other_keys.is_on() {
            return None;
        }
        let key_mods = KeyMods {
            shift: mods.shift,
            alt: mods.alt,
            ctrl: mods.ctrl,
            ..KeyMods::NONE
        };
        // Plain/shifted text keys arrive again as a Text
        // event, which the window sends via `send_text`;
        // reporting them here too would double the input.
        // They stay on the text path even under report-all
        // until the window routes text through this encoder.
        if matches!(key, Key::Char(_) | Key::Space) && !key_mods.needs_disambiguation() {
            return None;
        }
        let (codepoint, shifted) = match key {
            Key::Char(c) => {
                let shifted = if mods.shift && c.is_ascii_lowercase() {
                    Some(c.to_ascii_uppercase() as u32)
                } else {
                    None
                };
                (c.to_ascii_lowercase() as u32, shifted)
            }
            Key::Space => (' ' as u32, None),
            Key::Enter => (FunctionalKey::Enter.codepoint(), None),
            Key::Tab => (FunctionalKey::Tab.codepoint(), None),
            Key::Backspace => (FunctionalKey::Backspace.codepoint(), None),
            Key::Escape => (FunctionalKey::Escape.codepoint(), None),
            _ => return None,
        };
        if !flags.is_empty() {
            let mut report = KeyReport::new(codepoint, key_mods);
            report.shifted = shifted;
            report.event = KeyEventType::Press;
            // Enter/Tab/Backspace/Escape are functional keys:
            // only report-all (or a disambiguating modifier)
            // moves them off their legacy bytes.
            let functional = FunctionalKey::from_codepoint(codepoint).is_some();
            if !functional
                || flags.contains(KittyFlags::REPORT_ALL_KEYS)
                || key_mods.needs_disambiguation()
            {
                if let Some(bytes) = encode_report(&report, flags) {
                    return Some(bytes);
                }
            }
        }
        encode_modify_other_keys(codepoint, key_mods, self.modify_other_keys)
    }

    /// Every line find can see, oldest scrollback first and the
    /// live screen last, as plain text (trailing blanks trimmed).
    /// Absolute line `i` here is what `search::SearchMatch::line`
    /// and [`Self::reveal_line`] speak in.
    pub fn search_lines(&self) -> Vec<String> {
        let total = self.grid.scrollback_len() + self.grid.rows;
        (0..total)
            .map(|idx| {
                // Pick a scroll offset whose visible window
                // contains absolute line `idx`.
                let offset = (total - self.grid.rows)
                    .saturating_sub(idx)
                    .min(self.grid.scrollback_len());
                let start = total - self.grid.rows - offset;
                self.grid
                    .visible_line(offset, idx - start)
                    .map(|line| {
                        line.iter()
                            .map(|c| c.ch)
                            .collect::<String>()
                            .trim_end()
                            .to_string()
                    })
                    .unwrap_or_default()
            })
            .collect()
    }

    /// Scroll so absolute line `idx` (see [`Self::search_lines`])
    /// is visible, a third of the way down the pane when it is
    /// in scrollback; live-screen lines snap back to the bottom.
    pub fn reveal_line(&mut self, idx: usize) {
        let total = self.grid.scrollback_len() + self.grid.rows;
        if idx >= total.saturating_sub(self.grid.rows) {
            self.scroll_offset = 0;
            return;
        }
        let desired_start = idx.saturating_sub(self.grid.rows / 3);
        self.scroll_offset = (total - self.grid.rows)
            .saturating_sub(desired_start)
            .min(self.grid.scrollback_len());
    }

    /// Absolute line index of the top visible row, for mapping
    /// find matches onto painted rows.
    pub fn top_line(&self) -> usize {
        let offset = self.scroll_offset.min(self.grid.scrollback_len());
        self.grid.scrollback_len() - offset
    }

    pub fn scroll_by(&mut self, lines: isize) {
        let max = self.grid.scrollback_len() as isize;
        self.scroll_offset = (self.scroll_offset as isize)
            .saturating_add(lines)
            .clamp(0, max) as usize;
    }
}

/// Standalone-BEL scanner for the background-tab bell
/// indicator. A BEL that terminates an OSC string, or sits
/// inside a DCS/APC/PM/SOS string payload (sixel/kitty data),
/// is not a bell; a BEL in ground text or inside a CSI
/// sequence (C0 controls execute there) is. State carries
/// across PTY read chunks, so a sequence split at any byte
/// still classifies correctly.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum BellState {
    #[default]
    Ground,
    Esc,
    Csi,
    /// OSC string: BEL terminates, ESC may start ST.
    Osc,
    /// DCS/APC/PM/SOS string: only ST (ESC \\) terminates.
    Str,
    EscInOsc,
    EscInStr,
    /// ESC ( / ) / * / + / # …: one more byte to consume.
    Charset,
}

#[derive(Default)]
struct BellScanner {
    state: BellState,
}

impl BellScanner {
    /// True when `bytes` contains at least one standalone BEL.
    fn scan(&mut self, bytes: &[u8]) -> bool {
        let mut bell = false;
        for &b in bytes {
            self.state = match self.state {
                BellState::Ground => match b {
                    0x07 => {
                        bell = true;
                        BellState::Ground
                    }
                    0x1b => BellState::Esc,
                    _ => BellState::Ground,
                },
                BellState::Esc => Self::after_esc(b),
                // Mirror the grid (proof rounds 6/8): ESC
                // and CAN/SUB inside a CSI are parameter
                // bytes there, so `CSI … ESC ] … BEL` ends
                // the CSI at `]` and the BEL is standalone;
                // CAN/SUB *do* abort OSC/DCS/APC/PM/SOS
                // strings, so a BEL after the abort is a
                // bell, not a terminator/payload. The old
                // scanner had both backwards and could
                // swallow every later bell inside a string
                // the grid had already abandoned.
                BellState::Csi => match b {
                    0x07 => {
                        bell = true;
                        BellState::Csi
                    }
                    0x40..=0x7e => BellState::Ground,
                    _ => BellState::Csi,
                },
                BellState::Osc => match b {
                    0x07 => BellState::Ground,
                    0x1b => BellState::EscInOsc,
                    0x18 | 0x1a => BellState::Ground,
                    _ => BellState::Osc,
                },
                BellState::Str => match b {
                    0x1b => BellState::EscInStr,
                    0x18 | 0x1a => BellState::Ground,
                    _ => BellState::Str,
                },
                BellState::EscInOsc | BellState::EscInStr => {
                    if b == b'\\' {
                        BellState::Ground
                    } else {
                        // Aborted string; the ESC opens a new
                        // escape with this byte.
                        Self::after_esc(b)
                    }
                }
                // The grid consumes the charset final byte
                // even when it is ESC: `ESC ( ESC ] … BEL`
                // is ground text and a bell, not an OSC.
                BellState::Charset => BellState::Ground,
            };
        }
        bell
    }

    fn after_esc(b: u8) -> BellState {
        match b {
            b'[' => BellState::Csi,
            b']' => BellState::Osc,
            b'P' | b'X' | b'^' | b'_' => BellState::Str,
            b'(' | b')' | b'*' | b'+' | b'#' => BellState::Charset,
            // ESC ESC is a dead escape in the grid (the
            // second ESC is the escape's final byte), so
            // what follows is ground text.
            _ => BellState::Ground,
        }
    }
}

/// xterm key encoding. `None` for keys the text path owns
/// (plain/shifted characters and space) and unknown keys.
fn encode_key(key: Key, mods: Modifiers, modes: &InputModes) -> Option<Vec<u8>> {
    // xterm modifier parameter: 1 + shift(1) + alt(2) + ctrl(4).
    let modifier = 1 + mods.shift as u8 + 2 * mods.alt as u8 + 4 * mods.ctrl as u8;
    let modified = modifier > 1;
    let csi_final = |final_byte: u8| -> Vec<u8> {
        if modified {
            format!("\x1b[1;{}{}", modifier, final_byte as char).into_bytes()
        } else {
            vec![0x1b, b'[', final_byte]
        }
    };
    let csi_tilde = |n: u8| -> Vec<u8> {
        if modified {
            format!("\x1b[{n};{modifier}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let alt_prefix = |mut bytes: Vec<u8>| -> Vec<u8> {
        if mods.alt {
            bytes.insert(0, 0x1b);
        }
        bytes
    };
    Some(match key {
        Key::Enter => alt_prefix(vec![b'\r']),
        Key::Backspace if mods.ctrl => alt_prefix(vec![0x08]),
        Key::Backspace => alt_prefix(vec![0x7f]),
        Key::Tab if mods.shift => b"\x1b[Z".to_vec(),
        Key::Tab => alt_prefix(vec![b'\t']),
        Key::Escape => alt_prefix(vec![0x1b]),
        // DECCKM application cursor mode: unmodified cursor
        // keys use SS3 form (ESC O A); modified keys keep the
        // CSI modifier form, as xterm does.
        Key::Up if modes.cursor_keys_application && !modified => b"\x1bOA".to_vec(),
        Key::Down if modes.cursor_keys_application && !modified => b"\x1bOB".to_vec(),
        Key::Right if modes.cursor_keys_application && !modified => b"\x1bOC".to_vec(),
        Key::Left if modes.cursor_keys_application && !modified => b"\x1bOD".to_vec(),
        Key::Home if modes.cursor_keys_application && !modified => b"\x1bOH".to_vec(),
        Key::End if modes.cursor_keys_application && !modified => b"\x1bOF".to_vec(),
        Key::Up => csi_final(b'A'),
        Key::Down => csi_final(b'B'),
        Key::Right => csi_final(b'C'),
        Key::Left => csi_final(b'D'),
        Key::Home => csi_final(b'H'),
        Key::End => csi_final(b'F'),
        Key::Delete => csi_tilde(3),
        Key::PageUp => csi_tilde(5),
        Key::PageDown => csi_tilde(6),
        Key::F(n @ 1..=4) if modified => csi_final(b'P' + n - 1),
        Key::F(1) => b"\x1bOP".to_vec(),
        Key::F(2) => b"\x1bOQ".to_vec(),
        Key::F(3) => b"\x1bOR".to_vec(),
        Key::F(4) => b"\x1bOS".to_vec(),
        Key::F(n @ 5..=12) => csi_tilde([15, 17, 18, 19, 20, 21, 23, 24][(n - 5) as usize]),
        Key::Char(c) if mods.ctrl => {
            let lower = c.to_ascii_lowercase();
            let byte = match lower {
                'a'..='z' => lower as u8 - b'a' + 1,
                '[' => 0x1b,
                '\\' => 0x1c,
                ']' => 0x1d,
                '^' => 0x1e,
                '_' | '-' => 0x1f,
                '@' | ' ' => 0,
                '?' => 0x7f,
                _ => return None,
            };
            alt_prefix(vec![byte])
        }
        Key::Char(c) if mods.alt => {
            let mut bytes = vec![0x1b];
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            bytes
        }
        Key::Space if mods.ctrl => alt_prefix(vec![0]),
        Key::Space if mods.alt => vec![0x1b, b' '],
        _ => return None,
    })
}

/// Take queued PTY chunks up to the per-poll byte budget.
/// An empty chunk is the reader's EOF marker. At least one
/// chunk is always taken so an oversized single chunk cannot
/// wedge the drain.
fn take_poll_chunks(rx: &std::sync::mpsc::Receiver<Vec<u8>>) -> (Vec<Vec<u8>>, bool) {
    let mut chunks = Vec::new();
    let mut total = 0usize;
    loop {
        if total >= MAX_POLL_BYTES {
            return (chunks, false);
        }
        match rx.try_recv() {
            Ok(bytes) if bytes.is_empty() => return (chunks, true),
            Ok(bytes) => {
                total += bytes.len();
                chunks.push(bytes);
            }
            Err(_) => return (chunks, false),
        }
    }
}

/// Whether an OSC 7 report may become the tab's cwd: absolute
/// (POSIX, UNC, or Windows drive), bounded, control-free.
fn adoptable_cwd(cwd: &str) -> bool {
    if cwd.is_empty() || cwd.len() > 4096 || cwd.chars().any(|c| c.is_control()) {
        return false;
    }
    let b = cwd.as_bytes();
    cwd.starts_with('/')
        || cwd.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'/' || b[2] == b'\\'))
}

/// Scan one output chunk (carry prepended) for OSC shell
/// sequences, mirroring the grid's string semantics: BEL or
/// ST terminates, an ESC not followed by `\` aborts the string
/// and starts a new escape, and an over-cap payload is
/// consumed to its terminator (across chunks, via `overflow`)
/// without being dispatched — a valid sequence later in the
/// same chunk is still found. Only shell-relevant prefixes
/// are decoded, and only as strict UTF-8 (a lossy decode
/// would invent a cwd the shell never reported). Runs in
/// linear time: terminator/abort positions are indexed once,
/// so repeated unterminated `ESC ]` cannot force rescans.
fn scan_osc(
    buf: &[u8],
    base_line: usize,
    now_ms: u64,
    shell: &mut ShellIntegration,
    carry: &mut Vec<u8>,
    overflow: &mut bool,
    in_string: &mut bool,
    in_csi: &mut bool,
) {
    // Positions of BEL / ESC / CAN / SUB: the only bytes
    // that can end or abort a string in the grid. (The grid
    // does not honour C1 introducers, so neither does this
    // scanner: a C1 OSC is text to the grid and must not
    // dispatch a shell mark here.)
    let stops: Vec<usize> = buf
        .iter()
        .enumerate()
        .filter(|(_, &b)| matches!(b, 0x07 | 0x1b | 0x18 | 0x1a))
        .map(|(i, _)| i)
        .collect();
    let next_stop = |from: usize| -> Option<usize> {
        let idx = stops.partition_point(|&p| p < from);
        stops.get(idx).copied()
    };
    let mut i = 0usize;
    let mut newlines = 0usize;
    if *overflow {
        // Consume the tail of an over-cap OSC string.
        match next_stop(0) {
            None => return,
            Some(p) if buf[p] != 0x1b => {
                // BEL terminates; CAN/SUB abort. Either way
                // the over-cap string is over, undispatched.
                *overflow = false;
                i = p + 1;
            }
            Some(p) if p + 1 >= buf.len() => {
                // Trailing ESC: might be ST split across chunks
                // or an abort; carry it and stay in overflow
                // until the next byte decides. The carry is
                // prepended next chunk, where this branch sees
                // ESC + next byte at position 0.
                *carry = buf[p..].to_vec();
                return;
            }
            Some(p) if buf[p + 1] == b'\\' => {
                *overflow = false;
                i = p + 2;
            }
            Some(p) => {
                *overflow = false;
                i = p;
            }
        }
    }
    // Consume a DCS/APC/PM/SOS string payload starting at
    // `i`: only ST (ESC \\ or C1 0x9c) ends it, an ESC not
    // followed by `\\` aborts and is reprocessed. BEL inside
    // is payload. Returns false when the chunk ends inside
    // the string (state persists via `in_string`).
    macro_rules! consume_string {
        () => {{
            #[allow(unused_assignments)]
            let mut done = false;
            loop {
                match next_stop(i) {
                    None => {
                        *in_string = true;
                        return;
                    }
                    Some(p) if matches!(buf[p], 0x18 | 0x1a) => {
                        // CAN/SUB abort the string (grid
                        // semantics); following bytes are ground.
                        *in_string = false;
                        i = p + 1;
                        done = true;
                        break;
                    }
                    Some(p) if buf[p] == 0x07 => {
                        i = p + 1;
                    }
                    Some(p) if p + 1 >= buf.len() => {
                        // Trailing ESC: carry it; `in_string`
                        // decides next chunk.
                        *in_string = true;
                        *carry = buf[p..].to_vec();
                        return;
                    }
                    Some(p) if buf[p + 1] == b'\\' => {
                        *in_string = false;
                        i = p + 2;
                        done = true;
                        break;
                    }
                    Some(p) => {
                        // Aborting ESC: reprocess it in ground.
                        *in_string = false;
                        i = p;
                        done = true;
                        break;
                    }
                }
            }
            done
        }};
    }
    if *in_string {
        // A carried trailing ESC sits at position 0.
        if buf.first() == Some(&0x1b) && buf.len() >= 2 && buf[1] == b'\\' {
            *in_string = false;
            i = 2;
        } else if buf.first() == Some(&0x1b) && buf.len() >= 2 {
            *in_string = false;
            i = 0;
        } else {
            consume_string!();
        }
    }
    // Consume CSI bytes from `i` to the final byte
    // (0x40..=0x7e), mirroring the grid: ESC inside a CSI
    // is a parameter byte, so `ESC [ ... ESC ] 7;...` is a
    // CSI ending at `]`, not an OSC shell mark (proof
    // round 6). False when the chunk ends inside the CSI.
    macro_rules! consume_csi {
        () => {{
            match buf[i..].iter().position(|&b| (0x40..=0x7e).contains(&b)) {
                Some(rel) => {
                    *in_csi = false;
                    i += rel + 1;
                    true
                }
                None => {
                    *in_csi = true;
                    return;
                }
            }
        }};
    }
    if *in_csi {
        consume_csi!();
    }
    while i < buf.len() {
        // Skip ground text to the next newline or ESC.
        let Some(rel) = buf[i..].iter().position(|&b| b == b'\n' || b == 0x1b) else {
            return;
        };
        i += rel;
        if buf[i] == b'\n' {
            newlines += 1;
            i += 1;
            continue;
        }
        // A trailing ESC may be half of `ESC ]` split across
        // chunks — carry it.
        if i + 1 >= buf.len() {
            *carry = buf[i..].to_vec();
            return;
        }
        // ESC ESC is a dead escape in the grid: both bytes
        // are consumed and what follows is ground text, so
        // `ESC ESC ]7;…` must not dispatch a cwd the grid
        // merely printed (proof round 8; the CSI/charset
        // spellings were round 6).
        if buf[i + 1] == 0x1b {
            i += 2;
            continue;
        }
        let payload_start = match buf[i + 1] {
            b']' => i + 2,
            b'P' | b'_' | b'^' | b'X' => {
                // DCS/APC/PM/SOS payload until ST; an ESC
                // inside aborts it and is reprocessed, exactly
                // as the grid does.
                i += 2;
                consume_string!();
                continue;
            }
            b'[' => {
                i += 2;
                consume_csi!();
                continue;
            }
            b'(' | b')' | b'*' | b'+' | b'#' => {
                // Charset designate: one more byte, which the
                // grid consumes even if it is ESC.
                if i + 2 >= buf.len() {
                    *carry = buf[i..].to_vec();
                    return;
                }
                i += 3;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        match next_stop(payload_start) {
            None => {
                if buf.len() - payload_start <= MAX_OSC_PAYLOAD {
                    *carry = buf[i..].to_vec();
                } else {
                    *overflow = true;
                }
                return;
            }
            Some(end) if matches!(buf[end], 0x18 | 0x1a) => {
                // CAN/SUB abort the OSC in the grid; the
                // payload must not dispatch here either.
                i = end + 1;
            }
            Some(end) if buf[end] == 0x07 => {
                if end - payload_start <= MAX_OSC_PAYLOAD {
                    dispatch_osc(
                        &buf[payload_start..end],
                        base_line + newlines,
                        now_ms,
                        shell,
                    );
                }
                i = end + 1;
            }
            Some(end) if end + 1 >= buf.len() => {
                // ESC at chunk end inside a string: carry the
                // whole sequence if it still fits, else just
                // the ESC in overflow mode.
                if buf.len() - payload_start <= MAX_OSC_PAYLOAD {
                    *carry = buf[i..].to_vec();
                } else {
                    *overflow = true;
                    *carry = buf[end..].to_vec();
                }
                return;
            }
            Some(end) if buf[end + 1] == b'\\' => {
                if end - payload_start <= MAX_OSC_PAYLOAD {
                    dispatch_osc(
                        &buf[payload_start..end],
                        base_line + newlines,
                        now_ms,
                        shell,
                    );
                }
                i = end + 2;
            }
            Some(end) => {
                // Aborting ESC: the string is discarded and the
                // escape is reprocessed (it may open a new OSC).
                i = end;
            }
        }
    }
}

fn dispatch_osc(payload: &[u8], line: usize, now_ms: u64, shell: &mut ShellIntegration) {
    // One OSC grammar (proof rounds 2-4): the gate must
    // accept every spelling the acting parser does.
    // Exact byte prefixes here silently dropped
    // leading-zero marks/cwd (`OSC 0133;A`, `07;file://…`,
    // `09;09;…`) that every classifier recognised.
    let Some((command, rest)) = crate::proof3::split_osc_bytes(payload) else {
        return;
    };
    let wanted = match command {
        133 | 633 | 7 | 1337 => true,
        9 => crate::proof3::rest_is_subcommand(rest, 9),
        _ => false,
    };
    if !wanted {
        return;
    }
    if let Ok(text) = std::str::from_utf8(payload) {
        shell.on_osc(text, line, now_ms);
    }
}

// ---- Unix PTY ------------------------------------------------------------
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pty {
    use crate::profiles::ResolvedProfile;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{sync_channel, Receiver};
    use std::sync::Arc;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }
    #[link(name = "util")]
    extern "C" {
        fn forkpty(amaster: *mut i32, name: *mut u8, termp: *const u8, winp: *const Winsize)
            -> i32;
        fn execve(file: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
        fn access(path: *const u8, mode: i32) -> i32;
        fn chdir(path: *const u8) -> i32;
        fn _exit(code: i32) -> !;
        fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn close(fd: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
        fn pipe(fds: *mut i32) -> i32;
    }
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    const POLLIN: i16 = 0x1;
    const F_DUPFD: i32 = 0;
    const F_GETFD: i32 = 1;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: u64 = 0x5414;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: u64 = 0x8008_7467;
    const SIGHUP: i32 = 1;
    const SIGKILL: i32 = 9;
    const WNOHANG: i32 = 1;

    /// Resolve a profile program for `execve`: a path with a
    /// slash is used as-is; a bare name is searched in the
    /// absolute entries of PATH (first executable wins).
    /// `None` for a NUL-bearing name and for a bare name no
    /// absolute PATH entry resolves: the old fallthrough
    /// returned the name as-is, execve failed in the child,
    /// and the tab claimed a live shell (proof round 7).
    fn resolve_program_path(program: &str) -> Option<std::path::PathBuf> {
        if program.contains('\0') {
            return None;
        }
        if program.contains('/') {
            return Some(std::path::PathBuf::from(program));
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                if !dir.is_absolute() {
                    continue;
                }
                let candidate = dir.join(program);
                if let Ok(c) = CString::new(candidate.as_os_str().as_bytes()) {
                    // SAFETY: access(X_OK=1) on a live CString.
                    if unsafe { access(c.as_ptr() as *const u8, 1) } == 0 {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }

    /// The child's environment: inherited, with TERM and
    /// COLORTERM forced. Entries with a NUL (impossible from
    /// the OS, possible from a hostile parent env block) are
    /// dropped rather than truncating the block.
    fn child_env() -> Vec<CString> {
        let mut out: Vec<CString> = Vec::new();
        for (key, value) in std::env::vars_os() {
            let key_bytes = key.as_os_str().as_bytes();
            if key_bytes.is_empty()
                || key_bytes.contains(&b'=')
                || key_bytes.eq_ignore_ascii_case(b"TERM")
                || key_bytes.eq_ignore_ascii_case(b"COLORTERM")
            {
                continue;
            }
            let mut entry = key_bytes.to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_os_str().as_bytes());
            if let Ok(c) = CString::new(entry) {
                out.push(c);
            }
        }
        out.push(CString::new("TERM=xterm-256color").unwrap());
        out.push(CString::new("COLORTERM=truecolor").unwrap());
        out
    }

    pub struct PtySession {
        master: i32,
        child: i32,
        pub rx: Receiver<Vec<u8>>,
        exited: bool,
        shutdown: Arc<AtomicBool>,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl PtySession {
        pub fn spawn(
            profile: &ResolvedProfile,
            cwd: &Path,
            cols: usize,
            rows: usize,
        ) -> std::io::Result<Self> {
            // Prebuild CStrings before fork: the child may only
            // call async-signal-safe chdir/execve/_exit. Any
            // NUL in program/args/cwd is refused here — the
            // old code silently substituted "" / "/" and
            // spawned something other than what was asked.
            let invalid = |what: &str| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{what} contains a NUL byte"),
                )
            };
            // execve does no PATH search, so resolve a bare
            // program name ourselves, before the fork. Only
            // absolute PATH entries are searched: an empty or
            // relative entry would let the tab's cwd pick the
            // shell binary (execvp semantics we do not want).
            let program_path = resolve_program_path(&profile.program).ok_or_else(|| {
                if profile.program.contains('\0') {
                    invalid("program")
                } else {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "program not found in PATH")
                }
            })?;
            let program = CString::new(program_path.as_os_str().as_bytes())
                .map_err(|_| invalid("program"))?;
            let mut arg_strings: Vec<CString> = Vec::new();
            for a in std::iter::once(profile.program.as_str())
                .chain(profile.args.iter().map(|a| a.as_str()))
            {
                arg_strings.push(CString::new(a).map_err(|_| invalid("argument"))?);
            }
            let mut argv: Vec<*const u8> = arg_strings
                .iter()
                .map(|a| a.as_ptr() as *const u8)
                .collect();
            argv.push(std::ptr::null());
            let cwd_c = CString::new(cwd.as_os_str().as_bytes()).map_err(|_| invalid("cwd"))?;
            // Child environment built explicitly and handed to
            // execve: TERM/COLORTERM are forced for the child
            // only, and the app's own environment is never
            // mutated. (The old set_var-around-fork was a data
            // race with every other thread spawning a tab or
            // reading the environment.)
            let env_strings = child_env();
            let mut envp: Vec<*const u8> = env_strings
                .iter()
                .map(|e| e.as_ptr() as *const u8)
                .collect();
            envp.push(std::ptr::null());
            let winsize = Winsize {
                ws_row: rows.clamp(1, u16::MAX as usize) as u16,
                ws_col: cols.clamp(1, u16::MAX as usize) as u16,
                // Default 13pt cell (8x17) until the renderer's
                // zoom-aware size syncs via resize.
                ws_xpixel: (cols * 8).min(u16::MAX as usize) as u16,
                ws_ypixel: (rows * 17).min(u16::MAX as usize) as u16,
            };
            // Exec-error pipe (proof round 7): the write end
            // is close-on-exec, so the parent's read returns
            // EOF exactly when execve succeeds, and a marker
            // byte when chdir/execve fails in the child.
            // Before this, a failed exec was a child
            // `_exit(127)` the parent reported as a started
            // shell — false-ready status, and agent run_argv
            // claimed a run that never happened.
            let mut err_pipe = [-1i32; 2];
            // SAFETY: pipe into a live two-element array.
            if unsafe { pipe(err_pipe.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: fcntl flag read/modify on our pipe fd.
            // If close-on-exec cannot be set the parent read
            // below could block for the child's whole life, so
            // that is a spawn failure, not a degradation.
            let cloexec_ok = unsafe {
                let flags = fcntl(err_pipe[1], F_GETFD);
                flags >= 0 && fcntl(err_pipe[1], F_SETFD, flags | FD_CLOEXEC) == 0
            };
            if !cloexec_ok {
                let err = std::io::Error::last_os_error();
                // SAFETY: closing our own pipe fds.
                unsafe {
                    close(err_pipe[0]);
                    close(err_pipe[1]);
                }
                return Err(err);
            }
            // Keep both ends above the std fds: forkpty dups
            // the slave over 0/1/2 in the child, which would
            // clobber a pipe end that landed there when the
            // app was launched with a closed std fd, and the
            // failure marker would go to the PTY instead.
            for end in err_pipe.iter_mut() {
                if *end <= 2 {
                    // SAFETY: dup our pipe fd to >= 3, close
                    // the original.
                    let moved = unsafe { fcntl(*end, F_DUPFD, 3) };
                    if moved < 0 {
                        let err = std::io::Error::last_os_error();
                        // SAFETY: closing our own pipe fds.
                        unsafe {
                            close(err_pipe[0]);
                            close(err_pipe[1]);
                        }
                        return Err(err);
                    }
                    // SAFETY: closing the pre-dup fd.
                    unsafe { close(*end) };
                    *end = moved;
                }
            }
            // F_DUPFD does not carry close-on-exec; re-assert
            // it on the (possibly moved) write end.
            // SAFETY: fcntl flag read/modify on our pipe fd.
            let cloexec_ok = unsafe {
                let flags = fcntl(err_pipe[1], F_GETFD);
                flags >= 0 && fcntl(err_pipe[1], F_SETFD, flags | FD_CLOEXEC) == 0
            };
            if !cloexec_ok {
                let err = std::io::Error::last_os_error();
                // SAFETY: closing our own pipe fds.
                unsafe {
                    close(err_pipe[0]);
                    close(err_pipe[1]);
                }
                return Err(err);
            }
            let mut master: i32 = -1;
            // SAFETY: forkpty with valid out-pointer and winsize.
            let pid = unsafe {
                forkpty(
                    &mut master,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &winsize,
                )
            };
            if pid < 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: closing our own pipe fds.
                unsafe {
                    close(err_pipe[0]);
                    close(err_pipe[1]);
                }
                return Err(err);
            }
            if pid == 0 {
                // SAFETY: prebuilt CStrings; async-signal-safe
                // calls only. A failed chdir (directory deleted
                // after the ancestor check) exits 126 instead
                // of exec'ing the shell in the wrong directory
                // while the status bar claims the saved one;
                // either failure writes its marker first so
                // the parent reports the spawn as failed.
                unsafe {
                    close(err_pipe[0]);
                    if chdir(cwd_c.as_ptr() as *const u8) != 0 {
                        let marker = b'C';
                        write(
                            err_pipe[1],
                            &marker as *const u8 as *const std::ffi::c_void,
                            1,
                        );
                        _exit(126);
                    }
                    execve(program.as_ptr() as *const u8, argv.as_ptr(), envp.as_ptr());
                    let marker = b'E';
                    write(
                        err_pipe[1],
                        &marker as *const u8 as *const std::ffi::c_void,
                        1,
                    );
                    _exit(127);
                }
            }
            // SAFETY: closing our copy of the write end, then
            // reading the verdict: EOF means the exec
            // succeeded (close-on-exec), a byte means it did
            // not. This waits only for exec, not for the
            // program to do anything.
            let mut marker = 0u8;
            let verdict = unsafe {
                close(err_pipe[1]);
                loop {
                    let n = read(
                        err_pipe[0],
                        &mut marker as *mut u8 as *mut std::ffi::c_void,
                        1,
                    );
                    if n < 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                    {
                        continue;
                    }
                    break n;
                }
            };
            // SAFETY: closing our pipe read end.
            unsafe { close(err_pipe[0]) };
            if verdict != 0 {
                // The child already exited (or is exiting);
                // reap it and close the master so no zombie
                // or fd leaks behind a refused spawn.
                // SAFETY: waitpid/close on our child/master.
                // A read error (verdict < 0) may leave a live
                // child; kill it so the reap cannot hang.
                unsafe {
                    if verdict < 0 {
                        kill(pid, SIGKILL);
                    }
                    let mut status = 0;
                    while waitpid(pid, &mut status, 0) < 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                    {
                    }
                    close(master);
                }
                return Err(std::io::Error::new(
                    if marker == b'C' {
                        std::io::ErrorKind::NotFound
                    } else {
                        std::io::ErrorKind::InvalidData
                    },
                    if marker == b'C' {
                        "working directory vanished before spawn"
                    } else {
                        "program could not be executed"
                    },
                ));
            }
            // Non-blocking master: UI writes must never stall
            // on a child that stopped reading (the session
            // queues and retries on poll). The reader thread
            // therefore waits with poll() and checks the
            // shutdown flag, instead of blocking in read() on
            // an fd Drop is about to close (and the OS may
            // recycle).
            // SAFETY: fcntl flag read/modify on our master fd.
            unsafe {
                let flags = fcntl(master, F_GETFL);
                if flags >= 0 {
                    fcntl(master, F_SETFL, flags | O_NONBLOCK);
                }
            }
            let shutdown = Arc::new(AtomicBool::new(false));
            let reader_shutdown = Arc::clone(&shutdown);
            let (tx, rx) = sync_channel::<Vec<u8>>(super::PTY_CHANNEL_CHUNKS);
            let reader = std::thread::spawn(move || loop {
                if reader_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let mut pfd = PollFd {
                    fd: master,
                    events: POLLIN,
                    revents: 0,
                };
                // SAFETY: one live PollFd for our master.
                let ready = unsafe { poll(&mut pfd, 1, 100) };
                if ready < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.send(Vec::new());
                    break;
                }
                if ready == 0 {
                    continue;
                }
                let mut buf = vec![0u8; 8192];
                // SAFETY: read into a live buffer on our master fd.
                let n =
                    unsafe { read(master, buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len()) };
                if n == 0 {
                    let _ = tx.send(Vec::new());
                    break;
                }
                if n < 0 {
                    let kind = std::io::Error::last_os_error().kind();
                    if kind == std::io::ErrorKind::WouldBlock
                        || kind == std::io::ErrorKind::Interrupted
                    {
                        continue;
                    }
                    let _ = tx.send(Vec::new());
                    break;
                }
                buf.truncate(n as usize);
                // Bounded channel: blocks here when the UI is
                // behind, applying backpressure to the child
                // instead of queueing output without limit. A
                // dropped receiver (tab closed) ends the thread.
                if tx.send(buf).is_err() {
                    break;
                }
            });
            Ok(Self {
                master,
                child: pid,
                rx,
                exited: false,
                shutdown,
                reader: Some(reader),
            })
        }
        /// Write as much as the PTY accepts right now; returns
        /// bytes consumed (0 = would block / error). Never
        /// blocks: the master is non-blocking.
        pub fn write(&self, bytes: &[u8]) -> usize {
            let mut off = 0;
            while off < bytes.len() {
                // SAFETY: write from a live slice to our master fd.
                let n = unsafe {
                    write(
                        self.master,
                        bytes[off..].as_ptr() as *const std::ffi::c_void,
                        bytes.len() - off,
                    )
                };
                if n > 0 {
                    off += n as usize;
                    continue;
                }
                if n < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
            off
        }
        pub fn resize(&self, cols: usize, rows: usize, xpixel: usize, ypixel: usize) {
            let winsize = Winsize {
                ws_row: rows.clamp(1, u16::MAX as usize) as u16,
                ws_col: cols.clamp(1, u16::MAX as usize) as u16,
                ws_xpixel: xpixel.min(u16::MAX as usize) as u16,
                ws_ypixel: ypixel.min(u16::MAX as usize) as u16,
            };
            // SAFETY: TIOCSWINSZ with a valid winsize pointer.
            unsafe { ioctl(self.master, TIOCSWINSZ, &winsize as *const Winsize) };
        }
        pub fn poll_exited(&mut self) -> bool {
            if self.exited {
                return true;
            }
            let mut status = 0i32;
            // SAFETY: waitpid on our child with WNOHANG.
            if unsafe { waitpid(self.child, &mut status, WNOHANG) } == self.child {
                self.exited = true;
            }
            self.exited
        }
    }
    impl Drop for PtySession {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            // Once poll_exited has reaped the child, its PID
            // may already belong to an unrelated process:
            // signalling or waitpid-ing it here could SIGHUP
            // (then SIGKILL) a stranger when the tab closes
            // (proof round 6).
            if !self.exited {
                // SAFETY: SIGHUP to our shell.
                unsafe { kill(self.child, SIGHUP) };
            }
            // Join the reader before closing the master, so it
            // can never poll/read a recycled fd number. Drain
            // the channel while waiting: a reader blocked
            // sending to a full bounded channel needs the room
            // to notice shutdown. Bounded wait — a wedged
            // reader must not hang tab close forever.
            let mut reader_joined = true;
            if let Some(reader) = self.reader.take() {
                for _ in 0..2000 {
                    if reader.is_finished() {
                        break;
                    }
                    while self.rx.try_recv().is_ok() {}
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                if reader.is_finished() {
                    let _ = reader.join();
                } else {
                    reader_joined = false;
                }
            }
            // SAFETY: close master, reap our child. A shell
            // that traps/ignores SIGHUP must not hang tab close:
            // grace period, then SIGKILL, then blocking reap
            // (SIGKILL cannot be ignored). If the reader is
            // still wedged after the bounded wait, the master
            // fd is deliberately leaked instead of closed: the
            // reader may still poll/read that fd number, and
            // closing it would let the OS recycle the number
            // for an unrelated file the reader would then
            // consume. One leaked fd per wedged tab is the
            // honest price; the child is still killed/reaped.
            unsafe {
                if reader_joined {
                    close(self.master);
                }
                if self.exited {
                    // Already reaped by poll_exited; see the
                    // recycled-PID note above.
                    return;
                }
                let mut status = 0;
                let mut reaped = false;
                for _ in 0..50 {
                    if waitpid(self.child, &mut status, 1) == self.child {
                        reaped = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                if !reaped {
                    kill(self.child, SIGKILL);
                    waitpid(self.child, &mut status, 0);
                }
            }
        }
    }
}

// ---- Windows ConPTY ------------------------------------------------------
#[cfg(target_os = "windows")]
mod pty {
    use crate::profiles::{command_line_wide, ResolvedProfile};
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::mpsc::{sync_channel, Receiver};
    use std::sync::OnceLock;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        reserved2_count: u16,
        reserved2: *mut u8,
        std_input: isize,
        std_output: isize,
        std_error: isize,
    }
    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        attribute_list: *mut c_void,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ProcessInformation {
        process: isize,
        thread: isize,
        process_id: u32,
        thread_id: u32,
    }
    type CreatePseudoConsoleFn =
        unsafe extern "system" fn(Coord, isize, isize, u32, *mut isize) -> i32;
    type ResizePseudoConsoleFn = unsafe extern "system" fn(isize, Coord) -> i32;
    type ClosePseudoConsoleFn = unsafe extern "system" fn(isize);
    #[derive(Clone, Copy)]
    struct ConPtyFns {
        create: CreatePseudoConsoleFn,
        resize: ResizePseudoConsoleFn,
        close: ClosePseudoConsoleFn,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(read: *mut isize, write: *mut isize, attrs: *const c_void, size: u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn ReadFile(
            h: isize,
            buf: *mut c_void,
            to_read: u32,
            read: *mut u32,
            ov: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h: isize,
            buf: *const c_void,
            to_write: u32,
            written: *mut u32,
            ov: *mut c_void,
        ) -> i32;
        fn CreateProcessW(
            app: *const u16,
            cmdline: *mut u16,
            proc_attrs: *mut c_void,
            thread_attrs: *mut c_void,
            inherit: i32,
            flags: u32,
            env: *mut c_void,
            cwd: *const u16,
            startup: *const StartupInfoExW,
            info: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
        fn TerminateProcess(process: isize, code: u32) -> i32;
        fn InitializeProcThreadAttributeList(
            list: *mut c_void,
            count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            list: *mut c_void,
            flags: u32,
            attr: usize,
            value: *mut c_void,
            size: usize,
            prev: *mut c_void,
            ret: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut c_void);
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
    }
    fn wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    fn conpty_fns() -> Option<ConPtyFns> {
        static FNS: OnceLock<Option<ConPtyFns>> = OnceLock::new();
        *FNS.get_or_init(|| unsafe {
            let kernel32 = GetModuleHandleW(wide_nul("kernel32.dll").as_ptr());
            if kernel32 == 0 {
                return None;
            }
            let create = GetProcAddress(kernel32, b"CreatePseudoConsole\0".as_ptr());
            let resize = GetProcAddress(kernel32, b"ResizePseudoConsole\0".as_ptr());
            let close = GetProcAddress(kernel32, b"ClosePseudoConsole\0".as_ptr());
            if create.is_null() || resize.is_null() || close.is_null() {
                return None;
            }
            Some(ConPtyFns {
                create: std::mem::transmute::<*mut c_void, CreatePseudoConsoleFn>(create),
                resize: std::mem::transmute::<*mut c_void, ResizePseudoConsoleFn>(resize),
                close: std::mem::transmute::<*mut c_void, ClosePseudoConsoleFn>(close),
            })
        })
    }
    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const WAIT_OBJECT_0: u32 = 0;

    pub struct PtySession {
        fns: ConPtyFns,
        hpc: isize,
        input_write: isize,
        process: isize,
        pub rx: Receiver<Vec<u8>>,
        exited: bool,
    }

    impl PtySession {
        pub fn spawn(
            profile: &ResolvedProfile,
            cwd: &Path,
            cols: usize,
            rows: usize,
        ) -> std::io::Result<Self> {
            let fns = conpty_fns().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "ConPTY needs Windows 10 1809 or newer",
                )
            })?;
            // Environment: inherit, forcing TERM/COLORTERM.
            let mut env: Vec<(String, String)> = std::env::vars_os()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .filter(|(k, _)| !k.is_empty() && !k.contains('='))
                .collect();
            env.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("TERM") && !k.eq_ignore_ascii_case("COLORTERM")
            });
            env.push(("TERM".into(), "xterm-256color".into()));
            env.push(("COLORTERM".into(), "truecolor".into()));
            env.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
            let mut env_block: Vec<u16> = Vec::new();
            for (k, v) in &env {
                env_block.extend(format!("{k}={v}").encode_utf16());
                env_block.push(0);
            }
            env_block.push(0);
            let coord = Coord {
                x: cols.clamp(1, i16::MAX as usize) as i16,
                y: rows.clamp(1, i16::MAX as usize) as i16,
            };
            let (mut input_read, mut input_write) = (0isize, 0isize);
            let (mut output_read, mut output_write) = (0isize, 0isize);
            // SAFETY: out-params are live locals; null attrs = private handles.
            unsafe {
                if CreatePipe(&mut input_read, &mut input_write, std::ptr::null(), 0) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if CreatePipe(&mut output_read, &mut output_write, std::ptr::null(), 0) == 0 {
                    let err = std::io::Error::last_os_error();
                    CloseHandle(input_read);
                    CloseHandle(input_write);
                    return Err(err);
                }
            }
            let mut hpc: isize = 0;
            // SAFETY: pipe ends valid; pseudoconsole takes its ends.
            let hr = unsafe { (fns.create)(coord, input_read, output_write, 0, &mut hpc) };
            unsafe {
                CloseHandle(input_read);
                CloseHandle(output_write);
            }
            if hr < 0 || hpc == 0 {
                unsafe {
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(std::io::Error::from_raw_os_error(hr));
            }
            let mut attr_size: usize = 0;
            // SAFETY: sizing call, then init + set pseudoconsole attr.
            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size)
            };
            let mut attr_list = vec![0u8; attr_size];
            let attr_ptr = attr_list.as_mut_ptr() as *mut c_void;
            let ok = unsafe {
                InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) != 0
                    && UpdateProcThreadAttribute(
                        attr_ptr,
                        0,
                        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                        hpc as *mut c_void,
                        std::mem::size_of::<isize>(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    ) != 0
            };
            if !ok {
                let err = std::io::Error::last_os_error();
                unsafe {
                    DeleteProcThreadAttributeList(attr_ptr);
                    (fns.close)(hpc);
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(err);
            }
            let startup = StartupInfoExW {
                startup_info: StartupInfoW {
                    cb: std::mem::size_of::<StartupInfoExW>() as u32,
                    reserved: std::ptr::null_mut(),
                    desktop: std::ptr::null_mut(),
                    title: std::ptr::null_mut(),
                    x: 0,
                    y: 0,
                    x_size: 0,
                    y_size: 0,
                    x_count_chars: 0,
                    y_count_chars: 0,
                    fill_attribute: 0,
                    flags: STARTF_USESTDHANDLES,
                    show_window: 0,
                    reserved2_count: 0,
                    reserved2: std::ptr::null_mut(),
                    std_input: 0,
                    std_output: 0,
                    std_error: 0,
                },
                attribute_list: attr_ptr,
            };
            let cwd_wide = wide_nul(&cwd.to_string_lossy());
            let mut info = ProcessInformation::default();
            let mut spawned = false;
            for dir in [cwd_wide.as_ptr(), std::ptr::null()] {
                let mut cmdline = command_line_wide(&profile.program, &profile.args);
                // SAFETY: pointers live for the call; no handle inheritance.
                let ok = unsafe {
                    CreateProcessW(
                        std::ptr::null(),
                        cmdline.as_mut_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        0,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                        env_block.as_mut_ptr() as *mut c_void,
                        dir,
                        &startup,
                        &mut info,
                    )
                };
                if ok != 0 {
                    spawned = true;
                    break;
                }
            }
            // SAFETY: attribute list no longer needed either way.
            unsafe { DeleteProcThreadAttributeList(attr_ptr) };
            if !spawned {
                let err = std::io::Error::last_os_error();
                unsafe {
                    (fns.close)(hpc);
                    CloseHandle(input_write);
                    CloseHandle(output_read);
                }
                return Err(err);
            }
            unsafe { CloseHandle(info.thread) };
            let (tx, rx) = sync_channel::<Vec<u8>>(super::PTY_CHANNEL_CHUNKS);
            std::thread::spawn(move || {
                loop {
                    let mut buf = vec![0u8; 8192];
                    let mut read: u32 = 0;
                    // SAFETY: read into a live buffer from our pipe.
                    let ok = unsafe {
                        ReadFile(
                            output_read,
                            buf.as_mut_ptr() as *mut c_void,
                            buf.len() as u32,
                            &mut read,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read == 0 {
                        let _ = tx.send(Vec::new());
                        break;
                    }
                    buf.truncate(read as usize);
                    if tx.send(buf).is_err() {
                        break;
                    }
                }
                unsafe { CloseHandle(output_read) };
            });
            Ok(Self {
                fns,
                hpc,
                input_write,
                process: info.process,
                rx,
                exited: false,
            })
        }
        /// Blocking pipe write (ConPTY input); returns bytes
        /// consumed. Unlike Unix this can still stall on a
        /// child that stopped reading — the session queue caps
        /// how much is offered, but a non-blocking overlapped
        /// writer is future work (noted in README).
        pub fn write(&self, bytes: &[u8]) -> usize {
            let mut off = 0;
            while off < bytes.len() {
                let mut written: u32 = 0;
                // SAFETY: write from a live slice to our pipe.
                let ok = unsafe {
                    WriteFile(
                        self.input_write,
                        bytes[off..].as_ptr() as *const c_void,
                        (bytes.len() - off) as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                off += written as usize;
            }
            off
        }
        pub fn resize(&self, cols: usize, rows: usize, _xpixel: usize, _ypixel: usize) {
            // ConPTY COORD carries cells only; pixel size is
            // still reported via XTWINOPS 14/16.
            let coord = Coord {
                x: cols.clamp(1, i16::MAX as usize) as i16,
                y: rows.clamp(1, i16::MAX as usize) as i16,
            };
            // SAFETY: hpc is our live pseudoconsole handle.
            unsafe { (self.fns.resize)(self.hpc, coord) };
        }
        pub fn poll_exited(&mut self) -> bool {
            if self.exited {
                return true;
            }
            // SAFETY: wait on our child handle, no block.
            if unsafe { WaitForSingleObject(self.process, 0) } == WAIT_OBJECT_0 {
                self.exited = true;
            }
            self.exited
        }
    }
    impl Drop for PtySession {
        fn drop(&mut self) {
            // SAFETY: terminate a running shell, close pseudoconsole
            // (reader sees EOF and closes output_read), release handles.
            unsafe {
                if WaitForSingleObject(self.process, 0) != WAIT_OBJECT_0 {
                    TerminateProcess(self.process, 1);
                }
                (self.fns.close)(self.hpc);
                CloseHandle(self.input_write);
                CloseHandle(self.process);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod pty {
    use crate::profiles::ResolvedProfile;
    use std::path::Path;
    use std::sync::mpsc::Receiver;
    pub struct PtySession {
        pub rx: Receiver<Vec<u8>>,
    }
    impl PtySession {
        pub fn spawn(
            _profile: &ResolvedProfile,
            _cwd: &Path,
            _cols: usize,
            _rows: usize,
        ) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                crate::i18n::t("term.needs_pty"),
            ))
        }
        pub fn write(&self, bytes: &[u8]) -> usize {
            bytes.len()
        }
        pub fn resize(&self, _cols: usize, _rows: usize, _xpixel: usize, _ypixel: usize) {}
        pub fn poll_exited(&mut self) -> bool {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::resolve_current;
    use std::time::{Duration, Instant};

    #[test]
    fn missing_profile_tab_explains_itself() {
        let tab = TabSession::spawn(ProfileKind::PowerShell, None, Path::new("/"), 80, 24);
        assert!(tab.exited);
        let text = tab.grid.screen_text().join("\n");
        assert!(text.contains("not installed"), "{text}");
    }

    #[test]
    fn search_lines_cover_scrollback_and_reveal() {
        // 10x4 grid, no shell: feed numbered lines so early ones
        // land in scrollback.
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 20, 4);
        tab.grid.feed(b"\x1b[2J\x1b[H");
        for i in 0..12 {
            tab.grid.feed(format!("line-{i} crabby\r\n").as_bytes());
        }
        let lines = tab.search_lines();
        assert_eq!(lines.len(), tab.scrollback_len() + tab.rows());
        let matches = crate::search::find_matches(&lines, "crabby");
        assert!(matches.len() >= 10, "{lines:?}");
        assert_eq!(lines[matches[0].line].trim(), "line-0 crabby");
        // Revealing the oldest match scrolls it into the window.
        tab.reveal_line(matches[0].line);
        let top = tab.top_line();
        assert!(top <= matches[0].line && matches[0].line < top + tab.rows());
        assert!(tab.scroll_offset > 0);
        // Revealing a live-screen line snaps back to the bottom.
        tab.reveal_line(lines.len() - 1);
        assert_eq!(tab.scroll_offset, 0);
    }

    #[test]
    fn bracketed_paste_tracks_decset_2004() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        assert!(!tab.bracketed_paste());
        tab.feed_output(b"\x1b[?2004h");
        assert!(tab.bracketed_paste());
        tab.feed_output(b"\x1b[?2004l");
        assert!(!tab.bracketed_paste());
        // Empty-after-sanitize paste sends nothing.
        assert_eq!(tab.paste_text("\x1b\x07"), None);
    }

    #[test]
    fn leap6_modes_tracked_from_output_split_chunks() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        // Split inside the CSI: tracker state carries across.
        tab.feed_output(b"\x1b[?1000;10");
        tab.feed_output(b"06h\x1b[?1004h\x1b[>1u");
        assert_eq!(
            tab.input_modes.mouse_tracking,
            crate::input::MouseTracking::Normal
        );
        assert_eq!(
            tab.input_modes.mouse_encoding,
            crate::input::MouseEncoding::Sgr
        );
        assert!(tab.input_modes.focus_reporting);
        assert_eq!(tab.kitty.current(), KittyFlags::DISAMBIGUATE);
        assert!(tab.input_summary().contains("kitty-keyboard"));
        // Mouse/focus modes are negotiated, but this tab has
        // no PTY (missing profile): senders must not report
        // success for discarded bytes (proof round 5).
        assert!(!tab.send_mouse(&crate::input::MouseEvent::press(
            crate::input::MouseButtonKind::Left,
            3,
            2
        )));
        assert!(!tab.send_focus(true));
        tab.feed_output(b"\x1b[?1000l\x1b[?1004l\x1b[<u");
        assert!(!tab.send_mouse(&crate::input::MouseEvent::press(
            crate::input::MouseButtonKind::Left,
            3,
            2
        )));
        assert!(!tab.send_focus(true));
        assert!(tab.kitty.current().is_empty());
    }

    #[test]
    fn leap6_kitty_and_modify_other_keys_key_encoding() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        let ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::default()
        };
        // Legacy until negotiated.
        assert_eq!(tab.encode_negotiated_key(Key::Char('i'), ctrl), None);
        tab.feed_output(b"\x1b[>1u");
        assert_eq!(
            tab.encode_negotiated_key(Key::Char('i'), ctrl).unwrap(),
            b"\x1b[105;5u"
        );
        // Plain text stays on the Text path (no double input).
        assert_eq!(
            tab.encode_negotiated_key(Key::Char('a'), Modifiers::default()),
            None
        );
        // Functional keys keep legacy forms under disambiguate.
        assert_eq!(tab.encode_negotiated_key(Key::Left, ctrl), None);
        tab.feed_output(b"\x1b[<u\x1b[>4;2m");
        assert_eq!(tab.modify_other_keys.level(), 2);
        assert_eq!(
            tab.encode_negotiated_key(Key::Char('a'), ctrl).unwrap(),
            b"\x1b[27;5;97~"
        );
        // RIS resets negotiated state.
        tab.feed_output(b"\x1bc");
        assert_eq!(tab.modify_other_keys.level(), 0);
        assert_eq!(tab.encode_negotiated_key(Key::Char('a'), ctrl), None);
    }

    #[test]
    fn leap6_notifications_progress_and_colors() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        tab.feed_output(b"\x1b]9;Build done\x07\x1b]9;4;1;42\x07");
        assert_eq!(tab.pending_notifications(), 1);
        assert_eq!(tab.progress.map(|p| p.percent), Some(42));
        // Focused drain is refused by the default gate policy.
        assert!(tab.drain_notifications(true, 0).is_empty());
        tab.feed_output(b"\x1b]777;notify;Tests;passed\x07");
        let allowed = tab.drain_notifications(false, 1000);
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].summary(), "Tests \u{2014} passed");
        // Progress removal clears.
        tab.feed_output(b"\x1b]9;4;0;0\x07");
        assert_eq!(tab.progress, None);
        // Dynamic colour set/reset through output.
        tab.feed_output(b"\x1b]11;rgb:ff/ff/ff\x07");
        assert_eq!(
            tab.host_colors
                .effective(crate::host_osc::ColorSlot::Background),
            Some(Rgb::WHITE)
        );
        tab.feed_output(b"\x1b]111\x07");
        assert_ne!(
            tab.host_colors
                .effective(crate::host_osc::ColorSlot::Background),
            Some(Rgb::WHITE)
        );
        // Announcement was queued for the notification.
        assert!(tab.announcer.summary().queued >= 1);
    }

    fn cleared_tab(cols: usize, rows: usize) -> TabSession {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), cols, rows);
        tab.feed_output(b"\x1b[3J\x1b[2J\x1b[H");
        tab
    }

    fn feed_lines(tab: &mut TabSession, start: usize, count: usize) {
        for i in start..start + count {
            tab.feed_output(format!("line-{i}\r\n").as_bytes());
        }
    }

    fn row_text(tab: &TabSession, offset: usize, row: usize) -> String {
        tab.visible_line(offset, row)
            .map(|cells| cells.iter().map(|c| c.ch).collect::<String>())
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    #[test]
    fn geometry_is_clamped() {
        let mut tab = TabSession::spawn(
            ProfileKind::Bash,
            None,
            Path::new("/"),
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(tab.cols(), MAX_COLS);
        assert_eq!(tab.rows(), MAX_ROWS);
        tab.poll(usize::MAX, usize::MAX);
        assert_eq!(tab.last_size, (MAX_COLS, MAX_ROWS));
        // Zero dimensions are ignored, not a 0-cell grid.
        tab.poll(0, 0);
        assert_eq!(tab.last_size, (MAX_COLS, MAX_ROWS));
    }

    #[test]
    fn missing_cwd_falls_back_to_existing_ancestor() {
        let tab = TabSession::spawn(
            ProfileKind::Bash,
            None,
            Path::new("/crabby-no-such-dir-xyz/deeper"),
            80,
            24,
        );
        assert_eq!(tab.cwd, Path::new("/"));
    }

    #[test]
    fn scrolled_viewport_stays_anchored_as_output_arrives() {
        let mut tab = cleared_tab(20, 4);
        feed_lines(&mut tab, 0, 12);
        tab.scroll_offset = 3;
        let top_before = row_text(&tab, tab.scroll_offset, 0);
        feed_lines(&mut tab, 12, 3);
        assert_eq!(tab.scroll_offset, 6);
        assert_eq!(row_text(&tab, tab.scroll_offset, 0), top_before);
        // Clearing scrollback snaps back to the live screen.
        tab.feed_output(b"\x1b[3J");
        assert_eq!(tab.scroll_offset, 0);
        assert_eq!(tab.scrollback_len(), 0);
    }

    #[test]
    fn stale_offsets_and_extreme_scrolls_are_safe() {
        let mut tab = cleared_tab(20, 4);
        feed_lines(&mut tab, 0, 12);
        // Stale offset past retained scrollback clamps.
        assert_eq!(
            row_text(&tab, usize::MAX, 0),
            row_text(&tab, tab.scrollback_len(), 0)
        );
        tab.scroll_offset = usize::MAX;
        assert_eq!(tab.top_line(), 0);
        tab.scroll_by(isize::MAX);
        assert_eq!(tab.scroll_offset, tab.scrollback_len());
        tab.scroll_by(isize::MIN);
        assert_eq!(tab.scroll_offset, 0);
        tab.reveal_line(usize::MAX);
        assert_eq!(tab.scroll_offset, 0);
    }

    #[test]
    fn shell_marks_reanchor_when_scrollback_trims() {
        let mut tab = cleared_tab(20, 4);
        tab.feed_output(b"\x1b]133;A\x07$ ls\r\n\x1b]133;C\x07out\r\n\x1b]133;D;0\x07");
        assert_eq!(tab.shell.blocks().len(), 1);
        // Push well past the 2,000-line scrollback cap: the
        // prompt line is evicted, so its block must go too
        // instead of pointing at unrelated retained text.
        let flood = "x\r\n".repeat(2200);
        tab.feed_output(flood.as_bytes());
        assert!(tab.shell.blocks().is_empty(), "{:?}", tab.shell.blocks());
    }

    #[test]
    fn osc_scan_handles_splits_overlong_and_hostile_repeats() {
        let mut tab = cleared_tab(20, 4);
        // ESC split from the rest of the introducer.
        tab.feed_output(b"prompt\x1b");
        tab.feed_output(b"]133;A\x07");
        assert_eq!(tab.shell.blocks().len(), 1);
        // Terminator split across chunks.
        tab.feed_output(b"\x1b]133;C\x1b");
        tab.feed_output(b"\\");
        assert!(tab.shell.blocks()[0].output_line.is_some());
        // Over-cap OSC in the same chunk does not hide a later
        // valid mark.
        let overlong = format!("\x1b]0;{}\x07\x1b]133;A\x07", "a".repeat(20_000));
        tab.feed_output(overlong.as_bytes());
        assert_eq!(tab.shell.blocks().len(), 2);
        // Repeated aborted introducers stay linear and the
        // trailing valid mark still lands. (Close block 2 with
        // output first: a bare repeat A is a prompt redraw and
        // dedupes into the pending block by design.)
        tab.feed_output(b"\x1b]133;C\x07");
        let hostile = format!("{}\x1b]133;A\x07", "\x1b]x".repeat(5000));
        tab.feed_output(hostile.as_bytes());
        assert_eq!(tab.shell.blocks().len(), 3);
    }

    #[test]
    fn osc_cwd_adoption_is_guarded() {
        let mut tab = cleared_tab(20, 4);
        // Invalid UTF-8 payload: skipped, not lossy-decoded.
        tab.feed_output(b"\x1b]7;file://host/\xff\xfe\x07");
        assert_eq!(tab.cwd, Path::new("/"));
        // Control character smuggled through percent-decoding.
        tab.feed_output(b"\x1b]7;file:///tmp/%01evil\x07");
        assert_eq!(tab.cwd, Path::new("/"));
        // Absolute POSIX and Windows-drive reports adopt.
        tab.feed_output(b"\x1b]7;file:///tmp\x07");
        assert_eq!(tab.cwd, Path::new("/tmp"));
        tab.feed_output(b"\x1b]7;file:///C:/Users/crabby\x07");
        assert_eq!(tab.cwd, Path::new("C:/Users/crabby"));
    }

    #[test]
    fn title_is_sanitized() {
        let mut tab = cleared_tab(20, 4);
        tab.feed_output(b"\x1b]0;hello\x01world\x07");
        let title = tab.title();
        assert!(!title.chars().any(|c| c.is_control()), "{title:?}");
        assert!(title.contains("hello"), "{title:?}");
    }

    #[test]
    fn poll_drain_respects_byte_budget() {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
        for _ in 0..3 {
            tx.send(vec![b'x'; 600_000]).unwrap();
        }
        tx.send(Vec::new()).unwrap();
        let (chunks, eof) = take_poll_chunks(&rx);
        assert_eq!(chunks.len(), 2);
        assert!(!eof);
        let (chunks, eof) = take_poll_chunks(&rx);
        assert_eq!(chunks.len(), 1);
        assert!(eof);
    }

    #[test]
    fn bell_scanner_mirrors_grid_aborts() {
        // CAN/SUB abort OSC/DCS strings in the grid: the
        // BEL after the abort is a bell, not a terminator
        // or payload. An OSC spelled inside a CSI, after a
        // charset designation, or after a double-ESC is
        // ground text in the grid, so its BEL is a bell.
        // A BEL that really terminates an OSC, or sits in
        // a DCS payload, is not.
        for (stream, bell) in [
            (&b"\x07"[..], true),
            (b"\x1b]0;title\x07", false),
            (b"\x1b]0;title\x18\x07", true),
            (b"\x1b]0;title\x1a\x07", true),
            (b"\x1bPqdata\x07more\x1b\\", false),
            (b"\x1bPqdata\x18\x07", true),
            (b"\x1b_Gdata\x18\x07", true),
            (b"\x1b[31\x1b]0;title\x07", true),
            (b"\x1b(\x1b]0;title\x07", true),
            (b"\x1b\x1b]0;title\x07", true),
            (b"\x1b(B\x07", true),
            // Split across chunks at every seam that matters.
            (b"\x1b]0;title\x18", false),
        ] {
            let mut scanner = BellScanner::default();
            assert_eq!(scanner.scan(stream), bell, "{stream:?}");
            if !bell && stream.ends_with(b"\x18") {
                assert!(scanner.scan(b"\x07"), "bell after split CAN abort");
            }
        }
        // Chunk-split OSC terminator stays a terminator.
        let mut scanner = BellScanner::default();
        assert!(!scanner.scan(b"\x1b]0;ti"));
        assert!(!scanner.scan(b"tle\x07"));
        assert!(scanner.scan(b"\x07"));
    }

    #[cfg(unix)]
    #[test]
    fn negotiated_key_reports_full_write_queue() {
        // Kitty-negotiated encoding path: a full write
        // queue dropping the report must report false,
        // like the legacy path (proof round 8).
        let mut tab = TabSession::spawn(
            ProfileKind::Bash,
            Some(ResolvedProfile {
                kind: ProfileKind::Bash,
                program: "/bin/sh".into(),
                args: vec![],
            }),
            Path::new("/tmp"),
            80,
            24,
        );
        assert!(!tab.exited);
        tab.feed_output(b"\x1b[>1u");
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        assert!(tab.send_key(Key::Char('a'), ctrl));
        tab.queue_write(&vec![b'x'; MAX_WRITE_QUEUE]);
        assert_eq!(tab.write_queue.len(), MAX_WRITE_QUEUE);
        assert!(
            !tab.send_key(Key::Char('a'), ctrl),
            "negotiated key reported sent into a full queue"
        );
        // Each refused send still flushes, and the PTY may
        // accept some queued bytes, so refill to the cap
        // before each following sender. Atomic queue_write
        // (proof24): top up exactly the room freed.
        let room = MAX_WRITE_QUEUE - tab.write_queue.len();
        tab.queue_write(&vec![b'x'; room]);
        assert_eq!(tab.write_queue.len(), MAX_WRITE_QUEUE);
        assert!(!tab.send_text("x"), "text reported sent into a full queue");
        let room = MAX_WRITE_QUEUE - tab.write_queue.len();
        tab.queue_write(&vec![b'x'; room]);
        assert_eq!(tab.write_queue.len(), MAX_WRITE_QUEUE);
        assert!(!tab.send_wheel_keys(true, 1));
    }

    #[test]
    fn write_queue_is_capped_and_dropped_without_pty() {
        let mut tab = cleared_tab(20, 4);
        // Atomic since proof24: an over-cap write queues
        // nothing rather than a flushed prefix.
        assert_eq!(tab.queue_write(&vec![b'x'; MAX_WRITE_QUEUE + 10]), 0);
        assert!(tab.write_queue.is_empty());
        tab.queue_write(&vec![b'x'; MAX_WRITE_QUEUE]);
        assert_eq!(tab.write_queue.len(), MAX_WRITE_QUEUE);
        assert!(!tab.flush_write_queue());
        assert!(tab.write_queue.is_empty());
    }

    #[test]
    fn key_encoding_carries_modifiers() {
        let none = Modifiers::default();
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        let shift = Modifiers {
            shift: true,
            ..Default::default()
        };
        let alt = Modifiers {
            alt: true,
            ..Default::default()
        };
        assert_eq!(
            encode_key(Key::Right, none, &InputModes::new()).unwrap(),
            b"\x1b[C"
        );
        assert_eq!(
            encode_key(Key::Right, ctrl, &InputModes::new()).unwrap(),
            b"\x1b[1;5C"
        );
        assert_eq!(
            encode_key(Key::Left, shift, &InputModes::new()).unwrap(),
            b"\x1b[1;2D"
        );
        assert_eq!(
            encode_key(Key::Delete, alt, &InputModes::new()).unwrap(),
            b"\x1b[3;3~"
        );
        assert_eq!(
            encode_key(Key::F(1), none, &InputModes::new()).unwrap(),
            b"\x1bOP"
        );
        assert_eq!(
            encode_key(Key::F(1), shift, &InputModes::new()).unwrap(),
            b"\x1b[1;2P"
        );
        assert_eq!(
            encode_key(Key::F(5), ctrl, &InputModes::new()).unwrap(),
            b"\x1b[15;5~"
        );
        assert_eq!(
            encode_key(Key::Char('x'), alt, &InputModes::new()).unwrap(),
            b"\x1bx"
        );
        assert_eq!(
            encode_key(Key::Enter, alt, &InputModes::new()).unwrap(),
            b"\x1b\r"
        );
        assert_eq!(
            encode_key(Key::Char('@'), ctrl, &InputModes::new()).unwrap(),
            vec![0]
        );
        assert_eq!(
            encode_key(Key::Char('?'), ctrl, &InputModes::new()).unwrap(),
            vec![0x7f]
        );
        assert_eq!(
            encode_key(Key::Tab, shift, &InputModes::new()).unwrap(),
            b"\x1b[Z"
        );
        assert!(encode_key(Key::Char('x'), none, &InputModes::new()).is_none());
        // Meta combos belong to the app, not the child.
        let mut tab = cleared_tab(20, 4);
        let meta = Modifiers {
            meta: true,
            ..Default::default()
        };
        assert!(!tab.send_key(Key::Right, meta));
        // Shift+PageUp still scrolls instead of sending bytes.
        feed_lines(&mut tab, 0, 12);
        assert!(tab.send_key(Key::PageUp, shift));
        assert!(tab.scroll_offset > 0);
    }

    #[test]
    fn decckm_mouse_focus_release_and_bookmark_wiring() {
        let none = Modifiers::default();
        // DECCKM: SS3 unmodified, CSI modified, CSI when off.
        let mut modes = InputModes::new();
        modes.cursor_keys_application = true;
        assert_eq!(encode_key(Key::Up, none, &modes).unwrap(), b"\x1bOA");
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(encode_key(Key::Up, ctrl, &modes).unwrap(), b"\x1b[1;5A");
        assert_eq!(
            encode_key(Key::Up, none, &InputModes::new()).unwrap(),
            b"\x1b[A"
        );
        let mut tab = cleared_tab(20, 4);
        assert!(!tab.wants_mouse());
        assert!(!tab.wants_alternate_scroll());
        // Alternate scroll needs alt screen + 1007, no tracking.
        tab.feed_output(b"\x1b[?1049h\x1b[?1007h");
        assert!(tab.wants_alternate_scroll());
        tab.feed_output(b"\x1b[?1000h");
        assert!(tab.wants_mouse());
        assert!(!tab.wants_alternate_scroll(), "tracking wins");
        tab.feed_output(b"\x1b[?1000l\x1b[?1049l");
        assert!(!tab.wants_alternate_scroll());
        // Key release only under kitty event-type reporting,
        // and never claimed sent without a PTY (proof round 5).
        assert!(!tab.send_key_release(Key::Char('a'), none));
        tab.feed_output(b"\x1b[>2u");
        assert!(!tab.send_key_release(Key::Char('a'), none));
        assert!(!tab.send_key_release(Key::Enter, none));
        tab.feed_output(b"\x1b[<u");
        assert!(!tab.send_key_release(Key::Char('a'), none));
        // Notifications switch reaches the gate.
        tab.set_notifications_enabled(false);
        assert!(!tab.notifications_enabled());
        tab.feed_output(b"\x1b]9;muted\x07");
        assert!(tab.drain_notifications(false, 10_000).is_empty());
        tab.set_notifications_enabled(true);
        // Bookmarks re-anchor when scrollback trims (ED 3).
        feed_lines(&mut tab, 0, 12);
        let total = tab.scrollback_len() + tab.rows();
        tab.bookmarks.set(total - 1, "last");
        tab.bookmarks.set(0, "first");
        tab.feed_output(b"\x1b[3J");
        assert!(tab.bookmarks.get(0).is_none() || tab.scrollback_len() == 0);
        assert!(tab.bookmarks.len() <= 1, "trimmed bookmark dropped/shifted");
    }

    #[test]
    fn osc_scanner_and_dispatch_caps_agree() {
        assert_eq!(MAX_OSC_PAYLOAD, crate::shell_integration::MAX_PAYLOAD_BYTES);
    }

    fn aged_tab(cols: usize, rows: usize) -> TabSession {
        let mut tab = cleared_tab(cols, rows);
        // Past the activity grace window, like a tab that has
        // been sitting in the background.
        tab.started = Instant::now() - Duration::from_millis(ACTIVITY_GRACE_MS + 1000);
        tab.mark_seen();
        tab
    }

    #[test]
    fn custom_title_overrides_osc_and_clears() {
        let mut tab = cleared_tab(40, 6);
        tab.feed_output(b"\x1b]2;vim file.rs\x07");
        assert_eq!(tab.title(), "vim file.rs");
        assert_eq!(
            tab.set_custom_title(Some("  build\u{202e} watch ")),
            Some("build watch")
        );
        assert_eq!(tab.title(), "build watch");
        // OSC titles no longer move the label while renamed.
        tab.feed_output(b"\x1b]2;something else\x07");
        assert_eq!(tab.title(), "build watch");
        assert_eq!(tab.snapshot().custom_title.as_deref(), Some("build watch"));
        // Blank / control-only clears back to OSC.
        assert_eq!(tab.set_custom_title(Some("   ")), None);
        assert_eq!(tab.title(), "something else");
        assert_eq!(tab.set_custom_title(Some("\u{1}\u{202e}")), None);
        // Literally typing "Terminal" is a real name.
        assert_eq!(tab.set_custom_title(Some("Terminal")), Some("Terminal"));
        assert_eq!(tab.set_custom_title(None), None);
    }

    #[test]
    fn snapshot_carries_profile_cwd_and_titles() {
        let mut tab = TabSession::spawn(ProfileKind::Bash, None, Path::new("/"), 80, 24);
        tab.set_custom_title(Some("logs"));
        let snap = tab.snapshot();
        assert_eq!(snap.kind, ProfileKind::Bash);
        assert_eq!(snap.cwd, Path::new("/"));
        assert_eq!(snap.title, "logs");
        assert_eq!(snap.custom_title.as_deref(), Some("logs"));
    }

    #[test]
    fn bell_scanner_ignores_string_terminators_and_payloads() {
        let mut scanner = BellScanner::default();
        assert!(scanner.scan(b"ding\x07"));
        // OSC terminated by BEL: not a bell.
        assert!(!scanner.scan(b"\x1b]2;title\x07"));
        // OSC terminated by ST, then a real bell.
        assert!(scanner.scan(b"\x1b]2;title\x1b\\\x07"));
        // BEL inside a DCS (sixel) payload is data.
        assert!(!scanner.scan(b"\x1bPq\x07\x07\x1b\\"));
        // BEL inside APC (kitty) payload likewise.
        assert!(!scanner.scan(b"\x1b_Gi=1;\x07\x1b\\"));
        // Split across chunks at every boundary.
        let mut scanner = BellScanner::default();
        assert!(!scanner.scan(b"\x1b"));
        assert!(!scanner.scan(b"]2;ti"));
        assert!(!scanner.scan(b"tle\x07"));
        assert!(scanner.scan(b"\x07"));
        // Aborted OSC: ESC [ starts CSI, BEL inside CSI rings.
        let mut scanner = BellScanner::default();
        assert!(scanner.scan(b"\x1b]2;title\x1b[31\x07m"));
        // Charset designation consumes its byte.
        let mut scanner = BellScanner::default();
        assert!(!scanner.scan(b"\x1b(B"));
        assert!(scanner.scan(b"\x07"));
    }

    #[test]
    fn unseen_activity_and_bell_lifecycle() {
        // Startup output inside the grace window: no indicator.
        let mut fresh = cleared_tab(40, 6);
        fresh.feed_output(b"prompt$ \x07");
        assert!(!fresh.has_unseen_output());
        assert!(!fresh.has_unseen_bell());
        // Aged tab: output and bell register, mark_seen clears.
        let mut tab = aged_tab(40, 6);
        tab.feed_output(b"build finished\r\n");
        assert!(tab.has_unseen_output());
        assert!(!tab.has_unseen_bell());
        tab.mark_seen();
        assert!(!tab.has_unseen_output());
        tab.feed_output(b"\x1b]2;title\x07");
        assert!(tab.has_unseen_output());
        assert!(!tab.has_unseen_bell(), "OSC terminator is not a bell");
        tab.mark_seen();
        tab.feed_output(b"\x07");
        assert!(tab.has_unseen_bell());
        tab.mark_seen();
        assert!(!tab.has_unseen_output() && !tab.has_unseen_bell());
    }

    #[test]
    fn transcript_trims_blanks_and_reports() {
        let mut tab = cleared_tab(40, 6);
        tab.feed_output(b"first\r\nsecond  \r\n\r\n");
        let t = tab.transcript();
        assert!(t.text.starts_with("first\nsecond"), "{:?}", t.text);
        assert!(!t.text.ends_with('\n'));
        assert!(!t.truncated);
        assert_eq!(t.lines, t.text.lines().count());
    }

    #[test]
    fn last_command_output_from_shell_marks() {
        let mut tab = cleared_tab(60, 10);
        // No marks: honest None.
        tab.feed_output(b"plain output\r\n");
        assert!(tab.last_command_output().is_none());
        // A full OSC 133 cycle: prompt, command, output, done.
        tab.feed_output(b"\x1b]133;A\x07$ \x1b]133;B\x07make\r\n\x1b]133;C\x07");
        tab.feed_output(b"compiling\r\ndone ok\r\n\x1b]133;D;0\x07");
        let (text, exit, running) = tab.last_command_output().expect("command output");
        assert!(text.text.contains("compiling"), "{:?}", text.text);
        assert!(text.text.contains("done ok"), "{:?}", text.text);
        assert_eq!(exit, Some(0));
        assert!(!running);
    }

    #[test]
    fn export_transcript_never_overwrites_and_is_owner_only() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-terminal-export-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut tab = cleared_tab(40, 6);
        tab.feed_output(b"export me\r\n");
        let (path, truncated) = tab.export_transcript(&dir).unwrap();
        assert!(!truncated);
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("export me"), "{body:?}");
        assert!(body.ends_with('\n'));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Second export in the same second picks a new name.
        let (path2, _) = tab.export_transcript(&dir).unwrap();
        assert_ne!(path, path2);
        assert!(path.exists() && path2.exists());
        // Non-directory refused.
        assert!(tab.export_transcript(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_lines_caps_and_strips_controls() {
        let lines: Vec<String> = (0..10).map(|i| format!("line {i} \u{1b}[31m")).collect();
        let out = extract_lines(&lines, 2, 4);
        assert_eq!(out.text, "line 2 [31m\nline 3 [31m\nline 4 [31m");
        assert_eq!(out.lines, 3);
        // Out-of-range clamps; empty stays empty.
        assert_eq!(extract_lines(&lines, 99, 100).text, "");
        assert_eq!(extract_lines(&[], 0, 0).lines, 0);
    }

    /// Real PTY round-trip on Unix CI: bash echoes a marker.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn bash_pty_round_trip() {
        let profile = resolve_current(ProfileKind::Bash).expect("bash on unix CI");
        let mut tab = TabSession::spawn(ProfileKind::Bash, Some(profile), Path::new("/"), 80, 24);
        // Child env is forced via execve; the parent's TERM
        // must be untouched by the spawn.
        let parent_term = std::env::var_os("TERM");
        tab.send_text("echo CRABBY_TERM_OK_$((40+2))-$TERM-$COLORTERM\r");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            tab.poll(80, 24);
            if tab
                .grid
                .screen_text()
                .join("\n")
                .contains("CRABBY_TERM_OK_42-xterm-256color-truecolor")
            {
                break;
            }
            assert!(Instant::now() < deadline, "bash PTY marker never appeared");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(std::env::var_os("TERM"), parent_term);
    }
}
