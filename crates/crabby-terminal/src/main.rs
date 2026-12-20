//! Crabby Terminal — standalone tabbed terminal on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks).
//!
//! Tabs run PowerShell or bash on a real PTY (forkpty on Linux/
//! macOS, ConPTY on Windows) through the shared VT grid/parser.
//! A profile that is not installed opens an explanatory tab rather
//! than silently substituting another shell.
//!
//! Usage: crabby-terminal [--profile powershell|bash] [--cwd DIR]
//! Keys: Ctrl+Shift+T new tab · Ctrl+Shift+W close tab ·
//!       Ctrl+Tab / Ctrl+Shift+Tab cycle · Alt+1..9 jump ·
//!       Ctrl+Shift+F find in scrollback (Enter/Shift+Enter step,
//!       Alt+C cycles smart/match/ignore case, Alt+W whole word,
//!       Alt+R regex, Esc closes) · Ctrl+Shift+L cycle theme ·
//!       Ctrl+Shift+U reopen closed tab · Ctrl+Shift+D duplicate
//!       tab · Ctrl+Shift+R rename tab (double-click tab too) ·
//!       Ctrl+Shift+B bookmark line · Ctrl+Shift+] / [ jump
//!       bookmarks · Ctrl+Shift+O copy last command output ·
//!       Ctrl+Shift+E
//!       export transcript to the tab's directory ·
//!       Shift+PageUp/Down scrollback · wheel scrolls.
//!       Alt+Shift+= split right · Alt+Shift+- split down ·
//!       Alt+arrows switch pane · Ctrl+Shift+X close pane ·
//!       Ctrl+, or the Settings button opens the settings panel
//!       (font size -/+/reset, theme cycle, Esc closes) ·
//!       Ctrl+Up/Down jump between shell-integration prompts ·
//!       URLs/paths in output are underlined; Ctrl+click opens
//!       them (http/https/mailto via the OS handler, file paths
//!       with the default app). Drag to select text, Alt+drag
//!       selects a rectangular block (same column span on every
//!       line), double-click selects a word, triple-click a line,
//!       Ctrl+Shift+C copies,
//!       Ctrl+Shift+V pastes
//!       (bracketed ESC[200~..ESC[201~ when the program enabled
//!       DECSET 2004, so multi-line pastes insert without running;
//!       otherwise control characters are stripped and multi-line
//!       pastes warn in the status bar). Ctrl+= / Ctrl+- / Ctrl+0
//!       zoom the font (9-28pt, persisted in the session file).
//!       --import-profiles FILE prints profiles found in a Windows
//!       Terminal settings.json / alacritty.toml / kitty.conf.
//!       Session persistence is on by default (per-OS config dir):
//!       tabs/panes/font size restore on start and save on zoom
//!       and close. CRABBY_TERMINAL_SESSION=path relocates the
//!       file, =off disables it (layout + cwd + font, not
//!       processes/scrollback).
//!       Shift+PageUp/Down scrollback · wheel scrolls pane under cursor.
//!       F6 moves keyboard focus into the chrome (tabs, split and
//!       profile buttons, panes, find card): Tab/Shift+Tab and
//!       arrows move, Enter/Space activates, Esc/F6 returns focus
//!       to the terminal, so plain Tab still reaches the shell.
//!       Controls register accessible names/roles/states via
//!       `push_semantic`; the semantics tree is published to the
//!       AT-SPI bridge on Unix (issue #9). Not yet verified with
//!       a real screen reader (no Orca proof on this VM).
//! QA hooks: CRABBY_TERMINAL_RENDER=/path/out.ppm renders headless;
//! CRABBY_TERMINAL_THEME=light|dark|glass picks the chrome theme
//! and exits; CRABBY_TERMINAL_DEMO=1 first opens bash + PowerShell
//! tabs and runs a demo command in the active one;
//! CRABBY_TERMINAL_FIND=<query> seeds find for screenshots;
//! CRABBY_TERMINAL_SPLIT=right|down also opens a split pane;
//! CRABBY_TERMINAL_SELECT=1 seeds a text selection (screenshot QA);
//! CRABBY_TERMINAL_PASTE=1 seeds bracketed-paste mode + zoomed
//! font with a status notice (screenshot QA);
//! CRABBY_TERMINAL_SIXEL=1 seeds a sixel test pattern fed
//! through the real DCS path (screenshot QA);
//! CRABBY_TERMINAL_RENDER_STATE=a11y-focus|find-no-matches|find-options|
//! shell-exited|truecolor|block-selection|settings|xtwinops|tab-overflow|
//! find-regex|rename-tab seeds
//! chrome focus / those
//! screenshot-QA states (issue #11);

//! CRABBY_TERMINAL_KITTY=1 seeds a kitty-graphics pattern
//! (chunked RGBA + a=p re-placement) through the APC path;
//! CRABBY_TERMINAL_ITERM2=1 seeds an iTerm2 OSC 1337 inline
//! image (width= cell sizing + a multipart second image)
//! through the real OSC path (screenshot QA);
//! CRABBY_TERMINAL_SCROLLBACK=1 seeds numbered output scrolled
//! back into history; CRABBY_TERMINAL_ZOOM=1 seeds 20pt font
//! zoom; CRABBY_TERMINAL_PROFILE_MISSING=1 opens and activates
//! a PowerShell tab (explanatory where pwsh is not installed).

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crabby_suite_ui::chrome::{self as suite, HitMeta, Hits};
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, SuiteA11y};
use crabby_terminal::color_scheme::{load_scheme, ColorScheme, Rgb};
use crabby_terminal::i18n::{tr, trf, Locale};
use crabby_terminal::input::{MouseButtonKind, MouseEvent, MouseEventKind};
use crabby_terminal::keybindings::{
    default_bindings, load_overrides, lookup, Action as BindAction, Binding, Chord as BindChord,
    Key as BindKey, Modifiers as BindModifiers,
};
use crabby_terminal::links::{find_links, link_at, LinkKind};
use crabby_terminal::panes::{PaneDirection, PaneFocus, SplitLayout, SplitOrientation};
use crabby_terminal::persistence::{
    clamp_font_size, default_session_path, ChromeTheme, SessionState, SplitState, TabState,
    MAX_FONT_SIZE, MIN_FONT_SIZE,
};
use crabby_terminal::profiles::{resolve_current, Os, ProfileKind};
use crabby_terminal::search::{
    find_matches_checked, first_at_or_after, step, CaseMode, SearchMatch, SearchOptions,
};
use crabby_terminal::selection::{
    paste_submits, word_range, CellPos, PaneId, Selection, SelectionMode,
};
use crabby_terminal::session::{TabSession, TabSnapshot};
#[cfg(test)]
use crabby_terminal::tabs::MAX_TAB_TITLE_CHARS;
use crabby_terminal::tabs::{sanitize_tab_title, ClosedTabs, TabSet, MAX_TABS};
use crabby_terminal::{CELL_H, FONT_SIZE};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Role, Theme, ThemeKind};

// ---------- text (same pattern as crabby-shell / the explorer) ----------
struct Text {
    font: Option<Font>,
    mono: Option<Font>,
    cache: RefCell<HashMap<(char, u32, bool), AlphaBitmap>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            mono: crabby_text::load_mono_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let mut pen = x;
        for ch in s.chars() {
            let adv = font.advance(font.glyph_id(ch)) * size / font.units_per_em() as f32;
            self.glyph(p, font, ch, pen, baseline, size, color, false);
            pen += adv;
        }
        let _ = k;
    }
    fn mono_cell_w(&self, size: f32) -> f32 {
        self.mono
            .as_ref()
            .or(self.font.as_ref())
            .map(|f| f.advance(f.glyph_id('M')) * size / f.units_per_em() as f32)
            .unwrap_or(size * 0.6)
            .max(4.0)
    }
    fn draw_mono(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let Some(font) = self.mono.as_ref().or(self.font.as_ref()) else {
            return;
        };
        let cell = self.mono_cell_w(size);
        let mut pen = x;
        for ch in s.chars() {
            self.glyph(p, font, ch, pen, baseline, size, color, true);
            pen += cell;
        }
    }
    fn glyph(
        &self,
        p: &mut Painter,
        font: &Font,
        ch: char,
        x: f32,
        baseline: f32,
        size: f32,
        color: Color,
        mono: bool,
    ) {
        let k = p.scale();
        let ds = size * k;
        let key = (ch, (ds * 16.0).round() as u32, mono);
        let mut cache = self.cache.borrow_mut();
        if !cache.contains_key(&key) {
            cache.insert(key, font.rasterize(font.glyph_id(ch), ds));
        }
        let bmp = &cache[&key];
        p.glyph_at(
            bmp,
            x + bmp.left as f32 / k,
            baseline - bmp.top as f32 / k,
            color,
        );
    }
}

// ---------- app ----------
/// Density-scaled (was const 46.0 at 100%).
fn tab_bar_h() -> f32 {
    46.0 / 38.0 * crabby_suite_ui::density_metrics().tab_h
}
/// Density-scaled (was const 28.0 at 100%).
fn status_h() -> f32 {
    28.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
const BODY_BG: Color = Color::rgb(13, 17, 23);
const ACCENT: Color = Color::rgb(0xf0, 0x64, 0x23);

/// The title chrome shows for a tab: OSC title sanitized at
/// the display boundary, profile label as fallback. Every
/// label / a11y name / pane header goes through here so raw
/// program output never reaches them.
fn display_title(tab: &TabSession) -> String {
    sanitize_tab_title(&tab.title(), tab.kind.label())
}

fn theme_kind(theme: ChromeTheme) -> ThemeKind {
    match theme {
        ChromeTheme::Light => ThemeKind::Light,
        ChromeTheme::Dark => ThemeKind::Dark,
        ChromeTheme::Glass => ThemeKind::Glass,
    }
}
fn chrome_theme(kind: ThemeKind) -> ChromeTheme {
    match kind {
        ThemeKind::Light => ChromeTheme::Light,
        ThemeKind::Dark => ChromeTheme::Dark,
        ThemeKind::Glass => ChromeTheme::Glass,
    }
}
fn theme_label(locale: Locale, kind: ThemeKind) -> &'static str {
    match kind {
        ThemeKind::Light => tr(locale, "theme_light"),
        ThemeKind::Dark => tr(locale, "theme_dark"),
        ThemeKind::Glass => tr(locale, "theme_glass"),
    }
}

struct App {
    locale: Locale,
    theme: Theme,
    tabs: TabSet<TabSession>,
    /// Optional second pane (own PTY session) beside/below the
    /// active tab. Two panes max — see panes.rs for the model.
    split: Option<(SplitLayout, TabSession)>,
    dragging_divider: bool,
    cwd: PathBuf,
    hover: Point,
    blink_on: bool,
    last_blink: Instant,
    find_open: bool,
    find_query: String,
    find_matches: Vec<SearchMatch>,
    find_current: Option<usize>,
    find_case: CaseMode,
    find_whole_word: bool,
    find_regex: bool,
    /// Why the regex query has no matches (pattern error),
    /// shown in the find card instead of "No results".
    find_error: Option<String>,
    find_tab: usize,
    /// Recently closed tabs for Ctrl+Shift+U reopen.
    closed_tabs: ClosedTabs<TabSnapshot>,
    /// Rename card (Ctrl+Shift+R / double-click tab).
    rename_open: bool,
    rename_query: String,
    /// Rename target: split secondary pane when true, else the
    /// active tab.
    rename_secondary: bool,
    /// Active-tab index the rename card opened for; committing
    /// after switching/closing tabs cancels instead of
    /// renaming whichever tab happens to be active now.
    rename_tab_index: usize,
    /// Drag/word text selection in one pane (selection.rs).
    selection: Option<Selection>,
    /// Terminal font size (Ctrl+=/-/0 zoom), points.
    font_size: f32,
    /// Settings panel (font size) open.
    settings_open: bool,
    /// Font size or theme changed; the main loop (which owns
    /// the session path) persists it, whichever control
    /// changed it.
    session_save_pending: bool,
    /// Transient status-bar notice (copy/paste/link feedback).
    notice: Option<String>,
    /// Text waiting to be put on the OS clipboard by the main
    /// loop (which owns the window).
    pending_copy: Option<String>,
    /// Last body click with its click count (2 = word,
    /// 3 = line selection).
    last_click: Option<(Instant, PaneId, CellPos, u8)>,
    /// Last tab-strip click, for double-click-to-rename.
    last_tab_click: Option<(Instant, usize)>,
    /// Shared hit registry: pointer, keyboard and AT source.
    hits: Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    /// F6 chrome-focus mode: keys navigate controls instead of
    /// reaching the shell (plain Tab stays terminal input).
    chrome_focus: bool,
    /// First tab shown in the tab strip when tabs overflow
    /// (see `tab_strip_layout`); the strip follows the active
    /// tab when it changes, but the overflow buttons can
    /// scroll away from it without snapping back.
    tab_scroll: usize,
    /// Active index the strip last followed; a change means
    /// the next layout re-centres on the active tab.
    tab_scroll_anchor: usize,
    /// Visible-tab capacity from the last strip layout, so
    /// the overflow buttons page by a screenful.
    tab_page: usize,
    quit: bool,
    /// Live keybinding table: defaults plus user overrides
    /// from the config file (keybindings.rs `load_overrides`).
    bindings: Vec<Binding>,
    /// Pane color scheme (color_scheme.rs `load_scheme`);
    /// default until a scheme file is loaded.
    scheme: ColorScheme,
    /// A user scheme file was loaded (pane paints with it;
    /// without one the theme's built-in pane tint stays).
    scheme_loaded: bool,
    /// Settings-panel switches, persisted in the session file.
    cursor_blink: bool,
    notifications_enabled: bool,
    /// Window focus (platform `Event::Focus`); gates focus
    /// reporting (DECSET 1004) and notification presentation.
    window_focused: bool,
    /// Pane a mouse press was reported to the program in, so
    /// motion/release keep reporting there (and selection
    /// does not also start). Shift bypasses reporting.
    /// Pane + button of each press reported to a tracking
    /// program, in press order (one entry per held button);
    /// motion/release route back to that button's pane even
    /// if the pointer crosses the split, and a release with
    /// no matching reported press (e.g. Shift-bypassed) is
    /// never reported. Per-button tracking: a second button's
    /// press must not clobber the first button's claim, or
    /// its release would never be reported (stuck button).
    mouse_report_panes: Vec<(PaneId, MouseButtonKind)>,
    /// IME preedit (composition) text shown underlined at
    /// the focused pane's cursor; commit arrives as Text.
    preedit: Option<String>,
    /// Latest accessibility announcement drained from a
    /// pane's announcer, published as a live status semantic.
    announcement: Option<String>,
    /// Last pointer shape (OSC 22) seen per focused pane, so
    /// a change is announced once in the status bar.
    pointer_shape_seen: Option<String>,
}

impl App {
    fn new(cwd: PathBuf, initial: ProfileKind) -> Self {
        let a11y = SuiteA11y::load();
        let kind = match std::env::var("CRABBY_TERMINAL_THEME").as_deref() {
            Ok("light") => ThemeKind::Light,
            Ok("glass") => ThemeKind::Glass,
            _ => ThemeKind::Dark,
        };
        let locale = Locale::from_env();
        crabby_terminal::i18n::set_current(locale);
        let mut app = Self {
            locale,
            theme: a11y.theme(kind),
            tabs: TabSet::new(),
            split: None,
            dragging_divider: false,
            cwd,
            hover: Point::new(-100.0, -100.0),
            blink_on: true,
            last_blink: Instant::now(),
            find_open: false,
            find_query: String::new(),
            find_matches: Vec::new(),
            find_current: None,
            find_case: CaseMode::Smart,
            find_whole_word: false,
            find_regex: false,
            find_error: None,
            find_tab: 0,
            closed_tabs: ClosedTabs::new(),
            rename_open: false,
            rename_query: String::new(),
            rename_secondary: false,
            rename_tab_index: 0,
            selection: None,
            font_size: FONT_SIZE,
            settings_open: false,
            session_save_pending: false,
            notice: None,
            pending_copy: None,
            last_click: None,
            last_tab_click: None,
            hits: Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            chrome_focus: false,
            tab_scroll: 0,
            tab_scroll_anchor: 0,
            tab_page: 1,
            quit: false,
            bindings: default_bindings(),
            scheme: ColorScheme::default(),
            scheme_loaded: false,
            cursor_blink: true,
            notifications_enabled: true,
            window_focused: true,
            mouse_report_panes: Vec::new(),
            preedit: None,
            announcement: None,
            pointer_shape_seen: None,
        };
        app.open_tab(initial, 100, 30);
        app
    }
    /// Open a tab; false when refused at the tab cap. The
    /// cap is checked before spawning, so refusal never
    /// creates (and silently drops) a PTY, and the user gets
    /// a status notice instead of a dead click/keypress.
    fn open_tab(&mut self, kind: ProfileKind, cols: usize, rows: usize) -> bool {
        if self.tabs.len() >= MAX_TABS {
            self.notice = Some(trf(
                self.locale,
                "tab_limit_notice",
                &[("max", &MAX_TABS.to_string())],
            ));
            return false;
        }
        let tab = TabSession::spawn(kind, resolve_current(kind), &self.cwd, cols, rows);
        self.tabs.push(tab);
        if self.notice.as_deref().is_some_and(|n| {
            *n == trf(
                self.locale,
                "tab_limit_notice",
                &[("max", &MAX_TABS.to_string())],
            )
        }) {
            self.notice = None;
        }
        true
    }
    /// OS window title: app name plus the focused pane's
    /// sanitized OSC title (plain app name when the shell
    /// has not set one beyond its profile label).
    fn window_title(&self) -> String {
        let focused = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => Some(session),
            _ => self.tabs.active(),
        };
        match focused {
            Some(tab) => {
                let title = display_title(tab);
                if title == tab.kind.label() {
                    "Crabby Terminal".to_string()
                } else {
                    format!("Crabby Terminal \u{2014} {title}")
                }
            }
            None => "Crabby Terminal".to_string(),
        }
    }
    /// Tab-strip layout for width `w`, updating the stored
    /// scroll/page state. Follows the active tab only when
    /// it changed since the last layout, so overflow-button
    /// scrolling is not undone by the next draw.
    fn strip_layout(&mut self, w: f32) -> TabStrip {
        let active = self.tabs.active_index();
        let follow = active != self.tab_scroll_anchor;
        let strip = tab_strip_layout(w, self.tabs.len(), active, self.tab_scroll, follow);
        self.tab_scroll = strip.start;
        self.tab_page = strip.capacity();
        self.tab_scroll_anchor = active;
        strip
    }
    /// Close a tab; returns false when the last tab closed
    /// (quit). The tab's respawn snapshot is remembered for
    /// Ctrl+Shift+U reopen (fresh shell; process/scrollback
    /// are gone and the reopen notice says so).
    fn close_tab(&mut self, index: usize) -> bool {
        self.rename_open = false;
        if let Some(tab) = self.tabs.get(index) {
            let snapshot = tab.snapshot();
            self.closed_tabs.push(snapshot, index);
        }
        self.tabs.close(index);
        !self.tabs.is_empty()
    }

    /// Spawn a tab from a snapshot at `index` (clamped) and
    /// activate it. False when refused at the tab cap, checked
    /// before spawning like `open_tab`.
    fn open_snapshot_tab(
        &mut self,
        snapshot: &TabSnapshot,
        index: usize,
        cols: usize,
        rows: usize,
        inherit_custom_title: bool,
    ) -> bool {
        if self.tabs.len() >= MAX_TABS {
            self.notice = Some(trf(
                self.locale,
                "tab_limit_notice",
                &[("max", &MAX_TABS.to_string())],
            ));
            return false;
        }
        let mut tab = TabSession::spawn(
            snapshot.kind,
            resolve_current(snapshot.kind),
            &snapshot.cwd,
            cols,
            rows,
        );
        if inherit_custom_title {
            tab.set_custom_title(snapshot.custom_title.as_deref());
        }
        match self.tabs.try_insert(index, tab) {
            Ok(at) => {
                self.tabs.activate(at);
                self.selection = None;
                if let Some((layout, _)) = &mut self.split {
                    layout.focus = PaneFocus::Primary;
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Ctrl+Shift+U: reopen the most recently closed tab at
    /// its old index. At the tab cap the closed entry is kept
    /// (not popped into oblivion) and the limit notice shows.
    fn reopen_closed_tab(&mut self, cols: usize, rows: usize) {
        let Some(closed) = self.closed_tabs.peek() else {
            self.notice = Some(tr(self.locale, "no_closed_tab").into());
            return;
        };
        let (snapshot, index) = (closed.snapshot.clone(), closed.index);
        if self.open_snapshot_tab(&snapshot, index, cols, rows, true) {
            self.closed_tabs.pop();
            self.notice = Some(trf(
                self.locale,
                "reopened_tab",
                &[("title", &snapshot.title)],
            ));
        }
    }

    /// Ctrl+Shift+D: duplicate the focused pane as a new tab
    /// right after the active one — same profile and directory,
    /// fresh shell. A custom title is not inherited (two tabs
    /// with one name help nobody).
    fn duplicate_tab(&mut self, cols: usize, rows: usize) {
        let snapshot = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => session.snapshot(),
            _ => match self.tabs.active() {
                Some(tab) => tab.snapshot(),
                None => return,
            },
        };
        let at = self.tabs.active_index() + 1;
        if self.open_snapshot_tab(&snapshot, at, cols, rows, false) {
            self.notice = Some(trf(
                self.locale,
                "duplicated_tab",
                &[("cwd", &snapshot.cwd.display().to_string())],
            ));
        }
    }

    /// Open the rename card for the focused pane, prefilled
    /// with its custom title (empty when it has none — the OSC
    /// title is not the user's name to edit).
    fn open_rename(&mut self) {
        let (secondary, current) = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => {
                (true, session.custom_title().map(str::to_string))
            }
            _ => (
                false,
                self.tabs
                    .active()
                    .and_then(|t| t.custom_title().map(str::to_string)),
            ),
        };
        self.rename_secondary = secondary;
        self.rename_tab_index = self.tabs.active_index();
        self.rename_query = current.unwrap_or_default();
        self.rename_open = true;
        self.find_open = false;
        self.settings_open = false;
    }

    /// Commit the rename card: empty clears the custom name.
    /// Persisted through the session file like font/theme.
    fn commit_rename(&mut self) {
        // Tab switched/closed under the card, or the split
        // pane went away: cancel rather than rename the wrong
        // session.
        if (!self.rename_secondary && self.tabs.active_index() != self.rename_tab_index)
            || (self.rename_secondary && self.split.is_none())
        {
            self.rename_open = false;
            return;
        }
        let query = self.rename_query.clone();
        let stored = if self.rename_secondary {
            match &mut self.split {
                Some((_, session)) => session.set_custom_title(Some(&query)).map(str::to_string),
                None => None,
            }
        } else {
            match self.tabs.active_mut() {
                Some(tab) => tab.set_custom_title(Some(&query)).map(str::to_string),
                None => None,
            }
        };
        self.rename_open = false;
        self.session_save_pending = true;
        self.notice = Some(match stored {
            Some(title) => trf(self.locale, "renamed_notice", &[("title", &title)]),
            None => tr(self.locale, "rename_cleared").into(),
        });
    }

    /// Ctrl+Shift+O: copy the focused pane's last command
    /// output (shell-integration range) to the clipboard.
    /// Without marks/output the notice says so honestly.
    fn copy_last_command_output(&mut self) {
        let result = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => {
                session.last_command_output()
            }
            _ => self.tabs.active().and_then(|t| t.last_command_output()),
        };
        match result {
            Some((text, _exit, _running)) => {
                let lines = text.lines.to_string();
                self.pending_copy = Some(text.text);
                self.notice = Some(trf(self.locale, "copied_output", &[("lines", &lines)]));
            }
            None => {
                self.notice = Some(tr(self.locale, "no_command_output").into());
            }
        }
    }

    /// Ctrl+Shift+E: export the focused pane's transcript to
    /// a fresh owner-only file in its working directory.
    fn export_transcript(&mut self) {
        let result = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => {
                session.export_transcript(&session.cwd.clone())
            }
            _ => match self.tabs.active() {
                Some(tab) => tab.export_transcript(&tab.cwd.clone()),
                None => return,
            },
        };
        self.notice = Some(match result {
            Ok((path, truncated)) => {
                let mut notice = trf(
                    self.locale,
                    "transcript_exported",
                    &[("path", &path.display().to_string())],
                );
                if truncated {
                    notice.push_str(tr(self.locale, "transcript_truncated"));
                }
                notice
            }
            Err(e) => trf(self.locale, "transcript_failed", &[("error", &e)]),
        });
    }
    /// Recompute find matches for the active tab. With `jump`,
    /// land on the first match at/after the visible window and
    /// scroll it into view; without, keep the current index
    /// (clamped) so streaming output does not yank the view.
    fn refresh_find(&mut self, jump: bool) {
        let Some(tab) = self.tabs.active() else {
            self.find_matches.clear();
            self.find_current = None;
            self.find_error = None;
            return;
        };
        let top = tab.top_line();
        match find_matches_checked(
            &tab.search_lines(),
            &self.find_query,
            SearchOptions {
                case: self.find_case,
                whole_word: self.find_whole_word,
                regex: self.find_regex,
            },
        ) {
            Ok(matches) => {
                self.find_matches = matches;
                self.find_error = None;
            }
            Err(e) => {
                self.find_matches = Vec::new();
                self.find_error = Some(e.to_string());
            }
        }
        if jump {
            self.find_current = first_at_or_after(&self.find_matches, top);
            if let Some(m) = self
                .find_current
                .and_then(|i| self.find_matches.get(i).copied())
            {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.reveal_line(m.line);
                }
            }
        } else if self.find_matches.is_empty() {
            self.find_current = None;
        } else {
            self.find_current = Some(
                self.find_current
                    .unwrap_or(0)
                    .min(self.find_matches.len() - 1),
            );
        }
    }
    fn step_find(&mut self, forward: bool) {
        self.find_current = step(&self.find_matches, self.find_current, forward);
        if let Some(m) = self
            .find_current
            .and_then(|i| self.find_matches.get(i).copied())
        {
            if let Some(tab) = self.tabs.active_mut() {
                tab.reveal_line(m.line);
            }
        }
    }
    /// Screenshot-QA render states (issue #11): seed the same
    /// fields the window drives — find bar, exited tab, SGR
    /// colours fed through the real grid path — so headless
    /// renders show real states, not mock chrome. Unknown
    /// names change nothing. Returns true when a state applied.
    fn apply_render_state(&mut self, name: &str) -> bool {
        match name {
            "find-no-matches" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ cargo test -p crabby-terminal\r\ntest result: ok. 76 passed; 0 failed\r\n$ ls screenshots/apps/terminal\r\nterminal-find-light.png  terminal-selection-light.png\r\n$ ",
                    );
                }
                self.find_open = true;
                self.find_query = "atlantis".into();
                self.refresh_find(true);
                self.blink_on = true;
                true
            }
            "find-options" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ cargo test -p crabby-terminal\r\nerror: mismatched types\r\nError: unused variable\r\nerrors: 2, error_code E0308\r\nerror: aborting due to previous error\r\n$ ",
                    );
                }
                self.find_open = true;
                self.find_query = "error".into();
                self.find_case = CaseMode::Sensitive;
                self.find_whole_word = true;
                self.refresh_find(true);
                self.blink_on = true;
                true
            }
            "find-regex" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ cargo test\r\nerror[E0308]: mismatched types\r\nwarning: unused variable\r\nerror: aborting due to 1 previous error\r\n$ ",
                    );
                }
                self.find_open = true;
                self.find_query = r"error(\[E\d+\])?:".into();
                self.find_regex = true;
                self.refresh_find(true);
                self.blink_on = true;
                true
            }
            "rename-tab" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(b"\x1b[2J\x1b[H$ make watch\r\nwatching for changes...\r\n");
                    tab.set_custom_title(Some("build watch"));
                }
                self.open_rename();
                self.blink_on = true;
                true
            }
            "shell-exited" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ echo wrapping up\r\nwrapping up\r\n$ exit\r\nlogout\r\n",
                    );
                    // Same state the EOF path in session::poll sets.
                    tab.exited = true;
                    tab.status = format!("{} exited", tab.kind.label());
                }
                self.notice = Some(
                    "Shell exited \u{b7} Ctrl+Shift+T opens a new tab \u{b7} Ctrl+Shift+W closes this one"
                        .into(),
                );
                self.blink_on = true;
                true
            }
            "truecolor" => {
                let mut feed =
                    String::from("\x1b[2J\x1b[H$ crabby-terminal --colours\r\nANSI 16:   ");
                for i in 0..16 {
                    feed += &format!("\x1b[48;5;{i}m  \x1b[0m");
                }
                feed += "\r\n256-colour:";
                for i in 0..36 {
                    feed += &format!("\x1b[48;5;{}m \x1b[0m", 16 + i * 6);
                }
                feed += "\r\nTruecolor: ";
                for i in 0..36 {
                    let (r, g, b) = (240 - i * 5, 80 + i * 4, 40 + i * 5);
                    feed += &format!("\x1b[48;2;{r};{g};{b}m \x1b[0m");
                }
                feed += "\r\n\x1b[1mbold\x1b[0m  \x1b[2mdim\x1b[0m  \x1b[7mreverse\x1b[0m  \x1b[38;2;240;107;36mcrab orange\x1b[0m  \x1b[38;5;81msky\x1b[0m\r\n";
                feed += "\u{250c}\u{2500}\u{2500}\u{2500}\u{252c}\u{2500}\u{2500}\u{2500}\u{2510}  box-drawing + block \u{2588}\u{2593}\u{2592}\u{2591} + arrows \u{2190}\u{2191}\u{2192}\u{2193}\r\n";
                feed += "\u{2514}\u{2500}\u{2500}\u{2500}\u{2534}\u{2500}\u{2500}\u{2500}\u{2518}  TERM=xterm-256color COLORTERM=truecolor\r\n$ ";
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(feed.as_bytes());
                }
                self.notice = Some(
                    "24-bit truecolor \u{b7} 256-colour palette \u{b7} bold/dim/reverse via SGR"
                        .into(),
                );
                self.blink_on = true;
                true
            }
            "block-selection" => {
                // Tabular output with one column block-selected
                // through the real Alt+drag model (start_block),
                // so the highlight is the rectangle the GUI draws.
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ ls -l screenshots/apps/terminal\r\nname                      size  mode\r\nterminal-light.png        4096  0644\r\nterminal-dark.png          512  0644\r\nterminal-glass.png       65536  0600\r\nterminal-sixel.png        8192  0644\r\n$ ",
                    );
                    let top = tab.top_line();
                    let mut sel =
                        Selection::start_block(PaneId::Primary, CellPos::new(top + 2, 25));
                    sel.extend_to(CellPos::new(top + 5, 29));
                    sel.finish();
                    self.selection = Some(sel);
                }
                self.notice = Some(
                    "Block selected 4 lines \u{d7} 5 columns \u{b7} Ctrl+Shift+C copies the column \u{b7} Alt+drag selects a block"
                        .into(),
                );
                self.blink_on = true;
                true
            }
            "settings" => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ crabby-terminal\r\nSettings panel: font size and theme, persisted in the session file\r\nCtrl+= / Ctrl+- / Ctrl+0 and Ctrl+Shift+L do the same from the keyboard\r\n$ ",
                    );
                }
                // Non-default size so Reset is enabled in the
                // shot; direct field set, no save/notice.
                self.font_size = clamp_font_size(16.0);
                self.settings_open = true;
                self.blink_on = true;
                true
            }
            "xtwinops" => {
                // Real XTWINOPS queries through the grid; the
                // replies are captured (probe_responses) and
                // shown escaped, exactly as a graphics client
                // (kitty sizing) would receive them.
                if let Some(tab) = self.tabs.active_mut() {
                    let raw = tab.probe_responses(b"\x1b[11t\x1b[14t\x1b[16t\x1b[18t");
                    let shown = String::from_utf8_lossy(&raw).replace('\x1b', "ESC");
                    let mut parts = shown.split_inclusive('t');
                    let (state, area, cell, grid) = (
                        parts.next().unwrap_or(""),
                        parts.next().unwrap_or(""),
                        parts.next().unwrap_or(""),
                        parts.next().unwrap_or(""),
                    );
                    tab.feed_output(
                        format!(
                            "\x1b[2J\x1b[H$ xtwinops-probe\r\nCSI 11t  window state   -> {state}\r\nCSI 14t  text area px   -> {area}\r\nCSI 16t  cell size px   -> {cell}\r\nCSI 18t  text area cells -> {grid}\r\nkitty/sixel clients size images from the cell reply;\r\nwindow manipulation from output is not honoured.\r\n$ "
                        )
                        .as_bytes(),
                    );
                }
                self.notice = Some(
                    "XTWINOPS reports \u{b7} cell pixels follow font zoom \u{b7} winsize carries pixels too"
                        .into(),
                );
                self.blink_on = true;
                true
            }
            "tab-overflow" => {
                // Twelve tabs: more than fit at minimum width,
                // so the strip shrinks, windows and shows the
                // earlier/later overflow buttons. Shell-less
                // sessions (missing profile) with OSC titles
                // fed through the real grid path — one title
                // carries a bidi override + zero-width mark
                // to show display sanitization. No PTYs spawn.
                let (cols, rows) = self
                    .tabs
                    .active()
                    .map(|t| (t.cols(), t.rows()))
                    .unwrap_or((100, 30));
                while self.tabs.len() < 12 {
                    let session =
                        TabSession::spawn(ProfileKind::Bash, None, &self.cwd.clone(), cols, rows);
                    self.tabs.push(session);
                }
                for (i, tab) in self.tabs.iter_mut().enumerate() {
                    let title = if i == 8 {
                        "release\u{202e}2026\u{200b} candidate".to_string()
                    } else {
                        format!("build-{i:02}")
                    };
                    tab.feed_output(format!("\x1b]2;{title}\x07").as_bytes());
                }
                if let Some(tab) = self.tabs.iter_mut().nth(8) {
                    tab.feed_output(
                        b"\x1b[2J\x1b[H$ cargo test -p crabby-terminal\r\ntest result: ok; 0 failed\r\n$ ",
                    );
                }
                self.tabs.activate(8);
                self.tab_scroll = 4;
                self.tab_scroll_anchor = 8;
                self.notice = Some(
                    "12 tabs \u{b7} tab bar windows with earlier/later buttons \u{b7} Ctrl+Tab cycles every tab"
                        .into(),
                );
                self.blink_on = true;
                true
            }
            _ => false,
        }
    }
    /// The one font-zoom path: keyboard (Ctrl+=/-/0), the
    /// settings panel buttons and AT activation all land here,
    /// so clamp, notice and persistence cannot drift. Geometry
    /// follows automatically (the loop recomputes pane sizes
    /// from `font_size` every frame). The main loop saves the
    /// session when `session_save_pending` is set.
    fn set_font_size(&mut self, size: f32) {
        self.font_size = clamp_font_size(size);
        self.session_save_pending = true;
        self.notice = Some(trf(
            self.locale,
            if self.font_size == FONT_SIZE {
                "font_notice"
            } else {
                "font_notice_reset"
            },
            &[("size", &format!("{:.0}", self.font_size))],
        ));
    }
    /// The one theme path: Ctrl+Shift+L and the settings
    /// panel both land here, so the notice and session
    /// persistence cannot drift.
    fn set_theme(&mut self, theme: ChromeTheme) {
        self.theme = self.a11y.theme(theme_kind(theme));
        self.session_save_pending = true;
        self.notice = Some(trf(
            self.locale,
            "theme_notice",
            &[("theme", theme_label(self.locale, self.theme.kind))],
        ));
    }
    fn cycle_theme(&mut self) {
        self.set_theme(chrome_theme(self.theme.kind).next());
    }

    /// Activate a registered control id (keyboard, AT or the
    /// geometry click paths all funnel here where practical).
    fn activate(&mut self, id: &str, cols: usize, rows: usize) {
        if let Some(n) = id.strip_prefix("tab-close:") {
            if let Ok(i) = n.parse::<usize>() {
                if !self.close_tab(i) {
                    self.quit = true;
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("tab:") {
            if let Ok(i) = n.parse::<usize>() {
                self.tabs.activate(i);
                self.selection = None;
                if let Some((layout, _)) = &mut self.split {
                    layout.focus = PaneFocus::Primary;
                }
            }
            return;
        }
        match id {
            "tabs-prev" => {
                self.tab_scroll = self.tab_scroll.saturating_sub(self.tab_page.max(1));
            }
            "tabs-next" => {
                self.tab_scroll = self.tab_scroll.saturating_add(self.tab_page.max(1));
            }
            "new-tab" => {
                self.open_tab(ProfileKind::default_for(Os::current()), cols, rows);
            }
            "split-right" => self.toggle_split(SplitOrientation::SideBySide, cols, rows),
            "split-down" => self.toggle_split(SplitOrientation::Stacked, cols, rows),
            "profile:powershell" => {
                self.open_tab(ProfileKind::PowerShell, cols, rows);
            }
            "profile:bash" => {
                self.open_tab(ProfileKind::Bash, cols, rows);
            }
            "pane:primary" => {
                if let Some((layout, _)) = &mut self.split {
                    layout.focus = PaneFocus::Primary;
                }
            }
            "pane:secondary" => {
                if let Some((layout, _)) = &mut self.split {
                    layout.focus = PaneFocus::Secondary;
                }
            }
            "pane-close" => {
                self.close_split();
                self.selection = None;
            }
            "find-case" => {
                self.find_case = self.find_case.cycle();
                self.refresh_find(true);
            }
            "find-word" => {
                self.find_whole_word = !self.find_whole_word;
                self.refresh_find(true);
            }
            "find-regex" => {
                self.find_regex = !self.find_regex;
                self.refresh_find(true);
            }
            "rename-query" => {
                if !self.rename_open {
                    self.open_rename();
                }
            }
            "rename-close" => self.rename_open = false,
            "find-prev" => self.step_find(false),
            "find-next" => self.step_find(true),
            "find-close" => self.find_open = false,
            "find-query" => {
                self.find_open = true;
                self.refresh_find(true);
            }
            "settings" => self.settings_open = !self.settings_open,
            "settings-close" => self.settings_open = false,
            "settings-font-decrease" => self.set_font_size(self.font_size - 1.0),
            "settings-font-increase" => self.set_font_size(self.font_size + 1.0),
            "settings-font-reset" => self.set_font_size(FONT_SIZE),
            "settings-theme-cycle" => self.cycle_theme(),
            "settings-cursor-blink" => {
                self.cursor_blink = !self.cursor_blink;
                self.blink_on = true;
                self.session_save_pending = true;
                self.notice = Some(format!(
                    "Cursor blink {}",
                    if self.cursor_blink { "on" } else { "off" }
                ));
            }
            "settings-notifications" => {
                self.notifications_enabled = !self.notifications_enabled;
                self.session_save_pending = true;
                self.sync_pane_settings();
                self.notice = Some(format!(
                    "Program notifications {}",
                    if self.notifications_enabled {
                        "on"
                    } else {
                        "off"
                    }
                ));
            }
            _ => {}
        }
    }

    /// F6 chrome-focus keyboard routing. Returns true when the
    /// key was consumed; unconsumed keys keep their terminal /
    /// shortcut meaning. Plain Tab reaches the shell unless
    /// chrome focus is on.
    fn handle_a11y_key(
        &mut self,
        key: Key,
        modifiers: Modifiers,
        cols: usize,
        rows: usize,
    ) -> bool {
        if key == Key::F(6) {
            self.chrome_focus = !self.chrome_focus;
            if self.chrome_focus {
                let _ = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                self.notice =
                    Some("Chrome focus: Tab/arrows move, Enter activates, Esc returns".into());
            } else {
                self.notice = Some(tr(self.locale, "terminal_focus").into());
            }
            return true;
        }
        if !self.chrome_focus {
            return false;
        }
        if key == Key::Escape {
            if self.settings_open {
                self.settings_open = false;
                self.notice = Some(tr(self.locale, "settings_closed").into());
                return true;
            }
            self.chrome_focus = false;
            self.notice = Some(tr(self.locale, "terminal_focus").into());
            return true;
        }
        let nav = match key {
            Key::Tab if modifiers.shift => Some(A11yKey::ShiftTab),
            Key::Tab => Some(A11yKey::Tab),
            Key::Left => Some(A11yKey::Left),
            Key::Right => Some(A11yKey::Right),
            Key::Up => Some(A11yKey::Up),
            Key::Down => Some(A11yKey::Down),
            Key::Home => Some(A11yKey::Home),
            Key::End => Some(A11yKey::End),
            Key::PageUp => Some(A11yKey::PageUp),
            Key::PageDown => Some(A11yKey::PageDown),
            Key::Char(c) if modifiers.alt => Some(A11yKey::AccessKey(c)),
            _ => None,
        };
        if let Some(nav) = nav {
            if let A11yKeyOutcome::Focused(id) = self.a11y.handle_key(nav) {
                // Arrowing onto a tab selects it (tab pattern);
                // Tabbing onto it does not.
                if id.starts_with("tab:") && !matches!(nav, A11yKey::Tab | A11yKey::ShiftTab) {
                    self.activate(&id, cols, rows);
                }
            }
            return true;
        }
        if matches!(key, Key::Enter | Key::Space) {
            // In the find field Enter steps matches, as before.
            if self.find_open && self.a11y.focused_id() == Some("find-query") {
                if key == Key::Enter {
                    self.step_find(!modifiers.shift);
                    return true;
                }
                return false; // space types into the query
            }
            let outcome = self.a11y.handle_key(if key == Key::Enter {
                A11yKey::Enter
            } else {
                A11yKey::Space
            });
            if let A11yKeyOutcome::Activate(id) = outcome {
                self.activate(&id, cols, rows);
                // Landing in a tab/pane/profile returns typing
                // focus to the terminal; find stepping stays.
                if !id.starts_with("find-")
                    && !id.starts_with("settings")
                    && !id.starts_with("tab-close:")
                    && !id.starts_with("tabs-")
                {
                    self.chrome_focus = false;
                }
            }
            return true;
        }
        false
    }

    /// Drain AT-SPI commands through the same activation path
    /// as keyboard/pointer. Range/caret/multi-selection have no
    /// Terminal controls and stay honestly unhandled.
    fn poll_a11y_commands(&mut self, cols: usize, rows: usize) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id, cols, rows);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) && action_id.starts_with("tab:") {
                        self.activate(&action_id, cols, rows);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => {
                    if action_id == "find-query" {
                        self.find_open = true;
                        self.find_query = text.chars().take(128).collect();
                        self.refresh_find(true);
                    } else if action_id == "rename-query" {
                        // AT set-text on the rename field commits
                        // the name, like typing + Enter.
                        if !self.rename_open {
                            self.open_rename();
                        }
                        self.rename_query = text.chars().take(128).collect();
                        self.commit_rename();
                    }
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Terminal", Rect::new(0.0, 0.0, 1280.0, 800.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        self.a11y.pointer_focus(&id);
                        self.activate(&id, cols, rows);
                    }
                }
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }
    /// Open (or re-orient) the split pane. The new pane runs the
    /// same profile as the active tab, in the same directory, and
    /// takes focus. Toggling the same orientation closes it.
    fn toggle_split(&mut self, orientation: SplitOrientation, cols: usize, rows: usize) {
        match &mut self.split {
            Some((layout, _)) if layout.orientation == orientation => {
                self.split = None;
            }
            Some((layout, _)) => {
                layout.orientation = orientation;
                layout.focus = PaneFocus::Secondary;
            }
            None => {
                let kind = self
                    .tabs
                    .active()
                    .map(|t| t.kind)
                    .unwrap_or_else(|| ProfileKind::default_for(Os::current()));
                let session = TabSession::spawn(kind, resolve_current(kind), &self.cwd, cols, rows);
                self.split = Some((SplitLayout::new(orientation), session));
            }
        }
    }
    fn close_split(&mut self) {
        self.split = None;
        self.dragging_divider = false;
    }
    /// Session that receives typed input / keys.
    fn focused_mut(&mut self) -> Option<&mut TabSession> {
        match &mut self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => Some(session),
            _ => self.tabs.active_mut(),
        }
    }
    /// Which pane currently has keyboard focus.
    fn focused_pane(&self) -> PaneId {
        match &self.split {
            Some((layout, _)) if layout.focus == PaneFocus::Secondary => PaneId::Secondary,
            _ => PaneId::Primary,
        }
    }

    /// Focus reporting (DECSET 1004): tell the previously
    /// focused pane it lost focus and the newly focused one
    /// it gained it. Only panes whose program asked hear
    /// anything (`send_focus` is a no-op otherwise), and
    /// only while the window itself is focused.
    fn report_focus_change(&mut self, before: PaneId) {
        let after = self.focused_pane();
        if before == after || !self.window_focused {
            return;
        }
        match before {
            PaneId::Primary => {
                if let Some(tab) = self.tabs.active_mut() {
                    tab.send_focus(false);
                }
            }
            PaneId::Secondary => {
                if let Some((_, session)) = &mut self.split {
                    session.send_focus(false);
                }
            }
        }
        if let Some(tab) = self.focused_mut() {
            tab.send_focus(true);
        }
    }

    /// Run one keybinding action. Every shortcut the binding
    /// table names lands here, whether the chord came from
    /// the defaults or a user override file, so rebinding
    /// cannot drift from behaviour. Paste is handled by the
    /// loop (it owns the window/clipboard); CloseTab sets
    /// `quit` when the last tab closes.
    fn dispatch_action(&mut self, action: BindAction, cols: usize, rows: usize) {
        match action {
            BindAction::NewTab => {
                self.open_tab(ProfileKind::default_for(Os::current()), cols, rows);
            }
            BindAction::CloseTab => {
                if !self.close_tab(self.tabs.active_index()) {
                    self.quit = true;
                }
            }
            BindAction::NextTab => self.tabs.cycle(1),
            BindAction::PrevTab => self.tabs.cycle(-1),
            BindAction::JumpTab(n) => {
                if (1..=9).contains(&n) {
                    self.tabs.activate(n as usize - 1);
                }
            }
            BindAction::ReopenClosedTab => self.reopen_closed_tab(cols, rows),
            BindAction::DuplicateTab => self.duplicate_tab(cols, rows),
            BindAction::RenameTab => self.open_rename(),
            BindAction::Find => {
                self.find_open = !self.find_open;
                if self.find_open {
                    self.refresh_find(true);
                }
            }
            BindAction::CycleTheme => self.cycle_theme(),
            BindAction::CopyLastCommandOutput => self.copy_last_command_output(),
            BindAction::ExportTranscript => self.export_transcript(),
            BindAction::Copy => {
                if !copy_selection(self) {
                    self.notice = Some(
                        "Nothing selected \u{b7} drag over text or double-click a word".into(),
                    );
                }
            }
            BindAction::Paste => {}
            BindAction::FontIncrease => self.set_font_size(self.font_size + 1.0),
            BindAction::FontDecrease => self.set_font_size(self.font_size - 1.0),
            BindAction::FontReset => self.set_font_size(FONT_SIZE),
            BindAction::Settings => self.settings_open = !self.settings_open,
            BindAction::ClosePane => self.close_split(),
            BindAction::PrevPrompt => self.jump_prompt(false),
            BindAction::NextPrompt => self.jump_prompt(true),
            BindAction::ScrollPageUp => {
                if let Some(tab) = self.focused_mut() {
                    let page = tab.rows() as isize;
                    tab.scroll_by(page);
                }
            }
            BindAction::ScrollPageDown => {
                if let Some(tab) = self.focused_mut() {
                    let page = tab.rows() as isize;
                    tab.scroll_by(-page);
                }
            }
            BindAction::SplitRight => self.toggle_split(SplitOrientation::SideBySide, cols, rows),
            BindAction::SplitDown => self.toggle_split(SplitOrientation::Stacked, cols, rows),
            BindAction::ToggleBookmark => self.toggle_bookmark(),
            BindAction::NextBookmark => self.jump_bookmark(true),
            BindAction::PrevBookmark => self.jump_bookmark(false),
        }
    }

    /// Ctrl+Up/Down shell-integration prompt jump.
    fn jump_prompt(&mut self, forward: bool) {
        if let Some(tab) = self.focused_mut() {
            let top = tab.top_line();
            let target = if forward {
                tab.shell.next_prompt(top)
            } else {
                tab.shell
                    .prev_prompt(top + tab.rows())
                    .filter(|&p| p < top + tab.rows())
                    .or_else(|| tab.shell.prev_prompt(top + 1))
            };
            if let Some(line) = target {
                tab.reveal_line(line);
            }
        }
    }

    /// Bookmark the focused pane's top visible line (the
    /// cursor line when live), or remove that bookmark.
    fn toggle_bookmark(&mut self) {
        let Some(tab) = self.focused_mut() else {
            return;
        };
        let line = if tab.scroll_offset == 0 {
            tab.scrollback_len() + tab.cursor().1
        } else {
            tab.top_line()
        };
        let label = tab
            .visible_line(tab.scroll_offset, line - tab.top_line())
            .map(|cells| cells.iter().map(|c| c.ch).collect::<String>())
            .unwrap_or_default();
        let existed = tab.bookmarks.contains(line);
        match tab.bookmarks.toggle(line, label.trim()) {
            Some(_) => {
                self.notice = Some(format!(
                    "Bookmarked line {} \u{b7} Ctrl+Shift+] / [ jumps ({} total)",
                    line + 1,
                    tab.bookmarks.len()
                ));
            }
            None if existed => {
                self.notice = Some(format!(
                    "Bookmark removed (line {}) \u{b7} {} left",
                    line + 1,
                    tab.bookmarks.len()
                ));
            }
            None => {
                self.notice = Some("Bookmark limit reached for this tab".into());
            }
        }
    }

    /// Jump to the next/previous bookmark, wrapping.
    fn jump_bookmark(&mut self, forward: bool) {
        let Some(tab) = self.focused_mut() else {
            return;
        };
        if tab.bookmarks.is_empty() {
            self.notice = Some("No bookmarks \u{b7} Ctrl+Shift+B bookmarks this line".into());
            return;
        }
        let top = tab.top_line();
        // next_after/prev_before wrap; prev is taken from the
        // top line so repeated presses walk upward.
        let target = if forward {
            tab.bookmarks.next_after(top)
        } else {
            tab.bookmarks.prev_before(top)
        };
        if let Some(bookmark) = target.cloned() {
            tab.reveal_line(bookmark.line);
            self.notice = Some(if bookmark.label.is_empty() {
                format!("Bookmark line {}", bookmark.line + 1)
            } else {
                format!(
                    "Bookmark line {} \u{b7} {}",
                    bookmark.line + 1,
                    bookmark.label
                )
            });
        }
    }

    /// Apply the loaded scheme's default colours to every
    /// pane (OSC 10/11 query answers) and the notification
    /// switch to every pane's gate. Called after config load,
    /// session restore, and settings toggles; new tabs pick
    /// both up in `poll_all`'s sync.
    fn sync_pane_settings(&mut self) {
        let (fg, bg, notifications) = (
            self.scheme.foreground,
            self.scheme.background,
            self.notifications_enabled,
        );
        for tab in self.tabs.iter_mut() {
            tab.set_default_colors(fg, bg);
            tab.set_notifications_enabled(notifications);
        }
        if let Some((_, session)) = &mut self.split {
            session.set_default_colors(fg, bg);
            session.set_notifications_enabled(notifications);
        }
    }

    fn snapshot_state(&self) -> SessionState {
        let mut state = SessionState::new(
            self.tabs
                .iter()
                .map(|t| TabState {
                    profile: t.kind,
                    cwd: t.cwd.clone(),
                    // Persist the sanitized display title, not
                    // raw program output.
                    title: display_title(t),
                    custom_title: t.custom_title().is_some(),
                })
                .collect(),
            self.tabs.active_index(),
        );
        state.font_size = clamp_font_size(self.font_size);
        state.theme = chrome_theme(self.theme.kind);
        state.cursor_blink = self.cursor_blink;
        state.notifications = self.notifications_enabled;
        if let Some((layout, secondary)) = &self.split {
            state.split = Some(SplitState {
                layout: *layout,
                secondary: TabState {
                    profile: secondary.kind,
                    cwd: secondary.cwd.clone(),
                    title: display_title(secondary),
                    custom_title: secondary.custom_title().is_some(),
                },
            });
        }
        state
    }

    /// Replace tabs/panes with a restored session (shells respawn
    /// in their saved directories).
    fn restore_state(&mut self, mut state: SessionState, cols: usize, rows: usize) {
        state.repair_cwds(&self.cwd.clone());
        self.font_size = clamp_font_size(state.font_size);
        self.cursor_blink = state.cursor_blink;
        self.notifications_enabled = state.notifications;
        // Restored theme applies unless the QA env override
        // named one explicitly (screenshot runs stay exact).
        if std::env::var_os("CRABBY_TERMINAL_THEME").is_none() {
            self.theme = self.a11y.theme(theme_kind(state.theme));
        }
        self.tabs = TabSet::new();
        self.tab_scroll = 0;
        self.tab_scroll_anchor = 0;
        // A hostile/oversized session file must not respawn
        // unbounded PTYs: restore at most MAX_TABS tabs and
        // say so when the rest are dropped.
        let dropped = state.tabs.len().saturating_sub(MAX_TABS);
        for tab in state.tabs.iter().take(MAX_TABS) {
            let mut session = TabSession::spawn(
                tab.profile,
                resolve_current(tab.profile),
                &tab.cwd,
                cols,
                rows,
            );
            if tab.custom_title {
                session.set_custom_title(Some(&tab.title));
            }
            self.tabs.push(session);
        }
        if dropped > 0 {
            self.notice = Some(format!(
                "Session had {} tabs \u{b7} restored the first {MAX_TABS} (tab limit)",
                state.tabs.len()
            ));
        }
        let active = state.active.min(self.tabs.len().saturating_sub(1));
        self.tabs.activate(active);
        self.tab_scroll_anchor = self.tabs.active_index();
        self.split = state.split.map(|split| {
            let mut session = TabSession::spawn(
                split.secondary.profile,
                resolve_current(split.secondary.profile),
                &split.secondary.cwd,
                cols,
                rows,
            );
            if split.secondary.custom_title {
                session.set_custom_title(Some(&split.secondary.title));
            }
            (split.layout, session)
        });
    }

    /// Push the renderer's current cell size (font zoom
    /// included) into every pane, so XTWINOPS 14/16 answers
    /// and PTY winsize pixel fields match what is drawn.
    fn sync_cell_px(&mut self, text: &Text) {
        let w = text.mono_cell_w(self.font_size).round().max(1.0) as usize;
        let h = cell_h(self.font_size).round().max(1.0) as usize;
        for tab in self.tabs.iter_mut() {
            tab.set_cell_pixel_size(w, h);
        }
        if let Some((_, session)) = &mut self.split {
            session.set_cell_pixel_size(w, h);
        }
    }

    /// Re-anchor the held selection after `pane`'s scrollback
    /// dropped `trimmed` oldest lines; clear it when nothing
    /// of it survives (selection.rs `shift_for_trim`).
    fn apply_selection_trim(&mut self, pane: PaneId, trimmed: usize) {
        if trimmed == 0 {
            return;
        }
        if let Some(sel) = &mut self.selection {
            if sel.pane == pane && !sel.shift_for_trim(trimmed) {
                self.selection = None;
            }
        }
    }

    fn poll_all(&mut self, primary: (usize, usize), secondary: Option<(usize, usize)>) -> bool {
        let mut dirty = false;
        // Absolute-line holders (the selection) re-anchor by
        // the dropped-lines delta across this poll; capture the
        // totals for the two panes a selection can belong to.
        let primary_dropped = self
            .tabs
            .active()
            .map(|tab| tab.dropped_scrollback_lines())
            .unwrap_or(0);
        let secondary_dropped = self
            .split
            .as_ref()
            .map(|(_, session)| session.dropped_scrollback_lines())
            .unwrap_or(0);
        if self.find_open && self.find_tab != self.tabs.active_index() {
            self.find_tab = self.tabs.active_index();
            self.refresh_find(false);
        }
        // Only the active tab tracks window geometry; background
        // tabs keep draining so long-running output is not lost.
        // A background tab whose activity/bell/exited state
        // changes dirties the frame so its strip badge appears
        // without waiting for the cursor blink.
        let active = self.tabs.active_index();
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            if i == active {
                dirty |= tab.poll(primary.0, primary.1);
                tab.mark_seen();
            } else {
                let before = (tab.has_unseen_output(), tab.has_unseen_bell(), tab.exited);
                let (c, r) = (tab.cols(), tab.rows());
                tab.poll(c, r);
                let after = (tab.has_unseen_output(), tab.has_unseen_bell(), tab.exited);
                if after != before {
                    dirty = true;
                }
            }
        }
        if dirty && self.find_open && !self.find_query.is_empty() {
            self.refresh_find(false);
        }
        if let (Some((_, session)), Some((c, r))) = (&mut self.split, secondary) {
            dirty |= session.poll(c, r);
            // The split pane is visible; its output is seen.
            session.mark_seen();
        }
        let primary_trimmed = self
            .tabs
            .active()
            .map(|tab| tab.dropped_scrollback_lines())
            .unwrap_or(0)
            .saturating_sub(primary_dropped);
        self.apply_selection_trim(PaneId::Primary, primary_trimmed);
        let secondary_trimmed = self
            .split
            .as_ref()
            .map(|(_, session)| session.dropped_scrollback_lines())
            .unwrap_or(0)
            .saturating_sub(secondary_dropped);
        self.apply_selection_trim(PaneId::Secondary, secondary_trimmed);
        if self.cursor_blink && self.last_blink.elapsed() > Duration::from_millis(530) {
            self.last_blink = Instant::now();
            self.blink_on = !self.blink_on;
            dirty = true;
        }
        if !self.cursor_blink && !self.blink_on {
            self.blink_on = true;
            dirty = true;
        }
        // Keep scheme defaults + notification switch on every
        // pane (new tabs included); set_defaults preserves
        // program-set dynamic colours.
        self.sync_pane_settings();
        dirty |= self.drain_host_events();
        dirty
    }

    /// Present what program output asked the host for:
    /// desktop notifications (OSC 9/777/99, through each
    /// pane's policy gate), accessibility announcements, and
    /// pointer-shape changes (OSC 22). Notifications surface
    /// in the status bar (prefixed with the tab title when
    /// they came from a background tab); there is no OS
    /// notification-center bridge in the platform layer, so
    /// the status bar + announcement is the honest surface.
    fn drain_host_events(&mut self) -> bool {
        let mut dirty = false;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let active = self.tabs.active_index();
        let focused_pane = self.focused_pane();
        let mut notices: Vec<String> = Vec::new();
        for (i, tab) in self.tabs.iter_mut().enumerate() {
            let focused = self.window_focused && i == active && focused_pane == PaneId::Primary;
            for notification in tab.drain_notifications(focused, now_ms) {
                let summary = notification.summary();
                notices.push(if i == active {
                    summary
                } else {
                    format!("{} \u{b7} {summary}", display_title(tab))
                });
            }
            if let Some(announcement) = tab.next_announcement() {
                self.announcement = Some(announcement.spoken());
                dirty = true;
            }
        }
        if let Some((_, session)) = &mut self.split {
            let focused = self.window_focused && focused_pane == PaneId::Secondary;
            for notification in session.drain_notifications(focused, now_ms) {
                notices.push(notification.summary());
            }
            if let Some(announcement) = session.next_announcement() {
                self.announcement = Some(announcement.spoken());
                dirty = true;
            }
        }
        if let Some(last) = notices.into_iter().last() {
            self.notice = Some(last);
            dirty = true;
        }
        // Pointer shape (OSC 22) of the focused pane.
        let shape = match &self.split {
            Some((layout, session)) if layout.focus == PaneFocus::Secondary => {
                session.pointer_shape.clone()
            }
            _ => self.tabs.active().and_then(|t| t.pointer_shape.clone()),
        };
        if shape != self.pointer_shape_seen {
            if let Some(shape) = &shape {
                self.notice = Some(format!("Pointer shape: {shape}"));
                dirty = true;
            }
            self.pointer_shape_seen = shape;
        }
        dirty
    }
}

// ---------- layout ----------
/// Tab strip geometry. Tabs shrink from 220px to a 104px
/// minimum before the strip windows: past that, a visible
/// window of tabs sits between earlier/later overflow
/// buttons, and the new-tab button always stays inside the
/// strip (left of the split/profile launchers) instead of
/// tabs running off the right edge over them.
const TAB_MIN_W: f32 = 104.0;
const TAB_MAX_W: f32 = 220.0;
const TAB_GAP: f32 = 6.0;
const TAB_STRIP_LEFT: f32 = 10.0;
const TAB_OVERFLOW_BTN_W: f32 = 28.0;
const NEW_TAB_BTN_W: f32 = 34.0;

#[derive(Clone, Copy, Debug, PartialEq)]
struct TabStrip {
    /// Visible tab range `start..end`.
    start: usize,
    end: usize,
    /// Width of each visible tab.
    width: f32,
    /// Earlier/later overflow buttons; both present (one
    /// possibly disabled) whenever the strip windows, so
    /// geometry does not jump while scrolling.
    prev: Option<Rect>,
    next: Option<Rect>,
    new_tab: Rect,
    count: usize,
}

impl TabStrip {
    fn capacity(&self) -> usize {
        self.end - self.start
    }
    fn hidden_before(&self) -> usize {
        self.start
    }
    fn hidden_after(&self) -> usize {
        self.count - self.end
    }
    fn rect(&self, i: usize) -> Rect {
        let lead = if self.prev.is_some() {
            TAB_OVERFLOW_BTN_W + TAB_GAP
        } else {
            0.0
        };
        Rect::new(
            TAB_STRIP_LEFT + lead + (i - self.start) as f32 * (self.width + TAB_GAP),
            8.0,
            self.width,
            32.0,
        )
    }
    fn close_rect(&self, i: usize) -> Rect {
        let r = self.rect(i);
        Rect::new(r.right() - 28.0, r.y() + 6.0, 20.0, 20.0)
    }
}

/// Pure strip layout for window width `w`. `scroll` is the
/// requested first visible tab; with `follow_active` the
/// window is adjusted the minimum amount to show `active`
/// (keyboard cycling / Alt+digit / new tab), otherwise the
/// scroll position is honoured (overflow-button paging may
/// legitimately leave the active tab off-strip).
fn tab_strip_layout(
    w: f32,
    count: usize,
    active: usize,
    scroll: usize,
    follow_active: bool,
) -> TabStrip {
    // Split buttons start at w-472; keep the whole strip
    // (tabs + overflow + new-tab) left of them. On very
    // narrow windows the launchers already overlap the
    // strip's home; keep at least one minimum tab usable.
    let strip_right = (w - 482.0).max(TAB_STRIP_LEFT + TAB_MIN_W + TAB_GAP + NEW_TAB_BTN_W);
    let avail_tabs = (strip_right - TAB_STRIP_LEFT - TAB_GAP - NEW_TAB_BTN_W).max(TAB_MIN_W);
    if count == 0 {
        return TabStrip {
            start: 0,
            end: 0,
            width: TAB_MAX_W,
            prev: None,
            next: None,
            new_tab: Rect::new(TAB_STRIP_LEFT, 8.0, NEW_TAB_BTN_W, 32.0),
            count,
        };
    }
    let ideal = (avail_tabs - TAB_GAP * (count - 1) as f32) / count as f32;
    if ideal >= TAB_MIN_W {
        // Everything fits, shrinking below the old 120px
        // floor before any windowing is needed.
        let width = ideal.min(TAB_MAX_W);
        let new_x = TAB_STRIP_LEFT + count as f32 * width + count as f32 * TAB_GAP;
        return TabStrip {
            start: 0,
            end: count,
            width,
            prev: None,
            next: None,
            new_tab: Rect::new(new_x, 8.0, NEW_TAB_BTN_W, 32.0),
            count,
        };
    }
    // Windowed: reserve both overflow buttons, fit as many
    // minimum-width tabs as possible, then widen the visible
    // tabs to fill the strip.
    let reserve = 2.0 * (TAB_OVERFLOW_BTN_W + TAB_GAP);
    let capacity = (((avail_tabs - reserve + TAB_GAP) / (TAB_MIN_W + TAB_GAP)).floor() as usize)
        .clamp(1, count);
    let width = ((avail_tabs - reserve - TAB_GAP * (capacity - 1) as f32) / capacity as f32)
        .clamp(TAB_MIN_W, TAB_MAX_W);
    let mut start = scroll.min(count - capacity);
    if follow_active {
        let active = active.min(count - 1);
        if active < start {
            start = active;
        } else if active >= start + capacity {
            start = active + 1 - capacity;
        }
    }
    let tabs_x = TAB_STRIP_LEFT + TAB_OVERFLOW_BTN_W + TAB_GAP;
    let tabs_right = tabs_x + capacity as f32 * width + (capacity - 1) as f32 * TAB_GAP;
    TabStrip {
        start,
        end: start + capacity,
        width,
        prev: Some(Rect::new(TAB_STRIP_LEFT, 8.0, TAB_OVERFLOW_BTN_W, 32.0)),
        next: Some(Rect::new(
            tabs_right + TAB_GAP,
            8.0,
            TAB_OVERFLOW_BTN_W,
            32.0,
        )),
        new_tab: Rect::new(
            tabs_right + TAB_GAP + TAB_OVERFLOW_BTN_W + TAB_GAP,
            8.0,
            NEW_TAB_BTN_W,
            32.0,
        ),
        count,
    }
}
fn profile_rect(i: usize, w: f32) -> Rect {
    // Right-aligned PowerShell / bash launchers.
    Rect::new(w - 252.0 + i as f32 * 122.0, 8.0, 114.0, 32.0)
}
/// Pane background per theme: the grid stays a dark terminal
/// surface in every theme (Windows Terminal does the same in
/// light mode); Glass gets a deep-blue tint under its
/// translucent chrome.
fn pane_bg(app: &App) -> Color {
    if app.scheme_loaded {
        return rgb_color(app.scheme.background);
    }
    match app.theme.kind {
        ThemeKind::Glass => Color::rgb(0x0e, 0x1e, 0x36),
        ThemeKind::Light => Color::rgb(0x10, 0x14, 0x1b),
        ThemeKind::Dark => BODY_BG,
    }
}

/// Scheme `Rgb` as a renderer colour.
fn rgb_color(c: Rgb) -> Color {
    Color::rgb(c.r, c.g, c.b)
}

/// Remap a grid-resolved cell colour through the loaded
/// scheme (palette slots + default foreground; truecolor
/// passes through). No scheme loaded = colour unchanged, so
/// the built-in palette paints exactly as before.
fn scheme_color(app: &App, color: Color) -> Color {
    if !app.scheme_loaded {
        return color;
    }
    rgb_color(
        app.scheme
            .remap_core_color(Rgb::new(color.r, color.g, color.b)),
    )
}

/// Find card geometry: (card, case, word, prev, next, close).
/// Find card geometry: (card, case, word, regex, prev, next,
/// close) — three toggles (Aa / W / .*) then stepping.
fn find_layout(w: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect, Rect) {
    let cw = 544.0f32.min(w - 24.0);
    let card = Rect::new(w - cw - 12.0, tab_bar_h() + 10.0, cw, 48.0);
    let btn = |i: f32| {
        Rect::new(
            card.right() - 12.0 - (6.0 - i) * 38.0,
            card.y() + 8.0,
            32.0,
            32.0,
        )
    };
    (
        card,
        btn(0.0),
        btn(1.0),
        btn(2.0),
        btn(3.0),
        btn(4.0),
        btn(5.0),
    )
}

/// Rename card geometry: (card, field, close), same top-right
/// slot as the find card (the two never show together).
fn rename_layout(w: f32) -> (Rect, Rect, Rect) {
    let cw = 420.0f32.min(w - 24.0);
    let card = Rect::new(w - cw - 12.0, tab_bar_h() + 10.0, cw, 48.0);
    let close = Rect::new(card.right() - 44.0, card.y() + 8.0, 32.0, 32.0);
    let field = Rect::new(card.x() + 10.0, card.y() + 8.0, cw - 64.0, 32.0);
    (card, field, close)
}

fn split_rect(i: usize, w: f32) -> Rect {
    // Split buttons sit left of Settings + the profile launchers.
    Rect::new(w - 584.0 + i as f32 * 110.0, 8.0, 104.0, 32.0)
}
fn settings_button_rect(w: f32) -> Rect {
    Rect::new(w - 364.0, 8.0, 104.0, 32.0)
}

/// Settings card geometry: (card, decrease, increase, reset,
/// theme, cursor-blink, notifications, close). Top-right
/// under the tab bar, like the find card.
fn settings_layout(w: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect, Rect, Rect) {
    let cw = 360.0f32.min(w - 24.0);
    let card = Rect::new(w - cw - 12.0, tab_bar_h() + 10.0, cw, 280.0);
    let btn_y = card.y() + 62.0;
    let decrease = Rect::new(card.x() + 16.0, btn_y, 44.0, 36.0);
    let increase = Rect::new(card.x() + 68.0, btn_y, 44.0, 36.0);
    // Wide enough for fr/de/es reset labels without ellipsis.
    let reset = Rect::new(card.x() + 120.0, btn_y, 140.0, 36.0);
    let theme = Rect::new(card.x() + 16.0, card.y() + 108.0, 220.0, 36.0);
    let blink = Rect::new(card.x() + 16.0, card.y() + 154.0, 220.0, 36.0);
    let notifications = Rect::new(card.x() + 16.0, card.y() + 200.0, 260.0, 36.0);
    let close = Rect::new(card.right() - 44.0, card.y() + 10.0, 32.0, 32.0);
    (
        card,
        decrease,
        increase,
        reset,
        theme,
        blink,
        notifications,
        close,
    )
}
const PANE_HEADER_H: f32 = 28.0;
fn body_area(w: f32, h: f32) -> Rect {
    Rect::new(0.0, tab_bar_h(), w, (h - tab_bar_h() - status_h()).max(0.0))
}
/// Row height at the current zoom (CELL_H is the 100% value).
fn cell_h(font_size: f32) -> f32 {
    CELL_H * font_size / FONT_SIZE
}
fn grid_size(text: &Text, w: f32, h: f32, font_size: f32) -> (usize, usize) {
    grid_size_in(text, body_area(w, h), false, font_size)
}
fn grid_size_in(text: &Text, rect: Rect, header: bool, font_size: f32) -> (usize, usize) {
    let cell_w = text.mono_cell_w(font_size);
    let cols = (((rect.width() - 24.0) / cell_w).floor() as usize).max(10);
    let head = if header { PANE_HEADER_H } else { 0.0 };
    let rows = (((rect.height() - head - 12.0) / cell_h(font_size)).floor() as usize).max(3);
    (cols, rows)
}
/// (primary cols/rows, secondary cols/rows when split).
fn pane_sizes(text: &Text, app: &App, w: f32, h: f32) -> ((usize, usize), Option<(usize, usize)>) {
    let area = body_area(w, h);
    match &app.split {
        Some((layout, _)) => {
            let (primary, secondary, _) = layout.rects(area);
            (
                grid_size_in(text, primary, true, app.font_size),
                Some(grid_size_in(text, secondary, true, app.font_size)),
            )
        }
        None => (grid_size_in(text, area, false, app.font_size), None),
    }
}
fn pane_close_rect(rect: Rect) -> Rect {
    Rect::new(rect.right() - 34.0, rect.y() + 4.0, 26.0, 20.0)
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    app.hits.clear();
    // Before borrowing the theme: layout mutates scroll state.
    let strip = app.strip_layout(w);
    let t = &app.theme;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    p.fill_rect(Rect::new(0.0, 0.0, w, h), pane_bg(app));
    if t.kind == ThemeKind::Glass {
        // Soft accent glow so translucent chrome has something
        // to composite over (opaque framebuffer, no real blur).
        p.circle(Point::new(w * 0.82, -120.0), 300.0, ACCENT.with_alpha(14));
        p.circle(
            Point::new(w * 0.08, h + 140.0),
            280.0,
            Color::rgb(0x4c, 0xc2, 0xff).with_alpha(12),
        );
    }
    // Tab bar: navy chrome in every theme.
    suite::panel_gradient(
        &mut p,
        Rect::new(0.0, 0.0, w, tab_bar_h()),
        suite::palette(t.kind).chrome_top,
        suite::palette(t.kind).chrome_bottom,
        t.is_glass(),
    );
    p.fill_rect(
        Rect::new(0.0, tab_bar_h() - 1.0, w, 1.0),
        suite::palette(t.kind).accent,
    );
    for (i, tab) in app
        .tabs
        .iter()
        .enumerate()
        .filter(|(i, _)| (strip.start..strip.end).contains(i))
    {
        let r = strip.rect(i);
        let active = i == app.tabs.active_index();
        let hov = r.contains(app.hover);
        if active {
            p.rounded_rect(r, 8.0, pane_bg(app));
        } else {
            p.rounded_rect(r, 8.0, Color::WHITE.with_alpha(if hov { 52 } else { 26 }));
        }
        if active {
            p.fill_rect(
                Rect::new(r.x() + 10.0, r.bottom() - 3.0, r.width() - 20.0, 3.0),
                ACCENT,
            );
        }
        // Profile dot: orange PowerShell, green bash; hollow when exited.
        let dot = match tab.kind {
            ProfileKind::PowerShell => ACCENT,
            ProfileKind::Bash => Color::rgb(0x3f, 0xb9, 0x50),
        };
        if tab.exited {
            p.circle_border(
                Point::new(r.x() + 16.0, r.center().y),
                5.0,
                1.5,
                dot.with_alpha(140),
            );
        } else {
            p.circle(Point::new(r.x() + 16.0, r.center().y), 5.0, dot);
        }
        // Background activity/bell badge: a small dot left of
        // the close button (accent for output, brighter with a
        // ring for a bell). The active tab never badges — its
        // output is being seen.
        if !active && (tab.has_unseen_bell() || tab.has_unseen_output()) {
            let badge = Point::new(r.right() - 36.0, r.y() + 12.0);
            p.circle(badge, 4.0, ACCENT);
            if tab.has_unseen_bell() {
                p.circle_border(badge, 6.5, 1.5, ACCENT);
            }
        }
        // OSC 9;4 progress: bar along the tab's bottom edge
        // (red on error, amber paused, accent otherwise;
        // indeterminate shows a third-width segment).
        if let Some(progress) = tab.progress {
            use crabby_terminal::host_osc::ProgressState;
            let frac = match progress.state {
                ProgressState::Remove => 0.0,
                ProgressState::Indeterminate => 0.34,
                _ => progress.percent as f32 / 100.0,
            };
            let color = match progress.state {
                ProgressState::Remove => ACCENT,
                ProgressState::Error => Color::rgb(0xf8, 0x51, 0x49),
                ProgressState::Paused => Color::rgb(0xf2, 0xc9, 0x4c),
                _ => ACCENT,
            };
            p.fill_rect(
                Rect::new(
                    r.x() + 8.0,
                    r.bottom() - 4.0,
                    (r.width() - 16.0) * frac,
                    2.5,
                ),
                color,
            );
        }
        let shown_title = display_title(tab);
        // Narrow tabs reclaim padding so the label keeps a
        // readable run of characters beside dot and close.
        let (label_x, label_room) = if r.width() < 130.0 {
            (24.0, r.width() - 54.0)
        } else {
            (28.0, r.width() - 62.0)
        };
        let label = text.fit(&shown_title, 13.5, label_room.max(0.0));
        text.draw(
            &mut p,
            &label,
            r.x() + label_x,
            r.center().y + 5.0,
            13.5,
            if active {
                Color::rgb(0xe6, 0xed, 0xf3)
            } else {
                Color::rgb(0xc9, 0xd6, 0xe6)
            },
        );
        let mut meta = HitMeta::button(format!(
            "{}{}",
            trf(
                app.locale,
                "tab_label",
                &[("profile", tab.kind.label()), ("title", &shown_title)]
            ),
            if tab.exited {
                tr(app.locale, "exited_suffix")
            } else if tab.progress.is_some() {
                // Progress label is program-state, not chrome
                // text; leak-free via a static-ish suffix is
                // not possible, so it rides the status bar and
                // the bar itself; name stays localized.
                tr(app.locale, "activity_suffix")
            } else if !active && tab.has_unseen_bell() {
                tr(app.locale, "bell_suffix")
            } else if !active && tab.has_unseen_output() {
                tr(app.locale, "activity_suffix")
            } else {
                ""
            }
        ))
        .role(Role::Tab)
        .group(tr(app.locale, "terminal_tabs"))
        .selected(active);
        if i < 9 {
            meta = meta.shortcut(format!("Alt+{}", i + 1));
        }
        app.hits.push_semantic(r, format!("tab:{i}"), meta);
        let cr = strip.close_rect(i);
        app.hits.push_semantic(
            cr,
            format!("tab-close:{i}"),
            HitMeta::button(trf(app.locale, "close_tab", &[("title", &shown_title)])),
        );
        if cr.contains(app.hover) {
            p.rounded_rect(cr, 5.0, t.surface_hover);
        }
        text.draw(
            &mut p,
            "×",
            cr.center().x - 4.0,
            cr.center().y + 5.0,
            15.0,
            Color::rgb(0x9d, 0xb0, 0xc6),
        );
    }
    // Overflow paging buttons (windowed strip only). Both
    // stay registered; the exhausted direction is disabled
    // and dimmed, and labels carry the hidden-tab count.
    for (rect, id, glyph, hidden, what) in [
        (
            strip.prev,
            "tabs-prev",
            "\u{2039}",
            strip.hidden_before(),
            ("show_earlier", "no_earlier"),
        ),
        (
            strip.next,
            "tabs-next",
            "\u{203a}",
            strip.hidden_after(),
            ("show_later", "no_later"),
        ),
    ] {
        let Some(r) = rect else { continue };
        let enabled = hidden > 0;
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(if enabled {
                trf(app.locale, what.0, &[("hidden", &hidden.to_string())])
            } else {
                tr(app.locale, what.1).to_string()
            })
            .disabled(!enabled),
        );
        suite::button_surface(
            &mut p,
            r,
            if enabled {
                suite::Btn::Normal
            } else {
                suite::Btn::Disabled
            },
            &suite::palette(t.kind),
            suite::BtnState {
                hover: enabled && r.contains(app.hover),
                ..Default::default()
            },
        );
        text.draw(
            &mut p,
            glyph,
            r.center().x - 4.0,
            r.center().y + 6.0,
            17.0,
            if enabled {
                t.text
            } else {
                Color::rgb(0x7d, 0x8d, 0xa3)
            },
        );
    }
    // New-tab (+ = default profile) and profile launchers.
    // The strip layout always leaves room for it; at the tab
    // cap it stays clickable so the refusal notice explains
    // itself instead of the button silently vanishing.
    let nr = strip.new_tab;
    {
        let at_cap = app.tabs.len() >= MAX_TABS;
        app.hits.push_semantic(
            nr,
            "new-tab",
            HitMeta::button(if at_cap {
                trf(
                    app.locale,
                    "new_tab_limit",
                    &[("max", &MAX_TABS.to_string())],
                )
            } else {
                tr(app.locale, "new_tab").to_string()
            })
            .access_key('n')
            .shortcut("Ctrl+Shift+T"),
        );
        suite::button_surface(
            &mut p,
            nr,
            if at_cap {
                suite::Btn::Disabled
            } else {
                suite::Btn::Normal
            },
            &suite::palette(t.kind),
            suite::BtnState {
                hover: nr.contains(app.hover),
                ..Default::default()
            },
        );
        text.draw(
            &mut p,
            "+",
            nr.center().x - 5.0,
            nr.center().y + 6.0,
            18.0,
            if at_cap {
                Color::rgb(0x7d, 0x8d, 0xa3)
            } else {
                t.text
            },
        );
    }
    for (i, orientation) in [SplitOrientation::SideBySide, SplitOrientation::Stacked]
        .iter()
        .enumerate()
    {
        let r = split_rect(i, w);
        let active_split = matches!(&app.split, Some((l, _)) if l.orientation == *orientation);
        suite::button_surface(
            &mut p,
            r,
            if active_split {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            &suite::palette(t.kind),
            suite::BtnState {
                hover: r.contains(app.hover),
                focused: active_split,
                ..Default::default()
            },
        );
        app.hits.push_semantic(
            r,
            match orientation {
                SplitOrientation::SideBySide => "split-right",
                SplitOrientation::Stacked => "split-down",
            },
            HitMeta::button(tr(
                app.locale,
                match orientation {
                    SplitOrientation::SideBySide => "split_right",
                    SplitOrientation::Stacked => "split_down",
                },
            ))
            .role(Role::ToggleButton)
            .checked(active_split)
            .access_key(match orientation {
                SplitOrientation::SideBySide => 'r',
                SplitOrientation::Stacked => 'd',
            })
            .shortcut(match orientation {
                SplitOrientation::SideBySide => "Alt+Shift+=",
                SplitOrientation::Stacked => "Alt+Shift+-",
            }),
        );
        let label = tr(
            app.locale,
            match orientation {
                SplitOrientation::SideBySide => "split_right",
                SplitOrientation::Stacked => "split_down",
            },
        );
        let label = text.fit(label, 13.0, r.width() - 10.0);
        text.draw(
            &mut p,
            &label,
            r.center().x - text.width(&label, 13.0) / 2.0,
            r.center().y + 4.5,
            13.0,
            if active_split { Color::WHITE } else { t.text },
        );
    }
    {
        let r = settings_button_rect(w);
        suite::button_surface(
            &mut p,
            r,
            if app.settings_open {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            &suite::palette(t.kind),
            suite::BtnState {
                hover: r.contains(app.hover),
                focused: app.settings_open,
                ..Default::default()
            },
        );
        app.hits.push_semantic(
            r,
            "settings",
            HitMeta::button(tr(app.locale, "settings"))
                .role(Role::ToggleButton)
                .checked(app.settings_open)
                .access_key('s')
                .shortcut("Ctrl+,"),
        );
        let settings_label = tr(app.locale, "settings");
        text.draw(
            &mut p,
            settings_label,
            r.center().x - text.width(settings_label, 13.0) / 2.0,
            r.center().y + 4.5,
            13.0,
            if app.settings_open {
                Color::WHITE
            } else {
                t.text
            },
        );
    }
    for (i, kind) in ProfileKind::all().iter().enumerate() {
        let r = profile_rect(i, w);
        let installed = resolve_current(*kind).is_some();
        let style = if installed {
            suite::Btn::Normal
        } else {
            suite::Btn::Disabled
        };
        suite::button_surface(
            &mut p,
            r,
            style,
            &suite::palette(t.kind),
            suite::BtnState {
                hover: r.contains(app.hover) && installed,
                ..Default::default()
            },
        );
        p.border(r, 8.0, 1.0, t.border);
        app.hits.push_semantic(
            r,
            match kind {
                ProfileKind::PowerShell => "profile:powershell",
                ProfileKind::Bash => "profile:bash",
            },
            HitMeta::button(trf(
                app.locale,
                if installed {
                    "new_profile_tab"
                } else {
                    "new_profile_tab_missing"
                },
                &[("profile", kind.label())],
            ))
            .access_key(match kind {
                ProfileKind::PowerShell => 'p',
                ProfileKind::Bash => 'b',
            }),
        );
        let label = format!("+ {}", kind.label());
        let color = if installed {
            t.text
        } else {
            Color::rgb(0xb9, 0xc7, 0xda)
        };
        text.draw(
            &mut p,
            &label,
            r.center().x - text.width(&label, 13.5) / 2.0,
            r.center().y + 5.0,
            13.5,
            color,
        );
    }
    // Body: one pane, or two split panes with headers + divider.
    let area = body_area(w, h);
    if let Some(tab) = app.tabs.active() {
        match &app.split {
            Some((layout, secondary)) => {
                let (primary_rect, secondary_rect, divider) = layout.rects(area);
                app.hits.push_semantic(
                    primary_rect,
                    "pane:primary",
                    HitMeta::button(format!(
                        "Pane 1 terminal: {} \u{2014} {}{}",
                        tab.kind.label(),
                        display_title(tab),
                        if layout.focus == PaneFocus::Primary {
                            " (focused)"
                        } else {
                            ""
                        }
                    ))
                    .role(Role::Group)
                    .selected(layout.focus == PaneFocus::Primary),
                );
                app.hits.push_semantic(
                    secondary_rect,
                    "pane:secondary",
                    HitMeta::button(format!(
                        "Pane 2 terminal: {} \u{2014} {}{}",
                        secondary.kind.label(),
                        display_title(secondary),
                        if layout.focus == PaneFocus::Secondary {
                            " (focused)"
                        } else {
                            ""
                        }
                    ))
                    .role(Role::Group)
                    .selected(layout.focus == PaneFocus::Secondary),
                );
                app.hits.push_semantic(
                    pane_close_rect(secondary_rect),
                    "pane-close",
                    HitMeta::button("Close pane 2").shortcut("Ctrl+Shift+X"),
                );
                draw_pane(
                    &mut p,
                    app,
                    text,
                    tab,
                    primary_rect,
                    layout.focus == PaneFocus::Primary,
                    true,
                    "Pane 1",
                    false,
                    true,
                    PaneId::Primary,
                );
                draw_pane(
                    &mut p,
                    app,
                    text,
                    secondary,
                    secondary_rect,
                    layout.focus == PaneFocus::Secondary,
                    true,
                    "Pane 2",
                    true,
                    false,
                    PaneId::Secondary,
                );
                // Divider with grip dots.
                p.fill_rect(
                    divider,
                    if app.dragging_divider || divider.contains(app.hover) {
                        ACCENT
                    } else {
                        Color::rgb(0x2d, 0x3a, 0x4d)
                    },
                );
                for i in -1..=1 {
                    let c = divider.center();
                    let pt = match layout.orientation {
                        SplitOrientation::SideBySide => Point::new(c.x, c.y + i as f32 * 14.0),
                        SplitOrientation::Stacked => Point::new(c.x + i as f32 * 14.0, c.y),
                    };
                    p.circle(pt, 2.0, Color::rgb(0xc9, 0xd6, 0xe6));
                }
            }
            None => {
                app.hits.push_semantic(
                    area,
                    "pane:primary",
                    HitMeta::button(format!(
                        "Terminal: {} \u{2014} {}",
                        tab.kind.label(),
                        display_title(tab)
                    ))
                    .role(Role::Group)
                    .selected(true),
                );
                draw_pane(
                    &mut p,
                    app,
                    text,
                    tab,
                    area,
                    true,
                    false,
                    "",
                    false,
                    true,
                    PaneId::Primary,
                )
            }
        }
        // Find card (Windows Terminal style, top-right).
        if app.find_open {
            let (card, case_btn, word_btn, regex_btn, prev, next, close) = find_layout(w);
            p.shadow(
                card,
                10.0,
                Point::new(0.0, 4.0),
                14.0,
                Color::BLACK.with_alpha(90),
            );
            p.rounded_rect(card, 10.0, t.dialog_surface());
            p.border(card, 10.0, 1.0, t.border);
            let field = Rect::new(
                card.x() + 10.0,
                card.y() + 8.0,
                case_btn.x() - card.x() - 18.0,
                32.0,
            );
            p.rounded_rect(field, 6.0, t.content);
            p.border(field, 6.0, 2.0, ACCENT);
            let shown = if app.find_query.is_empty() {
                tr(app.locale, "find_placeholder").to_string()
            } else {
                text.fit(&app.find_query, 13.5, field.width() - 92.0)
            };
            text.draw(
                &mut p,
                &shown,
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                if app.find_query.is_empty() {
                    t.text_faint
                } else {
                    t.text
                },
            );
            if app.blink_on {
                let cx = field.x() + 11.0 + text.width(&shown, 13.5);
                if cx < field.right() - 86.0 {
                    p.fill_rect(
                        Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                        ACCENT,
                    );
                }
            }
            let count = if let Some(error) = &app.find_error {
                // Pattern error, not "no results": say what is
                // wrong with the regex (engine diagnostic).
                text.fit(
                    &trf(app.locale, "invalid_regex", &[("error", error)]),
                    12.0,
                    field.width() - 120.0,
                )
            } else if app.find_query.is_empty()
                || (!app.find_regex && app.find_query.trim().is_empty())
            {
                String::new()
            } else if app.find_matches.is_empty() {
                tr(app.locale, "no_results").to_string()
            } else {
                trf(
                    app.locale,
                    "match_of",
                    &[
                        (
                            "current",
                            &app.find_current.map(|i| i + 1).unwrap_or(0).to_string(),
                        ),
                        ("total", &app.find_matches.len().to_string()),
                    ],
                )
            };
            let cw2 = text.width(&count, 12.0);
            text.draw(
                &mut p,
                &count,
                field.right() - cw2 - 10.0,
                field.center().y + 4.0,
                12.0,
                t.text_muted,
            );
            app.hits.push_semantic(
                field,
                "find-query",
                HitMeta::button(if app.find_query.is_empty() {
                    tr(app.locale, "find_placeholder").to_string()
                } else {
                    trf(
                        app.locale,
                        "find_query_label",
                        &[("query", &app.find_query)],
                    )
                })
                .role(Role::TextField)
                .access_key('f')
                .shortcut("Ctrl+Shift+F"),
            );
            for (r, id, name_key) in [
                (prev, "find-prev", "prev_match"),
                (next, "find-next", "next_match"),
                (close, "find-close", "close_find"),
            ] {
                app.hits
                    .push_semantic(r, id, HitMeta::button(tr(app.locale, name_key)));
            }
            app.hits.push_semantic(
                case_btn,
                "find-case",
                HitMeta::button(trf(
                    app.locale,
                    "find_case",
                    &[("mode", app.find_case.label())],
                ))
                .role(Role::ToggleButton)
                .checked(app.find_case == CaseMode::Sensitive)
                .shortcut("Alt+C"),
            );
            app.hits.push_semantic(
                word_btn,
                "find-word",
                HitMeta::button(tr(app.locale, "whole_word"))
                    .role(Role::ToggleButton)
                    .checked(app.find_whole_word)
                    .shortcut("Alt+W"),
            );
            app.hits.push_semantic(
                regex_btn,
                "find-regex",
                HitMeta::button(tr(app.locale, "find_regex"))
                    .role(Role::ToggleButton)
                    .checked(app.find_regex)
                    .shortcut("Alt+R"),
            );
            // Toggle buttons: accent fill when active (sensitive
            // case / whole word); smart case shows muted Aa.
            for (r, label, active) in [
                (case_btn, "Aa", app.find_case == CaseMode::Sensitive),
                (word_btn, "W", app.find_whole_word),
                (regex_btn, ".*", app.find_regex),
            ] {
                if active {
                    p.rounded_rect(r, 6.0, ACCENT);
                } else if r.contains(app.hover) {
                    p.rounded_rect(r, 6.0, t.surface_hover);
                }
                let size = if label == "Aa" { 12.0 } else { 13.0 };
                let tw = text.width(label, size);
                text.draw(
                    &mut p,
                    label,
                    r.center().x - tw / 2.0,
                    r.center().y + 4.5,
                    size,
                    if active {
                        Color::WHITE
                    } else if label == "Aa" && app.find_case == CaseMode::Insensitive {
                        t.text_faint
                    } else {
                        t.text
                    },
                );
            }
            for (r, label) in [(prev, "\u{2039}"), (next, "\u{203a}"), (close, "\u{d7}")] {
                if r.contains(app.hover) {
                    p.rounded_rect(r, 6.0, t.surface_hover);
                }
                text.draw(
                    &mut p,
                    label,
                    r.center().x - 4.0,
                    r.center().y + 6.0,
                    17.0,
                    t.text,
                );
            }
        }
        // Rename card (Ctrl+Shift+R / double-click tab): one
        // text field, Enter commits (empty clears), Esc or ×
        // cancels. Same slot as the find card.
        if app.rename_open {
            let (card, field, close) = rename_layout(w);
            p.shadow(
                card,
                10.0,
                Point::new(0.0, 4.0),
                14.0,
                Color::BLACK.with_alpha(90),
            );
            p.rounded_rect(card, 10.0, t.dialog_surface());
            p.border(card, 10.0, 1.0, t.border);
            p.rounded_rect(field, 6.0, t.content);
            p.border(field, 6.0, 2.0, ACCENT);
            let shown = if app.rename_query.is_empty() {
                tr(app.locale, "rename_placeholder").to_string()
            } else {
                text.fit(&app.rename_query, 13.5, field.width() - 20.0)
            };
            text.draw(
                &mut p,
                &shown,
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                if app.rename_query.is_empty() {
                    t.text_faint
                } else {
                    t.text
                },
            );
            if app.blink_on && !app.rename_query.is_empty() {
                let cx = field.x() + 11.0 + text.width(&shown, 13.5);
                if cx < field.right() - 6.0 {
                    p.fill_rect(
                        Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                        ACCENT,
                    );
                }
            }
            let target_title = if app.rename_secondary {
                app.split
                    .as_ref()
                    .map(|(_, session)| display_title(session))
                    .unwrap_or_default()
            } else {
                app.tabs.active().map(display_title).unwrap_or_default()
            };
            app.hits.push_semantic(
                field,
                "rename-query",
                HitMeta::button(trf(app.locale, "rename_label", &[("title", &target_title)]))
                    .role(Role::TextField)
                    .shortcut("Ctrl+Shift+R"),
            );
            app.hits.push_semantic(
                close,
                "rename-close",
                HitMeta::button(tr(app.locale, "close_rename")),
            );
            if close.contains(app.hover) {
                p.rounded_rect(close, 6.0, t.surface_hover);
            }
            text.draw(
                &mut p,
                "\u{d7}",
                close.center().x - 4.0,
                close.center().y + 6.0,
                17.0,
                t.text,
            );
        }
        // Settings card: the persisted settings (font size,
        // theme). Buttons route through App::activate ->
        // set_font_size / cycle_theme, the keyboard paths.
        if app.settings_open {
            let (card, decrease, increase, reset, theme_btn, blink_btn, notify_btn, close) =
                settings_layout(w);
            p.shadow(
                card,
                10.0,
                Point::new(0.0, 4.0),
                14.0,
                Color::BLACK.with_alpha(90),
            );
            p.rounded_rect(card, 10.0, t.dialog_surface());
            p.border(card, 10.0, 1.0, t.border);
            app.hits.push_semantic(
                card,
                "settings-dialog",
                HitMeta::button(trf(
                    app.locale,
                    "settings_dialog",
                    &[
                        ("size", &format!("{:.0}", app.font_size)),
                        ("theme", theme_label(app.locale, app.theme.kind)),
                    ],
                ))
                .role(Role::Dialog)
                .disabled(true),
            );
            text.draw(
                &mut p,
                tr(app.locale, "settings"),
                card.x() + 16.0,
                card.y() + 28.0,
                16.0,
                t.text,
            );
            let size_label = trf(
                app.locale,
                "font_size_label",
                &[
                    ("size", &format!("{:.0}", app.font_size)),
                    ("min", &format!("{:.0}", MIN_FONT_SIZE)),
                    ("max", &format!("{:.0}", MAX_FONT_SIZE)),
                    ("default", &format!("{:.0}", FONT_SIZE)),
                ],
            );
            text.draw(
                &mut p,
                &size_label,
                card.x() + 16.0,
                card.y() + 52.0,
                13.5,
                t.text,
            );
            let theme_btn_label = trf(
                app.locale,
                "theme_button",
                &[("theme", theme_label(app.locale, app.theme.kind))],
            );
            for (r, id, name, label, shortcut) in [
                (
                    decrease,
                    "settings-font-decrease",
                    "decrease_font",
                    "-",
                    "Ctrl+-",
                ),
                (
                    increase,
                    "settings-font-increase",
                    "increase_font",
                    "+",
                    "Ctrl+=",
                ),
                (
                    reset,
                    "settings-font-reset",
                    "reset_font",
                    tr(app.locale, "reset"),
                    "Ctrl+0",
                ),
                (
                    theme_btn,
                    "settings-theme-cycle",
                    "cycle_theme",
                    theme_btn_label.as_str(),
                    "Ctrl+Shift+L",
                ),
                (
                    blink_btn,
                    "settings-cursor-blink",
                    if app.cursor_blink {
                        "cursor_blink_on"
                    } else {
                        "cursor_blink_off"
                    },
                    tr(
                        app.locale,
                        if app.cursor_blink {
                            "cursor_blink_on"
                        } else {
                            "cursor_blink_off"
                        },
                    ),
                    "",
                ),
                (
                    notify_btn,
                    "settings-notifications",
                    if app.notifications_enabled {
                        "notifications_on"
                    } else {
                        "notifications_off"
                    },
                    tr(
                        app.locale,
                        if app.notifications_enabled {
                            "notifications_on"
                        } else {
                            "notifications_off"
                        },
                    ),
                    "",
                ),
                (close, "settings-close", "close_settings", "\u{d7}", "Esc"),
            ] {
                let at_limit = (id == "settings-font-decrease" && app.font_size <= MIN_FONT_SIZE)
                    || (id == "settings-font-increase" && app.font_size >= MAX_FONT_SIZE)
                    || (id == "settings-font-reset" && app.font_size == FONT_SIZE);
                suite::button_surface(
                    &mut p,
                    r,
                    if at_limit {
                        suite::Btn::Disabled
                    } else {
                        suite::Btn::Normal
                    },
                    &suite::palette(t.kind),
                    suite::BtnState {
                        hover: r.contains(app.hover) && !at_limit,
                        ..Default::default()
                    },
                );
                app.hits.push_semantic(
                    r,
                    id,
                    HitMeta::button(tr(app.locale, name))
                        .shortcut(shortcut)
                        .disabled(at_limit),
                );
                let label = text.fit(label, 14.0, r.width() - 8.0);
                text.draw(
                    &mut p,
                    &label,
                    r.center().x - text.width(&label, 14.0) / 2.0,
                    r.center().y + 5.0,
                    14.0,
                    if at_limit { t.text_faint } else { t.text },
                );
            }
            text.draw(
                &mut p,
                tr(app.locale, "saved_note"),
                card.x() + 16.0,
                card.y() + 252.0,
                12.0,
                t.text_muted,
            );
            text.draw(
                &mut p,
                "CRABBY_TERMINAL_SESSION=off disables persistence.",
                card.x() + 16.0,
                card.y() + 270.0,
                12.0,
                t.text_muted,
            );
        }
        // Status bar: navy chrome, focused pane's session.
        suite::panel_gradient(
            &mut p,
            Rect::new(0.0, h - status_h(), w, status_h()),
            suite::palette(t.kind).chrome_top,
            suite::palette(t.kind).chrome_bottom,
            t.is_glass(),
        );
        p.fill_rect(
            Rect::new(0.0, h - status_h(), w, 1.0),
            suite::palette(t.kind).accent,
        );
        let (status_text, cols, rows, focus_label) = match &app.split {
            Some((layout, secondary)) if layout.focus == PaneFocus::Secondary => (
                secondary.status.clone(),
                secondary.cols(),
                secondary.rows(),
                tr(app.locale, "pane_focused_2"),
            ),
            Some(_) => (
                tab.status.clone(),
                tab.cols(),
                tab.rows(),
                tr(app.locale, "pane_focused_1"),
            ),
            None => (tab.status.clone(), tab.cols(), tab.rows(), ""),
        };
        let status = text.fit(
            &match &app.notice {
                Some(notice) => notice.clone(),
                None => format!("{status_text}{focus_label}"),
            },
            12.0,
            (w - 560.0).max(80.0),
        );
        text.draw(
            &mut p,
            &status,
            12.0,
            h - 9.0,
            12.0,
            Color::rgb(0xc9, 0xd6, 0xe6),
        );
        let focused_tab = match &app.split {
            Some((layout, secondary)) if layout.focus == PaneFocus::Secondary => secondary,
            _ => tab,
        };
        let exit_note = match focused_tab.shell.last_exit_code() {
            Some(code) => trf(app.locale, "last_exit", &[("code", &code.to_string())]),
            None => String::new(),
        };
        let link_count: usize = (0..focused_tab.rows())
            .filter_map(|row| focused_tab.visible_line(focused_tab.scroll_offset, row))
            .map(|line| {
                let text: String = line.iter().map(|c| c.ch).collect();
                find_links(text.trim_end()).len()
            })
            .sum();
        let link_note = if link_count > 0 {
            trf(
                app.locale,
                "links_count",
                &[("count", &link_count.to_string())],
            )
        } else {
            String::new()
        };
        let progress_note = match focused_tab.progress {
            Some(progress) => format!(" \u{b7} {}", progress.label()),
            None => String::new(),
        };
        let bookmark_note = if focused_tab.bookmarks.is_empty() {
            String::new()
        } else {
            format!(" \u{b7} {} bookmark(s)", focused_tab.bookmarks.len())
        };
        let right = if app.split.is_some() {
            format!(
                "{cols}\u{d7}{rows}{exit_note}{link_note}{progress_note}{bookmark_note} \u{b7} {}",
                tr(app.locale, "status_hints")
            )
        } else {
            format!(
                "{cols}\u{d7}{rows}{exit_note}{link_note}{progress_note}{bookmark_note} \u{b7} {}",
                tr(app.locale, "status_hints_find")
            )
        };
        let rw = text.width(&right, 12.0);
        text.draw(
            &mut p,
            &right,
            w - rw - 18.0,
            h - 9.0,
            12.0,
            Color::rgb(0x9d, 0xb0, 0xc6),
        );
        app.hits.push_semantic(
            Rect::new(0.0, h - status_h(), w, status_h()),
            "status",
            HitMeta::button(status).role(Role::StatusBar).disabled(true),
        );
        // Live-region announcement (announce.rs queue drained
        // in poll_all): published for the AT bridge.
        if let Some(announcement) = &app.announcement {
            app.hits.push_semantic(
                Rect::new(0.0, h - status_h(), w, status_h()),
                "announcement",
                HitMeta::button(announcement.clone())
                    .role(Role::StatusBar)
                    .disabled(true),
            );
        }
    }
    app.a11y.sync_hits(&app.hits);
    let pal = app.a11y.palette(app.theme.kind);
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Terminal", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

/// Draw one terminal image placement (sixel native pixels or
/// a kitty cell box) with nearest-neighbour sampling,
/// run-length merged per destination row and clipped to the
/// pane, so sampling work is bounded by the visible area
/// however large the declared display box is.
#[allow(clippy::too_many_arguments)]
fn draw_term_image(
    p: &mut Painter,
    ix: f32,
    iy: f32,
    dest_w: f32,
    dest_h: f32,
    width: usize,
    height: usize,
    pixels: &[Option<Color>],
    clip: Rect,
) {
    if width == 0 || height == 0 || dest_w <= 0.0 || dest_h <= 0.0 {
        return;
    }
    let x0 = ix.floor().max(clip.left().floor()) as i32;
    let x1 = (ix + dest_w).ceil().min(clip.right().ceil()) as i32;
    let y0 = iy.floor().max(clip.top().floor()) as i32;
    let y1 = (iy + dest_h).ceil().min(clip.bottom().ceil()) as i32;
    let src = |dx: i32, dy: i32| -> Option<Color> {
        let sx = (((dx as f32 - ix) / dest_w) * width as f32)
            .floor()
            .clamp(0.0, (width - 1) as f32) as usize;
        let sy = (((dy as f32 - iy) / dest_h) * height as f32)
            .floor()
            .clamp(0.0, (height - 1) as f32) as usize;
        pixels.get(sy * width + sx).copied().flatten()
    };
    for dy in y0..y1 {
        let mut dx = x0;
        while dx < x1 {
            let Some(color) = src(dx, dy) else {
                dx += 1;
                continue;
            };
            let start = dx;
            while dx < x1 && src(dx, dy) == Some(color) {
                dx += 1;
            }
            p.fill_rect(
                Rect::new(start as f32, dy as f32, (dx - start) as f32, 1.0),
                color,
            );
        }
    }
}

/// One terminal pane: optional header strip (split mode), VT grid,
/// cursor (focused pane only), scrollbar and scrollback badge.
#[allow(clippy::too_many_arguments)]
fn draw_pane(
    p: &mut Painter,
    app: &App,
    text: &Text,
    tab: &TabSession,
    rect: Rect,
    focused: bool,
    header: bool,
    label: &str,
    closable: bool,
    show_find: bool,
    pane_id: PaneId,
) {
    let t = &app.theme;
    let head = if header { PANE_HEADER_H } else { 0.0 };
    if header {
        let hr = Rect::new(rect.x(), rect.y(), rect.width(), PANE_HEADER_H);
        p.fill_rect(
            hr,
            if focused {
                Color::rgb(0x1c, 0x27, 0x3a)
            } else {
                Color::rgb(0x13, 0x1a, 0x26)
            },
        );
        if focused {
            p.fill_rect(
                Rect::new(hr.x(), hr.bottom() - 2.0, hr.width(), 2.0),
                ACCENT,
            );
        }
        let dot = match tab.kind {
            ProfileKind::PowerShell => ACCENT,
            ProfileKind::Bash => Color::rgb(0x3f, 0xb9, 0x50),
        };
        if tab.exited {
            p.circle_border(
                Point::new(hr.x() + 16.0, hr.center().y),
                4.5,
                1.5,
                dot.with_alpha(140),
            );
        } else {
            p.circle(Point::new(hr.x() + 16.0, hr.center().y), 4.5, dot);
        }
        let title = format!("{label} · {} — {}", tab.kind.label(), display_title(tab));
        let shown = text.fit(
            &title,
            12.5,
            (hr.width() - if closable { 84.0 } else { 44.0 }).max(40.0),
        );
        text.draw(
            p,
            &shown,
            hr.x() + 28.0,
            hr.center().y + 4.5,
            12.5,
            if focused {
                Color::rgb(0xe6, 0xed, 0xf3)
            } else {
                Color::rgb(0x8d, 0x9f, 0xb5)
            },
        );
        if closable {
            let cr = pane_close_rect(rect);
            if cr.contains(app.hover) {
                p.rounded_rect(cr, 5.0, t.surface_hover);
            }
            text.draw(
                p,
                "×",
                cr.center().x - 4.0,
                cr.center().y + 5.0,
                15.0,
                Color::rgb(0x9d, 0xb0, 0xc6),
            );
        }
    }
    let cell_w = text.mono_cell_w(app.font_size);
    let cell_h = cell_h(app.font_size);
    let origin_x = rect.x() + 12.0;
    let origin_y = rect.y() + head + 6.0;
    let clip = Rect::new(
        rect.x(),
        rect.y() + head,
        rect.width(),
        rect.height() - head,
    );
    p.push_clip(clip);
    // Images (sixel + kitty, z-sorted): negative z under text.
    let images = tab.visible_images(tab.scroll_offset);
    let draw_images = |p: &mut Painter, under: bool| {
        for v in images.iter().filter(|v| (v.z < 0) == under) {
            draw_term_image(
                p,
                origin_x + v.col as f32 * cell_w + v.offset_x as f32,
                origin_y + v.row as f32 * cell_h + v.offset_y as f32,
                v.disp_cols
                    .map(|c| c as f32 * cell_w)
                    .unwrap_or(v.width as f32),
                v.disp_rows
                    .map(|r| r as f32 * cell_h)
                    .unwrap_or(v.height as f32),
                v.width,
                v.height,
                &v.pixels,
                clip,
            );
        }
    };
    draw_images(p, true);
    for row in 0..tab.rows() {
        let Some(line) = tab.visible_line(tab.scroll_offset, row) else {
            continue;
        };
        let y = origin_y + row as f32 * cell_h;
        if y > rect.bottom() {
            break;
        }
        // Selection highlight under the glyphs.
        if let Some(sel) = &app.selection {
            if sel.pane == pane_id {
                let abs_line = tab.top_line() + row;
                if let Some((from, to)) = sel.cols_on_line(abs_line, line.len()) {
                    let sx = origin_x + from as f32 * cell_w;
                    p.fill_rect(
                        Rect::new(sx, y, (to - from + 1) as f32 * cell_w, cell_h),
                        if app.scheme_loaded {
                            rgb_color(app.scheme.selection_background).with_alpha(220)
                        } else {
                            Color::rgba(0x26, 0x4f, 0x78, 200)
                        },
                    );
                }
            }
        }
        // Find highlights under the glyphs (primary pane only;
        // matches are computed against the active tab).
        if show_find && app.find_open {
            let abs_line = tab.top_line() + row;
            for (mi, m) in app.find_matches.iter().enumerate() {
                if m.line != abs_line {
                    continue;
                }
                let hx = origin_x + m.col as f32 * cell_w;
                if hx > rect.right() - 12.0 {
                    continue;
                }
                let current = app.find_current == Some(mi);
                p.rounded_rect(
                    Rect::new(hx - 1.0, y + 1.0, m.len as f32 * cell_w + 2.0, cell_h - 2.0),
                    3.0,
                    if current {
                        Color::rgb(0xf0, 0x64, 0x23)
                    } else {
                        Color::rgba(0xf2, 0xc9, 0x4c, 110)
                    },
                );
            }
        }
        // Shell-integration gutter dot: green/red for finished
        // commands, accent while running (only with OSC 133).
        {
            let abs_line = tab.top_line() + row;
            if let Some(block) = tab
                .shell
                .blocks()
                .iter()
                .find(|b| b.prompt_line == abs_line)
            {
                let color = match block.succeeded() {
                    Some(true) => Color::rgb(0x3f, 0xb9, 0x50),
                    Some(false) => Color::rgb(0xf8, 0x51, 0x49),
                    None => ACCENT,
                };
                p.circle(Point::new(rect.x() + 6.0, y + cell_h / 2.0), 3.0, color);
            }
        }
        // Bookmark gutter mark: amber diamond at the left
        // edge (shell-integration dot sits inside it).
        if tab.bookmarks.contains(tab.top_line() + row) {
            let cx = rect.x() + 6.0;
            let cy = y + cell_h / 2.0;
            p.fill_rect(
                Rect::new(cx - 1.0, cy - 5.0, 2.0, 10.0),
                Color::rgb(0xf2, 0xc9, 0x4c),
            );
            p.fill_rect(
                Rect::new(cx - 5.0, cy - 1.0, 10.0, 2.0),
                Color::rgb(0xf2, 0xc9, 0x4c),
            );
        }
        // Link underlines (URLs, paths, e-mails).
        {
            let text_line: String = line.iter().map(|c| c.ch).collect();
            for link in find_links(text_line.trim_end()) {
                let lx = origin_x + link.col as f32 * cell_w;
                if lx > rect.right() - 12.0 {
                    continue;
                }
                p.fill_rect(
                    Rect::new(lx, y + cell_h - 2.5, link.len as f32 * cell_w, 1.4),
                    Color::rgba(0x4c, 0xc2, 0xff, 190),
                );
            }
        }
        for (col, cell) in line.iter().enumerate() {
            let x = origin_x + col as f32 * cell_w;
            if x > rect.right() - 12.0 {
                break;
            }
            if cell.bg.a != 0 {
                p.fill_rect(
                    Rect::new(x, y, cell_w + 0.5, cell_h),
                    scheme_color(app, cell.bg),
                );
            }
            if cell.ch != ' ' {
                let mut buf = [0u8; 4];
                let s = cell.ch.encode_utf8(&mut buf);
                let on_current = show_find
                    && app.find_open
                    && app
                        .find_current
                        .and_then(|i| app.find_matches.get(i))
                        .is_some_and(|m| {
                            m.line == tab.top_line() + row && col >= m.col && col < m.col + m.len
                        });
                let fg = if on_current {
                    Color::WHITE
                } else {
                    scheme_color(app, cell.fg)
                };
                text.draw_mono(p, s, x, y + cell_h - 4.0, app.font_size, fg);
                if cell.bold {
                    text.draw_mono(p, s, x + 0.7, y + cell_h - 4.0, app.font_size, fg);
                }
            }
        }
    }
    draw_images(p, false);
    if focused && app.blink_on && tab.scroll_offset == 0 && tab.cursor().2 && !tab.exited {
        let x = origin_x + tab.cursor().0 as f32 * cell_w;
        let y = origin_y + tab.cursor().1 as f32 * cell_h;
        p.fill_rect(
            Rect::new(x, y, cell_w, cell_h),
            if app.scheme_loaded {
                rgb_color(app.scheme.cursor).with_alpha(200)
            } else {
                Color::rgba(214, 222, 235, 200)
            },
        );
        if let Some(cell) = tab
            .visible_line(0, tab.cursor().1)
            .and_then(|l| l.get(tab.cursor().0).copied())
        {
            if cell.ch != ' ' {
                let mut buf = [0u8; 4];
                text.draw_mono(
                    p,
                    cell.ch.encode_utf8(&mut buf),
                    x,
                    y + cell_h - 4.0,
                    app.font_size,
                    pane_bg(app),
                );
            }
        }
    }
    // IME preedit: composition text underlined at the cursor
    // in the focused pane (commit arrives separately as
    // Text and goes to the shell; nothing is sent yet).
    if focused {
        if let Some(preedit) = &app.preedit {
            if !preedit.is_empty() && tab.scroll_offset == 0 {
                let x = origin_x + tab.cursor().0 as f32 * cell_w;
                let y = origin_y + tab.cursor().1 as f32 * cell_h;
                let shown: String = preedit.chars().take(64).collect();
                let w = (shown.chars().count() as f32 * cell_w).min(rect.width() - 24.0);
                p.fill_rect(Rect::new(x, y, w.max(cell_w), cell_h), pane_bg(app));
                text.draw_mono(
                    p,
                    &shown,
                    x,
                    y + cell_h - 4.0,
                    app.font_size,
                    scheme_color(app, Color::rgb(214, 222, 235)),
                );
                p.fill_rect(Rect::new(x, y + cell_h - 2.0, w.max(cell_w), 2.0), ACCENT);
            }
        }
    }
    p.pop_clip();
    if header && !focused {
        // Dim the unfocused pane so focus is unambiguous.
        p.fill_rect(
            Rect::new(
                rect.x(),
                rect.y() + head,
                rect.width(),
                rect.height() - head,
            ),
            Color::BLACK.with_alpha(52),
        );
    }
    let total = tab.scrollback_len() + tab.rows();
    if total > tab.rows() {
        let track_h = rect.height() - head - 12.0;
        let thumb_h = (track_h * tab.rows() as f32 / total as f32).max(24.0);
        let frac = 1.0 - tab.scroll_offset as f32 / tab.scrollback_len().max(1) as f32;
        let thumb_y = rect.y() + head + 6.0 + (track_h - thumb_h) * frac;
        p.rounded_rect(
            Rect::new(rect.right() - 8.0, thumb_y, 4.0, thumb_h),
            2.0,
            Color::rgba(171, 178, 191, 130),
        );
        // Bookmark ticks on the scrollbar track.
        for bookmark in tab.bookmarks.iter() {
            let frac = bookmark.line as f32 / total.max(1) as f32;
            let tick_y = rect.y() + head + 6.0 + track_h * frac;
            p.fill_rect(
                Rect::new(rect.right() - 11.0, tick_y, 10.0, 2.0),
                Color::rgb(0xf2, 0xc9, 0x4c),
            );
        }
    }
    if tab.scroll_offset > 0 {
        let label = format!(
            "{} lines back — Shift+PageDown to return",
            tab.scroll_offset
        );
        let tw = text.width(&label, 11.5);
        let bx = (rect.right() - tw - 36.0).max(rect.x() + 8.0);
        p.rounded_rect(
            Rect::new(bx, rect.y() + head + 8.0, tw + 20.0, 22.0),
            6.0,
            t.surface_selected,
        );
        text.draw(p, &label, bx + 10.0, rect.y() + head + 23.0, 11.5, t.text);
    }
}

/// Pane rectangles: (primary, secondary) — secondary None unsplit.
fn pane_rects(app: &App, w: f32, h: f32) -> (Rect, Option<Rect>) {
    let area = body_area(w, h);
    match &app.split {
        Some((layout, _)) => {
            let (primary, secondary, _) = layout.rects(area);
            (primary, Some(secondary))
        }
        None => (area, None),
    }
}

/// Map a point inside a pane to an absolute cell position.
fn cell_at(
    text: &Text,
    app: &App,
    tab: &TabSession,
    rect: Rect,
    header: bool,
    pt: Point,
) -> CellPos {
    let head = if header { PANE_HEADER_H } else { 0.0 };
    let cell_w = text.mono_cell_w(app.font_size);
    let col = (((pt.x - rect.x() - 12.0) / cell_w).floor() as isize)
        .clamp(0, tab.cols().saturating_sub(1) as isize) as usize;
    let row = (((pt.y - rect.y() - head - 6.0) / cell_h(app.font_size)).floor() as isize)
        .clamp(0, tab.rows().saturating_sub(1) as isize) as usize;
    CellPos::new(tab.top_line() + row, col)
}

/// Open a detected link with the OS handler. Only the kinds
/// links.rs detects; URLs go through the http(s)-only opener,
/// e-mail becomes a mailto: path-open, file paths open with the
/// default app (resolved against the pane cwd when relative).
fn open_link(app: &mut App, kind: LinkKind, target: &str, cwd: &std::path::Path) {
    let result = match kind {
        LinkKind::Url if target.starts_with("http://") || target.starts_with("https://") => {
            platform::shell::open_url(target)
        }
        LinkKind::Url => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only http(s) links open from the terminal",
        )),
        LinkKind::Email => {
            platform::shell::open_path(std::path::Path::new(&format!("mailto:{target}")))
        }
        LinkKind::FilePath => {
            let path = std::path::Path::new(target);
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            };
            if resolved.exists() {
                platform::shell::open_path(&resolved)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("{} does not exist", resolved.display()),
                ))
            }
        }
    };
    app.notice = Some(match result {
        Ok(()) => format!("Opened {target}"),
        Err(e) => format!("Could not open {target}: {e}"),
    });
}

/// Copy the current selection (queued for the main loop, which
/// owns the window/clipboard). Returns false with no selection.
fn copy_selection(app: &mut App) -> bool {
    let Some(sel) = app.selection else {
        return false;
    };
    let lines = match sel.pane {
        PaneId::Primary => app.tabs.active().map(|t| t.search_lines()),
        PaneId::Secondary => app.split.as_ref().map(|(_, t)| t.search_lines()),
    };
    let Some(lines) = lines else {
        return false;
    };
    let text = sel.extract(&lines);
    if text.is_empty() {
        return false;
    }
    let chars = text.chars().count();
    app.pending_copy = Some(text);
    app.notice = Some(if sel.is_block() {
        let (lines, cols) = sel.dimensions();
        format!(
            "Copied block {lines} lines \u{d7} {cols} columns ({chars} characters) \u{b7} Ctrl+Shift+V pastes"
        )
    } else {
        format!(
            "Copied {chars} character{} \u{b7} Ctrl+Shift+V pastes",
            if chars == 1 { "" } else { "s" }
        )
    });
    true
}

/// Platform key event as a keybinding chord. Character keys
/// lowercase (Shift is its own modifier); `+`/`_` fold to
/// the `=`/`-` chords the defaults name, so Ctrl++ zooms
/// and Alt+Shift+_ splits down exactly as before.
fn chord_from_event(key: Key, modifiers: Modifiers) -> Option<BindChord> {
    let key = match key {
        Key::Char(c) => BindKey::Char(match c {
            '+' => '=',
            '_' => '-',
            c => c.to_ascii_lowercase(),
        }),
        Key::Tab => BindKey::Tab,
        Key::Enter => BindKey::Enter,
        Key::Escape => BindKey::Escape,
        Key::Space => BindKey::Space,
        Key::Backspace => BindKey::Backspace,
        Key::Delete => BindKey::Delete,
        Key::Home => BindKey::Home,
        Key::End => BindKey::End,
        Key::PageUp => BindKey::PageUp,
        Key::PageDown => BindKey::PageDown,
        Key::Left => BindKey::Left,
        Key::Right => BindKey::Right,
        Key::Up => BindKey::Up,
        Key::Down => BindKey::Down,
        Key::F(n) if (1..=24).contains(&n) => BindKey::F(n),
        _ => return None,
    };
    Some(BindChord::new(
        BindModifiers {
            ctrl: modifiers.ctrl,
            shift: modifiers.shift,
            alt: modifiers.alt,
            meta: modifiers.meta,
        },
        key,
    ))
}

/// `O_NONBLOCK` for the config open, per OS: the value is
/// NOT portable across unix. Linux/Android (asm-generic)
/// use `0o4000`; Darwin and the BSDs use `0x0004` — on
/// macOS `0o4000` is `O_EXLOCK`, so passing the Linux value
/// there would take an exclusive lock instead of opening
/// non-blocking and the FIFO-swap protection would not
/// exist. Linux alpha/mips/parisc/sparc also override the
/// generic value, so they (and any other unix whose value
/// is not pinned here) get `None`: a plain open behind the
/// metadata gate, never a guessed flag that could mean
/// something else.
fn o_nonblock_flag() -> Option<i32> {
    if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "alpha",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "parisc",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    )) {
        Some(0o4000)
    } else if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )) {
        Some(0x0004)
    } else {
        None
    }
}

/// Bounded config-file read for keybindings/scheme: regular
/// files only (a FIFO would block), 256 KiB cap, lossy
/// UTF-8 (the parsers report bad lines; invalid bytes must
/// not refuse the whole file).
fn read_config_text(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    // Metadata gate BEFORE open: opening a FIFO blocks
    // until a writer appears, so a config path that is a
    // FIFO (or device/socket/directory) must never be
    // opened at all, or startup hangs. The post-open
    // re-check plus the capped `take` below keep the
    // regular-file/size bounds even if the path is swapped
    // or the file grows between the gate and the read.
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 {
        return None;
    }
    // Open non-blocking where the platform allows: the
    // metadata gate alone has a TOCTOU hole — swap the path
    // for a FIFO between gate and open and a blocking open
    // hangs startup until a writer appears. O_NONBLOCK
    // makes that open return at once, and the post-open
    // is_file re-check then refuses it. (Reading a regular
    // file is unaffected by the flag.)
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    if let Some(flag) = o_nonblock_flag() {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(flag);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(256 * 1024 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 256 * 1024 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Record a press reported to a tracking program. Only a
/// press that was actually reported (`pane` is `Some`)
/// claims an entry, and it replaces only its own button's
/// entry: an unreported press (program not tracking,
/// outside the pane) or another button's press must never
/// clear a held button's claim, or that button's release
/// would go unreported and the program would see it stuck.
fn claim_mouse_report(
    held: &mut Vec<(PaneId, MouseButtonKind)>,
    pane: Option<PaneId>,
    kind: MouseButtonKind,
) {
    if let Some(pane) = pane {
        held.retain(|(_, held_kind)| *held_kind != kind);
        held.push((pane, kind));
    }
}

/// Take the claim for a released button, returning the pane
/// its press was reported to. Clears only that button's
/// entry; `None` (no matching reported press) clears
/// nothing, so other held buttons still report releases.
fn take_mouse_report(
    held: &mut Vec<(PaneId, MouseButtonKind)>,
    kind: MouseButtonKind,
) -> Option<PaneId> {
    let index = held.iter().position(|(_, held_kind)| *held_kind == kind)?;
    Some(held.remove(index).0)
}

/// Config path resolution shared by keybindings + scheme:
/// env var (`off` disables, a path wins), else the named
/// file beside the session file when it exists.
fn config_path(env_key: &str, session_path: &Option<PathBuf>, file_name: &str) -> Option<PathBuf> {
    use crabby_terminal::proof2::{config_env, ConfigEnv};
    match std::env::var_os(env_key) {
        // A non-UTF-8 value is a path, not "off" and not unset.
        Some(value) if value.to_str().is_none() => Some(PathBuf::from(value)),
        value => match config_env(value.as_deref().and_then(|v| v.to_str())) {
            ConfigEnv::Disabled => None,
            ConfigEnv::Path(path) => Some(PathBuf::from(path)),
            ConfigEnv::Unset => session_path
                .as_ref()
                .and_then(|p| p.parent().map(|dir| dir.join(file_name)))
                .filter(|p| p.exists()),
        },
    }
}

/// Report one pointer event when the target pane's program
/// asked for mouse tracking. `target` pins the event to
/// the pane that received the press (drag motion/release
/// must not leak to the other pane when the pointer
/// crosses the split); `None` routes by pointer position
/// (press/hover/wheel). Returns the pane it was reported
/// to. Coordinates are 1-based cells (plus pane-relative
/// pixels for the 1016 encoding); hostile coordinates
/// clamp into the grid via `cell_at`.
fn report_mouse(
    app: &mut App,
    text: &Text,
    w: f32,
    h: f32,
    pt: Point,
    kind: MouseEventKind,
    button: Option<MouseButtonKind>,
    modifiers: Modifiers,
    target: Option<PaneId>,
) -> Option<PaneId> {
    // Hostile geometry (NaN/inf pointer or window size from
    // a broken platform event) reports nothing rather than
    // a clamped click in a corner cell.
    if !pt.x.is_finite() || !pt.y.is_finite() || !w.is_finite() || !h.is_finite() {
        return None;
    }
    let area = body_area(w, h);
    if target.is_none() && !area.contains(pt) {
        return None;
    }
    let (primary_rect, secondary_rect) = pane_rects(app, w, h);
    let (pane_id, rect, header) = match target {
        Some(PaneId::Secondary) => match secondary_rect {
            Some(r) => (PaneId::Secondary, r, true),
            None => return None,
        },
        Some(PaneId::Primary) => (PaneId::Primary, primary_rect, app.split.is_some()),
        None => match secondary_rect {
            Some(r) if r.contains(pt) => (PaneId::Secondary, r, true),
            _ => (PaneId::Primary, primary_rect, app.split.is_some()),
        },
    };
    let event = {
        let tab = match pane_id {
            PaneId::Primary => app.tabs.active()?,
            PaneId::Secondary => app.split.as_ref().map(|(_, t)| t)?,
        };
        if !tab.wants_mouse() {
            return None;
        }
        let pos = cell_at(text, app, tab, rect, header, pt);
        MouseEvent {
            button,
            kind,
            col: pos.col as u32 + 1,
            row: pos.line.saturating_sub(tab.top_line()) as u32 + 1,
            pixel: Some((
                (pt.x - rect.x()).max(0.0) as u32 + 1,
                (pt.y - rect.y()).max(0.0) as u32 + 1,
            )),
            shift: modifiers.shift,
            alt: modifiers.alt,
            ctrl: modifiers.ctrl,
        }
    };
    let sent = match pane_id {
        PaneId::Primary => app.tabs.active_mut().map(|t| t.send_mouse(&event)),
        PaneId::Secondary => app.split.as_mut().map(|(_, t)| t.send_mouse(&event)),
    };
    sent.filter(|sent| *sent).map(|_| pane_id)
}

fn click(
    app: &mut App,
    text: &Text,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cols: usize,
    rows: usize,
    modifiers: Modifiers,
) -> bool {
    let pt = Point::new(x, y);
    if app.settings_open {
        let (card, decrease, increase, reset, theme_btn, blink_btn, notify_btn, close) =
            settings_layout(w);
        for (r, id) in [
            (decrease, "settings-font-decrease"),
            (increase, "settings-font-increase"),
            (reset, "settings-font-reset"),
            (theme_btn, "settings-theme-cycle"),
            (blink_btn, "settings-cursor-blink"),
            (notify_btn, "settings-notifications"),
            (close, "settings-close"),
        ] {
            if r.contains(pt) {
                app.a11y.pointer_focus(id);
                app.activate(id, cols, rows);
                return true;
            }
        }
        if card.contains(pt) {
            return true;
        }
    }
    if settings_button_rect(w).contains(pt) {
        app.a11y.pointer_focus("settings");
        app.activate("settings", cols, rows);
        return true;
    }
    if app.rename_open {
        let (card, _field, close) = rename_layout(w);
        if close.contains(pt) {
            app.a11y.pointer_focus("rename-close");
            app.rename_open = false;
            return true;
        }
        if card.contains(pt) {
            app.a11y.pointer_focus("rename-query");
            return true;
        }
    }
    if app.find_open {
        let (card, case_btn, word_btn, regex_btn, prev, next, close) = find_layout(w);
        if case_btn.contains(pt) {
            app.a11y.pointer_focus("find-case");
            app.activate("find-case", cols, rows);
            return true;
        }
        if word_btn.contains(pt) {
            app.a11y.pointer_focus("find-word");
            app.activate("find-word", cols, rows);
            return true;
        }
        if regex_btn.contains(pt) {
            app.a11y.pointer_focus("find-regex");
            app.activate("find-regex", cols, rows);
            return true;
        }
        if prev.contains(pt) {
            app.a11y.pointer_focus("find-prev");
            app.step_find(false);
            return true;
        }
        if next.contains(pt) {
            app.a11y.pointer_focus("find-next");
            app.step_find(true);
            return true;
        }
        if close.contains(pt) {
            app.a11y.pointer_focus("find-close");
            app.find_open = false;
            return true;
        }
        if card.contains(pt) {
            app.a11y.pointer_focus("find-query");
            return true;
        }
    }
    let strip = app.strip_layout(w);
    if let Some(r) = strip.prev {
        if r.contains(pt) && strip.hidden_before() > 0 {
            app.a11y.pointer_focus("tabs-prev");
            app.activate("tabs-prev", cols, rows);
            return true;
        }
    }
    if let Some(r) = strip.next {
        if r.contains(pt) && strip.hidden_after() > 0 {
            app.a11y.pointer_focus("tabs-next");
            app.activate("tabs-next", cols, rows);
            return true;
        }
    }
    for i in strip.start..strip.end {
        if strip.close_rect(i).contains(pt) {
            app.a11y.pointer_focus(&format!("tab-close:{i}"));
            return app.close_tab(i);
        }
        if strip.rect(i).contains(pt) {
            app.a11y.pointer_focus(&format!("tab:{i}"));
            app.tabs.activate(i);
            app.selection = None;
            if let Some((layout, _)) = &mut app.split {
                layout.focus = PaneFocus::Primary;
            }
            // Double-click a tab renames it (Ctrl+Shift+R too).
            let now = Instant::now();
            let double = matches!(
                app.last_tab_click,
                Some((at, prev)) if prev == i && now.duration_since(at) < Duration::from_millis(450)
            );
            app.last_tab_click = Some((now, i));
            if double {
                app.last_tab_click = None;
                app.open_rename();
            }
            return true;
        }
    }
    if strip.new_tab.contains(pt) {
        app.a11y.pointer_focus("new-tab");
        app.open_tab(ProfileKind::default_for(Os::current()), cols, rows);
        return true;
    }
    for (i, orientation) in [SplitOrientation::SideBySide, SplitOrientation::Stacked]
        .iter()
        .enumerate()
    {
        if split_rect(i, w).contains(pt) {
            app.a11y.pointer_focus(match orientation {
                SplitOrientation::SideBySide => "split-right",
                SplitOrientation::Stacked => "split-down",
            });
            app.toggle_split(*orientation, cols, rows);
            return true;
        }
    }
    for (i, kind) in ProfileKind::all().iter().enumerate() {
        if profile_rect(i, w).contains(pt) {
            app.a11y.pointer_focus(match kind {
                ProfileKind::PowerShell => "profile:powershell",
                ProfileKind::Bash => "profile:bash",
            });
            app.open_tab(*kind, cols, rows);
            return true;
        }
    }
    // Body: divider drag, pane close, pane focus, then text
    // selection / Ctrl+click link opening.
    let area = body_area(w, h);
    if let Some((layout, _)) = &app.split {
        let (_, secondary_rect, _) = layout.rects(area);
        if pane_close_rect(secondary_rect).contains(pt) {
            app.a11y.pointer_focus("pane-close");
            app.close_split();
            app.selection = None;
            return true;
        }
        if layout.divider_contains(area, pt) {
            app.dragging_divider = true;
            return true;
        }
    }
    if !area.contains(pt) {
        return true;
    }
    let (primary_rect, secondary_rect) = pane_rects(app, w, h);
    let (pane_id, rect, header) = match secondary_rect {
        Some(r) if r.contains(pt) => (PaneId::Secondary, r, true),
        _ => (PaneId::Primary, primary_rect, app.split.is_some()),
    };
    app.a11y.pointer_focus(match pane_id {
        PaneId::Primary => "pane:primary",
        PaneId::Secondary => "pane:secondary",
    });
    if let Some((layout, _)) = &mut app.split {
        layout.focus = match pane_id {
            PaneId::Primary => PaneFocus::Primary,
            PaneId::Secondary => PaneFocus::Secondary,
        };
    }
    // Snapshot what we need from the session, then mutate app.
    let (pos, line_text, cwd) = {
        let tab = match pane_id {
            PaneId::Primary => app.tabs.active(),
            PaneId::Secondary => app.split.as_ref().map(|(_, t)| t),
        };
        let Some(tab) = tab else { return true };
        let pos = cell_at(text, app, tab, rect, header, pt);
        let row = pos.line - tab.top_line();
        let line_text = tab
            .visible_line(tab.scroll_offset, row)
            .map(|line| line.iter().map(|c| c.ch).collect::<String>())
            .unwrap_or_default();
        (pos, line_text, tab.cwd.clone())
    };
    // Mouse reporting: a plain press in a pane whose program
    // enabled tracking (1000/1002/1003) goes to the program;
    // Shift is the selection bypass, Ctrl+click still opens
    // links and Alt+drag still block-selects.
    if !modifiers.ctrl && !modifiers.alt && !modifiers.shift {
        let wants = match pane_id {
            PaneId::Primary => app.tabs.active().is_some_and(|t| t.wants_mouse()),
            PaneId::Secondary => app.split.as_ref().is_some_and(|(_, t)| t.wants_mouse()),
        };
        if wants {
            app.selection = None;
            let reported = report_mouse(
                app,
                text,
                w,
                h,
                pt,
                MouseEventKind::Press,
                Some(MouseButtonKind::Left),
                modifiers,
                None,
            );
            claim_mouse_report(&mut app.mouse_report_panes, reported, MouseButtonKind::Left);
            return true;
        }
    }
    if modifiers.ctrl {
        // Ctrl+click opens a detected link under the cursor.
        let links = find_links(line_text.trim_end());
        if let Some(link) = link_at(&links, pos.col).cloned() {
            open_link(app, link.kind, &link.target, &cwd);
            return true;
        }
        app.notice = Some(tr(app.locale, "no_link").into());
        return true;
    }
    // Alt+drag starts a block (rectangular) selection, like
    // Windows Terminal; plain drag stays linear. Ctrl+click
    // above keeps link opening, so Alt is free for this.
    if modifiers.alt {
        app.last_click = Some((Instant::now(), pane_id, pos, 1));
        app.selection = Some(Selection::start_mode(pane_id, pos, SelectionMode::Block));
        app.notice = None;
        return true;
    }
    // Double-click selects the word/path under the cursor;
    // triple-click selects the whole line.
    let now = Instant::now();
    let count = match app.last_click {
        Some((at, pane, prev, n))
            if pane == pane_id
                && prev == pos
                && now.duration_since(at) < Duration::from_millis(450) =>
        {
            n.saturating_add(1)
        }
        _ => 1,
    };
    app.last_click = Some((now, pane_id, pos, count));
    if count >= 3 {
        let line_len = line_text.trim_end().chars().count();
        let mut sel = Selection::start(pane_id, CellPos::new(pos.line, 0));
        sel.extend_to(CellPos::new(pos.line, line_len));
        sel.finish();
        app.selection = Some(sel);
        app.notice = Some(tr(app.locale, "line_selected").into());
        return true;
    }
    if count == 2 {
        if let Some((from, to)) = word_range(line_text.trim_end(), pos.col) {
            let mut sel = Selection::start(pane_id, CellPos::new(pos.line, from));
            sel.extend_to(CellPos::new(pos.line, to));
            sel.finish();
            app.selection = Some(sel);
            app.notice = Some(tr(app.locale, "word_selected").into());
            return true;
        }
    }
    app.selection = Some(Selection::start(pane_id, pos));
    app.notice = None;
    true
}

const USAGE: &str = "Crabby Terminal \u{2014} tabbed PowerShell/bash on the Crabby engine\n\
Usage: crabby-terminal [--profile powershell|bash] [--cwd DIR] [--locale en|fr|de|es] [DIR]\n\
       crabby-terminal --import-profiles FILE\n\
       crabby-terminal --help | --version\n\
Session persistence: on by default (per-OS config dir);\n\
CRABBY_TERMINAL_SESSION=<path> relocates it, =off disables it.\n\
Config beside the session file: keybindings.conf (action = chord,\n\
action = none unbinds) and colors.conf (key = #rrggbb scheme);\n\
CRABBY_TERMINAL_KEYBINDINGS / CRABBY_TERMINAL_SCHEME relocate or =off.";

fn parse_args() -> (ProfileKind, PathBuf, Option<Locale>) {
    let mut profile = ProfileKind::default_for(Os::current());
    let mut cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut positional: Option<PathBuf> = None;
    let mut locale: Option<Locale> = None;
    let mut args = std::env::args().skip(1);
    let fail = |msg: String| -> ! {
        eprintln!("crabby-terminal: {msg}\n{USAGE}");
        std::process::exit(2);
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("crabby-terminal {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--profile" => match args.next() {
                Some(v) => match ProfileKind::parse(&v) {
                    Some(kind) => profile = kind,
                    None => fail(format!(
                        "unknown profile {v:?} (expected powershell or bash)"
                    )),
                },
                None => fail("--profile needs a value (powershell or bash)".into()),
            },
            "--locale" => match args.next() {
                Some(v) => match Locale::try_from_tag(&v) {
                    Some(l) => locale = Some(l),
                    None => fail(format!(
                        "unsupported locale {v:?} (expected en, fr, de or es)"
                    )),
                },
                None => fail("--locale needs a value (en, fr, de or es)".into()),
            },
            "--cwd" => match args.next() {
                Some(v) => cwd = PathBuf::from(v),
                None => fail("--cwd needs a directory".into()),
            },
            "--" => {
                if let Some(v) = args.next() {
                    if positional.is_some() {
                        fail("only one directory argument is accepted".into());
                    }
                    positional = Some(PathBuf::from(v));
                }
            }
            other if other.starts_with('-') && other.len() > 1 => {
                fail(format!("unknown option {other:?}"));
            }
            other => {
                if positional.is_some() {
                    fail("only one directory argument is accepted".into());
                }
                positional = Some(PathBuf::from(other));
            }
        }
    }
    if let Some(dir) = positional {
        cwd = dir;
    }
    if !cwd.is_dir() {
        cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    }
    (profile, cwd, locale)
}

/// Strip controls/bidi/zero-width from imported-profile text
/// before printing: the report goes to the user's terminal,
/// and a hostile config must not inject escape sequences
/// into it.
fn cli_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || crabby_terminal::proof3::is_spoof_format(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

fn import_profiles_cli(path: &str) -> i32 {
    use std::io::Read;
    // Bounded read: the config is untrusted input; refuse a
    // non-regular or oversized file instead of reading it
    // whole (a FIFO would block forever).
    let content = (|| -> Result<String, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat {path}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{path} is not a regular file"));
        }
        let cap = crabby_terminal::profile_import::MAX_IMPORT_BYTES;
        let file = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let mut bytes = Vec::new();
        file.take(cap as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {path}: {e}"))?;
        if bytes.len() > cap {
            return Err(format!("{path} is larger than {cap} bytes"));
        }
        String::from_utf8(bytes).map_err(|_| format!("{path} is not valid UTF-8"))
    })();
    let content = match content {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", cli_safe(&e));
            return 1;
        }
    };
    let report = crabby_terminal::profile_import::import_any(path, &content);
    for p in &report.profiles {
        println!(
            "{} [{}]: {}{}",
            cli_safe(&p.name),
            p.source,
            cli_safe(&p.command.join(" ")),
            p.cwd
                .as_ref()
                .map(|c| format!("  (cwd {})", cli_safe(c)))
                .unwrap_or_default()
        );
    }
    if let Some(d) = &report.default_profile {
        println!("default profile: {}", cli_safe(d));
    }
    for skipped in &report.skipped {
        println!("skipped: {}", cli_safe(skipped));
    }
    println!(
        "{} profile(s) importable, {} skipped",
        report.profiles.len(),
        report.skipped.len()
    );
    0
}

/// Persist tabs/panes/font size/theme through the library
/// path: atomic rename, owner-only file (and fresh config
/// dir) on Unix, empty tab set refused — closing the last tab
/// keeps the previous session restorable instead of
/// overwriting it with an invalid file. Failures are reported
/// on stderr, never silently swallowed.
fn save_session(app: &App, session_path: &Option<PathBuf>) {
    let Some(path) = session_path else { return };
    if app.tabs.is_empty() {
        return;
    }
    if let Err(e) = app.snapshot_state().save_to(path) {
        eprintln!("crabby-terminal: cannot save session: {e}");
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(pos) = raw_args.iter().position(|a| a == "--import-profiles") {
        match raw_args.get(pos + 1) {
            Some(path) => std::process::exit(import_profiles_cli(path)),
            None => {
                eprintln!("usage: crabby-terminal --import-profiles <settings.json|alacritty.toml|kitty.conf>");
                std::process::exit(2);
            }
        }
    }
    let (profile, cwd, cli_locale) = parse_args();
    if let Some(locale) = cli_locale {
        // --locale beats env; publish before App::new reads it.
        std::env::set_var("CRABBY_TERMINAL_LOCALE", locale.code());
    }
    let text = Text::load();
    let (w0, h0) = (1100u32, 700u32);
    let (mut cols, mut rows) = grid_size(&text, w0 as f32, h0 as f32, FONT_SIZE);
    let mut app = App::new(cwd, profile);
    // Session restore (layout + cwd + font size; shells respawn).
    // On by default in the per-OS config dir; the env var
    // relocates it or disables it with =off. Headless demo/render
    // runs never touch the real session file unless the env var
    // names one explicitly (screenshot QA stays reproducible).
    let qa_run = std::env::var_os("CRABBY_TERMINAL_DEMO").is_some()
        || std::env::var_os("CRABBY_TERMINAL_RENDER").is_some();
    // Same grammar as the other config-path vars
    // (proof2::config_env): `off` in any case/spacing
    // disables, empty/whitespace means unset, and a
    // non-UTF-8 value is a path. The exact-match version
    // treated `OFF`, ` off ` and `` as literal paths and
    // silently fell back to the default for non-UTF-8.
    let session_path = match std::env::var_os("CRABBY_TERMINAL_SESSION") {
        Some(value) if value.to_str().is_none() => Some(PathBuf::from(value)),
        value => {
            use crabby_terminal::proof2::{config_env, ConfigEnv};
            match config_env(value.as_deref().and_then(|v| v.to_str())) {
                ConfigEnv::Disabled => None,
                ConfigEnv::Path(path) => Some(PathBuf::from(path)),
                ConfigEnv::Unset if qa_run => None,
                ConfigEnv::Unset => default_session_path(),
            }
        }
    };
    if let Some(path) = &session_path {
        // Library load: bounded read, non-regular files
        // refused (a FIFO would block), distinct errors. A
        // missing file is the normal first run, not an error.
        match SessionState::load_from(path) {
            Ok(state) => {
                app.restore_state(state, cols, rows);
                // Restored font zoom changes the grid geometry.
                (cols, rows) = grid_size(&text, w0 as f32, h0 as f32, app.font_size);
            }
            Err(e) if path.exists() => {
                eprintln!("crabby-terminal: ignoring session file: {e}");
            }
            Err(_) => {}
        }
    }
    // User config beside the session file (or env-named):
    // keybinding overrides and a color scheme. Bad lines are
    // reported in the status bar, never fatal; shell-
    // reserved/colliding bindings and unreadable colours
    // are dropped/repaired by the loaders.
    let mut config_notices: Vec<String> = Vec::new();
    if let Some(path) = config_path(
        "CRABBY_TERMINAL_KEYBINDINGS",
        &session_path,
        "keybindings.conf",
    ) {
        if let Some(text) = read_config_text(&path) {
            let (bindings, problems) = load_overrides(&text);
            app.bindings = bindings;
            config_notices.extend(
                problems
                    .into_iter()
                    .map(|p| format!("keybindings.conf: {p}")),
            );
        } else if std::env::var_os("CRABBY_TERMINAL_KEYBINDINGS").is_some() {
            config_notices.push(format!(
                "keybindings: cannot read {} (regular file, 256 KiB max)",
                path.display()
            ));
        }
    }
    if let Some(path) = config_path("CRABBY_TERMINAL_SCHEME", &session_path, "colors.conf") {
        if let Some(text) = read_config_text(&path) {
            let (scheme, problems, _repaired) = load_scheme(&text);
            app.scheme = scheme;
            app.scheme_loaded = true;
            config_notices.extend(problems.into_iter().map(|p| format!("colors.conf: {p}")));
        } else if std::env::var_os("CRABBY_TERMINAL_SCHEME").is_some() {
            config_notices.push(format!(
                "colors: cannot read {} (regular file, 256 KiB max)",
                path.display()
            ));
        }
    }
    app.sync_pane_settings();
    if let Some(first) = config_notices.into_iter().next() {
        app.notice = Some(first);
    }
    app.poll_all((cols, rows), None);

    if std::env::var_os("CRABBY_TERMINAL_DEMO").is_some() {
        // Screenshot QA: both profiles as tabs, real command output
        // in the active (default-profile) tab.
        let other = match profile {
            ProfileKind::PowerShell => ProfileKind::Bash,
            ProfileKind::Bash => ProfileKind::PowerShell,
        };
        app.open_tab(other, cols, rows);
        app.tabs.activate(0);
        // Let the shell print its prompt before typing, or the echo
        // interleaves with startup output.
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(tab) = app.tabs.active_mut() {
            match tab.kind {
                ProfileKind::Bash => {
                    tab.send_text(
                    "clear; printf '\\033[1;32mCrabby Terminal\\033[0m - standalone, own engine, real PTY\\n'; pwd; ls -1 | head -6\r",
                    );
                }
                ProfileKind::PowerShell => {
                    tab.send_text(
                    "Write-Host 'Crabby Terminal — standalone, own engine, real PTY' -ForegroundColor Green; Get-Location; Get-ChildItem | Select-Object -First 6 Name\r",
                    );
                }
            }
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        app.blink_on = true;
    }
    // Split-pane QA/demo: CRABBY_TERMINAL_SPLIT=right|down opens the
    // second pane (same profile) and runs a distinct command there.
    if let Ok(mode) = std::env::var("CRABBY_TERMINAL_SPLIT") {
        let orientation = if mode == "down" {
            SplitOrientation::Stacked
        } else {
            SplitOrientation::SideBySide
        };
        app.toggle_split(orientation, cols, rows);
        let (primary, secondary) = pane_sizes(&text, &app, 1280.0, 800.0);
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all(primary, secondary);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some((_, session)) = &mut app.split {
            match session.kind {
                ProfileKind::Bash => {
                    session.send_text(
                    "clear; printf '\\033[1;36mpane 2\\033[0m - split session, own PTY\\n'; echo focus: Alt+arrows, resize: drag divider\r",
                    );
                }
                ProfileKind::PowerShell => {
                    session.send_text(
                    "Write-Host 'pane 2 - split session, own PTY' -ForegroundColor Cyan; Write-Host 'focus: Alt+arrows, resize: drag divider'\r",
                    );
                }
            }
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            app.poll_all(primary, secondary);
            std::thread::sleep(Duration::from_millis(30));
        }
        app.blink_on = true;
        if let Ok(q) = std::env::var("CRABBY_TERMINAL_FIND") {
            app.find_open = true;
            app.find_query = q;
            app.refresh_find(true);
        }
    }

    if std::env::var_os("CRABBY_TERMINAL_LINKS").is_some() {
        // Screenshot QA: synthetic output with links + OSC 133
        // marks (labelled demo data, fed through the real path).
        if let Some(tab) = app.tabs.active_mut() {
            tab.feed_output(
                b"\x1b]7;file://host/home/roshan/dev\x07\x1b]133;A\x07$ cargo test\r\n\x1b]133;C\x07error at crates/app/src/main.rs:142:9: mismatched types\r\ndocs: https://crabbyfiles.com/docs and hello@crabbyfiles.com\r\n\x1b]133;D;1\x07\x1b]133;A\x07$ echo fixed\r\n\x1b]133;C\x07fixed\r\n\x1b]133;D;0\x07\x1b]133;A\x07$ ",
            );
        }
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_SELECT").is_some() {
        // Screenshot QA: a finished drag selection over the first
        // output lines of the active pane.
        if let Some(tab) = app.tabs.active() {
            let top = tab.top_line();
            let mut sel = Selection::start(PaneId::Primary, CellPos::new(top, 0));
            sel.extend_to(CellPos::new(top + 2, 38));
            sel.finish();
            app.selection = Some(sel);
            app.notice = Some(
                "Selected 3 lines \u{b7} Ctrl+Shift+C copies \u{b7} Ctrl+Shift+V pastes".into(),
            );
        }
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_PASTE").is_some() {
        // Screenshot QA: bracketed paste on (DECSET 2004 fed
        // through the real grid path) + a zoomed, persisted-size
        // font, explained in the status bar.
        app.font_size = clamp_font_size(16.0);
        if let Some(tab) = app.tabs.active_mut() {
            tab.feed_output(
                b"\x1b[?2004h$ echo one; echo two\r\nBracketed paste on: multi-line paste inserts, it does not run\r\n$ ",
            );
        }
        app.notice = Some(
            "Bracketed paste on \u{b7} Ctrl+Shift+V inserts without running \u{b7} font 16pt (saved)"
                .into(),
        );
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_SIXEL").is_some() {
        // Screenshot QA: a sixel test pattern (color bars,
        // checkerboard, gradient + disc) encoded here and fed
        // through the real DCS path, labelled as demo data.
        fn sixel_pattern() -> String {
            // Palette: 0 navy bg, 1..=8 bars, 9 cream, 10 ink,
            // 11..=14 gradient ramp, 15 crab orange, 16 white.
            let palette: [(u32, u32, u32); 17] = [
                (5, 8, 16),
                (90, 15, 20),
                (95, 45, 10),
                (95, 80, 15),
                (25, 75, 30),
                (10, 70, 70),
                (15, 35, 90),
                (45, 25, 85),
                (85, 25, 70),
                (92, 88, 78),
                (8, 10, 14),
                (10, 20, 55),
                (10, 45, 75),
                (15, 70, 65),
                (55, 85, 35),
                (94, 42, 14),
                (100, 100, 100),
            ];
            let (w, h) = (560usize, 192usize);
            let pixel = |x: usize, y: usize| -> usize {
                if x < 2 || y < 2 || x >= w - 2 || y >= h - 2 {
                    return 16;
                }
                if y < 56 {
                    return 1 + (x * 8 / w).min(7);
                }
                if y < 112 {
                    return if (x / 28 + y / 28).is_multiple_of(2) {
                        9
                    } else {
                        10
                    };
                }
                let (cx, cy, r) = (w / 2, 152, 34);
                let d2 = (x as isize - cx as isize).pow(2) + (y as isize - cy as isize).pow(2);
                if d2 < r * r {
                    return 15;
                }
                if d2 < (r + 5) * (r + 5) {
                    return 16;
                }
                11 + ((x + y) * 4 / (w + h)).min(3)
            };
            let mut out = String::from("\x1bP0;1;0q\"1;1;560;192");
            for (i, (r, g, b)) in palette.iter().enumerate() {
                out += &format!("#{i};2;{r};{g};{b}");
            }
            for band in 0..h / 6 {
                if band > 0 {
                    out.push('-');
                }
                for color in 0..palette.len() {
                    let mut row = String::new();
                    let mut last_nonempty = 0;
                    for x in 0..w {
                        let mut bits = 0u8;
                        for bit in 0..6 {
                            if pixel(x, band * 6 + bit) == color {
                                bits |= 1 << bit;
                            }
                        }
                        if bits != 0 {
                            last_nonempty = x + 1;
                        }
                        row.push((0x3f + bits) as char);
                    }
                    if last_nonempty == 0 {
                        continue;
                    }
                    row.truncate(last_nonempty);
                    // Run-length encode repeats of >= 4.
                    let mut encoded = String::new();
                    let bytes = row.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() {
                        let mut j = i + 1;
                        while j < bytes.len() && bytes[j] == bytes[i] {
                            j += 1;
                        }
                        if j - i >= 4 {
                            encoded += &format!("!{}{}", j - i, bytes[i] as char);
                        } else {
                            encoded += &row[i..j];
                        }
                        i = j;
                    }
                    out += &format!("#{color}{encoded}$");
                }
            }
            out += "\x1b\\";
            out
        }
        // Let the shell prompt land first so the clear below
        // makes the shot deterministic (no prompt interleaving).
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(tab) = app.tabs.active_mut() {
            let mut feed = String::from(
                "\x1b[2J\x1b[H$ img2sixel test-pattern.png\r\nsixel graphics (DCS q): palette, raster attributes, repeat, bands\r\n",
            );
            feed += &sixel_pattern();
            feed += "\r\n560x192 test pattern above; this caption is plain text below it\r\n$ ";
            tab.feed_output(feed.as_bytes());
        }
        app.notice = Some(
            "Sixel image rendered in the grid \u{b7} scrolls with scrollback \u{b7} kitty + iTerm2 OSC 1337 graphics also supported"
                .into(),
        );
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_KITTY").is_some() {
        // Screenshot QA: a kitty-graphics test pattern (RGBA,
        // chunked m=1 transfer, c/r cell-box sizing, then an
        // a=p re-placement of the same image id at a smaller
        // size) fed through the real APC path, labelled demo
        // data. q=2 keeps replies out of the shell's input.
        fn kitty_pattern() -> String {
            let (w, h) = (480usize, 240usize);
            let mut rgba = Vec::with_capacity(w * h * 4);
            for y in 0..h {
                for x in 0..w {
                    // Rounded transparent corners show alpha.
                    let corner = (x < 24 && y < 24 && (24 - x).pow(2) + (24 - y).pow(2) > 24 * 24)
                        || (x >= w - 24
                            && y < 24
                            && (x - (w - 25)).pow(2) + (24 - y).pow(2) > 24 * 24)
                        || (x < 24
                            && y >= h - 24
                            && (24 - x).pow(2) + (y - (h - 25)).pow(2) > 24 * 24)
                        || (x >= w - 24
                            && y >= h - 24
                            && (x - (w - 25)).pow(2) + (y - (h - 25)).pow(2) > 24 * 24);
                    let (r, g, b, a): (u8, u8, u8, u8) = if corner {
                        (0, 0, 0, 0)
                    } else if x < 3 || y < 3 || x >= w - 3 || y >= h - 3 {
                        (245, 247, 250, 255)
                    } else if y < 70 {
                        let bars = [
                            (230, 40, 50),
                            (242, 115, 26),
                            (242, 204, 26),
                            (64, 191, 77),
                            (26, 179, 179),
                            (38, 89, 230),
                            (115, 64, 217),
                            (217, 64, 166),
                        ];
                        let c = bars[(x * 8 / w).min(7)];
                        (c.0, c.1, c.2, 255)
                    } else if y < 140 {
                        if (x / 30 + y / 30).is_multiple_of(2) {
                            (235, 224, 199, 255)
                        } else {
                            (20, 26, 36, 255)
                        }
                    } else {
                        let (cx, cy, rad) = (w / 2, 190, 42);
                        let d2 =
                            (x as isize - cx as isize).pow(2) + (y as isize - cy as isize).pow(2);
                        if d2 < rad * rad {
                            (240, 107, 36, 255)
                        } else if d2 < (rad + 6) * (rad + 6) {
                            (245, 247, 250, 255)
                        } else {
                            let t = (x + y) as f32 / (w + h) as f32;
                            (
                                (26.0 + 115.0 * t) as u8,
                                (51.0 + 140.0 * t) as u8,
                                (140.0 - 51.0 * t) as u8,
                                255,
                            )
                        }
                    };
                    rgba.extend_from_slice(&[r, g, b, a]);
                }
            }
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::new();
            for chunk in rgba.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
                b64.push(T[(n >> 18) as usize & 63] as char);
                b64.push(T[(n >> 12) as usize & 63] as char);
                b64.push(if chunk.len() > 1 {
                    T[(n >> 6) as usize & 63] as char
                } else {
                    '='
                });
                b64.push(if chunk.len() > 2 {
                    T[n as usize & 63] as char
                } else {
                    '='
                });
            }
            let mut out = String::new();
            let chunks: Vec<&str> = b64
                .as_bytes()
                .chunks(4096)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            for (i, chunk) in chunks.iter().enumerate() {
                let last = i + 1 == chunks.len();
                if i == 0 {
                    out += &format!(
                        "\x1b_Ga=T,f=32,s={w},v={h},i=42,p=1,c=76,r=13,C=1,q=2,m={};{chunk}\x1b\\",
                        if last { 0 } else { 1 }
                    );
                } else {
                    out += &format!("\x1b_Gm={};{chunk}\x1b\\", if last { 0 } else { 1 });
                }
            }
            out
        }
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(tab) = app.tabs.active_mut() {
            let mut feed = String::from(
                "\x1b[2J\x1b[H$ kitten icat test-pattern.png\r\nkitty graphics (APC G): RGBA transmit+display, chunked m=1, c/r cell sizing\x1b[2;81Ha=p re-place, same id:\x1b[3;1H",
            );
            feed += &kitty_pattern();
            // Second placement of the stored image, smaller.
            feed += "\x1b[3;81H\x1b_Ga=p,i=42,p=2,c=30,r=6,C=1,q=2\x1b\\";
            feed += "\x1b[10;81Hone upload, two placements";
            feed += "\x1b[11;81H(delete: a=d,d=i,i=42)";
            feed += "\x1b[17;1H480x240 RGBA test pattern above; this caption is plain text below it\r\n$ ";
            tab.feed_output(feed.as_bytes());
        }
        app.notice = Some(
            "Kitty image rendered in the grid \u{b7} scrolls with scrollback \u{b7} sixel + iTerm2 OSC 1337 graphics also supported"
                .into(),
        );
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_ITERM2").is_some() {
        // Screenshot QA: an iTerm2 inline-image test pattern
        // (PPM bytes, base64 in OSC 1337 File= with width=
        // cell sizing, then the same image again as a
        // MultipartFile/FilePart/FileEnd transfer at height=
        // sizing) fed through the real OSC path, labelled
        // demo data.
        fn iterm2_pattern() -> Vec<u8> {
            let (w, h) = (480usize, 240usize);
            let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
            for y in 0..h {
                for x in 0..w {
                    let (r, g, b): (u8, u8, u8) = if x < 3 || y < 3 || x >= w - 3 || y >= h - 3 {
                        (245, 247, 250)
                    } else if y < 70 {
                        let bars = [
                            (230, 40, 50),
                            (242, 115, 26),
                            (242, 204, 26),
                            (64, 191, 77),
                            (26, 179, 179),
                            (38, 89, 230),
                            (115, 64, 217),
                            (217, 64, 166),
                        ];
                        bars[(x * 8 / w).min(7)]
                    } else if y < 140 {
                        if (x / 30 + y / 30).is_multiple_of(2) {
                            (235, 224, 199)
                        } else {
                            (20, 26, 36)
                        }
                    } else {
                        let (cx, cy, rad) = (w / 2, 190, 42);
                        let d2 =
                            (x as isize - cx as isize).pow(2) + (y as isize - cy as isize).pow(2);
                        if d2 < rad * rad {
                            (240, 107, 36)
                        } else if d2 < (rad + 6) * (rad + 6) {
                            (245, 247, 250)
                        } else {
                            let t = (x + y) as f32 / (w + h) as f32;
                            (
                                (26.0 + 115.0 * t) as u8,
                                (51.0 + 140.0 * t) as u8,
                                (140.0 - 51.0 * t) as u8,
                            )
                        }
                    };
                    ppm.extend_from_slice(&[r, g, b]);
                }
            }
            ppm
        }
        fn b64(data: &[u8]) -> String {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
                out.push(T[(n >> 18) as usize & 63] as char);
                out.push(T[(n >> 12) as usize & 63] as char);
                out.push(if chunk.len() > 1 {
                    T[(n >> 6) as usize & 63] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    T[n as usize & 63] as char
                } else {
                    '='
                });
            }
            out
        }
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(tab) = app.tabs.active_mut() {
            let ppm = iterm2_pattern();
            let encoded = b64(&ppm);
            let mut feed = String::from(
                "\x1b[2J\x1b[H$ imgcat test-pattern.ppm\r\niTerm2 inline images (OSC 1337 File=): width=72 cell sizing, aspect preserved\r\n",
            );
            feed += &format!(
                "\x1b]1337;File=name={};size={};inline=1;width=72:{encoded}\x07",
                b64(b"test-pattern.ppm"),
                ppm.len()
            );
            feed += "\r\nsame image via MultipartFile/FilePart/FileEnd, height=4:\r\n";
            // Multipart in 64 KiB base64 parts, as through tmux.
            let parts: Vec<&str> = encoded
                .as_bytes()
                .chunks(65536)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            for (i, part) in parts.iter().enumerate() {
                if i == 0 {
                    feed += &format!("\x1b]1337;MultipartFile=inline=1;height=4:{part}\x07");
                } else {
                    feed += &format!("\x1b]1337;FilePart={part}\x07");
                }
            }
            feed += "\x1b]1337;FileEnd\x07";
            feed += "\r\n480x240 test pattern above; this caption is plain text below it\r\n$ ";
            tab.feed_output(feed.as_bytes());
        }
        app.notice = Some(
            "iTerm2 OSC 1337 image rendered in the grid \u{b7} scrolls with scrollback \u{b7} inline=0 downloads are never written to disk"
                .into(),
        );
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_SCROLLBACK").is_some() {
        // Screenshot QA: numbered output fed through the real
        // grid path, then scrolled back with the same scroll_by
        // the wheel/Shift+PageUp handlers use, so the scrollbar
        // thumb and "lines back" badge render for real.
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(tab) = app.tabs.active_mut() {
            let mut feed = String::from("\x1b[2J\x1b[H$ seq 1 80\r\n");
            for n in 1..=80 {
                feed += &format!("line {n:02} of 80 - scrollback history\r\n");
            }
            feed += "$ ";
            tab.feed_output(feed.as_bytes());
            tab.scroll_by(24);
        }
        app.notice = Some(
            "Scrolled back into history \u{b7} Shift+PageDown returns \u{b7} Ctrl+Shift+F finds in scrollback"
                .into(),
        );
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_ZOOM").is_some() {
        // Screenshot QA: 20pt font zoom through the same clamp
        // the Ctrl+= handler uses, with its exact status notice.
        let warm = Instant::now() + Duration::from_millis(700);
        while Instant::now() < warm {
            app.poll_all((cols, rows), None);
            std::thread::sleep(Duration::from_millis(30));
        }
        app.font_size = clamp_font_size(20.0);
        if let Some(tab) = app.tabs.active_mut() {
            tab.feed_output(
                b"\x1b[2J\x1b[H$ cargo test\r\n\x1b[1;32mtest result: ok\x1b[0m. 262 passed; 0 failed\r\nzoomed grid, same real PTY\r\n$ ",
            );
        }
        app.notice = Some(format!(
            "Font size {:.0}pt (saved) \u{b7} Ctrl+0 resets",
            app.font_size
        ));
        app.blink_on = true;
    }
    if std::env::var_os("CRABBY_TERMINAL_PROFILE_MISSING").is_some() {
        // Screenshot QA: a PowerShell tab through the real
        // profile-resolution path — explanatory (not silently
        // substituted) where pwsh is not installed.
        app.open_tab(ProfileKind::PowerShell, cols, rows);
        let last = app.tabs.len() - 1;
        app.tabs.activate(last);
        app.blink_on = true;
    }
    app.sync_cell_px(&text);
    if let Ok(state) = std::env::var("CRABBY_TERMINAL_RENDER_STATE") {
        app.apply_render_state(&state);
    }
    if let Ok(path) = std::env::var("CRABBY_TERMINAL_RENDER") {
        let (w, h) = (1280u32, 800u32);
        let (primary, secondary) = pane_sizes(&text, &app, w as f32, h as f32);
        app.poll_all(primary, secondary);
        // XTWINOPS numbers must match the final render
        // geometry, not the startup size: re-seed (the state
        // clears the screen first, so this is idempotent).
        if std::env::var("CRABBY_TERMINAL_RENDER_STATE").as_deref() == Ok("xtwinops") {
            app.sync_cell_px(&text);
            app.apply_render_state("xtwinops");
        }
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_TERMINAL_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            // Warm draw registers controls; F6 into chrome focus
            // and Tab to the split-right toggle so the ring shows.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            app.handle_a11y_key(Key::F(6), Modifiers::NONE, primary.0, primary.1);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("split-right") {
                    break;
                }
                app.handle_a11y_key(Key::Tab, Modifiers::NONE, primary.0, primary.1);
            }
            app.notice =
                Some("Chrome focus (F6): Tab/arrows move, Enter activates, Esc returns".into());
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
        for px in fb.pixels() {
            ppm.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
        std::fs::write(&path, ppm).expect("write render");
        println!("rendered {path}");
        return;
    }

    let config = WindowConfig {
        title: app.window_title(),
        width: w0,
        height: h0,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-terminal: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Terminal"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut shown_window_title = config.title.clone();
    loop {
        let (cols, rows) = grid_size(&text, w as f32, h as f32, app.font_size);
        let (primary, secondary) = pane_sizes(&text, &app, w as f32, h as f32);
        app.sync_cell_px(&text);
        let mut dirty = app.poll_all(primary, secondary);
        // OS window title follows the focused pane's
        // sanitized OSC title; only touch the window when
        // it actually changed.
        let title = app.window_title();
        if title != shown_window_title {
            window.set_title(&title);
            shown_window_title = title;
        }
        if app.poll_a11y_commands(cols, rows) {
            dirty = true;
        }
        if app.session_save_pending {
            app.session_save_pending = false;
            save_session(&app, &session_path);
        }
        if app.quit {
            save_session(&app, &session_path);
            break;
        }
        if let Some(text) = app.pending_copy.take() {
            window.set_clipboard_text(text);
        }
        match window.next_event(Duration::from_millis(50)) {
            Some(Event::Close) => {
                save_session(&app, &session_path);
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, modifiers }) => {
                app.hover = Point::new(x as f32, y as f32);
                // Motion reporting: drag motion while a
                // reported press is held, hover motion under
                // any-event tracking (1003). encode_mouse
                // gates by the negotiated level.
                if !app.dragging_divider && !modifiers.shift {
                    // Drag motion goes to the pressed pane,
                    // not the pane under the pointer; hover
                    // motion (no press) routes by position.
                    let (target, button) = match app.mouse_report_panes.last() {
                        Some((pane, kind)) => (Some(*pane), Some(*kind)),
                        None => (None, None),
                    };
                    let hover = app.hover;
                    report_mouse(
                        &mut app,
                        &text,
                        w as f32,
                        h as f32,
                        hover,
                        MouseEventKind::Motion,
                        button,
                        modifiers,
                        target,
                    );
                }
                if app.dragging_divider {
                    let area = body_area(w as f32, h as f32);
                    if let Some((layout, _)) = &mut app.split {
                        layout.drag_to(area, app.hover);
                    }
                } else if matches!(&app.selection, Some(sel) if sel.dragging) {
                    let pane_id = app.selection.unwrap().pane;
                    let (primary_rect, secondary_rect) = pane_rects(&app, w as f32, h as f32);
                    let (rect, header) = match (pane_id, secondary_rect) {
                        (PaneId::Secondary, Some(r)) => (r, true),
                        _ => (primary_rect, app.split.is_some()),
                    };
                    let pos = {
                        let tab = match pane_id {
                            PaneId::Primary => app.tabs.active(),
                            PaneId::Secondary => app.split.as_ref().map(|(_, t)| t),
                        };
                        tab.map(|tab| cell_at(&text, &app, tab, rect, header, app.hover))
                    };
                    if let (Some(pos), Some(sel)) = (pos, &mut app.selection) {
                        sel.extend_to(pos);
                    }
                }
                dirty = true;
            }
            Some(Event::MouseUp {
                x,
                y,
                button,
                modifiers,
            }) => {
                app.dragging_divider = false;
                // Release only for a press we actually
                // reported, routed to the pressed pane; a
                // Shift-bypassed press gets no release.
                let released = match button {
                    MouseButton::Left => Some(MouseButtonKind::Left),
                    MouseButton::Middle => Some(MouseButtonKind::Middle),
                    MouseButton::Right => Some(MouseButtonKind::Right),
                    MouseButton::Other(_) => None,
                };
                if let Some(kind) = released {
                    if let Some(pane) = take_mouse_report(&mut app.mouse_report_panes, kind) {
                        report_mouse(
                            &mut app,
                            &text,
                            w as f32,
                            h as f32,
                            Point::new(x as f32, y as f32),
                            MouseEventKind::Release,
                            Some(kind),
                            modifiers,
                            Some(pane),
                        );
                    }
                }
                if let Some(sel) = &mut app.selection {
                    if sel.dragging {
                        sel.finish();
                        if sel.is_empty() {
                            // A plain click: focus only, no selection.
                            app.selection = None;
                        } else if sel.is_block() {
                            let (lines, cols) = sel.dimensions();
                            app.notice = Some(format!(
                                "Block selected {lines} lines \u{d7} {cols} columns \u{b7} Ctrl+Shift+C copies the column"
                            ));
                        } else {
                            app.notice = Some(tr(app.locale, "text_selected").into());
                        }
                    }
                }
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                if !click(
                    &mut app, &text, x as f32, y as f32, w as f32, h as f32, cols, rows, modifiers,
                ) {
                    save_session(&app, &session_path);
                    break;
                }
                if app.session_save_pending {
                    app.session_save_pending = false;
                    save_session(&app, &session_path);
                }
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button,
                modifiers,
            }) => {
                // Middle/right presses report to a tracking
                // program; otherwise they do nothing (no
                // paste-on-middle-click: clipboard text must
                // never land in a shell unasked).
                if !modifiers.shift {
                    let kind = match button {
                        MouseButton::Middle => MouseButtonKind::Middle,
                        MouseButton::Right => MouseButtonKind::Right,
                        _ => MouseButtonKind::Left,
                    };
                    if matches!(button, MouseButton::Middle | MouseButton::Right) {
                        let reported = report_mouse(
                            &mut app,
                            &text,
                            w as f32,
                            h as f32,
                            Point::new(x as f32, y as f32),
                            MouseEventKind::Press,
                            Some(kind),
                            modifiers,
                            None,
                        );
                        claim_mouse_report(&mut app.mouse_report_panes, reported, kind);
                    }
                }
                dirty = true;
            }
            Some(Event::Focus(focused)) => {
                app.window_focused = focused;
                if let Some(tab) = app.focused_mut() {
                    tab.send_focus(focused);
                }
                if !focused {
                    app.preedit = None;
                }
                dirty = true;
            }
            Some(Event::Preedit(composition)) => {
                app.preedit = composition.map(|c| c.text).filter(|t| !t.is_empty());
                dirty = true;
            }
            Some(Event::Candidates(candidates)) => {
                // Candidate window: surface the highlighted
                // candidate in the status bar (the platform
                // IME owns selection keys; commit is Text).
                if let Some(candidates) = candidates {
                    if let Some(item) = candidates.items.get(candidates.selected) {
                        app.notice = Some(format!(
                            "IME candidate {}/{}: {item}",
                            candidates.selected + 1,
                            candidates.items.len()
                        ));
                    }
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: false,
                modifiers,
            }) => {
                // Release reporting only when the program
                // negotiated kitty event types.
                if let Some(tab) = app.focused_mut() {
                    tab.send_key_release(key, modifiers);
                }
            }
            Some(Event::PasteText(pasted)) => {
                // Bracketed only when the focused pane's program
                // enabled DECSET 2004; then a multi-line paste is
                // inserted literally and does not run. Otherwise
                // the safe plain paste, with the submit warning.
                let sent = app.focused_mut().and_then(|tab| tab.paste_text(&pasted));
                if let Some(bracketed) = sent {
                    // Paste guard (paste_guard.rs): a suspicious
                    // payload (download piped to a shell, hidden
                    // unicode, embedded terminator, …) names
                    // itself in the notice instead of the generic
                    // multi-line warning. The paste itself is
                    // already sanitized either way; this is the
                    // user-visible half of the guard.
                    let report = crabby_terminal::paste_guard::analyze_paste(&pasted, bracketed);
                    app.notice = Some(if let Some(summary) = report.summary() {
                        summary
                    } else if bracketed {
                        "Pasted (bracketed) \u{2014} inserted without running".into()
                    } else if paste_submits(&pasted) {
                        "Pasted multi-line text \u{2014} each line runs as a command".into()
                    } else {
                        "Pasted from clipboard".into()
                    });
                    app.selection = None;
                }
                dirty = true;
            }
            Some(Event::Wheel {
                x,
                y,
                delta_y,
                modifiers,
                ..
            }) => {
                // Wheel precedence: mouse tracking (report
                // wheel buttons), then alternate-scroll
                // (cursor keys in alt screen), then scrollback.
                // Shift always scrolls scrollback.
                let pt = Point::new(x as f32, y as f32);
                let lines = delta_y.abs().round().clamp(0.0, 32.0) as usize;
                let mut handled = false;
                if lines > 0 && !modifiers.shift {
                    let button = if delta_y > 0.0 {
                        MouseButtonKind::WheelDown
                    } else {
                        MouseButtonKind::WheelUp
                    };
                    for _ in 0..lines {
                        if report_mouse(
                            &mut app,
                            &text,
                            w as f32,
                            h as f32,
                            pt,
                            MouseEventKind::Press,
                            Some(button),
                            modifiers,
                            None,
                        )
                        .is_some()
                        {
                            handled = true;
                        } else {
                            break;
                        }
                    }
                    if !handled {
                        let area = body_area(w as f32, h as f32);
                        let secondary = app
                            .split
                            .as_ref()
                            .and_then(|(layout, _)| layout.pane_at(area, pt))
                            == Some(PaneFocus::Secondary);
                        let session = if secondary {
                            app.split.as_mut().map(|(_, s)| s)
                        } else {
                            app.tabs.active_mut()
                        };
                        if let Some(session) = session {
                            if session.wants_alternate_scroll() {
                                // Only handled when the keys
                                // actually reached a live PTY;
                                // a dead tab falls through to
                                // scrollback scrolling below.
                                handled = session.send_wheel_keys(delta_y > 0.0, lines);
                            }
                        }
                    }
                }
                if !handled {
                    // Scroll the pane under the cursor when split.
                    let area = body_area(w as f32, h as f32);
                    let under = app
                        .split
                        .as_ref()
                        .and_then(|(layout, _)| layout.pane_at(area, pt));
                    match under {
                        Some(PaneFocus::Secondary) => {
                            if let Some((_, session)) = &mut app.split {
                                session.scroll_by(delta_y.round() as isize);
                            }
                        }
                        _ => {
                            if let Some(tab) = app.tabs.active_mut() {
                                tab.scroll_by(delta_y.round() as isize);
                            }
                        }
                    }
                }
                dirty = true;
            }
            Some(Event::Text(s)) => {
                if app.settings_open {
                    // Panel is modal for typing: +/-/0/Esc are
                    // handled as keys, text does not reach shell.
                } else if app.chrome_focus
                    && app.a11y.focused_id() != Some("find-query")
                    && app.a11y.focused_id() != Some("rename-query")
                {
                    // Chrome-focus mode: typing does not reach
                    // the shell (Esc/F6 returns).
                } else if app.rename_open {
                    let clean: String = s.chars().filter(|c| *c >= ' ' && *c != '\u{7f}').collect();
                    let room = 128usize.saturating_sub(app.rename_query.chars().count());
                    app.rename_query.extend(clean.chars().take(room));
                } else if app.find_open {
                    let clean: String = s.chars().filter(|c| *c >= ' ' && *c != '\u{7f}').collect();
                    if !clean.is_empty() {
                        app.find_query.push_str(&clean);
                        app.refresh_find(true);
                    }
                } else {
                    app.selection = None;
                    app.notice = None;
                    if let Some(tab) = app.focused_mut() {
                        tab.send_text(&s);
                    }
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                let shortcut = modifiers.ctrl && modifiers.shift;
                let mut handled = app.handle_a11y_key(key, modifiers, cols, rows);
                if app.quit {
                    save_session(&app, &session_path);
                    break;
                }
                if app.settings_open && !handled && !shortcut {
                    match key {
                        Key::Escape => {
                            app.settings_open = false;
                            app.notice = Some(tr(app.locale, "settings_closed").into());
                            handled = true;
                        }
                        Key::Char(c)
                            if !modifiers.ctrl && !modifiers.alt && (c == '+' || c == '=') =>
                        {
                            app.set_font_size(app.font_size + 1.0);
                            handled = true;
                        }
                        Key::Char(c) if !modifiers.ctrl && !modifiers.alt && c == '-' => {
                            app.set_font_size(app.font_size - 1.0);
                            handled = true;
                        }
                        Key::Char(c) if !modifiers.ctrl && !modifiers.alt && c == '0' => {
                            app.set_font_size(FONT_SIZE);
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if app.rename_open && !shortcut {
                    match key {
                        Key::Backspace => {
                            app.rename_query.pop();
                            handled = true;
                        }
                        Key::Enter => {
                            app.commit_rename();
                            handled = true;
                        }
                        Key::Escape => {
                            app.rename_open = false;
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if app.find_open && !shortcut {
                    match key {
                        Key::Backspace => {
                            app.find_query.pop();
                            app.refresh_find(true);
                            handled = true;
                        }
                        Key::Enter => {
                            app.step_find(!modifiers.shift);
                            handled = true;
                        }
                        Key::Escape => {
                            app.find_open = false;
                            handled = true;
                        }
                        Key::F(3) => {
                            app.step_find(!modifiers.shift);
                            handled = true;
                        }
                        Key::Char(c) if modifiers.alt && c.eq_ignore_ascii_case(&'c') => {
                            app.find_case = app.find_case.cycle();
                            app.refresh_find(true);
                            handled = true;
                        }
                        Key::Char(c) if modifiers.alt && c.eq_ignore_ascii_case(&'w') => {
                            app.find_whole_word = !app.find_whole_word;
                            app.refresh_find(true);
                            handled = true;
                        }
                        Key::Char(c) if modifiers.alt && c.eq_ignore_ascii_case(&'r') => {
                            app.find_regex = !app.find_regex;
                            app.refresh_find(true);
                            handled = true;
                        }
                        _ => {}
                    }
                }
                if !handled {
                    // Keybinding table dispatch (defaults +
                    // user overrides): one path for every
                    // documented shortcut.
                    let action = chord_from_event(key, modifiers)
                        .and_then(|chord| lookup(&app.bindings, chord));
                    match action {
                        Some(BindAction::Paste) => {
                            window.request_clipboard_text();
                        }
                        Some(action) => {
                            let before = app.focused_pane();
                            app.dispatch_action(action, cols, rows);
                            app.report_focus_change(before);
                            if app.quit {
                                save_session(&app, &session_path);
                                break;
                            }
                        }
                        None => match key {
                            Key::Left | Key::Right | Key::Up | Key::Down
                                if modifiers.alt && !modifiers.ctrl =>
                            {
                                // Directional pane focus: only
                                // along the split axis, never
                                // wraps past the edge pane.
                                let before = app.focused_pane();
                                let direction = match key {
                                    Key::Left => PaneDirection::Left,
                                    Key::Right => PaneDirection::Right,
                                    Key::Up => PaneDirection::Up,
                                    _ => PaneDirection::Down,
                                };
                                if let Some((layout, _)) = &mut app.split {
                                    layout.focus_direction(direction);
                                }
                                app.report_focus_change(before);
                            }
                            _ => {
                                if let Some(tab) = app.focused_mut() {
                                    tab.send_key(key, modifiers);
                                }
                            }
                        },
                    }
                }
                if app.session_save_pending {
                    app.session_save_pending = false;
                    save_session(&app, &session_path);
                }
                dirty = true;
            }
            _ => {}
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod a11y_wiring_tests {
    use super::*;

    fn test_app() -> (App, Text, Framebuffer) {
        let mut app = App::new(std::env::temp_dir(), ProfileKind::Bash);
        app.open_tab(ProfileKind::Bash, 100, 30);
        app.tabs.activate(0);
        app.find_open = true;
        app.find_query = "error".into();
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
        (app, text, fb)
    }

    #[test]
    fn every_control_named_unique_and_audited() {
        let (app, _text, _fb) = test_app();
        let mut ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total, "duplicate control ids");
        for (_, id, meta) in app.hits.entries() {
            assert!(!meta.label.trim().is_empty(), "{id} unnamed");
            assert_ne!(meta.label, id, "{id} left as plain push");
        }
        for want in [
            "tab:0",
            "tab-close:0",
            "new-tab",
            "split-right",
            "split-down",
            "profile:powershell",
            "profile:bash",
            "pane:primary",
            "find-query",
            "find-case",
            "find-word",
            "find-regex",
            "find-prev",
            "find-next",
            "find-close",
            "status",
        ] {
            assert!(ids.contains(&want), "missing {want}: {ids:?}");
        }
        let (node, issues) = app
            .a11y
            .publish("Crabby Terminal", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.unwrap();
        let tab = node.find_by_action_id("tab:0").unwrap();
        assert_eq!(tab.role, Role::Tab);
        assert!(tab.state.selected);
        assert_eq!(
            node.find_by_action_id("find-query").unwrap().role,
            Role::TextField
        );
        assert_eq!(
            node.find_by_action_id("split-right").unwrap().role,
            Role::ToggleButton
        );
    }

    #[test]
    fn f6_chrome_focus_traversal_and_activation() {
        let (mut app, text, mut fb) = test_app();
        // Plain Tab is not consumed outside chrome focus.
        assert!(!app.handle_a11y_key(Key::Tab, Modifiers::NONE, 100, 30));
        assert!(app.handle_a11y_key(Key::F(6), Modifiers::NONE, 100, 30));
        assert!(app.chrome_focus);
        let first = app.a11y.focused_id().unwrap().to_string();
        assert!(app.handle_a11y_key(Key::Tab, Modifiers::NONE, 100, 30));
        assert_ne!(app.a11y.focused_id(), Some(first.as_str()));
        // Tab to split-right, Enter toggles the split and
        // returns typing focus to the terminal.
        for _ in 0..24 {
            if app.a11y.focused_id() == Some("split-right") {
                break;
            }
            app.handle_a11y_key(Key::Tab, Modifiers::NONE, 100, 30);
            draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
        }
        assert_eq!(app.a11y.focused_id(), Some("split-right"));
        assert!(app.handle_a11y_key(Key::Enter, Modifiers::NONE, 100, 30));
        assert!(app.split.is_some(), "split opened via keyboard");
        assert!(!app.chrome_focus);
        // Esc exits chrome focus without touching the shell.
        app.handle_a11y_key(Key::F(6), Modifiers::NONE, 100, 30);
        assert!(app.handle_a11y_key(Key::Escape, Modifiers::NONE, 100, 30));
        assert!(!app.chrome_focus);
    }

    #[test]
    fn at_commands_route_through_activation() {
        let (mut app, _text, _fb) = test_app();
        let tabs = app.tabs.len();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "new-tab".into(),
        });
        assert!(app.poll_a11y_commands(100, 30));
        assert_eq!(app.tabs.len(), tabs + 1);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "find-query".into(),
            text: "panic".into(),
        });
        assert!(app.poll_a11y_commands(100, 30));
        assert_eq!(app.find_query, "panic");
        assert!(app.find_open);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Terminal tabs".into(),
            index: 0,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands(100, 30));
        assert_eq!(app.tabs.active_index(), 0);
        assert!(!app.poll_a11y_commands(100, 30), "queue drained");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// App over a shell-less tab (missing profile), so tests
    /// never spawn a real shell.
    fn test_app() -> App {
        let mut tabs = TabSet::new();
        tabs.push(TabSession::spawn(
            ProfileKind::Bash,
            None,
            &PathBuf::from("/"),
            100,
            30,
        ));
        App {
            locale: Locale::En,
            theme: Theme::dark(),
            tabs,
            split: None,
            dragging_divider: false,
            cwd: PathBuf::from("/"),
            hover: Point::new(-100.0, -100.0),
            blink_on: true,
            last_blink: Instant::now(),
            find_open: false,
            find_query: String::new(),
            find_matches: Vec::new(),
            find_current: None,
            find_case: CaseMode::Smart,
            find_whole_word: false,
            find_regex: false,
            find_error: None,
            find_tab: 0,
            closed_tabs: ClosedTabs::new(),
            rename_open: false,
            rename_query: String::new(),
            rename_secondary: false,
            rename_tab_index: 0,
            selection: None,
            font_size: FONT_SIZE,
            settings_open: false,
            session_save_pending: false,
            notice: None,
            pending_copy: None,
            last_click: None,
            last_tab_click: None,
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            chrome_focus: false,
            tab_scroll: 0,
            tab_scroll_anchor: 0,
            tab_page: 1,
            quit: false,
            bindings: default_bindings(),
            scheme: ColorScheme::default(),
            scheme_loaded: false,
            cursor_blink: true,
            notifications_enabled: true,
            window_focused: true,
            mouse_report_panes: Vec::new(),
            preedit: None,
            announcement: None,
            pointer_shape_seen: None,
        }
    }

    #[test]
    fn multi_button_press_does_not_clobber_held_button_release() {
        // Left press reported, then right press reported:
        // the left release must still route to its pane
        // (previously the right press overwrote the single
        // claim slot and the left button stuck down).
        let mut held = Vec::new();
        claim_mouse_report(&mut held, Some(PaneId::Primary), MouseButtonKind::Left);
        claim_mouse_report(&mut held, Some(PaneId::Secondary), MouseButtonKind::Right);
        assert_eq!(
            take_mouse_report(&mut held, MouseButtonKind::Left),
            Some(PaneId::Primary),
            "left release still reported after right press"
        );
        // Taking left cleared only left; right still held.
        assert_eq!(
            take_mouse_report(&mut held, MouseButtonKind::Right),
            Some(PaneId::Secondary)
        );
        assert!(held.is_empty());

        // An unreported press (pane None: not tracking /
        // outside) must not clear a held button's claim,
        // and a release with no reported press clears
        // nothing.
        claim_mouse_report(&mut held, Some(PaneId::Primary), MouseButtonKind::Left);
        claim_mouse_report(&mut held, None, MouseButtonKind::Middle);
        assert_eq!(take_mouse_report(&mut held, MouseButtonKind::Middle), None);
        assert_eq!(
            take_mouse_report(&mut held, MouseButtonKind::Left),
            Some(PaneId::Primary)
        );
    }

    #[test]
    fn read_config_text_rejects_non_regular_without_opening() {
        // A directory is a non-regular path on every
        // platform: the metadata gate rejects it.
        assert_eq!(read_config_text(&std::env::temp_dir()), None);
        // Regular file still reads, oversize still capped.
        let dir = std::env::temp_dir().join(format!(
            "crabby-terminal-config-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("keybindings.txt");
        std::fs::write(&file, "ctrl+shift+t new-tab\n").unwrap();
        assert_eq!(
            read_config_text(&file).as_deref(),
            Some("ctrl+shift+t new-tab\n")
        );
        std::fs::write(&file, vec![b'x'; 256 * 1024 + 1]).unwrap();
        assert_eq!(read_config_text(&file), None, "size cap kept");
        // FIFO regression: opening one blocks until a writer
        // appears, so read_config_text must reject it from
        // metadata alone and return promptly (this test
        // hanging is the failure mode). Created via the
        // mkfifo utility to avoid a libc dependency; skip
        // where it is unavailable.
        #[cfg(unix)]
        {
            let fifo = dir.join("config.fifo");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .is_ok_and(|status| status.success());
            if made {
                assert_eq!(read_config_text(&fifo), None, "FIFO rejected, not opened");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_states_drive_real_fields() {
        let mut app = test_app();
        assert!(app.apply_render_state("find-no-matches"));
        assert!(app.find_open);
        assert_eq!(app.find_query, "atlantis");
        assert!(app.find_matches.is_empty());
        assert_eq!(app.find_current, None);

        let mut app = test_app();
        assert!(app.apply_render_state("find-options"));
        assert!(app.find_open);
        assert_eq!(app.find_case, CaseMode::Sensitive);
        assert!(app.find_whole_word);
        // Whole-word + sensitive: the two bare "error" lines,
        // not Error/errors/error_code.
        assert_eq!(app.find_matches.len(), 3, "{:?}", app.find_matches);
        assert!(app.find_current.is_some());

        let mut app = test_app();
        assert!(app.apply_render_state("shell-exited"));
        let tab = app.tabs.active().unwrap();
        assert!(tab.exited);
        assert_eq!(tab.status, "bash exited");
        assert!(app.notice.as_deref().unwrap().contains("Shell exited"));

        let mut app = test_app();
        assert!(app.apply_render_state("truecolor"));
        let lines = app.tabs.active().unwrap().search_lines().join("\n");
        assert!(lines.contains("Truecolor:"), "{lines}");
        assert!(lines.contains("box-drawing"), "{lines}");
    }

    #[test]
    fn block_selection_render_state_selects_a_column() {
        let mut app = test_app();
        assert!(app.apply_render_state("block-selection"));
        let sel = app.selection.expect("block selection seeded");
        assert!(sel.is_block());
        assert!(!sel.dragging);
        assert_eq!(sel.dimensions(), (4, 5));
        let lines = app.tabs.active().unwrap().search_lines();
        assert_eq!(sel.extract(&lines), " 4096\n  512\n65536\n 8192");
        assert!(app.notice.as_deref().unwrap().contains("Block selected"));
        // Copy goes through the same extract path and says so.
        assert!(copy_selection(&mut app));
        assert_eq!(
            app.pending_copy.as_deref(),
            Some(" 4096\n  512\n65536\n 8192")
        );
        assert!(app.notice.as_deref().unwrap().contains("Copied block"));
    }

    #[test]
    fn settings_panel_shares_the_keyboard_zoom_path() {
        let mut app = test_app();
        assert!(app.apply_render_state("settings"));
        assert!(app.settings_open);
        assert_eq!(app.font_size, 16.0);
        // Panel buttons: same clamp/notice/persist flag as
        // Ctrl+=/-/0 (all funnel through set_font_size).
        app.activate("settings-font-increase", 100, 30);
        assert_eq!(app.font_size, 17.0);
        assert!(app.session_save_pending);
        assert!(app.notice.as_deref().unwrap().contains("Ctrl+0 resets"));
        app.session_save_pending = false;
        app.activate("settings-font-decrease", 100, 30);
        app.activate("settings-font-decrease", 100, 30);
        assert_eq!(app.font_size, 15.0);
        app.activate("settings-font-reset", 100, 30);
        assert_eq!(app.font_size, FONT_SIZE);
        assert!(app.session_save_pending);
        // Clamp at both ends, never past 9-28pt.
        app.set_font_size(100.0);
        assert_eq!(app.font_size, MAX_FONT_SIZE);
        app.activate("settings-font-increase", 100, 30);
        assert_eq!(app.font_size, MAX_FONT_SIZE);
        app.set_font_size(1.0);
        assert_eq!(app.font_size, MIN_FONT_SIZE);
        app.activate("settings-font-decrease", 100, 30);
        assert_eq!(app.font_size, MIN_FONT_SIZE);
        // Snapshot (what save_session writes) carries the size.
        app.set_font_size(18.0);
        assert_eq!(app.snapshot_state().font_size, 18.0);
        // Theme: panel button and Ctrl+Shift+L share
        // cycle_theme; the choice persists in the snapshot.
        app.session_save_pending = false;
        let before = app.theme.kind;
        app.activate("settings-theme-cycle", 100, 30);
        assert_ne!(app.theme.kind, before);
        assert!(app.session_save_pending);
        assert!(app.notice.as_deref().unwrap().contains("Theme:"));
        assert_eq!(app.snapshot_state().theme, chrome_theme(app.theme.kind));
        app.cycle_theme();
        app.cycle_theme();
        assert_eq!(app.theme.kind, before, "three cycles return");
        // Toggle/close ids.
        app.activate("settings-close", 100, 30);
        assert!(!app.settings_open);
        app.activate("settings", 100, 30);
        assert!(app.settings_open);
        app.activate("settings", 100, 30);
        assert!(!app.settings_open);
    }

    #[test]
    fn settings_controls_register_semantics() {
        let mut app = test_app();
        app.settings_open = true;
        app.font_size = MAX_FONT_SIZE;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
        let meta = |id: &str| {
            app.hits
                .entries()
                .find(|(_, i, _)| *i == id)
                .map(|(_, _, m)| m.clone())
                .unwrap_or_else(|| panic!("missing {id}"))
        };
        assert_eq!(meta("settings").role, Role::ToggleButton);
        assert!(meta("settings").checked);
        assert_eq!(meta("settings-dialog").role, Role::Dialog);
        assert!(meta("settings-dialog").label.contains("28 points"));
        assert_eq!(meta("settings-font-increase").label, "Increase font size");
        assert!(meta("settings-font-increase").disabled, "at max");
        assert!(!meta("settings-font-decrease").disabled);
        assert!(!meta("settings-font-reset").disabled);
        assert_eq!(meta("settings-close").label, "Close settings");
        assert_eq!(meta("settings-theme-cycle").label, "Cycle theme");
        assert!(!meta("settings-theme-cycle").disabled);
        // Esc in chrome focus closes the panel first.
        app.chrome_focus = true;
        assert!(app.handle_a11y_key(Key::Escape, Modifiers::NONE, 100, 30));
        assert!(!app.settings_open);
        assert!(app.chrome_focus);
    }

    #[test]
    fn xtwinops_render_state_shows_real_replies() {
        let mut app = test_app();
        assert!(app.apply_render_state("xtwinops"));
        let tab = app.tabs.active().unwrap();
        let lines = tab.search_lines().join("\n");
        let (cols, rows) = (tab.cols(), tab.rows());
        let (cw, ch) = tab.cell_pixel_size();
        assert!(lines.contains("CSI 11t"), "{lines}");
        assert!(
            lines.contains(&format!("ESC[4;{};{}t", rows * ch, cols * cw)),
            "{lines}"
        );
        assert!(lines.contains(&format!("ESC[6;{ch};{cw}t")), "{lines}");
        assert!(lines.contains(&format!("ESC[8;{rows};{cols}t")), "{lines}");
        assert!(app.notice.as_deref().unwrap().contains("XTWINOPS"));
    }

    #[test]
    fn sanitize_tab_title_strips_hostile_and_caps() {
        // Controls, bidi override/isolate, zero-width, BOM
        // and directional marks never reach chrome.
        assert_eq!(
            sanitize_tab_title(
                "a\u{1b}[31m\u{202e}b\u{200b}c\u{feff}\u{200e}d\u{85}e",
                "bash"
            ),
            "a[31mbcde"
        );
        assert_eq!(
            sanitize_tab_title("  build \t\n  release  ", "bash"),
            "build release"
        );
        // Empty/hostile-only titles fall back, then to Terminal.
        assert_eq!(sanitize_tab_title("\u{202e}\u{200b}", "bash"), "bash");
        assert_eq!(sanitize_tab_title("", "\u{7}"), "Terminal");
        // Exact cap unmarked; one over caps with ellipsis at
        // exactly the cap, char-boundary safe.
        let exact = "x".repeat(MAX_TAB_TITLE_CHARS);
        assert_eq!(sanitize_tab_title(&exact, "bash"), exact);
        let over = sanitize_tab_title(&"\u{e9}".repeat(MAX_TAB_TITLE_CHARS + 5), "bash");
        assert_eq!(over.chars().count(), MAX_TAB_TITLE_CHARS);
        assert!(over.ends_with('…'));
    }

    #[test]
    fn tab_strip_shrinks_then_windows_inside_strip() {
        // Few tabs: full width, no overflow buttons.
        let strip = tab_strip_layout(1280.0, 2, 0, 0, true);
        assert_eq!((strip.start, strip.end), (0, 2));
        assert_eq!(strip.width, TAB_MAX_W);
        assert!(strip.prev.is_none() && strip.next.is_none());
        // Six tabs shrink below the old 120px floor instead
        // of running over the split/profile launchers.
        let strip = tab_strip_layout(1280.0, 6, 5, 0, true);
        assert_eq!((strip.start, strip.end), (0, 6));
        assert!(strip.width < 120.0 && strip.width >= TAB_MIN_W, "{strip:?}");
        assert!(strip.new_tab.right() <= 1280.0 - 482.0, "{strip:?}");
        // Twelve tabs window: overflow buttons present, every
        // rect inside the strip, new-tab still reachable.
        let strip = tab_strip_layout(1280.0, 12, 8, 4, true);
        assert_eq!((strip.start, strip.end), (4, 10), "{strip:?}");
        assert_eq!(strip.hidden_before(), 4);
        assert_eq!(strip.hidden_after(), 2);
        for i in strip.start..strip.end {
            assert!(strip.rect(i).right() <= 1280.0 - 482.0, "{strip:?}");
            assert!(strip.close_rect(i).right() <= strip.rect(i).right());
        }
        assert!(strip.new_tab.right() <= 1280.0 - 482.0, "{strip:?}");
        // Following the active tab adjusts minimally...
        let strip = tab_strip_layout(1280.0, 12, 11, 0, true);
        assert_eq!((strip.start, strip.end), (6, 12), "{strip:?}");
        let strip = tab_strip_layout(1280.0, 12, 0, 5, true);
        assert_eq!(strip.start, 0, "{strip:?}");
        // ...but paging without follow may leave it off-strip,
        // and scroll clamps at both ends.
        let strip = tab_strip_layout(1280.0, 12, 0, 99, false);
        assert_eq!((strip.start, strip.end), (6, 12), "{strip:?}");
        // At the 64-tab cap the strip still fits its bounds.
        let strip = tab_strip_layout(1280.0, MAX_TABS, 63, 0, true);
        assert_eq!(strip.end, MAX_TABS);
        assert!(strip.new_tab.right() <= 1280.0 - 482.0, "{strip:?}");
        // Empty set is inert but keeps the new-tab button.
        let strip = tab_strip_layout(1280.0, 0, 0, 0, true);
        assert_eq!(strip.capacity(), 0);
    }

    #[test]
    fn open_tab_refuses_at_cap_with_notice_before_spawn() {
        let mut app = test_app();
        while app.tabs.len() < MAX_TABS {
            app.tabs.push(TabSession::spawn(
                ProfileKind::Bash,
                None,
                &PathBuf::from("/"),
                100,
                30,
            ));
        }
        assert!(!app.open_tab(ProfileKind::Bash, 100, 30));
        assert_eq!(app.tabs.len(), MAX_TABS);
        assert!(
            app.notice.as_deref().unwrap().contains("Tab limit reached"),
            "{:?}",
            app.notice
        );
    }

    #[test]
    fn tab_overflow_render_state_windows_and_sanitizes() {
        let mut app = test_app();
        assert!(app.apply_render_state("tab-overflow"));
        assert_eq!(app.tabs.len(), 12);
        assert_eq!(app.tabs.active_index(), 8);
        // The bidi/zero-width OSC title displays sanitized.
        let active = app.tabs.active().unwrap();
        assert_eq!(display_title(active), "release2026 candidate");
        assert_eq!(
            app.window_title(),
            "Crabby Terminal \u{2014} release2026 candidate"
        );
        let strip = app.strip_layout(1280.0);
        assert_eq!((strip.start, strip.end), (4, 10), "{strip:?}");
        // Paging earlier scrolls without snapping back to the
        // active tab on the next layout.
        app.activate("tabs-prev", 100, 30);
        let strip = app.strip_layout(1280.0);
        assert_eq!(strip.start, 0, "{strip:?}");
        app.activate("tabs-next", 100, 30);
        let strip = app.strip_layout(1280.0);
        assert_eq!(strip.start, 6, "{strip:?}");
        assert!(app.notice.as_deref().unwrap().contains("12 tabs"));
        // Draw registers only visible tabs plus the paging
        // buttons, with hidden counts in their names.
        app.tab_scroll = 4;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert!(
            ids.contains(&"tabs-prev") && ids.contains(&"tabs-next"),
            "{ids:?}"
        );
        assert!(ids.contains(&"tab:8") && !ids.contains(&"tab:0"), "{ids:?}");
        let prev = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "tabs-prev")
            .unwrap()
            .2;
        assert_eq!(prev.label, "Show earlier tabs (4 hidden)");
    }

    #[test]
    fn close_and_reopen_tab_restores_snapshot_at_index() {
        let mut app = test_app();
        app.open_tab(ProfileKind::Bash, 100, 30);
        app.open_tab(ProfileKind::Bash, 100, 30);
        app.tabs.activate(1);
        app.tabs
            .active_mut()
            .unwrap()
            .set_custom_title(Some("middle"));
        assert!(app.close_tab(1));
        assert_eq!(app.tabs.len(), 2);
        app.reopen_closed_tab(100, 30);
        assert_eq!(app.tabs.len(), 3);
        assert_eq!(app.tabs.active_index(), 1, "reopens at its old index");
        assert_eq!(
            app.tabs.active().unwrap().custom_title(),
            Some("middle"),
            "custom title comes back with the tab"
        );
        assert!(app.notice.as_deref().unwrap().contains("Reopened"));
        // Stack drained: reopening again is an honest notice.
        app.reopen_closed_tab(100, 30);
        assert_eq!(app.tabs.len(), 3);
        assert!(app.notice.as_deref().unwrap().contains("No closed tab"));
    }

    #[test]
    fn duplicate_tab_inserts_after_active_without_custom_title() {
        let mut app = test_app();
        app.open_tab(ProfileKind::Bash, 100, 30);
        app.tabs.activate(0);
        app.tabs
            .active_mut()
            .unwrap()
            .set_custom_title(Some("original"));
        app.duplicate_tab(100, 30);
        assert_eq!(app.tabs.len(), 3);
        assert_eq!(app.tabs.active_index(), 1);
        assert_eq!(app.tabs.active().unwrap().custom_title(), None);
        assert!(app.notice.as_deref().unwrap().contains("Duplicated"));
    }

    #[test]
    fn rename_commit_clear_and_render_state() {
        let mut app = test_app();
        app.open_rename();
        assert!(app.rename_open);
        app.rename_query = "build watch".into();
        app.commit_rename();
        assert!(!app.rename_open);
        assert_eq!(
            app.tabs.active().unwrap().custom_title(),
            Some("build watch")
        );
        assert!(app.session_save_pending, "rename persists via session file");
        app.open_rename();
        assert_eq!(
            app.rename_query, "build watch",
            "prefilled with current name"
        );
        app.rename_query = String::new();
        app.commit_rename();
        assert_eq!(app.tabs.active().unwrap().custom_title(), None);
        // Screenshot-QA state drives the same fields.
        let mut app = test_app();
        assert!(app.apply_render_state("rename-tab"));
        assert!(app.rename_open);
        assert_eq!(app.rename_query, "build watch");
    }

    #[test]
    fn regex_find_matches_and_pattern_error_surfaces() {
        let mut app = test_app();
        assert!(app.apply_render_state("find-regex"));
        assert!(app.find_regex);
        assert_eq!(app.find_matches.len(), 2);
        assert!(app.find_error.is_none());
        app.find_query = "(abc".into();
        app.refresh_find(true);
        assert!(app.find_matches.is_empty());
        assert!(
            app.find_error
                .as_deref()
                .unwrap()
                .contains("unterminated group"),
            "{:?}",
            app.find_error
        );
        // Toggling regex off returns to literal matching.
        app.activate("find-regex", 100, 30);
        assert!(!app.find_regex);
        assert!(app.find_error.is_none());
    }

    #[test]
    fn copy_last_command_output_honest_without_marks() {
        let mut app = test_app();
        app.copy_last_command_output();
        assert!(app.pending_copy.is_none());
        assert!(app.notice.as_deref().unwrap().contains("shell integration"));
        let tab = app.tabs.active_mut().unwrap();
        tab.feed_output(b"\x1b[3J\x1b[2J\x1b[H");
        tab.feed_output(
            b"\x1b]133;A\x07$ \x1b]133;B\x07make\r\n\x1b]133;C\x07built ok\r\n\x1b]133;D;0\x07",
        );
        app.copy_last_command_output();
        assert!(app.pending_copy.as_deref().unwrap().contains("built ok"));
        assert!(app
            .notice
            .as_deref()
            .unwrap()
            .contains("Copied command output"));
    }

    #[test]
    fn keybinding_dispatch_defaults_and_overrides() {
        let mut app = test_app();
        let cs = Modifiers {
            ctrl: true,
            shift: true,
            ..Default::default()
        };
        // Default chord resolves and dispatches.
        let chord = chord_from_event(Key::Char('F'), cs).unwrap();
        assert_eq!(lookup(&app.bindings, chord), Some(BindAction::Find));
        app.dispatch_action(BindAction::Find, 100, 30);
        assert!(app.find_open);
        app.dispatch_action(BindAction::Find, 100, 30);
        assert!(!app.find_open);
        // Ctrl++ folds to the font-increase chord.
        let chord = chord_from_event(
            Key::Char('+'),
            Modifiers {
                ctrl: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(lookup(&app.bindings, chord), Some(BindAction::FontIncrease));
        // User override replaces the chord; old chord is dead.
        let (bindings, problems) = load_overrides("find = Ctrl+Alt+F\n");
        assert!(problems.is_empty(), "{problems:?}");
        app.bindings = bindings;
        let old = chord_from_event(Key::Char('f'), cs).unwrap();
        assert_eq!(lookup(&app.bindings, old), None);
        // Jump-tab + split + bookmark actions exist in table.
        for action in [
            BindAction::JumpTab(1),
            BindAction::SplitRight,
            BindAction::ToggleBookmark,
            BindAction::NextBookmark,
        ] {
            assert!(
                app.bindings.iter().any(|b| b.action == action),
                "{action:?}"
            );
        }
    }

    #[test]
    fn bookmarks_toggle_jump_and_settings_persist() {
        let mut app = test_app();
        if let Some(tab) = app.tabs.active_mut() {
            for i in 0..60 {
                tab.feed_output(format!("line-{i}\r\n").as_bytes());
            }
        }
        app.dispatch_action(BindAction::ToggleBookmark, 100, 30);
        assert_eq!(app.tabs.active().unwrap().bookmarks.len(), 1);
        assert!(app.notice.as_deref().unwrap().contains("Bookmarked line"));
        app.dispatch_action(BindAction::ToggleBookmark, 100, 30);
        assert_eq!(app.tabs.active().unwrap().bookmarks.len(), 0);
        // Settings toggles persist through snapshot/restore data.
        app.activate("settings-cursor-blink", 100, 30);
        app.activate("settings-notifications", 100, 30);
        assert!(!app.cursor_blink && !app.notifications_enabled);
        let state = app.snapshot_state();
        assert!(!state.cursor_blink && !state.notifications);
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert!(!back.cursor_blink && !back.notifications);
    }

    #[test]
    fn host_events_present_notifications_and_progress() {
        let mut app = test_app();
        // Background-tab notification + progress + announcement.
        app.open_tab(ProfileKind::Bash, 100, 30);
        app.tabs.activate(1);
        if let Some(tab) = app.tabs.get_mut(0) {
            tab.feed_output(b"\x1b]9;Build done\x07\x1b]9;4;1;42\x07");
        }
        app.poll_all((100, 30), None);
        assert!(
            app.notice.as_deref().unwrap_or("").contains("Build done"),
            "{:?}",
            app.notice
        );
        assert_eq!(
            app.tabs.get(0).unwrap().progress.map(|p| p.percent),
            Some(42)
        );
        // Mouse reporting gate: only when program asked.
        let text = Text::load();
        let pt = Point::new(100.0, 200.0);
        assert!(report_mouse(
            &mut app,
            &text,
            1280.0,
            800.0,
            pt,
            MouseEventKind::Press,
            Some(MouseButtonKind::Left),
            Modifiers::NONE,
            None
        )
        .is_none());
        if let Some(tab) = app.tabs.active_mut() {
            tab.feed_output(b"\x1b[?1000h\x1b[?1006h");
        }
        assert!(report_mouse(
            &mut app,
            &text,
            1280.0,
            800.0,
            pt,
            MouseEventKind::Press,
            Some(MouseButtonKind::Left),
            Modifiers::NONE,
            None
        )
        .is_some());
        // Scheme remap paints palette colours only when loaded.
        assert_eq!(
            scheme_color(&app, Color::rgb(224, 108, 117)),
            Color::rgb(224, 108, 117)
        );
        app.scheme_loaded = true;
        assert_eq!(
            scheme_color(&app, Color::rgb(224, 108, 117)),
            rgb_color(app.scheme.ansi[1])
        );
        assert_eq!(
            scheme_color(&app, Color::rgb(1, 2, 3)),
            Color::rgb(1, 2, 3),
            "truecolor untouched"
        );
    }

    #[test]
    fn mouse_drag_and_release_stay_with_pressed_pane() {
        let mut app = test_app();
        // Routing is only observable when a press can really
        // be reported: a missing-profile tab has no PTY and
        // send_mouse now honestly returns false (proof
        // round 5). Give the primary pane a live shell.
        let Some(resolved) = resolve_current(ProfileKind::Bash) else {
            return;
        };
        let live = TabSession::spawn(ProfileKind::Bash, Some(resolved), &app.cwd, 100, 30);
        let index = app.tabs.push(live);
        app.tabs.activate(index);
        app.toggle_split(SplitOrientation::SideBySide, 100, 30);
        assert!(app.split.is_some());
        if let Some(tab) = app.tabs.active_mut() {
            tab.feed_output(b"\x1b[?1002h\x1b[?1006h");
        }
        if let Some((_, session)) = &mut app.split {
            session.feed_output(b"\x1b[?1002h\x1b[?1006h");
        }
        let text = Text::load();
        let (primary, secondary) = pane_rects(&app, 1280.0, 800.0);
        let secondary = secondary.unwrap();
        let in_primary = Point::new(primary.x() + 40.0, primary.y() + 80.0);
        let in_secondary = Point::new(secondary.x() + 40.0, secondary.y() + 80.0);
        // Press routes by position.
        assert_eq!(
            report_mouse(
                &mut app,
                &text,
                1280.0,
                800.0,
                in_primary,
                MouseEventKind::Press,
                Some(MouseButtonKind::Left),
                Modifiers::NONE,
                None
            ),
            Some(PaneId::Primary)
        );
        // Drag/release with the pointer across the split
        // still go to the pressed (primary) pane.
        for kind in [MouseEventKind::Motion, MouseEventKind::Release] {
            assert_eq!(
                report_mouse(
                    &mut app,
                    &text,
                    1280.0,
                    800.0,
                    in_secondary,
                    kind,
                    Some(MouseButtonKind::Left),
                    Modifiers::NONE,
                    Some(PaneId::Primary)
                ),
                Some(PaneId::Primary),
                "{kind:?} leaked to the other pane"
            );
        }
        // A pinned secondary target with no split is inert.
        app.close_split();
        assert_eq!(
            report_mouse(
                &mut app,
                &text,
                1280.0,
                800.0,
                in_secondary,
                MouseEventKind::Release,
                Some(MouseButtonKind::Left),
                Modifiers::NONE,
                Some(PaneId::Secondary)
            ),
            None
        );
    }

    #[test]
    fn unknown_render_state_is_inert() {
        let mut app = test_app();
        assert!(!app.apply_render_state("scrollback"));
        assert!(!app.find_open);
        assert!(app.notice.is_none());
    }
    #[test]
    fn o_nonblock_flag_matches_target_os() {
        // Pin the per-OS value: a regression to one unix-wide
        // constant (the Linux 0o4000 on macOS, where it is
        // O_EXLOCK) must fail here on the affected target.
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "alpha",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "parisc",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        assert_eq!(o_nonblock_flag(), Some(0o4000));
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        assert_eq!(o_nonblock_flag(), Some(0x0004));
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        assert_eq!(o_nonblock_flag(), None);
    }

    #[test]
    fn read_config_text_refuses_non_regular_and_oversized() {
        let dir =
            std::env::temp_dir().join(format!("crabby-terminal-proof2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        // Directory, missing file, oversized file: refused.
        assert_eq!(read_config_text(&dir), None);
        assert_eq!(read_config_text(&dir.join("missing.conf")), None);
        let big = dir.join("big.conf");
        std::fs::write(&big, vec![b'x'; 256 * 1024 + 1]).unwrap();
        assert_eq!(read_config_text(&big), None);
        // A regular file at the cap reads back.
        let ok = dir.join("ok.conf");
        std::fs::write(&ok, "find = Ctrl+Shift+F\n").unwrap();
        assert_eq!(
            read_config_text(&ok).as_deref(),
            Some("find = Ctrl+Shift+F\n")
        );
        #[cfg(unix)]
        {
            // FIFO and symlink-to-FIFO: refused without
            // blocking (this test completing is the proof).
            let fifo = dir.join("fifo.conf");
            let _ = std::fs::remove_file(&fifo);
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            if made {
                assert_eq!(read_config_text(&fifo), None);
                let link = dir.join("link.conf");
                let _ = std::fs::remove_file(&link);
                if std::os::unix::fs::symlink(&fifo, &link).is_ok() {
                    assert_eq!(read_config_text(&link), None);
                }
            }
            // Symlink to a regular file is fine.
            let link = dir.join("ok-link.conf");
            let _ = std::fs::remove_file(&link);
            if std::os::unix::fs::symlink(&ok, &link).is_ok() {
                assert!(read_config_text(&link).is_some());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
