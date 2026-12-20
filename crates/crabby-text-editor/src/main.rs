//! Crabby Text Editor — standalone tabbed editor on the Crabby UI
//! engine (own platform/render/text/theme crates; no frameworks, no
//! webview, no external dependencies beyond the workspace).
//!
//! Features: tabs, syntax highlighting (Rust/Python/JS/TS/JSON/TOML/
//! Markdown/Shell/C/C++/Go/HTML/CSS/YAML), find & replace with case /
//! whole-word toggles and match highlighting, undo/redo with typing
//! coalescing, auto-indent, comment toggle, duplicate/delete line,
//! mouse selection + double-click word select, clipboard,
//! light/dark/glass themes, per-tab scroll state, a lexical outline
//! sidebar (click a symbol to jump) and a minimap strip (click or
//! drag to scroll). Outline is line-shape based, not a parser.
//!
//! Session: theme/font/outline settings, open tabs (path, caret,
//! scroll), recent files and unsaved-buffer recovery are kept in a
//! per-user session file (session.rs) and restored on launch;
//! files changed on disk by another program reload automatically
//! when the tab is clean, and warn (keeping your edits) when dirty.
//! CRABBY_EDIT_SESSION=<path> relocates the session file,
//! CRABBY_EDIT_SESSION=off disables persistence.
//!
//! Usage: crabby-text-editor [--locale en|es|fr|de] [FILE...]
//! Chrome language: --locale > CRABBY_EDIT_LOCALE >
//! CRABBY_LOCALE > CRABBY_LANG > LC_ALL > LANG > en (regional
//! tags like fr_FR.UTF-8 accepted; --locale is strict and an
//! invalid/missing value exits 2, env values are lenient).
//! Status messages and document content stay untranslated.
//! Env hooks for screenshots/tests:
//!   CRABBY_EDIT_RENDER=/path/out.ppm  headless render, then exit
//!   CRABBY_EDIT_DEMO=1                seed sample tabs + find bar
//!   CRABBY_EDIT_THEME=light|dark|glass  initial theme (default dark)
//!   CRABBY_EDIT_RECOVERED=1  demo: recovered unsaved tab (QA)
//!   CRABBY_EDIT_A11Y=1       demo: F6 chrome-focus ring (QA)
//!
//! Accessibility (issue #9): every chrome control registers a
//! name/role/state via `push_semantic`; F6 enters chrome-focus
//! mode (plain Tab still indents / expands snippets in the
//! editor), Tab/arrows traverse, Enter/Space activates, and
//! the audited tree is published to the AT-SPI bridge on Unix.
//! The document text itself is not yet a screen-reader text
//! object — the editor surface is named with file + caret.
//!   CRABBY_EDIT_FIND=1       demo: find/replace, case+word on (QA)
//!   CRABBY_EDIT_SNIPPET=1    demo: expanded snippet tab-stops (QA)
//!   CRABBY_EDIT_OPEN=1       demo: open-file path card (QA)
//!   CRABBY_EDIT_LSP=1        demo: sample LSP diagnostics (QA)
//!   CRABBY_EDIT_FORMAT=1     demo: sample formatted doc (QA)
//!   CRABBY_EDIT_REFS=1       demo: sample references panel (QA)
//!   CRABBY_EDIT_RENAME=1     demo: sample rename prompt (QA)
//!
//! Language server (opt-in, nothing spawned by default):
//!   CRABBY_EDIT_LSP_CMD="rust-analyzer"   server command + args
//!   (split on whitespace, no shell quoting). Diagnostics show as
//!   squiggles + a Problems panel; Ctrl+Space completion,
//!   Ctrl+K Ctrl+I hover, F12 go to definition, Shift+F12 find
//!   all references (panel: Up/Down + Enter to jump, Esc
//!   closes), F2 rename symbol (prepareRename when offered;
//!   edits land in tabs, unsaved, never written silently),
//!   Ctrl+. code actions (quick fix/refactor/source; the
//!   picked action's edit lands in tabs like rename, then
//!   its command runs if the server offered execute-command),
//!   semantic tokens painted over lexical highlighting
//!   (full-document, debounced refresh), Shift+Alt+F format
//!   selection/document. See
//!   lsp.rs for the exact protocol subset; no server is bundled.
//!   CRABBY_EDIT_RENDER_STATE=replace|markdown|close-confirm|wrap|palette|regex|locale-fr
//!     demo screenshot states (issue #11)

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use std::time::{Duration, Instant};

use crabby_suite_ui::chrome::{self as suite, HitMeta, Hits};
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use crabby_text_editor::lsp::{
    apply_text_edits, map_offset_through_edits, offset_to_position, path_for_uri,
    position_to_offset, uri_for_path, CodeAction as LspCodeAction, FormattingOptions, LspClient,
    LspEvent, Range as LspTextRange,
};
use crabby_text_editor::semantic_tokens::SemanticToken;
use crabby_text_editor::session::{
    default_session_path, validated_match_start, FindState, SessionState, TabState, ThemeChoice,
    MAX_FILE_FOLDS, MAX_RECOVERY_BYTES,
};
use crabby_text_editor::snippets::{by_prefix, TabStopSession};
use crabby_text_editor::strings;
use crabby_text_editor::{
    compute_folds, highlight, Document, Editor, Language, LspCompletionItem, LspDiagnostic,
    LspLocation, LspPosition, LspRange, LspSeverity, LspWorkspaceEdit, MinimapKind, TokenKind,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, CursorShape, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------------------------------------------------------------- text
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn ui() -> Self {
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn mono() -> Self {
        Self {
            font: crabby_text::load_mono_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.chars().count() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            if ch == '\t' {
                pen += self.width("    ", size);
                continue;
            }
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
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
}

// ---------------------------------------------------------------- state
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Editor,
    Find,
    Replace,
    Path,
    Goto,
    Rename,
    Palette,
}

/// One command-palette entry (Ctrl+Shift+P); the second field
/// is a strings.rs chrome key, the third a shortcut hint
/// (`@key` = localized hint). The palette is
/// the discoverable home for commands without toolbar buttons;
/// every entry runs the same code path as its keybinding.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    SaveAll,
    ToggleWrap,
    ToggleRegex,
    SortAsc,
    SortDesc,
    JoinLines,
    MoveLinesUp,
    MoveLinesDown,
    UpperCase,
    LowerCase,
    TitleCase,
    TrimTrailing,
    FinalNewline,
    BracketMatch,
    IndentInfo,
    FoldAll,
    UnfoldAll,
    DeleteLine,
    ReverseLines,
    RemoveDuplicates,
    IndentToSpaces,
    IndentToTabs,
    IncrementNumber,
    DecrementNumber,
    SelectLine,
    ExpandSelection,
    ShrinkSelection,
    TransposeChars,
    DuplicateLine,
    ToggleComment,
    Outline,
    Theme,
    Find,
    Replace,
    GotoLine,
}

const COMMANDS: &[(Command, &str, &str)] = &[
    (Command::SaveAll, "cmd_save_all", "Ctrl+Alt+S"),
    (Command::ToggleWrap, "cmd_toggle_wrap", "Alt+Z"),
    (Command::ToggleRegex, "cmd_toggle_regex", "find bar .*"),
    (Command::SortAsc, "cmd_sort_asc", "@selection_or_document"),
    (Command::SortDesc, "cmd_sort_desc", "@selection_or_document"),
    (Command::JoinLines, "cmd_join_lines", ""),
    (Command::MoveLinesUp, "cmd_move_up", "Ctrl+Shift+Up"),
    (Command::MoveLinesDown, "cmd_move_down", "Ctrl+Shift+Down"),
    (Command::UpperCase, "cmd_uppercase", "@selection_or_word"),
    (Command::LowerCase, "cmd_lowercase", "@selection_or_word"),
    (Command::TitleCase, "cmd_titlecase", "@selection_or_word"),
    (
        Command::TrimTrailing,
        "cmd_trim_trailing",
        "@selection_or_document",
    ),
    (Command::FinalNewline, "cmd_final_newline", ""),
    (Command::BracketMatch, "cmd_bracket", "Ctrl+Shift+\\"),
    (Command::IndentInfo, "cmd_indent_info", ""),
    (Command::FoldAll, "cmd_fold_all", "Ctrl+Alt+["),
    (Command::UnfoldAll, "cmd_unfold_all", "Ctrl+Alt+]"),
    (Command::DeleteLine, "cmd_delete_line", "Ctrl+Shift+K"),
    (
        Command::ReverseLines,
        "cmd_reverse_lines",
        "@selection_or_document",
    ),
    (
        Command::RemoveDuplicates,
        "cmd_remove_duplicates",
        "@selection_or_document",
    ),
    (
        Command::IndentToSpaces,
        "cmd_indent_spaces",
        "@selection_or_document",
    ),
    (
        Command::IndentToTabs,
        "cmd_indent_tabs",
        "@selection_or_document",
    ),
    (Command::IncrementNumber, "cmd_increment_number", ""),
    (Command::DecrementNumber, "cmd_decrement_number", ""),
    (Command::SelectLine, "cmd_select_line", "Ctrl+L"),
    (
        Command::ExpandSelection,
        "cmd_expand_selection",
        "Shift+Alt+Right",
    ),
    (
        Command::ShrinkSelection,
        "cmd_shrink_selection",
        "Shift+Alt+Left",
    ),
    (Command::TransposeChars, "cmd_transpose_chars", ""),
    (Command::DuplicateLine, "duplicate_line", "Ctrl+D"),
    (Command::ToggleComment, "cmd_toggle_comment", "Ctrl+/"),
    (Command::Outline, "cmd_toggle_outline", "Ctrl+Shift+O"),
    (Command::Theme, "cmd_cycle_theme", "Light/Dark/Glass"),
    (Command::Find, "find", "Ctrl+F"),
    (Command::Replace, "replace", "Ctrl+H"),
    (Command::GotoLine, "goto_line", "Ctrl+G"),
];

/// Palette filter: case-insensitive subsequence match over
/// the command name; empty query lists everything in declared
/// order.
fn palette_matches(query: &str, lang: &str) -> Vec<usize> {
    let q: Vec<char> = query
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    COMMANDS
        .iter()
        .enumerate()
        .filter(|(_, (_, key, _))| {
            if q.is_empty() {
                return true;
            }
            // Match the localized name, and English too so
            // muscle-memory queries keep working in any locale.
            let name = format!("{} {}", strings::tr(lang, key), strings::tr("en", key));
            let mut qi = 0;
            for c in name.to_lowercase().chars() {
                if qi < q.len() && c == q[qi] {
                    qi += 1;
                }
            }
            qi == q.len()
        })
        .map(|(i, _)| i)
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathMode {
    Open,
    SaveAs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    New,
    Open,
    Save,
    Find,
    Replace,
    Comment,
    Duplicate,
    Theme,
    FontDown,
    FontUp,
    FindPrev,
    FindNext,
    ReplaceOne,
    ReplaceAll,
    ToggleCase,
    ToggleWord,
    ToggleRegex,
    CloseFind,
    Goto,
    Outline,
    Wrap,
}

/// One row of the references panel: the server location plus
/// the file label and source-line preview captured when the
/// query ran (previews are a snapshot; jumping re-reads the
/// live document).
struct RefRow {
    location: LspLocation,
    file_label: String,
    preview: String,
}

/// Find-all-references results (Shift+F12), shown as a bottom
/// panel: Up/Down select, Enter jumps (panel stays open so
/// references can be walked), Esc closes, click jumps.
/// F2 rename prompt: the symbol as seeded (prepareRename
/// placeholder/range text, else word at caret), the editable
/// new name, and the origin the rename request must use even
/// though the prompt is modal. `text_hash` fingerprints the
/// document the prompt was opened on: if the text changes
/// under the modal (external reload), the recorded position
/// may no longer name the same symbol and submit cancels
/// instead of renaming whatever moved there.
struct RenamePrompt {
    old: String,
    uri: String,
    position: LspPosition,
    text_hash: u64,
}

/// Longest rename name accepted, seeded or typed. Real symbol
/// names are far shorter; this bounds what a broken server
/// placeholder or a paste can put in the prompt / request.
const MAX_RENAME_NAME_CHARS: usize = 256;

/// A rename name must be one non-empty token: no whitespace or
/// control characters, bounded length. (Qualified names with
/// punctuation such as `foo::bar` stay allowed; whether the
/// name is legal in the language is the server's call.)
fn validate_rename_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("type a new name (Esc cancels)".into());
    }
    if name.chars().count() > MAX_RENAME_NAME_CHARS {
        return Err(format!(
            "the new name is over {MAX_RENAME_NAME_CHARS} characters"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_whitespace() || crabby_text_editor::unicode_audit::is_display_hostile(c))
    {
        return Err("the new name cannot contain whitespace or control characters".into());
    }
    Ok(())
}

/// FNV-1a fingerprint of a document's text, for stale-prompt
/// detection. Not a security hash; equality is all we need.
fn rename_text_hash(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Validate a prepareRename answer against the live document
/// before seeding the prompt from it. The range must be a
/// single-line, non-empty token containing the caret, and the
/// placeholder a plausible name; anything else (a range
/// elsewhere, spanning lines, or a placeholder with spaces)
/// is ignored and the caller falls back to the word at the
/// caret. Returns (seed, selection byte range to highlight).
fn valid_prepare_seed(
    text: &str,
    range: Option<LspRange>,
    placeholder: Option<&str>,
    caret: LspPosition,
) -> Option<(String, Option<(usize, usize)>)> {
    let selection = range.and_then(|range| {
        if range.start.line != range.end.line
            || range.start.line != caret.line
            || range.start >= range.end
            || caret < range.start
            || caret > range.end
        {
            return None;
        }
        let start = position_to_offset(text, range.start);
        let end = position_to_offset(text, range.end);
        let slice = text.get(start..end)?;
        validate_rename_name(slice).ok()?;
        Some((start, end, slice.to_string()))
    });
    if let Some(placeholder) = placeholder.filter(|p| validate_rename_name(p).is_ok()) {
        return Some((
            placeholder.to_string(),
            selection.map(|(start, end, _)| (start, end)),
        ));
    }
    selection.map(|(start, end, slice)| (slice, Some((start, end))))
}

struct RefsPanel {
    symbol: String,
    rows: Vec<RefRow>,
    selected: usize,
    scroll: usize,
    /// Server returned more than the cap; list is incomplete.
    truncated: bool,
}

struct App {
    editor: Editor,
    theme: Theme,
    dark: bool,
    focus: Focus,
    find_open: bool,
    find_query: String,
    replace_text: String,
    case_sensitive: bool,
    whole_word: bool,
    regex_find: bool,
    path_mode: Option<PathMode>,
    path_text: String,
    goto_open: bool,
    goto_text: String,
    status: String,
    /// Chrome language primary subtag (en/es/fr/de).
    lang: String,
    font_size: f32,
    pending_close: Option<usize>,
    /// Save-as overwrite confirmation: first Enter arms
    /// `(tab, normalized target)`, second Enter overwrites
    /// only if tab and target still match exactly. Cleared on
    /// Esc, on entering a path card, on editing the path text
    /// and on tab switches, so a stale arming can never
    /// confirm a later, unrelated save-as.
    pending_overwrite: Option<(usize, PathBuf)>,
    pending_quit: bool,
    dragging: bool,
    outline_open: bool,
    wrap: bool,
    /// Last computed wrap width in columns (draw/ensure_visible
    /// refresh it; key movement uses it between frames).
    wrap_cols: usize,
    /// Wrap caret affinity: byte offset at which the caret has
    /// upstream affinity (renders at the end of the wrapped
    /// row it breaks after). Keyed by offset, so any caret
    /// move/edit makes it inert without clearing sites.
    wrap_upstream: Option<usize>,
    /// Wrap Up/Down goal: (caret offset, visual column inside
    /// its segment) preserved across consecutive display-row
    /// moves, so a short row clamps the landing without
    /// forgetting the column. Keyed by offset like affinity.
    wrap_goal: Option<(usize, usize)>,
    outline_scroll: usize,
    minimap_drag: bool,
    /// Collapsed folds remembered per file path (most recent
    /// first), restored when a closed file is reopened. Open tabs
    /// carry their own fold state in `Document::folds`.
    file_folds: Vec<(PathBuf, Vec<(usize, u64)>)>,
    /// Ctrl+K chord armed: next key is a folding command.
    pending_chord: bool,
    snippet: Option<TabStopSession>,
    last_click: Option<(Instant, usize)>,
    hover: Point,
    /// Session file (None = persistence off / demo).
    session_path: Option<PathBuf>,
    recent: Vec<PathBuf>,
    /// (mtime, len) last seen per open file, for external-change
    /// detection.
    file_stamps: HashMap<PathBuf, (SystemTime, u64)>,
    /// Stamp we already warned about per dirty file.
    external_warned: HashMap<PathBuf, (SystemTime, u64)>,
    last_session_save: Instant,
    last_external_check: Instant,
    /// Hit registry rebuilt every draw: single source for
    /// pointer, keyboard focus and AT semantics (issue #9).
    hits: Hits,
    a11y: SuiteA11y,
    a11y_shared: ui::A11yShared,
    /// F6 chrome-focus mode: Tab/arrows traverse controls
    /// instead of editing (plain Tab keeps indent/snippet).
    chrome_focus: bool,
    /// Opt-in language server (CRABBY_EDIT_LSP_CMD); None = off.
    lsp: Option<LspClient>,
    /// Display name of the running server (or the demo label).
    lsp_label: Option<String>,
    /// Diagnostics for the active document (from the server, or
    /// the labelled sample set in the LSP demo scene).
    lsp_diags: Vec<LspDiagnostic>,
    /// Hover card text (Ctrl+K Ctrl+I), Esc dismisses.
    lsp_hover: Option<String>,
    /// Completion popup: items + selected index (Ctrl+Space).
    lsp_completion: Option<(Vec<LspCompletionItem>, usize)>,
    /// Find-all-references panel (Shift+F12), Esc dismisses.
    lsp_refs: Option<RefsPanel>,
    /// Code-action popup (Ctrl+.): actions + selected index.
    lsp_actions: Option<(Vec<LspCodeAction>, usize)>,
    /// Semantic tokens for the active document, keyed by
    /// (uri, text hash) so stale tokens never paint over
    /// edited text; refreshed debounced (see
    /// `lsp_semantic_tick`).
    lsp_semantic: Vec<SemanticToken>,
    lsp_semantic_key: Option<(String, u64)>,
    /// When the active text last changed under LSP sync, for
    /// the semantic-token debounce.
    lsp_semantic_pending_since: Option<Instant>,
    /// F2 rename prompt (modal card), Esc cancels.
    rename: Option<RenamePrompt>,
    rename_text: String,
    palette_query: String,
    palette_selected: usize,
    /// Render caches keyed by text hash: highlight spans,
    /// find matches and outline count are recomputed only
    /// when the text (or query/flags/language) changes, not
    /// every frame — the large-file path.
    highlight_cache: RefCell<Option<(u64, Language, Vec<Vec<crabby_text_editor::Span>>)>>,
    matches_cache: RefCell<Option<(u64, String, bool, bool, bool, Vec<(usize, usize)>)>>,
    outline_cache: RefCell<Option<(u64, usize)>>,
    bracket_cache: RefCell<Option<(u64, usize, Option<usize>)>>,
}

impl App {
    fn new(kind: ThemeKind) -> App {
        let a11y = SuiteA11y::load();
        App {
            editor: Editor::new(),
            theme: a11y.theme(kind),
            dark: kind != ThemeKind::Light,
            focus: Focus::Editor,
            find_open: false,
            find_query: String::new(),
            replace_text: String::new(),
            case_sensitive: false,
            whole_word: false,
            regex_find: false,
            path_mode: None,
            path_text: String::new(),
            goto_open: false,
            goto_text: String::new(),
            status: strings::tr(&strings::session_language(), "ready").into(),
            lang: strings::session_language(),
            font_size: 14.0,
            pending_close: None,
            pending_overwrite: None,
            pending_quit: false,
            dragging: false,
            outline_open: true,
            wrap: false,
            wrap_cols: 80,
            wrap_upstream: None,
            wrap_goal: None,
            outline_scroll: 0,
            minimap_drag: false,
            file_folds: Vec::new(),
            pending_chord: false,
            snippet: None,
            last_click: None,
            hover: Point::ZERO,
            session_path: None,
            recent: Vec::new(),
            file_stamps: HashMap::new(),
            external_warned: HashMap::new(),
            last_session_save: Instant::now(),
            last_external_check: Instant::now(),
            hits: Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            chrome_focus: false,
            lsp: None,
            lsp_label: None,
            lsp_diags: Vec::new(),
            lsp_hover: None,
            lsp_completion: None,
            lsp_refs: None,
            lsp_actions: None,
            lsp_semantic: Vec::new(),
            lsp_semantic_key: None,
            lsp_semantic_pending_since: None,
            rename: None,
            rename_text: String::new(),
            palette_query: String::new(),
            palette_selected: 0,
            highlight_cache: RefCell::new(None),
            matches_cache: RefCell::new(None),
            outline_cache: RefCell::new(None),
            bracket_cache: RefCell::new(None),
        }
    }

    fn s(&self, key: &str) -> &'static str {
        strings::tr(&self.lang, key)
    }

    fn theme_choice(&self) -> ThemeChoice {
        match self.theme.kind {
            ThemeKind::Light => ThemeChoice::Light,
            ThemeKind::Dark => ThemeChoice::Dark,
            ThemeKind::Glass => ThemeChoice::Glass,
        }
    }

    fn note_recent(&mut self, path: PathBuf) {
        self.recent.retain(|p| p != &path);
        self.recent.insert(0, path);
        self.recent
            .truncate(crabby_text_editor::session::MAX_RECENT);
    }

    /// Remember a file's collapsed folds (empty clears the entry).
    fn remember_folds(&mut self, path: PathBuf, entries: Vec<(usize, u64)>) {
        self.file_folds.retain(|(p, _)| *p != path);
        if !entries.is_empty() {
            self.file_folds.insert(0, (path, entries));
            self.file_folds.truncate(MAX_FILE_FOLDS);
        }
    }

    /// After opening a file into the active tab, restore the folds
    /// remembered for its path (re-anchored by fingerprint, so a
    /// file edited since still folds the same blocks).
    fn apply_remembered_folds(&mut self) {
        let Some(path) = self.editor.doc().path.clone() else {
            return;
        };
        if let Some((_, entries)) = self.file_folds.iter().find(|(p, _)| *p == path) {
            let entries = entries.clone();
            let doc = self.editor.doc_mut();
            doc.folds.set_collapsed(entries);
            let folds = compute_folds(doc);
            doc.folds.prune(&folds);
        }
    }

    /// Unfold ancestors of the caret line (explicit jumps: find,
    /// go-to-line, outline). Returns folds opened. Ordinary caret
    /// movement does NOT call this: vertical movement steps over
    /// folded lines, and folding a block under the caret parks the
    /// caret on the fold's start line (see `ensure_visible`).
    fn reveal_caret(&mut self) -> usize {
        let doc = self.editor.doc_mut();
        let folds = compute_folds(doc);
        let (line, _) = doc.line_col(doc.cursor);
        doc.folds.reveal(&folds, line)
    }

    fn stamp_file(&mut self, path: &PathBuf) {
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(mtime) = meta.modified() {
                self.file_stamps.insert(path.clone(), (mtime, meta.len()));
            }
        }
    }

    fn snapshot_session(&self) -> SessionState {
        SessionState {
            theme: self.theme_choice(),
            font_size: self.font_size,
            outline_open: self.outline_open,
            wrap: self.wrap,
            tabs: self
                .editor
                .tabs
                .iter()
                .map(|doc| TabState {
                    path: doc.path.clone(),
                    cursor: doc.cursor,
                    scroll_line: doc.scroll_line,
                    recovery: if doc.dirty && doc.text.len() <= MAX_RECOVERY_BYTES {
                        Some(doc.text.clone())
                    } else {
                        None
                    },
                    folds: doc.folds.collapsed_entries(),
                    selections: if doc.multi.is_multi() {
                        doc.multi
                            .selections()
                            .iter()
                            .map(|sel| (sel.anchor, sel.head))
                            .collect()
                    } else {
                        Vec::new()
                    },
                    primary_selection: doc.multi.primary_index(),
                })
                .collect(),
            active: self.editor.active,
            recent: self.recent.clone(),
            file_folds: {
                // Open tabs' current folds win over remembered ones.
                let mut merged: Vec<(PathBuf, Vec<(usize, u64)>)> = self
                    .editor
                    .tabs
                    .iter()
                    .filter_map(|doc| {
                        let entries = doc.folds.collapsed_entries();
                        match (&doc.path, entries.is_empty()) {
                            (Some(path), false) => Some((path.clone(), entries)),
                            _ => None,
                        }
                    })
                    .collect();
                for (path, entries) in &self.file_folds {
                    if !merged.iter().any(|(p, _)| p == path) {
                        merged.push((path.clone(), entries.clone()));
                    }
                }
                merged.truncate(MAX_FILE_FOLDS);
                merged
            },
            find: FindState {
                open: self.find_open,
                query: self.find_query.clone(),
                replace: self.replace_text.clone(),
                case_sensitive: self.case_sensitive,
                whole_word: self.whole_word,
                regex: self.regex_find,
                // Current match = the selection sitting exactly
                // on a match (find_next's anchor=start,
                // cursor=end convention); anything else is not
                // a current match worth restoring.
                current_match_start: {
                    let doc = self.editor.doc();
                    let selection = doc.selection();
                    self.matches()
                        .iter()
                        .find(|&&m| m == selection)
                        .map(|&(start, _)| start)
                },
            },
        }
    }

    /// Write the session file via `SessionState::save_to`:
    /// atomic create_new tmp + rename, owner-only (0600) on
    /// Unix, so a crash mid-write cannot corrupt the recovery
    /// copy and other local users cannot read unsaved buffers.
    fn save_session(&mut self) {
        let Some(path) = self.session_path.clone() else {
            return;
        };
        self.last_session_save = Instant::now();
        let _ = self.snapshot_session().save_to(&path);
    }

    /// Restore settings/recent, and (when `restore_tabs`) the tab
    /// set with caret/scroll and any recovered unsaved buffers.
    /// Returns a status line describing what happened.
    fn restore_session(&mut self, state: SessionState, restore_tabs: bool) -> String {
        let kind = match state.theme {
            ThemeChoice::Light => ThemeKind::Light,
            ThemeChoice::Dark => ThemeKind::Dark,
            ThemeChoice::Glass => ThemeKind::Glass,
        };
        self.theme = self.a11y.theme(kind);
        self.dark = kind != ThemeKind::Light;
        self.font_size = state.font_size;
        self.outline_open = state.outline_open;
        self.wrap = state.wrap;
        self.recent = state.recent.clone();
        self.file_folds = state.file_folds.clone();
        // Find-bar settings restore always, like theme/font;
        // focus stays in the editor so relaunch does not steal
        // typing into the find field.
        self.find_open = state.find.open;
        self.find_query = state.find.query.clone();
        self.replace_text = state.find.replace.clone();
        self.case_sensitive = state.find.case_sensitive;
        self.whole_word = state.find.whole_word;
        self.regex_find = state.find.regex;
        self.focus = Focus::Editor;
        if !restore_tabs || state.tabs.is_empty() {
            return "Ready".into();
        }
        let mut tabs: Vec<Document> = Vec::new();
        let mut recovered = 0usize;
        let mut missing = 0usize;
        for (i, tab) in state.tabs.iter().enumerate() {
            let mut doc = match (&tab.path, &tab.recovery) {
                (Some(path), recovery) => match crabby_text_editor::read_file_capped(path) {
                    Ok(bytes) => match Document::from_bytes(path.clone(), &bytes) {
                        Ok(mut doc) => {
                            if let Some(text) = recovery {
                                if *text != doc.text {
                                    doc.text = text.clone();
                                    doc.dirty = true;
                                    recovered += 1;
                                }
                            }
                            doc
                        }
                        Err(_) => {
                            missing += 1;
                            continue;
                        }
                    },
                    Err(_) => {
                        // File gone: keep the recovered buffer as
                        // an untitled tab rather than losing it.
                        match recovery {
                            Some(text) => {
                                let mut doc = Document::untitled(i + 1);
                                doc.text = text.clone();
                                doc.dirty = true;
                                recovered += 1;
                                missing += 1;
                                doc
                            }
                            None => {
                                missing += 1;
                                continue;
                            }
                        }
                    }
                },
                (None, Some(text)) => {
                    let mut doc = Document::untitled(i + 1);
                    doc.text = text.clone();
                    doc.dirty = true;
                    recovered += 1;
                    doc
                }
                (None, None) => continue,
            };
            doc.cursor = tab.cursor.min(doc.text.len());
            while doc.cursor > 0 && !doc.text.is_char_boundary(doc.cursor) {
                doc.cursor -= 1;
            }
            doc.anchor = doc.cursor;
            if tab.selections.len() > 1 {
                // Multi-cursor set restores clamped to the
                // restored text (the file may have changed).
                let selections = tab.selections.clone();
                let primary = tab.primary_selection;
                let mut multi = std::mem::replace(
                    &mut doc.multi,
                    crabby_text_editor::MultiCursor::single(0, 0),
                );
                multi.restore(&mut doc, &selections, primary);
                doc.multi = multi;
            } else {
                doc.reseed_multi();
            }
            doc.scroll_line = tab.scroll_line.min(doc.line_count().saturating_sub(1));
            doc.folds.set_collapsed(tab.folds.iter().copied());
            let folds = compute_folds(&doc);
            doc.folds.prune(&folds);
            tabs.push(doc);
        }
        if tabs.is_empty() {
            return "Ready".into();
        }
        self.editor.tabs = tabs;
        self.editor.active = state.active.min(self.editor.tabs.len() - 1);
        // Re-select the saved current match only if its offset
        // is still exactly a match start in the restored active
        // tab; never jump/scroll to another match on restore.
        let matches =
            self.editor
                .doc()
                .find_all(&self.find_query, self.case_sensitive, self.whole_word);
        if let Some((start, end)) = validated_match_start(&matches, state.find.current_match_start)
        {
            let doc = self.editor.doc_mut();
            doc.anchor = start;
            doc.cursor = end;
        }
        let paths: Vec<PathBuf> = self
            .editor
            .tabs
            .iter()
            .filter_map(|d| d.path.clone())
            .collect();
        for path in paths {
            self.stamp_file(&path);
        }
        let mut status = format!(
            "Session restored \u{b7} {} tab{}",
            self.editor.tabs.len(),
            if self.editor.tabs.len() == 1 { "" } else { "s" }
        );
        if recovered > 0 {
            status.push_str(&format!(
                " \u{b7} {recovered} unsaved buffer{} recovered (not yet saved to disk)",
                if recovered == 1 { "" } else { "s" }
            ));
        }
        if missing > 0 {
            status.push_str(&format!(" \u{b7} {missing} file(s) no longer on disk"));
        }
        status
    }

    /// Files changed on disk by another program: reload clean
    /// tabs in place; warn once per change on dirty tabs and keep
    /// the user's edits (Save overwrites, as in VS Code/Notepad++).
    /// A clean tab whose on-disk change cannot be reloaded
    /// (binary, oversized, unreadable): record the stamp so
    /// the file is not re-read on every poll, and warn once
    /// per distinct change. The in-memory copy is kept.
    fn note_external_reload_failed(&mut self, path: &PathBuf, stamp: (SystemTime, u64)) {
        self.file_stamps.insert(path.clone(), stamp);
        if self.external_warned.get(path) != Some(&stamp) {
            self.external_warned.insert(path.clone(), stamp);
            self.status = format!(
                "{} changed on disk but could not be reloaded \u{2014} keeping the open copy",
                path.display()
            );
        }
    }

    fn check_external_changes(&mut self) -> bool {
        self.last_external_check = Instant::now();
        let mut changed_ui = false;
        for idx in 0..self.editor.tabs.len() {
            let Some(path) = self.editor.tabs[idx].path.clone() else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            let stamp = (mtime, meta.len());
            match self.file_stamps.get(&path) {
                None => {
                    self.file_stamps.insert(path, stamp);
                }
                Some(&known) if known == stamp => {}
                Some(_) => {
                    if self.editor.tabs[idx].dirty {
                        if self.external_warned.get(&path) != Some(&stamp) {
                            self.external_warned.insert(path.clone(), stamp);
                            self.status = format!(
                                "{} changed on disk \u{2014} your unsaved edits are kept; Save overwrites",
                                self.editor.tabs[idx].title()
                            );
                            changed_ui = true;
                        }
                    } else if let Ok(bytes) = crabby_text_editor::read_file_capped(&path) {
                        if let Ok(mut doc) = Document::from_bytes(path.clone(), &bytes) {
                            let old = &self.editor.tabs[idx];
                            doc.cursor = old.cursor.min(doc.text.len());
                            while doc.cursor > 0 && !doc.text.is_char_boundary(doc.cursor) {
                                doc.cursor -= 1;
                            }
                            doc.anchor = doc.cursor;
                            doc.scroll_line =
                                old.scroll_line.min(doc.line_count().saturating_sub(1));
                            doc.folds = old.folds.clone();
                            let folds = compute_folds(&doc);
                            doc.folds.prune(&folds);
                            let title = doc.title();
                            self.editor.tabs[idx] = doc;
                            self.file_stamps.insert(path.clone(), stamp);
                            self.status = format!("Reloaded {title} (changed on disk)");
                            changed_ui = true;
                        } else {
                            self.note_external_reload_failed(&path, stamp);
                            changed_ui = true;
                        }
                    } else {
                        self.note_external_reload_failed(&path, stamp);
                        changed_ui = true;
                    }
                }
            }
        }
        changed_ui
    }

    fn line_height(&self) -> f32 {
        (self.font_size * 1.45).round()
    }

    fn text_hash(&self) -> u64 {
        // FNV-1a over the active document; collisions only
        // cost a stale frame of highlights, and length is
        // mixed in to make that vanishingly unlikely.
        let text = &self.editor.doc().text;
        let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ text.len() as u64;
        for &b in text.as_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn matches(&self) -> Vec<(usize, usize)> {
        if !self.find_open || self.find_query.is_empty() {
            return Vec::new();
        }
        let key = (
            self.text_hash(),
            self.find_query.clone(),
            self.case_sensitive,
            self.whole_word,
            self.regex_find,
        );
        if let Some((h, q, cs, ww, rx, cached)) = &*self.matches_cache.borrow() {
            if (*h, q, *cs, *ww, *rx) == (key.0, &key.1, key.2, key.3, key.4) {
                return cached.clone();
            }
        }
        let found = if self.regex_find {
            // Invalid pattern: no highlights; do_find surfaces
            // the error in the status bar.
            self.editor
                .doc()
                .find_all_regex(&self.find_query, self.case_sensitive)
                .unwrap_or_default()
        } else {
            self.editor
                .doc()
                .find_all(&self.find_query, self.case_sensitive, self.whole_word)
        };
        *self.matches_cache.borrow_mut() = Some((key.0, key.1, key.2, key.3, key.4, found.clone()));
        found
    }

    fn highlight_cached(&self) -> Vec<Vec<crabby_text_editor::Span>> {
        let doc = self.editor.doc();
        let key = (self.text_hash(), doc.language());
        if let Some((h, lang, cached)) = &*self.highlight_cache.borrow() {
            if (*h, *lang) == key {
                return cached.clone();
            }
        }
        let spans = highlight(&doc.text, doc.language());
        *self.highlight_cache.borrow_mut() = Some((key.0, key.1, spans.clone()));
        spans
    }

    fn matching_bracket_cached(&self) -> Option<usize> {
        let doc = self.editor.doc();
        let key = (self.text_hash(), doc.cursor);
        if let Some((h, cursor, cached)) = *self.bracket_cache.borrow() {
            if (h, cursor) == key {
                return cached;
            }
        }
        let found = doc.matching_bracket();
        *self.bracket_cache.borrow_mut() = Some((key.0, key.1, found));
        found
    }

    fn outline_count_cached(&self) -> usize {
        let hash = self.text_hash();
        if let Some((h, count)) = *self.outline_cache.borrow() {
            if h == hash {
                return count;
            }
        }
        let count = self.editor.doc().outline().len();
        *self.outline_cache.borrow_mut() = Some((hash, count));
        count
    }

    fn do_find(&mut self, forward: bool) {
        if self.find_query.is_empty() {
            return;
        }
        let (q, cs, ww) = (
            self.find_query.clone(),
            self.case_sensitive,
            self.whole_word,
        );
        let found = if self.regex_find {
            match self.editor.doc_mut().find_next_regex(&q, cs, forward) {
                Ok(found) => found,
                Err(e) => {
                    self.status = format!("Regex: {e}");
                    return;
                }
            }
        } else {
            self.editor.doc_mut().find_next(&q, cs, ww, forward)
        };
        match found {
            Some((i, total)) => {
                // A match inside a folded block unfolds its
                // ancestors so the match is actually visible; say
                // how many matches remain hidden in other folds.
                let opened = self.reveal_caret();
                let doc = self.editor.doc();
                let folds = compute_folds(doc);
                let all = if self.regex_find {
                    doc.find_all_regex(&q, cs).unwrap_or_default()
                } else {
                    doc.find_all(&q, cs, ww)
                };
                let hidden = doc
                    .folds
                    .hidden_match_count(&folds, all.iter().map(|&(ms, _)| doc.line_col(ms).0));
                self.status = format!("Match {} of {total}", i + 1);
                if opened > 0 {
                    self.status.push_str(&format!(
                        " \u{b7} unfolded {opened} folded block{}",
                        if opened == 1 { "" } else { "s" }
                    ));
                }
                if hidden > 0 {
                    self.status
                        .push_str(&format!(" \u{b7} {hidden} in folded blocks"));
                }
            }
            None => self.status = format!("No matches for “{q}”"),
        }
    }

    fn save(&mut self) {
        let doc = self.editor.doc();
        match &doc.path {
            Some(path) => {
                let (path, (bytes, lossy), enc_label) =
                    (path.clone(), doc.to_bytes(), doc.encoding.label());
                match crabby_text_editor::save::write_atomic(&path, &bytes) {
                    Ok(()) => {
                        self.editor.doc_mut().mark_saved(path.clone());
                        let entries = self.editor.doc().folds.collapsed_entries();
                        self.remember_folds(path.clone(), entries);
                        self.stamp_file(&path);
                        self.note_recent(path.clone());
                        self.external_warned.remove(&path);
                        if let Some(client) = &mut self.lsp {
                            let uri = uri_for_path(&path);
                            let text = self.editor.doc().text.clone();
                            let _ = client.did_save(&uri, Some(&text));
                        }
                        self.status = if lossy > 0 {
                            format!(
                                "Saved {} ({lossy} characters not representable in {}, written as ?)",
                                path.display(),
                                enc_label
                            )
                        } else {
                            format!("Saved {}", path.display())
                        };
                    }
                    Err(e) => self.status = format!("Save failed: {e}"),
                }
            }
            None => {
                self.pending_overwrite = None;
                self.path_mode = Some(PathMode::SaveAs);
                self.path_text = String::new();
                self.focus = Focus::Path;
                self.status = "Save as — type a path, Enter to save".into();
            }
        }
    }

    /// Save every dirty tab that has a path (Ctrl+Alt+S /
    /// palette). Untitled dirty tabs are counted, not silently
    /// given invented filenames; failures are named.
    fn save_all(&mut self) {
        let mut saved = 0usize;
        let mut untitled = 0usize;
        let mut failed: Vec<String> = Vec::new();
        // Two dirty buffers on one path (reachable via save-as
        // onto another tab's file or session restore) must not
        // last-writer-wins clobber each other while both report
        // clean: refuse the whole conflicting set, leave them
        // dirty, and name the conflict.
        let mut seen: Vec<PathBuf> = Vec::new();
        let mut conflicts: Vec<PathBuf> = Vec::new();
        for tab in &self.editor.tabs {
            if !tab.dirty {
                continue;
            }
            if let Some(path) = &tab.path {
                let norm = normalize_path(path);
                if seen.contains(&norm) {
                    if !conflicts.contains(&norm) {
                        conflicts.push(norm);
                    }
                } else {
                    seen.push(norm);
                }
            }
        }
        for norm in &conflicts {
            failed.push(format!(
                "{} is open in multiple dirty tabs; not saved",
                norm.display()
            ));
        }
        for idx in 0..self.editor.tabs.len() {
            if !self.editor.tabs[idx].dirty {
                continue;
            }
            let Some(path) = self.editor.tabs[idx].path.clone() else {
                untitled += 1;
                continue;
            };
            if conflicts.contains(&normalize_path(&path)) {
                continue;
            }
            let (bytes, _lossy) = self.editor.tabs[idx].to_bytes();
            match crabby_text_editor::save::write_atomic(&path, &bytes) {
                Ok(()) => {
                    self.editor.tabs[idx].mark_saved(path.clone());
                    self.stamp_file(&path);
                    self.note_recent(path.clone());
                    self.external_warned.remove(&path);
                    saved += 1;
                }
                Err(e) => failed.push(format!("{}: {e}", path.display())),
            }
        }
        self.status = if !failed.is_empty() {
            format!("Save all: {saved} saved, failed: {}", failed.join("; "))
        } else if untitled > 0 {
            format!("Save all: {saved} saved, {untitled} untitled still unsaved")
        } else if saved == 0 {
            "Save all: nothing to save".into()
        } else {
            format!(
                "Save all: {saved} file{} saved",
                if saved == 1 { "" } else { "s" }
            )
        };
    }

    fn submit_path(&mut self) {
        let raw = self.path_text.trim().to_string();
        let mode = self.path_mode.take();
        self.focus = Focus::Editor;
        if raw.is_empty() {
            self.pending_overwrite = None;
            return;
        }
        let path = expand_home(&raw);
        match mode {
            Some(PathMode::Open) => {
                self.pending_overwrite = None;
                match self.editor.open_path(path.clone()) {
                    Ok(_) => {
                        self.stamp_file(&path);
                        self.note_recent(path);
                        let doc = self.editor.doc();
                        self.status = if doc.decode_had_errors {
                            format!(
                                "Opened {} as {} (some bytes were repaired)",
                                doc.title(),
                                doc.encoding.label()
                            )
                        } else {
                            format!("Opened {}", doc.title())
                        };
                        self.apply_remembered_folds();
                    }
                    Err(e) => self.status = e,
                }
            }
            Some(PathMode::SaveAs) => {
                // Never silently clobber an existing file that
                // is not this tab's own path (dangling symlinks
                // count as existing), nor a file open in another
                // tab (that would strand two buffers on one
                // path): first Enter arms the confirmation for
                // this tab + normalized target and keeps the
                // card open; second Enter overwrites atomically
                // only if both still match.
                let norm = normalize_path(&path);
                let own = self
                    .editor
                    .doc()
                    .path
                    .as_ref()
                    .is_some_and(|p| normalize_path(p) == norm);
                let other_open = self.editor.tabs.iter().enumerate().any(|(i, t)| {
                    i != self.editor.active
                        && t.path.as_ref().is_some_and(|p| normalize_path(p) == norm)
                });
                let exists = std::fs::symlink_metadata(&path).is_ok();
                let armed =
                    self.pending_overwrite.as_ref() == Some(&(self.editor.active, norm.clone()));
                if (other_open || (exists && !own)) && !armed {
                    self.pending_overwrite = Some((self.editor.active, norm));
                    self.path_mode = Some(PathMode::SaveAs);
                    self.focus = Focus::Path;
                    self.status = if other_open {
                        format!(
                            "{} is open in another tab \u{2014} Enter again to overwrite it, Esc to cancel",
                            path.display()
                        )
                    } else {
                        format!(
                            "{} already exists \u{2014} Enter again to overwrite, Esc to cancel",
                            path.display()
                        )
                    };
                    return;
                }
                self.pending_overwrite = None;
                let (bytes, lossy) = self.editor.doc().to_bytes();
                let enc_label = self.editor.doc().encoding.label();
                match crabby_text_editor::save::write_atomic(&path, &bytes) {
                    Ok(()) => {
                        self.editor.doc_mut().mark_saved(path.clone());
                        self.stamp_file(&path);
                        self.note_recent(path.clone());
                        self.external_warned.remove(&path);
                        self.status = if lossy > 0 {
                            format!(
                                "Saved {} ({lossy} characters not representable in {}, written as ?)",
                                path.display(),
                                enc_label
                            )
                        } else {
                            format!("Saved {}", path.display())
                        };
                    }
                    Err(e) => self.status = format!("Save failed: {e}"),
                }
            }
            None => {}
        }
    }

    fn submit_goto(&mut self) {
        let raw = self.goto_text.clone();
        match crabby_text_editor::Document::parse_goto(&raw) {
            Some((line, col)) => {
                let (l, c) = self.editor.doc_mut().goto_line_col(line, col);
                self.reveal_caret();
                self.status = format!("Line {}, column {}", l + 1, c + 1);
                self.goto_open = false;
                self.focus = Focus::Editor;
            }
            None => {
                self.status = format!(
                    "Go to line: \u{201c}{raw}\u{201d} is not a line number (try 42 or 42:7)"
                );
            }
        }
    }

    fn request_close(&mut self, idx: usize) -> bool {
        if self.editor.tabs[idx].dirty && self.pending_close != Some(idx) {
            self.pending_close = Some(idx);
            self.status = format!(
                "“{}” has unsaved changes — close again to discard",
                self.editor.tabs[idx].title()
            );
            return false;
        }
        self.pending_close = None;
        if let Some(path) = self.editor.tabs[idx].path.clone() {
            let entries = self.editor.tabs[idx].folds.collapsed_entries();
            self.remember_folds(path.clone(), entries);
            if let Some(client) = &mut self.lsp {
                let _ = client.did_close(&uri_for_path(&path));
            }
        }
        self.editor.close_tab(idx);
        self.status = "Tab closed".into();
        true
    }

    /// Activate a control by its semantic id — the one path
    /// keyboard (F6 mode), pointer and AT commands share.
    fn activate(&mut self, id: &str) {
        if let Some(n) = id.strip_prefix("tab:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < self.editor.tabs.len() {
                    self.editor.active = i;
                    self.focus = Focus::Editor;
                    self.pending_close = None;
                    self.pending_overwrite = None;
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("close:") {
            if let Ok(i) = n.parse::<usize>() {
                self.request_close(i);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("outline:") {
            if let Ok(i) = n.parse::<usize>() {
                let items = self.editor.doc().outline();
                if let Some(item) = items.get(i) {
                    let (line, name) = (item.line, item.name.clone());
                    let doc = self.editor.doc_mut();
                    let indent = doc
                        .line_text(line)
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .count();
                    let off = doc.offset_of(line, indent);
                    doc.move_to(off, false);
                    self.reveal_caret();
                    self.editor.doc_mut().scroll_line = line.saturating_sub(3);
                    self.focus = Focus::Editor;
                    self.status = format!("{name} — line {}", line + 1);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("palette:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(&(command, _, _)) = COMMANDS.get(i) {
                    self.run_command(command);
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("refs:") {
            if let Ok(i) = n.parse::<usize>() {
                self.lsp_refs_jump(i);
            }
            return;
        }
        match id {
            "new-tab" => self.run_action(Action::New),
            "act:new" => self.run_action(Action::New),
            "act:open" => self.run_action(Action::Open),
            "act:save" => self.run_action(Action::Save),
            "act:find" => self.run_action(Action::Find),
            "act:replace" => self.run_action(Action::Replace),
            "act:comment" => self.run_action(Action::Comment),
            "act:duplicate" => self.run_action(Action::Duplicate),
            "act:goto" => self.run_action(Action::Goto),
            "act:outline" => self.run_action(Action::Outline),
            "act:wrap" => self.run_action(Action::Wrap),
            "act:font-down" => self.run_action(Action::FontDown),
            "act:font-up" => self.run_action(Action::FontUp),
            "act:theme" => self.run_action(Action::Theme),
            "act:find-prev" => self.run_action(Action::FindPrev),
            "act:find-next" => self.run_action(Action::FindNext),
            "act:replace-one" => self.run_action(Action::ReplaceOne),
            "act:replace-all" => self.run_action(Action::ReplaceAll),
            "act:toggle-case" => self.run_action(Action::ToggleCase),
            "act:toggle-word" => self.run_action(Action::ToggleWord),
            "act:toggle-regex" => self.run_action(Action::ToggleRegex),
            "act:close-find" => self.run_action(Action::CloseFind),
            "editor-surface" | "minimap" => {
                self.focus = Focus::Editor;
                self.chrome_focus = false;
            }
            "find-field" => self.focus = Focus::Find,
            "replace-field" => self.focus = Focus::Replace,
            "path-field" => self.focus = Focus::Path,
            "goto-field" => self.focus = Focus::Goto,
            "rename-field" => self.focus = Focus::Rename,
            _ => {}
        }
    }

    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            // Tab strip + outline follow focus (platform pattern).
            if id.starts_with("tab:") || id.starts_with("outline:") {
                self.activate(&id);
            }
        }
    }

    /// F6 chrome-focus key routing. Returns true when consumed.
    /// Plain Tab/arrows keep editing when chrome mode is off.
    fn chrome_key(&mut self, key: Key, m: Modifiers) -> bool {
        if key == Key::F(6) {
            self.chrome_focus = !self.chrome_focus;
            self.status = if self.chrome_focus {
                "Chrome focus — Tab/arrows move, Enter activates, F6/Esc back to editor".into()
            } else {
                "Editor focus".into()
            };
            if self.chrome_focus && self.a11y.focused_id().is_none() {
                let outcome = self.a11y.handle_key(A11yKey::Tab);
                self.after_focus_move(outcome);
            }
            return true;
        }
        if !self.chrome_focus {
            return false;
        }
        // Typing into a focused text field stays field editing.
        let field_focused = matches!(
            self.a11y.focused_id(),
            Some("find-field" | "replace-field" | "path-field" | "goto-field" | "rename-field")
        );
        if field_focused && matches!(key, Key::Backspace) {
            return false;
        }
        let akey = match key {
            Key::Tab if m.shift => Some(A11yKey::ShiftTab),
            Key::Tab => Some(A11yKey::Tab),
            Key::Left => Some(A11yKey::Left),
            Key::Right => Some(A11yKey::Right),
            Key::Up => Some(A11yKey::Up),
            Key::Down => Some(A11yKey::Down),
            Key::Home => Some(A11yKey::Home),
            Key::End => Some(A11yKey::End),
            Key::PageUp => Some(A11yKey::PageUp),
            Key::PageDown => Some(A11yKey::PageDown),
            Key::Enter => Some(A11yKey::Enter),
            Key::Space => Some(A11yKey::Space),
            Key::Char(c) if m.alt => Some(A11yKey::AccessKey(c)),
            Key::Escape => {
                self.chrome_focus = false;
                self.focus = Focus::Editor;
                self.status = "Editor focus".into();
                return true;
            }
            // Suppress document editing while traversing chrome
            // (field text arrives via Event::Text, gated there).
            Key::Char(_) | Key::Backspace | Key::Delete => return true,
            _ => None,
        };
        match akey {
            Some(k) => {
                let outcome = self.a11y.handle_key(k);
                if let A11yKeyOutcome::Activate(id) = outcome {
                    self.activate(&id);
                } else {
                    self.after_focus_move(outcome);
                }
                true
            }
            None => false,
        }
    }

    /// Drain AT commands (AT-SPI Action/Focus/EditableText/
    /// Selection, issue #9) through the same activation paths.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id)
                        && (action_id.starts_with("tab:") || action_id.starts_with("outline:"))
                    {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "find-field" => {
                        self.find_open = true;
                        self.find_query = text;
                        self.focus = Focus::Find;
                        self.do_find(true);
                    }
                    "replace-field" => {
                        self.find_open = true;
                        self.replace_text = text;
                        self.focus = Focus::Replace;
                    }
                    "path-field" => {
                        self.path_text = text;
                        self.pending_overwrite = None;
                        self.focus = Focus::Path;
                    }
                    "goto-field" => {
                        self.goto_open = true;
                        self.goto_text = text;
                        self.focus = Focus::Goto;
                    }
                    "rename-field" => {
                        if self.rename.is_some() {
                            self.rename_text = text;
                            self.focus = Focus::Rename;
                        }
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Text Editor", Rect::new(0.0, 0.0, 1280.0, 800.0));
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
                        self.activate(&id);
                    }
                }
                // No range/caret/multi-selection AT surface yet:
                // honestly unhandled, not faked.
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    fn open_palette(&mut self) {
        self.palette_query = String::new();
        self.palette_selected = 0;
        self.focus = Focus::Palette;
        self.status = "Command palette — type to filter, Enter to run, Esc to cancel".into();
    }

    fn run_command(&mut self, command: Command) {
        use crabby_text_editor::CaseTransform;
        self.focus = Focus::Editor;
        match command {
            Command::SaveAll => self.save_all(),
            Command::ToggleWrap => self.run_action(Action::Wrap),
            Command::ToggleRegex => {
                self.find_open = true;
                self.run_action(Action::ToggleRegex);
                self.focus = Focus::Find;
            }
            Command::SortAsc => {
                self.status = if self.editor.doc_mut().sort_lines(false) {
                    "Sorted lines ascending".into()
                } else {
                    "Nothing to sort".into()
                };
            }
            Command::SortDesc => {
                self.status = if self.editor.doc_mut().sort_lines(true) {
                    "Sorted lines descending".into()
                } else {
                    "Nothing to sort".into()
                };
            }
            Command::JoinLines => {
                self.status = if self.editor.doc_mut().join_lines() {
                    "Joined lines".into()
                } else {
                    "Nothing to join".into()
                };
            }
            Command::MoveLinesUp => {
                if !self.editor.doc_mut().move_lines(false) {
                    self.status = "Already at the top".into();
                }
            }
            Command::MoveLinesDown => {
                if !self.editor.doc_mut().move_lines(true) {
                    self.status = "Already at the bottom".into();
                }
            }
            Command::UpperCase => {
                self.editor.doc_mut().transform_case(CaseTransform::Upper);
            }
            Command::LowerCase => {
                self.editor.doc_mut().transform_case(CaseTransform::Lower);
            }
            Command::TitleCase => {
                self.editor.doc_mut().transform_case(CaseTransform::Title);
            }
            Command::TrimTrailing => {
                let n = self.editor.doc_mut().trim_trailing_whitespace();
                self.status = format!(
                    "Trimmed trailing whitespace on {n} line{}",
                    if n == 1 { "" } else { "s" }
                );
            }
            Command::FinalNewline => {
                self.status = if self.editor.doc_mut().ensure_final_newline() {
                    "Added final newline".into()
                } else {
                    "Already ends with a newline".into()
                };
            }
            Command::BracketMatch => {
                self.status = if self.editor.doc_mut().jump_to_matching_bracket() {
                    self.reveal_caret();
                    "Matching bracket".into()
                } else {
                    "No matching bracket at the caret".into()
                };
            }
            Command::IndentInfo => {
                let doc = self.editor.doc();
                self.status = format!(
                    "Indentation: {} · {} · {} lines · {} words",
                    doc.detect_indent().label(),
                    doc.encoding.label(),
                    doc.line_count(),
                    doc.word_count()
                );
            }
            Command::FoldAll => {
                let folds = compute_folds(self.editor.doc());
                let n = folds.len();
                self.editor.doc_mut().folds.fold_all(&folds);
                self.status = format!("Folded all {n} blocks");
            }
            Command::UnfoldAll => {
                self.editor.doc_mut().folds.unfold_all();
                self.status = "Unfolded all".into();
            }
            Command::DeleteLine => self.editor.doc_mut().delete_line(),
            Command::ReverseLines => {
                self.status = if self.editor.doc_mut().reverse_lines() {
                    "Reversed lines".into()
                } else {
                    "Nothing to reverse".into()
                };
            }
            Command::RemoveDuplicates => {
                let n = self.editor.doc_mut().remove_duplicate_lines();
                self.status = if n == 0 {
                    "No duplicate lines".into()
                } else {
                    format!(
                        "Removed {n} duplicate line{}",
                        if n == 1 { "" } else { "s" }
                    )
                };
            }
            Command::IndentToSpaces | Command::IndentToTabs => {
                let to_tabs = command == Command::IndentToTabs;
                let width = match self.editor.doc().detect_indent() {
                    crabby_text_editor::IndentStyle::Spaces(n) => n,
                    _ => 4,
                };
                let n = self.editor.doc_mut().convert_indentation(to_tabs, width);
                self.status = if n == 0 {
                    "Indentation already in that form".into()
                } else {
                    format!(
                        "Converted indentation on {n} line{}",
                        if n == 1 { "" } else { "s" }
                    )
                };
            }
            Command::IncrementNumber | Command::DecrementNumber => {
                let delta = if command == Command::IncrementNumber {
                    1
                } else {
                    -1
                };
                let n = self.editor.doc_mut().adjust_number(delta);
                self.status = if n == 0 {
                    "No number at the caret or in the selection".into()
                } else {
                    format!(
                        "{} {n} number{}",
                        if delta > 0 {
                            "Incremented"
                        } else {
                            "Decremented"
                        },
                        if n == 1 { "" } else { "s" }
                    )
                };
            }
            Command::SelectLine => {
                self.editor.doc_mut().select_line();
            }
            Command::ExpandSelection => {
                if !self.editor.doc_mut().expand_selection() {
                    self.status = "Selection cannot expand further".into();
                }
            }
            Command::ShrinkSelection => {
                if !self.editor.doc_mut().shrink_selection() {
                    self.status = "Nothing to shrink (expand with Shift+Alt+Right first)".into();
                }
            }
            Command::TransposeChars => {
                if !self.editor.doc_mut().transpose_chars() {
                    self.status = "Nothing to transpose here".into();
                }
            }
            Command::DuplicateLine => self.run_action(Action::Duplicate),
            Command::ToggleComment => self.run_action(Action::Comment),
            Command::Outline => self.run_action(Action::Outline),
            Command::Theme => self.run_action(Action::Theme),
            Command::Find => self.run_action(Action::Find),
            Command::Replace => self.run_action(Action::Replace),
            Command::GotoLine => self.run_action(Action::Goto),
        }
        // Line commands reseed multi-cursor state from the
        // primary selection so extra cursors never point at
        // pre-edit offsets.
        self.editor.doc_mut().reseed_multi();
    }

    fn run_action(&mut self, action: Action) {
        match action {
            Action::New => {
                self.editor.new_tab();
                self.focus = Focus::Editor;
                self.status = "New tab".into();
            }
            Action::Open => {
                self.pending_overwrite = None;
                self.path_mode = Some(PathMode::Open);
                self.path_text = String::new();
                self.focus = Focus::Path;
                self.status = "Open — type a path, Enter to open".into();
            }
            Action::Save => self.save(),
            Action::Find | Action::Replace => {
                self.find_open = true;
                let sel = self.editor.doc().selected_text().to_string();
                if !sel.is_empty() && !sel.contains('\n') {
                    self.find_query = sel;
                }
                self.focus = if action == Action::Find {
                    Focus::Find
                } else {
                    Focus::Replace
                };
                self.do_find(true);
            }
            Action::Comment => {
                if self.editor.doc_mut().toggle_comment() {
                    self.status = "Toggled comment".into();
                } else {
                    self.status = "No line comment toggled".into();
                }
            }
            Action::Duplicate => self.editor.doc_mut().duplicate_line(),
            Action::Theme => {
                let next = match self.theme.kind {
                    ThemeKind::Light => ThemeKind::Dark,
                    ThemeKind::Dark => ThemeKind::Glass,
                    ThemeKind::Glass => ThemeKind::Light,
                };
                self.theme = self.a11y.theme(next);
                self.dark = next != ThemeKind::Light;
                self.status = match next {
                    ThemeKind::Light => "Light theme",
                    ThemeKind::Dark => "Dark theme",
                    ThemeKind::Glass => "Glass theme",
                }
                .into();
            }
            Action::Outline => {
                self.outline_open = !self.outline_open;
                self.status = if self.outline_open {
                    format!(
                        "Outline: {} symbols (lexical)",
                        self.editor.doc().outline().len()
                    )
                } else {
                    "Outline hidden".into()
                };
            }
            Action::Wrap => {
                self.wrap = !self.wrap;
                if self.wrap {
                    self.editor.doc_mut().scroll_col = 0;
                }
                self.status = if self.wrap {
                    "Word wrap on".into()
                } else {
                    "Word wrap off".into()
                };
            }
            Action::FontDown => self.font_size = (self.font_size - 1.0).max(10.0),
            Action::FontUp => self.font_size = (self.font_size + 1.0).min(28.0),
            Action::FindPrev => self.do_find(false),
            Action::FindNext => self.do_find(true),
            Action::ReplaceOne => {
                let (q, r, cs, ww) = (
                    self.find_query.clone(),
                    self.replace_text.clone(),
                    self.case_sensitive,
                    self.whole_word,
                );
                // Never replace a selection the user cannot see:
                // unfold to it first, and unfold to the next match
                // replace_current advances to.
                self.reveal_caret();
                let replaced = if self.regex_find {
                    match self.editor.doc_mut().replace_current_regex(&q, &r, cs) {
                        Ok(done) => done,
                        Err(e) => {
                            self.status = format!("Regex: {e}");
                            return;
                        }
                    }
                } else {
                    self.editor.doc_mut().replace_current(&q, &r, cs, ww)
                };
                if replaced {
                    self.reveal_caret();
                    self.status = "Replaced".into();
                } else {
                    self.status = "Nothing to replace".into();
                }
            }
            Action::ReplaceAll => {
                let (q, r, cs, ww) = (
                    self.find_query.clone(),
                    self.replace_text.clone(),
                    self.case_sensitive,
                    self.whole_word,
                );
                // Replace-all acts on the whole document including
                // folded text (like VS Code), but the count in
                // folded blocks is reported, never silent. Folds
                // stay collapsed and re-anchor after the edit.
                let hidden = {
                    let doc = self.editor.doc();
                    let folds = compute_folds(doc);
                    let all = if self.regex_find {
                        doc.find_all_regex(&q, cs).unwrap_or_default()
                    } else {
                        doc.find_all(&q, cs, ww)
                    };
                    doc.folds
                        .hidden_match_count(&folds, all.iter().map(|&(ms, _)| doc.line_col(ms).0))
                };
                let n = if self.regex_find {
                    match self.editor.doc_mut().replace_all_regex(&q, &r, cs) {
                        Ok(n) => n,
                        Err(e) => {
                            self.status = format!("Regex: {e}");
                            return;
                        }
                    }
                } else {
                    self.editor.doc_mut().replace_all(&q, &r, cs, ww)
                };
                {
                    let doc = self.editor.doc_mut();
                    let folds = compute_folds(doc);
                    doc.folds.prune(&folds);
                }
                self.status = format!("Replaced {n} occurrence{}", if n == 1 { "" } else { "s" });
                if hidden > 0 {
                    self.status
                        .push_str(&format!(" \u{b7} {hidden} in folded blocks"));
                }
            }
            Action::ToggleCase => {
                self.case_sensitive = !self.case_sensitive;
                self.do_find(true);
            }
            Action::ToggleWord => {
                self.whole_word = !self.whole_word;
                self.do_find(true);
            }
            Action::ToggleRegex => {
                self.regex_find = !self.regex_find;
                self.status = if self.regex_find {
                    "Regex find on (whole-word toggle ignored; $1 in replace)".into()
                } else {
                    "Regex find off".into()
                };
                self.do_find(true);
            }
            Action::CloseFind => {
                self.find_open = false;
                self.focus = Focus::Editor;
            }
            Action::Goto => {
                self.goto_open = true;
                let (line, _) = self.editor.doc().line_col(self.editor.doc().cursor);
                self.goto_text = format!("{}", line + 1);
                self.focus = Focus::Goto;
                self.status = format!(
                    "Go to line (1\u{2013}{}) \u{2014} type a line, or line:column, Enter to jump",
                    self.editor.doc().line_count()
                );
            }
        }
    }
}

// ---------------------------------------------------------------- LSP
impl App {
    fn lsp_active_uri(&self) -> Option<String> {
        self.editor.doc().path.as_ref().map(|p| uri_for_path(p))
    }

    /// Start the opt-in server from CRABBY_EDIT_LSP_CMD. Failure is
    /// reported in the status bar; the editor keeps working.
    fn lsp_start(&mut self) {
        let Ok(cmd) = std::env::var("CRABBY_EDIT_LSP_CMD") else {
            return;
        };
        let mut parts = cmd.split_whitespace().map(str::to_string);
        let Some(program) = parts.next() else {
            return;
        };
        let args: Vec<String> = parts.collect();
        match LspClient::spawn(&program, &args) {
            Ok(mut client) => {
                let root = std::env::current_dir().ok().map(|d| uri_for_path(&d));
                match client.initialize(root.as_deref(), Duration::from_secs(10)) {
                    Ok(()) => {
                        let name = client
                            .server_name
                            .clone()
                            .unwrap_or_else(|| program.clone());
                        self.status = format!(
                            "LSP: {name} connected \u{b7} Ctrl+Space completion \u{b7} Ctrl+. code actions \u{b7} F12 definition \u{b7} Shift+F12 references \u{b7} F2 rename \u{b7} Shift+Alt+F format"
                        );
                        self.lsp_label = Some(name);
                        self.lsp = Some(client);
                        self.lsp_sync_active();
                    }
                    Err(e) => {
                        self.status = format!("LSP: {program} failed to initialize: {e}");
                        client.shutdown(Duration::from_millis(500));
                    }
                }
            }
            Err(e) => {
                self.status = format!("LSP: cannot start {program}: {e}");
            }
        }
    }

    /// didOpen/didChange for the active document (the client
    /// dedupes unchanged text) and refresh the diagnostics cache.
    fn lsp_sync_active(&mut self) {
        let Some(uri) = self.lsp_active_uri() else {
            if self.lsp.is_some() {
                self.lsp_diags.clear();
            }
            return;
        };
        let (language, text) = {
            let doc = self.editor.doc();
            (doc.language(), doc.text.clone())
        };
        if let Some(client) = &mut self.lsp {
            let _ = client.did_open(&uri, language, &text);
            self.lsp_diags = client.diagnostics_for(&uri).to_vec();
        }
        // Semantic tokens refresh debounced from the main
        // loop, never synchronously per keystroke here.
        if self.lsp_semantic_key.as_ref() != Some(&(uri, self.text_hash())) {
            self.lsp_semantic_pending_since = Some(Instant::now());
        }
    }

    /// didOpen/didChange for every file-backed tab, not just the
    /// active one. Rename is workspace-wide: without this the
    /// server computes edits for other tabs from whatever text
    /// it last saw (possibly the on-disk text, missing unsaved
    /// edits), and the returned ranges land in the wrong place.
    /// The client dedupes unchanged text, so this is cheap.
    fn lsp_sync_all_tabs(&mut self) {
        let docs: Vec<(String, Language, String)> = self
            .editor
            .tabs
            .iter()
            .filter_map(|doc| {
                doc.path
                    .as_ref()
                    .map(|path| (uri_for_path(path), doc.language(), doc.text.clone()))
            })
            .collect();
        if let Some(client) = &mut self.lsp {
            for (uri, language, text) in &docs {
                let _ = client.did_open(uri, *language, text);
            }
        }
    }

    /// Drain server notifications; true when the UI should redraw.
    fn lsp_poll(&mut self) -> bool {
        let Some(client) = &mut self.lsp else {
            return false;
        };
        let events = client.poll();
        if events.is_empty() {
            return false;
        }
        for event in events {
            match event {
                LspEvent::Diagnostics { .. } => {}
                LspEvent::Message { text, .. } => {
                    self.status = format!("LSP: {text}");
                }
                LspEvent::Died { reason } => {
                    self.status = format!("LSP disconnected: {reason}");
                    self.lsp_label = None;
                }
            }
        }
        self.lsp_sync_active();
        true
    }

    fn lsp_position(&self) -> Option<(String, LspPosition)> {
        let uri = self.lsp_active_uri()?;
        let doc = self.editor.doc();
        Some((uri, offset_to_position(&doc.text, doc.cursor)))
    }

    fn lsp_no_server(&mut self) {
        self.status =
            "LSP off \u{2014} set CRABBY_EDIT_LSP_CMD to a server command (e.g. rust-analyzer)"
                .into();
    }

    fn lsp_hover_at_caret(&mut self) {
        let Some((uri, pos)) = self.lsp_position() else {
            self.status = "LSP hover needs a file-backed tab".into();
            return;
        };
        let Some(client) = &mut self.lsp else {
            self.lsp_no_server();
            return;
        };
        match client.hover(&uri, pos, Duration::from_secs(3)) {
            Ok(Some(hover)) => {
                self.lsp_hover = Some(hover.text);
                self.status = "Hover (Esc to dismiss)".into();
            }
            Ok(None) => self.status = "No hover information here".into(),
            Err(e) => self.status = format!("LSP hover failed: {e}"),
        }
    }

    fn lsp_complete_at_caret(&mut self) {
        let Some((uri, pos)) = self.lsp_position() else {
            self.status = "LSP completion needs a file-backed tab".into();
            return;
        };
        let Some(client) = &mut self.lsp else {
            self.lsp_no_server();
            return;
        };
        match client.completion(&uri, pos, Duration::from_secs(3)) {
            Ok((items, incomplete)) if !items.is_empty() => {
                self.status = format!(
                    "{} completions{} \u{b7} Enter inserts \u{b7} Esc cancels",
                    items.len(),
                    if incomplete { " (incomplete list)" } else { "" }
                );
                self.lsp_completion = Some((items, 0));
            }
            Ok(_) => self.status = "No completions here".into(),
            Err(e) => self.status = format!("LSP completion failed: {e}"),
        }
    }

    /// Insert the selected completion, replacing the word prefix
    /// immediately before the caret.
    fn lsp_accept_completion(&mut self) {
        let Some((items, selected)) = self.lsp_completion.take() else {
            return;
        };
        let Some(item) = items.get(selected) else {
            return;
        };
        let insert = item.insert_text.clone();
        let doc = self.editor.doc_mut();
        let mut start = doc.cursor;
        while start > 0 {
            let prev = doc.text[..start].chars().next_back().unwrap();
            if prev.is_alphanumeric() || prev == '_' {
                start -= prev.len_utf8();
            } else {
                break;
            }
        }
        doc.anchor = start;
        doc.insert(&insert);
        doc.reseed_multi();
        self.status = format!("Inserted {}", item.label);
    }

    fn lsp_definition_at_caret(&mut self) {
        let Some((uri, pos)) = self.lsp_position() else {
            self.status = "LSP definition needs a file-backed tab".into();
            return;
        };
        let Some(client) = &mut self.lsp else {
            self.lsp_no_server();
            return;
        };
        let locations = match client.definition(&uri, pos, Duration::from_secs(3)) {
            Ok(locations) => locations,
            Err(e) => {
                self.status = format!("LSP definition failed: {e}");
                return;
            }
        };
        let Some(first) = locations.first().cloned() else {
            self.status = "No definition found".into();
            return;
        };
        match self.lsp_jump_to(&first, false) {
            Ok(()) => {
                self.status = format!(
                    "Definition: {} line {}{}",
                    self.editor.doc().title(),
                    first.range.start.line + 1,
                    if locations.len() > 1 {
                        format!(" (1 of {})", locations.len())
                    } else {
                        String::new()
                    }
                );
            }
            Err(e) => self.status = e,
        }
    }

    /// Open (or switch to) the file a server location points at
    /// and put the caret there, selecting the location's range
    /// when `select_range`. Shared by definition and references.
    fn lsp_jump_to(&mut self, location: &LspLocation, select_range: bool) -> Result<(), String> {
        let Some(path) = path_for_uri(&location.uri) else {
            return Err(format!("Location is not a local file: {}", location.uri));
        };
        if self.lsp_active_uri().as_deref() != Some(location.uri.as_str()) {
            self.editor.open_path(path.clone())?;
            self.stamp_file(&path);
            self.note_recent(path);
            self.apply_remembered_folds();
        }
        let (start, end) = {
            let doc = self.editor.doc();
            (
                position_to_offset(&doc.text, location.range.start),
                position_to_offset(&doc.text, location.range.end),
            )
        };
        let doc = self.editor.doc_mut();
        if select_range && end > start {
            doc.move_to(end, false);
            doc.anchor = start;
        } else {
            doc.move_to(start, false);
        }
        doc.reseed_multi();
        self.focus = Focus::Editor;
        self.reveal_caret();
        self.lsp_sync_active();
        Ok(())
    }

    /// Word at the caret (or the single-line selection), for
    /// labelling the references panel.
    fn symbol_at_caret(&self) -> String {
        let doc = self.editor.doc();
        let selected = doc.selected_text();
        if !selected.is_empty() && !selected.contains('\n') && selected.len() <= 64 {
            return selected.to_string();
        }
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut start = doc.cursor.min(doc.text.len());
        while start > 0 {
            let prev = doc.text[..start].chars().next_back().unwrap();
            if !is_word(prev) {
                break;
            }
            start -= prev.len_utf8();
        }
        let mut end = doc.cursor.min(doc.text.len());
        while end < doc.text.len() {
            let next = doc.text[end..].chars().next().unwrap();
            if !is_word(next) {
                break;
            }
            end += next.len_utf8();
        }
        if start == end {
            "symbol".into()
        } else {
            doc.text[start..end].to_string()
        }
    }

    /// Source-line preview for a reference row: the open tab's
    /// live text when the file is open, else the file on disk
    /// (size-capped, lossy UTF-8). Empty when unreadable — the
    /// row still jumps.
    fn reference_preview(
        &self,
        location: &LspLocation,
        cache: &mut HashMap<String, String>,
    ) -> String {
        let text = cache.entry(location.uri.clone()).or_insert_with(|| {
            let Some(path) = path_for_uri(&location.uri) else {
                return String::new();
            };
            if let Some(doc) = self
                .editor
                .tabs
                .iter()
                .find(|doc| doc.path.as_deref() == Some(path.as_path()))
            {
                return doc.text.clone();
            }
            // Server-named path: bounded regular-file read
            // only (a FIFO/device must not block or balloon
            // the preview cache).
            crabby_text_editor::read_file_capped_to(&path, 1024 * 1024)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default()
        });
        text.lines()
            .nth(location.range.start.line as usize)
            .map(|line| line.trim().chars().take(160).collect())
            .unwrap_or_default()
    }

    /// Shift+F12: find all references via the language server
    /// and show them in the bottom panel. A server that never
    /// offered references is not asked.
    fn lsp_references_at_caret(&mut self) {
        let Some((uri, pos)) = self.lsp_position() else {
            self.status = "LSP references need a file-backed tab".into();
            return;
        };
        if self.lsp.is_none() {
            self.lsp_no_server();
            return;
        }
        // The server must answer for the text we actually have.
        self.lsp_sync_active();
        let symbol = self.symbol_at_caret();
        let client = self.lsp.as_mut().expect("checked above");
        if !client.supports_references() {
            self.status = "Language server does not offer find-all-references".into();
            return;
        }
        let (locations, truncated) =
            match client.references(&uri, pos, true, Duration::from_secs(10)) {
                Ok(found) => found,
                Err(e) => {
                    self.status = format!("LSP references failed: {e}");
                    return;
                }
            };
        if locations.is_empty() {
            self.lsp_refs = None;
            self.status = format!("No references to '{symbol}' found");
            return;
        }
        let mut cache: HashMap<String, String> = HashMap::new();
        let rows: Vec<RefRow> = locations
            .into_iter()
            .map(|location| {
                let preview = self.reference_preview(&location, &mut cache);
                let file_label = path_for_uri(&location.uri)
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| location.uri.clone());
                RefRow {
                    location,
                    file_label,
                    preview,
                }
            })
            .collect();
        // Start on the reference at/after the caret in this file.
        let selected = rows
            .iter()
            .position(|row| row.location.uri == uri && row.location.range.start.line >= pos.line)
            .unwrap_or(0);
        let files = {
            let mut uris: Vec<&str> = rows.iter().map(|r| r.location.uri.as_str()).collect();
            uris.dedup();
            uris.len()
        };
        self.status = format!(
            "{} reference{} to '{symbol}' in {files} file{}{} \u{b7} Up/Down + Enter to jump \u{b7} Esc closes",
            rows.len(),
            if rows.len() == 1 { "" } else { "s" },
            if files == 1 { "" } else { "s" },
            if truncated { " (truncated)" } else { "" }
        );
        self.lsp_refs = Some(RefsPanel {
            symbol,
            rows,
            selected,
            scroll: selected,
            truncated,
        });
    }

    /// Jump to reference row `index`, keeping the panel open so
    /// the list can be walked with Enter.
    fn lsp_refs_jump(&mut self, index: usize) {
        let Some(panel) = &mut self.lsp_refs else {
            return;
        };
        let Some(row) = panel.rows.get(index) else {
            return;
        };
        panel.selected = index;
        let location = row.location.clone();
        let total = panel.rows.len();
        match self.lsp_jump_to(&location, true) {
            Ok(()) => {
                self.status = format!(
                    "Reference {} of {total}: {} line {} \u{b7} Esc closes panel",
                    index + 1,
                    self.editor.doc().title(),
                    location.range.start.line + 1
                );
            }
            Err(e) => self.status = e,
        }
    }
    /// F2: rename the symbol at the caret via the language
    /// server. Gated on the server offering rename;
    /// prepareRename is asked only when the server supports it,
    /// and a null prepare result means not renameable here (no
    /// prompt). The prompt is modal; Enter sends the rename.
    fn lsp_rename_at_caret(&mut self) {
        let Some((uri, pos)) = self.lsp_position() else {
            self.status = "LSP rename needs a file-backed tab".into();
            return;
        };
        if self.lsp.is_none() {
            self.lsp_no_server();
            return;
        }
        // Rename is workspace-wide: every tab's live text must
        // reach the server before it computes anything.
        self.lsp_sync_all_tabs();
        let client = self.lsp.as_mut().expect("checked above");
        if !client.supports_rename() {
            self.status = "Language server does not offer rename".into();
            return;
        }
        let mut seed: Option<String> = None;
        let mut range: Option<LspRange> = None;
        if client.supports_prepare_rename() {
            match client.prepare_rename(&uri, pos, Duration::from_secs(5)) {
                Ok(None) => {
                    self.status = "This symbol cannot be renamed here".into();
                    return;
                }
                Ok(Some(prepared)) => {
                    seed = prepared.placeholder;
                    range = prepared.range;
                }
                Err(e) => {
                    // prepareSupportDefaultBehavior=Identifier: a
                    // prepare error still lets the user type a
                    // name for the word at the caret.
                    self.status = format!("prepareRename failed ({e}); renaming word at caret");
                }
            }
        }
        // Only seed from the server's answer when it checks out
        // against the live document (single-line token at the
        // caret, plausible placeholder); otherwise fall back to
        // the word at the caret below.
        let prepared = {
            let doc = self.editor.doc();
            valid_prepare_seed(&doc.text, range, seed.as_deref(), pos)
        };
        let mut selection: Option<(usize, usize)> = None;
        let seed = match prepared {
            Some((seed, sel)) => {
                selection = sel;
                seed
            }
            None => {
                let word = self.symbol_at_caret();
                // symbol_at_caret falls back to "symbol" off-word.
                let doc = self.editor.doc();
                let on_word = doc
                    .text
                    .get(doc.cursor..)
                    .and_then(|rest| rest.chars().next())
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
                    || doc.text[..doc.cursor.min(doc.text.len())]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_');
                if !on_word {
                    self.status = "Place the caret on a symbol to rename".into();
                    return;
                }
                word
            }
        };
        if let Some((start, end)) = selection {
            let doc = self.editor.doc_mut();
            doc.move_to(end, false);
            doc.anchor = start;
            doc.reseed_multi();
            self.reveal_caret();
        }
        self.rename_text = seed.clone();
        self.rename = Some(RenamePrompt {
            old: seed.clone(),
            uri,
            position: pos,
            text_hash: rename_text_hash(&self.editor.doc().text),
        });
        self.focus = Focus::Rename;
        self.status = format!(
            "Rename '{seed}' \u{2014} Enter renames across files (tabs stay unsaved), Esc cancels"
        );
    }

    /// Enter in the rename prompt: ask the server for the
    /// workspace edit and apply it all-or-nothing across tabs.
    /// Errors keep the prompt open so the name can be fixed.
    fn submit_rename(&mut self) {
        let Some(prompt) = &self.rename else {
            self.focus = Focus::Editor;
            return;
        };
        let (old, uri, pos, text_hash) = (
            prompt.old.clone(),
            prompt.uri.clone(),
            prompt.position,
            prompt.text_hash,
        );
        let new_name = self.rename_text.trim().to_string();
        if let Err(e) = validate_rename_name(&new_name) {
            self.status = format!("Rename: {e}");
            return;
        }
        if new_name == old {
            self.rename = None;
            self.focus = Focus::Editor;
            self.status = format!("'{old}' unchanged");
            return;
        }
        if self.lsp_active_uri().as_deref() != Some(uri.as_str()) {
            self.rename = None;
            self.focus = Focus::Editor;
            self.status = "Rename cancelled: the active file changed".into();
            return;
        }
        if rename_text_hash(&self.editor.doc().text) != text_hash {
            // The document changed under the modal prompt (e.g.
            // an external reload): the recorded position may now
            // name a different symbol. Cancel rather than rename
            // whatever moved there; F2 again re-seeds honestly.
            self.rename = None;
            self.focus = Focus::Editor;
            self.status =
                "Rename cancelled: the document changed since the prompt opened (F2 to retry)"
                    .into();
            return;
        }
        self.lsp_sync_all_tabs();
        let Some(client) = &mut self.lsp else {
            self.lsp_no_server();
            return;
        };
        if !client.supports_rename() {
            // Withdrawn (dynamic unregister) while the prompt was
            // open: a server that no longer offers rename is not
            // asked.
            self.rename = None;
            self.focus = Focus::Editor;
            self.status = "Rename cancelled: the language server withdrew rename".into();
            return;
        }
        let edit = match client.rename(&uri, pos, &new_name, Duration::from_secs(10)) {
            Ok(edit) => edit,
            Err(e) => {
                self.status = format!("LSP rename failed: {e}");
                return;
            }
        };
        if edit.is_empty() {
            self.rename = None;
            self.focus = Focus::Editor;
            self.status = format!("Server returned no edits for '{old}'");
            return;
        }
        // Refuse edits computed against a stale document version:
        // if the server pinned a version for a file, it must be
        // the version we last sent for that file. A pinned
        // version for a file we never opened cannot be verified
        // either. The prompt stays open so Enter can retry once
        // the server catches up. Unversioned edits still go
        // through the full text validation in apply.
        if let Some(client) = &self.lsp {
            for (edit_uri, version) in &edit.versions {
                if let Some(version) = version {
                    if client.document_version(edit_uri) != Some(*version) {
                        self.status = format!(
                            "Rename refused, nothing changed: server edit for {edit_uri} is for document version {version}, which is not the current text (Enter to retry)"
                        );
                        return;
                    }
                }
            }
        }
        match self.apply_workspace_edit(&edit) {
            Ok((files, edits, sync)) => {
                self.rename = None;
                self.focus = Focus::Editor;
                self.snippet = None;
                self.lsp_refs = None;
                if let Some(client) = &mut self.lsp {
                    for (uri, language, text) in &sync {
                        let _ = client.did_open(uri, *language, text);
                    }
                }
                self.lsp_sync_active();
                self.status = format!(
                    "Renamed '{old}' to '{new_name}' \u{b7} {edits} edit{} in {files} file{} \u{b7} tabs left unsaved, save each to write \u{b7} Ctrl+Z undoes per tab",
                    if edits == 1 { "" } else { "s" },
                    if files == 1 { "" } else { "s" }
                );
            }
            Err(e) => {
                self.status = format!("Rename refused, nothing changed: {e}");
            }
        }
    }

    /// Apply a rename workspace edit to tabs, all-or-nothing:
    /// every file is loaded (open tab text, else disk) and its
    /// edits validated against that text before any tab
    /// mutates. Closed files open as new tabs — rename never
    /// writes to disk silently; touched tabs stay dirty, one
    /// undo step each. A broken/hostile server cannot make this
    /// open unbounded tabs or read unbounded files: closed-file
    /// count and bytes are capped, and a file open in two tabs
    /// refuses (only one tab could be edited; the other would
    /// silently keep the old name). Returns (files, edits, docs
    /// to re-sync with the server).
    fn apply_workspace_edit(
        &mut self,
        edit: &LspWorkspaceEdit,
    ) -> Result<(usize, usize, Vec<(String, Language, String)>), String> {
        /// Caps on closed files one rename may open as tabs.
        const MAX_RENAME_NEW_TABS: usize = 64;
        const MAX_RENAME_FILE_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_RENAME_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
        struct Plan {
            path: PathBuf,
            canon: PathBuf,
            tab: Option<usize>,
            loaded: Option<Document>,
            new_text: String,
            cursor: usize,
            anchor: usize,
        }
        let mut plans: Vec<Plan> = Vec::new();
        let mut new_tabs = 0usize;
        let mut read_bytes = 0u64;
        for (uri, edits) in &edit.changes {
            let path = path_for_uri(uri)
                .ok_or_else(|| format!("workspace edit is not a local file: {uri}"))?;
            let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if plans.iter().any(|plan: &Plan| plan.canon == canon) {
                return Err(format!("workspace edit touches {} twice", path.display()));
            }
            let matching: Vec<usize> = self
                .editor
                .tabs
                .iter()
                .enumerate()
                .filter(|(_, doc)| {
                    doc.path.as_ref().is_some_and(|p| {
                        std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == canon
                    })
                })
                .map(|(i, _)| i)
                .collect();
            if matching.len() > 1 {
                return Err(format!(
                    "{} is open in {} tabs; close the duplicates and rename again",
                    path.display(),
                    matching.len()
                ));
            }
            let tab = matching.first().copied();
            let (text, loaded, cursor, anchor) = match tab {
                Some(i) => {
                    let doc = &self.editor.tabs[i];
                    (doc.text.clone(), None, doc.cursor, doc.anchor)
                }
                None => {
                    new_tabs += 1;
                    if new_tabs > MAX_RENAME_NEW_TABS {
                        return Err(format!(
                            "workspace edit would open over {MAX_RENAME_NEW_TABS} new tabs; refused, nothing changed"
                        ));
                    }
                    // Bounded read: metadata first, then a capped
                    // reader so a file growing under us (or a
                    // special file) cannot balloon memory.
                    let meta = std::fs::metadata(&path)
                        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                    if !meta.is_file() {
                        return Err(format!(
                            "workspace edit target is not a regular file: {}",
                            path.display()
                        ));
                    }
                    if meta.len() > MAX_RENAME_FILE_BYTES {
                        return Err(format!(
                            "{} is over the {} MiB workspace-edit limit; open it first and try again",
                            path.display(),
                            MAX_RENAME_FILE_BYTES / (1024 * 1024)
                        ));
                    }
                    read_bytes += meta.len();
                    if read_bytes > MAX_RENAME_TOTAL_BYTES {
                        return Err(format!(
                            "workspace edit would read over {} MiB of closed files; refused, nothing changed",
                            MAX_RENAME_TOTAL_BYTES / (1024 * 1024)
                        ));
                    }
                    use std::io::Read as _;
                    let mut bytes = Vec::new();
                    std::fs::File::open(&path)
                        .and_then(|file| {
                            file.take(MAX_RENAME_FILE_BYTES + 1).read_to_end(&mut bytes)
                        })
                        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                    if bytes.len() as u64 > MAX_RENAME_FILE_BYTES {
                        return Err(format!(
                            "{} grew past the workspace-edit size limit; refused",
                            path.display()
                        ));
                    }
                    let doc = Document::from_bytes(path.clone(), &bytes)?;
                    (doc.text.clone(), Some(doc), 0, 0)
                }
            };
            let label = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let new_text = apply_text_edits(&text, edits).map_err(|e| format!("{label}: {e}"))?;
            let cursor = map_offset_through_edits(&text, edits, cursor).unwrap_or(cursor);
            let anchor = map_offset_through_edits(&text, edits, anchor).unwrap_or(anchor);
            plans.push(Plan {
                path,
                canon,
                tab,
                loaded,
                new_text,
                cursor,
                anchor,
            });
        }
        // All validated: now mutate.
        let files = plans.len();
        let mut sync = Vec::new();
        for plan in plans {
            let idx = match (plan.tab, plan.loaded) {
                (Some(i), _) => i,
                (None, Some(doc)) => {
                    self.editor.tabs.push(doc);
                    self.stamp_file(&plan.path);
                    self.note_recent(plan.path.clone());
                    self.editor.tabs.len() - 1
                }
                (None, None) => unreachable!("loaded doc for closed file"),
            };
            let doc = &mut self.editor.tabs[idx];
            doc.apply_formatted_text(plan.new_text, plan.cursor, plan.anchor);
            doc.reseed_multi();
            sync.push((uri_for_path(&plan.path), doc.language(), doc.text.clone()));
        }
        Ok((files, edit.edit_count(), sync))
    }
}

impl App {
    /// Ctrl+.: code actions (quick fixes / refactorings /
    /// source actions) for the selection or caret line. A
    /// server that never offered code actions is not asked.
    fn lsp_code_actions_at_caret(&mut self) {
        let Some(uri) = self.lsp_active_uri() else {
            self.status = "LSP code actions need a file-backed tab".into();
            return;
        };
        if self.lsp.is_none() {
            self.lsp_no_server();
            return;
        }
        self.lsp_sync_active();
        let (range, diagnostics) = {
            let doc = self.editor.doc();
            let (a, b) = doc.selection();
            let range = if a == b {
                let (line, _) = doc.line_col(a);
                let (ls, le) = doc.line_range(line);
                LspTextRange {
                    start: offset_to_position(&doc.text, ls),
                    end: offset_to_position(&doc.text, le),
                }
            } else {
                LspTextRange {
                    start: offset_to_position(&doc.text, a),
                    end: offset_to_position(&doc.text, b),
                }
            };
            (range, self.lsp_diags.clone())
        };
        let client = self.lsp.as_mut().expect("checked above");
        if !client.supports_code_actions() {
            self.status = "Language server does not offer code actions".into();
            return;
        }
        match client.code_actions(&uri, range, &diagnostics, Duration::from_secs(10)) {
            Ok(found) if !found.actions.is_empty() => {
                self.status = format!(
                    "{} code action{}{}{} · Enter runs · Esc cancels",
                    found.actions.len(),
                    if found.actions.len() == 1 { "" } else { "s" },
                    if found.skipped > 0 {
                        format!(" ({} malformed skipped)", found.skipped)
                    } else {
                        String::new()
                    },
                    if found.truncated { " (truncated)" } else { "" },
                );
                // Start on the preferred action, if any.
                let selected = found
                    .actions
                    .iter()
                    .position(|a| a.is_preferred && a.disabled_reason.is_none())
                    .unwrap_or(0);
                self.lsp_actions = Some((found.actions, selected));
            }
            Ok(found) => {
                self.status = if found.skipped > 0 {
                    format!(
                        "No usable code actions here ({} malformed skipped)",
                        found.skipped
                    )
                } else {
                    "No code actions here".into()
                };
            }
            Err(e) => self.status = format!("LSP code actions failed: {e}"),
        }
    }

    /// Run the selected code action: its edit first, through
    /// the same all-or-nothing tab validation as rename
    /// (dirty tabs, never written silently, stale-version
    /// edits refused), then its command via
    /// `workspace/executeCommand` when the server offered it.
    fn lsp_accept_code_action(&mut self) {
        let Some((actions, selected)) = self.lsp_actions.take() else {
            return;
        };
        let Some(action) = actions.get(selected) else {
            return;
        };
        if let Some(reason) = &action.disabled_reason {
            self.status = format!("'{}' is disabled: {reason}", action.title);
            return;
        }
        if action.edit.is_none() && action.command.is_none() {
            self.status = format!(
                "'{}' carries no edit or command (resolve is not supported)",
                action.title
            );
            return;
        }
        let mut notes: Vec<String> = Vec::new();
        if let Some(edit) = &action.edit {
            if !edit.is_empty() {
                self.lsp_sync_all_tabs();
                // Refuse edits computed against a stale
                // document version, like rename.
                if let Some(client) = &self.lsp {
                    for (edit_uri, version) in &edit.versions {
                        if let Some(version) = version {
                            if client.document_version(edit_uri) != Some(*version) {
                                self.status = format!(
                                    "Code action refused, nothing changed: server edit for {edit_uri} is for document version {version}, which is not the current text"
                                );
                                return;
                            }
                        }
                    }
                }
                match self.apply_workspace_edit(edit) {
                    Ok((files, edits, sync)) => {
                        self.snippet = None;
                        self.lsp_refs = None;
                        if let Some(client) = &mut self.lsp {
                            for (uri, language, text) in &sync {
                                let _ = client.did_open(uri, *language, text);
                            }
                        }
                        self.lsp_sync_active();
                        notes.push(format!(
                            "{edits} edit{} in {files} file{} · tabs left unsaved",
                            if edits == 1 { "" } else { "s" },
                            if files == 1 { "" } else { "s" }
                        ));
                    }
                    Err(e) => {
                        self.status = format!("Code action refused, nothing changed: {e}");
                        return;
                    }
                }
            }
        }
        if let Some(command) = &action.command {
            let offered = self
                .lsp
                .as_ref()
                .is_some_and(|client| client.supports_execute_command());
            if !offered {
                self.status = format!(
                    "'{}'{} needs a server command, but the server does not offer execute-command",
                    action.title,
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(" applied ({}) and", notes.join(" · "))
                    }
                );
                return;
            }
            let client = self.lsp.as_mut().expect("offered implies present");
            match client.execute_command(command, Duration::from_secs(10)) {
                Ok(()) => notes.push("server command ran".into()),
                Err(e) => {
                    self.status = format!(
                        "'{}'{}: server command failed: {e}",
                        action.title,
                        if notes.is_empty() {
                            String::new()
                        } else {
                            format!(" applied ({})", notes.join(" · "))
                        }
                    );
                    return;
                }
            }
            self.lsp_sync_active();
        }
        self.status = format!(
            "'{}'{} · Ctrl+Z undoes per tab",
            action.title,
            if notes.is_empty() {
                String::new()
            } else {
                format!(" · {}", notes.join(" · "))
            }
        );
    }

    /// Debounced semantic-token refresh, called from the main
    /// loop: after the active text has been stable for
    /// 600 ms and differs from the painted tokens' key, ask
    /// the server (when it offers full semantic tokens).
    /// Returns true when new tokens landed (redraw).
    fn lsp_semantic_tick(&mut self) -> bool {
        let Some(since) = self.lsp_semantic_pending_since else {
            return false;
        };
        if since.elapsed() < Duration::from_millis(600) {
            return false;
        }
        self.lsp_semantic_pending_since = None;
        let Some(uri) = self.lsp_active_uri() else {
            self.lsp_semantic.clear();
            self.lsp_semantic_key = None;
            return false;
        };
        let key = (uri.clone(), self.text_hash());
        if self.lsp_semantic_key.as_ref() == Some(&key) {
            return false;
        }
        let Some(client) = &mut self.lsp else {
            return false;
        };
        if !client.supports_semantic_tokens() {
            self.lsp_semantic.clear();
            self.lsp_semantic_key = Some(key);
            return false;
        }
        match client.semantic_tokens(&uri, Duration::from_secs(3)) {
            Ok(tokens) => {
                self.lsp_semantic = tokens;
                self.lsp_semantic_key = Some(key);
                true
            }
            Err(_) => {
                // Keep lexical highlighting; retry on the next
                // text change, not in a hot loop.
                self.lsp_semantic.clear();
                self.lsp_semantic_key = Some(key);
                false
            }
        }
    }

    /// Shift+Alt+F: format the selection (range formatting) or,
    /// with no selection, the whole document via the language
    /// server. Edits apply atomically as one undo step; a server
    /// that never offered formatting is not asked, and a
    /// malformed/overlapping edit set changes nothing.
    fn lsp_format(&mut self) {
        let Some(uri) = self.lsp_active_uri() else {
            self.status = "LSP formatting needs a file-backed tab".into();
            return;
        };
        if self.lsp.is_none() {
            self.lsp_no_server();
            return;
        }
        // The server must format the text we actually have.
        self.lsp_sync_active();
        let (selection, text) = {
            let doc = self.editor.doc();
            (doc.selection(), doc.text.clone())
        };
        let has_selection = selection.0 != selection.1;
        // The editor's indent model is 4 spaces (Tab/indent()).
        let options = FormattingOptions {
            tab_size: 4,
            insert_spaces: true,
        };
        let timeout = Duration::from_secs(10);
        let client = self.lsp.as_mut().expect("checked above");
        let (scope, result) = if has_selection {
            if !client.supports_range_formatting() {
                self.status =
                    "Language server does not offer range formatting — clear the selection to format the document"
                        .into();
                return;
            }
            let range = LspTextRange {
                start: offset_to_position(&text, selection.0),
                end: offset_to_position(&text, selection.1),
            };
            (
                "selection",
                client.range_formatting(&uri, range, options, timeout),
            )
        } else if client.supports_formatting() {
            ("document", client.formatting(&uri, options, timeout))
        } else if client.supports_range_formatting() {
            // Range-only server: the whole document is the range.
            let range = LspTextRange {
                start: offset_to_position(&text, 0),
                end: offset_to_position(&text, text.len()),
            };
            (
                "document",
                client.range_formatting(&uri, range, options, timeout),
            )
        } else {
            self.status = "Language server does not offer formatting".into();
            return;
        };
        let edits = match result {
            Ok(edits) => edits,
            Err(e) => {
                self.status = format!("LSP formatting failed: {e}");
                return;
            }
        };
        let formatted = match apply_text_edits(&text, &edits) {
            Ok(formatted) => formatted,
            Err(e) => {
                self.status =
                    format!("Refused malformed formatting edits ({e}); document unchanged");
                return;
            }
        };
        if formatted == text {
            self.status = format!("Already formatted ({scope})");
            return;
        }
        let count = edits.len();
        // Keep caret/selection on the same text across the edits
        // (validated already, so mapping cannot fail; fall back
        // to the current offsets if it somehow does).
        let (cursor, anchor) = {
            let doc = self.editor.doc();
            (
                map_offset_through_edits(&text, &edits, doc.cursor).unwrap_or(doc.cursor),
                map_offset_through_edits(&text, &edits, doc.anchor).unwrap_or(doc.anchor),
            )
        };
        self.editor
            .doc_mut()
            .apply_formatted_text(formatted, cursor, anchor);
        self.editor.doc_mut().reseed_multi();
        // Tab-stop offsets no longer describe this text.
        self.snippet = None;
        self.reveal_caret();
        self.status = format!(
            "Formatted {scope} \u{b7} {count} edit{} \u{b7} Ctrl+Z to undo",
            if count == 1 { "" } else { "s" }
        );
        self.lsp_sync_active();
    }
}

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Identity of a path for overwrite/save-all comparisons:
/// canonical when it exists, else lexical absolutization
/// (`.`/`..` resolved without touching the filesystem, so a
/// dangling symlink still gets a stable identity). Raw
/// `PathBuf` equality let `./x` vs `x` bypass or re-arm the
/// overwrite confirmation inconsistently.
fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

// ---------------------------------------------------------------- layout
/// Density-scaled (was const 44.0 at 100%).
fn tab_h() -> f32 {
    44.0 / 38.0 * crabby_suite_ui::density_metrics().tab_h
}
/// Density-scaled (was const 38.0 at 100%).
fn tool_h() -> f32 {
    38.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 27.0 at 100%).
fn status_h() -> f32 {
    27.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}

const OUTLINE_W: f32 = 252.0;
const MINIMAP_W: f32 = 76.0;
fn outline_w(app: &App, w: f32) -> f32 {
    if app.outline_open && w > 860.0 {
        OUTLINE_W
    } else {
        0.0
    }
}
fn minimap_w(w: f32) -> f32 {
    if w > 720.0 {
        MINIMAP_W
    } else {
        0.0
    }
}
/// Height of the LSP Problems panel (0 when no diagnostics).
fn problems_h(app: &App) -> f32 {
    if app.lsp_diags.is_empty() {
        0.0
    } else {
        36.0 + app.lsp_diags.len().min(4) as f32 * 24.0
    }
}
const REFS_HEAD_H: f32 = 36.0;
const REFS_ROW_H: f32 = 24.0;
const REFS_VISIBLE_ROWS: usize = 6;
/// Height of the references panel (0 when closed). It stacks
/// below the Problems panel, above the status bar.
fn refs_h(app: &App) -> f32 {
    match &app.lsp_refs {
        None => 0.0,
        Some(panel) => {
            REFS_HEAD_H + panel.rows.len().min(REFS_VISIBLE_ROWS) as f32 * REFS_ROW_H + 6.0
        }
    }
}
fn refs_panel_rect(app: &App, w: f32, h: f32) -> Option<Rect> {
    if app.lsp_refs.is_none() {
        return None;
    }
    Some(Rect::new(0.0, h - status_h() - refs_h(app), w, refs_h(app)))
}
/// First row drawn in the references panel, keeping the
/// selection visible without fighting wheel scroll.
fn refs_window_start(panel: &RefsPanel) -> usize {
    let mut start = panel.scroll.min(panel.rows.len().saturating_sub(1));
    if panel.selected < start {
        start = panel.selected;
    } else if panel.selected >= start + REFS_VISIBLE_ROWS {
        start = panel.selected + 1 - REFS_VISIBLE_ROWS;
    }
    start
}
fn editor_rect(app: &App, w: f32, h: f32) -> Rect {
    Rect::new(
        0.0,
        tab_h() + tool_h(),
        (w - outline_w(app, w) - minimap_w(w)).max(0.0),
        (h - tab_h() - tool_h() - status_h() - problems_h(app) - refs_h(app)).max(0.0),
    )
}
fn outline_rect(app: &App, w: f32, h: f32) -> Option<Rect> {
    let ow = outline_w(app, w);
    if ow == 0.0 {
        return None;
    }
    let area = editor_rect(app, w, h);
    Some(Rect::new(area.right(), area.y(), ow, area.height()))
}
fn minimap_rect(app: &App, w: f32, h: f32) -> Option<Rect> {
    let mw = minimap_w(w);
    if mw == 0.0 {
        return None;
    }
    let area = editor_rect(app, w, h);
    Some(Rect::new(
        area.right() + outline_w(app, w),
        area.y(),
        mw,
        area.height(),
    ))
}
const OUTLINE_ROW_H: f32 = 30.0;
const OUTLINE_HEAD_H: f32 = 52.0;

fn tab_rects(app: &App, w: f32) -> Vec<Rect> {
    let n = app.editor.tabs.len().max(1);
    let avail = (w - 64.0).max(120.0);
    let tw = (avail / n as f32).clamp(110.0, 196.0);
    (0..n)
        .map(|i| Rect::new(10.0 + i as f32 * (tw + 4.0), 7.0, tw, 32.0))
        .collect()
}

fn toolbar_buttons(w: f32, lang: &str) -> Vec<(Rect, Action, &'static str)> {
    // Widths are the English minimums; longer localized labels
    // widen their button (approx. 7.2px/char at 12.5px + padding)
    // instead of truncating.
    let items: [(Action, &str, f32); 10] = [
        (Action::New, "new", 52.0),
        (Action::Open, "open", 58.0),
        (Action::Save, "save", 54.0),
        (Action::Find, "find", 52.0),
        (Action::Replace, "replace", 72.0),
        (Action::Comment, "comment", 78.0),
        (Action::Duplicate, "duplicate_line", 108.0),
        (Action::Goto, "goto_line", 84.0),
        (Action::Outline, "outline", 72.0),
        (Action::Wrap, "wrap", 58.0),
    ];
    let mut out = Vec::new();
    let mut x = 10.0;
    for (i, (action, key, min_w)) in items.into_iter().enumerate() {
        let label = strings::tr(lang, key);
        let bw = min_w.max(label.chars().count() as f32 * 7.2 + 20.0);
        if i == 3 || i == 5 {
            x += 10.0; // group separator gap
        }
        out.push((Rect::new(x, tab_h() + 5.0, bw, 28.0), action, label));
        x += bw + 4.0;
    }
    // Right cluster: A- A+ theme.
    let right: [(Action, &str, f32); 3] = [
        (Action::FontDown, "A-", 36.0),
        (Action::FontUp, "A+", 36.0),
        (Action::Theme, strings::tr(lang, "theme"), 62.0),
    ];
    let right: Vec<(Action, &str, f32)> = right
        .into_iter()
        .map(|(a, l, min_w)| (a, l, min_w.max(l.chars().count() as f32 * 7.2 + 20.0)))
        .collect();
    let total: f32 = right.iter().map(|r| r.2 + 4.0).sum();
    let mut x = w - 10.0 - total;
    for (action, label, bw) in right {
        out.push((Rect::new(x, tab_h() + 5.0, bw, 28.0), action, label));
        x += bw + 4.0;
    }
    out
}

/// Find card geometry: (card, find_field, replace_field, buttons).
fn find_layout(w: f32, lang: &str) -> (Rect, Rect, Rect, Vec<(Rect, Action, &'static str)>) {
    let cw = 560.0f32.min(w - 24.0);
    let card = Rect::new(w - cw - 12.0, tab_h() + tool_h() + 10.0, cw, 92.0);
    let field_w = cw - 238.0;
    let find_f = Rect::new(card.x() + 12.0, card.y() + 10.0, field_w, 30.0);
    let repl_f = Rect::new(card.x() + 12.0, card.y() + 50.0, field_w, 30.0);
    let bx = card.x() + 20.0 + field_w;
    let btn =
        |x: f32, y: f32, bw: f32, a: Action, l: &'static str| (Rect::new(x, y, bw, 30.0), a, l);
    let buttons = vec![
        btn(bx, card.y() + 10.0, 38.0, Action::FindPrev, "<"),
        btn(bx + 42.0, card.y() + 10.0, 38.0, Action::FindNext, ">"),
        btn(bx + 84.0, card.y() + 10.0, 38.0, Action::ToggleCase, "Aa"),
        btn(bx + 126.0, card.y() + 10.0, 38.0, Action::ToggleWord, "W"),
        btn(bx + 168.0, card.y() + 10.0, 38.0, Action::ToggleRegex, ".*"),
        btn(
            bx,
            card.y() + 50.0,
            80.0,
            Action::ReplaceOne,
            strings::tr(lang, "replace_one"),
        ),
        btn(
            bx + 84.0,
            card.y() + 50.0,
            80.0,
            Action::ReplaceAll,
            strings::tr(lang, "replace_all"),
        ),
    ];
    (card, find_f, repl_f, buttons)
}

fn path_layout(w: f32) -> (Rect, Rect) {
    let cw = 640.0f32.min(w - 24.0);
    let card = Rect::new((w - cw) / 2.0, tab_h() + tool_h() + 14.0, cw, 76.0);
    let field = Rect::new(card.x() + 14.0, card.y() + 32.0, cw - 28.0, 32.0);
    (card, field)
}

// ---------------------------------------------------------------- colours
fn hex(v: u32) -> Color {
    Color::from_argb_u32(0xff00_0000 | v)
}

fn severity_color(severity: LspSeverity, dark: bool) -> Color {
    match (severity, dark) {
        (LspSeverity::Error, true) => hex(0xf14c4c),
        (LspSeverity::Error, false) => hex(0xd10e0e),
        (LspSeverity::Warning, true) => hex(0xe8b93e),
        (LspSeverity::Warning, false) => hex(0xb58900),
        (LspSeverity::Information, _) => hex(0x3794ff),
        (LspSeverity::Hint, _) => hex(0x8a8a8a),
    }
}

fn token_color(kind: TokenKind, dark: bool, theme: &Theme) -> Color {
    match (kind, dark) {
        (TokenKind::Keyword, true) => hex(0xc586c0),
        (TokenKind::Keyword, false) => hex(0xaf00db),
        (TokenKind::String, true) => hex(0xce9178),
        (TokenKind::String, false) => hex(0xa31515),
        (TokenKind::Comment, true) => hex(0x6a9955),
        (TokenKind::Comment, false) => hex(0x008000),
        (TokenKind::Number, true) => hex(0xb5cea8),
        (TokenKind::Number, false) => hex(0x098658),
        (TokenKind::Type, true) => hex(0x4ec9b0),
        (TokenKind::Type, false) => hex(0x267f99),
        (TokenKind::Function, true) => hex(0xdcdcaa),
        (TokenKind::Function, false) => hex(0x795e26),
        (TokenKind::Property, true) => hex(0x9cdcfe),
        (TokenKind::Property, false) => hex(0x0451a5),
        (TokenKind::Heading, true) => hex(0x569cd6),
        (TokenKind::Heading, false) => hex(0x0431fa),
        (TokenKind::Link, true) => hex(0x4ec9b0),
        (TokenKind::Link, false) => hex(0x267f99),
        _ => theme.text,
    }
}

/// Colour for an LSP semantic token type, mapped onto the
/// lexical palette so server tokens augment (not clash with)
/// syntax highlighting.
fn semantic_color(type_name: &str, dark: bool, theme: &Theme) -> Color {
    match type_name {
        "keyword" | "modifier" | "operator" | "decorator" => {
            token_color(TokenKind::Keyword, dark, theme)
        }
        "namespace" | "type" | "class" | "enum" | "interface" | "struct" | "typeParameter" => {
            token_color(TokenKind::Type, dark, theme)
        }
        "function" | "method" | "macro" => token_color(TokenKind::Function, dark, theme),
        "property" | "enumMember" | "event" => token_color(TokenKind::Property, dark, theme),
        "parameter" => {
            if dark {
                hex(0x9cdcfe)
            } else {
                hex(0x001080)
            }
        }
        "string" | "regexp" => token_color(TokenKind::String, dark, theme),
        "comment" => token_color(TokenKind::Comment, dark, theme),
        "number" => token_color(TokenKind::Number, dark, theme),
        _ => theme.text,
    }
}

/// Visual column for a char column, expanding tabs to 4-stops.
fn visual_col(line: &str, char_col: usize) -> usize {
    let mut v = 0;
    for ch in line.chars().take(char_col) {
        if ch == '\t' {
            v += 4 - (v % 4);
        } else {
            v += 1;
        }
    }
    v
}

fn expand_tabs(line: &str) -> String {
    let mut out = String::new();
    let mut v = 0;
    for ch in line.chars() {
        if ch == '\t' {
            let n = 4 - (v % 4);
            out.push_str(&" ".repeat(n));
            v += n;
        } else {
            out.push(ch);
            v += 1;
        }
    }
    out
}

// ---------------------------------------------------------------- draw

/// Semantic id + accessible name for a toolbar/find action.
fn action_meta(action: Action, app: &App) -> (&'static str, HitMeta) {
    let lang = &app.lang;
    match action {
        Action::New => (
            "act:new",
            HitMeta::button(strings::tr(lang, "new_tab"))
                .shortcut("Ctrl+N")
                .access_key('n'),
        ),
        Action::Open => (
            "act:open",
            HitMeta::button(strings::tr(lang, "open_file"))
                .shortcut("Ctrl+O")
                .access_key('o'),
        ),
        Action::Save => (
            "act:save",
            HitMeta::button(strings::tr(lang, "save"))
                .shortcut("Ctrl+S")
                .access_key('s'),
        ),
        Action::Find => (
            "act:find",
            HitMeta::button(strings::tr(lang, "find"))
                .shortcut("Ctrl+F")
                .access_key('f'),
        ),
        Action::Replace => (
            "act:replace",
            HitMeta::button(strings::tr(lang, "replace")).shortcut("Ctrl+H"),
        ),
        Action::Comment => (
            "act:comment",
            HitMeta::button(strings::tr(lang, "cmd_toggle_comment")).shortcut("Ctrl+/"),
        ),
        Action::Duplicate => (
            "act:duplicate",
            HitMeta::button(strings::tr(lang, "duplicate_line")).shortcut("Ctrl+D"),
        ),
        Action::Goto => (
            "act:goto",
            HitMeta::button(strings::tr(lang, "goto_line")).shortcut("Ctrl+G"),
        ),
        Action::Outline => (
            "act:outline",
            HitMeta::button(strings::tr(lang, "outline"))
                .role(ui::Role::ToggleButton)
                .checked(app.outline_open)
                .shortcut("Ctrl+Shift+O"),
        ),
        Action::Wrap => (
            "act:wrap",
            HitMeta::button(strings::tr(lang, "word_wrap"))
                .role(ui::Role::ToggleButton)
                .checked(app.wrap)
                .shortcut("Alt+Z"),
        ),
        Action::FontDown => (
            "act:font-down",
            HitMeta::button(strings::tr(lang, "decrease_font")).shortcut("Ctrl+-"),
        ),
        Action::FontUp => (
            "act:font-up",
            HitMeta::button(strings::tr(lang, "increase_font")).shortcut("Ctrl+="),
        ),
        Action::Theme => (
            "act:theme",
            HitMeta::button(strings::tr(lang, "cmd_cycle_theme")),
        ),
        Action::FindPrev => (
            "act:find-prev",
            HitMeta::button(strings::tr(lang, "previous_match")).shortcut("Shift+F3"),
        ),
        Action::FindNext => (
            "act:find-next",
            HitMeta::button(strings::tr(lang, "next_match")).shortcut("F3"),
        ),
        Action::ReplaceOne => (
            "act:replace-one",
            HitMeta::button(strings::tr(lang, "replace")),
        ),
        Action::ReplaceAll => (
            "act:replace-all",
            HitMeta::button(strings::tr(lang, "replace_all_full")),
        ),
        Action::ToggleCase => (
            "act:toggle-case",
            HitMeta::button(strings::tr(lang, "match_case"))
                .role(ui::Role::ToggleButton)
                .checked(app.case_sensitive),
        ),
        Action::ToggleWord => (
            "act:toggle-word",
            HitMeta::button(strings::tr(lang, "whole_word"))
                .role(ui::Role::ToggleButton)
                .checked(app.whole_word),
        ),
        Action::ToggleRegex => (
            "act:toggle-regex",
            HitMeta::button(strings::tr(lang, "use_regex"))
                .role(ui::Role::ToggleButton)
                .checked(app.regex_find),
        ),
        Action::CloseFind => (
            "act:close-find",
            HitMeta::button(strings::tr(lang, "close_find")).shortcut("Esc"),
        ),
    }
}

fn draw(
    app: &mut App,
    ui_text: &Text,
    mono: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    blink_on: bool,
) {
    let t = app.theme;
    app.hits.clear();
    // Path/go-to cards are modal: only their field registers,
    // so keyboard/AT cannot reach covered chrome.
    let modal = app.path_mode.is_some()
        || app.goto_open
        || app.rename.is_some()
        || app.focus == Focus::Palette;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    p.clear(t.background);

    // ---- tab bar (navy chrome in every theme)
    suite::panel_gradient(
        &mut p,
        Rect::new(0.0, 0.0, w, tab_h()),
        app.a11y.palette(t.kind).chrome_top,
        app.a11y.palette(t.kind).chrome_bottom,
        t.is_glass(),
    );
    let tabs = tab_rects(app, w);
    for (i, rect) in tabs.iter().enumerate() {
        let doc = &app.editor.tabs[i];
        let active = i == app.editor.active;
        let hovered = rect.contains(app.hover);
        let fill = if active {
            t.content
        } else if hovered {
            Color::WHITE.with_alpha(46)
        } else {
            Color::WHITE.with_alpha(24)
        };
        p.rounded_rect(*rect, 8.0, fill);
        if !modal {
            app.hits.push_semantic(
                *rect,
                format!("tab:{i}"),
                HitMeta::button(format!(
                    "{}{}",
                    doc.title(),
                    if doc.dirty {
                        app.s("unsaved_changes_suffix")
                    } else {
                        ""
                    }
                ))
                .role(ui::Role::Tab)
                .selected(active)
                .group(app.s("editor_tabs")),
            );
            if active {
                app.hits.push_semantic(
                    Rect::new(rect.right() - 30.0, rect.y(), 30.0, rect.height()),
                    format!("close:{i}"),
                    HitMeta::button(strings::tr(&app.lang, "close_tab_named").replacen(
                        "{}",
                        &doc.title(),
                        1,
                    ))
                    .shortcut("Ctrl+W"),
                );
            }
        }
        if active {
            p.fill_rect(
                Rect::new(
                    rect.x() + 10.0,
                    rect.bottom() - 3.0,
                    rect.width() - 20.0,
                    3.0,
                ),
                hex(0xf06423),
            );
        }
        // Language dot.
        let dot = match doc.language() {
            Language::Rust => hex(0xf06423),
            Language::Python => hex(0x3776ab),
            Language::Markdown => hex(0x569cd6),
            Language::Json | Language::Toml | Language::Yaml => hex(0xdcdcaa),
            _ => t.text_faint,
        };
        p.circle(Point::new(rect.x() + 16.0, rect.center().y), 4.0, dot);
        let title = ui_text.fit(&doc.title(), 13.0, rect.width() - 62.0);
        ui_text.draw(
            &mut p,
            &title,
            rect.x() + 28.0,
            rect.center().y + 4.5,
            13.0,
            if active {
                t.text
            } else {
                Color::rgb(0xc9, 0xd6, 0xe6)
            },
        );
        if doc.dirty {
            p.circle(
                Point::new(rect.right() - 16.0, rect.center().y),
                4.0,
                hex(0xf06423),
            );
        } else {
            ui_text.draw(
                &mut p,
                "×",
                rect.right() - 21.0,
                rect.center().y + 5.0,
                15.0,
                if active {
                    t.text_faint
                } else {
                    Color::rgb(0x9d, 0xb0, 0xc6)
                },
            );
        }
    }
    if let Some(last) = tabs.last() {
        let plus = Rect::new(last.right() + 6.0, 7.0, 34.0, 32.0);
        suite::list_row(
            &mut p,
            plus,
            &app.a11y.palette(t.kind),
            plus.contains(app.hover),
            false,
        );
        if !modal {
            app.hits.push_semantic(
                plus,
                "new-tab",
                HitMeta::button(app.s("new_tab")).shortcut("Ctrl+N"),
            );
        }
        ui_text.draw(
            &mut p,
            "+",
            plus.center().x - 5.0,
            plus.center().y + 6.0,
            18.0,
            Color::rgb(0xc9, 0xd6, 0xe6),
        );
    }

    // ---- toolbar
    p.fill_rect(Rect::new(0.0, tab_h(), w, tool_h()), t.surface);
    p.fill_rect(Rect::new(0.0, tab_h() + tool_h() - 1.0, w, 1.0), t.border);
    for (rect, action, label) in toolbar_buttons(w, &app.lang) {
        if !modal {
            let (id, meta) = action_meta(action, app);
            app.hits
                .push_semantic(rect, id, meta.group(app.s("toolbar")));
        }
        let hovered = rect.contains(app.hover);
        let toggled =
            (action == Action::Outline && app.outline_open) || (action == Action::Wrap && app.wrap);
        suite::button_surface(
            &mut p,
            rect,
            if toggled {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            &app.a11y.palette(t.kind),
            suite::BtnState {
                hover: hovered,
                focused: toggled,
                ..Default::default()
            },
        );
        let lw = ui_text.width(label, 12.5);
        ui_text.draw(
            &mut p,
            label,
            rect.center().x - lw / 2.0,
            rect.center().y + 4.5,
            12.5,
            if toggled { Color::WHITE } else { t.text },
        );
    }

    // ---- editor area
    let area = editor_rect(app, w, h);
    p.fill_rect(area, t.content);
    if !modal {
        let (line, col) = app.editor.doc().line_col(app.editor.doc().cursor);
        app.hits.push_semantic(
            area,
            "editor-surface",
            HitMeta::button(format!(
                "{}",
                strings::tr(&app.lang, "editor_surface")
                    .replacen("{}", &app.editor.doc().title(), 1)
                    .replacen("{}", &(line + 1).to_string(), 1)
                    .replacen("{}", &(col + 1).to_string(), 1)
            ))
            .role(ui::Role::TextField),
        );
    }
    let doc = app.editor.doc();
    let lh = app.line_height();
    let char_w = mono.width("M", app.font_size).max(1.0);
    let digits = format!("{}", doc.line_count()).len().max(3);
    let gutter_w = digits as f32 * char_w + 26.0;
    let visible = ((area.height() - 12.0) / lh).floor().max(1.0) as usize;
    let folds = compute_folds(doc);
    let vis_lines = doc.folds.visible_lines(&folds, doc.line_count());
    let first_idx = vis_lines
        .iter()
        .position(|&l| l >= doc.scroll_line)
        .unwrap_or_else(|| vis_lines.len().saturating_sub(1));
    let first = vis_lines.get(first_idx).copied().unwrap_or(0);
    let (cur_line, cur_col) = doc.line_col(doc.cursor);
    let (sel_a, sel_b) = doc.selection();
    let matches = app.matches();
    let spans = app.highlight_cached();
    let bracket_pair = app.matching_bracket_cached().map(|other| {
        // Probe char is at the caret or just before it.
        let probe = if doc.cursor < doc.text.len()
            && matches!(
                doc.text[doc.cursor..].chars().next(),
                Some('(' | '[' | '{' | ')' | ']' | '}')
            ) {
            doc.cursor
        } else {
            doc.cursor.saturating_sub(1)
        };
        (probe, other)
    });

    p.fill_rect(Rect::new(0.0, area.y(), gutter_w, area.height()), t.surface);
    p.fill_rect(
        Rect::new(gutter_w - 1.0, area.y(), 1.0, area.height()),
        t.border,
    );

    // Semantic tokens paint only for the exact text they
    // were computed on (uri + hash), checked once per frame.
    let semantic_current = app.lsp_semantic_key.as_ref()
        == Some(&(app.lsp_active_uri().unwrap_or_default(), app.text_hash()));
    // LSP diagnostics as byte spans for squiggles / gutter dots.
    let diag_spans: Vec<(usize, usize, LspSeverity)> = app
        .lsp_diags
        .iter()
        .map(|d| {
            (
                position_to_offset(&doc.text, d.range.start),
                position_to_offset(&doc.text, d.range.end),
                d.severity,
            )
        })
        .collect();
    // Display rows: (line, segment start col, segment end col,
    // is first segment). Without wrap each line is one row;
    // with wrap a long line occupies several rows and
    // horizontal scrolling is off (scroll_col ignored).
    let wrap_cols = wrap_cols_for(app, area.width(), gutter_w, mono);
    app.wrap_cols = wrap_cols;
    let mut display_rows: Vec<(usize, usize, usize, bool)> = Vec::new();
    {
        let mut idx = first_idx;
        while display_rows.len() < visible {
            let Some(&line_idx) = vis_lines.get(idx) else {
                break;
            };
            if app.wrap {
                let segs = crabby_text_editor::wrap::wrap_line(doc.line_text(line_idx), wrap_cols);
                let skip = if idx == first_idx {
                    doc.scroll_seg.min(segs.len().saturating_sub(1))
                } else {
                    0
                };
                for (i, (a, b)) in segs.into_iter().enumerate().skip(skip) {
                    display_rows.push((line_idx, a, b, i == 0));
                    if display_rows.len() >= visible {
                        break;
                    }
                }
            } else {
                display_rows.push((line_idx, 0, usize::MAX, true));
            }
            idx += 1;
        }
    }
    p.push_clip(area);
    for (row, &(line_idx, seg_start, seg_end, first_seg)) in display_rows.iter().enumerate() {
        let y = area.y() + 6.0 + row as f32 * lh;
        let baseline = y + lh * 0.72;
        if line_idx == cur_line {
            p.fill_rect(
                Rect::new(gutter_w, y, area.width() - gutter_w, lh),
                if app.dark {
                    hex(0x2a2d2e)
                } else {
                    hex(0xf0f4fa)
                },
            );
        }
        // Line number (first wrapped segment only).
        if first_seg {
            let num = format!("{}", line_idx + 1);
            let nw = mono.width(&num, app.font_size - 1.5);
            mono.draw(
                &mut p,
                &num,
                gutter_w - 12.0 - nw,
                baseline,
                app.font_size - 1.5,
                if line_idx == cur_line {
                    t.text
                } else {
                    t.text_faint
                },
            );
        }
        // Fold chevron in the gutter for foldable lines.
        if first_seg && folds.iter().any(|f| f.start_line == line_idx) {
            // ASCII chevrons: the UI font has no ▸/▾ glyphs
            // (they rendered as tofu boxes in screenshot QA).
            let chevron = if doc.folds.is_collapsed(line_idx) {
                ">"
            } else {
                "v"
            };
            ui_text.draw(&mut p, chevron, 4.0, baseline, 11.0, t.text_faint);
        }
        let (ls, le) = doc.line_range(line_idx);
        let line = &doc.text[ls..le];
        let seg_vcol = if app.wrap {
            visual_col(line, seg_start)
        } else {
            doc.scroll_col
        };
        let x0 = gutter_w + 14.0 - seg_vcol as f32 * char_w;
        if app.wrap {
            // Clip this row's text/highlights to its segment so
            // the rest of the logical line does not paint over
            // neighbouring rows.
            p.push_clip(Rect::new(gutter_w, y, area.width() - gutter_w, lh));
        }

        // Find-match highlights.
        for &(ms, me) in &matches {
            if me <= ls || ms >= le {
                continue;
            }
            let a = doc.line_col(ms.max(ls)).1;
            let b = doc.line_col(me.min(le)).1;
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let mw = (visual_col(line, b) - visual_col(line, a)) as f32 * char_w;
            let current = ms == sel_a && me == sel_b;
            p.rounded_rect(
                Rect::new(x - 1.0, y + 2.0, mw + 2.0, lh - 4.0),
                3.0,
                if current {
                    hex(0xf06423).with_alpha(110)
                } else {
                    hex(0xffd54d).with_alpha(if app.dark { 55 } else { 90 })
                },
            );
        }
        // Selection (the current find match already highlights itself).
        let sel_is_match = matches.iter().any(|&(ms, me)| ms == sel_a && me == sel_b);
        if !sel_is_match && sel_b > ls && sel_a < le {
            let a = doc.line_col(sel_a.max(ls)).1;
            let b = if sel_b > le {
                line.chars().count() + 1
            } else {
                doc.line_col(sel_b).1
            };
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let sw = (visual_col(line, b.min(line.chars().count())) - visual_col(line, a)) as f32
                * char_w
                + if sel_b > le { char_w * 0.6 } else { 0.0 };
            p.fill_rect(
                Rect::new(x, y + 1.0, sw.max(2.0), lh - 2.0),
                t.surface_selected,
            );
        }

        // Extra multi-cursor selections (primary drawn above).
        if doc.multi.is_multi() {
            for (i, sel) in doc.multi.selections().iter().enumerate() {
                if i == doc.multi.primary_index() {
                    continue;
                }
                let (sa, sb) = sel.range();
                if sb > ls && sa < le {
                    let a = doc.line_col(sa.max(ls)).1;
                    let b = doc.line_col(sb.min(le)).1;
                    let x = x0 + visual_col(line, a) as f32 * char_w;
                    let sw = (visual_col(line, b) - visual_col(line, a)) as f32 * char_w;
                    p.fill_rect(
                        Rect::new(x, y + 1.0, sw.max(2.0), lh - 2.0),
                        t.surface_selected.with_alpha(170),
                    );
                }
            }
        }
        // Syntax spans over plain text.
        let expanded = expand_tabs(line);
        // Map byte offset in line -> visual col, for span x positions.
        let vcol_of_byte = |byte: usize| -> usize {
            visual_col(line, line[..byte.min(line.len())].chars().count())
        };
        let mut plain_from = 0usize; // visual col
        let total_v = expanded.chars().count();
        let seg_end_vcol = if app.wrap {
            visual_col(line, seg_end.min(line.chars().count()))
        } else {
            usize::MAX
        };
        let draw_run = |p: &mut Painter, from_v: usize, to_v: usize, color: Color| {
            // In wrap mode draw only this row's segment slice,
            // starting exactly at the text margin: drawing the
            // whole line offset by the segment start drifts
            // because glyph advances are not exactly char_w.
            let (from_v, to_v) = if app.wrap {
                (from_v.max(seg_vcol), to_v.min(seg_end_vcol))
            } else {
                (from_v, to_v)
            };
            if to_v <= from_v {
                return;
            }
            let s: String = expanded.chars().skip(from_v).take(to_v - from_v).collect();
            if s.trim().is_empty() {
                return;
            }
            mono.draw(
                p,
                &s,
                x0 + from_v as f32 * char_w,
                baseline,
                app.font_size,
                color,
            );
        };
        if let Some(line_spans) = spans.get(line_idx) {
            for span in line_spans {
                let sv = vcol_of_byte(span.start);
                let ev = vcol_of_byte(span.end);
                draw_run(&mut p, plain_from, sv, t.text);
                draw_run(&mut p, sv, ev, token_color(span.kind, app.dark, &t));
                plain_from = ev;
            }
        }
        draw_run(&mut p, plain_from, total_v, t.text);
        // LSP semantic tokens over the lexical highlighting,
        // only when they were computed for this exact text
        // (uri + hash key): stale tokens never paint.
        if semantic_current {
            for token in app
                .lsp_semantic
                .iter()
                .filter(|token| token.line as usize == line_idx)
            {
                // UTF-16 col/len -> byte range in this line.
                let mut units = 0u32;
                let mut start_byte = None;
                let mut end_byte = None;
                for (i, ch) in line.char_indices() {
                    if units == token.col {
                        start_byte = Some(i);
                    }
                    if units == token.col.saturating_add(token.len) {
                        end_byte = Some(i);
                        break;
                    }
                    units += ch.len_utf16() as u32;
                    if units > token.col.saturating_add(token.len) {
                        break;
                    }
                }
                if end_byte.is_none() && units == token.col.saturating_add(token.len) {
                    end_byte = Some(line.len());
                }
                if let (Some(a), Some(b)) = (start_byte, end_byte) {
                    if a < b {
                        draw_run(
                            &mut p,
                            vcol_of_byte(a),
                            vcol_of_byte(b),
                            semantic_color(token.type_name(), app.dark, &t),
                        );
                    }
                }
            }
        }

        // Matching-bracket boxes.
        if let Some((probe, other)) = bracket_pair {
            for off in [probe, other] {
                let (l, c) = doc.line_col(off);
                if l == line_idx
                    && (!app.wrap || (c >= seg_start && c < seg_end.max(seg_start + 1)))
                {
                    let bx = x0 + visual_col(line, c) as f32 * char_w;
                    p.border(
                        Rect::new(bx - 1.0, y + 1.0, char_w + 2.0, lh - 2.0),
                        3.0,
                        1.2,
                        hex(0xf06423).with_alpha(190),
                    );
                }
            }
        }
        // Caret (on the wrapped segment that contains it).
        let caret_here = !app.wrap
            || (cur_col >= seg_start
                && (cur_col < seg_end
                    || (cur_col == seg_end
                        && (seg_end >= line.chars().count() || caret_upstream(app)))));
        if line_idx == cur_line && caret_here && blink_on && app.focus == Focus::Editor {
            let cx = x0 + visual_col(line, cur_col) as f32 * char_w;
            p.fill_rect(Rect::new(cx, y + 2.0, 2.0, lh - 4.0), hex(0xf06423));
        }
        // Extra multi-cursor carets.
        if blink_on && app.focus == Focus::Editor && doc.multi.is_multi() {
            for (i, sel) in doc.multi.selections().iter().enumerate() {
                if i == doc.multi.primary_index() {
                    continue;
                }
                let (l, c) = doc.line_col(sel.head);
                if l == line_idx
                    && (!app.wrap
                        || (c >= seg_start && (c < seg_end || seg_end >= line.chars().count())))
                {
                    let cx = x0 + visual_col(line, c) as f32 * char_w;
                    p.fill_rect(Rect::new(cx, y + 2.0, 2.0, lh - 4.0), hex(0xf06423));
                }
            }
        }
        // LSP diagnostic squiggle + gutter dot (worst severity).
        let mut worst: Option<LspSeverity> = None;
        for &(ds, de, severity) in &diag_spans {
            if de <= ls || ds >= le {
                continue;
            }
            worst = Some(match worst {
                None => severity,
                Some(w) => w.min(severity),
            });
            let a = doc.line_col(ds.max(ls)).1;
            let b = doc.line_col(de.min(le)).1;
            let x = x0 + visual_col(line, a) as f32 * char_w;
            let width = ((visual_col(line, b) - visual_col(line, a)) as f32 * char_w).max(char_w);
            let color = severity_color(severity, app.dark);
            let base_y = baseline + 3.5;
            let mut sx = x;
            let mut up = true;
            while sx < x + width {
                let nx = (sx + 4.0).min(x + width);
                let y1 = if up { base_y } else { base_y - 2.5 };
                let y2 = if up { base_y - 2.5 } else { base_y };
                p.line(Point::new(sx, y1), Point::new(nx, y2), 1.4, color);
                sx = nx;
                up = !up;
            }
        }
        if let Some(severity) = worst.filter(|_| first_seg) {
            p.circle(
                Point::new(19.0, baseline - 4.0),
                3.2,
                severity_color(severity, app.dark),
            );
        }
        // Folded-block placeholder chip.
        if let Some(hidden) = doc
            .folds
            .placeholder(&folds, line_idx)
            .filter(|_| first_seg)
        {
            let label = format!("+{hidden} lines");
            let chip_v = if app.wrap {
                total_v.min(seg_vcol + wrap_cols)
            } else {
                total_v
            };
            let lx = x0 + chip_v as f32 * char_w + 10.0;
            let lw = ui_text.width(&label, 11.5) + 14.0;
            p.rounded_rect(Rect::new(lx, y + 2.0, lw, lh - 4.0), 5.0, t.control);
            ui_text.draw(&mut p, &label, lx + 7.0, baseline, 11.5, t.text_muted);
        }
        if app.wrap {
            p.pop_clip();
        }
    }
    p.pop_clip();

    // Empty-document ghost hints.
    if doc.text.is_empty() {
        let hints = [
            app.s("start_typing").to_string(),
            String::new(),
            format!(
                "Ctrl+O  {}        Ctrl+S  {}        Ctrl+N  {}",
                app.s("open"),
                app.s("save"),
                app.s("new_tab")
            ),
            format!(
                "Ctrl+F  {}        Ctrl+H  {}     Ctrl+/  {}",
                app.s("find"),
                app.s("replace"),
                app.s("comment")
            ),
            format!(
                "Ctrl+D  {}   Ctrl+W  {}",
                app.s("duplicate_line"),
                app.s("close_tab")
            ),
        ];
        for (i, hint) in hints.iter().enumerate() {
            mono.draw(
                &mut p,
                hint.as_str(),
                gutter_w + 28.0,
                area.y() + 44.0 + i as f32 * (lh + 4.0),
                app.font_size,
                t.text_faint,
            );
        }
    }

    // Scrollbar.
    let total = doc.line_count();
    if total > visible {
        let track = Rect::new(
            area.right() - 10.0,
            area.y() + 4.0,
            6.0,
            area.height() - 8.0,
        );
        let thumb_h = (track.height() * visible as f32 / total as f32).max(28.0);
        let max_scroll = (total - visible).max(1) as f32;
        let thumb_y = track.y() + (track.height() - thumb_h) * (first as f32 / max_scroll).min(1.0);
        p.rounded_rect(track, 3.0, t.control);
        p.rounded_rect(
            Rect::new(track.x(), thumb_y, 6.0, thumb_h),
            3.0,
            t.text_faint.with_alpha(160),
        );
    }

    // ---- find / replace card
    if app.find_open {
        let (card, find_f, repl_f, buttons) = find_layout(area.right(), &app.lang);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.surface);
        p.border(card, 10.0, 1.0, t.border);
        for (field, value, placeholder, focused) in [
            (
                find_f,
                &app.find_query,
                app.s("find"),
                app.focus == Focus::Find,
            ),
            (
                repl_f,
                &app.replace_text,
                app.s("replace_with"),
                app.focus == Focus::Replace,
            ),
        ] {
            if !modal {
                let (id, name) = if placeholder == app.s("find") {
                    ("find-field", app.s("find"))
                } else {
                    ("replace-field", app.s("replace_with"))
                };
                app.hits
                    .push_semantic(field, id, HitMeta::button(name).role(ui::Role::TextField));
            }
            p.rounded_rect(field, 6.0, t.content);
            p.border(
                field,
                6.0,
                if focused { 2.0 } else { 1.0 },
                if focused { t.accent } else { t.border },
            );
            if value.is_empty() {
                ui_text.draw(
                    &mut p,
                    placeholder,
                    field.x() + 10.0,
                    field.center().y + 4.5,
                    13.0,
                    t.text_faint,
                );
            } else {
                let shown = ui_text.fit(value, 13.0, field.width() - 70.0);
                ui_text.draw(
                    &mut p,
                    &shown,
                    field.x() + 10.0,
                    field.center().y + 4.5,
                    13.0,
                    t.text,
                );
                if focused && blink_on {
                    let cx = field.x() + 11.0 + ui_text.width(&shown, 13.0);
                    p.fill_rect(
                        Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                        t.accent,
                    );
                }
            }
        }
        // Match count inside the find field, right-aligned.
        let count_label = if app.find_query.is_empty() {
            String::new()
        } else if matches.is_empty() {
            app.s("no_results").to_string()
        } else {
            let cur = matches.iter().position(|&(s, e)| s == sel_a && e == sel_b);
            match cur {
                Some(i) => format!("{} of {}", i + 1, matches.len()),
                None => format!("{} matches", matches.len()),
            }
        };
        if !count_label.is_empty() {
            let cw = ui_text.width(&count_label, 12.0);
            ui_text.draw(
                &mut p,
                &count_label,
                find_f.right() - cw - 10.0,
                find_f.center().y + 4.0,
                12.0,
                if matches.is_empty() {
                    t.danger
                } else {
                    t.text_muted
                },
            );
        }
        for (rect, action, label) in buttons {
            if !modal {
                let (id, meta) = action_meta(action, app);
                app.hits
                    .push_semantic(rect, id, meta.group(app.s("find_and_replace")));
            }
            let toggled = (action == Action::ToggleCase && app.case_sensitive)
                || (action == Action::ToggleWord && app.whole_word)
                || (action == Action::ToggleRegex && app.regex_find);
            let hovered = rect.contains(app.hover);
            let fill = if toggled {
                t.surface_selected
            } else if hovered {
                t.control_hover
            } else {
                t.control
            };
            p.rounded_rect(rect, 6.0, fill);
            p.border(rect, 6.0, 1.0, if toggled { t.accent } else { t.border });
            let lw = ui_text.width(label, 12.5);
            ui_text.draw(
                &mut p,
                label,
                rect.center().x - lw / 2.0,
                rect.center().y + 4.5,
                12.5,
                t.text,
            );
        }
        if !modal {
            let (id, meta) = action_meta(Action::CloseFind, app);
            app.hits.push_semantic(
                Rect::new(card.right() - 28.0, card.y(), 24.0, 24.0),
                id,
                meta.group(app.s("find_and_replace")),
            );
        }
        ui_text.draw(
            &mut p,
            "×",
            card.right() - 20.0,
            card.y() + 2.0,
            1.0,
            t.text_faint,
        );
    }

    // ---- path card (open / save as)
    if let Some(mode) = app.path_mode {
        let (card, field) = path_layout(w);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.surface);
        p.border(card, 10.0, 1.0, t.border);
        let label = match mode {
            PathMode::Open => app.s("open_file_card"),
            PathMode::SaveAs => app.s("save_as_card"),
        };
        ui_text.draw(
            &mut p,
            label,
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "path-field",
            HitMeta::button(match mode {
                PathMode::Open => app.s("open_file_path"),
                PathMode::SaveAs => app.s("save_as_path"),
            })
            .role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        let shown = ui_text.fit(&app.path_text, 13.5, field.width() - 24.0);
        ui_text.draw(
            &mut p,
            &shown,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&shown, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
    }

    // ---- go-to-line card
    if app.goto_open {
        let cw = 380.0f32.min(w - 24.0);
        let card = Rect::new((w - cw) / 2.0, tab_h() + tool_h() + 14.0, cw, 76.0);
        let field = Rect::new(card.x() + 14.0, card.y() + 32.0, cw - 28.0, 32.0);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            &mut p,
            &app.s("goto_card")
                .replacen("{}", &doc.line_count().to_string(), 1),
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "goto-field",
            HitMeta::button(app.s("goto_line")).role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        ui_text.draw(
            &mut p,
            &app.goto_text,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&app.goto_text, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
    }

    // ---- command palette (Ctrl+Shift+P, modal)
    if app.focus == Focus::Palette {
        let matches = palette_matches(&app.palette_query, &app.lang);
        let shown = matches.len().min(10);
        let cw = 560.0f32.min(w - 24.0);
        let card = Rect::new(
            (w - cw) / 2.0,
            tab_h() + tool_h() + 14.0,
            cw,
            54.0 + shown.max(1) as f32 * 30.0 + 10.0,
        );
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        let field = Rect::new(card.x() + 14.0, card.y() + 12.0, cw - 28.0, 32.0);
        app.hits.push_semantic(
            field,
            "palette-field",
            HitMeta::button(app.s("command_palette")).role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        if app.palette_query.is_empty() {
            ui_text.draw(
                &mut p,
                app.s("type_command"),
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                t.text_faint,
            );
        } else {
            ui_text.draw(
                &mut p,
                &app.palette_query,
                field.x() + 10.0,
                field.center().y + 4.5,
                13.5,
                t.text,
            );
        }
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&app.palette_query, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
        if matches.is_empty() {
            ui_text.draw(
                &mut p,
                app.s("no_matching_command"),
                card.x() + 14.0,
                card.y() + 54.0 + 20.0,
                13.0,
                t.text_muted,
            );
        }
        // Keep the selected row in the shown window.
        let start = app
            .palette_selected
            .saturating_sub(shown.saturating_sub(1))
            .min(matches.len().saturating_sub(shown));
        for (row, &idx) in matches.iter().skip(start).take(shown).enumerate() {
            let (_, key, hint) = COMMANDS[idx];
            let name = app.s(key);
            let hint_owned;
            let hint = if let Some(hk) = hint.strip_prefix('@') {
                hint_owned = app.s(hk).to_string();
                hint_owned.as_str()
            } else {
                hint
            };
            let rect = Rect::new(
                card.x() + 8.0,
                card.y() + 52.0 + row as f32 * 30.0,
                cw - 16.0,
                28.0,
            );
            app.hits.push_semantic(
                rect,
                &format!("palette:{idx}"),
                HitMeta::button(name).group(app.s("command_palette")),
            );
            if start + row == app.palette_selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
            }
            ui_text.draw(
                &mut p,
                name,
                rect.x() + 10.0,
                rect.center().y + 4.5,
                13.0,
                t.text,
            );
            if !hint.is_empty() {
                let hw = ui_text.width(hint, 11.5);
                ui_text.draw(
                    &mut p,
                    hint,
                    rect.right() - hw - 10.0,
                    rect.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }

    // ---- rename card (F2, modal like go-to)
    if let Some(prompt) = &app.rename {
        let cw = 440.0f32.min(w - 24.0);
        let card = Rect::new((w - cw) / 2.0, tab_h() + tool_h() + 14.0, cw, 96.0);
        let field = Rect::new(card.x() + 14.0, card.y() + 32.0, cw - 28.0, 32.0);
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            &mut p,
            &ui_text.fit(
                &app.s("rename_card").replacen("{}", &prompt.old, 1),
                12.5,
                cw - 28.0,
            ),
            card.x() + 14.0,
            card.y() + 22.0,
            12.5,
            t.text_muted,
        );
        app.hits.push_semantic(
            field,
            "rename-field",
            HitMeta::button(app.s("new_name_for").replacen("{}", &prompt.old, 1))
                .role(ui::Role::TextField),
        );
        p.rounded_rect(field, 6.0, t.content);
        p.border(field, 6.0, 2.0, t.accent);
        let shown = ui_text.fit(&app.rename_text, 13.5, field.width() - 24.0);
        ui_text.draw(
            &mut p,
            &shown,
            field.x() + 10.0,
            field.center().y + 4.5,
            13.5,
            t.text,
        );
        if blink_on {
            let cx = field.x() + 11.0 + ui_text.width(&shown, 13.5);
            p.fill_rect(
                Rect::new(cx, field.y() + 6.0, 1.6, field.height() - 12.0),
                t.accent,
            );
        }
        ui_text.draw(
            &mut p,
            app.s("rename_unsaved_note"),
            card.x() + 14.0,
            card.y() + 84.0,
            11.5,
            t.text_faint,
        );
    }

    // ---- outline sidebar (lexical symbols, click to jump)
    if let Some(panel) = outline_rect(app, w, h) {
        p.fill_rect(panel, t.surface);
        p.fill_rect(
            Rect::new(panel.x(), panel.y(), 1.0, panel.height()),
            t.border,
        );
        ui_text.draw(
            &mut p,
            app.s("outline_title"),
            panel.x() + 16.0,
            panel.y() + 24.0,
            12.0,
            t.text_muted,
        );
        let items = doc.outline();
        let count = app
            .s("symbols_count")
            .replacen("{}", &items.len().to_string(), 1);
        let cw = ui_text.width(&count, 11.5);
        ui_text.draw(
            &mut p,
            &count,
            panel.right() - cw - 14.0,
            panel.y() + 24.0,
            11.5,
            t.text_faint,
        );
        ui_text.draw(
            &mut p,
            app.s("outline_lexical_hint"),
            panel.x() + 16.0,
            panel.y() + 42.0,
            11.0,
            t.text_faint,
        );
        p.fill_rect(
            Rect::new(
                panel.x() + 12.0,
                panel.y() + OUTLINE_HEAD_H - 4.0,
                panel.width() - 24.0,
                1.0,
            ),
            t.border,
        );
        if items.is_empty() {
            ui_text.draw(
                &mut p,
                app.s("no_symbols"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 24.0,
                12.5,
                t.text_muted,
            );
            ui_text.draw(
                &mut p,
                app.s("outline_hint"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 44.0,
                12.0,
                t.text_faint,
            );
            ui_text.draw(
                &mut p,
                app.s("appear_here"),
                panel.x() + 16.0,
                panel.y() + OUTLINE_HEAD_H + 62.0,
                12.0,
                t.text_faint,
            );
        }
        let current = doc.outline_index_at(&items, cur_line);
        let rows_visible = ((panel.height() - OUTLINE_HEAD_H - 8.0) / OUTLINE_ROW_H)
            .floor()
            .max(1.0) as usize;
        // Keep the current symbol in view without fighting wheel scroll:
        // only the drawn window clamps, app state is untouched in draw.
        let mut start = app.outline_scroll.min(items.len().saturating_sub(1));
        if let Some(cur) = current {
            if cur < start {
                start = cur;
            } else if cur >= start + rows_visible {
                start = cur + 1 - rows_visible;
            }
        }
        p.push_clip(panel);
        for (vi, item) in items.iter().skip(start).take(rows_visible).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                panel.x() + 8.0,
                panel.y() + OUTLINE_HEAD_H + vi as f32 * OUTLINE_ROW_H,
                panel.width() - 16.0,
                OUTLINE_ROW_H - 4.0,
            );
            if !modal {
                app.hits.push_semantic(
                    row,
                    format!("outline:{idx}"),
                    HitMeta::button(format!(
                        "{}, {}, line {}",
                        item.name,
                        item.kind.badge(),
                        item.line + 1
                    ))
                    .role(ui::Role::ListItem)
                    .selected(current == Some(idx))
                    .group(app.s("outline_symbols")),
                );
            }
            let is_current = current == Some(idx);
            if is_current {
                p.rounded_rect(row, 7.0, t.surface_selected);
                p.fill_rect(
                    Rect::new(row.x(), row.y() + 5.0, 3.0, row.height() - 10.0),
                    hex(0xf06423),
                );
            } else if row.contains(app.hover) {
                p.rounded_rect(row, 7.0, t.control_hover);
            }
            let indent = item.depth as f32 * 14.0;
            // Kind badge chip.
            let badge = item.kind.badge();
            let bw = (ui_text.width(badge, 10.5) + 12.0).max(30.0);
            let chip = Rect::new(row.x() + 10.0 + indent, row.center().y - 9.0, bw, 18.0);
            p.rounded_rect(
                chip,
                5.0,
                if is_current {
                    hex(0xf06423).with_alpha(46)
                } else {
                    t.control
                },
            );
            ui_text.draw(
                &mut p,
                badge,
                chip.center().x - ui_text.width(badge, 10.5) / 2.0,
                chip.center().y + 3.5,
                10.5,
                if is_current {
                    hex(0xf06423)
                } else {
                    t.text_muted
                },
            );
            let line_label = format!("{}", item.line + 1);
            let lw = ui_text.width(&line_label, 11.0);
            let name_x = chip.right() + 9.0;
            let name = ui_text.fit(
                &item.name,
                12.5,
                (row.right() - lw - 14.0 - name_x).max(24.0),
            );
            ui_text.draw(
                &mut p,
                &name,
                name_x,
                row.center().y + 4.5,
                12.5,
                if is_current { t.text } else { t.text_muted },
            );
            ui_text.draw(
                &mut p,
                &line_label,
                row.right() - lw - 10.0,
                row.center().y + 4.0,
                11.0,
                t.text_faint,
            );
        }
        p.pop_clip();
    }

    // ---- minimap strip (whole-file density, click/drag to scroll)
    if let Some(strip) = minimap_rect(app, w, h) {
        if !modal {
            app.hits.push_semantic(
                strip,
                "minimap",
                HitMeta::button(
                    app.s("minimap")
                        .replacen("{}", &(cur_line + 1).to_string(), 1)
                        .replacen("{}", &doc.line_count().to_string(), 1),
                )
                .role(ui::Role::Image),
            );
        }
        p.fill_rect(strip, t.surface);
        p.fill_rect(
            Rect::new(strip.x(), strip.y(), 1.0, strip.height()),
            t.border,
        );
        let inner = Rect::new(
            strip.x() + 7.0,
            strip.y() + 8.0,
            strip.width() - 14.0,
            strip.height() - 16.0,
        );
        let max_rows = (inner.height() / 3.0).floor().max(1.0) as usize;
        let rows = doc.minimap_rows(max_rows);
        let row_h = if rows.is_empty() {
            3.0
        } else {
            (inner.height() / rows.len() as f32).min(3.0)
        };
        for (i, row) in rows.iter().enumerate() {
            if row.kind == MinimapKind::Blank {
                continue;
            }
            let y = inner.y() + i as f32 * row_h;
            let x = inner.x() + (row.indent as f32 * 0.55).min(inner.width() * 0.45);
            let bw = ((row.max_len as f32 / 110.0) * inner.width())
                .clamp(5.0, inner.width() - (x - inner.x()));
            let color = match row.kind {
                MinimapKind::Heading => hex(0x569cd6),
                MinimapKind::Comment => hex(0x6a9955).with_alpha(170),
                _ => t.text_faint.with_alpha(if app.dark { 150 } else { 190 }),
            };
            p.fill_rect(Rect::new(x, y, bw, (row_h - 1.0).max(1.0)), color);
        }
        // Viewport box + caret line marker.
        let total = doc.line_count().max(1) as f32;
        let view_h = (inner.height() * (visible as f32 / total)).clamp(14.0, inner.height());
        let view_y = inner.y()
            + (inner.height() - view_h)
                * (first as f32 / (total - visible as f32).max(1.0)).min(1.0);
        let view = Rect::new(strip.x() + 3.0, view_y, strip.width() - 6.0, view_h);
        p.rounded_rect(view, 4.0, t.accent.with_alpha(16));
        p.border(view, 4.0, 1.0, t.accent.with_alpha(110));
        let caret_y = inner.y() + inner.height() * (cur_line as f32 / total);
        p.fill_rect(
            Rect::new(strip.x() + 3.0, caret_y, strip.width() - 6.0, 1.6),
            hex(0xf06423),
        );
    }

    // ---- LSP Problems panel
    if !app.lsp_diags.is_empty() {
        let panel = Rect::new(
            0.0,
            h - status_h() - refs_h(app) - problems_h(app),
            w,
            problems_h(app),
        );
        p.fill_rect(panel, t.surface);
        p.fill_rect(Rect::new(0.0, panel.y(), w, 1.0), t.border);
        let errors = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Error)
            .count();
        let warnings = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Warning)
            .count();
        ui_text.draw(
            &mut p,
            &format!(
                "{}  {}  \u{b7}  {errors} {}  \u{b7}  {warnings} {}{}",
                app.s("problems"),
                app.lsp_diags.len(),
                app.s("errors"),
                app.s("warnings"),
                app.lsp_label
                    .as_ref()
                    .map(|label| format!("  \u{b7}  {label}"))
                    .unwrap_or_default()
            ),
            14.0,
            panel.y() + 21.0,
            12.0,
            t.text_muted,
        );
        for (i, diag) in app.lsp_diags.iter().take(4).enumerate() {
            let y = panel.y() + 36.0 + i as f32 * 24.0;
            let color = severity_color(diag.severity, app.dark);
            p.circle(Point::new(20.0, y + 8.0), 4.0, color);
            ui_text.draw(&mut p, diag.severity.label(), 32.0, y + 12.0, 12.0, color);
            let where_label = format!(
                "{}:{}:{}",
                doc.title(),
                diag.range.start.line + 1,
                diag.range.start.character + 1
            );
            let ww = ui_text.width(&where_label, 11.5);
            let source = diag
                .source
                .as_ref()
                .map(|src| {
                    format!(
                        " [{src}{}]",
                        diag.code
                            .as_ref()
                            .map(|c| format!(" {c}"))
                            .unwrap_or_default()
                    )
                })
                .unwrap_or_default();
            let message = ui_text.fit(
                &format!("{}{source}", diag.message.replace('\n', " ")),
                12.5,
                (w - 130.0 - ww).max(80.0),
            );
            ui_text.draw(&mut p, &message, 104.0, y + 12.0, 12.5, t.text);
            ui_text.draw(
                &mut p,
                &where_label,
                w - ww - 14.0,
                y + 12.0,
                11.5,
                t.text_faint,
            );
        }
        if app.lsp_diags.len() > 4 {
            let more =
                app.s("more_count")
                    .replacen("{}", &(app.lsp_diags.len() - 4).to_string(), 1);
            let mw = ui_text.width(&more, 11.5);
            ui_text.draw(
                &mut p,
                &more,
                w - mw - 14.0,
                panel.y() + 21.0,
                11.5,
                t.text_faint,
            );
        }
    }

    // ---- LSP references panel (Shift+F12)
    if let Some(panel_rect) = refs_panel_rect(app, w, h) {
        let panel = app.lsp_refs.as_ref().expect("rect implies panel");
        p.fill_rect(panel_rect, t.surface);
        p.fill_rect(Rect::new(0.0, panel_rect.y(), w, 1.0), t.border);
        let files = {
            let mut uris: Vec<&str> = panel.rows.iter().map(|r| r.location.uri.as_str()).collect();
            uris.dedup();
            uris.len()
        };
        ui_text.draw(
            &mut p,
            &ui_text.fit(
                &format!(
                    "{}  {}  \u{b7}  '{}'  \u{b7}  {files} {}{}  \u{b7}  {}{}",
                    app.s("references_title"),
                    panel.rows.len(),
                    panel.symbol,
                    app.s("files_word"),
                    if panel.truncated {
                        app.s("truncated_more")
                    } else {
                        ""
                    },
                    app.s("refs_hint"),
                    app.lsp_label
                        .as_ref()
                        .map(|label| format!("  \u{b7}  {label}"))
                        .unwrap_or_default()
                ),
                12.0,
                w - 28.0,
            ),
            14.0,
            panel_rect.y() + 21.0,
            12.0,
            t.text_muted,
        );
        let start = refs_window_start(panel);
        for (vi, row) in panel
            .rows
            .iter()
            .skip(start)
            .take(REFS_VISIBLE_ROWS)
            .enumerate()
        {
            let idx = start + vi;
            let rect = Rect::new(
                8.0,
                panel_rect.y() + REFS_HEAD_H + vi as f32 * REFS_ROW_H,
                w - 16.0,
                REFS_ROW_H - 2.0,
            );
            if !modal {
                app.hits.push_semantic(
                    rect,
                    format!("refs:{idx}"),
                    HitMeta::button(
                        app.s("reference_of")
                            .replacen("{}", &(idx + 1).to_string(), 1)
                            .replacen("{}", &panel.rows.len().to_string(), 1)
                            .replacen("{}", &row.file_label, 1)
                            .replacen("{}", &(row.location.range.start.line + 1).to_string(), 1)
                            .replacen("{}", &row.preview, 1),
                    )
                    .role(ui::Role::ListItem)
                    .selected(idx == panel.selected)
                    .group(app.s("references")),
                );
            }
            if idx == panel.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.fill_rect(
                    Rect::new(rect.x(), rect.y() + 4.0, 3.0, rect.height() - 8.0),
                    hex(0xf06423),
                );
            } else if rect.contains(app.hover) {
                p.rounded_rect(rect, 6.0, t.control_hover);
            }
            let where_label = format!(
                "{}:{}:{}",
                row.file_label,
                row.location.range.start.line + 1,
                row.location.range.start.character + 1
            );
            let where_shown = ui_text.fit(&where_label, 12.0, 250.0);
            ui_text.draw(
                &mut p,
                &where_shown,
                rect.x() + 12.0,
                rect.center().y + 4.5,
                12.0,
                if idx == panel.selected {
                    t.text
                } else {
                    t.text_muted
                },
            );
            let preview_x = rect.x() + 274.0;
            if preview_x < rect.right() - 40.0 {
                let preview = mono.fit(&row.preview, 12.0, rect.right() - preview_x - 12.0);
                mono.draw(
                    &mut p,
                    &preview,
                    preview_x,
                    rect.center().y + 4.5,
                    12.0,
                    t.text_faint,
                );
            }
        }
        if panel.rows.len() > REFS_VISIBLE_ROWS {
            let more = format!(
                "{}-{} of {}",
                start + 1,
                (start + REFS_VISIBLE_ROWS).min(panel.rows.len()),
                panel.rows.len()
            );
            let mw = ui_text.width(&more, 11.5);
            ui_text.draw(
                &mut p,
                &more,
                w - mw - 14.0,
                panel_rect.y() + 21.0,
                11.5,
                t.text_faint,
            );
        }
    }

    // ---- LSP hover card
    if let Some(hover) = &app.lsp_hover {
        let lines: Vec<&str> = hover.lines().take(8).collect();
        let cw = 580.0f32.min(w - 24.0);
        let card = Rect::new(
            (w - cw) / 2.0,
            tab_h() + tool_h() + 14.0,
            cw,
            34.0 + lines.len().max(1) as f32 * 19.0,
        );
        p.shadow(
            card,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(card, 10.0, t.dialog_surface());
        p.border(card, 10.0, 1.0, t.border);
        ui_text.draw(
            &mut p,
            app.s("hover_dismiss"),
            card.x() + 14.0,
            card.y() + 20.0,
            11.0,
            t.text_muted,
        );
        for (i, line) in lines.iter().enumerate() {
            let shown = mono.fit(line, 12.5, cw - 28.0);
            mono.draw(
                &mut p,
                &shown,
                card.x() + 14.0,
                card.y() + 42.0 + i as f32 * 19.0,
                12.5,
                t.text,
            );
        }
    }

    // ---- LSP completion popup (anchored under the caret)
    if let Some((items, selected)) = &app.lsp_completion {
        let shown = items.len().min(8);
        let start = selected
            .saturating_sub(shown.saturating_sub(1))
            .min(items.len() - shown);
        let cw = 440.0f32.min(w - 24.0);
        let caret_row = vis_lines
            .iter()
            .position(|&l| l == cur_line)
            .map(|idx| idx.saturating_sub(first_idx))
            .unwrap_or(0);
        let line_text = doc.line_text(cur_line);
        let caret_x = gutter_w + 14.0 + visual_col(line_text, cur_col) as f32 * char_w;
        let popup = Rect::new(
            caret_x.min((w - cw - 12.0).max(12.0)),
            (area.y() + 6.0 + (caret_row + 1) as f32 * lh)
                .min(h - status_h() - shown as f32 * 26.0 - 16.0),
            cw,
            shown as f32 * 26.0 + 8.0,
        );
        p.shadow(
            popup,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(popup, 10.0, t.dialog_surface());
        p.border(popup, 10.0, 1.0, t.border);
        for (vi, item) in items.iter().skip(start).take(shown).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                popup.x() + 5.0,
                popup.y() + 4.0 + vi as f32 * 26.0,
                cw - 10.0,
                24.0,
            );
            if idx == *selected {
                p.rounded_rect(row, 6.0, t.surface_selected);
            }
            let label = ui_text.fit(&item.label, 12.5, cw * 0.55);
            ui_text.draw(
                &mut p,
                &label,
                row.x() + 9.0,
                row.center().y + 4.5,
                12.5,
                t.text,
            );
            if let Some(detail) = &item.detail {
                let detail = ui_text.fit(detail, 11.5, cw * 0.38);
                let dw = ui_text.width(&detail, 11.5);
                ui_text.draw(
                    &mut p,
                    &detail,
                    row.right() - dw - 9.0,
                    row.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }

    // ---- LSP code-action popup (anchored under the caret)
    if let Some((items, selected)) = &app.lsp_actions {
        let shown = items.len().min(8);
        let start = selected
            .saturating_sub(shown.saturating_sub(1))
            .min(items.len() - shown);
        let cw = 520.0f32.min(w - 24.0);
        let caret_row = vis_lines
            .iter()
            .position(|&l| l == cur_line)
            .map(|idx| idx.saturating_sub(first_idx))
            .unwrap_or(0);
        let line_text = doc.line_text(cur_line);
        let caret_x = gutter_w + 14.0 + visual_col(line_text, cur_col) as f32 * char_w;
        let popup = Rect::new(
            caret_x.min((w - cw - 12.0).max(12.0)),
            (area.y() + 6.0 + (caret_row + 1) as f32 * lh)
                .min(h - status_h() - shown as f32 * 26.0 - 16.0),
            cw,
            shown as f32 * 26.0 + 8.0,
        );
        p.shadow(
            popup,
            10.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(popup, 10.0, t.dialog_surface());
        p.border(popup, 10.0, 1.0, t.border);
        for (vi, item) in items.iter().skip(start).take(shown).enumerate() {
            let idx = start + vi;
            let row = Rect::new(
                popup.x() + 5.0,
                popup.y() + 4.0 + vi as f32 * 26.0,
                cw - 10.0,
                24.0,
            );
            if idx == *selected {
                p.rounded_rect(row, 6.0, t.surface_selected);
            }
            let disabled = item.disabled_reason.is_some();
            let label = ui_text.fit(&item.title, 12.5, cw * 0.68);
            ui_text.draw(
                &mut p,
                &label,
                row.x() + 9.0,
                row.center().y + 4.5,
                12.5,
                if disabled { t.text_faint } else { t.text },
            );
            let detail = match (&item.disabled_reason, &item.kind) {
                (Some(reason), _) => reason.clone(),
                (None, Some(kind)) if !kind.is_empty() => kind.clone(),
                _ => String::new(),
            };
            if !detail.is_empty() {
                let detail = ui_text.fit(&detail, 11.5, cw * 0.26);
                let dw = ui_text.width(&detail, 11.5);
                ui_text.draw(
                    &mut p,
                    &detail,
                    row.right() - dw - 9.0,
                    row.center().y + 4.0,
                    11.5,
                    t.text_faint,
                );
            }
        }
    }

    // ---- status bar
    let sy = h - status_h();
    suite::panel_gradient(
        &mut p,
        Rect::new(0.0, sy, w, status_h()),
        app.a11y.palette(t.kind).chrome_top,
        app.a11y.palette(t.kind).chrome_bottom,
        t.is_glass(),
    );
    p.fill_rect(Rect::new(0.0, sy, w, 1.0), app.a11y.palette(t.kind).accent);
    let sel_chars = doc.selected_text().chars().count();
    let left = format!(
        "{}{}{}   ·   {}",
        app.s("line_col")
            .replacen("{}", &(cur_line + 1).to_string(), 1)
            .replacen("{}", &(cur_col + 1).to_string(), 1),
        if sel_chars > 0 {
            app.s("selected_count")
                .replacen("{}", &sel_chars.to_string(), 1)
        } else {
            String::new()
        },
        if doc.multi.is_multi() {
            app.s("cursors_count")
                .replacen("{}", &doc.multi.count().to_string(), 1)
        } else {
            String::new()
        },
        app.status
    );
    ui_text.draw(
        &mut p,
        &ui_text.fit(&left, 12.0, w * 0.58),
        12.0,
        sy + 17.5,
        12.0,
        Color::rgb(0xc9, 0xd6, 0xe6),
    );
    let lsp_seg = if app.lsp_label.is_some() || !app.lsp_diags.is_empty() {
        let errors = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Error)
            .count();
        let warnings = app
            .lsp_diags
            .iter()
            .filter(|d| d.severity == LspSeverity::Warning)
            .count();
        format!("LSP {errors}E {warnings}W   ·   ")
    } else {
        String::new()
    };
    let right = format!(
        "{lsp_seg}{}   ·   {}   ·   {}   ·   {}   ·   {} {}   ·   {} {}{}{}   ·   {}",
        doc.language().name(),
        doc.encoding.label(),
        doc.line_ending.label(),
        doc.detect_indent().label(),
        doc.word_count(),
        app.s("words"),
        app.outline_count_cached(),
        app.s("symbols"),
        if app.wrap {
            format!("   ·   {}", app.s("wrap"))
        } else {
            String::new()
        },
        if app.regex_find && app.find_open {
            "   ·   Regex"
        } else {
            ""
        },
        if doc.dirty {
            app.s("unsaved")
        } else {
            app.s("saved")
        }
    );
    let rw = ui_text.width(&right, 12.0);
    ui_text.draw(
        &mut p,
        &right,
        w - rw - 12.0,
        sy + 17.5,
        12.0,
        if doc.dirty {
            hex(0xf06423)
        } else {
            Color::rgb(0xc9, 0xd6, 0xe6)
        },
    );
    if !modal {
        app.hits.push_semantic(
            Rect::new(0.0, sy, w, status_h()),
            "status-bar",
            HitMeta::button(format!("{} — {}", left, right))
                .role(ui::Role::StatusBar)
                .disabled(true),
        );
    }
    // One registry for pointer, keyboard and AT (issue #9).
    app.a11y.sync_hits(&app.hits);
    if app.chrome_focus {
        let pal = app.a11y.palette(t.kind);
        app.a11y.draw_focus_ring(&mut p, &pal);
    }
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Text Editor", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

/// Wrap width in columns for a text area: average glyph
/// advance, not 'M' width (discovered mono fonts vary enough
/// that M-width columns overflow on long segments). One
/// definition for render, ensure-visible and mouse mapping.
fn wrap_cols_for(app: &App, area_width: f32, gutter_w: f32, mono: &Text) -> usize {
    let avg = (mono.width("abcdefghijklmnopqrstuvwxyz0123456789", app.font_size) / 36.0).max(1.0);
    (((area_width - gutter_w - 28.0) / avg).floor().max(8.0)) as usize
}

/// Keep the caret on screen (vertical + horizontal).
fn ensure_visible(app: &mut App, w: f32, h: f32, mono: &Text) {
    let area = editor_rect(app, w, h);
    let lh = app.line_height();
    let visible = ((area.height() - 12.0) / lh).floor().max(1.0) as usize;
    let char_w = mono.width("M", app.font_size).max(1.0);
    {
        let doc = app.editor.doc_mut();
        let folds = compute_folds(doc);
        doc.folds.prune(&folds);
        // Caret hidden by a fold (folded from inside the block, or
        // text edited around it): park it at the end of the
        // outermost collapsed ancestor's start line. The anchor is
        // left alone, so an active selection keeps spanning the
        // folded text. Explicit jumps (find/goto/outline) unfold
        // instead, via `reveal_caret`.
        let (line, _) = doc.line_col(doc.cursor);
        if let Some(start) = doc.folds.outermost_collapsed_ancestor(&folds, line) {
            let had_selection = doc.has_selection();
            doc.cursor = doc.line_range(start).1;
            if !had_selection {
                doc.anchor = doc.cursor;
            }
            doc.reseed_multi();
        }
        if let Some(start) = doc
            .folds
            .outermost_collapsed_ancestor(&folds, doc.scroll_line)
        {
            doc.scroll_line = start;
        }
    }
    let digits = format!("{}", app.editor.doc().line_count()).len().max(3);
    let gutter_w = digits as f32 * char_w + 26.0;
    let cols_visible = ((area.width() - gutter_w - 28.0) / char_w).floor().max(8.0) as usize;
    app.wrap_cols = wrap_cols_for(app, area.width(), gutter_w, mono);
    let doc = app.editor.doc_mut();
    let (line, col) = doc.line_col(doc.cursor);
    if app.wrap {
        // Scroll position is (scroll_line, scroll_seg): count
        // display rows from there to the caret's row and
        // advance row by row until the caret fits, so a line
        // wrapping taller than the viewport scrolls its later
        // segments into view instead of stranding the caret
        // offscreen.
        doc.scroll_col = 0;
        let folds = compute_folds(doc);
        let vis = doc.folds.visible_lines(&folds, doc.line_count());
        let cur_idx = vis.iter().position(|&l| l == line).unwrap_or(0);
        let mut first_idx = vis.iter().position(|&l| l >= doc.scroll_line).unwrap_or(0);
        let segs = crabby_text_editor::wrap::wrap_line(doc.line_text(line), app.wrap_cols);
        let caret_seg = crabby_text_editor::wrap::segment_for_col_affinity(
            &segs,
            col,
            app.wrap_upstream == Some(doc.cursor),
        );
        if cur_idx < first_idx || (cur_idx == first_idx && caret_seg < doc.scroll_seg) {
            doc.scroll_line = line;
            doc.scroll_seg = caret_seg;
            return;
        }
        loop {
            let mut rows = 0usize;
            for (n, &l) in vis[first_idx..=cur_idx].iter().enumerate() {
                let count =
                    crabby_text_editor::wrap::wrap_line(doc.line_text(l), app.wrap_cols).len();
                let skip = if n == 0 {
                    doc.scroll_seg.min(count.saturating_sub(1))
                } else {
                    0
                };
                if l == line {
                    rows += caret_seg - skip;
                } else {
                    rows += count - skip;
                }
            }
            if rows < visible {
                break;
            }
            // Advance the window by one display row.
            let first_line = vis[first_idx];
            let first_count =
                crabby_text_editor::wrap::wrap_line(doc.line_text(first_line), app.wrap_cols).len();
            if doc.scroll_seg + 1 < first_count {
                doc.scroll_seg += 1;
            } else if first_idx < cur_idx {
                first_idx += 1;
                doc.scroll_seg = 0;
            } else {
                break;
            }
        }
        doc.scroll_line = vis[first_idx];
        return;
    }
    doc.scroll_seg = 0;
    {
        let folds = compute_folds(doc);
        let vis = doc.folds.visible_lines(&folds, doc.line_count());
        let cur_idx = vis.iter().position(|&l| l == line).unwrap_or(0);
        let first_idx = vis.iter().position(|&l| l >= doc.scroll_line).unwrap_or(0);
        if cur_idx < first_idx {
            doc.scroll_line = line;
        } else if cur_idx >= first_idx + visible {
            doc.scroll_line = vis[cur_idx + 1 - visible];
        }
    }
    let line_text = doc.line_text(line).to_string();
    let vcol = visual_col(&line_text, col);
    if vcol < doc.scroll_col {
        doc.scroll_col = vcol;
    } else if vcol >= doc.scroll_col + cols_visible {
        doc.scroll_col = vcol + 1 - cols_visible;
    }
}

/// Map a mouse point in the editor area to a byte offset and
/// wrap affinity (true when the click lands at a wrapped
/// row's end, so the caret renders there rather than at the
/// next row's start).
fn offset_at(app: &App, mono: &Text, w: f32, h: f32, x: f32, y: f32) -> Option<(usize, bool)> {
    let area = editor_rect(app, w, h);
    if !area.contains(Point::new(x, y)) {
        return None;
    }
    let doc = app.editor.doc();
    let lh = app.line_height();
    let char_w = mono.width("M", app.font_size).max(1.0);
    let digits = format!("{}", doc.line_count()).len().max(3);
    let gutter_w = digits as f32 * char_w + 26.0;
    let row = (((y - area.y() - 6.0) / lh).floor() as isize).max(0) as usize;
    let folds = compute_folds(doc);
    let vis = doc.folds.visible_lines(&folds, doc.line_count());
    let first_idx = vis.iter().position(|&l| l >= doc.scroll_line).unwrap_or(0);
    let mouse_vcol = (((x - gutter_w - 14.0) / char_w).round() as isize).max(0) as usize;
    let mut seg_bounds: Option<(usize, usize)> = None;
    let (line, vcol) = if app.wrap {
        // Walk display rows to the clicked row; the click
        // column is relative to that row's segment and clamps
        // to the segment's visual width — clicking right of a
        // short wrapped row lands at that row's end, not in a
        // later segment.
        let cols = wrap_cols_for(app, area.width(), gutter_w, mono);
        let mut remaining = row;
        let mut found = None;
        for (n, &l) in vis[first_idx..].iter().enumerate() {
            let segs = crabby_text_editor::wrap::wrap_line(doc.line_text(l), cols);
            let skip = if n == 0 {
                doc.scroll_seg.min(segs.len().saturating_sub(1))
            } else {
                0
            };
            if remaining < segs.len() - skip {
                let (seg_start, seg_end) = segs[skip + remaining];
                seg_bounds = Some((seg_start, seg_end));
                let text = doc.line_text(l);
                let seg_vwidth = visual_col(text, seg_end) - visual_col(text, seg_start);
                found = Some((l, visual_col(text, seg_start) + mouse_vcol.min(seg_vwidth)));
                break;
            }
            remaining -= segs.len() - skip;
        }
        found.unwrap_or_else(|| {
            let l = doc.line_count().saturating_sub(1);
            (
                l,
                visual_col(doc.line_text(l), usize::MAX / 2).min(usize::MAX / 2),
            )
        })
    } else {
        let line = vis
            .get(first_idx + row)
            .copied()
            .unwrap_or_else(|| doc.line_count().saturating_sub(1));
        (line, mouse_vcol + doc.scroll_col)
    };
    // Visual col -> char col (tabs).
    let text = doc.line_text(line);
    let mut v = 0usize;
    let mut col = text.chars().count();
    for (i, ch) in text.chars().enumerate() {
        let adv = if ch == '\t' { 4 - (v % 4) } else { 1 };
        if v + adv > vcol {
            col = if vcol - v >= adv / 2 + adv % 2 && adv == 1 {
                i + 1
            } else {
                i
            };
            break;
        }
        v += adv;
        col = i + 1;
    }
    let upstream =
        seg_bounds.is_some_and(|(_, seg_end)| col == seg_end && seg_end < text.chars().count());
    Some((doc.offset_of(line, col), upstream))
}

fn demo_app(kind: ThemeKind) -> App {
    let mut app = App::new(kind);
    let rust = "// Crabby Text Editor — own engine, no webview.\nuse std::path::{Path, PathBuf};\n\n/// A tabbed editor with syntax highlighting\n/// and find/replace, in pure Rust.\npub struct CrabbyEditor {\n    tabs: Vec<Document>,\n    active: usize,\n}\n\nimpl CrabbyEditor {\n    pub fn open(&mut self, path: PathBuf) -> Result<usize, String> {\n        let text = std::fs::read_to_string(&path)\n            .map_err(|e| format!(\"cannot open {}: {e}\", path.display()))?;\n        self.tabs.push(Document::from_path(path, text));\n        self.active = self.tabs.len() - 1;\n        Ok(self.active)\n    }\n\n    pub fn find(&mut self, query: &str) -> usize {\n        let count = self.doc().find_all(query, false, false).len();\n        println!(\"crabby found {count} matches for {query:?}\");\n        count\n    }\n}\n\npub enum Mode {\n    Edit,\n    Preview,\n}\n\nconst MAX_TABS: usize = 24;\n\nfn main() {\n    let mut editor = CrabbyEditor::new();\n    editor.open(\"notes.md\".into()).expect(\"open\");\n    assert_eq!(editor.find(\"crabby\"), 3);\n}\n";
    app.editor.tabs[0] =
        crabby_text_editor::Document::from_path(PathBuf::from("crabby_editor.rs"), rust.into());
    app.editor.tabs.push(crabby_text_editor::Document::from_path(
        PathBuf::from("README.md"),
        "# Crabby Text Editor\n\nTabs, **syntax highlighting** and `find/replace`\non the Crabby UI engine.\n\n- Pure Rust, no frameworks\n- See [crabbyfiles.com](https://crabbyfiles.com)\n".into(),
    ));
    let mut notes = crabby_text_editor::Document::untitled(2);
    notes.text = "shopping list\neggs, coffee, crab cakes\n".into();
    notes.dirty = true;
    app.editor.tabs.push(notes);
    app.editor.active = 0;
    app.find_open = true;
    app.find_query = "crabby".into();
    app.replace_text = "crabby".into();
    app.focus = Focus::Find;
    app.do_find(true);
    // Caret inside `open` so the outline's current-symbol row shows.
    let off = app.editor.doc().offset_of(11, 4);
    app.editor.doc_mut().move_to(off, false);
    app.status = "Outline: 7 symbols (lexical) · minimap right".into();
    app
}

/// Headless screenshot states (issue #11), distinct from the
/// find/snippet/open set: each drives the same fields/actions
/// the window controls set; unknown/absent names leave the
/// demo state untouched.
fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        Some("replace") => {
            // Whole-word, case-sensitive replace ready to run:
            // first match selected, focus in the Replace field.
            app.editor.active = 0;
            app.editor.doc_mut().move_to(0, false);
            app.find_query = "CrabbyEditor".into();
            app.replace_text = "ShellEditor".into();
            app.case_sensitive = true;
            app.whole_word = true;
            app.run_action(Action::Replace);
        }
        Some("markdown") => {
            app.editor.tabs[1] = crabby_text_editor::Document::from_path(
                PathBuf::from("README.md"),
                "# Crabby Text Editor\n\nTabs, **syntax highlighting** and `find/replace`\non the Crabby UI engine \u{2014} pure Rust,\nno frameworks, no webview.\n\n## Features\n\n- Outline sidebar + minimap\n- Multi-cursor and folding\n- Snippets with tab stops\n- Session restore and recovery\n\n## Build\n\n```sh\ncargo run -p crabby-text-editor -- --demo\n```\n\nSee [crabbyfiles.com](https://crabbyfiles.com)\nfor the full suite.\n"
                    .into(),
            );
            app.editor.active = 1;
            app.find_open = false;
            app.focus = Focus::Editor;
            let off = app.editor.doc().offset_of(9, 2);
            app.editor.doc_mut().move_to(off, false);
            app.status = "Markdown \u{b7} README.md \u{b7} outline + minimap".into();
        }
        Some("wrap") => {
            // Soft wrap on a long-line document: word-boundary
            // breaks, caret on a wrapped row, bracket pair lit.
            app.editor.tabs[0] = crabby_text_editor::Document::from_path(
                PathBuf::from("wrap_demo.rs"),
                "// Word wrap: long lines break at word boundaries and the caret, selection, mouse and Up/Down all follow display rows.\nfn describe(editor: &CrabbyEditor) -> String {\n    format!(\"{} tabs open, active tab is {} with {} lines and a very long explanation that keeps going past the edge of the window so wrapping has something to do\", editor.tabs.len(), editor.doc().title(), editor.doc().line_count())\n}\n\nfn main() {\n    let editor = CrabbyEditor::new();\n    println!(\"{}\", describe(&editor));\n}\n".into(),
            );
            app.editor.active = 0;
            app.find_open = false;
            app.focus = Focus::Editor;
            app.wrap = true;
            let off = app.editor.doc().text.find("describe(&editor)").unwrap_or(0);
            app.editor.doc_mut().move_to(off + 8, false);
            app.status = "Word wrap on (Alt+Z) \u{b7} Up/Down follow display rows".into();
        }
        Some("palette") => {
            app.find_open = false;
            app.open_palette();
            app.palette_query = "sort".into();
            app.palette_selected = 0;
        }
        Some("regex") => {
            app.editor.active = 0;
            app.editor.doc_mut().move_to(0, false);
            app.find_query = r"fn (\w+)".into();
            app.replace_text = "fn $1".into();
            app.regex_find = true;
            app.case_sensitive = false;
            app.whole_word = false;
            app.run_action(Action::Replace);
            app.status = "Regex find: fn (\\w+) \u{b7} $1 in replace".into();
        }
        Some("locale-fr") => {
            // French chrome QA: demo scene (toolbar, find card,
            // outline, status bar) in French. An explicit
            // --locale still wins (main re-applies it after
            // demo setup); document/status copy stays English
            // apart from the Ready label.
            app.lang = "fr".into();
            app.status = app.s("ready").into();
        }
        Some("close-confirm") => {
            // Closing the dirty untitled tab arms the discard
            // confirmation instead of dropping the buffer.
            app.editor.active = 2;
            app.find_open = false;
            app.focus = Focus::Editor;
            app.request_close(2);
        }
        _ => {}
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // --locale is strict: a missing or unsupported value is a
    // usage error (exit 2), never a silent English fallback.
    let mut cli_locale: Option<String> = None;
    // Positional files, collected during the same scan so a
    // `--locale fr` value is never mistaken for a file named
    // "fr" (and does not suppress session-tab restore).
    let mut cli_files: Vec<String> = Vec::new();
    {
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            if arg == "--locale" {
                match it.next() {
                    Some(value) => cli_locale = Some(value.clone()),
                    None => {
                        eprintln!("crabby-text-editor: --locale needs a value (en|es|fr|de)");
                        std::process::exit(2);
                    }
                }
            } else if let Some(value) = arg.strip_prefix("--locale=") {
                cli_locale = Some(value.to_string());
            } else if !arg.starts_with('-') {
                cli_files.push(arg.clone());
            }
        }
    }
    let cli_lang = match &cli_locale {
        Some(tag) => match strings::resolve_language(Some(tag), |_| None) {
            Ok(lang) => Some(lang),
            Err(e) => {
                eprintln!("crabby-text-editor: {e}");
                std::process::exit(2);
            }
        },
        None => None,
    };
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Crabby Text Editor

Usage: crabby-text-editor [--locale en|es|fr|de] [FILE...]

Chrome language: --locale > CRABBY_EDIT_LOCALE > CRABBY_LOCALE >
CRABBY_LANG > LC_ALL > LANG > en; regional tags accepted, an
invalid --locale exits 2. Status messages stay English.

Shortcuts: Ctrl+N/O/S/W/Q tabs+files, Ctrl+F/H find/replace,
Ctrl+Z/Y undo/redo, Ctrl+/ comment, Ctrl+D duplicate line, Ctrl+G go to line,
Ctrl+Shift+K delete line, Ctrl+Shift+O outline, Ctrl+Tab cycle tabs,
Ctrl+=/- font size, Ctrl+Shift+P command palette, Alt+Z word wrap,
Ctrl+Alt+S save all, Ctrl+Shift+Up/Down move lines. Session (tabs, settings, unsaved-buffer
recovery) restores on launch; CRABBY_EDIT_SESSION=off disables. Multi-cursor: Ctrl+Shift+D add occurrence,
Ctrl+Shift+L all occurrences, Ctrl+Alt+Up/Down add cursor, Alt+click,
Esc collapse. Folding: Ctrl+Shift+[ / ] at caret, Ctrl+Alt+[ / ] all,\nCtrl+K Ctrl+0/J/1-5/[ ] fold all/unfold all/level/recursive, gutter chevron.
Snippets: type a prefix (fn, impl, for, test...) then Tab.
LSP (opt-in): CRABBY_EDIT_LSP_CMD=\"rust-analyzer\" enables diagnostics,
Ctrl+Space completion, Ctrl+K Ctrl+I hover, F12 definition,
Shift+F12 find all references, F2 rename symbol (edits land in
unsaved tabs), Ctrl+. code actions, Shift+Alt+F format (one undo step).
Shift+Alt+Right/Left expand/shrink selection.
Accessibility: F6 chrome-focus (Tab/arrows/Enter), AT-SPI on Unix.
Outline + minimap: click to jump/scroll."
        );
        return;
    }
    if args.iter().any(|a| a == "--version") {
        println!("crabby-text-editor {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let kind = match std::env::var("CRABBY_EDIT_THEME").as_deref() {
        Ok("light") => ThemeKind::Light,
        Ok("glass") => ThemeKind::Glass,
        _ => ThemeKind::Dark,
    };
    let demo = std::env::var("CRABBY_EDIT_DEMO").is_ok() || args.iter().any(|a| a == "--demo");
    let mut app = if demo { demo_app(kind) } else { App::new(kind) };
    if let Some(lang) = &cli_lang {
        app.lang = lang.clone();
    }
    if demo && std::env::var_os("CRABBY_EDIT_DEPTH").is_some() {
        // Screenshot QA for multi-cursor + folding: select every
        // "CrabbyEditor" occurrence, fold the impl block.
        app.find_open = false;
        app.focus = Focus::Editor;
        let off = app.editor.doc().text.find("CrabbyEditor").unwrap_or(0);
        app.editor.doc_mut().move_to(off + 2, false);
        app.editor.doc_mut().select_all_occurrences();
        let folds = compute_folds(app.editor.doc());
        if let Some(f) = folds.iter().find(|f| f.start_line == 10) {
            let f = *f;
            app.editor.doc_mut().folds.toggle_range(&f);
        }
        app.status =
            "Multi-cursor: every 'CrabbyEditor' selected · impl folded · Ctrl+Shift+D adds one"
                .into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_FOLDING").is_some() {
        // Screenshot QA for folding depth: region + bracket +
        // nested brace folds collapsed, one block left open.
        app.find_open = false;
        app.focus = Focus::Editor;
        let sample = "// Crabby Text Editor \u{2014} folding depth\nuse std::path::{Path, PathBuf};\n\n// region setup\nconst MAX_TABS: usize = 24;\nconst THEMES: [&str; 3] = [\n    \"light\",\n    \"dark\",\n    \"glass\",\n];\n// endregion\n\npub struct CrabbyEditor {\n    tabs: Vec<Document>,\n    active: usize,\n}\n\nimpl CrabbyEditor {\n    pub fn open(&mut self, path: PathBuf) -> Result<usize, String> {\n        let text = std::fs::read_to_string(&path)\n            .map_err(|e| format!(\"cannot open {}: {e}\", path.display()))?;\n        self.tabs.push(Document::from_path(path, text));\n        self.active = self.tabs.len() - 1;\n        Ok(self.active)\n    }\n\n    pub fn find(&mut self, query: &str) -> usize {\n        let count = self.doc().find_all(query, false, false).len();\n        println!(\"crabby found {count} matches for {query:?}\");\n        count\n    }\n}\n\nfn main() {\n    let mut editor = CrabbyEditor::new();\n    editor.open(\"notes.md\".into()).expect(\"open\");\n}\n";
        app.editor.tabs[0] = crabby_text_editor::Document::from_path(
            PathBuf::from("crabby_editor.rs"),
            sample.into(),
        );
        app.editor.active = 0;
        let folds = compute_folds(app.editor.doc());
        // Collapse the region (line 3), the impl block and the
        // struct; leave main() open with the caret in it.
        for start in [3usize, 12, 17] {
            if let Some(f) = folds.iter().find(|f| f.start_line == start) {
                let f = *f;
                app.editor.doc_mut().folds.toggle_range(&f);
            }
        }
        let off = app.editor.doc().offset_of(34, 4);
        app.editor.doc_mut().move_to(off, false);
        app.status =
            "Folding: region + struct + impl collapsed \u{b7} Ctrl+Alt+[ fold all \u{b7} folds persist per file"
                .into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_GOTO").is_some() {
        app.find_open = false;
        app.run_action(Action::Goto);
        app.goto_text = "12:5".into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_A11Y").is_some() {
        app.chrome_focus = true;
        app.status =
            "Chrome focus — Tab/arrows move, Enter activates, F6/Esc back to editor".into();
    }
    // Session persistence: settings + recent always restore;
    // tabs restore only when no files were named on the command
    // line. Demo mode never touches the real session file.
    if !demo {
        app.session_path = match std::env::var("CRABBY_EDIT_SESSION").as_deref() {
            Ok("off") => None,
            Ok(path) => Some(PathBuf::from(path)),
            Err(_) => default_session_path(),
        };
        if let Some(path) = app.session_path.clone() {
            match SessionState::load_from(&path) {
                Ok(state) => {
                    let has_files = !cli_files.is_empty();
                    app.status = app.restore_session(state, !has_files);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    // Corrupt/oversized session: preserve the
                    // file (it may hold the only copy of
                    // unsaved buffers) instead of letting the
                    // periodic save clobber it. Persistence is
                    // off for this run; the file is untouched.
                    app.session_path = None;
                    app.status = format!(
                        "Session not restored: {e} (file preserved; persistence off this run)"
                    );
                }
            }
        }
    }
    if demo && std::env::var_os("CRABBY_EDIT_RECOVERED").is_some() {
        // Screenshot QA: a recovered unsaved buffer, clearly
        // labelled as not yet on disk.
        app.find_open = false;
        app.focus = Focus::Editor;
        app.editor.active = 2;
        app.status =
            "Session restored \u{b7} 3 tabs \u{b7} 1 unsaved buffer recovered (not yet saved to disk)"
                .into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_FIND").is_some() {
        // Screenshot QA: find/replace card with case-sensitive and
        // whole-word toggles on, matches highlighted in the editor.
        app.find_open = true;
        app.find_query = "CrabbyEditor".into();
        app.replace_text = "CrabbyText".into();
        app.case_sensitive = true;
        app.whole_word = true;
        app.focus = Focus::Replace;
        app.do_find(true);
        app.status =
            "Find/replace \u{b7} case-sensitive \u{b7} whole word \u{b7} Enter replaces one".into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_SNIPPET").is_some() {
        // Screenshot QA: a Tab-expanded `fn` snippet with its first
        // placeholder selected and more tab-stops queued.
        app.find_open = false;
        app.focus = Focus::Editor;
        app.editor.tabs[0] = crabby_text_editor::Document::from_path(
            PathBuf::from("snippet.rs"),
            "// Crabby Text Editor \u{2014} snippets\nfn".into(),
        );
        app.editor.active = 0;
        let end = app.editor.doc().text.len();
        app.editor.doc_mut().move_to(end, false);
        let expanded = try_expand_snippet(&mut app);
        debug_assert!(expanded, "demo fn snippet must expand");
    }
    if demo && std::env::var_os("CRABBY_EDIT_OPEN").is_some() {
        // Screenshot QA: the open-file path card over the editor.
        app.find_open = false;
        app.run_action(Action::Open);
        app.path_text = "~/notes.md".into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_LSP").is_some() {
        // Screenshot QA: Problems panel + squiggles + hover card
        // with clearly-labelled sample diagnostics (no server).
        app.find_open = false;
        app.focus = Focus::Editor;
        let diag =
            |line: u32, start: u32, end: u32, severity, code: &str, message: &str| LspDiagnostic {
                range: LspRange {
                    start: LspPosition {
                        line,
                        character: start,
                    },
                    end: LspPosition {
                        line,
                        character: end,
                    },
                },
                severity,
                code: Some(code.into()),
                source: Some("sample".into()),
                message: message.into(),
            };
        app.lsp_diags = vec![
            diag(
                12,
                19,
                33,
                LspSeverity::Error,
                "E0308",
                "mismatched types: expected String, found Result",
            ),
            diag(
                19,
                11,
                15,
                LspSeverity::Warning,
                "dead_code",
                "function `find` is never used",
            ),
            diag(
                5,
                11,
                23,
                LspSeverity::Information,
                "hint",
                "consider deriving Debug for CrabbyEditor",
            ),
        ];
        app.lsp_label = Some("sample diagnostics (demo, no server)".into());
        app.lsp_hover = Some(
            "pub fn open(&mut self, path: PathBuf) -> Result<usize, String>\n\nOpen a file in a new tab and return its index.".into(),
        );
        app.status =
            "LSP demo \u{b7} sample diagnostics \u{b7} Ctrl+Space completion \u{b7} F12 definition"
                .into();
    }
    if demo {
        apply_render_state(
            &mut app,
            std::env::var("CRABBY_EDIT_RENDER_STATE").ok().as_deref(),
        );
    }
    if demo && std::env::var_os("CRABBY_EDIT_FORMAT").is_some() {
        // Screenshot QA: a document just formatted via LSP
        // (sample result, no server), caret kept in place.
        app.find_open = false;
        app.focus = Focus::Editor;
        let sample = "// Crabby Text Editor \u{2014} LSP formatting\nuse std::path::{Path, PathBuf};\n\npub struct CrabbyEditor {\n    tabs: Vec<Document>,\n    active: usize,\n}\n\nimpl CrabbyEditor {\n    pub fn open(&mut self, path: PathBuf) -> Result<usize, String> {\n        let text = std::fs::read_to_string(&path)\n            .map_err(|e| format!(\"cannot open {}: {e}\", path.display()))?;\n        self.tabs.push(Document::from_path(path, text));\n        self.active = self.tabs.len() - 1;\n        Ok(self.active)\n    }\n\n    pub fn find(&mut self, query: &str) -> usize {\n        let count = self.doc().find_all(query, false, false).len();\n        println!(\"crabby found {count} matches for {query:?}\");\n        count\n    }\n}\n";
        app.editor.tabs[0] = crabby_text_editor::Document::from_path(
            PathBuf::from("crabby_editor.rs"),
            sample.into(),
        );
        app.editor.active = 0;
        let off = app.editor.doc().offset_of(12, 12);
        app.editor.doc_mut().move_to(off, false);
        app.lsp_label = Some("sample formatting (demo, no server)".into());
        app.status =
            "Formatted document \u{b7} 6 edits \u{b7} Ctrl+Z to undo \u{b7} Shift+Alt+F formats selection or document"
                .into();
    }
    if demo && std::env::var_os("CRABBY_EDIT_REFS").is_some() {
        // Screenshot QA: find-all-references panel with
        // clearly-labelled sample results (no server). Rows
        // point at the demo document's real `open` occurrences
        // plus a second file, previews from the demo text.
        app.find_open = false;
        app.focus = Focus::Editor;
        app.editor.active = 0;
        let row = |uri: &str, file: &str, line: u32, start: u32, preview: &str| RefRow {
            location: LspLocation {
                uri: uri.into(),
                range: LspRange {
                    start: LspPosition {
                        line,
                        character: start,
                    },
                    end: LspPosition {
                        line,
                        character: start + 4,
                    },
                },
            },
            file_label: file.into(),
            preview: preview.into(),
        };
        app.lsp_refs = Some(RefsPanel {
            symbol: "open".into(),
            rows: vec![
                row(
                    "file:///crabby_editor.rs",
                    "crabby_editor.rs",
                    11,
                    11,
                    "pub fn open(&mut self, path: PathBuf) -> Result<usize, String> {",
                ),
                row(
                    "file:///crabby_editor.rs",
                    "crabby_editor.rs",
                    35,
                    11,
                    "editor.open(\"notes.md\".into()).expect(\"open\");",
                ),
                row(
                    "file:///main.rs",
                    "main.rs",
                    18,
                    4,
                    "shell.open(path.clone())?;",
                ),
                row(
                    "file:///main.rs",
                    "main.rs",
                    42,
                    4,
                    "editor.open(recent[0].clone()).expect(\"recent file\");",
                ),
                row(
                    "file:///tests/editor.rs",
                    "editor.rs",
                    7,
                    4,
                    "let idx = editor.open(\"a.rs\".into()).unwrap();",
                ),
            ],
            selected: 1,
            scroll: 0,
            truncated: false,
        });
        let off = app.editor.doc().offset_of(35, 15);
        app.editor.doc_mut().move_to(off, false);
        app.editor.doc_mut().anchor = app.editor.doc().offset_of(35, 11);
        app.lsp_label = Some("sample references (demo, no server)".into());
        app.status =
            "5 references to 'open' in 3 files \u{b7} Up/Down + Enter to jump \u{b7} Esc closes"
                .into();
    }

    if demo && std::env::var_os("CRABBY_EDIT_RENAME").is_some() {
        // Screenshot QA: F2 rename prompt with a clearly-labelled
        // sample (no server); `open` selected at its definition.
        app.find_open = false;
        app.editor.active = 0;
        let start = app.editor.doc().offset_of(11, 11);
        let end = app.editor.doc().offset_of(11, 15);
        app.editor.doc_mut().move_to(end, false);
        app.editor.doc_mut().anchor = start;
        app.editor.doc_mut().reseed_multi();
        app.rename = Some(RenamePrompt {
            old: "open".into(),
            uri: "file:///crabby_editor.rs".into(),
            position: LspPosition {
                line: 11,
                character: 13,
            },
            text_hash: rename_text_hash(&app.editor.doc().text),
        });
        app.rename_text = "open_document".into();
        app.focus = Focus::Rename;
        app.lsp_label = Some("sample rename (demo, no server)".into());
        app.status =
            "Rename 'open' \u{2014} Enter renames across files (tabs stay unsaved), Esc cancels"
                .into();
    }
    if let Some(lang) = &cli_lang {
        // Explicit --locale wins over demo render states too.
        app.lang = lang.clone();
    }
    for arg in &cli_files {
        let path = PathBuf::from(arg);
        match app.editor.open_path(path.clone()) {
            Ok(_) => {
                app.stamp_file(&path);
                app.note_recent(path);
                app.apply_remembered_folds();
            }
            Err(e) => app.status = e,
        }
    }
    if !demo {
        app.lsp_start();
    }
    let ui_text = Text::ui();
    let mono = Text::mono();

    if let Ok(path) = std::env::var("CRABBY_EDIT_RENDER") {
        let (w, h) = (1280u32, 800u32);
        ensure_visible(&mut app, w as f32, h as f32, &mono);
        let mut fb = Framebuffer::new(w, h);
        draw(
            &mut app, &ui_text, &mono, &mut fb, w as f32, h as f32, 1.0, true,
        );
        if app.chrome_focus {
            app.a11y.focus("act:save");
            draw(
                &mut app, &ui_text, &mono, &mut fb, w as f32, h as f32, 1.0, true,
            );
        }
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
        title: "Crabby Text Editor".into(),
        width: 1280,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-text-editor: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Text Editor"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let start = Instant::now();
    let mut last_blink = true;
    let mut dirty = true;
    loop {
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if app.last_external_check.elapsed() > Duration::from_secs(2)
            && app.check_external_changes()
        {
            dirty = true;
        }
        if app.lsp_poll() {
            dirty = true;
        }
        if app.lsp_semantic_tick() {
            dirty = true;
        }
        if app.session_path.is_some() && app.last_session_save.elapsed() > Duration::from_secs(10) {
            // Recovery copy stays fresh while editing, not only
            // on a clean quit.
            app.save_session();
        }
        let blink_on = (start.elapsed().as_millis() / 530) % 2 == 0;
        if blink_on != last_blink {
            last_blink = blink_on;
            dirty = true;
        }
        match window.next_event(Duration::from_millis(120)) {
            Some(Event::Close) => {
                if app.editor.any_dirty() && !app.pending_quit {
                    app.pending_quit = true;
                    app.status = "Unsaved changes — close again to discard".into();
                    dirty = true;
                } else {
                    app.save_session();
                    break;
                }
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if app.minimap_drag {
                    if let Some(strip) = minimap_rect(&app, w as f32, h as f32) {
                        minimap_jump(&mut app, strip, y as f32);
                    }
                }
                if app.dragging {
                    if let Some((off, upstream)) =
                        offset_at(&app, &mono, w as f32, h as f32, x as f32, y as f32)
                    {
                        app.editor.doc_mut().cursor = off;
                        app.wrap_upstream = upstream.then_some(off);
                        app.wrap_goal = None;
                    }
                }
                dirty = true;
            }
            Some(Event::MouseUp { .. }) => {
                app.dragging = false;
                app.minimap_drag = false;
            }
            Some(Event::Wheel { x, y, delta_y, .. }) => {
                if app.focus == Focus::Palette
                    || app.path_mode.is_some()
                    || app.goto_open
                    || app.rename.is_some()
                {
                    continue; // modal card open: scroll is inert
                }
                let over_refs = refs_panel_rect(&app, w as f32, h as f32)
                    .is_some_and(|panel| panel.contains(Point::new(x as f32, y as f32)));
                if over_refs {
                    if let Some(panel) = &mut app.lsp_refs {
                        let max = panel.rows.len().saturating_sub(1);
                        let next = (panel.scroll as isize + (delta_y * 3.0).round() as isize)
                            .clamp(0, max as isize);
                        panel.scroll = next as usize;
                    }
                    dirty = true;
                    continue;
                }
                let over_outline = outline_rect(&app, w as f32, h as f32)
                    .is_some_and(|panel| panel.contains(Point::new(x as f32, y as f32)));
                if over_outline {
                    let max = app.editor.doc().outline().len().saturating_sub(1);
                    let next = (app.outline_scroll as isize + (delta_y * 3.0).round() as isize)
                        .clamp(0, max as isize);
                    app.outline_scroll = next as usize;
                } else {
                    let folds = compute_folds(app.editor.doc());
                    let vis = app
                        .editor
                        .doc()
                        .folds
                        .visible_lines(&folds, app.editor.doc().line_count());
                    let cur = vis
                        .iter()
                        .position(|&l| l >= app.editor.doc().scroll_line)
                        .unwrap_or(0);
                    let next = (cur as isize + (delta_y * 3.0).round() as isize)
                        .clamp(0, vis.len().saturating_sub(1) as isize);
                    app.editor.doc_mut().scroll_line = vis[next as usize];
                    app.editor.doc_mut().scroll_seg = 0;
                }
                dirty = true;
            }
            Some(Event::DropFiles { paths, .. }) => {
                for path in paths {
                    match app.editor.open_path(path.clone()) {
                        Ok(_) => {
                            app.stamp_file(&path);
                            app.note_recent(path);
                            app.apply_remembered_folds();
                        }
                        Err(e) => app.status = e,
                    }
                }
                dirty = true;
            }
            Some(Event::PasteText(s)) => {
                if app.chrome_focus
                    && !matches!(
                        app.a11y.focused_id(),
                        Some(
                            "find-field"
                                | "replace-field"
                                | "path-field"
                                | "goto-field"
                                | "rename-field"
                                | "palette-field"
                        )
                    )
                {
                    // Chrome traversal: paste does not edit.
                } else {
                    match app.focus {
                        Focus::Editor => {
                            app.editor.doc_mut().multi_insert(&s.replace("\r\n", "\n"))
                        }
                        Focus::Find => app.find_query.push_str(s.trim()),
                        Focus::Replace => app.replace_text.push_str(s.trim()),
                        Focus::Path => {
                            app.path_text.push_str(s.trim());
                            app.pending_overwrite = None;
                        }
                        Focus::Goto => app.goto_text.push_str(s.trim()),
                        Focus::Rename => app.rename_text.push_str(s.trim()),
                        Focus::Palette => {
                            app.palette_query.push_str(s.trim());
                            app.palette_selected = 0;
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
                let pt = Point::new(x as f32, y as f32);
                handle_click(&mut app, &mono, w as f32, h as f32, pt, modifiers);
                dirty = true;
            }
            Some(Event::Text(s)) => {
                let clean: String = s.chars().filter(|c| *c >= ' ' && *c != '\u{7f}').collect();
                if app.chrome_focus
                    && !matches!(
                        app.a11y.focused_id(),
                        Some(
                            "find-field"
                                | "replace-field"
                                | "path-field"
                                | "goto-field"
                                | "rename-field"
                        )
                    )
                {
                    // Chrome traversal: typing does not edit.
                } else if !clean.is_empty() {
                    match app.focus {
                        Focus::Editor => app.editor.doc_mut().multi_insert(&clean),
                        Focus::Find => {
                            app.find_query.push_str(&clean);
                            app.do_find(true);
                        }
                        Focus::Replace => app.replace_text.push_str(&clean),
                        Focus::Path => {
                            app.path_text.push_str(&clean);
                            app.pending_overwrite = None;
                        }
                        Focus::Goto => app.goto_text.push_str(&clean),
                        Focus::Rename => app.rename_text.push_str(&clean),
                        Focus::Palette => {
                            app.palette_query.push_str(&clean);
                            app.palette_selected = 0;
                        }
                    }
                    app.pending_quit = false;
                    dirty = true;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                if handle_key(&mut app, key, modifiers, &mut window) {
                    app.save_session();
                    break; // quit confirmed
                }
                dirty = true;
            }
            _ => {}
        }
        if dirty {
            if app.lsp.is_some() {
                app.lsp_sync_active();
            }
            ensure_visible(&mut app, w as f32, h as f32, &mono);
            let doc = app.editor.doc();
            window.set_title(&format!(
                "{}{} — Crabby Text Editor",
                if doc.dirty { "● " } else { "" },
                doc.title()
            ));
            let area = editor_rect(&app, w as f32, h as f32);
            window.set_text_input_rect(Some((area.x(), area.y(), area.width(), area.height())));
            window.set_cursor(if area.contains(app.hover) {
                CursorShape::Text
            } else {
                CursorShape::Default
            });
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(
                &mut app, &ui_text, &mono, &mut fb, w as f32, h as f32, scale, blink_on,
            );
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
    lsp_shutdown(&mut app);
}

fn lsp_shutdown(app: &mut App) {
    if let Some(mut client) = app.lsp.take() {
        client.shutdown(Duration::from_secs(2));
    }
}

fn minimap_jump(app: &mut App, strip: Rect, y: f32) {
    let inner_y = strip.y() + 8.0;
    let inner_h = (strip.height() - 16.0).max(1.0);
    let frac = ((y - inner_y) / inner_h).clamp(0.0, 1.0);
    let doc = app.editor.doc_mut();
    let target = (frac * doc.line_count() as f32).floor() as usize;
    doc.scroll_line = target.min(doc.line_count().saturating_sub(1));
    doc.scroll_seg = 0;
    app.focus = Focus::Editor;
}

fn handle_click(app: &mut App, mono: &Text, w: f32, h: f32, pt: Point, modifiers: Modifiers) {
    let hit = app.hits.hit(pt).map(str::to_string);
    if let Some(id) = &hit {
        app.a11y.pointer_focus(id);
        if id == "editor-surface" {
            app.chrome_focus = false;
        }
    }
    // Modal cards capture clicks. The palette's rows are the
    // one clickable modal surface: dispatch them through
    // activate() like keyboard/AT. Everything else — tabs,
    // toolbar, find card, outline, minimap, caret placement —
    // is inert while a modal (palette included) is open; the
    // old guard sat below the tab/toolbar/find geometry and
    // omitted the palette entirely.
    if app.focus == Focus::Palette {
        if let Some(id) = &hit {
            if id.starts_with("palette:") {
                app.activate(id);
            }
        }
        return;
    }
    if app.path_mode.is_some() || app.goto_open || app.rename.is_some() {
        return;
    }
    // Tabs + new-tab button.
    let tabs = tab_rects(app, w);
    for (i, rect) in tabs.iter().enumerate() {
        if rect.contains(pt) {
            if pt.x >= rect.right() - 30.0 && i == app.editor.active {
                app.request_close(i);
            } else {
                app.editor.active = i;
                app.focus = Focus::Editor;
                app.pending_close = None;
                app.pending_overwrite = None;
            }
            return;
        }
    }
    if let Some(last) = tabs.last() {
        if Rect::new(last.right() + 6.0, 7.0, 34.0, 32.0).contains(pt) {
            app.run_action(Action::New);
            return;
        }
    }
    for (rect, action, _) in toolbar_buttons(w, &app.lang) {
        if rect.contains(pt) {
            app.run_action(action);
            return;
        }
    }
    if app.find_open {
        let (card, find_f, repl_f, buttons) =
            find_layout(editor_rect(app, w, h).right(), &app.lang);
        if find_f.contains(pt) {
            app.focus = Focus::Find;
            return;
        }
        if repl_f.contains(pt) {
            app.focus = Focus::Replace;
            return;
        }
        for (rect, action, _) in buttons {
            if rect.contains(pt) {
                app.run_action(action);
                return;
            }
        }
        if card.contains(pt) {
            return;
        }
    }
    if let Some(panel_rect) = refs_panel_rect(app, w, h) {
        if panel_rect.contains(pt) {
            if pt.y >= panel_rect.y() + REFS_HEAD_H {
                let vi = ((pt.y - panel_rect.y() - REFS_HEAD_H) / REFS_ROW_H).floor() as usize;
                if vi < REFS_VISIBLE_ROWS {
                    let start = app.lsp_refs.as_ref().map(refs_window_start).unwrap_or(0);
                    app.lsp_refs_jump(start + vi);
                }
            }
            return;
        }
    }
    if let Some(panel) = outline_rect(app, w, h) {
        if panel.contains(pt) {
            let items = app.editor.doc().outline();
            let rows_visible = ((panel.height() - OUTLINE_HEAD_H - 8.0) / OUTLINE_ROW_H)
                .floor()
                .max(1.0) as usize;
            let (cur_line, _) = app.editor.doc().line_col(app.editor.doc().cursor);
            let current = app.editor.doc().outline_index_at(&items, cur_line);
            let mut start = app.outline_scroll.min(items.len().saturating_sub(1));
            if let Some(cur) = current {
                if cur < start {
                    start = cur;
                } else if cur >= start + rows_visible {
                    start = cur + 1 - rows_visible;
                }
            }
            if pt.y >= panel.y() + OUTLINE_HEAD_H {
                let vi = ((pt.y - panel.y() - OUTLINE_HEAD_H) / OUTLINE_ROW_H).floor() as usize;
                if let Some(item) = items.get(start + vi) {
                    let (line, name) = (item.line, item.name.clone());
                    let doc = app.editor.doc_mut();
                    let indent = doc
                        .line_text(line)
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .count();
                    let off = doc.offset_of(line, indent);
                    doc.move_to(off, false);
                    app.reveal_caret();
                    app.editor.doc_mut().scroll_line = line.saturating_sub(3);
                    app.focus = Focus::Editor;
                    app.status = format!("{name} — line {}", line + 1);
                }
            }
            return;
        }
    }
    if let Some(strip) = minimap_rect(app, w, h) {
        if strip.contains(pt) {
            app.minimap_drag = true;
            minimap_jump(app, strip, pt.y);
            return;
        }
    }
    // Gutter click on a foldable line toggles its fold.
    {
        let area = editor_rect(app, w, h);
        let doc = app.editor.doc();
        let char_w = mono.width("M", app.font_size).max(1.0);
        let digits = format!("{}", doc.line_count()).len().max(3);
        let gutter_w = digits as f32 * char_w + 26.0;
        if area.contains(pt) && pt.x < gutter_w {
            if let Some((off, _)) = offset_at(app, mono, w, h, gutter_w + 20.0, pt.y) {
                let (line, _) = doc.line_col(off);
                let folds = compute_folds(doc);
                if let Some(f) = folds.iter().find(|f| f.start_line == line) {
                    let f = *f;
                    let collapsed = app.editor.doc_mut().folds.toggle_range(&f);
                    app.status = if collapsed {
                        format!("Folded block at line {}", line + 1)
                    } else {
                        format!("Unfolded block at line {}", line + 1)
                    };
                    return;
                }
            }
        }
    }
    if let Some((off, upstream)) = offset_at(app, mono, w, h, pt.x, pt.y) {
        app.focus = Focus::Editor;
        app.wrap_upstream = upstream.then_some(off);
        app.wrap_goal = None;
        if modifiers.alt {
            let n = app.editor.doc_mut().add_caret_at(off);
            app.status = format!("{n} cursors (Esc to collapse)");
            return;
        }
        let now = Instant::now();
        let double = matches!(app.last_click, Some((t, o)) if now.duration_since(t) < Duration::from_millis(400) && o.abs_diff(off) <= 2);
        app.last_click = Some((now, off));
        if double {
            app.editor.doc_mut().select_word_at(off);
            app.editor.doc_mut().reseed_multi();
        } else if modifiers.shift {
            app.editor.doc_mut().move_to(off, true);
            app.dragging = true;
        } else {
            app.editor.doc_mut().move_to(off, false);
            app.editor.doc_mut().reseed_multi();
            app.dragging = true;
        }
    }
}

/// True when the caret currently has upstream wrap affinity.
fn caret_upstream(app: &App) -> bool {
    app.wrap && app.wrap_upstream == Some(app.editor.doc().cursor)
}

/// Up/Down in wrap mode move by display row: within the
/// logical line's segments first, then to the neighbouring
/// visible line's nearest segment. The visual column inside
/// the segment is the goal, preserved across consecutive
/// moves (a short row clamps the landing to its end with
/// upstream affinity instead of skipping to the next row's
/// start, so every wrapped position is reachable and the
/// column returns on the next long row).
fn move_display_row(app: &mut App, delta: isize, extend: bool) {
    let step = delta.signum();
    for _ in 0..delta.unsigned_abs() {
        move_display_row_step(app, step, extend);
    }
}

fn move_display_row_step(app: &mut App, delta: isize, extend: bool) {
    use crabby_text_editor::wrap as w;
    let cols = app.wrap_cols.max(8);
    let doc = app.editor.doc();
    let (line, col) = doc.line_col(doc.cursor);
    let text = doc.line_text(line).to_string();
    let segs = w::wrap_line(&text, cols);
    let seg_idx = w::segment_for_col_affinity(&segs, col, caret_upstream(app));
    let (seg_start, _) = segs[seg_idx];
    let goal = match app.wrap_goal {
        Some((off, g)) if off == doc.cursor => g,
        _ => w::visual_width(&text, col) - w::visual_width(&text, seg_start),
    };
    let target_seg = seg_idx as isize + delta;
    let (target_line, target_text, target) =
        if target_seg >= 0 && (target_seg as usize) < segs.len() {
            (line, text.clone(), segs[target_seg as usize])
        } else {
            let folds = compute_folds(doc);
            let vis = doc.folds.visible_lines(&folds, doc.line_count());
            let Some(pos) = vis.iter().position(|&l| l == line) else {
                return;
            };
            let next = pos as isize + delta;
            if next < 0 || next as usize >= vis.len() {
                // Document edge: go to line start/end like
                // move_vertical does at the boundary.
                let doc = app.editor.doc_mut();
                let off = if delta < 0 {
                    doc.line_range(line).0
                } else {
                    doc.line_range(line).1
                };
                doc.move_to(off, extend);
                app.wrap_upstream = None;
                app.wrap_goal = None;
                return;
            }
            let nl = vis[next as usize];
            let ntext = doc.line_text(nl).to_string();
            let nsegs = w::wrap_line(&ntext, cols);
            let seg = if delta > 0 {
                nsegs[0]
            } else {
                *nsegs.last().unwrap()
            };
            (nl, ntext, seg)
        };
    let target_col = w::col_at_goal(&target_text, target, goal);
    let off = app.editor.doc().offset_of(target_line, target_col);
    app.editor.doc_mut().move_to(off, extend);
    app.wrap_upstream = if target_col == target.1 && target.1 < target_text.chars().count() {
        Some(off)
    } else {
        None
    };
    app.wrap_goal = Some((off, goal));
}

/// Home/End in wrap mode go to the display row's start/end
/// first, then to the logical line's (second press). End
/// lands with upstream affinity so the caret shows at the
/// row's visual end, not the next row's start.
fn wrap_home_end(app: &mut App, home: bool, extend: bool) {
    use crabby_text_editor::wrap as w;
    let cols = app.wrap_cols.max(8);
    let doc = app.editor.doc();
    let (line, col) = doc.line_col(doc.cursor);
    let text = doc.line_text(line).to_string();
    let segs = w::wrap_line(&text, cols);
    let seg_idx = w::segment_for_col_affinity(&segs, col, caret_upstream(app));
    let (seg_start, seg_end) = segs[seg_idx];
    app.wrap_goal = None;
    if home {
        app.wrap_upstream = None;
        if col > seg_start {
            let off = doc.offset_of(line, seg_start);
            app.editor.doc_mut().move_to(off, extend);
        } else {
            app.editor.doc_mut().move_home(extend);
        }
    } else if col < seg_end {
        let off = doc.offset_of(line, seg_end);
        app.editor.doc_mut().move_to(off, extend);
        app.wrap_upstream = if seg_end < text.chars().count() {
            Some(off)
        } else {
            None
        };
    } else {
        app.wrap_upstream = None;
        app.editor.doc_mut().move_end(extend);
    }
}

/// Returns true when the app should quit.
/// Tab-triggered snippet expansion: the word before the caret
/// must exactly match a built-in snippet prefix for the language.
fn try_expand_snippet(app: &mut App) -> bool {
    let doc = app.editor.doc();
    if doc.has_selection() || doc.multi.is_multi() {
        return false;
    }
    let before = &doc.text[..doc.cursor];
    let word: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if word.is_empty() {
        return false;
    }
    let Some(snippet) = by_prefix(doc.language(), &word) else {
        return false;
    };
    let doc = app.editor.doc_mut();
    doc.anchor = doc.cursor - word.len();
    let session = doc.expand_snippet(&snippet);
    app.status = format!(
        "Snippet {} — Tab for next placeholder, Esc to stop",
        snippet.name
    );
    app.snippet = if session.is_empty() {
        None
    } else {
        Some(session)
    };
    true
}

/// Returns true when the app should quit.
fn handle_key(
    app: &mut App,
    key: Key,
    m: Modifiers,
    window: &mut Box<dyn platform::Window>,
) -> bool {
    let primary = m.primary();
    if app.chrome_key(key, m) {
        return false;
    }
    if m.alt && !primary && matches!(key, Key::Char('z') | Key::Char('Z')) {
        app.run_action(Action::Wrap);
        return false;
    }
    // Shift+Alt+Right expands the selection (word -> string ->
    // brackets -> line -> paragraph -> document).
    if m.alt && m.shift && !primary && key == Key::Right && app.focus == Focus::Editor {
        app.run_command(Command::ExpandSelection);
        return false;
    }
    if m.alt && m.shift && !primary && key == Key::Left && app.focus == Focus::Editor {
        app.run_command(Command::ShrinkSelection);
        return false;
    }
    // Ctrl+K folding chord: the second key may carry Ctrl or not
    // (VS Code style). Anything unrecognised cancels the chord.
    if app.pending_chord {
        app.pending_chord = false;
        if matches!(key, Key::Char('i') | Key::Char('I')) {
            app.lsp_hover_at_caret();
            return false;
        }
        let (line, _) = app.editor.doc().line_col(app.editor.doc().cursor);
        let folds = compute_folds(app.editor.doc());
        let doc = app.editor.doc_mut();
        match key {
            Key::Char('0') => {
                let n = folds.len();
                doc.folds.fold_all(&folds);
                app.status = format!("Folded all {n} blocks (Ctrl+K Ctrl+J to unfold)");
            }
            Key::Char('j') | Key::Char('J') => {
                doc.folds.unfold_all();
                app.status = "Unfolded all".into();
            }
            Key::Char(c @ '1'..='5') => {
                let level = c as usize - '1' as usize;
                doc.folds.fold_level(&folds, level);
                app.status = format!("Folded level {} and deeper", level + 1);
            }
            Key::Char('[') => {
                let n = doc.folds.fold_recursive_at(&folds, line);
                app.status = if n > 0 {
                    format!(
                        "Folded {n} block{} recursively",
                        if n == 1 { "" } else { "s" }
                    )
                } else {
                    "No foldable block here".into()
                };
            }
            Key::Char(']') => {
                let n = doc.folds.unfold_recursive_at(&folds, line);
                app.status = if n > 0 {
                    format!(
                        "Unfolded {n} block{} recursively",
                        if n == 1 { "" } else { "s" }
                    )
                } else {
                    "Nothing folded here".into()
                };
            }
            _ => app.status = "Chord cancelled".into(),
        }
        return false;
    }
    // Code-action popup captures navigation keys, like the
    // completion popup; any other key dismisses it.
    if app.lsp_actions.is_some() && app.focus == Focus::Editor {
        match key {
            Key::Down | Key::Up => {
                if let Some((items, selected)) = &mut app.lsp_actions {
                    let n = items.len();
                    *selected = if key == Key::Down {
                        (*selected + 1) % n
                    } else {
                        (*selected + n - 1) % n
                    };
                }
                return false;
            }
            Key::Enter | Key::Tab => {
                app.lsp_accept_code_action();
                return false;
            }
            Key::Escape => {
                app.lsp_actions = None;
                app.status = "Code actions cancelled".into();
                return false;
            }
            _ => app.lsp_actions = None,
        }
    }
    // LSP completion popup captures navigation keys.
    if app.lsp_completion.is_some() && app.focus == Focus::Editor {
        match key {
            Key::Down | Key::Up => {
                if let Some((items, selected)) = &mut app.lsp_completion {
                    let n = items.len();
                    *selected = if key == Key::Down {
                        (*selected + 1) % n
                    } else {
                        (*selected + n - 1) % n
                    };
                }
                return false;
            }
            Key::Enter | Key::Tab => {
                app.lsp_accept_completion();
                return false;
            }
            Key::Escape => {
                app.lsp_completion = None;
                app.status = "Completion cancelled".into();
                return false;
            }
            _ => app.lsp_completion = None,
        }
    }
    // References panel captures navigation keys; Enter jumps
    // and keeps the panel open for walking the list. Any other
    // key closes it and is then handled normally (the results
    // describe the text as queried, so editing dismisses them).
    if app.lsp_refs.is_some() && app.focus == Focus::Editor {
        match key {
            Key::Down | Key::Up | Key::PageDown | Key::PageUp | Key::Home | Key::End => {
                if let Some(panel) = &mut app.lsp_refs {
                    let last = panel.rows.len().saturating_sub(1);
                    panel.selected = match key {
                        Key::Down => (panel.selected + 1).min(last),
                        Key::Up => panel.selected.saturating_sub(1),
                        Key::PageDown => (panel.selected + REFS_VISIBLE_ROWS).min(last),
                        Key::PageUp => panel.selected.saturating_sub(REFS_VISIBLE_ROWS),
                        Key::Home => 0,
                        _ => last,
                    };
                    panel.scroll = refs_window_start(panel);
                }
                return false;
            }
            Key::Enter => {
                let index = app.lsp_refs.as_ref().map(|p| p.selected).unwrap_or(0);
                app.lsp_refs_jump(index);
                return false;
            }
            Key::Escape => {
                app.lsp_refs = None;
                app.status = "References closed".into();
                return false;
            }
            _ => app.lsp_refs = None,
        }
    }
    // Shift+Alt+F formats via LSP (selection or document), even
    // while a find/path field is focused, like VS Code. Char case
    // varies by platform backend, so accept both.
    if m.alt && m.shift && matches!(key, Key::Char('f') | Key::Char('F')) {
        app.lsp_format();
        return false;
    }
    // Command palette navigation.
    if app.focus == Focus::Palette && !primary {
        match key {
            Key::Down | Key::Up => {
                let n = palette_matches(&app.palette_query, &app.lang).len();
                if n > 0 {
                    app.palette_selected = if key == Key::Down {
                        (app.palette_selected + 1).min(n - 1)
                    } else {
                        app.palette_selected.saturating_sub(1)
                    };
                }
                return false;
            }
            Key::Enter => {
                let matches = palette_matches(&app.palette_query, &app.lang);
                if let Some(&idx) = matches.get(app.palette_selected) {
                    app.run_command(COMMANDS[idx].0);
                } else {
                    app.focus = Focus::Editor;
                    app.status = "No matching command".into();
                }
                return false;
            }
            _ => {}
        }
    }
    // Field editing for find/replace/path.
    if app.focus != Focus::Editor && !primary {
        let field = match app.focus {
            Focus::Find => &mut app.find_query,
            Focus::Replace => &mut app.replace_text,
            Focus::Path => &mut app.path_text,
            Focus::Goto => &mut app.goto_text,
            Focus::Rename => &mut app.rename_text,
            Focus::Palette => &mut app.palette_query,
            Focus::Editor => unreachable!(),
        };
        match key {
            Key::Backspace => {
                field.pop();
                if app.focus == Focus::Path {
                    app.pending_overwrite = None;
                }
                if app.focus == Focus::Find {
                    app.do_find(true);
                }
                if app.focus == Focus::Palette {
                    app.palette_selected = 0;
                }
                return false;
            }
            Key::Enter => {
                match app.focus {
                    Focus::Find => app.do_find(!m.shift),
                    Focus::Replace => app.run_action(Action::ReplaceOne),
                    Focus::Path => app.submit_path(),
                    Focus::Goto => app.submit_goto(),
                    Focus::Rename => app.submit_rename(),
                    Focus::Palette => {}
                    Focus::Editor => {}
                }
                return false;
            }
            Key::Escape => {
                if app.focus == Focus::Path {
                    app.path_mode = None;
                    app.pending_overwrite = None;
                } else if app.focus == Focus::Goto {
                    app.goto_open = false;
                } else if app.focus == Focus::Rename {
                    app.rename = None;
                    app.status = "Rename cancelled".into();
                } else if app.focus == Focus::Palette {
                    app.status = "Palette cancelled".into();
                } else {
                    app.find_open = false;
                }
                app.focus = Focus::Editor;
                return false;
            }
            Key::Tab => {
                app.focus = match app.focus {
                    Focus::Find => Focus::Replace,
                    Focus::Replace => Focus::Find,
                    other => other,
                };
                return false;
            }
            _ => return false,
        }
    }

    if primary {
        match key {
            Key::Char('n') | Key::Char('t') => app.run_action(Action::New),
            Key::Char('o') if m.shift => app.run_action(Action::Outline),
            Key::Char('o') => app.run_action(Action::Open),
            Key::Char('s') if m.shift => {
                app.pending_overwrite = None;
                app.path_mode = Some(PathMode::SaveAs);
                app.path_text = app
                    .editor
                    .doc()
                    .path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                app.focus = Focus::Path;
            }
            Key::Char('s') if m.alt => app.save_all(),
            Key::Char('s') => app.save(),
            Key::Char('p') if m.shift => app.open_palette(),
            Key::Up if m.shift => app.run_command(Command::MoveLinesUp),
            Key::Down if m.shift => app.run_command(Command::MoveLinesDown),
            Key::Char('\\') if m.shift => app.run_command(Command::BracketMatch),
            Key::Char('w') => {
                let idx = app.editor.active;
                app.request_close(idx);
            }
            Key::Char('q') => {
                if app.editor.any_dirty() && !app.pending_quit {
                    app.pending_quit = true;
                    app.status = "Unsaved changes — Ctrl+Q again to discard".into();
                } else {
                    return true;
                }
            }
            Key::Space | Key::Char(' ') => app.lsp_complete_at_caret(),
            Key::Char('.') => app.lsp_code_actions_at_caret(),
            Key::Char('f') => app.run_action(Action::Find),
            Key::Char('g') => app.run_action(Action::Goto),
            Key::Char('h') => app.run_action(Action::Replace),
            Key::Char('z') if m.shift => {
                app.editor.doc_mut().redo();
                app.editor.doc_mut().reseed_multi();
            }
            Key::Char('z') => {
                app.editor.doc_mut().undo();
                app.editor.doc_mut().reseed_multi();
            }
            Key::Char('y') => {
                app.editor.doc_mut().redo();
                app.editor.doc_mut().reseed_multi();
            }
            Key::Char('a') => {
                app.editor.doc_mut().select_all();
                let doc = app.editor.doc();
                if doc.folds.collapsed_count() > 0 {
                    let folds = compute_folds(doc);
                    let hidden = doc.folds.hidden_line_count(&folds, doc.line_count());
                    app.status = format!("Selected all (includes {hidden} folded lines)");
                }
            }
            Key::Char('c') => {
                let sel = app.editor.doc().selected_text().to_string();
                if !sel.is_empty() {
                    window.set_clipboard_text(sel);
                    app.status = "Copied".into();
                }
            }
            Key::Char('x') => {
                let sel = app.editor.doc().selected_text().to_string();
                if !sel.is_empty() {
                    window.set_clipboard_text(sel);
                    app.editor.doc_mut().backspace();
                    app.status = "Cut".into();
                }
            }
            Key::Char('v') => window.request_clipboard_text(),
            Key::Char('/') => app.run_action(Action::Comment),
            Key::Char('d') if m.shift => {
                if app.editor.doc_mut().add_next_occurrence() {
                    app.status = format!(
                        "{} cursors (Esc to collapse)",
                        app.editor.doc().multi.count()
                    );
                } else {
                    app.status = "No more occurrences".into();
                }
            }
            Key::Char('d') => app.run_action(Action::Duplicate),
            Key::Char('l') if m.shift => {
                let n = app.editor.doc_mut().select_all_occurrences();
                app.status = format!("{n} cursors (Esc to collapse)");
            }
            Key::Up if m.alt => {
                if app.editor.doc_mut().add_cursor_vertical(-1) {
                    app.status = format!(
                        "{} cursors (Esc to collapse)",
                        app.editor.doc().multi.count()
                    );
                }
            }
            Key::Down if m.alt => {
                if app.editor.doc_mut().add_cursor_vertical(1) {
                    app.status = format!(
                        "{} cursors (Esc to collapse)",
                        app.editor.doc().multi.count()
                    );
                }
            }
            Key::Char('[') if m.alt => {
                let folds = compute_folds(app.editor.doc());
                let n = folds.len();
                app.editor.doc_mut().folds.fold_all(&folds);
                app.status = format!("Folded all {n} blocks (Ctrl+Alt+] to unfold)");
            }
            Key::Char(']') if m.alt => {
                app.editor.doc_mut().folds.unfold_all();
                app.status = "Unfolded all".into();
            }
            Key::Char('[') if m.shift => {
                let (line, _) = app.editor.doc().line_col(app.editor.doc().cursor);
                let folds = compute_folds(app.editor.doc());
                match app.editor.doc_mut().folds.toggle_at(&folds, line) {
                    Some(true) => app.status = "Folded (Ctrl+Shift+] to unfold)".into(),
                    Some(false) => app.status = "Unfolded".into(),
                    None => app.status = "No foldable block here".into(),
                }
            }
            Key::Char(']') if m.shift => {
                // Unfold at caret: if the caret line opens a
                // collapsed fold, open it; else open ancestors.
                let (line, _) = app.editor.doc().line_col(app.editor.doc().cursor);
                let folds = compute_folds(app.editor.doc());
                let doc = app.editor.doc_mut();
                let opened = if doc.folds.is_collapsed(line) {
                    doc.folds.toggle(line);
                    1
                } else {
                    doc.folds.reveal(&folds, line)
                };
                app.status = if opened > 0 {
                    "Unfolded".into()
                } else {
                    "Nothing folded here".into()
                };
            }
            Key::Char('k') if !m.shift => {
                app.pending_chord = true;
                app.status =
                    "Ctrl+K \u{2026} 0 fold all \u{b7} J unfold all \u{b7} 1-5 fold level \u{b7} [ ] fold/unfold recursively"
                        .into();
            }
            Key::Char('k') if m.shift => app.editor.doc_mut().delete_line(),
            Key::Char('=') | Key::Char('+') => app.run_action(Action::FontUp),
            Key::Char('-') => app.run_action(Action::FontDown),
            Key::Tab => app.editor.cycle(!m.shift),
            Key::Left => app.editor.doc_mut().move_word_left(m.shift),
            Key::Right => app.editor.doc_mut().move_word_right(m.shift),
            Key::Home => app.editor.doc_mut().move_to(0, m.shift),
            Key::End => {
                let end = app.editor.doc().text.len();
                app.editor.doc_mut().move_to(end, m.shift);
            }
            Key::Backspace => app.editor.doc_mut().delete_word_back(),
            Key::Delete => app.editor.doc_mut().delete_word_forward(),
            Key::Char('l') if !m.shift => {
                app.editor.doc_mut().select_line();
            }
            _ => {}
        }
        return false;
    }

    match key {
        Key::Enter => {
            // Auto-indent at every cursor, not a bare newline.
            app.editor.doc_mut().multi_insert_newline();
        }
        Key::Backspace => app.editor.doc_mut().multi_backspace(),
        Key::Delete => app.editor.doc_mut().multi_delete_forward(),
        Key::Tab if !m.shift && app.snippet.is_some() => {
            let mut session = app.snippet.take().unwrap();
            if session.advance(app.editor.doc_mut()) {
                app.snippet = Some(session);
                app.status = "Snippet: Tab for next placeholder".into();
            } else {
                app.status = "Snippet done".into();
            }
        }
        Key::Tab if !m.shift && try_expand_snippet(app) => {}
        Key::Tab => app.editor.doc_mut().indent(m.shift),
        Key::Escape => {
            if app.lsp_hover.take().is_some() {
                app.status = "Hover dismissed".into();
            } else if app.editor.doc().multi.is_multi() {
                app.editor.doc_mut().collapse_multi();
                app.status = "Single cursor".into();
            } else if app.snippet.is_some() {
                app.snippet = None;
                app.status = "Snippet cancelled".into();
            } else if app.find_open {
                app.run_action(Action::CloseFind);
            } else if app.editor.doc().has_selection() {
                let c = app.editor.doc().cursor;
                app.editor.doc_mut().move_to(c, false);
            }
        }
        Key::Left if app.editor.doc().multi.is_multi() => {
            let mut mc = std::mem::replace(
                &mut app.editor.doc_mut().multi,
                crabby_text_editor::MultiCursor::single(0, 0),
            );
            mc.move_horizontal(app.editor.doc_mut(), -1, m.shift);
            app.editor.doc_mut().multi = mc;
        }
        Key::Right if app.editor.doc().multi.is_multi() => {
            let mut mc = std::mem::replace(
                &mut app.editor.doc_mut().multi,
                crabby_text_editor::MultiCursor::single(0, 0),
            );
            mc.move_horizontal(app.editor.doc_mut(), 1, m.shift);
            app.editor.doc_mut().multi = mc;
        }
        Key::Left => app.editor.doc_mut().move_left(m.shift),
        Key::Right => app.editor.doc_mut().move_right(m.shift),
        Key::Up if app.editor.doc().multi.is_multi() => {
            app.editor.doc_mut().multi_move_vertical(-1, m.shift)
        }
        Key::Down if app.editor.doc().multi.is_multi() => {
            app.editor.doc_mut().multi_move_vertical(1, m.shift)
        }
        Key::Up if app.wrap => move_display_row(app, -1, m.shift),
        Key::Down if app.wrap => move_display_row(app, 1, m.shift),
        Key::Up => app.editor.doc_mut().move_vertical(-1, m.shift),
        Key::Down => app.editor.doc_mut().move_vertical(1, m.shift),
        Key::Home if app.wrap => wrap_home_end(app, true, m.shift),
        Key::End if app.wrap => wrap_home_end(app, false, m.shift),
        Key::Home => app.editor.doc_mut().move_home(m.shift),
        Key::End => app.editor.doc_mut().move_end(m.shift),
        Key::PageUp if app.wrap => move_display_row(app, -24, m.shift),
        Key::PageDown if app.wrap => move_display_row(app, 24, m.shift),
        Key::PageUp => app.editor.doc_mut().move_vertical(-24, m.shift),
        Key::PageDown => app.editor.doc_mut().move_vertical(24, m.shift),
        Key::F(2) => app.lsp_rename_at_caret(),
        Key::F(12) if m.shift => app.lsp_references_at_caret(),
        Key::F(12) => app.lsp_definition_at_caret(),
        Key::F(3) => {
            if app.find_open {
                app.do_find(!m.shift);
            }
        }
        _ => {}
    }
    false
}

#[cfg(test)]
mod a11y_tests {
    use super::*;

    fn drawn() -> App {
        let mut app = demo_app(ThemeKind::Dark);
        redraw(&mut app);
        app
    }
    fn redraw(app: &mut App) {
        let ui_text = Text::ui();
        let mono = Text::mono();
        let mut fb = Framebuffer::new(1280, 800);
        draw(app, &ui_text, &mono, &mut fb, 1280.0, 800.0, 1.0, true);
    }

    #[test]
    fn f6_chrome_traversal_and_activation_parity() {
        let mut app = drawn();
        // Plain Tab is not consumed outside chrome mode (indent).
        assert!(!app.chrome_key(Key::Tab, Modifiers::NONE));
        assert!(app.chrome_key(Key::F(6), Modifiers::NONE));
        assert!(app.chrome_focus);
        assert!(app.a11y.focused_id().is_some());
        // Traverse with redraws between keys, like the real loop.
        let mut seen = Vec::new();
        for _ in 0..24 {
            assert!(app.chrome_key(Key::Tab, Modifiers::NONE));
            redraw(&mut app);
            seen.push(app.a11y.focused_id().unwrap_or("").to_string());
        }
        assert!(seen.iter().any(|id| id.starts_with("tab:")), "{seen:?}");
        // Toolbar is one roving Tab stop; arrows reach Save.
        app.a11y.focus("act:new");
        assert!(app.chrome_key(Key::Right, Modifiers::NONE));
        assert!(app.chrome_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("act:save"));
        assert!(seen.iter().any(|id| id == "editor-surface"), "{seen:?}");
        // Arrow onto a tab selects it.
        app.a11y.focus("tab:0");
        assert!(app.chrome_key(Key::Right, Modifiers::NONE));
        redraw(&mut app);
        assert_eq!(app.editor.active, 1);
        // Enter on Outline toggles it through activate().
        let was = app.outline_open;
        app.a11y.focus("act:outline");
        assert!(app.chrome_key(Key::Enter, Modifiers::NONE));
        assert_eq!(app.outline_open, !was);
        // Alt access key reaches Save; Esc exits to the editor.
        assert!(app.chrome_key(
            Key::Char('s'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("act:save"));
        assert!(app.chrome_key(Key::Escape, Modifiers::NONE));
        assert!(!app.chrome_focus);
    }

    #[test]
    fn published_tree_named_roles_and_clean_audit() {
        let app = drawn();
        let (node, issues) = app
            .a11y
            .publish("Crabby Text Editor", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(issues.is_empty(), "{issues:?}");
        let node = node.expect("published tree");
        let mut flat = Vec::new();
        let mut stack = vec![&node];
        while let Some(n) = stack.pop() {
            flat.push(n);
            stack.extend(n.children.iter());
        }
        // Unique ids, every control named.
        let mut ids: Vec<&str> = flat.iter().filter_map(|n| n.action_id.as_deref()).collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total, "duplicate ids");
        assert!(flat.iter().all(|n| !n.name.trim().is_empty()));
        let role_of = |id: &str| {
            flat.iter()
                .find(|n| n.action_id.as_deref() == Some(id))
                .map(|n| ui::atspi::AtspiRole::from_role(n.role).name())
        };
        assert_eq!(role_of("tab:0"), Some("page tab"));
        assert_eq!(role_of("act:save"), Some("push button"));
        assert_eq!(role_of("find-field"), Some("entry"));
        assert_eq!(role_of("editor-surface"), Some("entry"));
        assert_eq!(role_of("status-bar"), Some("status bar"));
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn();
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "find-field".into(),
            text: "Mode".into(),
        });
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Editor tabs".into(),
            index: 2,
            mode: ui::SelectMode::Replace,
        });
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "act:toggle-case".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.find_query, "Mode");
        assert_eq!(app.editor.active, 2);
        assert!(app.case_sensitive);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn modal_path_card_registers_only_its_field() {
        let mut app = drawn();
        app.run_action(Action::Open);
        redraw(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert_eq!(ids, vec!["path-field"]);
    }

    #[test]
    fn palette_row_click_runs_command_and_modal_clicks_are_inert() {
        let mut app = drawn();
        let mono = Text::mono();
        app.open_palette();
        redraw(&mut app);
        // Clicking a tab or the editor while the palette is
        // open must not switch tabs or move the caret.
        let active = app.editor.active;
        let cursor = app.editor.doc().cursor;
        let tabs = tab_rects(&app, 1280.0);
        let other = tabs[(active + 1) % tabs.len()];
        handle_click(
            &mut app,
            &mono,
            1280.0,
            800.0,
            other.center(),
            Modifiers::NONE,
        );
        assert_eq!(app.editor.active, active);
        assert!(matches!(app.focus, Focus::Palette));
        handle_click(
            &mut app,
            &mono,
            1280.0,
            800.0,
            Point::new(200.0, 700.0),
            Modifiers::NONE,
        );
        assert_eq!(app.editor.doc().cursor, cursor);
        assert!(matches!(app.focus, Focus::Palette));
        // Clicking the "Toggle word wrap" row (COMMANDS[1])
        // runs it through activate() and closes the palette.
        let row = app
            .hits
            .entries()
            .find(|(_, id, _)| *id == "palette:1")
            .map(|(rect, _, _)| rect)
            .expect("palette row registered");
        let was_wrap = app.wrap;
        handle_click(
            &mut app,
            &mono,
            1280.0,
            800.0,
            row.center(),
            Modifiers::NONE,
        );
        assert_eq!(app.wrap, !was_wrap);
        assert!(matches!(app.focus, Focus::Editor));
    }

    #[test]
    fn path_modal_click_does_not_switch_tabs() {
        let mut app = drawn();
        let mono = Text::mono();
        app.run_action(Action::Open);
        redraw(&mut app);
        let active = app.editor.active;
        let tabs = tab_rects(&app, 1280.0);
        let other = tabs[(active + 1) % tabs.len()];
        handle_click(
            &mut app,
            &mono,
            1280.0,
            800.0,
            other.center(),
            Modifiers::NONE,
        );
        assert_eq!(app.editor.active, active);
        assert!(app.path_mode.is_some());
    }

    #[test]
    fn modal_rename_card_registers_only_its_field() {
        let mut app = drawn();
        app.rename = Some(RenamePrompt {
            old: "open".into(),
            uri: "file:///crabby_editor.rs".into(),
            position: LspPosition {
                line: 11,
                character: 13,
            },
            text_hash: rename_text_hash(&app.editor.doc().text),
        });
        app.rename_text = "open_document".into();
        app.focus = Focus::Rename;
        redraw(&mut app);
        let ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
        assert_eq!(ids, vec!["rename-field"]);
    }
}

#[cfg(test)]
mod render_state_tests {
    use super::*;

    #[test]
    fn render_states_drive_real_fields() {
        // Replace: toggles on, focus in Replace, match selected.
        let mut app = demo_app(ThemeKind::Dark);
        apply_render_state(&mut app, Some("replace"));
        assert!(app.find_open && app.case_sensitive && app.whole_word);
        assert!(app.focus == Focus::Replace);
        assert_eq!(app.editor.doc().selected_text(), "CrabbyEditor");
        assert!(app.status.starts_with("Match 1 of "), "{}", app.status);

        // Markdown: README tab active, find bar closed.
        let mut app = demo_app(ThemeKind::Dark);
        apply_render_state(&mut app, Some("markdown"));
        assert_eq!(app.editor.active, 1);
        assert_eq!(app.editor.doc().title(), "README.md");
        assert!(app.editor.doc().language() == Language::Markdown);
        assert!(!app.find_open && app.focus == Focus::Editor);

        // Close-confirm: dirty tab kept, discard armed.
        let mut app = demo_app(ThemeKind::Dark);
        let tabs = app.editor.tabs.len();
        apply_render_state(&mut app, Some("close-confirm"));
        assert_eq!(app.editor.tabs.len(), tabs);
        assert_eq!(app.pending_close, Some(2));
        assert!(app.status.contains("unsaved changes"), "{}", app.status);

        // Unknown/absent names are inert.
        let mut app = demo_app(ThemeKind::Dark);
        let status = app.status.clone();
        apply_render_state(&mut app, Some("atlantis"));
        apply_render_state(&mut app, None);
        assert_eq!(app.status, status);
        assert_eq!(app.editor.active, 0);
    }

    #[test]
    fn references_panel_jump_selects_range_and_walks() {
        let mut app = demo_app(ThemeKind::Dark);
        app.find_open = false;
        app.focus = Focus::Editor;
        let uri = app.lsp_active_uri().expect("demo tab is file-backed");
        let row = |line: u32| RefRow {
            location: LspLocation {
                uri: uri.clone(),
                range: LspRange {
                    start: LspPosition {
                        line,
                        character: 11,
                    },
                    end: LspPosition {
                        line,
                        character: 15,
                    },
                },
            },
            file_label: "crabby_editor.rs".into(),
            preview: String::new(),
        };
        app.lsp_refs = Some(RefsPanel {
            symbol: "open".into(),
            rows: vec![row(11), row(35)],
            selected: 0,
            scroll: 0,
            truncated: false,
        });
        // Jump selects the reference range, panel stays open.
        app.activate("refs:1");
        assert_eq!(app.editor.doc().selected_text(), "open");
        assert_eq!(app.editor.doc().line_col(app.editor.doc().cursor).0, 35);
        assert_eq!(app.lsp_refs.as_ref().unwrap().selected, 1);
        assert!(app.status.contains("Reference 2 of 2"), "{}", app.status);
        // Out-of-range activation is inert.
        app.activate("refs:9");
        assert_eq!(app.lsp_refs.as_ref().unwrap().selected, 1);
        // Symbol label comes from the word at the caret.
        let off = app.editor.doc().offset_of(11, 13);
        app.editor.doc_mut().move_to(off, false);
        assert_eq!(app.symbol_at_caret(), "open");
        // Window keeps the selection visible.
        let panel = RefsPanel {
            symbol: "x".into(),
            rows: (0..20).map(row).collect(),
            selected: 15,
            scroll: 0,
            truncated: false,
        };
        assert_eq!(refs_window_start(&panel), 15 + 1 - REFS_VISIBLE_ROWS);
    }
    fn rename_edit(
        uri: &str,
        line: u32,
        start: u32,
        end: u32,
        new: &str,
    ) -> (String, Vec<crabby_text_editor::lsp::TextEdit>) {
        (
            uri.to_string(),
            vec![crabby_text_editor::lsp::TextEdit {
                range: LspRange {
                    start: LspPosition {
                        line,
                        character: start,
                    },
                    end: LspPosition {
                        line,
                        character: end,
                    },
                },
                new_text: new.into(),
            }],
        )
    }

    #[test]
    fn workspace_edit_applies_across_tabs_without_writing_disk() {
        let dir = std::env::temp_dir().join(format!("crabby-rename-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.rs");
        let b = dir.join("b.rs");
        std::fs::write(&a, "fn open() {}\n").unwrap();
        std::fs::write(&b, "open();\n").unwrap();
        let mut app = demo_app(ThemeKind::Dark);
        app.editor.tabs[0] =
            crabby_text_editor::Document::from_path(a.clone(), "fn open() {}\n".into());
        app.editor.active = 0;
        let tabs_before = app.editor.tabs.len();
        let edit = LspWorkspaceEdit {
            versions: Vec::new(),
            changes: vec![
                rename_edit(&uri_for_path(&a), 0, 3, 7, "close"),
                rename_edit(&uri_for_path(&b), 0, 0, 4, "close"),
            ],
        };
        let (files, edits, sync) = app.apply_workspace_edit(&edit).unwrap();
        assert_eq!((files, edits), (2, 2));
        assert_eq!(sync.len(), 2);
        // Open tab edited in place, closed file opened as a tab;
        // both dirty, disk untouched.
        assert_eq!(app.editor.tabs[0].text, "fn close() {}\n");
        assert!(app.editor.tabs[0].dirty);
        assert_eq!(app.editor.tabs.len(), tabs_before + 1);
        let b_tab = app.editor.tabs.last().unwrap();
        assert_eq!(b_tab.text, "close();\n");
        assert!(b_tab.dirty);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "fn open() {}\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "open();\n");
        // One undo step per tab.
        app.editor.tabs[0].undo();
        assert_eq!(app.editor.tabs[0].text, "fn open() {}\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn code_action_accept_applies_edit_and_refuses_disabled() {
        let dir = std::env::temp_dir().join(format!("crabby-action-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.rs");
        std::fs::write(&a, "let x = 1;\n").unwrap();
        let mut app = demo_app(ThemeKind::Dark);
        app.editor.tabs[0] =
            crabby_text_editor::Document::from_path(a.clone(), "let x = 1;\n".into());
        app.editor.active = 0;
        let action = |title: &str, disabled: Option<&str>| LspCodeAction {
            title: title.into(),
            kind: Some("quickfix".into()),
            edit: Some(LspWorkspaceEdit {
                versions: Vec::new(),
                changes: vec![rename_edit(&uri_for_path(&a), 0, 4, 5, "y")],
            }),
            command: None,
            disabled_reason: disabled.map(str::to_string),
            is_preferred: false,
        };
        // Disabled action: refused with its reason, text intact.
        app.lsp_actions = Some((vec![action("Rename x", Some("not here"))], 0));
        app.lsp_accept_code_action();
        assert_eq!(app.editor.tabs[0].text, "let x = 1;\n");
        assert!(app.status.contains("disabled"), "{}", app.status);
        // Enabled action: edit lands in the tab, dirty, disk
        // untouched, one undo step.
        app.lsp_actions = Some((vec![action("Rename x", None)], 0));
        app.lsp_accept_code_action();
        assert_eq!(app.editor.tabs[0].text, "let y = 1;\n");
        assert!(app.editor.tabs[0].dirty);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "let x = 1;\n");
        assert!(app.status.contains("Rename x"), "{}", app.status);
        app.editor.tabs[0].undo();
        assert_eq!(app.editor.tabs[0].text, "let x = 1;\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn workspace_edit_refusal_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("crabby-rename-refuse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.rs");
        let b = dir.join("b.rs");
        std::fs::write(&b, "open();\n").unwrap();
        let mut app = demo_app(ThemeKind::Dark);
        app.editor.tabs[0] =
            crabby_text_editor::Document::from_path(a.clone(), "fn open() {}\n".into());
        app.editor.active = 0;
        let tabs_before = app.editor.tabs.len();
        // Valid edit for a.rs, out-of-bounds for b.rs: whole
        // rename refuses, a.rs untouched, no b.rs tab opened.
        let edit = LspWorkspaceEdit {
            versions: Vec::new(),
            changes: vec![
                rename_edit(&uri_for_path(&a), 0, 3, 7, "close"),
                rename_edit(&uri_for_path(&b), 9, 0, 4, "close"),
            ],
        };
        let err = app.apply_workspace_edit(&edit).unwrap_err();
        assert!(err.contains("b.rs"), "{err}");
        assert_eq!(app.editor.tabs[0].text, "fn open() {}\n");
        assert!(!app.editor.tabs[0].dirty);
        assert_eq!(app.editor.tabs.len(), tabs_before);
        // Non-file URI refuses too.
        let edit = LspWorkspaceEdit {
            versions: Vec::new(),
            changes: vec![rename_edit("untitled:Untitled-1", 0, 0, 4, "close")],
        };
        assert!(app.apply_workspace_edit(&edit).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rename_name_and_prepare_seed_validation() {
        assert!(validate_rename_name("open_document").is_ok());
        assert!(validate_rename_name("foo::bar").is_ok());
        for bad in ["", "two words", "a\tb", "a\u{7}b", &"x".repeat(257)] {
            assert!(validate_rename_name(bad).is_err(), "{bad:?}");
        }
        let text = "fn open() {}\nopen();\n";
        let caret = LspPosition {
            line: 0,
            character: 4,
        };
        let range = LspRange {
            start: LspPosition {
                line: 0,
                character: 3,
            },
            end: LspPosition {
                line: 0,
                character: 7,
            },
        };
        // Good range + placeholder seeds and selects the token.
        let (seed, sel) = valid_prepare_seed(text, Some(range), Some("open"), caret).unwrap();
        assert_eq!(seed, "open");
        assert_eq!(sel, Some((3, 7)));
        // Range not containing the caret is ignored entirely.
        let elsewhere = LspRange {
            start: LspPosition {
                line: 1,
                character: 0,
            },
            end: LspPosition {
                line: 1,
                character: 4,
            },
        };
        assert_eq!(valid_prepare_seed(text, Some(elsewhere), None, caret), None);
        // Multi-line range and whitespace placeholder both fall
        // back (None here: caller uses the word at the caret).
        let multiline = LspRange {
            start: range.start,
            end: LspPosition {
                line: 1,
                character: 4,
            },
        };
        assert_eq!(
            valid_prepare_seed(text, Some(multiline), Some("two words"), caret),
            None
        );
        // A valid placeholder with no range still seeds (the
        // {range, placeholder} / defaultBehavior shapes).
        let (seed, sel) = valid_prepare_seed(text, None, Some("open"), caret).unwrap();
        assert_eq!((seed.as_str(), sel), ("open", None));
        // Hash distinguishes changed text (stale-prompt check).
        assert_ne!(rename_text_hash(text), rename_text_hash("fn close() {}\n"));
        assert_eq!(rename_text_hash(text), rename_text_hash(text));
    }

    #[test]
    fn workspace_edit_refuses_duplicate_tabs_and_oversized_closed_file() {
        let dir = std::env::temp_dir().join(format!("crabby-rename-caps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.rs");
        std::fs::write(&a, "fn open() {}\n").unwrap();
        let mut app = demo_app(ThemeKind::Dark);
        app.editor.tabs[0] =
            crabby_text_editor::Document::from_path(a.clone(), "fn open() {}\n".into());
        app.editor
            .tabs
            .push(crabby_text_editor::Document::from_path(
                a.clone(),
                "fn open() {}\n".into(),
            ));
        app.editor.active = 0;
        let edit = LspWorkspaceEdit {
            versions: Vec::new(),
            changes: vec![rename_edit(&uri_for_path(&a), 0, 3, 7, "close")],
        };
        let err = app.apply_workspace_edit(&edit).unwrap_err();
        assert!(err.contains("2 tabs"), "{err}");
        assert_eq!(app.editor.tabs[0].text, "fn open() {}\n");
        // Oversized closed file refuses before reading it whole.
        app.editor.tabs.pop();
        let big = dir.join("big.rs");
        std::fs::write(&big, vec![b'x'; 16 * 1024 * 1024 + 1]).unwrap();
        let edit = LspWorkspaceEdit {
            versions: Vec::new(),
            changes: vec![rename_edit(&uri_for_path(&big), 0, 0, 1, "y")],
        };
        let tabs_before = app.editor.tabs.len();
        let err = app.apply_workspace_edit(&edit).unwrap_err();
        assert!(err.contains("workspace-edit limit"), "{err}");
        assert_eq!(app.editor.tabs.len(), tabs_before);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod save_tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crabby-editor-gui-save-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn tab(path: Option<PathBuf>, text: &str) -> crabby_text_editor::Document {
        let mut doc = match path {
            Some(p) => crabby_text_editor::Document::from_path(p, text.into()),
            None => {
                let mut d = crabby_text_editor::Document::untitled(1);
                d.text = text.into();
                d
            }
        };
        doc.dirty = true;
        doc
    }

    fn save_as(app: &mut App, path: &Path) {
        app.path_mode = Some(PathMode::SaveAs);
        app.path_text = path.to_string_lossy().into_owned();
        app.focus = Focus::Path;
        app.submit_path();
    }

    #[test]
    fn overwrite_arming_is_bound_to_tab_and_target() {
        let d = dir("arming");
        let target = d.join("exists.txt");
        std::fs::write(&target, "old").unwrap();
        let mut app = App::new(ThemeKind::Dark);
        app.editor.tabs = vec![tab(None, "new\n"), tab(None, "other\n")];
        app.editor.active = 0;
        // First Enter arms, does not overwrite.
        save_as(&mut app, &target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(app.pending_overwrite.is_some());
        assert!(matches!(app.path_mode, Some(PathMode::SaveAs)));
        // Stale arming from another tab must not confirm:
        // switching tabs (even bypassing the clear-on-switch)
        // re-arms instead of overwriting.
        app.editor.active = 1;
        save_as(&mut app, &target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(app.pending_overwrite.is_some());
        // Second Enter from the armed tab overwrites, even
        // spelled with a ./ component (same normalized target).
        let dotted = d.join(".").join("exists.txt");
        save_as(&mut app, &dotted);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "other\n");
        assert!(app.pending_overwrite.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn save_as_onto_other_tabs_path_needs_confirmation() {
        let d = dir("other-tab");
        let target = d.join("open.txt");
        std::fs::write(&target, "old").unwrap();
        let mut app = App::new(ThemeKind::Dark);
        app.editor.tabs = vec![tab(Some(target.clone()), "old"), tab(None, "clobber\n")];
        app.editor.tabs[0].dirty = false;
        app.editor.active = 1;
        save_as(&mut app, &target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(app.status.contains("another tab"), "{}", app.status);
        save_as(&mut app, &target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "clobber\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn save_all_refuses_duplicate_dirty_paths() {
        let d = dir("save-all");
        let shared = d.join("shared.txt");
        let solo = d.join("solo.txt");
        std::fs::write(&shared, "old").unwrap();
        std::fs::write(&solo, "old").unwrap();
        let mut app = App::new(ThemeKind::Dark);
        app.editor.tabs = vec![
            tab(Some(shared.clone()), "first\n"),
            // Same file via a ./ spelling: still a conflict.
            tab(Some(d.join(".").join("shared.txt")), "second\n"),
            tab(Some(solo.clone()), "solo new\n"),
        ];
        app.editor.active = 0;
        app.save_all();
        // Conflicting set untouched and still dirty; solo saved.
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), "old");
        assert!(app.editor.tabs[0].dirty);
        assert!(app.editor.tabs[1].dirty);
        assert_eq!(std::fs::read_to_string(&solo).unwrap(), "solo new\n");
        assert!(!app.editor.tabs[2].dirty);
        assert!(app.status.contains("multiple dirty tabs"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod wrap_tests {
    use super::*;

    // Segments at width 10: (0,10) "aaaaaaaaa ", (10,13)
    // "bb ", (13,22) "ccccccccc" — a short middle row.
    fn wrap_app() -> App {
        let mut app = App::new(ThemeKind::Dark);
        app.editor.tabs = vec![crabby_text_editor::Document::from_path(
            PathBuf::from("wrap.txt"),
            "aaaaaaaaa bb ccccccccc\n".into(),
        )];
        app.editor.active = 0;
        app.wrap = true;
        app.wrap_cols = 10;
        app
    }

    fn col(app: &App) -> usize {
        app.editor.doc().line_col(app.editor.doc().cursor).1
    }

    fn set_col(app: &mut App, c: usize) {
        let off = app.editor.doc().offset_of(0, c);
        app.editor.doc_mut().move_to(off, false);
        app.wrap_upstream = None;
        app.wrap_goal = None;
    }

    #[test]
    fn down_up_through_short_row_keeps_goal_and_affinity() {
        let mut app = wrap_app();
        set_col(&mut app, 9);
        move_display_row(&mut app, 1, false);
        assert_eq!(col(&app), 13, "clamped to short row end");
        assert!(caret_upstream(&app), "renders at row end");
        move_display_row(&mut app, 1, false);
        assert_eq!(col(&app), 22, "goal column restored");
        move_display_row(&mut app, -1, false);
        assert_eq!(col(&app), 13);
        assert!(caret_upstream(&app));
        move_display_row(&mut app, -1, false);
        assert_eq!(col(&app), 9, "back to the start, no skip");
        // Interior of the short row is reachable too.
        set_col(&mut app, 1);
        move_display_row(&mut app, 1, false);
        assert_eq!(col(&app), 11);
        move_display_row(&mut app, 1, false);
        assert_eq!(col(&app), 14);
        // Shift+Down extends the selection by display row.
        set_col(&mut app, 9);
        move_display_row(&mut app, 1, true);
        assert_eq!(col(&app), 13);
        assert!(app.editor.doc().has_selection());
    }

    #[test]
    fn wrap_end_home_two_press() {
        let mut app = wrap_app();
        set_col(&mut app, 2);
        wrap_home_end(&mut app, false, false);
        assert_eq!(col(&app), 10);
        assert!(caret_upstream(&app), "End shows at row end");
        wrap_home_end(&mut app, false, false);
        assert_eq!(col(&app), 22, "second End = logical end");
        wrap_home_end(&mut app, true, false);
        assert_eq!(col(&app), 13, "Home = row start");
        wrap_home_end(&mut app, true, false);
        assert_eq!(col(&app), 0, "second Home = logical home");
    }

    #[test]
    fn click_right_of_short_row_clamps_to_its_end() {
        let mut app = wrap_app();
        let mono = Text::mono();
        let area = editor_rect(&app, 1280.0, 800.0);
        let lh = app.line_height();
        // Row 1 is the short "bb " segment at this width only
        // if wrap_cols_for agrees; force the geometry by using
        // a narrow window instead: click far right on row 0 of
        // a long line and expect the first segment's end.
        app.editor.tabs[0] = crabby_text_editor::Document::from_path(
            PathBuf::from("long.txt"),
            format!("{}\n", "x".repeat(500)),
        );
        let y = area.y() + 6.0 + lh * 0.5;
        let (off, upstream) =
            offset_at(&app, &mono, 1280.0, 800.0, area.right() - 5.0, y).expect("in area");
        let (_, c) = app.editor.doc().line_col(off);
        assert!(c < 500, "clamped inside first segment, col {c}");
        assert!(upstream, "caret renders at the row end");
    }

    #[test]
    fn tall_wrapped_line_scrolls_segments_into_view() {
        let mut app = App::new(ThemeKind::Dark);
        app.editor.tabs = vec![crabby_text_editor::Document::from_path(
            PathBuf::from("tall.txt"),
            format!("{}\n", "word ".repeat(400)),
        )];
        app.editor.active = 0;
        app.wrap = true;
        let end = app.editor.doc().text.len() - 1;
        app.editor.doc_mut().move_to(end, false);
        let mono = Text::mono();
        ensure_visible(&mut app, 640.0, 480.0, &mono);
        let doc = app.editor.doc();
        assert_eq!(doc.scroll_line, 0);
        assert!(
            doc.scroll_seg > 0,
            "later segments scrolled into view (scroll_seg={})",
            doc.scroll_seg
        );
        // And back to the top.
        app.editor.doc_mut().move_to(0, false);
        ensure_visible(&mut app, 640.0, 480.0, &mono);
        assert_eq!(app.editor.doc().scroll_seg, 0);
    }
    #[test]
    fn proof9_rename_name_rejects_format_spoofing() {
        assert!(validate_rename_name("foo\u{e0041}bar").is_err());
        assert!(validate_rename_name("foo\u{202e}bar").is_err());
        assert!(validate_rename_name("foo\u{13430}bar").is_err());
        assert!(validate_rename_name("foo_bar").is_ok());
    }
}
