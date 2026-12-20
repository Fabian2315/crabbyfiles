//! Crabby Archive — standalone archive manager on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks).
//!
//! Open/list/extract/test ZIP, TAR, TAR.GZ, gzip/xz/bzip2/zstd, 7z
//! and RAR5/RAR4 (stored + compressed; RAR5 AES-256 / RAR4
//! AES-128 encrypted stored/compressed decrypts with a
//! password) via
//! crabby-core; create
//! ZIP/TAR/TAR.GZ/7Z from
//! a drag-and-drop queue (the Format button cycles all four).
//! Password-protected entries are detected and flagged; ZIP
//! password decryption (traditional ZipCrypto and WinZip AES),
//! 7z AES-256, RAR5 AES-256 and RAR4 AES-128 decryption
//! (stored/compressed entries and encrypted headers) are
//! supported in
//! the model, and
//! this window prompts for the password (masked input, wrong-
//! password retry, cancel) when opening a header-encrypted
//! archive or previewing / extracting / testing encrypted
//! entries. The password is used for that one operation only:
//! never retained, logged, or persisted, so the next encrypted
//! operation prompts again. ZIP strong encryption is
//! refused with the reason and never prompts
//! or fakes success.
//!
//! Usage: crabby-archive [--theme light|dark|glass] [--locale en|fr|de|es] [ARCHIVE]
//! Drop an archive on the window to open it; drop other files to
//! queue them for a new archive. Filter box + Sort cycle the
//! listing, Preview shows a bounded text/hex preview of the
//! selected entry, the overwrite mode (skip/replace/fail) is
//! explicit, Ctrl+click multi-selects, queue rows have a remove
//! control. Keys: E extract all, T test, I inspect, P preview, C convert, D edit
//! (rename/delete selected, add queued files; writes a new
//! verified archive, original never overwritten),
//! arrows move selection, Ctrl+F focuses the filter.
//! Keyboard / assistive tech (issue #9): Tab and Shift+Tab move
//! through every control (command bar, create-queue remove
//! controls, filter/sort/preview/overwrite, then the visible
//! entry rows as a roving group) with a visible focus ring;
//! arrows/Home/End/PageUp/PageDown move within groups and
//! selection follows focus in the entry list; Alt+E/T/I/P/F
//! mnemonics focus Extract All/Test/Inspect/Preview/Filter;
//! Enter or Space activates the focused control. Controls
//! register accessible names/roles/states via `push_semantic`,
//! so the same registry serves pointer, keyboard and the
//! semantics tree published to the AT-SPI bridge on Unix.
//! Dialogs (inspect/preview/password) are modal in the
//! registry: only their own controls are reachable while open,
//! focus lands inside on open and returns on close. The
//! password field's accessible name carries only a character
//! count — the password itself never reaches the tree, a
//! status string, or a log. Not yet verified with a real
//! screen reader (Orca/Accerciser pass still owed).
//!
//! QA hooks: CRABBY_ARCHIVE_RENDER=/path/out.ppm renders headless
//! and exits; CRABBY_ARCHIVE_RENDER_STATE=a11y-focus renders the
//! keyboard-focus state for screenshots; CRABBY_ARCHIVE_DEMO=1
//! loads the labeled sample,
//! queues two sample files, and runs the integrity test;
//! CRABBY_ARCHIVE_DIALOG=preview|inspect|convert|edit|password|password-error|none
//! (password states preview the first entry, prompting if it is
//! encrypted; a dummy masked value / rejected attempt is shown
//! for screenshot QA only), CRABBY_ARCHIVE_FILTER=text,
//! CRABBY_ARCHIVE_SORT=name|size|modified,
//! CRABBY_ARCHIVE_FORMAT=zip|tar|tar.gz|7z preselects the create format,
//! CRABBY_ARCHIVE_RENDER_STATE=filtered|multi-select|no-matches|convert|
//! queue-problems|empty-archive|drag-over drives the sample
//! into those listing/queue/drop states for screenshot QA.
//! CRABBY_UI_SCALE=<pct> (shared suite density override) also
//! scales the headless framebuffer: 125% renders 1600x1000 and
//! 150% renders 1920x1200 physical pixels for the same
//! 1280x800 logical window (issue #11 display-scale QA).

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

mod i18n;
use crabby_archive::analysis::preflight_create;
use crabby_archive::password_prompt::{
    password_required, scrub_password, wrong_password, PasswordPrompt,
};
use crabby_archive::{
    analyze_listing, converted_name, edit_spec_for, edited_name, format_size, load_archive_prefs,
    looks_like_archive, sample_archive, sample_deb_archive, sample_split_archive,
    sample_zip64_archive, save_archive_prefs, ArchiveDoc, ArchivePrefs, ConvertPlan, CreateFormat,
    CreateSpec, DropQueue, EditOp, EntryPreview, EntryStatus, EntryView, Overwrite, QueueState,
    Result as ArchiveResult, SortKey,
};
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, Hits, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use i18n::{tr, Locale};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
/// Density-scaled (was const 52.0 at 100%).
fn title_h() -> f32 {
    52.0 / 56.0 * crabby_suite_ui::density_metrics().title_h
}
/// Density-scaled (was const 48.0 at 100%).
fn cmd_h() -> f32 {
    48.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 30.0 at 100%).
fn status_h() -> f32 {
    30.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
/// Effective layout scale: UI scale and text scale compose in
/// `text()`, so spacing derived from it tracks both sliders.
fn scale_s() -> f32 {
    crabby_suite_ui::current_density()
        .text()
        .max(crabby_suite_ui::current_density().ui())
}
/// Sidebar width grows sub-linearly with scale: enough for the
/// larger info labels without starving the listing table.
fn side_width_for(s: f32) -> f32 {
    (272.0 * s.max(0.5).sqrt()).min(360.0)
}
fn side_w() -> f32 {
    side_width_for(scale_s())
}
/// Headless render geometry for a UI-scale percent: logical
/// window stays 1280x800, framebuffer (physical px) and the
/// painter scale grow with the percent, mirroring a HiDPI
/// window at that display scale. 100% is the historical size.
fn render_dimensions(ui_scale_pct: u16) -> (u32, u32, f32) {
    let scale = ui_scale_pct as f32 / 100.0;
    (
        (1280.0 * scale).round() as u32,
        (800.0 * scale).round() as u32,
        scale,
    )
}
/// Density-scaled (was const 34.0 at 100%).
fn row_h() -> f32 {
    34.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}

// ---------- text (same pattern as crabby-terminal) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), AlphaBitmap>>,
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
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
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
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let mut pen = x;
        for ch in s.chars() {
            let adv = font.advance(font.glyph_id(ch)) * size / font.units_per_em() as f32;
            let ds = size * k;
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                cache.insert(key, font.rasterize(font.glyph_id(ch), ds));
            }
            let bmp = &cache[&key];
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
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        let w = self.width(s, size);
        self.draw(p, s, right - w, baseline, size, color);
    }
}

// ---------- app ----------
/// Operation waiting on the password prompt. Carries everything
/// needed to retry after a wrong password and to report a
/// cancel honestly; never carries the password itself.
#[derive(Clone)]
enum Pending {
    Open(PathBuf),
    Preview {
        index: usize,
        name: String,
    },
    Extract {
        indices: Vec<usize>,
        label: String,
    },
    Test,
    Convert {
        indices: Option<Vec<usize>>,
        label: String,
    },
    Edit {
        ops: Vec<EditOp>,
        label: String,
        clear_queue: bool,
    },
}

struct App {
    theme: Theme,
    locale: Locale,
    doc: ArchiveDoc,
    is_sample: bool,
    /// Selected entry indices (into `doc.entries`); Ctrl+click
    /// toggles membership for multi-extract.
    selected: Vec<usize>,
    scroll: usize,
    hover: Point,
    drag_over: bool,
    queue: DropQueue,
    spec: CreateSpec,
    prefs: ArchivePrefs,
    status: String,
    inspect: bool,
    /// Modal convert/repack dialog open; scope toggle inside it.
    convert_dialog: bool,
    convert_selected_only: bool,
    /// Modal edit dialog open; rename field text inside it.
    edit_dialog: bool,
    edit_rename: String,
    filter: String,
    filter_focused: bool,
    sort: SortKey,
    overwrite: Overwrite,
    preview: Option<(String, Vec<String>)>,
    /// Modal password prompt, when an encrypted operation is
    /// waiting on one. While set, it owns keyboard/clicks.
    prompt: Option<PasswordPrompt<Pending>>,
    /// Semantic hit registry rebuilt each frame in Tab order:
    /// the single source for pointer, keyboard and AT.
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix; see issue #9).
    a11y_shared: ui::A11yShared,
    /// Focus to restore when a modal dialog closes, and focus
    /// to apply after the next draw registers its control
    /// (scroll-follow into rows not yet in the registry).
    return_focus: Option<String>,
    pending_focus: Option<String>,
}

impl App {
    fn new(theme: Theme) -> Self {
        let a11y = SuiteA11y::load();
        // Accessibility settings (high contrast, reduced
        // transparency) resolve through SuiteA11y, not beside it.
        let theme = a11y.theme(theme.kind);
        // Persisted prefs (format/level/sort/overwrite/recent);
        // demo/screenshot runs stay deterministic on defaults.
        // Tests are hermetic: never load (or later save) the
        // developer's real prefs — parallel GUI tests cycling
        // sort/overwrite otherwise race on the shared file.
        let prefs = if cfg!(test)
            || std::env::var_os("CRABBY_ARCHIVE_DEMO").is_some()
            || std::env::var_os("CRABBY_ARCHIVE_RENDER").is_some()
        {
            ArchivePrefs::default()
        } else {
            load_archive_prefs()
        };
        let (spec, sort, overwrite) = (prefs.spec, prefs.sort, prefs.overwrite);
        Self {
            theme,
            locale: Locale::from_env(),
            doc: sample_archive(),
            is_sample: true,
            selected: vec![1],
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            drag_over: false,
            queue: DropQueue::new(),
            spec,
            prefs,
            status: tr(Locale::from_env(), "sample_status").into(),
            inspect: false,
            convert_dialog: false,
            convert_selected_only: false,
            edit_dialog: false,
            edit_rename: String::new(),
            filter: String::new(),
            filter_focused: false,
            sort,
            overwrite,
            preview: None,
            prompt: None,
            hits: Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            return_focus: None,
            pending_focus: None,
        }
    }
    fn persist_prefs(&mut self) {
        self.prefs.spec = self.spec;
        self.prefs.sort = self.sort;
        self.prefs.overwrite = self.overwrite;
        if !cfg!(test)
            && std::env::var_os("CRABBY_ARCHIVE_DEMO").is_none()
            && std::env::var_os("CRABBY_ARCHIVE_RENDER").is_none()
        {
            save_archive_prefs(&self.prefs);
        }
    }
    fn open(&mut self, path: PathBuf) {
        match self.try_open(&path, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                // Header-encrypted archive (7z): even the
                // listing needs the password.
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                self.show_prompt(
                    Pending::Open(path),
                    format!(
                        "{name} is encrypted, including its file listing. Enter its password to open it."
                    ),
                );
            }
            Err(e) => self.status = format!("Could not open {}: {e}", path.display()),
        }
    }
    fn try_open(&mut self, path: &PathBuf, password: Option<&[u8]>) -> ArchiveResult<()> {
        let doc = ArchiveDoc::open_path_with_password(path, password)?;
        self.status = format!("Opened {} — {}", doc.display_name, doc.listing_summary());
        self.doc = doc;
        self.is_sample = false;
        self.prefs.note_opened(path);
        self.persist_prefs();
        self.selected.clear();
        self.scroll = 0;
        self.preview = None;
        Ok(())
    }

    /// Show the modal password prompt for `pending`. The
    /// password is used for that one operation only and is
    /// never retained, logged, or persisted.
    fn show_prompt(&mut self, pending: Pending, detail: String) {
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.filter_focused = false;
        self.prompt = Some(PasswordPrompt::new(pending, "Password required", detail));
        self.status =
            "Password required. It is used once and never stored. Enter to unlock, Esc to cancel."
                .into();
    }

    /// Enter / Unlock button: run the pending operation with
    /// the typed password exactly once, scrub our copy, then
    /// close on success, keep the prompt (error state, empty
    /// field) on a wrong password, or close and report any
    /// other failure honestly.
    fn submit_prompt(&mut self) {
        let Some(prompt) = &mut self.prompt else {
            return;
        };
        let pending = prompt.action().clone();
        let mut password = prompt.take_password();
        let result: ArchiveResult<()> = match &pending {
            Pending::Open(path) => self.try_open(path, Some(&password)),
            Pending::Preview { index, .. } => self.try_preview(*index, Some(&password)),
            Pending::Extract { indices, .. } => self.try_extract(indices, Some(&password)),
            Pending::Convert { indices, .. } => {
                self.try_convert(indices.as_deref(), Some(&password))
            }
            Pending::Edit {
                ops, clear_queue, ..
            } => self.try_edit(ops, Some(&password), *clear_queue),
            Pending::Test => {
                let report = self.doc.test_integrity_with_password(Some(&password));
                let wrong = report.results.iter().any(
                    |(_, st)| matches!(st, EntryStatus::Failed(m) if m.contains("wrong password")),
                );
                if wrong {
                    // Synthesized so the shared reject path
                    // below handles it like the other actions.
                    Err(crabby_archive::password_prompt::wrong_password_error())
                } else {
                    self.status = report.summary();
                    Ok(())
                }
            }
        };
        scrub_password(&mut password);
        match result {
            Ok(()) => self.prompt = None,
            Err(e) if wrong_password(&e) => {
                if let Some(prompt) = &mut self.prompt {
                    let attempts = prompt.reject(format!(
                        "That password was rejected ({e}). Check it and try again, or Cancel."
                    ));
                    self.status = format!(
                        "Password rejected (attempt {attempts}). Nothing was decrypted; prompt kept open for retry."
                    );
                }
            }
            Err(e) => {
                self.prompt = None;
                self.status = match &pending {
                    Pending::Open(path) => {
                        format!("Could not open {}: {e}", path.display())
                    }
                    Pending::Preview { name, .. } => {
                        format!("Preview unavailable for {name}: {e}")
                    }
                    Pending::Extract { .. } => format!("Extract failed: {e}"),
                    Pending::Convert { .. } => format!("Convert failed: {e}"),
                    Pending::Edit { .. } => format!("Edit failed: {e}"),
                    Pending::Test => format!("Test failed: {e}"),
                };
            }
        }
    }

    /// Esc / Cancel button: discard the typed password and
    /// say plainly what did not happen.
    fn cancel_prompt(&mut self) {
        let Some(prompt) = self.prompt.take() else {
            return;
        };
        self.status = match prompt.cancel() {
            Pending::Open(path) => format!(
                "Open cancelled — {} was not opened; current archive unchanged.",
                path.display()
            ),
            Pending::Preview { name, .. } => {
                format!("Preview cancelled — {name} was not decrypted.")
            }
            Pending::Extract { label, .. } => {
                format!("Extract cancelled — {label} was not extracted; nothing written.")
            }
            Pending::Convert { label, .. } => {
                format!("Convert cancelled — {label} was not converted; nothing written.")
            }
            Pending::Edit { label, .. } => {
                format!("Edit cancelled — {label} was not edited; nothing written.")
            }
            Pending::Test => "Test cancelled — password-protected entries were not tested.".into(),
        };
    }
    fn extract_dest(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let stem = self
            .doc
            .display_name
            .trim_end_matches(" (sample)")
            .rsplit('.')
            .last()
            .unwrap_or("archive")
            .to_string();
        let stem = if stem.is_empty() || stem == self.doc.display_name {
            "archive".to_string()
        } else {
            self.doc
                .display_name
                .trim_end_matches(" (sample)")
                .strip_suffix(&format!(".{stem}"))
                .unwrap_or("archive")
                .to_string()
        };
        // The display name is archive-controlled at the API
        // level: the destination folder name must be one
        // sanitized component, never a path the name smuggles
        // in (`../../x.zip` extracting beside the archive is
        // the caller's choice; escaping it is not).
        let stem: String = stem
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("archive")
            .chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c,
                        '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{061c}'
                        | '\u{feff}')
                {
                    '-'
                } else {
                    c
                }
            })
            .take(200)
            .collect();
        let stem = stem.trim_end_matches(['.', ' ']);
        let stem = if stem.is_empty() || stem == "." || stem == ".." {
            "archive"
        } else {
            stem
        };
        base.join(format!("{stem}-extracted"))
    }
    fn extract(&mut self, only_selected: bool) {
        let indices: Vec<usize> = if only_selected {
            if self.selected.is_empty() {
                self.status = "Select an entry first, or use Extract All.".into();
                return;
            }
            self.selected.clone()
        } else {
            (0..self.doc.entries.len()).collect()
        };
        match self.try_extract(&indices, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let encrypted = indices
                    .iter()
                    .filter(|&&i| self.doc.entries[i].encryption.is_encrypted())
                    .count();
                let label = if indices.len() == 1 {
                    self.doc.entries[indices[0]].name.clone()
                } else {
                    format!("{} entries", indices.len())
                };
                let detail = format!(
                    "{label} in {} {} password-protected ({encrypted} encrypted). Enter the archive password to extract.",
                    self.doc.display_name,
                    if indices.len() == 1 { "is" } else { "include" }
                );
                self.show_prompt(Pending::Extract { indices, label }, detail);
            }
            Err(e) => self.status = format!("Extract failed: {e}"),
        }
    }
    fn try_extract(&mut self, indices: &[usize], password: Option<&[u8]>) -> ArchiveResult<()> {
        let dest = self.extract_dest();
        let r = self
            .doc
            .extract_with_password(indices, &dest, self.overwrite, password)?;
        self.status = format!(
            "Extracted {} file{} ({}) to {}{}{}",
            r.written.len(),
            if r.written.len() == 1 { "" } else { "s" },
            format_size(r.bytes_written),
            dest.display(),
            if r.skipped.is_empty() {
                String::new()
            } else {
                format!(" — {} already existed, skipped", r.skipped.len())
            },
            // Inexact modification-time stamps are named, never
            // silently claimed as restored.
            r.mtime_warning_summary()
                .map(|w| format!(" — {w}"))
                .unwrap_or_default()
        );
        Ok(())
    }
    fn test(&mut self) {
        // Encrypted entries the model can decrypt get a prompt
        // so they are verified, not skipped. Undecryptable
        // encryption (ZIP strong) never prompts.
        if self.doc.has_decryptable_encrypted() {
            let detail = format!(
                "{} password-protected {} in {} will be decrypted and verified. Enter the archive password to test them.",
                self.doc.encrypted_count(),
                if self.doc.encrypted_count() == 1 {
                    "entry"
                } else {
                    "entries"
                },
                self.doc.display_name
            );
            self.show_prompt(Pending::Test, detail);
        } else {
            self.status = self.doc.test_integrity().summary();
        }
    }
    fn create(&mut self) {
        if self.queue.ready_count() == 0 {
            self.status = "Queue is empty — drop files on the window first.".into();
            return;
        }
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut out = cwd.join(format!("crabby-archive.{}", self.spec.format.extension()));
        let mut n = 1;
        while out.exists() {
            out = cwd.join(format!(
                "crabby-archive-{n}.{}",
                self.spec.format.extension()
            ));
            n += 1;
        }
        match self.queue.create_file(self.spec, &out) {
            Ok((bytes, warnings)) => {
                self.status = format!(
                    "Created {} ({}, {}){}",
                    out.display(),
                    self.spec.format.label(),
                    format_size(bytes),
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", warnings.join("; "))
                    }
                );
                // Keep non-ready items queued (the status
                // warnings name them as not included);
                // clearing the whole queue discarded them.
                self.queue.clear_ready();
                self.open(out);
            }
            Err(e) => self.status = format!("Create failed: {e}"),
        }
    }
    /// Indices the convert dialog would carry over right now.
    fn convert_indices(&self) -> Option<Vec<usize>> {
        if self.convert_selected_only {
            Some(self.selected.clone())
        } else {
            None
        }
    }
    fn convert_plan(&self) -> ConvertPlan {
        self.doc.convert_plan(self.convert_indices().as_deref())
    }
    /// Collision-free output path beside the source archive
    /// (or the working directory for the sample): the writer
    /// itself never overwrites, this only picks a free name.
    fn convert_out_path(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let name = converted_name(&self.doc.display_name, self.spec);
        let ext = self.spec.format.extension();
        let stem = name
            .strip_suffix(&format!(".{ext}"))
            .unwrap_or(&name)
            .to_string();
        let mut out = base.join(&name);
        let mut n = 1;
        while out.exists() {
            out = base.join(format!("{stem}-{n}.{ext}"));
            n += 1;
        }
        out
    }
    fn open_convert(&mut self) {
        if self.doc.entries.is_empty() {
            self.status = "Nothing to convert — this archive has no entries.".into();
            return;
        }
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.convert_dialog = true;
        self.status =
            "Convert: pick scope and format. The new archive is verified by reopening; the original is never overwritten. Esc closes."
                .into();
    }
    /// Dialog Convert button: run, prompting for the password
    /// first when decryptable encrypted entries are in scope.
    /// The dialog's warning line states the output will not be
    /// encrypted before the user commits.
    fn run_convert(&mut self) {
        let indices = self.convert_indices();
        match self.try_convert(indices.as_deref(), None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let plan = self.convert_plan();
                let label = format!(
                    "{} entr{}",
                    plan.indices.len(),
                    if plan.indices.len() == 1 { "y" } else { "ies" }
                );
                let detail = format!(
                    "{label} in {} include {} password-protected. Enter the archive password to convert. The new {} archive will NOT be password-protected.",
                    self.doc.display_name,
                    plan.encrypted,
                    self.spec.format.label()
                );
                self.convert_dialog = false;
                self.show_prompt(Pending::Convert { indices, label }, detail);
            }
            Err(e) => self.status = format!("Convert failed: {e}"),
        }
    }
    fn try_convert(
        &mut self,
        indices: Option<&[usize]>,
        password: Option<&[u8]>,
    ) -> ArchiveResult<()> {
        let out = self.convert_out_path();
        let report = self
            .doc
            .convert_to_file(indices, self.spec, &out, password)?;
        self.convert_dialog = false;
        self.status = format!("{}: {}", out.display(), report.summary(self.spec.format));
        Ok(())
    }
    /// Writable spec for an edit: keep the archive's format
    /// where a writer exists (read-only containers edit into
    /// ZIP, stated in the dialog), at the current level tier.
    fn edit_spec(&self) -> CreateSpec {
        let mut spec = edit_spec_for(self.doc.format, self.spec.level);
        if spec.format == CreateFormat::TarGz && !spec.level.compresses() {
            spec.level = crabby_archive::CompressionLevel::Normal;
        }
        spec
    }
    fn edit_out_path(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let spec = self.edit_spec();
        let name = edited_name(&self.doc.display_name, spec);
        let ext = spec.format.extension();
        let stem = name
            .strip_suffix(&format!(".{ext}"))
            .unwrap_or(&name)
            .to_string();
        let mut out = base.join(&name);
        let mut n = 1;
        while out.exists() {
            out = base.join(format!("{stem}-{n}.{ext}"));
            n += 1;
        }
        out
    }
    fn open_edit(&mut self) {
        if self.doc.entries.is_empty() {
            self.status = "Nothing to edit — this archive has no entries.".into();
            return;
        }
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.convert_dialog = false;
        self.edit_dialog = true;
        self.edit_rename = self
            .selected
            .first()
            .and_then(|i| self.doc.entries.get(*i))
            .map(|e| e.name.trim_end_matches('/').to_string())
            .unwrap_or_default();
        self.status =
            "Edit: rename or delete the selected entries, or add the queued files. Writes a new verified archive; the original is never overwritten. Esc closes."
                .into();
    }
    /// Run one edit action from the dialog, prompting for the
    /// password first when kept encrypted entries need it
    /// (the dialog warns the output will not be encrypted).
    fn run_edit(&mut self, ops: Vec<EditOp>, label: String, clear_queue: bool) {
        match self.try_edit(&ops, None, clear_queue) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let plan = self.doc.edit_plan(&ops);
                let detail = format!(
                    "{} in {} include {} password-protected. Enter the archive password to edit. The new {} archive will NOT be password-protected.",
                    label,
                    self.doc.display_name,
                    plan.encrypted,
                    self.edit_spec().format.label()
                );
                self.edit_dialog = false;
                self.show_prompt(
                    Pending::Edit {
                        ops,
                        label,
                        clear_queue,
                    },
                    detail,
                );
            }
            Err(e) => self.status = format!("Edit failed: {e}"),
        }
    }
    fn try_edit(
        &mut self,
        ops: &[EditOp],
        password: Option<&[u8]>,
        clear_queue: bool,
    ) -> ArchiveResult<()> {
        let spec = self.edit_spec();
        let out = self.edit_out_path();
        let report = self.doc.edit_to_file(ops, spec, &out, password)?;
        self.edit_dialog = false;
        if clear_queue {
            self.queue.clear_ready();
        }
        self.status = format!("{}: {}", out.display(), report.summary(spec.format));
        Ok(())
    }
    fn edit_rename_selected(&mut self) {
        let Some(&index) = self.selected.first() else {
            self.status = "Select an entry to rename first.".into();
            return;
        };
        let new_name = self.edit_rename.trim().to_string();
        if new_name.is_empty() {
            self.status = "Rename: type the new entry name first.".into();
            return;
        }
        let label = format!(
            "rename of {}",
            self.doc
                .entries
                .get(index)
                .map(|e| e.name.as_str())
                .unwrap_or("entry")
        );
        self.run_edit(vec![EditOp::Rename { index, new_name }], label, false);
    }
    fn edit_delete_selected(&mut self) {
        if self.selected.is_empty() {
            self.status = "Select entries to delete first.".into();
            return;
        }
        let ops: Vec<EditOp> = self
            .selected
            .iter()
            .map(|&index| EditOp::Delete { index })
            .collect();
        let label = format!(
            "deletion of {} selected entr{}",
            ops.len(),
            if ops.len() == 1 { "y" } else { "ies" }
        );
        self.run_edit(ops, label, false);
    }
    fn edit_add_queued(&mut self) {
        if self.queue.ready_count() == 0 {
            self.status =
                "Queue is empty: drop files onto the window first, then add them here.".into();
            return;
        }
        match self.queue.expand() {
            Ok((items, warnings)) => {
                let count = items.len();
                let ops: Vec<EditOp> = items.into_iter().map(EditOp::Add).collect();
                let label = format!(
                    "addition of {count} queued entr{}",
                    if count == 1 { "y" } else { "ies" }
                );
                if !warnings.is_empty() {
                    self.status = warnings.join("; ");
                }
                self.run_edit(ops, label, true);
            }
            Err(e) => self.status = format!("Edit failed: {e}"),
        }
    }
    fn drop_files(&mut self, paths: Vec<PathBuf>) {
        self.drag_over = false;
        if paths.len() == 1 && looks_like_archive(&paths[0]) {
            self.open(paths.into_iter().next().unwrap());
            return;
        }
        let added = self.queue.add_paths(&paths);
        self.status = format!(
            "Queued {added} item{} for a new {} archive ({} ready). Pick format/level, then Create.",
            if added == 1 { "" } else { "s" },
            self.spec.format.label(),
            self.queue.ready_count()
        );
    }
    fn visible(&self) -> Vec<EntryView> {
        self.doc.visible_entries(&self.filter, self.sort)
    }

    fn sort_label(&self) -> &'static str {
        match self.sort {
            SortKey::ArchiveOrder => tr(self.locale, "sort_archive_order"),
            SortKey::Name => tr(self.locale, "sort_name"),
            SortKey::SizeDesc => tr(self.locale, "sort_largest"),
            SortKey::SizeAsc => tr(self.locale, "sort_smallest"),
            SortKey::ModifiedDesc => tr(self.locale, "sort_newest"),
        }
    }

    fn cycle_sort(&mut self) {
        self.sort = match self.sort {
            SortKey::ArchiveOrder => SortKey::Name,
            SortKey::Name => SortKey::SizeDesc,
            SortKey::SizeDesc => SortKey::SizeAsc,
            SortKey::SizeAsc => SortKey::ModifiedDesc,
            SortKey::ModifiedDesc => SortKey::ArchiveOrder,
        };
        self.scroll = 0;
        self.status = format!("Sorted by {}.", self.sort_label());
        self.persist_prefs();
    }

    fn overwrite_label(&self) -> &'static str {
        match self.overwrite {
            Overwrite::Skip => tr(self.locale, "overwrite_skip"),
            Overwrite::Replace => tr(self.locale, "overwrite_replace"),
            Overwrite::Fail => tr(self.locale, "overwrite_fail"),
        }
    }

    fn cycle_overwrite(&mut self) {
        self.overwrite = match self.overwrite {
            Overwrite::Skip => Overwrite::Replace,
            Overwrite::Replace => Overwrite::Fail,
            Overwrite::Fail => Overwrite::Skip,
        };
        self.status = format!("Extract will: {}.", self.overwrite_label());
        self.persist_prefs();
    }

    /// Bounded preview of the (first) selected entry. Text is
    /// line-wrapped by the dialog; binary shows a hex head and
    /// says so; encrypted/link entries surface the refusal.
    fn open_preview(&mut self) {
        if self.preview.is_none() && self.prompt.is_none() && self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        let Some(&index) = self.selected.first() else {
            self.status = "Select an entry first, then Preview.".into();
            return;
        };
        match self.try_preview(index, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let name = self.doc.entries[index].name.clone();
                let detail = format!(
                    "{name} in {} is password-protected. Enter the archive password to preview it.",
                    self.doc.display_name
                );
                self.show_prompt(Pending::Preview { index, name }, detail);
            }
            Err(e) => {
                let name = self.doc.entries[index].name.clone();
                self.preview = Some((name, vec![format!("Preview unavailable: {e}")]));
            }
        }
    }
    fn try_preview(&mut self, index: usize, password: Option<&[u8]>) -> ArchiveResult<()> {
        let name = self.doc.entries[index].name.clone();
        let lines = match self
            .doc
            .preview_entry_with_password(index, 64 * 1024, password)?
        {
            EntryPreview::Directory => {
                vec!["Directory entry - nothing to preview.".to_string()]
            }
            EntryPreview::Text {
                text,
                truncated,
                total_bytes,
            } => {
                let mut lines: Vec<String> = text.lines().take(20).map(|l| l.to_string()).collect();
                if lines.is_empty() {
                    lines.push("(empty file)".into());
                }
                if truncated || text.lines().count() > 20 {
                    lines.push(format!(
                        "... preview truncated ({} total)",
                        format_size(total_bytes)
                    ));
                }
                lines
            }
            EntryPreview::Binary {
                hex_head,
                total_bytes,
            } => vec![
                format!("Binary entry ({}). First bytes:", format_size(total_bytes)),
                hex_head,
            ],
        };
        self.preview = Some((name, lines));
        Ok(())
    }

    /// Inspect dialog lines: structural probe + listing health
    /// + create-queue preflight, all engine-computed.
    fn inspect_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("Archive: {}", self.doc.display_name),
            format!(
                "Format: {} · {}",
                self.doc.format.label(),
                format_size(self.doc.archive_size)
            ),
            format!("Entries: {}", self.doc.entries.len()),
        ];
        if self.doc.volume_count > 1 {
            lines.push(format!(
                "Split archive: {} volumes joined",
                self.doc.volume_count
            ));
        }
        for recent in self.prefs.recent.iter().take(5) {
            lines.push(format!("Recent: {}", recent.display()));
        }
        let probe = &self.doc.probe;
        if let Some(z) = &probe.zip {
            lines.push(format!(
                "ZIP: {} entries in central directory{}",
                z.entries_total,
                if z.zip64 { " · ZIP64" } else { "" }
            ));
            if z.multi_disk {
                lines.push("Multi-disk archive: other volumes are required.".into());
            }
            if let Some(n) = z.encrypted_entries {
                lines.push(format!("Encrypted entries: {n} (ZIP/WinZip AES, 7z/RAR5 AES-256, RAR4 AES-128 incl. solid; ZIP strong not)"));
            }
        }
        if let Some(t) = &probe.tar {
            lines.push(format!(
                "TAR {}: {} headers, {} bad checksums{}",
                t.variant.label(),
                t.headers_scanned,
                t.bad_checksums,
                if t.truncated { " · truncated" } else { "" }
            ));
        }
        if let Some(g) = &probe.gzip {
            lines.push(format!(
                "Gzip header: {}",
                g.original_name
                    .clone()
                    .unwrap_or_else(|| "no original name".into())
            ));
        }
        if let Some(container) = probe.container {
            lines.push(format!("Container: {container} (read-only format)"));
        }
        lines.extend(self.doc.package_lines());
        if let Some(split) = &probe.split {
            lines.push(format!(
                "Split volume: {} ({})",
                split.base_name, split.scheme
            ));
        }
        if probe.needs_other_volumes() {
            lines.push("This file alone cannot be extracted.".into());
        }
        for w in &probe.warnings {
            lines.push(format!("Warning: {w}"));
        }
        let health = analyze_listing(&self.doc.entries);
        lines.push(format!("Listing health: {}", health.summary()));
        for name in health.nested_archives.iter().take(3) {
            lines.push(format!("{}: {name}", tr(self.locale, "nested_archive")));
        }
        for name in health.extreme_ratio.iter().take(3) {
            lines.push(format!("Extreme compression ratio: {name}"));
        }
        for name in health.windows_hostile.iter().take(3) {
            lines.push(format!("Windows-hostile name: {name}"));
        }
        for (name, size) in health.largest.iter().take(3) {
            lines.push(format!("Largest: {name} ({})", format_size(*size)));
        }
        match self.queue.expand() {
            Ok((items, warnings)) => {
                let pf = preflight_create(&items);
                lines.push(format!("Create queue preflight: {}", pf.summary()));
                for w in warnings.iter().take(3) {
                    lines.push(format!("Queue warning: {w}"));
                }
            }
            Err(e) => lines.push(format!("Create queue preflight unavailable: {e}")),
        }
        if self.is_sample {
            lines.push("Sample archive: probe values are illustrative.".into());
        }
        lines
    }
    fn cycle_theme(&mut self) {
        let next = match self.theme.kind {
            ThemeKind::Light => ThemeKind::Dark,
            ThemeKind::Dark => ThemeKind::Glass,
            ThemeKind::Glass => ThemeKind::Light,
        };
        self.theme = self.a11y.theme(next);
        self.status = format!("{} theme.", self.theme_label());
    }
    fn theme_label(&self) -> &'static str {
        match self.theme.kind {
            ThemeKind::Light => tr(self.locale, "light"),
            ThemeKind::Dark => tr(self.locale, "dark"),
            ThemeKind::Glass => tr(self.locale, "glass"),
        }
    }

    /// Select one entry (single-select) and describe it in the
    /// status bar, exactly as a row click always has.
    fn select_entry(&mut self, index: usize) {
        let Some(entry) = self.doc.entries.get(index) else {
            return;
        };
        self.selected = vec![index];
        self.status = format!(
            "{} — {} · {}{}{}",
            entry.name,
            format_size(entry.size),
            entry.method,
            if entry.detail.is_empty() {
                String::new()
            } else {
                format!(" · {}", entry.detail)
            },
            if entry.encryption.is_encrypted() {
                " — password-protected; Preview, Extract and Test will prompt for its password"
            } else {
                ""
            }
        );
    }

    fn open_inspect(&mut self) {
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = true;
        self.status = "Inspect: probe, listing health and create preflight. Esc closes.".into();
    }

    /// The one activation path: pointer clicks, keyboard
    /// Enter/Space and AT commands all land here, so the three
    /// input paths cannot diverge.
    fn activate(&mut self, id: &str) {
        if let Some(n) = id.strip_prefix("entry:") {
            if let Ok(index) = n.parse::<usize>() {
                self.select_entry(index);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("queue-remove:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < self.queue.items.len() {
                    let name = self.queue.items[i].archive_name.clone();
                    self.queue.remove(i);
                    self.status = format!("Removed {name} from the create queue.");
                }
            }
            return;
        }
        match id {
            "extract-all" => self.extract(false),
            "extract-selected" => self.extract(true),
            "test" => self.test(),
            "inspect" => self.open_inspect(),
            "convert" => self.open_convert(),
            "convert-scope" => {
                self.convert_selected_only = !self.convert_selected_only;
                self.status = if self.convert_selected_only {
                    format!(
                        "Convert scope: {} selected entr{}.",
                        self.selected.len(),
                        if self.selected.len() == 1 { "y" } else { "ies" }
                    )
                } else {
                    "Convert scope: all entries.".into()
                };
            }
            "convert-format" => {
                self.spec.format = self.spec.format.next();
                self.persist_prefs();
                self.status = format!("Convert to {}.", self.spec.format.label());
            }
            "convert-level" => {
                self.spec.level = self.spec.level.next();
                self.persist_prefs();
                self.status = format!("Compression level: {}.", self.spec.level.label());
            }
            "convert-run" => self.run_convert(),
            "edit" => self.open_edit(),
            "edit-rename" => self.edit_rename_selected(),
            "edit-delete" => self.edit_delete_selected(),
            "edit-add-queued" => self.edit_add_queued(),
            "edit-close" => {
                self.edit_dialog = false;
                self.status = "Edit closed — nothing written.".into();
            }
            "edit-rename-field" => {}
            "convert-cancel" => {
                self.convert_dialog = false;
                self.status = "Convert cancelled — nothing written.".into();
            }
            "format" => {
                self.spec.format = self.spec.format.next();
                self.persist_prefs();
                self.status = format!("New archives will be {}.", self.spec.format.label());
            }
            "level" => {
                self.spec.level = self.spec.level.next();
                self.persist_prefs();
                self.status = format!("Compression level: {}.", self.spec.level.label());
            }
            "create" => self.create(),
            "clear-queue" => {
                self.queue.clear();
                self.status = "Create queue cleared.".into();
            }
            "theme" => self.cycle_theme(),
            "filter" => {
                self.filter_focused = true;
                self.status = "Filter entries: type to narrow the listing, Esc clears.".into();
            }
            "sort" => self.cycle_sort(),
            "preview" => self.open_preview(),
            "overwrite" => self.cycle_overwrite(),
            "inspect-close" => self.inspect = false,
            "preview-close" => self.preview = None,
            "password-field" => {}
            "password-unlock" => self.submit_prompt(),
            "password-cancel" => self.cancel_prompt(),
            _ => {}
        }
    }

    /// After keyboard/AT focus moves: selection follows focus
    /// in the entry list, and the filter field's typing focus
    /// tracks a11y focus.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.filter_focused = id == "filter";
            if let Some(n) = id.strip_prefix("entry:") {
                if let Ok(index) = n.parse::<usize>() {
                    self.select_entry(index);
                }
            }
        }
    }

    /// Move entry selection by `delta` visible rows (legacy
    /// arrows / paging past the registered window), scrolling
    /// so the row registers next frame and focus follows it.
    fn move_selection(&mut self, delta: isize) {
        let entries = self.visible();
        if entries.is_empty() {
            return;
        }
        let cur = self
            .selected
            .first()
            .and_then(|sel| entries.iter().position(|e| e.index == *sel))
            .unwrap_or(0);
        let next = (cur as isize + delta).clamp(0, entries.len() as isize - 1) as usize;
        let index = entries[next].index;
        self.select_entry(index);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + 12 {
            self.scroll = next - 11;
        }
        self.pending_focus = Some(format!("entry:{index}"));
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection, issue #9) through the same
    /// activation paths as keyboard input. The password field
    /// accepts SetText into the masked prompt buffer only; its
    /// contents are never published back. Returns true when
    /// anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    let disabled = self
                        .hits
                        .entries()
                        .find(|(_, id, _)| *id == action_id)
                        .map(|(_, _, meta)| meta.disabled)
                        .unwrap_or(true);
                    if !disabled {
                        self.a11y.pointer_focus(&action_id);
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.after_focus_move(A11yKeyOutcome::Focused(action_id));
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "filter" => {
                        self.filter = text.chars().take(128).collect();
                        self.scroll = 0;
                    }
                    "password-field" => {
                        if let Some(prompt) = &mut self.prompt {
                            prompt.replace(&text);
                        }
                    }
                    "edit-rename-field" => {
                        self.edit_rename = text.chars().take(512).collect();
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Archive entries, Create queue):
                    // resolve child index through the tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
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
                // No range values, multi-selection or caret
                // control in Archive: honestly unhandled.
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Keyboard routing: Tab/Shift+Tab/arrows/Home/End/
    /// PageUp/PageDown move focus through the registered
    /// controls, Alt+letter mnemonics jump, Enter/Space
    /// activates. Legacy shortcuts (E/T/I/P, Ctrl+F, arrows
    /// moving selection when nothing is focused, Esc closing
    /// dialogs / clearing the filter) are preserved. Modal
    /// dialogs trap traversal to their own controls because
    /// only those are registered while open.
    /// Returns true when the key was consumed.
    fn handle_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        // Modal password prompt owns the keyboard.
        if self.prompt.is_some() {
            match key {
                Key::Escape => {
                    self.cancel_prompt();
                    return true;
                }
                Key::Backspace => {
                    if let Some(prompt) = &mut self.prompt {
                        prompt.backspace();
                    }
                    return true;
                }
                Key::Tab => {
                    let outcome = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End => {
                    let nav = match key {
                        Key::Left => A11yKey::Left,
                        Key::Right => A11yKey::Right,
                        Key::Up => A11yKey::Up,
                        Key::Down => A11yKey::Down,
                        Key::Home => A11yKey::Home,
                        _ => A11yKey::End,
                    };
                    let outcome = self.a11y.handle_key(nav);
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Enter | Key::Space => {
                    // Enter on the field (or unfocused) unlocks,
                    // as before; Enter/Space on Cancel cancels.
                    // Space in the field is password text and
                    // arrives as a Text event, never activation.
                    match self.a11y.focused_id() {
                        Some("password-cancel") => self.cancel_prompt(),
                        Some("password-unlock") => self.submit_prompt(),
                        _ if key == Key::Enter => self.submit_prompt(),
                        _ => {}
                    }
                    return true;
                }
                _ => return false,
            }
        }
        if self.preview.is_some() || self.inspect || self.convert_dialog || self.edit_dialog {
            match key {
                Key::Escape => {
                    self.preview = None;
                    self.inspect = false;
                    if self.convert_dialog {
                        self.convert_dialog = false;
                        self.status = "Convert cancelled — nothing written.".into();
                    }
                    if self.edit_dialog {
                        self.edit_dialog = false;
                        self.status = "Edit closed — nothing written.".into();
                    }
                    return true;
                }
                Key::Backspace if self.edit_dialog => {
                    self.edit_rename.pop();
                    return true;
                }
                Key::Tab => {
                    let outcome = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Enter | Key::Space => {
                    // In the edit dialog, Enter in the rename
                    // field renames and Space is name text
                    // (arrives as a Text event); buttons still
                    // activate when Tab-focused.
                    if self.edit_dialog
                        && matches!(self.a11y.focused_id(), None | Some("edit-rename-field"))
                    {
                        if key == Key::Enter {
                            self.edit_rename_selected();
                        }
                        return true;
                    }
                    if let A11yKeyOutcome::Activate(id) =
                        self.a11y.handle_key(if key == Key::Enter {
                            A11yKey::Enter
                        } else {
                            A11yKey::Space
                        })
                    {
                        self.activate(&id);
                    }
                    return true;
                }
                Key::Char(c) if self.edit_dialog && !modifiers.ctrl && !modifiers.alt => {
                    // Rename-field typing arrives as Text
                    // events; legacy letter shortcuts stay inert
                    // behind the dialog.
                    let _ = c;
                    return false;
                }
                Key::Char(c) if !modifiers.ctrl && !modifiers.alt => {
                    // Legacy: I toggles inspect closed, P
                    // re-previews; other letters stay inert
                    // behind the dialog.
                    match c.to_ascii_lowercase() {
                        'c' if self.convert_dialog => {
                            self.convert_dialog = false;
                            self.status = "Convert cancelled — nothing written.".into();
                            return true;
                        }
                        'i' if self.inspect && self.preview.is_none() => {
                            self.inspect = false;
                            return true;
                        }
                        'p' if !self.inspect => {
                            self.open_preview();
                            return true;
                        }
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        match key {
            Key::Escape if self.filter_focused => {
                self.filter_focused = false;
                self.filter.clear();
                self.scroll = 0;
                true
            }
            Key::Backspace if self.filter_focused => {
                self.filter.pop();
                self.scroll = 0;
                true
            }
            Key::Tab => {
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                self.after_focus_move(outcome);
                true
            }
            Key::Left
            | Key::Right
            | Key::Up
            | Key::Down
            | Key::Home
            | Key::End
            | Key::PageUp
            | Key::PageDown => {
                let focused = self.a11y.focused_id().map(str::to_string);
                let in_entries = focused
                    .as_deref()
                    .map(|id| id.starts_with("entry:"))
                    .unwrap_or(false);
                // Paging in the entry list moves selection by
                // a screenful and scrolls, registered or not.
                if in_entries && matches!(key, Key::PageUp | Key::PageDown) {
                    self.move_selection(if key == Key::PageDown { 12 } else { -12 });
                    return true;
                }
                if focused.is_none() {
                    // Legacy: arrows move the selection.
                    match key {
                        Key::Down => self.move_selection(1),
                        Key::Up => self.move_selection(-1),
                        Key::PageDown => self.move_selection(12),
                        Key::PageUp => self.move_selection(-12),
                        _ => return false,
                    }
                    return true;
                }
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    Key::End => A11yKey::End,
                    Key::PageUp => A11yKey::PageUp,
                    _ => A11yKey::PageDown,
                };
                let outcome = self.a11y.handle_key(nav);
                match outcome {
                    A11yKeyOutcome::Focused(_) => self.after_focus_move(outcome),
                    // At the edge of the registered entry
                    // window: scroll one row further so
                    // keyboard users can reach every entry.
                    A11yKeyOutcome::Trapped | A11yKeyOutcome::Unhandled if in_entries => {
                        match key {
                            Key::Down => self.move_selection(1),
                            Key::Up => self.move_selection(-1),
                            _ => {}
                        }
                    }
                    _ => {}
                }
                true
            }
            Key::Enter | Key::Space => {
                // Space/Enter in the filter field is text /
                // inert, never activation of another control.
                if self.filter_focused {
                    return key == Key::Enter;
                }
                match self.a11y.handle_key(if key == Key::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                }) {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            Key::Char(c) if modifiers.alt && !modifiers.ctrl => {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                moved
            }
            Key::Char(c) if modifiers.ctrl && c.eq_ignore_ascii_case(&'f') => {
                self.filter_focused = true;
                self.a11y.focus("filter");
                true
            }
            Key::Char(c) if !self.filter_focused && !modifiers.ctrl && !modifiers.alt => {
                match c.to_ascii_lowercase() {
                    'e' => {
                        self.extract(false);
                        true
                    }
                    't' => {
                        self.test();
                        true
                    }
                    'i' => {
                        self.open_inspect();
                        true
                    }
                    'p' => {
                        self.open_preview();
                        true
                    }
                    'c' => {
                        self.open_convert();
                        true
                    }
                    'd' => {
                        self.open_edit();
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

// ---------- layout ----------
#[derive(Clone, Copy, PartialEq)]
enum Btn {
    ExtractAll,
    ExtractSelected,
    Test,
    Inspect,
    Convert,
    Format,
    Level,
    Create,
    ClearQueue,
    Theme,
}

fn buttons(w: f32, app: &App) -> Vec<(Btn, Rect, String, bool)> {
    // (id, rect, label, primary)
    let y = title_h() + 8.0 * scale_s();
    let mut x = 14.0;
    let mut out = Vec::new();
    let mut push =
        |id: Btn, label: String, width: f32, primary: bool, gap: f32, out: &mut Vec<_>| {
            let width = width * scale_s().sqrt();
            out.push((id, Rect::new(x, y, width, 32.0 * scale_s()), label, primary));
            x += width + 8.0 + gap;
        };
    push(
        Btn::ExtractAll,
        tr(app.locale, "extract_all").into(),
        104.0,
        true,
        0.0,
        &mut out,
    );
    push(
        Btn::ExtractSelected,
        tr(app.locale, "extract_selected").into(),
        138.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Test,
        tr(app.locale, "test").into(),
        64.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Inspect,
        tr(app.locale, "inspect").into(),
        84.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Convert,
        tr(app.locale, "convert").into(),
        92.0,
        false,
        14.0,
        &mut out,
    );
    push(
        Btn::Format,
        format!("{}: {}", tr(app.locale, "format"), app.spec.format.label()),
        118.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Level,
        format!("{}: {}", tr(app.locale, "level"), app.spec.level.label()),
        168.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Create,
        format!(
            "{} ({})",
            tr(app.locale, "create_archive"),
            app.queue.ready_count()
        ),
        168.0,
        app.queue.ready_count() > 0,
        0.0,
        &mut out,
    );
    push(
        Btn::ClearQueue,
        tr(app.locale, "clear_queue").into(),
        104.0,
        false,
        0.0,
        &mut out,
    );
    out.push((
        Btn::Theme,
        Rect::new(
            w - 14.0 - 118.0 * scale_s().sqrt(),
            10.0,
            118.0 * scale_s().sqrt(),
            32.0 * scale_s(),
        ),
        format!("{}: {}", tr(app.locale, "theme"), app.theme_label()),
        false,
    ));
    out
}

fn table_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        side_w() + 14.0,
        title_h() + cmd_h() + 58.0 * scale_s(),
        (w - side_w() - 28.0).max(200.0),
        (h - title_h() - cmd_h() - status_h() - 70.0 * scale_s()).max(120.0),
    )
}

/// Listing controls row above the table: filter field, Sort,
/// Preview, overwrite mode. (filter, sort, preview, overwrite)
fn listing_controls(w: f32) -> (Rect, Rect, Rect, Rect, Rect) {
    let x = side_w() + 14.0;
    let y = title_h() + cmd_h() + 12.0 * scale_s();
    let table_w = (w - side_w() - 28.0).max(200.0);
    let ch = 34.0 * scale_s();
    let cw = scale_s().sqrt();
    let filter = Rect::new(x, y, (table_w - 656.0 * cw).max(140.0), ch);
    let sort = Rect::new(filter.right() + 8.0, y, 196.0 * cw, ch);
    let preview = Rect::new(sort.right() + 8.0, y, 104.0 * cw, ch);
    let edit = Rect::new(preview.right() + 8.0, y, 88.0 * cw, ch);
    let overwrite = Rect::new(edit.right() + 8.0, y, 220.0 * cw, ch);
    (filter, sort, preview, edit, overwrite)
}

/// Sidebar geometry shared by draw + click (queue row remove).
fn sidebar_rect(h: f32) -> Rect {
    Rect::new(
        14.0,
        title_h() + cmd_h() + 12.0 * scale_s(),
        side_w() - 14.0,
        h - title_h() - cmd_h() - status_h() - 24.0 * scale_s(),
    )
}

/// Baseline y of the first create-queue row in the sidebar.
fn queue_first_baseline(h: f32) -> f32 {
    sidebar_rect(h).y() + 216.0 * scale_s()
}

// ---------- drawing ----------
fn draw_folder(p: &mut Painter, x: f32, y: f32) {
    let c = Color::rgb(0xf2, 0xc1, 0x4c);
    p.rounded_rect(Rect::new(x, y + 3.0, 20.0, 14.0), 3.0, c);
    p.rounded_rect(Rect::new(x, y, 10.0, 6.0), 2.0, c);
}
fn draw_file(p: &mut Painter, x: f32, y: f32, t: &Theme) {
    p.rounded_rect(Rect::new(x + 3.0, y, 14.0, 18.0), 2.0, t.control);
    p.border(Rect::new(x + 3.0, y, 14.0, 18.0), 2.0, 1.0, t.border);
    p.fill_rect(Rect::new(x + 6.0, y + 5.0, 8.0, 2.0), CRAB);
    p.fill_rect(Rect::new(x + 6.0, y + 9.0, 8.0, 2.0), t.text_faint);
    p.fill_rect(Rect::new(x + 6.0, y + 13.0, 5.0, 2.0), t.text_faint);
}

/// Word-wrap to at most two lines, ellipsizing overflow, so
/// dialog text never overlaps or runs past its panel.
fn wrap_two(text: &Text, s: &str, size: f32, max_w: f32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let cand = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if text.width(&cand, size) <= max_w {
            cur = cand;
        } else {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            cur = word.to_string();
            if lines.len() == 2 {
                break;
            }
        }
    }
    if lines.len() < 2 && !cur.is_empty() {
        lines.push(cur);
    }
    // Ellipsize the second line if words were dropped.
    let dropped = lines.join(" ").split_whitespace().count() < s.split_whitespace().count();
    if let Some(last) = lines.last_mut() {
        if dropped {
            *last = text.fit(&format!("{last} …"), size, max_w);
        } else {
            *last = text.fit(last, size, max_w);
        }
    }
    lines
}

/// Password dialog geometry shared by draw + click:
/// (dialog, password field, Unlock button, Cancel button).
fn prompt_rects(w: f32, h: f32, has_error: bool) -> (Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(360.0, 540.0);
    let dh = if has_error { 344.0 } else { 292.0 };
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let field = Rect::new(d.x() + 24.0, d.y() + 154.0, dw - 48.0, 40.0);
    let unlock = Rect::new(d.right() - 24.0 - 130.0, d.bottom() - 58.0, 130.0, 38.0);
    let cancel = Rect::new(unlock.x() - 10.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, field, unlock, cancel)
}

fn draw_lock(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    // Shackle: rounded border whose lower half the body covers.
    p.border(Rect::new(cx - 7.0, cy - 13.0, 14.0, 16.0), 7.0, 3.0, color);
    // Body + keyhole.
    p.rounded_rect(Rect::new(cx - 11.0, cy - 2.0, 22.0, 16.0), 3.5, color);
    p.circle(Point::new(cx, cy + 4.0), 3.0, Color::WHITE);
    p.fill_rect(Rect::new(cx - 1.2, cy + 5.0, 2.4, 5.0), Color::WHITE);
}

/// Inspect dialog geometry shared by draw + registry.
fn inspect_rect(app: &App, w: f32, h: f32) -> Rect {
    let dw = (w - 80.0).min(640.0 * scale_s().sqrt());
    let dh = ((92.0 + app.inspect_lines().len() as f32 * 24.0) * scale_s()).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// Preview dialog geometry shared by draw + registry.
fn preview_rect(lines: usize, w: f32, h: f32) -> Rect {
    let dw = (w - 80.0).min(760.0 * scale_s().sqrt());
    let dh = ((120.0 + lines as f32 * 20.0) * scale_s()).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// Convert dialog geometry shared by draw + registry:
/// (dialog, scope, format, level, cancel, run).
fn convert_rects(w: f32, h: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(420.0, 600.0);
    let dh = 372.0;
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let row_y = d.y() + 168.0;
    let scope = Rect::new(d.x() + 24.0, row_y, dw - 48.0, 36.0);
    let half = (dw - 56.0) / 2.0;
    let format = Rect::new(d.x() + 24.0, row_y + 46.0, half, 36.0);
    let level = Rect::new(format.right() + 8.0, row_y + 46.0, half, 36.0);
    let run = Rect::new(d.right() - 24.0 - 150.0, d.bottom() - 58.0, 150.0, 38.0);
    let cancel = Rect::new(run.x() - 10.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, scope, format, level, cancel, run)
}

/// Edit dialog geometry: (dialog, rename field, rename,
/// delete, add-queued, close).
fn edit_rects(w: f32, h: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(460.0, 640.0);
    let dh = 404.0;
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let field = Rect::new(d.x() + 24.0, d.y() + 150.0, dw - 48.0, 38.0);
    let half = (dw - 56.0) / 2.0;
    let rename = Rect::new(d.x() + 24.0, d.y() + 198.0, half, 38.0);
    let delete = Rect::new(rename.right() + 8.0, d.y() + 198.0, half, 38.0);
    let add = Rect::new(d.x() + 24.0, d.y() + 246.0, dw - 48.0, 38.0);
    let close = Rect::new(d.right() - 24.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, field, rename, delete, add, close)
}

/// Visible Close button in inspect/preview dialogs.
fn dialog_close_rect(d: Rect) -> Rect {
    Rect::new(
        d.right() - 24.0 - 86.0 * scale_s().sqrt(),
        d.y() + 16.0 * scale_s(),
        86.0 * scale_s().sqrt(),
        30.0 * scale_s(),
    )
}

/// Paint the visible Close button shared by inspect/preview.
fn draw_dialog_close(app: &App, text: &Text, p: &mut Painter, d: Rect, pal: &suite::Pal) {
    let r = dialog_close_rect(d);
    let (fg, _) = suite::button_surface(
        p,
        r,
        suite::Btn::Normal,
        pal,
        suite::BtnState {
            hover: r.contains(app.hover),
            ..Default::default()
        },
    );
    let lw = text.width("Close", 12.5);
    text.draw(
        p,
        "Close",
        r.center().x - lw / 2.0,
        r.center().y + 4.5,
        12.5,
        fg,
    );
}

/// Rebuild the semantic hit registry for this frame, in Tab
/// order. Modal dialogs register only their own controls, so
/// keyboard traversal and AT browse are contained while open;
/// the background is represented by the disabled dialog node.
fn build_hits(app: &mut App, w: f32, h: f32) {
    app.hits.clear();
    if let Some(prompt) = &app.prompt {
        let (d, field, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
        let mut label = format!("{}: {}", prompt.title, prompt.detail);
        if let Some(error) = prompt.error() {
            label.push_str(&format!(" {error}"));
        }
        if prompt.attempts() > 0 {
            label.push_str(&format!(" Attempt {}.", prompt.attempts() + 1));
        }
        app.hits.push_semantic(
            d,
            "password-dialog",
            HitMeta::button(label).role(ui::Role::Dialog).disabled(true),
        );
        // Name carries only a character count: the password
        // itself never reaches the semantics tree.
        app.hits.push_semantic(
            field,
            "password-field",
            HitMeta::button(format!(
                "Archive password, {} characters entered",
                prompt.char_count()
            ))
            .role(ui::Role::TextField),
        );
        app.hits
            .push_semantic(cancel, "password-cancel", HitMeta::button("Cancel"));
        app.hits
            .push_semantic(unlock, "password-unlock", HitMeta::button("Unlock"));
        return;
    }
    if let Some((name, lines)) = &app.preview {
        let d = preview_rect(lines.len(), w, h);
        app.hits.push_semantic(
            d,
            "preview-dialog",
            HitMeta::button(format!("Preview: {name}"))
                .role(ui::Role::Dialog)
                .disabled(true),
        );
        app.hits.push_semantic(
            dialog_close_rect(d),
            "preview-close",
            HitMeta::button("Close preview"),
        );
        return;
    }
    if app.convert_dialog {
        let (d, scope, format, level, cancel, run) = convert_rects(w, h);
        let plan = app.convert_plan();
        app.hits.push_semantic(
            d,
            "convert-dialog",
            HitMeta::button(format!(
                "Convert {} to {}: {}",
                app.doc.display_name,
                app.spec.format.label(),
                plan.summary()
            ))
            .role(ui::Role::Dialog)
            .disabled(true),
        );
        app.hits.push_semantic(
            scope,
            "convert-scope",
            HitMeta::button(if app.convert_selected_only {
                format!("Scope: {} selected entries", app.selected.len())
            } else {
                "Scope: all entries".to_string()
            }),
        );
        app.hits.push_semantic(
            format,
            "convert-format",
            HitMeta::button(format!("Format: {}", app.spec.format.label())),
        );
        app.hits.push_semantic(
            level,
            "convert-level",
            HitMeta::button(format!("Level: {}", app.spec.level.label())),
        );
        app.hits
            .push_semantic(cancel, "convert-cancel", HitMeta::button("Cancel"));
        app.hits.push_semantic(
            run,
            "convert-run",
            HitMeta::button(format!("Convert to {}", app.spec.format.label()))
                .disabled(!plan.is_ready()),
        );
        return;
    }
    if app.edit_dialog {
        let (d, field, rename, delete, add, close) = edit_rects(w, h);
        let selected_name = app
            .selected
            .first()
            .and_then(|i| app.doc.entries.get(*i))
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "no entry selected".into());
        app.hits.push_semantic(
            d,
            "edit-dialog",
            HitMeta::button(format!(
                "Edit {}: rename or delete selected entries, or add queued files. Writes {} as {}; the original is never overwritten.",
                app.doc.display_name,
                app.edit_out_path().display(),
                app.edit_spec().format.label()
            ))
            .role(ui::Role::Dialog)
            .disabled(true),
        );
        app.hits.push_semantic(
            field,
            "edit-rename-field",
            HitMeta::button(format!("New name for {selected_name}: {}", app.edit_rename))
                .role(ui::Role::TextField),
        );
        app.hits.push_semantic(
            rename,
            "edit-rename",
            HitMeta::button("Rename selected entry").disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            delete,
            "edit-delete",
            HitMeta::button(format!(
                "Delete {} selected entr{}",
                app.selected.len(),
                if app.selected.len() == 1 { "y" } else { "ies" }
            ))
            .disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            add,
            "edit-add-queued",
            HitMeta::button(format!(
                "Add {} queued file(s) to the archive",
                app.queue.ready_count()
            ))
            .disabled(app.queue.ready_count() == 0),
        );
        app.hits
            .push_semantic(close, "edit-close", HitMeta::button("Close"));
        return;
    }
    if app.inspect {
        let d = inspect_rect(app, w, h);
        app.hits.push_semantic(
            d,
            "inspect-dialog",
            HitMeta::button("Inspect archive")
                .role(ui::Role::Dialog)
                .disabled(true),
        );
        app.hits.push_semantic(
            dialog_close_rect(d),
            "inspect-close",
            HitMeta::button("Close inspect dialog"),
        );
        return;
    }
    // Command bar, left to right, theme last (as painted).
    for (btn, r, label, _) in buttons(w, app) {
        let (id, meta) = match btn {
            Btn::ExtractAll => (
                "extract-all",
                HitMeta::button(label).access_key('e').shortcut("E"),
            ),
            Btn::ExtractSelected => (
                "extract-selected",
                HitMeta::button(label).disabled(app.selected.is_empty()),
            ),
            Btn::Test => ("test", HitMeta::button(label).access_key('t').shortcut("T")),
            Btn::Inspect => (
                "inspect",
                HitMeta::button(label).access_key('i').shortcut("I"),
            ),
            Btn::Convert => (
                "convert",
                HitMeta::button(label)
                    .access_key('c')
                    .shortcut("C")
                    .disabled(app.doc.entries.is_empty()),
            ),
            Btn::Format => ("format", HitMeta::button(label)),
            Btn::Level => ("level", HitMeta::button(label)),
            Btn::Create => (
                "create",
                HitMeta::button(format!("Create Archive, {} ready", app.queue.ready_count()))
                    .disabled(app.queue.ready_count() == 0),
            ),
            Btn::ClearQueue => (
                "clear-queue",
                HitMeta::button(label).disabled(app.queue.items.is_empty()),
            ),
            Btn::Theme => ("theme", HitMeta::button(label)),
        };
        app.hits.push_semantic(r, id, meta);
    }
    // Create-queue remove controls (visible rows only).
    {
        let side = sidebar_rect(h);
        let first = queue_first_baseline(h);
        for (i, item) in app.queue.items.iter().take(9).enumerate() {
            let baseline = first + i as f32 * 24.0 * scale_s();
            let remove = Rect::new(
                side.right() - 32.0,
                baseline - 16.0 * scale_s(),
                20.0 * scale_s(),
                20.0 * scale_s(),
            );
            app.hits.push_semantic(
                remove,
                format!("queue-remove:{i}"),
                HitMeta::button(format!(
                    "Remove {} from the create queue",
                    item.archive_name
                ))
                .group("Create queue"),
            );
        }
    }
    // Listing controls.
    {
        let (filter, sort_b, preview_b, edit_b, overwrite_b) = listing_controls(w);
        let filter_label = if app.filter.is_empty() {
            tr(app.locale, "filter_hint").to_string()
        } else {
            format!("Filter entries: {}", app.filter)
        };
        app.hits.push_semantic(
            filter,
            "filter",
            HitMeta::button(filter_label)
                .role(ui::Role::TextField)
                .access_key('f')
                .shortcut("Ctrl+F"),
        );
        app.hits.push_semantic(
            sort_b,
            "sort",
            HitMeta::button(format!("Sort: {}", app.sort_label())),
        );
        app.hits.push_semantic(
            preview_b,
            "preview",
            HitMeta::button("Preview")
                .access_key('p')
                .shortcut("P")
                .disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            edit_b,
            "edit",
            HitMeta::button(tr(app.locale, "edit"))
                .access_key('d')
                .shortcut("D")
                .disabled(app.doc.entries.is_empty()),
        );
        app.hits.push_semantic(
            overwrite_b,
            "overwrite",
            HitMeta::button(format!("Extract: {}", app.overwrite_label())),
        );
    }
    // Visible entry rows as a roving list; selection state
    // mirrors the painted selection (multi-select included).
    {
        let table = table_rect(w, h);
        let entries = app.visible();
        let visible = ((table.height() - 48.0 * scale_s()) / row_h())
            .floor()
            .max(1.0) as usize;
        let start = app.scroll.min(entries.len().saturating_sub(1));
        for (vi, entry) in entries.iter().skip(start).take(visible).enumerate() {
            let ry = table.y() + 42.0 * scale_s() + vi as f32 * row_h();
            let row = Rect::new(table.x() + 8.0, ry, table.width() - 16.0, row_h() - 2.0);
            let label = if entry.is_dir {
                format!("{}, folder", entry.name)
            } else {
                format!(
                    "{}, {}, {}, {}",
                    entry.name,
                    format_size(entry.size),
                    entry.method,
                    entry.encryption.label()
                )
            };
            app.hits.push_semantic(
                row,
                format!("entry:{}", entry.index),
                HitMeta::button(label)
                    .role(ui::Role::ListItem)
                    .group("Archive entries")
                    .selected(app.selected.contains(&entry.index)),
            );
        }
    }
    // Status bar: announced, never a Tab stop.
    app.hits.push_semantic(
        Rect::new(0.0, h - status_h(), w, status_h()),
        "status",
        HitMeta::button(app.status.clone())
            .role(ui::Role::StatusBar)
            .disabled(true),
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    build_hits(app, w, h);
    let t = &app.theme;
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    suite::draw_background(&mut p, w, h, t.kind, &app.a11y.palette(t.kind));

    // Title bar: navy chrome in every theme (suite identity).
    let pal = app.a11y.palette(t.kind);
    suite::panel_gradient(
        &mut p,
        Rect::new(0.0, 0.0, w, title_h()),
        pal.chrome_top,
        pal.chrome_bottom,
        t.is_glass(),
    );
    p.fill_rect(Rect::new(0.0, title_h() - 1.0, w, 1.0), pal.accent);
    suite::button_surface(
        &mut p,
        Rect::new(14.0, 10.0, 32.0 * scale_s(), 32.0 * scale_s()),
        suite::Btn::Accent,
        &pal,
        suite::BtnState::default(),
    );
    suite::crab_mark(
        &mut p,
        Point::new(14.0 + 16.0 * scale_s(), 10.0 + 17.0 * scale_s()),
        9.0 * scale_s(),
        Color::WHITE,
    );
    text.draw(
        &mut p,
        "Crabby Archive",
        14.0 + 42.0 * scale_s(),
        25.0 * scale_s(),
        16.0,
        Color::WHITE,
    );
    let sub = format!(
        "{}  ·  {}  ·  {} files  ·  {}{}",
        app.doc.display_name,
        app.doc.format.label(),
        app.doc.file_count(),
        format_size(app.doc.archive_size),
        if app.is_sample { "  ·  SAMPLE" } else { "" }
    );
    text.draw(
        &mut p,
        &text.fit(&sub, 12.0, w - 430.0 * scale_s().sqrt()),
        14.0 + 42.0 * scale_s(),
        43.0 * scale_s(),
        12.0,
        Color::rgb(0xb4, 0xc4, 0xd8),
    );

    // Command bar buttons.
    for (_, r, label, primary) in buttons(w, app) {
        let hov = r.contains(app.hover);
        let pal = app.a11y.palette(t.kind);
        let style = if primary {
            suite::Btn::Accent
        } else {
            suite::Btn::Normal
        };
        let (fg, _) = suite::button_surface(
            &mut p,
            r,
            style,
            &pal,
            suite::BtnState {
                hover: hov,
                ..Default::default()
            },
        );
        let label = text.fit(&label, 13.0, r.width() - 8.0);
        let lw = text.width(&label, 13.0);
        text.draw(
            &mut p,
            &label,
            r.center().x - lw / 2.0,
            r.center().y + 4.5 * scale_s(),
            13.0,
            fg,
        );
    }

    // Sidebar: archive info + create queue.
    let side = sidebar_rect(h);
    if t.is_glass() {
        p.glass_panel(side, 12.0, t.surface, 18.0);
    } else {
        p.rounded_rect(side, 10.0, t.surface);
        p.border(side, 10.0, 1.0, t.border);
    }
    let sx = side.x() + 16.0;
    let mut sy = side.y() + 30.0 * scale_s();
    text.draw(&mut p, "Archive", sx, sy, 14.0, t.text);
    sy += 12.0 * scale_s();
    let info: Vec<(String, String)> = vec![
        ("Format".into(), app.doc.format.label().into()),
        ("Archive size".into(), format_size(app.doc.archive_size)),
        ("Files".into(), app.doc.file_count().to_string()),
        ("Unpacked".into(), format_size(app.doc.total_unpacked())),
        (
            "Password-protected".into(),
            if app.doc.has_encrypted() {
                format!("{} entries", app.doc.encrypted_count())
            } else {
                "None detected".into()
            },
        ),
    ];
    for (k, v) in info {
        sy += 22.0 * scale_s();
        // Fit the label against the value so long labels
        // ("Password-protected") never run under it at scale.
        let label = text.fit(
            &k,
            12.5,
            (side.width() - 40.0 - text.width(&v, 12.5)).max(40.0),
        );
        text.draw(&mut p, &label, sx, sy, 12.5, t.text_muted);
        text.draw_right(&mut p, &v, side.right() - 16.0, sy, 12.5, t.text);
    }
    sy += 34.0 * scale_s();
    p.fill_rect(
        Rect::new(sx, sy - 14.0 * scale_s(), side.width() - 32.0, 1.0),
        t.border,
    );
    text.draw(
        &mut p,
        "Create queue",
        sx,
        sy + 8.0 * scale_s(),
        14.0,
        t.text,
    );
    sy += 30.0 * scale_s();
    if app.queue.items.is_empty() {
        // Cap the hint above the pinned health card; line
        // offsets below scale with the capped height.
        let hint_h =
            (86.0 * scale_s()).min((side.bottom() - 108.0 * scale_s() - 12.0 - sy).max(48.0));
        let hint = Rect::new(sx, sy, side.width() - 32.0, hint_h);
        p.rounded_rect(hint, 8.0, t.control);
        p.border(hint, 8.0, 1.0, if app.drag_over { CRAB } else { t.border });
        // Two lines when the capped hint is too short for
        // three scaled baselines without overlap.
        let hint_lines: [(&str, f32, Color); 3] = if hint_h < 80.0 * scale_s() {
            [
                ("Drop files here to queue.", 36.0, t.text_muted),
                ("Drop an archive to open it.", 62.0, t.text_faint),
                ("", 86.0, t.text_faint),
            ]
        } else {
            [
                ("Drop files here to queue", 30.0, t.text_muted),
                ("them for a new archive.", 50.0, t.text_muted),
                ("Drop an archive to open it.", 70.0, t.text_faint),
            ]
        };
        for (line, off, color) in hint_lines {
            if !line.is_empty() {
                text.draw(
                    &mut p,
                    &text.fit(line, 12.5, hint.width() - 24.0),
                    sx + 14.0,
                    sy + hint_h * off / 86.0,
                    12.5,
                    color,
                );
            }
        }
    } else {
        for item in app.queue.items.iter().take(9) {
            let (mark, color) = match item.state {
                QueueState::Ready => ("Ready", t.text_muted),
                QueueState::Missing => ("Missing", t.danger),
                QueueState::Duplicate => ("Duplicate name", t.danger),
                QueueState::Symlink => ("Symlink skipped", t.danger),
                QueueState::Unsupported => ("Unsupported", t.danger),
            };
            if item.is_dir {
                draw_folder(&mut p, sx, sy - 13.0);
            } else {
                draw_file(&mut p, sx, sy - 14.0, t);
            }
            let name = text.fit(&item.archive_name, 12.5, side.width() - 150.0);
            text.draw(&mut p, &name, sx + 28.0, sy, 12.5, t.text);
            text.draw_right(&mut p, mark, side.right() - 38.0, sy, 11.5, color);
            // Remove control for this queue row.
            let remove = Rect::new(
                side.right() - 32.0,
                sy - 16.0 * scale_s(),
                20.0 * scale_s(),
                20.0 * scale_s(),
            );
            if remove.contains(app.hover) {
                p.rounded_rect(remove, 5.0, t.surface_hover);
            }
            text.draw(
                &mut p,
                "x",
                remove.x() + 6.0,
                remove.center().y + 4.0,
                12.0,
                t.text_muted,
            );
            sy += 24.0 * scale_s();
        }
        if app.queue.items.len() > 9 {
            text.draw(
                &mut p,
                &format!("+ {} more", app.queue.items.len() - 9),
                sx + 28.0,
                sy,
                12.0,
                t.text_faint,
            );
        }
    }

    // Listing-health panel pinned to the sidebar bottom:
    // duplicates / case collisions / unsafe names / savings.
    {
        let health = analyze_listing(&app.doc.entries);
        let card = Rect::new(
            sx,
            side.bottom() - 108.0 * scale_s(),
            side.width() - 32.0,
            92.0 * scale_s(),
        );
        p.rounded_rect(card, 10.0, t.control);
        p.border(card, 10.0, 1.0, t.border);
        p.fill_rect(
            Rect::new(card.x(), card.y() + 10.0, 3.0, card.height() - 20.0),
            if health.is_clean() {
                Color::rgb(0x1e, 0x9e, 0x63)
            } else {
                t.danger
            },
        );
        text.draw(
            &mut p,
            "LISTING HEALTH",
            card.x() + 14.0,
            card.y() + 24.0 * scale_s(),
            11.0,
            t.text_faint,
        );
        let verdict = text.fit(&health.summary(), 12.5, card.width() - 28.0);
        text.draw(
            &mut p,
            &verdict,
            card.x() + 14.0,
            card.y() + 46.0 * scale_s(),
            12.5,
            t.text,
        );
        let detail = match health.largest.first() {
            Some((name, size)) => format!(
                "Largest: {} ({})",
                name.rsplit('/').next().unwrap_or(name),
                format_size(*size)
            ),
            None => "No files in this archive".to_string(),
        };
        let detail = text.fit(&detail, 11.5, card.width() - 28.0);
        text.draw(
            &mut p,
            &detail,
            card.x() + 14.0,
            card.y() + 68.0 * scale_s(),
            11.5,
            t.text_muted,
        );
        let queue_line = if app.queue.items.is_empty() {
            if scale_s() > 1.3 {
                "Preflight before writing".to_string()
            } else {
                "Create preflight runs before writing".to_string()
            }
        } else {
            format!("{} queued for create preflight", app.queue.ready_count())
        };
        let queue_line = text.fit(&queue_line, 11.5, card.width() - 28.0);
        text.draw(
            &mut p,
            &queue_line,
            card.x() + 14.0,
            card.y() + 84.0 * scale_s(),
            11.5,
            t.text_faint,
        );
    }

    // Listing controls: filter / sort / preview / overwrite.
    {
        let (filter, sort_b, preview_b, edit_b, overwrite_b) = listing_controls(w);
        p.rounded_rect(filter, 8.0, t.content);
        p.border(
            filter,
            8.0,
            if app.filter_focused { 1.5 } else { 1.0 },
            if app.filter_focused { CRAB } else { t.border },
        );
        let shown = if app.filter.is_empty() {
            tr(app.locale, "filter_hint").to_string()
        } else {
            format!("{}|", app.filter)
        };
        let color = if app.filter.is_empty() {
            t.text_faint
        } else {
            t.text
        };
        text.draw(
            &mut p,
            &text.fit(&shown, 13.0, filter.width() - 20.0),
            filter.x() + 12.0,
            filter.center().y + 5.0 * scale_s(),
            13.0,
            color,
        );
        let controls: [(Rect, String, bool); 4] = [
            (sort_b, format!("Sort: {}", app.sort_label()), false),
            (preview_b, "Preview".into(), !app.selected.is_empty()),
            (edit_b, tr(app.locale, "edit").into(), false),
            (
                overwrite_b,
                format!("Extract: {}", app.overwrite_label()),
                false,
            ),
        ];
        for (r, label, active) in controls {
            let style = if active {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            };
            let (fg, _) = suite::button_surface(
                &mut p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: r.contains(app.hover),
                    ..Default::default()
                },
            );
            let label = text.fit(&label, 12.5, r.width() - 14.0);
            let lw = text.width(&label, 12.5);
            text.draw(
                &mut p,
                &label,
                r.center().x - lw / 2.0,
                r.center().y + 4.5 * scale_s(),
                12.5,
                fg,
            );
        }
    }

    // Contents table.
    let table = table_rect(w, h);
    if t.is_glass() {
        p.glass_panel(table, 12.0, t.content, 18.0);
    } else {
        p.rounded_rect(table, 10.0, t.content);
        p.border(table, 10.0, 1.0, t.border);
    }
    let cols: [(&str, f32, bool); 6] = [
        ("Name", 0.0, false),
        ("Size", 380.0, true),
        ("Packed", 470.0, true),
        ("Ratio", 530.0, true),
        ("Method", 625.0, false),
        ("Protection", 740.0, false),
    ];
    let tx = table.x() + 16.0;
    let tw = table.width() - 32.0;
    let col_x = |off: f32| tx + off.min(tw - 60.0) * (tw / 860.0).min(1.0);
    let header_y = table.y() + 26.0 * scale_s();
    for (label, off, right) in cols {
        if right {
            text.draw_right(
                &mut p,
                label,
                col_x(off) + 70.0,
                header_y,
                12.0,
                t.text_muted,
            );
        } else {
            text.draw(&mut p, label, col_x(off), header_y, 12.0, t.text_muted);
        }
    }
    p.fill_rect(
        Rect::new(
            table.x() + 12.0,
            table.y() + 36.0 * scale_s(),
            table.width() - 24.0,
            1.0,
        ),
        t.border,
    );

    let entries = app.visible();
    if entries.is_empty() {
        text.draw(
            &mut p,
            &format!("No entries match filter {:?}.", app.filter),
            tx,
            table.y() + 72.0 * scale_s(),
            13.0,
            t.text_muted,
        );
    }
    let visible = ((table.height() - 48.0 * scale_s()) / row_h())
        .floor()
        .max(1.0) as usize;
    let start = app.scroll.min(entries.len().saturating_sub(1));
    for (vi, entry) in entries.iter().skip(start).take(visible).enumerate() {
        let ry = table.y() + 42.0 * scale_s() + vi as f32 * row_h();
        let row = Rect::new(table.x() + 8.0, ry, table.width() - 16.0, row_h() - 2.0);
        suite::list_row(
            &mut p,
            row,
            &app.a11y.palette(t.kind),
            row.contains(app.hover),
            app.selected.contains(&entry.index),
        );
        let base = ry + 21.0 * scale_s();
        if entry.is_dir {
            draw_folder(&mut p, tx, ry + 7.0);
        } else {
            draw_file(&mut p, tx, ry + 6.0, t);
        }
        let name = text.fit(&entry.name, 13.0, col_x(380.0) - tx - 40.0);
        text.draw(&mut p, &name, tx + 30.0, base, 13.0, t.text);
        if !entry.is_dir {
            text.draw_right(
                &mut p,
                &format_size(entry.size),
                col_x(380.0) + 70.0,
                base,
                12.5,
                t.text_muted,
            );
            let packed = entry
                .packed_size
                .map(format_size)
                .unwrap_or_else(|| "-".into());
            text.draw_right(
                &mut p,
                &packed,
                col_x(470.0) + 70.0,
                base,
                12.5,
                t.text_muted,
            );
            let ratio = entry
                .ratio_percent()
                .map(|r| format!("{r:.0}%"))
                .unwrap_or_else(|| "-".into());
            text.draw_right(
                &mut p,
                &ratio,
                col_x(530.0) + 70.0,
                base,
                12.5,
                t.text_muted,
            );
        }
        text.draw(
            &mut p,
            &entry.method,
            col_x(625.0),
            base,
            12.5,
            t.text_muted,
        );
        let prot = entry.encryption.label();
        let prot_color = if entry.encryption.is_encrypted() {
            t.danger
        } else {
            t.text_faint
        };
        text.draw(&mut p, prot, col_x(740.0), base, 12.5, prot_color);
    }
    if entries.len() > visible {
        text.draw_right(
            &mut p,
            &format!(
                "{} of {} entries",
                visible.min(entries.len()),
                entries.len()
            ),
            table.right() - 16.0,
            table.bottom() - 10.0,
            11.5,
            t.text_faint,
        );
    }
    if app.drag_over {
        p.border(Rect::new(4.0, 4.0, w - 8.0, h - 8.0), 12.0, 2.5, CRAB);
    }

    if app.inspect {
        // Opaque dialog over a dim backdrop (Glass included).
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
        let lines = app.inspect_lines();
        let d = inspect_rect(app, w, h);
        let dw = d.width();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, pal.paper);
        p.border(d, 16.0, 1.0, pal.border);
        text.draw(
            &mut p,
            "Inspect archive",
            d.x() + 24.0,
            d.y() + 38.0 * scale_s(),
            19.0,
            pal.ink,
        );
        draw_dialog_close(app, text, &mut p, d, &pal);
        let mut ly = d.y() + 72.0 * scale_s();
        for line in &lines {
            if ly > d.bottom() - 20.0 {
                break;
            }
            text.draw(
                &mut p,
                &text.fit(line, 13.0, dw - 48.0),
                d.x() + 24.0,
                ly,
                13.0,
                pal.ink,
            );
            ly += 24.0 * scale_s();
        }
    }

    if let Some((name, lines)) = &app.preview {
        // Opaque preview dialog (Glass included).
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
        let d = preview_rect(lines.len(), w, h);
        let dw = d.width();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, pal.paper);
        p.border(d, 16.0, 1.0, pal.border);
        p.fill_rect(Rect::new(d.x(), d.y(), d.width(), 4.0), CRAB);
        text.draw(
            &mut p,
            &text.fit(&format!("Preview: {name}"), 17.0, dw - 160.0),
            d.x() + 24.0,
            d.y() + 38.0,
            17.0,
            pal.ink,
        );
        draw_dialog_close(app, text, &mut p, d, &pal);
        let mut ly = d.y() + 70.0 * scale_s();
        for line in lines {
            if ly > d.bottom() - 18.0 {
                break;
            }
            text.draw(
                &mut p,
                &text.fit(line, 12.5, dw - 48.0),
                d.x() + 24.0,
                ly,
                12.5,
                pal.ink,
            );
            ly += 20.0 * scale_s();
        }
    }

    if app.convert_dialog {
        // Modal convert dialog: opaque panel over a dim
        // backdrop in every theme (Glass included).
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
        let (d, scope, format_b, level_b, cancel, run) = convert_rects(w, h);
        let plan = app.convert_plan();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, pal.paper);
        p.border(d, 16.0, 1.0, pal.border);
        p.fill_rect(Rect::new(d.x() + 16.0, d.y(), d.width() - 32.0, 4.0), CRAB);
        text.draw(
            &mut p,
            &text.fit(
                &format!("{}: {}", tr(app.locale, "convert"), app.doc.display_name),
                19.0,
                d.width() - 48.0,
            ),
            d.x() + 24.0,
            d.y() + 42.0,
            19.0,
            pal.ink,
        );
        let mut ly = d.y() + 70.0;
        let lines = [
            format!(
                "{} ({}) -> {} ({})",
                app.doc.format.label(),
                format_size(app.doc.archive_size),
                app.spec.format.label(),
                app.spec.level.label()
            ),
            plan.summary(),
            format!("Writes: {}", app.convert_out_path().display()),
            "Original archive is never overwritten; output is verified by reopening.".into(),
        ];
        for line in &lines {
            for wrapped in wrap_two(text, line, 13.0, d.width() - 48.0) {
                text.draw(&mut p, &wrapped, d.x() + 24.0, ly, 13.0, pal.ink);
                ly += 19.0;
            }
        }
        if plan.encrypted > 0 {
            // The de-protection warning is part of the commit
            // decision, painted before Run, never after.
            let banner = Rect::new(d.x() + 24.0, ly + 2.0, d.width() - 48.0, 34.0);
            p.rounded_rect(banner, 9.0, pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, pal.danger.with_alpha(120));
            text.draw(
                &mut p,
                &text.fit(
                    "Password-protected entries: the new archive will NOT be encrypted.",
                    12.5,
                    banner.width() - 24.0,
                ),
                banner.x() + 12.0,
                banner.center().y + 4.5,
                12.5,
                pal.ink,
            );
        }
        let controls: [(Rect, String, bool, bool); 5] = [
            (
                scope,
                if app.convert_selected_only {
                    format!(
                        "{} ({})",
                        tr(app.locale, "convert_selected_entries"),
                        app.selected.len()
                    )
                } else {
                    tr(app.locale, "convert_all_entries").into()
                },
                false,
                false,
            ),
            (
                format_b,
                format!("{}: {}", tr(app.locale, "format"), app.spec.format.label()),
                false,
                false,
            ),
            (
                level_b,
                format!("{}: {}", tr(app.locale, "level"), app.spec.level.label()),
                false,
                false,
            ),
            (cancel, "Cancel".into(), false, false),
            (
                run,
                format!("{} {}", tr(app.locale, "convert"), app.spec.format.label()),
                true,
                !plan.is_ready(),
            ),
        ];
        for (r, label, primary, disabled) in controls {
            let style = if primary {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            };
            let (fg, _) = suite::button_surface(
                &mut p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: r.contains(app.hover) && !disabled,
                    ..Default::default()
                },
            );
            let label = text.fit(&label, 13.0, r.width() - 14.0);
            let lw = text.width(&label, 13.0);
            text.draw(
                &mut p,
                &label,
                r.center().x - lw / 2.0,
                r.center().y + 4.5,
                13.0,
                fg,
            );
        }
        text.draw(
            &mut p,
            "Enter to convert · Esc to cancel",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            pal.faint,
        );
    }

    if app.edit_dialog {
        // Modal edit dialog: opaque panel over a dim backdrop
        // in every theme (Glass included), matching convert.
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
        let (d, field, rename_b, delete_b, add_b, close_b) = edit_rects(w, h);
        let spec = app.edit_spec();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, pal.paper);
        p.border(d, 16.0, 1.0, pal.border);
        p.fill_rect(Rect::new(d.x() + 16.0, d.y(), d.width() - 32.0, 4.0), CRAB);
        text.draw(
            &mut p,
            &text.fit(
                &format!("{}: {}", tr(app.locale, "edit"), app.doc.display_name),
                19.0,
                d.width() - 48.0,
            ),
            d.x() + 24.0,
            d.y() + 42.0,
            19.0,
            pal.ink,
        );
        let selected_name = app
            .selected
            .first()
            .and_then(|i| app.doc.entries.get(*i))
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "no entry selected".into());
        let mut ly = d.y() + 70.0;
        let lines = [
            format!(
                "Selected: {selected_name} ({} selected)",
                app.selected.len()
            ),
            format!(
                "Writes: {} as {} ({})",
                app.edit_out_path().display(),
                spec.format.label(),
                spec.level.label()
            ),
            "Original archive is never overwritten; output is verified by reopening.".into(),
        ];
        for line in &lines {
            for wrapped in wrap_two(text, line, 13.0, d.width() - 48.0) {
                text.draw(&mut p, &wrapped, d.x() + 24.0, ly, 13.0, pal.ink);
                ly += 19.0;
            }
        }
        if app.doc.has_encrypted() {
            let banner = Rect::new(d.x() + 24.0, ly + 2.0, d.width() - 48.0, 34.0);
            p.rounded_rect(banner, 9.0, pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, pal.danger.with_alpha(120));
            text.draw(
                &mut p,
                &text.fit(
                    "Password-protected entries: the new archive will NOT be encrypted.",
                    12.5,
                    banner.width() - 24.0,
                ),
                banner.x() + 12.0,
                banner.center().y + 4.5,
                12.5,
                pal.ink,
            );
        }
        // Rename field.
        p.rounded_rect(field, 8.0, t.content);
        p.border(field, 8.0, 1.5, CRAB);
        let shown = if app.edit_rename.is_empty() {
            "New entry name".to_string()
        } else {
            format!("{}|", app.edit_rename)
        };
        text.draw(
            &mut p,
            &text.fit(&shown, 13.0, field.width() - 20.0),
            field.x() + 12.0,
            field.center().y + 5.0,
            13.0,
            if app.edit_rename.is_empty() {
                t.text_faint
            } else {
                t.text
            },
        );
        let controls: [(Rect, String, bool, bool); 4] = [
            (
                rename_b,
                "Rename selected".into(),
                true,
                app.selected.is_empty(),
            ),
            (
                delete_b,
                format!("Delete selected ({})", app.selected.len()),
                false,
                app.selected.is_empty(),
            ),
            (
                add_b,
                format!("Add queued files ({})", app.queue.ready_count()),
                false,
                app.queue.ready_count() == 0,
            ),
            (close_b, "Close".into(), false, false),
        ];
        for (r, label, primary, disabled) in controls {
            let style = if primary {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            };
            let (fg, _) = suite::button_surface(
                &mut p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: r.contains(app.hover) && !disabled,
                    ..Default::default()
                },
            );
            let label = text.fit(&label, 13.0, r.width() - 14.0);
            let lw = text.width(&label, 13.0);
            text.draw(
                &mut p,
                &label,
                r.center().x - lw / 2.0,
                r.center().y + 4.5,
                13.0,
                fg,
            );
        }
        text.draw(
            &mut p,
            "Type the new name, Enter renames · Esc closes",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            pal.faint,
        );
    }

    if let Some(prompt) = &app.prompt {
        // Modal password prompt: opaque panel over a dim
        // backdrop in every theme (Glass included), matching
        // the inspect/preview dialogs.
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(140));
        let (d, field, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 8.0),
            22.0,
            Color::BLACK.with_alpha(80),
        );
        p.rounded_rect(d, 16.0, pal.paper);
        p.border(d, 16.0, 1.0, pal.border);
        p.fill_rect(Rect::new(d.x() + 16.0, d.y(), d.width() - 32.0, 4.0), CRAB);
        // Lock tile + title.
        let tile = Rect::new(d.x() + 24.0, d.y() + 24.0, 44.0, 44.0);
        p.rounded_rect(tile, 11.0, pal.accent_soft);
        draw_lock(&mut p, tile.center().x, tile.center().y + 1.0, CRAB);
        text.draw(
            &mut p,
            &text.fit(&prompt.title, 19.0, d.width() - 190.0),
            d.x() + 84.0,
            d.y() + 46.0,
            19.0,
            pal.ink,
        );
        text.draw(
            &mut p,
            "Encrypted archive",
            d.x() + 84.0,
            d.y() + 66.0,
            12.0,
            pal.muted,
        );
        if prompt.attempts() > 0 {
            let chip_label = format!("Attempt {}", prompt.attempts() + 1);
            let chip_w = text.width(&chip_label, 11.5) + 20.0;
            let chip = Rect::new(d.right() - 24.0 - chip_w, d.y() + 28.0, chip_w, 24.0);
            p.rounded_rect(chip, 12.0, pal.chip);
            p.border(chip, 12.0, 1.0, pal.border);
            text.draw(
                &mut p,
                &chip_label,
                chip.x() + 10.0,
                chip.center().y + 4.0,
                11.5,
                pal.muted,
            );
        }
        // What is protected / what will happen (never the password).
        let mut ly = d.y() + 98.0;
        for line in wrap_two(text, &prompt.detail, 13.0, d.width() - 48.0) {
            text.draw(&mut p, &line, d.x() + 24.0, ly, 13.0, pal.ink);
            ly += 20.0;
        }
        text.draw(
            &mut p,
            "Password",
            d.x() + 24.0,
            d.y() + 146.0,
            12.0,
            pal.muted,
        );
        // Masked field: bullets only, tail shown when long.
        p.rounded_rect(field, 9.0, pal.field);
        p.border(field, 9.0, 1.5, CRAB);
        if prompt.is_empty() {
            text.draw(
                &mut p,
                "Archive password",
                field.x() + 22.0,
                field.center().y + 5.0,
                13.5,
                pal.faint,
            );
            p.fill_rect(
                Rect::new(field.x() + 14.0, field.center().y - 9.0, 1.6, 18.0),
                CRAB,
            );
        } else {
            let bullet_w = text.width("\u{2022}", 15.0).max(6.0);
            let max_bullets = (((field.width() - 36.0) / bullet_w).floor() as usize).max(1);
            let shown = prompt.char_count().min(max_bullets);
            let masked = "\u{2022}".repeat(shown);
            text.draw(
                &mut p,
                &masked,
                field.x() + 14.0,
                field.center().y + 5.5,
                15.0,
                pal.ink,
            );
            let caret_x = field.x() + 16.0 + text.width(&masked, 15.0);
            p.fill_rect(Rect::new(caret_x, field.center().y - 9.0, 1.6, 18.0), CRAB);
        }
        // Wrong-password error banner with retry guidance.
        let mut note_y = d.y() + 220.0;
        if let Some(error) = prompt.error() {
            let banner = Rect::new(d.x() + 24.0, d.y() + 206.0, d.width() - 48.0, 46.0);
            p.rounded_rect(banner, 9.0, pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, pal.danger.with_alpha(120));
            p.circle(
                Point::new(banner.x() + 20.0, banner.center().y),
                9.0,
                pal.danger,
            );
            text.draw(
                &mut p,
                "!",
                banner.x() + 17.5,
                banner.center().y + 4.5,
                13.0,
                Color::WHITE,
            );
            let mut ey = banner.y() + 19.0;
            for line in wrap_two(text, error, 12.5, banner.width() - 52.0) {
                text.draw(&mut p, &line, banner.x() + 38.0, ey, 12.5, pal.ink);
                ey += 17.0;
            }
            note_y = d.y() + 272.0;
        }
        text.draw(
            &mut p,
            "Used for this operation only — never stored, logged, or sent anywhere.",
            d.x() + 24.0,
            note_y,
            11.5,
            pal.faint,
        );
        // Cancel / Unlock (Enter), Esc cancels.
        for (r, label, primary) in [(cancel, "Cancel", false), (unlock, "Unlock", true)] {
            let style = if primary {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            };
            let (fg, _) = suite::button_surface(
                &mut p,
                r,
                style,
                &pal,
                suite::BtnState {
                    hover: r.contains(app.hover),
                    ..Default::default()
                },
            );
            let lw = text.width(label, 13.5);
            text.draw(
                &mut p,
                label,
                r.center().x - lw / 2.0,
                r.center().y + 5.0,
                13.5,
                fg,
            );
        }
        text.draw(
            &mut p,
            "Enter to unlock · Esc to cancel",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            pal.faint,
        );
    }

    // Status bar: navy chrome matching the title band.
    let pal = app.a11y.palette(t.kind);
    p.rounded_rect_gradient(
        Rect::new(0.0, h - status_h(), w, status_h()),
        0.0,
        pal.chrome_top,
        pal.chrome_bottom,
    );
    p.fill_rect(
        Rect::new(0.0, h - status_h(), w, 1.0),
        pal.accent.with_alpha(160),
    );
    let keys = if scale_s() > 1.3 {
        "Tab · E extract · T test · I inspect · P preview · C convert · D edit"
    } else {
        "Tab focus  ·  E extract  ·  T test  ·  I inspect  ·  P preview  ·  C convert  ·  D edit  ·  Ctrl+F filter"
    };
    let keys_w = text.width(keys, 12.0);
    let status = text.fit(&app.status, 12.0, (w - keys_w - 42.0).max(80.0));
    text.draw(
        &mut p,
        &status,
        14.0,
        h - 10.0 * scale_s(),
        12.0,
        pal.on_chrome,
    );
    text.draw_right(
        &mut p,
        keys,
        w - 14.0,
        h - 10.0 * scale_s(),
        12.0,
        pal.on_chrome_muted,
    );
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, fix modal/return focus, paint the ring
    // on top, publish the audited snapshot for the AT-SPI
    // bridge (issue #9). Publishing never blocks drawing.
    app.a11y.sync_hits(&app.hits);
    if let Some(id) = app.pending_focus.take() {
        app.a11y.focus(&id);
    }
    let modal_focus = if app.prompt.is_some() {
        Some("password-field")
    } else if app.convert_dialog {
        // Run when the plan is ready, Cancel when it is not
        // (Run is disabled then and cannot take focus).
        Some(if app.convert_plan().is_ready() {
            "convert-run"
        } else {
            "convert-cancel"
        })
    } else if app.preview.is_some() {
        Some("preview-close")
    } else if app.inspect {
        Some("inspect-close")
    } else {
        None
    };
    match modal_focus {
        Some(first) => {
            let inside = app
                .a11y
                .focused_id()
                .map(|id| app.hits.entries().any(|(_, hid, _)| hid == id))
                .unwrap_or(false);
            if !inside {
                app.a11y.focus(first);
            }
        }
        None => {
            if app.a11y.focused_id().is_none() {
                if let Some(id) = app.return_focus.take() {
                    app.a11y.focus(&id);
                }
            } else {
                app.return_focus = None;
            }
        }
    }
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Archive", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

fn click(app: &mut App, x: f32, y: f32, _w: f32, _h: f32, ctrl: bool) {
    let pt = Point::new(x, y);
    // The registry from the last drawn frame is the single
    // source: topmost hit wins, disabled controls ignore
    // pointer clicks (announced disabled to AT instead).
    let hit = app.hits.hit(pt).map(str::to_string).filter(|id| {
        !app.hits
            .entries()
            .find(|(_, hid, _)| hid == id)
            .map(|(_, _, meta)| meta.disabled)
            .unwrap_or(true)
    });
    if app.prompt.is_some() {
        // Modal: only the prompt's own controls respond;
        // backdrop clicks never dismiss or leak through.
        if let Some(id) = hit {
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        return;
    }
    if app.convert_dialog {
        // Modal with real controls: only its own buttons
        // respond; backdrop clicks never dismiss or leak.
        if let Some(id) = hit {
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        return;
    }
    if app.preview.is_some() || app.inspect {
        // Legacy: clicking anywhere dismisses; the Close
        // button is the keyboard/AT path to the same action.
        app.preview = None;
        app.inspect = false;
        return;
    }
    let Some(id) = hit else {
        app.filter_focused = false;
        return;
    };
    // Focus follows the pointer so a following Tab continues
    // from the clicked control.
    app.a11y.pointer_focus(&id);
    app.filter_focused = id == "filter";
    if ctrl {
        if let Some(n) = id.strip_prefix("entry:") {
            if let Ok(index) = n.parse::<usize>() {
                if let Some(pos) = app.selected.iter().position(|i| *i == index) {
                    app.selected.remove(pos);
                } else {
                    app.selected.push(index);
                }
                if app.selected.len() > 1 {
                    app.status = format!("{} entries selected for extraction.", app.selected.len());
                } else if app.selected.len() == 1 {
                    let only = app.selected[0];
                    app.select_entry(only);
                } else {
                    app.status = "No entries selected.".into();
                }
                return;
            }
        }
    }
    app.activate(&id);
}

fn parse_args() -> (Theme, Option<PathBuf>, Locale) {
    let mut theme = suite::theme_for(ThemeKind::Light);
    let mut path = None;
    let mut locale = Locale::from_env();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Crabby Archive — archive manager on the Crabby engine\n\
                     Usage: crabby-archive [--theme light|dark|glass] [--locale en|fr|de|es] [ARCHIVE]\n\
                     Keys: Tab/Shift+Tab focus, arrows in lists, Enter/Space activate,\n\
                     Alt+E/T/I/P/C/F mnemonics, E extract, T test, I inspect, P preview, C convert,\n\
                     Ctrl+F filter, Esc closes dialogs / clears filter."
                );
                std::process::exit(0);
            }
            "--locale" => match args.next().as_deref().and_then(Locale::parse) {
                Some(l) => locale = l,
                None => {
                    eprintln!("crabby-archive: --locale expects en|fr|de|es");
                    std::process::exit(2);
                }
            },
            "--theme" => match args.next().as_deref() {
                Some("dark") => theme = suite::theme_for(ThemeKind::Dark),
                Some("glass") => theme = suite::theme_for(ThemeKind::Glass),
                _ => theme = suite::theme_for(ThemeKind::Light),
            },
            other if !other.starts_with('-') => path = Some(PathBuf::from(other)),
            _ => {}
        }
    }
    if let Ok(v) = std::env::var("CRABBY_ARCHIVE_THEME") {
        theme = match v.as_str() {
            "dark" => suite::theme_for(ThemeKind::Dark),
            "glass" => suite::theme_for(ThemeKind::Glass),
            _ => suite::theme_for(ThemeKind::Light),
        };
    }
    (theme, path, locale)
}

/// Screenshot-QA listing states (issue #11), driving the same
/// fields the filter box, Sort cycle, Ctrl+click multi-select
/// and overwrite cycle set. Unknown names change nothing.
fn apply_render_state(app: &mut App, state: Option<&str>) -> bool {
    match state {
        Some("filtered") => {
            app.inspect = false;
            app.filter = "Documents".into();
            app.filter_focused = true;
            app.sort = SortKey::SizeDesc;
            app.status = format!("Sorted by {}.", app.sort_label());
            true
        }
        Some("multi-select") => {
            app.inspect = false;
            app.selected = app
                .doc
                .entries
                .iter()
                .filter(|e| !e.is_dir)
                .take(3)
                .map(|e| e.index)
                .collect();
            app.overwrite = Overwrite::Replace;
            app.status = format!("{} entries selected for extraction.", app.selected.len());
            true
        }
        Some("no-matches") => {
            app.inspect = false;
            app.filter = "no-such-entry".into();
            app.filter_focused = true;
            true
        }
        Some("queue-problems") => {
            // Screenshot QA: a real create queue holding every
            // queue state the sidebar marks — ready files, a
            // duplicate archive name, a missing path, and (on
            // Unix) a symlink that will not be followed. Built
            // through drop_files/add_paths, the same path a
            // real drop takes, so the marks and status are the
            // model's own.
            app.inspect = false;
            app.queue.clear();
            let dir = std::env::temp_dir().join("crabby-archive-queue-qa");
            let a = dir.join("a");
            let b = dir.join("b");
            let _ = std::fs::create_dir_all(&a);
            let _ = std::fs::create_dir_all(&b);
            let report_a = a.join("report.txt");
            let notes = a.join("notes.md");
            let report_b = b.join("report.txt");
            let _ = std::fs::write(&report_a, "quarterly report (sample queue file)\n");
            let _ = std::fs::write(&notes, "# Notes\nSample queue file.\n");
            let _ = std::fs::write(&report_b, "same archive name, other folder\n");
            let mut paths = vec![report_a.clone(), notes, report_b, dir.join("gone.txt")];
            #[cfg(unix)]
            {
                let link = dir.join("link.txt");
                let _ = std::fs::remove_file(&link);
                if std::os::unix::fs::symlink(&report_a, &link).is_ok() {
                    paths.push(link);
                }
            }
            app.drop_files(paths);
            true
        }
        Some("empty-archive") => {
            // Screenshot QA: a real empty ZIP (bare end-of-
            // central-directory record) opened through the
            // same parser as any dropped archive — zero
            // entries, empty listing, health card says so.
            app.inspect = false;
            let mut bytes = b"PK\x05\x06".to_vec();
            bytes.extend_from_slice(&[0u8; 18]);
            match ArchiveDoc::open_bytes("empty.zip".into(), bytes) {
                Ok(doc) => {
                    app.status = format!("Opened {} — {}", doc.display_name, doc.listing_summary());
                    app.doc = doc;
                    app.is_sample = false;
                    app.selected.clear();
                    app.scroll = 0;
                    app.preview = None;
                    true
                }
                Err(_) => false,
            }
        }
        Some("zip64-inspect") => {
            app.doc = sample_zip64_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} — {}",
                app.doc.display_name,
                app.doc.listing_summary()
            );
            true
        }
        Some("split-inspect") => {
            app.doc = sample_split_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} ({} volumes joined) — {}",
                app.doc.display_name,
                app.doc.volume_count,
                app.doc.listing_summary()
            );
            true
        }
        Some("deb-inspect") => {
            // Screenshot QA: synthetic .deb (ar container with
            // nested tar.xz members) through the real parser,
            // inspect dialog showing container + nested lines.
            app.doc = sample_deb_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} — {}",
                app.doc.display_name,
                app.doc.listing_summary()
            );
            true
        }
        Some("tarxz-create") => {
            // Screenshot QA: create queue aimed at TAR.XZ.
            app.inspect = false;
            app.spec.format = CreateFormat::TarXz;
            let dir = std::env::temp_dir().join("crabby-archive-tarxz-qa");
            let _ = std::fs::create_dir_all(&dir);
            let file = dir.join("notes.txt");
            let _ = std::fs::write(&file, "tar.xz create queue (sample)\n".repeat(10));
            app.queue.clear();
            app.drop_files(vec![file]);
            app.status = "New archives will be TAR.XZ.".into();
            true
        }
        Some("filtered-glob") => {
            app.inspect = false;
            app.filter = "*.txt type:file".into();
            app.filter_focused = true;
            true
        }
        Some("drag-over") => {
            // Screenshot QA: the drop-target state the window
            // shows while files hover over it (crab border +
            // highlighted queue hint), exactly as the drag
            // event handler sets it.
            app.inspect = false;
            app.drag_over = true;
            true
        }
        Some("convert") => {
            // Screenshot QA: convert dialog over the sample,
            // all-entries scope, TAR.XZ target.
            app.inspect = false;
            app.spec.format = CreateFormat::TarXz;
            app.open_convert();
            true
        }
        Some("selected") => {
            // Screenshot QA: select the first file entry so the
            // status bar shows its method/detail line.
            app.inspect = false;
            if let Some(entry) = app.doc.entries.iter().find(|e| !e.is_dir) {
                let index = entry.index;
                app.select_entry(index);
            }
            true
        }
        _ => false,
    }
}

fn main() {
    let (theme, path, locale) = parse_args();
    let text = Text::load();
    let mut app = App::new(theme);
    app.locale = locale;
    if app.is_sample {
        app.status = tr(locale, "sample_status").into();
    }
    if let Some(path) = path {
        app.open(path);
    }
    if let Ok(filter) = std::env::var("CRABBY_ARCHIVE_FILTER") {
        app.filter = filter;
        app.filter_focused = true;
    }
    match std::env::var("CRABBY_ARCHIVE_SORT").as_deref() {
        Ok("name") => app.sort = SortKey::Name,
        Ok("size") => app.sort = SortKey::SizeDesc,
        Ok("modified") => app.sort = SortKey::ModifiedDesc,
        _ => {}
    }
    match std::env::var("CRABBY_ARCHIVE_FORMAT").as_deref() {
        Ok("zip") => app.spec.format = CreateFormat::Zip,
        Ok("tar") => app.spec.format = CreateFormat::Tar,
        Ok("tar.gz") => app.spec.format = CreateFormat::TarGz,
        Ok("tar.xz") => app.spec.format = CreateFormat::TarXz,
        Ok("tar.bz2") => app.spec.format = CreateFormat::TarBz2,
        Ok("7z") => app.spec.format = CreateFormat::SevenZip,
        _ => {}
    }
    if std::env::var_os("CRABBY_ARCHIVE_DEMO").is_some() {
        // Screenshot QA: labeled sample + real queued files + test.
        let demo_dir = std::env::temp_dir().join("crabby-archive-demo");
        let _ = std::fs::create_dir_all(&demo_dir);
        let a = demo_dir.join("report.txt");
        let b = demo_dir.join("photo-index.csv");
        let _ = std::fs::write(&a, "quarterly report (sample queue file)\n".repeat(20));
        let _ = std::fs::write(&b, "file,bytes\nbeach.jpg,204800\n");
        app.queue.add_paths(&[a, b]);
        app.test();
        app.inspect = true;
        app.status = format!(
            "{}  ·  Sample archive; drop a real archive to open it.",
            app.status
        );
    }
    match std::env::var("CRABBY_ARCHIVE_DIALOG").as_deref() {
        Ok("preview") => {
            app.inspect = false;
            app.open_preview();
        }
        Ok("inspect") => app.inspect = true,
        Ok("convert") => app.open_convert(),
        Ok("edit") => app.open_edit(),
        Ok("password") | Ok("password-error") => {
            // Screenshot QA: preview the first file entry so an
            // encrypted archive raises the real prompt, then show
            // a dummy masked value (or a rejected attempt) so the
            // masked/error states can be reviewed headless. The
            // dummy is not a credential and unlocks nothing.
            app.inspect = false;
            if let Some(entry) = app.doc.entries.iter().find(|e| !e.is_dir) {
                app.selected = vec![entry.index];
            }
            app.open_preview();
            if let Some(prompt) = &mut app.prompt {
                if std::env::var("CRABBY_ARCHIVE_DIALOG").as_deref() == Ok("password-error") {
                    prompt.reject(
                        "That password was rejected (invalid archive: wrong password for encrypted zip entry). Check it and try again, or Cancel.",
                    );
                } else {
                    prompt.push_str("qa-dummy-password");
                }
            }
        }
        Ok("none") => app.inspect = false,
        _ => {}
    }
    apply_render_state(
        &mut app,
        std::env::var("CRABBY_ARCHIVE_RENDER_STATE").ok().as_deref(),
    );

    if let Ok(path) = std::env::var("CRABBY_ARCHIVE_RENDER") {
        // Logical window is always 1280x800; the framebuffer
        // grows with the UI/display scale (CRABBY_UI_SCALE),
        // like a HiDPI window, so scale QA shots carry real
        // physical pixels instead of an upscaled 100% render.
        let (w, h, render_scale) =
            render_dimensions(crabby_suite_ui::current_density().ui_scale_pct);
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_ARCHIVE_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            app.inspect = false;
            app.status =
                "Keyboard focus on Extract All. Tab moves, Enter or Space activates.".into();
            // Warm draw registers the controls; Tab to Extract
            // All so the focus ring is visible in the shot.
            draw(&mut app, &text, &mut fb, 1280.0, 800.0, render_scale);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("extract-all") {
                    break;
                }
                app.handle_key(Key::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, 1280.0, 800.0, render_scale);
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
        title: "Crabby Archive".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-archive: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection commands back to
    // the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Explorer.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Archive"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    // Register controls before the first event so an early
    // click/keyboard/AT command already has a registry.
    build_hits(&mut app, w as f32, h as f32);
    app.a11y.sync_hits(&app.hits);
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(50)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                click(
                    &mut app,
                    x as f32,
                    y as f32,
                    w as f32,
                    h as f32,
                    modifiers.ctrl,
                );
                dirty = true;
            }
            Some(Event::Text(s)) => {
                if let Some(prompt) = &mut app.prompt {
                    prompt.push_str(&s);
                } else if app.edit_dialog {
                    if app.edit_rename.chars().count() < 512 {
                        app.edit_rename.push_str(&s);
                    }
                } else if app.filter_focused && app.preview.is_none() && !app.inspect {
                    app.filter.push_str(&s);
                    app.scroll = 0;
                }
                dirty = true;
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.prompt.is_some() {
                    // Modal prompt: listing does not scroll behind it.
                } else {
                    let max = app.doc.entries.len().saturating_sub(1);
                    if delta_y > 0.0 {
                        app.scroll = (app.scroll + 3).min(max);
                    } else if delta_y < 0.0 {
                        app.scroll = app.scroll.saturating_sub(3);
                    }
                }
                dirty = true;
            }
            Some(Event::DragOver { .. }) => {
                app.drag_over = true;
                dirty = true;
            }
            Some(Event::DragLeave) => {
                app.drag_over = false;
                dirty = true;
            }
            Some(Event::DropFiles { paths, .. }) => {
                if app.prompt.is_some() {
                    app.drag_over = false;
                    app.status =
                        "Finish or cancel the password prompt before dropping files.".into();
                } else {
                    app.drop_files(paths);
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.handle_key(key, modifiers);
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn inspect_lines_cover_probe_health_and_preflight() {
        let app = App::new(suite::theme_for(ThemeKind::Light));
        let lines = app.inspect_lines();
        assert!(
            lines.iter().any(|l| l.contains("Listing health")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Create queue preflight")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Sample archive")),
            "{lines:?}"
        );
    }

    /// Real Info-ZIP traditional-encryption archive (same
    /// known vector as zipcrypto tests; password
    /// "crabby-test-password", entry stored.txt).
    fn encrypted_app() -> App {
        const HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
        let bytes: Vec<u8> = (0..HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
            .collect();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.doc = ArchiveDoc::open_bytes("stored.zip".into(), bytes).unwrap();
        app.is_sample = false;
        app.selected = vec![0];
        app
    }

    #[test]
    fn password_prompt_preview_wrong_retry_then_unlock() {
        let mut app = encrypted_app();
        app.open_preview();
        assert!(app.prompt.is_some(), "encrypted preview must prompt");
        assert!(app.preview.is_none());
        // Wrong password: prompt stays, error state, empty field.
        app.prompt.as_mut().unwrap().push_str("wrong-password");
        assert_eq!(app.prompt.as_ref().unwrap().masked(), "\u{2022}".repeat(14));
        app.submit_prompt();
        let prompt = app.prompt.as_ref().expect("retry prompt kept open");
        assert_eq!(prompt.attempts(), 1);
        assert!(prompt.error().unwrap().contains("wrong password"));
        assert!(prompt.is_empty());
        assert!(app.preview.is_none(), "wrong password decrypts nothing");
        assert!(
            !app.status.contains("wrong-password"),
            "status never carries the password"
        );
        // Correct password on retry: preview opens, prompt gone,
        // nothing retained (previewing again prompts again).
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        let (name, lines) = app.preview.clone().unwrap();
        assert_eq!(name, "stored.txt");
        assert!(
            lines.iter().any(|l| l.contains("stored entry contents")),
            "{lines:?}"
        );
        app.preview = None;
        app.open_preview();
        assert!(
            app.prompt.is_some(),
            "password not retained between operations"
        );
    }

    #[test]
    fn password_prompt_cancel_extract_and_test() {
        let mut app = encrypted_app();
        // Extract prompts; cancel writes nothing and says so.
        app.extract(false);
        assert!(app.prompt.is_some(), "encrypted extract must prompt");
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.cancel_prompt();
        assert!(app.prompt.is_none());
        assert!(app.status.contains("Extract cancelled"), "{}", app.status);
        assert!(app.status.contains("nothing written"), "{}", app.status);
        assert!(!app.status.contains("crabby-test-password"));
        // Test prompts; wrong password rejects, correct verifies.
        app.test();
        assert!(app.prompt.is_some(), "encrypted test must prompt");
        app.prompt.as_mut().unwrap().push_str("nope");
        app.submit_prompt();
        assert!(app.prompt.is_some(), "wrong test password keeps prompt");
        assert_eq!(app.prompt.as_ref().unwrap().attempts(), 1);
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        assert!(app.status.contains("1 OK"), "{}", app.status);
        // Cancel from the test prompt is honest too.
        app.test();
        assert!(app.prompt.is_some());
        app.cancel_prompt();
        assert!(app.status.contains("not tested"), "{}", app.status);
    }

    #[test]
    fn password_prompt_open_header_encrypted_7z() {
        // Core's header-encrypted 7z fixture (password
        // "header-pw"): opening prompts before any listing.
        let hex: String = include_str!("../../core/src/sevenzip_fixture_aes_header.hex")
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-prompt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("hdr.7z");
        std::fs::write(&path, bytes).unwrap();

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open(path.clone());
        assert!(app.prompt.is_some(), "header-encrypted open must prompt");
        assert!(app.is_sample, "nothing opened before unlock");
        app.prompt.as_mut().unwrap().push_str("wrong");
        app.submit_prompt();
        assert!(app.prompt.is_some(), "wrong password keeps prompt");
        assert!(app.is_sample);
        app.prompt.as_mut().unwrap().push_str("header-pw");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        assert!(!app.is_sample);
        assert_eq!(app.doc.entries.len(), 2);
        assert_eq!(app.doc.entries[0].name, "secret.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_prompt_clicks_are_modal() {
        let mut app = encrypted_app();
        app.open_preview();
        assert!(app.prompt.is_some());
        draw_frame(&mut app);
        // Backdrop / unrelated clicks do not dismiss.
        click(&mut app, 20.0, 20.0, 1280.0, 800.0, false);
        assert!(app.prompt.is_some());
        // Cancel button cancels.
        let (_, _, _, cancel) = prompt_rects(1280.0, 800.0, false);
        click(
            &mut app,
            cancel.center().x,
            cancel.center().y,
            1280.0,
            800.0,
            false,
        );
        assert!(app.prompt.is_none());
        assert!(app.status.contains("Preview cancelled"), "{}", app.status);
    }

    #[test]
    fn filter_sort_preview_and_overwrite_wiring() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.filter = "readme".into();
        let visible = app.visible();
        assert_eq!(visible.len(), 1);
        assert!(visible[0].name.ends_with("readme.txt"));
        app.filter.clear();
        app.cycle_sort();
        assert_eq!(app.sort, SortKey::Name);
        let names: Vec<String> = app.visible().iter().map(|e| e.name.clone()).collect();
        assert!(names[0].ends_with('/'), "dirs first: {names:?}");
        app.cycle_overwrite();
        assert_eq!(app.overwrite, Overwrite::Replace);
        app.selected = vec![visible[0].index];
        app.open_preview();
        let (name, lines) = app.preview.clone().unwrap();
        assert!(name.ends_with("readme.txt"));
        assert!(lines.iter().any(|l| l.contains("Crabby Archive sample")));
    }

    #[test]
    fn convert_dialog_scope_run_and_modal_clicks() {
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-convert-gui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.doc.path = Some(dir.join("sample-archive.zip"));
        // C opens the dialog; backdrop clicks do not dismiss.
        assert!(app.handle_key(Key::Char('c'), Modifiers::NONE));
        assert!(app.convert_dialog);
        draw_frame(&mut app);
        click(&mut app, 20.0, 20.0, 1280.0, 800.0, false);
        assert!(app.convert_dialog, "modal: backdrop must not dismiss");
        // Scope toggle to selected (one entry preselected), run.
        app.activate("convert-scope");
        assert!(app.convert_selected_only);
        assert_eq!(app.convert_plan().indices.len(), 1);
        app.spec.format = CreateFormat::TarXz;
        app.activate("convert-run");
        assert!(!app.convert_dialog);
        let out = dir.join("sample-archive-converted.tar.xz");
        assert!(out.is_file(), "status: {}", app.status);
        assert!(
            app.status.contains("verified by reopening"),
            "{}",
            app.status
        );
        let converted = ArchiveDoc::open_path(&out).unwrap();
        assert_eq!(converted.entries.len(), 1);
        assert!(converted.test_integrity().is_clean());
        // Esc closes without writing.
        app.open_convert();
        assert!(app.convert_dialog);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.convert_dialog);
        assert!(app.status.contains("nothing written"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_encrypted_prompts_and_warns_output_unencrypted() {
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-convert-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = encrypted_app();
        app.doc.path = Some(dir.join("stored.zip"));
        app.open_convert();
        assert!(app.convert_plan().encrypted == 1);
        app.activate("convert-run");
        // Prompt carries the de-protection warning up front.
        let prompt = app.prompt.as_ref().expect("encrypted convert prompts");
        assert!(
            prompt.detail.contains("will NOT be password-protected"),
            "{}",
            prompt.detail
        );
        assert!(!dir.join("stored-converted.zip").exists());
        // Wrong password: retry, nothing written.
        app.prompt.as_mut().unwrap().push_str("wrong");
        app.submit_prompt();
        assert!(app.prompt.is_some());
        assert!(!dir.join("stored-converted.zip").exists());
        // Correct: converted, plain, status says so.
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        let out = dir.join("stored-converted.zip");
        assert!(out.is_file(), "status: {}", app.status);
        assert!(
            app.status.contains("NOT password-protected"),
            "{}",
            app.status
        );
        assert!(!ArchiveDoc::open_path(&out).unwrap().has_encrypted());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One drawn frame at screenshot size: registers controls,
    /// syncs focus, publishes the AT tree.
    fn draw_frame(app: &mut App) {
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(app, &text, &mut fb, 1280.0, 800.0, 1.0);
    }

    fn drawn_app() -> App {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        draw_frame(&mut app);
        app
    }

    #[test]
    fn tab_traversal_activation_and_mnemonics() {
        let mut app = drawn_app();
        // Tab walks the command bar first, in painted order.
        assert!(app.handle_key(Key::Tab, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("extract-all"));
        app.handle_key(Key::Tab, Modifiers::NONE);
        assert_eq!(app.a11y.focused_id(), Some("extract-selected"));
        // Shift+Tab moves backwards.
        app.handle_key(
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        assert_eq!(app.a11y.focused_id(), Some("extract-all"));
        // Alt+F mnemonic jumps to the filter and typing focus
        // follows; legacy letters stay inert while filtering.
        app.handle_key(
            Key::Char('f'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
        );
        assert_eq!(app.a11y.focused_id(), Some("filter"));
        assert!(app.filter_focused);
        // Tab onward reaches the entry list; arrows move
        // selection with focus.
        for _ in 0..8 {
            if app
                .a11y
                .focused_id()
                .map(|id| id.starts_with("entry:"))
                .unwrap_or(false)
            {
                break;
            }
            app.handle_key(Key::Tab, Modifiers::NONE);
            draw_frame(&mut app);
        }
        let first = app.a11y.focused_id().unwrap().to_string();
        assert!(first.starts_with("entry:"), "{first}");
        app.handle_key(Key::Down, Modifiers::NONE);
        let second = app.a11y.focused_id().unwrap().to_string();
        assert_ne!(first, second);
        let index: usize = second.strip_prefix("entry:").unwrap().parse().unwrap();
        assert_eq!(app.selected, vec![index], "selection follows focus");
        // Enter on Sort cycles it through the activate path.
        app.a11y.focus("sort");
        let before = app.sort;
        assert!(app.handle_key(Key::Enter, Modifiers::NONE));
        assert_ne!(app.sort, before);
        // Legacy E/T/I/P still work unfocused-by-filter.
        let mut fresh = drawn_app();
        assert!(fresh.handle_key(Key::Char('i'), Modifiers::NONE));
        assert!(fresh.inspect);
        assert!(fresh.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!fresh.inspect);
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_password_nonleak() {
        let app = drawn_app();
        let (node, issues) = app
            .a11y
            .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let role_name = |id: &str| {
            let n = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"));
            (
                ui::atspi::AtspiRole::from_role(n.role).name(),
                n.name.clone(),
                n.state.selected,
                n.state.disabled,
            )
        };
        assert_eq!(role_name("extract-all").0, "push button");
        assert_eq!(role_name("filter").0, "entry");
        assert_eq!(role_name("status").0, "status bar");
        assert!(role_name("status").3, "status is not a Tab stop");
        assert!(role_name("create").3, "empty queue disables Create");
        let entry = role_name("entry:1");
        assert_eq!(entry.0, "list item");
        assert!(entry.2, "sample selection announced selected");

        // Password prompt: modal containment + non-leak. The
        // typed password must appear nowhere in the tree.
        let mut app = encrypted_app();
        app.open_preview();
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        draw_frame(&mut app);
        assert_eq!(
            app.a11y.focused_id(),
            Some("password-field"),
            "focus lands in the dialog"
        );
        let (node, issues) = app
            .a11y
            .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        assert!(node.find_by_action_id("extract-all").is_none(), "modal");
        let field = node.find_by_action_id("password-field").unwrap();
        assert_eq!(ui::atspi::AtspiRole::from_role(field.role).name(), "entry");
        assert!(field.name.contains("20 characters"), "{}", field.name);
        let mut stack = vec![&node];
        while let Some(n) = stack.pop() {
            assert!(
                !n.name.contains("crabby-test-password"),
                "password leaked into tree node {}",
                n.name
            );
            stack.extend(n.children.iter());
        }
        // Tab cycles only inside the dialog.
        let mut seen = Vec::new();
        for _ in 0..6 {
            app.handle_key(Key::Tab, Modifiers::NONE);
            seen.push(app.a11y.focused_id().unwrap_or("").to_string());
        }
        assert!(
            seen.iter()
                .all(|id| id.starts_with("password-") && id != "password-dialog"),
            "{seen:?}"
        );
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app();
        // SetText on the filter narrows the listing.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "filter".into(),
            text: "readme".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.visible().len(), 1);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "filter".into(),
            text: String::new(),
        });
        assert!(app.poll_a11y_commands());
        // Selection on the entries group selects that entry.
        draw_frame(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Archive entries".into(),
            index: 0,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.selected.len(), 1);
        // Activate on a disabled control is refused.
        let status = app.status.clone();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "create".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.status, status, "disabled Create must not run");
        // Password SetText lands in the masked buffer only and
        // Unlock via AT decrypts the preview.
        let mut app = encrypted_app();
        app.open_preview();
        draw_frame(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "password-field".into(),
            text: "crabby-test-password".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.prompt.as_ref().unwrap().char_count(), 20);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "password-unlock".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.prompt.is_none());
        assert!(app.preview.is_some());
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn every_control_named_unique_and_audited() {
        // Normal, inspect, preview and password states: no
        // plain-push controls, unique ids, clean audit.
        let mut states: Vec<App> = Vec::new();
        states.push(drawn_app());
        let mut inspect = drawn_app();
        inspect.open_inspect();
        draw_frame(&mut inspect);
        states.push(inspect);
        let mut preview = drawn_app();
        preview.open_preview();
        draw_frame(&mut preview);
        states.push(preview);
        let mut prompt = encrypted_app();
        prompt.open_preview();
        draw_frame(&mut prompt);
        states.push(prompt);
        for app in &states {
            let mut ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "unnamed control {id}");
                assert!(!meta.label.trim().is_empty(), "{id}");
            }
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), app.hits.len(), "duplicate control ids");
            let (_node, issues) = app
                .a11y
                .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "{issues:?}"
            );
        }
    }

    #[test]
    fn display_scale_dimensions_and_sidebar_grow() {
        // Issue #11: logical window fixed, physical framebuffer
        // and painter scale track the UI-scale percent exactly.
        assert_eq!(render_dimensions(100), (1280, 800, 1.0));
        assert_eq!(render_dimensions(125), (1600, 1000, 1.25));
        assert_eq!(render_dimensions(150), (1920, 1200, 1.5));
        // Sidebar widens sub-linearly and is capped, so scaled
        // info labels fit without starving the listing table.
        assert_eq!(side_width_for(1.0), 272.0);
        assert!(side_width_for(1.25) > side_width_for(1.0));
        assert!(side_width_for(1.5) > side_width_for(1.25));
        assert_eq!(side_width_for(4.0), 360.0);
    }

    #[test]
    fn render_states_drive_real_listing_fields() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("filtered")));
        assert_eq!(app.filter, "Documents");
        assert!(app.filter_focused);
        assert_eq!(app.sort, SortKey::SizeDesc);
        let visible = app.visible();
        assert_eq!(visible.len(), 3, "{visible:?}");
        assert!(visible.iter().all(|e| e.name.contains("Documents")));
        assert!(visible.windows(2).all(|w| w[0].size >= w[1].size));

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("multi-select")));
        assert_eq!(app.selected.len(), 3);
        assert!(app.selected.iter().all(|&i| !app.doc.entries[i].is_dir));
        assert_eq!(app.overwrite, Overwrite::Replace);
        assert!(app.status.contains("3 entries selected"), "{}", app.status);

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("no-matches")));
        assert!(app.visible().is_empty());

        // Leap-2 states: deb inspect, TAR.XZ create, glob filter.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("deb-inspect")));
        assert!(app.inspect);
        assert_eq!(app.doc.entries.len(), 2);
        assert_eq!(app.doc.format, crabby_archive::ArchiveKind::Deb);
        let lines = app.inspect_lines().join("\n");
        assert!(lines.contains("Container: DEB package"), "{lines}");
        assert!(lines.contains("crabby-sample 0.2.0 (amd64)"), "{lines}");
        assert!(lines.contains("never executed"), "{lines}");

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("tarxz-create")));
        assert_eq!(app.spec.format, CreateFormat::TarXz);
        assert_eq!(app.queue.ready_count(), 1);

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("filtered-glob")));
        let visible = app.visible();
        assert!(!visible.is_empty());
        assert!(visible
            .iter()
            .all(|e| !e.is_dir && e.name.ends_with(".txt")));

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(!apply_render_state(&mut app, Some("bogus")));
        assert!(!apply_render_state(&mut app, None));
        assert!(app.filter.is_empty());
        assert!(!app.drag_over);
        assert!(app.queue.items.is_empty());
    }

    #[test]
    fn render_states_drive_queue_empty_and_drag_over() {
        // Queue problems: every sidebar queue mark, from real
        // files through the real drop path.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("queue-problems")));
        let states: Vec<QueueState> = app.queue.items.iter().map(|i| i.state).collect();
        assert!(states.contains(&QueueState::Ready), "{states:?}");
        assert!(states.contains(&QueueState::Duplicate), "{states:?}");
        assert!(states.contains(&QueueState::Missing), "{states:?}");
        #[cfg(unix)]
        assert!(states.contains(&QueueState::Symlink), "{states:?}");
        assert_eq!(app.queue.ready_count(), 2);
        assert!(app.status.contains("ready"), "{}", app.status);

        // Empty archive: a bare-EOCD ZIP opens with no entries.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("empty-archive")));
        assert_eq!(app.doc.display_name, "empty.zip");
        assert!(app.doc.entries.is_empty());
        assert_eq!(app.doc.file_count(), 0);
        assert!(!app.is_sample);
        assert!(app.selected.is_empty());
        assert!(app.status.contains("0 files"), "{}", app.status);

        // Drag-over: only the drop-target flag flips.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("drag-over")));
        assert!(app.drag_over);
        assert!(app.is_sample);

        // Unknown names stay inert for the new states too.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(!apply_render_state(&mut app, Some("queue-problem")));
        assert!(app.queue.items.is_empty());
        assert!(!app.drag_over);
    }
}
