//! Persisted Notes UI preferences: theme, sort order, open
//! inspector panel, sidebar view, chrome locale, the selected
//! note, the window size and the note-list scroll offset, kept
//! in a sidecar beside the store (`<store>.prefs`, like
//! `<store>.sync-state`). Window *position* is not persisted:
//! the platform `WindowConfig` has no position API, so there is
//! nothing honest to restore it through.
//!
//! Safety rules mirror the store/history state files elsewhere in
//! the suite:
//! - a missing sidecar is defaults; a present-but-corrupt,
//!   oversized or non-regular one is an error and is never
//!   overwritten by defaults (the GUI then runs session-only);
//! - unknown lines from a newer build are preserved verbatim
//!   across a save; a known key with an invalid value, or a
//!   duplicated known key, is corruption, not a silent reset;
//! - saves are atomic (unique temp, `create_new` + 0600 on Unix,
//!   fsync, rename over the destination, parent fsync), so a
//!   planted symlink at the destination is replaced, not followed;
//! - a saved view/selection is resolved against the live store:
//!   a deleted notebook, a vanished tag or a purged note falls
//!   back instead of opening an empty phantom view.
//!
//! The search query is deliberately not persisted.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::i18n::Locale;
use crate::model::{normalize_tag, Id, SortOrder, Store, View};

pub const MAX_PREFS_BYTES: u64 = 64 * 1024;
/// Smallest window the three-pane layout stays usable at; a
/// saved size below this was not written by this app.
pub const MIN_WINDOW_WIDTH: u32 = 720;
pub const MIN_WINDOW_HEIGHT: u32 = 480;
/// Largest saved dimension accepted (covers 8K/ultrawide; the
/// platform itself allows more, but a prefs file claiming it is
/// hostile or corrupt, not a real last-close size).
pub const MAX_WINDOW_DIMENSION: u32 = 8192;
/// List scroll is an index into the note list, itself capped at
/// the 200,000-note store cap.
pub const MAX_LIST_SCROLL: usize = 200_000;
/// Rows the keyboard model keeps the selection inside; scroll
/// restore adjusts by the same page so the selected note is
/// never restored off-screen.
pub const LIST_PAGE_ROWS: usize = 6;
const MAX_LINE_BYTES: usize = 1024;
const MAX_TAG_BYTES: usize = 128;
const HEADER: &str = "crabby-notes-prefs\tv1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemePref {
    Light,
    Dark,
    Glass,
}

impl ThemePref {
    pub fn id(self) -> &'static str {
        match self {
            ThemePref::Light => "light",
            ThemePref::Dark => "dark",
            ThemePref::Glass => "glass",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            "glass" => Some(Self::Glass),
            _ => None,
        }
    }
}

/// Inspector panel open at last close (`None` in the GUI is
/// `panel=none`, distinct from a missing key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelPref {
    History,
    Links,
    Library,
    Organize,
    Remind,
    Health,
}

impl PanelPref {
    pub fn id(self) -> &'static str {
        match self {
            PanelPref::History => "history",
            PanelPref::Links => "links",
            PanelPref::Library => "library",
            PanelPref::Organize => "organize",
            PanelPref::Remind => "remind",
            PanelPref::Health => "health",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "history" => Some(Self::History),
            "links" => Some(Self::Links),
            "library" => Some(Self::Library),
            "organize" => Some(Self::Organize),
            "remind" => Some(Self::Remind),
            "health" => Some(Self::Health),
            _ => None,
        }
    }
}

/// A persisted window size in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowSize {
    pub width: u32,
    pub height: u32,
}

impl WindowSize {
    pub fn new(width: u32, height: u32) -> Option<Self> {
        let ok = (MIN_WINDOW_WIDTH..=MAX_WINDOW_DIMENSION).contains(&width)
            && (MIN_WINDOW_HEIGHT..=MAX_WINDOW_DIMENSION).contains(&height);
        ok.then_some(Self { width, height })
    }

    /// Canonical `WxH`: decimal, no sign, no leading zeros, no
    /// spaces, inside the accepted bounds. Anything else is
    /// corruption, never silently clamped into a real size.
    pub fn parse(value: &str) -> Option<Self> {
        let (w, h) = value.split_once('x')?;
        Self::new(parse_canonical_u32(w)?, parse_canonical_u32(h)?)
    }

    pub fn id(self) -> String {
        format!("{}x{}", self.width, self.height)
    }
}

fn parse_canonical_u32(value: &str) -> Option<u32> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotesPrefs {
    pub theme: Option<ThemePref>,
    pub sort: Option<SortOrder>,
    /// `Some(None)` = panel explicitly closed.
    pub panel: Option<Option<PanelPref>>,
    pub view: Option<View>,
    pub locale: Option<Locale>,
    /// `Some(None)` = nothing selected.
    pub selected: Option<Option<Id>>,
    pub window: Option<WindowSize>,
    pub list_scroll: Option<usize>,
    /// Unknown lines from a newer build, preserved verbatim.
    preserved: Vec<String>,
}

impl NotesPrefs {
    /// A complete snapshot as the GUI records it (every field
    /// set, so explicit closed/none states persist).
    pub fn snapshot(
        theme: ThemePref,
        sort: SortOrder,
        panel: Option<PanelPref>,
        view: View,
        locale: Locale,
        selected: Option<Id>,
        window: Option<WindowSize>,
        list_scroll: usize,
    ) -> Self {
        Self {
            theme: Some(theme),
            sort: Some(sort),
            panel: Some(panel),
            view: Some(view),
            locale: Some(locale),
            selected: Some(selected),
            window,
            list_scroll: Some(list_scroll.min(MAX_LIST_SCROLL)),
            preserved: Vec::new(),
        }
    }

    pub fn preserved_lines(&self) -> &[String] {
        &self.preserved
    }

    /// Carry the preserved unknown lines from a loaded sidecar
    /// into a fresh snapshot, so saving never drops them.
    pub fn carry_preserved(&mut self, loaded: &NotesPrefs) {
        self.preserved = loaded.preserved.clone();
    }

    /// The saved view if it still exists in `store`, else All.
    /// A tag view survives only while some live note carries it.
    pub fn resolve_view(&self, store: &Store) -> View {
        match &self.view {
            Some(View::Notebook(id)) if store.notebook(*id).is_none() => View::All,
            Some(View::Tag(tag))
                if !store
                    .notes
                    .iter()
                    .any(|n| !n.trashed && n.tags.iter().any(|t| t == tag)) =>
            {
                View::All
            }
            Some(view) => view.clone(),
            None => View::All,
        }
    }

    /// The saved selection if that note still exists and is in
    /// the resolved view's list; otherwise the first listed note.
    pub fn resolve_selected(&self, store: &Store, view: &View, sort: SortOrder) -> Option<Id> {
        let ids: Vec<Id> = store.list_sorted(view, sort).iter().map(|n| n.id).collect();
        match self.selected {
            Some(Some(id)) if ids.contains(&id) => Some(id),
            _ => ids.first().copied(),
        }
    }

    /// The saved list scroll resolved against the live list: a
    /// list that shrank since the save cannot strand the view
    /// past its end, and the offset moves the minimum amount
    /// that keeps `selected` inside the visible page.
    pub fn resolve_list_scroll(
        &self,
        store: &Store,
        view: &View,
        sort: SortOrder,
        selected: Option<Id>,
    ) -> usize {
        let ids: Vec<Id> = store.list_sorted(view, sort).iter().map(|n| n.id).collect();
        if ids.is_empty() {
            return 0;
        }
        let mut scroll = self.list_scroll.unwrap_or(0).min(ids.len() - 1);
        if let Some(index) = selected.and_then(|id| ids.iter().position(|x| *x == id)) {
            if index < scroll {
                scroll = index;
            } else if index >= scroll + LIST_PAGE_ROWS {
                scroll = index + 1 - LIST_PAGE_ROWS;
            }
        }
        scroll
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(HEADER);
        out.push('\n');
        if let Some(theme) = self.theme {
            out.push_str(&format!("theme={}\n", theme.id()));
        }
        if let Some(sort) = self.sort {
            out.push_str(&format!("sort={}\n", sort.id()));
        }
        if let Some(panel) = self.panel {
            out.push_str(&format!(
                "panel={}\n",
                panel.map(|p| p.id()).unwrap_or("none")
            ));
        }
        if let Some(view) = &self.view {
            out.push_str(&format!("view={}\n", view_value(view)));
        }
        if let Some(locale) = self.locale {
            out.push_str(&format!("locale={}\n", locale_id(locale)));
        }
        if let Some(selected) = self.selected {
            match selected {
                Some(id) => out.push_str(&format!("selected={id}\n")),
                None => out.push_str("selected=none\n"),
            }
        }
        if let Some(window) = self.window {
            out.push_str(&format!("window={}\n", window.id()));
        }
        if let Some(scroll) = self.list_scroll {
            out.push_str(&format!("list-scroll={scroll}\n"));
        }
        for line in &self.preserved {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() as u64 > MAX_PREFS_BYTES {
            return Err(format!("prefs exceed {MAX_PREFS_BYTES} bytes"));
        }
        let mut lines = text.split('\n');
        match lines.next().map(|l| l.strip_suffix('\r').unwrap_or(l)) {
            Some(HEADER) => {}
            _ => return Err("prefs header missing or unknown version".into()),
        }
        let mut prefs = NotesPrefs::default();
        let mut seen: Vec<&str> = Vec::new();
        for raw in lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_LINE_BYTES {
                return Err("prefs line too long".into());
            }
            if line.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
                return Err("prefs line contains control characters".into());
            }
            let Some((key, value)) = line.split_once('=') else {
                // Not key=value: a newer build's record shape.
                prefs.preserved.push(line.to_string());
                continue;
            };
            let known = matches!(
                key,
                "theme"
                    | "sort"
                    | "panel"
                    | "view"
                    | "locale"
                    | "selected"
                    | "window"
                    | "list-scroll"
            );
            if !known {
                prefs.preserved.push(line.to_string());
                continue;
            }
            if seen.contains(&key) {
                return Err(format!("duplicate prefs key {key:?}"));
            }
            seen.push(key);
            match key {
                "theme" => {
                    prefs.theme = Some(
                        ThemePref::parse(value)
                            .ok_or_else(|| format!("invalid theme {value:?}"))?,
                    )
                }
                "sort" => {
                    // Exact ids only: SortOrder::parse is lenient
                    // (trim/lowercase) for typed input, not files.
                    prefs.sort = Some(
                        SortOrder::all()
                            .into_iter()
                            .find(|o| o.id() == value)
                            .ok_or_else(|| format!("invalid sort {value:?}"))?,
                    )
                }
                "panel" => {
                    prefs.panel = Some(if value == "none" {
                        None
                    } else {
                        Some(
                            PanelPref::parse(value)
                                .ok_or_else(|| format!("invalid panel {value:?}"))?,
                        )
                    })
                }
                "view" => prefs.view = Some(parse_view(value)?),
                "locale" => {
                    prefs.locale = Some(match value {
                        "en" => Locale::En,
                        "fr" => Locale::Fr,
                        "de" => Locale::De,
                        "es" => Locale::Es,
                        _ => return Err(format!("invalid locale {value:?}")),
                    })
                }
                "selected" => {
                    prefs.selected = Some(if value == "none" {
                        None
                    } else {
                        Some(parse_id(value)?)
                    })
                }
                "window" => {
                    prefs.window = Some(
                        WindowSize::parse(value)
                            .ok_or_else(|| format!("invalid window {value:?}"))?,
                    )
                }
                "list-scroll" => {
                    let scroll = parse_canonical_u32(value)
                        .map(|v| v as usize)
                        .filter(|v| *v <= MAX_LIST_SCROLL)
                        .ok_or_else(|| format!("invalid list-scroll {value:?}"))?;
                    prefs.list_scroll = Some(scroll);
                }
                _ => unreachable!(),
            }
        }
        Ok(prefs)
    }
}

fn locale_id(locale: Locale) -> &'static str {
    match locale {
        Locale::En => "en",
        Locale::Fr => "fr",
        Locale::De => "de",
        Locale::Es => "es",
    }
}

fn view_value(view: &View) -> String {
    match view {
        View::All => "all".into(),
        View::Pinned => "pinned".into(),
        View::Reminders => "reminders".into(),
        View::Unfiled => "unfiled".into(),
        View::Notebook(id) => format!("notebook:{id}"),
        View::Tag(tag) => format!("tag:{tag}"),
        View::Archived => "archived".into(),
        View::Trash => "trash".into(),
    }
}

/// Canonical positive decimal: no sign, no leading zeros.
fn parse_id(value: &str) -> Result<Id, String> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(format!("invalid id {value:?}"));
    }
    let id: Id = value.parse().map_err(|_| format!("invalid id {value:?}"))?;
    if id == 0 {
        return Err("id must be positive".into());
    }
    Ok(id)
}

fn parse_view(value: &str) -> Result<View, String> {
    match value {
        "all" => Ok(View::All),
        "pinned" => Ok(View::Pinned),
        "reminders" => Ok(View::Reminders),
        "unfiled" => Ok(View::Unfiled),
        "archived" => Ok(View::Archived),
        "trash" => Ok(View::Trash),
        _ => {
            if let Some(id) = value.strip_prefix("notebook:") {
                Ok(View::Notebook(parse_id(id)?))
            } else if let Some(tag) = value.strip_prefix("tag:") {
                // Stored tags are normalised; anything else was
                // not written by this app.
                if tag.is_empty()
                    || tag.len() > MAX_TAG_BYTES
                    || normalize_tag(tag) != tag
                    || tag.contains(['=', '\t'])
                {
                    return Err(format!("invalid tag view {value:?}"));
                }
                Ok(View::Tag(tag.to_string()))
            } else {
                Err(format!("invalid view {value:?}"))
            }
        }
    }
}

pub fn prefs_path_for(store_path: &Path) -> PathBuf {
    let mut s = store_path.as_os_str().to_owned();
    s.push(".prefs");
    PathBuf::from(s)
}

/// Load the sidecar for `store_path`. Missing = defaults.
/// Present-but-corrupt/oversized/non-regular = error; the caller
/// must not save over it.
pub fn load_prefs(store_path: &Path) -> Result<NotesPrefs, String> {
    let path = prefs_path_for(store_path);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink stats as missing through
            // metadata(); it is present, and saving would replace
            // it, so treat it as corrupt rather than absent.
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(format!("prefs {} is a dangling symlink", path.display()));
            }
            return Ok(NotesPrefs::default());
        }
        Err(e) => return Err(format!("read prefs {}: {e}", path.display())),
    };
    if !meta.is_file() {
        return Err(format!("prefs {} is not a regular file", path.display()));
    }
    if meta.len() > MAX_PREFS_BYTES {
        return Err(format!(
            "prefs {} exceed {MAX_PREFS_BYTES} bytes",
            path.display()
        ));
    }
    let file = crate::persist::open_regular(&path, true)
        .map_err(|e| format!("read prefs {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PREFS_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read prefs {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_PREFS_BYTES {
        return Err(format!(
            "prefs {} exceed {MAX_PREFS_BYTES} bytes",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("prefs {} are not valid UTF-8", path.display()))?;
    NotesPrefs::parse(&text).map_err(|e| format!("prefs {}: {e}", path.display()))
}

/// Atomic private save of the sidecar for `store_path`.
pub fn save_prefs(prefs: &NotesPrefs, store_path: &Path) -> Result<(), String> {
    let path = prefs_path_for(store_path);
    let text = prefs.serialize();
    if text.len() as u64 > MAX_PREFS_BYTES {
        return Err("prefs too large to save".into());
    }
    // Refuse to write anything this build could not read back.
    NotesPrefs::parse(&text)?;
    crate::persist::atomic_write_private(&path, text.as_bytes())
        .map_err(|e| format!("save prefs {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> NotesPrefs {
        NotesPrefs {
            theme: Some(ThemePref::Dark),
            sort: Some(SortOrder::TitleAsc),
            panel: Some(Some(PanelPref::Organize)),
            view: Some(View::Tag("work-notes".into())),
            locale: Some(Locale::Fr),
            selected: Some(Some(42)),
            window: Some(WindowSize::new(1600, 1000).unwrap()),
            list_scroll: Some(17),
            preserved: vec!["future-key=whatever".into(), "future record".into()],
        }
    }

    #[test]
    fn round_trip_preserves_unknown_lines() {
        let prefs = full();
        let text = prefs.serialize();
        assert_eq!(NotesPrefs::parse(&text).unwrap(), prefs);
        // Explicit none states round-trip distinctly from missing.
        let closed = NotesPrefs {
            panel: Some(None),
            selected: Some(None),
            ..Default::default()
        };
        assert_eq!(NotesPrefs::parse(&closed.serialize()).unwrap(), closed);
        assert_eq!(
            NotesPrefs::parse(&format!("{HEADER}\n")).unwrap(),
            NotesPrefs::default()
        );
    }

    #[test]
    fn every_view_and_panel_round_trips() {
        for view in [
            View::All,
            View::Pinned,
            View::Reminders,
            View::Unfiled,
            View::Notebook(7),
            View::Tag("a-b".into()),
            View::Archived,
            View::Trash,
        ] {
            let p = NotesPrefs {
                view: Some(view),
                ..Default::default()
            };
            assert_eq!(NotesPrefs::parse(&p.serialize()).unwrap(), p);
        }
        for panel in [
            PanelPref::History,
            PanelPref::Links,
            PanelPref::Library,
            PanelPref::Organize,
            PanelPref::Remind,
            PanelPref::Health,
        ] {
            let p = NotesPrefs {
                panel: Some(Some(panel)),
                ..Default::default()
            };
            assert_eq!(NotesPrefs::parse(&p.serialize()).unwrap(), p);
        }
    }

    #[test]
    fn corrupt_known_values_are_refused_not_reset() {
        for bad in [
            "theme=banana",
            "theme=DARK",
            "sort=Title",
            "sort= title",
            "panel=sidebar",
            "view=notebook:0",
            "view=notebook:007",
            "view=notebook:+7",
            "view=notebook:99999999999999999999",
            "view=tag:",
            "view=tag:Not Normalised",
            "view=tag:#hash",
            "view=everything",
            "locale=pt",
            "selected=-1",
            "selected=0",
            "selected=1.5",
            "theme=dark\ntheme=light",
            "sort=title\nsort=words",
        ] {
            let text = format!("{HEADER}\n{bad}\n");
            assert!(NotesPrefs::parse(&text).is_err(), "accepted {bad:?}");
        }
        assert!(NotesPrefs::parse("theme=dark\n").is_err(), "no header");
        assert!(NotesPrefs::parse("crabby-notes-prefs\tv2\ntheme=dark\n").is_err());
        assert!(NotesPrefs::parse(&format!("{HEADER}\ntheme=dark\x07\n")).is_err());
        let long = format!("{HEADER}\nfuture={}\n", "x".repeat(MAX_LINE_BYTES));
        assert!(NotesPrefs::parse(&long).is_err(), "overlong line");
        // CRLF from a hand edit on Windows still loads.
        assert_eq!(
            NotesPrefs::parse(&format!("{HEADER}\r\ntheme=glass\r\n"))
                .unwrap()
                .theme,
            Some(ThemePref::Glass)
        );
    }

    #[test]
    fn resolve_falls_back_for_vanished_targets() {
        let mut store = Store::new();
        let nb = store.create_notebook("Work", 0);
        let a = store.create_note("A", "body", Some(nb), 10);
        store.add_tag(a, "keep", 10);
        let b = store.create_note("B", "body", None, 11);

        let p = NotesPrefs {
            view: Some(View::Notebook(nb)),
            selected: Some(Some(a)),
            ..Default::default()
        };
        assert_eq!(p.resolve_view(&store), View::Notebook(nb));
        assert_eq!(
            p.resolve_selected(&store, &View::Notebook(nb), SortOrder::UpdatedDesc),
            Some(a)
        );

        // Selection outside the view falls to the first listed.
        let p2 = NotesPrefs {
            selected: Some(Some(b)),
            ..Default::default()
        };
        assert_eq!(
            p2.resolve_selected(&store, &View::Notebook(nb), SortOrder::UpdatedDesc),
            Some(a)
        );

        store.delete_notebook(nb);
        assert_eq!(p.resolve_view(&store), View::All);
        let tag = NotesPrefs {
            view: Some(View::Tag("keep".into())),
            ..Default::default()
        };
        assert_eq!(tag.resolve_view(&store), View::Tag("keep".into()));
        store.delete_tag("keep", 12);
        assert_eq!(tag.resolve_view(&store), View::All);
    }

    #[test]
    fn window_and_scroll_hostile_values_are_refused() {
        for bad in [
            "window=0x0",
            "window=719x820",
            "window=1280x479",
            "window=8193x820",
            "window=1280x8193",
            "window=01280x820",
            "window=1280X820",
            "window=1280 x820",
            "window=-1280x820",
            "window=+1280x820",
            "window=1280",
            "window=1280x",
            "window=x820",
            "window=1280x820x1",
            "window=99999999999999999999x820",
            "list-scroll=-1",
            "list-scroll=+3",
            "list-scroll=007",
            "list-scroll=200001",
            "list-scroll=99999999999999999999",
            "list-scroll=1.5",
            "window=1280x820\nwindow=1024x768",
            "list-scroll=1\nlist-scroll=2",
        ] {
            let text = format!("{HEADER}\n{bad}\n");
            assert!(NotesPrefs::parse(&text).is_err(), "accepted {bad:?}");
        }
        // Bounds themselves round-trip.
        for (w, h) in [(720, 480), (8192, 8192), (1280, 820)] {
            let p = NotesPrefs {
                window: WindowSize::new(w, h),
                list_scroll: Some(MAX_LIST_SCROLL),
                ..Default::default()
            };
            assert_eq!(NotesPrefs::parse(&p.serialize()).unwrap(), p);
        }
        assert_eq!(WindowSize::new(719, 820), None);
        assert_eq!(WindowSize::parse("1280x820").unwrap().id(), "1280x820");
    }

    #[test]
    fn resolve_scroll_clamps_and_keeps_selection_visible() {
        let mut store = Store::new();
        let ids: Vec<Id> = (0..20)
            .map(|i| store.create_note(&format!("N{i:02}"), "b", None, 100 + i))
            .collect();
        let sort = SortOrder::UpdatedDesc;
        let listed: Vec<Id> = store
            .list_sorted(&View::All, sort)
            .iter()
            .map(|n| n.id)
            .collect();
        assert_eq!(listed.len(), 20);
        let _ = ids;
        // Exact restore when the selection is inside the page.
        let p = NotesPrefs {
            list_scroll: Some(10),
            ..Default::default()
        };
        assert_eq!(
            p.resolve_list_scroll(&store, &View::All, sort, Some(listed[12])),
            10
        );
        // Selection above the saved offset pulls it up to itself.
        assert_eq!(
            p.resolve_list_scroll(&store, &View::All, sort, Some(listed[3])),
            3
        );
        // Selection below the page pulls it down minimally.
        let p0 = NotesPrefs {
            list_scroll: Some(0),
            ..Default::default()
        };
        assert_eq!(
            p0.resolve_list_scroll(&store, &View::All, sort, Some(listed[19])),
            19 + 1 - LIST_PAGE_ROWS
        );
        // A shrunk list cannot strand the view past its end, and
        // no selection / no saved scroll are plain clamps.
        let p_big = NotesPrefs {
            list_scroll: Some(MAX_LIST_SCROLL),
            ..Default::default()
        };
        assert_eq!(
            p_big.resolve_list_scroll(&store, &View::All, sort, None),
            19
        );
        assert_eq!(
            NotesPrefs::default().resolve_list_scroll(&store, &View::All, sort, None),
            0
        );
        let empty = Store::new();
        assert_eq!(p_big.resolve_list_scroll(&empty, &View::All, sort, None), 0);
    }

    fn temp_store(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-notes-prefs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("store.txt")
    }

    #[test]
    fn file_round_trip_and_corrupt_never_overwritten_by_load() {
        let store_path = temp_store("roundtrip");
        assert_eq!(load_prefs(&store_path).unwrap(), NotesPrefs::default());
        save_prefs(&full(), &store_path).unwrap();
        assert_eq!(load_prefs(&store_path).unwrap(), full());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(prefs_path_for(&store_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Corrupt sidecar: load errors and leaves bytes untouched.
        std::fs::write(prefs_path_for(&store_path), "garbage\n").unwrap();
        assert!(load_prefs(&store_path).is_err());
        assert_eq!(
            std::fs::read_to_string(prefs_path_for(&store_path)).unwrap(),
            "garbage\n"
        );
        // Oversized sidecar is refused before parsing.
        std::fs::write(
            prefs_path_for(&store_path),
            vec![b'x'; (MAX_PREFS_BYTES + 1) as usize],
        )
        .unwrap();
        assert!(load_prefs(&store_path).is_err());
        let _ = std::fs::remove_dir_all(store_path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_sidecar_is_corrupt_not_absent() {
        let store_path = temp_store("symlink");
        std::os::unix::fs::symlink(
            store_path.parent().unwrap().join("nowhere"),
            prefs_path_for(&store_path),
        )
        .unwrap();
        assert!(load_prefs(&store_path).is_err());
        let _ = std::fs::remove_dir_all(store_path.parent().unwrap());
    }
}
