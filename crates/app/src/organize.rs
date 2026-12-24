//! Phase: tags / color labels / star ratings (persisted via the core
//! library sidecar), Git status badges, the drag shelf, and
//! paste-clipboard-as-file. Std-only, on our own crates.

use crate::*;
use crabby_core::ops::{self, ConflictPolicy};
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;

/// Finder-style color labels offered in the Tags & Rating dialog.
pub(crate) const LABELS: &[(&str, Color)] = &[
    ("red", Color::rgb(239, 68, 68)),
    ("orange", Color::rgb(249, 115, 22)),
    ("yellow", Color::rgb(234, 179, 8)),
    ("green", Color::rgb(34, 197, 94)),
    ("blue", Color::rgb(59, 130, 246)),
    ("purple", Color::rgb(168, 85, 247)),
    ("gray", Color::rgb(148, 163, 184)),
];

pub(crate) fn label_color(name: &str) -> Option<Color> {
    LABELS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, c)| *c)
}

/// Stable dot color for a free-form tag name.
pub(crate) fn tag_color(tag: &str) -> Color {
    const PALETTE: &[Color] = &[
        Color::rgb(239, 68, 68),
        Color::rgb(249, 115, 22),
        Color::rgb(234, 179, 8),
        Color::rgb(34, 197, 94),
        Color::rgb(20, 184, 166),
        Color::rgb(59, 130, 246),
        Color::rgb(168, 85, 247),
        Color::rgb(236, 72, 153),
    ];
    let mut hash: u32 = 2166136261;
    for b in tag.to_lowercase().bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    PALETTE[(hash as usize) % PALETTE.len()]
}

pub(crate) struct TagDlg {
    pub paths: Vec<PathBuf>,
    pub field: TextField,
    pub color: Option<String>,
    pub rating: u8,
}

// ---- Git badges ------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum GitBadge {
    Conflict,
    Deleted,
    Modified,
    Renamed,
    Added,
    Untracked,
}

impl GitBadge {
    pub(crate) fn letter(self) -> &'static str {
        match self {
            GitBadge::Conflict => "U",
            GitBadge::Deleted => "D",
            GitBadge::Modified => "M",
            GitBadge::Renamed => "R",
            GitBadge::Added => "A",
            GitBadge::Untracked => "?",
        }
    }
    fn color(self) -> Color {
        match self {
            GitBadge::Conflict => Color::rgb(220, 38, 38),
            GitBadge::Deleted => Color::rgb(220, 38, 38),
            GitBadge::Modified => Color::rgb(217, 119, 6),
            GitBadge::Renamed => Color::rgb(124, 58, 237),
            GitBadge::Added => Color::rgb(22, 163, 74),
            GitBadge::Untracked => Color::rgb(100, 116, 139),
        }
    }
    fn priority(self) -> u8 {
        match self {
            GitBadge::Conflict => 5,
            GitBadge::Deleted => 4,
            GitBadge::Modified => 3,
            GitBadge::Renamed => 2,
            GitBadge::Added => 1,
            GitBadge::Untracked => 0,
        }
    }
    fn merge(self, other: GitBadge) -> GitBadge {
        if other.priority() > self.priority() {
            other
        } else {
            self
        }
    }
    fn from_xy(x: u8, y: u8) -> Option<GitBadge> {
        if x == b'?' && y == b'?' {
            return Some(GitBadge::Untracked);
        }
        if x == b'U' || y == b'U' || (x == b'A' && y == b'A') || (x == b'D' && y == b'D') {
            return Some(GitBadge::Conflict);
        }
        // Worktree state wins over index state for display.
        for c in [y, x] {
            match c {
                b'M' => return Some(GitBadge::Modified),
                b'D' => return Some(GitBadge::Deleted),
                b'R' | b'C' => return Some(GitBadge::Renamed),
                b'A' => return Some(GitBadge::Added),
                _ => {}
            }
        }
        None
    }
}

/// Parse `git status --porcelain=v1 -z` output into (repo-relative path,
/// badge) pairs. Rename/copy entries carry a second NUL-separated path
/// (the source), which is consumed and skipped.
pub(crate) fn parse_porcelain_z(data: &[u8]) -> Vec<(PathBuf, GitBadge)> {
    let mut out = Vec::new();
    let mut parts = data.split(|b| *b == 0).peekable();
    while let Some(part) = parts.next() {
        if part.len() < 4 || part[2] != b' ' {
            continue;
        }
        let (x, y) = (part[0], part[1]);
        let path = String::from_utf8_lossy(&part[3..]).into_owned();
        if matches!(x, b'R' | b'C') {
            let _ = parts.next(); // source path
        }
        if let Some(badge) = GitBadge::from_xy(x, y) {
            out.push((PathBuf::from(path), badge));
        }
    }
    out
}

/// Run git in `dir`; returns absolute-path badges with folder aggregates
/// (a folder shows the highest-priority badge of anything inside it).
/// Empty when git is absent or `dir` is not in a work tree.
pub(crate) fn compute_git_badges(dir: &Path) -> HashMap<PathBuf, GitBadge> {
    let mut map: HashMap<PathBuf, GitBadge> = HashMap::new();
    // Cheap pre-check: no .git in any ancestor means no work tree;
    // avoid spawning git on every navigation outside repositories.
    if !dir.ancestors().any(|a| a.join(".git").exists()) {
        return map;
    }
    let root = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim().to_string()));
    let Some(root) = root else { return map };
    let status = std::process::Command::new("git")
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=normal"])
        .current_dir(&root)
        .output()
        .ok()
        .filter(|o| o.status.success());
    let Some(status) = status else { return map };
    for (rel, badge) in parse_porcelain_z(&status.stdout) {
        let abs = root.join(&rel);
        // Exact path plus every ancestor folder up to the repo root.
        let mut cur: Option<&Path> = Some(&abs);
        while let Some(p) = cur {
            let entry = map.entry(p.to_path_buf()).or_insert(badge);
            *entry = entry.merge(badge);
            if p == root.as_path() {
                break;
            }
            cur = p.parent();
        }
    }
    map
}

// ---- drag shelf ------------------------------------------------------------

pub(crate) struct DragState {
    pub paths: Vec<PathBuf>,
    pub start: Point,
    pub active: bool,
    pub from_shelf: bool,
    /// Handed off to the platform as an external drag (drag out).
    pub external_started: bool,
    /// Live modifiers (Explorer copy/move/link rules, core drag_drop).
    pub modifiers: crabby_core::DragModifiers,
    /// Folder currently hovered as a drop destination (highlight +
    /// ghost badge), resolved on every move.
    pub hover_dest: Option<PathBuf>,
    /// Spring-loaded folder hover timer.
    pub spring: crabby_core::SpringLoad,
    /// Drag start clock for spring-load timing.
    pub started: Instant,
}

impl DragState {
    pub(crate) fn new(paths: Vec<PathBuf>, start: Point, from_shelf: bool) -> Self {
        Self {
            paths,
            start,
            active: false,
            from_shelf,
            external_started: false,
            modifiers: crabby_core::DragModifiers::default(),
            hover_dest: None,
            spring: crabby_core::SpringLoad::default(),
            started: Instant::now(),
        }
    }
    /// The plan a drop right now would execute, if a destination
    /// is hovered.
    pub(crate) fn plan(&self) -> Option<crabby_core::DropPlan> {
        self.hover_dest
            .as_ref()
            .map(|dest| crabby_core::plan_drop(&self.paths, dest, self.modifiers))
    }
}

const SHELF_H: f32 = 168.0;

/// Dedupe-preserving-order shelf insertion (pure, for tests).
pub(crate) fn shelf_add(shelf: &mut Vec<PathBuf>, paths: &[PathBuf]) -> usize {
    let mut added = 0;
    for p in paths {
        if !shelf.contains(p) {
            shelf.push(p.clone());
            added += 1;
        }
    }
    added
}

/// File name/extension for a pasted clipboard image by MIME + magic.
pub(crate) fn clipboard_image_name(mime: &str, bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) || mime.contains("png") {
        "Clipboard Image.png"
    } else if bytes.starts_with(&[0xFF, 0xD8]) || mime.contains("jpeg") || mime.contains("jpg") {
        "Clipboard Image.jpg"
    } else if bytes.starts_with(b"GIF8") || mime.contains("gif") {
        "Clipboard Image.gif"
    } else if bytes.starts_with(b"BM") || mime.contains("bmp") {
        "Clipboard Image.bmp"
    } else if bytes.starts_with(b"RIFF") || mime.contains("webp") {
        "Clipboard Image.webp"
    } else {
        "Clipboard Image.png"
    }
}

/// Sidebar row geometry (Saved Searches / Tags), pure with
/// `rtl` passed in: leading elements anchor left in LTR and
/// mirror to the right in RTL (where the sidebar itself sits);
/// the trailing ✕ and its click zone mirror the opposite way.
/// 16px leading icon (star), 10px inset from the leading edge.
pub(crate) fn sidebar_row_icon_x(row: Rect, rtl: bool) -> f32 {
    if rtl {
        row.right() - 26.0
    } else {
        row.left() + 10.0
    }
}
/// Row label after the leading icon/dot: starts 30px from the
/// leading edge (right-anchored in RTL).
pub(crate) fn sidebar_row_label_x(row: Rect, label_w: f32, rtl: bool) -> f32 {
    if rtl {
        row.right() - 30.0 - label_w
    } else {
        row.left() + 30.0
    }
}
/// Trailing ✕ glyph x (~12px wide, 10px from trailing edge).
pub(crate) fn sidebar_row_trailing_x(row: Rect, rtl: bool) -> f32 {
    if rtl {
        row.left() + 10.0
    } else {
        row.right() - 22.0
    }
}
/// 30px delete click zone at the trailing edge, following ✕.
pub(crate) fn sidebar_row_delete_zone(row: Rect, x: f32, rtl: bool) -> bool {
    if rtl {
        x <= row.left() + 30.0
    } else {
        x >= row.right() - 30.0
    }
}
/// Tag color dot center, 16px from the leading edge.
pub(crate) fn sidebar_row_dot_cx(row: Rect, rtl: bool) -> f32 {
    if rtl {
        row.right() - 16.0
    } else {
        row.left() + 16.0
    }
}
/// Plain row label with no icon (All items), 12px leading inset.
pub(crate) fn sidebar_row_plain_label_x(row: Rect, label_w: f32, rtl: bool) -> f32 {
    if rtl {
        row.right() - 12.0 - label_w
    } else {
        row.left() + 12.0
    }
}

impl App {
    // ---- library persistence ----------------------------------------------
    pub(crate) fn save_library(&self) {
        if let Some(parent) = self.library_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = self.library.save(&self.library_path);
    }

    pub(crate) fn refresh_git(&mut self) {
        let dir = self.tab_ref().current.clone();
        self.git_badges = compute_git_badges(&dir);
    }

    pub(crate) fn git_badge(&self, path: &Path) -> Option<GitBadge> {
        self.git_badges.get(path).copied()
    }

    // ---- entry marks (dots / stars / badge) --------------------------------
    /// Draw color-label dot, tag dots and star rating starting at `x`
    /// (vertically centered on `cy`). Returns the width consumed.
    pub(crate) fn draw_entry_marks(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        entry: &Entry,
        x: f32,
        cy: f32,
    ) -> f32 {
        let Some(meta) = self.library.meta(&entry.path) else {
            return 0.0;
        };
        let mut cx = x;
        if let Some(color) = meta.color.as_deref().and_then(label_color) {
            p.circle(Point::new(cx + 5.0, cy), 5.0, color);
            cx += 15.0;
        }
        for tag in meta.tags.iter().take(4) {
            p.circle(Point::new(cx + 4.0, cy), 4.0, tag_color(tag));
            cx += 12.0;
        }
        if meta.rating > 0 {
            let stars = "★".repeat(meta.rating as usize);
            text.draw(
                p,
                &stars,
                cx + 2.0,
                cy + 4.5,
                11.0,
                Color::rgb(245, 158, 11),
            );
            cx += 4.0 + text.width(&stars, 11.0);
        }
        cx - x
    }

    /// Small pill with the Git status letter; returns width consumed.
    pub(crate) fn draw_git_badge(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        entry: &Entry,
        x: f32,
        cy: f32,
    ) -> f32 {
        let Some(badge) = self.git_badge(&entry.path) else {
            return 0.0;
        };
        let r = Rect::new(x, cy - 8.0, 16.0, 16.0);
        p.rounded_rect(r, 4.0, badge.color().with_alpha(36));
        p.border(r, 4.0, 1.0, badge.color().with_alpha(160));
        let tw = text.width(badge.letter(), 10.5);
        text.draw(
            p,
            badge.letter(),
            x + (16.0 - tw) / 2.0,
            cy + 3.5,
            10.5,
            badge.color(),
        );
        20.0
    }

    // ---- saved searches / collections sidebar ------------------------------
    /// (header_y, rows) where a row is (rect, collection index).
    pub(crate) fn collections_sidebar_rows(&self, h: f32) -> (f32, Vec<(Rect, usize)>) {
        let (_, net_rows) = self.network_sidebar_rows(h);
        let net_bottom = net_rows
            .last()
            .map(|(r, _)| r.bottom())
            .unwrap_or(TABS_H + TOOLBAR_H + 48.0);
        let header_y = net_bottom + 14.0;
        let card_y = h - STATUS_H - self.terminal.height() - 104.0;
        let mut rows = Vec::new();
        let mut y = header_y + 18.0;
        for i in 0..self.library.collections.len() {
            if y + 36.0 > card_y - 8.0 {
                break;
            }
            rows.push((
                Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
                i,
            ));
            y += 42.0;
        }
        (header_y, rows)
    }

    pub(crate) fn draw_collections_sidebar(&self, p: &mut Painter, text: &TextRenderer, h: f32) {
        let t = &self.theme;
        let (header_y, rows) = self.collections_sidebar_rows(h);
        let header = text.fit(&i18n::t("sidebar.saved_searches"), 11.0, SIDEBAR_W - 36.0);
        text.draw(
            p,
            &header,
            sidebar_text_x(text, &header, 11.0, self.win_w, 18.0),
            header_y + 12.0,
            11.0,
            t.text_muted,
        );
        if rows.is_empty() {
            let hint = text.fit("Ctrl+Shift+F, then Ctrl+S", 11.5, SIDEBAR_W - 36.0);
            text.draw(
                p,
                &hint,
                sidebar_text_x(text, &hint, 11.5, self.win_w, 18.0),
                header_y + 36.0,
                11.5,
                t.text_muted.with_alpha(170),
            );
            return;
        }
        for (r, i) in rows {
            let Some(collection) = self.library.collections.get(i) else {
                continue;
            };
            let active = self
                .global
                .as_ref()
                .and_then(|g| g.title.as_deref())
                .is_some_and(|title| title == collection.name);
            if active || r.contains(self.hover) {
                p.rounded_rect(
                    r,
                    8.0,
                    if active {
                        t.surface_selected
                    } else {
                        t.surface_hover
                    },
                );
            }
            let rtl = i18n::is_rtl();
            crate::icons::glyph(
                p,
                Rect::new(sidebar_row_icon_x(r, rtl), r.center().y - 8.0, 16.0, 16.0),
                crate::icons::Glyph::Star,
                Color::rgb(245, 158, 11),
            );
            let name = text.fit(&collection.name, 13.0, r.width() - 52.0);
            text.draw(
                p,
                &name,
                sidebar_row_label_x(r, text.width(&name, 13.0), rtl),
                r.center().y + 5.0,
                13.0,
                t.text,
            );
            if r.contains(self.hover) {
                text.draw(
                    p,
                    "✕",
                    sidebar_row_trailing_x(r, rtl),
                    r.center().y + 5.0,
                    12.0,
                    t.text_muted,
                );
            }
        }
    }

    pub(crate) fn collections_sidebar_click(&mut self, x: f32, y: f32, h: f32) -> bool {
        let (_, rows) = self.collections_sidebar_rows(h);
        for (r, i) in rows {
            if r.contains(Point::new(x, y)) {
                let Some(collection) = self.library.collections.get(i).cloned() else {
                    return true;
                };
                if sidebar_row_delete_zone(r, x, i18n::is_rtl()) {
                    // ✕ zone: delete the saved search.
                    self.library.remove_collection(&collection.name);
                    self.save_library();
                    self.tab().status =
                        i18n::tf("org.removed_saved", &[("name", &collection.name)]);
                } else {
                    self.open_collection(&collection.name, &collection.query);
                }
                return true;
            }
        }
        false
    }

    // ---- tags sidebar -------------------------------------------------------
    /// (header_y, rows) where a row is (rect, Some(tag) or None for All).
    pub(crate) fn tags_sidebar_rows(&self, h: f32) -> (f32, Vec<(Rect, Option<String>)>) {
        let (collections_header_y, collection_rows) = self.collections_sidebar_rows(h);
        let collections_bottom = collection_rows
            .last()
            .map(|(r, _)| r.bottom())
            .unwrap_or(collections_header_y + 40.0);
        let header_y = collections_bottom + 14.0;
        let card_y = h - STATUS_H - self.terminal.height() - 104.0;
        let mut rows = Vec::new();
        let mut y = header_y + 18.0;
        if self.tag_filter.is_some() && y + 36.0 <= card_y - 8.0 {
            rows.push((
                Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
                None,
            ));
            y += 42.0;
        }
        for (tag, _) in self.library.all_tags() {
            if y + 36.0 > card_y - 8.0 {
                break;
            }
            rows.push((
                Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
                Some(tag),
            ));
            y += 42.0;
        }
        (header_y, rows)
    }

    pub(crate) fn draw_tags_sidebar(&self, p: &mut Painter, text: &TextRenderer, h: f32) {
        let t = &self.theme;
        let (header_y, rows) = self.tags_sidebar_rows(h);
        let counts: HashMap<String, usize> = self.library.all_tags().into_iter().collect();
        let header = text.fit(&i18n::t("sidebar.tags"), 11.0, SIDEBAR_W - 36.0);
        text.draw(
            p,
            &header,
            sidebar_text_x(text, &header, 11.0, self.win_w, 18.0),
            header_y + 12.0,
            11.0,
            t.text_muted,
        );
        if rows.is_empty() {
            let hint = text.fit(&i18n::t("sidebar.tags_hint"), 11.5, SIDEBAR_W - 36.0);
            text.draw(
                p,
                &hint,
                sidebar_text_x(text, &hint, 11.5, self.win_w, 18.0),
                header_y + 36.0,
                11.5,
                t.text_muted.with_alpha(170),
            );
            return;
        }
        for (r, tag) in rows {
            let active = match (&tag, &self.tag_filter) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
            if active || r.contains(self.hover) {
                p.rounded_rect(
                    r,
                    8.0,
                    if active {
                        t.surface_selected
                    } else {
                        t.surface_hover
                    },
                );
            }
            let rtl = i18n::is_rtl();
            match &tag {
                None => {
                    let label = text.fit(
                        &format!("✕  {}", i18n::t("sidebar.all_items")),
                        13.0,
                        r.width() - 24.0,
                    );
                    text.draw(
                        p,
                        &label,
                        sidebar_row_plain_label_x(r, text.width(&label, 13.0), rtl),
                        r.center().y + 5.0,
                        13.0,
                        t.text,
                    );
                }
                Some(tag) => {
                    p.circle(
                        Point::new(sidebar_row_dot_cx(r, rtl), r.center().y),
                        5.0,
                        tag_color(tag),
                    );
                    let label = format!("{}  ({})", tag, counts.get(tag).copied().unwrap_or(0));
                    let label = text.fit(&label, 13.0, r.width() - 44.0);
                    text.draw(
                        p,
                        &label,
                        sidebar_row_label_x(r, text.width(&label, 13.0), rtl),
                        r.center().y + 5.0,
                        13.0,
                        t.text,
                    );
                }
            }
        }
    }

    pub(crate) fn tags_sidebar_click(&mut self, x: f32, y: f32, h: f32) -> bool {
        let (_, rows) = self.tags_sidebar_rows(h);
        for (r, tag) in rows {
            if r.contains(Point::new(x, y)) {
                match tag {
                    None => {
                        self.tag_filter = None;
                        self.tab().status = i18n::t("org.tag_filter_cleared");
                    }
                    Some(tag) => {
                        if self
                            .tag_filter
                            .as_deref()
                            .map(|f| f.eq_ignore_ascii_case(&tag))
                            .unwrap_or(false)
                        {
                            self.tag_filter = None;
                            self.tab().status = i18n::t("org.tag_filter_cleared");
                        } else {
                            self.tab().status = i18n::tf("org.showing_tagged", &[("tag", &tag)]);
                            self.tag_filter = Some(tag);
                        }
                    }
                }
                self.tab().scroll = 0.0;
                self.refilter();
                return true;
            }
        }
        false
    }

    // ---- Tags & Rating dialog ----------------------------------------------
    pub(crate) fn open_tag_dialog(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            self.tab().status = i18n::t("org.select_tag");
            return;
        }
        // Prefill with tags common to the whole selection; color/rating
        // only when uniform.
        let mut common: Vec<String> = self
            .library
            .meta(&paths[0])
            .map(|m| m.tags.clone())
            .unwrap_or_default();
        for path in &paths[1..] {
            let tags = self
                .library
                .meta(path)
                .map(|m| m.tags.clone())
                .unwrap_or_default();
            common.retain(|t| tags.iter().any(|x| x.eq_ignore_ascii_case(t)));
        }
        let color0 = self.library.meta(&paths[0]).and_then(|m| m.color.clone());
        let color = if paths
            .iter()
            .all(|p| self.library.meta(p).and_then(|m| m.color.clone()) == color0)
        {
            color0
        } else {
            None
        };
        let rating0 = self.library.meta(&paths[0]).map(|m| m.rating).unwrap_or(0);
        let rating = if paths
            .iter()
            .all(|p| self.library.meta(p).map(|m| m.rating).unwrap_or(0) == rating0)
        {
            rating0
        } else {
            0
        };
        let mut field = TextField::new(ui::WidgetId(30), &i18n::t("org.tags_placeholder"));
        field.set_text(common.join(", "));
        self.tag_dlg = Some(TagDlg {
            paths,
            field,
            color,
            rating,
        });
        self.focus = Focus::None;
    }

    fn apply_tag_dialog(&mut self) {
        let Some(dlg) = self.tag_dlg.take() else {
            return;
        };
        let tags: Vec<&str> = dlg
            .field
            .text()
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        for path in &dlg.paths {
            self.library.set_tags(path, &tags);
            self.library.set_color(path, dlg.color.as_deref());
            self.library.set_rating(path, dlg.rating);
        }
        self.save_library();
        self.refilter();
        self.tab().status = i18n::tf(
            "org.tags_updated",
            &[
                ("count", &i18n::fmt_int(dlg.paths.len() as i64)),
                (
                    "tags",
                    &if tags.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", tags.join(", "))
                    },
                ),
            ],
        );
    }

    fn tag_dlg_rect(w: f32, h: f32) -> Rect {
        let bw = 520.0f32.min(w - 40.0);
        let bh = 384.0;
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(20.0), bw, bh)
    }
    fn tag_swatch_rect(r: Rect, i: usize) -> Rect {
        // i == LABELS.len() is the "none" swatch.
        Rect::new(
            r.left() + 24.0 + i as f32 * 46.0,
            r.top() + 108.0,
            36.0,
            36.0,
        )
    }
    fn tag_star_rect(r: Rect, i: usize) -> Rect {
        Rect::new(
            r.left() + 24.0 + i as f32 * 44.0,
            r.top() + 188.0,
            38.0,
            38.0,
        )
    }
    fn tag_field_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.top() + 264.0, r.width() - 48.0, 36.0)
    }

    pub(crate) fn draw_tag_dialog(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.tag_dlg else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::tag_dlg_rect(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("org.tags_title"),
            r.left() + 24.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        let sub = if dlg.paths.len() == 1 {
            dlg.paths[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            i18n::tf(
                "org.items_selected",
                &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
            )
        };
        text.draw(
            p,
            &text.fit(&sub, 13.0, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 68.0,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &i18n::t("org.color_label"),
            r.left() + 24.0,
            r.top() + 96.0,
            11.0,
            t.text_muted,
        );
        for (i, (name, color)) in LABELS.iter().enumerate() {
            let sr = Self::tag_swatch_rect(r, i);
            p.circle(sr.center(), 13.0, *color);
            if dlg.color.as_deref() == Some(*name) {
                p.circle_border(sr.center(), 16.5, 2.5, t.accent);
            }
        }
        let none_r = Self::tag_swatch_rect(r, LABELS.len());
        p.circle_border(none_r.center(), 13.0, 1.5, t.border);
        text.draw(
            p,
            "✕",
            none_r.center().x - text.width("✕", 12.0) / 2.0,
            none_r.center().y + 4.0,
            12.0,
            t.text_muted,
        );
        if dlg.color.is_none() {
            p.circle_border(none_r.center(), 16.5, 2.5, t.accent);
        }
        text.draw(
            p,
            &i18n::t("org.rating"),
            r.left() + 24.0,
            r.top() + 176.0,
            11.0,
            t.text_muted,
        );
        for i in 0..5 {
            let sr = Self::tag_star_rect(r, i);
            let filled = (i as u8) < dlg.rating;
            let glyph = if filled { "★" } else { "☆" };
            text.draw(
                p,
                glyph,
                sr.center().x - text.width(glyph, 28.0) / 2.0,
                sr.center().y + 10.0,
                28.0,
                if filled {
                    Color::rgb(245, 158, 11)
                } else {
                    t.text_muted
                },
            );
        }
        if dlg.rating > 0 {
            text.draw(
                p,
                &i18n::t("org.click_clear"),
                r.left() + 252.0,
                r.top() + 214.0,
                12.0,
                t.text_muted,
            );
        }
        text.draw(
            p,
            &i18n::t("org.tags_heading"),
            r.left() + 24.0,
            r.top() + 256.0,
            11.0,
            t.text_muted,
        );
        self.draw_field(p, text, Self::tag_field_rect(r), &dlg.field, true);
        // Buttons: right-aligned pair, 8px gap.
        let apply = Rect::new(r.right() - 24.0 - 140.0, r.bottom() - 60.0, 140.0, 36.0);
        let cancel = Rect::new(r.right() - 24.0 - 258.0, r.bottom() - 60.0, 110.0, 36.0);
        p.rounded_rect(apply, 6.0, t.accent);
        let apply_label = i18n::t("common.apply");
        text.draw(
            p,
            &apply_label,
            apply.center().x - text.width(&apply_label, 13.5) / 2.0,
            apply.center().y + 5.0,
            13.5,
            t.accent_text,
        );
        p.rounded_rect(cancel, 6.0, t.control);
        p.border(cancel, 6.0, 1.0, t.border);
        let cancel_label = i18n::t("common.cancel");
        text.draw(
            p,
            &cancel_label,
            cancel.center().x - text.width(&cancel_label, 13.5) / 2.0,
            cancel.center().y + 5.0,
            13.5,
            t.text,
        );
    }

    pub(crate) fn tag_dialog_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.tag_dlg.is_none() {
            return false;
        }
        let r = Self::tag_dlg_rect(w, h);
        let pt = Point::new(x, y);
        let apply = Rect::new(r.right() - 24.0 - 140.0, r.bottom() - 60.0, 140.0, 36.0);
        let cancel = Rect::new(r.right() - 24.0 - 258.0, r.bottom() - 60.0, 110.0, 36.0);
        if apply.contains(pt) {
            self.apply_tag_dialog();
        } else if cancel.contains(pt) || !r.contains(pt) {
            self.tag_dlg = None;
        } else if let Some(dlg) = &mut self.tag_dlg {
            for (i, (name, _)) in LABELS.iter().enumerate() {
                if Self::tag_swatch_rect(r, i).contains(pt) {
                    dlg.color = Some((*name).to_string());
                }
            }
            if Self::tag_swatch_rect(r, LABELS.len()).contains(pt) {
                dlg.color = None;
            }
            for i in 0..5 {
                if Self::tag_star_rect(r, i).contains(pt) {
                    let want = i as u8 + 1;
                    dlg.rating = if dlg.rating == want { 0 } else { want };
                }
            }
        }
        true
    }

    pub(crate) fn tag_dialog_key(&mut self, key: Key, mods: Modifiers) -> bool {
        if self.tag_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.tag_dlg = None,
            Key::Enter => self.apply_tag_dialog(),
            Key::Char(c) if mods.primary() && ('1'..='5').contains(&c) => {
                if let Some(dlg) = &mut self.tag_dlg {
                    dlg.rating = c as u8 - b'0';
                }
            }
            _ => {
                if let Some(dlg) = &mut self.tag_dlg {
                    Self::edit_field_key(&mut dlg.field, key, mods);
                }
            }
        }
        true
    }

    pub(crate) fn tag_dialog_text(&mut self, s: &str) -> bool {
        if let Some(dlg) = &mut self.tag_dlg {
            dlg.field.insert(s);
            true
        } else {
            false
        }
    }

    // ---- shelf ---------------------------------------------------------------
    pub(crate) fn shelf_rect(&self, w: f32, h: f32) -> Rect {
        Rect::new(
            self.content_left(w),
            h - STATUS_H - self.terminal.height() - SHELF_H,
            (self.content_right(w) - self.content_left(w)).max(0.0),
            SHELF_H,
        )
    }

    pub(crate) fn toggle_shelf(&mut self) {
        self.shelf_open = !self.shelf_open;
        self.tab().status = if self.shelf_open {
            i18n::tf(
                "org.shelf_open",
                &[("count", &i18n::fmt_int(self.shelf.len() as i64))],
            )
        } else {
            i18n::t("org.shelf_closed")
        };
    }

    pub(crate) fn add_selected_to_shelf(&mut self) {
        let paths: Vec<PathBuf> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.clone())
            .collect();
        if paths.is_empty() {
            self.tab().status = i18n::t("org.shelf_select");
            return;
        }
        let added = shelf_add(&mut self.shelf, &paths);
        self.shelf_open = true;
        self.tab().status = i18n::tf(
            "org.shelf_added",
            &[
                ("added", &i18n::fmt_int(added as i64)),
                ("total", &i18n::fmt_int(self.shelf.len() as i64)),
            ],
        );
    }

    fn shelf_chip_rects(&self, w: f32, h: f32) -> Vec<(Rect, usize)> {
        let r = self.shelf_rect(w, h);
        let mut out = Vec::new();
        let (mut x, mut y) = (r.left() + 16.0, r.top() + 52.0);
        for (i, path) in self.shelf.iter().enumerate() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let cw = (name.chars().count() as f32 * 8.8 + 48.0).clamp(96.0, 248.0);
            if x + cw > r.right() - 12.0 {
                x = r.left() + 16.0;
                y += 40.0;
            }
            if y + 34.0 > r.bottom() - 6.0 {
                break;
            }
            out.push((Rect::new(x, y, cw, 34.0), i));
            x += cw + 10.0;
        }
        out
    }

    fn shelf_button_rects(&self, w: f32, h: f32) -> Vec<(&'static str, Rect)> {
        let r = self.shelf_rect(w, h);
        let mut x = r.right() - 16.0;
        let mut out = Vec::new();
        for (id, label_w) in [
            ("close", 34.0),
            ("clear", 66.0),
            ("move", 104.0),
            ("copy", 104.0),
        ] {
            x -= label_w;
            out.push((id, Rect::new(x, r.top() + 10.0, label_w, 30.0)));
            x -= 8.0;
        }
        out
    }

    pub(crate) fn draw_shelf(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        if !self.shelf_open {
            return;
        }
        let t = &self.theme;
        let r = self.shelf_rect(w, h);
        p.shadow(
            r,
            0.0,
            Point::new(0.0, -4.0),
            18.0,
            Color::from_argb_u32(0x3300_0000),
        );
        p.fill_rect(r, t.dialog_surface());
        p.fill_rect(Rect::new(r.left(), r.top(), r.width(), 1.0), t.border);
        let title = i18n::tf(
            "org.shelf_title",
            &[
                ("count", &i18n::fmt_int(self.shelf.len() as i64)),
                (
                    "selected",
                    &if self.shelf_sel.is_empty() {
                        String::new()
                    } else {
                        i18n::tf(
                            "org.shelf_selected",
                            &[("count", &i18n::fmt_int(self.shelf_sel.len() as i64))],
                        )
                    },
                ),
            ],
        );
        text.draw(
            p,
            &text.fit(&title, 14.5, (r.width() - 360.0).max(60.0)),
            r.left() + 16.0,
            r.top() + 30.0,
            14.5,
            t.text,
        );
        for (id, br) in self.shelf_button_rects(w, h) {
            let label = match id {
                "copy" => i18n::t("org.copy_here"),
                "move" => i18n::t("org.move_here"),
                "clear" => i18n::t("org.clear"),
                _ => "✕".to_string(),
            };
            let accent = id == "copy";
            p.rounded_rect(br, 6.0, if accent { t.accent } else { t.control });
            if !accent {
                p.border(br, 6.0, 1.0, t.border);
            }
            text.draw(
                p,
                &label,
                br.center().x - text.width(&label, 12.5) / 2.0,
                br.center().y + 4.5,
                12.5,
                if accent { t.accent_text } else { t.text },
            );
        }
        if self.shelf.is_empty() {
            text.draw(
                p,
                &text.fit(&i18n::t("org.shelf_empty"), 13.0, r.width() - 32.0),
                r.left() + 16.0,
                r.top() + 78.0,
                13.0,
                t.text_muted,
            );
            return;
        }
        let chips = self.shelf_chip_rects(w, h);
        let shown = chips.len();
        for (cr, i) in chips {
            let path = &self.shelf[i];
            let selected = self.shelf_sel.contains(path);
            let missing = !path.exists();
            p.rounded_rect(
                cr,
                6.0,
                if selected {
                    t.surface_selected
                } else {
                    t.background
                },
            );
            p.border(cr, 6.0, 1.0, if selected { t.accent } else { t.border });
            p.rounded_rect(
                Rect::new(cr.left() + 8.0, cr.top() + 8.0, 18.0, 18.0),
                5.0,
                if path.is_dir() {
                    Color::rgb(245, 197, 66)
                } else {
                    t.accent.with_alpha(46)
                },
            );
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            text.draw(
                p,
                &text.fit(&name, 12.5, cr.width() - 42.0),
                cr.left() + 34.0,
                cr.center().y + 4.5,
                12.5,
                if missing {
                    t.text_muted.with_alpha(140)
                } else {
                    t.text
                },
            );
        }
        if shown < self.shelf.len() {
            text.draw(
                p,
                &i18n::tf(
                    "org.shelf_more",
                    &[("count", &i18n::fmt_int((self.shelf.len() - shown) as i64))],
                ),
                r.left() + 16.0,
                r.bottom() - 12.0,
                12.0,
                t.text_muted,
            );
        }
    }

    fn shelf_targets(&self) -> Vec<PathBuf> {
        if self.shelf_sel.is_empty() {
            self.shelf.clone()
        } else {
            self.shelf
                .iter()
                .filter(|p| self.shelf_sel.contains(*p))
                .cloned()
                .collect()
        }
    }

    fn shelf_transfer(&mut self, paths: &[PathBuf], cut: bool) {
        let dest_dir = self.tab_ref().current.clone();
        let cancel = AtomicBool::new(false);
        let (mut done, mut errors) = (0usize, Vec::new());
        for src in paths {
            let Some(name) = src.file_name() else {
                continue;
            };
            let mut dest = dest_dir.join(name);
            if dest == *src {
                if cut {
                    continue;
                }
                dest = ops::unique_destination(&dest);
            }
            let result = if cut {
                ops::move_path(src, &dest, ConflictPolicy::Rename, &cancel, &mut |_| {})
            } else {
                ops::copy_path(src, &dest, ConflictPolicy::Rename, &cancel, &mut |_| {})
            };
            match result {
                Ok(Some(_)) => done += 1,
                Ok(None) => {}
                Err(e) => errors.push(format!("{e:?}")),
            }
        }
        if cut {
            // Moved items leave the shelf; their metadata follows.
            let dest_dir2 = dest_dir.clone();
            for src in paths {
                if let Some(name) = src.file_name() {
                    let dest = dest_dir2.join(name);
                    if dest != *src && dest.exists() {
                        self.library.rename_path(src, &dest);
                    }
                }
            }
            self.save_library();
            self.shelf.retain(|p| !paths.contains(p));
            self.shelf_sel.retain(|p| !paths.contains(p));
        }
        self.reload();
        self.tab().status = if errors.is_empty() {
            i18n::tf(
                if cut {
                    "org.shelf_moved"
                } else {
                    "org.shelf_copied"
                },
                &[("count", &i18n::fmt_int(done as i64))],
            )
        } else {
            i18n::tf(
                "org.shelf_errors",
                &[
                    ("done", &i18n::fmt_int(done as i64)),
                    ("errors", &errors.join("; ")),
                ],
            )
        };
    }

    /// Click inside the shelf panel. Returns true when consumed.
    pub(crate) fn shelf_click(
        &mut self,
        x: f32,
        y: f32,
        button: MouseButton,
        w: f32,
        h: f32,
    ) -> bool {
        if !self.shelf_open || !self.shelf_rect(w, h).contains(Point::new(x, y)) {
            return false;
        }
        if button == MouseButton::Left {
            for (id, br) in self.shelf_button_rects(w, h) {
                if br.contains(Point::new(x, y)) {
                    match id {
                        "copy" => {
                            let paths = self.shelf_targets();
                            self.shelf_transfer(&paths, false);
                        }
                        "move" => {
                            let paths = self.shelf_targets();
                            self.shelf_transfer(&paths, true);
                        }
                        "clear" => {
                            self.shelf.clear();
                            self.shelf_sel.clear();
                            self.tab().status = i18n::t("org.shelf_cleared");
                        }
                        _ => self.shelf_open = false,
                    }
                    return true;
                }
            }
        }
        for (cr, i) in self.shelf_chip_rects(w, h) {
            if cr.contains(Point::new(x, y)) {
                let path = self.shelf[i].clone();
                match button {
                    MouseButton::Right => {
                        self.shelf.remove(i);
                        self.shelf_sel.remove(&path);
                        self.tab().status = i18n::t("org.shelf_removed");
                    }
                    MouseButton::Left => {
                        if !self.shelf_sel.remove(&path) {
                            self.shelf_sel.insert(path.clone());
                        }
                        // Drag candidate: drag out of the shelf to copy.
                        let paths = if self.shelf_sel.is_empty() {
                            vec![path]
                        } else {
                            self.shelf_targets()
                        };
                        self.drag = Some(DragState::new(paths, Point::new(x, y), true));
                    }
                    _ => {}
                }
                return true;
            }
        }
        true
    }

    // ---- internal drag -------------------------------------------------------
    pub(crate) fn drag_move(&mut self, x: f32, y: f32, w: f32, h: f32, modifiers: Modifiers) {
        // Resolve the drop destination first (needs &self), then
        // update the drag state.
        let dest = if self.drag.as_ref().map(|d| d.active).unwrap_or(false)
            || self
                .drag
                .as_ref()
                .map(|d| {
                    let dx = x - d.start.x;
                    let dy = y - d.start.y;
                    dx * dx + dy * dy > 64.0
                })
                .unwrap_or(false)
        {
            self.drop_dest_at(x, y, w, h)
        } else {
            None
        };
        let (active, from_shelf) = {
            let Some(drag) = &mut self.drag else { return };
            let dx = x - drag.start.x;
            let dy = y - drag.start.y;
            if dx * dx + dy * dy > 64.0 {
                drag.active = true;
            }
            drag.modifiers = crabby_core::DragModifiers {
                ctrl: modifiers.ctrl,
                shift: modifiers.shift,
                alt: modifiers.alt,
                meta: modifiers.meta,
            };
            if drag.active {
                drag.hover_dest = dest;
            }
            (drag.active, drag.from_shelf)
        };
        // Dragging to the bottom edge reveals the shelf as a drop target.
        if active && !from_shelf && !self.shelf_open && y > h - STATUS_H - 56.0 {
            self.shelf_open = true;
        }
        // Edge auto-scroll: hovering near the listing's top/bottom
        // edge scrolls a huge folder under the drag (core velocity
        // curve; one move event applies a frame's worth).
        if active && x >= self.content_left(w) && x < self.content_right(w) {
            let velocity = crabby_core::drag_autoscroll_velocity(
                y,
                content_top(),
                h - STATUS_H - self.terminal.height(),
                48.0,
                900.0,
            );
            if velocity != 0.0 {
                let tab = self.tab();
                tab.scroll = (tab.scroll + velocity / 60.0).max(0.0);
            }
        }
        // Spring-loaded folders: dwell on a folder entry (not the
        // current folder) to open it mid-drag.
        let spring_target = match (
            &self.drag.as_ref().and_then(|d| d.hover_dest.clone()),
            self.drag.as_ref(),
        ) {
            (Some(dest), Some(d)) if d.active && *dest != self.tab_ref().current => {
                Some(dest.clone())
            }
            _ => None,
        };
        let open = match &mut self.drag {
            Some(drag) => {
                let now_ms = drag.started.elapsed().as_millis() as u64;
                drag.spring.hover(spring_target.as_deref(), now_ms)
            }
            None => None,
        };
        if let Some(folder) = open {
            if folder.is_dir() {
                self.navigate(folder);
            }
        }
        // Pointer left the window mid-drag: hand off to an external
        // drag so other apps can receive the files. The main loop
        // performs the platform call (it owns the window).
        let external = match &mut self.drag {
            Some(drag)
                if drag.active
                    && !drag.external_started
                    && (x < 0.0 || y < 0.0 || x >= w || y >= h) =>
            {
                drag.external_started = true;
                Some(drag.paths.clone())
            }
            _ => None,
        };
        if external.is_some() {
            self.pending_external_drag = external;
        }
    }

    /// Pointer left the surface (Wayland may report this instead of
    /// out-of-bounds motion during a drag).
    pub(crate) fn drag_pointer_leave(&mut self) {
        let external = match &mut self.drag {
            Some(drag) if drag.active && !drag.external_started => {
                drag.external_started = true;
                Some(drag.paths.clone())
            }
            _ => None,
        };
        if external.is_some() {
            self.pending_external_drag = external;
        }
    }

    pub(crate) fn drag_up(&mut self, x: f32, y: f32, w: f32, h: f32, modifiers: Modifiers) {
        let Some(mut drag) = self.drag.take() else {
            return;
        };
        if !drag.active {
            return;
        }
        drag.modifiers = crabby_core::DragModifiers {
            ctrl: modifiers.ctrl,
            shift: modifiers.shift,
            alt: modifiers.alt,
            meta: modifiers.meta,
        };
        let pt = Point::new(x, y);
        if self.shelf_open && self.shelf_rect(w, h).contains(pt) && !drag.from_shelf {
            let added = shelf_add(&mut self.shelf, &drag.paths);
            self.tab().status = i18n::tf(
                "org.shelf_added",
                &[
                    ("added", &i18n::fmt_int(added as i64)),
                    ("total", &i18n::fmt_int(self.shelf.len() as i64)),
                ],
            );
            return;
        }
        // Drop onto a folder entry / sidebar place / pinned folder
        // / tab / listing background (current folder). Shelf drags
        // copy by default (the shelf keeps its items); Ctrl/Alt
        // still apply, Shift moves out of the shelf.
        let dest = self.drop_dest_at(x, y, w, h).or(drag.hover_dest.clone());
        let Some(dest) = dest else {
            self.tab().status = i18n::t("main.drag_cancelled");
            return;
        };
        let mut mods = drag.modifiers;
        if drag.from_shelf && !mods.shift && !mods.alt {
            mods.ctrl = true;
        }
        let plan = crabby_core::plan_drop(&drag.paths, &dest, mods);
        let moved_from_shelf = drag.from_shelf && plan.effect == crabby_core::DropEffect::Move;
        let paths = drag.paths.clone();
        let status = self.execute_drop_plan(plan);
        if moved_from_shelf {
            self.shelf.retain(|p| !paths.contains(p));
            self.shelf_sel.retain(|p| !paths.contains(p));
        }
        self.tab().status = status;
    }

    /// Folder to highlight as the current drop destination
    /// (internal drag hover or external DragOver), if any and if
    /// it is not simply the current folder background.
    pub(crate) fn drop_highlight_dest(&self) -> Option<PathBuf> {
        let dest = self
            .drag
            .as_ref()
            .filter(|d| d.active)
            .and_then(|d| d.hover_dest.clone())
            .or_else(|| self.external_drop_dest.clone())?;
        (dest != self.tab_ref().current).then_some(dest)
    }

    /// Destination folder under a point during a drag/drop, or
    /// `None` where a drop is not offered (chrome, preview pane,
    /// archive/network virtual folders). Priority: sidebar place /
    /// pinned folder, tab (its folder), folder entry in the
    /// listing, then the listing background (current folder).
    /// Shelf is handled by the caller (it is not a folder).
    pub(crate) fn drop_dest_at(&self, x: f32, y: f32, w: f32, h: f32) -> Option<PathBuf> {
        if self.archive.session.is_some() || self.network.session.is_some() {
            return None;
        }
        let pt = Point::new(x, y);
        // Sidebar places.
        if x >= sidebar_x(w) && x < sidebar_x(w) + SIDEBAR_W {
            let side_top = TABS_H + TOOLBAR_H;
            let idx = ((y - side_top - 48.0) / 42.0).floor();
            if idx >= 0.0 {
                if let Some(place) = self.places.get(idx as usize) {
                    let row = Rect::new(
                        sidebar_x(w) + 10.0,
                        side_top + 48.0 + idx * 42.0,
                        SIDEBAR_W - 20.0,
                        36.0,
                    );
                    if row.contains(pt) {
                        return Some(place.path.clone());
                    }
                }
            }
            let (_, pinned) = self.pinned_sidebar_rows(h);
            for (rect, i) in pinned {
                if rect.contains(pt) {
                    if let Some(path) = self.library.favorites.items.get(i) {
                        return Some(path.clone());
                    }
                }
            }
            return None;
        }
        // Tabs: drop onto a tab drops into that tab's folder.
        if y < TABS_H {
            for (id, rect, _close) in tab_rects(self, w) {
                if rect.contains(pt) {
                    if let Some(state) = self.states.get(&id) {
                        return Some(state.current.clone());
                    }
                }
            }
            return None;
        }
        // Listing: a folder entry, else the current folder.
        if x >= self.content_left(w)
            && x < self.content_right(w)
            && y >= content_top()
            && y < h - STATUS_H - self.terminal.height()
        {
            if let Some(vi) = self.entry_at(x, y, w, h) {
                if let Some(entry) = self.visible_entry(vi) {
                    if entry.is_dir {
                        return Some(entry.path.clone());
                    }
                }
            }
            return Some(self.tab_ref().current.clone());
        }
        None
    }

    /// Execute a validated drop plan: copy/move through the
    /// operation queue (progress, conflicts, undo), links created
    /// directly with unique names. Returns a status line.
    pub(crate) fn execute_drop_plan(&mut self, plan: crabby_core::DropPlan) -> String {
        use crabby_core::DropEffect;
        if !plan.is_legal() {
            return plan
                .rejected
                .first()
                .map(|(_, reason)| reason.describe().to_string())
                .unwrap_or_else(|| i18n::t("main.drag_cancelled"));
        }
        let describe = plan.describe();
        match plan.effect {
            DropEffect::Copy => {
                self.submit_op(crabby_core::OpJob::new(
                    crabby_core::JobKind::Copy,
                    plan.sources,
                    plan.dest_dir,
                ));
            }
            DropEffect::Move => {
                self.submit_op(crabby_core::OpJob::new(
                    crabby_core::JobKind::Move,
                    plan.sources,
                    plan.dest_dir,
                ));
            }
            DropEffect::Link => {
                let mut done = 0usize;
                let mut errors: Vec<String> = Vec::new();
                for src in &plan.sources {
                    let Some(name) = src.file_name() else {
                        continue;
                    };
                    let dest = ops::unique_destination(&plan.dest_dir.join(name));
                    let kind = if src.is_dir() {
                        crabby_core::LinkKind::SymlinkDir
                    } else {
                        crabby_core::LinkKind::SymlinkFile
                    };
                    let options = crabby_core::CreateLinkOptions {
                        kind,
                        ..Default::default()
                    };
                    match crabby_core::create_link(src, &dest, &options) {
                        Ok(_) => done += 1,
                        Err(e) => errors.push(e.to_string()),
                    }
                }
                self.reload();
                if !errors.is_empty() {
                    return errors.join("; ");
                }
                let _ = done;
            }
            DropEffect::None => {}
        }
        describe
    }

    /// External files dropped on the window: destination from the
    /// drop point (folder entry / sidebar / tab / current folder),
    /// executed under the negotiated action the platform reports
    /// (XDND suggested action, Wayland offer action, NSDrag
    /// operation, OLE/shell copy). A performed Move under
    /// XDND/Wayland executes as a copy because the source deletes
    /// the originals itself; under OLE/macOS we move. Ask/Private
    /// and unnegotiated drops copy — never an unoffered action.
    pub(crate) fn drop_external_files(
        &mut self,
        paths: Vec<PathBuf>,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        action: Option<platform::dnd::DropAction>,
        source_deletes: bool,
    ) -> bool {
        self.external_drop_dest = None;
        self.external_drop_action = None;
        if self.shelf_open && self.shelf_rect(w, h).contains(Point::new(x, y)) {
            organize::shelf_add(&mut self.shelf, &paths);
            // Shelfing is not a move: if the source would delete
            // the originals on a performed Move, report failure
            // so it keeps them (the shelf holds their paths).
            return !(source_deletes && action == Some(platform::dnd::DropAction::Move));
        }
        let Some(dest) = self.drop_dest_at(x, y, w, h) else {
            self.tab().status = i18n::t("main.drag_cancelled");
            return false;
        };
        let performed = match action {
            Some(platform::dnd::DropAction::Move) => crabby_core::DropEffect::Move,
            Some(platform::dnd::DropAction::Link) => crabby_core::DropEffect::Link,
            _ => crabby_core::DropEffect::Copy,
        };
        let external = crabby_core::drag_drop::plan_external_drop_negotiated(
            &paths,
            &dest,
            performed,
            source_deletes,
        );
        let describe = external.describe();
        let legal = external.is_legal();
        let status = self.execute_drop_plan(external.plan);
        self.tab().status = if legal { describe } else { status };
        legal
    }

    pub(crate) fn draw_drag_ghost(&self, p: &mut Painter, text: &TextRenderer) {
        let Some(drag) = &self.drag else { return };
        if !drag.active {
            return;
        }
        let t = &self.theme;
        let label = if drag.paths.len() == 1 {
            drag.paths[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            i18n::tf(
                "common.items",
                &[("count", &i18n::fmt_int(drag.paths.len() as i64))],
            )
        };
        // Effect + destination from the live drop plan, Explorer-style:
        // "Move report.pdf to Documents", "+ Copy ..." badge glyph.
        let label = match drag.plan() {
            Some(plan) if plan.is_legal() => {
                let badge = plan.effect.badge();
                if badge.is_empty() {
                    plan.describe()
                } else {
                    format!("{badge} {}", plan.describe())
                }
            }
            Some(plan) => plan
                .rejected
                .first()
                .map(|(_, reason)| format!("⊘ {}", reason.describe()))
                .unwrap_or(label),
            None => label,
        };
        let label = text.fit(&label, 12.5, 280.0);
        let bw = text.width(&label, 12.5) + 36.0;
        let r = Rect::new(self.hover.x + 14.0, self.hover.y + 14.0, bw, 32.0);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 4.0),
            16.0,
            Color::from_argb_u32(0x3300_0000),
        );
        p.rounded_rect(r, 8.0, t.surface.with_alpha(235));
        p.border(r, 8.0, 1.0, t.border);
        p.rounded_rect(
            Rect::new(r.left() + 8.0, r.top() + 8.0, 16.0, 16.0),
            4.0,
            t.accent.with_alpha(60),
        );
        text.draw(p, &label, r.left() + 30.0, r.center().y + 4.5, 12.5, t.text);
    }

    // ---- paste clipboard as file ----------------------------------------------
    pub(crate) fn paste_as_file(&mut self, window: &mut dyn Window) {
        if self.network.session.is_some() {
            self.tab().status = i18n::t("org.paste_local");
            return;
        }
        self.paste_as_file_pending = true;
        window.request_clipboard_image();
        self.tab().status = i18n::t("org.reading_clipboard");
    }

    pub(crate) fn paste_image(&mut self, mime: &str, bytes: &[u8], window: &mut dyn Window) {
        if !self.paste_as_file_pending {
            return;
        }
        self.paste_as_file_pending = false;
        if bytes.is_empty() {
            // No image on the clipboard; fall back to text-as-file.
            self.paste_text_as_file_pending = true;
            window.request_clipboard_text();
            return;
        }
        let dest = ops::unique_destination(
            &self
                .tab_ref()
                .current
                .join(clipboard_image_name(mime, bytes)),
        );
        match std::fs::write(&dest, bytes) {
            Ok(()) => {
                self.reload();
                self.tab().selected = HashSet::from([dest.clone()]);
                self.tab().status = i18n::tf(
                    "org.pasted_image",
                    &[(
                        "name",
                        &dest
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    )],
                );
            }
            Err(e) => {
                self.tab().status = i18n::tf("org.paste_failed", &[("error", &e.to_string())])
            }
        }
    }

    /// Returns true when the text was written as a file (i.e. it was not
    /// a file list, which pastes normally).
    pub(crate) fn paste_text_as_file(&mut self, text: &str) -> bool {
        let looks_like_files = crabby_core::parse_clipboard_text(text)
            .map(|clip| !clip.paths.is_empty())
            .unwrap_or(false);
        if looks_like_files || text.trim().is_empty() {
            if text.trim().is_empty() {
                self.tab().status = i18n::t("org.clipboard_empty");
                return true;
            }
            return false;
        }
        let dest = ops::unique_destination(&self.tab_ref().current.join("Clipboard.txt"));
        match std::fs::write(&dest, text) {
            Ok(()) => {
                self.reload();
                self.tab().selected = HashSet::from([dest]);
                self.tab().status = i18n::tf("org.pasted_text", &[("name", "Clipboard.txt")]);
            }
            Err(e) => {
                self.tab().status = i18n::tf("org.paste_failed", &[("error", &e.to_string())])
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_rows_mirror_in_rtl_seeded() {
        // Seeded LCG: deterministic row geometry sweep. Every
        // leading/trailing element of the Saved Searches and
        // Tags rows must be the exact mirror image in RTL, and
        // the delete (✕) click zone must follow the glyph.
        let mut seed = 0x775_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        for _ in 0..512 {
            let row_w = 120.0 + (next() % 200) as f32;
            let row_x = (next() % 900) as f32;
            let row = Rect::new(row_x, 100.0, row_w, 36.0);
            let label_w = ((next() % 1000) as f32 / 1000.0) * (row_w - 52.0);
            let mirror = |x: f32, width: f32| row.left() + row.right() - x - width;
            // 16px leading icon (star), label after it.
            assert_eq!(sidebar_row_icon_x(row, false), row.left() + 10.0);
            assert_eq!(
                sidebar_row_icon_x(row, true),
                mirror(sidebar_row_icon_x(row, false), 16.0)
            );
            assert_eq!(sidebar_row_label_x(row, label_w, false), row.left() + 30.0);
            assert_eq!(
                sidebar_row_label_x(row, label_w, true),
                mirror(sidebar_row_label_x(row, label_w, false), label_w)
            );
            // Label clears the icon in both directions.
            assert!(sidebar_row_label_x(row, label_w, true) + label_w <= row.right() - 30.0);
            // Trailing ✕ (~12px glyph) and its 30px click zone.
            assert_eq!(sidebar_row_trailing_x(row, false), row.right() - 22.0);
            assert_eq!(
                sidebar_row_trailing_x(row, true),
                mirror(sidebar_row_trailing_x(row, false), 12.0)
            );
            for dx in [0.0, 5.0, 15.0, 29.0, 30.0, 31.0, 60.0] {
                assert_eq!(
                    sidebar_row_delete_zone(row, row.left() + dx, true),
                    sidebar_row_delete_zone(row, row.right() - dx, false),
                    "delete zone not mirrored at dx={dx}"
                );
            }
            assert!(sidebar_row_delete_zone(row, row.left() + 5.0, true));
            assert!(!sidebar_row_delete_zone(row, row.right() - 5.0, true));
            // Tag dot center and plain (All items) label.
            assert_eq!(sidebar_row_dot_cx(row, false), row.left() + 16.0);
            assert_eq!(
                sidebar_row_dot_cx(row, true),
                row.left() + row.right() - sidebar_row_dot_cx(row, false)
            );
            assert_eq!(
                sidebar_row_plain_label_x(row, label_w, false),
                row.left() + 12.0
            );
            assert_eq!(
                sidebar_row_plain_label_x(row, label_w, true),
                mirror(sidebar_row_plain_label_x(row, label_w, false), label_w)
            );
        }
    }

    #[test]
    fn porcelain_parse_badges_and_renames() {
        let data = b" M src/main.rs\0A  new.txt\0?? loose.log\0R  renamed.txt\0old.txt\0UU conflict.txt\0 D gone.txt\0!! ignored.bin\0";
        let parsed = parse_porcelain_z(data);
        assert_eq!(
            parsed,
            vec![
                (PathBuf::from("src/main.rs"), GitBadge::Modified),
                (PathBuf::from("new.txt"), GitBadge::Added),
                (PathBuf::from("loose.log"), GitBadge::Untracked),
                (PathBuf::from("renamed.txt"), GitBadge::Renamed),
                (PathBuf::from("conflict.txt"), GitBadge::Conflict),
                (PathBuf::from("gone.txt"), GitBadge::Deleted),
            ]
        );
        assert!(parse_porcelain_z(b"").is_empty());
        assert!(parse_porcelain_z(b"garbage").is_empty());
    }

    #[test]
    fn git_badges_in_real_repo() {
        let dir = std::env::temp_dir().join(format!("crabby-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
        };
        if git(&["init", "-q"])
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return; // git absent: compute_git_badges must just be empty
        }
        std::fs::write(dir.join("sub/tracked.txt"), "a").unwrap();
        git(&["add", "."]).unwrap();
        git(&["commit", "-qm", "init"]).unwrap();
        std::fs::write(dir.join("sub/tracked.txt"), "b").unwrap();
        std::fs::write(dir.join("loose.txt"), "x").unwrap();
        // Canonicalize: /tmp may be a symlink; git reports the real path.
        // Windows canonicalize adds a \\?\ verbatim prefix git never
        // emits, so strip it before comparing badge keys.
        let root = std::fs::canonicalize(&dir).unwrap();
        let root = PathBuf::from(
            root.to_string_lossy()
                .strip_prefix(r"\\?\")
                .map(str::to_string)
                .unwrap_or_else(|| root.to_string_lossy().into_owned()),
        );
        let badges = compute_git_badges(&dir);
        assert_eq!(
            badges.get(&root.join("sub/tracked.txt")),
            Some(&GitBadge::Modified)
        );
        assert_eq!(badges.get(&root.join("sub")), Some(&GitBadge::Modified));
        assert_eq!(
            badges.get(&root.join("loose.txt")),
            Some(&GitBadge::Untracked)
        );
        assert_eq!(badges.get(&root), Some(&GitBadge::Modified));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shelf_dedupes_and_tag_colors_are_stable() {
        let mut shelf = vec![PathBuf::from("/a")];
        assert_eq!(
            shelf_add(&mut shelf, &[PathBuf::from("/a"), PathBuf::from("/b")]),
            1
        );
        assert_eq!(shelf.len(), 2);
        assert_eq!(tag_color("Work"), tag_color("work"));
        assert_eq!(label_color("RED"), Some(Color::rgb(239, 68, 68)));
        assert_eq!(label_color("plaid"), None);
    }

    #[test]
    fn clipboard_image_names_by_magic() {
        assert_eq!(
            clipboard_image_name("", &[0x89, b'P', b'N', b'G', 0]),
            "Clipboard Image.png"
        );
        assert_eq!(
            clipboard_image_name("image/jpeg", b"x"),
            "Clipboard Image.jpg"
        );
        assert_eq!(clipboard_image_name("", b"BM...."), "Clipboard Image.bmp");
        assert_eq!(clipboard_image_name("", b"GIF89a"), "Clipboard Image.gif");
    }
}
