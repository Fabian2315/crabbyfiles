//! Recent files model: most-recent-first, deduped by path,
//! remembers the last-read page, persisted as JSON in the
//! app config directory (path chosen by the GUI layer).

use std::path::{Path, PathBuf};

use crate::json::Json;

pub const MAX_RECENT: usize = 12;
/// Bounds for persisted numeric fields: past these a value is
/// forged, and f64 JSON would not round-trip it exactly.
pub const MAX_RECENT_PAGE: usize = 1_000_000;
pub const MAX_RECENT_UNIX: u64 = 253_402_300_799; // 9999-12-31

#[derive(Clone, Debug, PartialEq)]
pub struct RecentEntry {
    pub path: PathBuf,
    pub title: String,
    /// Zero-based page to reopen at.
    pub last_page: usize,
    pub opened_unix: u64,
    /// Reading state restored on reopen (Leap-2): zoom,
    /// view rotation (0/90/180/270) and sidebar tab name.
    /// `None`/0 = defaults; older JSON without these fields
    /// loads unchanged.
    pub zoom: Option<crate::view::ZoomMode>,
    pub rotation: u16,
    pub tab: Option<String>,
}

impl RecentEntry {
    pub fn display_name(&self) -> String {
        if !self.title.trim().is_empty() {
            return self.title.clone();
        }
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RecentFiles {
    pub entries: Vec<RecentEntry>,
}

/// A stored rotation is a right angle or it is reset:
/// 450 means 90, but 45 is not a view rotation.
fn normalize_rotation(rotation: u64) -> u16 {
    let r = (rotation % 360) as u16;
    if r % 90 == 0 {
        r
    } else {
        0
    }
}

/// A path the JSON round-trip preserves exactly: load
/// drops empty/whitespace-only and overlong paths, and a
/// non-UTF8 path would be written lossily (display) and
/// reload as a different file.
/// The zoom that reloads: custom scales clamp to the
/// renderable range, invalid ones read as actual size.
fn canonical_zoom(zoom: crate::view::ZoomMode) -> crate::view::ZoomMode {
    match zoom {
        crate::view::ZoomMode::Custom(s) if s.is_finite() && s > 0.0 => {
            crate::view::ZoomMode::Custom(s.clamp(crate::view::MIN_SCALE, crate::view::MAX_SCALE))
        }
        crate::view::ZoomMode::Custom(_) => crate::view::ZoomMode::ActualSize,
        other => other,
    }
}

fn path_loadable(path: &Path) -> bool {
    match path.to_str() {
        Some(s) => !s.trim().is_empty() && s.chars().count() <= 4096,
        None => false,
    }
}

impl RecentFiles {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an open (or re-open): moves the path to the front,
    /// updates title/page, caps the list.
    pub fn record(&mut self, path: PathBuf, title: String, last_page: usize, opened_unix: u64) {
        // A path load would drop (empty/overlong) is not
        // recorded: storing it would lose the entry silently
        // on the next restart.
        if !path_loadable(&path) {
            return;
        }
        let last_page = last_page.min(MAX_RECENT_PAGE);
        let opened_unix = opened_unix.min(MAX_RECENT_UNIX);
        let title: String = title.chars().take(512).collect();
        // Reopening must not wipe the remembered reading state.
        let previous = self.entries.iter().find(|e| e.path == path).cloned();
        self.entries.retain(|e| e.path != path);
        self.entries.insert(
            0,
            RecentEntry {
                path,
                title,
                last_page,
                opened_unix,
                // Canonicalise like set_reading_state: a
                // forged previous entry must not poison the
                // reopened one into a state save() refuses.
                zoom: previous.as_ref().and_then(|e| e.zoom).map(canonical_zoom),
                rotation: previous
                    .as_ref()
                    .map(|e| normalize_rotation(e.rotation as u64))
                    .unwrap_or(0),
                tab: previous
                    .and_then(|e| e.tab)
                    .map(|t| t.chars().take(64).collect()),
            },
        );
        self.entries.truncate(MAX_RECENT);
    }

    /// Update just the remembered page (called on page change /
    /// close, without reordering the list).
    pub fn set_last_page(&mut self, path: &Path, page: usize) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.path == path) {
            e.last_page = page.min(MAX_RECENT_PAGE);
        }
    }

    /// Update remembered reading state without reordering.
    pub fn set_reading_state(
        &mut self,
        path: &Path,
        zoom: crate::view::ZoomMode,
        rotation: u16,
        tab: Option<String>,
    ) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.path == path) {
            // Canonicalise like ZoomMode::encode/decode, so
            // the stored zoom is the one that reloads (a
            // NaN custom zoom used to reload as actual size,
            // 100x as the 8x cap, silently).
            e.zoom = Some(canonical_zoom(zoom));
            e.rotation = normalize_rotation(rotation as u64);
            e.tab = tab.map(|t| t.chars().take(64).collect());
        }
    }

    pub fn remove(&mut self, path: &Path) {
        self.entries.retain(|e| e.path != path);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Drop entries whose file no longer exists.
    pub fn prune_missing(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.path.exists());
        before - self.entries.len()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("app", Json::Str("crabby-pdf".into())),
            ("version", Json::Num(1.0)),
            (
                "recent",
                Json::Arr(
                    self.entries
                        .iter()
                        .map(|e| {
                            Json::obj(vec![
                                ("path", Json::Str(e.path.display().to_string())),
                                ("title", Json::Str(e.title.clone())),
                                ("last_page", Json::Num(e.last_page as f64)),
                                ("opened_unix", Json::Num(e.opened_unix as f64)),
                                (
                                    "zoom",
                                    e.zoom.map(|z| Json::Str(z.encode())).unwrap_or(Json::Null),
                                ),
                                ("rotation", Json::Num(e.rotation as f64)),
                                ("tab", e.tab.clone().map(Json::Str).unwrap_or(Json::Null)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(v: &Json) -> RecentFiles {
        // Another app's file, or a newer format version, is
        // not ours to half-read (missing fields are legacy).
        if let Some(app) = v.get("app") {
            if app.as_str() != Some("crabby-pdf") {
                return RecentFiles::new();
            }
        }
        if let Some(version) = v.get("version") {
            if version.as_f64() != Some(1.0) {
                return RecentFiles::new();
            }
        }
        let mut out = RecentFiles::new();
        if let Some(arr) = v.get("recent").and_then(|a| a.as_arr()) {
            for item in arr {
                // Cap during the loop, not after: a planted
                // recent file must not materialise every entry
                // (with cloned strings) before truncation.
                if out.entries.len() >= MAX_RECENT {
                    break;
                }
                if let Some(path) = item.get("path").and_then(|p| p.as_str()) {
                    // An overlong path is dropped whole, never
                    // truncated into a different file; duplicate
                    // paths keep the first (most recent) entry,
                    // matching `record`'s dedupe.
                    if path.trim().is_empty()
                        || path.chars().count() > 4096
                        || out.entries.iter().any(|e| e.path == Path::new(path))
                    {
                        continue;
                    }
                    let cap = |s: &str, max: usize| -> String { s.chars().take(max).collect() };
                    out.entries.push(RecentEntry {
                        path: PathBuf::from(path),
                        title: cap(
                            item.get("title").and_then(|t| t.as_str()).unwrap_or(""),
                            512,
                        ),
                        last_page: (item
                            .get("last_page")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(0)
                            .min(MAX_RECENT_PAGE as u64))
                            as usize,
                        opened_unix: item
                            .get("opened_unix")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(0)
                            .min(MAX_RECENT_UNIX),
                        zoom: item
                            .get("zoom")
                            .and_then(|z| z.as_str())
                            .and_then(crate::view::ZoomMode::decode),
                        rotation: normalize_rotation(
                            item.get("rotation").and_then(|n| n.as_u64()).unwrap_or(0),
                        ),
                        tab: item
                            .get("tab")
                            .and_then(|t| t.as_str())
                            .map(|t| t.chars().take(64).collect()),
                    });
                }
            }
        }
        out.entries.truncate(MAX_RECENT);
        out
    }

    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        // Refuse what load would drop or cap: writing it would
        // silently destroy entries on the next restart.
        let mut seen_paths = std::collections::HashSet::new();
        let unloadable = self.entries.len() > MAX_RECENT
            || self.entries.iter().any(|e| {
                // Load dedupes by path and drops
                // whitespace-only/non-UTF8 paths; a
                // non-canonical zoom reloads as a different
                // mode. Refuse all of those here.
                !seen_paths.insert(e.path.as_path())
                    || !path_loadable(&e.path)
                    || matches!(e.zoom, Some(crate::view::ZoomMode::Custom(s))
                        if !(s.is_finite()
                            && (crate::view::MIN_SCALE..=crate::view::MAX_SCALE).contains(&s)))
                    || e.title.chars().count() > 512
                    || e.last_page > MAX_RECENT_PAGE
                    || e.opened_unix > MAX_RECENT_UNIX
                    || e.rotation % 90 != 0
                    || e.rotation >= 360
                    || e.tab.as_ref().is_some_and(|t| t.chars().count() > 64)
            });
        if unloadable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "recent-files state holds entries load would drop; refusing to save truncated",
            ));
        }
        if let Some(parent) = file.parent() {
            // Config dir holds reading history: create it
            // private (0700) on Unix instead of inheriting a
            // permissive umask. Existing dirs are untouched.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
        crate::atomic_write(file, self.to_json().to_pretty().as_bytes())
    }

    pub fn load(file: &Path) -> RecentFiles {
        // Recent files are a convenience: any failure (missing,
        // corrupt) degrades to an empty list, never a crash.
        crate::read_text_capped(file, 1024 * 1024)
            .ok()
            .flatten()
            .and_then(|text| Json::parse(&text).ok())
            .map(|json| Self::from_json(&json))
            .unwrap_or_default()
    }
}

/// Default config location per OS, matching the suite's
/// conventions (no registry, plain files).
fn env_nonempty(name: &str) -> Option<std::ffi::OsString> {
    // An empty XDG_CONFIG_HOME/HOME/APPDATA is unset per
    // spec, not a relative config root. A relative value
    // is invalid too (XDG basedir spec): honouring it
    // would scatter reading history into whatever
    // directory the app happened to launch from.
    std::env::var_os(name).filter(|v| Path::new(v).is_absolute())
}

pub fn default_recent_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = env_nonempty("APPDATA") {
            return PathBuf::from(appdata)
                .join("Crabby")
                .join("crabby-pdf-recent.json");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env_nonempty("HOME") {
            return PathBuf::from(home)
                .join("Library/Application Support/Crabby/crabby-pdf-recent.json");
        }
    }
    if let Some(xdg) = env_nonempty("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("crabby/crabby-pdf-recent.json");
    }
    if let Some(home) = env_nonempty("HOME") {
        return PathBuf::from(home).join(".config/crabby/crabby-pdf-recent.json");
    }
    PathBuf::from("crabby-pdf-recent.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_dedupes_and_caps() {
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("/a/one.pdf"), "One".into(), 0, 1);
        r.record(PathBuf::from("/a/two.pdf"), "Two".into(), 2, 2);
        r.record(PathBuf::from("/a/one.pdf"), "One".into(), 5, 3);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].display_name(), "One");
        assert_eq!(r.entries[0].last_page, 5);
        for i in 0..20 {
            r.record(PathBuf::from(format!("/a/f{i}.pdf")), String::new(), 0, i);
        }
        assert_eq!(r.entries.len(), MAX_RECENT);
        assert_eq!(r.entries[0].display_name(), "f19.pdf");
    }

    #[test]
    fn proof4_planted_recent_json_dedupes_and_rejects_forged_fields() {
        // Duplicate paths (first wins), an overlong path
        // (dropped whole, never truncated into a different
        // file), and a non-right-angle rotation (reset).
        let long = "x".repeat(5000);
        let text = format!(
            r#"{{"app":"crabby-pdf","version":1,"recent":[
                {{"path":"/a/one.pdf","title":"One","last_page":1,"opened_unix":5,"rotation":45}},
                {{"path":"/a/one.pdf","title":"Dupe","last_page":9,"opened_unix":6,"rotation":90}},
                {{"path":"/a/{long}.pdf","title":"Long","last_page":0,"opened_unix":7}},
                {{"path":"/a/two.pdf","title":"Two","last_page":2,"opened_unix":8,"rotation":450}}
            ]}}"#
        );
        let loaded = RecentFiles::from_json(&Json::parse(&text).unwrap());
        assert_eq!(loaded.entries.len(), 2, "{:?}", loaded.entries);
        assert_eq!(loaded.entries[0].title, "One");
        assert_eq!(loaded.entries[0].last_page, 1);
        assert_eq!(loaded.entries[0].rotation, 0);
        assert_eq!(loaded.entries[1].rotation, 90);
        // set_reading_state applies the same rotation rule.
        let mut r = loaded;
        r.set_reading_state(
            Path::new("/a/one.pdf"),
            crate::view::ZoomMode::ActualSize,
            45,
            None,
        );
        assert_eq!(r.entries[0].rotation, 0);
    }

    #[test]
    fn json_round_trip_and_last_page() {
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("/docs/report.pdf"), "Report".into(), 3, 42);
        let back = RecentFiles::from_json(&Json::parse(&r.to_json().to_pretty()).unwrap());
        assert_eq!(back, r);
        let mut back = back;
        back.set_last_page(Path::new("/docs/report.pdf"), 7);
        assert_eq!(back.entries[0].last_page, 7);
    }
}

#[cfg(test)]
mod reading_state_tests {
    use super::*;
    use crate::view::ZoomMode;

    #[test]
    fn reading_state_round_trips_and_survives_reopen() {
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("/a/x.pdf"), "X".into(), 2, 10);
        r.set_reading_state(
            Path::new("/a/x.pdf"),
            ZoomMode::Custom(1.5),
            90,
            Some("notes".into()),
        );
        let back = RecentFiles::from_json(&Json::parse(&r.to_json().to_pretty()).unwrap());
        assert_eq!(back, r);
        // Reopen (record again) keeps zoom/rotation/tab.
        let mut back = back;
        back.record(PathBuf::from("/a/x.pdf"), "X".into(), 4, 20);
        assert_eq!(back.entries[0].zoom, Some(ZoomMode::Custom(1.5)));
        assert_eq!(back.entries[0].rotation, 90);
        assert_eq!(back.entries[0].tab.as_deref(), Some("notes"));
        // Pre-Leap-2 JSON (no reading-state fields) still loads.
        let old = Json::parse(
            r#"{"app":"crabby-pdf","version":1,"recent":[{"path":"/a/y.pdf","title":"Y","last_page":1,"opened_unix":5}]}"#,
        )
        .unwrap();
        let loaded = RecentFiles::from_json(&old);
        assert_eq!(loaded.entries[0].zoom, None);
        assert_eq!(loaded.entries[0].rotation, 0);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_planted_recent_wrong_app_empty_path_forged_numbers() {
        let wrong = Json::parse(
            r#"{"app":"other-app","version":1,"recent":[{"path":"/a/x.pdf","title":"X"}]}"#,
        )
        .unwrap();
        assert!(RecentFiles::from_json(&wrong).entries.is_empty());
        let future = Json::parse(
            r#"{"app":"crabby-pdf","version":99,"recent":[{"path":"/a/x.pdf","title":"X"}]}"#,
        )
        .unwrap();
        assert!(RecentFiles::from_json(&future).entries.is_empty());
        let forged = Json::parse(
            r#"{"app":"crabby-pdf","version":1,"recent":[
                {"path":"","title":"Empty"},
                {"path":"   ","title":"Blank"},
                {"path":"/a/x.pdf","title":"X","last_page":999999999999,"opened_unix":99999999999999}
            ]}"#,
        )
        .unwrap();
        let loaded = RecentFiles::from_json(&forged);
        assert_eq!(loaded.entries.len(), 1, "{:?}", loaded.entries);
        assert!(loaded.entries[0].last_page <= 1_000_000);
        assert!(loaded.entries[0].opened_unix <= 253_402_300_799);
    }
    #[test]
    fn proof15_recent_save_refuses_what_load_would_drop() {
        let dir = std::env::temp_dir().join(format!("crabby-pdf-proof15-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("recent.json");
        let mut r = RecentFiles::new();
        for i in 0..(MAX_RECENT + 5) {
            r.entries.push(RecentEntry {
                path: PathBuf::from(format!("/a/f{i}.pdf")),
                title: String::new(),
                last_page: 0,
                opened_unix: 1,
                zoom: None,
                rotation: 0,
                tab: None,
            });
        }
        assert!(r.save(&file).is_err(), "over-cap recent saved truncated");
        assert!(!file.exists());
        // Reading-state tab is capped on the write path too.
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("/a/x.pdf"), "X".into(), 0, 1);
        r.set_reading_state(
            Path::new("/a/x.pdf"),
            crate::view::ZoomMode::ActualSize,
            0,
            Some("t".repeat(5000)),
        );
        assert!(r.entries[0].tab.as_ref().unwrap().chars().count() <= 64);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    fn entry(path: &str) -> RecentEntry {
        RecentEntry {
            path: PathBuf::from(path),
            title: String::new(),
            last_page: 0,
            opened_unix: 1,
            zoom: None,
            rotation: 0,
            tab: None,
        }
    }
    #[test]
    fn proof17_recent_record_and_save_match_load_rules() {
        // Load drops whitespace-only paths; record/save must
        // not accept them as if they will survive a restart.
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("   "), "Blank".into(), 0, 1);
        assert!(r.entries.is_empty());
        let dir = std::env::temp_dir().join(format!("crabby-pdf-proof17-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("recent.json");
        let mut dup = RecentFiles::new();
        dup.entries = vec![entry("/a/x.pdf"), entry("/a/x.pdf")];
        assert!(
            dup.save(&file).is_err(),
            "duplicate paths saved, load dedupes"
        );
        let mut blank = RecentFiles::new();
        blank.entries = vec![entry("   ")];
        assert!(
            blank.save(&file).is_err(),
            "whitespace path saved, load drops it"
        );
        // Reading-state zoom is canonicalised on write, so
        // what is stored is what reloads.
        let mut r = RecentFiles::new();
        r.record(PathBuf::from("/a/x.pdf"), "X".into(), 0, 1);
        r.set_reading_state(
            Path::new("/a/x.pdf"),
            crate::view::ZoomMode::Custom(f32::NAN),
            0,
            None,
        );
        assert_eq!(r.entries[0].zoom, Some(crate::view::ZoomMode::ActualSize));
        r.set_reading_state(
            Path::new("/a/x.pdf"),
            crate::view::ZoomMode::Custom(100.0),
            0,
            None,
        );
        assert_eq!(
            r.entries[0].zoom,
            Some(crate::view::ZoomMode::Custom(crate::view::MAX_SCALE))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn proof17_recent_non_utf8_path_not_lossy_saved() {
        use std::os::unix::ffi::OsStrExt as _;
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/a/\xff.pdf"));
        let mut r = RecentFiles::new();
        r.record(path, "X".into(), 0, 1);
        assert!(r.entries.is_empty(), "non-UTF8 path recorded lossily");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_record_canonicalises_forged_reading_state() {
        // A forged previous entry (public fields) must not
        // poison the reopened entry into a state save()
        // refuses wholesale.
        let mut r = RecentFiles::new();
        r.entries.push(RecentEntry {
            path: PathBuf::from("/a/x.pdf"),
            title: "X".into(),
            last_page: 0,
            opened_unix: 1,
            zoom: Some(crate::view::ZoomMode::Custom(f32::NAN)),
            rotation: 45,
            tab: Some("t".repeat(500)),
        });
        r.record(PathBuf::from("/a/x.pdf"), "X".into(), 2, 10);
        let e = &r.entries[0];
        assert_eq!(e.zoom, Some(crate::view::ZoomMode::ActualSize));
        assert_eq!(e.rotation, 0);
        assert!(e.tab.as_ref().unwrap().chars().count() <= 64);
    }
}
