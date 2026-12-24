//! Photo library model: albums, favorites, ratings, tags and
//! search over a flat photo catalog. The gallery module answers
//! "what images sit next to this file"; this module answers the
//! Photos-app questions: "show my albums", "favorites from June",
//! "5-star shots tagged coast". Pure model, clock-free (timestamps
//! are injected Unix seconds), no filesystem access.
//!
//! Curation (favorites, ratings, tags, user albums) round-trips
//! through a versioned text sidecar ([`PhotoLibrary::to_sidecar`]
//! / [`PhotoLibrary::apply_sidecar`]) so the GUI can persist it
//! next to the photos without ever touching the photos.
//!
//! Albums come in two kinds: *smart* groupings derived from the
//! catalog (by folder, by month taken, favorites, top rated) and
//! *user* albums the person curates by hand. Both surface as
//! [`Album`] summaries with a cover photo (first member) so the UI
//! can draw real thumbnails.

use std::collections::{BTreeMap, HashMap, HashSet};

/// Control or bidi-override characters: curation text
/// (tags, album names) carrying them is display spoofing,
/// refused/sanitised everywhere control characters are.
fn is_forbidden_text_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

fn has_forbidden_text(s: &str) -> bool {
    s.chars().any(is_forbidden_text_char)
}
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct PhotoEntry {
    pub id: u64,
    pub path: PathBuf,
    pub name: String,
    /// Unix seconds the photo was taken (EXIF) or modified; 0 =
    /// unknown, grouped under "Undated" rather than dropped.
    pub taken_secs: i64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub favorite: bool,
    /// 0 = unrated, 1..=5 stars.
    pub rating: u8,
    pub tags: Vec<String>,
}

impl PhotoEntry {
    pub fn new(path: PathBuf, taken_secs: i64) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        PhotoEntry {
            id: 0,
            path,
            name,
            taken_secs,
            size_bytes: 0,
            width: 0,
            height: 0,
            favorite: false,
            rating: 0,
            tags: Vec::new(),
        }
    }

    pub fn folder(&self) -> String {
        let name = self
            .path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Library".to_string());
        // Folder names are filesystem-controlled display
        // text: no control/bidi injection into panels.
        let cleaned: String = name
            .chars()
            .filter(|c| !is_forbidden_text_char(*c))
            .collect();
        if cleaned.trim().is_empty() {
            "Library".to_string()
        } else {
            cleaned
        }
    }

    pub fn megapixels(&self) -> f64 {
        self.width as f64 * self.height as f64 / 1_000_000.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlbumKind {
    AllPhotos,
    Favorites,
    TopRated,
    Folder,
    Month,
    User,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Album {
    pub name: String,
    pub kind: AlbumKind,
    pub photo_ids: Vec<u64>,
}

impl Album {
    pub fn cover(&self) -> Option<u64> {
        self.photo_ids.first().copied()
    }

    pub fn count_label(&self) -> String {
        match self.photo_ids.len() {
            1 => "1 photo".to_string(),
            n => format!("{n} photos"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhotoSort {
    #[default]
    NewestFirst,
    OldestFirst,
    Name,
    LargestFirst,
    Rating,
}

/// Search/filter over the catalog: free-text tokens (name, folder,
/// tags) plus facets, mirroring the media library's Query shape.
#[derive(Clone, Debug, Default)]
pub struct PhotoQuery {
    pub text: String,
    pub favorites_only: bool,
    pub min_rating: u8,
    pub tag: Option<String>,
    pub sort: PhotoSort,
}

impl PhotoQuery {
    pub fn text(text: impl Into<String>) -> Self {
        PhotoQuery {
            text: text.into(),
            ..PhotoQuery::default()
        }
    }

    pub fn matches(&self, photo: &PhotoEntry) -> bool {
        // Identity/search fold Unicode lowercase, not ASCII
        // only: "CAFÉ"/"café" are one tag/album/query.
        if self.favorites_only && !photo.favorite {
            return false;
        }
        // A query past the 5-star scale matches nothing;
        // clamping it matched every 5-star photo. A forged
        // rating past the scale is not a 5-star photo, so
        // it fails a positive minimum — but with no rating
        // facet the photo still exists and must list
        // (totals/albums count it).
        if self.min_rating > 5
            || (self.min_rating > 0 && (photo.rating > 5 || photo.rating < self.min_rating))
        {
            return false;
        }
        if let Some(tag) = &self.tag {
            if !photo
                .tags
                .iter()
                .any(|t| t.trim().to_lowercase() == tag.trim().to_lowercase())
            {
                return false;
            }
        }
        let haystack =
            format!("{} {} {}", photo.name, photo.folder(), photo.tags.join(" ")).to_lowercase();
        // Every token filters: silently ignoring tokens past
        // a cap returned a superset as if the full query
        // matched. Work is bounded by the query text the
        // caller supplied; agent search caps it upstream.
        self.text
            .split_whitespace()
            .all(|token| haystack.contains(&token.to_lowercase()))
    }
}

/// Sidecar structural caps, shared by writer and loader so a
/// save can never persist what the next load would reject.
pub const MAX_ALBUM_MEMBERS: usize = 5_000;
pub const MAX_LIBRARY_ALBUMS: usize = 1_024;
pub const MAX_PHOTO_TAGS: usize = 64;
const MAX_SIDECAR_LINES: usize = 20_000;
const MAX_SIDECAR_FIELD_BYTES: usize = 4_096;

#[derive(Clone, Debug)]
pub struct PhotoLibrary {
    photos: Vec<PhotoEntry>,
    user_albums: Vec<Album>,
    next_id: u64,
    /// Path -> index into `photos`, so insert/apply are
    /// not quadratic in catalog size (the agent Favorites
    /// path inserts the whole gallery, then applies).
    path_index: HashMap<PathBuf, usize>,
    /// Live photo ids, so insert's unused-id check is
    /// O(1) instead of a full scan per insert.
    id_index: std::collections::HashMap<u64, usize>,
    /// `get_mut` may have mutated a path/id: the index is
    /// rebuilt before the next insert/apply trusts it.
    index_dirty: bool,
}

impl Default for PhotoLibrary {
    fn default() -> Self {
        // Derived Default started next_id at 0, so the
        // first inserted photo got the sentinel id 0.
        Self::new()
    }
}

/// Lexically normalized path identity: `.` and resolvable
/// `..` components collapse, so a sidecar written for
/// `/pics/a.jpg` still matches a gallery opened as
/// `/pics/sub/../a.jpg`. Exact PathBuf equality lost all
/// curation on a respelled path and the next save clobbered
/// the sidecar with the empty state. (No filesystem access:
/// symlinks/relative-vs-absolute remain distinct spellings.)
pub(crate) fn normalized_path(path: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                // Lexical: ".." cancels a normal component
                // only — never a previous ".." (../.. merged
                // with .) and never the root (/.. is /).
                let last = out.components().next_back();
                match last {
                    Some(Component::Normal(_)) => {
                        out.pop();
                    }
                    Some(Component::RootDir) => {}
                    _ => out.push(".."),
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

impl PhotoLibrary {
    pub fn new() -> Self {
        PhotoLibrary {
            photos: Vec::new(),
            user_albums: Vec::new(),
            next_id: 1,
            path_index: HashMap::new(),
            id_index: Default::default(),
            index_dirty: false,
        }
    }

    pub fn len(&self) -> usize {
        self.photos.len()
    }

    pub fn is_empty(&self) -> bool {
        self.photos.is_empty()
    }

    pub fn photos(&self) -> &[PhotoEntry] {
        &self.photos
    }

    pub fn get(&self, id: u64) -> Option<&PhotoEntry> {
        // id->index map (linear scan per lookup made
        // bulk curation quadratic); dirty index falls
        // back to the scan it cannot trust.
        if !self.index_dirty {
            if let Some(&idx) = self.id_index.get(&id) {
                if self.photos.get(idx).is_some_and(|p| p.id == id) {
                    return self.photos.get(idx);
                }
            } else {
                return None;
            }
        }
        self.photos.iter().find(|p| p.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut PhotoEntry> {
        // The caller may mutate path/id through this
        // reference; a stale index then applied sidecar
        // curation to the wrong photo and let duplicate
        // paths insert.
        self.refresh_index();
        let idx = self.id_index.get(&id).copied();
        self.index_dirty = true;
        match idx {
            Some(idx) if self.photos.get(idx).is_some_and(|p| p.id == id) => {
                self.photos.get_mut(idx)
            }
            _ => self.photos.iter_mut().find(|p| p.id == id),
        }
    }

    /// Internal mutators that cannot change path/id use
    /// this so they do not dirty the path index (dirtying
    /// made insert+set_favorite loops rebuild the index
    /// per photo: quadratic with long paths).
    fn entry_mut(&mut self, id: u64) -> Option<&mut PhotoEntry> {
        self.refresh_index();
        match self.id_index.get(&id).copied() {
            Some(idx) if self.photos.get(idx).is_some_and(|p| p.id == id) => {
                self.photos.get_mut(idx)
            }
            _ => None,
        }
    }

    fn refresh_index(&mut self) {
        if self.index_dirty {
            // First occurrence wins: get_mut can move a
            // later entry onto an earlier path, and
            // last-wins collect made insert() return the
            // mutated duplicate's id for the original.
            let mut index = std::collections::HashMap::with_capacity(self.photos.len());
            let mut ids = std::collections::HashMap::with_capacity(self.photos.len());
            for (i, p) in self.photos.iter().enumerate() {
                index.entry(normalized_path(&p.path)).or_insert(i);
                ids.entry(p.id).or_insert(i);
            }
            self.path_index = index;
            self.id_index = ids;
            self.index_dirty = false;
        }
    }

    /// Insert, assigning a stable id. Duplicate paths are rejected
    /// (returns the existing id) so rescans are idempotent.
    pub fn insert(&mut self, mut photo: PhotoEntry) -> u64 {
        // An empty path is not a photo: it produced a
        // checked sidecar its own loader rejects.
        if photo.path.as_os_str().is_empty() {
            return 0;
        }
        self.refresh_index();
        if let Some(&idx) = self.path_index.get(&normalized_path(&photo.path)) {
            return self.photos[idx].id;
        }
        // A forged id (via get_mut) must not be reissued:
        // two photos sharing an id made get/remove hit
        // both or the wrong one.
        while self.id_index.contains_key(&self.next_id) {
            if self.next_id == u64::MAX {
                return 0;
            }
            self.next_id += 1;
        }
        // Display name is derived from the path, never
        // trusted from a forged entry: search/sort/panels
        // printed and matched the spoofed name, which
        // also silently changed on reload (not persisted).
        photo.name = photo
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| photo.path.display().to_string());
        photo.id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        photo.rating = photo.rating.min(5);
        // Forged tags past the sidecar cap / duplicated /
        // control-laden were kept raw and silently truncated
        // by the next save; normalize like add_tag does.
        let mut seen_tags: std::collections::HashSet<String> = Default::default();
        photo.tags = photo
            .tags
            .iter()
            .map(|t| {
                t.trim()
                    .chars()
                    .filter(|c| !is_forbidden_text_char(*c))
                    .take(128)
                    .collect::<String>()
            })
            .filter(|t| !t.is_empty() && seen_tags.insert(t.to_lowercase()))
            .take(MAX_PHOTO_TAGS)
            .collect();
        let id = photo.id;
        self.id_index.insert(id, self.photos.len());
        self.path_index
            .insert(normalized_path(&photo.path), self.photos.len());
        self.photos.push(photo);
        id
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.photos.len();
        self.photos.retain(|p| p.id != id);
        if self.photos.len() != before {
            self.id_index = self
                .photos
                .iter()
                .enumerate()
                .map(|(i, p)| (p.id, i))
                .collect();
            self.path_index = self
                .photos
                .iter()
                .enumerate()
                .map(|(i, p)| (normalized_path(&p.path), i))
                .collect();
            self.index_dirty = false;
        }
        for album in &mut self.user_albums {
            album.photo_ids.retain(|p| *p != id);
        }
        self.photos.len() != before
    }

    pub fn set_favorite(&mut self, id: u64, favorite: bool) -> bool {
        match self.entry_mut(id) {
            Some(p) => {
                p.favorite = favorite;
                true
            }
            None => false,
        }
    }

    pub fn set_rating(&mut self, id: u64, rating: u8) -> bool {
        match self.entry_mut(id) {
            Some(p) => {
                p.rating = rating.min(5);
                true
            }
            None => false,
        }
    }

    /// Add a tag (trimmed, case-insensitively deduplicated).
    /// Count/length capped to what the sidecar round-trips, so
    /// curation can never serialize into an unloadable sidecar.
    pub fn add_tag(&mut self, id: u64, tag: &str) -> bool {
        if has_forbidden_text(tag) {
            return false;
        }
        let tag = tag.trim();
        if tag.is_empty() || tag.chars().count() > 128 || has_forbidden_text(tag) {
            return false;
        }
        match self.entry_mut(id) {
            Some(p) => {
                if p.tags.len() >= MAX_PHOTO_TAGS
                    || p.tags
                        .iter()
                        .any(|t| t.trim().to_lowercase() == tag.trim().to_lowercase())
                {
                    return false;
                }
                p.tags.push(tag.to_string());
                true
            }
            None => false,
        }
    }

    /// Remove a tag (case-insensitive). False when absent.
    pub fn remove_tag(&mut self, id: u64, tag: &str) -> bool {
        match self.entry_mut(id) {
            Some(p) => {
                let before = p.tags.len();
                p.tags
                    .retain(|t| t.to_lowercase() != tag.trim().to_lowercase());
                p.tags.len() != before
            }
            None => false,
        }
    }

    /// User albums only (the curated ones), in creation order.
    pub fn user_albums(&self) -> &[Album] {
        &self.user_albums
    }

    /// Serialize curation state as a versioned text sidecar.
    /// One record per line, tab-separated, with `\\`, `\\t` and
    /// `\\n` escaping so paths/tags/album names survive verbatim:
    ///   crabby-library 1
    ///   photo <path> <favorite 0/1> <rating> <tag>...
    ///   album <name> <member path>...
    /// Only photos with curation worth saving are written.
    pub fn to_sidecar(&self) -> String {
        self.serialize_sidecar(false)
            .unwrap_or_else(|_| "crabby-library 1\n".to_string())
    }

    /// Like [`PhotoLibrary::to_sidecar`], but an error when
    /// any curation would be dropped at the writer caps
    /// (lines/bytes/albums/members/tags/over-long paths):
    /// the truncating writer plus a loadability-only check
    /// reported a successful save while silently losing
    /// the overflow favorites and every album after them.
    pub fn to_sidecar_checked(&self) -> Result<String, String> {
        self.serialize_sidecar(true)
    }

    fn serialize_sidecar(&self, checked: bool) -> Result<String, String> {
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        }
        // Path field that round-trips exactly, or None to
        // skip the record: display() lossy-mangled non-UTF8
        // paths onto a different photo, and an over-long
        // path emitted a field the checked loader rejects
        // whole. Non-UTF8 Unix paths escape byte-wise as
        // \xNN (a literal backslash is doubled first, so
        // the form is unambiguous).
        fn esc_path(path: &std::path::Path) -> Option<String> {
            let out = if let Some(text) = path.to_str() {
                // Control/bidi characters escape byte-wise
                // (\xNN, as the non-UTF8 form does) instead
                // of riding raw into the sidecar; the loader
                // reconstructs the exact path bytes.
                let mut out = String::new();
                for c in text.chars() {
                    match c {
                        '\\' => out.push_str("\\\\"),
                        '\t' => out.push_str("\\t"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        c if is_forbidden_text_char(c) => {
                            let mut buf = [0u8; 4];
                            for &b in c.encode_utf8(&mut buf).as_bytes() {
                                out.push_str(&format!("\\x{b:02x}"));
                            }
                        }
                        c => out.push(c),
                    }
                }
                out
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    let mut out = String::new();
                    for &b in path.as_os_str().as_bytes() {
                        match b {
                            b'\\' => out.push_str("\\\\"),
                            b'\t' => out.push_str("\\t"),
                            b'\n' => out.push_str("\\n"),
                            b'\r' => out.push_str("\\r"),
                            0x20..=0x7e => out.push(b as char),
                            _ => out.push_str(&format!("\\x{b:02x}")),
                        }
                    }
                    out
                }
                #[cfg(not(unix))]
                {
                    return None;
                }
            };
            (out.len() <= MAX_SIDECAR_FIELD_BYTES).then_some(out)
        }
        let mut out = String::from("crabby-library 1\n");
        let mut truncated = false;
        // Writer budget mirrors the loader caps (lines and
        // total bytes): emitting past them produced a
        // sidecar the next load rejects whole, losing all
        // curation instead of only the overflow.
        let mut lines = 0usize;
        let mut push_line = |out: &mut String, line: String| -> bool {
            if lines >= MAX_SIDECAR_LINES
                || out.len() + line.len() + 1 > crate::safeio::MAX_LIBRARY_SIDECAR_BYTES as usize
            {
                return false;
            }
            out.push_str(&line);
            out.push('\n');
            lines += 1;
            true
        };
        // Duplicate/empty photo paths (forged via get_mut)
        // emit records the loader rejects whole; the
        // checked writer must refuse instead of reporting
        // a save that will not load.
        // Duplicate paths anywhere in the library, not
        // only among curated photos: an uncurated twin
        // (forged via get_mut) made apply favorite both
        // entries and the next checked save fail on a
        // sidecar this writer had certified.
        {
            let mut all_paths: std::collections::HashSet<PathBuf> = Default::default();
            for p in &self.photos {
                if !p.path.as_os_str().is_empty() && !all_paths.insert(normalized_path(&p.path)) {
                    truncated = true;
                }
            }
        }
        let mut seen_photo_paths: std::collections::HashSet<PathBuf> = Default::default();
        for p in &self.photos {
            if !p.favorite && p.rating == 0 && p.tags.is_empty() {
                continue;
            }
            if p.path.as_os_str().is_empty() || !seen_photo_paths.insert(normalized_path(&p.path)) {
                truncated = true;
                continue;
            }
            let Some(path_field) = esc_path(&p.path) else {
                truncated = true;
                continue;
            };
            if p.rating > 5 {
                truncated = true;
            }
            let mut line = format!(
                "photo\t{}\t{}\t{}",
                path_field,
                p.favorite as u8,
                p.rating.min(5)
            );
            // Public-field tags may exceed sidecar caps;
            // emitting them verbatim produced a sidecar the
            // checked loader rejects whole. Emit only the
            // loadable prefix set (trimmed, deduped, capped).
            let mut seen_tags: std::collections::HashSet<String> = Default::default();
            let mut written_tags = 0;
            for tag in &p.tags {
                let tag = tag.trim();
                if tag.is_empty()
                    || has_forbidden_text(tag)
                    || tag.chars().count() > 128
                    || written_tags >= MAX_PHOTO_TAGS
                    || !seen_tags.insert(tag.to_lowercase())
                {
                    // A tag that only differs by surrounding
                    // whitespace round-trips trimmed; any
                    // other drop is curation loss.
                    if tag.is_empty() && p.tags.iter().any(|t| t.trim().is_empty()) {
                        truncated = true;
                    } else if !tag.is_empty() {
                        truncated = true;
                    }
                    continue;
                }
                line.push('\t');
                line.push_str(&esc(tag));
                written_tags += 1;
            }
            if !push_line(&mut out, line) {
                truncated = true;
                break;
            }
        }
        // Member lookup by id once, not a linear get() per
        // member (albums x catalog was quadratic).
        let by_id: HashMap<u64, &PhotoEntry> = self.photos.iter().map(|p| (p.id, p)).collect();
        if by_id.len() != self.photos.len() {
            // Duplicate ids make member lookup ambiguous.
            truncated = true;
        }
        let mut seen_albums: std::collections::HashSet<String> = Default::default();
        if self.user_albums.len() > MAX_LIBRARY_ALBUMS {
            truncated = true;
        }
        for album in self.user_albums.iter().take(MAX_LIBRARY_ALBUMS) {
            let name = album.name.trim();
            if name.is_empty()
                || has_forbidden_text(name)
                || name.chars().count() > 128
                || !seen_albums.insert(name.to_lowercase())
            {
                truncated = true;
                continue;
            }
            let mut line = format!("album\t{}", esc(name));
            let mut seen_members: std::collections::HashSet<u64> = Default::default();
            let mut seen_member_paths: std::collections::HashSet<PathBuf> = Default::default();
            let mut written_members = 0;
            for id in album.photo_ids.iter() {
                if written_members >= MAX_ALBUM_MEMBERS {
                    truncated = true;
                    break;
                }
                if seen_members.insert(*id) {
                    match by_id.get(id).and_then(|p| {
                        // Two member ids naming one path (or
                        // an empty path) is a duplicate
                        // member record to the loader.
                        if p.path.as_os_str().is_empty()
                            || !seen_member_paths.insert(normalized_path(&p.path))
                        {
                            None
                        } else {
                            esc_path(&p.path)
                        }
                    }) {
                        Some(field) => {
                            line.push('\t');
                            line.push_str(&field);
                            written_members += 1;
                        }
                        None => truncated = true,
                    }
                } else {
                    truncated = true;
                }
            }
            if !push_line(&mut out, line) {
                truncated = true;
                break;
            }
        }
        if checked && truncated {
            return Err(
                "library sidecar: curation exceeds sidecar caps; refusing to save a truncated sidecar"
                    .into(),
            );
        }
        Ok(out)
    }

    /// Apply a sidecar written by [`PhotoLibrary::to_sidecar`],
    /// tolerantly: any structural problem leaves the library
    /// untouched and returns 0. Prefer
    /// [`PhotoLibrary::apply_sidecar_checked`] where the caller
    /// must distinguish "no curation" from "corrupt sidecar
    /// that must not be overwritten".
    pub fn apply_sidecar(&mut self, text: &str) -> usize {
        self.apply_sidecar_checked(text).unwrap_or(0)
    }

    /// Structural validation of sidecar text, mirroring exactly
    /// what [`PhotoLibrary::to_sidecar`] can write (Leap-5):
    /// exact header, known records only, field/member/tag/album
    /// caps, favorite 0/1, rating 0..=5, valid escapes, no
    /// duplicate photo/album/tag/member records. Stale paths
    /// (photos since deleted) are *not* an error — they are
    /// skipped on apply — but a truncated field, an over-cap
    /// album or a future record type is, because applying a
    /// prefix and then saving would silently destroy the rest.
    pub fn validate_sidecar_text(text: &str) -> Result<(), String> {
        parse_sidecar(text).map(|_| ())
    }

    /// Validate, then apply all-or-nothing. Returns how many
    /// photo records matched a known path.
    pub fn apply_sidecar_checked(&mut self, text: &str) -> Result<usize, String> {
        let records = parse_sidecar(text)?;
        self.refresh_index();
        // Preflight album/member caps against the live
        // library: create_album/member insertion used to
        // silently drop past-cap curation and return Ok,
        // so the next save clobbered it. All-or-nothing.
        {
            let mut album_names: std::collections::HashSet<String> = self
                .user_albums
                .iter()
                .map(|a| a.name.to_lowercase())
                .collect();
            let mut new_albums = 0usize;
            for record in &records {
                if let SidecarRecord::Album { name, members } = record {
                    // A reserved/dynamic-colliding album name
                    // (that is not already a user album) was
                    // silently dropped with Ok and erased by
                    // the next save.
                    let already_user = self
                        .user_albums
                        .iter()
                        .any(|a| a.name.to_lowercase() == name.to_lowercase());
                    if !already_user && self.album_name_reserved(name) {
                        return Err("library sidecar: album name is reserved; not applied".into());
                    }
                    if album_names.insert(name.to_lowercase()) {
                        new_albums += 1;
                    }
                    let existing = self
                        .user_albums
                        .iter()
                        .find(|a| a.name.to_lowercase() == name.to_lowercase())
                        .map(|a| a.photo_ids.len())
                        .unwrap_or(0);
                    // Members that resolve to known photos and
                    // are not already in the album.
                    // Hash lookup via the path index:
                    // rebuilding a known-set per album and
                    // linearly searching photos per member
                    // made apply quadratic in catalog x albums.
                    let album_ids: std::collections::HashSet<u64> = self
                        .user_albums
                        .iter()
                        .find(|a| a.name.to_lowercase() == name.to_lowercase())
                        .map(|a| a.photo_ids.iter().copied().collect())
                        .unwrap_or_default();
                    let additions = members
                        .iter()
                        .filter_map(|m| self.path_index.get(&normalized_path(m)))
                        .filter(|&&idx| !album_ids.contains(&self.photos[idx].id))
                        .count();
                    if existing + additions > MAX_ALBUM_MEMBERS {
                        return Err(
                            "library sidecar: album would exceed member cap; not applied".into(),
                        );
                    }
                }
            }
            if self.user_albums.len() + new_albums > MAX_LIBRARY_ALBUMS {
                return Err("library sidecar: albums would exceed album cap; not applied".into());
            }
        }
        // One O(catalog) clone per apply (create_album
        // needs &mut self below); the old code rebuilt a
        // known-set per album record instead.
        let by_path = self.path_index.clone();
        let mut applied = 0;
        for record in records {
            match record {
                SidecarRecord::Photo {
                    path,
                    favorite,
                    rating,
                    tags,
                } => {
                    if let Some(&idx) = by_path.get(&normalized_path(&path)) {
                        let photo = &mut self.photos[idx];
                        photo.favorite = favorite;
                        photo.rating = rating;
                        photo.tags = tags;
                        applied += 1;
                    }
                }
                SidecarRecord::Album { name, members } => {
                    // Reserved/dynamic-colliding names were
                    // silently dropped with Ok and erased by
                    // the next save; refuse the whole sidecar
                    // in preflight instead (see below).
                    self.create_album(&name);
                    let member_ids: Vec<u64> = members
                        .iter()
                        .filter_map(|member| {
                            by_path
                                .get(&normalized_path(member))
                                .map(|&idx| self.photos[idx].id)
                        })
                        .collect();
                    if let Some(album) = self
                        .user_albums
                        .iter_mut()
                        .find(|a| a.name.to_lowercase() == name.to_lowercase())
                    {
                        let mut seen: std::collections::HashSet<u64> =
                            album.photo_ids.iter().copied().collect();
                        for id in member_ids {
                            if album.photo_ids.len() >= MAX_ALBUM_MEMBERS {
                                break;
                            }
                            if seen.insert(id) {
                                album.photo_ids.push(id);
                            }
                        }
                    }
                }
            }
        }
        Ok(applied)
    }

    pub fn search<'a>(&'a self, query: &PhotoQuery) -> Vec<&'a PhotoEntry> {
        let mut out: Vec<&PhotoEntry> = self.photos.iter().filter(|p| query.matches(p)).collect();
        match query.sort {
            PhotoSort::NewestFirst => {
                out.sort_by(|a, b| b.taken_secs.cmp(&a.taken_secs).then(a.name.cmp(&b.name)))
            }
            PhotoSort::OldestFirst => {
                out.sort_by(|a, b| a.taken_secs.cmp(&b.taken_secs).then(a.name.cmp(&b.name)))
            }
            PhotoSort::Name => {
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            }
            PhotoSort::LargestFirst => out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes)),
            PhotoSort::Rating => out.sort_by(|a, b| {
                b.rating
                    .min(5)
                    .cmp(&a.rating.min(5))
                    .then(b.taken_secs.cmp(&a.taken_secs))
            }),
        }
        out
    }

    /// All albums for the Albums surface: All Photos, Favorites and
    /// Top Rated (only when non-empty), one per folder, one per
    /// month taken (newest first), then user albums.
    pub fn albums(&self) -> Vec<Album> {
        let mut albums = Vec::new();
        let taken: std::collections::HashMap<u64, i64> =
            self.photos.iter().map(|p| (p.id, p.taken_secs)).collect();
        let by_newest = |ids: &mut Vec<u64>, _photos: &[PhotoEntry]| {
            ids.sort_by(|a, b| taken.get(b).unwrap_or(&0).cmp(taken.get(a).unwrap_or(&0)));
        };
        let mut all: Vec<u64> = self.photos.iter().map(|p| p.id).collect();
        by_newest(&mut all, &self.photos);
        albums.push(Album {
            name: "All Photos".into(),
            kind: AlbumKind::AllPhotos,
            photo_ids: all,
        });
        let mut favorites: Vec<u64> = self
            .photos
            .iter()
            .filter(|p| p.favorite)
            .map(|p| p.id)
            .collect();
        if !favorites.is_empty() {
            by_newest(&mut favorites, &self.photos);
            albums.push(Album {
                name: "Favorites".into(),
                kind: AlbumKind::Favorites,
                photo_ids: favorites,
            });
        }
        let mut top: Vec<u64> = self
            .photos
            .iter()
            // A forged rating past the 5-star scale is
            // not a top-rated photo (query agrees).
            .filter(|p| (4..=5).contains(&p.rating))
            .map(|p| p.id)
            .collect();
        if !top.is_empty() {
            by_newest(&mut top, &self.photos);
            albums.push(Album {
                name: "Top Rated".into(),
                kind: AlbumKind::TopRated,
                photo_ids: top,
            });
        }
        // Folders, alphabetical: one per folder *path*.
        // Keying by basename merged /a/Coast and /b/Coast
        // into one album; qualify the name when basenames
        // collide so albums stay unambiguous.
        let mut folders: BTreeMap<PathBuf, Vec<u64>> = BTreeMap::new();
        for p in &self.photos {
            let parent = p
                .path
                .parent()
                .map(|d| normalized_path(d))
                .unwrap_or_else(|| PathBuf::from("Library"));
            folders.entry(parent).or_default().push(p.id);
        }
        // Folder names are filesystem-controlled display
        // text: sanitise like PhotoEntry::folder does (the
        // raw basename carried bidi overrides into the
        // Albums surface). Collisions are case-insensitive
        // (album identity is) and include smart, month and
        // user album names, whenever they were created:
        // two albums sharing a name make lookup ambiguous.
        let clean_name = |raw: &str| -> String {
            let cleaned: String = raw
                .chars()
                .filter(|c| !is_forbidden_text_char(*c))
                .collect();
            // Trim: "Coast" and "Coast " folders produced
            // visually identical album names, and
            // "Favorites " evaded reserved qualification.
            if cleaned.trim().is_empty() {
                "Library".to_string()
            } else {
                cleaned.trim().to_string()
            }
        };
        let mut reserved: std::collections::HashSet<String> =
            ["all photos", "favorites", "top rated", "undated"]
                .into_iter()
                .map(str::to_string)
                .collect();
        for album in &self.user_albums {
            reserved.insert(album.name.trim().to_lowercase());
        }
        for p in &self.photos {
            if p.taken_secs > 0 {
                let (year, month) = year_month(p.taken_secs);
                reserved.insert(format!("{} {}", month_name(month), year).to_lowercase());
            }
        }
        let mut basename_counts: HashMap<String, usize> = HashMap::new();
        for parent in folders.keys() {
            let base = clean_name(
                &parent
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Library".to_string()),
            );
            *basename_counts.entry(base.to_lowercase()).or_default() += 1;
        }
        for (parent, mut ids) in folders {
            by_newest(&mut ids, &self.photos);
            let base = clean_name(
                &parent
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Library".to_string()),
            );
            let collides = basename_counts
                .get(&base.to_lowercase())
                .copied()
                .unwrap_or(0)
                > 1
                || reserved.contains(&base.to_lowercase());
            let name = if collides {
                format!("{base} ({})", clean_name(&parent.display().to_string()))
            } else {
                base
            };
            albums.push(Album {
                name,
                kind: AlbumKind::Folder,
                photo_ids: ids,
            });
        }
        // Months, newest first; undated last.
        let mut months: BTreeMap<(i64, u32), Vec<u64>> = BTreeMap::new();
        let mut undated: Vec<u64> = Vec::new();
        for p in &self.photos {
            if p.taken_secs <= 0 {
                undated.push(p.id);
            } else {
                months
                    .entry(year_month(p.taken_secs))
                    .or_default()
                    .push(p.id);
            }
        }
        for ((year, month), mut ids) in months.into_iter().rev() {
            by_newest(&mut ids, &self.photos);
            // A user album created before any dated photo
            // arrived may already hold this month's name.
            let label = format!("{} {}", month_name(month), year);
            let name = if self
                .user_albums
                .iter()
                .any(|a| a.name.trim().to_lowercase() == label.to_lowercase())
            {
                format!("{label} (month)")
            } else {
                label
            };
            albums.push(Album {
                name,
                kind: AlbumKind::Month,
                photo_ids: ids,
            });
        }
        if !undated.is_empty() {
            albums.push(Album {
                name: "Undated".into(),
                kind: AlbumKind::Month,
                photo_ids: undated,
            });
        }
        albums.extend(self.user_albums.iter().cloned());
        // Final uniqueness pass: a folder literally named
        // like another folder's qualified name (or a month
        // qualifier colliding with a folder) still produced
        // two albums sharing one name. User album names are
        // identity (lookup verbs key on them), so a derived
        // album that collides with one created earlier --
        // e.g. user "Coast (/a/Coast)" before the colliding
        // Coast folders arrived -- yields, never the user
        // album: its displayed name must round-trip.
        let user_names: std::collections::HashSet<String> = albums
            .iter()
            .filter(|a| matches!(a.kind, AlbumKind::User))
            .map(|a| a.name.trim().to_lowercase())
            .collect();
        let mut seen_names: std::collections::HashSet<String> = Default::default();
        let mut seen_user: std::collections::HashSet<String> = Default::default();
        for album in &mut albums {
            let key = album.name.trim().to_lowercase();
            let is_user = matches!(album.kind, AlbumKind::User);
            let collides = if is_user {
                !seen_user.insert(key.clone())
            } else {
                seen_names.contains(&key) || user_names.contains(&key)
            };
            if collides {
                let mut n = 2usize;
                loop {
                    let candidate = format!("{} ({n})", album.name.trim());
                    let candidate_key = candidate.trim().to_lowercase();
                    if !seen_names.contains(&candidate_key) && !user_names.contains(&candidate_key)
                    {
                        seen_names.insert(candidate_key);
                        album.name = candidate;
                        break;
                    }
                    n += 1;
                }
            } else {
                seen_names.insert(key);
            }
        }
        albums
    }

    /// Names a user album may not take: the static smart
    /// albums plus every current folder/month album name —
    /// a user "Coast" beside folder "Coast" made name
    /// lookup ambiguous exactly like a user "Favorites".
    fn album_name_reserved(&self, name: &str) -> bool {
        if ["All Photos", "Favorites", "Top Rated", "Undated"]
            .iter()
            .any(|r| r.to_lowercase() == name.to_lowercase())
        {
            return true;
        }
        // Folder albums: the qualified name used when
        // basenames collide (`Coast (/a/Coast)`) is taken
        // exactly like the bare basename.
        let mut folders: std::collections::BTreeMap<PathBuf, ()> = Default::default();
        for p in &self.photos {
            let parent = p
                .path
                .parent()
                .map(|d| normalized_path(d))
                .unwrap_or_else(|| PathBuf::from("Library"));
            folders.entry(parent).or_default();
        }
        // Mirror albums(): cleaned names, case-insensitive
        // collision counts. Counting raw basenames let a
        // user album take the qualified name albums()
        // produces for case-variant / bidi-parent folders.
        let clean_name = |raw: &str| -> String {
            let cleaned: String = raw
                .chars()
                .filter(|c| !is_forbidden_text_char(*c))
                .collect();
            // Trim: "Coast" and "Coast " folders produced
            // visually identical album names, and
            // "Favorites " evaded reserved qualification.
            if cleaned.trim().is_empty() {
                "Library".to_string()
            } else {
                cleaned.trim().to_string()
            }
        };
        // Precompute the month/user name sets once: the
        // per-folder loop scanned every photo (format! +
        // to_lowercase each) and every user album, making
        // one create_album folders x photos.
        let name_lower = name.to_lowercase();
        let mut month_names: std::collections::HashSet<String> = Default::default();
        for p in &self.photos {
            if p.taken_secs > 0 {
                let (year, month) = year_month(p.taken_secs);
                month_names.insert(format!("{} {}", month_name(month), year).to_lowercase());
            }
        }
        let user_names: std::collections::HashSet<String> = self
            .user_albums
            .iter()
            .map(|a| a.name.trim().to_lowercase())
            .collect();
        let bases: Vec<(PathBuf, String)> = folders
            .into_keys()
            .map(|parent| {
                let base = clean_name(
                    &parent
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "Library".to_string()),
                );
                (parent, base)
            })
            .collect();
        let mut basename_counts: HashMap<String, usize> = HashMap::new();
        for (_, base) in &bases {
            *basename_counts.entry(base.to_lowercase()).or_default() += 1;
        }
        for (parent, base) in &bases {
            let base_lower = base.to_lowercase();
            // Mirror albums(): reserved smart/month/user
            // names also force qualification.
            let reserved_base = ["all photos", "favorites", "top rated", "undated"]
                .contains(&base_lower.as_str())
                || user_names.contains(&base_lower)
                || month_names.contains(&base_lower);
            let qualified =
                if basename_counts.get(&base_lower).copied().unwrap_or(0) > 1 || reserved_base {
                    format!("{base} ({})", clean_name(&parent.display().to_string()))
                } else {
                    base.clone()
                };
            if base_lower == name_lower || qualified.to_lowercase() == name_lower {
                return true;
            }
        }
        // Month albums exist only for dated photos; a
        // pre-1970 photo is Undated, so its civil month
        // name is not reserved.
        month_names.contains(&name_lower)
    }

    /// Create a user album; duplicate names (case-insensitive) are
    /// rejected so the Albums surface stays unambiguous.
    pub fn create_album(&mut self, name: &str) -> bool {
        // Check before trim: U+2028/U+2029 are whitespace
        // to trim() but forbidden display text.
        if has_forbidden_text(name) {
            return false;
        }
        let name = name.trim();
        let reserved = self.album_name_reserved(name);
        if name.is_empty()
            || has_forbidden_text(name)
            || reserved
            || name.chars().count() > 128
            || self.user_albums.len() >= MAX_LIBRARY_ALBUMS
            || self
                .user_albums
                .iter()
                .any(|a| a.name.to_lowercase() == name.to_lowercase())
        {
            return false;
        }
        self.user_albums.push(Album {
            name: name.to_string(),
            kind: AlbumKind::User,
            photo_ids: Vec::new(),
        });
        true
    }

    pub fn add_to_album(&mut self, album_name: &str, photo_id: u64) -> bool {
        if self.get(photo_id).is_none() {
            return false;
        }
        match self
            .user_albums
            .iter_mut()
            .find(|a| a.name.to_lowercase() == album_name.trim().to_lowercase())
        {
            Some(album) => {
                // Member cap matches the sidecar loader, so
                // curation can never serialize into a sidecar
                // the next load would truncate/reject.
                if album.photo_ids.contains(&photo_id) || album.photo_ids.len() >= MAX_ALBUM_MEMBERS
                {
                    return false;
                }
                album.photo_ids.push(photo_id);
                true
            }
            None => false,
        }
    }

    pub fn remove_from_album(&mut self, album_name: &str, photo_id: u64) -> bool {
        match self
            .user_albums
            .iter_mut()
            .find(|a| a.name.to_lowercase() == album_name.trim().to_lowercase())
        {
            Some(album) => {
                let before = album.photo_ids.len();
                album.photo_ids.retain(|p| *p != photo_id);
                album.photo_ids.len() != before
            }
            None => false,
        }
    }

    pub fn delete_album(&mut self, album_name: &str) -> bool {
        let before = self.user_albums.len();
        self.user_albums
            .retain(|a| a.name.to_lowercase() != album_name.trim().to_lowercase());
        self.user_albums.len() != before
    }

    /// Tag cloud: (tag, count), most-used first.
    pub fn tags(&self) -> Vec<(String, usize)> {
        // First-seen casing is the display tag; empty or
        // control-laden forged tags are not cloud entries.
        let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
        let mut seen: HashSet<(u64, String)> = HashSet::new();
        for p in &self.photos {
            for tag in &p.tags {
                let tag = tag.trim();
                if tag.is_empty() || has_forbidden_text(tag) {
                    continue;
                }
                let key = tag.to_lowercase();
                if seen.insert((p.id, key.clone())) {
                    counts.entry(key).or_insert_with(|| (tag.to_string(), 0)).1 += 1;
                }
            }
        }
        let mut out: Vec<(String, usize)> = counts.into_values().collect();
        out.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
        });
        out
    }

    /// Library totals for the status line.
    pub fn totals(&self) -> (usize, u64, usize) {
        (
            self.photos.len(),
            self.photos
                .iter()
                .map(|p| p.size_bytes)
                .fold(0u64, u64::saturating_add),
            self.photos.iter().filter(|p| p.favorite).count(),
        )
    }
}

enum SidecarRecord {
    Photo {
        path: PathBuf,
        favorite: bool,
        rating: u8,
        tags: Vec<String>,
    },
    Album {
        name: String,
        members: Vec<PathBuf>,
    },
}

/// Parse + structurally validate a library sidecar. See
/// [`PhotoLibrary::validate_sidecar_text`] for the contract.
/// Allocation is bounded by the caller's bounded read (4 MiB)
/// plus the caps enforced here.
fn parse_sidecar(text: &str) -> Result<Vec<SidecarRecord>, String> {
    // Byte cap in the parser itself, not only in callers'
    // bounded reads (public validate/apply take raw text).
    if text.len() as u64 > crate::safeio::MAX_LIBRARY_SIDECAR_BYTES {
        return Err("library sidecar: exceeds size cap".into());
    }
    // Canonical form only: the writer emits LF endings and
    // escapes control/bidi path bytes as \xNN. Raw CR
    // (CRLF), ESC or bidi in the text is a sidecar no
    // writer produced.
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || matches!(
                c,
                '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
                    | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    }) {
        return Err("library sidecar: non-canonical control/bidi text".into());
    }
    fn unesc_path(s: &str) -> Result<PathBuf, String> {
        // Inverse of the writer's esc_path: \t \n \r \\
        // plus \xNN byte escapes for non-UTF8 Unix paths.
        let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('t') => bytes.push(b'\t'),
                    Some('n') => bytes.push(b'\n'),
                    Some('r') => bytes.push(b'\r'),
                    Some('\\') => bytes.push(b'\\'),
                    Some('x') => {
                        // Canonical \xNN only: lowercase hex,
                        // and only for bytes the writer escapes
                        // (printable ASCII rides raw, tab/LF/CR
                        // have letter escapes).
                        let hi_c = chars.next();
                        let lo_c = chars.next();
                        let hex = |c: Option<char>| {
                            c.filter(|c| c.is_ascii_digit() || ('a'..='f').contains(c))
                                .and_then(|c| c.to_digit(16))
                        };
                        match (hex(hi_c), hex(lo_c)) {
                            (Some(hi), Some(lo)) => {
                                let byte = (hi * 16 + lo) as u8;
                                if (0x20..=0x7e).contains(&byte)
                                    || matches!(byte, b'\t' | b'\n' | b'\r')
                                {
                                    return Err("library sidecar: non-canonical escape".into());
                                }
                                bytes.push(byte);
                            }
                            _ => return Err("library sidecar: invalid escape".into()),
                        }
                    }
                    _ => return Err("library sidecar: invalid escape".into()),
                }
            } else {
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
        }
        #[cfg(not(unix))]
        {
            String::from_utf8(bytes)
                .map(PathBuf::from)
                .map_err(|_| "library sidecar: non-UTF8 path".to_string())
        }
    }
    fn unesc(s: &str) -> Result<String, String> {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    _ => return Err("library sidecar: invalid escape".into()),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    }
    let mut lines = text.lines();
    match lines.next() {
        Some("crabby-library 1") => {}
        _ => return Err("library sidecar: bad header/version".into()),
    }
    let mut records = Vec::new();
    let mut seen_photos: std::collections::HashSet<PathBuf> = Default::default();
    let mut seen_albums: std::collections::HashSet<String> = Default::default();
    for (lineno, line) in lines.enumerate() {
        if lineno >= MAX_SIDECAR_LINES {
            return Err("library sidecar: too many records".into());
        }
        if line.is_empty() {
            return Err("library sidecar: empty record".into());
        }
        // Field-count cap BEFORE materializing fields: one
        // line of millions of tabs amplified a 4 MiB sidecar
        // into ~150 MB of field vectors before rejection.
        // The widest valid record is an album at member cap.
        if line.matches('\t').count() > 1 + MAX_ALBUM_MEMBERS {
            return Err("library sidecar: too many fields".into());
        }
        let raw_fields: Vec<&str> = line.split('\t').collect();
        if raw_fields.iter().any(|f| f.len() > MAX_SIDECAR_FIELD_BYTES) {
            return Err("library sidecar: field too long".into());
        }
        // Path fields (photo path, album members) carry
        // \xNN byte escapes the text unescaper rejects;
        // they are decoded by unesc_path below, so keep
        // them raw here.
        let fields: Vec<String> = raw_fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let is_path =
                    (raw_fields[0] == "photo" && i == 1) || (raw_fields[0] == "album" && i >= 2);
                if is_path {
                    Ok(f.to_string())
                } else {
                    unesc(f)
                }
            })
            .collect::<Result<_, _>>()?;
        match fields.first().map(String::as_str) {
            Some("photo") => {
                if fields.len() < 4 || fields.len() > 4 + MAX_PHOTO_TAGS {
                    return Err("library sidecar: bad photo record".into());
                }
                let path = unesc_path(raw_fields[1])?;
                if raw_fields[1].is_empty() || !seen_photos.insert(normalized_path(&path)) {
                    return Err("library sidecar: duplicate/empty photo path".into());
                }
                let favorite = match fields[2].as_str() {
                    "0" => false,
                    "1" => true,
                    _ => return Err("library sidecar: bad favorite flag".into()),
                };
                // Canonical single digit: `+5`/`05` are not
                // what the writer emits.
                let rating: u8 = match fields[3].as_str() {
                    "0" => 0,
                    "1" => 1,
                    "2" => 2,
                    "3" => 3,
                    "4" => 4,
                    "5" => 5,
                    _ => return Err("library sidecar: bad rating".into()),
                };
                let mut seen_tags: std::collections::HashSet<String> = Default::default();
                for tag in &fields[4..] {
                    if tag.trim() != tag.as_str()
                        || tag.is_empty()
                        || has_forbidden_text(tag)
                        || tag.chars().count() > 128
                        || !seen_tags.insert(tag.to_lowercase())
                    {
                        return Err("library sidecar: bad tag".into());
                    }
                }
                records.push(SidecarRecord::Photo {
                    path,
                    favorite,
                    rating,
                    tags: fields[4..].to_vec(),
                });
            }
            Some("album") => {
                if fields.len() < 2 || fields.len() > 2 + MAX_ALBUM_MEMBERS {
                    return Err("library sidecar: bad album record".into());
                }
                let name = &fields[1];
                if name.trim() != name.as_str()
                    || name.is_empty()
                    || has_forbidden_text(name)
                    || name.chars().count() > 128
                    || !seen_albums.insert(name.to_lowercase())
                {
                    return Err("library sidecar: bad/duplicate album name".into());
                }
                if seen_albums.len() > MAX_LIBRARY_ALBUMS {
                    return Err("library sidecar: too many albums".into());
                }
                let mut seen_members: std::collections::HashSet<PathBuf> = Default::default();
                let mut members = Vec::new();
                for raw in &raw_fields[2..] {
                    let member = unesc_path(raw)?;
                    if raw.is_empty() || !seen_members.insert(normalized_path(&member)) {
                        return Err("library sidecar: bad/duplicate album member".into());
                    }
                    members.push(member);
                }
                records.push(SidecarRecord::Album {
                    name: name.clone(),
                    members,
                });
            }
            _ => return Err("library sidecar: unknown record".into()),
        }
    }
    Ok(records)
}

/// (year, month 1..=12) in UTC from Unix seconds, via the
/// civil-from-days algorithm (no date crate).
pub fn year_month(secs: i64) -> (i64, u32) {
    // i128 intermediates: extreme timestamps overflowed
    // the i64 civil-from-days arithmetic.
    let days = (secs as i128).div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y.clamp(i64::MIN as i128, i64::MAX as i128) as i64, m as u32)
}

pub fn month_name(month: u32) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib() -> PhotoLibrary {
        let mut lib = PhotoLibrary::new();
        // 2026-01-01 and 2025-06-01 UTC, plus an undated shot.
        let mut a = PhotoEntry::new(PathBuf::from("/pics/Coast/dusk.jpg"), 1_767_225_600);
        a.favorite = true;
        a.rating = 5;
        a.tags = vec!["coast".into(), "sunset".into()];
        a.size_bytes = 4_000_000;
        let mut b = PhotoEntry::new(PathBuf::from("/pics/Coast/lagoon.jpg"), 1_767_225_600);
        b.rating = 4;
        b.tags = vec!["coast".into()];
        let c = PhotoEntry::new(PathBuf::from("/pics/Alps/peak.jpg"), 1_749_945_600);
        let d = PhotoEntry::new(PathBuf::from("/pics/scan.jpg"), 0);
        lib.insert(a);
        lib.insert(b);
        lib.insert(c);
        lib.insert(d);
        lib
    }

    #[test]
    fn albums_group_folders_months_and_smart() {
        let lib = lib();
        let albums = lib.albums();
        let names: Vec<&str> = albums.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names[0], "All Photos");
        assert!(names.contains(&"Favorites"));
        assert!(names.contains(&"Top Rated"));
        assert!(names.contains(&"Coast"));
        assert!(names.contains(&"Alps"));
        assert!(names.contains(&"Undated"));
        // A December 2025/2026 month album exists (exact year from
        // the injected timestamp, not the wall clock).
        assert!(names.iter().any(|n| n.starts_with("January")));
        let coast = albums.iter().find(|a| a.name == "Coast").unwrap();
        assert_eq!(coast.photo_ids.len(), 2);
        assert!(coast.cover().is_some());
        assert_eq!(coast.count_label(), "2 photos");
    }

    #[test]
    fn insert_dedupes_and_user_albums_curate() {
        let mut lib = lib();
        let again = PhotoEntry::new(PathBuf::from("/pics/Coast/dusk.jpg"), 0);
        let id = lib.insert(again);
        assert_eq!(lib.len(), 4);
        assert!(lib.create_album("Best of 2026"));
        assert!(!lib.create_album("best of 2026")); // duplicate name
        assert!(lib.add_to_album("Best of 2026", id));
        assert!(!lib.add_to_album("Best of 2026", id)); // already in
        assert!(!lib.add_to_album("Nope", id));
        assert!(lib.remove_from_album("Best of 2026", id));
        assert!(lib.delete_album("Best of 2026"));
        // Removing a photo prunes it from user albums.
        assert!(lib.create_album("Keepers"));
        assert!(lib.add_to_album("Keepers", id));
        assert!(lib.remove(id));
        let keepers = lib
            .albums()
            .into_iter()
            .find(|a| a.name == "Keepers")
            .unwrap();
        assert!(keepers.photo_ids.is_empty());
    }

    #[test]
    fn search_facets_tags_and_sort() {
        let mut lib = lib();
        let hits = lib.search(&PhotoQuery::text("coast sunset"));
        assert_eq!(hits.len(), 1);
        let hits = lib.search(&PhotoQuery {
            favorites_only: true,
            ..PhotoQuery::default()
        });
        assert_eq!(hits.len(), 1);
        let hits = lib.search(&PhotoQuery {
            min_rating: 4,
            sort: PhotoSort::Rating,
            ..PhotoQuery::default()
        });
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].rating, 5);
        let id = hits[1].id;
        assert!(lib.add_tag(id, "Sunset"));
        assert!(!lib.add_tag(id, "sunset")); // case-insensitive dupe
        let tags = lib.tags();
        assert_eq!(tags[0], ("coast".to_string(), 2));
        assert!(lib.set_rating(id, 9));
        assert_eq!(lib.get(id).unwrap().rating, 5); // clamped
        assert_eq!(lib.totals().0, 4);
    }

    #[test]
    fn sidecar_round_trips_curation_and_tolerates_stale_paths() {
        let mut lib = lib();
        assert!(lib.create_album("Keepers"));
        let dusk = lib.photos()[0].id;
        assert!(lib.add_to_album("Keepers", dusk));
        let text = lib.to_sidecar();
        assert!(text.starts_with("crabby-library 1\n"));
        // Fresh catalog over the same paths, plus a stale record.
        let mut fresh = PhotoLibrary::new();
        for p in lib.photos() {
            let mut e = PhotoEntry::new(p.path.clone(), p.taken_secs);
            e.size_bytes = p.size_bytes;
            fresh.insert(e);
        }
        let stale = format!("{text}photo\t/gone/nope.jpg\t1\t5\tghost\n");
        assert_eq!(fresh.apply_sidecar(&stale), 2);
        // Structurally invalid sidecars reject whole and leave
        // the library untouched (no partial apply + clobber).
        let bogus = format!("{text}bogus line\n");
        assert!(fresh.apply_sidecar_checked(&bogus).is_err());
        assert_eq!(fresh.apply_sidecar(&bogus), 0);
        assert!(fresh.photos()[0].favorite, "prior state intact");
        assert!(fresh.photos()[0].favorite);
        assert_eq!(fresh.photos()[0].rating, 5);
        assert_eq!(fresh.photos()[0].tags, vec!["coast", "sunset"]);
        let keepers = fresh
            .user_albums()
            .iter()
            .find(|a| a.name == "Keepers")
            .unwrap();
        assert_eq!(keepers.photo_ids.len(), 1);
        // Wrong version is a no-op, not a panic.
        assert_eq!(fresh.apply_sidecar("crabby-library 99\n"), 0);
        assert!(fresh.apply_sidecar_checked("crabby-library 99\n").is_err());
        // Each structural violation rejects: bad flag/rating,
        // duplicate record, invalid escape, unknown record,
        // over-long field, duplicate tag (case-insensitive).
        for bad in [
            "crabby-library 1\nphoto\t/a.jpg\tyes\t5\n",
            "crabby-library 1\nphoto\t/a.jpg\t1\t9\n",
            "crabby-library 1\nphoto\t/a.jpg\t1\t5\nphoto\t/a.jpg\t0\t0\n",
            "crabby-library 1\nphoto\t/a\\q.jpg\t1\t5\n",
            "crabby-library 1\nfuture\t/a.jpg\n",
            "crabby-library 1\nphoto\t/a.jpg\t1\t5\tCoast\tcoast\n",
            "crabby-library 1\nalbum\tKeepers\nalbum\tkeepers\n",
            "crabby-library 1\n\n",
        ] {
            assert!(PhotoLibrary::validate_sidecar_text(bad).is_err(), "{bad:?}");
        }
        let long_field = format!("crabby-library 1\nphoto\t/{}\t1\t5\n", "x".repeat(5000));
        assert!(PhotoLibrary::validate_sidecar_text(&long_field).is_err());
        // An album with >254 members round-trips whole (the old
        // 256-field take truncated it silently).
        let mut big = PhotoLibrary::new();
        let mut ids = Vec::new();
        for i in 0..300 {
            ids.push(big.insert(PhotoEntry::new(PathBuf::from(format!("/pics/{i}.jpg")), 0)));
        }
        assert!(big.create_album("Many"));
        for id in ids {
            assert!(big.add_to_album("Many", id));
        }
        let text = big.to_sidecar();
        assert!(PhotoLibrary::validate_sidecar_text(&text).is_ok());
        let mut back = PhotoLibrary::new();
        for p in big.photos() {
            back.insert(PhotoEntry::new(p.path.clone(), 0));
        }
        back.apply_sidecar_checked(&text).unwrap();
        assert_eq!(back.user_albums()[0].photo_ids.len(), 300);
        // remove_tag is case-insensitive.
        let id = fresh.photos()[0].id;
        assert!(fresh.remove_tag(id, "SUNSET"));
        assert!(!fresh.remove_tag(id, "sunset"));
    }

    #[test]
    fn year_month_known_dates() {
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(1_767_225_600), (2026, 1)); // 2026-01-01 UTC
        assert_eq!(month_name(12), "December");
    }
}
