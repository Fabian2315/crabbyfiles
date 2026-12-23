//! Gallery discovery: the images beside the opened file (or inside
//! the opened folder), in natural filename order so `img2` sorts
//! before `img10` the way every photo app presents a camera roll.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

/// Extensions the own-engine decoders actually support (`render`
/// plus the viewer's own TIFF decoder). AVIF/HEIC are deliberately
/// absent: listing a file we cannot decode would be a broken
/// promise in the filmstrip.
pub const IMAGE_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "jfif", "gif", "webp", "bmp", "ppm", "pgm", "pbm", "pnm", "tif", "tiff",
    "svg", "qoi", "tga", "icb", "vda", "vst", "ico", "cur", "pam", "pfm", "ff", "pcx",
];

pub fn is_image_path(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        return IMAGE_EXTS.contains(&ext.to_ascii_lowercase().as_str());
    }
    // A file literally named ".jpg" has no Path
    // extension; it is still an image file in its folder.
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix('.'))
        .map(|ext| IMAGE_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Case-insensitive natural ordering: digit runs compare by value,
/// everything else by lowercase char. Ties break on the raw string
/// so the order is total and stable across filesystems.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    // Compare the full lowercase expansion: İ folds to
    // i + combining dot, and comparing only the first
    // folded char made the combining mark the next
    // compared character instead of the real one.
    let (mut ai, mut bi) = (
        a.chars().flat_map(|c| c.to_lowercase()).peekable(),
        b.chars().flat_map(|c| c.to_lowercase()).peekable(),
    );
    loop {
        match (ai.peek(), bi.peek()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&ca), Some(&cb)) => {
                if ca.is_ascii_digit() && cb.is_ascii_digit() {
                    let na = take_number(&mut ai);
                    let nb = take_number(&mut bi);
                    match na.cmp(&nb) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                let ord = ca.cmp(&cb);
                if ord != Ordering::Equal {
                    return ord;
                }
                ai.next();
                bi.next();
            }
        }
    }
}

fn take_number(chars: &mut std::iter::Peekable<impl Iterator<Item = char>>) -> (usize, String) {
    let mut digits = String::new();
    while let Some(&c) = chars.peek() {
        if !c.is_ascii_digit() {
            break;
        }
        digits.push(c);
        chars.next();
    }
    // Compare by significant length first, then lexically: exact for
    // arbitrarily long digit runs, no integer overflow.
    let trimmed = digits.trim_start_matches('0');
    (trimmed.len(), trimmed.to_string())
}

fn sort_paths(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| {
        natural_cmp(
            &a.file_name().unwrap_or_default().to_string_lossy(),
            &b.file_name().unwrap_or_default().to_string_lossy(),
        )
        .then_with(|| a.cmp(b))
    });
}

/// Gallery cap, matching the agent facade's MAX_GALLERY.
pub const MAX_GALLERY: usize = 5000;
/// Directory entries examined per scan, so a huge/hostile
/// folder cannot force unbounded iteration/allocation.
pub const MAX_DIR_ENTRIES: usize = 100_000;

/// Images in `dir` (non-recursive), naturally sorted, capped
/// at [`MAX_GALLERY`]. Returns `(paths, truncated)` — callers
/// surface truncation honestly in status. Unreadable entries
/// are skipped, never fatal.
pub fn scan_dir_capped(dir: &Path) -> (Vec<PathBuf>, bool) {
    let (mut out, mut truncated) = scan_dir_sorted(dir);
    if out.len() > MAX_GALLERY {
        truncated = true;
        out.truncate(MAX_GALLERY);
    }
    (out, truncated)
}

/// All images in `dir`, naturally sorted, bounded by the
/// examined-entry cap. Collect-then-sort-then-truncate (in
/// the caller) keeps the capped gallery deterministic: the
/// old cap-while-iterating kept an arbitrary filesystem-order
/// subset of a large folder.
fn scan_dir_sorted(dir: &Path) -> (Vec<PathBuf>, bool) {
    // Store names only until sorted: 100k full paths each
    // repeating a long directory prefix was ~100 MB of
    // allocation before the 5k gallery cap applied.
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    let mut truncated = false;
    // An unreadable/missing directory is an incomplete
    // scan, not an empty complete one: callers surface
    // `truncated` as "could not look at everything".
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => Some(entries),
        Err(_) => {
            truncated = true;
            None
        }
    };
    if let Some(entries) = entries {
        for (examined, entry) in entries.enumerate() {
            if examined >= MAX_DIR_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(entry) = entry else { continue };
            let p = entry.path();
            if p.is_file() && is_image_path(&p) {
                names.push(entry.file_name());
            }
        }
    }
    names.sort_by(|a, b| {
        natural_cmp(&a.to_string_lossy(), &b.to_string_lossy()).then_with(|| a.cmp(b))
    });
    let out = names.iter().map(|n| dir.join(n)).collect();
    (out, truncated)
}

pub fn scan_dir(dir: &Path) -> Vec<PathBuf> {
    scan_dir_capped(dir).0
}

/// Resolve a launch target to `(gallery, start_index)`:
/// - a folder: its images, starting at the first;
/// - a file: its folder's images, starting at that file (the file is
///   included even if its extension is unusual, so an explicit open
///   is never silently dropped);
/// - anything else: empty gallery.
pub fn scan_gallery(target: &Path) -> (Vec<PathBuf>, usize) {
    let (paths, index, _) = scan_gallery_capped(target);
    (paths, index)
}

/// Like [`scan_gallery`], plus whether the folder scan hit
/// the gallery/entry cap (surfaced honestly in UI status).
pub fn scan_gallery_capped(target: &Path) -> (Vec<PathBuf>, usize, bool) {
    if target.is_dir() {
        let (paths, truncated) = scan_dir_capped(target);
        return (paths, 0, truncated);
    }
    if target.is_file() {
        // A bare filename's parent is "" (not None):
        // read_dir("") fails and the gallery silently
        // shrank to just the opened file.
        let parent = target
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (mut paths, mut truncated) = scan_dir_sorted(parent);
        let canon = target
            .canonicalize()
            .unwrap_or_else(|_| target.to_path_buf());
        // Exact path first: an earlier symlink alias to the
        // same inode must not steal the selection from the
        // file the user actually opened.
        let found = paths.iter().position(|p| p == target).or_else(|| {
            paths
                .iter()
                .position(|p| p.canonicalize().unwrap_or_else(|_| p.clone()) == canon)
        });
        let index = match found {
            Some(i) => i,
            None => {
                paths.push(target.to_path_buf());
                sort_paths(&mut paths);
                paths.iter().position(|p| p == target).unwrap_or(0)
            }
        };
        if paths.len() > MAX_GALLERY {
            truncated = true;
            if index >= MAX_GALLERY {
                // The explicitly opened file is never dropped
                // by the cap: it takes the last slot.
                let target_path = paths[index].clone();
                paths.truncate(MAX_GALLERY - 1);
                paths.push(target_path);
                return (paths, MAX_GALLERY - 1, truncated);
            }
            paths.truncate(MAX_GALLERY);
        }
        return (paths, index, truncated);
    }
    // A missing/non-file target is an incomplete scan, not
    // an empty complete one (same as an unreadable folder).
    (Vec::new(), 0, true)
}

/// Ordered gallery with wrap-around navigation.
#[derive(Clone, Debug, Default)]
pub struct Gallery {
    pub paths: Vec<PathBuf>,
    pub index: usize,
    /// Length of `paths` when it was last proven
    /// effective (distinct/capped) by `new`/`normalize`.
    /// Navigation trusted nothing and rebuilt the
    /// deduped gallery every step: one slideshow cycle
    /// over a capped gallery was quadratic. A direct
    /// same-length replacement of the public `paths`
    /// vec is not revalidated until its length changes
    /// or a new gallery is constructed.
    pub(crate) normalized_len: Option<usize>,
}

impl Gallery {
    pub fn new(paths: Vec<PathBuf>, index: usize) -> Self {
        // Empty and duplicate entries are not photos:
        // keeping them made len/current/navigation revisit
        // the same file (or no file) as distinct stops.
        // The selected photo's identity survives filtering.
        // An empty selected path has no identity: it
        // normalises to "." and stole the selection from
        // a real photo when "." was also present.
        let selected = paths
            .get(index)
            .filter(|p| !p.as_os_str().is_empty())
            .cloned();
        // Lexical-alias identity, as in recents/library:
        // /p/a.jpg, /p/./a.jpg and /p/x/../a.jpg are one
        // stop, not three.
        let mut seen: std::collections::HashSet<PathBuf> = Default::default();
        let mut paths: Vec<PathBuf> = paths
            .into_iter()
            .filter(|p| {
                !p.as_os_str().is_empty() && seen.insert(crate::library::normalized_path(p))
            })
            .collect();
        if paths.is_empty() {
            return Self {
                normalized_len: Some(paths.len()),
                paths,
                index: 0,
            };
        }
        let index = selected
            .and_then(|sel| {
                let sel = crate::library::normalized_path(&sel);
                paths
                    .iter()
                    .position(|p| crate::library::normalized_path(p) == sel)
            })
            .unwrap_or_else(|| index.min(paths.len() - 1));
        // The gallery cap holds however the gallery was
        // constructed, not only on the scan/agent paths; an
        // explicitly selected photo past the cap keeps the
        // last slot, as in scan_gallery_capped.
        if paths.len() > MAX_GALLERY {
            if index >= MAX_GALLERY {
                let selected = paths[index].clone();
                paths.truncate(MAX_GALLERY - 1);
                paths.push(selected);
                return Self {
                    normalized_len: Some(paths.len()),
                    paths,
                    index: MAX_GALLERY - 1,
                };
            }
            paths.truncate(MAX_GALLERY);
        }
        Self {
            normalized_len: Some(paths.len()),
            paths,
            index,
        }
    }
    /// Distinct non-empty photos, in order. `paths` is a
    /// public field: a forged vec of empties/duplicates
    /// must not navigate them as distinct stops, the
    /// same filtering `new` applies.
    fn effective(&self) -> Vec<&Path> {
        // Raw-spelling duplicates short-circuit before
        // normalized_path allocates: a duplicate-heavy
        // forged vec paid a PathBuf allocation + hash
        // per duplicate on every accessor.
        let mut seen: std::collections::HashSet<PathBuf> = Default::default();
        let mut seen_raw: std::collections::HashSet<&Path> = Default::default();
        self.paths
            .iter()
            .filter(|p| {
                !p.as_os_str().is_empty()
                    && seen_raw.insert(p.as_path())
                    && seen.insert(crate::library::normalized_path(p))
            })
            .map(|p| p.as_path())
            .collect()
    }
    /// The gallery every accessor/verb agrees on:
    /// distinct non-empty paths, capped at MAX_GALLERY
    /// with the selected photo preserved in the last
    /// slot (as `new` does). A forged literal bypassed
    /// the cap and raw indices disagreed with the
    /// effective list navigation uses.
    /// Selected photo identity: a raw index inside the
    /// vec names that entry (even if duplicates before
    /// it shift its effective position); past the vec it
    /// wraps over the effective list, as navigation did.
    fn selected(&self) -> Option<&Path> {
        if let Some(p) = self
            .paths
            .get(self.index)
            .filter(|p| !p.as_os_str().is_empty())
        {
            return Some(p.as_path());
        }
        let paths = self.effective();
        if paths.is_empty() {
            None
        } else {
            Some(paths[self.index % paths.len()])
        }
    }
    pub(crate) fn effective_paths(&self) -> Vec<PathBuf> {
        self.effective_paths_and_current().0
    }
    /// Effective paths and the selected position in them,
    /// from one effective pass: list/health/view verbs
    /// each rebuilt the deduped list two-three times,
    /// rescanning a duplicate-heavy forged vec per call.
    pub(crate) fn effective_paths_and_current(&self) -> (Vec<PathBuf>, usize) {
        let paths = self.effective();
        if paths.is_empty() {
            return (Vec::new(), 0);
        }
        let selected: &Path = match self
            .paths
            .get(self.index)
            .filter(|p| !p.as_os_str().is_empty())
        {
            Some(p) => p.as_path(),
            None => paths[self.index % paths.len()],
        };
        let sel = crate::library::normalized_path(selected);
        let selected_pos = paths
            .iter()
            .position(|p| crate::library::normalized_path(p) == sel)
            .unwrap_or(0);
        if paths.len() <= MAX_GALLERY {
            return (
                paths.iter().map(|p| p.to_path_buf()).collect(),
                selected_pos,
            );
        }
        let mut out: Vec<PathBuf> = paths[..MAX_GALLERY]
            .iter()
            .map(|p| p.to_path_buf())
            .collect();
        if selected_pos >= MAX_GALLERY {
            out.truncate(MAX_GALLERY - 1);
            out.push(paths[selected_pos].to_path_buf());
            return (out, MAX_GALLERY - 1);
        }
        (out, selected_pos)
    }
    /// Position of the selected photo in effective_paths.
    pub(crate) fn current_pos(&self) -> usize {
        self.effective_paths_and_current().1
    }
    /// Rewrite forged state to the effective gallery so
    /// index-based mutation lands on the listed photo.
    pub(crate) fn normalize(&mut self) {
        // Fast path: paths already proven effective at
        // this length by new/normalize and index in
        // range. Rebuilding the deduped list with
        // normalized_path allocations on every step made
        // one slideshow cycle over a capped gallery
        // quadratic.
        if self.normalized_len == Some(self.paths.len())
            && (self.paths.is_empty() && self.index == 0 || self.index < self.paths.len())
        {
            return;
        }
        // Single effective pass: current_pos +
        // effective_paths each rebuilt the deduped list,
        // making navigation over a capped gallery
        // quadratic with a large constant.
        let selected = self.selected().map(|p| crate::library::normalized_path(p));
        let paths = self.effective_paths();
        self.index = selected
            .and_then(|sel| {
                paths
                    .iter()
                    .position(|p| crate::library::normalized_path(p) == sel)
            })
            .unwrap_or(0);
        self.normalized_len = Some(paths.len());
        self.paths = paths;
    }
    pub fn len(&self) -> usize {
        self.effective_paths().len()
    }
    pub fn is_empty(&self) -> bool {
        // Early exit: effective() normalises/hashes the
        // whole forged vec to answer a yes/no question.
        !self.paths.iter().any(|p| !p.as_os_str().is_empty())
    }
    pub fn current(&self) -> Option<&Path> {
        // index is a public field: a forged value must
        // agree with navigation's normalised position,
        // not report no current photo while next/prev
        // step from somewhere.
        self.selected()
    }
    /// Advance with wrap; returns whether the selection changed.
    pub fn next(&mut self) -> bool {
        self.normalize();
        let len = self.paths.len();
        if len < 2 {
            return false;
        }
        // index is a public field: usize::MAX + 1 panicked.
        self.index = (self.index % len + 1) % len;
        true
    }
    pub fn prev(&mut self) -> bool {
        self.normalize();
        let len = self.paths.len();
        if len < 2 {
            return false;
        }
        self.index = (self.index % len + len - 1) % len;
        true
    }
    pub fn select(&mut self, index: usize) -> bool {
        self.normalize();
        let len = self.paths.len();
        if index >= len {
            return false;
        }
        if len > 0 && index == self.index % len {
            self.index = index;
            return false;
        }
        self.index = index;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_order() {
        let mut names = vec!["img10.jpg", "img2.jpg", "IMG1.jpg", "img02a.jpg", "a.jpg"];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            names,
            vec!["a.jpg", "IMG1.jpg", "img2.jpg", "img02a.jpg", "img10.jpg"]
        );
        assert_eq!(
            natural_cmp("x99999999999999999999", "x100000000000000000000"),
            Ordering::Less
        );
    }

    #[test]
    fn extensions() {
        assert!(is_image_path(Path::new("a.JPG")));
        assert!(is_image_path(Path::new("a.webp")));
        assert!(!is_image_path(Path::new("a.heic")));
        assert!(is_image_path(Path::new("a.TIF")));
        assert!(is_image_path(Path::new("scan.tiff")));
        assert!(!is_image_path(Path::new("a")));
    }

    #[test]
    fn navigation_wraps() {
        let mut g = Gallery::new(
            vec![
                PathBuf::from("a.png"),
                PathBuf::from("b.png"),
                PathBuf::from("c.png"),
            ],
            2,
        );
        assert!(g.next());
        assert_eq!(g.index, 0);
        assert!(g.prev());
        assert_eq!(g.index, 2);
        assert!(!g.select(2));
        assert!(!g.select(9));
        let mut one = Gallery::new(vec![PathBuf::from("a.png")], 0);
        assert!(!one.next() && !one.prev());
    }

    #[test]
    fn scan_folder_and_file() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["img10.png", "img2.png", "notes.txt", "img1.jpg"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        let (paths, index) = scan_gallery(&dir);
        let names: Vec<String> = paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["img1.jpg", "img2.png", "img10.png"]);
        assert_eq!(index, 0);
        let (paths, index) = scan_gallery(&dir.join("img2.png"));
        assert_eq!(paths.len(), 3);
        assert_eq!(index, 1);
        // Explicit open of an unusual extension is still honoured.
        let (paths, index) = scan_gallery(&dir.join("notes.txt"));
        assert_eq!(paths.len(), 4);
        assert_eq!(paths[index].file_name().unwrap(), "notes.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
