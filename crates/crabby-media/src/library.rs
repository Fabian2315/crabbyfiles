//! Library: recursive folder scan, in-memory catalog, search/filter,
//! and album/artist grouping. Scanning is synchronous in P1 (callers
//! can run it on a worker thread); by default it never follows
//! symlinks found inside a scanned tree (files or directories —
//! counted in [`ScanReport::skipped_symlinks`], so a planted link
//! cannot pull files from outside the roots the user chose; an
//! explicitly named root itself may be a symlink). With
//! `follow_symlinks` on (user setting) links are followed with a
//! canonical-directory cycle guard. Depth, entries scanned, and
//! files collected are capped; per-entry errors are reported as
//! counts instead of failing the whole scan.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use crate::subtitles::{discover_embedded, discover_sidecars};
use crate::track::{classify_path, MediaKind, Track};

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub max_depth: usize,
    /// Read ID3/FLAC tags + durations (slower, richer). Off = filename
    /// metadata only.
    pub probe_tags: bool,
    pub attach_subtitles: bool,
    pub include_hidden: bool,
    /// Follow symlinks inside the tree (default off; cycle-
    /// guarded by canonical directory identity).
    pub follow_symlinks: bool,
    /// Hard cap on files collected in one scan, so pointing the
    /// scanner (or an agent) at a huge tree cannot run unbounded.
    pub max_files: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 12,
            probe_tags: true,
            attach_subtitles: true,
            include_hidden: false,
            follow_symlinks: false,
            max_files: 100_000,
        }
    }
}

/// Hard ceilings applied to [`ScanOptions`] regardless of
/// caller values, so no caller (or agent) can request an
/// unbounded walk.
pub const MAX_SCAN_DEPTH: usize = 32;
pub const MAX_SCAN_FILES: usize = 1_000_000;
/// Entries examined per scan (media or not) before the walk
/// stops and reports `truncated`.
pub const MAX_SCAN_ENTRIES: usize = 2_000_000;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanReport {
    pub audio: usize,
    pub video: usize,
    pub skipped_non_media: usize,
    /// Symlinks inside the tree, never followed.
    pub skipped_symlinks: usize,
    pub errors: usize,
    pub duplicates: usize,
    /// True when a cap (`max_files` / entries / depth)
    /// stopped collection early; the catalog may be
    /// incomplete.
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Library {
    tracks: Vec<Track>,
    next_id: u64,
}

impl Library {
    pub fn new() -> Self {
        Self {
            tracks: Vec::new(),
            next_id: 1,
        }
    }

    pub fn tracks(&self) -> &[Track] {
        &self.tracks
    }

    pub fn len(&self) -> usize {
        self.tracks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tracks.is_empty()
    }

    pub fn get(&self, id: u64) -> Option<&Track> {
        // Ids are assigned monotonically by `insert` and
        // `remove` retains order, so tracks stay id-sorted:
        // binary search, not a linear scan per lookup
        // (capture/restore look up every queued id).
        self.tracks
            .binary_search_by_key(&id, |t| t.id)
            .ok()
            .map(|i| &self.tracks[i])
    }

    pub fn count_kind(&self, kind: MediaKind) -> usize {
        self.tracks.iter().filter(|t| t.kind == kind).count()
    }

    /// Insert a fully-built track, assigning a fresh stable id.
    /// Returns the id. Duplicate paths are the caller's choice here;
    /// `scan` dedupes.
    pub fn insert(&mut self, mut track: Track) -> u64 {
        track.id = self.next_id;
        self.next_id += 1;
        let id = track.id;
        self.tracks.push(track);
        id
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.tracks.len();
        self.tracks.retain(|t| t.id != id);
        self.tracks.len() != before
    }

    /// Scan folders (recursively) into the library. Existing tracks
    /// are kept; paths already present are counted as duplicates.
    pub fn scan(&mut self, roots: &[PathBuf], options: &ScanOptions) -> ScanReport {
        let options = &ScanOptions {
            max_depth: options.max_depth.min(MAX_SCAN_DEPTH),
            max_files: options.max_files.min(MAX_SCAN_FILES),
            ..options.clone()
        };
        let mut report = ScanReport::default();
        // Dedupe on the lexically normalized path so the same
        // file reached as `a/./b.mp3`, `a/x/../b.mp3`, and
        // `a/b.mp3` (overlapping roots) enters once.
        let mut seen: HashSet<PathBuf> = self
            .tracks
            .iter()
            .map(|t| normalize_lexical(&t.path))
            .collect();
        let mut found: Vec<PathBuf> = Vec::new();
        let mut entries_scanned = 0usize;
        let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
        for root in roots {
            collect_media(
                root,
                0,
                options,
                &mut found,
                &mut report,
                &mut entries_scanned,
                &mut visited_dirs,
            );
        }
        // Deterministic catalog order regardless of filesystem order.
        found.sort();
        for path in found {
            if !seen.insert(normalize_lexical(&path)) {
                report.duplicates += 1;
                continue;
            }
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let track = if options.probe_tags {
                Track::probe(0, path, size)
            } else {
                Track::from_path(0, path, size)
            };
            let Some(mut track) = track else {
                report.errors += 1;
                continue;
            };
            if options.attach_subtitles && track.kind == MediaKind::Video {
                // Sidecars first (their cues actually parse),
                // then embedded Matroska/WebM tracks (text
                // cues extracted) and MP4 text tracks (listed;
                // cue extraction not implemented).
                track.subtitles = discover_sidecars(&track.path);
                track.subtitles.extend(discover_embedded(&track.path));
            }
            match track.kind {
                MediaKind::Audio => report.audio += 1,
                MediaKind::Video => report.video += 1,
            }
            self.insert(track);
        }
        report
    }

    /// Albums grouped by (album, artist), sorted; unknown-album
    /// tracks group under their artist. Returns (album, artist, ids).
    pub fn albums(&self) -> Vec<(String, String, Vec<u64>)> {
        let mut map: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
        for t in &self.tracks {
            map.entry((
                t.display_album().to_string(),
                t.display_artist().to_string(),
            ))
            .or_default()
            .push(t.id);
        }
        map.into_iter()
            .map(|((album, artist), ids)| (album, artist, ids))
            .collect()
    }

    /// Artists with track counts, sorted by name.
    pub fn artists(&self) -> Vec<(String, usize)> {
        let mut map: BTreeMap<String, usize> = BTreeMap::new();
        for t in &self.tracks {
            *map.entry(t.display_artist().to_string()).or_default() += 1;
        }
        map.into_iter().collect()
    }

    pub fn search<'a>(&'a self, query: &Query) -> Vec<&'a Track> {
        // Fold the query tokens/facets once, not once per track.
        let Some(prepared) = query.prepare() else {
            return Vec::new();
        };
        let mut out: Vec<&Track> = self
            .tracks
            .iter()
            .filter(|t| query.matches_prepared(t, &prepared))
            .collect();
        query.sort.apply(&mut out);
        out
    }
}

fn collect_media(
    dir: &Path,
    depth: usize,
    options: &ScanOptions,
    found: &mut Vec<PathBuf>,
    report: &mut ScanReport,
    entries_scanned: &mut usize,
    visited_dirs: &mut HashSet<PathBuf>,
) {
    if depth > options.max_depth {
        // A directory past the depth cap may hold media
        // this scan never saw: signal, never present the
        // catalog as complete.
        report.truncated = true;
        return;
    }
    if found.len() >= options.max_files || *entries_scanned >= MAX_SCAN_ENTRIES {
        report.truncated = true;
        return;
    }
    // Cycle guard when following symlinks: each canonical
    // directory is walked once per scan. Checked only after
    // the depth/cap gates: marking a directory visited from a
    // depth-capped walk poisoned a later explicit root naming
    // that same directory, which then collected nothing.
    if options.follow_symlinks {
        if let Ok(canon) = std::fs::canonicalize(dir) {
            if !visited_dirs.insert(canon) {
                return;
            }
        }
    }
    // A root may be a single media file (an explicitly named
    // root may itself be a symlink; links *inside* the tree
    // are never followed, below).
    if depth == 0 && dir.is_file() {
        if classify_path(dir).is_some() {
            found.push(dir.to_path_buf());
        } else {
            report.skipped_non_media += 1;
        }
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            report.errors += 1;
            return;
        }
    };
    for entry in entries {
        // Caps are enforced inside the loop too: one flooded
        // directory must not collect unboundedly before the
        // next recursion-level check.
        if found.len() >= options.max_files || *entries_scanned >= MAX_SCAN_ENTRIES {
            report.truncated = true;
            return;
        }
        *entries_scanned += 1;
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                report.errors += 1;
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !options.include_hidden && name.starts_with('.') {
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(_) => {
                report.errors += 1;
                continue;
            }
        };
        if file_type.is_symlink() && !options.follow_symlinks {
            report.skipped_symlinks += 1;
        } else if path.is_dir() {
            collect_media(
                &path,
                depth + 1,
                options,
                found,
                report,
                entries_scanned,
                visited_dirs,
            );
        } else if path.is_file() {
            if classify_path(&path).is_some() {
                found.push(path);
            } else {
                report.skipped_non_media += 1;
            }
        } else {
            // Broken symlink (follow on) or special file
            // (FIFO/device): reported, never silent.
            report.errors += 1;
        }
    }
}

/// Lexical path normalization for dedupe keys only (the
/// stored track path is untouched): collapses `.` and
/// resolvable `..` components without touching the
/// filesystem (no symlink resolution, no existence check).
fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let last_is_parent = out
                    .components()
                    .next_back()
                    .map(|c| c.as_os_str() == "..")
                    .unwrap_or(false);
                if last_is_parent || !out.pop() {
                    if !out.has_root() {
                        out.push("..");
                    }
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Case folding for search/sort: lowercase plus the
/// expansions it misses (ß/ẞ -> ss, final sigma -> sigma,
/// Latin ligatures), matching crabby-pdf search so
/// "strasse" finds "Straße" in the library too.
fn fold_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{df}' | '\u{1e9e}' => out.push_str("ss"),
            '\u{3c2}' => out.push('\u{3c3}'),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            _ => {
                for lc in c.to_lowercase() {
                    match lc {
                        '\u{df}' => out.push_str("ss"),
                        '\u{3c2}' => out.push('\u{3c3}'),
                        _ => out.push(lc),
                    }
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortOrder {
    #[default]
    Title,
    Artist,
    Album,
    Duration,
    /// Most recently added (highest id) first.
    RecentlyAdded,
}

impl SortOrder {
    fn apply(self, tracks: &mut [&Track]) {
        // Cached keys: folding inside the comparator
        // allocated several strings per comparison, so sorting
        // a large catalog was O(n log n) allocations.
        let ci = fold_case;
        match self {
            SortOrder::Title => tracks.sort_by_cached_key(|t| (ci(&t.title), ci(&t.artist))),
            SortOrder::Artist => tracks.sort_by_cached_key(|t| {
                (
                    ci(t.display_artist()),
                    ci(&t.album),
                    t.track_no,
                    ci(&t.title),
                )
            }),
            SortOrder::Album => {
                tracks.sort_by_cached_key(|t| (ci(t.display_album()), t.track_no, ci(&t.title)))
            }
            SortOrder::Duration => tracks.sort_by_cached_key(|t| {
                // Unknown durations sort last; order-preserving
                // bit transform for the f64 key (NaN treated as
                // unknown rather than sorting first).
                // Implausible (negative/huge) is unknown, as
                // in playlist totals: it sorts last, not first.
                let d = t
                    .duration_secs
                    .filter(|d| d.is_finite() && (0.0..=7.0 * 24.0 * 3600.0).contains(d))
                    .unwrap_or(f64::INFINITY);
                let bits = d.to_bits();
                if bits >> 63 != 0 {
                    !bits
                } else {
                    bits | (1 << 63)
                }
            }),
            SortOrder::RecentlyAdded => tracks.sort_by_cached_key(|t| std::cmp::Reverse(t.id)),
        }
    }
}

/// Search/filter: free-text tokens (all must match, case-insensitive,
/// across title/artist/album/genre/path) plus exact facets.
#[derive(Clone, Debug, Default)]
pub struct Query {
    pub text: String,
    pub kind: Option<MediaKind>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub sort: SortOrder,
}

/// A query with tokens and facets case-folded once.
struct PreparedQuery {
    tokens: Vec<String>,
    artist: Option<String>,
    album: Option<String>,
}

impl Query {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    pub fn matches(&self, track: &Track) -> bool {
        match self.prepare() {
            Some(prepared) => self.matches_prepared(track, &prepared),
            None => false,
        }
    }

    /// Tokens plus case-folded artist/album facets, folded
    /// once per query. Facets carry the same length bound
    /// as tokens: folding an unbounded facet per track
    /// multiplied its allocation over the whole library,
    /// so past the bound the query matches nothing rather
    /// than silently ignoring the facet.
    fn prepare(&self) -> Option<PreparedQuery> {
        const MAX_FACET_CHARS: usize = 4096;
        let fold_facet = |facet: &Option<String>| -> Option<Option<String>> {
            match facet {
                None => Some(None),
                Some(v) if v.chars().count() > MAX_FACET_CHARS => None,
                Some(v) => Some(Some(fold_case(v))),
            }
        };
        Some(PreparedQuery {
            tokens: self.tokens()?,
            artist: fold_facet(&self.artist)?,
            album: fold_facet(&self.album)?,
        })
    }

    /// Distinct lowercase tokens, bounded: a flood query
    /// (thousands of distinct tokens, or one giant token)
    /// would make every track scan its haystack per token.
    /// Past the bound the query matches nothing rather than
    /// silently ignoring the excess tokens and returning
    /// false hits. Repeated tokens dedupe, so a repeated-word
    /// query still works.
    fn tokens(&self) -> Option<Vec<String>> {
        const MAX_QUERY_TOKENS: usize = 64;
        const MAX_TOKEN_CHARS: usize = 4096;
        let mut seen = std::collections::HashSet::new();
        let mut tokens = Vec::new();
        for raw in self.text.split_whitespace() {
            if raw.chars().count() > MAX_TOKEN_CHARS {
                return None;
            }
            let token = fold_case(raw);
            if seen.insert(token.clone()) {
                tokens.push(token);
                if tokens.len() > MAX_QUERY_TOKENS {
                    return None;
                }
            }
        }
        Some(tokens)
    }

    fn matches_prepared(&self, track: &Track, prepared: &PreparedQuery) -> bool {
        if let Some(kind) = self.kind {
            if track.kind != kind {
                return false;
            }
        }
        // Unicode case fold, not ASCII-only: "BJÖRK" must
        // match "Björk", and ß/ss, ligatures and final
        // sigma fold as in PDF search. The facet side was
        // folded once in `prepare`.
        if let Some(artist) = &prepared.artist {
            if fold_case(track.display_artist()) != *artist {
                return false;
            }
        }
        if let Some(album) = &prepared.album {
            if fold_case(track.display_album()) != *album {
                return false;
            }
        }
        let tokens = &prepared.tokens;
        if tokens.is_empty() {
            return true;
        }
        let haystack = fold_case(&format!(
            "{} {} {} {} {}",
            track.title,
            track.artist,
            track.album,
            track.genre,
            track.path.display()
        ));
        tokens.iter().all(|token| haystack.contains(token.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_finds_media_attaches_subtitles_and_dedupes() {
        let dir = temp_dir("scan");
        fs::create_dir_all(dir.join("album")).unwrap();
        fs::write(dir.join("album/01 - Miles Davis - So What.mp3"), b"x").unwrap();
        fs::write(dir.join("album/cover.jpg"), b"x").unwrap();
        fs::write(dir.join("movie.mp4"), b"x").unwrap();
        fs::write(
            dir.join("movie.en.srt"),
            b"1\n00:00:01,000 --> 00:00:02,000\nHi\n",
        )
        .unwrap();
        fs::write(dir.join(".hidden.mp3"), b"x").unwrap();

        let mut lib = Library::new();
        let report = lib.scan(&[dir.clone()], &ScanOptions::default());
        assert_eq!(report.audio, 1);
        assert_eq!(report.video, 1);
        assert_eq!(lib.len(), 2);
        let movie = lib
            .tracks()
            .iter()
            .find(|t| t.kind == MediaKind::Video)
            .unwrap();
        assert_eq!(movie.subtitles.len(), 1);
        assert_eq!(movie.subtitles[0].language, "en");

        // Rescan: everything is a duplicate, nothing double-added.
        let report = lib.scan(&[dir.clone()], &ScanOptions::default());
        assert_eq!(report.duplicates, 2);
        assert_eq!(lib.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_attaches_embedded_matroska_subtitles_and_duration() {
        let dir = temp_dir("mkv");
        fs::write(
            dir.join("harbor.mkv"),
            crate::matroska::test_fixtures::sample_mkv(),
        )
        .unwrap();
        let mut lib = Library::new();
        let report = lib.scan(&[dir.clone()], &ScanOptions::default());
        assert_eq!(report.video, 1);
        let movie = lib.tracks()[0].clone();
        assert_eq!(movie.title, "The Quiet Harbor");
        assert_eq!(movie.duration_secs, Some(5400.0));
        assert_eq!(movie.subtitles.len(), 2);
        assert!(movie.subtitles[0].forced);
        assert_eq!(
            movie.subtitles[0].format,
            crate::subtitles::SubtitleFormat::Embedded
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_probes_mp4_and_m4a_metadata_and_subtitles() {
        let dir = temp_dir("mp4");
        fs::write(
            dir.join("harbor.mp4"),
            crate::mp4::test_fixtures::sample_mp4(),
        )
        .unwrap();
        fs::write(
            dir.join("song.m4a"),
            crate::mp4::test_fixtures::sample_m4a_moov_at_end(2048),
        )
        .unwrap();
        let mut lib = Library::new();
        let report = lib.scan(&[dir.clone()], &ScanOptions::default());
        assert_eq!((report.audio, report.video), (1, 1));
        let movie = lib
            .tracks()
            .iter()
            .find(|t| t.kind == MediaKind::Video)
            .unwrap();
        assert_eq!(movie.duration_secs, Some(10.0));
        assert_eq!(movie.subtitles.len(), 1);
        assert_eq!(movie.subtitles[0].language, "spa");
        let song = lib
            .tracks()
            .iter()
            .find(|t| t.kind == MediaKind::Audio)
            .unwrap();
        assert_eq!(song.title, "Blue in Green");
        assert_eq!(song.artist, "Miles Davis");
        assert_eq!(song.album, "Kind of Blue");
        assert_eq!(song.duration_secs, Some(187.0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn scan_follow_symlinks_opt_in_with_cycle_guard() {
        let dir = temp_dir("followlinks");
        let outside = temp_dir("followoutside");
        fs::write(outside.join("secret.mp3"), b"x").unwrap();
        fs::write(dir.join("real.mp3"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.mp3"), dir.join("link.mp3")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("linkdir")).unwrap();
        // Cycle: link back to the scan root itself.
        std::os::unix::fs::symlink(&dir, dir.join("loop")).unwrap();
        let mut lib = Library::new();
        let report = lib.scan(
            &[dir.clone()],
            &ScanOptions {
                follow_symlinks: true,
                ..ScanOptions::default()
            },
        );
        assert_eq!(report.skipped_symlinks, 0);
        // real.mp3 + link.mp3 + linkdir/secret.mp3; the
        // loop does not re-walk the root.
        assert_eq!(
            lib.len(),
            3,
            "{:?}",
            lib.tracks().iter().map(|t| &t.path).collect::<Vec<_>>()
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn scan_never_follows_symlinks_inside_tree_and_caps_collection() {
        let dir = temp_dir("links");
        let outside = temp_dir("outside");
        fs::write(outside.join("secret.mp3"), b"x").unwrap();
        fs::write(dir.join("real.mp3"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.mp3"), dir.join("link.mp3")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("linkdir")).unwrap();
        let mut lib = Library::new();
        let report = lib.scan(&[dir.clone()], &ScanOptions::default());
        assert_eq!(report.audio, 1);
        assert_eq!(report.skipped_symlinks, 2);
        assert_eq!(lib.len(), 1);
        // Overlapping roots via ./ and ../ spellings dedupe.
        let report = lib.scan(
            &[dir.join("."), dir.join("sub/../")],
            &ScanOptions::default(),
        );
        assert_eq!(report.duplicates, 1);
        assert_eq!(lib.len(), 1);
        // max_files is enforced inside one flooded directory.
        for i in 0..20 {
            fs::write(dir.join(format!("f{i:02}.mp3")), b"x").unwrap();
        }
        let mut lib2 = Library::new();
        let report = lib2.scan(
            &[dir.clone()],
            &ScanOptions {
                max_files: 5,
                ..ScanOptions::default()
            },
        );
        assert!(report.truncated);
        assert_eq!(lib2.len(), 5);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn search_tokens_facets_and_sort() {
        let mut lib = Library::new();
        let mk = |lib: &mut Library, title: &str, artist: &str, album: &str, dur: f64| {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/{title}.mp3")), 1).unwrap();
            t.title = title.into();
            t.artist = artist.into();
            t.album = album.into();
            t.duration_secs = Some(dur);
            lib.insert(t);
        };
        mk(&mut lib, "So What", "Miles Davis", "Kind of Blue", 545.0);
        mk(
            &mut lib,
            "Blue in Green",
            "Miles Davis",
            "Kind of Blue",
            327.0,
        );
        mk(
            &mut lib,
            "Feeling Good",
            "Nina Simone",
            "I Put a Spell on You",
            177.0,
        );

        let hits = lib.search(&Query::text("miles blue"));
        assert_eq!(hits.len(), 2);
        let hits = lib.search(&Query {
            artist: Some("nina simone".into()),
            ..Query::default()
        });
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Feeling Good");
        let hits = lib.search(&Query {
            sort: SortOrder::Duration,
            ..Query::default()
        });
        assert_eq!(hits[0].title, "Feeling Good");
        assert_eq!(lib.artists().len(), 2);
        assert_eq!(lib.albums().len(), 2);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_depth_cap_truncation_is_signalled() {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-proof14-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("top.mp3"), b"x").unwrap();
        std::fs::write(dir.join("sub/deep.mp3"), b"x").unwrap();
        let mut lib = Library::new();
        let report = lib.scan(
            &[dir.clone()],
            &ScanOptions {
                max_depth: 0,
                ..ScanOptions::default()
            },
        );
        assert_eq!(lib.len(), 1);
        assert!(
            report.truncated,
            "depth cap stopped collection: catalog may be incomplete"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof14_get_after_remove_finds_remaining() {
        let mut lib = Library::new();
        let mut ids = Vec::new();
        for i in 0..50 {
            let t = Track::from_path(0, PathBuf::from(format!("/m/{i}.mp3")), 1).unwrap();
            ids.push(lib.insert(t));
        }
        assert!(lib.remove(ids[25]));
        assert!(lib.get(ids[25]).is_none());
        assert_eq!(lib.get(ids[49]).unwrap().id, ids[49]);
        assert_eq!(lib.get(ids[0]).unwrap().id, ids[0]);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_search_unicode_case_and_token_flood() {
        let mut lib = Library::new();
        let mut t = Track::from_path(0, PathBuf::from("/m/bjork.mp3"), 1).unwrap();
        t.title = "Hyperballad".into();
        t.artist = "Björk".into();
        t.duration_secs = Some(-5.0);
        lib.insert(t);
        let mut t = Track::from_path(0, PathBuf::from("/m/other.mp3"), 1).unwrap();
        t.title = "Other".into();
        t.duration_secs = Some(10.0);
        lib.insert(t);
        assert_eq!(
            lib.search(&Query::text("BJÖRK")).len(),
            1,
            "unicode case fold"
        );
        assert_eq!(
            lib.search(&Query {
                artist: Some("BJÖRK".into()),
                ..Query::default()
            })
            .len(),
            1
        );
        // A flood of repeated tokens still matches (deduped);
        // a flood of distinct tokens is refused (no false
        // match from silently ignoring the excess).
        assert_eq!(lib.search(&Query::text("björk ".repeat(10_000))).len(), 1);
        let many: Vec<String> = (0..500).map(|i| format!("tok{i}")).collect();
        assert!(lib.search(&Query::text(many.join(" "))).is_empty());
        // Implausible durations sort as unknown (last).
        let hits = lib.search(&Query {
            sort: SortOrder::Duration,
            ..Query::default()
        });
        assert_eq!(hits[0].title, "Other");
    }
    #[cfg(unix)]
    #[test]
    fn proof15_scan_depth_cap_does_not_poison_explicit_root() {
        let dir = std::env::temp_dir().join(format!("crabby-media-proof15-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/deep.mp3"), b"x").unwrap();
        let mut lib = Library::new();
        let report = lib.scan(
            &[dir.clone(), dir.join("sub")],
            &ScanOptions {
                max_depth: 0,
                follow_symlinks: true,
                ..ScanOptions::default()
            },
        );
        assert_eq!(
            lib.len(),
            1,
            "explicit sub root was poisoned by depth-capped walk: {report:?}"
        );
        // A broken symlink with follow on is an error, not silence.
        std::os::unix::fs::symlink(dir.join("gone.mp3"), dir.join("broken.mp3")).unwrap();
        let mut lib2 = Library::new();
        let report = lib2.scan(
            &[dir.clone()],
            &ScanOptions {
                follow_symlinks: true,
                ..ScanOptions::default()
            },
        );
        assert!(report.errors >= 1, "broken symlink unreported: {report:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_search_folds_sharp_s_ligature_and_final_sigma() {
        let mut lib = Library::new();
        let mut t = Track::from_path(0, PathBuf::from("/m/x.mp3"), 1).unwrap();
        t.title = "Die Straße".into();
        t.artist = "Σίσυφος".into();
        t.album = "ﬁle".into();
        lib.insert(t);
        assert_eq!(lib.search(&Query::text("strasse")).len(), 1, "ß/ss");
        assert_eq!(lib.search(&Query::text("straße")).len(), 1);
        assert_eq!(lib.search(&Query::text("file")).len(), 1, "ligature");
        assert_eq!(
            lib.search(&Query {
                artist: Some("σίσυφοσ".into()),
                ..Query::default()
            })
            .len(),
            1,
            "final sigma facet"
        );
    }
}

#[cfg(test)]
mod proof218b_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn proof218b_oversized_facet_matches_nothing() {
        // Artist/album facets were case-folded per track
        // with no length bound (unlike query tokens): a
        // flood facet multiplied allocation over the whole
        // library, and could match a forged mega-artist.
        let mut lib = Library::new();
        let mut track = Track::from_path(0, PathBuf::from("/m/a.mp3"), 1).unwrap();
        track.artist = "a".repeat(5_000);
        track.album = "b".repeat(5_000);
        lib.insert(track);
        let mut q = Query::default();
        q.artist = Some("a".repeat(5_000));
        assert!(lib.search(&q).is_empty(), "flood artist facet matched");
        let mut q = Query::default();
        q.album = Some("B".repeat(5_000));
        assert!(lib.search(&q).is_empty(), "flood album facet matched");
        // Ordinary facets still match case-insensitively.
        let mut lib = Library::new();
        let mut track = Track::from_path(0, PathBuf::from("/m/a.mp3"), 1).unwrap();
        track.artist = "Björk".into();
        lib.insert(track);
        let mut q = Query::default();
        q.artist = Some("BJÖRK".into());
        assert_eq!(lib.search(&q).len(), 1);
    }
}
