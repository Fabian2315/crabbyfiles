//! Font picker model for the Text tool: the family catalog,
//! selection/search/scroll state, and honest resolution of a
//! chosen family to a rasterizable [`Font`].
//!
//! The catalog is the suite text engine's existing
//! [`FontDatabase`] (system font directories, every face of a
//! `.ttc` collection registered separately), grouped by family
//! name. Grouping is presentation only: each family keeps the
//! path + face index of one representative face (a
//! Latin-covering face when the family has one, then the most
//! regular-looking — filename token heuristics), and that
//! exact face is what preview and commit rasterize with.
//! There is no weight/style axis picker yet: bold stays the
//! suite's synthetic bold, labelled as such.
//!
//! Family names come from font name tables, i.e. from files
//! on disk, so they are treated as hostile input: control,
//! bidi-override and zero-width characters are stripped,
//! whitespace is collapsed, and names are capped at
//! [`MAX_FAMILY_NAME_BYTES`] (the project format's family
//! cap, so a chosen name always survives save/reopen).
//! Faces whose name sanitizes to empty are dropped and
//! counted in [`FontCatalog::dropped_faces`], as are faces
//! past the catalog caps. Loading a representative face is
//! a bounded regular-file read, and the loaded font's own
//! family name must match the catalog entry — a file swapped
//! after the scan resolves as a flagged fallback, never as
//! a different typeface wearing the requested label.
//!
//! Honest limits:
//! - Colour-bitmap-only families (e.g. colour emoji) are
//!   omitted and counted: the text engine resolves and
//!   measures them but rasterizes empty until CBDT decoding
//!   exists, so listing them would promise pixels we cannot
//!   produce.
//! - A family without Latin coverage is listed (it may be the
//!   right face for its script) but flagged `covers_latin =
//!   false`; its preview sample then shows `.notdef` boxes for
//!   Latin letters, which is exactly what committing Latin
//!   text in it would paint. Nothing is faked with the UI font.
//! - Scanning the system directories probes every font file
//!   (seconds on a machine with thousands of faces), so the
//!   GUI builds the catalog lazily on first open and caches
//!   it for the session.
//! - The chosen family name persists across restarts in
//!   Paint's settings file (GUI-owned; this module only
//!   resolves names). A restored name that is no longer
//!   installed falls back honestly via `resolve`.
//! - Two distinct families whose sanitized names agree in
//!   the first [`MAX_FAMILY_NAME_BYTES`] bytes group as one;
//!   real family names are far shorter than the cap.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use crabby_text::{embedded_fallback_font, load_ui_font, Font, FontDatabase};

/// Longest family name kept, in bytes. Matches the project
/// format's family cap so picker names round-trip.
pub const MAX_FAMILY_NAME_BYTES: usize = 256;
/// Faces grouped into one catalog; the rest are dropped and
/// counted. Far above any real system font installation.
pub const MAX_CATALOG_FACES: usize = 65_536;
/// Families listed in one catalog (plus the embedded floor).
pub const MAX_CATALOG_FAMILIES: usize = 16_384;
/// Largest font file loaded for preview/commit. Big CJK
/// collections run to ~100 MiB; this leaves generous room
/// while bounding a swapped-in hostile file.
pub const MAX_FONT_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest search query kept, in chars.
pub const MAX_QUERY_CHARS: usize = 128;
/// Preview faces retained at once. Each load is bounded by
/// [`MAX_FONT_FILE_BYTES`], but scrolling a large catalog
/// must not retain every face it ever previewed.
pub const MAX_PREVIEW_FACES: usize = 32;

/// Insert into a cache bounded to `cap` entries, evicting
/// an arbitrary older entry when full (proof round 6).
fn bounded_insert<K: Eq + std::hash::Hash + Copy, V>(
    cache: &mut HashMap<K, V>,
    key: K,
    value: V,
    cap: usize,
) {
    if cap == 0 {
        return;
    }
    if !cache.contains_key(&key) {
        while cache.len() >= cap {
            let Some(&oldest) = cache.keys().next() else {
                break;
            };
            cache.remove(&oldest);
        }
    }
    cache.insert(key, value);
}
/// `FontPicker::selected` when the query matches nothing:
/// there is no row to confirm, so Enter must not silently
/// confirm a family the filter is hiding.
pub const NO_SELECTION: usize = usize::MAX;

/// One selectable family in the picker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontFamily {
    /// Sanitized family name (see module docs).
    pub name: String,
    /// Non-colour-bitmap faces found in this family.
    pub face_count: usize,
    /// Representative face covers `A`, `a` and `0`.
    pub covers_latin: bool,
    /// The embedded fallback face (always present, so the
    /// catalog is never empty even with no system fonts).
    pub embedded: bool,
    /// Representative face file; `None` for the embedded face.
    pub path: Option<PathBuf>,
    /// Face index within a `.ttc` collection (0 for plain).
    pub face_index: usize,
    /// Index into the catalog database's faces, for borrowed
    /// preview rendering; `None` for the embedded face.
    pub db_face: Option<usize>,
}

/// The grouped family catalog plus the database it came from
/// (kept so preview rows can borrow loaded faces).
pub struct FontCatalog {
    // Kept alive: families borrow face metadata from it.
    #[allow(dead_code)]
    db: FontDatabase,
    families: Vec<FontFamily>,
    /// Families dropped because every face is colour-bitmap.
    pub omitted_color_families: usize,
    /// Faces probed in total (before grouping/omission).
    pub face_total: usize,
    /// Faces dropped for an empty sanitized family name or
    /// past the catalog caps.
    pub dropped_faces: usize,
    /// Owned preview faces loaded through the bounded
    /// read (preview path). Caching owned fonts here means
    /// preview never goes through the database's unbounded
    /// file load: a face path swapped for a FIFO/oversized
    /// file after the scan previews as None, promptly.
    preview_cache: HashMap<usize, Font>,
}

/// Strip characters that must never reach the UI from a
/// font-supplied name: C0/C1/DEL controls, bidi overrides and
/// isolates, zero-width and directional marks, BOM and soft
/// hyphen. Whitespace runs collapse to one space; the result
/// is trimmed and capped at [`MAX_FAMILY_NAME_BYTES`] on a
/// char boundary.
pub fn sanitize_family_name(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for c in raw.chars() {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if c.is_control()
            || matches!(c,
                '\u{00ad}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
                // Invisible payload carriers: variation
                // selectors, Hangul fillers, tag characters.
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'
                | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}')
        {
            continue;
        }
        if pending_space {
            if out.len() + 1 >= MAX_FAMILY_NAME_BYTES {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() + c.len_utf8() > MAX_FAMILY_NAME_BYTES {
            break;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// Lowercase + fold Latin diacritics for search/sort keys, so
/// `dejavu` finds `Déjà Vu` and `strasse` finds `Straße`.
/// Combining marks are dropped; other scripts pass through
/// lowercased. This is a search convenience only — family
/// identity (`find`) never folds.
fn normalize_search(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars().flat_map(char::to_lowercase) {
        match c {
            '\u{0300}'..='\u{036f}' => {}
            'à'..='å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ạ' | 'ả' => out.push('a'),
            'æ' => out.push_str("ae"),
            'ß' => out.push_str("ss"),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ď' | 'đ' | 'ð' => out.push('d'),
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ẹ' | 'ẻ' | 'ẽ' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ĥ' | 'ħ' => out.push('h'),
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ị' | 'ỉ' => out.push('i'),
            'ĳ' => out.push_str("ij"),
            'ĵ' => out.push('j'),
            'ķ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' => out.push('n'),
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ơ' | 'ọ' | 'ỏ' => out.push('o'),
            'œ' => out.push_str("oe"),
            'ŕ' | 'ŗ' | 'ř' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => out.push('s'),
            'ţ' | 'ť' | 'ŧ' | 'ț' => out.push('t'),
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ư' | 'ụ' | 'ủ' => {
                out.push('u')
            }
            'ý' | 'ÿ' | 'ŷ' => out.push('y'),
            'þ' => out.push_str("th"),
            'ź' | 'ż' | 'ž' => out.push('z'),
            'ƒ' => out.push('f'),
            // Punctuation folds to a space so `dejavu-sans`
            // matches "DejaVu Sans" and vice versa.
            '-' | '_' | '.' | '/' | '+' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Sort key with natural number ordering (`Font 2` before
/// `Font 10`) over the search-normalized name.
fn natural_key(name: &str) -> String {
    let normalized = normalize_search(name);
    let mut key = String::with_capacity(normalized.len() + 8);
    let mut chars = normalized.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            let mut run = String::new();
            run.push(c);
            while let Some(&d) = chars.peek() {
                if !d.is_ascii_digit() {
                    break;
                }
                run.push(d);
                chars.next();
            }
            let significant = run.trim_start_matches('0');
            let significant = if significant.is_empty() {
                "0"
            } else {
                significant
            };
            // Marker sorts digits before letters; the padded
            // significant length makes longer numbers larger.
            key.push('\u{2}');
            key.push_str(&format!("{:03}", significant.len()));
            key.push_str(significant);
        } else {
            key.push(c);
        }
    }
    key
}

fn sort_families(families: &mut [FontFamily]) {
    families.sort_by_cached_key(|f| (natural_key(&f.name), f.name.clone()));
}

/// Exact family lookup over a family slice: sanitized,
/// Unicode case-insensitive. No fuzzy matching: a name that
/// is not installed is a fallback, not a guess.
fn find_family(families: &[FontFamily], name: &str) -> Option<usize> {
    let wanted = sanitize_family_name(name).to_lowercase();
    if wanted.is_empty() {
        return None;
    }
    families
        .iter()
        .position(|f| f.name.to_lowercase() == wanted)
}

fn coverage_has(coverage: &[(u32, u32)], cp: u32) -> bool {
    // Linear on purpose: ranges are few, and a hostile or
    // unsorted range list cannot fool it the way a binary
    // search over assumed-merged ranges could be fooled.
    coverage.iter().any(|&(s, e)| s <= cp && cp <= e)
}

/// Split a filename stem into lowercase word tokens on
/// non-alphanumeric, camelCase and letter/digit boundaries:
/// `NotoSans-SemiBold2` -> `[noto, sans, semi, bold, 2]`.
/// Token matching keeps style heuristics from firing inside
/// unrelated words (`Blackletter`, `Bookman`, `Lightning`).
fn stem_tokens(path: &Path) -> Vec<String> {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev: Option<char> = None;
    for c in stem.chars() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev = None;
            continue;
        }
        if let Some(p) = prev {
            let boundary = (p.is_lowercase() && c.is_uppercase())
                || (p.is_alphabetic() && c.is_ascii_digit())
                || (p.is_ascii_digit() && c.is_alphabetic());
            if boundary && !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        }
        current.extend(c.to_lowercase());
        prev = Some(c);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// How regular-looking a face is, from its filename: the
/// representative of a family should be its plain roman face,
/// not Bold Italic Light Condensed. Higher is plainer.
/// Latin coverage is *not* folded in here; the caller ranks
/// it first, so no pile of style penalties can make a
/// non-Latin face represent a family that has a Latin one.
fn representative_score(path: &Path, is_variable: bool) -> i32 {
    let mut score = match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "ttf" => 6,
        "otf" => 4,
        _ => 2,
    };
    if is_variable {
        // A variable face's default instance is usually
        // regular, but a static regular is the safer label.
        score -= 5;
    }
    let tokens = stem_tokens(path);
    let has = |word: &str| tokens.iter().any(|t| t == word);
    let has_pair = |a: &str, b: &str| tokens.windows(2).any(|w| w[0] == a && w[1] == b);
    for good in ["regular", "book", "roman", "normal"] {
        if has(good) {
            score += 30;
            break;
        }
    }
    // Compound weights first, so SemiBold is one penalty,
    // not semibold + bold stacked.
    let mut weight_penalized = false;
    for (words, penalty) in [
        (("extra", "bold"), 45),
        (("semi", "bold"), 35),
        (("demi", "bold"), 35),
        (("extra", "light"), 35),
        (("ultra", "light"), 35),
    ] {
        if has_pair(words.0, words.1) {
            score -= penalty;
            weight_penalized = true;
            break;
        }
    }
    if !weight_penalized {
        for (bad, penalty) in [
            ("extrabold", 45),
            ("semibold", 35),
            ("demibold", 35),
            ("extralight", 35),
            ("ultralight", 35),
            ("bold", 40),
            ("black", 40),
            ("heavy", 40),
            ("thin", 35),
            ("light", 30),
            ("medium", 15),
        ] {
            if has(bad) {
                score -= penalty;
                break;
            }
        }
    }
    for (bad, penalty) in [
        ("italic", 45),
        ("oblique", 45),
        ("condensed", 30),
        ("narrow", 30),
    ] {
        if has(bad) {
            score -= penalty;
        }
    }
    score
}

/// One probed face, flattened for grouping (synthetic in
/// tests, from the database in production).
struct FaceInfo {
    raw_name: String,
    path: PathBuf,
    index: usize,
    db_face: usize,
    covers_latin: bool,
    is_color: bool,
    is_variable: bool,
}

/// Group faces into sorted families. Returns the families,
/// the colour-only family count, and the dropped-face count
/// (empty sanitized name, or past either cap).
fn group_faces(
    faces: impl Iterator<Item = FaceInfo>,
    max_faces: usize,
    max_families: usize,
) -> (Vec<FontFamily>, usize, usize) {
    let mut groups: Vec<(FontFamily, (bool, i32))> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut color_only: HashSet<String> = HashSet::new();
    let mut dropped = 0usize;
    let mut processed = 0usize;
    for face in faces {
        if processed >= max_faces {
            dropped += 1;
            continue;
        }
        processed += 1;
        let name = sanitize_family_name(&face.raw_name);
        if name.is_empty() {
            dropped += 1;
            continue;
        }
        let key = name.to_lowercase();
        if face.is_color {
            color_only.insert(key);
            continue;
        }
        let rank = (
            face.covers_latin,
            representative_score(&face.path, face.is_variable),
        );
        match by_key.get(&key) {
            Some(&g) => {
                groups[g].0.face_count += 1;
                // Better rank wins; equal rank goes to the
                // lexicographically smaller path so the
                // representative does not depend on scan order.
                let current_path = groups[g].0.path.clone().unwrap_or_default();
                if rank > groups[g].1 || (rank == groups[g].1 && face.path < current_path) {
                    let count = groups[g].0.face_count;
                    groups[g].0 = FontFamily {
                        name,
                        face_count: count,
                        covers_latin: face.covers_latin,
                        embedded: false,
                        path: Some(face.path),
                        face_index: face.index,
                        db_face: Some(face.db_face),
                    };
                    groups[g].1 = rank;
                }
            }
            None => {
                if groups.len() >= max_families {
                    dropped += 1;
                    continue;
                }
                by_key.insert(key, groups.len());
                groups.push((
                    FontFamily {
                        name,
                        face_count: 1,
                        covers_latin: face.covers_latin,
                        embedded: false,
                        path: Some(face.path),
                        face_index: face.index,
                        db_face: Some(face.db_face),
                    },
                    rank,
                ));
            }
        }
    }
    let omitted = color_only
        .iter()
        .filter(|key| !by_key.contains_key(*key))
        .count();
    let mut families: Vec<FontFamily> = groups.into_iter().map(|(f, _)| f).collect();
    sort_families(&mut families);
    (families, omitted, dropped)
}

/// Bounded regular-file read for a representative face: a
/// path swapped for a directory, FIFO, device or oversized
/// file after the scan must not block or allocate without
/// bound. `None` on any refusal.
fn read_font_file(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK so a FIFO swapped in after the scan
        // cannot block the open; harmless on regular files.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NONBLOCK: i32 = 0x0004;
        options.custom_flags(O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > cap {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(cap + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > cap {
        return None;
    }
    Some(bytes)
}

impl FontCatalog {
    /// Catalog over the usual system font directories. This
    /// probes every font file found; call it lazily (first
    /// picker open) and cache the result.
    pub fn system() -> Self {
        Self::from_database(FontDatabase::system())
    }

    /// Group a probed database into families. The embedded
    /// fallback family is always present (unless a system
    /// family already carries its name), so the result is
    /// never empty.
    pub fn from_database(db: FontDatabase) -> Self {
        let face_total = db.face_count();
        let infos = db.faces().iter().enumerate().filter_map(|(i, face)| {
            face.family.as_ref().map(|name| FaceInfo {
                raw_name: name.clone(),
                path: face.path.clone(),
                index: face.index,
                db_face: i,
                covers_latin: ['A', 'a', '0']
                    .iter()
                    .all(|c| coverage_has(&face.coverage, *c as u32)),
                is_color: face.is_color_bitmap,
                is_variable: face.is_variable,
            })
        });
        // Faces with no family name at all are dropped too.
        let unnamed = db.faces().iter().filter(|f| f.family.is_none()).count();
        let (mut families, omitted_color_families, dropped) =
            group_faces(infos, MAX_CATALOG_FACES, MAX_CATALOG_FAMILIES);
        // Embedded fallback: the guaranteed floor, present
        // even when the family cap is full.
        if let Some(embedded) = embedded_fallback_font() {
            let name = sanitize_family_name(
                &embedded
                    .family_name()
                    .unwrap_or_else(|| "Crabby Fallback Sans".to_string()),
            );
            let name = if name.is_empty() {
                "Crabby Fallback Sans".to_string()
            } else {
                name
            };
            if find_family(&families, &name).is_none() {
                families.push(FontFamily {
                    name,
                    face_count: 1,
                    covers_latin: true,
                    embedded: true,
                    path: None,
                    face_index: 0,
                    db_face: None,
                });
                sort_families(&mut families);
            }
        }
        Self {
            db,
            families,
            omitted_color_families,
            face_total,
            dropped_faces: dropped + unnamed,
            preview_cache: HashMap::new(),
        }
    }

    pub fn families(&self) -> &[FontFamily] {
        &self.families
    }

    pub fn is_empty(&self) -> bool {
        self.families.is_empty()
    }

    /// Exact family lookup, case-insensitive (the persistence
    /// key is the family name). No fuzzy matching: a name
    /// that is not installed is a fallback, not a guess.
    pub fn find(&self, name: &str) -> Option<usize> {
        find_family(&self.families, name)
    }

    /// The family the Text tool starts from: the suite UI
    /// font's family when it is in the catalog (so picking
    /// nothing changes nothing), else the first Latin-covering
    /// family, else the embedded fallback.
    pub fn default_family(&self) -> usize {
        if let Some(ui) = load_ui_font() {
            if let Some(name) = ui.family_name() {
                if let Some(i) = self.find(&name) {
                    return i;
                }
            }
        }
        self.families
            .iter()
            .position(|f| f.covers_latin && !f.embedded)
            .or_else(|| self.families.iter().position(|f| f.embedded))
            .unwrap_or(0)
    }

    /// Load the representative face of family `index` as an
    /// owned font (what commit rasterizes with). `None` when
    /// the file vanished, is no longer a bounded regular
    /// file, no longer parses, or now reports a different
    /// family than the catalog entry claims.
    pub fn load_family(&self, index: usize) -> Option<Font> {
        let family = self.families.get(index)?;
        if family.embedded {
            return embedded_fallback_font();
        }
        let path = family.path.as_ref()?;
        let bytes = read_font_file(path, MAX_FONT_FILE_BYTES)?;
        let font = Font::load_face(bytes, family.face_index).ok()?;
        let actual = sanitize_family_name(&font.family_name()?);
        if actual.to_lowercase() != family.name.to_lowercase() {
            return None;
        }
        Some(font)
    }

    /// Borrow the representative face for preview rendering,
    /// loading it into the database cache on first use. The
    /// embedded face has no database entry; callers keep one
    /// loaded copy for it. A face whose loaded family name
    /// does not match the catalog entry previews as `None`
    /// rather than as a mislabelled typeface.
    pub fn preview_face(&mut self, index: usize) -> Option<&Font> {
        if !self.preview_cache.contains_key(&index) {
            // load_family is the bounded, family-verified
            // path; embedded families preview via the
            // caller's own copy (db_face is None there).
            let family = self.families.get(index)?;
            family.db_face?;
            let font = self.load_family(index)?;
            bounded_insert(&mut self.preview_cache, index, font, MAX_PREVIEW_FACES);
        }
        self.preview_cache.get(&index)
    }

    /// Resolve a requested family name to a font that can
    /// actually rasterize. Missing/unloadable names fall back
    /// to the UI font, then the embedded face, and say so —
    /// the caller surfaces `fell_back` instead of silently
    /// painting in a different typeface than the label claims.
    pub fn resolve(&self, requested: Option<&str>) -> Option<ResolvedFont> {
        // Empty family means "UI font" everywhere else in
        // the text tool; it is not a fallback.
        let requested = requested.filter(|name| !name.trim().is_empty());
        if let Some(name) = requested {
            if let Some(index) = self.find(name) {
                if let Some(font) = self.load_family(index) {
                    return Some(ResolvedFont {
                        font,
                        family: self.families[index].name.clone(),
                        fell_back: false,
                    });
                }
            }
            // Requested but unavailable: fall through, flagged.
            return self.fallback_font().map(|(font, family)| ResolvedFont {
                font,
                family,
                fell_back: true,
            });
        }
        self.fallback_font().map(|(font, family)| ResolvedFont {
            font,
            family,
            fell_back: false,
        })
    }

    fn fallback_font(&self) -> Option<(Font, String)> {
        if let Some(ui) = load_ui_font() {
            let family = sanitize_family_name(
                &ui.family_name()
                    .unwrap_or_else(|| "System UI font".to_string()),
            );
            let family = if family.is_empty() {
                "System UI font".to_string()
            } else {
                family
            };
            return Some((ui, family));
        }
        embedded_fallback_font().map(|font| {
            let family = sanitize_family_name(
                &font
                    .family_name()
                    .unwrap_or_else(|| "Crabby Fallback Sans".to_string()),
            );
            let family = if family.is_empty() {
                "Crabby Fallback Sans".to_string()
            } else {
                family
            };
            (font, family)
        })
    }
}

/// A family name resolved to a loadable font.
pub struct ResolvedFont {
    pub font: Font,
    /// Family actually loaded (differs from the request when
    /// `fell_back`).
    pub family: String,
    pub fell_back: bool,
}

/// Picker interaction state: search query, selected family
/// (index into the catalog, or [`NO_SELECTION`]), and the
/// scroll offset in filtered rows. Pure model — the GUI owns
/// drawing/hits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FontPicker {
    pub query: String,
    pub selected: usize,
    pub scroll: usize,
}

impl FontPicker {
    pub fn new(selected: usize) -> Self {
        Self {
            query: String::new(),
            selected,
            scroll: 0,
        }
    }

    /// Catalog indices matching the query. Empty query = all
    /// families in catalog order. Otherwise every
    /// whitespace-separated token must appear in the
    /// diacritic-folded family name (so `sans noto` and
    /// `dejavu` both work), ranked exact, then prefix, then
    /// word-prefix, then substring, catalog order within a
    /// rank — the first row is the best match, not merely
    /// the alphabetically first substring hit.
    pub fn visible(&self, families: &[FontFamily]) -> Vec<usize> {
        // Enforce the query cap here too, not only in
        // set_query: `query` is a pub field, and a forged
        // 200k-char query made token matching quadratic
        // (tokens x families).
        let capped: String = self.query.chars().take(MAX_QUERY_CHARS).collect();
        let query = normalize_search(&capped);
        let tokens: Vec<&str> = query.split_whitespace().collect();
        if tokens.is_empty() {
            return (0..families.len()).collect();
        }
        let joined = tokens.join(" ");
        let mut ranked: Vec<(u8, usize)> = Vec::new();
        for (i, family) in families.iter().enumerate() {
            let name = normalize_search(&family.name);
            if !tokens.iter().all(|t| name.contains(t)) {
                continue;
            }
            let words: Vec<&str> = name.split_whitespace().collect();
            let rank = if name == joined {
                0
            } else if name
                .strip_prefix(&joined)
                .map_or(false, |rest| rest.starts_with(' '))
            {
                1
            } else if name.starts_with(&joined) {
                2
            } else if tokens
                .iter()
                .all(|t| words.iter().any(|w| w.starts_with(t)))
            {
                3
            } else if words.iter().any(|w| w.starts_with(tokens[0])) {
                4
            } else {
                5
            };
            ranked.push((rank, i));
        }
        ranked.sort_by_key(|&(rank, i)| (rank, i));
        ranked.into_iter().map(|(_, i)| i).collect()
    }

    /// Set the query (control/bidi characters stripped,
    /// capped at [`MAX_QUERY_CHARS`]). A selection that still
    /// matches is kept — clearing the search does not lose
    /// the chosen family; otherwise selection jumps to the
    /// best match, or to [`NO_SELECTION`] when nothing
    /// matches. Scroll resets.
    pub fn set_query(&mut self, families: &[FontFamily], query: String) {
        self.query = query
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(c,
                        '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}')
            })
            .take(MAX_QUERY_CHARS)
            .collect();
        self.scroll = 0;
        let visible = self.visible(families);
        if visible.contains(&self.selected) {
            return;
        }
        self.selected = visible.first().copied().unwrap_or(NO_SELECTION);
    }

    /// Move the selection by `delta` filtered rows, clamped.
    /// From no selection (or a stale one), moving down lands
    /// on the first row and moving up on the last.
    pub fn move_selection(&mut self, families: &[FontFamily], delta: i32) {
        let visible = self.visible(families);
        if visible.is_empty() {
            self.selected = NO_SELECTION;
            return;
        }
        let next = match visible.iter().position(|&i| i == self.selected) {
            Some(pos) => (pos as i64 + delta as i64).clamp(0, visible.len() as i64 - 1) as usize,
            None if delta < 0 => visible.len() - 1,
            None => 0,
        };
        self.selected = visible[next];
    }

    /// Select by exact family name. Returns false (selection
    /// unchanged) when the family is not in the catalog —
    /// the missing-family case the caller reports.
    pub fn select_name(&mut self, families: &[FontFamily], name: &str) -> bool {
        match find_family(families, name) {
            Some(i) => {
                self.selected = i;
                true
            }
            None => false,
        }
    }

    /// Clamp scroll so the selected row is inside a viewport
    /// of `rows` filtered rows. Returns the filtered indices.
    pub fn ensure_visible(&mut self, families: &[FontFamily], rows: usize) -> Vec<usize> {
        let visible = self.visible(families);
        let rows = rows.max(1);
        if let Some(pos) = visible.iter().position(|&i| i == self.selected) {
            if pos < self.scroll {
                self.scroll = pos;
            } else if pos >= self.scroll.saturating_add(rows) {
                self.scroll = pos + 1 - rows;
            }
        }
        let max_scroll = visible.len().saturating_sub(rows);
        self.scroll = self.scroll.min(max_scroll);
        visible
    }

    /// Scroll by whole rows (mouse wheel / scroll buttons),
    /// without moving the selection.
    pub fn scroll_by(&mut self, families: &[FontFamily], delta: i32, rows: usize) {
        let visible = self.visible(families).len();
        let max_scroll = visible.saturating_sub(rows.max(1)) as i64;
        self.scroll = (self.scroll as i64 + delta as i64).clamp(0, max_scroll) as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn family(name: &str) -> FontFamily {
        FontFamily {
            name: name.to_string(),
            face_count: 1,
            covers_latin: true,
            embedded: false,
            path: None,
            face_index: 0,
            db_face: None,
        }
    }

    fn sample_families() -> Vec<FontFamily> {
        [
            "DejaVu Sans",
            "DejaVu Serif",
            "Liberation Mono",
            "Liberation Sans",
            "Noto Sans",
            "Noto Serif",
        ]
        .iter()
        .map(|n| family(n))
        .collect()
    }

    fn face(name: &str, path: &str, latin: bool) -> FaceInfo {
        FaceInfo {
            raw_name: name.to_string(),
            path: PathBuf::from(path),
            index: 0,
            db_face: 0,
            covers_latin: latin,
            is_color: false,
            is_variable: false,
        }
    }

    #[test]
    fn preview_cache_is_bounded() {
        // Scrolling a 16k-family catalog previews every row;
        // retention must stay at the cap, not grow per row.
        let mut cache: HashMap<usize, usize> = HashMap::new();
        for i in 0..1_000 {
            bounded_insert(&mut cache, i, i, MAX_PREVIEW_FACES);
            assert!(cache.len() <= MAX_PREVIEW_FACES);
        }
        assert_eq!(cache.get(&999), Some(&999));
    }

    #[test]
    fn empty_catalog_still_offers_embedded_fallback() {
        let catalog = FontCatalog::from_database(FontDatabase::new());
        assert_eq!(catalog.families().len(), 1);
        let only = &catalog.families()[0];
        assert!(only.embedded && only.covers_latin);
        let font = catalog.load_family(0).expect("embedded face loads");
        let bmp = font.rasterize(font.glyph_id('A'), 32.0);
        assert!(bmp.data.iter().any(|&a| a > 0), "embedded A rasterizes");
        assert_eq!(catalog.default_family(), 0);
        assert_eq!(catalog.find(&only.name.to_lowercase()), Some(0));
        assert_eq!(catalog.find("No Such Family"), None);
        assert_eq!(catalog.dropped_faces, 0);
    }

    #[test]
    fn missing_family_resolves_to_fallback_and_says_so() {
        let catalog = FontCatalog::from_database(FontDatabase::new());
        let resolved = catalog
            .resolve(Some("Definitely Not Installed 12345"))
            .expect("fallback always resolves");
        assert!(resolved.fell_back);
        assert!(!resolved.family.is_empty());
        let bmp = resolved.font.rasterize(resolved.font.glyph_id('A'), 32.0);
        assert!(bmp.data.iter().any(|&a| a > 0));
        // The embedded family itself resolves without fallback.
        let embedded_name = catalog.families()[0].name.clone();
        let resolved = catalog.resolve(Some(&embedded_name)).unwrap();
        assert!(!resolved.fell_back);
        assert_eq!(resolved.family, embedded_name);
        // No request = the UI-font default, not a fallback.
        assert!(!catalog.resolve(None).unwrap().fell_back);
        // A control-only request is a miss, flagged as such.
        assert!(catalog.resolve(Some("\u{202e}\u{200b}")).unwrap().fell_back);
    }

    #[test]
    fn grouping_dedupes_faces_and_picks_regular_representative() {
        let mut db = FontDatabase::new();
        let mut added = 0;
        for path in [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
        ] {
            added += db.add_file(Path::new(path));
        }
        if added < 4 {
            return; // DejaVu not installed in this environment
        }
        let catalog = FontCatalog::from_database(db);
        let names: Vec<&str> = catalog.families().iter().map(|f| f.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_by_key(|n| natural_key(n));
        assert_eq!(names, sorted);
        let sans = &catalog.families()[catalog.find("dejavu sans").unwrap()];
        assert_eq!(sans.face_count, 3);
        assert!(sans.covers_latin);
        let rep = sans.path.as_ref().unwrap().to_string_lossy().to_string();
        assert!(
            rep.ends_with("DejaVuSans.ttf"),
            "regular face represents the family, got {rep}"
        );
        assert!(catalog.find("DejaVu Serif").is_some());
        assert!(catalog.families().iter().any(|f| f.embedded));
        // The representative really loads and rasterizes.
        let font = catalog
            .load_family(catalog.find("DejaVu Sans").unwrap())
            .expect("representative loads");
        assert_eq!(font.family_name().as_deref(), Some("DejaVu Sans"));
        assert!(font
            .rasterize(font.glyph_id('g'), 32.0)
            .data
            .iter()
            .any(|&a| a > 0));
    }

    #[test]
    fn color_only_families_are_omitted_and_counted() {
        let mut db = FontDatabase::new();
        if db.add_file(Path::new(
            "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
        )) == 0
        {
            return; // colour emoji font not installed here
        }
        let catalog = FontCatalog::from_database(db);
        assert_eq!(catalog.omitted_color_families, 1);
        assert!(catalog.find("Noto Color Emoji").is_none());
        assert!(catalog.families().iter().all(|f| f.embedded));
    }

    #[test]
    fn picker_filter_move_scroll_and_missing_name() {
        let families = sample_families();
        let mut picker = FontPicker::new(0);
        assert_eq!(picker.visible(&families).len(), 6);

        // Filter narrows and selects the first match.
        picker.set_query(&families, "serif".into());
        assert_eq!(picker.visible(&families), vec![1, 5]);
        assert_eq!(picker.selected, 1);
        picker.move_selection(&families, 1);
        assert_eq!(picker.selected, 5);
        picker.move_selection(&families, 10);
        assert_eq!(picker.selected, 5, "clamped at the end");
        picker.move_selection(&families, -10);
        assert_eq!(picker.selected, 1, "clamped at the start");

        // Clearing the query keeps the chosen family (the
        // in-session persistence the GUI relies on).
        picker.set_query(&families, String::new());
        assert_eq!(picker.visible(&families).len(), 6);
        assert_eq!(picker.selected, 1, "selection survives clearing");

        // Exact-name selection is case-insensitive; a missing
        // family leaves the selection untouched.
        assert!(picker.select_name(&families, "liberation mono"));
        assert_eq!(picker.selected, 2);
        assert!(!picker.select_name(&families, "Comic Sans MS"));
        assert_eq!(picker.selected, 2);

        // Scroll keeps the selection in the viewport.
        picker.selected = 5;
        picker.scroll = 0;
        let visible = picker.ensure_visible(&families, 3);
        assert_eq!(visible.len(), 6);
        assert_eq!(picker.scroll, 3);
        picker.selected = 0;
        picker.ensure_visible(&families, 3);
        assert_eq!(picker.scroll, 0);
        picker.scroll_by(&families, 2, 3);
        assert_eq!(picker.scroll, 2);
        picker.scroll_by(&families, 99, 3);
        assert_eq!(picker.scroll, 3, "clamped to last page");
    }

    #[test]
    fn representative_score_prefers_plain_roman() {
        let score = |name: &str| representative_score(Path::new(name), false);
        assert!(score("DejaVuSans.ttf") > score("DejaVuSans-Bold.ttf"));
        assert!(score("NotoSans-Regular.ttf") > score("NotoSans-Italic.ttf"));
        assert!(score("NotoSans-Regular.ttf") > score("NotoSans-Light.ttf"));
        // Compound weights are a single penalty: SemiBold is
        // plainer than Bold, ExtraLight plainer than Thin+Light.
        assert!(score("NotoSans-SemiBold.ttf") > score("NotoSans-Bold.ttf"));
        assert_eq!(score("NotoSans-ExtraLight.ttf"), score("NotoSans-Thin.ttf"));
        assert!(score("NotoSans-ExtraLight.ttf") > score("NotoSans-LightCondensed.ttf"));
        // Style words inside other words do not fire.
        assert_eq!(score("Blackletter.ttf"), score("Plainface.ttf"));
        assert_eq!(score("Bookman.ttf"), score("Plainface.ttf"));
        assert_eq!(score("Lightning.ttf"), score("Plainface.ttf"));
        // A static face beats the same-named variable face.
        assert!(
            representative_score(Path::new("NotoSans.ttf"), false)
                > representative_score(Path::new("NotoSans.ttf"), true)
        );
    }

    #[test]
    fn hostile_family_names_are_sanitized_and_capped() {
        assert_eq!(
            sanitize_family_name("  Evil\u{202e}gnp\u{200b}\n\tSans\u{0007}  "),
            "Evilgnp Sans"
        );
        assert_eq!(sanitize_family_name("\u{202e}\u{200b}\u{feff}"), "");
        assert_eq!(sanitize_family_name("A\u{00a0}\u{00a0}B"), "A B");
        let long = "É".repeat(300);
        let capped = sanitize_family_name(&long);
        assert!(capped.len() <= MAX_FAMILY_NAME_BYTES);
        assert!(capped.chars().all(|c| c == 'É'), "char-boundary cap");
        // Names differing only by stripped characters group
        // as one family, not as visual duplicates.
        let (families, _, dropped) = group_faces(
            [
                face("Sans\u{202e}", "/f/Sans-Regular.ttf", true),
                face("Sans", "/f/Sans-Bold.ttf", true),
                face("\u{200b}\u{0001}", "/f/Ghost.ttf", true),
            ]
            .into_iter(),
            100,
            100,
        );
        assert_eq!(families.len(), 1);
        assert_eq!(families[0].name, "Sans");
        assert_eq!(families[0].face_count, 2);
        assert_eq!(dropped, 1, "control-only name dropped and counted");
    }

    #[test]
    fn latin_face_represents_family_and_caps_are_counted() {
        // No pile of style penalties may make the non-Latin
        // regular face represent a family with a Latin face.
        let (families, _, _) = group_faces(
            [
                face("Mixed", "/f/Mixed-Regular.ttf", false),
                face("Mixed", "/f/Mixed-BoldItalicCondensed.ttf", true),
            ]
            .into_iter(),
            100,
            100,
        );
        assert_eq!(families.len(), 1);
        assert!(families[0].covers_latin);
        assert!(families[0]
            .path
            .as_ref()
            .unwrap()
            .ends_with("Mixed-BoldItalicCondensed.ttf"));

        // Face and family caps drop and count the excess.
        let many = (0..10).map(|i| face(&format!("Fam{i}"), "/f/X.ttf", true));
        let (families, _, dropped) = group_faces(many, 4, 100);
        assert_eq!(families.len(), 4);
        assert_eq!(dropped, 6);
        let many = (0..10).map(|i| face(&format!("Fam{i}"), "/f/X.ttf", true));
        let (families, _, dropped) = group_faces(many, 100, 3);
        assert_eq!(families.len(), 3);
        assert_eq!(dropped, 7);
    }

    #[test]
    fn natural_sort_and_unicode_find() {
        let mut families = vec![
            family("Font 10"),
            family("Font 2"),
            family("Déjà Vu Sans"),
            family("font 1"),
        ];
        sort_families(&mut families);
        let names: Vec<&str> = families.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Déjà Vu Sans", "font 1", "Font 2", "Font 10"]);
        // Identity lookup is Unicode case-insensitive but
        // does not fold diacritics.
        assert_eq!(find_family(&families, "DÉJÀ VU SANS"), Some(0));
        assert_eq!(find_family(&families, "Deja Vu Sans"), None);
        assert_eq!(find_family(&families, "  font 2 "), Some(2));
    }

    #[test]
    fn search_tokens_ranking_and_folding() {
        let families = vec![
            family("Noto Sans"),
            family("Sansation"),
            family("DejaVu Sans"),
            family("Déjà Vu Serif"),
            family("Straße Sans"),
        ];
        // Start on a non-matching family so the best match
        // is selected (a matching selection is preserved).
        let mut picker = FontPicker::new(3);
        // Prefix beats word-prefix; catalog order within rank.
        picker.set_query(&families, "sans".into());
        assert_eq!(picker.visible(&families), vec![1, 0, 2, 4]);
        assert_eq!(picker.selected, 1, "best match selected");
        // Token order does not matter; diacritics fold.
        picker.set_query(&families, "sans noto".into());
        assert_eq!(picker.visible(&families), vec![0]);
        picker.set_query(&families, "dejavu".into());
        assert_eq!(picker.visible(&families), vec![2]);
        picker.set_query(&families, "deja".into());
        assert_eq!(picker.visible(&families), vec![3, 2]);
        picker.set_query(&families, "strasse".into());
        assert_eq!(picker.visible(&families), vec![4]);
    }

    #[test]
    fn no_match_clears_selection_and_extremes_do_not_overflow() {
        let families = sample_families();
        let mut picker = FontPicker::new(2);
        picker.set_query(&families, "zzzz".into());
        assert_eq!(picker.selected, NO_SELECTION);
        assert!(picker.visible(&families).is_empty());
        // Moving with no matches stays unselected; clearing
        // the query then selects the first family.
        picker.move_selection(&families, 1);
        assert_eq!(picker.selected, NO_SELECTION);
        picker.set_query(&families, String::new());
        assert_eq!(picker.selected, 0);
        // From a stale selection, up lands on the last row.
        picker.selected = 999;
        picker.move_selection(&families, -1);
        assert_eq!(picker.selected, 5);
        // Extreme deltas and hostile scroll clamp, not panic.
        picker.move_selection(&families, i32::MIN);
        assert_eq!(picker.selected, 0);
        picker.move_selection(&families, i32::MAX);
        assert_eq!(picker.selected, 5);
        picker.scroll = usize::MAX;
        picker.ensure_visible(&families, 3);
        assert_eq!(picker.scroll, 3);
        picker.scroll_by(&families, i32::MIN, 3);
        assert_eq!(picker.scroll, 0);
        picker.scroll_by(&families, i32::MAX, 3);
        assert_eq!(picker.scroll, 3);
        // Query is capped and stripped of invisible spoofing.
        picker.set_query(&families, format!("a\u{202e}{}", "b".repeat(500)));
        assert_eq!(picker.query.chars().count(), MAX_QUERY_CHARS);
        assert!(!picker.query.contains('\u{202e}'));
    }

    #[test]
    fn font_file_read_is_bounded_and_regular_only() {
        let dir =
            std::env::temp_dir().join(format!("crabby-paint-font-picker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("small.ttf");
        std::fs::write(&small, b"fontbytes").unwrap();
        assert_eq!(read_font_file(&small, 64).unwrap(), b"fontbytes");
        assert!(read_font_file(&small, 4).is_none(), "over cap refused");
        assert!(read_font_file(&dir, 64).is_none(), "directory refused");
        assert!(read_font_file(&dir.join("missing.ttf"), 64).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
