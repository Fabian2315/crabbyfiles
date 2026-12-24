//! Font discovery and per-glyph fallback (std only).
//!
//! [`FontDatabase`] scans font directories, probing each
//! `.ttf`/`.otf`/`.ttc` file's `cmap` coverage and family name
//! (every face of a collection registers separately) without
//! keeping the bytes;
//! fonts are loaded lazily on first use and cached. Resolution picks,
//! in order: the caller's preferred families, then any font covering
//! the character (color-emoji fonts only for emoji code points, and
//! preferred there). [`FontDatabase::shape`] shapes mixed-script text
//! into per-font runs: grapheme clusters stay together, emoji ZWJ
//! sequences resolve to a single ligature glyph when the emoji font
//! provides one (Noto Color Emoji does, via `ccmp`), and each run is
//! shaped with that font's ligatures/Arabic forms/kerning.
//!
//! CFF-flavored fonts/faces (`.otf` with `OTTO`, the CID-keyed
//! faces in Linux's NotoSansCJK `.ttc`) load through the Type 2
//! charstring interpreter, as do glyf `.ttc` faces (Windows/macOS
//! CJK fonts). Honest limits: there is
//! no fontconfig integration (no alias/substitution rules, no weight/
//! style matching beyond family preference order); color-bitmap emoji
//! glyphs resolve and measure but rasterize empty until CBDT decoding.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::font::{Font, GlyphId};
use crate::segment::graphemes;
use crate::shaping::{ShapedGlyph, Shaper};

/// Scan/load caps: a font directory is user-controlled input; a
/// symlink cycle or a multi-GB "font" must not hang/OOM startup.
pub const MAX_SCAN_DEPTH: usize = 12;
pub const MAX_SCAN_FILES: usize = 50_000;
pub const MAX_FONT_FILE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_FACES: usize = 8192;
const MAX_RESOLVE_CACHE: usize = 8192;

fn read_font_file(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FONT_FILE_BYTES {
        return None;
    }
    std::fs::read(path).ok()
}

/// One probed font face (a plain file, or one face of a collection).
pub struct FontFace {
    pub path: PathBuf,
    /// Face index within a `.ttc` collection (0 for a plain font).
    pub index: usize,
    pub family: Option<String>,
    /// Merged cmap coverage ranges.
    pub coverage: Vec<(u32, u32)>,
    pub is_color_bitmap: bool,
    pub is_variable: bool,
    loaded: Option<(Font, Shaper)>,
}

impl FontFace {
    fn covers(&self, cp: u32) -> bool {
        self.coverage
            .binary_search_by(|&(s, e)| {
                if cp < s {
                    std::cmp::Ordering::Greater
                } else if cp > e {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Load (once) and return the font + its shaper.
    pub fn load(&mut self) -> Option<(&Font, &Shaper)> {
        if self.loaded.is_none() {
            let bytes = read_font_file(&self.path)?;
            let font = Font::load_face(bytes, self.index).ok()?;
            let shaper = Shaper::from_font(&font);
            self.loaded = Some((font, shaper));
        }
        self.loaded.as_ref().map(|(f, s)| (f, s))
    }
}

/// Emoji-ish code points prefer color fonts.
fn is_emoji_cp(cp: u32) -> bool {
    matches!(cp,
        0x1F000..=0x1FAFF | 0x2600..=0x27BF | 0x2300..=0x23FF
        | 0x2B00..=0x2BFF | 0xFE0F | 0x200D)
}

/// A set of probed fonts with lazy loading and fallback resolution.
#[derive(Default)]
pub struct FontDatabase {
    faces: Vec<FontFace>,
    /// Family names in preference order (case-insensitive substring).
    preferences: Vec<String>,
    resolve_cache: HashMap<char, Option<usize>>,
}

impl FontDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    /// Database over the usual system font directories for this OS.
    pub fn system() -> Self {
        let mut db = Self::new();
        for dir in system_font_dirs() {
            db.scan_dir(&dir);
        }
        db
    }

    /// Preferred families, most preferred first (e.g. `["Noto Sans",
    /// "DejaVu Sans"]`). Matching is case-insensitive substring on the
    /// family name.
    pub fn set_preferences(&mut self, families: &[&str]) {
        self.preferences = families.iter().map(|s| s.to_lowercase()).collect();
        self.resolve_cache.clear();
    }

    pub fn face_count(&self) -> usize {
        self.faces.len()
    }
    pub fn faces(&self) -> &[FontFace] {
        &self.faces
    }
    pub fn face_mut(&mut self, index: usize) -> Option<&mut FontFace> {
        self.faces.get_mut(index)
    }

    /// Probe one font file, registering every loadable face (a
    /// `.ttc` collection contributes one face per loadable member).
    /// Returns how many faces were added (0 for corrupt files).
    pub fn add_file(&mut self, path: &Path) -> usize {
        let Some(bytes) = read_font_file(path) else {
            return 0;
        };
        self.add_faces_from(bytes, path.to_path_buf(), false)
    }

    /// Register faces from in-memory bytes (embedded fonts, tests).
    /// `label` is used as the face path; the parsed faces are kept
    /// loaded, so shaping works even though no such file exists.
    pub fn add_bytes(&mut self, bytes: Vec<u8>, label: &Path) -> usize {
        if bytes.len() as u64 > MAX_FONT_FILE_BYTES {
            return 0;
        }
        self.add_faces_from(bytes, label.to_path_buf(), true)
    }

    fn add_faces_from(&mut self, bytes: Vec<u8>, path: PathBuf, retain: bool) -> usize {
        let mut added = 0;
        for font in Font::load_faces(bytes) {
            if self.faces.len() >= MAX_FACES {
                break;
            }
            // Same file+face registered twice (overlapping scan
            // dirs) adds nothing but resolution cost.
            if self
                .faces
                .iter()
                .any(|f| f.path == path && f.index == font.face_index())
            {
                continue;
            }
            let family = font.family_name();
            let coverage = font.coverage();
            let is_color_bitmap = font.is_color_bitmap();
            let is_variable = font.is_variable();
            let index = font.face_index();
            let loaded = if retain {
                let shaper = Shaper::from_font(&font);
                Some((font, shaper))
            } else {
                None
            };
            self.faces.push(FontFace {
                path: path.clone(),
                index,
                family,
                coverage,
                is_color_bitmap,
                is_variable,
                loaded,
            });
            added += 1;
        }
        if added > 0 {
            self.resolve_cache.clear();
        }
        added
    }

    pub fn clear(&mut self) {
        self.faces.clear();
        self.resolve_cache.clear();
    }

    /// Faces whose coverage includes `ch` (before exact verification).
    pub fn covering_faces(&self, ch: char) -> Vec<usize> {
        self.faces
            .iter()
            .enumerate()
            .filter(|(_, f)| f.covers(ch as u32))
            .map(|(i, _)| i)
            .collect()
    }

    /// Recursively scan a directory for `.ttf`/`.otf`/`.ttc`/`.otc`
    /// files.
    /// Returns how many faces were added.
    pub fn scan_dir(&mut self, dir: &Path) -> usize {
        let mut added = 0;
        let mut seen_files = 0usize;
        // Canonical visited set: symlinked font directories are
        // followed (common on Linux), cycles are not.
        let mut visited: std::collections::HashSet<PathBuf> = Default::default();
        let mut stack = vec![(dir.to_path_buf(), 0usize)];
        while let Some((current, depth)) = stack.pop() {
            if depth > MAX_SCAN_DEPTH || seen_files >= MAX_SCAN_FILES {
                continue;
            }
            if let Ok(canon) = std::fs::canonicalize(&current) {
                if !visited.insert(canon) {
                    continue;
                }
            }
            let Ok(entries) = std::fs::read_dir(&current) else {
                continue;
            };
            let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.path());
            for entry in entries {
                if seen_files >= MAX_SCAN_FILES {
                    break;
                }
                let path = entry.path();
                if path.is_dir() {
                    stack.push((path, depth + 1));
                } else if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map_or(false, |e| {
                        ["ttf", "otf", "ttc", "otc"]
                            .iter()
                            .any(|ext| e.eq_ignore_ascii_case(ext))
                    })
                {
                    seen_files += 1;
                    added += self.add_file(&path);
                }
            }
        }
        added
    }

    fn preference_rank(&self, face: &FontFace) -> usize {
        let Some(family) = &face.family else {
            return self.preferences.len() + 1;
        };
        let family = family.to_lowercase();
        self.preferences
            .iter()
            .position(|p| family.contains(p.as_str()))
            .unwrap_or(self.preferences.len())
    }

    /// Index of the best face for `ch`, if any covers it. Exact glyph
    /// presence is verified on load (cmap ranges can over-report).
    pub fn resolve(&mut self, ch: char) -> Option<usize> {
        if let Some(cached) = self.resolve_cache.get(&ch) {
            return *cached;
        }
        let cp = ch as u32;
        let emoji = is_emoji_cp(cp);
        let mut candidates: Vec<usize> = self
            .faces
            .iter()
            .enumerate()
            .filter(|(_, f)| f.covers(cp))
            .map(|(i, _)| i)
            .collect();
        candidates.sort_by_key(|&i| {
            let face = &self.faces[i];
            (
                // Emoji: color fonts first. Text: color fonts last.
                if emoji == face.is_color_bitmap { 0 } else { 1 },
                self.preference_rank(face),
                i,
            )
        });
        let mut result = None;
        for idx in candidates {
            let has = self
                .faces
                .get_mut(idx)
                .and_then(|f| f.load())
                .map_or(false, |(font, _)| font.has_glyph(ch));
            if has {
                result = Some(idx);
                break;
            }
        }
        if self.resolve_cache.len() >= MAX_RESOLVE_CACHE {
            self.resolve_cache.clear();
        }
        self.resolve_cache.insert(ch, result);
        result
    }

    /// Shape mixed text into per-font runs. Grapheme clusters are kept
    /// in one font where possible; emoji ZWJ sequences become a single
    /// ligature glyph when available. Unresolvable characters use the
    /// first preferred/any face's `.notdef` (or are dropped if the
    /// database is empty).
    pub fn shape(&mut self, text: &str) -> Vec<FallbackRun> {
        // Assign each grapheme cluster to a face.
        let mut assignments: Vec<(usize, usize, usize)> = Vec::new(); // (face, byte_start, byte_end)
        let mut byte = 0usize;
        for cluster in graphemes(text) {
            let start = byte;
            byte += cluster.len();
            let face = self
                .resolve_cluster(cluster)
                .or_else(|| (!self.faces.is_empty()).then_some(0));
            match assignments.last_mut() {
                Some(last) if Some(last.0) == face && last.2 == start => {
                    last.2 = byte;
                }
                _ => {
                    if let Some(face) = face {
                        assignments.push((face, start, byte));
                    }
                }
            }
        }
        let mut runs = Vec::with_capacity(assignments.len());
        for (face_idx, start, end) in assignments {
            let slice = &text[start..end];
            let Some(face) = self.faces.get_mut(face_idx) else {
                continue;
            };
            let Some((font, shaper)) = face.load() else {
                continue;
            };
            let mut glyphs = shaper.shape(font, slice);
            for g in glyphs.iter_mut() {
                g.cluster += start;
            }
            runs.push(FallbackRun {
                face: face_idx,
                glyphs,
            });
        }
        runs
    }

    /// Face for a whole grapheme cluster: prefer a face covering every
    /// code point (so ZWJ emoji / combining sequences stay together),
    /// else the face for the first non-mark character.
    fn resolve_cluster(&mut self, cluster: &str) -> Option<usize> {
        let chars: Vec<char> = cluster.chars().collect();
        if chars.len() > 1 {
            // Try faces covering the base char, check full coverage.
            if let Some(base_face) = self.resolve(chars[0]) {
                let covers_all = chars.iter().all(|&c| {
                    self.faces[base_face].covers(c as u32) || matches!(c, '\u{200D}' | '\u{FE0F}')
                });
                if covers_all {
                    return Some(base_face);
                }
            }
            // Search any face covering all code points.
            let mut candidates: Vec<usize> = self
                .faces
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    chars
                        .iter()
                        .all(|&c| f.covers(c as u32) || matches!(c, '\u{200D}' | '\u{FE0F}'))
                })
                .map(|(i, _)| i)
                .collect();
            candidates.sort_by_key(|&i| (self.preference_rank(&self.faces[i]), i));
            for idx in candidates {
                // Coverage ranges can over-report; verify exactly.
                let exact =
                    self.faces
                        .get_mut(idx)
                        .and_then(|f| f.load())
                        .map_or(false, |(font, _)| {
                            chars
                                .iter()
                                .all(|&c| matches!(c, '\u{200D}' | '\u{FE0F}') || font.has_glyph(c))
                        });
                if exact {
                    return Some(idx);
                }
            }
        }
        chars.first().and_then(|&c| self.resolve(c))
    }

    /// Total shaped width in pixels, summing runs (each scaled by its
    /// own units-per-em).
    pub fn measure(&mut self, text: &str, pixel_size: f32) -> f32 {
        if !pixel_size.is_finite() || pixel_size <= 0.0 {
            return 0.0;
        }
        let runs = self.shape(text);
        let mut total = 0.0;
        for run in runs {
            if let Some(face) = self.faces.get_mut(run.face) {
                if let Some((font, _)) = face.load() {
                    let scale = pixel_size / font.units_per_em() as f32;
                    total += run.glyphs.iter().map(|g| g.x_advance).sum::<f32>() * scale;
                }
            }
        }
        total
    }
}

/// A run of glyphs shaped with one face.
#[derive(Debug, Clone, PartialEq)]
pub struct FallbackRun {
    /// Index into `FontDatabase::faces`.
    pub face: usize,
    pub glyphs: Vec<ShapedGlyph>,
}

impl FallbackRun {
    pub fn glyph_ids(&self) -> Vec<GlyphId> {
        self.glyphs.iter().map(|g| g.glyph).collect()
    }
}

/// Usual font directories per OS.
pub fn system_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if cfg!(target_os = "windows") {
        if let Ok(windir) = std::env::var("WINDIR") {
            dirs.push(PathBuf::from(windir).join("Fonts"));
        }
    } else if cfg!(target_os = "macos") {
        dirs.push(PathBuf::from("/System/Library/Fonts"));
        dirs.push(PathBuf::from("/Library/Fonts"));
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join("Library/Fonts"));
        }
    } else {
        dirs.push(PathBuf::from("/usr/share/fonts"));
        dirs.push(PathBuf::from("/usr/local/share/fonts"));
        // NixOS/Nix profiles keep fonts outside /usr: the system
        // profile, the per-user profile, and whatever XDG_DATA_DIRS
        // advertises (which on NixOS covers both, plus any font
        // package a wrapper adds). Without these the Nix package
        // rendered blank text.
        dirs.push(PathBuf::from("/run/current-system/sw/share/fonts"));
        if let Ok(xdg) = std::env::var("XDG_DATA_DIRS") {
            dirs.extend(xdg_font_dirs(&xdg));
        }
        if let Ok(data_home) = std::env::var("XDG_DATA_HOME") {
            if data_home.starts_with('/') {
                dirs.push(PathBuf::from(data_home).join("fonts"));
            }
        }
        // fontconfig's own directory list (/etc/fonts/fonts.conf +
        // conf.d): distros and users can point it anywhere (Arch
        // users commonly add ~/.local/share/fonts or extra trees).
        dirs.extend(fontconfig_font_dirs());
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(&home).join(".nix-profile/share/fonts"));
            dirs.push(PathBuf::from(&home).join(".fonts"));
            dirs.push(PathBuf::from(home).join(".local/share/fonts"));
        }
    }
    let mut unique: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !unique.contains(&dir) {
            unique.push(dir);
        }
    }
    unique
}

/// `<entry>/fonts` for each absolute entry of an `XDG_DATA_DIRS`
/// value (colon-separated; empty/relative entries are ignored, per
/// the XDG base-directory spec).
pub fn xdg_font_dirs(value: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in value.split(':') {
        // Absolute only, no control/format chars and no `..`
        // component (a crafted XDG value must not redirect the
        // font search), de-duplicated.
        if !entry.starts_with('/')
            || entry.chars().any(|c| c.is_control() || is_format_char(c))
            || Path::new(entry).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            continue;
        }
        let dir = PathBuf::from(entry).join("fonts");
        if !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

/// Extract `<dir>` entries from fontconfig XML. Handles the common
/// shapes: absolute paths, `~/...`, `$HOME/...`, and
/// `<dir prefix="xdg">fonts</dir>` (= `$XDG_DATA_HOME/fonts`).
/// The scan is tag-aware: `<dir>` lookalikes inside comments,
/// CDATA, processing instructions, a doctype subset, or another
/// tag's quoted attribute are not dir elements, and a `>` inside
/// a quoted attribute does not end a tag.
pub fn fontconfig_dirs_from_conf(
    xml: &str,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
) -> Vec<PathBuf> {
    // End of the tag starting at `rest[0] == '<'`: index just past
    // the closing '>', respecting quoted attribute values and,
    // for declarations, an internal subset [...].
    fn tag_end(rest: &str) -> Option<usize> {
        let mut depth = 0i32;
        let mut quote: Option<char> = None;
        for (i, ch) in rest.char_indices() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None => match ch {
                    '"' | '\'' => quote = Some(ch),
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    '>' if depth <= 0 => return Some(i + 1),
                    _ => {}
                },
            }
        }
        None
    }
    fn trim_xml_ws(text: &str) -> &str {
        text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
    }

    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("<!--") {
            match after.find("-->") {
                Some(end) => rest = &after[end + 3..],
                None => break,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            match after.find("]]>") {
                Some(end) => rest = &after[end + 3..],
                None => break,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            match after.find("?>") {
                Some(end) => rest = &after[end + 2..],
                None => break,
            }
            continue;
        }
        // Tag name (empty for </...>, <!...>, or junk).
        let name_len = rest[1..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')))
            .unwrap_or(rest.len() - 1);
        let name = &rest[1..1 + name_len];
        let Some(end) = tag_end(rest) else { break };
        let attrs = &rest[1 + name_len..end - 1];
        rest = &rest[end..];
        if name != "dir" {
            continue;
        }
        let Some((is_xdg, self_closing)) = parse_dir_attrs(attrs) else {
            // Malformed attribute list: the element mints no
            // directory; skip its content so a nested lookalike
            // cannot mint one either.
            match rest.find("</dir") {
                Some(close) => rest = &rest[close..],
                None => break,
            }
            continue;
        };
        if self_closing {
            continue;
        }
        // Content up to the matching </dir> (XML whitespace may
        // precede its '>').
        let mut content = None;
        let mut search = rest;
        loop {
            let Some(close) = search.find("</dir") else {
                break;
            };
            let after_name = &search[close + 5..];
            let after_ws = after_name.trim_start_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
            if after_ws.starts_with('>') {
                content = Some(&rest[..rest.len() - search.len() + close]);
                rest = &after_ws[1..];
                break;
            }
            search = &search[close + 5..];
        }
        let Some(content) = content else { break };
        let trimmed = trim_xml_ws(content);
        // A whole-content CDATA section is literal text; anything
        // else entity-decodes, and an unknown/bare entity refuses
        // the entry instead of surviving as a literal path name.
        let raw_owned = match trimmed
            .strip_prefix("<![CDATA[")
            .and_then(|t| t.strip_suffix("]]>"))
        {
            Some(literal) => trim_xml_ws(literal).to_string(),
            None => match xml_unescape_checked(trimmed) {
                Some(decoded) => decoded,
                None => continue,
            },
        };
        let raw = raw_owned.as_str();
        if raw.is_empty() {
            continue;
        }
        let path = if is_xdg {
            let base = xdg_data_home
                .map(PathBuf::from)
                .or_else(|| home.map(|h| PathBuf::from(h).join(".local/share")));
            base.and_then(|b| safe_join(b, raw))
        } else if let Some(stripped) = raw.strip_prefix("~/") {
            home.and_then(|h| safe_join(PathBuf::from(h), stripped))
        } else if let Some(stripped) = raw.strip_prefix("$HOME/") {
            home.and_then(|h| safe_join(PathBuf::from(h), stripped))
        } else if raw.starts_with('/')
            && !raw
                .chars()
                .any(|c| c.is_control() || is_format_char(c) || matches!(c, '<' | '>'))
            // `.`/`..`/empty components alias the named tree to a
            // different one (and defeat dedup); refused, never
            // resolved into a directory the config did not name.
            // One trailing slash is the common spelling and stays.
            && !raw
                .trim_end_matches('/')
                .split('/')
                .skip(1)
                .any(|component| matches!(component, "" | "." | ".."))
        {
            Some(PathBuf::from(raw))
        } else {
            None
        };
        if let Some(path) = path {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// Parse a `<dir>` attribute list: `(prefix_is_xdg, self_closing)`,
/// or None when the list is not well-formed XML attributes
/// (unquoted/valueless/duplicate attributes, `<` in a value,
/// junk after the self-closing slash). A malformed list selects
/// nothing and mints no directory.
fn parse_dir_attrs(attrs: &str) -> Option<(bool, bool)> {
    let chars: Vec<char> = attrs.chars().collect();
    let mut pos = 0usize;
    let mut seen: Vec<String> = Vec::new();
    let mut is_xdg = false;
    // XML whitespace only: NBSP between attributes or around
    // '=' is not a separator another XML reader would accept.
    let skip_ws = |chars: &[char], pos: &mut usize| {
        while chars
            .get(*pos)
            .is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
        {
            *pos += 1;
        }
    };
    loop {
        skip_ws(&chars, &mut pos);
        match chars.get(pos) {
            None => return Some((is_xdg, false)),
            // A '/' is only the self-closing marker immediately
            // before the tag's '>' (the end of this slice).
            Some('/') => {
                return (pos + 1 == chars.len()).then_some((is_xdg, true));
            }
            _ => {}
        }
        let start = pos;
        while chars
            .get(pos)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.'))
        {
            pos += 1;
        }
        if start == pos || !(chars[start].is_ascii_alphabetic() || chars[start] == '_') {
            return None;
        }
        let name: String = chars[start..pos].iter().collect();
        if name.matches(':').count() > 1
            || name.starts_with(':')
            || name.ends_with(':')
            || seen.contains(&name)
        {
            return None;
        }
        seen.push(name.clone());
        skip_ws(&chars, &mut pos);
        if chars.get(pos) != Some(&'=') {
            return None;
        }
        pos += 1;
        skip_ws(&chars, &mut pos);
        let Some(&quote) = chars.get(pos).filter(|c| **c == '"' || **c == '\'') else {
            return None;
        };
        pos += 1;
        let value_start = pos;
        while chars.get(pos).is_some_and(|c| *c != quote) {
            if chars[pos] == '<' {
                return None;
            }
            pos += 1;
        }
        if pos >= chars.len() {
            return None;
        }
        let value: String = chars[value_start..pos].iter().collect();
        pos += 1;
        if name == "prefix" {
            // Attribute values entity-decode as XML requires; an
            // unknown entity poisons the list.
            is_xdg = xml_unescape_checked(&value)? == "xdg";
        }
    }
}

fn is_format_char(c: char) -> bool {
    // Canonical extended set (proof93/94/95/157 parity): the
    // narrower list let Mongolian separators, Hangul fillers,
    // deprecated formats, tag chars, variation-selector
    // supplement, and Unicode-space lookalikes (NBSP, Ogham,
    // em/ideographic spaces) spoof an identity past this check.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00a0}' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{1680}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{2000}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{202f}' | '\u{205f}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3000}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Join a config-supplied relative path under `base`, refusing
/// absolute paths, `.`/`..`/empty components, and markup (a
/// crafted fonts.conf must not redirect the font search outside
/// the home/xdg tree or alias it to a different tree).
fn safe_join(base: PathBuf, rel: &str) -> Option<PathBuf> {
    use std::path::Component;
    if rel.is_empty()
        || rel
            .chars()
            .any(|c| c.is_control() || is_format_char(c) || matches!(c, '<' | '>'))
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        // components() normalizes interior `.` away, so judge
        // the raw spelling: no empty, `.`, or `..` component.
        || rel
            .trim_end_matches('/')
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
    {
        return None;
    }
    Some(base.join(rel))
}

/// Entity-decode XML text, or None on an unknown/bare entity or
/// a character reference to a control/format character (never
/// smuggled into a font directory path).
fn xml_unescape_checked(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let semi = rest[amp..].find(';')?;
        let entity = &rest[amp + 1..amp + semi];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "amp" => Some('&'),
            _ => {
                // Canonical digits only (`&#+47;` and `&#X2f;`
                // must not decode).
                let value = if let Some(h) = entity.strip_prefix("#x") {
                    (!h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| u32::from_str_radix(h, 16).ok())
                        .flatten()
                } else if let Some(d) = entity.strip_prefix('#') {
                    (!d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| d.parse::<u32>().ok())
                        .flatten()
                } else {
                    None
                };
                value
                    .and_then(char::from_u32)
                    .filter(|c| !c.is_control() && !is_format_char(*c))
            }
        }?;
        out.push(decoded);
        rest = &rest[amp + semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Font directories named by the system fontconfig configuration.
fn fontconfig_font_dirs() -> Vec<PathBuf> {
    let home = std::env::var("HOME").ok();
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let mut out = Vec::new();
    let mut conf_files = vec![PathBuf::from("/etc/fonts/fonts.conf")];
    if let Ok(entries) = std::fs::read_dir("/etc/fonts/conf.d") {
        let mut extra: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        extra.sort();
        conf_files.extend(extra);
    }
    for file in conf_files {
        if let Ok(xml) = std::fs::read_to_string(&file) {
            for dir in fontconfig_dirs_from_conf(&xml, home.as_deref(), xdg.as_deref()) {
                if !out.contains(&dir) {
                    out.push(dir);
                }
            }
        }
    }
    out
}

/// Which face discovery should prefer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontKind {
    Ui,
    Mono,
}

/// Embedded last-resort UI font (subset, SIL OFL; see
/// `assets/LICENSE.txt`). Guarantees text is never blank just
/// because a distro keeps fonts somewhere unexpected — the Arch
/// report that motivated this had a full desktop of fonts, none at
/// the Debian paths we used to hardcode.
pub fn embedded_fallback_font() -> Option<Font> {
    Font::load(include_bytes!("../assets/crabby-fallback-sans.ttf").to_vec()).ok()
}

fn normalized_stem(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// Filename score for discovery; higher is better. Distro layouts
/// differ wildly (Debian `truetype/noto/`, Arch `noto/`, `TTF/`,
/// `adobe-source-sans/`, `cantarell/`...), so discovery scans
/// recursively and ranks by name instead of trusting fixed paths.
fn font_candidate_score_weight(path: &Path, kind: FontKind, semibold: bool) -> i32 {
    let name = normalized_stem(path);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let mut score = match ext.as_str() {
        "ttf" => 30,
        "otf" => 25,
        "ttc" | "otc" => 10,
        _ => return i32::MIN,
    };
    let preferred: &[&str] = match kind {
        FontKind::Ui if cfg!(target_os = "windows") => &[
            "segoeui",
            "inter",
            "notosans",
            "liberationsans",
            "dejavu",
            "roboto",
            "opensans",
            "arial",
        ],
        FontKind::Ui if cfg!(target_os = "macos") => &[
            "sfns",
            "helveticaneue",
            "inter",
            "notosans",
            "liberationsans",
            "dejavu",
            "helvetica",
            "arial",
        ],
        FontKind::Ui => &[
            "notosans",
            "liberationsans",
            "segoeui",
            "sfns",
            "dejavu",
            "cantarell",
            "sourcesans",
            "inter",
            "roboto",
            "opensans",
            "firasans",
            "ubuntu",
            "lato",
            "helvetica",
            "arial",
            "notosanscjk",
            "droidsans",
        ],
        FontKind::Mono => &[
            "dejavusansmono",
            "notosansmono",
            "jetbrainsmono",
            "firacode",
            "hack",
            "inconsolata",
            "sourcecodepro",
            "ubuntumono",
            "liberationmono",
            "courier",
            "menlo",
            "consola",
            "sfnsmono",
        ],
    };
    for (i, family) in preferred.iter().enumerate() {
        if name.contains(family) {
            score += 1000 - (i as i32) * 20;
            break;
        }
    }
    if name.contains("regular") || name.ends_with("sans") || name.ends_with("mono") {
        score += 80;
    }
    if name.contains("sans") && kind == FontKind::Ui {
        score += 40;
    }
    if (name.contains("mono") || name.contains("code")) && kind == FontKind::Mono {
        score += 60;
    }
    for bad in [
        "italic",
        "oblique",
        "bold",
        "black",
        "heavy",
        "thin",
        "extralight",
        "ultralight",
        "light",
        "condensed",
        "narrow",
        "emoji",
        "symbol",
        "dingbat",
        "math",
        "music",
        "braille",
        "display",
        "poster",
    ] {
        if name.contains(bad) {
            score -= 150;
        }
    }
    if kind == FontKind::Ui {
        if name.contains("serif") && !name.contains("sansserif") {
            score -= 200;
        }
        if name.contains("mono") || name.contains("code") {
            score -= 120;
        }
    }
    if semibold {
        // A real semibold/demibold face is the WinUI emphasis
        // weight; bold is the fallback. Regular faces score low
        // so callers can tell "no bold face exists" apart.
        if name.contains("semibold") || name.contains("demibold") {
            score += 500;
        } else if name.contains("bold") {
            score += 420;
        } else if name.contains("medium") {
            score += 120;
        } else {
            score -= 300;
        }
    } else if name.contains("semibold") || name.contains("demibold") || name.contains("medium") {
        // Body text must be the regular weight, not a medium
        // face that happened to sort first.
        score -= 150;
    }
    score
}

fn font_covers_ascii(font: &Font) -> bool {
    ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .all(|c| font.glyph_id(c) != 0)
        && font
            .rasterize(font.glyph_id('A'), 16.0)
            .data
            .iter()
            .any(|&a| a > 0)
}

/// Recursively discover a loadable font under `dirs`, best filename
/// score first, verifying real ASCII coverage + rasterization.
/// Bounded: depth 8, 20k files considered, 64 load attempts.
pub fn discover_font_in_dirs(dirs: &[PathBuf], kind: FontKind) -> Option<Font> {
    discover_font_in_dirs_weight(dirs, kind, false)
}

fn discover_font_in_dirs_weight(dirs: &[PathBuf], kind: FontKind, semibold: bool) -> Option<Font> {
    let mut candidates: Vec<(i32, PathBuf)> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = dirs.iter().map(|d| (d.clone(), 0usize)).collect();
    let mut seen_files = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 8 || seen_files > 20_000 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // file_type avoids following symlink loops into parents.
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push((path, depth + 1));
            } else if file_type.is_file() {
                seen_files += 1;
                // Semibold discovery only accepts a genuinely
                // heavier face; returning the regular face would
                // silently erase emphasis instead of letting the
                // caller synthesize it.
                if semibold {
                    let name = normalized_stem(&path);
                    if !["semibold", "demibold", "bold", "medium"]
                        .iter()
                        .any(|w| name.contains(w))
                    {
                        continue;
                    }
                }
                let score = font_candidate_score_weight(&path, kind, semibold);
                if score > i32::MIN {
                    candidates.push((score, path));
                }
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.dedup_by(|a, b| a.1 == b.1);
    for (_, path) in candidates.into_iter().take(64) {
        let Some(bytes) = read_font_file(&path) else {
            continue;
        };
        for font in Font::load_faces(bytes) {
            if font_covers_ascii(&font) {
                return Some(font);
            }
        }
    }
    None
}

/// Directories discovery searches: `CRABBY_FONT_DIRS`
/// (colon-separated) overrides everything when set — a user escape
/// hatch and the hook tests use to simulate another distro layout.
fn discovery_dirs() -> Vec<PathBuf> {
    if let Ok(value) = std::env::var("CRABBY_FONT_DIRS") {
        if !value.trim().is_empty() {
            let sep = if cfg!(target_os = "windows") {
                ';'
            } else {
                ':'
            };
            return value
                .split(sep)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
        }
    }
    system_font_dirs()
}

/// Best system UI font, or the embedded fallback. Never `None` in
/// practice: blank UI text is the failure this exists to prevent.
pub fn load_ui_font() -> Option<Font> {
    discover_font_in_dirs(&discovery_dirs(), FontKind::Ui).or_else(embedded_fallback_font)
}

/// Real semibold/bold UI face matching [`load_ui_font`]'s family
/// preference, or `None` when the system has no heavier face
/// (callers then fall back to synthetic emphasis). Headings and
/// primary actions should use this: double-striking the regular
/// face reads as blur, not weight.
pub fn load_ui_font_semibold() -> Option<Font> {
    discover_font_in_dirs_weight(&discovery_dirs(), FontKind::Ui, true)
}

/// Best system monospace font (embedded UI font if none exists).
pub fn load_mono_font() -> Option<Font> {
    discover_font_in_dirs(&discovery_dirs(), FontKind::Mono).or_else(embedded_fallback_font)
}

impl FontDatabase {
    /// Add script-coverage fonts found anywhere under the system
    /// font dirs, matched by filename (Arabic/CJK/Devanagari/...).
    /// Curated fixed paths miss Arch-style layouts
    /// (`/usr/share/fonts/noto-cjk/...`); a full scan of a Noto
    /// install would probe ~1800 files, so this filters by name
    /// first and caps additions.
    pub fn add_system_script_fonts(&mut self) -> usize {
        const WANTED: &[&str] = &[
            "arabic",
            "cjk",
            "devanagari",
            "hebrew",
            "thai",
            "jp",
            "kr",
            "sc",
            "tc",
            "notosans",
            "dejavu",
            "droidsans",
            "emoji",
        ];
        let mut added = 0;
        let mut stack: Vec<(PathBuf, usize)> =
            discovery_dirs().into_iter().map(|d| (d, 0usize)).collect();
        let mut seen = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            if depth > 8 || seen > 20_000 || added >= 64 {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_dir() {
                    stack.push((path, depth + 1));
                } else if file_type.is_file() {
                    seen += 1;
                    let name = normalized_stem(&path);
                    let ext_ok = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map_or(false, |e| {
                            ["ttf", "otf", "ttc", "otc"]
                                .iter()
                                .any(|x| e.eq_ignore_ascii_case(x))
                        });
                    // Regular faces only: weights/italics add
                    // nothing for coverage.
                    let style_ok = !["italic", "oblique", "bold", "thin", "light", "condensed"]
                        .iter()
                        .any(|bad| name.contains(bad));
                    if ext_ok && style_ok && WANTED.iter().any(|w| name.contains(w)) {
                        added += self.add_file(&path);
                    }
                }
            }
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Option<FontDatabase> {
        let mut db = FontDatabase::new();
        let mut added = 0;
        for path in [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
        ] {
            added += db.add_file(Path::new(path));
        }
        if added < 3 {
            return None;
        }
        db.set_preferences(&["Noto Sans", "DejaVu Sans", "Noto Color Emoji"]);
        Some(db)
    }

    #[test]
    fn resolves_per_script() {
        let Some(mut db) = test_db() else { return };
        let latin = db.resolve('A').expect("latin resolves");
        assert!(db.faces()[latin]
            .family
            .as_deref()
            .unwrap_or("")
            .contains("Noto"));
        let arabic = db.resolve('\u{0628}').expect("arabic resolves");
        assert_ne!(arabic, latin);
        let deva = db.resolve('\u{0915}').expect("devanagari resolves");
        assert_ne!(deva, latin);
        // Emoji prefer the color font even though DejaVu covers some.
        if let Some(emoji) = db.resolve('\u{1F600}') {
            assert!(
                db.faces()[emoji].is_color_bitmap,
                "emoji should resolve to color font, got {:?}",
                db.faces()[emoji].family
            );
        }
    }

    #[test]
    fn shapes_mixed_runs_and_emoji_zwj() {
        let Some(mut db) = test_db() else { return };
        // Latin + Arabic + Latin => at least 2 runs, clusters preserved.
        let runs = db.shape("Hi \u{0628}\u{0627} ok");
        assert!(runs.len() >= 2, "runs: {runs:?}");
        let total_glyphs: usize = runs.iter().map(|r| r.glyphs.len()).sum();
        assert!(total_glyphs >= 6);
        // Arabic run glyphs are form-substituted (not .notdef).
        assert!(runs.iter().all(|r| r.glyphs.iter().all(|g| g.glyph != 0)));
        // Emoji ZWJ sequence: 👨‍👩‍👧 family. One cluster; ideally one
        // ligature glyph from the emoji font.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let runs = db.shape(family);
        assert_eq!(runs.len(), 1, "family emoji one run: {runs:?}");
        assert!(
            db.faces()[runs[0].face].is_color_bitmap,
            "family emoji in color font"
        );
        assert_eq!(
            runs[0].glyphs.len(),
            1,
            "ZWJ sequence is one ligature glyph: {:?}",
            runs[0].glyphs
        );
        assert!(runs[0].glyphs.iter().all(|g| g.cluster == 0));
        // Measure is positive and finite.
        let w = db.measure("Hello \u{0628}\u{0627}", 16.0);
        assert!(w > 0.0 && w.is_finite());
    }

    #[test]
    fn scan_dir_finds_dejavu() {
        let mut db = FontDatabase::new();
        let added = db.scan_dir(Path::new("/usr/share/fonts/truetype/dejavu"));
        if added == 0 {
            return; // fonts not installed in this environment
        }
        assert!(added >= 4);
        assert!(db.resolve('A').is_some());
    }
    #[test]
    fn collection_file_registers_each_face() {
        use crate::font::ttc_tests::{build_ttc, dejavu_pair, FaceSpec};
        let Some((regular, bold)) = dejavu_pair() else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("crabby-ttc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("DejaVu.ttc");
        std::fs::write(
            &path,
            build_ttc(&[FaceSpec::Embed(&regular), FaceSpec::Embed(&bold)]),
        )
        .unwrap();

        let mut db = FontDatabase::new();
        assert_eq!(db.add_file(&path), 2, "both collection faces register");
        assert_eq!(db.face_count(), 2);
        assert_eq!(db.faces()[0].index, 0);
        assert_eq!(db.faces()[1].index, 1);
        assert_eq!(db.faces()[0].family.as_deref(), Some("DejaVu Sans"));
        // Lazy load re-reads the collection and picks the right face.
        let (font, _) = db.face_mut(1).unwrap().load().expect("bold face loads");
        assert!(font.full_name().unwrap_or_default().contains("Bold"));
        assert!(db.resolve('A').is_some());
        let runs = db.shape("Hi");
        assert_eq!(runs.len(), 1);
        assert!(runs[0].glyphs.iter().all(|g| g.glyph != 0));

        // Directory scan picks up .ttc files too.
        let mut scanned = FontDatabase::new();
        assert_eq!(scanned.scan_dir(&dir), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdg_font_dirs_keeps_absolute_entries_only() {
        // NixOS shape: system + user profiles, plus junk to drop.
        let dirs = xdg_font_dirs(
            "/run/current-system/sw/share:/home/u/.nix-profile/share:relative::/nix/store/x-dejavu/share",
        );
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/run/current-system/sw/share/fonts"),
                PathBuf::from("/home/u/.nix-profile/share/fonts"),
                PathBuf::from("/nix/store/x-dejavu/share/fonts"),
            ]
        );
        assert!(xdg_font_dirs("").is_empty());
    }

    fn arch_fixture() -> Option<(PathBuf, Vec<u8>)> {
        // Any real TTF bytes; filenames/layout are what discovery sees.
        let bytes = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
            .or_else(|_| std::fs::read("/usr/share/fonts/TTF/DejaVuSans.ttf"))
            .ok()?;
        let root = std::env::temp_dir().join(format!("crabby-arch-fonts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Arch layout: family subdirs, no truetype/ level.
        for rel in [
            "noto/NotoSans-Regular.ttf",
            "noto/NotoSans-Bold.ttf",
            "noto/NotoColorEmoji.ttf",
            "TTF/DejaVuSans.ttf",
            "cantarell/Cantarell-Regular.otf",
            "adobe-source-sans/SourceSans3-Regular.otf",
            "liberation/LiberationSerif-Regular.ttf",
        ] {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        Some((root, bytes))
    }

    #[test]
    fn discovers_fonts_in_arch_layout() {
        let Some((root, _)) = arch_fixture() else {
            return;
        };
        let font = discover_font_in_dirs(&[root.clone()], FontKind::Ui)
            .expect("Arch-layout font discovered");
        assert!(font_covers_ascii(&font));
        // Only an .otf family present (typical minimal Arch GNOME).
        let only_otf = root.join("cantarell");
        assert!(discover_font_in_dirs(&[only_otf], FontKind::Ui).is_some());
        // Unknown family name still beats blank text.
        let unknown = root.join("unknown");
        std::fs::create_dir_all(&unknown).unwrap();
        std::fs::copy(
            root.join("TTF/DejaVuSans.ttf"),
            unknown.join("SomeRandomFont-Regular.ttf"),
        )
        .unwrap();
        assert!(discover_font_in_dirs(&[unknown], FontKind::Ui).is_some());
        // Empty dir: no discovery, but embedded fallback renders.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(discover_font_in_dirs(&[empty], FontKind::Ui).is_none());
        let embedded = embedded_fallback_font().expect("embedded font loads");
        assert!(font_covers_ascii(&embedded));
        assert_eq!(
            embedded.family_name().as_deref(),
            Some("Crabby Fallback Sans")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fontconfig_dirs_parse_common_shapes() {
        let xml = r#"<fontconfig>
          <dir>/usr/share/fonts</dir>
          <dir prefix="xdg">fonts</dir>
          <dir>~/.fonts</dir>
          <dir>$HOME/extra-fonts</dir>
          <dir>relative/ignored</dir>
        </fontconfig>"#;
        let dirs = fontconfig_dirs_from_conf(xml, Some("/home/zelenin"), None);
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/usr/share/fonts"),
                PathBuf::from("/home/zelenin/.local/share/fonts"),
                PathBuf::from("/home/zelenin/.fonts"),
                PathBuf::from("/home/zelenin/extra-fonts"),
            ]
        );
    }
    #[test]
    fn fontconfig_entities_comments_and_dedup() {
        let xml = "<!-- <dir>/nope</dir> --><dir>/usr/share/fonts</dir>\
                   <dir>/a&amp;b/fonts</dir><directory>/no</directory>\
                   <dir prefix=\"xdg\">fonts</dir><dir>~/myfonts</dir>";
        let dirs = fontconfig_dirs_from_conf(xml, Some("/home/u"), None);
        assert!(dirs.contains(&PathBuf::from("/usr/share/fonts")));
        assert!(dirs.contains(&PathBuf::from("/a&b/fonts")));
        assert!(!dirs.iter().any(|d| d.to_string_lossy().contains("nope")));
        assert!(dirs.contains(&PathBuf::from("/home/u/.local/share/fonts")));
        assert!(dirs.contains(&PathBuf::from("/home/u/myfonts")));
    }

    #[test]
    fn embedded_font_database_round_trip() {
        let mut db = FontDatabase::new();
        let bytes = include_bytes!("../assets/crabby-fallback-sans.ttf").to_vec();
        // Write to a temp file so lazy load works, register twice:
        // dedup keeps one face.
        let dir = std::env::temp_dir().join(format!("crabby-fallback-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("embedded.ttf");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(db.add_file(&path), 1);
        assert_eq!(db.add_file(&path), 0);
        assert_eq!(db.face_count(), 1);
        assert_eq!(db.resolve('A'), Some(0));
        let runs = db.shape("Hello");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].glyphs.len(), 5);
        assert!(db.measure("Hello", 16.0) > 0.0);
        assert!(!db.covering_faces('A').is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        // add_bytes keeps faces loaded: no file at the label path.
        let mut db = FontDatabase::new();
        let bytes = include_bytes!("../assets/crabby-fallback-sans.ttf").to_vec();
        assert_eq!(db.add_bytes(bytes, Path::new("embedded-label")), 1);
        assert_eq!(db.shape("Hello")[0].glyphs.len(), 5);
        assert!(db.measure("Hello", f32::NAN) == 0.0);
        let dirs = fontconfig_dirs_from_conf(
            "<dir/><dir>/a&#38;b</dir><dir><![CDATA[/cdata/fonts]]></dir>",
            Some("/home/u"),
            None,
        );
        assert_eq!(
            dirs,
            vec![PathBuf::from("/a&b"), PathBuf::from("/cdata/fonts")]
        );
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_entity_and_dir_traversal_refused() {
        // Non-canonical / control entities poison the entry,
        // never decode and never survive as a literal path name.
        assert_eq!(xml_unescape_checked("/a&#+47;b"), None);
        assert_eq!(xml_unescape_checked("/a&#x+2f;b"), None);
        assert_eq!(xml_unescape_checked("/a&#0;b"), None);
        assert_eq!(xml_unescape_checked("/a&#x202e;b"), None);
        assert_eq!(xml_unescape_checked("/a&#47;b"), Some("/a/b".to_string()));
        // Home/xdg joins must not escape via .. or absolute raw.
        let xml = "<dir prefix=\"xdg\">../../etc</dir><dir>~/../../etc</dir><dir prefix=\"xdg\">/etc</dir><dir prefix=\"xdg\">fonts</dir>";
        let dirs = fontconfig_dirs_from_conf(xml, Some("/home/u"), Some("/home/u/.local/share"));
        assert_eq!(dirs, vec![PathBuf::from("/home/u/.local/share/fonts")]);
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_xdg_and_fontconfig_hostile_dirs_refused() {
        // XDG entries: control/format, `..` components and
        // duplicates never become font search dirs.
        let dirs =
            xdg_font_dirs("/usr/share:/usr/share:/opt/../etc:/tmp/\u{2061}evil:relative:/var/lib");
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/usr/share/fonts"),
                PathBuf::from("/var/lib/fonts")
            ]
        );
        // Fontconfig: absolute paths get the same control/format/
        // markup refusal as safe_join; a spoofed prefix attribute
        // name does not select the xdg base.
        let xml = "<dir>/tmp/\u{061c}evil</dir><dir>/tmp/<b>evil</dir><dir xprefix=\"xdg\">fonts</dir><dir>/usr/share/fonts</dir>";
        let dirs = fontconfig_dirs_from_conf(xml, Some("/home/u"), Some("/home/u/.local/share"));
        assert_eq!(dirs, vec![PathBuf::from("/usr/share/fonts")]);
        assert_eq!(xml_unescape_checked("/a&#x2061;b"), None);
    }
}

#[cfg(test)]
mod proof96_tests {
    use super::*;
    #[test]
    fn proof96_canonical_extended_format_set() {
        // Narrow set missed these canonical (proof93/94/95) spoof chars.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_char(c), "{c:?} must be refused/stripped");
        }
        assert!(!is_format_char('a'));
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof139_tests {
    use super::*;
    #[test]
    fn proof139_fontconfig_dir_exact_tag_and_prefix() {
        let home = Some("/home/u");
        let xdg = Some("/home/u/.local/share");
        // Tag-name lookalikes are not <dir> elements.
        for tag in ["dir-foo", "dir_foo", "dir:foo"] {
            let xml = format!("<{tag}>/evil</dir><dir>/good</dir>");
            assert_eq!(
                fontconfig_dirs_from_conf(&xml, home, xdg),
                vec![PathBuf::from("/good")],
                "{tag}"
            );
        }
        // A prefix-looking token inside another attribute's quoted
        // value, or a duplicated prefix attribute, must not select
        // the xdg base (relative "fonts" then resolves nowhere).
        for xml in [
            "<dir foo=' prefix=\"xdg\" '>fonts</dir><dir>/good</dir>",
            "<dir prefix=\"xdg\" prefix=\"default\">fonts</dir><dir>/good</dir>",
            "<dir prefix=\"default\" prefix=\"xdg\">fonts</dir><dir>/good</dir>",
            "<dir prefix=xdg>fonts</dir><dir>/good</dir>",
        ] {
            assert_eq!(
                fontconfig_dirs_from_conf(xml, home, xdg),
                vec![PathBuf::from("/good")],
                "{xml}"
            );
        }
        // Well-formed prefix still works, incl. XML whitespace
        // around '='.
        for xml in [
            "<dir prefix=\"xdg\">fonts</dir>",
            "<dir prefix = 'xdg' >fonts</dir>",
        ] {
            assert_eq!(
                fontconfig_dirs_from_conf(xml, home, xdg),
                vec![PathBuf::from("/home/u/.local/share/fonts")],
                "{xml}"
            );
        }
    }
}

#[cfg(test)]
mod proof142_tests {
    use super::*;

    #[test]
    fn proof142_fontconfig_dotdot_alias_and_prefix_exact() {
        let home = Some("/home/u");
        let xdg = Some("/home/u/.local/share");
        // `..` / `.` components alias an absolute dir to a
        // different tree than it names; refused, not resolved.
        for xml in [
            "<dir>/usr/share/fonts/../fonts</dir><dir>/good</dir>",
            "<dir>/usr/./share/fonts</dir><dir>/good</dir>",
            "<dir>/usr/share/fonts/..</dir><dir>/good</dir>",
        ] {
            assert_eq!(
                fontconfig_dirs_from_conf(xml, home, xdg),
                vec![PathBuf::from("/good")],
                "{xml}"
            );
        }
        assert_eq!(
            fontconfig_dirs_from_conf("<dir>/usr/share/fonts</dir>", home, xdg),
            vec![PathBuf::from("/usr/share/fonts")],
            "absolute pin"
        );
        // Prefix attribute list is XML: NBSP is not whitespace, a
        // name cannot start with a digit, and junk after a slash
        // does not leave a parsed prefix standing.
        for xml in [
            "<dir prefix\u{a0}=\"xdg\">fonts</dir><dir>/good</dir>",
            "<dir\u{a0}prefix=\"xdg\">fonts</dir><dir>/good</dir>",
            "<dir 1prefix=\"xdg\" prefix=\"xdg\">fonts</dir><dir>/good</dir>",
            "<dir prefix=\"xdg\" / junk>fonts</dir><dir>/good</dir>",
        ] {
            assert_eq!(
                fontconfig_dirs_from_conf(xml, home, xdg),
                vec![PathBuf::from("/good")],
                "{xml:?}"
            );
        }
        // Entity-encoded attribute value decodes as XML requires.
        assert_eq!(
            fontconfig_dirs_from_conf("<dir prefix=\"x&#100;g\">fonts</dir>", home, xdg),
            vec![PathBuf::from("/home/u/.local/share/fonts")],
            "entity prefix pin"
        );
    }
}

#[cfg(test)]
mod proof159_tests {
    use super::*;

    #[test]
    fn proof159_fontconfig_extraction_exact() {
        let home = Some("/home/u");
        let xdg = Some("/home/u/.local/share");
        let good = vec![PathBuf::from("/good")];
        // <dir> lookalikes inside CDATA, a PI, or another tag's
        // quoted attribute are not fontconfig dir elements.
        for xml in [
            "<![CDATA[<dir>/evil</dir>]]><dir>/good</dir>",
            "<?pi <dir>/evil</dir> ?><dir>/good</dir>",
            "<x a=\"<dir>/evil</dir>\"><dir>/good</dir>",
            "<!-- <dir>/evil</dir> --><dir>/good</dir>",
        ] {
            assert_eq!(fontconfig_dirs_from_conf(xml, home, xdg), good, "{xml}");
        }
        // XML whitespace before the closing tag's '>' is legal, and
        // a '>' inside a quoted attribute does not end the tag.
        assert_eq!(
            fontconfig_dirs_from_conf("<dir>/good</dir ><dir>/also</dir>", home, xdg),
            vec![PathBuf::from("/good"), PathBuf::from("/also")],
            "closing-tag whitespace"
        );
        assert_eq!(
            fontconfig_dirs_from_conf("<dir foo=\"a>b\">/good</dir>", home, xdg),
            good,
            "quoted > in attribute"
        );
        assert_eq!(
            fontconfig_dirs_from_conf("<dir foo=\"a/\">/good</dir>", home, xdg),
            good,
            "quoted slash is not self-closing"
        );
        // Only XML whitespace trims the path text.
        assert_eq!(
            fontconfig_dirs_from_conf("<dir> /good </dir>", home, xdg),
            good,
            "XML whitespace trim pin"
        );
        assert!(
            fontconfig_dirs_from_conf("<dir>\u{a0}/good</dir>", home, xdg).is_empty(),
            "NBSP is not XML whitespace"
        );
        // Canonical format/space spoof set (proof157 parity):
        // Ogham/NBSP/em/ideographic spaces never mint a directory.
        for xml in [
            "<dir>/usr/share/fonts\u{1680}x</dir><dir>/good</dir>",
            "<dir>/usr/share/\u{a0}fonts</dir><dir>/good</dir>",
            "<dir>/usr/share/fonts\u{2003}</dir><dir>/good</dir>",
            "<dir>/usr/share/fonts\u{3000}</dir><dir>/good</dir>",
        ] {
            assert_eq!(fontconfig_dirs_from_conf(xml, home, xdg), good, "{xml:?}");
        }
        assert_eq!(
            xdg_font_dirs("/usr/share:/opt/\u{1680}evil:/var/lib"),
            vec![
                PathBuf::from("/usr/share/fonts"),
                PathBuf::from("/var/lib/fonts")
            ],
            "xdg format-space entry refused"
        );
        // Relative joins: no `.` aliasing, no empty components, no
        // markup smuggled into the joined path.
        for xml in [
            "<dir prefix=\"xdg\">fonts/./sub</dir><dir>/good</dir>",
            "<dir prefix=\"xdg\">fonts//sub</dir><dir>/good</dir>",
            "<dir prefix=\"xdg\">fonts<dir>/sub</dir><dir>/good</dir>",
            "<dir>~/fonts/./sub</dir><dir>/good</dir>",
        ] {
            assert_eq!(fontconfig_dirs_from_conf(xml, home, xdg), good, "{xml}");
        }
        assert_eq!(
            fontconfig_dirs_from_conf("<dir prefix=\"xdg\">fonts/sub</dir>", home, xdg),
            vec![PathBuf::from("/home/u/.local/share/fonts/sub")],
            "relative join pin"
        );
        assert_eq!(
            fontconfig_dirs_from_conf("<dir>/usr/share/fonts/</dir>", home, xdg),
            vec![PathBuf::from("/usr/share/fonts")],
            "trailing slash pin"
        );
    }
}
