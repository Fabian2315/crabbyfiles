//! Persisted viewer preferences: theme, library sort order and
//! export defaults, so a relaunch resumes where the last session
//! left off instead of resetting every choice. Slideshow
//! settings and recents keep their own files (older, separate);
//! this file is the rest.
//!
//! Same contract as the other prefs: small `key=value` text,
//! unknown keys ignored, values clamped/validated on load,
//! bounded read, atomic symlink-refusing write via
//! [`crate::safeio`]. A hand-edited or hostile file degrades to
//! defaults, never wedges startup.

use crate::edit::ExportFormat;
use crate::filters::Resample;
use crate::library::PhotoSort;
use crate::tools::BatchScope;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct ViewerPrefs {
    /// "light" / "dark" / "glass"; `None` = suite default.
    /// An explicit `--theme` flag still wins over the file.
    pub theme: Option<String>,
    pub sort: PhotoSort,
    pub export_format: ExportFormat,
    /// JPEG export quality 1..=100.
    pub export_jpeg_quality: u8,
    /// Export long-edge cap; 0 = full size.
    pub export_max_dim: u32,
    pub resample: Resample,
    /// Reopen with the Info panel showing.
    pub info_open: bool,
    /// Library-tools batch scope (format/quality/size share
    /// the export defaults above).
    pub batch_scope: BatchScope,
    /// Contact-sheet columns (2..=8).
    pub contact_cols: u32,
    /// Unknown `key=value` lines from the loaded file, preserved
    /// verbatim on save so an older build never destroys a
    /// newer build's settings (forward compatibility without
    /// clobbering). Bounded by the 64 KiB load cap; if the
    /// preserved lines plus known keys exceed the save cap,
    /// the atomic write refuses and the original stays intact.
    pub preserved: Vec<String>,
}

impl Default for ViewerPrefs {
    fn default() -> Self {
        Self {
            theme: None,
            sort: PhotoSort::NewestFirst,
            export_format: ExportFormat::Png,
            export_jpeg_quality: crate::jpeg_encode::DEFAULT_JPEG_QUALITY,
            export_max_dim: 0,
            resample: Resample::Bicubic,
            info_open: false,
            batch_scope: BatchScope::All,
            contact_cols: 4,
            preserved: Vec::new(),
        }
    }
}

fn sort_name(sort: PhotoSort) -> &'static str {
    match sort {
        PhotoSort::NewestFirst => "newest",
        PhotoSort::OldestFirst => "oldest",
        PhotoSort::Name => "name",
        PhotoSort::LargestFirst => "largest",
        PhotoSort::Rating => "rating",
    }
}

fn parse_sort(v: &str) -> Option<PhotoSort> {
    match v {
        "newest" => Some(PhotoSort::NewestFirst),
        "oldest" => Some(PhotoSort::OldestFirst),
        "name" => Some(PhotoSort::Name),
        "largest" => Some(PhotoSort::LargestFirst),
        "rating" => Some(PhotoSort::Rating),
        _ => None,
    }
}

fn format_name(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Png => "png",
        ExportFormat::Jpeg => "jpg",
        ExportFormat::Ppm => "ppm",
        ExportFormat::Bmp => "bmp",
        ExportFormat::Qoi => "qoi",
        ExportFormat::Gif => "gif",
        ExportFormat::Tga => "tga",
        ExportFormat::Pcx => "pcx",
        ExportFormat::Farbfeld => "ff",
        ExportFormat::Pam => "pam",
        ExportFormat::Tiff => "tiff",
    }
}

fn parse_format(v: &str) -> Option<ExportFormat> {
    match v {
        "png" => Some(ExportFormat::Png),
        "jpg" | "jpeg" => Some(ExportFormat::Jpeg),
        "ppm" => Some(ExportFormat::Ppm),
        "bmp" => Some(ExportFormat::Bmp),
        "qoi" => Some(ExportFormat::Qoi),
        "gif" => Some(ExportFormat::Gif),
        "tga" => Some(ExportFormat::Tga),
        "pcx" => Some(ExportFormat::Pcx),
        "ff" | "farbfeld" => Some(ExportFormat::Farbfeld),
        "pam" => Some(ExportFormat::Pam),
        "tiff" | "tif" => Some(ExportFormat::Tiff),
        _ => None,
    }
}

fn resample_name(resample: Resample) -> &'static str {
    match resample {
        Resample::Nearest => "nearest",
        Resample::Bilinear => "bilinear",
        Resample::Bicubic => "bicubic",
        Resample::AreaAverage => "area",
    }
}

fn parse_resample(v: &str) -> Option<Resample> {
    match v {
        "nearest" => Some(Resample::Nearest),
        "bilinear" => Some(Resample::Bilinear),
        "bicubic" => Some(Resample::Bicubic),
        "area" => Some(Resample::AreaAverage),
        _ => None,
    }
}

/// Parse a non-negative integer saturating at u64::MAX:
/// an overflow spelling (`export_max_dim=4294967296`) is a
/// big number to clamp, not an invalid value to default
/// (it read as 0 = unlimited, and dodged duplicate
/// conflicts).
pub(crate) fn parse_u64_saturating(v: &str) -> Option<u64> {
    let digits = v.strip_prefix('+').unwrap_or(v);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(digits.bytes().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add((b - b'0') as u64)
    }))
}

impl ViewerPrefs {
    pub fn clamped(mut self) -> Self {
        self.export_jpeg_quality = self.export_jpeg_quality.clamp(1, 100);
        // Export caps the GUI cycles through; anything else a
        // hand edit invents is clamped to a sane ceiling.
        self.export_max_dim = self.export_max_dim.min(65_536);
        self.contact_cols = self.contact_cols.clamp(2, 8);
        if let Some(theme) = &self.theme {
            if !matches!(theme.as_str(), "light" | "dark" | "glass") {
                self.theme = None;
            }
        }
        self
    }

    pub fn to_text(&self) -> String {
        let p = self.clone().clamped();
        let mut out = String::from("# Crabby Image Viewer preferences\n");
        if let Some(theme) = &p.theme {
            out.push_str(&format!("theme={theme}\n"));
        }
        out.push_str(&format!(
            "sort={}\nexport_format={}\nexport_jpeg_quality={}\nexport_max_dim={}\nresample={}\ninfo_open={}\nbatch_scope={}\ncontact_cols={}\n",
            sort_name(p.sort),
            format_name(p.export_format),
            p.export_jpeg_quality,
            p.export_max_dim,
            resample_name(p.resample),
            if p.info_open { "on" } else { "off" },
            p.batch_scope.name(),
            p.contact_cols,
        ));
        let mut seen_preserved: std::collections::HashSet<String> = Default::default();
        let mut emitted = 0usize;
        // Cap emitted lines, not examined ones: 256 forged
        // duplicates crowded out the valid line after them,
        // and an 8192-line examination cap silently dropped
        // a valid line after junk while save reported Ok.
        // The vec is already in memory; scanning it is
        // linear and emission stays capped.
        for line in p.preserved.iter() {
            if emitted >= 256 {
                break;
            }
            // Preserved lines are emitted verbatim, so a
            // line carrying a newline or a known key could
            // inject settings on reload; only single-line
            // unknown key=value lines survive.
            let line = line.trim();
            let Some((k, _)) = line.split_once('=') else {
                continue;
            };
            if line.contains(['\n', '\r'])
                || line.starts_with('#')
                || line.len() > 1024
                // Control/bidi bytes in a preserved line are
                // terminal/log injection, not a future setting.
                || line.chars().any(|c| {
                    c.is_control()
                        || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
                })
                // Duplicate unknown keys: the loader keeps
                // only the first, so emit only the first.
                || seen_preserved.contains(&k.trim().to_ascii_lowercase())
                || matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "theme"
                        | "sort"
                        | "export_format"
                        | "export_jpeg_quality"
                        | "export_max_dim"
                        | "resample"
                        | "info_open"
                        | "batch_scope"
                        | "contact_cols"
                )
            {
                continue;
            }
            // Stay inside the bounded-load cap: 256 preserved
            // lines of 1024 bytes emitted a file the loader
            // rejects whole, so save() failed forever after.
            if out.len() + line.len() + 1 > crate::safeio::MAX_PREFS_BYTES as usize {
                // Skip this line, not every later short one.
                continue;
            }
            seen_preserved.insert(k.trim().to_ascii_lowercase());
            emitted += 1;
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> Self {
        // Raw-text callers get the load cap too: past it the
        // duplicate-tracking scan grew quadratically.
        if text.len() as u64 > crate::safeio::MAX_PREFS_BYTES {
            return Self::default();
        }
        let mut p = Self::default();
        let d = Self::default();
        // Duplicate keys are ambiguous: a repeated known key
        // resets to default (never last-valid-wins), and a
        // repeated preserved key keeps only its first line.
        let mut seen: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            // Keys fold case like values: `SORT=name` is the
            // sort setting, not an unknown future key.
            let key_owned = k.trim().to_ascii_lowercase();
            let key = key_owned.as_str();
            // A later invalid (or identical) value never
            // clobbers; two different valid values are the
            // ambiguity that resets to default.
            let vl0 = v.to_ascii_lowercase();
            // Canonical spelling for duplicate comparison:
            // `jpg`/`jpeg`, `on`/`true`, `085`/`85` are one
            // value, not a conflicting duplicate.
            let canon = match key {
                "sort" => parse_sort(&vl0).map(|x| sort_name(x).to_string()),
                "export_format" => parse_format(&vl0).map(|x| format_name(x).to_string()),
                "resample" => parse_resample(&vl0).map(|x| resample_name(x).to_string()),
                "batch_scope" => BatchScope::parse(&vl0).map(|x| x.name().to_string()),
                "info_open" => match vl0.as_str() {
                    "on" | "true" | "yes" | "1" => Some("on".to_string()),
                    "off" | "false" | "no" | "0" => Some("off".to_string()),
                    _ => None,
                },
                // Canonicalise after clamping too: 101/200
                // are one clamped quality, not a conflict.
                "export_jpeg_quality" => {
                    parse_u64_saturating(v).map(|n| n.clamp(1, 100).to_string())
                }
                "export_max_dim" => parse_u64_saturating(v).map(|n| n.min(65_536).to_string()),
                "contact_cols" => parse_u64_saturating(v).map(|n| n.clamp(2, 8).to_string()),
                _ => Some(vl0.clone()),
            }
            .unwrap_or_else(|| vl0.clone());
            let valid = match key {
                "theme" => matches!(vl0.as_str(), "light" | "dark" | "glass"),
                "sort" => parse_sort(&vl0).is_some(),
                "export_format" => parse_format(&vl0).is_some(),
                "export_jpeg_quality" => parse_u64_saturating(v).is_some(),
                "export_max_dim" | "contact_cols" => parse_u64_saturating(v).is_some(),
                "resample" => parse_resample(&vl0).is_some(),
                "info_open" => matches!(
                    vl0.as_str(),
                    "on" | "true" | "yes" | "1" | "off" | "false" | "no" | "0"
                ),
                "batch_scope" => BatchScope::parse(&vl0).is_some(),
                _ => false,
            };
            if let Some((_, first)) = seen.iter().find(|(x, _)| x == key) {
                if !(valid && *first != canon) {
                    continue;
                }
                match key {
                    "theme" => p.theme = d.theme.clone(),
                    "sort" => p.sort = d.sort,
                    "export_format" => p.export_format = d.export_format,
                    "export_jpeg_quality" => p.export_jpeg_quality = d.export_jpeg_quality,
                    "export_max_dim" => p.export_max_dim = d.export_max_dim,
                    "resample" => p.resample = d.resample,
                    "info_open" => p.info_open = d.info_open,
                    "batch_scope" => p.batch_scope = d.batch_scope,
                    "contact_cols" => p.contact_cols = d.contact_cols,
                    _ => {}
                }
                continue;
            }
            // A known key is claimed by its first valid
            // value; an unknown key only by a preserved line
            // actually accepted below (a dropped control-
            // bearing line must not claim the key and lose
            // the valid line after it).
            if valid {
                seen.push((key.to_string(), canon.clone()));
            }
            // Enum/bool values fold case like theme always did:
            // `export_format=JPG` must not revert to PNG.
            let vl = v.to_ascii_lowercase();
            match key {
                // Invalid later values never clobber a valid
                // earlier one (theme/info_open used to).
                "theme" => {
                    let v = v.to_ascii_lowercase();
                    if matches!(v.as_str(), "light" | "dark" | "glass") {
                        p.theme = Some(v);
                    }
                }
                "sort" => {
                    if let Some(sort) = parse_sort(&vl) {
                        p.sort = sort;
                    }
                }
                "export_format" => {
                    if let Some(format) = parse_format(&vl) {
                        p.export_format = format;
                    }
                }
                "export_jpeg_quality" => {
                    if let Some(n) = parse_u64_saturating(v) {
                        p.export_jpeg_quality = n.min(u8::MAX as u64) as u8;
                    }
                }
                "export_max_dim" => {
                    if let Some(n) = parse_u64_saturating(v) {
                        p.export_max_dim = n.min(u32::MAX as u64) as u32;
                    }
                }
                "resample" => {
                    if let Some(resample) = parse_resample(&vl) {
                        p.resample = resample;
                    }
                }
                "info_open" => match vl.as_str() {
                    "on" | "true" | "yes" | "1" => p.info_open = true,
                    "off" | "false" | "no" | "0" => p.info_open = false,
                    _ => {}
                },
                "batch_scope" => {
                    if let Some(scope) = BatchScope::parse(&vl) {
                        p.batch_scope = scope;
                    }
                }
                "contact_cols" => {
                    if let Some(n) = parse_u64_saturating(v) {
                        p.contact_cols = n.min(u32::MAX as u64) as u32;
                    }
                }
                _ => {
                    // Cap preserved lines: unbounded unknown
                    // keys made to_text() emit a file the
                    // 64 KiB load rejects whole.
                    if p.preserved.len() < 256
                        && line.len() <= 1024
                        && !line.chars().any(|c| {
                            c.is_control()
                                || matches!(
                                    c,
                                    '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                                )
                        })
                    {
                        seen.push((key.to_string(), canon.clone()));
                        p.preserved.push(line.to_string());
                    }
                }
            }
        }
        p.clamped()
    }

    pub fn load(path: &std::path::Path) -> Self {
        crate::safeio::read_text_bounded(path, crate::safeio::MAX_PREFS_BYTES, "viewer prefs")
            .map(|t| Self::from_text(&t))
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        crate::safeio::write_prefs_atomic(path, &self.to_text())
    }
}

/// `$CRABBY_IMAGE_PREFS` override (tests/QA), else
/// `~/.config/crabby/image-viewer-prefs.txt` beside the
/// slideshow settings and recents.
pub fn default_prefs_path() -> Option<PathBuf> {
    // var_os: a non-UTF8 override is a valid Unix path,
    // not "unset" (env::var fell through to the default
    // file and loaded/saved the wrong one).
    if let Some(p) = std::env::var_os("CRABBY_IMAGE_PREFS") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    crate::safeio::home_config_path("image-viewer-prefs.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_clamps() {
        let p = ViewerPrefs {
            theme: Some("glass".into()),
            sort: PhotoSort::Rating,
            export_format: ExportFormat::Jpeg,
            export_jpeg_quality: 85,
            export_max_dim: 2048,
            resample: Resample::AreaAverage,
            info_open: true,
            batch_scope: BatchScope::Keepers,
            contact_cols: 6,
            preserved: Vec::new(),
        };
        assert_eq!(ViewerPrefs::from_text(&p.to_text()), p);
        let hostile = ViewerPrefs::from_text(
            "theme=neon\nsort=sideways\nexport_jpeg_quality=0\nexport_max_dim=999999999\nresample=magic\nbogus=1\nno-equals\n",
        );
        assert_eq!(hostile.theme, None);
        assert_eq!(hostile.sort, PhotoSort::NewestFirst);
        assert_eq!(hostile.export_jpeg_quality, 1);
        assert_eq!(hostile.export_max_dim, 65_536);
        assert_eq!(hostile.resample, Resample::Bicubic);
        assert_eq!(ViewerPrefs::from_text(""), ViewerPrefs::default());
        // Unknown (future) keys survive a load/save round trip.
        let future = ViewerPrefs::from_text("sort=name\nfuture_key=zap\nother=1\n");
        assert_eq!(future.sort, PhotoSort::Name);
        let saved = future.to_text();
        assert!(saved.contains("future_key=zap\n"), "{saved}");
        assert!(saved.contains("other=1\n"), "{saved}");
        assert_eq!(ViewerPrefs::from_text(&saved).preserved.len(), 2);
    }

    #[test]
    fn save_load_and_missing_file() {
        let dir = std::env::temp_dir().join(format!("crabby-viewer-prefs-{}", std::process::id()));
        let path = dir.join("prefs.txt");
        let p = ViewerPrefs {
            theme: Some("dark".into()),
            ..Default::default()
        };
        p.save(&path).unwrap();
        assert_eq!(ViewerPrefs::load(&path), p);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ViewerPrefs::load(&path), ViewerPrefs::default());
    }
}
