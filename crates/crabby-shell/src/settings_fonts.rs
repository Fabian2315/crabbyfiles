//! Settings complete-OS depth: Fonts — font inventory model.
//!
//! The classic Fonts applet lists installed families, previews
//! them, and installs/removes font files. This module is the
//! pure model: face inventory (family / style / weight /
//! format / source), install validation, enable-disable,
//! family grouping, search, and bounded text serialization.
//! It performs no I/O and never parses a font file — the font
//! backend supplies face metadata it read from real files, and
//! system faces cannot be removed here (only hidden), matching
//! how the classic applet protects system fonts.

pub const MAX_FACES: usize = 2048;
pub const MAX_FAMILY_LEN: usize = 96;
pub const MAX_PREVIEW_LEN: usize = 256;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontFormat {
    TrueType,
    OpenType,
    Woff2,
}

impl FontFormat {
    pub fn slug(self) -> &'static str {
        match self {
            FontFormat::TrueType => "ttf",
            FontFormat::OpenType => "otf",
            FontFormat::Woff2 => "woff2",
        }
    }
    pub fn from_slug(s: &str) -> Option<FontFormat> {
        match s {
            "ttf" => Some(FontFormat::TrueType),
            "otf" => Some(FontFormat::OpenType),
            "woff2" => Some(FontFormat::Woff2),
            _ => None,
        }
    }
    /// Format implied by a file name, if it is a font file.
    pub fn from_file_name(file: &str) -> Option<FontFormat> {
        let lower = file.to_ascii_lowercase();
        if lower.ends_with(".ttf") || lower.ends_with(".ttc") {
            Some(FontFormat::TrueType)
        } else if lower.ends_with(".otf") {
            Some(FontFormat::OpenType)
        } else if lower.ends_with(".woff2") {
            Some(FontFormat::Woff2)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontSource {
    System,
    User,
}

impl FontSource {
    pub fn slug(self) -> &'static str {
        match self {
            FontSource::System => "system",
            FontSource::User => "user",
        }
    }
    pub fn from_slug(s: &str) -> Option<FontSource> {
        match s {
            "system" => Some(FontSource::System),
            "user" => Some(FontSource::User),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontFace {
    pub family: String,
    /// Style name, e.g. "Regular", "Bold Italic".
    pub style: String,
    /// CSS weight 100..=900.
    pub weight: u16,
    pub format: FontFormat,
    pub source: FontSource,
    /// Hidden faces stay installed but leave font pickers.
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FontsError {
    InvalidFamily(String),
    InvalidWeight(u16),
    NotAFontFile(String),
    DuplicateFace { family: String, style: String },
    UnknownFace { family: String, style: String },
    SystemFaceProtected { family: String, style: String },
    InventoryFull,
    TextTooLong(usize),
}

impl std::fmt::Display for FontsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FontsError::InvalidFamily(n) => write!(f, "invalid font family: {n:?}"),
            FontsError::InvalidWeight(w) => write!(f, "invalid font weight: {w} (100..=900)"),
            FontsError::NotAFontFile(n) => write!(f, "not a font file: {n}"),
            FontsError::DuplicateFace { family, style } => {
                write!(f, "{family} {style} is already installed")
            }
            FontsError::UnknownFace { family, style } => {
                write!(f, "no such font face: {family} {style}")
            }
            FontsError::SystemFaceProtected { family, style } => {
                write!(
                    f,
                    "{family} {style} is a system font; hide it instead of removing"
                )
            }
            FontsError::InventoryFull => write!(f, "font inventory is full"),
            FontsError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for FontsError {}

fn valid_family(family: &str) -> bool {
    !family.is_empty()
        && family.len() <= MAX_FAMILY_LEN
        && family.chars().all(|c| {
            !c.is_control()
                && c != '='
                && c != ':'
                && !crate::settings_bundle::is_bidi_or_zero_width(c)
        })
        && !family.starts_with(' ')
        && !family.ends_with(' ')
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FontInventory {
    pub faces: Vec<FontFace>,
}

impl FontInventory {
    pub fn install(&mut self, face: FontFace) -> Result<(), FontsError> {
        if !valid_family(&face.family) || !valid_family(&face.style) {
            return Err(FontsError::InvalidFamily(face.family));
        }
        if !(100..=900).contains(&face.weight) || face.weight % 100 != 0 {
            return Err(FontsError::InvalidWeight(face.weight));
        }
        // Case-insensitive identity: "Arial Regular" and
        // "arial regular" are one face in every picker, and a
        // case-variant user copy must not shadow the protected
        // system face.
        if self.faces.iter().any(|f| {
            f.family.eq_ignore_ascii_case(&face.family) && f.style.eq_ignore_ascii_case(&face.style)
        }) {
            return Err(FontsError::DuplicateFace {
                family: face.family,
                style: face.style,
            });
        }
        if self.faces.len() >= MAX_FACES {
            return Err(FontsError::InventoryFull);
        }
        self.faces.push(face);
        self.faces
            .sort_by(|a, b| (&a.family, a.weight, &a.style).cmp(&(&b.family, b.weight, &b.style)));
        Ok(())
    }

    /// Validate an install candidate by file name before the
    /// backend reads it: only real font extensions pass.
    pub fn check_install_file(file: &str) -> Result<FontFormat, FontsError> {
        // A bare file name only: paths, hidden/dot names, NUL
        // or padding are not an install candidate the backend
        // should resolve relative to anywhere.
        let stem_ok = file
            .rsplit_once('.')
            .is_some_and(|(stem, _)| !stem.is_empty() && !stem.starts_with('.'));
        if !stem_ok
            || file.len() > MAX_FAMILY_LEN + 16
            || file.contains(['/', '\\'])
            || file.chars().any(|c| c.is_control())
            || file.trim() != file
        {
            return Err(FontsError::NotAFontFile(file.into()));
        }
        FontFormat::from_file_name(file).ok_or_else(|| FontsError::NotAFontFile(file.into()))
    }

    pub fn remove(&mut self, family: &str, style: &str) -> Result<FontFace, FontsError> {
        // Remove every matching non-system twin (proof24);
        // a system twin stays and does not shield user
        // twins behind it. Only-system is protected.
        let matches = |f: &FontFace| {
            f.family.eq_ignore_ascii_case(family) && f.style.eq_ignore_ascii_case(style)
        };
        if !self.faces.iter().any(&matches) {
            return Err(FontsError::UnknownFace {
                family: family.into(),
                style: style.into(),
            });
        }
        let Some(idx) = self
            .faces
            .iter()
            .position(|f| matches(f) && f.source != FontSource::System)
        else {
            return Err(FontsError::SystemFaceProtected {
                family: family.into(),
                style: style.into(),
            });
        };
        let removed = self.faces.remove(idx);
        self.faces
            .retain(|f| !(matches(f) && f.source != FontSource::System));
        Ok(removed)
    }

    pub fn set_enabled(
        &mut self,
        family: &str,
        style: &str,
        enabled: bool,
    ) -> Result<(), FontsError> {
        let mut found = false;
        for face in self.faces.iter_mut().filter(|f| {
            f.family.eq_ignore_ascii_case(family) && f.style.eq_ignore_ascii_case(style)
        }) {
            // All twins (proof24), not just the first.
            face.enabled = enabled;
            found = true;
        }
        if !found {
            return Err(FontsError::UnknownFace {
                family: family.into(),
                style: style.into(),
            });
        }
        Ok(())
    }

    /// Distinct family names, sorted, optionally enabled-only
    /// (what a font picker shows).
    pub fn families(&self, enabled_only: bool) -> Vec<String> {
        // Set dedupe: a linear contains() scan per face is
        // quadratic on a forged/oversized inventory.
        let mut set = std::collections::BTreeSet::new();
        for face in &self.faces {
            if enabled_only && !face.enabled {
                continue;
            }
            set.insert(face.family.clone());
        }
        set.into_iter().collect()
    }

    pub fn faces_of(&self, family: &str) -> Vec<&FontFace> {
        self.faces
            .iter()
            .filter(|f| f.family.eq_ignore_ascii_case(family))
            .collect()
    }

    pub fn search(&self, query: &str) -> Vec<String> {
        let q = query.to_lowercase();
        self.families(false)
            .into_iter()
            .filter(|f| f.to_lowercase().contains(&q))
            .collect()
    }

    pub fn to_text(&self) -> String {
        // Canonical export (proof24): valid faces only,
        // first twin wins, capped.
        let mut seen: Vec<(String, String)> = Vec::new();
        self.faces
            .iter()
            .filter(|f| {
                if seen.len() >= MAX_FACES
                    || !valid_family(&f.family)
                    || !valid_family(&f.style)
                    || !(100..=900).contains(&f.weight)
                    || f.weight % 100 != 0
                {
                    return false;
                }
                let key = (f.family.to_lowercase(), f.style.to_lowercase());
                if seen.contains(&key) {
                    return false;
                }
                seen.push(key);
                true
            })
            .map(|f| {
                format!(
                    "font.{}:{}={}:{}:{}:{}",
                    esc(&f.family),
                    esc(&f.style),
                    f.weight,
                    f.format.slug(),
                    f.source.slug(),
                    if f.enabled { "enabled" } else { "hidden" }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn from_text(text: &str) -> Result<(FontInventory, usize), FontsError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(FontsError::TextTooLong(text.len()));
        }
        let mut inv = FontInventory::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                let rest = key.strip_prefix("font.")?;
                let (family, style) = rest.split_once(':')?;
                let mut it = value.split(':');
                let weight: u16 = it.next()?.parse().ok()?;
                let format = FontFormat::from_slug(it.next()?)?;
                let source = FontSource::from_slug(it.next()?)?;
                let enabled = match it.next()? {
                    "enabled" => true,
                    "hidden" => false,
                    _ => return None,
                };
                if it.next().is_some() {
                    return None;
                }
                inv.install(FontFace {
                    family: unesc(family),
                    style: unesc(style),
                    weight,
                    format,
                    source,
                    enabled,
                })
                .ok()?;
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        Ok((inv, skipped))
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

/// Page preferences rendered as the Fonts rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontsSettings {
    pub inventory: FontInventory,
    /// Preview sample text (bounded, control-free).
    pub preview_text: String,
    /// Show hidden faces in the list.
    pub show_hidden: bool,
}

impl Default for FontsSettings {
    fn default() -> Self {
        FontsSettings {
            inventory: FontInventory::default(),
            preview_text: "The quick brown fox jumps over the lazy dog".into(),
            show_hidden: false,
        }
    }
}

impl FontsSettings {
    pub fn set_preview(&mut self, text: &str) -> Result<(), FontsError> {
        if text.len() > MAX_PREVIEW_LEN || text.chars().any(|c| c.is_control()) {
            return Err(FontsError::InvalidFamily(text.into()));
        }
        self.preview_text = text.to_string();
        Ok(())
    }

    pub fn to_text(&self) -> String {
        // Invalid forged preview exports as the default
        // (proof24), never control text the loader counts.
        let preview = if self.preview_text.len() > MAX_PREVIEW_LEN
            || self.preview_text.chars().any(|c| c.is_control())
        {
            FontsSettings::default().preview_text
        } else {
            self.preview_text.clone()
        };
        let mut lines = vec![
            format!("fonts.preview={}", esc(&preview)),
            format!("fonts.show_hidden={}", self.show_hidden),
        ];
        let inv = self.inventory.to_text();
        if !inv.is_empty() {
            lines.push(inv);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently defaults), an invalid
    /// boolean or preview is counted (never silently
    /// false/ignored), and inventory corruption adds up.
    pub fn from_text_counted(text: &str) -> Result<(FontsSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "fonts settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = FontsSettings::default();
        let mut skipped = 0usize;
        let mut rest = Vec::new();
        // Duplicate singletons: first valid wins, later
        // copies counted (proof20), like sibling parsers.
        let mut seen_preview = false;
        let mut seen_show_hidden = false;
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("fonts.preview", v)) => {
                    if seen_preview {
                        skipped += 1;
                    } else if s.set_preview(&unesc(v)).is_err() {
                        skipped += 1;
                    } else {
                        seen_preview = true;
                    }
                }
                Some(("fonts.show_hidden", v)) => match v.trim() {
                    "true" | "false" if seen_show_hidden => skipped += 1,
                    "true" => {
                        s.show_hidden = true;
                        seen_show_hidden = true;
                    }
                    "false" => {
                        s.show_hidden = false;
                        seen_show_hidden = true;
                    }
                    _ => skipped += 1,
                },
                _ => rest.push(line),
            }
        }
        let (inv, inv_skipped) =
            FontInventory::from_text(&rest.join("\n")).map_err(|e| e.to_string())?;
        s.inventory = inv;
        skipped += inv_skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> FontsSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn face(family: &str, style: &str, weight: u16, source: FontSource) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }

    #[test]
    fn inventory_rules() {
        let mut inv = FontInventory::default();
        inv.install(face("Inter", "Regular", 400, FontSource::System))
            .unwrap();
        inv.install(face("Inter", "Bold", 700, FontSource::System))
            .unwrap();
        inv.install(face("Fira Code", "Regular", 400, FontSource::User))
            .unwrap();
        assert_eq!(inv.families(false), vec!["Fira Code", "Inter"]);
        assert!(matches!(
            inv.install(face("Inter", "Regular", 400, FontSource::User)),
            Err(FontsError::DuplicateFace { .. })
        ));
        assert!(matches!(
            inv.install(face("X", "Regular", 450, FontSource::User)),
            Err(FontsError::InvalidWeight(450))
        ));
        assert!(matches!(
            inv.remove("Inter", "Regular"),
            Err(FontsError::SystemFaceProtected { .. })
        ));
        inv.set_enabled("Inter", "Regular", false).unwrap();
        inv.set_enabled("Inter", "Bold", false).unwrap();
        assert_eq!(inv.families(true), vec!["Fira Code"]);
        inv.remove("Fira Code", "Regular").unwrap();
        assert_eq!(inv.search("int"), vec!["Inter"]);
        assert_eq!(
            FontInventory::check_install_file("MyFont.OTF").unwrap(),
            FontFormat::OpenType
        );
        assert!(FontInventory::check_install_file("evil.exe").is_err());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = FontsSettings::default();
        s.inventory
            .install(face("Inter", "Bold Italic", 700, FontSource::User))
            .unwrap();
        s.set_preview("Pack my box").unwrap();
        assert_eq!(FontsSettings::from_text(&s.to_text()), s);
        let (inv, skipped) =
            FontInventory::from_text("font.Inter:Regular=400:ttf:system:enabled\ngarbage").unwrap();
        assert_eq!(inv.faces.len(), 1);
        assert_eq!(skipped, 1);
        assert!(FontInventory::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(s.set_preview(&"x".repeat(MAX_PREVIEW_LEN + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl FontsSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys; system faces are hide-only, never removable.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let hidden = self.inventory.faces.iter().filter(|f| !f.enabled).count();
        let mut rows = vec![
            row_toggle(
                "fonts.show_hidden",
                "Show hidden fonts",
                "Show hidden faces in the font list; stored preference",
                self.show_hidden,
            ),
            row_info(
                "fonts.preview",
                "Preview text",
                "Sample text used in font previews",
                self.preview_text.clone(),
            ),
            row_info(
                "fonts.face_count",
                "Installed fonts",
                "System faces can be hidden but not removed",
                format!("{} faces, {hidden} hidden", self.inventory.faces.len()),
            ),
        ];
        for face in self.inventory.faces.iter().take(32) {
            rows.push(row_info(
                &format!("fonts.face.{}.{}", face.family, face.style),
                &face.family,
                &face.style,
                if face.enabled {
                    "Shown".into()
                } else {
                    "Hidden".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys() {
        let rows = FontsSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "fonts.show_hidden"));
        assert!(rows.iter().any(|r| r.id == "fonts.preview"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_preview_and_oversize() {
        let long_preview = "x".repeat(MAX_PREVIEW_LEN + 1);
        let text = format!("fonts.show_hidden=banana\nfonts.preview={long_preview}\n");
        let (s, skipped) = FontsSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 2);
        assert!(!s.show_hidden);
        assert!(FontsSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn face(family: &str, style: &str, source: FontSource) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }
    #[test]
    fn proof7_case_variant_duplicate_face_refused() {
        let mut inv = FontInventory::default();
        inv.install(face("Arial", "Regular", FontSource::System))
            .unwrap();
        // Same face under different case: duplicate in pickers,
        // ambiguous remove/set_enabled, and a way to shadow the
        // protected system face with a removable user copy.
        assert!(inv
            .install(face("arial", "regular", FontSource::User))
            .is_err());
        assert_eq!(inv.faces.len(), 1);
    }
    #[test]
    fn proof7_check_install_file_rejects_paths_and_junk_names() {
        for bad in [
            "../../etc/evil.ttf",
            "/tmp/evil.ttf",
            "a/b.ttf",
            ".ttf",
            "evil.ttf\0",
            " evil.ttf",
            "evil.ttf ",
            "..ttf",
            ".hidden.ttf",
        ] {
            assert!(
                FontInventory::check_install_file(bad).is_err(),
                "{bad:?} accepted"
            );
        }
        assert_eq!(
            FontInventory::check_install_file("DejaVuSans.ttf").unwrap(),
            FontFormat::TrueType
        );
        assert_eq!(
            FontInventory::check_install_file("My Font.OTF").unwrap(),
            FontFormat::OpenType
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    fn face(family: &str, style: &str) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source: FontSource::User,
            enabled: true,
        }
    }

    #[test]
    fn proof16_font_lookup_case_insensitive_like_install() {
        let mut inv = FontInventory::default();
        inv.install(face("Arial", "Regular")).unwrap();
        assert_eq!(inv.faces_of("arial").len(), 1, "faces_of case-split");
        inv.set_enabled("arial", "regular", false)
            .expect("set_enabled case-split");
        assert!(!inv.faces[0].enabled);
        inv.remove("ARIAL", "REGULAR").expect("remove case-split");
        assert!(inv.faces.is_empty());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_fonts_duplicate_singletons_first_wins_counted() {
        let (s, skipped) = FontsSettings::from_text_counted(
            "fonts.show_hidden=false\nfonts.show_hidden=true\nfonts.preview=Safe\nfonts.preview=Pwned\n",
        ).unwrap();
        assert!(!s.show_hidden, "duplicate show_hidden last-won");
        assert_eq!(s.preview_text, "Safe");
        assert_eq!(skipped, 2, "duplicates not counted");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_face(source: FontSource) -> FontFace {
        FontFace {
            family: "Crabby Sans".into(),
            style: "Regular".into(),
            weight: 400,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }
    #[test]
    fn proof24_duplicate_twins_and_to_text_canonical() {
        let mut inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::User),
                proof24_face(FontSource::User),
            ],
        };
        inv.set_enabled("Crabby Sans", "Regular", false).unwrap();
        assert!(
            inv.families(true).is_empty(),
            "hidden twin still listed enabled"
        );
        // System twin first must not shield the removable user twin.
        let mut inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::System),
                proof24_face(FontSource::User),
            ],
        };
        inv.remove("Crabby Sans", "Regular").unwrap();
        assert_eq!(inv.faces.len(), 1);
        assert_eq!(inv.faces[0].source, FontSource::System);
        // to_text emits only valid deduplicated faces.
        let mut bad = proof24_face(FontSource::User);
        bad.weight = 0;
        let inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::User),
                proof24_face(FontSource::User),
                bad,
            ],
        };
        let (back, skipped) = FontInventory::from_text(&inv.to_text()).unwrap();
        assert_eq!(back.faces.len(), 1);
        assert_eq!(skipped, 0, "to_text emitted unparseable faces");
        let settings = FontsSettings {
            inventory: FontInventory::default(),
            preview_text: "bad\u{7}preview".into(),
            show_hidden: false,
        };
        let (back, skipped) = FontsSettings::from_text_counted(&settings.to_text()).unwrap();
        assert_eq!(
            skipped, 0,
            "control preview emitted: {:?}",
            back.preview_text
        );
        assert!(!back.preview_text.contains('\u{7}'));
    }
}
