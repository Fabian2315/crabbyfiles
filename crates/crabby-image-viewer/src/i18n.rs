//! Chrome i18n (En/Fr/De/Es): toolbar, panels, status hints,
//! empty/error states and compare labels. Filenames, EXIF/XMP
//! values and profile names are never translated; long status
//! prose with embedded counts remains English (honest limit).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}

/// Encoding/modifier suffix (`UTF-8`, `euro`): starts
/// and ends alphanumeric, no consecutive separators;
/// punctuation-only suffixes are junk.
fn valid_locale_suffix(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
        && !s.contains("--")
        && !s.contains("__")
        && !s.contains("-_")
        && !s.contains("_-")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

impl Locale {
    pub fn parse(s: &str) -> Option<Self> {
        // POSIX names carry an `@modifier` suffix
        // (fr_FR@euro) and C/POSIX mean English. The shape
        // is exact: empty subtags/modifiers (`fr@`,
        // `fr--FR`) are not locales a writer produced.
        let s = s.trim();
        // No locale name is anywhere near this long; the
        // cap keeps junk input from allocating a subtag
        // vec proportional to its size.
        if s.len() > 256 {
            return None;
        }
        let (base, modifier) = match s.split_once('@') {
            Some((base, modifier)) => (base, Some(modifier)),
            None => (s, None),
        };
        if let Some(m) = modifier {
            if !valid_locale_suffix(m) {
                return None;
            }
        }
        let (base, encoding) = match base.split_once('.') {
            Some((base, encoding)) => (base, Some(encoding)),
            None => (base, None),
        };
        if let Some(e) = encoding {
            if !valid_locale_suffix(e) {
                return None;
            }
        }
        let mut tokens = base.split(['-', '_']);
        let lang = tokens.next().unwrap_or("").to_ascii_lowercase();
        let subtags: Vec<&str> = tokens.collect();
        // Subtags have shapes (BCP 47 / POSIX): script is
        // 4 letters, region 2 letters or 3 digits, variant
        // 5-8 alphanumerics or digit+3; "fr-1", "fr-a",
        // "fr-abcdefghij" and unbounded subtag chains are
        // junk no locale writer produced. POSIX also
        // allows a trailing POSIX variant (en_US_POSIX).
        // Sequence: optional script, optional region,
        // then variants; repeated regions/scripts
        // (fr-FR-FR) are junk.
        // Reject over-long chains before the loop: it
        // lowercased and linearly searched every distinct
        // variant even after shape_ok was already false,
        // quadratic on junk input.
        if subtags.len() > 12 {
            return None;
        }
        let mut stage = 0u8; // 0 script, 1 region, 2 variant
        let mut seen_variants: Vec<String> = Vec::new();
        let mut shape_ok = true;
        let mut ext_singletons: Vec<String> = Vec::new();
        let mut in_extension = false;
        let mut ext_has_subtag = false;
        for t in &subtags {
            // BCP 47 extension / private-use singletons
            // (fr-FR-u-ca-buddhist, de-DE-x-private): the
            // singleton needs at least one following
            // 2-8 alnum subtag; contents are ignored.
            if t.len() == 1 && t.chars().all(|c| c.is_ascii_alphanumeric()) {
                if in_extension && !ext_has_subtag {
                    shape_ok = false;
                    break;
                }
                let folded = t.to_ascii_lowercase();
                if ext_singletons.contains(&folded) {
                    shape_ok = false;
                    break;
                }
                ext_singletons.push(folded);
                in_extension = true;
                ext_has_subtag = false;
                continue;
            }
            if in_extension {
                if !(2..=8).contains(&t.len()) || !t.chars().all(|c| c.is_ascii_alphanumeric()) {
                    shape_ok = false;
                    break;
                }
                ext_has_subtag = true;
                continue;
            }
            let alpha = t.chars().all(|c| c.is_ascii_alphabetic());
            let digit = t.chars().all(|c| c.is_ascii_digit());
            let alnum = t.chars().all(|c| c.is_ascii_alphanumeric());
            let kind = if t.len() == 4 && alpha && stage == 0 {
                stage = 1;
                0
            } else if (t.len() == 2 && alpha || t.len() == 3 && digit) && stage <= 1 {
                stage = 2;
                1
            } else if alnum
                && ((5..=8).contains(&t.len()) && t.chars().any(|c| c.is_ascii_alphabetic())
                    || t.len() == 4 && t.chars().next().is_some_and(|c| c.is_ascii_digit()))
            {
                stage = 2;
                2
            } else {
                shape_ok = false;
                break;
            };
            if kind == 2 {
                let folded = t.to_ascii_lowercase();
                if seen_variants.contains(&folded) {
                    shape_ok = false;
                    break;
                }
                seen_variants.push(folded);
            }
        }
        if in_extension && !ext_has_subtag {
            shape_ok = false;
        }
        if !shape_ok {
            return None;
        }
        // The language token itself is exact (2-3 letters,
        // ISO-639-1 or -2): "f"/"fr1" are not locales, and
        // C/POSIX take no subtags. fra/deu/spa are French/
        // German/Spanish, not an English fallthrough.
        match lang.as_str() {
            "en" | "eng" => Some(Self::En),
            "c" | "posix" if subtags.is_empty() => Some(Self::En),
            "fr" | "fra" | "fre" => Some(Self::Fr),
            "de" | "deu" | "ger" => Some(Self::De),
            "es" | "spa" => Some(Self::Es),
            _ => None,
        }
    }
    pub fn from_env() -> Self {
        let var = |key: &str| std::env::var_os(key);
        locale_from_os_vars(
            var("CRABBY_VIEWER_LOCALE").as_deref(),
            var("CRABBY_LOCALE").as_deref(),
            var("LC_ALL").as_deref(),
            var("LC_MESSAGES").as_deref(),
            var("LANG").as_deref(),
        )
    }
}

/// Locale precedence: explicit Crabby overrides, then
/// LC_ALL, LC_MESSAGES, LANG (POSIX order). A non-empty
/// value at a level is absolute: an unparseable explicit
/// override or LC_ALL means English, never a silent
/// fallthrough to a lower-precedence locale. Empty is unset.
/// Env-layer precedence: a non-UTF8 value is present and
/// unparseable (absolute, per the contract below), not
/// "unset" — `env::var(..).ok()` mapped NotUnicode to
/// None and silently fell through to a lower locale.
pub(crate) fn locale_from_os_vars(
    crabby_viewer: Option<&std::ffi::OsStr>,
    crabby: Option<&std::ffi::OsStr>,
    lc_all: Option<&std::ffi::OsStr>,
    lc_messages: Option<&std::ffi::OsStr>,
    lang: Option<&std::ffi::OsStr>,
) -> Locale {
    for value in [crabby_viewer, crabby, lc_all, lc_messages, lang] {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            match v.to_str() {
                // Whitespace-only is unset, as in
                // locale_from_vars.
                Some(text) if text.trim().is_empty() => continue,
                Some(text) => return Locale::parse(text).unwrap_or(Locale::En),
                None => return Locale::En,
            }
        }
    }
    Locale::En
}

pub(crate) fn locale_from_vars(
    crabby_viewer: Option<&str>,
    crabby: Option<&str>,
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
) -> Locale {
    for value in [crabby_viewer, crabby, lc_all, lc_messages, lang] {
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            return Locale::parse(v).unwrap_or(Locale::En);
        }
    }
    Locale::En
}

pub struct Strings {
    pub gallery: &'static str,
    pub albums: &'static str,
    pub edit: &'static str,
    pub fit: &'static str,
    pub rotate: &'static str,
    pub info: &'static str,
    pub play: &'static str,
    pub pause: &'static str,
    pub resume: &'static str,
    pub theme: &'static str,
    pub recent: &'static str,
    pub open_demo: &'static str,
    pub compare: &'static str,
    pub previous: &'static str,
    pub next: &'static str,
    pub zoom_in: &'static str,
    pub zoom_out: &'static str,
    pub actual_size: &'static str,
    pub no_image: &'static str,
    pub dimensions: &'static str,
    pub megapixels: &'static str,
    pub animation: &'static str,
    pub frame: &'static str,
    pub no_exif: &'static str,
    pub original_no_edits: &'static str,
    pub filter: &'static str,
    pub before: &'static str,
    pub after: &'static str,
    pub undo: &'static str,
    pub redo: &'static str,
    pub auto: &'static str,
    pub reset: &'static str,
    pub favorite: &'static str,
    pub favorited: &'static str,
    pub search_photos: &'static str,
    pub could_not_open: &'static str,
    pub drop_hint: &'static str,
    pub drop_hint2: &'static str,
    pub show_controls: &'static str,
    pub pinned: &'static str,
    pub current: &'static str,
    pub analysis: &'static str,
    pub palette: &'static str,
    pub sharpness: &'static str,
    pub export_copy: &'static str,
    pub library: &'static str,
    pub results: &'static str,
    pub clear_filters: &'static str,
    pub new_album: &'static str,
    pub tools: &'static str,
    pub duplicates: &'static str,
    pub scan_duplicates: &'static str,
    pub batch_export: &'static str,
    pub contact_sheet: &'static str,
    pub keeper: &'static str,
    pub dismiss_group: &'static str,
}

pub fn strings(locale: Locale) -> Strings {
    match locale {
        Locale::En => Strings {
            gallery: "Gallery",
            albums: "Albums",
            edit: "Edit",
            fit: "Fit",
            rotate: "Rotate",
            info: "Info",
            play: "Play",
            pause: "Pause",
            resume: "Resume",
            theme: "Theme",
            recent: "Recent photos",
            open_demo: "Open demo gallery",
            compare: "Compare",
            previous: "Previous photo",
            next: "Next photo",
            zoom_in: "Zoom in",
            zoom_out: "Zoom out",
            actual_size: "Actual size",
            no_image: "No image open",
            dimensions: "Dimensions",
            megapixels: "Megapixels",
            animation: "Animation",
            frame: "Frame",
            no_exif: "No EXIF metadata in this image.",
            original_no_edits: "Original · no edits",
            filter: "Filter",
            before: "BEFORE",
            after: "AFTER",
            undo: "Undo",
            redo: "Redo",
            auto: "Auto",
            reset: "Reset",
            favorite: "Favorite",
            favorited: "Favorited",
            search_photos: "Search photos",
            could_not_open: "Could not open this image",
            drop_hint: "Drop photos or a folder here, paste an image (Ctrl+V),",
            drop_hint2: "or open one from CrabbyFiles. The whole folder becomes the gallery.",
            show_controls: "F or Esc to show controls",
            pinned: "Pinned",
            current: "Current",
            analysis: "Analysis",
            palette: "Palette",
            sharpness: "Sharpness",
            export_copy: "Export edited copy",
            library: "Library",
            results: "Results",
            clear_filters: "Clear filters",
            new_album: "New album",
            tools: "Tools",
            duplicates: "Duplicates",
            scan_duplicates: "Scan for duplicates",
            batch_export: "Batch export",
            contact_sheet: "Contact sheet",
            keeper: "Keeper",
            dismiss_group: "Not duplicates",
        },
        Locale::Fr => Strings {
            gallery: "Galerie",
            albums: "Albums",
            edit: "Modifier",
            fit: "Ajuster",
            rotate: "Pivoter",
            info: "Infos",
            play: "Lire",
            pause: "Pause",
            resume: "Reprendre",
            theme: "Thème",
            recent: "Photos récentes",
            open_demo: "Ouvrir la galerie démo",
            compare: "Comparer",
            previous: "Photo précédente",
            next: "Photo suivante",
            zoom_in: "Zoomer",
            zoom_out: "Dézoomer",
            actual_size: "Taille réelle",
            no_image: "Aucune image ouverte",
            dimensions: "Dimensions",
            megapixels: "Mégapixels",
            animation: "Animation",
            frame: "Image",
            no_exif: "Aucune métadonnée EXIF dans cette image.",
            original_no_edits: "Original · aucune retouche",
            filter: "Filtre",
            before: "AVANT",
            after: "APRÈS",
            undo: "Annuler",
            redo: "Rétablir",
            auto: "Auto",
            reset: "Réinitialiser",
            favorite: "Favori",
            favorited: "En favori",
            search_photos: "Rechercher des photos",
            could_not_open: "Impossible d'ouvrir cette image",
            drop_hint: "Déposez des photos ou un dossier ici, collez une image (Ctrl+V),",
            drop_hint2: "ou ouvrez-en une depuis CrabbyFiles. Tout le dossier devient la galerie.",
            show_controls: "F ou Échap pour afficher les contrôles",
            pinned: "Épinglé",
            current: "Actuel",
            analysis: "Analyse",
            palette: "Palette",
            sharpness: "Netteté",
            export_copy: "Exporter la copie retouchée",
            library: "Bibliothèque",
            results: "Résultats",
            clear_filters: "Effacer les filtres",
            new_album: "Nouvel album",
            tools: "Outils",
            duplicates: "Doublons",
            scan_duplicates: "Rechercher les doublons",
            batch_export: "Export par lot",
            contact_sheet: "Planche contact",
            keeper: "À garder",
            dismiss_group: "Pas des doublons",
        },
        Locale::De => Strings {
            gallery: "Galerie",
            albums: "Alben",
            edit: "Bearbeiten",
            fit: "Anpassen",
            rotate: "Drehen",
            info: "Info",
            play: "Abspielen",
            pause: "Pause",
            resume: "Weiter",
            theme: "Design",
            recent: "Zuletzt angesehen",
            open_demo: "Demo-Galerie öffnen",
            compare: "Vergleichen",
            previous: "Vorheriges Foto",
            next: "Nächstes Foto",
            zoom_in: "Vergrößern",
            zoom_out: "Verkleinern",
            actual_size: "Originalgröße",
            no_image: "Kein Bild geöffnet",
            dimensions: "Abmessungen",
            megapixels: "Megapixel",
            animation: "Animation",
            frame: "Bild",
            no_exif: "Keine EXIF-Metadaten in diesem Bild.",
            original_no_edits: "Original · keine Bearbeitung",
            filter: "Filter",
            before: "VORHER",
            after: "NACHHER",
            undo: "Rückgängig",
            redo: "Wiederholen",
            auto: "Auto",
            reset: "Zurücksetzen",
            favorite: "Favorit",
            favorited: "Favorisiert",
            search_photos: "Fotos suchen",
            could_not_open: "Dieses Bild konnte nicht geöffnet werden",
            drop_hint: "Fotos oder Ordner hier ablegen, Bild einfügen (Strg+V),",
            drop_hint2: "oder aus CrabbyFiles öffnen. Der ganze Ordner wird zur Galerie.",
            show_controls: "F oder Esc zeigt die Steuerung",
            pinned: "Angeheftet",
            current: "Aktuell",
            analysis: "Analyse",
            palette: "Palette",
            sharpness: "Schärfe",
            export_copy: "Bearbeitete Kopie exportieren",
            library: "Bibliothek",
            results: "Ergebnisse",
            clear_filters: "Filter zurücksetzen",
            new_album: "Neues Album",
            tools: "Werkzeuge",
            duplicates: "Duplikate",
            scan_duplicates: "Duplikate suchen",
            batch_export: "Stapelexport",
            contact_sheet: "Kontaktbogen",
            keeper: "Behalten",
            dismiss_group: "Keine Duplikate",
        },
        Locale::Es => Strings {
            gallery: "Galería",
            albums: "Álbumes",
            edit: "Editar",
            fit: "Ajustar",
            rotate: "Girar",
            info: "Info",
            play: "Reproducir",
            pause: "Pausar",
            resume: "Continuar",
            theme: "Tema",
            recent: "Fotos recientes",
            open_demo: "Abrir galería demo",
            compare: "Comparar",
            previous: "Foto anterior",
            next: "Foto siguiente",
            zoom_in: "Acercar",
            zoom_out: "Alejar",
            actual_size: "Tamaño real",
            no_image: "Ninguna imagen abierta",
            dimensions: "Dimensiones",
            megapixels: "Megapíxeles",
            animation: "Animación",
            frame: "Fotograma",
            no_exif: "Sin metadatos EXIF en esta imagen.",
            original_no_edits: "Original · sin ediciones",
            filter: "Filtro",
            before: "ANTES",
            after: "DESPUÉS",
            undo: "Deshacer",
            redo: "Rehacer",
            auto: "Auto",
            reset: "Restablecer",
            favorite: "Favorito",
            favorited: "En favoritos",
            search_photos: "Buscar fotos",
            could_not_open: "No se pudo abrir esta imagen",
            drop_hint: "Suelta fotos o una carpeta aquí, pega una imagen (Ctrl+V),",
            drop_hint2: "o abre una desde CrabbyFiles. Toda la carpeta se convierte en la galería.",
            show_controls: "F o Esc para mostrar los controles",
            pinned: "Fijado",
            current: "Actual",
            analysis: "Análisis",
            palette: "Paleta",
            sharpness: "Nitidez",
            export_copy: "Exportar copia editada",
            library: "Biblioteca",
            results: "Resultados",
            clear_filters: "Borrar filtros",
            new_album: "Álbum nuevo",
            tools: "Herramientas",
            duplicates: "Duplicados",
            scan_duplicates: "Buscar duplicados",
            batch_export: "Exportación por lotes",
            contact_sheet: "Hoja de contactos",
            keeper: "Conservar",
            dismiss_group: "No son duplicados",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_parse_and_catalog_complete() {
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
        for l in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            let s = strings(l);
            for v in [
                s.gallery,
                s.albums,
                s.edit,
                s.fit,
                s.rotate,
                s.info,
                s.play,
                s.pause,
                s.resume,
                s.theme,
                s.recent,
                s.open_demo,
                s.compare,
                s.previous,
                s.next,
                s.zoom_in,
                s.zoom_out,
                s.actual_size,
                s.no_image,
                s.dimensions,
                s.megapixels,
                s.animation,
                s.frame,
                s.no_exif,
                s.original_no_edits,
                s.filter,
                s.before,
                s.after,
                s.undo,
                s.redo,
                s.auto,
                s.reset,
                s.favorite,
                s.favorited,
                s.search_photos,
                s.could_not_open,
                s.drop_hint,
                s.drop_hint2,
                s.show_controls,
                s.pinned,
                s.current,
                s.analysis,
                s.palette,
                s.sharpness,
                s.export_copy,
                s.library,
                s.results,
                s.clear_filters,
                s.new_album,
                s.tools,
                s.duplicates,
                s.scan_duplicates,
                s.batch_export,
                s.contact_sheet,
                s.keeper,
                s.dismiss_group,
            ] {
                assert!(!v.is_empty());
            }
        }
        assert_eq!(strings(Locale::Fr).gallery, "Galerie");
    }

    #[test]
    fn non_utf8_env_value_is_absolute() {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"fr\xff");
        let de = std::ffi::OsStr::from_bytes(b"de_DE");
        assert_eq!(
            locale_from_os_vars(None, None, Some(bad), None, Some(de)),
            Locale::En
        );
        assert_eq!(
            locale_from_os_vars(None, None, None, None, Some(de)),
            Locale::De
        );
    }
}
