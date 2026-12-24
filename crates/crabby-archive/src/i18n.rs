//! Chrome i18n for Crabby Archive (Leap 1 bundle).
//!
//! En/Fr/De/Es labels for the toolbar, sort/overwrite/theme
//! controls and the sample status line. Entry names, format
//! names, paths and error detail from the model stay verbatim
//! (never translated). Locale: `--locale`, then
//! `CRABBY_ARCHIVE_LOCALE`, then `LANG`; unknown = English.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    pub fn parse(s: &str) -> Option<Self> {
        // Exact locale grammar: `lang[_TERRITORY][.codeset]
        // [@modifier]` (or `lang-TERRITORY`). Padding and
        // empty segments are not repaired.
        if s.is_empty() || s.trim() != s {
            return None;
        }
        let (main, modifier) = match s.split_once('@') {
            Some((main, modifier)) => (main, Some(modifier)),
            None => (s, None),
        };
        if modifier.is_some_and(|m| {
            // Modifier segments start and end alphanumeric:
            // `@-` / `@_` name no modifier.
            m.is_empty()
                || !m.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                || !m.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
                || !m
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                // Separator runs name no modifier segment.
                || m.as_bytes()
                    .windows(2)
                    .any(|w| matches!(w[0], b'_' | b'-') && matches!(w[1], b'_' | b'-'))
        }) {
            return None;
        }
        // Segment grammar, not just non-emptiness:
        // lang[-/_territory][.codeset], each segment
        // alphanumeric (codeset may carry '-'), at most
        // one codeset dot. `fr_!!!` and
        // `fr_FR.UTF-8.extra` are not French.
        let (lang_terr, codeset) = match main.split_once('.') {
            Some((lt, cs)) => (lt, Some(cs)),
            None => (main, None),
        };
        if codeset.is_some_and(|cs| {
            // Codesets start/end alphanumeric (`UTF-8`, not
            // `---` or `UTF-8-`).
            cs.is_empty()
                || !cs.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                || !cs.chars().last().is_some_and(|c| c.is_ascii_alphanumeric())
                || !cs.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || cs.contains("--")
        }) {
            return None;
        }
        // Territory is two ASCII letters or three digits
        // (ISO 3166 / UN M.49): `fr_1`, `fr_1234`, and
        // `fr_FRANCE` are not locales. Real script/variant
        // spellings are: POSIX `en_US_POSIX`, BCP 47
        // `fr-Latn-FR` (script) and `de-CH-1901`
        // (variant). Mixed separators are neither grammar.
        let territory_ok = |t: &str| {
            (t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()))
                || (t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()))
        };
        let (head, segments_ok) = if lang_terr.contains('_') && lang_terr.contains('-') {
            (String::new(), false)
        } else if lang_terr.contains('_') {
            let parts: Vec<&str> = lang_terr.split('_').collect();
            let ok = match parts.len() {
                1 => true,
                2 => territory_ok(parts[1]),
                3 => territory_ok(parts[1]) && parts[2] == "POSIX",
                _ => false,
            };
            (parts[0].to_ascii_lowercase(), ok)
        } else {
            let parts: Vec<&str> = lang_terr.split('-').collect();
            let mut ok = true;
            let mut seen_script = false;
            let mut seen_region = false;
            let mut seen_variants: Vec<String> = Vec::new();
            for part in &parts[1..] {
                if part.len() == 4
                    && part.bytes().all(|b| b.is_ascii_alphabetic())
                    && !seen_script
                    && !seen_region
                    && seen_variants.is_empty()
                {
                    seen_script = true;
                } else if territory_ok(part) && !seen_region && seen_variants.is_empty() {
                    seen_region = true;
                } else if ((5..=8).contains(&part.len())
                    && part.bytes().all(|b| b.is_ascii_alphanumeric()))
                    || (part.len() == 4
                        && part.as_bytes()[0].is_ascii_digit()
                        && part.bytes().all(|b| b.is_ascii_alphanumeric()))
                {
                    // Variant subtag: BCP 47 order is
                    // lang[-script][-region][-variant...]
                    // and a variant may not repeat.
                    let variant = part.to_ascii_lowercase();
                    if seen_variants.contains(&variant) {
                        ok = false;
                    } else {
                        seen_variants.push(variant);
                    }
                } else {
                    ok = false;
                }
            }
            (parts[0].to_ascii_lowercase(), ok)
        };
        if !segments_ok {
            return None;
        }
        match head.as_str() {
            "en" => Some(Self::En),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "es" => Some(Self::Es),
            _ => None,
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Locale resolution with an injectable environment:
    /// explicit `CRABBY_ARCHIVE_LOCALE` wins, and an
    /// explicitly-set unknown value means English (the
    /// documented rule), not a fallthrough to `LANG`.
    /// Otherwise `LC_ALL`, then `LANG`.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Self {
        if let Some(v) = get("CRABBY_ARCHIVE_LOCALE") {
            // Empty is unset, like LC_ALL below: it must
            // not block the LANG fallback.
            if !v.is_empty() {
                return Self::parse(&v).unwrap_or(Self::En);
            }
        }
        // POSIX precedence: LC_ALL, then LC_MESSAGES, then
        // LANG. A set-but-unknown LC_ALL (including `C`)
        // outranks the rest and means English; it does not
        // fall through. Empty values are unset.
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Some(v) = get(key) {
                if v.is_empty() {
                    continue;
                }
                return Self::parse(&v).unwrap_or(Self::En);
            }
        }
        Self::En
    }
}

/// One chrome string. Keys are stable ids, not English text, so
/// a missing translation is a compile-visible table gap.
pub fn tr(locale: Locale, key: &str) -> &'static str {
    let (en, fr, de, es) = match key {
        "extract_all" => ("Extract All", "Tout extraire", "Alle entpacken", "Extraer todo"),
        "extract_selected" => (
            "Extract Selected",
            "Extraire la sélection",
            "Auswahl entpacken",
            "Extraer selección",
        ),
        "test" => ("Test", "Tester", "Prüfen", "Probar"),
        "inspect" => ("Inspect", "Inspecter", "Untersuchen", "Inspeccionar"),
        "convert" => ("Convert", "Convertir", "Konvertieren", "Convertir"),
        "edit" => ("Edit", "Modifier", "Bearbeiten", "Editar"),
        "convert_all_entries" => (
            "All entries",
            "Toutes les entrées",
            "Alle Einträge",
            "Todas las entradas",
        ),
        "convert_selected_entries" => (
            "Selected entries",
            "Entrées sélectionnées",
            "Ausgewählte Einträge",
            "Entradas seleccionadas",
        ),
        "format" => ("Format", "Format", "Format", "Formato"),
        "level" => ("Level", "Niveau", "Stufe", "Nivel"),
        "create_archive" => (
            "Create Archive",
            "Créer l'archive",
            "Archiv erstellen",
            "Crear archivo",
        ),
        "clear_queue" => (
            "Clear Queue",
            "Vider la file",
            "Warteschlange leeren",
            "Vaciar cola",
        ),
        "theme" => ("Theme", "Thème", "Design", "Tema"),
        "light" => ("Light", "Clair", "Hell", "Claro"),
        "dark" => ("Dark", "Sombre", "Dunkel", "Oscuro"),
        "glass" => ("Glass", "Verre", "Glas", "Cristal"),
        "sort_archive_order" => (
            "Archive order",
            "Ordre de l'archive",
            "Archivreihenfolge",
            "Orden del archivo",
        ),
        "sort_name" => ("Name", "Nom", "Name", "Nombre"),
        "sort_largest" => (
            "Largest first",
            "Plus grands d'abord",
            "Größte zuerst",
            "Mayores primero",
        ),
        "sort_smallest" => (
            "Smallest first",
            "Plus petits d'abord",
            "Kleinste zuerst",
            "Menores primero",
        ),
        "sort_newest" => (
            "Newest first",
            "Plus récents d'abord",
            "Neueste zuerst",
            "Recientes primero",
        ),
        "overwrite_skip" => (
            "Skip existing",
            "Ignorer les existants",
            "Vorhandene überspringen",
            "Omitir existentes",
        ),
        "overwrite_replace" => (
            "Replace existing",
            "Remplacer les existants",
            "Vorhandene ersetzen",
            "Reemplazar existentes",
        ),
        "overwrite_fail" => (
            "Fail if exists",
            "Échouer si présent",
            "Bei Vorhandensein abbrechen",
            "Fallar si existe",
        ),
        "filter_hint" => (
            "Filter: text, *.txt, ext:txt, type:file, size:>1mb (Ctrl+F)",
            "Filtre : texte, *.txt, ext:txt, type:file, size:>1mb (Ctrl+F)",
            "Filter: Text, *.txt, ext:txt, type:file, size:>1mb (Strg+F)",
            "Filtro: texto, *.txt, ext:txt, type:file, size:>1mb (Ctrl+F)",
        ),
        "nested_archive" => (
            "Nested archive (open separately)",
            "Archive imbriquée (ouvrir séparément)",
            "Verschachteltes Archiv (separat öffnen)",
            "Archivo anidado (abrir por separado)",
        ),
        "sample_status" => (
            "Sample archive shown. Drop a real archive to open it, or drop files to queue a new one.",
            "Archive d'exemple affichée. Déposez une vraie archive pour l'ouvrir, ou des fichiers pour en créer une.",
            "Beispielarchiv angezeigt. Echtes Archiv zum Öffnen oder Dateien zum Erstellen ablegen.",
            "Archivo de ejemplo. Suelte un archivo real para abrirlo, o archivos para crear uno.",
        ),
        _ => return "—",
    };
    match locale {
        Locale::En => en,
        Locale::Fr => fr,
        Locale::De => de,
        Locale::Es => es,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: &[&str] = &[
        "extract_all",
        "extract_selected",
        "test",
        "inspect",
        "convert",
        "convert_all_entries",
        "convert_selected_entries",
        "format",
        "level",
        "create_archive",
        "clear_queue",
        "theme",
        "light",
        "dark",
        "glass",
        "sort_archive_order",
        "sort_name",
        "sort_largest",
        "sort_smallest",
        "sort_newest",
        "overwrite_skip",
        "overwrite_replace",
        "overwrite_fail",
        "filter_hint",
        "nested_archive",
        "sample_status",
    ];

    #[test]
    fn catalog_complete_and_locale_parse() {
        for key in KEYS {
            for locale in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
                assert_ne!(tr(locale, key), "—", "{key} missing");
                assert!(!tr(locale, key).is_empty());
            }
        }
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de"), Some(Locale::De));
        assert_eq!(Locale::parse("ja_JP"), None);
        assert_eq!(tr(Locale::Fr, "extract_all"), "Tout extraire");
    }
}
