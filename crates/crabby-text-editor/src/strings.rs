//! Editor chrome strings (i18n): toolbar, find/replace card,
//! command palette, path/go-to/rename cards, outline/problems/
//! references panels, empty state and fixed status-bar labels
//! in English, Spanish, French and German. Locale precedence:
//! `--locale`, then `CRABBY_EDIT_LOCALE`, `CRABBY_LOCALE`,
//! `CRABBY_LANG` (legacy), `LC_ALL`, `LC_MESSAGES`, `LANG`,
//! else English. An explicit `--locale` is strict
//! (unsupported/invalid exits 2 in `main`); the app-specific
//! variables are lenient (unsupported/malformed falls
//! through), but the POSIX chain follows POSIX precedence
//! (proof16): the first set of `LC_ALL`/`LC_MESSAGES`/`LANG`
//! decides, so `LC_ALL=C` means English even when `LANG`
//! names French — falling through inverted the precedence.
//! Regional tags are accepted everywhere (`fr_FR.UTF-8`
//! resolves to French); only the primary subtag selects chrome
//! strings. Status messages, document content, language names
//! and deeper hints remain English for now — labelled honestly
//! in the README/`--help`; unknown keys/locales fall back to
//! the English string, never to a key name.

/// Languages with a chrome catalog, as primary subtags.
pub const SUPPORTED_LANGUAGES: [&str; 4] = ["en", "es", "fr", "de"];

/// Strict parse of a locale tag for `--locale`: `Some`
/// primary subtag only for a well-formed tag whose language
/// the editor ships (`en`/`es`/`fr`/`de`). Accepts BCP-47
/// (`fr-FR`), POSIX (`fr_FR.UTF-8`, `de_DE@euro`) and bare
/// (`fr`) forms, case-insensitively; rejects empty/malformed
/// tags and unsupported languages (`ja`, `C`, `123`,
/// `fr--FR`, `fr!`) so a typo errors instead of silently
/// falling back to English.
pub fn parse_supported_locale(tag: &str) -> Option<&'static str> {
    let tag = tag.trim();
    if tag.is_empty() {
        return None;
    }
    // POSIX form is `core[.encoding][@modifier]`: at most
    // one of each suffix, encoding before modifier.
    // Repeated/reordered suffixes (`fr@a@b`, `fr@euro.UTF-8`)
    // were silently accepted (proof11).
    let (before_modifier, modifier) = match tag.split_once('@') {
        Some((before, modifier)) => (before, Some(modifier)),
        None => (tag, None),
    };
    if modifier.is_some_and(|m| m.contains('@') || m.contains('.')) {
        return None;
    }
    let (core, encoding) = match before_modifier.split_once('.') {
        Some((core, encoding)) => (core, Some(encoding)),
        None => (before_modifier, None),
    };
    if encoding.is_some_and(|e| e.contains('.')) {
        return None;
    }
    for suffix in [encoding, modifier].into_iter().flatten() {
        if suffix.is_empty()
            || !suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
    }
    // One separator family per tag (proof15): BCP-47 uses
    // `-`, POSIX uses `_`; `fr_FR-FR` / `fr-FR_FR` are
    // neither and were silently accepted as French.
    if core.contains('-') && core.contains('_') {
        return None;
    }
    let mut parts = core.split(['-', '_']);
    let primary = parts.next().unwrap_or("");
    if primary.len() != 2 || !primary.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    for part in parts {
        if part.is_empty() || part.len() > 8 || !part.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
    }
    let primary = primary.to_ascii_lowercase();
    SUPPORTED_LANGUAGES
        .iter()
        .find(|lang| **lang == primary)
        .copied()
}

/// App-specific environment sources, highest precedence
/// first (after an explicit `--locale`); lenient.
const APP_LOCALE_ENV_VARS: [&str; 3] = ["CRABBY_EDIT_LOCALE", "CRABBY_LOCALE", "CRABBY_LANG"];
/// POSIX locale chain: the first set (non-empty) variable
/// decides, per POSIX — `LC_ALL` overrides the category
/// variable `LC_MESSAGES`, which overrides `LANG`.
const POSIX_LOCALE_ENV_VARS: [&str; 3] = ["LC_ALL", "LC_MESSAGES", "LANG"];

/// Resolve the chrome language (primary subtag) from an
/// explicit `--locale` value and an injected environment
/// lookup (injected so precedence is unit-testable without
/// mutating process env). `Err` only for an explicit
/// `--locale` that is unsupported/malformed. App variables
/// fall through when unsupported; the first set POSIX
/// variable decides (unsupported/`C` means English).
pub fn resolve_language(
    cli_locale: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    if let Some(tag) = cli_locale {
        return parse_supported_locale(tag)
            .map(str::to_string)
            .ok_or_else(|| {
                format!(
                    "unsupported --locale {tag:?} (supported: en, es, fr, de; \
                 regional tags like fr_FR.UTF-8 are accepted)"
                )
            });
    }
    for var in APP_LOCALE_ENV_VARS {
        if let Some(value) = env(var) {
            if let Some(lang) = parse_supported_locale(&value) {
                return Ok(lang.to_string());
            }
        }
    }
    for var in POSIX_LOCALE_ENV_VARS {
        if let Some(value) = env(var) {
            if value.trim().is_empty() {
                continue; // POSIX: empty is as if unset.
            }
            return Ok(parse_supported_locale(&value).unwrap_or("en").to_string());
        }
    }
    Ok("en".into())
}

/// Language for this session from the environment (see module
/// docs for precedence). `main` layers an explicit `--locale`
/// on top via [`resolve_language`].
pub fn session_language() -> String {
    resolve_language(None, |var| std::env::var(var).ok()).unwrap_or_else(|_| "en".into())
}

/// (key, en, es, fr, de)
const STRINGS: &[(&str, &str, &str, &str, &str)] = &[
    // Toolbar
    ("new", "New", "Nuevo", "Nouveau", "Neu"),
    ("open", "Open", "Abrir", "Ouvrir", "Öffnen"),
    ("save", "Save", "Guardar", "Enregistrer", "Speichern"),
    ("find", "Find", "Buscar", "Rechercher", "Suchen"),
    ("replace", "Replace", "Reemplazar", "Remplacer", "Ersetzen"),
    ("comment", "Comment", "Comentar", "Commentaire", "Kommentar"),
    (
        "duplicate_line",
        "Duplicate line",
        "Duplicar línea",
        "Dupliquer la ligne",
        "Zeile duplizieren",
    ),
    (
        "goto_line",
        "Go to line",
        "Ir a la línea",
        "Aller à la ligne",
        "Gehe zu Zeile",
    ),
    ("outline", "Outline", "Esquema", "Plan", "Gliederung"),
    ("wrap", "Wrap", "Ajuste", "Retour ligne", "Umbruch"),
    ("theme", "Theme", "Tema", "Thème", "Design"),
    ("toolbar", "Toolbar", "Barra de herramientas", "Barre d'outils", "Symbolleiste"),
    ("new_tab", "New tab", "Nueva pestaña", "Nouvel onglet", "Neuer Tab"),
    ("close_tab", "Close tab", "Cerrar pestaña", "Fermer l'onglet", "Tab schließen"),
    ("editor_tabs", "Editor tabs", "Pestañas del editor", "Onglets de l'éditeur", "Editor-Tabs"),
    (
        "decrease_font",
        "Decrease font size",
        "Reducir tamaño de fuente",
        "Réduire la taille de police",
        "Schrift verkleinern",
    ),
    (
        "increase_font",
        "Increase font size",
        "Aumentar tamaño de fuente",
        "Augmenter la taille de police",
        "Schrift vergrößern",
    ),
    // Find / replace card
    (
        "find_and_replace",
        "Find and replace",
        "Buscar y reemplazar",
        "Rechercher et remplacer",
        "Suchen und ersetzen",
    ),
    (
        "replace_with",
        "Replace with",
        "Reemplazar con",
        "Remplacer par",
        "Ersetzen durch",
    ),
    (
        "replace_one",
        "Replace",
        "Reemplazar",
        "Remplacer",
        "Ersetzen",
    ),
    ("replace_all", "All", "Todo", "Tout", "Alle"),
    (
        "previous_match",
        "Previous match",
        "Coincidencia anterior",
        "Occurrence précédente",
        "Vorheriger Treffer",
    ),
    (
        "next_match",
        "Next match",
        "Coincidencia siguiente",
        "Occurrence suivante",
        "Nächster Treffer",
    ),
    (
        "match_case",
        "Match case",
        "Distinguir mayúsculas",
        "Respecter la casse",
        "Groß-/Kleinschreibung",
    ),
    (
        "whole_word",
        "Whole word",
        "Palabra completa",
        "Mot entier",
        "Ganzes Wort",
    ),
    (
        "use_regex",
        "Use regular expression",
        "Usar expresión regular",
        "Utiliser une expression régulière",
        "Regulären Ausdruck verwenden",
    ),
    (
        "close_find",
        "Close find",
        "Cerrar búsqueda",
        "Fermer la recherche",
        "Suche schließen",
    ),
    ("no_results", "No results", "Sin resultados", "Aucun résultat", "Keine Treffer"),
    // Command palette
    (
        "command_palette",
        "Command palette",
        "Paleta de comandos",
        "Palette de commandes",
        "Befehlspalette",
    ),
    (
        "type_command",
        "Type a command name",
        "Escribe un comando",
        "Tapez une commande",
        "Befehl eingeben",
    ),
    (
        "no_matching_command",
        "No matching command",
        "Sin comandos coincidentes",
        "Aucune commande correspondante",
        "Kein passender Befehl",
    ),
    (
        "cmd_save_all",
        "Save all files",
        "Guardar todos los archivos",
        "Enregistrer tous les fichiers",
        "Alle Dateien speichern",
    ),
    (
        "cmd_toggle_wrap",
        "Toggle word wrap",
        "Alternar ajuste de línea",
        "Basculer le retour à la ligne",
        "Zeilenumbruch umschalten",
    ),
    (
        "cmd_toggle_regex",
        "Toggle regex find",
        "Alternar búsqueda regex",
        "Basculer la recherche regex",
        "Regex-Suche umschalten",
    ),
    (
        "cmd_sort_asc",
        "Sort lines ascending",
        "Ordenar líneas ascendente",
        "Trier les lignes croissant",
        "Zeilen aufsteigend sortieren",
    ),
    (
        "cmd_sort_desc",
        "Sort lines descending",
        "Ordenar líneas descendente",
        "Trier les lignes décroissant",
        "Zeilen absteigend sortieren",
    ),
    (
        "selection_or_document",
        "selection or document",
        "selección o documento",
        "sélection ou document",
        "Auswahl oder Dokument",
    ),
    (
        "selection_or_word",
        "selection or word",
        "selección o palabra",
        "sélection ou mot",
        "Auswahl oder Wort",
    ),
    ("cmd_join_lines", "Join lines", "Unir líneas", "Joindre les lignes", "Zeilen verbinden"),
    (
        "cmd_move_up",
        "Move lines up",
        "Mover líneas arriba",
        "Déplacer les lignes haut",
        "Zeilen nach oben",
    ),
    (
        "cmd_move_down",
        "Move lines down",
        "Mover líneas abajo",
        "Déplacer les lignes bas",
        "Zeilen nach unten",
    ),
    (
        "cmd_uppercase",
        "Transform to uppercase",
        "Convertir a mayúsculas",
        "Convertir en majuscules",
        "In Großbuchstaben",
    ),
    (
        "cmd_lowercase",
        "Transform to lowercase",
        "Convertir a minúsculas",
        "Convertir en minuscules",
        "In Kleinbuchstaben",
    ),
    (
        "cmd_titlecase",
        "Transform to title case",
        "Convertir a título",
        "Convertir en casse titre",
        "In Titelschreibweise",
    ),
    (
        "cmd_trim_trailing",
        "Trim trailing whitespace",
        "Recortar espacios finales",
        "Supprimer les espaces finaux",
        "Leerzeichen am Ende trimmen",
    ),
    (
        "cmd_final_newline",
        "Ensure final newline",
        "Asegurar salto final",
        "Assurer le saut final",
        "Finalen Zeilenumbruch sichern",
    ),
    (
        "cmd_bracket",
        "Go to matching bracket",
        "Ir al corchete coincidente",
        "Aller au crochet correspondant",
        "Zur passenden Klammer",
    ),
    (
        "cmd_indent_info",
        "Show detected indentation",
        "Mostrar sangría detectada",
        "Afficher l'indentation détectée",
        "Erkannte Einrückung zeigen",
    ),
    (
        "cmd_fold_all",
        "Fold all blocks",
        "Plegar todos los bloques",
        "Plier tous les blocs",
        "Alle Blöcke falten",
    ),
    (
        "cmd_unfold_all",
        "Unfold all blocks",
        "Desplegar todos los bloques",
        "Déplier tous les blocs",
        "Alle Blöcke entfalten",
    ),
    (
        "cmd_delete_line",
        "Delete line",
        "Eliminar línea",
        "Supprimer la ligne",
        "Zeile löschen",
    ),
    (
        "cmd_reverse_lines",
        "Reverse lines",
        "Invertir líneas",
        "Inverser les lignes",
        "Zeilen umkehren",
    ),
    (
        "cmd_remove_duplicates",
        "Remove duplicate lines",
        "Eliminar líneas duplicadas",
        "Supprimer les lignes en double",
        "Doppelte Zeilen entfernen",
    ),
    (
        "cmd_indent_spaces",
        "Convert indentation to spaces",
        "Convertir sangría a espacios",
        "Convertir l'indentation en espaces",
        "Einrückung in Leerzeichen umwandeln",
    ),
    (
        "cmd_indent_tabs",
        "Convert indentation to tabs",
        "Convertir sangría a tabulaciones",
        "Convertir l'indentation en tabulations",
        "Einrückung in Tabs umwandeln",
    ),
    (
        "cmd_increment_number",
        "Increment number",
        "Incrementar número",
        "Incrémenter le nombre",
        "Zahl erhöhen",
    ),
    (
        "cmd_decrement_number",
        "Decrement number",
        "Decrementar número",
        "Décrémenter le nombre",
        "Zahl verringern",
    ),
    (
        "cmd_select_line",
        "Select line",
        "Seleccionar línea",
        "Sélectionner la ligne",
        "Zeile auswählen",
    ),
    (
        "cmd_expand_selection",
        "Expand selection",
        "Expandir selección",
        "Étendre la sélection",
        "Auswahl erweitern",
    ),
    (
        "cmd_shrink_selection",
        "Shrink selection",
        "Reducir selección",
        "Réduire la sélection",
        "Auswahl verkleinern",
    ),
    (
        "cmd_transpose_chars",
        "Transpose characters",
        "Transponer caracteres",
        "Transposer les caractères",
        "Zeichen vertauschen",
    ),
    (
        "cmd_toggle_comment",
        "Toggle comment",
        "Alternar comentario",
        "Basculer le commentaire",
        "Kommentar umschalten",
    ),
    (
        "cmd_toggle_outline",
        "Toggle outline",
        "Alternar esquema",
        "Basculer le plan",
        "Gliederung umschalten",
    ),
    (
        "cmd_cycle_theme",
        "Cycle theme",
        "Cambiar tema",
        "Changer de thème",
        "Design wechseln",
    ),
    // Path / go-to / rename cards
    (
        "open_file_card",
        "Open file — path (~/ works), Enter to open, Esc to cancel",
        "Abrir archivo — ruta (~/ funciona), Enter abre, Esc cancela",
        "Ouvrir un fichier — chemin (~/ accepté), Entrée ouvre, Échap annule",
        "Datei öffnen — Pfad (~/ geht), Enter öffnet, Esc bricht ab",
    ),
    (
        "save_as_card",
        "Save as — path (~/ works), Enter to save, Esc to cancel",
        "Guardar como — ruta (~/ funciona), Enter guarda, Esc cancela",
        "Enregistrer sous — chemin (~/ accepté), Entrée enregistre, Échap annule",
        "Speichern unter — Pfad (~/ geht), Enter speichert, Esc bricht ab",
    ),
    (
        "open_file_path",
        "Open file path",
        "Ruta del archivo a abrir",
        "Chemin du fichier à ouvrir",
        "Pfad der zu öffnenden Datei",
    ),
    (
        "save_as_path",
        "Save as path",
        "Ruta para guardar como",
        "Chemin d'enregistrement",
        "Pfad für Speichern unter",
    ),
    (
        "rename_card",
        "Rename '{}' — Enter to rename, Esc to cancel",
        "Renombrar '{}' — Enter renombra, Esc cancela",
        "Renommer '{}' — Entrée renomme, Échap annule",
        "'{}' umbenennen — Enter benennt um, Esc bricht ab",
    ),
    (
        "rename_unsaved_note",
        "Edits land in tabs, unsaved — nothing is written to disk",
        "Los cambios quedan en pestañas sin guardar — nada se escribe en disco",
        "Les modifications restent dans les onglets, non enregistrées — rien n'est écrit sur le disque",
        "Änderungen landen ungespeichert in Tabs — nichts wird auf Platte geschrieben",
    ),
    (
        "new_name_for",
        "New name for {}",
        "Nuevo nombre para {}",
        "Nouveau nom pour {}",
        "Neuer Name für {}",
    ),
    // Panels
    ("outline_title", "OUTLINE", "ESQUEMA", "PLAN", "GLIEDERUNG"),
    (
        "outline_symbols",
        "Outline symbols",
        "Símbolos del esquema",
        "Symboles du plan",
        "Gliederungssymbole",
    ),
    (
        "no_symbols",
        "No symbols in this file.",
        "Sin símbolos en este archivo.",
        "Aucun symbole dans ce fichier.",
        "Keine Symbole in dieser Datei.",
    ),
    (
        "outline_hint",
        "Functions, types and headings",
        "Funciones, tipos y títulos",
        "Fonctions, types et titres",
        "Funktionen, Typen und Überschriften",
    ),
    ("problems", "PROBLEMS", "PROBLEMAS", "PROBLÈMES", "PROBLEME"),
    ("errors", "errors", "errores", "erreurs", "Fehler"),
    ("warnings", "warnings", "avisos", "avertissements", "Warnungen"),
    ("references", "References", "Referencias", "Références", "Verweise"),
    (
        "hover_dismiss",
        "HOVER  ·  Esc to dismiss",
        "HOVER  ·  Esc para cerrar",
        "SURVOL  ·  Échap pour fermer",
        "HOVER  ·  Esc zum Schließen",
    ),
    (
        "minimap",
        "Minimap, line {} of {}",
        "Minimapa, línea {} de {}",
        "Minicarte, ligne {} sur {}",
        "Minimap, Zeile {} von {}",
    ),
    // Empty state + status bar fixed labels
    (
        "start_typing",
        "Start typing, or open a file.",
        "Empieza a escribir o abre un archivo.",
        "Commencez à taper, ou ouvrez un fichier.",
        "Tippen beginnen oder Datei öffnen.",
    ),
    ("ready", "Ready", "Listo", "Prêt", "Bereit"),
    ("unsaved", "● Unsaved", "● Sin guardar", "● Non enregistré", "● Ungespeichert"),
    ("saved", "Saved", "Guardado", "Enregistré", "Gespeichert"),
    ("open_file", "Open file", "Abrir archivo", "Ouvrir un fichier", "Datei öffnen"),
    ("word_wrap", "Word wrap", "Ajuste de línea", "Retour à la ligne", "Zeilenumbruch"),
    (
        "replace_all_full",
        "Replace all",
        "Reemplazar todo",
        "Tout remplacer",
        "Alle ersetzen",
    ),
    (
        "symbols_count",
        "{} symbols",
        "{} símbolos",
        "{} symboles",
        "{} Symbole",
    ),
    (
        "outline_lexical_hint",
        "lexical · click to jump",
        "léxico · clic para saltar",
        "lexical · cliquez pour sauter",
        "lexikalisch · klicken zum Springen",
    ),
    (
        "appear_here",
        "appear here as you type.",
        "aparecen aquí al escribir.",
        "apparaissent ici en tapant.",
        "erscheinen hier beim Tippen.",
    ),
    (
        "goto_card",
        "Go to line (1–{}) — line or line:column, Enter to jump, Esc to cancel",
        "Ir a la línea (1–{}) — línea o línea:columna, Enter salta, Esc cancela",
        "Aller à la ligne (1–{}) — ligne ou ligne:colonne, Entrée saute, Échap annule",
        "Gehe zu Zeile (1–{}) — Zeile oder Zeile:Spalte, Enter springt, Esc bricht ab",
    ),
    (
        "unsaved_changes_suffix",
        ", unsaved changes",
        ", cambios sin guardar",
        ", modifications non enregistrées",
        ", ungespeicherte Änderungen",
    ),
    (
        "close_tab_named",
        "Close tab {}",
        "Cerrar pestaña {}",
        "Fermer l'onglet {}",
        "Tab {} schließen",
    ),
    (
        "editor_surface",
        "Editor, {}, line {}, column {}",
        "Editor, {}, línea {}, columna {}",
        "Éditeur, {}, ligne {}, colonne {}",
        "Editor, {}, Zeile {}, Spalte {}",
    ),
    (
        "selected_count",
        "  ({} selected)",
        "  ({} seleccionados)",
        "  ({} sélectionnés)",
        "  ({} ausgewählt)",
    ),
    (
        "cursors_count",
        "  ·  {} cursors",
        "  ·  {} cursores",
        "  ·  {} curseurs",
        "  ·  {} Cursor",
    ),
    ("words", "words", "palabras", "mots", "Wörter"),
    ("symbols", "symbols", "símbolos", "symboles", "Symbole"),
    (
        "more_count",
        "+{} more",
        "+{} más",
        "+{} de plus",
        "+{} weitere",
    ),
    (
        "reference_of",
        "Reference {} of {}: {} line {}, {}",
        "Referencia {} de {}: {} línea {}, {}",
        "Référence {} sur {} : {} ligne {}, {}",
        "Verweis {} von {}: {} Zeile {}, {}",
    ),
    (
        "references_title",
        "REFERENCES",
        "REFERENCIAS",
        "RÉFÉRENCES",
        "VERWEISE",
    ),
    ("files_word", "files", "archivos", "fichiers", "Dateien"),
    (
        "refs_hint",
        "Up/Down select  ·  Enter jump  ·  Esc close",
        "Arriba/Abajo selecciona  ·  Enter salta  ·  Esc cierra",
        "Haut/Bas sélectionne  ·  Entrée saute  ·  Échap ferme",
        "Auf/Ab wählt  ·  Enter springt  ·  Esc schließt",
    ),
    (
        "truncated_more",
        "  ·  truncated, more exist",
        "  ·  truncado, hay más",
        "  ·  tronqué, il y en a plus",
        "  ·  abgeschnitten, weitere vorhanden",
    ),
    ("line_col", "Ln {}, Col {}", "Lín {}, Col {}", "Lig {}, Col {}", "Z {}, Sp {}"),
];

/// Chrome string for `key` in `lang` (primary subtag);
/// unknown keys/locales fall back to English, and a key with
/// no English entry returns the key itself only as a last
/// resort (the completeness test keeps that unreachable for
/// shipped keys).
pub fn tr(lang: &str, key: &str) -> &'static str {
    for (k, en, es, fr, de) in STRINGS {
        if *k == key {
            return match lang {
                "es" => es,
                "fr" => fr,
                "de" => de,
                _ => en,
            };
        }
    }
    // Leak-free last resort: keys are &'static in practice;
    // returning a fixed marker beats panicking in draw.
    "?"
}

/// Number of catalog keys (for tests/reporting).
pub fn key_count() -> usize {
    STRINGS.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_complete_no_duplicates() {
        let mut seen = HashSet::new();
        for (key, en, es, fr, de) in STRINGS {
            assert!(seen.insert(*key), "duplicate key {key}");
            for (lang, value) in [("en", en), ("es", es), ("fr", fr), ("de", de)] {
                assert!(!value.trim().is_empty(), "{key}/{lang} empty");
            }
            // Format placeholders must survive translation.
            let placeholders = en.matches("{}").count();
            for value in [es, fr, de] {
                assert_eq!(
                    value.matches("{}").count(),
                    placeholders,
                    "{key} placeholder count differs"
                );
            }
        }
        assert!(STRINGS.len() >= 60, "catalog shrank: {}", STRINGS.len());
    }

    #[test]
    fn tr_falls_back_to_english() {
        assert_eq!(tr("fr", "save"), "Enregistrer");
        assert_eq!(tr("de", "save"), "Speichern");
        assert_eq!(tr("es", "save"), "Guardar");
        assert_eq!(tr("ja", "save"), "Save");
        assert_eq!(tr("fr", "no-such-key"), "?");
    }

    #[test]
    fn locale_parse_strict() {
        for (tag, want) in [
            ("fr", Some("fr")),
            ("fr-FR", Some("fr")),
            ("fr_FR.UTF-8", Some("fr")),
            ("de_DE@euro", Some("de")),
            ("ES-es", Some("es")),
            ("en_US.UTF-8", Some("en")),
            ("ja", None),
            ("C", None),
            ("123", None),
            ("fr--FR", None),
            ("fr!", None),
            ("fr@", None),
            ("fr.", None),
            ("", None),
            ("fra", None),
        ] {
            assert_eq!(parse_supported_locale(tag), want, "{tag:?}");
        }
    }

    #[test]
    fn locale_precedence() {
        let env = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |name: &str| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        // CLI wins over everything.
        assert_eq!(
            resolve_language(Some("de"), env(&[("LANG", "fr_FR.UTF-8")])).unwrap(),
            "de"
        );
        // Invalid CLI is an error, never a fallback.
        assert!(resolve_language(Some("ja"), env(&[])).is_err());
        assert!(resolve_language(Some(""), env(&[])).is_err());
        // App env > CRABBY_LOCALE > CRABBY_LANG > LC_ALL > LANG.
        assert_eq!(
            resolve_language(
                None,
                env(&[
                    ("CRABBY_EDIT_LOCALE", "es"),
                    ("CRABBY_LOCALE", "fr"),
                    ("LANG", "de_DE.UTF-8"),
                ])
            )
            .unwrap(),
            "es"
        );
        assert_eq!(
            resolve_language(
                None,
                env(&[("CRABBY_LOCALE", "fr"), ("LC_ALL", "de_DE.UTF-8")])
            )
            .unwrap(),
            "fr"
        );
        assert_eq!(
            resolve_language(
                None,
                env(&[("CRABBY_LANG", "de"), ("LC_ALL", "fr_FR.UTF-8")])
            )
            .unwrap(),
            "de"
        );
        assert_eq!(
            resolve_language(
                None,
                env(&[("LC_ALL", "fr_FR.UTF-8"), ("LANG", "de_DE.UTF-8")])
            )
            .unwrap(),
            "fr"
        );
        assert_eq!(
            resolve_language(None, env(&[("LANG", "es_ES.UTF-8")])).unwrap(),
            "es"
        );
        // Lenient env: unsupported/malformed falls through.
        assert_eq!(
            resolve_language(
                None,
                env(&[
                    ("CRABBY_EDIT_LOCALE", "ja_JP.UTF-8"),
                    ("LANG", "fr_FR.UTF-8")
                ])
            )
            .unwrap(),
            "fr"
        );
        assert_eq!(resolve_language(None, env(&[("LANG", "C")])).unwrap(), "en");
        assert_eq!(resolve_language(None, env(&[])).unwrap(), "en");
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_locale_suffixes_not_repeated_or_reordered() {
        assert_eq!(parse_supported_locale("fr_FR.UTF-8"), Some("fr"));
        assert_eq!(parse_supported_locale("de_DE@euro"), Some("de"));
        assert_eq!(
            parse_supported_locale("fr@a@b"),
            None,
            "repeated modifier accepted"
        );
        assert_eq!(
            parse_supported_locale("fr.UTF-8.UTF-8"),
            None,
            "repeated encoding accepted"
        );
        assert_eq!(
            parse_supported_locale("fr@euro.UTF-8"),
            None,
            "modifier before encoding accepted"
        );
        assert_eq!(parse_supported_locale("fr.UTF-8@euro"), Some("fr"));
        assert_eq!(parse_supported_locale("fr@"), None);
    }
}
