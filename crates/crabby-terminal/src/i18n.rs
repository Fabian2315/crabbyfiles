//! Terminal UI string catalog (Leap-1 i18n depth): English
//! source strings with French, German and Spanish translations
//! for the window chrome — tab strip, split/profile/settings
//! buttons, find card, settings panel, status bar hints and
//! transient notices. Shell output, profile names, session
//! status text and diagnostics stay as the shell/engine wrote
//! them (content, not chrome) and are labelled as such in
//! docs/TESTING_BACKLOG.md. Native-speaker review still owed.
//!
//! Locale resolution matches the suite pattern:
//! `--locale <tag>` (strict: unsupported exits 2 in the GUI),
//! then `CRABBY_TERMINAL_LOCALE`, `CRABBY_LOCALE`, `LC_ALL`,
//! `LANG` (lenient, POSIX-style), reduced to the primary
//! language subtag. Unknown env locales fall back to English.
//! No network, no files: the catalog is compiled in.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    pub fn from_tag(tag: &str) -> Locale {
        Self::try_from_tag(tag).unwrap_or(Locale::En)
    }

    /// Strict parse for `--locale`: `None` for an unsupported
    /// language, so a typo errors instead of silently falling
    /// back to English. Regional forms (`fr_FR.UTF-8`) reduce
    /// to the primary subtag and are accepted.
    pub fn try_from_tag(tag: &str) -> Option<Locale> {
        // Strict form: primary subtag plus well-formed
        // regional/encoding/modifier subtags. Empty or
        // garbage subtags (`fr-`, `fr--evil`, `fr-!`) refuse
        // instead of reducing to French.
        if tag.is_empty() || tag.len() > 35 {
            return None;
        }
        let mut parts = tag.split(['-', '_', '.', '@']);
        let primary_raw = parts.next().unwrap_or("");
        if primary_raw.len() != 2 || !primary_raw.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        for part in parts {
            if part.is_empty() || part.len() > 8 || !part.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return None;
            }
        }
        let primary = primary_raw.to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }

    pub fn from_env() -> Locale {
        for var in ["CRABBY_TERMINAL_LOCALE", "CRABBY_LOCALE", "LC_ALL", "LANG"] {
            if let Ok(value) = std::env::var(var) {
                if !value.trim().is_empty() {
                    return Locale::from_tag(&value);
                }
            }
        }
        Locale::En
    }

    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
}

/// Process-wide locale for the included VT grid module, which
/// asks `crate::i18n::t` without a locale argument. The GUI
/// sets it once at startup from `--locale`/env.
static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_current(locale: Locale) {
    CURRENT.store(
        match locale {
            Locale::En => 0,
            Locale::Fr => 1,
            Locale::De => 2,
            Locale::Es => 3,
        },
        Ordering::Relaxed,
    );
}

pub fn current() -> Locale {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Locale::Fr,
        2 => Locale::De,
        3 => Locale::Es,
        _ => Locale::En,
    }
}

/// One catalog row: (key, en, fr, de, es).
type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const CATALOG: &[Row] = &[
    ("settings", "Settings", "Paramètres", "Einstellungen", "Ajustes"),
    ("split_right", "Split right", "Diviser à droite", "Rechts teilen", "Dividir a la derecha"),
    ("split_down", "Split down", "Diviser en bas", "Unten teilen", "Dividir abajo"),
    ("new_tab", "New tab", "Nouvel onglet", "Neuer Tab", "Nueva pestaña"),
    ("new_tab_limit", "New tab (limit of {max} reached)", "Nouvel onglet (limite de {max} atteinte)", "Neuer Tab (Limit von {max} erreicht)", "Nueva pestaña (límite de {max} alcanzado)"),
    ("terminal_tabs", "Terminal tabs", "Onglets du terminal", "Terminal-Tabs", "Pestañas del terminal"),
    ("tab_label", "{profile} tab: {title}", "Onglet {profile} : {title}", "{profile}-Tab: {title}", "Pestaña {profile}: {title}"),
    ("exited_suffix", " (exited)", " (terminé)", " (beendet)", " (finalizado)"),
    ("close_tab", "Close tab: {title}", "Fermer l'onglet : {title}", "Tab schließen: {title}", "Cerrar pestaña: {title}"),
    ("show_earlier", "Show earlier tabs ({hidden} hidden)", "Afficher les onglets précédents ({hidden} masqués)", "Frühere Tabs anzeigen ({hidden} versteckt)", "Mostrar pestañas anteriores ({hidden} ocultas)"),
    ("show_later", "Show later tabs ({hidden} hidden)", "Afficher les onglets suivants ({hidden} masqués)", "Spätere Tabs anzeigen ({hidden} versteckt)", "Mostrar pestañas siguientes ({hidden} ocultas)"),
    ("no_earlier", "No earlier tabs hidden", "Aucun onglet précédent masqué", "Keine früheren Tabs versteckt", "Sin pestañas anteriores ocultas"),
    ("no_later", "No later tabs hidden", "Aucun onglet suivant masqué", "Keine späteren Tabs versteckt", "Sin pestañas siguientes ocultas"),
    ("new_profile_tab", "New {profile} tab", "Nouvel onglet {profile}", "Neuer {profile}-Tab", "Nueva pestaña {profile}"),
    ("new_profile_tab_missing", "New {profile} tab (not installed)", "Nouvel onglet {profile} (non installé)", "Neuer {profile}-Tab (nicht installiert)", "Nueva pestaña {profile} (no instalado)"),
    ("find_placeholder", "Find in scrollback", "Rechercher dans l'historique", "Im Verlauf suchen", "Buscar en el historial"),
    ("find_query_label", "Find in scrollback: {query}", "Rechercher dans l'historique : {query}", "Im Verlauf suchen: {query}", "Buscar en el historial: {query}"),
    ("no_results", "No results", "Aucun résultat", "Keine Ergebnisse", "Sin resultados"),
    ("match_of", "{current} of {total}", "{current} sur {total}", "{current} von {total}", "{current} de {total}"),
    ("prev_match", "Previous match", "Résultat précédent", "Vorheriger Treffer", "Resultado anterior"),
    ("next_match", "Next match", "Résultat suivant", "Nächster Treffer", "Resultado siguiente"),
    ("close_find", "Close find", "Fermer la recherche", "Suche schließen", "Cerrar búsqueda"),
    ("find_case", "Find case: {mode} (Alt+C cycles smart, match, ignore)", "Casse : {mode} (Alt+C : intelligent, exact, ignorer)", "Groß-/Kleinschreibung: {mode} (Alt+C wechselt)", "Mayúsculas: {mode} (Alt+C alterna)"),
    ("whole_word", "Match whole word (Alt+W)", "Mot entier (Alt+W)", "Ganzes Wort (Alt+W)", "Palabra completa (Alt+W)"),
    ("settings_dialog", "Terminal settings: font size {size} points, {theme} theme", "Paramètres du terminal : police {size} pt, thème {theme}", "Terminal-Einstellungen: Schriftgröße {size} pt, Thema {theme}", "Ajustes del terminal: fuente {size} pt, tema {theme}"),
    ("font_size_label", "Font size: {size}pt  ({min}–{max}pt, default {default}pt)", "Taille de police : {size} pt  ({min}–{max} pt, défaut {default} pt)", "Schriftgröße: {size} pt  ({min}–{max} pt, Standard {default} pt)", "Tamaño de fuente: {size} pt  ({min}–{max} pt, predeterminado {default} pt)"),
    ("decrease_font", "Decrease font size", "Réduire la police", "Schrift verkleinern", "Reducir fuente"),
    ("increase_font", "Increase font size", "Agrandir la police", "Schrift vergrößern", "Aumentar fuente"),
    ("reset_font", "Reset font size", "Réinitialiser la police", "Schrift zurücksetzen", "Restablecer fuente"),
    ("reset", "Reset", "Réinitialiser", "Zurücksetzen", "Restablecer"),
    ("cycle_theme", "Cycle theme", "Changer de thème", "Thema wechseln", "Cambiar tema"),
    ("cursor_blink_on", "Cursor blink: on", "Clignotement du curseur : activé", "Cursorblinken: an", "Parpadeo del cursor: activado"),
    ("cursor_blink_off", "Cursor blink: off", "Clignotement du curseur : désactivé", "Cursorblinken: aus", "Parpadeo del cursor: desactivado"),
    ("notifications_on", "Program notifications: on", "Notifications des programmes : activées", "Programmbenachrichtigungen: an", "Notificaciones de programas: activadas"),
    ("notifications_off", "Program notifications: off", "Notifications des programmes : désactivées", "Programmbenachrichtigungen: aus", "Notificaciones de programas: desactivadas"),
    ("theme_button", "Theme: {theme}", "Thème : {theme}", "Thema: {theme}", "Tema: {theme}"),
    ("theme_light", "Light", "Clair", "Hell", "Claro"),
    ("theme_dark", "Dark", "Sombre", "Dunkel", "Oscuro"),
    ("theme_glass", "Glass", "Verre", "Glas", "Cristal"),
    ("close_settings", "Close settings", "Fermer les paramètres", "Einstellungen schließen", "Cerrar ajustes"),
    ("saved_note", "Saved in the session file on change, restored on start.", "Enregistré dans le fichier de session, restauré au démarrage.", "In der Sitzungsdatei gespeichert, beim Start wiederhergestellt.", "Guardado en el archivo de sesión, restaurado al iniciar."),
    ("tab_limit_notice", "Tab limit reached ({max} tabs) · close a tab before opening another", "Limite d'onglets atteinte ({max}) · fermez un onglet avant d'en ouvrir un autre", "Tab-Limit erreicht ({max}) · schließen Sie einen Tab, bevor Sie einen weiteren öffnen", "Límite de pestañas alcanzado ({max}) · cierre una pestaña antes de abrir otra"),
    ("terminal_focus", "Terminal focus", "Focus terminal", "Terminal-Fokus", "Foco del terminal"),
    ("settings_closed", "Settings closed", "Paramètres fermés", "Einstellungen geschlossen", "Ajustes cerrados"),
    ("word_selected", "Word selected · Ctrl+Shift+C copies", "Mot sélectionné · Ctrl+Maj+C copie", "Wort ausgewählt · Strg+Umschalt+C kopiert", "Palabra seleccionada · Ctrl+Mayús+C copia"),
    ("text_selected", "Text selected · Ctrl+Shift+C copies", "Texte sélectionné · Ctrl+Maj+C copie", "Text ausgewählt · Strg+Umschalt+C kopiert", "Texto seleccionado · Ctrl+Mayús+C copia"),
    ("no_link", "No link under the cursor · Ctrl+click a URL or path", "Aucun lien sous le curseur · Ctrl+clic sur une URL ou un chemin", "Kein Link unter dem Cursor · Strg+Klick auf URL oder Pfad", "Sin enlace bajo el cursor · Ctrl+clic en una URL o ruta"),
    ("pane_focused_1", " · pane 1 focused", " · volet 1 actif", " · Bereich 1 aktiv", " · panel 1 activo"),
    ("pane_focused_2", " · pane 2 focused", " · volet 2 actif", " · Bereich 2 aktiv", " · panel 2 activo"),
    ("last_exit", " · last exit {code}", " · dernier code {code}", " · letzter Exit {code}", " · última salida {code}"),
    ("links_count", " · {count} links", " · {count} liens", " · {count} Links", " · {count} enlaces"),
    ("status_hints", "drag select · Ctrl+Shift+C/V copy/paste · Ctrl+click link", "glisser pour sélectionner · Ctrl+Maj+C/V copier/coller · Ctrl+clic lien", "Ziehen zum Auswählen · Strg+Umschalt+C/V kopieren/einfügen · Strg+Klick Link", "arrastrar para seleccionar · Ctrl+Mayús+C/V copiar/pegar · Ctrl+clic enlace"),
    ("status_hints_find", "drag select · Ctrl+Shift+C/V copy/paste · Ctrl+click link · Ctrl+Shift+F find", "glisser pour sélectionner · Ctrl+Maj+C/V copier/coller · Ctrl+clic lien · Ctrl+Maj+F rechercher", "Ziehen zum Auswählen · Strg+Umschalt+C/V kopieren/einfügen · Strg+Klick Link · Strg+Umschalt+F suchen", "arrastrar para seleccionar · Ctrl+Mayús+C/V copiar/pegar · Ctrl+clic enlace · Ctrl+Mayús+F buscar"),
    ("font_notice", "Font size {size}pt (saved)", "Police {size} pt (enregistrée)", "Schriftgröße {size} pt (gespeichert)", "Fuente {size} pt (guardada)"),
    ("font_notice_reset", "Font size {size}pt (saved) · Ctrl+0 resets", "Police {size} pt (enregistrée) · Ctrl+0 réinitialise", "Schriftgröße {size} pt (gespeichert) · Strg+0 setzt zurück", "Fuente {size} pt (guardada) · Ctrl+0 restablece"),
    ("theme_notice", "Theme: {theme} (saved) · Ctrl+Shift+L cycles", "Thème : {theme} (enregistré) · Ctrl+Maj+L change", "Thema: {theme} (gespeichert) · Strg+Umschalt+L wechselt", "Tema: {theme} (guardado) · Ctrl+Mayús+L cambia"),
    ("find_regex", "Use regular expression (Alt+R)", "Expression régulière (Alt+R)", "Regulärer Ausdruck (Alt+R)", "Expresión regular (Alt+R)"),
    ("invalid_regex", "Invalid regex: {error}", "Regex invalide : {error}", "Ungültige Regex: {error}", "Regex no válida: {error}"),
    ("activity_suffix", " (new output)", " (nouvelle sortie)", " (neue Ausgabe)", " (salida nueva)"),
    ("bell_suffix", " (bell)", " (cloche)", " (Glocke)", " (campana)"),
    ("reopened_tab", "Reopened {title} · fresh shell, scrollback not restored", "Onglet {title} rouvert · shell neuf, historique non restauré", "{title} wieder geöffnet · neue Shell, Verlauf nicht wiederhergestellt", "Pestaña {title} reabierta · shell nuevo, historial no restaurado"),
    ("no_closed_tab", "No closed tab to reopen", "Aucun onglet fermé à rouvrir", "Kein geschlossener Tab zum Wiederöffnen", "Sin pestañas cerradas que reabrir"),
    ("duplicated_tab", "Duplicated tab · fresh shell in {cwd}", "Onglet dupliqué · shell neuf dans {cwd}", "Tab dupliziert · neue Shell in {cwd}", "Pestaña duplicada · shell nuevo en {cwd}"),
    ("rename_placeholder", "Rename tab (empty clears the name)", "Renommer l'onglet (vide efface le nom)", "Tab umbenennen (leer löscht den Namen)", "Renombrar pestaña (vacío borra el nombre)"),
    ("rename_label", "Rename tab: {title}", "Renommer l'onglet : {title}", "Tab umbenennen: {title}", "Renombrar pestaña: {title}"),
    ("close_rename", "Close rename", "Fermer le renommage", "Umbenennen schließen", "Cerrar renombrar"),
    ("renamed_notice", "Tab renamed to {title} (saved)", "Onglet renommé en {title} (enregistré)", "Tab umbenannt in {title} (gespeichert)", "Pestaña renombrada a {title} (guardado)"),
    ("rename_cleared", "Custom tab name cleared (saved)", "Nom personnalisé effacé (enregistré)", "Eigener Tab-Name gelöscht (gespeichert)", "Nombre personalizado borrado (guardado)"),
    ("copied_output", "Copied command output · {lines} lines · Ctrl+Shift+V pastes", "Sortie copiée · {lines} lignes · Ctrl+Maj+V colle", "Befehlsausgabe kopiert · {lines} Zeilen · Strg+Umschalt+V fügt ein", "Salida copiada · {lines} líneas · Ctrl+Mayús+V pega"),
    ("no_command_output", "No command output to copy · needs shell integration (OSC 133)", "Aucune sortie à copier · intégration shell requise (OSC 133)", "Keine Befehlsausgabe zum Kopieren · Shell-Integration nötig (OSC 133)", "Sin salida que copiar · necesita integración de shell (OSC 133)"),
    ("transcript_exported", "Transcript saved to {path}", "Transcription enregistrée dans {path}", "Transkript gespeichert in {path}", "Transcripción guardada en {path}"),
    ("transcript_failed", "Could not save transcript: {error}", "Transcription impossible : {error}", "Transkript konnte nicht gespeichert werden: {error}", "No se pudo guardar la transcripción: {error}"),
    ("transcript_truncated", " · older lines truncated to fit the export cap", " · lignes anciennes tronquées (limite d'export)", " · ältere Zeilen wegen Exportgrenze gekürzt", " · líneas antiguas truncadas por el límite"),
    ("line_selected", "Line selected · Ctrl+Shift+C copies", "Ligne sélectionnée · Ctrl+Maj+C copie", "Zeile ausgewählt · Strg+Umschalt+C kopiert", "Línea seleccionada · Ctrl+Mayús+C copia"),
    // Strings the included VT grid module asks for (legacy keys).
    ("term.needs_pty", "This platform has no PTY backend (needs Linux, macOS, or Windows 10 1809+)", "Cette plateforme n'a pas de backend PTY (Linux, macOS ou Windows 10 1809+ requis)", "Diese Plattform hat kein PTY-Backend (Linux, macOS oder Windows 10 1809+ nötig)", "Esta plataforma no tiene backend PTY (necesita Linux, macOS o Windows 10 1809+)"),
    ("term.shell_exited", "Shell exited", "Shell terminé", "Shell beendet", "Shell finalizado"),
    ("term.title", "Terminal", "Terminal", "Terminal", "Terminal"),
    ("term.unavailable", "Terminal unavailable: {error}", "Terminal indisponible : {error}", "Terminal nicht verfügbar: {error}", "Terminal no disponible: {error}"),
    ("term.title_named", "Terminal — {title}", "Terminal — {title}", "Terminal — {title}", "Terminal — {title}"),
];

/// Translate `key` for `locale`; unknown keys return the key
/// itself (visible in QA, never a panic).
pub fn tr(locale: Locale, key: &str) -> &'static str {
    for row in CATALOG {
        if row.0 == key {
            return match locale {
                Locale::En => row.1,
                Locale::Fr => row.2,
                Locale::De => row.3,
                Locale::Es => row.4,
            };
        }
    }
    // Leak-free fallback: keys are &'static str at call sites
    // in practice; return a marker for anything else.
    "?"
}

/// Max characters kept from one substituted value.
pub const MAX_ARG_CHARS: usize = 256;
/// Max args considered; duplicates after the first are
/// ignored, missing placeholders substitute empty rather
/// than leaking template syntax into UI text.
/// Chief-call (proof22): raised from 32 — a real
/// placeholder arg past 32 fillers was silently ignored.
pub const MAX_ARGS: usize = 1024;

/// Translate and substitute `{name}` placeholders.
/// Single-pass: placeholders are parsed in the catalog
/// string once and inserted values are never re-scanned,
/// so a value containing `{title}` stays literal.
/// Values are control/spoof-stripped and capped — titles,
/// queries, paths and errors are untrusted text
/// (proof14 late audit).
pub fn trf(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let template = tr(locale, key);
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        let name = &after[..close];
        if let Some((_, value)) = args
            .iter()
            .take(MAX_ARGS)
            .find(|(n, _)| n.len() == name.len() && *n == name)
        {
            // Collect past the cap, then cluster-truncate:
            // a scalar cap kept half a flag (proof22).
            let mut clean = String::new();
            let mut kept = 0usize;
            for c in value.chars().take(4096) {
                if kept >= MAX_ARG_CHARS + 16 {
                    break;
                }
                if c.is_control() || crate::proof3::is_spoof_format(c) {
                    continue;
                }
                clean.push(c);
                kept += 1;
            }
            out.push_str(crate::width::truncate_chars_cluster_safe(
                &clean,
                MAX_ARG_CHARS,
            ));
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// Legacy shim for the included grid module.
pub fn t(key: &str) -> String {
    tr(current(), key).to_string()
}

pub fn tf(key: &str, args: &[(&str, &str)]) -> String {
    trf(current(), key, args)
}

pub fn fmt_int(n: i64) -> String {
    n.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_complete_every_key_every_locale() {
        let mut keys: Vec<&str> = CATALOG.iter().map(|r| r.0).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), CATALOG.len(), "duplicate i18n keys");
        for row in CATALOG {
            for (locale, text) in [
                (Locale::En, row.1),
                (Locale::Fr, row.2),
                (Locale::De, row.3),
                (Locale::Es, row.4),
            ] {
                assert!(!text.trim().is_empty(), "{} missing {:?}", row.0, locale);
                assert_eq!(tr(locale, row.0), text);
                // Placeholders must survive translation.
                for ph in [
                    "{max}",
                    "{title}",
                    "{profile}",
                    "{hidden}",
                    "{query}",
                    "{current}",
                    "{total}",
                    "{mode}",
                    "{size}",
                    "{theme}",
                    "{min}",
                    "{default}",
                    "{code}",
                    "{count}",
                    "{error}",
                    "{cwd}",
                    "{path}",
                    "{lines}",
                ] {
                    assert_eq!(
                        row.1.contains(ph),
                        text.contains(ph),
                        "{} placeholder {ph} diverged in {:?}",
                        row.0,
                        locale
                    );
                }
            }
        }
    }

    #[test]
    fn locale_parsing_strict_and_lenient() {
        assert_eq!(Locale::try_from_tag("fr"), Some(Locale::Fr));
        assert_eq!(Locale::try_from_tag("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::try_from_tag("de-DE"), Some(Locale::De));
        assert_eq!(Locale::try_from_tag("es_419"), Some(Locale::Es));
        assert_eq!(Locale::try_from_tag("en"), Some(Locale::En));
        assert_eq!(Locale::try_from_tag("xx"), None);
        assert_eq!(Locale::try_from_tag(""), None);
        assert_eq!(Locale::from_tag("xx"), Locale::En);
        assert_eq!(Locale::from_tag("C.UTF-8"), Locale::En);
    }

    #[test]
    fn substitution_and_unknown_key() {
        assert_eq!(
            trf(Locale::Fr, "match_of", &[("current", "2"), ("total", "5")]),
            "2 sur 5"
        );
        assert_eq!(tr(Locale::En, "no.such.key"), "?");
    }
}
