//! Clipboard UI string catalog (Leap-1 i18n depth): English
//! source strings with French, German and Spanish translations
//! for the window chrome — sidebar capture/watch/filter/manual
//! controls, search, entry list, detail pane, transform strip
//! and insights overlay, including accessible names. Entry
//! content, status messages, transform names, detail-fact
//! labels/values and relative times stay as written (content
//! or diagnostics, not chrome) and are labelled as such in
//! docs/TESTING_BACKLOG.md. Native-speaker review still owed.
//!
//! Locale resolution matches the suite pattern:
//! `--locale <tag>` (strict: unsupported exits 2 in the GUI),
//! then `CRABBY_CLIPBOARD_LOCALE`, `CRABBY_LOCALE`, `LC_ALL`,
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
        let primary = tag
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }

    pub fn from_env() -> Locale {
        for var in ["CRABBY_CLIPBOARD_LOCALE", "CRABBY_LOCALE", "LC_ALL", "LANG"] {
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

/// Process-wide locale: the GUI sets it once at startup from
/// `--locale`/env; draw code asks `t`/`tf` without threading a
/// locale argument through every pane.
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
    ("subtitle", "History with search, pins and sensitive-entry masking", "Historique avec recherche, épingles et masquage des entrées sensibles", "Verlauf mit Suche, Pins und Maskierung sensibler Einträge", "Historial con búsqueda, fijados y enmascarado de entradas sensibles"),
    ("search_placeholder", "Search history  (kind:url, #pin, after:2026-12-01, -exclude)", "Rechercher  (kind:url, #pin, after:2026-12-01, -exclure)", "Verlauf suchen  (kind:url, #pin, after:2026-12-01, -ausschließen)", "Buscar en el historial  (kind:url, #pin, after:2026-12-01, -excluir)"),
    ("search_history", "Search history", "Rechercher dans l'historique", "Verlauf durchsuchen", "Buscar en el historial"),
    ("search_query", "Search history, {query}", "Recherche : {query}", "Verlaufssuche: {query}", "Búsqueda en el historial: {query}"),
    ("search_sensitive", "Search history, sensitive-looking text (masked)", "Recherche : texte sensible (masqué)", "Verlaufssuche: sensibler Text (maskiert)", "Búsqueda: texto sensible (enmascarado)"),
    ("demo_data", "DEMO DATA", "DONNÉES DÉMO", "DEMODATEN", "DATOS DEMO"),
    ("watching_status", "Watching clipboard (poll while open)", "Surveillance du presse-papiers (fenêtre ouverte)", "Zwischenablage wird überwacht (Fenster offen)", "Vigilando el portapapeles (ventana abierta)"),
    ("shortcuts_hint", "Ctrl+F search  ·  Enter copy  ·  Ctrl+P pin", "Ctrl+F rechercher  ·  Entrée copier  ·  Ctrl+P épingler", "Strg+F suchen  ·  Eingabe kopieren  ·  Strg+P anheften", "Ctrl+F buscar  ·  Intro copiar  ·  Ctrl+P fijar"),
    ("capture_now", "Capture now", "Capturer", "Jetzt erfassen", "Capturar ahora"),
    ("watch_clipboard", "Watch clipboard", "Surveiller", "Überwachen", "Vigilar"),
    ("watch_hint", "Polls while this window is open.", "Actif tant que cette fenêtre est ouverte.", "Aktiv, solange dieses Fenster offen ist.", "Activo mientras esta ventana esté abierta."),
    ("filter", "Filter", "Filtre", "Filter", "Filtro"),
    ("filter_all", "All", "Tout", "Alle", "Todo"),
    ("filter_pinned", "Pinned", "Épinglés", "Angeheftet", "Fijados"),
    ("kind_url", "URL", "URL", "URL", "URL"),
    ("kind_email", "Email", "E-mail", "E-Mail", "Correo"),
    ("kind_path", "Path", "Chemin", "Pfad", "Ruta"),
    ("kind_colour", "Colour", "Couleur", "Farbe", "Color"),
    ("kind_number", "Number", "Nombre", "Zahl", "Número"),
    ("kind_code", "Code", "Code", "Code", "Código"),
    ("kind_text", "Text", "Texte", "Text", "Texto"),
    ("filter_a11y", "Filter: {label}, {count} {entries}", "Filtre : {label}, {count} {entries}", "Filter: {label}, {count} {entries}", "Filtro: {label}, {count} {entries}"),
    ("entry_one", "entry", "entrée", "Eintrag", "entrada"),
    ("entry_many", "entries", "entrées", "Einträge", "entradas"),
    ("add_manually", "Add manually", "Ajouter manuellement", "Manuell hinzufügen", "Añadir manualmente"),
    ("manual_placeholder", "Type or paste text…", "Saisissez ou collez du texte…", "Text eingeben oder einfügen…", "Escribe o pega texto…"),
    ("manual_query", "Add manually, {text}", "Ajout manuel : {text}", "Manuell hinzufügen: {text}", "Añadir manualmente: {text}"),
    ("manual_sensitive", "Add manually, sensitive-looking text (masked)", "Ajout manuel : texte sensible (masqué)", "Manuell hinzufügen: sensibler Text (maskiert)", "Añadir manualmente: texto sensible (enmascarado)"),
    ("add_to_history", "Add to history", "Ajouter à l'historique", "Zum Verlauf hinzufügen", "Añadir al historial"),
    ("stats_line", "{total} entries · {pinned} pinned · {sensitive} sensitive", "{total} entrées · {pinned} épinglées · {sensitive} sensibles", "{total} Einträge · {pinned} angeheftet · {sensitive} sensibel", "{total} entradas · {pinned} fijadas · {sensitive} sensibles"),
    ("clear_sensitive", "Clear sensitive", "Effacer les sensibles", "Sensible löschen", "Borrar sensibles"),
    ("clear_sensitive_a11y", "Clear sensitive entries, {count} present", "Effacer les entrées sensibles, {count} présentes", "Sensible Einträge löschen, {count} vorhanden", "Borrar entradas sensibles, {count} presentes"),
    ("clear_unpinned", "Clear unpinned", "Effacer les non-épinglées", "Nicht angeheftete löschen", "Borrar no fijadas"),
    ("clear_unpinned_a11y", "Clear unpinned entries", "Effacer les entrées non épinglées", "Nicht angeheftete Einträge löschen", "Borrar entradas no fijadas"),
    ("sidebar_note", "Sensitive entries are masked, never saved, and expire after 1 hour. No background watcher.", "Les entrées sensibles sont masquées, jamais enregistrées, et expirent après 1 heure. Aucune surveillance en arrière-plan.", "Sensible Einträge werden maskiert, nie gespeichert und laufen nach 1 Stunde ab. Keine Hintergrundüberwachung.", "Las entradas sensibles se enmascaran, nunca se guardan y caducan en 1 hora. Sin vigilancia en segundo plano."),
    ("no_matches", "No entries match the current search or filter. Clear the search or choose All to see the full history.", "Aucune entrée ne correspond à la recherche ou au filtre. Effacez la recherche ou choisissez Tout pour voir tout l'historique.", "Keine Einträge entsprechen Suche oder Filter. Suche löschen oder Alle wählen, um den ganzen Verlauf zu sehen.", "Ninguna entrada coincide con la búsqueda o el filtro. Borra la búsqueda o elige Todo para ver todo el historial."),
    ("empty_history", "Nothing here yet. Copy something, then Capture now — or turn on Watch and copy while this window is open.", "Rien pour l'instant. Copiez quelque chose, puis Capturer — ou activez Surveiller et copiez fenêtre ouverte.", "Noch nichts hier. Etwas kopieren, dann Jetzt erfassen — oder Überwachen aktivieren und bei offenem Fenster kopieren.", "Nada por aquí aún. Copia algo y pulsa Capturar ahora, o activa Vigilar y copia con la ventana abierta."),
    ("sensitive_suffix", " · sensitive", " · sensible", " · sensibel", " · sensible"),
    ("pinned_suffix", ", pinned", ", épinglée", ", angeheftet", ", fijada"),
    ("sensitive_masked_suffix", ", sensitive, masked", ", sensible, masquée", ", sensibel, maskiert", ", sensible, enmascarada"),
    ("entries_group", "Entries", "Entrées", "Einträge", "Entradas"),
    ("pin_entry", "Pin entry: {preview}", "Épingler l'entrée : {preview}", "Eintrag anheften: {preview}", "Fijar entrada: {preview}"),
    ("unpin_entry", "Unpin entry: {preview}", "Désépingler l'entrée : {preview}", "Eintrag lösen: {preview}", "Desfijar entrada: {preview}"),
    ("copy", "Copy", "Copier", "Kopieren", "Copiar"),
    ("copy_entry", "Copy entry: {preview}", "Copier l'entrée : {preview}", "Eintrag kopieren: {preview}", "Copiar entrada: {preview}"),
    ("scroll_more", "Scroll for more", "Faites défiler pour plus", "Scrollen für mehr", "Desplázate para ver más"),
    ("select_entry", "Select an entry to see its contents.", "Sélectionnez une entrée pour voir son contenu.", "Eintrag auswählen, um den Inhalt zu sehen.", "Selecciona una entrada para ver su contenido."),
    ("insights", "Insights", "Résumé", "Übersicht", "Resumen"),
    ("history_insights", "History insights", "Aperçu de l'historique", "Verlaufsübersicht", "Resumen del historial"),
    ("pinned_chip", "Pinned", "Épinglée", "Angeheftet", "Fijada"),
    ("sensitive_chip", "Sensitive", "Sensible", "Sensibel", "Sensible"),
    ("masked_body", "{preview}\n\nThis entry looks like a secret, so it is masked here and excluded from the on-disk store. Reveal it only if you need to check it.", "{preview}\n\nCette entrée ressemble à un secret : elle est masquée ici et exclue du stockage sur disque. Ne la révélez que si nécessaire.", "{preview}\n\nDieser Eintrag sieht wie ein Geheimnis aus, wird hier maskiert und nicht auf der Festplatte gespeichert. Nur bei Bedarf anzeigen.", "{preview}\n\nEsta entrada parece un secreto, así que se enmascara aquí y se excluye del almacenamiento en disco. Revélala solo si necesitas comprobarla."),
    ("details", "Details", "Détails", "Details", "Detalles"),
    ("captured", "Captured", "Capturée", "Erfasst", "Capturada"),
    ("size", "Size", "Taille", "Größe", "Tamaño"),
    ("size_value", "{chars} chars · {lines} lines", "{chars} caractères · {lines} lignes", "{chars} Zeichen · {lines} Zeilen", "{chars} caracteres · {lines} líneas"),
    ("copied_from_here", "Copied from here", "Copiée d'ici", "Von hier kopiert", "Copiada desde aquí"),
    ("times_value", "{count} times", "{count} fois", "{count} Mal", "{count} veces"),
    ("preview_transform", "Preview · {label}", "Aperçu · {label}", "Vorschau · {label}", "Vista previa · {label}"),
    ("transform_no_change", "No change — Apply would add nothing.", "Aucun changement — Appliquer n'ajouterait rien.", "Keine Änderung — Anwenden würde nichts hinzufügen.", "Sin cambios: Aplicar no añadiría nada."),
    ("transform_refused", "Refused: {error}.", "Refusé : {error}.", "Abgelehnt: {error}.", "Rechazado: {error}."),
    ("transform", "Transform", "Transformer", "Umwandeln", "Transformar"),
    ("prev_transform", "Previous transform", "Transformation précédente", "Vorherige Transformation", "Transformación anterior"),
    ("next_transform", "Next transform, current {label}", "Transformation suivante, actuelle {label}", "Nächste Transformation, aktuell {label}", "Siguiente transformación, actual {label}"),
    ("transform_cycle", "Transform {label}; activate for next, Ctrl+Shift+T for previous", "Transformation {label} ; activer pour la suivante, Ctrl+Maj+T pour la précédente", "Transformation {label}; aktivieren für nächste, Strg+Umschalt+T für vorherige", "Transformación {label}; activa para la siguiente, Ctrl+Mayús+T para la anterior"),
    ("apply_as_new", "Apply as new", "Appliquer", "Anwenden", "Aplicar"),
    ("sensitive_no", "Sensitive: no", "Sensible : non", "Sensibel: nein", "Sensible: no"),
    ("apply_a11y", "Apply {label} transform as new entry{suffix}", "Appliquer la transformation {label} comme nouvelle entrée{suffix}", "Transformation {label} als neuen Eintrag anwenden{suffix}", "Aplicar la transformación {label} como entrada nueva{suffix}"),
    ("apply_unavailable_suffix", ", unavailable for sensitive entries", ", indisponible pour les entrées sensibles", ", für sensible Einträge nicht verfügbar", ", no disponible para entradas sensibles"),
    ("pin", "Pin", "Épingler", "Anheften", "Fijar"),
    ("unpin", "Unpin", "Détacher", "Lösen", "Desfijar"),
    ("reveal", "Reveal", "Révéler", "Anzeigen", "Revelar"),
    ("hide", "Hide", "Masquer", "Verbergen", "Ocultar"),
    ("delete", "Delete", "Supprimer", "Löschen", "Eliminar"),
    ("copy_selected", "Copy selected entry: {preview}", "Copier l'entrée sélectionnée : {preview}", "Ausgewählten Eintrag kopieren: {preview}", "Copiar entrada seleccionada: {preview}"),
    ("pin_selected", "Pin selected entry: {preview}", "Épingler l'entrée sélectionnée : {preview}", "Ausgewählten Eintrag anheften: {preview}", "Fijar entrada seleccionada: {preview}"),
    ("unpin_selected", "Unpin selected entry: {preview}", "Désépingler l'entrée sélectionnée : {preview}", "Ausgewählten Eintrag lösen: {preview}", "Desfijar entrada seleccionada: {preview}"),
    ("reveal_sensitive", "Reveal sensitive entry", "Révéler l'entrée sensible", "Sensiblen Eintrag anzeigen", "Revelar entrada sensible"),
    ("hide_sensitive", "Hide sensitive entry", "Masquer l'entrée sensible", "Sensiblen Eintrag verbergen", "Ocultar entrada sensible"),
    ("reveal_only", "Reveal, only for sensitive entries", "Révéler, uniquement pour les entrées sensibles", "Anzeigen, nur für sensible Einträge", "Revelar, solo para entradas sensibles"),
    ("delete_selected", "Delete selected entry: {preview}", "Supprimer l'entrée sélectionnée : {preview}", "Ausgewählten Eintrag löschen: {preview}", "Eliminar entrada seleccionada: {preview}"),
    ("insights_panel", "History insights panel", "Panneau d'aperçu de l'historique", "Verlaufsübersicht-Panel", "Panel de resumen del historial"),
    ("close", "Close", "Fermer", "Schließen", "Cerrar"),
    ("close_insights", "Close history insights", "Fermer l'aperçu de l'historique", "Verlaufsübersicht schließen", "Cerrar resumen del historial"),
    ("insights_stats", "{total} entries · {pinned} pinned · {sensitive} sensitive · {copies} copies from here", "{total} entrées · {pinned} épinglées · {sensitive} sensibles · {copies} copies d'ici", "{total} Einträge · {pinned} angeheftet · {sensitive} sensibel · {copies} Kopien von hier", "{total} entradas · {pinned} fijadas · {sensitive} sensibles · {copies} copias desde aquí"),
    ("store_line", "Store: {path} (sensitive never written) · unpinned {used} / {budget} KiB budget", "Stockage : {path} (sensibles jamais écrites) · non-épinglées {used} / {budget} Kio", "Speicher: {path} (sensibel nie geschrieben) · nicht angeheftet {used} / {budget} KiB Budget", "Almacén: {path} (sensibles nunca escritas) · no fijadas {used} / {budget} KiB"),
    ("demo_nothing_stored", "Demo data: nothing is stored.", "Données démo : rien n'est enregistré.", "Demodaten: nichts wird gespeichert.", "Datos demo: no se guarda nada."),
    ("memory_only", "Memory only this session (no --store) · unpinned {used} / {budget} KiB budget", "Mémoire uniquement cette session (sans --store) · non-épinglées {used} / {budget} Kio", "Nur Speicher diese Sitzung (kein --store) · nicht angeheftet {used} / {budget} KiB Budget", "Solo memoria esta sesión (sin --store) · no fijadas {used} / {budget} KiB"),
    ("by_kind", "By kind", "Par type", "Nach Typ", "Por tipo"),
    ("most_copied", "Most copied", "Plus copiées", "Am häufigsten kopiert", "Más copiadas"),
    ("nothing_copied", "Nothing copied from here yet.", "Rien de copié d'ici pour l'instant.", "Noch nichts von hier kopiert.", "Aún nada copiado desde aquí."),
    ("copied_a11y", "{preview}, {kind}, copied {count} {times}", "{preview}, {kind}, copiée {count} {times}", "{preview}, {kind}, {count} {times} kopiert", "{preview}, {kind}, copiada {count} {times}"),
    ("time_one", "time", "fois", "Mal", "vez"),
    ("time_many", "times", "fois", "Mal", "veces"),
    ("retention", "Retention", "Conservation", "Aufbewahrung", "Retención"),
    ("retention_text", "Ordinary entries expire after 30 days, sensitive after 1 hour; pinned kept. Sensitive entries are never stored.", "Les entrées ordinaires expirent après 30 jours, les sensibles après 1 heure ; les épinglées sont conservées. Les entrées sensibles ne sont jamais enregistrées.", "Normale Einträge laufen nach 30 Tagen ab, sensible nach 1 Stunde; angeheftete bleiben. Sensible Einträge werden nie gespeichert.", "Las entradas normales caducan a los 30 días, las sensibles en 1 hora; las fijadas se conservan. Las sensibles nunca se guardan."),
    ("prune_expired", "Prune expired", "Purger les expirées", "Abgelaufene entfernen", "Purgar caducadas"),
    ("prune_a11y", "Prune expired entries now", "Purger les entrées expirées maintenant", "Abgelaufene Einträge jetzt entfernen", "Purgar entradas caducadas ahora"),
    ("confirm_clear_all", "Confirm clear all", "Confirmer tout effacer", "Alles löschen bestätigen", "Confirmar borrar todo"),
    ("clear_all_history", "Clear all history", "Tout effacer", "Gesamten Verlauf löschen", "Borrar todo el historial"),
    ("confirm_clear_a11y", "Confirm clear all history, pinned included", "Confirmer l'effacement de tout l'historique, épinglées incluses", "Gesamten Verlauf löschen bestätigen, angeheftete inklusive", "Confirmar borrar todo el historial, incluidas fijadas"),
    ("clear_all_a11y", "Clear all history, pinned included; asks to confirm", "Effacer tout l'historique, épinglées incluses ; demande confirmation", "Gesamten Verlauf löschen, angeheftete inklusive; fragt zur Bestätigung", "Borrar todo el historial, incluidas fijadas; pide confirmación"),
    ("demo_status", "Demo data: seeded entries, including a fake token to show masking.", "Données démo : entrées d'exemple, dont un faux jeton pour montrer le masquage.", "Demodaten: Beispieleinträge, darunter ein falsches Token zur Maskierung.", "Datos demo: entradas de ejemplo, incluido un token falso para mostrar el enmascarado."),
    ("capture_hint_status", "Capture now reads the clipboard once. Watch polls while the window is open.", "Capturer lit le presse-papiers une fois. Surveiller agit fenêtre ouverte.", "Jetzt erfassen liest die Zwischenablage einmal. Überwachen wirkt bei offenem Fenster.", "Capturar ahora lee el portapapeles una vez. Vigilar actúa con la ventana abierta."),
    ("source_captured", "Captured", "Capturée", "Erfasst", "Capturada"),
    ("source_manual", "Manual", "Manuelle", "Manuell", "Manual"),
    ("source_agent", "Agent", "Agent", "Agent", "Agente"),
    ("source_demo", "Demo", "Démo", "Demo", "Demo"),
    ("locale_fr_status", "French chrome (locale-fr): synthetic demo entries only.", "Interface en français (locale-fr) : entrées démo synthétiques uniquement.", "Französische Oberfläche (locale-fr): nur synthetische Demoeinträge.", "Interfaz en francés (locale-fr): solo entradas demo sintéticas."),
];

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
    "?"
}

pub fn trf(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    // Single pass over the template: a substituted value
    // containing `{count}` must stay literal, not be
    // re-substituted by a later argument (placeholder
    // injection from caller-supplied previews/queries).
    let template = tr(locale, key);
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let tail = &rest[open + 1..];
        match tail.find('}') {
            Some(close) => {
                let name = &tail[..close];
                match args.iter().find(|(n, _)| *n == name) {
                    Some((_, value)) => out.push_str(value),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &tail[close + 1..];
            }
            None => {
                out.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn t(key: &str) -> &'static str {
    tr(current(), key)
}

pub fn tf(key: &str, args: &[(&str, &str)]) -> String {
    trf(current(), key, args)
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
        assert!(
            CATALOG.len() >= 80,
            "chrome catalog shrank: {}",
            CATALOG.len()
        );
        for row in CATALOG {
            for (locale, text) in [
                (Locale::En, row.1),
                (Locale::Fr, row.2),
                (Locale::De, row.3),
                (Locale::Es, row.4),
            ] {
                assert!(!text.trim().is_empty(), "{} missing {:?}", row.0, locale);
                assert_eq!(tr(locale, row.0), text);
                // Placeholders must survive translation: extract
                // every {name} from English and require the same
                // set in each translation.
                let placeholders = |s: &str| -> Vec<String> {
                    let mut found: Vec<String> = Vec::new();
                    let mut rest = s;
                    while let Some(open) = rest.find('{') {
                        rest = &rest[open + 1..];
                        if let Some(close) = rest.find('}') {
                            found.push(rest[..close].to_string());
                            rest = &rest[close + 1..];
                        } else {
                            break;
                        }
                    }
                    found.sort_unstable();
                    found
                };
                assert_eq!(
                    placeholders(row.1),
                    placeholders(text),
                    "{} placeholders diverged in {:?}",
                    row.0,
                    locale
                );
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
            trf(Locale::Fr, "search_query", &[("query", "kind:url")]),
            "Recherche : kind:url"
        );
        assert_eq!(tr(Locale::En, "no.such.key"), "?");
    }
}
