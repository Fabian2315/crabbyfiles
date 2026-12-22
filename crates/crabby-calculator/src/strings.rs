//! Calculator UI strings: message catalog for the chrome the
//! GUI draws itself (tabs, headings, status templates, spoken
//! names). English is the source language; Spanish, French and
//! German rows are complete for every key in [`STRINGS`] (the
//! completeness test fails on an empty cell, so a missing
//! translation is a test failure, not a silent fallback).
//! Unknown languages fall back to English whole, never to a
//! half-translated mix. Expression syntax, unit symbols and
//! numbers stay canonical ASCII in every language: localizing
//! the decimal separator inside expressions would make copied
//! results parse differently in other tools, so only chrome
//! text is translated and that limit is stated in the README.
//!
//! Language selection mirrors the suite: `--locale`/`--lang`
//! flag (an unsupported explicit tag is an error, never a
//! silent English fallback), then `CRABBY_CALCULATOR_LANG` /
//! `CRABBY_CALCULATOR_LOCALE`, then `CRABBY_LANG` /
//! `CRABBY_LOCALE`, then the OS locale variables
//! (`LC_ALL`/`LC_MESSAGES`/`LANG`, lenient), region tags (`es-MX`,
//! `de_DE.UTF-8`) resolve to their language by matching the
//! raw language subtag (strict resolution must not degrade
//! garbage tags to English).

/// Languages with a complete Calculator catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
    Fr,
    De,
}

impl Lang {
    /// Resolve a locale tag (`es`, `es-MX`, `de_DE.UTF-8`,
    /// `fr_FR@euro`) to a catalog language. Anything without a
    /// complete catalog is English.
    pub fn from_tag(tag: &str) -> Lang {
        Lang::try_from_tag(tag).unwrap_or(Lang::En)
    }

    /// Strict tag resolution for explicit flags: only languages
    /// with a complete catalog (en/es/fr/de, region tags ok)
    /// resolve; anything else is `None` so the caller can exit
    /// with an error instead of silently showing English.
    pub fn try_from_tag(tag: &str) -> Option<Lang> {
        // Locale::parse("") defaults to English; an explicit
        // empty/blank tag is unsupported, not English.
        if tag.trim().is_empty() {
            return None;
        }
        // Match the raw language subtag ourselves:
        // Locale::parse degrades an unparseable language
        // to English, so strict resolution accepted
        // garbage ("123", "!!!", "klingon") as English
        // instead of returning None. The suffix is
        // validated too, not just the language: region /
        // script / variant subtags (`es-MX`, `es_419`),
        // an optional `.codeset` (`de_DE.UTF-8`) and an
        // optional `@modifier` (`fr_FR@euro`) are the
        // shapes real locale tags take; anything else
        // (`en-!!!`, `de@`, `fr....`, `en-`, `de_DE.`)
        // is garbage, not a region tag.
        let tag = tag.trim();
        let (base_and_codeset, modifier) = match tag.split_once('@') {
            Some((head, modifier)) => (head, Some(modifier)),
            None => (tag, None),
        };
        if let Some(modifier) = modifier {
            if modifier.is_empty() || !modifier.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
        }
        let (base, codeset) = match base_and_codeset.split_once('.') {
            Some((head, codeset)) => (head, Some(codeset)),
            None => (base_and_codeset, None),
        };
        if let Some(codeset) = codeset {
            // `UTF-8`, `utf8`, `ISO8859-1`: hyphen-joined
            // alphanumeric segments, none empty. A second
            // dot lands inside a segment and fails here.
            if codeset
                .split('-')
                .any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                return None;
            }
        }
        // BCP 47 subtags are hyphen-joined, POSIX ones
        // underscore-joined; a tag mixing both separators
        // is neither.
        if base.contains('-') && base.contains('_') {
            return None;
        }
        let mut subtags = base.split(['-', '_']).peekable();
        let language = subtags.next().unwrap_or("").to_ascii_lowercase();
        if language.len() != 2 || !language.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        while let Some(subtag) = subtags.next() {
            // Region (2 letters / 3 digits), script (4),
            // variant (5-8): 2-8 alphanumeric. A lone
            // character is only an extension/private-use
            // singleton, so it must be followed by another
            // subtag (`en-US-u-...`, `en-x-private`).
            let len = subtag.len();
            if !(2..=8).contains(&len) && !(len == 1 && subtags.peek().is_some()) {
                return None;
            }
            if !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
        }
        match language.as_str() {
            "en" => Some(Lang::En),
            "es" => Some(Lang::Es),
            "fr" => Some(Lang::Fr),
            "de" => Some(Lang::De),
            _ => None,
        }
    }

    /// Environment selection, in suite order. Pure over the
    /// lookup so tests do not mutate process env.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Lang {
        for var in [
            "CRABBY_CALCULATOR_LANG",
            "CRABBY_CALCULATOR_LOCALE",
            "CRABBY_LANG",
            "CRABBY_LOCALE",
            "LC_ALL",
            "LC_MESSAGES",
            "LANG",
        ] {
            if let Some(v) = get(var) {
                let v = v.trim();
                // Neutral locales in any spelling (C, C.UTF-8,
                // POSIX.utf8, ...) carry no language choice:
                // keep searching instead of shadowing LANG.
                let language = v
                    .split(['-', '_', '@', '.'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !v.is_empty() && language != "c" && language != "posix" {
                    return Lang::from_tag(v);
                }
            }
        }
        Lang::En
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Es => "es",
            Lang::Fr => "fr",
            Lang::De => "de",
        }
    }

    fn index(self) -> usize {
        match self {
            Lang::En => 0,
            Lang::Es => 1,
            Lang::Fr => 2,
            Lang::De => 3,
        }
    }

    /// Catalog lookup. Unknown keys return the key itself so a
    /// typo is visible in the UI and caught by review, matching
    /// the suite catalog behaviour.
    pub fn tr(self, key: &'static str) -> &'static str {
        tr_key(self, key)
    }
}

/// Like [`Lang::tr`] but for a `&'static str` key, returning the
/// key itself when unknown.
pub fn tr_key(lang: Lang, key: &'static str) -> &'static str {
    for (k, row) in STRINGS {
        if *k == key {
            return row[lang.index()];
        }
    }
    key
}

/// Message table: key -> [en, es, fr, de]. Every row complete.
const STRINGS: &[(&str, [&str; 4])] = &[
    ("app.subtitle", [
        "Standard, scientific, units, programmer, graphing and more",
        "Estándar, científica, unidades, programador, gráficos y más",
        "Standard, scientifique, unités, programmeur, graphiques et plus",
        "Standard, Wissenschaftlich, Einheiten, Programmierer, Grafik und mehr",
    ]),
    ("tab.standard", ["Standard", "Estándar", "Standard", "Standard"]),
    ("tab.scientific", ["Scientific", "Científica", "Scientifique", "Wissenschaftlich"]),
    ("tab.units", ["Units", "Unidades", "Unités", "Einheiten"]),
    ("tab.programmer", ["Programmer", "Programador", "Programmeur", "Programmierer"]),
    ("tab.graphing", ["Graphing", "Gráficos", "Graphiques", "Grafik"]),
    ("tab.date_stats", ["Date & Stats", "Fecha y estadística", "Date et stats", "Datum & Statistik"]),
    ("demo.label", ["DEMO DATA", "DATOS DE DEMO", "DONNÉES DÉMO", "DEMODATEN"]),
    ("status.ready", [
        "Type an expression or use the keypad. Enter evaluates.",
        "Escribe una expresión o usa el teclado. Intro evalúa.",
        "Tapez une expression ou utilisez le clavier. Entrée évalue.",
        "Ausdruck eingeben oder Tastenfeld nutzen. Eingabe wertet aus.",
    ]),
    ("status.ready_saved", [
        "Type an expression or use the keypad. History will be saved.",
        "Escribe una expresión o usa el teclado. El historial se guardará.",
        "Tapez une expression ou utilisez le clavier. L'historique sera enregistré.",
        "Ausdruck eingeben oder Tastenfeld nutzen. Verlauf wird gespeichert.",
    ]),
    ("status.demo", [
        "Demo data: seeded history and memory. Type or click to calculate.",
        "Datos de demo: historial y memoria de ejemplo. Escribe o haz clic para calcular.",
        "Données démo : historique et mémoire d'exemple. Tapez ou cliquez pour calculer.",
        "Demodaten: Beispielverlauf und -speicher. Eingeben oder klicken zum Rechnen.",
    ]),
    ("status.prefix", ["Status", "Estado", "État", "Status"]),
    ("hint.copy_paste", [
        "Ctrl+C copy result  ·  Ctrl+V paste expression",
        "Ctrl+C copiar resultado  ·  Ctrl+V pegar expresión",
        "Ctrl+C copier le résultat  ·  Ctrl+V coller une expression",
        "Strg+C Ergebnis kopieren  ·  Strg+V Ausdruck einfügen",
    ]),
    ("hint.no_currency", [
        "No currency conversion (needs live rates)",
        "Sin conversión de moneda (requiere tipos en vivo)",
        "Pas de conversion de devises (taux en direct requis)",
        "Keine Währungsumrechnung (Live-Kurse nötig)",
    ]),
    ("hint.bits", [
        "Click bits to toggle them",
        "Haz clic en los bits para cambiarlos",
        "Cliquez les bits pour les basculer",
        "Bits anklicken zum Umschalten",
    ]),
    ("hint.graph", [
        "Graphing: 4 functions, radians, intersections marked",
        "Gráficos: 4 funciones, radianes, intersecciones marcadas",
        "Graphiques : 4 fonctions, radians, intersections marquées",
        "Grafik: 4 Funktionen, Radiant, Schnittpunkte markiert",
    ]),
    ("hint.dates", [
        "Gregorian calendar dates",
        "Fechas del calendario gregoriano",
        "Dates du calendrier grégorien",
        "Daten des gregorianischen Kalenders",
    ]),
    ("history.title", ["History", "Historial", "Historique", "Verlauf"]),
    ("history.empty", [
        "No calculations yet. Results appear here; click one to reuse it.",
        "Aún no hay cálculos. Los resultados aparecen aquí; haz clic para reutilizarlos.",
        "Aucun calcul pour l'instant. Les résultats apparaissent ici ; cliquez pour réutiliser.",
        "Noch keine Berechnungen. Ergebnisse erscheinen hier; anklicken zum Wiederverwenden.",
    ]),
    ("history.clear", ["Clear history", "Borrar historial", "Effacer l'historique", "Verlauf löschen"]),
    ("memory.title", ["Memory", "Memoria", "Mémoire", "Speicher"]),
    ("memory.empty", ["empty", "vacía", "vide", "leer"]),
    ("expression.label", ["Expression", "Expresión", "Expression", "Ausdruck"]),
    ("result.label", ["Result", "Resultado", "Résultat", "Ergebnis"]),
    ("error.label", ["Error", "Error", "Erreur", "Fehler"]),
    ("angle.degrees", ["degrees", "grados", "degrés", "Grad"]),
    ("angle.radians", ["radians", "radianes", "radians", "Radiant"]),
    ("key.equals", ["Equals", "Igual", "Égal", "Gleich"]),
    ("key.clear", ["Clear", "Borrar", "Effacer", "Löschen"]),
    ("key.clear_entry", ["Clear entry", "Borrar entrada", "Effacer la saisie", "Eingabe löschen"]),
    ("key.backspace", ["Delete last token", "Borrar último elemento", "Supprimer le dernier élément", "Letztes Element löschen"]),
    ("key.add", ["Add", "Sumar", "Additionner", "Addieren"]),
    ("key.subtract", ["Subtract", "Restar", "Soustraire", "Subtrahieren"]),
    ("key.multiply", ["Multiply", "Multiplicar", "Multiplier", "Multiplizieren"]),
    ("key.divide", ["Divide", "Dividir", "Diviser", "Dividieren"]),
    ("key.decimal", ["Decimal point", "Punto decimal", "Point décimal", "Dezimalpunkt"]),
    ("key.percent", ["Percent", "Porcentaje", "Pour cent", "Prozent"]),
    ("key.factorial", ["Factorial", "Factorial", "Factorielle", "Fakultät"]),
    ("key.negate", ["Negate", "Negar", "Négation", "Negieren"]),
    ("key.reciprocal", ["Reciprocal", "Recíproco", "Inverse", "Kehrwert"]),
    ("key.square", ["Square", "Cuadrado", "Carré", "Quadrat"]),
    ("key.open_paren", ["Open parenthesis", "Abrir paréntesis", "Parenthèse ouvrante", "Klammer öffnen"]),
    ("key.close_paren", ["Close parenthesis", "Cerrar paréntesis", "Parenthèse fermante", "Klammer schließen"]),
    ("key.memory_clear", ["Memory clear", "Borrar memoria", "Effacer la mémoire", "Speicher löschen"]),
    ("key.memory_recall", ["Memory recall", "Recuperar memoria", "Rappeler la mémoire", "Speicher abrufen"]),
    ("key.memory_add", ["Memory add", "Sumar a memoria", "Ajouter à la mémoire", "Zum Speicher addieren"]),
    ("key.memory_subtract", ["Memory subtract", "Restar de memoria", "Soustraire de la mémoire", "Vom Speicher subtrahieren"]),
    ("key.memory_store", ["Memory store", "Guardar en memoria", "Stocker en mémoire", "Im Speicher ablegen"]),
    ("units.from", ["From", "Desde", "De", "Von"]),
    ("units.to", ["To", "Hasta", "À", "Nach"]),
    ("units.value", ["Value", "Valor", "Valeur", "Wert"]),
    ("graph.add", ["+ Add function", "+ Añadir función", "+ Ajouter une fonction", "+ Funktion hinzufügen"]),
    ("graph.empty", ["(empty)", "(vacía)", "(vide)", "(leer)"]),
    ("stats.dataset", ["Dataset", "Datos", "Jeu de données", "Datensatz"]),
    ("stats.skew_kurtosis", ["Skewness / excess kurtosis", "Asimetría / curtosis en exceso", "Asymétrie / kurtosis en excès", "Schiefe / Exzess-Kurtosis"]),
    ("stats.harmonic_rms", ["Harmonic mean / RMS", "Media armónica / RMS", "Moyenne harmonique / RMS", "Harmonisches Mittel / RMS"]),
    ("stats.empty", [
        "Enter numbers separated by commas to see statistics.",
        "Introduce números separados por comas para ver estadísticas.",
        "Entrez des nombres séparés par des virgules pour voir les statistiques.",
        "Zahlen durch Kommas getrennt eingeben für Statistiken.",
    ]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_unique() {
        let mut keys: Vec<&str> = STRINGS.iter().map(|(k, _)| *k).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), STRINGS.len(), "duplicate catalog key");
        for (key, row) in STRINGS {
            for cell in row {
                assert!(!cell.trim().is_empty(), "empty cell for {key}");
            }
        }
    }

    #[test]
    fn tag_and_env_resolution() {
        assert_eq!(Lang::from_tag("es-MX"), Lang::Es);
        assert_eq!(Lang::from_tag("de_DE.UTF-8"), Lang::De);
        assert_eq!(Lang::from_tag("fr_FR@euro"), Lang::Fr);
        assert_eq!(Lang::from_tag("ja_JP"), Lang::En);
        assert_eq!(Lang::from_tag(""), Lang::En);
        let env = |v: &'static str| move |name: &str| (name == "LANG").then(|| v.to_string());
        assert_eq!(Lang::from_env(env("es_ES.UTF-8")), Lang::Es);
        assert_eq!(Lang::from_env(env("C")), Lang::En);
        assert_eq!(Lang::from_env(|_| None), Lang::En);
        // Calculator-specific var wins over the generic one.
        let both = |name: &str| match name {
            "CRABBY_CALCULATOR_LANG" => Some("fr".into()),
            "CRABBY_LANG" => Some("de".into()),
            _ => None,
        };
        assert_eq!(Lang::from_env(both), Lang::Fr);
        // Locale-named vars work too; app-specific beats generic.
        let loc = |name: &str| match name {
            "CRABBY_CALCULATOR_LOCALE" => Some("de_DE.UTF-8".into()),
            "CRABBY_LOCALE" => Some("fr".into()),
            _ => None,
        };
        assert_eq!(Lang::from_env(loc), Lang::De);
    }

    #[test]
    fn strict_tag_rejects_unsupported() {
        assert_eq!(Lang::try_from_tag("fr_FR.UTF-8"), Some(Lang::Fr));
        assert_eq!(Lang::try_from_tag("en-US"), Some(Lang::En));
        assert_eq!(Lang::try_from_tag("ja"), None);
        assert_eq!(Lang::try_from_tag(""), None);
        assert_eq!(Lang::try_from_tag("klingon"), None);
    }

    #[test]
    fn lookup_translates_and_falls_back() {
        assert_eq!(tr_key(Lang::Es, "tab.units"), "Unidades");
        assert_eq!(tr_key(Lang::De, "tab.graphing"), "Grafik");
        assert_eq!(tr_key(Lang::Fr, "no.such.key"), "no.such.key");
        assert_eq!(Lang::Es.tr("tab.units"), "Unidades");
    }
}
