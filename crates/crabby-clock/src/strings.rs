//! Clock UI strings for five locales (English, Spanish,
//! German, French, Portuguese). Self-contained in this
//! crate: the suite has no shared strings module yet, so
//! Clock carries its own table rather than editing another
//! lane's crate. If a shared i18n module lands, this table
//! is the shape to fold into it.
//!
//! Coverage is the app chrome: title subtitle, tabs,
//! headings, primary buttons, empty states, search
//! placeholder, toggles and accessible names, plus weekday
//! and month names for the long date. Status-line sentences
//! with embedded labels remain English for now and are
//! listed as an honest limit; city/country names stay in
//! their catalogue spelling.
//!
//! Locale choice (Leap-1, suite pattern): `--locale` flag
//! (strict: an unsupported or malformed tag exits 2; the
//! legacy `--lang` spelling is kept and equally strict),
//! then `CRABBY_CLOCK_LOCALE`, legacy `CRABBY_CLOCK_LANG`,
//! `CRABBY_LOCALE`, then the persisted preference, then
//! the system locale (`LC_ALL`, `LANGUAGE`, `LC_MESSAGES`,
//! `LANG`), then English. Environment values are
//! lenient: unknown values fall through instead of failing
//! startup. Regional tags (`fr_FR.UTF-8`, `pt-BR`) reduce
//! to the primary language.

use crate::time::{format_year, is_valid_date, weekday_of_civil, Civil};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Es,
    De,
    Fr,
    Pt,
}

/// Locale suffix grammar after the primary subtag:
/// region (`-FR`, `-419`), script (`-Hans`), variant
/// (`-valencia`, `-1901`), charset (`.UTF-8`) and
/// modifier (`@euro`) components with their real shapes,
/// not any alphanumeric run (`fr-12345678`, `en-XXXX-1`
/// are malformed, proof 19). Empty components and
/// trailing separators are malformed.
fn valid_locale_suffix(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let sep = bytes[i] as char;
        if !matches!(sep, '-' | '_' | '.' | '@') {
            return false;
        }
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let component = &rest[start..i];
        if component.is_empty() {
            return false;
        }
        let alpha = component.bytes().all(|b| b.is_ascii_alphabetic());
        let digit = component.bytes().all(|b| b.is_ascii_digit());
        let ok = match sep {
            // Charset: UTF-8 / UTF8 / ISO8859-1 style; a
            // trailing -<digits> belongs to the charset.
            '.' => {
                if i < bytes.len() && bytes[i] == b'-' {
                    let tail_start = i + 1;
                    let mut j = tail_start;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j == tail_start {
                        return false;
                    }
                    i = j;
                }
                component.len() >= 2 && component.as_bytes()[0].is_ascii_alphabetic()
            }
            // Modifier: @euro and friends.
            '@' => (2..=8).contains(&component.len()) && alpha,
            // Region/script/variant.
            _ => {
                (component.len() == 2 && alpha)
                    || (component.len() == 3 && digit)
                    || (component.len() == 4 && alpha)
                    || (component.len() == 4 && component.as_bytes()[0].is_ascii_digit())
                    || (5..=8).contains(&component.len())
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

impl Locale {
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Es => "es",
            Locale::De => "de",
            Locale::Fr => "fr",
            Locale::Pt => "pt",
        }
    }

    /// Parse a locale tag like `es`, `es_ES.UTF-8`,
    /// `pt-BR` or `de_DE@euro`. Returns None for languages
    /// Clock does not carry (caller falls back).
    pub fn parse(tag: &str) -> Option<Locale> {
        // Bounded and canonical: a glued tag (`en123`,
        // `fr!!!`) is not the language it starts with, and
        // a hostile megabyte tag is not copied first.
        let tag = tag.trim();
        if tag.len() > 64 {
            return None;
        }
        let primary = tag.split(['-', '_', '.', '@']).next().unwrap_or("");
        if primary.len() != 2 || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        // Suffix grammar, as in parse_strict.
        if !valid_locale_suffix(&tag[primary.len()..]) {
            return None;
        }
        let lang = primary.to_ascii_lowercase();
        match lang.as_str() {
            "en" => Some(Locale::En),
            "es" => Some(Locale::Es),
            "de" => Some(Locale::De),
            "fr" => Some(Locale::Fr),
            "pt" => Some(Locale::Pt),
            _ => None,
        }
    }

    /// Strict flag parse for `--locale`/`--lang`: the primary
    /// subtag must be exactly a carried two-letter code,
    /// optionally followed by a region/script/variant suffix
    /// (`fr`, `fr-FR`, `fr_FR.UTF-8`, `de@euro`). A bare
    /// language name (`french`), a glued tag (`fr123`) or an
    /// unsupported language is refused so the caller can exit
    /// 2 instead of silently starting in English.
    pub fn parse_strict(tag: &str) -> Option<Locale> {
        // Strict means strict: surrounding whitespace is a
        // malformed flag value, not decoration (proof 16).
        if tag.len() > 64 || tag.trim() != tag {
            return None;
        }
        let (primary, rest) = match tag.find(['-', '_', '.', '@']) {
            Some(i) => (&tag[..i], &tag[i..]),
            None => (tag, ""),
        };
        if primary.len() != 2 || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        // Suffix grammar: no empty/trailing components
        // (`fr-`, `fr--FR`, `fr-FR-` are malformed, not
        // French with decoration).
        if !valid_locale_suffix(rest) {
            return None;
        }
        Locale::parse(primary)
    }

    pub fn all() -> [Locale; 5] {
        [Locale::En, Locale::Es, Locale::De, Locale::Fr, Locale::Pt]
    }

    /// One environment value as a locale choice: `C`/`POSIX`
    /// mean English explicitly; empty/unknown mean no choice.
    fn env_locale(value: &str) -> Option<Locale> {
        let v = value.trim();
        if v.is_empty() {
            return None;
        }
        // C/POSIX with any suffix (C.UTF-8 is the common
        // modern spelling) still mean English explicitly;
        // a longer primary (cs_CZ) is a different language.
        let primary = v.split(['-', '_', '.', '@']).next().unwrap_or("");
        if primary.eq_ignore_ascii_case("c") || primary.eq_ignore_ascii_case("posix") {
            // The suffix must still be well-formed:
            // `C-!!!` is not explicit English.
            if v.len() > 64 || !valid_locale_suffix(&v[primary.len()..]) {
                return None;
            }
            return Some(Locale::En);
        }
        Locale::parse(v)
    }

    /// Detect from environment values in priority order
    /// (`CRABBY_CLOCK_LANG`, `LC_ALL`, `LANG`); `C`/`POSIX`
    /// mean English.
    pub fn from_env_values(values: &[Option<String>]) -> Locale {
        for value in values.iter().flatten() {
            if let Some(locale) = Locale::env_locale(value) {
                return locale;
            }
        }
        Locale::En
    }

    /// Full locale priority: `--locale` flag, then app env
    /// (`CRABBY_CLOCK_LOCALE`, legacy `CRABBY_CLOCK_LANG`,
    /// `CRABBY_LOCALE`), then the persisted preference, then
    /// `LC_ALL`/`LANG`, then English. Explicit environment
    /// beats the persisted preference; the persisted
    /// preference beats the system environment. (Previously
    /// the environment was only consulted when the in-memory
    /// locale happened to be English, so a persisted Spanish
    /// silently beat `CRABBY_CLOCK_LANG=fr` while a persisted
    /// English silently lost to `LANG=de`.)
    pub fn resolve(
        flag: Option<Locale>,
        app_env: &[Option<String>],
        persisted: Option<Locale>,
        system_env: &[Option<String>],
    ) -> Locale {
        if let Some(locale) = flag {
            return locale;
        }
        for value in app_env.iter().flatten() {
            if let Some(locale) = Locale::env_locale(value) {
                return locale;
            }
        }
        if let Some(locale) = persisted {
            return locale;
        }
        Locale::from_env_values(system_env)
    }

    /// System locale from the POSIX/gettext variables:
    /// `LC_ALL` wins outright; otherwise `LANGUAGE` (a
    /// colon list, first supported entry) beats
    /// `LC_MESSAGES`, which beats `LANG`. `LANGUAGE` is
    /// ignored when the effective category is `C`/`POSIX`
    /// (gettext rule), so `LANG=C LANGUAGE=fr` is English.
    /// Ignoring `LC_MESSAGES`/`LANGUAGE` silently chose
    /// `LANG` over the user's message locale (proof 17).
    pub fn from_system_env(
        lc_all: Option<&str>,
        lc_messages: Option<&str>,
        language: Option<&str>,
        lang: Option<&str>,
    ) -> Locale {
        // A non-empty LC_ALL decides alone: an unsupported
        // value is English, not a fall-through to
        // LANGUAGE/LANG (proof 18).
        if let Some(value) = lc_all.filter(|v| !v.trim().is_empty()) {
            return Locale::env_locale(value).unwrap_or(Locale::En);
        }
        // The effective category is LC_MESSAGES if set,
        // else LANG; LANGUAGE is ignored only when that
        // category is C/POSIX (an LC_MESSAGES=it_IT with
        // LANG=C still honours LANGUAGE).
        // A malformed category value (e.g. LC_MESSAGES=C-)
        // is no choice, not a shield that lets LANGUAGE
        // win over LANG=C (proof 19). A well-formed but
        // unsupported value (it_IT) still counts as the
        // category, so LANGUAGE is honoured over LANG=C.
        let well_formed = |v: &str| {
            let v = v.trim();
            let primary = v.split(['-', '_', '.', '@']).next().unwrap_or("");
            (primary.eq_ignore_ascii_case("c") || primary.eq_ignore_ascii_case("posix"))
                && valid_locale_suffix(&v[primary.len()..])
                || (primary.len() == 2
                    && primary.bytes().all(|b| b.is_ascii_alphabetic())
                    && valid_locale_suffix(&v[primary.len()..]))
        };
        let category = [lc_messages, lang]
            .into_iter()
            .flatten()
            .find(|v| !v.trim().is_empty() && well_formed(v));
        let category_c = category.is_some_and(|v| {
            let primary = v.trim().split(['-', '_', '.', '@']).next().unwrap_or("");
            (primary.eq_ignore_ascii_case("c") || primary.eq_ignore_ascii_case("posix"))
                && Locale::env_locale(v) == Some(Locale::En)
        });
        if !category_c {
            if let Some(list) = language {
                // Bounded: a hostile megabyte list is not
                // walked entry by entry (proof 19).
                for entry in list.split(':').take(64) {
                    // English is a supported entry and wins
                    // in order (en_US:fr_FR is English).
                    if let Some(locale) = Locale::env_locale(entry) {
                        return locale;
                    }
                }
            }
        }
        Locale::from_env_values(&[lc_messages.map(str::to_string), lang.map(str::to_string)])
    }

    /// [`Self::resolve`] with the system locale already
    /// resolved by [`Self::from_system_env`].
    pub fn resolve_with_system(
        flag: Option<Locale>,
        app_env: &[Option<String>],
        persisted: Option<Locale>,
        system: Locale,
    ) -> Locale {
        if let Some(locale) = flag {
            return locale;
        }
        for value in app_env.iter().flatten() {
            if let Some(locale) = Locale::env_locale(value) {
                return locale;
            }
        }
        persisted.unwrap_or(system)
    }

    pub fn detect() -> Locale {
        let app = Locale::from_env_values(&[
            std::env::var("CRABBY_CLOCK_LOCALE").ok(),
            std::env::var("CRABBY_CLOCK_LANG").ok(),
            std::env::var("CRABBY_LOCALE").ok(),
        ]);
        // from_env_values defaults to English when nothing
        // is set; only an explicit app value beats system.
        let app_set = ["CRABBY_CLOCK_LOCALE", "CRABBY_CLOCK_LANG", "CRABBY_LOCALE"]
            .iter()
            .any(|name| {
                std::env::var(name)
                    .ok()
                    .and_then(|v| Locale::env_locale(&v))
                    .is_some()
            });
        if app_set {
            return app;
        }
        Locale::from_system_env(
            std::env::var("LC_ALL").ok().as_deref(),
            std::env::var("LC_MESSAGES").ok().as_deref(),
            std::env::var("LANGUAGE").ok().as_deref(),
            std::env::var("LANG").ok().as_deref(),
        )
    }

    /// Default 12/24-hour choice for a fresh profile: only
    /// English defaults to 12-hour among the carried locales.
    pub fn default_hour12(self) -> bool {
        matches!(self, Locale::En)
    }

    pub fn strings(self) -> &'static Strings {
        match self {
            Locale::En => &EN,
            Locale::Es => &ES,
            Locale::De => &DE,
            Locale::Fr => &FR,
            Locale::Pt => &PT,
        }
    }

    pub fn weekday_name(self, weekday: u32) -> &'static str {
        // Out-of-range does not wrap/clamp into a real name.
        self.strings()
            .weekdays
            .get(weekday as usize)
            .copied()
            .unwrap_or("")
    }

    pub fn month_name(self, month: u32) -> &'static str {
        month
            .checked_sub(1)
            .and_then(|m| self.strings().months.get(m as usize).copied())
            .unwrap_or("")
    }

    /// Long date in locale order, e.g. EN "Tuesday,
    /// December 15, 2026", ES "martes, 15 de diciembre de
    /// 2026", DE "Dienstag, 15. Dezember 2026".
    pub fn format_date_long(self, civil: &Civil) -> String {
        // Refuse a hand-built civil whose date is invalid or
        // whose weekday disagrees with the date, instead of
        // clamping the month/weekday into a plausible-looking
        // wrong date (matching `time::format_date_long`).
        if !is_valid_date(civil.year, civil.month, civil.day)
            || civil.weekday != weekday_of_civil(civil.year, civil.month, civil.day)
        {
            return "Invalid date".to_string();
        }
        let weekday = self.weekday_name(civil.weekday);
        let month = self.month_name(civil.month);
        match self {
            Locale::En => format!(
                "{weekday}, {month} {}, {}",
                civil.day,
                format_year(civil.year)
            ),
            Locale::Es | Locale::Pt => {
                format!(
                    "{weekday}, {} de {month} de {}",
                    civil.day,
                    format_year(civil.year)
                )
            }
            Locale::De => format!(
                "{weekday}, {}. {month} {}",
                civil.day,
                format_year(civil.year)
            ),
            Locale::Fr => format!(
                "{weekday} {} {month} {}",
                civil.day,
                format_year(civil.year)
            ),
        }
    }
}

/// One locale's chrome strings. Field order is fixed so a
/// missing translation is a compile error, not a blank UI.
pub struct Strings {
    pub subtitle: &'static str,
    pub tabs: [&'static str; 5],
    pub world_clock: &'static str,
    pub dst_note: &'static str,
    pub search_placeholder: &'static str,
    pub clear: &'static str,
    pub prev: &'static str,
    pub next: &'static str,
    pub sort_w_e: &'static str,
    pub curated: &'static str,
    pub hour12: &'static str,
    pub hour24: &'static str,
    pub laps: &'static str,
    pub quick_timers: &'static str,
    pub alarms: &'static str,
    pub focus_cycle: &'static str,
    pub totals: &'static str,
    pub next_up: &'static str,
    pub dawn: &'static str,
    pub dusk: &'static str,
    pub solar_noon: &'static str,
    pub finishes: &'static str,
    pub plan: &'static str,
    pub start: &'static str,
    pub pause: &'static str,
    pub resume: &'static str,
    pub reset: &'static str,
    pub lap: &'static str,
    pub dismiss: &'static str,
    pub snooze: &'static str,
    pub restart: &'static str,
    pub skip_phase: &'static str,
    pub reset_set: &'static str,
    pub start_next: &'static str,
    pub no_laps: &'static str,
    pub no_timers: &'static str,
    pub no_alarms: &'static str,
    pub no_enabled_alarms: &'static str,
    pub demo_data: &'static str,
    pub weekdays: [&'static str; 7],
    pub months: [&'static str; 12],
}

static EN: Strings = Strings {
    subtitle: "World clock, stopwatch, timers, alarms and focus",
    tabs: ["Clock", "Stopwatch", "Timer", "Alarms", "Focus"],
    world_clock: "World clock",
    dst_note: "DST rules applied; not a full tz database",
    search_placeholder: "Search cities or countries…",
    clear: "Clear",
    prev: "Prev",
    next: "Next",
    sort_w_e: "Sort W-E",
    curated: "Curated",
    hour12: "12-hour",
    hour24: "24-hour",
    laps: "Laps",
    quick_timers: "Quick timers",
    alarms: "Alarms",
    focus_cycle: "Focus cycle",
    totals: "Totals",
    next_up: "Next up",
    dawn: "Dawn",
    dusk: "Dusk",
    solar_noon: "Solar noon",
    finishes: "Finishes",
    plan: "Plan",
    start: "Start",
    pause: "Pause",
    resume: "Resume",
    reset: "Reset",
    lap: "Lap",
    dismiss: "Dismiss",
    snooze: "Snooze",
    restart: "Restart",
    skip_phase: "Skip phase",
    reset_set: "Reset set",
    start_next: "Start next",
    no_laps: "No laps yet. Start the stopwatch and press Lap.",
    no_timers: "No timers yet. Add a quick timer or a custom one.",
    no_alarms: "No alarms yet. Set a time and press Add alarm.",
    no_enabled_alarms: "No enabled alarms.",
    demo_data: "DEMO DATA",
    weekdays: [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ],
    months: [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ],
};

static ES: Strings = Strings {
    subtitle: "Reloj mundial, cronómetro, temporizadores, alarmas y concentración",
    tabs: [
        "Reloj",
        "Cronómetro",
        "Temporizador",
        "Alarmas",
        "Concentración",
    ],
    world_clock: "Reloj mundial",
    dst_note: "Horario de verano aplicado; no es una base tz completa",
    search_placeholder: "Buscar ciudades o países…",
    clear: "Borrar",
    prev: "Anterior",
    next: "Siguiente",
    sort_w_e: "Ordenar O-E",
    curated: "Seleccionado",
    hour12: "12 horas",
    hour24: "24 horas",
    laps: "Vueltas",
    quick_timers: "Temporizadores rápidos",
    alarms: "Alarmas",
    focus_cycle: "Ciclo de concentración",
    totals: "Totales",
    next_up: "Siguientes",
    dawn: "Amanecer",
    dusk: "Anochecer",
    solar_noon: "Mediodía solar",
    finishes: "Termina",
    plan: "Plan",
    start: "Iniciar",
    pause: "Pausar",
    resume: "Continuar",
    reset: "Reiniciar",
    lap: "Vuelta",
    dismiss: "Descartar",
    snooze: "Posponer",
    restart: "Reiniciar",
    skip_phase: "Saltar fase",
    reset_set: "Reiniciar ciclo",
    start_next: "Iniciar siguiente",
    no_laps: "Sin vueltas todavía. Inicia el cronómetro y pulsa Vuelta.",
    no_timers: "Sin temporizadores. Añade uno rápido o personalizado.",
    no_alarms: "Sin alarmas todavía. Ajusta la hora y pulsa Añadir alarma.",
    no_enabled_alarms: "Sin alarmas activadas.",
    demo_data: "DATOS DEMO",
    weekdays: [
        "domingo",
        "lunes",
        "martes",
        "miércoles",
        "jueves",
        "viernes",
        "sábado",
    ],
    months: [
        "enero",
        "febrero",
        "marzo",
        "abril",
        "mayo",
        "junio",
        "julio",
        "agosto",
        "septiembre",
        "octubre",
        "noviembre",
        "diciembre",
    ],
};

static DE: Strings = Strings {
    subtitle: "Weltuhr, Stoppuhr, Timer, Wecker und Fokus",
    tabs: ["Uhr", "Stoppuhr", "Timer", "Wecker", "Fokus"],
    world_clock: "Weltuhr",
    dst_note: "Sommerzeitregeln angewendet; keine vollständige tz-Datenbank",
    search_placeholder: "Städte oder Länder suchen…",
    clear: "Leeren",
    prev: "Zurück",
    next: "Weiter",
    sort_w_e: "W-O sortieren",
    curated: "Auswahl",
    hour12: "12 Stunden",
    hour24: "24 Stunden",
    laps: "Runden",
    quick_timers: "Schnell-Timer",
    alarms: "Wecker",
    focus_cycle: "Fokuszyklus",
    totals: "Summen",
    next_up: "Als Nächstes",
    dawn: "Morgendämmerung",
    dusk: "Abenddämmerung",
    solar_noon: "Sonnenmittag",
    finishes: "Endet",
    plan: "Plan",
    start: "Start",
    pause: "Pause",
    resume: "Weiter",
    reset: "Zurücksetzen",
    lap: "Runde",
    dismiss: "Schließen",
    snooze: "Schlummern",
    restart: "Neustart",
    skip_phase: "Phase überspringen",
    reset_set: "Satz zurücksetzen",
    start_next: "Nächste starten",
    no_laps: "Noch keine Runden. Stoppuhr starten und Runde drücken.",
    no_timers: "Noch keine Timer. Schnell- oder eigenen Timer hinzufügen.",
    no_alarms: "Noch keine Wecker. Zeit einstellen und Wecker hinzufügen.",
    no_enabled_alarms: "Keine aktiven Wecker.",
    demo_data: "DEMODATEN",
    weekdays: [
        "Sonntag",
        "Montag",
        "Dienstag",
        "Mittwoch",
        "Donnerstag",
        "Freitag",
        "Samstag",
    ],
    months: [
        "Januar",
        "Februar",
        "März",
        "April",
        "Mai",
        "Juni",
        "Juli",
        "August",
        "September",
        "Oktober",
        "November",
        "Dezember",
    ],
};

static FR: Strings = Strings {
    subtitle: "Horloge mondiale, chronomètre, minuteurs, alarmes et concentration",
    tabs: [
        "Horloge",
        "Chronomètre",
        "Minuteur",
        "Alarmes",
        "Concentration",
    ],
    world_clock: "Horloge mondiale",
    dst_note: "Heure d'été appliquée ; pas une base tz complète",
    search_placeholder: "Rechercher villes ou pays…",
    clear: "Effacer",
    prev: "Précédent",
    next: "Suivant",
    sort_w_e: "Trier O-E",
    curated: "Sélection",
    hour12: "12 heures",
    hour24: "24 heures",
    laps: "Tours",
    quick_timers: "Minuteurs rapides",
    alarms: "Alarmes",
    focus_cycle: "Cycle de concentration",
    totals: "Totaux",
    next_up: "À venir",
    dawn: "Aube",
    dusk: "Crépuscule",
    solar_noon: "Midi solaire",
    finishes: "Se termine",
    plan: "Plan",
    start: "Démarrer",
    pause: "Pause",
    resume: "Reprendre",
    reset: "Réinitialiser",
    lap: "Tour",
    dismiss: "Ignorer",
    snooze: "Répéter",
    restart: "Redémarrer",
    skip_phase: "Passer la phase",
    reset_set: "Réinitialiser le cycle",
    start_next: "Démarrer la suivante",
    no_laps: "Aucun tour. Démarrez le chronomètre et appuyez sur Tour.",
    no_timers: "Aucun minuteur. Ajoutez un minuteur rapide ou personnalisé.",
    no_alarms: "Aucune alarme. Réglez l'heure et ajoutez une alarme.",
    no_enabled_alarms: "Aucune alarme activée.",
    demo_data: "DONNÉES DÉMO",
    weekdays: [
        "dimanche", "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi",
    ],
    months: [
        "janvier",
        "février",
        "mars",
        "avril",
        "mai",
        "juin",
        "juillet",
        "août",
        "septembre",
        "octobre",
        "novembre",
        "décembre",
    ],
};

static PT: Strings = Strings {
    subtitle: "Relógio mundial, cronómetro, temporizadores, alarmes e foco",
    tabs: ["Relógio", "Cronómetro", "Temporizador", "Alarmes", "Foco"],
    world_clock: "Relógio mundial",
    dst_note: "Horário de verão aplicado; não é uma base tz completa",
    search_placeholder: "Pesquisar cidades ou países…",
    clear: "Limpar",
    prev: "Anterior",
    next: "Seguinte",
    sort_w_e: "Ordenar O-E",
    curated: "Seleção",
    hour12: "12 horas",
    hour24: "24 horas",
    laps: "Voltas",
    quick_timers: "Temporizadores rápidos",
    alarms: "Alarmes",
    focus_cycle: "Ciclo de foco",
    totals: "Totais",
    next_up: "Seguintes",
    dawn: "Amanhecer",
    dusk: "Entardecer",
    solar_noon: "Meio-dia solar",
    finishes: "Termina",
    plan: "Plano",
    start: "Iniciar",
    pause: "Pausar",
    resume: "Continuar",
    reset: "Repor",
    lap: "Volta",
    dismiss: "Dispensar",
    snooze: "Adiar",
    restart: "Reiniciar",
    skip_phase: "Saltar fase",
    reset_set: "Repor ciclo",
    start_next: "Iniciar seguinte",
    no_laps: "Sem voltas ainda. Inicie o cronómetro e prima Volta.",
    no_timers: "Sem temporizadores. Adicione um rápido ou personalizado.",
    no_alarms: "Sem alarmes ainda. Defina a hora e adicione um alarme.",
    no_enabled_alarms: "Sem alarmes ativados.",
    demo_data: "DADOS DEMO",
    weekdays: [
        "domingo",
        "segunda-feira",
        "terça-feira",
        "quarta-feira",
        "quinta-feira",
        "sexta-feira",
        "sábado",
    ],
    months: [
        "janeiro",
        "fevereiro",
        "março",
        "abril",
        "maio",
        "junho",
        "julho",
        "agosto",
        "setembro",
        "outubro",
        "novembro",
        "dezembro",
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planning_strings_present_in_every_locale() {
        for locale in Locale::all() {
            let s = locale.strings();
            for value in [s.dawn, s.dusk, s.solar_noon, s.finishes, s.plan] {
                assert!(!value.trim().is_empty(), "{locale:?} has a blank string");
            }
        }
        // Actually localised, not English copies everywhere.
        assert_ne!(Locale::Fr.strings().dawn, Locale::En.strings().dawn);
        assert_ne!(
            Locale::De.strings().solar_noon,
            Locale::En.strings().solar_noon
        );
        assert_ne!(Locale::Pt.strings().plan, Locale::En.strings().plan);
    }

    #[test]
    fn parse_and_detect() {
        assert_eq!(Locale::parse("es"), Some(Locale::Es));
        assert_eq!(Locale::parse("es_ES.UTF-8"), Some(Locale::Es));
        assert_eq!(Locale::parse("pt-BR"), Some(Locale::Pt));
        assert_eq!(Locale::parse("de_DE@euro"), Some(Locale::De));
        assert_eq!(Locale::parse("ja_JP"), None);
        assert_eq!(Locale::parse(""), None);
        assert_eq!(
            Locale::from_env_values(&[None, Some("fr_FR.UTF-8".into()), Some("es".into())]),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_env_values(&[Some("C".into()), Some("es".into())]),
            Locale::En
        );
        assert_eq!(Locale::from_env_values(&[]), Locale::En);
        assert!(Locale::En.default_hour12());
        assert!(!Locale::De.default_hour12());
        // Priority: flag > CRABBY_CLOCK_LANG > persisted >
        // LC_ALL/LANG > English, including persisted English
        // beating the system environment.
        assert_eq!(
            Locale::resolve(
                Some(Locale::Pt),
                &[Some("fr".into())],
                Some(Locale::Es),
                &[Some("de".into())]
            ),
            Locale::Pt
        );
        assert_eq!(
            Locale::resolve(
                None,
                &[Some("fr_FR.UTF-8".into())],
                Some(Locale::Es),
                &[Some("de".into())]
            ),
            Locale::Fr
        );
        assert_eq!(
            Locale::resolve(None, &[], Some(Locale::En), &[Some("de_DE.UTF-8".into())]),
            Locale::En
        );
        assert_eq!(
            Locale::resolve(
                None,
                &[Some("ja".into())],
                None,
                &[Some("de_DE.UTF-8".into())]
            ),
            Locale::De
        );
        assert_eq!(Locale::resolve(None, &[], None, &[]), Locale::En);
    }

    #[test]
    fn tables_complete_and_dates_localised() {
        for locale in [Locale::En, Locale::Es, Locale::De, Locale::Fr, Locale::Pt] {
            let s = locale.strings();
            assert!(!s.subtitle.is_empty());
            assert!(s.tabs.iter().all(|t| !t.is_empty()));
            assert!(s.weekdays.iter().all(|d| !d.is_empty()));
            assert!(s.months.iter().all(|m| !m.is_empty()));
            assert_eq!(Locale::parse(locale.code()), Some(locale));
        }
        // Tuesday 15 December 2026 (weekday 2).
        let civil = Civil {
            year: 2026,
            month: 12,
            day: 15,
            hour: 17,
            minute: 5,
            second: 30,
            weekday: 2,
        };
        assert_eq!(
            Locale::En.format_date_long(&civil),
            "Tuesday, December 15, 2026"
        );
        assert_eq!(
            Locale::Es.format_date_long(&civil),
            "martes, 15 de diciembre de 2026"
        );
        assert_eq!(
            Locale::De.format_date_long(&civil),
            "Dienstag, 15. Dezember 2026"
        );
        assert_eq!(
            Locale::Fr.format_date_long(&civil),
            "mardi 15 décembre 2026"
        );
    }
    #[test]
    fn parse_strict_flag_tags() {
        for (tag, want) in [
            ("fr", Some(Locale::Fr)),
            ("fr-FR", Some(Locale::Fr)),
            ("fr_FR.UTF-8", Some(Locale::Fr)),
            ("pt-BR", Some(Locale::Pt)),
            ("de@euro", Some(Locale::De)),
            ("ES", Some(Locale::Es)),
            ("french", None),
            ("fr123", None),
            ("fr-", None),
            ("ja", None),
            ("ja_JP.UTF-8", None),
            ("", None),
            ("f", None),
        ] {
            assert_eq!(Locale::parse_strict(tag), want, "{tag}");
        }
        // App-env chain: first usable value wins, unknown
        // values fall through, C means English explicitly.
        assert_eq!(
            Locale::resolve(
                None,
                &[None, Some("ja".into()), Some("de".into())],
                Some(Locale::Es),
                &[Some("fr".into())]
            ),
            Locale::De
        );
        assert_eq!(
            Locale::resolve(
                None,
                &[Some("C".into())],
                Some(Locale::Es),
                &[Some("fr".into())]
            ),
            Locale::En
        );
    }

    #[test]
    fn every_chrome_string_present_in_every_locale() {
        // Completeness: struct fields make a missing
        // translation a compile error; this catches an empty
        // or placeholder-bearing one. Chrome strings carry no
        // format placeholders, so parity is "none anywhere".
        for locale in Locale::all() {
            let s = locale.strings();
            let fields = [
                s.subtitle,
                s.world_clock,
                s.dst_note,
                s.search_placeholder,
                s.clear,
                s.prev,
                s.next,
                s.sort_w_e,
                s.curated,
                s.hour12,
                s.hour24,
                s.laps,
                s.quick_timers,
                s.alarms,
                s.focus_cycle,
                s.totals,
                s.next_up,
                s.start,
                s.pause,
                s.resume,
                s.reset,
                s.lap,
                s.dismiss,
                s.snooze,
                s.restart,
                s.skip_phase,
                s.reset_set,
                s.start_next,
                s.no_laps,
                s.no_timers,
                s.no_alarms,
                s.no_enabled_alarms,
                s.demo_data,
            ];
            for f in fields.iter().chain(s.tabs.iter()) {
                assert!(!f.trim().is_empty(), "{} empty string", locale.code());
                assert!(!f.contains('{'), "{} placeholder in {f:?}", locale.code());
            }
        }
    }
}
