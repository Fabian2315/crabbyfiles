//! Settings / Control Panel completion bundle (chief next-phase,
//! 2026-12-17): the cross-cutting layer the 16 core categories and
//! 19 extension pages were missing.
//!
//! - **i18n**: category + chrome labels in en/es/fr/de/pt, selected
//!   from the stored `time.language` value; unknown languages fall
//!   back to English honestly (row bodies remain English until the
//!   per-module catalogues land — see docs/TESTING_BACKLOG.md).
//! - **Export / import / reset-all**: bounded, validated, sensitive
//!   keys redacted on export and refused on import, preview diff
//!   before any import write, ext overrides included in reset-all.
//! - **Change history**: bounded local append log beside the
//!   settings file (0600 on unix), values redacted for sensitive
//!   ids, corrupt lines skipped on read.
//! - **Control Panel activation**: maps applet launch plans to a
//!   Settings category / sibling program / honest refusal, and
//!   persists favourites+recent via the applet `UserState` format.
//!
//! Pure Rust, no new dependencies, no telemetry. The
//! effectful corner is import-apply follow-through:
//! `resync_imported_applets` drives the existing applet
//! backend sync (and its allowlisted host executors, through a
//! caller-supplied runner) so imported `ext.*` values reach
//! backend/consumer state exactly like a confirmed row write
//! or a reset/clear resync does, and `run_import_system_batch`
//! runs the batch engine over the core/host surfaces an
//! import touched, so core values reach the system instead
//! of only the document.

use std::path::PathBuf;

use foundation::{Config, ConfigValue};

use crate::settings::{self, Category};
use crate::settings_applet_backends::{self, BackendRoots};
use crate::settings_backends::CommandRunner;
use crate::settings_control_applets::{self as applets, LaunchKind};
use crate::settings_personalization::OsKind;

// ------------------------------------------------------------------ i18n

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
    Fr,
    De,
    Pt,
}

impl Lang {
    pub const ALL: [Lang; 5] = [Lang::En, Lang::Es, Lang::Fr, Lang::De, Lang::Pt];

    /// From a stored language id (`en-us`, `es`, `pt-br`, ...).
    /// Languages without a Settings catalogue yet map to English;
    /// `has_catalogue` says so honestly to callers that surface it.
    pub fn from_id(id: &str) -> Lang {
        let head = id
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match head.as_str() {
            "es" => Lang::Es,
            "fr" => Lang::Fr,
            "de" => Lang::De,
            "pt" => Lang::Pt,
            _ => Lang::En,
        }
    }

    pub fn has_catalogue(id: &str) -> bool {
        let head = id
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(head.as_str(), "en" | "es" | "fr" | "de" | "pt")
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Es => "es",
            Lang::Fr => "fr",
            Lang::De => "de",
            Lang::Pt => "pt",
        }
    }
}

/// Sidebar category label. Index order matches `Category::ALL`.
pub fn category_label(cat: Category, lang: Lang) -> &'static str {
    const ES: [&str; 16] = [
        "Pantalla",
        "Sonido",
        "Red",
        "Energía",
        "Almacenamiento",
        "Bluetooth",
        "Impresoras",
        "Aplicaciones predeterminadas",
        "Inicio",
        "Personalización",
        "Juegos",
        "Usuarios",
        "Hora e idioma",
        "Actualización",
        "Privacidad",
        "Accesibilidad",
    ];
    const FR: [&str; 16] = [
        "Affichage",
        "Son",
        "Réseau",
        "Alimentation",
        "Stockage",
        "Bluetooth",
        "Imprimantes",
        "Applications par défaut",
        "Démarrage",
        "Personnalisation",
        "Jeux",
        "Utilisateurs",
        "Heure et langue",
        "Mise à jour",
        "Confidentialité",
        "Accessibilité",
    ];
    const DE: [&str; 16] = [
        "Anzeige",
        "Sound",
        "Netzwerk",
        "Energie",
        "Speicher",
        "Bluetooth",
        "Drucker",
        "Standard-Apps",
        "Autostart",
        "Personalisierung",
        "Gaming",
        "Benutzer",
        "Zeit und Sprache",
        "Update",
        "Datenschutz",
        "Barrierefreiheit",
    ];
    const PT: [&str; 16] = [
        "Tela",
        "Som",
        "Rede",
        "Energia",
        "Armazenamento",
        "Bluetooth",
        "Impressoras",
        "Aplicativos padrão",
        "Inicialização",
        "Personalização",
        "Jogos",
        "Usuários",
        "Hora e idioma",
        "Atualização",
        "Privacidade",
        "Acessibilidade",
    ];
    let i = Category::ALL.iter().position(|c| *c == cat).unwrap_or(0);
    match lang {
        Lang::En => cat.label(),
        Lang::Es => ES[i],
        Lang::Fr => FR[i],
        Lang::De => DE[i],
        Lang::Pt => PT[i],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chrome {
    SearchPlaceholder,
    NoResults,
    Results,
    SettingsCount,
    StoredOverride,
    ControlPanel,
    ExportDone,
    HistoryTitle,
    ApplyToHost,
    ApplyDefaultsToHost,
    ApplyStartupToHost,
    UninstallSelectedApp,
    CleanupNow,
    // Shell surfaces (shell-next10): Start / tray / notifications.
    Pinned,
    Recommended,
    AllApps,
    Folder,
    PinToStart,
    UnpinFromStart,
    Dismiss,
    NeverRecommend,
    SnoozeOneHour,
    TrayOverflow,
    ShowOnTaskbar,
    MoveToOverflow,
    DoNotDisturb,
    // Shell-next11: folder rename, letter jump, notification
    // search, desktop icons, lock policy, agenda.
    RenameFolder,
    Ungroup,
    Close,
    JumpToLetter,
    SearchNotifications,
    NoNotificationsMatch,
    ClearAll,
    DesktopIcons,
    AutoArrange,
    SnapToGrid,
    SortByName,
    LockPolicy,
    Agenda,
    NextEvent,
    NoEventsToday,
}

pub fn chrome(key: Chrome, lang: Lang) -> &'static str {
    use Chrome::*;
    let row: [&str; 5] = match key {
        SearchPlaceholder => [
            "Search settings...",
            "Buscar configuración...",
            "Rechercher des paramètres...",
            "Einstellungen suchen...",
            "Pesquisar configurações...",
        ],
        NoResults => [
            "No settings match your search.",
            "Ningún ajuste coincide con tu búsqueda.",
            "Aucun paramètre ne correspond à votre recherche.",
            "Keine Einstellungen entsprechen der Suche.",
            "Nenhuma configuração corresponde à pesquisa.",
        ],
        Results => [
            "results",
            "resultados",
            "résultats",
            "Ergebnisse",
            "resultados",
        ],
        SettingsCount => [
            "settings",
            "ajustes",
            "paramètres",
            "Einstellungen",
            "configurações",
        ],
        StoredOverride => [
            "stored override",
            "valor guardado",
            "valeur enregistrée",
            "gespeicherter Wert",
            "valor armazenado",
        ],
        ControlPanel => [
            "Control Panel",
            "Panel de control",
            "Panneau de configuration",
            "Systemsteuerung",
            "Painel de Controle",
        ],
        ExportDone => [
            "Settings exported (sensitive values redacted)",
            "Configuración exportada (valores sensibles ocultos)",
            "Paramètres exportés (valeurs sensibles masquées)",
            "Einstellungen exportiert (sensible Werte ausgeblendet)",
            "Configurações exportadas (valores sensíveis ocultos)",
        ],
        HistoryTitle => [
            "Recent changes",
            "Cambios recientes",
            "Modifications récentes",
            "Letzte Änderungen",
            "Alterações recentes",
        ],
        ApplyToHost => [
            "Apply to host now",
            "Aplicar al sistema ahora",
            "Appliquer au système maintenant",
            "Jetzt auf dem System anwenden",
            "Aplicar ao sistema agora",
        ],
        ApplyDefaultsToHost => [
            "Apply default apps to host",
            "Aplicar aplicaciones predeterminadas al sistema",
            "Appliquer les applications par défaut au système",
            "Standard-Apps auf dem System anwenden",
            "Aplicar aplicativos padrão ao sistema",
        ],
        ApplyStartupToHost => [
            "Apply startup apps to host",
            "Aplicar aplicaciones de inicio al sistema",
            "Appliquer les applications de démarrage au système",
            "Autostart-Apps auf dem System anwenden",
            "Aplicar aplicativos de inicialização ao sistema",
        ],
        UninstallSelectedApp => [
            "Uninstall selected app",
            "Desinstalar la aplicación seleccionada",
            "Désinstaller l'application sélectionnée",
            "Ausgewählte App deinstallieren",
            "Desinstalar o aplicativo selecionado",
        ],
        CleanupNow => [
            "Clean up now",
            "Limpiar ahora",
            "Nettoyer maintenant",
            "Jetzt bereinigen",
            "Limpar agora",
        ],

        Pinned => ["Pinned", "Ancladas", "Épinglées", "Angeheftet", "Fixados"],
        Recommended => [
            "Recommended",
            "Recomendadas",
            "Recommandées",
            "Empfohlen",
            "Recomendados",
        ],
        AllApps => [
            "All apps",
            "Todas las aplicaciones",
            "Toutes les applications",
            "Alle Apps",
            "Todos os aplicativos",
        ],
        Folder => ["Folder", "Carpeta", "Dossier", "Ordner", "Pasta"],
        PinToStart => [
            "Pin to Start",
            "Anclar a Inicio",
            "Épingler au menu Démarrer",
            "An Start anheften",
            "Fixar no Iniciar",
        ],
        UnpinFromStart => [
            "Unpin from Start",
            "Desanclar de Inicio",
            "Désépingler du menu Démarrer",
            "Von Start lösen",
            "Desafixar do Iniciar",
        ],
        Dismiss => ["Dismiss", "Descartar", "Ignorer", "Verwerfen", "Dispensar"],
        NeverRecommend => [
            "Never recommend",
            "No recomendar nunca",
            "Ne jamais recommander",
            "Nie empfehlen",
            "Nunca recomendar",
        ],
        SnoozeOneHour => [
            "Remind in 1 hour",
            "Recordar en 1 hora",
            "Rappeler dans 1 heure",
            "In 1 Stunde erinnern",
            "Lembrar em 1 hora",
        ],
        TrayOverflow => [
            "Tray overflow",
            "Desbordamiento de la bandeja",
            "Débordement de la zone de notification",
            "Infobereich-Überlauf",
            "Estouro da bandeja",
        ],
        ShowOnTaskbar => [
            "Show on taskbar",
            "Mostrar en la barra de tareas",
            "Afficher dans la barre des tâches",
            "Auf der Taskleiste anzeigen",
            "Mostrar na barra de tarefas",
        ],
        MoveToOverflow => [
            "Move to overflow",
            "Mover al desbordamiento",
            "Déplacer vers le débordement",
            "In den Überlauf verschieben",
            "Mover para o estouro",
        ],
        DoNotDisturb => [
            "Do not disturb",
            "No molestar",
            "Ne pas déranger",
            "Nicht stören",
            "Não perturbe",
        ],
        RenameFolder => [
            "Rename folder",
            "Renombrar carpeta",
            "Renommer le dossier",
            "Ordner umbenennen",
            "Renomear pasta",
        ],
        Ungroup => [
            "Ungroup",
            "Desagrupar",
            "Dissocier",
            "Gruppierung aufheben",
            "Desagrupar",
        ],
        Close => ["Close", "Cerrar", "Fermer", "Schließen", "Fechar"],
        JumpToLetter => [
            "Jump to letter",
            "Ir a la letra",
            "Aller à la lettre",
            "Zu Buchstabe springen",
            "Ir para a letra",
        ],
        SearchNotifications => [
            "Search notifications",
            "Buscar notificaciones",
            "Rechercher des notifications",
            "Benachrichtigungen suchen",
            "Pesquisar notificações",
        ],
        NoNotificationsMatch => [
            "No notifications match your search.",
            "Ninguna notificación coincide con tu búsqueda.",
            "Aucune notification ne correspond à votre recherche.",
            "Keine Benachrichtigungen entsprechen der Suche.",
            "Nenhuma notificação corresponde à pesquisa.",
        ],
        ClearAll => [
            "Clear all",
            "Borrar todo",
            "Tout effacer",
            "Alle löschen",
            "Limpar tudo",
        ],
        DesktopIcons => [
            "Desktop icons",
            "Iconos del escritorio",
            "Icônes du bureau",
            "Desktopsymbole",
            "Ícones da área de trabalho",
        ],
        AutoArrange => [
            "Auto-arrange icons",
            "Organizar iconos automáticamente",
            "Organiser les icônes automatiquement",
            "Symbole automatisch anordnen",
            "Organizar ícones automaticamente",
        ],
        SnapToGrid => [
            "Snap icons to grid",
            "Ajustar iconos a la cuadrícula",
            "Aligner les icônes sur la grille",
            "Symbole am Raster ausrichten",
            "Alinhar ícones à grade",
        ],
        SortByName => [
            "Sort by name",
            "Ordenar por nombre",
            "Trier par nom",
            "Nach Name sortieren",
            "Ordenar por nome",
        ],
        LockPolicy => [
            "Lock policy",
            "Política de bloqueo",
            "Stratégie de verrouillage",
            "Sperrrichtlinie",
            "Política de bloqueio",
        ],
        Agenda => ["Agenda", "Agenda", "Agenda", "Agenda", "Agenda"],
        NextEvent => [
            "Next event",
            "Próximo evento",
            "Prochain événement",
            "Nächster Termin",
            "Próximo evento",
        ],
        NoEventsToday => [
            "No events today.",
            "Sin eventos hoy.",
            "Aucun événement aujourd'hui.",
            "Heute keine Termine.",
            "Sem eventos hoje.",
        ],
    };
    row[match lang {
        Lang::En => 0,
        Lang::Es => 1,
        Lang::Fr => 2,
        Lang::De => 3,
        Lang::Pt => 4,
    }]
}

/// Accent/case folding for search: `energía` finds `Energia`,
/// `PANTALLA` finds `Pantalla`. Covers Latin-1 letters used by the
/// catalogue languages; other scripts pass through lowercased.
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let c = c.to_lowercase().next().unwrap_or(c);
        match c {
            // Combining marks fold away, so decomposed and
            // composed spellings find each other (`cafe` finds
            // `Cafe` + U+0301, as it already found `Café`).
            '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}' => {}
            // Greek final sigma is the same letter as sigma.
            'ς' => out.push('σ'),
            // Latin Extended table mirrors crabby-search's
            // fold, so shell and overlay search agree.
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ȁ' | 'ȃ' | 'ạ' | 'ả'
            | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' => {
                out.push('a')
            }
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ď' | 'đ' | 'ð' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ȅ' | 'ȇ' | 'ẹ' | 'ẻ' | 'ẽ'
            | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ĥ' | 'ħ' => out.push('h'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => {
                out.push('i')
            }
            'ĵ' => out.push('j'),
            'ķ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ǒ' | 'ȍ' | 'ȏ' | 'ọ' | 'ỏ'
            | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => {
                out.push('o')
            }
            'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => out.push('s'),
            'ţ' | 'ť' | 'ŧ' | 'ț' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ǔ' | 'ȕ' | 'ȗ' | 'ụ'
            | 'ủ' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => out.push('u'),
            'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            // Ligatures / sharp-s expand to their two-letter
            // spelling so "strasse" finds "Straße" and "oeuvre"
            // finds "œuvre"; a single-letter fold would lose the
            // second letter a searcher actually types.
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'þ' => out.push_str("th"),
            other => out.push(other),
        }
    }
    out
}

/// Picker label for one display language: languages without a
/// Settings catalogue (chrome falls back to English, row bodies
/// stay English) are labelled partial so the picker never
/// implies a full translation exists. `label` is the picker's
/// own spelling; the catalogue check keys off the language id.
pub fn language_picker_label(id: &str, label: &str) -> String {
    if Lang::has_catalogue(id) {
        label.to_string()
    } else {
        format!("{label} (partial)")
    }
}

/// Same labelling keyed by picker display name, for renderers
/// whose choice options carry names rather than ids. Unknown
/// names pass through unchanged (never guessed partial).
pub fn language_picker_label_for_name(name: &str) -> String {
    match settings::LANGUAGES.iter().find(|(_, label)| *label == name) {
        Some((id, label)) => language_picker_label(id, label),
        None => name.to_string(),
    }
}

// ------------------------------------------------------- sensitive keys

/// Whole-token markers: a key is split into segments on
/// `.`/`_`/`-` and a segment must match exactly, so `pin`,
/// `wifi_key`, `encryption_key`, `user_pin`, `remote.auth` and
/// `auth` are sensitive while `keyboard`, `author` and
/// `shipping` (which merely contain those letters) are not.
const SENSITIVE_SEGMENTS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passcode",
    "passcodes",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "pin",
    "pins",
    "key",
    "keys",
    "auth",
    "bearer",
    "cookie",
    "cookies",
    "totp",
    "otp",
    "psk",
    "apikey",
    "autologin",
    // Security-posture segments, not just secrets: an import
    // must not flip auto-login, agent permissions, sign-in
    // options or the privacy sensors, wherever spelled.
    "agent",
    "signin",
    "location",
    "microphone",
    "camera",
    "hotspot",
];

/// Multi-segment markers that only mean something together
/// (`agent_access`, `auto_login`, `remote_desktop`,
/// `nearby_discoverable`, `activity_history`, `private_key`
/// is already covered by the `key` segment).
const SENSITIVE_PHRASES: &[&str] = &[
    "agent_access",
    "auto_login",
    "remote_desktop",
    "nearby_discoverable",
    "activity_history",
    "pass_code",
    "pass_word",
    "sign_in",
];

pub fn is_sensitive_key(key: &str) -> bool {
    // Segment on camelCase boundaries too, so `accessToken`,
    // `clientSecret` and `proxyUser` cannot walk past the
    // segment list by spelling the same words without a
    // separator; a trailing digit run (`password1`) is not a
    // different word either. Whole-segment matching stays:
    // `keyboard`/`author`/`shipping` remain exportable.
    let mut spaced = String::with_capacity(key.len() + 4);
    let mut prev_lower_or_digit = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && prev_lower_or_digit {
            spaced.push('_');
        }
        prev_lower_or_digit = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c);
    }
    let k = spaced.to_ascii_lowercase();
    // Every non-alphanumeric is a separator: a slash, space
    // or colon spelling (`ext.account/password`) is the same
    // sensitive key, not a different one.
    let segments: Vec<&str> = k
        .split(|c: char| !c.is_alphanumeric())
        .filter(|seg| !seg.is_empty())
        .collect();
    // Phrases match whole segment sequences, never raw
    // substrings: `design_input` is not `sign_in` and
    // `catalog_index` is not a login key.
    fn stem(seg: &str) -> &str {
        seg.trim_end_matches(|c: char| c.is_ascii_digit())
    }
    if SENSITIVE_PHRASES.iter().any(|phrase| {
        let parts: Vec<&str> = phrase.split('_').collect();
        segments
            .windows(parts.len())
            .any(|w| w.iter().zip(&parts).all(|(seg, part)| stem(seg) == *part))
    }) {
        return true;
    }
    let segment_sensitive = |seg: &str| {
        let stem = seg.trim_end_matches(|c: char| c.is_ascii_digit());
        SENSITIVE_SEGMENTS.contains(&seg) || SENSITIVE_SEGMENTS.contains(&stem)
    };
    if segments.iter().any(|seg| segment_sensitive(seg)) {
        return true;
    }
    // Family child data: names, limits, bedtimes and app lists
    // under a `family` segment that names a child (or the ext
    // family module at all) never export or import — an import
    // must not invent or relax a child's restrictions, and an
    // export must not disclose them.
    if segments.contains(&"family")
        && segments
            .iter()
            .any(|seg| matches!(*seg, "child" | "children" | "kid" | "kids"))
    {
        return true;
    }
    if k.starts_with("ext.family.") || segments.windows(2).any(|w| w == ["ext", "family"]) {
        return true;
    }
    // Proxy credentials by key shape (`proxy_user`,
    // `network.proxy.password` is already caught above).
    if segments.contains(&"proxy")
        && segments
            .iter()
            .any(|seg| matches!(*seg, "user" | "username" | "login"))
    {
        return true;
    }
    false
}

/// A value that embeds credentials in a URL
/// (`scheme://user:pass@host`, `scheme://token@host`) is
/// sensitive whatever key holds it — the classic case is a
/// proxy URL. Checked on export (redact) and import (refuse).
pub fn value_has_url_credentials(value: &str) -> bool {
    // Every URL in the value is checked, not just the first:
    // a benign first URL must not launder a credentialed
    // second one, and a protocol-relative `//user:pass@host`
    // carries the same userinfo without a scheme.
    let authority_has_userinfo = |rest: &str| {
        let authority = rest
            .split(['/', '\\', '?', '#', ' ', '\t', '\n', '\r', '"', '\''])
            .next()
            .unwrap_or("");
        // userinfo is everything before the last '@' in the
        // authority; a bare host never contains one.
        authority.contains('@')
    };
    // URL parsers strip tabs/newlines and treat backslashes
    // as slashes in special schemes; normalize the same way
    // before looking for userinfo, or `user:pass<TAB>@host`
    // and `https:\\user:pass@host` launder credentials.
    let normalized: String = value
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let value = normalized.as_str();
    let mut rest = value;
    while let Some(pos) = rest.find("//") {
        let after = &rest[pos + 2..];
        // `//` only opens an authority after a scheme colon
        // or at a token boundary (start, whitespace, quote,
        // bracket, `=`); a path like `a//b@c` is not a URL.
        let before = &rest[..pos];
        let boundary = before.is_empty()
            || before.ends_with(':')
            || before.ends_with(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | '=' | '<')
            });
        if boundary && authority_has_userinfo(after) {
            return true;
        }
        rest = after;
    }
    false
}

/// Recursive form for typed config values: an array (or
/// nested array) holding a credentialed URL string is just
/// as sensitive as the bare string.
pub fn config_value_has_url_credentials(value: &ConfigValue) -> bool {
    match value {
        ConfigValue::String(v) => value_has_url_credentials(v),
        ConfigValue::Array(items) => items.iter().any(config_value_has_url_credentials),
        ConfigValue::Table(table) => table.values().any(config_value_has_url_credentials),
        _ => false,
    }
}

pub const REDACTED: &str = "<redacted>";

// ---------------------------------------------------------- export/import

pub const EXPORT_HEADER: &str = "# Crabby Settings export v1";
pub const MAX_IMPORT_BYTES: usize = 512 * 1024;
pub const MAX_IMPORT_KEYS: usize = 4096;
pub const MAX_VALUE_CHARS: usize = 4096;

/// Serialize the settings document for export: header, then the
/// config with every sensitive value replaced by `<redacted>`
/// (the key stays so the shape is visible; the value never leaves).
pub fn export_text(cfg: &Config) -> String {
    let mut clean = Config::new();
    for (key, value) in cfg.flatten() {
        if is_sensitive_key(&key) || config_value_has_url_credentials(&value) {
            clean.set(&key, ConfigValue::String(REDACTED.into()));
        } else {
            clean.set(&key, value);
        }
    }
    format!(
        "{EXPORT_HEADER}\n# Sensitive values are redacted and refused on import.\n{}",
        clean.serialize()
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPreview {
    /// Keys whose value would change (or be added), sorted.
    pub changed: Vec<String>,
    /// Keys present but identical to the current document.
    pub unchanged: usize,
    /// Sensitive keys refused outright.
    pub refused: Vec<String>,
}

/// Semantic check for keys the core `Settings` struct owns. The
/// structural validation above proves the file parses and is
/// bounded; without this, an import could store
/// `personalization.theme = "evil"`, `display.brightness_pct =
/// 99999`, or a path-shaped default-app id, and every later reader
/// would silently reinterpret it. Unknown keys (ext.*, explorer
/// appearance/behavior) pass: their owners validate them, and
/// sensitive-shaped ones are refused separately. Known keys must
/// carry the exact type and a value `Settings::from_config` would
/// accept without clamping or falling back.
fn validate_known_core_key(key: &str, value: &ConfigValue) -> Result<(), String> {
    use settings as s;
    let bad = |want: &str| Err(format!("invalid value for {key}: expected {want}"));
    let as_bool = matches!(value, ConfigValue::Bool(_));
    let int_in = |allowed: &[u16]| match value {
        ConfigValue::Integer(v) => {
            *v >= 0 && *v <= u16::MAX as i64 && allowed.contains(&(*v as u16))
        }
        _ => false,
    };
    let int_range = |lo: i64, hi: i64, step: i64| match value {
        ConfigValue::Integer(v) => *v >= lo && *v <= hi && (v - lo) % step == 0,
        _ => false,
    };
    let str_in = |allowed: &[&str]| match value {
        ConfigValue::String(v) => allowed.contains(&v.as_str()),
        _ => false,
    };
    let pair_in = |allowed: &[(&str, &str)]| match value {
        ConfigValue::String(v) => allowed.iter().any(|(k, _)| k == v),
        _ => false,
    };
    let ok = match key {
        // Booleans.
        "display.night_light"
        | "sound.muted"
        | "sound.system_sounds"
        | "network.wifi"
        | "network.airplane_mode"
        | "network.metered"
        | "power.battery_saver"
        | "storage.sense"
        | "bluetooth.enabled"
        | "bluetooth.discoverable"
        | "bluetooth.auto_connect"
        | "printers.duplex"
        | "personalization.taskbar_clock"
        | "gaming.game_mode"
        | "gaming.fps_overlay"
        | "gaming.capture"
        | "accounts.auto_login"
        | "accounts.require_password_on_wake"
        | "update.auto"
        | "privacy.location"
        | "privacy.microphone"
        | "privacy.camera"
        | "privacy.activity_history"
        | "privacy.nearby_discoverable"
        | "privacy.agent_access"
        | "accessibility.high_contrast"
        | "accessibility.reduce_motion"
        | "accessibility.large_cursor"
        | "accessibility.sticky_keys"
        | "accessibility.screen_reader"
        | "notifications.do_not_disturb" => {
            if as_bool {
                return Ok(());
            }
            return bad("a boolean");
        }
        "display.brightness_pct" | "sound.volume_pct" => int_range(0, 100, 1),
        "display.scale_pct" | "appearance.ui_scale_pct" | "appearance.icon_scale_pct" => {
            int_range(75, 200, 5)
        }
        "appearance.text_scale_pct" | "accessibility.text_scale_pct" => int_range(80, 225, 5),
        "appearance.padding_pct" => int_range(60, 160, 5),
        "appearance.radius_pct" => int_range(0, 200, 10),
        "appearance.taskbar_pct" | "appearance.sidebar_pct" => int_range(75, 150, 5),
        "power.screen_off_min" => int_in(&s::SCREEN_OFF_MINS),
        "power.sleep_min" => int_in(&s::SLEEP_MINS),
        "accounts.lock_after_min" => int_in(&s::LOCK_AFTER_MINS),
        "power.plan" => str_in(&s::POWER_PLANS),
        "power.lid_action" => str_in(&s::LID_ACTIONS),
        "storage.cleanup_schedule" => str_in(&s::CLEANUP_SCHEDULES),
        "printers.color" => str_in(&s::PRINTER_COLORS),
        "personalization.theme" => str_in(&s::THEMES),
        "personalization.accent" => str_in(&s::ACCENTS),
        "personalization.wallpaper" => str_in(&s::WALLPAPERS),
        "gaming.capture_quality" => str_in(&s::CAPTURE_QUALITIES),
        "time.first_day" => str_in(&s::FIRST_DAYS),
        "update.channel" => str_in(&s::UPDATE_CHANNELS),
        "appearance.density_preset" => str_in(&s::DENSITY_PRESETS),
        "appearance.density" => str_in(&["compact", "comfortable", "spacious"]),
        "display.orientation" => str_in(&[
            "landscape",
            "portrait",
            "landscape-flipped",
            "portrait-flipped",
        ]),
        "time.language" => pair_in(&s::LANGUAGES),
        "time.keyboard_layout" => pair_in(&s::KEYBOARD_LAYOUTS),
        "time.time_format" => pair_in(&s::TIME_FORMATS),
        "time.date_format" => pair_in(&s::DATE_FORMATS),
        "default_apps.browser"
        | "default_apps.mail"
        | "default_apps.files"
        | "default_apps.terminal" => match value {
            ConfigValue::String(v) => v.is_empty() || s::valid_desktop_id(v),
            _ => false,
        },
        "printers.default" => match value {
            // A printer name is one argv to lpoptions: never
            // option-shaped, never path/control shaped.
            ConfigValue::String(v) => {
                v.len() <= 128
                    && !v.starts_with('-')
                    && !v.contains("..")
                    && v.chars().all(|c| !c.is_control())
            }
            _ => false,
        },
        "display.resolution" => match value {
            ConfigValue::String(v) => {
                v.is_empty()
                    || crate::settings_display::Resolution::parse(v).is_some_and(|r| r.is_valid())
            }
            _ => false,
        },
        "time.timezone" => match value {
            ConfigValue::String(v) => {
                v.is_empty() || crate::settings_time_language::valid_timezone(v)
            }
            _ => false,
        },
        // Not a core-owned key: structural + sensitive checks only.
        _ => return Ok(()),
    };
    if ok {
        Ok(())
    } else {
        bad("a value Settings accepts for this key")
    }
}

/// Unicode bidi controls and zero-width format characters:
/// invisible in the panel, able to reorder or hide text.
pub fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{061c}'
            | '\u{034f}'
            | '\u{180b}'..='\u{180e}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e00ff}'
    )
}

fn validate_import(text: &str) -> Result<Config, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "import too large: {} bytes (max {MAX_IMPORT_BYTES})",
            text.len()
        ));
    }
    let cfg = Config::parse(text).map_err(|e| format!("invalid settings file: {e}"))?;
    let flat = cfg.flatten();
    if flat.len() > MAX_IMPORT_KEYS {
        return Err(format!(
            "import has {} keys (max {MAX_IMPORT_KEYS})",
            flat.len()
        ));
    }
    fn validate_value(key: &str, value: &ConfigValue, depth: usize) -> Result<(), String> {
        match value {
            ConfigValue::String(s) => {
                if s.chars().count() > MAX_VALUE_CHARS {
                    return Err(format!("value for {key} exceeds {MAX_VALUE_CHARS} chars"));
                }
                // Bidi/zero-width format characters are refused
                // in every value: they make a stored label or
                // path render as something other than what it
                // is (Trojan-Source style spoofing in the panel).
                if s.chars().any(is_bidi_or_zero_width) {
                    return Err(format!(
                        "value for {key} contains bidi or zero-width characters"
                    ));
                }
                // Extension overrides are single-line scalars
                // the registry replays into rows and backend
                // state files; tab/control characters there can
                // forge extra state lines, so ext values refuse
                // them outright (core values keep the tab
                // allowance their owners already rely on).
                let ext = key.starts_with("ext.");
                if s.chars().any(|c| c.is_control() && (ext || c != '\t')) {
                    return Err(format!("value for {key} contains control characters"));
                }
                Ok(())
            }
            ConfigValue::Float(f) if !f.is_finite() => {
                Err(format!("value for {key} is not finite"))
            }
            ConfigValue::Array(items) => {
                if depth > 4 || items.len() > 1024 {
                    return Err(format!("value for {key} is nested or long beyond limits"));
                }
                items
                    .iter()
                    .try_for_each(|v| validate_value(key, v, depth + 1))
            }
            _ => Ok(()),
        }
    }
    for (key, value) in &flat {
        if key.is_empty()
            || key.len() > 256
            || key.split('.').any(|seg| seg.is_empty())
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid key in import: {key:?}"));
        }
        validate_value(key, value, 0)?;
        if !is_sensitive_key(key) {
            validate_known_core_key(key, value)?;
        }
    }
    Ok(cfg)
}

/// Diff an import against the current document without writing.
pub fn import_preview(current: &Config, text: &str) -> Result<ImportPreview, String> {
    let incoming = validate_import(text)?;
    let mut changed = Vec::new();
    let mut refused = Vec::new();
    let mut unchanged = 0;
    for (key, value) in incoming.flatten() {
        if is_sensitive_key(&key) || config_value_has_url_credentials(&value) {
            refused.push(key);
        } else if current.get(&key) == Some(&value) {
            unchanged += 1;
        } else {
            changed.push(key);
        }
    }
    changed.sort();
    refused.sort();
    Ok(ImportPreview {
        changed,
        unchanged,
        refused,
    })
}

/// Apply a validated import as a merge (keys absent from the import
/// survive; sensitive keys never land). Returns the preview that
/// was applied so callers can report exactly what changed.
pub fn import_apply(current: &Config, text: &str) -> Result<(Config, ImportPreview), String> {
    let preview = import_preview(current, text)?;
    let incoming = validate_import(text)?;
    let mut out = current.clone();
    for (key, value) in incoming.flatten() {
        if !is_sensitive_key(&key) && !config_value_has_url_credentials(&value) {
            out.set(&key, value);
        }
    }
    Ok((out, preview))
}

// -------------------------------------------------- import applet resync

/// One applet-backend module an import touched, with everything
/// needed to resync it after the merged document is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportAppletResync {
    pub module: String,
    /// Native keys the import changed to a string value — the
    /// keys the backend sync must carry.
    pub changed_keys: Vec<String>,
    /// Native keys the import changed that no backend sync can
    /// carry: non-string values (overrides are strings) and
    /// action keys (`host.*`, `uninstall.target`). They stay
    /// stored-only and are reported as such, never claimed as
    /// backend-applied.
    pub stored_only_keys: Vec<String>,
    /// The module's full string override set in the merged
    /// document (native key -> value), mirroring a confirmed
    /// row write: resyncing only the changed keys would drop
    /// pre-existing overrides from a missing/stale backend
    /// state file. Sensitive keys and URL-credential values
    /// are excluded — an import-triggered resync must not push
    /// them into backend/consumer files.
    pub overrides: Vec<(String, String)>,
}

/// Plan the applet resync for an applied import: group the
/// preview's changed keys by applet-backend module. Core keys
/// (the system batch owns them), extension modules without a
/// backend, and sensitive keys (refused by the preview, so
/// they should never appear — excluded defensively, e.g.
/// `ext.family.*`) plan nothing. Pure: callers can show the
/// plan in a dry-run preview before anything is written.
pub fn import_applet_resync_plan(merged: &Config, changed: &[String]) -> Vec<ImportAppletResync> {
    let mut by_module: std::collections::BTreeMap<String, (Vec<String>, Vec<String>)> =
        std::collections::BTreeMap::new();
    for key in changed {
        let Some(rest) = key.strip_prefix("ext.") else {
            continue;
        };
        let Some((module, native)) = rest.split_once('.') else {
            continue;
        };
        if native.is_empty()
            || !settings_applet_backends::has_backend(module)
            || is_sensitive_key(key)
        {
            continue;
        }
        let entry = by_module.entry(module.to_string()).or_default();
        let syncable = !native.starts_with("host.")
            && native != "uninstall.target"
            && matches!(merged.get(key), Some(ConfigValue::String(_)));
        if syncable {
            entry.0.push(native.to_string());
        } else {
            entry.1.push(native.to_string());
        }
    }
    by_module
        .into_iter()
        .map(|(module, (mut changed_keys, mut stored_only_keys))| {
            changed_keys.sort();
            changed_keys.dedup();
            stored_only_keys.sort();
            stored_only_keys.dedup();
            let prefix = format!("ext.{module}.");
            let mut overrides: Vec<(String, String)> =
                crate::settings_registry::flatten_config_strings(merged, &format!("ext.{module}"))
                    .into_iter()
                    .filter(|(k, v)| !is_sensitive_key(k) && !value_has_url_credentials(v))
                    .filter_map(|(k, v)| {
                        let native = k.strip_prefix(&prefix)?;
                        if native.starts_with("host.") || native == "uninstall.target" {
                            return None;
                        }
                        Some((native.to_string(), v))
                    })
                    .collect();
            overrides.sort();
            ImportAppletResync {
                module,
                changed_keys,
                stored_only_keys,
                overrides,
            }
        })
        .collect()
}

/// Outcome of resyncing one affected applet module after an
/// import. `ok` is false only when the backend sync refused
/// (e.g. corrupt state, preserved byte-for-byte): the imported
/// values are then stored in settings but NOT applied to the
/// applet, and callers must not report the import as fully
/// applied. Stored-only keys and host-executor legs are
/// reported in `note` without flipping `ok`, mirroring
/// confirmed writes and reset/clear resync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportResyncOutcome {
    pub module: String,
    pub ok: bool,
    pub note: String,
}

/// Resync every applet module an import changed, against
/// explicit backend roots and host runner (tests inject both).
/// Semantics mirror reset/clear (`resync_cleared_applets`) and
/// confirmed row writes: full override set into
/// `sync_module` (external consumers synced inside it,
/// corrupt state refused fail-closed), then the round-2 host
/// executor where one exists. Call after the merged document
/// is written; a module whose changed keys are all stored-only
/// is reported without touching its backend.
pub fn resync_imported_applets_with(
    roots: &BackendRoots,
    merged: &Config,
    changed: &[String],
    runner: &dyn CommandRunner,
    os: OsKind,
) -> Vec<ImportResyncOutcome> {
    import_applet_resync_plan(merged, changed)
        .into_iter()
        .map(|plan| {
            let stored_only = if plan.stored_only_keys.is_empty() {
                String::new()
            } else {
                format!(
                    "; {} imported key(s) stay stored-only (non-string or action keys \
                     are not backend preferences): {}",
                    plan.stored_only_keys.len(),
                    plan.stored_only_keys.join(", ")
                )
            };
            if plan.changed_keys.is_empty() {
                return ImportResyncOutcome {
                    module: plan.module.clone(),
                    ok: true,
                    note: format!("{}: backend not resynced{stored_only}", plan.module),
                };
            }
            match settings_applet_backends::sync_module(roots, &plan.module, &plan.overrides) {
                Ok(report) => {
                    let mut note = format!("{}: {}{stored_only}", plan.module, report.suffix());
                    if let Some(out) = settings_applet_backends::applet_host_outcome(
                        roots,
                        &plan.module,
                        runner,
                        os,
                    ) {
                        note.push_str(&format!("; host: {}", out.message));
                    }
                    ImportResyncOutcome {
                        module: plan.module,
                        ok: true,
                        note,
                    }
                }
                Err(e) => ImportResyncOutcome {
                    module: plan.module.clone(),
                    ok: false,
                    note: format!(
                        "{}: backend resync failed: {e}; imported values are stored \
                         in settings but not applied to the applet backend{stored_only}",
                        plan.module
                    ),
                },
            }
        })
        .collect()
}

/// [`resync_imported_applets_with`] against the real backend
/// roots and system runner — the one call import-apply
/// callers (CLI, agent) make after writing the merged
/// document.
pub fn resync_imported_applets(merged: &Config, changed: &[String]) -> Vec<ImportResyncOutcome> {
    let roots = settings_applet_backends::default_roots();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    resync_imported_applets_with(&roots, merged, changed, &runner, OsKind::current())
}

// -------------------------------------------------- import core system batch
//
// The applet resync above only reaches `ext.*` modules with a
// backend state file. Everything else an import can change
// that has a system/host follow-through is the batch engine's
// surface (`settings_apply_engine::run_config_change_batch`):
// core keys with a backend plan (`row_id_for_config_key`:
// power timeouts, night light, language/keyboard, system
// sounds, metered, battery saver, bluetooth discoverable,
// printer options, lid action, lock timing, location,
// accessibility toggles), the core host-surface keys
// (privacy microphone/camera/activity, storage sense/
// cleanup, high contrast/text scale, time/date format,
// first day), and `ext.<module>.*` overrides on host pages
// (round-1 surfaces plus the nine non-applet pages — gaming,
// sound, display, ...), which have no applet backend for the
// resync to reach. The CLI import has always run this batch
// after writing; the agent import did not, so those imported
// values landed in the document and were reported as a plain
// successful import while the system kept the old values.
// These helpers are the one call both shapes of caller make:
// plan (dry-run naming, executes nothing) and run (confirmed,
// best-effort, merged document injected — never reloaded from
// disk, where a corrupt/racing file would silently default).

/// One step the core system batch would run for an import,
/// named for dry-run previews and confirmation prompts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSystemStep {
    /// Batch step id: a core row id (`power.sleep`) or a host
    /// surface id (`host.gaming`).
    pub id: &'static str,
    /// Whether running it needs confirmation (host surfaces
    /// always do; core rows per their plan). A confirmed
    /// import already carries that confirmation.
    pub gated: bool,
    /// Set when no safe plan could be formed for the imported
    /// value: the step will report stored-only with this
    /// reason instead of running, and previews must say so.
    pub unplannable: Option<String>,
}

/// Name the core system batch steps for an import without
/// executing anything: core backend-plan rows, unplannable
/// core rows (named, with the reason), and one host-surface
/// step per touched surface. Stored-only keys (theme, volume,
/// radios with their own effect path, applet-backend ext
/// keys the resync owns) plan nothing.
pub fn import_system_batch_plan(
    snap: &settings::Snapshot,
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Vec<ImportSystemStep> {
    use crate::settings_apply_engine as engine;
    let old = settings::Settings::from_config(current);
    let new = settings::Settings::from_config(merged);
    let (steps, unplannable) = engine::steps_for_config_change(snap, &old, &new, changed);
    let mut plan: Vec<ImportSystemStep> = steps
        .iter()
        .map(|s| ImportSystemStep {
            id: s.id(),
            gated: s.plan.confirmation_required,
            unplannable: None,
        })
        .collect();
    plan.extend(
        unplannable
            .into_iter()
            .map(|(id, reason)| ImportSystemStep {
                id,
                gated: false,
                unplannable: Some(reason),
            }),
    );
    let mut host_modules: Vec<&'static str> = Vec::new();
    for key in changed {
        // Mirror the runner: a key with a precise core plan
        // does not also trigger the whole-page host executor,
        // so the preview must not name a host step that will
        // never run (power.sleep_min, printers.default, ...).
        if engine::row_id_for_config_key(key).is_some() {
            continue;
        }
        if let Some(module) = engine::host_module_for_config_key(key) {
            if !host_modules.contains(&module) {
                host_modules.push(module);
            }
        }
    }
    plan.extend(host_modules.into_iter().map(|module| ImportSystemStep {
        id: engine::host_step_id(module),
        gated: true,
        unplannable: None,
    }));
    plan
}

/// Run the core system batch for a confirmed import, against
/// an injected runner/snapshot (tests). Best-effort like the
/// CLI: the document is already written, so a failed step is
/// reported stored-only/partial in the report — never rolled
/// back into desync, never upgraded to applied. Corrupt host
/// overrides refuse their surface fail-closed inside the
/// executors and surface here as stored-only steps.
pub fn run_import_system_batch_with(
    runner: &dyn CommandRunner,
    snap: &settings::Snapshot,
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Result<crate::settings_apply_engine::BatchReport, crate::settings_apply_engine::BatchError> {
    use crate::settings_apply_engine::{BatchOptions, FailurePolicy};
    crate::settings_apply_engine::run_config_change_batch_with_cfg(
        runner,
        snap,
        &settings::Settings::from_config(current),
        &settings::Settings::from_config(merged),
        changed,
        BatchOptions {
            confirmed: true,
            dry_run: false,
            policy: FailurePolicy::BestEffort,
        },
        merged,
    )
}

/// [`run_import_system_batch_with`] against the live snapshot
/// and system runner — the call a confirmed import-apply
/// makes after writing the merged document and resyncing
/// applet backends, mirroring the CLI import order.
pub fn run_import_system_batch(
    current: &Config,
    merged: &Config,
    changed: &[String],
) -> Result<crate::settings_apply_engine::BatchReport, String> {
    let snap = settings::snapshot();
    let runner = crate::settings_backends::SystemRunner::default();
    run_import_system_batch_with(&runner, &snap, current, merged, changed)
        .map_err(|e| e.to_string())
}

/// Every extension override key (`ext.*`) currently stored.
/// Reset-all captures this before clearing so applet backends
/// can resync exactly the keys that were removed (see
/// `settings_registry::resync_cleared_applets`); without the
/// capture the backend state files keep serving cleared
/// values.
pub fn ext_override_keys(cfg: &Config) -> Vec<String> {
    cfg.flatten()
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("ext."))
        .collect()
}

/// Remove every extension override (`ext.*`) — the half of
/// reset-all the core category reset never reached. Returns the
/// number of overrides removed.
pub fn reset_ext_overrides(cfg: &mut Config) -> usize {
    let keys = ext_override_keys(cfg);
    let n = keys.len();
    for k in keys {
        cfg.remove(&k);
    }
    n
}

// -------------------------------------------------------------- history

pub const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub unix_secs: i64,
    pub id: String,
    pub value: String,
}

pub fn history_path() -> PathBuf {
    let mut p = settings::Settings::file_path();
    p.set_file_name("settings-history.log");
    p
}

fn sanitize_field(s: &str) -> String {
    // Control characters become spaces (one entry stays one
    // line); bidi/zero-width format characters are stripped
    // entirely so a planted log cannot make an id or value
    // render as something other than what it is.
    s.chars()
        .filter(|c| !is_bidi_or_zero_width(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(256)
        .collect()
}

/// One history line: `<unix>\t<id>\t<value>` with sensitive values
/// redacted at write time, never merely hidden on read.
pub fn history_line(unix_secs: i64, id: &str, value: &str) -> String {
    // Check the sanitised id as well as the raw one:
    // stripping a bidi/format char must not turn a
    // non-sensitive spelling into a sensitive key whose
    // value was written in clear.
    let clean_id = sanitize_field(id);
    let v = if is_sensitive_key(id)
        || is_sensitive_key(&clean_id)
        || value_has_url_credentials(value)
    {
        REDACTED.to_string()
    } else {
        sanitize_field(value)
    };
    format!("{unix_secs}\t{clean_id}\t{v}")
}

pub fn parse_history(text: &str) -> Vec<HistoryEntry> {
    // Bounded even for direct callers: a planted multi-MB log
    // yields at most the newest-cap worth of entries, and each
    // field is sanitized/capped like the write path. The tail
    // is taken, not the head: history is append-only, so the
    // newest entries are at the end and a head-take would
    // freeze the panel on the oldest 800 lines forever.
    let lines: Vec<&str> = text.lines().collect();
    let tail = &lines[lines.len().saturating_sub(MAX_HISTORY_ENTRIES * 4)..];
    tail.iter()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let unix_secs: i64 = parts.next()?.trim().parse().ok()?;
            let id = sanitize_field(parts.next()?.trim());
            let raw_value = parts.next().unwrap_or("");
            // Redact on parse too: a hand-edited log must not
            // become a disclosure channel, for sensitive keys
            // or credentialed URL values alike.
            let value = if is_sensitive_key(&id) || value_has_url_credentials(raw_value) {
                REDACTED.to_string()
            } else {
                sanitize_field(raw_value)
            };
            if id.is_empty() {
                return None;
            }
            Some(HistoryEntry {
                unix_secs,
                id,
                value,
            })
        })
        .collect()
}

/// Append one entry, trimming the file to the newest
/// `MAX_HISTORY_ENTRIES`. Best-effort: history must never block a
/// settings write, so errors are returned for logging, not raised
/// into the apply path by callers.
pub fn record_history(id: &str, value: &str) -> std::io::Result<()> {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let path = history_path();
    let mut entries = parse_history(&read_history_tail(&path));
    entries.push(HistoryEntry {
        unix_secs: unix,
        id: sanitize_field(id),
        value: if is_sensitive_key(id) || value_has_url_credentials(value) {
            REDACTED.into()
        } else {
            sanitize_field(value)
        },
    });
    if entries.len() > MAX_HISTORY_ENTRIES {
        entries.drain(..entries.len() - MAX_HISTORY_ENTRIES);
    }
    let mut text = String::new();
    for e in &entries {
        text.push_str(&history_line(e.unix_secs, &e.id, &e.value));
        text.push('\n');
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    // Unique create_new temp: a predictable name would let a
    // pre-planted symlink redirect the truncate onto another file.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("log.tmp-{}-{nonce}", std::process::id()));
    let write_tmp = |tmp: &std::path::Path| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Bounded tail read: the log is capped at write time, but a
/// planted or corrupted oversized file must not be slurped whole.
fn read_history_tail(path: &std::path::Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    const MAX_HISTORY_BYTES: u64 = 256 * 1024;
    // Regular files only: opening a planted FIFO would
    // block the Settings panel forever.
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        _ => return String::new(),
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_HISTORY_BYTES);
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.take(MAX_HISTORY_BYTES).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // Drop the partial first line the seek landed inside.
        match text.find('\n') {
            Some(i) => text[i + 1..].to_string(),
            None => String::new(),
        }
    } else {
        text
    }
}

pub fn recent_history(limit: usize) -> Vec<HistoryEntry> {
    let mut entries = parse_history(&read_history_tail(&history_path()));
    // Redact again on read: a hand-edited log must not become a
    // disclosure channel for sensitive values.
    for e in &mut entries {
        if is_sensitive_key(&e.id) || value_has_url_credentials(&e.value) {
            e.value = REDACTED.into();
        }
        e.id = sanitize_field(&e.id);
        e.value = sanitize_field(&e.value);
    }
    entries.reverse();
    entries.truncate(limit.min(MAX_HISTORY_ENTRIES));
    entries
}

// ------------------------------------------------- control panel wiring

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppletActivation {
    /// Switch the Settings panel to this category, scrolled to
    /// the applet's anchor row. `page`/`anchor` are the launch
    /// plan's own target, carried through so the integrator can
    /// resolve the anchor instead of dropping it.
    OpenCategory {
        category: Category,
        page: &'static str,
        anchor: &'static str,
        requires_confirmation: bool,
    },
    /// Registry-authored sibling binary + fixed argv; the shell
    /// launches it (never caller-supplied).
    LaunchSibling {
        program: String,
        args: Vec<String>,
        requires_confirmation: bool,
    },
    /// Filtered Control Panel collection view.
    Collection {
        filter: &'static str,
        requires_confirmation: bool,
    },
    /// Honest refusal with the registry's reason.
    Unavailable(String),
}

impl AppletActivation {
    /// Admin applets and Credential Manager must be confirmed
    /// by the integrator before anything opens or launches;
    /// the flag travels with the activation so it cannot be
    /// dropped between plan and execution.
    pub fn requires_confirmation(&self) -> bool {
        match self {
            AppletActivation::OpenCategory {
                requires_confirmation,
                ..
            }
            | AppletActivation::LaunchSibling {
                requires_confirmation,
                ..
            }
            | AppletActivation::Collection {
                requires_confirmation,
                ..
            } => *requires_confirmation,
            AppletActivation::Unavailable(_) => false,
        }
    }
}

/// Settings page slug (applet mapping) -> panel category. Every
/// page in the applet catalogue's allowlist resolves; the
/// category is the one the registry actually hosts the module
/// under (notifications under Sound, search under Startup,
/// multitasking under Personalization), so an applet click and
/// a deep link land on the same page.
pub fn category_for_page(page: &str) -> Option<Category> {
    Some(match page {
        "display" => Category::Display,
        "personalization" => Category::Personalization,
        "sound" => Category::Sound,
        "notifications" => Category::Sound,
        "network" => Category::Network,
        "power" => Category::Power,
        "storage" => Category::Storage,
        "devices" | "bluetooth" => Category::Bluetooth,
        "printers" => Category::Printers,
        "apps" | "default-apps" => Category::DefaultApps,
        "startup" => Category::Startup,
        "search" => Category::Startup,
        "gaming" => Category::Gaming,
        "accounts" | "users" => Category::Users,
        "time-language" | "time" | "language" => Category::TimeLanguage,
        "update" | "system-update" => Category::Update,
        "privacy" | "privacy-security" => Category::Privacy,
        "accessibility" | "input" => Category::Accessibility,
        "multitasking" => Category::Personalization,
        "control-panel" => Category::DefaultApps,
        "advanced" | "troubleshooting" | "policy" | "config_editor" => Category::Update,
        "scheduler" => Category::Startup,
        "storage_spaces" | "optimize" => Category::Storage,
        "color" => Category::Display,
        "fonts" => Category::Personalization,
        "charmap" => Category::Accessibility,
        "remote" | "phone_modem" => Category::Network,
        "power_plans" => Category::Power,
        "graphics_diag" => Category::Display,
        "family" => Category::Users,
        "explorer_options" => Category::Personalization,
        "speech" => Category::Accessibility,
        _ => return None,
    })
}

/// Registry module slug behind an applet page slug, when the
/// page is an extension module (`privacy-security` ->
/// `privacy_security`, `system-update` -> `system_update`).
pub fn module_for_page(page: &str) -> Option<&'static str> {
    Some(match page {
        "privacy-security" => "privacy_security",
        "system-update" => "system_update",
        "time-language" => "time_language",
        "control-panel" => "control_applets",
        other => crate::settings_registry::page_for_module(other)?.module,
    })
}

/// Resolve an applet anchor to a row index in the target
/// category's row list, for scroll/focus on open. Exact
/// `ext.<module>.<anchor>` first, then any row of that module
/// whose id carries the anchor as a segment, then the module
/// header row — the anchor always lands somewhere honest on
/// its own page rather than at the top of the category.
pub fn resolve_anchor_row(row_ids: &[String], page: &str, anchor: &str) -> Option<usize> {
    let module = module_for_page(page)?;
    let exact = format!("ext.{module}.{anchor}");
    if let Some(i) = row_ids.iter().position(|id| *id == exact) {
        return Some(i);
    }
    let prefix = format!("ext.{module}.");
    let anchor_norm = anchor.replace('-', "_");
    if let Some(i) = row_ids.iter().position(|id| {
        id.strip_prefix(&prefix).is_some_and(|native| {
            native
                .split(['.', '_', '-'])
                .any(|seg| seg == anchor || seg == anchor_norm)
                || native.replace('-', "_").contains(&anchor_norm)
        })
    }) {
        return Some(i);
    }
    row_ids
        .iter()
        .position(|id| *id == format!("ext.{module}.__header"))
}

pub fn activate_applet(applet_id: &str) -> AppletActivation {
    match applets::plan_launch(applet_id, &[]) {
        Ok(plan) => {
            let requires_confirmation = plan.requires_confirmation;
            match plan.kind {
                LaunchKind::SettingsDeepLink { page, anchor, .. } => {
                    match category_for_page(page) {
                        Some(category) => AppletActivation::OpenCategory {
                            category,
                            page,
                            anchor,
                            requires_confirmation,
                        },
                        None => AppletActivation::Unavailable(format!(
                            "Settings page '{page}' is not in this panel yet"
                        )),
                    }
                }
                LaunchKind::SiblingBinary { program, args } => AppletActivation::LaunchSibling {
                    program,
                    args,
                    requires_confirmation,
                },
                LaunchKind::Collection { filter } => AppletActivation::Collection {
                    filter,
                    requires_confirmation,
                },
            }
        }
        Err(e) => AppletActivation::Unavailable(e.to_string()),
    }
}

const APPLET_STATE_KEY: &str = "ext.control_applets.__state";

pub fn load_applet_state(cfg: &Config) -> applets::UserState {
    cfg.get_string(APPLET_STATE_KEY)
        .map(applets::UserState::deserialize)
        .unwrap_or_default()
}

pub fn applet_state_config(state: &applets::UserState) -> Config {
    let mut cfg = Config::new();
    cfg.set(APPLET_STATE_KEY, ConfigValue::String(state.serialize()));
    cfg
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i18n_catalogue_complete_and_distinct() {
        for lang in Lang::ALL {
            for cat in Category::ALL {
                assert!(!category_label(cat, lang).is_empty());
            }
            for key in [
                Chrome::SearchPlaceholder,
                Chrome::NoResults,
                Chrome::Results,
                Chrome::SettingsCount,
                Chrome::StoredOverride,
                Chrome::ControlPanel,
                Chrome::ExportDone,
                Chrome::HistoryTitle,
                Chrome::ApplyToHost,
                Chrome::ApplyDefaultsToHost,
                Chrome::ApplyStartupToHost,
                Chrome::UninstallSelectedApp,
                Chrome::CleanupNow,
            ] {
                assert!(!chrome(key, lang).is_empty());
            }
        }
        // Translations actually differ from English where expected.
        assert_ne!(
            category_label(Category::Display, Lang::Es),
            category_label(Category::Display, Lang::En)
        );
        assert_eq!(Lang::from_id("pt-br"), Lang::Pt);
        assert_eq!(Lang::from_id("ja"), Lang::En);
        assert!(!Lang::has_catalogue("ja"));
        assert!(Lang::has_catalogue("de"));
    }

    #[test]
    fn fold_strips_accents_and_case() {
        assert_eq!(fold("Energía"), "energia");
        assert_eq!(fold("PANTALLA"), "pantalla");
        assert_eq!(fold("Configurações"), "configuracoes");
    }

    fn sample() -> Config {
        let mut c = Config::new();
        c.set("personalization.theme", ConfigValue::String("dark".into()));
        c.set("privacy.agent_token", ConfigValue::String("hunter2".into()));
        c.set("ext.gaming.game_mode", ConfigValue::String("on".into()));
        c
    }

    #[test]
    fn export_redacts_sensitive_values() {
        let text = export_text(&sample());
        assert!(text.starts_with(EXPORT_HEADER));
        assert!(!text.contains("hunter2"));
        assert!(text.contains(REDACTED));
        assert!(text.contains("dark"));
    }

    #[test]
    fn import_preview_and_apply_refuse_sensitive() {
        let current = sample();
        let incoming = "personalization.theme = \"light\"\n\
                        privacy.agent_token = \"evil\"\n\
                        ext.gaming.game_mode = \"on\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused, vec!["privacy.agent_token"]);
        assert_eq!(preview.unchanged, 1);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_string("personalization.theme"), Some("light"));
        assert_eq!(applied.get_string("privacy.agent_token"), Some("hunter2"));
    }

    #[test]
    fn import_rejects_hostile_files() {
        let current = sample();
        assert!(import_preview(&current, "not toml at all = =").is_err());
        assert!(import_preview(&current, &"x".repeat(MAX_IMPORT_BYTES + 1)).is_err());
        let long_value = format!("a.b = \"{}\"", "y".repeat(MAX_VALUE_CHARS + 1));
        assert!(import_preview(&current, &long_value).is_err());
    }

    #[test]
    fn import_refuses_security_posture_keys() {
        let current = sample();
        let incoming = "accounts.auto_login = true\n\
                        privacy.location = true\n\
                        agent.level = \"full\"\n\
                        accounts.agent.enabled = true\n\
                        accounts.signin.pin = \"1234\"\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 5);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_bool("accounts.auto_login"), None);
        assert_eq!(applied.get_string("agent.level"), None);
        // Export redacts them too.
        let mut c = sample();
        c.set("agent.level", ConfigValue::String("full".into()));
        assert!(!export_text(&c).contains("full"));
    }

    #[test]
    fn reset_ext_overrides_removes_only_ext() {
        let mut c = sample();
        // Captured before the clear so applet backends can
        // resync exactly the removed keys.
        assert_eq!(ext_override_keys(&c), vec!["ext.gaming.game_mode"]);
        assert_eq!(reset_ext_overrides(&mut c), 1);
        assert!(ext_override_keys(&c).is_empty());
        assert!(c.get_string("ext.gaming.game_mode").is_none());
        assert_eq!(c.get_string("personalization.theme"), Some("dark"));
        assert_eq!(reset_ext_overrides(&mut c), 0);
    }

    #[test]
    fn history_lines_redact_and_parse() {
        let line = history_line(42, "privacy.agent_token", "hunter2");
        assert!(!line.contains("hunter2"));
        assert!(line.contains(REDACTED));
        let text = format!("{line}\ngarbage line\n43\text.gaming.game_mode\ton\n");
        let entries = parse_history(&text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].id, "ext.gaming.game_mode");
        assert_eq!(entries[1].value, "on");
    }

    #[test]
    fn applet_activation_is_honest() {
        // Every catalogue applet resolves to a plan or an honest
        // refusal; none panics, none invents a target.
        for a in applets::icon_view() {
            match activate_applet(a.id) {
                AppletActivation::OpenCategory { .. } => {}
                AppletActivation::LaunchSibling { program, .. } => {
                    assert!(program.starts_with("crabby-"), "{program}");
                }
                AppletActivation::Collection { .. } => {}
                AppletActivation::Unavailable(why) => assert!(!why.is_empty()),
            }
        }
        assert!(matches!(
            activate_applet("no-such-applet"),
            AppletActivation::Unavailable(_)
        ));
        assert_eq!(category_for_page("display"), Some(Category::Display));
        assert_eq!(category_for_page("nope"), None);
    }

    #[test]
    fn applet_state_round_trips_through_config() {
        let mut state = applets::UserState::default();
        let first = applets::icon_view()[0].id;
        state.record_launch(first).unwrap();
        let cfg = applet_state_config(&state);
        let back = load_applet_state(&cfg);
        assert_eq!(back.recent.front().map(|s| s.as_str()), Some(first));
        // Corrupt persisted state falls back to defaults.
        let mut bad = Config::new();
        bad.set(APPLET_STATE_KEY, ConfigValue::String("junk".into()));
        assert_eq!(load_applet_state(&bad), applets::UserState::default());
    }

    #[test]
    fn leap2_import_refuses_agent_access_and_sensors_anywhere() {
        let current = sample();
        let incoming = "privacy.agent_access = true\n\
                        ext.privacy.location = true\n\
                        ext.accounts.camera = true\n\
                        wifi.passphrase = \"hunter2\"\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 4);
        let (applied, _) = import_apply(&current, incoming).unwrap();
        assert_eq!(applied.get_bool("privacy.agent_access"), None);
        // Export redacts agent-access posture too.
        let mut c = sample();
        c.set("privacy.agent_access", ConfigValue::Bool(true));
        let text = export_text(&c);
        assert!(text.contains(REDACTED));
        assert!(is_sensitive_key("privacy.agent_access"));
        assert!(is_sensitive_key("ext.foo.microphone"));
    }

    #[test]
    fn leap2_import_semantically_validates_core_keys() {
        let current = sample();
        for hostile in [
            "personalization.theme = \"evil\"",
            "personalization.theme = 42",
            "display.brightness_pct = 99999",
            "display.brightness_pct = -1",
            "display.scale_pct = 103",
            "power.screen_off_min = 65546",
            "power.plan = \"turbo\"",
            "sound.muted = \"yes\"",
            "default_apps.browser = \"../evil\"",
            "default_apps.browser = \"-rf\"",
            "printers.default = \"-oProxyCommand=evil\"",
            "display.resolution = \"1x1\"",
            "display.orientation = \"diagonal\"",
            "time.timezone = \"../../etc/passwd\"",
            "time.language = \"xx\"",
            "appearance.density = \"huge\"",
        ] {
            assert!(
                import_preview(&current, hostile).is_err(),
                "accepted hostile import: {hostile}"
            );
        }
        // Valid core values and unknown ext/explorer keys pass.
        let ok = "personalization.theme = \"dark\"\n\
                  display.brightness_pct = 80\n\
                  display.resolution = \"1920x1080\"\n\
                  time.timezone = \"America/New_York\"\n\
                  ext.gaming.game_mode = \"on\"\n\
                  behavior.double_click_ms = 400\n";
        let preview = import_preview(&current, ok).unwrap();
        assert_eq!(preview.changed.len(), 4);
        assert_eq!(preview.unchanged, 2);
        // Round-trip: our own export of defaults re-imports clean.
        let defaults = crate::settings::Settings::default().to_config();
        assert!(import_preview(&defaults, &export_text(&defaults)).is_ok());
    }

    #[test]
    fn leap2_personalization_applet_opens_personalization() {
        assert_eq!(
            category_for_page("personalization"),
            Some(Category::Personalization)
        );
        assert_eq!(category_for_page("display"), Some(Category::Display));
    }

    #[test]
    fn leap2_history_parse_is_bounded_and_sanitized() {
        let mut text = String::new();
        for i in 0..5000 {
            text.push_str(&format!("{i}\text.gaming.game_mode\ton\n"));
        }
        assert!(parse_history(&text).len() <= MAX_HISTORY_ENTRIES * 4);
        let entries = parse_history("1\tprivacy.agent_token\thunter2\n");
        assert_eq!(entries.len(), 1);
        // Sanitized on parse; redaction still applied by readers.
        assert!(!entries[0].id.contains('\t'));
    }
    #[test]
    fn chunk3_sensitive_key_segment_based() {
        for key in [
            "pin",
            "wifi.pin",
            "wifi_key",
            "network.wifi_key",
            "encryption_key",
            "user_pin",
            "auth",
            "remote.auth",
            "ext.remote.auth",
            "proxy_user",
            "network.proxy.username",
            "family.child.sam.screen_time",
            "ext.family.family.child.sam",
            "api_key",
            "session_key",
        ] {
            assert!(is_sensitive_key(key), "{key} must be sensitive");
        }
        for key in [
            "time.keyboard_layout",
            "author.name",
            "shipping.enabled",
            "network.proxy_url",
            "personalization.theme",
            "display.brightness_pct",
        ] {
            assert!(!is_sensitive_key(key), "{key} must not be sensitive");
        }
        // Proxy URL credentials are sensitive by value.
        assert!(value_has_url_credentials("http://user:pass@proxy:8080"));
        assert!(value_has_url_credentials("socks5://token@proxy:1080"));
        assert!(!value_has_url_credentials("http://proxy:8080"));
        assert!(!value_has_url_credentials("not a url @ all"));
        let current = sample();
        let incoming = "network.proxy_url = \"http://user:pass@proxy:8080\"\n\
                        wifi_key = \"hunter2\"\n\
                        family.child.sam.limit = 60\n\
                        personalization.theme = \"light\"\n";
        let preview = import_preview(&current, incoming).unwrap();
        assert_eq!(preview.changed, vec!["personalization.theme"]);
        assert_eq!(preview.refused.len(), 3);
        let mut c = sample();
        c.set(
            "network.proxy_url",
            ConfigValue::String("http://user:pass@proxy:8080".into()),
        );
        assert!(!export_text(&c).contains("pass@"));
    }

    #[test]
    fn chunk3_ext_values_refuse_control_tab_bidi() {
        let current = sample();
        for hostile in [
            "ext.gaming.mode = \"on\tforged=line\"",
            "ext.gaming.mode = \"on\u{202e}evil\"",
            "ext.gaming.mode = \"on\u{200b}evil\"",
            "personalization.theme = \"dark\u{2066}\"",
        ] {
            assert!(
                import_preview(&current, hostile).is_err(),
                "accepted hostile ext value: {hostile:?}"
            );
        }
        assert!(import_preview(&current, "ext.gaming.mode = \"on\"").is_ok());
    }

    #[test]
    fn chunk3_history_tail_and_sanitize() {
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("{i}\text.gaming.game_mode\ton\n"));
        }
        let entries = parse_history(&text);
        assert_eq!(entries.len(), MAX_HISTORY_ENTRIES * 4);
        assert_eq!(entries.first().unwrap().unix_secs, 1200);
        assert_eq!(entries.last().unwrap().unix_secs, 1999);
        let line = history_line(1, "ext.x\u{202e}y", "a\u{200b}b\u{feff}c");
        assert!(!line.contains('\u{202e}'));
        assert!(line.ends_with("\tabc"), "{line:?}");
    }

    #[test]
    fn chunk3_fold_and_picker_partial() {
        assert_eq!(fold("Straße"), "strasse");
        assert_eq!(fold("Œuvre"), "oeuvre");
        assert_eq!(fold("Æsop"), "aesop");
        assert_eq!(fold("Łódź"), "lodz");
        assert_eq!(fold("Đakovo"), "dakovo");
        assert_eq!(fold("Øresund"), "oresund");
        assert_eq!(
            language_picker_label("ja", "Japanese"),
            "Japanese (partial)"
        );
        assert_eq!(language_picker_label("de", "German"), "German");
        assert_eq!(language_picker_label_for_name("Hindi"), "Hindi (partial)");
        assert_eq!(language_picker_label_for_name("Spanish"), "Spanish");
        assert_eq!(language_picker_label_for_name("Klingon"), "Klingon");
    }

    #[test]
    fn chunk3_activation_carries_confirmation_page_anchor() {
        // Credential Manager is not admin but must confirm, and
        // its page/anchor survive activation.
        match activate_applet("credential-manager") {
            AppletActivation::OpenCategory {
                category,
                page,
                anchor,
                requires_confirmation,
            } => {
                assert_eq!(category, Category::Users);
                assert_eq!(page, "accounts");
                assert_eq!(anchor, "credentials");
                assert!(requires_confirmation);
            }
            other => panic!("credential-manager: {other:?}"),
        }
        // Admin sibling launch carries the flag.
        let services = activate_applet("services");
        assert!(services.requires_confirmation(), "{services:?}");
        // Non-admin applet does not.
        assert!(!activate_applet("display").requires_confirmation());
        // Every allowlisted page resolves to a category, and
        // the previously missing three land where the registry
        // hosts them.
        for page in applets::ALLOWED_PAGES {
            assert!(category_for_page(page).is_some(), "page {page}");
        }
        assert_eq!(
            category_for_page("multitasking"),
            Some(Category::Personalization)
        );
        assert_eq!(category_for_page("notifications"), Some(Category::Sound));
        assert_eq!(category_for_page("search"), Some(Category::Startup));
        // Anchor resolution: exact, segment, header fallback.
        let rows: Vec<String> = [
            "display.brightness",
            "ext.notifications.__header",
            "ext.notifications.notifications.dnd",
            "ext.accounts.__header",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(resolve_anchor_row(&rows, "notifications", "icons"), Some(1));
        assert_eq!(
            resolve_anchor_row(&rows, "notifications", "notifications.dnd"),
            Some(2)
        );
        assert_eq!(
            resolve_anchor_row(&rows, "accounts", "credentials"),
            Some(3)
        );
        assert_eq!(resolve_anchor_row(&rows, "nope", "x"), None);
    }

    fn import_roots(tag: &str) -> crate::settings_applet_backends::BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-import-resync-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn import_resync_plan_groups_affected_applet_modules_only() {
        // Pre-existing override for the same module rides along
        // (full override set, like a confirmed row write), core
        // and non-backend ext keys plan nothing, and sensitive
        // ext keys never plan even if a caller passes them.
        let mut current = Config::new();
        current.set(
            "ext.fonts.fonts.preview",
            ConfigValue::String("Crabby".into()),
        );
        let incoming = "personalization.theme = \"light\"\n\
                        ext.fonts.fonts.show_hidden = \"on\"\n\
                        ext.gaming.game_mode = \"on\"\n\
                        ext.advanced.env.show_system = \"on\"\n";
        let (merged, preview) = import_apply(&current, incoming).unwrap();
        let mut changed = preview.changed.clone();
        changed.push("ext.family.child.name".into());
        changed.push("ext.remote.remote.auth".into());
        let plan = import_applet_resync_plan(&merged, &changed);
        let modules: Vec<&str> = plan.iter().map(|p| p.module.as_str()).collect();
        assert_eq!(modules, vec!["advanced", "fonts"], "{plan:?}");
        let fonts = plan.iter().find(|p| p.module == "fonts").unwrap();
        assert_eq!(fonts.changed_keys, vec!["fonts.show_hidden"]);
        assert!(fonts
            .overrides
            .contains(&("fonts.show_hidden".into(), "on".into())));
        assert!(fonts
            .overrides
            .contains(&("fonts.preview".into(), "Crabby".into())));
        assert!(fonts.stored_only_keys.is_empty());
    }

    #[test]
    fn import_resync_applies_to_backend_state() {
        let roots = import_roots("apply");
        let current = Config::new();
        let (merged, preview) =
            import_apply(&current, "ext.fonts.fonts.show_hidden = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].ok, "{outcomes:?}");
        assert_eq!(outcomes[0].module, "fonts");
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt")).unwrap();
        assert!(state.contains("fonts.show_hidden=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_refuses_corrupt_backend_state() {
        // Fail-closed like reset/clear: corrupt state is never
        // overwritten, and the outcome says so instead of
        // claiming the import applied to the applet.
        let roots = import_roots("corrupt");
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let state_file = roots.state_dir.join("fonts.txt");
        std::fs::write(&state_file, "fonts.show_hidden=banana\n").unwrap();
        let current = Config::new();
        let (merged, preview) =
            import_apply(&current, "ext.fonts.fonts.show_hidden = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(!outcomes[0].ok, "{outcomes:?}");
        assert!(outcomes[0].note.contains("resync failed"), "{outcomes:?}");
        assert_eq!(
            std::fs::read_to_string(&state_file).unwrap(),
            "fonts.show_hidden=banana\n"
        );
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_no_applet_keys_is_noop_and_unmerged_is_honest() {
        let roots = import_roots("noop");
        let runner = crate::settings_backends::MockRunner::new();
        let os = crate::settings_personalization::OsKind::Other;
        let (merged, preview) =
            import_apply(&Config::new(), "personalization.theme = \"light\"\n").unwrap();
        let outcomes = resync_imported_applets_with(&roots, &merged, &preview.changed, &runner, os);
        assert!(outcomes.is_empty(), "{outcomes:?}");
        assert!(!roots.state_dir.exists());
        // A value the model parser does not accept stays
        // stored-only and the note says so.
        let (merged, preview) =
            import_apply(&Config::new(), "ext.fonts.fonts.nonexistent = \"on\"\n").unwrap();
        let outcomes = resync_imported_applets_with(&roots, &merged, &preview.changed, &runner, os);
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].note.contains("stored-only"), "{outcomes:?}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_non_string_and_action_keys_stay_stored_only() {
        // Overrides are strings; an imported bool under an
        // applet module and an action key must not be claimed
        // as backend-applied.
        let roots = import_roots("stored-only");
        let (merged, preview) = import_apply(
            &Config::new(),
            "ext.fonts.fonts.show_hidden = true\n\
             ext.fonts.host.apply = \"requested\"\n",
        )
        .unwrap();
        let plan = import_applet_resync_plan(&merged, &preview.changed);
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].changed_keys.is_empty(), "{plan:?}");
        assert_eq!(plan[0].stored_only_keys.len(), 2, "{plan:?}");
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].note.contains("stored-only"), "{outcomes:?}");
        assert!(!roots.state_dir.join("fonts.txt").exists());
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_resync_runs_host_executor_for_host_applet_modules() {
        let roots = import_roots("host");
        let (merged, preview) =
            import_apply(&Config::new(), "ext.advanced.env.show_system = \"on\"\n").unwrap();
        let runner = crate::settings_backends::MockRunner::new();
        let outcomes = resync_imported_applets_with(
            &roots,
            &merged,
            &preview.changed,
            &runner,
            crate::settings_personalization::OsKind::Other,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(outcomes[0].ok, "{outcomes:?}");
        assert!(outcomes[0].note.contains("host:"), "{outcomes:?}");
        let state = std::fs::read_to_string(roots.state_dir.join("advanced.txt")).unwrap();
        assert!(state.contains("env.show_system=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn import_system_batch_plan_names_core_and_host_steps_only() {
        // The gap this closes: core keys and host-page ext
        // overrides have no applet backend, so the resync
        // plans nothing for them — the system batch is their
        // only follow-through and previews must name it.
        // Stored-only keys and applet-backend keys plan no
        // batch step.
        let current = Config::new();
        let (merged, preview) = import_apply(
            &current,
            "power.sleep_min = 30\n\
             display.night_light = true\n\
             storage.sense = true\n\
             ext.gaming.gaming.game_mode.enabled = \"on\"\n\
             ext.fonts.fonts.show_hidden = \"on\"\n\
             personalization.theme = \"light\"\n\
             sound.volume_pct = 40\n",
        )
        .unwrap();
        let snap = settings::Snapshot::default();
        let plan = import_system_batch_plan(&snap, &current, &merged, &preview.changed);
        let ids: Vec<&str> = plan.iter().map(|s| s.id).collect();
        assert!(ids.contains(&"power.sleep"), "{plan:?}");
        assert!(ids.contains(&"display.night_light"), "{plan:?}");
        // Core host-surface key and non-applet host page.
        assert!(ids.contains(&"host.storage"), "{plan:?}");
        assert!(ids.contains(&"host.gaming"), "{plan:?}");
        // Round-2 host surface: volume has no precise core
        // plan, so the sound host executor is its follow-through.
        // power.sleep_min has one, so no duplicate host.power.
        assert!(ids.contains(&"host.sound"), "{plan:?}");
        assert!(!ids.contains(&"host.power"), "{plan:?}");
        assert_eq!(ids.len(), 5, "{plan:?}");
        assert!(
            plan.iter()
                .filter(|s| s.id.starts_with("host."))
                .all(|s| s.gated),
            "host surfaces are confirmation-gated: {plan:?}"
        );
        assert!(plan.iter().all(|s| s.unplannable.is_none()), "{plan:?}");
        // Theme-only import: no batch, nothing claimed.
        let (merged, preview) =
            import_apply(&current, "personalization.theme = \"light\"\n").unwrap();
        assert!(import_system_batch_plan(&snap, &current, &merged, &preview.changed).is_empty());
    }

    #[test]
    fn import_system_batch_refuses_corrupt_host_override_fail_closed() {
        // A corrupt gaming override (the resync never sees
        // gaming — no applet backend) must refuse its host
        // surface with zero commands run and report
        // stored-only, never a fake applied.
        use crate::settings_apply_engine::StepOutcome;
        let current = Config::new();
        let (merged, preview) = import_apply(
            &current,
            "ext.gaming.gaming.game_mode.enabled = \"banana\"\n",
        )
        .unwrap();
        let snap = settings::Snapshot::default();
        let runner = crate::settings_backends::MockRunner::new();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &preview.changed)
                .unwrap();
        assert_eq!(report.steps.len(), 1, "{report:?}");
        assert_eq!(report.steps[0].id, "host.gaming");
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::StoredOnly { .. }),
            "{report:?}"
        );
        assert!(
            runner.calls().is_empty(),
            "corrupt override ran commands: {:?}",
            runner.calls()
        );
    }

    #[test]
    fn import_system_batch_unplannable_core_row_is_stored_only() {
        // A core value no safe plan can be formed for (here an
        // option-shaped printer name a hand-edited document
        // could carry past import validation) is named in the plan
        // with the reason, stored-only in the report, and
        // nothing runs for it.
        use crate::settings_apply_engine::StepOutcome;
        let current = Config::new();
        let mut merged = Config::new();
        merged.set("printers.default", ConfigValue::String("-evil".into()));
        merged.set("printers.duplex", ConfigValue::Bool(true));
        let changed = vec![
            "printers.default".to_string(),
            "printers.duplex".to_string(),
        ];
        let snap = settings::Snapshot::default();
        let plan = import_system_batch_plan(&snap, &current, &merged, &changed);
        // printers.duplex is unplannable; printers.default has
        // no precise core plan, so the devices host executor is
        // named too (round-2 surface).
        assert_eq!(plan.len(), 2, "{plan:?}");
        assert_eq!(plan[0].id, "printers.duplex");
        assert!(plan[0].unplannable.is_some(), "{plan:?}");
        assert_eq!(plan[1].id, "host.devices");
        assert!(plan[1].gated, "{plan:?}");
        let runner = crate::settings_backends::MockRunner::new();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &changed).unwrap();
        assert_eq!(report.steps.len(), 2, "{report:?}");
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::StoredOnly { .. }),
            "{report:?}"
        );
        // The option-shaped printer name must never reach a
        // command line, whatever the host executor decides.
        assert!(
            runner
                .calls()
                .iter()
                .flatten()
                .all(|a| !a.contains("-evil")),
            "{:?}",
            runner.calls()
        );
        // No system keys: empty report, no commands, no claim.
        let calls_before = runner.calls().len();
        let (merged, preview) =
            import_apply(&current, "personalization.theme = \"light\"\n").unwrap();
        let report =
            run_import_system_batch_with(&runner, &snap, &current, &merged, &preview.changed)
                .unwrap();
        assert!(report.steps.is_empty(), "{report:?}");
        assert_eq!(runner.calls().len(), calls_before, "{:?}", runner.calls());
    }

    #[test]
    fn proof4_sensitive_key_spelling_variants() {
        for key in [
            "account.passcode",
            "account.pass_code",
            "sync.accessToken",
            "sync.clientSecret",
            "sync.passwords",
            "sync.tokens",
            "sync.password1",
            "accounts.sign_in",
            "accounts.signIn",
            "network.proxyUser",
        ] {
            assert!(is_sensitive_key(key), "{key} must be sensitive");
        }
        for key in ["keyboard.layout", "author.name", "shipping.method"] {
            assert!(!is_sensitive_key(key), "{key} must stay exportable");
        }
    }

    #[test]
    fn proof4_url_credentials_anywhere_in_value() {
        assert!(value_has_url_credentials(
            "mirror http://example.com then ftp://user:pass@host/x"
        ));
        assert!(value_has_url_credentials("//user:pass@host/x"));
        assert!(!value_has_url_credentials("http://example.com/@user"));
        // Array values cannot smuggle credentials past
        // export/import either.
        let mut c = Config::new();
        c.set(
            "network.mirrors",
            ConfigValue::Array(vec![ConfigValue::String("http://user:pass@host/x".into())]),
        );
        assert!(!export_text(&c).contains("pass@host"));
        let preview = import_preview(
            &Config::new(),
            "network.mirrors = [\"http://user:pass@host/x\"]\n",
        )
        .unwrap();
        assert_eq!(preview.refused, vec!["network.mirrors"]);
        assert!(preview.changed.is_empty());
    }

    #[test]
    fn proof4_history_bidi_id_and_planted_url_redacted() {
        // Sanitising strips the bidi char, turning the id
        // into a sensitive key; the value must be redacted
        // based on the sanitised id too.
        let line = history_line(42, "account.pass\u{200b}word", "hunter2");
        assert!(!line.contains("hunter2"), "{line}");
        let planted = "43\tnetwork.proxy\thttp://user:pass@host/x\n";
        let entries = parse_history(planted);
        assert_eq!(entries[0].value, REDACTED);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_sensitive_key_and_url_separator_variants() {
        assert!(
            is_sensitive_key("ext.account/password"),
            "slash-separated password missed"
        );
        assert!(is_sensitive_key("ext account password"));
        assert!(
            value_has_url_credentials("https://user:pass\t@host.example/"),
            "tab in authority laundered credentials"
        );
        assert!(
            value_has_url_credentials("https:\\\\user:pass@host.example/"),
            "backslash authority missed"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_spoof_holes_closed() {
        for c in [
            '\u{2065}',
            '\u{fff9}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{180b}',
            '\u{034f}',
        ] {
            assert!(is_bidi_or_zero_width(c), "{c:?} not treated as spoof");
        }
    }
}
