//! Chrome i18n (en/fr/de/es). Track metadata, codec names and
//! probe/status prose stay verbatim English — stated limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}
impl Locale {
    pub fn parse(s: &str) -> Self {
        // The language subtag must end at a boundary:
        // "fr_FR.UTF-8" is French, a word merely starting
        // with the code ("french", "deutsch") is not.
        let s = s.trim().to_ascii_lowercase();
        let boundary = s
            .as_bytes()
            .get(2)
            .is_none_or(|b| matches!(b, b'_' | b'-' | b'.' | b'@'));
        if !boundary {
            return Self::En;
        }
        match s.get(..2) {
            Some("fr") => Self::Fr,
            Some("de") => Self::De,
            Some("es") => Self::Es,
            _ => Self::En,
        }
    }
    pub fn from_env() -> Self {
        for k in ["CRABBY_MEDIA_LOCALE", "LANG"] {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    return Self::parse(&v);
                }
            }
        }
        Self::En
    }
    pub fn tr(self, key: &str) -> &'static str {
        let row = KEYS.iter().find(|r| r.0 == key);
        match row {
            Some(r) => match self {
                Self::En => r.1,
                Self::Fr => r.2,
                Self::De => r.3,
                Self::Es => r.4,
            },
            None => "?",
        }
    }
}
const KEYS: &[(&str, &str, &str, &str, &str)] = &[
    ("browse", "BROWSE", "PARCOURIR", "STÖBERN", "EXPLORAR"),
    (
        "library",
        "Library",
        "Bibliothèque",
        "Bibliothek",
        "Biblioteca",
    ),
    ("songs", "Songs", "Morceaux", "Titel", "Canciones"),
    ("videos", "Videos", "Vidéos", "Videos", "Vídeos"),
    ("albums", "Albums", "Albums", "Alben", "Álbumes"),
    ("artists", "Artists", "Artistes", "Künstler", "Artistas"),
    (
        "playlists",
        "Playlists",
        "Listes de lecture",
        "Wiedergabelisten",
        "Listas",
    ),
    (
        "recent",
        "Recently played",
        "Récents",
        "Zuletzt gespielt",
        "Recientes",
    ),
    (
        "smart",
        "Smart playlists",
        "Listes auto",
        "Intelligente Listen",
        "Listas inteligentes",
    ),
    (
        "search",
        "Search title, artist, album (Ctrl+F)",
        "Rechercher titre, artiste, album (Ctrl+F)",
        "Titel, Künstler, Album suchen (Strg+F)",
        "Buscar título, artista, álbum (Ctrl+F)",
    ),
    (
        "search_short",
        "Search title or artist",
        "Rechercher titre ou artiste",
        "Titel oder Künstler suchen",
        "Buscar título o artista",
    ),
    (
        "search_focus",
        "Type to search - Esc clears",
        "Tapez pour rechercher - Échap efface",
        "Tippen zum Suchen - Esc löscht",
        "Escribe para buscar - Esc borra",
    ),
    (
        "queue_empty",
        "Queue is empty",
        "File d'attente vide",
        "Warteschlange leer",
        "La cola está vacía",
    ),
    ("demo", "DEMO DATA", "DÉMO", "DEMO", "DEMO"),
    ("light", "Light", "Clair", "Hell", "Claro"),
    ("dark", "Dark", "Sombre", "Dunkel", "Oscuro"),
    ("glass", "Glass", "Verre", "Glas", "Cristal"),
    ("play", "Play", "Lire", "Abspielen", "Reproducir"),
    (
        "play_next",
        "Play next",
        "Lire ensuite",
        "Als nächstes",
        "Reproducir siguiente",
    ),
    ("remove", "Remove", "Retirer", "Entfernen", "Quitar"),
    (
        "new_playlist",
        "New playlist",
        "Nouvelle liste",
        "Neue Liste",
        "Nueva lista",
    ),
    (
        "next_playlist",
        "Next playlist",
        "Liste suivante",
        "Nächste Liste",
        "Lista siguiente",
    ),
    (
        "add_to_playlist",
        "Add to playlist",
        "Ajouter à la liste",
        "Zur Liste",
        "Añadir a lista",
    ),
    ("title", "Title", "Titre", "Titel", "Título"),
    ("artist", "Artist", "Artiste", "Künstler", "Artista"),
    ("album", "Album", "Album", "Album", "Álbum"),
    ("time", "Time", "Durée", "Dauer", "Duración"),
    (
        "nothing_here",
        "Nothing here yet.",
        "Rien ici pour l'instant.",
        "Noch nichts hier.",
        "Nada por aquí todavía.",
    ),
    (
        "empty_playlists_hint",
        "Add tracks with Add to playlist from any view.",
        "Ajoutez des morceaux depuis n'importe quelle vue.",
        "Fügen Sie Titel aus jeder Ansicht hinzu.",
        "Añade pistas desde cualquier vista.",
    ),
    (
        "empty_add_folder",
        "Add a folder: crabby-media ~/Music",
        "Ajoutez un dossier : crabby-media ~/Music",
        "Ordner hinzufügen: crabby-media ~/Music",
        "Añade una carpeta: crabby-media ~/Music",
    ),
    (
        "empty_no_matches",
        "No matches - Esc clears the search.",
        "Aucun résultat - Échap efface la recherche.",
        "Keine Treffer - Esc löscht die Suche.",
        "Sin resultados - Esc borra la búsqueda.",
    ),
    (
        "up_next",
        "Up next",
        "À suivre",
        "Als nächstes",
        "A continuación",
    ),
    ("shuffle", "SHUFFLE", "ALÉATOIRE", "ZUFALL", "ALEATORIO"),
    (
        "subtitles",
        "Subtitles",
        "Sous-titres",
        "Untertitel",
        "Subtítulos",
    ),
    (
        "settings",
        "Settings",
        "Réglages",
        "Einstellungen",
        "Ajustes",
    ),
    (
        "settings_hint",
        "Up/Down select - Left/Right adjust - changes apply and save immediately",
        "Haut/Bas choisir - Gauche/Droite régler - effet immédiat",
        "Auf/Ab wählen - Links/Rechts ändern - sofort wirksam",
        "Arriba/Abajo elegir - Izquierda/Derecha ajustar - efecto inmediato",
    ),
    (
        "set_speed",
        "Playback speed",
        "Vitesse de lecture",
        "Wiedergabegeschwindigkeit",
        "Velocidad",
    ),
    (
        "set_crossfade",
        "Crossfade",
        "Enchaînement",
        "Überblendung",
        "Fundido",
    ),
    (
        "set_gapless",
        "Gapless playback",
        "Lecture sans pause",
        "Lückenlose Wiedergabe",
        "Sin pausa",
    ),
    (
        "set_normalize",
        "Loudness normalization",
        "Normalisation du volume",
        "Lautstärke-Normalisierung",
        "Normalización",
    ),
    (
        "set_eq",
        "Equalizer preset",
        "Préréglage égaliseur",
        "Equalizer-Preset",
        "Ecualizador",
    ),
    (
        "set_sleep",
        "Sleep timer",
        "Minuterie sommeil",
        "Schlaftimer",
        "Temporizador",
    ),
    (
        "set_sub_lang",
        "Subtitle language",
        "Langue des sous-titres",
        "Untertitelsprache",
        "Idioma de subtítulos",
    ),
    (
        "set_sub_scale",
        "Subtitle size",
        "Taille des sous-titres",
        "Untertitelgröße",
        "Tamaño de subtítulos",
    ),
    (
        "set_resume",
        "Resume on launch",
        "Reprendre au lancement",
        "Beim Start fortsetzen",
        "Reanudar al abrir",
    ),
    (
        "set_autoplay",
        "Autoplay on launch",
        "Lecture auto au lancement",
        "Autoplay beim Start",
        "Reproducción automática",
    ),
    (
        "set_sink",
        "Output sink",
        "Sortie audio",
        "Audioausgabe",
        "Salida de audio",
    ),
    (
        "set_seek_step",
        "Seek step",
        "Pas de saut",
        "Sprungschritt",
        "Paso de salto",
    ),
    ("on", "On", "Activé", "Ein", "Activado"),
    ("off", "Off", "Désactivé", "Aus", "Desactivado"),
    (
        "no_subtitles",
        "No subtitle tracks found",
        "Aucune piste de sous-titres",
        "Keine Untertitelspuren gefunden",
        "No se encontraron subtítulos",
    ),
];
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_complete_and_parse() {
        for r in KEYS {
            assert!(!r.1.is_empty() && !r.2.is_empty() && !r.3.is_empty() && !r.4.is_empty());
        }
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Locale::Fr);
        assert_eq!(Locale::parse("de"), Locale::De);
        assert_eq!(Locale::parse("xx"), Locale::En);
        assert_eq!(Locale::Fr.tr("library"), "Bibliothèque");
        // Every key the GUI asks for resolves (never "?").
        for key in [
            "browse",
            "library",
            "songs",
            "videos",
            "albums",
            "artists",
            "playlists",
            "recent",
            "smart",
            "search",
            "search_short",
            "search_focus",
            "queue_empty",
            "demo",
            "light",
            "dark",
            "glass",
            "play",
            "play_next",
            "remove",
            "new_playlist",
            "next_playlist",
            "add_to_playlist",
            "title",
            "artist",
            "album",
            "time",
            "nothing_here",
            "empty_playlists_hint",
            "empty_add_folder",
            "empty_no_matches",
            "up_next",
            "shuffle",
            "subtitles",
            "no_subtitles",
            "settings",
            "settings_hint",
            "set_speed",
            "set_crossfade",
            "set_gapless",
            "set_normalize",
            "set_eq",
            "set_sleep",
            "set_sub_lang",
            "set_sub_scale",
            "set_resume",
            "set_autoplay",
            "set_sink",
            "set_seek_step",
            "on",
            "off",
        ] {
            for locale in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
                assert_ne!(locale.tr(key), "?", "{key}");
            }
        }
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_locale_parse_needs_a_language_boundary() {
        assert_eq!(Locale::parse(" fr_FR.UTF-8 "), Locale::Fr);
        assert_eq!(Locale::parse("de-DE"), Locale::De);
        // A word merely starting with a language code is not
        // that locale.
        assert_eq!(Locale::parse("french"), Locale::En);
        assert_eq!(Locale::parse("deutsch"), Locale::En);
        assert_eq!(Locale::parse("espanol"), Locale::En);
        assert_eq!(Locale::parse("frx"), Locale::En);
    }
}
