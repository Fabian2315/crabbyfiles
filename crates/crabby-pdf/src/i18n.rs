//! Chrome i18n (en/fr/de/es). Document content, metadata and
//! status detail prose stay verbatim; only shell labels localize.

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
        // An empty override is unset, not English: it must
        // not shadow LANG (matching crabby-media).
        for k in ["CRABBY_PDF_LOCALE", "LANG"] {
            if let Ok(v) = std::env::var(k) {
                if !v.trim().is_empty() {
                    return Self::parse(&v);
                }
            }
        }
        Self::En
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Es => "es",
        }
    }
}
pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    let i = match locale {
        Locale::En => 0,
        Locale::Fr => 1,
        Locale::De => 2,
        Locale::Es => 3,
    };
    let row: &[&str; 4] = match key {
        "open" => &["Open", "Ouvrir", "Öffnen", "Abrir"],
        "fit_page" => &["Fit page", "Page", "Seite", "Página"],
        "fit_width" => &["Fit width", "Largeur", "Breite", "Ancho"],
        "search" => &["Search", "Chercher", "Suchen", "Buscar"],
        "highlight" => &["Highlight", "Marquer", "Mark.", "Resaltar"],
        "note" => &["Note", "Note", "Notiz", "Nota"],
        "save" => &["Save", "Sauver", "Sichern", "Guardar"],
        "bake" => &["Bake", "Intégrer", "Einbetten", "Integrar"],
        "print" => &["Print", "Imprimer", "Drucken", "Imprimir"],
        "files" => &["Files", "Fichiers", "Dateien", "Archivos"],
        "pages" => &["Pages", "Pages", "Seiten", "Páginas"],
        "notes" => &["Notes", "Notes", "Notizen", "Notas"],
        "layers" => &["Layers", "Calques", "Ebenen", "Capas"],
        "no_results" => &[
            "No results",
            "Aucun résultat",
            "Keine Treffer",
            "Sin resultados",
        ],
        "attachments" => &["Attachments", "Pièces jointes", "Anhänge", "Adjuntos"],
        "properties" => &["Properties", "Propriétés", "Eigenschaften", "Propiedades"],
        "links" => &["Links", "Liens", "Links", "Enlaces"],
        "page" => &["Page", "Page", "Seite", "Página"],
        "close" => &["Close", "Fermer", "Schließen", "Cerrar"],
        "title" => &["Title", "Titre", "Titel", "Título"],
        "author" => &["Author", "Auteur", "Autor", "Autor"],
        "subject" => &["Subject", "Sujet", "Betreff", "Asunto"],
        "keywords" => &["Keywords", "Mots-clés", "Stichwörter", "Palabras clave"],
        "creator" => &["Creator", "Créateur", "Ersteller", "Creador"],
        "producer" => &["Producer", "Producteur", "Produzent", "Productor"],
        "created" => &["Created", "Créé", "Erstellt", "Creado"],
        "modified" => &["Modified", "Modifié", "Geändert", "Modificado"],
        "language" => &["Language", "Langue", "Sprache", "Idioma"],
        "format" => &["Format", "Format", "Format", "Formato"],
        "file_size" => &["File size", "Taille", "Dateigröße", "Tamaño"],
        "document" => &["Document", "Document", "Dokument", "Documento"],
        "export_text" => &[
            "Export text",
            "Exporter le texte",
            "Text exportieren",
            "Exportar texto",
        ],
        "rotate" => &["Rotate", "Pivoter", "Drehen", "Girar"],
        "undo" => &["Undo", "Annuler", "Rückgängig", "Deshacer"],
        "redo" => &["Redo", "Rétablir", "Wiederholen", "Rehacer"],
        "forms" => &["Forms", "Formulaires", "Formulare", "Formularios"],
        "organize" => &["Organize", "Organiser", "Ordnen", "Organizar"],
        "organize_pages" => &[
            "Organize pages",
            "Organiser les pages",
            "Seiten ordnen",
            "Organizar páginas",
        ],
        "move_up" => &["Move up", "Monter", "Nach oben", "Subir"],
        "move_down" => &["Move down", "Descendre", "Nach unten", "Bajar"],
        "duplicate" => &["Duplicate", "Dupliquer", "Duplizieren", "Duplicar"],
        "delete" => &["Delete", "Supprimer", "Löschen", "Eliminar"],
        "insert_blank" => &[
            "Insert blank",
            "Page blanche",
            "Leerseite",
            "Página en blanco",
        ],
        "save_copy" => &["Save copy", "Enregistrer", "Kopie sichern", "Guardar copia"],
        "reset" => &["Reset", "Réinitialiser", "Zurücksetzen", "Restablecer"],
        "blank_page" => &[
            "Blank page",
            "Page blanche",
            "Leerseite",
            "Página en blanco",
        ],
        // Security prompt (password dialog): the whole surface
        // localizes, including the accessible name, so a
        // non-English reader is never asked for a password in
        // a language they may not read.
        "password" => &["Password", "Mot de passe", "Passwort", "Contraseña"],
        "password_required" => &[
            "Password required",
            "Mot de passe requis",
            "Passwort erforderlich",
            "Contraseña requerida",
        ],
        "encrypted_pdf" => &[
            "Encrypted PDF",
            "PDF chiffré",
            "Verschlüsseltes PDF",
            "PDF cifrado",
        ],
        "unlock" => &["Unlock", "Déverrouiller", "Entsperren", "Desbloquear"],
        "cancel" => &["Cancel", "Annuler", "Abbrechen", "Cancelar"],
        "characters_entered" => &[
            "characters entered",
            "caractères saisis",
            "Zeichen eingegeben",
            "caracteres introducidos",
        ],
        "password_protected_detail" => &[
            "is password-protected. Enter its password to open it.",
            "est protégé par mot de passe. Saisissez son mot de passe pour l'ouvrir.",
            "ist passwortgeschützt. Geben Sie das Passwort ein, um es zu öffnen.",
            "está protegido con contraseña. Introduzca su contraseña para abrirlo.",
        ],
        "password_status" => &[
            "Password required. It is used once and never stored. Enter to unlock, Esc to cancel.",
            "Mot de passe requis. Il est utilisé une seule fois et jamais conservé. Entrée pour déverrouiller, Échap pour annuler.",
            "Passwort erforderlich. Es wird einmal verwendet und nie gespeichert. Eingabetaste zum Entsperren, Esc zum Abbrechen.",
            "Contraseña requerida. Se usa una vez y nunca se guarda. Intro para desbloquear, Esc para cancelar.",
        ],
        "wrong_password" => &[
            "Wrong password",
            "Mot de passe incorrect",
            "Falsches Passwort",
            "Contraseña incorrecta",
        ],
        "attempt" => &["attempt", "tentative", "Versuch", "intento"],
        "try_again_or_cancel" => &[
            "Check it and try again, or Cancel.",
            "Vérifiez-le et réessayez, ou Annuler.",
            "Prüfen Sie es und versuchen Sie es erneut, oder Abbrechen.",
            "Compruébela e inténtelo de nuevo, o Cancelar.",
        ],
        "password_never_stored" => &[
            "Used to open this document only - never stored, logged, or sent anywhere.",
            "Utilisé uniquement pour ouvrir ce document - jamais conservé, journalisé ou envoyé.",
            "Nur zum Öffnen dieses Dokuments - nie gespeichert, protokolliert oder gesendet.",
            "Solo para abrir este documento: nunca se guarda, registra ni envía.",
        ],
        "enter_unlock_esc_cancel" => &[
            "Enter to unlock - Esc to cancel",
            "Entrée pour déverrouiller - Échap pour annuler",
            "Eingabetaste zum Entsperren - Esc zum Abbrechen",
            "Intro para desbloquear - Esc para cancelar",
        ],
        "pdf_password" => &[
            "PDF password",
            "Mot de passe du PDF",
            "PDF-Passwort",
            "Contraseña del PDF",
        ],
        _ => return key,
    };
    row[i]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locales() {
        assert_eq!(Locale::parse("fr_CA"), Locale::Fr);
        assert_eq!(tr(Locale::De, "search"), "Suchen");
        assert_eq!(tr(Locale::Es, "unknown"), "unknown");
        for key in [
            "properties",
            "links",
            "close",
            "title",
            "author",
            "subject",
            "keywords",
            "creator",
            "producer",
            "created",
            "modified",
            "language",
            "format",
            "file_size",
            "document",
            "organize",
            "organize_pages",
            "move_up",
            "move_down",
            "duplicate",
            "delete",
            "insert_blank",
            "save_copy",
            "reset",
            "blank_page",
            "password",
            "password_required",
            "encrypted_pdf",
            "unlock",
            "cancel",
            "characters_entered",
            "password_protected_detail",
            "password_status",
            "wrong_password",
            "attempt",
            "try_again_or_cancel",
            "password_never_stored",
            "enter_unlock_esc_cancel",
            "pdf_password",
        ] {
            for locale in [Locale::Fr, Locale::De, Locale::Es] {
                assert_ne!(tr(locale, key), key, "{key} untranslated");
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
        assert_eq!(Locale::parse("french"), Locale::En);
        assert_eq!(Locale::parse("deutsch"), Locale::En);
        assert_eq!(Locale::parse("espanol"), Locale::En);
    }
}
