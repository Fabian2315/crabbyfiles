//! Mail UI string catalog: English source strings with
//! Spanish, French and German translations for the window
//! chrome (header, folders, filters, reading-pane actions,
//! compose, smart panel, account switcher). Status/error
//! detail from the sync engine stays English for now and is
//! labelled as such in docs/CRABBY_MAIL.md — a partial catalog
//! that is honest beats machine-mangled error text.
//!
//! Locale resolution: `--locale` (strict; unsupported tags
//! error), then `CRABBY_LOCALE`, then `LC_ALL`/`LANG`, reduced
//! to the primary language subtag. Unknown env locales fall
//! back to English. No network, no files: the catalog is
//! compiled in, like the rest of the suite.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Es,
    Fr,
    De,
}

impl Locale {
    pub fn from_tag(tag: &str) -> Locale {
        let primary = tag
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "es" => Locale::Es,
            "fr" => Locale::Fr,
            "de" => Locale::De,
            _ => Locale::En,
        }
    }

    /// Strict parse for `--locale`: `None` for an unsupported
    /// language, so a typo errors (exit 2) instead of silently
    /// falling back to English. Env vars stay lenient
    /// (`from_tag`), matching POSIX locale behaviour.
    pub fn try_from_tag(tag: &str) -> Option<Locale> {
        let primary = tag
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "es" => Some(Locale::Es),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            _ => None,
        }
    }

    pub fn from_env() -> Locale {
        for var in ["CRABBY_LOCALE", "LC_ALL", "LANG"] {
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
            Locale::Es => "es",
            Locale::Fr => "fr",
            Locale::De => "de",
        }
    }
}

/// One catalog row: (key, en, es, fr, de).
const CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    (
        "new_mail",
        "New mail",
        "Correo nuevo",
        "Nouveau message",
        "Neue E-Mail",
    ),
    (
        "sync_now",
        "Sync now",
        "Sincronizar",
        "Synchroniser",
        "Synchronisieren",
    ),
    (
        "syncing",
        "Syncing...",
        "Sincronizando...",
        "Synchronisation...",
        "Synchronisiert...",
    ),
    ("pgp_sign", "Sign (PGP)", "Firmar (PGP)", "Signer (PGP)", "Signieren (PGP)"),
    (
        "pgp_encrypt",
        "Encrypt (PGP)",
        "Cifrar (PGP)",
        "Chiffrer (PGP)",
        "Verschlüsseln (PGP)",
    ),
    (
        "pgp_reveal",
        "Show decrypted text",
        "Mostrar texto descifrado",
        "Afficher le texte déchiffré",
        "Entschlüsselten Text zeigen",
    ),
    (
        "pgp_hide",
        "Hide decrypted text",
        "Ocultar texto descifrado",
        "Masquer le texte déchiffré",
        "Entschlüsselten Text verbergen",
    ),
    ("account", "Account", "Cuenta", "Compte", "Konto"),
    ("accounts", "Accounts", "Cuentas", "Comptes", "Konten"),
    (
        "add_account",
        "Add account",
        "Añadir cuenta",
        "Ajouter un compte",
        "Konto hinzufügen",
    ),
    (
        "edit_account",
        "Edit current account",
        "Editar cuenta actual",
        "Modifier le compte actuel",
        "Aktuelles Konto bearbeiten",
    ),
    (
        "search_mail",
        "Search mail",
        "Buscar correo",
        "Rechercher",
        "E-Mail suchen",
    ),
    ("folders", "FOLDERS", "CARPETAS", "DOSSIERS", "ORDNER"),
    ("inbox", "Inbox", "Recibidos", "Réception", "Posteingang"),
    ("outbox", "Outbox", "Salida", "Envoi", "Postausgang"),
    ("sent", "Sent", "Enviados", "Envoyés", "Gesendet"),
    ("drafts", "Drafts", "Borradores", "Brouillons", "Entwürfe"),
    ("trash", "Trash", "Papelera", "Corbeille", "Papierkorb"),
    ("spam", "Spam", "Spam", "Indésirables", "Spam"),
    ("archive", "Archive", "Archivo", "Archives", "Archiv"),
    ("all", "All", "Todo", "Tous", "Alle"),
    ("unread", "Unread", "No leídos", "Non lus", "Ungelesen"),
    ("flagged", "Flagged", "Marcados", "Marqués", "Markiert"),
    ("reply", "Reply", "Responder", "Répondre", "Antworten"),
    (
        "forward",
        "Forward",
        "Reenviar",
        "Transférer",
        "Weiterleiten",
    ),
    ("flag", "Flag", "Marcar", "Marquer", "Markieren"),
    (
        "to_inbox",
        "To Inbox",
        "A Recibidos",
        "Vers Réception",
        "In Posteingang",
    ),
    ("delete", "Delete", "Eliminar", "Supprimer", "Löschen"),
    (
        "confirm",
        "Confirm?",
        "¿Confirmar?",
        "Confirmer ?",
        "Bestätigen?",
    ),
    (
        "edit_draft",
        "Edit draft",
        "Editar borrador",
        "Modifier le brouillon",
        "Entwurf bearbeiten",
    ),
    (
        "mark_read",
        "Mark read",
        "Marcar leído",
        "Marquer lu",
        "Als gelesen",
    ),
    (
        "mark_unread",
        "Mark unread",
        "Marcar no leído",
        "Marquer non lu",
        "Als ungelesen",
    ),
    (
        "export_eml",
        "Export .eml",
        "Exportar .eml",
        "Exporter .eml",
        ".eml exportieren",
    ),
    (
        "export_mbox",
        "Export folder (mbox)",
        "Exportar carpeta (mbox)",
        "Exporter le dossier (mbox)",
        "Ordner exportieren (mbox)",
    ),
    (
        "import_mail",
        "Import .eml / mbox",
        "Importar .eml / mbox",
        "Importer .eml / mbox",
        ".eml / mbox importieren",
    ),
    (
        "unsubscribe",
        "Unsubscribe",
        "Cancelar suscripción",
        "Se désabonner",
        "Abmelden",
    ),
    ("accept", "Accept", "Aceptar", "Accepter", "Zusagen"),
    (
        "tentative",
        "Tentative",
        "Quizás",
        "Peut-être",
        "Vorbehaltlich",
    ),
    ("decline", "Decline", "Rechazar", "Refuser", "Absagen"),
    (
        "calendar_invite",
        "Calendar invite",
        "Invitación de calendario",
        "Invitation calendrier",
        "Kalendereinladung",
    ),
    (
        "smart_folders",
        "Smart folders & snooze",
        "Carpetas inteligentes",
        "Dossiers intelligents",
        "Intelligente Ordner",
    ),
    (
        "select_message",
        "Select a message to read it",
        "Selecciona un mensaje para leerlo",
        "Sélectionnez un message",
        "Nachricht zum Lesen auswählen",
    ),
    (
        "no_subject",
        "(no subject)",
        "(sin asunto)",
        "(sans objet)",
        "(kein Betreff)",
    ),
    (
        "demo_data",
        "Demo data - local only",
        "Datos de demostración - solo local",
        "Données démo - local uniquement",
        "Demodaten - nur lokal",
    ),
    ("light", "Light", "Claro", "Clair", "Hell"),
    ("dark", "Dark", "Oscuro", "Sombre", "Dunkel"),
    ("glass", "Glass", "Cristal", "Verre", "Glas"),
    ("discard", "Discard", "Descartar", "Ignorer", "Verwerfen"),
    (
        "save_draft",
        "Save draft",
        "Guardar borrador",
        "Enregistrer",
        "Entwurf speichern",
    ),
    (
        "queue_send",
        "Queue to send",
        "Poner en cola",
        "Mettre en file",
        "In Warteschlange",
    ),
    ("attach", "Attach", "Adjuntar", "Joindre", "Anhängen"),
    ("undo", "Undo", "Deshacer", "Annuler", "Rückgängig"),
    (
        "send_now",
        "Send now",
        "Enviar ahora",
        "Envoyer",
        "Jetzt senden",
    ),
    (
        "rules_toggle",
        "RULES - CLICK TO TOGGLE",
        "REGLAS - CLIC PARA CAMBIAR",
        "RÈGLES - CLIQUER POUR BASCULER",
        "REGELN - KLICKEN ZUM UMSCHALTEN",
    ),
    ("current", "current", "actual", "actuel", "aktuell"),
    ("close", "Close", "Cerrar", "Fermer", "Schließen"),
    ("cancel", "Cancel", "Cancelar", "Annuler", "Abbrechen"),
    ("save", "Save", "Guardar", "Enregistrer", "Speichern"),
    (
        "save_sync",
        "Save + Sync",
        "Guardar + Sincronizar",
        "Enregistrer + Synchroniser",
        "Speichern + Synchronisieren",
    ),
    (
        "new_message",
        "New message",
        "Mensaje nuevo",
        "Nouveau message",
        "Neue Nachricht",
    ),
    ("subject", "Subject", "Asunto", "Objet", "Betreff"),
    ("optional", "Optional", "Opcional", "Facultatif", "Optional"),
    (
        "hidden_recipients",
        "Hidden recipients (envelope only)",
        "Destinatarios ocultos (solo sobre)",
        "Destinataires masqués (enveloppe)",
        "Versteckte Empfänger (nur Umschlag)",
    ),
    (
        "write_message",
        "Write your message...",
        "Escribe tu mensaje...",
        "Écrivez votre message...",
        "Nachricht schreiben...",
    ),
    (
        "attach_path",
        "Path to a file, then Attach",
        "Ruta de un archivo y Adjuntar",
        "Chemin d'un fichier, puis Joindre",
        "Dateipfad, dann Anhängen",
    ),
    (
        "empty_smart_title",
        "Nothing matches",
        "Sin coincidencias",
        "Aucun résultat",
        "Keine Treffer",
    ),
    (
        "empty_smart_sub",
        "This smart folder is empty right now.",
        "Esta carpeta inteligente está vacía.",
        "Ce dossier intelligent est vide.",
        "Dieser intelligente Ordner ist leer.",
    ),
    (
        "empty_search_title",
        "No matches",
        "Sin resultados",
        "Aucun résultat",
        "Keine Treffer",
    ),
    (
        "empty_search_sub",
        "Try a different search.",
        "Prueba otra búsqueda.",
        "Essayez une autre recherche.",
        "Andere Suche versuchen.",
    ),
    (
        "empty_filter_title",
        "Nothing here",
        "Nada aquí",
        "Rien ici",
        "Nichts hier",
    ),
    (
        "empty_filter_sub",
        "No messages match this filter.",
        "Ningún mensaje coincide con este filtro.",
        "Aucun message ne correspond à ce filtre.",
        "Keine Nachrichten für diesen Filter.",
    ),
    (
        "empty_folder_title",
        "This folder is empty",
        "Esta carpeta está vacía",
        "Ce dossier est vide",
        "Dieser Ordner ist leer",
    ),
    (
        "empty_folder_sub",
        "Messages you file here will appear in this list.",
        "Los mensajes que archives aquí aparecerán en esta lista.",
        "Les messages classés ici apparaîtront dans cette liste.",
        "Hier abgelegte Nachrichten erscheinen in dieser Liste.",
    ),
    ("health", "Health", "Estado", "État", "Status"),
    (
        "messages_count",
        "Messages",
        "Mensajes",
        "Messages",
        "Nachrichten",
    ),
    (
        "outbox_failed",
        "Outbox failed",
        "Salida fallida",
        "Envoi échoué",
        "Postausgang fehlgeschlagen",
    ),
    (
        "pending_changes",
        "Pending changes",
        "Cambios pendientes",
        "Modifications en attente",
        "Ausstehende Änderungen",
    ),
    (
        "attachment_too_large",
        "Attachment too large",
        "Adjunto demasiado grande",
        "Pièce jointe trop grande",
        "Anhang zu groß",
    ),
    (
        "too_many_recipients",
        "Too many recipients",
        "Demasiados destinatarios",
        "Trop de destinataires",
        "Zu viele Empfänger",
    ),
    (
        "duplicate_recipient",
        "Duplicate recipient",
        "Destinatario duplicado",
        "Destinataire en double",
        "Doppelter Empfänger",
    ),
    (
        "rule_from_domain",
        "From domain",
        "Dominio del remitente",
        "Domaine de l'expéditeur",
        "Absenderdomain",
    ),
    (
        "rule_label",
        "Label contains",
        "Etiqueta contiene",
        "Étiquette contient",
        "Label enthält",
    ),
    (
        "rule_attachment_name",
        "Attachment name contains",
        "Nombre de adjunto contiene",
        "Nom de pièce jointe contient",
        "Anhangname enthält",
    ),
    (
        "send_later",
        "Send later",
        "Enviar más tarde",
        "Envoyer plus tard",
        "Später senden",
    ),
    (
        "scheduled",
        "Scheduled",
        "Programados",
        "Programmés",
        "Geplant",
    ),
    (
        "follow_up",
        "Follow up if no reply",
        "Recordar si no hay respuesta",
        "Relancer sans réponse",
        "Erinnern, falls keine Antwort",
    ),
    (
        "follow_up_due",
        "No reply yet",
        "Aún sin respuesta",
        "Pas encore de réponse",
        "Noch keine Antwort",
    ),
    (
        "block_sender",
        "Block sender",
        "Bloquear remitente",
        "Bloquer l'expéditeur",
        "Absender blockieren",
    ),
    (
        "allow_sender",
        "Allow sender",
        "Permitir remitente",
        "Autoriser l'expéditeur",
        "Absender erlauben",
    ),
    (
        "blocked_senders",
        "Blocked senders",
        "Remitentes bloqueados",
        "Expéditeurs bloqués",
        "Blockierte Absender",
    ),
    (
        "duplicates",
        "Possible duplicates",
        "Posibles duplicados",
        "Doublons possibles",
        "Mögliche Duplikate",
    ),
    (
        "cancel_scheduled",
        "Cancel scheduled send",
        "Cancelar envío programado",
        "Annuler l'envoi programmé",
        "Geplanten Versand abbrechen",
    ),
    (
        "rule_archive",
        "Move to Archive",
        "Mover a Archivo",
        "Vers Archives",
        "In Archiv verschieben",
    ),
    (
        "rule_mark_unread",
        "Mark unread",
        "Marcar no leído",
        "Marquer non lu",
        "Als ungelesen markieren",
    ),
    (
        "rule_unflag",
        "Unflag",
        "Quitar marca",
        "Retirer le marqueur",
        "Markierung entfernen",
    ),
    (
        "search_limit",
        "Showing first results",
        "Mostrando primeros resultados",
        "Premiers résultats affichés",
        "Erste Ergebnisse werden gezeigt",
    ),
    (
        "draft_too_large",
        "Draft too large",
        "Borrador demasiado grande",
        "Brouillon trop grand",
        "Entwurf zu groß",
    ),
    (
        "queue_failed",
        "Queued message failed",
        "Mensaje en cola fallido",
        "Message en file échoué",
        "Warteschlangennachricht fehlgeschlagen",
    ),
    (
        "retry",
        "Retry",
        "Reintentar",
        "Réessayer",
        "Erneut versuchen",
    ),
    (
        "attachment_name",
        "Attachment name",
        "Nombre del adjunto",
        "Nom de la pièce jointe",
        "Anhangname",
    ),
    (
        "sender_domain",
        "Sender domain",
        "Dominio del remitente",
        "Domaine de l'expéditeur",
        "Absenderdomain",
    ),
    (
        "date_before",
        "Date before",
        "Fecha anterior a",
        "Date avant",
        "Datum vor",
    ),
    (
        "date_after",
        "Date after",
        "Fecha posterior a",
        "Date après",
        "Datum nach",
    ),
    (
        "export_too_large",
        "Export too large",
        "Exportación demasiado grande",
        "Export trop grand",
        "Export zu groß",
    ),
    (
        "import_too_large",
        "Import too large",
        "Importación demasiado grande",
        "Import trop grand",
        "Import zu groß",
    ),
    (
        "invalid_address",
        "Invalid address",
        "Dirección no válida",
        "Adresse invalide",
        "Ungültige Adresse",
    ),
    (
        "no_recipients",
        "Add at least one recipient",
        "Añade al menos un destinatario",
        "Ajoutez au moins un destinataire",
        "Mindestens einen Empfänger hinzufügen",
    ),
    (
        "subject_too_long",
        "Subject too long",
        "Asunto demasiado largo",
        "Objet trop long",
        "Betreff zu lang",
    ),
    (
        "body_too_large",
        "Message body too large",
        "Cuerpo demasiado grande",
        "Corps trop grand",
        "Nachrichtentext zu groß",
    ),
    ("rules", "Rules", "Reglas", "Règles", "Regeln"),
    ("enabled", "Enabled", "Activado", "Activé", "Aktiviert"),
    (
        "disabled",
        "Disabled",
        "Desactivado",
        "Désactivé",
        "Deaktiviert",
    ),
    ("snooze", "Snooze", "Posponer", "Reporter", "Zurückstellen"),
    (
        "archive_message",
        "Archive message",
        "Archivar mensaje",
        "Archiver le message",
        "Nachricht archivieren",
    ),
    (
        "mark_all_read",
        "Mark all read",
        "Marcar todo leído",
        "Tout marquer lu",
        "Alle als gelesen markieren",
    ),
    (
        "empty_trash",
        "Empty Trash",
        "Vaciar Papelera",
        "Vider la corbeille",
        "Papierkorb leeren",
    ),
    (
        "message_count",
        "{count} messages",
        "{count} mensajes",
        "{count} messages",
        "{count} Nachrichten",
    ),
    (
        "unread_count",
        "{count} unread",
        "{count} no leídos",
        "{count} non lus",
        "{count} ungelesen",
    ),
    // Leap-8 sender authentication (SPF/DKIM/DMARC verdicts).
    (
        "auth_verified",
        "Sender verified",
        "Remitente verificado",
        "Expéditeur vérifié",
        "Absender verifiziert",
    ),
    (
        "auth_caution",
        "Sender not fully verified",
        "Remitente no verificado por completo",
        "Expéditeur pas entièrement vérifié",
        "Absender nicht vollständig verifiziert",
    ),
    (
        "auth_failed",
        "Sender verification failed",
        "La verificación del remitente falló",
        "Échec de la vérification de l'expéditeur",
        "Absenderprüfung fehlgeschlagen",
    ),
    (
        "auth_unknown",
        "Sender verification unknown",
        "Verificación del remitente desconocida",
        "Vérification de l'expéditeur inconnue",
        "Absenderprüfung unbekannt",
    ),
    (
        "auth_banner_failed",
        "This message failed sender verification - it may not really be from the address shown. Do not follow links or open attachments unless you expected it.",
        "Este mensaje no superó la verificación del remitente: puede que no sea de la dirección mostrada. No sigas enlaces ni abras adjuntos salvo que lo esperaras.",
        "Ce message a échoué à la vérification de l'expéditeur : il peut ne pas venir de l'adresse affichée. Ne suivez pas les liens et n'ouvrez pas les pièces jointes sauf si vous l'attendiez.",
        "Diese Nachricht hat die Absenderprüfung nicht bestanden - sie stammt möglicherweise nicht von der angezeigten Adresse. Folgen Sie keinen Links und öffnen Sie keine Anhänge, wenn Sie sie nicht erwartet haben.",
    ),
    (
        "safety_banner_caution",
        "Check this message carefully - it has risky attachments, links or sender signals.",
        "Revisa este mensaje con cuidado: tiene adjuntos, enlaces o señales del remitente de riesgo.",
        "Examinez ce message avec soin : pièces jointes, liens ou signaux d'expéditeur risqués.",
        "Prüfen Sie diese Nachricht sorgfältig - riskante Anhänge, Links oder Absendersignale.",
    ),
    (
        "safety_banner_dangerous",
        "Dangerous message - do not open its attachments or follow its links unless you expected it.",
        "Mensaje peligroso: no abras sus adjuntos ni sigas sus enlaces salvo que lo esperaras.",
        "Message dangereux : n'ouvrez pas ses pièces jointes et ne suivez pas ses liens sauf si vous l'attendiez.",
        "Gefährliche Nachricht - öffnen Sie keine Anhänge und folgen Sie keinen Links, wenn Sie sie nicht erwartet haben.",
    ),
    (
        "safety_details_show",
        "Show safety details",
        "Mostrar detalles de seguridad",
        "Afficher les détails de sécurité",
        "Sicherheitsdetails zeigen",
    ),
    (
        "safety_details_hide",
        "Hide safety details",
        "Ocultar detalles de seguridad",
        "Masquer les détails de sécurité",
        "Sicherheitsdetails verbergen",
    ),
    (
        "mailbox_quota",
        "Mailbox quota",
        "Cuota del buzón",
        "Quota de la boîte",
        "Postfachkontingent",
    ),
    (
        "quota_unknown",
        "not reported by the server yet",
        "el servidor aún no lo informa",
        "pas encore signalé par le serveur",
        "vom Server noch nicht gemeldet",
    ),
    (
        "quota_stale",
        "stale, from an earlier sync",
        "antiguo, de una sincronización anterior",
        "ancien, d'une synchronisation précédente",
        "veraltet, aus einer früheren Synchronisierung",
    ),
    (
        "jmap_session_url",
        "JMAP session URL (blank = derive from email domain)",
        "URL de sesión JMAP (vacío = derivar del dominio)",
        "URL de session JMAP (vide = déduire du domaine)",
        "JMAP-Sitzungs-URL (leer = aus E-Mail-Domain ableiten)",
    ),
    (
        "jmap_username",
        "JMAP username (blank = email)",
        "Usuario JMAP (vacío = correo)",
        "Nom d'utilisateur JMAP (vide = e-mail)",
        "JMAP-Benutzername (leer = E-Mail)",
    ),
    (
        "jmap_auth",
        "JMAP authentication",
        "Autenticación JMAP",
        "Authentification JMAP",
        "JMAP-Authentifizierung",
    ),
    (
        "jmap_bearer",
        "Bearer token",
        "Token Bearer",
        "Jeton Bearer",
        "Bearer-Token",
    ),
    (
        "jmap_basic",
        "Basic (app password)",
        "Basic (contraseña de aplicación)",
        "Basic (mot de passe d'application)",
        "Basic (App-Passwort)",
    ),
    (
        "jmap_token",
        "Bearer token (never written to the mailbox file)",
        "Token Bearer (nunca se guarda en el archivo del buzón)",
        "Jeton Bearer (jamais écrit dans le fichier de boîte)",
        "Bearer-Token (wird nie in die Postfachdatei geschrieben)",
    ),
    (
        "jmap_app_password",
        "App password (never written to the mailbox file)",
        "Contraseña de aplicación (nunca se guarda en el archivo del buzón)",
        "Mot de passe d'application (jamais écrit dans le fichier de boîte)",
        "App-Passwort (wird nie in die Postfachdatei geschrieben)",
    ),
    (
        "jmap_endpoint_note",
        "HTTPS only. Requests stay on the session endpoints the server declares.",
        "Solo HTTPS. Las peticiones permanecen en los extremos de sesión que declara el servidor.",
        "HTTPS uniquement. Les requêtes restent sur les points de session déclarés par le serveur.",
        "Nur HTTPS. Anfragen bleiben auf den vom Server deklarierten Sitzungsendpunkten.",
    ),
    (
        "vacation_reply",
        "Vacation reply",
        "Respuesta de vacaciones",
        "Réponse d'absence",
        "Abwesenheitsantwort",
    ),
    (
        "vacation_on",
        "Vacation reply: on",
        "Respuesta de vacaciones: activada",
        "Réponse d'absence : activée",
        "Abwesenheitsantwort: an",
    ),
    (
        "vacation_off",
        "Vacation reply: off",
        "Respuesta de vacaciones: desactivada",
        "Réponse d'absence : désactivée",
        "Abwesenheitsantwort: aus",
    ),
    (
        "vacation_subject",
        "Subject",
        "Asunto",
        "Objet",
        "Betreff",
    ),
    (
        "vacation_message",
        "Message",
        "Mensaje",
        "Message",
        "Nachricht",
    ),
    (
        "vacation_from",
        "From (optional)",
        "Desde (opcional)",
        "À partir du (facultatif)",
        "Ab (optional)",
    ),
    (
        "vacation_until",
        "Until (optional)",
        "Hasta (opcional)",
        "Jusqu'au (facultatif)",
        "Bis (optional)",
    ),
    (
        "vacation_save",
        "Queue for next sync",
        "En cola para sincronizar",
        "Mettre en file pour la synchro",
        "Für nächste Synchronisierung einreihen",
    ),
    (
        "vacation_note",
        "The server sends this reply for you (JMAP VacationResponse). Saving queues it for the next sync.",
        "El servidor envía esta respuesta por ti (JMAP VacationResponse). Guardar la pone en cola para la próxima sincronización.",
        "Le serveur envoie cette réponse pour vous (JMAP VacationResponse). Enregistrer la met en file pour la prochaine synchronisation.",
        "Der Server sendet diese Antwort für Sie (JMAP VacationResponse). Speichern reiht sie für die nächste Synchronisierung ein.",
    ),
    (
        "vacation_days",
        "Repeat at most every (days)",
        "Repetir como máximo cada (días)",
        "Répéter au plus tous les (jours)",
        "Wiederholen höchstens alle (Tage)",
    ),
    (
        "vacation_addresses",
        "Only for mail to (optional, comma-separated)",
        "Solo para correo a (opcional, separado por comas)",
        "Uniquement pour le courrier à (facultatif, séparé par des virgules)",
        "Nur für Mail an (optional, kommagetrennt)",
    ),
    (
        "vacation_local_note",
        "This device sends this reply: new Inbox mail queues it in the Outbox on sync. Dates are whole UTC days.",
        "Este dispositivo envía esta respuesta: el correo nuevo la pone en la bandeja de salida al sincronizar. Las fechas son días UTC completos.",
        "Cet appareil envoie cette réponse : le nouveau courrier la met dans la boîte d'envoi à la synchro. Dates en jours UTC entiers.",
        "Dieses Gerät sendet diese Antwort: Neue Post reiht sie beim Synchronisieren in den Postausgang ein. Daten sind ganze UTC-Tage.",
    ),
    (
        "vacation_local_save",
        "Save on this device",
        "Guardar en este dispositivo",
        "Enregistrer sur cet appareil",
        "Auf diesem Gerät speichern",
    ),
    (
        "find_settings",
        "Find settings",
        "Buscar ajustes",
        "Trouver les réglages",
        "Einstellungen finden",
    ),
    (
        "finding_settings",
        "Finding settings...",
        "Buscando ajustes...",
        "Recherche des réglages...",
        "Einstellungen werden gesucht...",
    ),
    (
        "find_settings_hint",
        "Find settings asks your provider over HTTPS (autoconfig / Autodiscover). Your password is never sent.",
        "Buscar ajustes pregunta a tu proveedor por HTTPS (autoconfig / Autodiscover). Tu contraseña nunca se envía.",
        "Trouver les réglages interroge votre fournisseur en HTTPS (autoconfig / Autodiscover). Votre mot de passe n'est jamais envoyé.",
        "Einstellungen finden fragt Ihren Anbieter per HTTPS (Autoconfig / Autodiscover). Ihr Passwort wird nie gesendet.",
    ),
    (
        "rules_manager",
        "Manage rules",
        "Gestionar reglas",
        "Gérer les règles",
        "Regeln verwalten",
    ),
    (
        "rules_title",
        "Mail rules",
        "Reglas de correo",
        "Règles de courrier",
        "E-Mail-Regeln",
    ),
    (
        "rules_hint",
        "Rules run locally on this mailbox. Nothing is sent anywhere.",
        "Las reglas se ejecutan localmente en este buzón. Nada se envía a ningún sitio.",
        "Les règles s'exécutent localement sur cette boîte. Rien n'est envoyé.",
        "Regeln laufen lokal in diesem Postfach. Nichts wird gesendet.",
    ),
    (
        "rules_new",
        "New rule",
        "Nueva regla",
        "Nouvelle règle",
        "Neue Regel",
    ),
    (
        "rules_dry_run",
        "Dry run",
        "Simulación",
        "Simulation",
        "Probelauf",
    ),
    (
        "rules_delete",
        "Delete rule",
        "Eliminar regla",
        "Supprimer la règle",
        "Regel löschen",
    ),
    (
        "rules_confirm_delete",
        "Confirm delete?",
        "¿Confirmar eliminación?",
        "Confirmer la suppression ?",
        "Löschen bestätigen?",
    ),
    (
        "rules_save",
        "Save rule",
        "Guardar regla",
        "Enregistrer la règle",
        "Regel speichern",
    ),
    (
        "save_all_attachments",
        "Save all attachments",
        "Guardar todos los adjuntos",
        "Enregistrer toutes les pièces jointes",
        "Alle Anhänge speichern",
    ),
    (
        "save_search",
        "Save search",
        "Guardar búsqueda",
        "Enregistrer la recherche",
        "Suche speichern",
    ),
    (
        "cancel_sync",
        "Cancel sync",
        "Cancelar sincronización",
        "Annuler la synchronisation",
        "Synchronisierung abbrechen",
    ),
    (
        "auth_banner_caution",
        "The sender of this message could not be fully verified - check the address carefully before following links or opening attachments.",
        "El remitente de este mensaje no pudo verificarse por completo: comprueba la dirección con cuidado antes de seguir enlaces o abrir adjuntos.",
        "L'expéditeur de ce message n'a pas pu être entièrement vérifié : vérifiez l'adresse avec soin avant de suivre des liens ou d'ouvrir des pièces jointes.",
        "Der Absender dieser Nachricht konnte nicht vollständig verifiziert werden - prüfen Sie die Adresse sorgfältig, bevor Sie Links folgen oder Anhänge öffnen.",
    ),
    (
        "contacts",
        "Contacts",
        "Contactos",
        "Contacts",
        "Kontakte",
    ),
    (
        "contacts_title",
        "Contacts",
        "Contactos",
        "Contacts",
        "Kontakte",
    ),
    (
        "contacts_hint",
        "Stored locally as vCards. CardDAV sync is HTTPS-only and the password is never stored.",
        "Guardados localmente como vCards. CardDAV es solo HTTPS y la contraseña nunca se guarda.",
        "Stockés localement en vCards. CardDAV est HTTPS uniquement et le mot de passe n'est jamais stocké.",
        "Lokal als vCards gespeichert. CardDAV nur per HTTPS, Passwort wird nie gespeichert.",
    ),
    (
        "contacts_new",
        "New",
        "Nuevo",
        "Nouveau",
        "Neu",
    ),
    (
        "contacts_save",
        "Save",
        "Guardar",
        "Enregistrer",
        "Speichern",
    ),
    (
        "contacts_delete",
        "Delete",
        "Eliminar",
        "Supprimer",
        "Löschen",
    ),
    (
        "contacts_write",
        "Write",
        "Escribir",
        "Écrire",
        "Schreiben",
    ),
    (
        "contacts_export",
        "Export",
        "Exportar",
        "Exporter",
        "Export",
    ),
    (
        "contacts_import",
        "Import",
        "Importar",
        "Importer",
        "Import",
    ),
    (
        "contacts_suggest",
        "Suggestions",
        "Sugerencias",
        "Suggestions",
        "Vorschläge",
    ),
    (
        "carddav_sync",
        "Sync",
        "Sincronizar",
        "Synchroniser",
        "Sync",
    ),
    (
        "delivery",
        "Delivery",
        "Entregas",
        "Livraison",
        "Zustellung",
    ),
    (
        "delivery_title",
        "Delivery reports",
        "Informes de entrega",
        "Rapports de livraison",
        "Zustellberichte",
    ),
    (
        "delivery_hint",
        "Bounce and receipt reports matched against your sent mail. Nothing is resent automatically.",
        "Rebotes y acuses comparados con tu correo enviado. Nada se reenvía automáticamente.",
        "Rapports de rejet et d'accusé comparés à vos envois. Rien n'est renvoyé automatiquement.",
        "Unzustellbar- und Empfangsberichte, abgeglichen mit gesendeter Mail. Nichts wird automatisch erneut gesendet.",
    ),
    (
        "delivery_draft",
        "Draft to failed address",
        "Borrador a la dirección fallida",
        "Brouillon vers l'adresse en échec",
        "Entwurf an fehlgeschlagene Adresse",
    ),
    (
        "delivery_open",
        "Open message",
        "Abrir mensaje",
        "Ouvrir le message",
        "Nachricht öffnen",
    ),
    (
        "arc_banner",
        "Forwarding chain (ARC) present - structure checked, signatures not verified.",
        "Cadena de reenvío (ARC) presente: estructura comprobada, firmas no verificadas.",
        "Chaîne de transfert (ARC) présente : structure vérifiée, signatures non vérifiées.",
        "Weiterleitungskette (ARC) vorhanden - Struktur geprüft, Signaturen nicht verifiziert.",
    ),
    (
        "tnef_banner",
        "Outlook attachment package (winmail.dat) decoded into the files below.",
        "Paquete de adjuntos de Outlook (winmail.dat) decodificado en los archivos siguientes.",
        "Paquet de pièces jointes Outlook (winmail.dat) décodé dans les fichiers ci-dessous.",
        "Outlook-Anhangspaket (winmail.dat) in die unten stehenden Dateien dekodiert.",
    ),
    (
        "smime_banner",
        "S/MIME part assessed - signature checked, certificate chain not validated.",
        "Parte S/MIME evaluada: firma comprobada, cadena de certificados no validada.",
        "Partie S/MIME évaluée : signature vérifiée, chaîne de certificats non validée.",
        "S/MIME-Teil geprüft - Signatur geprüft, Zertifikatskette nicht validiert.",
    ),
    (
        "report_banner",
        "Delivery report - open Delivery for the follow-up plan.",
        "Informe de entrega: abre Entregas para ver el plan.",
        "Rapport de livraison : ouvrez Livraison pour le plan de suivi.",
        "Zustellbericht - Zustellung für den Folgeplan öffnen.",
    ),
    (
        "server_scripts",
        "Server scripts",
        "Scripts del servidor",
        "Scripts du serveur",
        "Server-Skripte",
    ),
    (
        "server_scripts_hint",
        "ManageSieve filter scripts on the mail server. Credentials are session-only and never stored.",
        "Scripts de filtro ManageSieve en el servidor. Las credenciales son solo de sesión.",
        "Scripts de filtre ManageSieve sur le serveur. Identifiants de session uniquement.",
        "ManageSieve-Filterskripte auf dem Server. Zugangsdaten nur für die Sitzung.",
    ),
    (
        "scripts_active",
        "Active",
        "Activo",
        "Actif",
        "Aktiv",
    ),
    (
        "scripts_activate",
        "Activate",
        "Activar",
        "Activer",
        "Aktivieren",
    ),
    (
        "scripts_deactivate",
        "Deactivate all",
        "Desactivar todo",
        "Tout désactiver",
        "Alle deaktivieren",
    ),
    (
        "scripts_check",
        "Check script",
        "Comprobar",
        "Vérifier",
        "Skript prüfen",
    ),
    (
        "scripts_upload",
        "Upload",
        "Subir",
        "Envoyer",
        "Hochladen",
    ),
    (
        "scripts_delete",
        "Delete script",
        "Eliminar script",
        "Supprimer le script",
        "Skript löschen",
    ),
    (
        "duplicates_title",
        "Duplicate messages",
        "Mensajes duplicados",
        "Messages en double",
        "Doppelte Nachrichten",
    ),
    (
        "duplicates_hint",
        "Review each group and choose the copy to keep. Nothing moves until you confirm; duplicates go to Trash, never permanent deletion.",
        "Revisa cada grupo y elige la copia a conservar. Nada se mueve sin confirmar; los duplicados van a la papelera, nunca se eliminan de forma permanente.",
        "Examinez chaque groupe et choisissez la copie à garder. Rien ne bouge sans confirmation ; les doublons vont à la corbeille, jamais supprimés définitivement.",
        "Jede Gruppe prüfen und die zu behaltende Kopie wählen. Nichts bewegt sich ohne Bestätigung.",
    ),
    (
        "duplicates_keep",
        "Keep",
        "Conservar",
        "Garder",
        "Behalten",
    ),
    (
        "duplicates_apply",
        "Move to Trash",
        "Mover a la papelera",
        "Mettre à la corbeille",
        "In Papierkorb",
    ),
    (
        "threads",
        "Threads",
        "Hilos",
        "Fils",
        "Threads",
    ),
    (
        "conversation_view",
        "Conversation view",
        "Vista de conversación",
        "Vue conversation",
        "Konversationsansicht",
    ),
    (
        "duplicates_btn",
        "Duplicates",
        "Duplicados",
        "Doublons",
        "Duplikate",
    ),
    (
        "missing_parent",
        "Missing parent message",
        "Mensaje padre ausente",
        "Message parent manquant",
        "Fehlende übergeordnete Nachricht",
    ),
    (
        "list_actions",
        "Mailing list",
        "Lista de correo",
        "Liste de diffusion",
        "Mailingliste",
    ),
    (
        "list_actions_hint",
        "List actions from this message headers. Nothing is fetched or sent automatically; one-click unsubscribe needs your confirmation of the exact host.",
        "Acciones de lista de las cabeceras. Nada se envía automáticamente; la baja en un clic necesita tu confirmación del servidor exacto.",
        "Actions de liste depuis les en-têtes. Rien n'est envoyé automatiquement ; la désinscription en un clic exige votre confirmation de l'hôte exact.",
        "Listenaktionen aus den Kopfzeilen. Nichts wird automatisch gesendet; die Ein-Klick-Abmeldung braucht Ihre Bestätigung des genauen Hosts.",
    ),
    (
        "list_confirm_unsubscribe",
        "Confirm unsubscribe",
        "Confirmar baja",
        "Confirmer la désinscription",
        "Abmeldung bestätigen",
    ),
    (
        "list_mailto_draft",
        "Compose draft",
        "Redactar borrador",
        "Rédiger un brouillon",
        "Entwurf verfassen",
    ),
    (
        "autocrypt_title",
        "Autocrypt readiness",
        "Preparación Autocrypt",
        "Préparation Autocrypt",
        "Autocrypt-Bereitschaft",
    ),
    (
        "autocrypt_hint",
        "Peer keys harvested from Autocrypt headers are unverified; presence is not trust. Stale or gossip-only keys are flagged.",
        "Las claves Autocrypt no están verificadas; su presencia no es confianza. Las claves antiguas o de gossip se marcan.",
        "Les clés Autocrypt ne sont pas vérifiées ; leur présence n'est pas une confiance. Les clés anciennes ou gossip sont signalées.",
        "Autocrypt-Schlüssel sind unverifiziert; Anwesenheit ist kein Vertrauen. Alte oder Gossip-Schlüssel werden markiert.",
    ),
    (
        "compose_crypto_title",
        "Compose crypto",
        "Cifrado al redactar",
        "Chiffrement à la rédaction",
        "Krypto beim Verfassen",
    ),
    (
        "compose_crypto_hint",
        "Per-recipient PGP key and S/MIME certificate readiness. A plaintext downgrade needs explicit confirmation; S/MIME compose is plan-only.",
        "Preparación de clave PGP y certificado S/MIME por destinatario. Bajar a texto plano necesita confirmación explícita; S/MIME es solo plan.",
        "Préparation de la clé PGP et du certificat S/MIME par destinataire. Le retour en clair exige une confirmation explicite ; S/MIME est un plan seulement.",
        "PGP-Schlüssel- und S/MIME-Zertifikat-Bereitschaft pro Empfänger. Klartext-Abstufung braucht ausdrückliche Bestätigung; S/MIME ist nur ein Plan.",
    ),
    (
        "crypto_confirm_plaintext",
        "Confirm plaintext",
        "Confirmar texto plano",
        "Confirmer le texte clair",
        "Klartext bestätigen",
    ),
    (
        "certs_title",
        "S/MIME certificates",
        "Certificados S/MIME",
        "Certificats S/MIME",
        "S/MIME-Zertifikate",
    ),
    (
        "certs_hint",
        "Public certificates only. Private keys are never imported or stored; signing uses an opaque keychain handle. Chain trust is not validated.",
        "Solo certificados públicos. Las claves privadas nunca se importan ni guardan; la firma usa un identificador del llavero. La cadena no se valida.",
        "Certificats publics seulement. Les clés privées ne sont jamais importées ni stockées ; la signature utilise une référence du trousseau. La chaîne n'est pas validée.",
        "Nur öffentliche Zertifikate. Private Schlüssel werden nie importiert oder gespeichert; Signieren nutzt eine Keychain-Referenz. Die Kette wird nicht geprüft.",
    ),
    (
        "cert_import_demo",
        "Import demo cert",
        "Importar demo",
        "Importer la démo",
        "Demo importieren",
    ),
    (
        "cert_remove",
        "Remove cert",
        "Eliminar certificado",
        "Supprimer le certificat",
        "Zertifikat entfernen",
    ),
    (
        "templates_title",
        "Message templates",
        "Plantillas de mensajes",
        "Modèles de messages",
        "Nachrichtenvorlagen",
    ),
    (
        "templates_hint",
        "Canned responses with placeholders. Preview uses sample values; inserting never sends anything.",
        "Respuestas guardadas con marcadores. La vista previa usa valores de ejemplo; insertar nunca envía nada.",
        "Réponses types avec champs. L'aperçu utilise des exemples ; insérer n'envoie jamais rien.",
        "Textbausteine mit Platzhaltern. Vorschau mit Beispielwerten; Einfügen sendet nie etwas.",
    ),
    (
        "template_insert",
        "Insert in draft",
        "Insertar en borrador",
        "Insérer dans le brouillon",
        "In Entwurf einfügen",
    ),
    (
        "template_export",
        "Export JSON",
        "Exportar JSON",
        "Exporter JSON",
        "JSON exportieren",
    ),
    (
        "reminders_title",
        "Snooze and follow-ups",
        "Posponer y seguimiento",
        "Report et relances",
        "Zurückstellen und Nachfassen",
    ),
    (
        "reminders_hint",
        "Snoozed mail resurfaces with a badge. Follow-ups flag when no reply arrives; nothing is sent automatically.",
        "El correo pospuesto reaparece con una marca. El seguimiento avisa si no hay respuesta; nada se envía automáticamente.",
        "Le courrier reporté réapparaît avec un badge. Les relances signalent l'absence de réponse ; rien n'est envoyé automatiquement.",
        "Zurückgestellte Mails erscheinen mit Abzeichen wieder. Nachfassen meldet fehlende Antworten; nichts wird automatisch gesendet.",
    ),
    (
        "reminder_snooze",
        "Snooze selected",
        "Posponer seleccionado",
        "Reporter la sélection",
        "Auswahl zurückstellen",
    ),
    (
        "contacts32_title",
        "Contacts, groups and birthdays",
        "Contactos, grupos y cumpleaños",
        "Contacts, groupes et anniversaires",
        "Kontakte, Gruppen und Geburtstage",
    ),
    (
        "contacts32_hint",
        "Groups expand to recipients with duplicates removed. Duplicate contacts merge only after a field-level plan you confirm. Birthdays come from real contacts.",
        "Los grupos se expanden a destinatarios sin duplicados. Los contactos duplicados se fusionan solo tras un plan por campos que confirmas. Los cumpleaños vienen de contactos reales.",
        "Les groupes s'étendent aux destinataires sans doublons. Les contacts en double ne fusionnent qu'après un plan par champ que vous confirmez. Les anniversaires viennent des vrais contacts.",
        "Gruppen werden ohne Duplikate zu Empfängern erweitert. Doppelte Kontakte werden nur nach einem bestätigten Feldplan zusammengeführt. Geburtstage kommen aus echten Kontakten.",
    ),
    (
        "importexport_title",
        "Import and export mailbox",
        "Importar y exportar buzón",
        "Importer et exporter la boîte",
        "Postfach importieren und exportieren",
    ),
    (
        "importexport_hint",
        "Dry-run first: every message is validated, duplicates by Message-ID are skipped, malformed mail is quarantined. Export shows a manifest with checksums before anything is written.",
        "Primero simulación: cada mensaje se valida, los duplicados por Message-ID se omiten y el correo dañado se pone en cuarentena. La exportación muestra un manifiesto con sumas antes de escribir.",
        "Simulation d'abord : chaque message est validé, les doublons par Message-ID sont ignorés, le courrier malformé est mis en quarantaine. L'export montre un manifeste avec sommes avant toute écriture.",
        "Zuerst Trockenlauf: Jede Nachricht wird geprüft, Duplikate per Message-ID übersprungen, fehlerhafte Post quarantänisiert. Der Export zeigt ein Manifest mit Prüfsummen vor dem Schreiben.",
    ),
    (
        "smart32_title",
        "Smart folders",
        "Carpetas inteligentes",
        "Dossiers intelligents",
        "Intelligente Ordner",
    ),
    (
        "smart32_hint",
        "Saved operator searches (from:, subject:, is:unread, has:attachment, larger:) with live counts. Pin the ones you use; edit, duplicate or delete with confirmation.",
        "Búsquedas guardadas con operadores (from:, subject:, is:unread, has:attachment, larger:) y conteos en vivo. Fija las que usas; edita, duplica o elimina con confirmación.",
        "Recherches sauvegardées avec opérateurs (from:, subject:, is:unread, has:attachment, larger:) et comptes en direct. Épinglez celles utilisées ; modifiez, dupliquez ou supprimez avec confirmation.",
        "Gespeicherte Operator-Suchen (from:, subject:, is:unread, has:attachment, larger:) mit Live-Zählern. Wichtige anheften; bearbeiten, duplizieren oder mit Bestätigung löschen.",
    ),
    (
        "diagnostics_title",
        "Account diagnostics",
        "Diagnóstico de cuenta",
        "Diagnostic du compte",
        "Kontodiagnose",
    ),
    (
        "diagnostics_hint",
        "Redacted health panel: reachability, folders, quota, auth method and TLS summary. The connection test is a plan; credentials are never shown.",
        "Panel de salud redactado: alcance, carpetas, cuota, método de acceso y resumen TLS. La prueba de conexión es un plan; las credenciales nunca se muestran.",
        "Panneau de santé expurgé : joignabilité, dossiers, quota, méthode d'authentification et résumé TLS. Le test de connexion est un plan ; les identifiants ne sont jamais affichés.",
        "Redigiertes Gesundheits-Panel: Erreichbarkeit, Ordner, Quote, Auth-Methode und TLS-Zusammenfassung. Der Verbindungstest ist ein Plan; Zugangsdaten werden nie gezeigt.",
    ),
    ("group_expand", "Expand group", "Expandir grupo", "Étendre le groupe", "Gruppe erweitern"),
    ("merge_plan", "Merge plan", "Plan de fusión", "Plan de fusion", "Zusammenführungsplan"),
    ("import_dry_run", "Dry-run import", "Simular importación", "Simuler l'import", "Import-Trockenlauf"),
    ("export_manifest", "Export manifest", "Manifiesto de exportación", "Manifeste d'export", "Export-Manifest"),
    ("smart_pin", "Pin / unpin", "Fijar / soltar", "Épingler / détacher", "Anheften / lösen"),
    ("smart_duplicate", "Duplicate", "Duplicar", "Dupliquer", "Duplizieren"),
    ("diag_report", "Redacted report", "Informe redactado", "Rapport expurgé", "Redigierter Bericht"),
    ("diag_test_plan", "Test plan", "Plan de prueba", "Plan de test", "Testplan"),
    ("contacts32_door", "Contacts", "Contactos", "Contacts", "Kontakte"),
    ("importexport_door", "Import", "Importar", "Import", "Import"),
    ("smart32_door", "Smart", "Intelig.", "Smart", "Smart"),
    ("diagnostics_door", "Health", "Salud", "Santé", "Status"),

    ("smartedit_title", "Smart query and files", "Consulta inteligente y archivos", "Requête smart et fichiers", "Smart-Abfrage und Postfachdateien"),
    ("smartedit_hint", "Edit the selected smart-folder query with live operator validation; save only when valid. Import apply is bound to the dry-run file hash; export and diagnostics writes never overwrite silently.", "Edita la consulta con validación en vivo; guarda solo si es válida. La importación está ligada al hash del archivo; exportar nunca sobrescribe en silencio.", "Modifiez la requête avec validation en direct ; enregistrez seulement si valide. L'import est lié au hash du fichier ; aucun écrasement silencieux.", "Abfrage mit Live-Prüfung bearbeiten; nur gültig speichern. Import ist an den Datei-Hash gebunden; kein stilles Überschreiben."),
    ("retention_title", "Retention and archive policies", "Políticas de retención y archivo", "Politiques de rétention et d'archivage", "Aufbewahrungs- und Archivregeln"),
    ("retention_hint", "Per-folder age/size policies with a dry-run first. Legal hold, flagged and unread exemptions win. Apply moves to Archive or Trash only after confirmation; never permanent delete.", "Políticas por carpeta con simulación primero. La retención legal y las exenciones ganan. Aplicar mueve solo tras confirmar; nunca borrado permanente.", "Politiques par dossier avec simulation d'abord. Gel légal et exemptions gagnent. Application après confirmation seulement ; jamais de suppression définitive.", "Regeln pro Ordner mit Trockenlauf zuerst. Legal Hold und Ausnahmen gewinnen. Anwenden nur nach Bestätigung; nie endgültiges Löschen."),
    ("sourceprint_title", "Source and print", "Fuente del mensaje e impresión", "Source du message et impression", "Nachrichtenquelle und Druck"),
    ("sourceprint_hint", "Headers reconstructed from stored fields with authentication results; copy is redacted. Print preview escapes all message text; printing itself is the OS dialog.", "Encabezados reconstruidos con autenticación; la copia está redactada. La vista de impresión escapa el texto; imprimir es el diálogo del sistema.", "En-têtes reconstruits avec authentification ; copie expurgée. L'aperçu échappe le texte ; l'impression passe par le dialogue système.", "Kopfzeilen aus gespeicherten Feldern mit Authentifizierung; Kopie redigiert. Druckvorschau escaped Text; Drucken über den Systemdialog."),
    ("identities_title", "Identities", "Identidades y firmas", "Identités et signatures", "Identitäten und Signaturen"),
    ("identities_hint", "Multiple From identities with signature, reply-to and S/MIME/PGP defaults. Public certificates only; private keys are never stored here.", "Varias identidades con firma, respuesta y valores S/MIME/PGP. Solo certificados públicos; nunca claves privadas.", "Plusieurs identités avec signature, réponse et défauts S/MIME/PGP. Certificats publics seulement ; jamais de clés privées.", "Mehrere Identitäten mit Signatur, Antwortadresse und S/MIME/PGP-Standards. Nur öffentliche Zertifikate; nie private Schlüssel."),
    ("smartedit_door", "Query", "Consulta", "Requête", "Abfrage"),
    ("retention_door", "Retain", "Retener", "Rétention", "Regeln"),
    ("sourceprint_door", "Source", "Fuente", "Source", "Quelle"),
    ("identities_door", "Identity", "Identidad", "Identité", "Identität"),
    ("query_save", "Save query", "Guardar consulta", "Enregistrer", "Abfrage speichern"),
    ("import_apply", "Apply import", "Aplicar importación", "Appliquer l'import", "Import anwenden"),
    ("export_write", "Write export", "Escribir exportación", "Écrire l'export", "Export schreiben"),
    ("diag_export", "Export report", "Exportar informe", "Exporter le rapport", "Bericht exportieren"),
    ("retention_dry", "Dry-run", "Simular", "Simuler", "Trockenlauf"),
    ("retention_apply", "Apply policy", "Aplicar política", "Appliquer", "Regel anwenden"),
    ("legal_hold", "Legal hold", "Retención legal", "Gel légal", "Legal Hold"),
    ("copy_redacted", "Copy redacted", "Copiar redactado", "Copier expurgé", "Redigiert kopieren"),
    ("print_html", "Print HTML", "HTML de impresión", "HTML d'impression", "Druck-HTML"),
    ("identity_add", "Add identity", "Añadir identidad", "Ajouter une identité", "Identität hinzufügen"),
    ("crypto_cycle", "Crypto default", "Crypto por defecto", "Crypto par défaut", "Krypto-Standard"),

    ("focus_title", "Focused inbox", "Bandeja enfocada", "Boîte ciblée", "Fokussierter Posteingang"),
    ("focus_hint", "Explainable triage score per message; snoozed mail resurfaces when due. Archive needs confirmation and never deletes.", "Puntuación explicable por mensaje; lo pospuesto reaparece. Archivar pide confirmación y nunca borra.", "Score explicable par message ; les reports réapparaissent. Archiver demande confirmation, sans suppression.", "Erklärbare Bewertung pro Nachricht; Zurückgestelltes erscheint wieder. Archivieren braucht Bestätigung, löscht nie."),
    ("waiting_title", "Waiting on a reply", "Esperando respuesta", "En attente de réponse", "Warten auf Antwort"),
    ("waiting_hint", "Sent mail with no stored reply referencing it. Nudge copy is draft text only; nothing is sent.", "Enviados sin respuesta guardada. El recordatorio es solo texto; no se envía nada.", "Envois sans réponse enregistrée. La relance est un brouillon ; rien n'est envoyé.", "Gesendete Mails ohne gespeicherte Antwort. Erinnerung ist nur Text; nichts wird gesendet."),
    ("attachaudit_title", "Attachment audit", "Auditoría de adjuntos", "Audit des pièces jointes", "Anhang-Audit"),
    ("attachaudit_hint", "Risky, disguised, large and duplicate attachments by name and size. Files are never opened here.", "Adjuntos riesgosos, disfrazados, grandes y duplicados por nombre y tamaño. Nunca se abren.", "Pièces risquées, déguisées, volumineuses et doublons par nom et taille. Jamais ouvertes ici.", "Riskante, getarnte, große und doppelte Anhänge nach Name und Größe. Dateien werden nie geöffnet."),
    ("forecast_title", "Folder forecast", "Pronóstico de carpetas", "Prévision des dossiers", "Ordnerprognose"),
    ("forecast_hint", "Per-folder size and 30-day growth. Quota ETA stays unknown unless a quota is recorded.", "Tamaño y crecimiento de 30 días por carpeta. La cuota es desconocida si no está registrada.", "Taille et croissance sur 30 jours par dossier. Quota inconnu s'il n'est pas enregistré.", "Größe und 30-Tage-Wachstum pro Ordner. Quoten-ETA unbekannt ohne aufgezeichnete Quote."),
    ("focus_door", "Focus", "Enfoque", "Focus", "Fokus"),
    ("waiting_door", "Waiting", "Espera", "Attente", "Warten"),
    ("attachaudit_door", "Attach", "Adjuntos", "Pièces", "Anhänge"),
    ("forecast_door", "Growth", "Crecim.", "Croiss.", "Wachstum"),
    ("focus_archive", "Archive", "Archivar", "Archiver", "Archivieren"),
    ("focus_flag", "Flag", "Marcar", "Marquer", "Markieren"),
    ("focus_snooze", "Snooze 1d", "Posponer 1d", "Reporter 1j", "1 Tag zurück"),
    ("focus_read", "Mark read", "Leído", "Marquer lu", "Gelesen"),
    ("waiting_copy_nudge", "Copy nudge", "Copiar recordatorio", "Copier la relance", "Erinnerung kopieren"),
    ("waiting_watch", "Watch 3d", "Vigilar 3d", "Surveiller 3j", "3 Tage beobachten"),
    ("copy_summary", "Copy summary", "Copiar resumen", "Copier le résumé", "Zusammenfassung kopieren"),
    (
        "reminder_unsnooze",
        "Unsnooze",
        "Desposponer",
        "Annuler le report",
        "Zurückstellen aufheben",
    ),
];

/// Translate a catalog key. Unknown keys return the key itself
/// so a missing row is visible in the UI and in tests, never a
/// blank label.
pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    for (k, en, es, fr, de) in CATALOG {
        if *k == key {
            return match locale {
                Locale::En => en,
                Locale::Es => es,
                Locale::Fr => fr,
                Locale::De => de,
            };
        }
    }
    // Leak-free fallback: keys are &'static str literals at
    // every call site.
    key
}

/// Folder display name in the locale for system folders;
/// custom folder names are user data and pass through.
pub fn folder_label(locale: Locale, kind: crate::FolderKind, name: &str) -> String {
    use crate::FolderKind::*;
    let key = match kind {
        Inbox => "inbox",
        Outbox => "outbox",
        Sent => "sent",
        Drafts => "drafts",
        Trash => "trash",
        Spam => "spam",
        Archive => "archive",
        Custom => return name.to_string(),
    };
    tr(locale, key).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_tags_reduce_to_primary_language() {
        assert_eq!(Locale::from_tag("es-ES.UTF-8"), Locale::Es);
        assert_eq!(Locale::from_tag("fr_FR"), Locale::Fr);
        assert_eq!(Locale::from_tag("de"), Locale::De);
        assert_eq!(Locale::from_tag("ja-JP"), Locale::En);
        assert_eq!(Locale::from_tag(""), Locale::En);
    }

    #[test]
    fn catalog_is_complete_and_nonempty_in_every_locale() {
        for (key, en, es, fr, de) in CATALOG {
            assert!(
                !en.is_empty() && !es.is_empty() && !fr.is_empty() && !de.is_empty(),
                "{key}"
            );
            // English may equal the key ("current"); other
            // locales must have a real row (some legitimately
            // match English, e.g. "Spam").
            assert_eq!(tr(Locale::En, key), *en, "{key}");
        }
        assert_eq!(tr(Locale::Es, "new_mail"), "Correo nuevo");
        assert_eq!(tr(Locale::Fr, "empty_folder_title"), "Ce dossier est vide");
        assert_eq!(Locale::try_from_tag("fr-FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::try_from_tag("en"), Some(Locale::En));
        assert_eq!(Locale::try_from_tag("ja-JP"), None);
        assert_eq!(Locale::try_from_tag(""), None);
        assert_eq!(tr(Locale::En, "missing_key"), "missing_key");
        // No duplicate keys; Leap-2 rows present in all locales.
        let mut keys: Vec<&str> = CATALOG.iter().map(|(k, ..)| *k).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), CATALOG.len(), "duplicate i18n key");
        assert!(CATALOG.len() >= 100, "catalog shrank: {}", CATALOG.len());
        for key in [
            "health",
            "rule_archive",
            "attachment_too_large",
            "retry",
            "send_later",
            "follow_up",
            "block_sender",
            "duplicates",
            "auth_verified",
            "auth_caution",
            "auth_failed",
            "auth_unknown",
            "auth_banner_failed",
            "auth_banner_caution",
            "safety_banner_caution",
            "safety_banner_dangerous",
            "mailbox_quota",
            "jmap_session_url",
            "vacation_reply",
            "vacation_save",
            "cancel_sync",
        ] {
            for locale in [Locale::En, Locale::Es, Locale::Fr, Locale::De] {
                assert_ne!(tr(locale, key), key, "{key} untranslated");
            }
        }
    }
}
