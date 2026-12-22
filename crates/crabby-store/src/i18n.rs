//! Store UI string catalog (Leap-1 i18n depth): English source
//! strings with Spanish, French and German translations for the
//! window chrome in depth sections — nav/categories, catalog,
//! detail/install-plan, updates/library, channel/policy dialog
//! and status line. Catalog app names/taglines/descriptions,
//! release notes, manifest/plan step detail and engine
//! status/error text stay English for now (they are content and
//! diagnostics, not chrome) and are labelled as such in
//! docs/TESTING_BACKLOG.md — a partial catalog that is honest
//! beats machine-mangled error text. Native-speaker review is
//! still owed per language.
//!
//! Locale resolution matches the suite pattern (crabby-mail):
//! `CRABBY_LOCALE`, then `LC_ALL`/`LANG`, reduced to the primary
//! language subtag; `--locale <tag>` overrides in the GUI.
//! Unknown locales fall back to English. No network, no files:
//! the catalog is compiled in, like the rest of the suite.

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
    /// language, so a typo errors instead of silently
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

/// One catalog row: (key, en, es, fr, de), grouped by depth
/// section. English values are the exact strings the GUI showed
/// before localization, so the default locale is unchanged.
const CATALOG: &[(&str, &str, &str, &str, &str)] = &[
    // ---- chrome / nav / categories
    (
        "tagline",
        "Suite apps & signed updates",
        "Apps de la suite y actualizaciones firmadas",
        "Applications de la suite et mises à jour signées",
        "Suite-Apps und signierte Updates",
    ),
    (
        "search_hint",
        "Search suite apps",
        "Buscar apps de la suite",
        "Rechercher des applications",
        "Suite-Apps suchen",
    ),
    ("nav_home", "Home", "Inicio", "Accueil", "Start"),
    (
        "nav_updates",
        "Updates",
        "Actualizaciones",
        "Mises à jour",
        "Updates",
    ),
    ("nav_library", "Library", "Biblioteca", "Bibliothèque", "Bibliothek"),
    (
        "categories",
        "Categories",
        "Categorías",
        "Catégories",
        "Kategorien",
    ),
    ("cat_all", "All apps", "Todas las apps", "Toutes les applis", "Alle Apps"),
    ("cat_files", "Files", "Archivos", "Fichiers", "Dateien"),
    ("cat_system", "System", "Sistema", "Système", "System"),
    (
        "cat_developer",
        "Developer tools",
        "Herramientas de desarrollo",
        "Outils de développement",
        "Entwicklertools",
    ),
    (
        "cat_productivity",
        "Productivity",
        "Productividad",
        "Productivité",
        "Produktivität",
    ),
    (
        "cat_suite",
        "Crabby suite",
        "Suite Crabby",
        "Suite Crabby",
        "Crabby-Suite",
    ),
    (
        "group_suite_apps",
        "Suite apps",
        "Apps de la suite",
        "Applications de la suite",
        "Suite-Apps",
    ),
    (
        "status_unsigned",
        "Pre-release builds are unsigned · MIT · no telemetry",
        "Las versiones preliminares no están firmadas · MIT · sin telemetría",
        "Les versions préliminaires ne sont pas signées · MIT · sans télémétrie",
        "Vorabversionen sind unsigniert · MIT · keine Telemetrie",
    ),
    // ---- catalog / home
    (
        "home_title",
        "The Crabby suite",
        "La suite Crabby",
        "La suite Crabby",
        "Die Crabby-Suite",
    ),
    (
        "home_sub",
        "Free, open-source apps on one pure-Rust engine. Updates are verified against an Ed25519-signed manifest before install.",
        "Apps gratuitas y de código abierto sobre un único motor en Rust puro. Las actualizaciones se verifican contra un manifiesto firmado con Ed25519 antes de instalarse.",
        "Applications gratuites et open source sur un seul moteur en Rust pur. Les mises à jour sont vérifiées par rapport à un manifeste signé Ed25519 avant installation.",
        "Kostenlose Open-Source-Apps auf einer reinen Rust-Engine. Updates werden vor der Installation gegen ein Ed25519-signiertes Manifest geprüft.",
    ),
    (
        "no_match_category",
        "No apps in this category match your search.",
        "Ninguna app de esta categoría coincide con tu búsqueda.",
        "Aucune application de cette catégorie ne correspond à votre recherche.",
        "Keine Apps in dieser Kategorie entsprechen Ihrer Suche.",
    ),
    (
        "no_match",
        "No suite apps match your search.",
        "Ninguna app de la suite coincide con tu búsqueda.",
        "Aucune application de la suite ne correspond à votre recherche.",
        "Keine Suite-Apps entsprechen Ihrer Suche.",
    ),
    ("get", "Get", "Obtener", "Obtenir", "Holen"),
    ("update", "Update", "Actualizar", "Mettre à jour", "Aktualisieren"),
    ("planned", "Planned", "Planificada", "Prévue", "Geplant"),
    ("cancel", "Cancel", "Cancelar", "Annuler", "Abbrechen"),
    ("retry", "Retry", "Reintentar", "Réessayer", "Erneut versuchen"),
    ("dismiss", "Dismiss", "Descartar", "Ignorer", "Verwerfen"),
    ("installed", "Installed", "Instalada", "Installée", "Installiert"),
    ("working", "Working…", "Trabajando…", "En cours…", "Arbeitet…"),
    (
        "available",
        "Available",
        "Disponible",
        "Disponible",
        "Verfügbar",
    ),
    ("preview", "Preview", "Vista previa", "Aperçu", "Vorschau"),
    // ---- detail / install plan
    ("about", "About", "Acerca de", "À propos", "Info"),
    (
        "install_plan",
        "INSTALL PLAN",
        "PLAN DE INSTALACIÓN",
        "PLAN D'INSTALLATION",
        "INSTALLATIONSPLAN",
    ),
    ("version", "Version", "Versión", "Version", "Version"),
    (
        "download_size",
        "Download size",
        "Tamaño de descarga",
        "Taille du téléchargement",
        "Downloadgröße",
    ),
    ("license", "License", "Licencia", "Licence", "Lizenz"),
    ("platforms", "Platforms", "Plataformas", "Plateformes", "Plattformen"),
    ("uninstall", "Uninstall", "Desinstalar", "Désinstaller", "Deinstallieren"),
    ("back", "Back", "Atrás", "Retour", "Zurück"),
    (
        "whats_new",
        "What's new",
        "Novedades",
        "Nouveautés",
        "Neuigkeiten",
    ),
    (
        "no_release_notes",
        "No release notes in the local catalog for this app.",
        "No hay notas de versión en el catálogo local para esta app.",
        "Aucune note de version dans le catalogue local pour cette application.",
        "Keine Versionshinweise im lokalen Katalog für diese App.",
    ),
    // ---- updates / library
    (
        "updates_title",
        "Available updates",
        "Actualizaciones disponibles",
        "Mises à jour disponibles",
        "Verfügbare Updates",
    ),
    (
        "library_title",
        "Installed apps",
        "Apps instaladas",
        "Applications installées",
        "Installierte Apps",
    ),
    (
        "check_updates",
        "Check for updates",
        "Buscar actualizaciones",
        "Rechercher des mises à jour",
        "Nach Updates suchen",
    ),
    ("checking", "Checking…", "Buscando…", "Recherche…", "Suche läuft…"),
    (
        "checking_updates",
        "Checking for updates",
        "Buscando actualizaciones",
        "Recherche de mises à jour",
        "Suche nach Updates",
    ),
    (
        "pending",
        "pending",
        "pendientes",
        "en attente",
        "ausstehend",
    ),
    (
        "up_to_date",
        "Everything is up to date. Use Check for updates to fetch the signed remote manifest.",
        "Todo está actualizado. Usa Buscar actualizaciones para obtener el manifiesto remoto firmado.",
        "Tout est à jour. Utilisez Rechercher des mises à jour pour récupérer le manifeste distant signé.",
        "Alles ist aktuell. Mit Nach Updates suchen wird das signierte Remote-Manifest abgerufen.",
    ),
    (
        "no_remote",
        "No remote store configured yet (no server or pinned signing key). Local catalog only.",
        "Aún no hay tienda remota configurada (sin servidor ni clave de firma fijada). Solo catálogo local.",
        "Aucune boutique distante configurée pour le moment (ni serveur ni clé de signature épinglée). Catalogue local uniquement.",
        "Noch kein Remote-Store konfiguriert (kein Server, kein gepinnter Signaturschlüssel). Nur lokaler Katalog.",
    ),
    (
        "nothing_installed",
        "Nothing installed yet.",
        "Aún no hay nada instalado.",
        "Rien n'est encore installé.",
        "Noch nichts installiert.",
    ),
    (
        "verify_library",
        "Verify library",
        "Verificar biblioteca",
        "Vérifier la bibliothèque",
        "Bibliothek prüfen",
    ),
    (
        "reclaim_space",
        "Reclaim space",
        "Recuperar espacio",
        "Récupérer de l'espace",
        "Speicher freigeben",
    ),
    (
        "confirm_reclaim",
        "Confirm reclaim",
        "Confirmar recuperación",
        "Confirmer la récupération",
        "Freigabe bestätigen",
    ),
    (
        "library_audit",
        "LIBRARY INTEGRITY AUDIT",
        "AUDITORÍA DE INTEGRIDAD DE LA BIBLIOTECA",
        "AUDIT D'INTÉGRITÉ DE LA BIBLIOTHÈQUE",
        "INTEGRITÄTSPRÜFUNG DER BIBLIOTHEK",
    ),
    // ---- channel / policy dialog
    (
        "update_channel",
        "Update channel",
        "Canal de actualización",
        "Canal de mise à jour",
        "Update-Kanal",
    ),
    (
        "esc_close",
        "Esc to close",
        "Esc para cerrar",
        "Échap pour fermer",
        "Esc zum Schließen",
    ),
    ("close", "Close", "Cerrar", "Fermer", "Schließen"),
    (
        "pin_selected",
        "Pin selected",
        "Fijar seleccionada",
        "Épingler la sélection",
        "Auswahl anheften",
    ),
    (
        "skip_offer",
        "Skip offer",
        "Omitir oferta",
        "Ignorer l'offre",
        "Angebot überspringen",
    ),
    (
        "hold_7_days",
        "Hold 7 days",
        "Pausar 7 días",
        "Suspendre 7 jours",
        "7 Tage zurückstellen",
    ),
    (
        "clear_hold",
        "Clear hold",
        "Quitar pausa",
        "Lever la suspension",
        "Zurückstellung aufheben",
    ),
    (
        "clear_policy",
        "Clear policy",
        "Borrar política",
        "Effacer la politique",
        "Richtlinie löschen",
    ),    (
        "health_title",
        "Store health",
        "Estado de la tienda",
        "État de la boutique",
        "Store-Status",
    ),
    (
        "health_no_key",
        "No pinned signing key configured",
        "Sin clave de firma fijada",
        "Aucune clé de signature épinglée",
        "Kein festgelegter Signaturschlüssel",
    ),
    (
        "health_no_manifest",
        "No verified manifest loaded",
        "Sin manifiesto verificado cargado",
        "Aucun manifeste vérifié chargé",
        "Kein verifiziertes Manifest geladen",
    ),
    (
        "health_manifest_expired",
        "Manifest expired; load a fresh one",
        "Manifiesto caducado; carga uno nuevo",
        "Manifeste expiré ; chargez-en un nouveau",
        "Manifest abgelaufen; neues laden",
    ),
    (
        "deps_title",
        "Dependencies",
        "Dependencias",
        "Dépendances",
        "Abhängigkeiten",
    ),
    (
        "deps_required",
        "Required dependency",
        "Dependencia requerida",
        "Dépendance requise",
        "Erforderliche Abhängigkeit",
    ),
    (
        "deps_missing",
        "Required app is not offered",
        "La app requerida no se ofrece",
        "L'application requise n'est pas proposée",
        "Erforderliche App wird nicht angeboten",
    ),
    (
        "deps_cycle",
        "Dependency cycle",
        "Ciclo de dependencias",
        "Cycle de dépendances",
        "Abhängigkeitszyklus",
    ),
    (
        "deps_conflict",
        "Conflicts with another app",
        "Conflicto con otra app",
        "Conflit avec une autre application",
        "Konflikt mit einer anderen App",
    ),
    (
        "deps_satisfied",
        "Already satisfied",
        "Ya satisfecho",
        "Déjà satisfait",
        "Bereits erfüllt",
    ),
    (
        "deps_min_version",
        "Below the required minimum version",
        "Por debajo de la versión mínima requerida",
        "Sous la version minimale requise",
        "Unter der erforderlichen Mindestversion",
    ),
    (
        "space_needed",
        "Disk space needed",
        "Espacio en disco necesario",
        "Espace disque requis",
        "Benötigter Speicherplatz",
    ),
    (
        "space_insufficient",
        "Not enough free space",
        "Espacio libre insuficiente",
        "Espace libre insuffisant",
        "Nicht genug freier Speicher",
    ),
    (
        "space_unknown",
        "Free space could not be checked",
        "No se pudo comprobar el espacio libre",
        "Espace libre impossible à vérifier",
        "Freier Speicher konnte nicht geprüft werden",
    ),
    (
        "space_enough",
        "Enough free space",
        "Espacio libre suficiente",
        "Espace libre suffisant",
        "Genug freier Speicher",
    ),
    (
        "update_all",
        "Update all",
        "Actualizar todo",
        "Tout mettre à jour",
        "Alle aktualisieren",
    ),
    (
        "rollback_title",
        "Roll back",
        "Revertir",
        "Revenir en arrière",
        "Zurücksetzen",
    ),
    (
        "rollback_confirm",
        "Confirm rollback",
        "Confirmar reversión",
        "Confirmer le retour",
        "Zurücksetzen bestätigen",
    ),
    (
        "rollback_data_risk",
        "Older build may not read newer data; back up first",
        "La versión anterior puede no leer datos nuevos; haz una copia primero",
        "L'ancienne version peut ne pas lire les données récentes ; sauvegardez d'abord",
        "Ältere Version liest neuere Daten evtl. nicht; zuerst sichern",
    ),
    (
        "revoked_title",
        "Revoked build",
        "Versión revocada",
        "Version révoquée",
        "Widerrufene Version",
    ),
    (
        "revoked_offer",
        "This version was revoked by the publisher",
        "Esta versión fue revocada por el editor",
        "Cette version a été révoquée par l'éditeur",
        "Diese Version wurde vom Herausgeber widerrufen",
    ),
    (
        "security_floor",
        "Below the security floor",
        "Por debajo del mínimo de seguridad",
        "Sous le seuil de sécurité",
        "Unter der Sicherheitsmindestversion",
    ),
    (
        "channel_stable",
        "Stable channel",
        "Canal estable",
        "Canal stable",
        "Stabiler Kanal",
    ),
    (
        "channel_beta",
        "Beta channel",
        "Canal beta",
        "Canal bêta",
        "Beta-Kanal",
    ),
    (
        "channel_nightly",
        "Nightly channel",
        "Canal nocturno",
        "Canal nightly",
        "Nightly-Kanal",
    ),
    (
        "rollout_deferred",
        "Staged rollout has not reached this device",
        "El despliegue gradual aún no llega a este dispositivo",
        "Le déploiement progressif n'a pas atteint cet appareil",
        "Gestaffelter Rollout hat dieses Gerät noch nicht erreicht",
    ),
    (
        "verify_signature",
        "Verify signature",
        "Verificar firma",
        "Vérifier la signature",
        "Signatur prüfen",
    ),
    (
        "verify_hash",
        "Verify download hash",
        "Verificar hash de descarga",
        "Vérifier l'empreinte du téléchargement",
        "Download-Hash prüfen",
    ),
    (
        "install_blocked",
        "Install blocked",
        "Instalación bloqueada",
        "Installation bloquée",
        "Installation blockiert",
    ),
    (
        "uninstall_confirm",
        "Confirm uninstall",
        "Confirmar desinstalación",
        "Confirmer la désinstallation",
        "Deinstallation bestätigen",
    ),
    (
        "library_verify",
        "Verify library",
        "Verificar biblioteca",
        "Vérifier la bibliothèque",
        "Bibliothek prüfen",
    ),
    (
        "library_reclaim",
        "Reclaim space",
        "Recuperar espacio",
        "Récupérer de l'espace",
        "Speicher freigeben",
    ),
    (
        "delta_update",
        "Delta update",
        "Actualización delta",
        "Mise à jour delta",
        "Delta-Update",
    ),
    (
        "full_download",
        "Full download",
        "Descarga completa",
        "Téléchargement complet",
        "Vollständiger Download",
    ),
    (
        "simulated_only",
        "Simulated only; nothing installs",
        "Solo simulado; nada se instala",
        "Simulation uniquement ; rien ne s'installe",
        "Nur simuliert; nichts wird installiert",
    ),
    (
        "no_production_key",
        "No production signing key yet",
        "Aún sin clave de firma de producción",
        "Pas encore de clé de signature de production",
        "Noch kein Produktions-Signaturschlüssel",
    ),
    ("journal_title", "Activity history", "Historial de actividad", "Historique d'activité", "Aktivitätsverlauf"),
    ("journal_empty", "No recorded store activity yet.", "Aún no hay actividad registrada.", "Aucune activité enregistrée pour le moment.", "Noch keine aufgezeichnete Aktivität."),
    ("journal_installed", "Installed", "Instalado", "Installé", "Installiert"),
    ("journal_updated", "Updated", "Actualizado", "Mis à jour", "Aktualisiert"),
    ("journal_rolled_back", "Rolled back", "Revertido", "Rétrogradé", "Zurückgesetzt"),
    ("journal_uninstalled", "Uninstalled", "Desinstalado", "Désinstallé", "Deinstalliert"),
    ("journal_pinned", "Pinned", "Fijado", "Épinglé", "Angeheftet"),
    ("journal_unpinned", "Unpinned", "Desfijado", "Désépinglé", "Losgelöst"),
    ("journal_skipped", "Skipped", "Omitido", "Ignoré", "Übersprungen"),
    ("journal_skip_cleared", "Skip cleared", "Omisión eliminada", "Ignoré annulé", "Überspringen aufgehoben"),
    ("journal_hold_set", "Updates held", "Actualizaciones en espera", "Mises à jour suspendues", "Updates angehalten"),
    ("journal_hold_cleared", "Hold cleared", "Espera eliminada", "Suspension levée", "Anhalten aufgehoben"),
    ("journal_policy_cleared", "Update policy cleared", "Política de actualización eliminada", "Politique de mise à jour effacée", "Update-Richtlinie gelöscht"),
    ("batch", "Batch...", "Lote...", "Lot...", "Stapel..."),
    ("batch_title", "Batch install / uninstall", "Instalación / desinstalación por lote", "Installation / désinstallation par lot", "Stapelinstallation / -deinstallation"),
    ("batch_install", "Install", "Instalar", "Installer", "Installieren"),
    ("batch_uninstall", "Uninstall", "Desinstalar", "Désinstaller", "Deinstallieren"),
    ("batch_apps", "App IDs (comma-separated)", "IDs de aplicaciones (separados por comas)", "IDs d'applications (séparés par des virgules)", "App-IDs (durch Kommas getrennt)"),
    ("batch_manifest", "Signed manifest file", "Archivo de manifiesto firmado", "Fichier de manifeste signé", "Signierte Manifestdatei"),
    ("batch_pubkey", "Public key (64 hex)", "Clave pública (64 hex)", "Clé publique (64 hex)", "Öffentlicher Schlüssel (64 Hex)"),
    ("batch_artifacts", "Artifacts (app=path; app=path)", "Artefactos (app=ruta; app=ruta)", "Artefacts (app=chemin ; app=chemin)", "Artefakte (App=Pfad; App=Pfad)"),
    ("batch_plan", "Plan", "Planificar", "Planifier", "Planen"),
    ("batch_execute_install", "Install batch...", "Instalar lote...", "Installer le lot...", "Stapel installieren..."),
    ("batch_confirm_install", "Confirm install", "Confirmar instalación", "Confirmer l'installation", "Installation bestätigen"),
    ("batch_execute_uninstall", "Uninstall batch...", "Desinstalar lote...", "Désinstaller le lot...", "Stapel deinstallieren..."),
    ("batch_confirm_uninstall", "Confirm uninstall", "Confirmar desinstalación", "Confirmer la désinstallation", "Deinstallation bestätigen"),
    ("batch_recover", "Recover journals", "Recuperar diarios", "Récupérer les journaux", "Journale wiederherstellen"),
    (
        "host_title",
        "Host conditions",
        "Estado del equipo",
        "État de l'appareil",
        "Gerätezustand",
    ),
    (
        "host_refresh",
        "Probe again",
        "Comprobar otra vez",
        "Revérifier",
        "Erneut prüfen",
    ),
    ("host_close", "Close", "Cerrar", "Fermer", "Schließen"),
    (
        "host_pending",
        "Updates pending",
        "Actualizaciones pendientes",
        "Mises à jour en attente",
        "Ausstehende Updates",
    ),
    (
        "host_not_probed",
        "Not probed yet.",
        "Aún sin comprobar.",
        "Pas encore vérifié.",
        "Noch nicht geprüft.",
    ),
    (
        "host_policy_note",
        "Default policy is Notify: nothing downloads or installs automatically, whatever these facts say. Unknown fields are named above, never guessed.",
        "La política predeterminada es avisar: nada se descarga ni instala solo. Los campos desconocidos se nombran, nunca se adivinan.",
        "Politique par défaut : notifier. Rien ne se télécharge ni ne s'installe automatiquement. Les champs inconnus sont nommés, jamais devinés.",
        "Standard ist Benachrichtigen: Nichts lädt oder installiert sich automatisch. Unbekannte Felder werden benannt, nie geraten.",
    ),
    (
        "host_open_status",
        "Host conditions probed (read-only). Esc closes.",
        "Estado del equipo comprobado (solo lectura). Esc cierra.",
        "État de l'appareil vérifié (lecture seule). Échap ferme.",
        "Gerätezustand geprüft (nur Lesen). Esc schließt.",
    ),
    ("artifact_open", "Install from file...", "Instalar desde archivo...", "Installer depuis un fichier...", "Aus Datei installieren..."),
    ("artifact_title", "Install from a local artifact file", "Instalar desde un archivo local", "Installer depuis un fichier local", "Aus lokaler Artefaktdatei installieren"),
    ("artifact_path_label", "Artifact file path (type to filter Downloads, click or Up/Down)", "Ruta del archivo (escribe para filtrar Descargas, clic o flechas)", "Chemin du fichier (tapez pour filtrer Téléchargements, clic ou flèches)", "Dateipfad (tippen filtert Downloads, Klick oder Pfeile)"),
    ("artifact_note", "The file must match the signature-verified manifest entry exactly (size and SHA-256). Nothing installs until you verify, then confirm. The artifact is never executed.", "El archivo debe coincidir exactamente con el manifiesto verificado (tamaño y SHA-256). Nada se instala hasta verificar y confirmar. El artefacto nunca se ejecuta.", "Le fichier doit correspondre exactement au manifeste vérifié (taille et SHA-256). Rien ne s'installe avant vérification puis confirmation. L'artefact n'est jamais exécuté.", "Die Datei muss exakt zum signaturgeprüften Manifest passen (Größe und SHA-256). Nichts installiert sich vor Prüfen und Bestätigen. Das Artefakt wird nie ausgeführt."),
    ("artifact_verify", "Verify file", "Verificar archivo", "Vérifier le fichier", "Datei prüfen"),
    ("artifact_confirm", "Confirm install", "Confirmar instalación", "Confirmer l'installation", "Installation bestätigen"),
    ("artifact_pick_none", "No file in Downloads matches. Type a full path instead.", "Ningún archivo en Descargas coincide. Escribe la ruta completa.", "Aucun fichier dans Téléchargements ne correspond. Tapez le chemin complet.", "Keine Datei in Downloads passt. Vollständigen Pfad eingeben."),
    ("updates_plan_open", "Update plan...", "Plan de actualización...", "Plan de mise à jour...", "Update-Plan..."),
    ("updates_plan_title", "Update plan", "Plan de actualización", "Plan de mise à jour", "Update-Plan"),
    ("updates_plan_note", "Security and revoked updates first, held offers named with reasons. Plan only: nothing downloads or installs from here.", "Primero seguridad y revocadas; las retenidas se nombran con motivos. Solo plan: nada se descarga ni instala desde aquí.", "Sécurité et révoquées d'abord, offres retenues nommées avec raisons. Plan uniquement : rien ne se télécharge ni s'installe ici.", "Sicherheits- und widerrufene Updates zuerst, zurückgehaltene mit Gründen. Nur Plan: hier wird nichts heruntergeladen oder installiert."),
    ("updates_plan_status", "Update plan open (read-only). Esc closes.", "Plan de actualización abierto (solo lectura). Esc cierra.", "Plan de mise à jour ouvert (lecture seule). Échap ferme.", "Update-Plan offen (nur Lesen). Esc schließt."),
    ("updates_plan_none", "No signature-verified manifest yet. Check for updates first; a local catalog alone never offers updates.", "Aún no hay manifiesto verificado. Busca actualizaciones primero; el catálogo local nunca ofrece actualizaciones.", "Aucun manifeste vérifié. Vérifiez d'abord les mises à jour ; le catalogue local n'en propose jamais.", "Noch kein signaturgeprüftes Manifest. Zuerst nach Updates suchen; der lokale Katalog bietet nie Updates an."),
    ("library_detail_open", "Audit detail...", "Detalle de auditoría...", "Détail de l'audit...", "Prüfdetails..."),
    ("library_detail_title", "Library integrity detail", "Detalle de integridad de la biblioteca", "Détail d'intégrité de la bibliothèque", "Details zur Bibliotheksintegrität"),
    ("library_detail_note", "Current installs are never reclaimable. Reclaim removes only superseded, orphan, redundant or unusable artifacts (artifact + marker); unknown files and symlinks are kept. Without a signature-verified manifest, current artifacts are self-consistent checks only, not genuineness.", "Las instalaciones actuales nunca se recuperan. Solo se eliminan artefactos reemplazados, huérfanos, redundantes o inutilizables; los archivos desconocidos y enlaces se conservan. Sin manifiesto verificado, las comprobaciones actuales son solo de autoconsistencia.", "Les installations actuelles ne sont jamais récupérables. Seuls les artefacts remplacés, orphelins, redondants ou inutilisables sont supprimés ; fichiers inconnus et liens sont conservés. Sans manifeste vérifié, les contrôles actuels sont de simple autocohérence.", "Aktuelle Installationen werden nie freigegeben. Entfernt werden nur ersetzte, verwaiste, redundante oder unbrauchbare Artefakte; unbekannte Dateien und Symlinks bleiben. Ohne signaturgeprüftes Manifest sind aktuelle Prüfungen nur Selbstkonsistenz."),
    ("library_detail_status", "Library detail open. Reclaim is two-step; Esc closes.", "Detalle abierto. Recuperar es en dos pasos; Esc cierra.", "Détail ouvert. Récupération en deux étapes ; Échap ferme.", "Details offen. Freigabe in zwei Schritten; Esc schließt."),
    ("library_detail_none", "No audit yet. Verify library runs the integrity audit first.", "Aún sin auditoría. Verificar biblioteca la ejecuta primero.", "Pas encore d'audit. Vérifier la bibliothèque le lance d'abord.", "Noch keine Prüfung. Bibliothek prüfen startet sie zuerst."),
    ("batch_open", "Batch...", "Lote...", "Lot...", "Stapel..."),
    ("wishlist_open", "Wishlist...", "Deseos...", "Souhaits...", "Wunschliste..."),
    ("wishlist_title", "Wishlist / collections", "Deseos / colecciones", "Souhaits / collections", "Wunschliste / Sammlungen"),
    ("wishlist_note", "Local only: wishing downloads, installs and transmits nothing, and there is no account or sharing. Pick a collection, then toggle apps.", "Solo local: desear no descarga, instala ni transmite nada, sin cuenta ni compartir. Elige colección y alterna apps.", "Local uniquement : souhaiter ne télécharge, installe ni transmet rien, sans compte ni partage. Choisissez une collection puis basculez les applis.", "Nur lokal: Wünschen lädt nichts, installiert nichts und überträgt nichts, kein Konto, kein Teilen. Sammlung wählen, dann Apps umschalten."),
    ("wishlist_collection", "Collection: {name}", "Colección: {name}", "Collection : {name}", "Sammlung: {name}"),
    ("wishlist_status", "Wishlist open. Local only; Esc closes.", "Deseos abierto. Solo local; Esc cierra.", "Souhaits ouvert. Local uniquement ; Échap ferme.", "Wunschliste offen. Nur lokal; Esc schließt."),
    ("wishlist_empty", "No wished apps yet.", "Aún no hay apps deseadas.", "Aucune appli souhaitée.", "Noch keine Wunsch-Apps."),
    ("reviews_open", "Reviews...", "Reseñas...", "Avis...", "Bewertungen..."),
    ("reviews_title", "Ratings / reviews", "Calificaciones / reseñas", "Notes / avis", "Bewertungen / Rezensionen"),
    ("reviews_note", "Local only: no store server, account or sync, and nothing is published. Submitted reviews start pending; only approved reviews count toward the average.", "Solo local: sin servidor, cuenta ni sincronización; nada se publica. Las reseñas empiezan pendientes; solo las aprobadas cuentan en el promedio.", "Local uniquement : aucun serveur, compte ni synchronisation, rien n'est publié. Les avis commencent en attente ; seuls les approuvés comptent dans la moyenne.", "Nur lokal: kein Server, Konto oder Sync, nichts wird veröffentlicht. Rezensionen starten ausstehend; nur genehmigte zählen zum Durchschnitt."),
    ("reviews_status", "Reviews open. Local only; Esc closes.", "Reseñas abierto. Solo local; Esc cierra.", "Avis ouvert. Local uniquement ; Échap ferme.", "Bewertungen offen. Nur lokal; Esc schließt."),
    ("reviews_submit", "Submit 5-star review", "Enviar reseña de 5 estrellas", "Envoyer un avis 5 étoiles", "5-Sterne-Rezension senden"),
    ("reviews_approve", "Approve first pending", "Aprobar la primera pendiente", "Approuver le premier en attente", "Erste ausstehende genehmigen"),
    ("queue_open", "Download queue...", "Cola de descargas...", "File de téléchargements...", "Download-Warteschlange..."),
    ("queue_title", "Download queue", "Cola de descargas", "File de téléchargements", "Download-Warteschlange"),
    ("queue_note", "Queue state only: bytes move through the verified-manifest download path. Ready means size and SHA-256 were verified; install is separate.", "Solo estado de cola: los bytes van por la ruta de descarga verificada. Listo significa tamaño y SHA-256 verificados; instalar es aparte.", "État de file uniquement : les octets passent par le téléchargement vérifié. Prêt signifie taille et SHA-256 vérifiés ; l'installation est séparée.", "Nur Warteschlangen-Status: Bytes laufen über den verifizierten Download-Pfad. Bereit heißt Größe und SHA-256 geprüft; Installation ist getrennt."),
    ("queue_status", "Download queue open. Pause, resume and retry are state changes; Esc closes.", "Cola abierta. Pausar, reanudar y reintentar cambian el estado; Esc cierra.", "File ouverte. Pause, reprise et nouvel essai changent l'état ; Échap ferme.", "Warteschlange offen. Pause, Fortsetzen und Wiederholen ändern den Status; Esc schließt."),
    ("queue_enqueue", "Enqueue selected app", "Encolar app seleccionada", "Mettre l'appli en file", "Gewählte App einreihen"),
    ("queue_pause_resume", "Pause / resume first", "Pausar / reanudar la primera", "Pause / reprise du premier", "Erste pausieren / fortsetzen"),
    ("storage_open", "Storage...", "Almacenamiento...", "Stockage...", "Speicher..."),
    ("storage_title", "Storage usage / clear cache", "Uso de almacenamiento / borrar caché", "Stockage / vider le cache", "Speichernutzung / Cache leeren"),
    ("storage_note", "Measure live, then clear cache/logs only. App data, documents and downloads are never cleared. Planning deletes nothing; clearing is confirmed and preflighted.", "Mide en vivo y borra solo caché/registros. Datos, documentos y descargas nunca se borran. Planificar no borra nada; borrar se confirma y se verifica.", "Mesurer en direct, puis vider cache/journaux uniquement. Données, documents et téléchargements ne sont jamais vidés. Planifier ne supprime rien ; le vidage est confirmé et vérifié.", "Live messen, dann nur Cache/Protokolle leeren. App-Daten, Dokumente und Downloads werden nie geleert. Planen löscht nichts; Leeren wird bestätigt und vorgeprüft."),
    ("storage_status", "Storage open. Measure, then clear cache/logs; Esc closes.", "Almacenamiento abierto. Mide y borra caché/registros; Esc cierra.", "Stockage ouvert. Mesurer, puis vider cache/journaux ; Échap ferme.", "Speicher offen. Messen, dann Cache/Protokolle leeren; Esc schließt."),
    ("storage_record", "Measure selected app", "Medir app seleccionada", "Mesurer l'appli choisie", "Gewählte App messen"),
    ("storage_plan", "Clear cache/logs...", "Borrar caché/registros...", "Vider cache/journaux...", "Cache/Protokolle leeren..."),
    ("gift_open", "Gift code...", "Código de regalo...", "Code cadeau...", "Geschenkcode..."),
    ("gift_title", "Gift / redeem code", "Código de regalo / canje", "Code cadeau / échange", "Geschenk- / Einlösecode"),
    ("gift_note", "Format check only: no store account or balance backend exists, so nothing is redeemed or credited. Codes are never stored or transmitted; only the masked form is kept.", "Solo comprobación de formato: no hay cuenta ni saldo, nada se canjea ni acredita. Los códigos nunca se guardan ni transmiten; solo se guarda la forma enmascarada.", "Contrôle de format uniquement : aucun compte ni solde, rien n'est échangé ni crédité. Les codes ne sont jamais stockés ni transmis ; seule la forme masquée est gardée.", "Nur Formatprüfung: kein Store-Konto oder Guthaben-Backend, nichts wird eingelöst oder gutgeschrieben. Codes werden nie gespeichert oder übertragen; nur die maskierte Form bleibt."),
    ("gift_status", "Gift code open. Format check only; Esc closes.", "Código de regalo abierto. Solo formato; Esc cierra.", "Code cadeau ouvert. Format uniquement ; Échap ferme.", "Geschenkcode offen. Nur Formatprüfung; Esc schließt."),
    ("gift_validate", "Validate demo code", "Validar código demo", "Valider le code démo", "Demo-Code prüfen"),
    ("gift_plan", "Record redeem plan...", "Registrar plan de canje...", "Enregistrer le plan d'échange...", "Einlöseplan aufzeichnen..."),
    ("sharing_open", "Sharing...", "Compartir...", "Partage...", "Freigabe..."),
    ("sharing_title", "Library / family sharing", "Biblioteca / familia", "Bibliothèque / famille", "Bibliothek / Familie"),
    ("sharing_note", "Local records of owned, shared-out, shared-in and borrowed apps. No store account or family backend exists, so nobody is invited or granted access.", "Registros locales de apps propias, compartidas, recibidas y prestadas. No hay cuenta ni backend familiar: nadie es invitado ni recibe acceso.", "Enregistrements locaux des applis possédées, partagées, reçues et empruntées. Aucun compte ni backend familial : personne n'est invité ni autorisé.", "Lokale Aufzeichnungen eigener, geteilter, erhaltener und geliehener Apps. Kein Store-Konto oder Familien-Backend: niemand wird eingeladen oder erhält Zugriff."),
    ("sharing_status", "Sharing open. Local records only; Esc closes.", "Compartir abierto. Solo registros locales; Esc cierra.", "Partage ouvert. Enregistrements locaux uniquement ; Échap ferme.", "Freigabe offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("sharing_plan", "Plan share selected...", "Planificar compartir...", "Planifier le partage...", "Freigabe planen..."),
    ("sharing_record", "Record owned", "Registrar como propia", "Marquer comme possédée", "Als eigen aufzeichnen"),
    ("bundles_open", "Bundles...", "Paquetes...", "Lots...", "Bundles..."),
    ("bundles_title", "App bundles", "Paquetes de apps", "Lots d'applis", "App-Bundles"),
    ("bundles_note", "Recorded bundle prices with complete-my-bundle quotes: owned apps credit their price. No checkout or payment exists; plans buy nothing.", "Precios de paquetes registrados con cotización para completar: las apps propias acreditan su precio. No hay pago: los planes no compran nada.", "Prix de lots enregistrés avec devis pour compléter : les applis possédées créditent leur prix. Aucun paiement : les plans n'achètent rien.", "Aufgezeichnete Bundle-Preise mit Vervollständigungs-Angeboten: eigene Apps werden angerechnet. Kein Checkout: Pläne kaufen nichts."),
    ("bundles_status", "Bundles open. Quotes only; Esc closes.", "Paquetes abiertos. Solo cotizaciones; Esc cierra.", "Lots ouverts. Devis uniquement ; Échap ferme.", "Bundles offen. Nur Angebote; Esc schließt."),
    ("bundles_quote", "Quote demo bundle", "Cotizar paquete demo", "Devis du lot démo", "Demo-Bundle-Angebot"),
    ("bundles_plan", "Record complete plan...", "Registrar plan...", "Enregistrer le plan...", "Vervollständigungsplan..."),
    ("price_open", "Price history...", "Historial de precios...", "Historique des prix...", "Preisverlauf..."),
    ("price_title", "Price history + sale alerts", "Historial de precios y alertas", "Historique des prix et alertes", "Preisverlauf + Sale-Alarme"),
    ("price_note", "Recorded price observations and sale-alert rules. No price feed, account or notification backend exists: prices are only what was recorded here, nobody is notified, and nothing is bought.", "Observaciones de precios y reglas de alerta registradas. No hay fuente de precios, cuenta ni notificaciones: los precios son solo lo registrado aquí, nadie es avisado y nada se compra.", "Observations de prix et règles d'alerte enregistrées. Aucun flux de prix, compte ni notification : les prix sont seulement ceux enregistrés ici, personne n'est averti et rien n'est acheté.", "Aufgezeichnete Preisbeobachtungen und Sale-Alarmregeln. Kein Preisfeed, Konto oder Benachrichtigungs-Backend: Preise sind nur das hier Aufgezeichnete, niemand wird benachrichtigt und nichts wird gekauft."),
    ("price_status", "Price history open. Local records only; Esc closes.", "Historial de precios abierto. Solo registros locales; Esc cierra.", "Historique des prix ouvert. Enregistrements locaux uniquement ; Échap ferme.", "Preisverlauf offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("price_record", "Record free catalog price", "Registrar precio gratuito", "Enregistrer le prix gratuit", "Kostenlosen Preis aufzeichnen"),
    ("price_plan", "Plan sale alert...", "Planificar alerta...", "Planifier l'alerte...", "Sale-Alarm planen..."),
    ("detail_open", "Media + privacy...", "Medios y privacidad...", "Médias et confidentialité...", "Medien + Datenschutz..."),
    ("detail_title", "App media + declarations", "Medios y declaraciones", "Médias et déclarations", "App-Medien + Erklärungen"),
    ("detail_note", "Recorded media gallery, permission and privacy declarations for the selected app. No store server, review process or permission backend exists: nothing is verified, published or granted.", "Galería de medios y declaraciones de permisos y privacidad registradas. No hay servidor, revisión ni backend de permisos: nada se verifica, publica ni concede.", "Galerie de médias et déclarations d'autorisations et de confidentialité enregistrées. Aucun serveur, examen ni backend d'autorisations : rien n'est vérifié, publié ni accordé.", "Aufgezeichnete Mediengalerie, Berechtigungs- und Datenschutzerklärungen. Kein Store-Server, Prüfprozess oder Berechtigungs-Backend: nichts wird verifiziert, veröffentlicht oder gewährt."),
    ("detail_status", "App media + declarations open. Recorded declarations only; Esc closes.", "Medios y declaraciones abiertos. Solo registros locales; Esc cierra.", "Médias et déclarations ouverts. Enregistrements locaux uniquement ; Échap ferme.", "App-Medien + Erklärungen offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("detail_record", "Record icon declaration", "Registrar icono", "Enregistrer l'icône", "Symbol-Erklärung aufzeichnen"),
    ("detail_plan", "Declaration plan...", "Plan de declaración...", "Plan de déclaration...", "Erklärungsplan..."),
    ("compat_open", "Size + compatibility...", "Tamaño y compatibilidad...", "Taille et compatibilité...", "Größe + Kompatibilität..."),
    ("compat_title", "Install size + device compatibility", "Tamaño y compatibilidad del dispositivo", "Taille d'installation et compatibilité", "Installationsgröße + Gerätekompatibilität"),
    ("compat_note", "Recorded app requirements checked against a recorded device profile: download/install size, OS, architecture, memory, display and touch. No device is probed; checking downloads and installs nothing.", "Requisitos registrados comprobados con un perfil de dispositivo registrado: tamaño, sistema, arquitectura, memoria, pantalla y tacto. No se sondea ningún dispositivo; comprobar no descarga ni instala nada.", "Exigences enregistrées vérifiées par rapport à un profil d'appareil enregistré : taille, système, architecture, mémoire, écran et tactile. Aucun appareil n'est sondé ; vérifier ne télécharge ni n'installe rien.", "Aufgezeichnete App-Anforderungen gegen ein aufgezeichnetes Geräteprofil geprüft: Größe, System, Architektur, Speicher, Anzeige und Touch. Kein Gerät wird geprüft; Prüfen lädt und installiert nichts."),
    ("compat_status", "Compatibility open. Recorded facts only; Esc closes.", "Compatibilidad abierta. Solo datos registrados; Esc cierra.", "Compatibilité ouverte. Faits enregistrés seulement ; Échap ferme.", "Kompatibilität offen. Nur aufgezeichnete Fakten; Esc schließt."),
    ("compat_record", "Record requirements", "Registrar requisitos", "Enregistrer les exigences", "Anforderungen speichern"),
    ("compat_plan", "Check this device...", "Comprobar este dispositivo...", "Vérifier cet appareil...", "Dieses Gerät prüfen..."),
    ("editorial_open", "Editorial collections...", "Colecciones editoriales...", "Collections éditoriales...", "Redaktionelle Sammlungen..."),
    ("editorial_title", "Editorial collections", "Colecciones editoriales", "Collections éditoriales", "Redaktionelle Sammlungen"),
    ("editorial_note", "Recorded curated collections with draft, published and archived states. Local only: no store server publishes them and no app is featured to anyone else.", "Colecciones registradas con estados borrador, publicado y archivado. Solo local: ningún servidor las publica.", "Collections enregistrées avec états brouillon, publié et archivé. Local uniquement : aucun serveur ne les publie.", "Aufgezeichnete kuratierte Sammlungen mit Entwurf-, Veröffentlicht- und Archiv-Status. Nur lokal: kein Store-Server veröffentlicht sie."),
    ("editorial_status", "Editorial collections open. Local records only; Esc closes.", "Colecciones abiertas. Solo registros locales; Esc cierra.", "Collections ouvertes. Enregistrements locaux uniquement ; Échap ferme.", "Sammlungen offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("editorial_record", "Add app to draft", "Añadir app al borrador", "Ajouter l'app au brouillon", "App zum Entwurf hinzufügen"),
    ("editorial_plan", "Publish plan...", "Plan de publicación...", "Plan de publication...", "Veröffentlichungsplan..."),
    ("parental_open", "Parental controls...", "Controles parentales...", "Contrôle parental...", "Kindersicherung..."),
    ("parental_title", "Parental controls + age ratings", "Controles parentales y edades", "Contrôle parental et âges", "Kindersicherung + Altersfreigaben"),
    ("parental_note", "Recorded family profiles, per-app age ratings and approval requests checked as a local gate. No age or identity is verified, no PIN is stored and nothing is installed or bought.", "Perfiles familiares, edades por app y aprobaciones como puerta local. No se verifica edad ni identidad, no se guarda PIN y nada se instala ni compra.", "Profils familiaux, âges par app et approbations comme porte locale. Aucun âge ni identité vérifié, aucun PIN stocké, rien installé ni acheté.", "Aufgezeichnete Familienprofile, Altersfreigaben und Genehmigungen als lokale Sperre. Kein Alter oder Identität geprüft, keine PIN gespeichert, nichts installiert oder gekauft."),
    ("parental_status", "Parental controls open. Recorded facts only; Esc closes.", "Controles parentales abiertos. Solo datos registrados; Esc cierra.", "Contrôle parental ouvert. Faits enregistrés seulement ; Échap ferme.", "Kindersicherung offen. Nur aufgezeichnete Fakten; Esc schließt."),
    ("parental_record", "Request approval", "Solicitar aprobación", "Demander l'approbation", "Genehmigung anfordern"),
    ("parental_plan", "Check this app...", "Comprobar esta app...", "Vérifier cette app...", "Diese App prüfen..."),
    ("preorder_open", "Pre-orders...", "Reservas...", "Précommandes...", "Vorbestellungen..."),
    ("preorder_title", "Pre-orders", "Reservas", "Précommandes", "Vorbestellungen"),
    ("preorder_note", "Recorded pre-order offers and local reservations with release dates, deposits and amounts due. Local only: nothing is charged, reserved with a publisher or downloaded.", "Ofertas de reserva y reservas locales registradas con fechas, depósitos y saldos. Solo local: nada se cobra ni se descarga.", "Offres de précommande et réservations locales enregistrées avec dates, acomptes et soldes. Local uniquement : rien n'est facturé ni téléchargé.", "Aufgezeichnete Vorbestell-Angebote und lokale Reservierungen mit Terminen, Anzahlungen und Restbeträgen. Nur lokal: nichts wird berechnet oder heruntergeladen."),
    ("preorder_status", "Pre-orders open. Local records only; Esc closes.", "Reservas abiertas. Solo registros locales; Esc cierra.", "Précommandes ouvertes. Enregistrements locaux uniquement ; Échap ferme.", "Vorbestellungen offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("preorder_record", "Reserve selected app", "Reservar la app elegida", "Réserver l'app choisie", "Gewählte App vorbestellen"),
    ("preorder_plan", "Release plan...", "Plan de lanzamiento...", "Plan de sortie...", "Veröffentlichungsplan..."),
    ("addons_open", "Add-ons / DLC...", "Complementos / DLC...", "Extensions / DLC...", "Add-ons / DLC..."),
    ("addons_title", "Add-ons / DLC", "Complementos / DLC", "Extensions / DLC", "Add-ons / DLC"),
    ("addons_note", "Recorded add-on catalog and ownership with a complete-the-collection quote and base-version install plan. Local only: nothing is bought, granted or installed.", "Catálogo de complementos y propiedad registrados con cotización para completar la colección y plan de instalación. Solo local: nada se compra ni se instala.", "Catalogue d'extensions et propriété enregistrés avec devis pour compléter la collection et plan d'installation. Local uniquement : rien n'est acheté ni installé.", "Aufgezeichneter Add-on-Katalog und Besitz mit Komplettierungs-Angebot und Installationsplan. Nur lokal: nichts wird gekauft oder installiert."),
    ("addons_status", "Add-ons open. Local records only; Esc closes.", "Complementos abiertos. Solo registros locales; Esc cierra.", "Extensions ouvertes. Enregistrements locaux uniquement ; Échap ferme.", "Add-ons offen. Nur lokale Aufzeichnungen; Esc schließt."),
    ("addons_record", "Wishlist first add-on", "Añadir el primero a deseos", "Ajouter la première aux souhaits", "Erstes Add-on auf Wunschliste"),
    ("addons_plan", "Collection quote...", "Cotización de colección...", "Devis de collection...", "Sammlungs-Angebot..."),
    ("notes_diff_open", "Notes diff...", "Diferencias...", "Notizen-Diff...", "Diff des notes..."),
    ("notes_diff_title", "Update notes diff", "Diferencias de notas", "Update-Notizen-Diff", "Diff des notes de mise à jour"),
    ("notes_diff_note", "Recorded release notes for two versions with added, removed and unchanged notes and security highlighting. Local only: no server is asked and no update is installed.", "Notas registradas de dos versiones con añadidas, eliminadas y sin cambios y aviso de seguridad. Solo local: no se consulta ningún servidor ni se instala nada.", "Aufgezeichnete Release-Notizen zweier Versionen mit hinzugefügten, entfernten und unveränderten Einträgen und Sicherheits-Hinweis. Nur lokal: kein Server, kein Update.", "Notes enregistrées de deux versions avec ajouts, retraits, inchangés et alerte sécurité. Local uniquement : aucun serveur interrogé, rien installé."),
    ("notes_diff_status", "Update notes diff open. Local records only; Esc closes.", "Diferencias abiertas. Solo registros locales; Esc cierra.", "Notizen-Diff offen. Nur lokale Aufzeichnungen; Esc schließt.", "Diff des notes ouvert. Enregistrements locaux uniquement ; Échap ferme."),
    ("notes_diff_record", "Record example note", "Registrar nota de ejemplo", "Beispielnotiz speichern", "Enregistrer une note exemple"),
    ("notes_diff_plan", "Diff summary...", "Resumen...", "Diff-Zusammenfassung...", "Résumé du diff..."),
    ("grants_open", "Sandbox grants...", "Permisos sandbox...", "Sandbox-Rechte...", "Autorisations sandbox..."),
    ("grants_title", "Sandbox grants", "Permisos sandbox", "Sandbox-Rechte", "Autorisations sandbox"),
    ("grants_note", "Recorded per-app sandbox permission grants with scope, state, expiry and sensitive-permission findings. Local decisions only: no live host grant is issued or revoked.", "Permisos sandbox registrados por app con alcance, estado, caducidad y avisos sensibles. Solo decisiones locales: ningún permiso real se emite ni revoca.", "Aufgezeichnete Sandbox-Rechte pro App mit Umfang, Status, Ablauf und Sensitiv-Hinweisen. Nur lokale Entscheidungen: kein echtes Recht wird erteilt oder entzogen.", "Autorisations sandbox enregistrées par app avec portée, état, expiration et alertes sensibles. Décisions locales uniquement : aucune autorisation réelle émise ou révoquée."),
    ("grants_status", "Sandbox grants open. Local records only; Esc closes.", "Permisos abiertos. Solo registros locales; Esc cierra.", "Sandbox-Rechte offen. Nur lokale Aufzeichnungen; Esc schließt.", "Autorisations ouvertes. Enregistrements locaux uniquement ; Échap ferme."),
    ("grants_record", "Request location...", "Solicitar ubicación...", "Standort anfragen...", "Demander la localisation..."),
    ("grants_plan", "Grant findings...", "Hallazgos...", "Rechte-Hinweise...", "Constats..."),
    ("responses_open", "Dev responses...", "Respuestas...", "Entwickler-Antworten...", "Réponses dev..."),
    ("responses_title", "Developer responses", "Respuestas del desarrollador", "Entwickler-Antworten", "Réponses du développeur"),
    ("responses_note", "Recorded developer responses to reviews with draft, published, edited and moderation states plus unanswered low-rating audit. Local only: nothing is published and no reviewer is contacted.", "Respuestas registradas a reseñas con estados borrador, publicado, editado y moderación y auditoría de bajas sin respuesta. Solo local: nada se publica ni se contacta a nadie.", "Aufgezeichnete Entwickler-Antworten auf Bewertungen mit Entwurf-, Veröffentlicht-, Bearbeitet- und Moderationsstatus plus Prüfung unbeantworteter niedriger Bewertungen. Nur lokal: nichts wird veröffentlicht, niemand kontaktiert.", "Réponses du développeur enregistrées avec états brouillon, publié, modifié et modération et audit des basses notes sans réponse. Local uniquement : rien n'est publié, personne n'est contacté."),
    ("responses_status", "Developer responses open. Local records only; Esc closes.", "Respuestas abiertas. Solo registros locales; Esc cierra.", "Entwickler-Antworten offen. Nur lokale Aufzeichnungen; Esc schließt.", "Réponses ouvertes. Enregistrements locaux uniquement ; Échap ferme."),
    ("responses_record", "Answer oldest...", "Responder la antigua...", "Älteste beantworten...", "Répondre à la plus ancienne..."),
    ("responses_plan", "Response audit...", "Auditoría...", "Antwort-Prüfung...", "Audit des réponses..."),
    ("facets_open", "Search filters...", "Filtros...", "Suchfilter...", "Filtres..."),
    ("facets_title", "Search filters and facets", "Filtros y facetas de búsqueda", "Suchfilter und Facetten", "Filtres et facettes de recherche"),
    ("facets_note", "Recorded catalog entries with category, rating, price, age and platform filters plus facet counts. Local model only: no server is searched and prices are recorded facts.", "Entradas registradas con filtros de categoría, nota, precio, edad y plataforma y conteos por faceta. Solo modelo local: no se busca en ningún servidor y los precios son datos registrados.", "Aufgezeichnete Katalogeinträge mit Kategorie-, Bewertungs-, Preis-, Alters- und Plattformfiltern plus Facettenzahlen. Nur lokales Modell: kein Server wird durchsucht, Preise sind aufgezeichnete Fakten.", "Entrées enregistrées avec filtres catégorie, note, prix, âge et plateforme et comptes par facette. Modèle local uniquement : aucun serveur interrogé, prix enregistrés."),
    ("facets_status", "Search filters open. Local records only; Esc closes.", "Filtros abiertos. Solo registros locales; Esc cierra.", "Suchfilter offen. Nur lokale Aufzeichnungen; Esc schließt.", "Filtres ouverts. Enregistrements locaux uniquement ; Échap ferme."),
    ("facets_record", "Record example app", "Registrar app ejemplo", "Beispiel-App speichern", "Enregistrer une app exemple"),
    ("facets_plan", "Facet counts...", "Conteos...", "Facettenzahlen...", "Comptes par facette..."),
    ("bundle_depth_open", "Bundle depth...", "Detalle de paquetes...", "Bundle-Tiefe...", "Détail des lots..."),
    ("bundle_depth_title", "Bundle updates, refunds and gifting", "Actualizaciones, reembolsos y regalos de paquetes", "Bundle-Updates, Erstattungen und Schenken", "Mises à jour, remboursements et cadeaux de lots"),
    ("bundle_depth_note", "Recorded bundle updates, partial-refund plans and gifting plans over complete-my-bundle. Local model only: no checkout, refund or gift is executed and nothing is charged.", "Actualizaciones, planes de reembolso parcial y regalo registrados. Solo modelo local: no se ejecuta compra, reembolso ni regalo y nada se cobra.", "Aufgezeichnete Bundle-Updates, Teil-Erstattungs- und Schenkpläne. Nur lokales Modell: kein Kauf, keine Erstattung, kein Geschenk wird ausgeführt, nichts wird berechnet.", "Mises à jour, plans de remboursement partiel et de cadeau enregistrés. Modèle local uniquement : aucun achat, remboursement ou cadeau exécuté, rien n'est facturé."),
    ("bundle_depth_status", "Bundle depth open. Local records only; Esc closes.", "Detalle abierto. Solo registros locales; Esc cierra.", "Bundle-Tiefe offen. Nur lokale Aufzeichnungen; Esc schließt.", "Détail ouvert. Enregistrements locaux uniquement ; Échap ferme."),
    ("bundle_depth_record", "Apply pending step...", "Aplicar paso pendiente...", "Ausstehenden Schritt anwenden...", "Appliquer l'étape en attente..."),
    ("bundle_depth_plan", "Bundle audit...", "Auditoría de paquetes...", "Bundle-Prüfung...", "Audit des lots..."),
    ("region_open", "Region prices...", "Precios por región...", "Regionalpreise...", "Prix par région..."),
    ("region_title", "Currency and region pricing", "Precios por moneda y región", "Währungs- und Regionalpreise", "Prix par devise et région"),
    ("region_note", "Recorded per-region prices with tax-inclusive and availability flags; conversions are estimates from the recorded rate source and date. Local model only: no server is contacted and nothing is charged.", "Precios registrados por región con impuestos y disponibilidad; las conversiones son estimaciones de la fuente y fecha registradas. Solo modelo local: ningún servidor ni cargo.", "Aufgezeichnete Regionalpreise mit Steuer- und Verfügbarkeitsangaben; Umrechnungen sind Schätzungen aus aufgezeichneter Quelle und Datum. Nur lokales Modell: kein Server, keine Berechnung.", "Prix régionaux enregistrés avec taxes et disponibilité ; les conversions sont des estimations de la source et date enregistrées. Modèle local uniquement : aucun serveur, aucune facturation."),
    ("region_status", "Region prices open. Local records only; Esc closes.", "Precios abiertos. Solo registros locales; Esc cierra.", "Regionalpreise offen. Nur lokale Aufzeichnungen; Esc schließt.", "Prix ouverts. Enregistrements locaux uniquement ; Échap ferme."),
    ("region_record", "Record IN price", "Registrar precio IN", "IN-Preis speichern", "Enregistrer le prix IN"),
    ("subs_open", "Subscriptions...", "Suscripciones...", "Abonnements...", "Abonnements..."),
    ("subs_title", "Subscriptions", "Suscripciones", "Abonnements", "Abonnements"),
    ("subs_note", "Recorded subscriptions with plan, period, price, state, renewal day, auto-renew and seats; lifecycle audit and renewal plan. Local model only: no server is contacted and nothing is charged, renewed or cancelled.", "Suscripciones registradas con plan, periodo, precio, estado, renovación, renovación automática y plazas; auditoría y plan. Solo modelo local: ningún servidor ni cargo.", "Aufgezeichnete Abonnements mit Plan, Zeitraum, Preis, Status, Verlängerungstag, Auto-Verlängerung und Plätzen; Prüfung und Verlängerungsplan. Nur lokales Modell: kein Server, keine Berechnung.", "Abonnements enregistrés avec formule, période, prix, état, renouvellement, renouvellement auto et places ; audit et plan. Modèle local uniquement : aucun serveur, aucune facturation."),
    ("subs_status", "Subscriptions open. Local records only; Esc closes.", "Suscripciones abiertas. Solo registros locales; Esc cierra.", "Abonnements offen. Nur lokale Aufzeichnungen; Esc schließt.", "Abonnements ouverts. Enregistrements locaux uniquement ; Échap ferme."),
    ("subs_record", "Record Pro plan", "Registrar plan Pro", "Pro-Plan speichern", "Enregistrer la formule Pro"),
    ("subs_plan", "Lifecycle audit...", "Auditoría de ciclo...", "Lebenszyklus-Prüfung...", "Audit du cycle..."),
    ("upd_sched_open", "Update scheduling...", "Programación de actualizaciones...", "Update-Planung...", "Planification des mises à jour..."),
    ("upd_sched_title", "Update scheduling", "Programación de actualizaciones", "Update-Planung", "Planification des mises à jour"),
    ("upd_sched_note", "Recorded per-app update windows with metered and battery rules, mode and next day; scheduling audit and due plan. Local model only: nothing is downloaded or installed.", "Ventanas de actualización registradas por app con reglas de datos y batería; auditoría y plan. Solo modelo local: nada se descarga ni instala.", "Aufgezeichnete Update-Fenster pro App mit Daten- und Akkuregeln; Prüfung und Plan. Nur lokales Modell: nichts wird heruntergeladen oder installiert.", "Fenêtres de mise à jour enregistrées par app avec règles de données et batterie ; audit et plan. Modèle local uniquement : rien n'est téléchargé ni installé."),
    ("upd_sched_status", "Update scheduling open. Local records only; Esc closes.", "Programación abierta. Solo registros locales; Esc cierra.", "Update-Planung offen. Nur lokale Aufzeichnungen; Esc schließt.", "Planification ouverte. Enregistrements locaux uniquement ; Échap ferme."),
    ("upd_sched_record", "Record schedule", "Registrar programación", "Planung speichern", "Enregistrer la planification"),
    ("upd_sched_plan", "Scheduling audit...", "Auditoría de programación...", "Planungsprüfung...", "Audit de planification..."),
    ("dl_hist_open", "Download history...", "Historial de descargas...", "Downloadverlauf...", "Historique des téléchargements..."),
    ("dl_hist_title", "Download history", "Historial de descargas", "Downloadverlauf", "Historique des téléchargements"),
    ("dl_hist_note", "Recorded finished downloads with result, size and verification; totals, integrity audit and prune plan. Local model only: nothing is downloaded or deleted.", "Descargas terminadas registradas con resultado, tamaño y verificación; totales, auditoría y plan. Solo modelo local: nada se descarga ni elimina.", "Aufgezeichnete fertige Downloads mit Ergebnis, Größe und Prüfung; Summen, Prüfung und Bereinigungsplan. Nur lokales Modell: nichts wird heruntergeladen oder gelöscht.", "Téléchargements terminés enregistrés avec résultat, taille et vérification ; totaux, audit et plan. Modèle local uniquement : rien n'est téléchargé ni supprimé."),
    ("dl_hist_status", "Download history open. Local records only; Esc closes.", "Historial abierto. Solo registros locales; Esc cierra.", "Downloadverlauf offen. Nur lokale Aufzeichnungen; Esc schließt.", "Historique ouvert. Enregistrements locaux uniquement ; Échap ferme."),
    ("dl_hist_record", "Record download", "Registrar descarga", "Download speichern", "Enregistrer le téléchargement"),
    ("ratings_hist_open", "Ratings histogram...", "Histograma de valoraciones...", "Bewertungshistogramm...", "Histogramme des notes..."),
    ("ratings_hist_title", "Ratings histogram", "Histograma de valoraciones", "Bewertungshistogramm", "Histogramme des notes"),
    ("ratings_hist_note", "Recorded one-to-five star buckets with average, low-sample and skew audit and display plan. Local model only: no rating is fetched.", "Cubos registrados de una a cinco estrellas con promedio, auditoría y plan. Solo modelo local: no se obtiene ninguna valoración.", "Aufgezeichnete Ein- bis Fünf-Sterne-Buckets mit Durchschnitt, Prüfung und Anzeigeplan. Nur lokales Modell: keine Bewertung wird abgerufen.", "Buckets enregistrés de une à cinq étoiles avec moyenne, audit et plan. Modèle local uniquement : aucune note n'est récupérée."),
    ("ratings_hist_status", "Ratings histogram open. Local records only; Esc closes.", "Histograma abierto. Solo registros locales; Esc cierra.", "Bewertungshistogramm offen. Nur lokale Aufzeichnungen; Esc schließt.", "Histogramme ouvert. Enregistrements locaux uniquement ; Échap ferme."),
    ("ratings_hist_record", "Record histogram", "Registrar histograma", "Histogramm speichern", "Enregistrer l'histogramme"),
    ("ratings_hist_plan", "Histogram audit...", "Auditoría del histograma...", "Histogrammprüfung...", "Audit de l'histogramme..."),
    ("dl_hist_plan", "History audit...", "Auditoría del historial...", "Verlaufsprüfung...", "Audit de l'historique..."),
    ("dev_verif_open", "Developer verification...", "Verificación del desarrollador...", "Entwicklerprüfung...", "Vérification développeur..."),
    ("dev_verif_title", "Developer verification", "Verificación del desarrollador", "Entwicklerprüfung", "Vérification développeur"),
    ("dev_verif_note", "Recorded verification checklist with evidence labels, states, expiry and reviewer roles; expiry audit and submit plan. Local model only: nothing is submitted or verified by a server.", "Lista de verificación registrada con etiquetas de evidencia, estados, caducidad y roles; auditoría y plan. Solo modelo local: nada se envía ni verifica un servidor.", "Aufgezeichnete Prüf-Checkliste mit Nachweis-Labels, Status, Ablauf und Prüferrollen; Ablaufprüfung und Einreichplan. Nur lokales Modell: nichts wird eingereicht oder von einem Server geprüft.", "Liste de vérification enregistrée avec étiquettes de preuve, états, expiration et rôles ; audit et plan. Modèle local uniquement : rien n'est soumis ni vérifié par un serveur."),
    ("dev_verif_status", "Developer verification open. Local records only; Esc closes.", "Verificación abierta. Solo registros locales; Esc cierra.", "Entwicklerprüfung offen. Nur lokale Aufzeichnungen; Esc schließt.", "Vérification ouverte. Enregistrements locaux uniquement ; Échap ferme."),
    ("dev_verif_record", "Record check", "Registrar comprobación", "Prüfung speichern", "Enregistrer le contrôle"),
    ("dev_verif_plan", "Verification audit...", "Auditoría de verificación...", "Prüfungsaudit...", "Audit de vérification..."),
    ("fam_open", "Family approvals...", "Aprobaciones familiares...", "Familien-Genehmigungen...", "Approbations familiales..."),
    ("fam_title", "Family purchase approvals", "Aprobaciones de compra familiares", "Familien-Kaufgenehmigungen", "Approbations d'achat familiales"),
    ("fam_note", "Recorded approval requests with profile, app, approver role, state, expiry and price; lifecycle audit and queue plan. Local model only: no PIN or payment, nothing is charged.", "Solicitudes registradas con perfil, app, rol, estado, caducidad y precio; auditoría y plan. Solo modelo local: sin PIN ni pago, nada se cobra.", "Aufgezeichnete Genehmigungsanfragen mit Profil, App, Rolle, Status, Ablauf und Preis; Prüfung und Plan. Nur lokales Modell: keine PIN oder Zahlung, nichts berechnet.", "Demandes enregistrées avec profil, app, rôle, état, expiration et prix ; audit et plan. Modèle local uniquement : aucun PIN ni paiement, rien n'est facturé."),
    ("fam_status", "Family approvals open. Local records only; Esc closes.", "Aprobaciones abiertas. Solo registros locales; Esc cierra.", "Familien-Genehmigungen offen. Nur lokale Aufzeichnungen; Esc schließt.", "Approbations ouvertes. Enregistrements locaux uniquement ; Échap ferme."),
    ("fam_record", "Record request", "Registrar solicitud", "Anfrage speichern", "Enregistrer la demande"),
    ("fam_plan", "Approvals audit...", "Auditoría de aprobaciones...", "Genehmigungsprüfung...", "Audit des approbations..."),
    ("region_plan", "Price audit...", "Auditoría de precios...", "Preisprüfung...", "Audit des prix..."),
    ("artifact_open_status", "Artifact picker open. Verify first; nothing installs until you confirm.", "Selector abierto. Verifica primero; nada se instala hasta confirmar.", "Sélecteur ouvert. Vérifiez d'abord ; rien ne s'installe avant confirmation.", "Artefakt-Auswahl offen. Zuerst prüfen; nichts installiert sich vor Bestätigung."),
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
    key
}

/// Category display name in the locale; `None` is the
/// all-categories filter row.
pub fn category_label(locale: Locale, category: Option<crate::Category>) -> &'static str {
    use crate::Category::*;
    tr(
        locale,
        match category {
            None => "cat_all",
            Some(Files) => "cat_files",
            Some(System) => "cat_system",
            Some(Developer) => "cat_developer",
            Some(Productivity) => "cat_productivity",
            Some(Suite) => "cat_suite",
        },
    )
}

/// Availability chip label in the locale.
pub fn availability_label(locale: Locale, availability: crate::Availability) -> &'static str {
    use crate::Availability::*;
    tr(
        locale,
        match availability {
            Available => "available",
            Preview => "preview",
            Planned => "planned",
        },
    )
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
        assert_eq!(Locale::try_from_tag("fr-FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::try_from_tag("en"), Some(Locale::En));
        assert_eq!(Locale::try_from_tag("ja-JP"), None);
        assert_eq!(Locale::try_from_tag(""), None);
    }

    #[test]
    fn catalog_is_complete_unique_and_nonempty_in_every_locale() {
        let mut seen = std::collections::HashSet::new();
        for (key, en, es, fr, de) in CATALOG {
            assert!(seen.insert(key), "duplicate key {key}");
            assert!(
                !en.is_empty() && !es.is_empty() && !fr.is_empty() && !de.is_empty(),
                "{key}"
            );
            assert_eq!(tr(Locale::En, key), *en, "{key}");
        }
        assert_eq!(tr(Locale::Es, "nav_library"), "Biblioteca");
        assert_eq!(tr(Locale::De, "check_updates"), "Nach Updates suchen");
        assert_eq!(tr(Locale::En, "missing_key"), "missing_key");
        // Depth sections all present.
        for key in [
            "tagline",
            "cat_developer",
            "home_sub",
            "install_plan",
            "library_audit",
            "clear_policy",
            "health_title",
            "deps_cycle",
            "space_insufficient",
            "no_production_key",
        ] {
            assert_ne!(tr(Locale::Fr, key), key, "{key}");
        }
    }
}
