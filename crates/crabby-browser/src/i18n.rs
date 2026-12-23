//! Browser chrome localization on `foundation::i18n`.
//!
//! Catalogs for en/es/fr/de/ar cover the main chrome surfaces
//! (tab strip, toolbar, menu, internal-page titles, clear-data
//! and script dialogs, settings language row). Deeper strings
//! fall back to English through the catalog chain -- labeled
//! partial coverage, not a claim of full localization. Arabic
//! is RTL: the locale direction feeds `SuiteA11y::set_rtl`
//! (Tab order) and, since Leap-16, the shell mirrors the
//! tab strip, toolbar, bookmarks bar, menu, omnibox and
//! status bar (see `strip`); since Leap-18 internal-page
//! bodies, the find bar and dialogs mirror too, and since
//! Leap-19 the start/about bodies and print/autofill
//! panels (see `mirror`). Page content is never mirrored, and Arabic
//! text shaping/bidi in the text engine is still unproven.

use foundation::i18n::{Locale, MessageCatalog, PluralCategory};

/// (id, native name) for the settings language picker.
pub const LANGUAGES: [(&str, &str); 5] = [
    ("en", "English"),
    ("es", "Español"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("ar", "العربية"),
];

/// key -> [en, es, fr, de, ar]
const STRINGS: &[(&str, [&str; 5])] = &[
    (
        "new_tab",
        [
            "New tab",
            "Nueva pestaña",
            "Nouvel onglet",
            "Neuer Tab",
            "علامة تبويب جديدة",
        ],
    ),
    ("back", ["Back", "Atrás", "Précédent", "Zurück", "رجوع"]),
    (
        "forward",
        ["Forward", "Adelante", "Suivant", "Vorwärts", "تقدم"],
    ),
    (
        "reload",
        [
            "Reload",
            "Recargar",
            "Actualiser",
            "Neu laden",
            "إعادة تحميل",
        ],
    ),
    (
        "home",
        ["Home", "Inicio", "Accueil", "Startseite", "الصفحة الرئيسية"],
    ),
    (
        "address_placeholder",
        [
            "Search or enter web address",
            "Buscar o escribir una dirección web",
            "Rechercher ou saisir une adresse web",
            "Suchen oder Webadresse eingeben",
            "ابحث أو أدخل عنوان ويب",
        ],
    ),
    (
        "history",
        ["History", "Historial", "Historique", "Verlauf", "السجل"],
    ),
    (
        "bookmarks",
        [
            "Bookmarks",
            "Marcadores",
            "Signets",
            "Lesezeichen",
            "الإشارات المرجعية",
        ],
    ),
    (
        "downloads",
        [
            "Downloads",
            "Descargas",
            "Téléchargements",
            "Downloads",
            "التنزيلات",
        ],
    ),
    (
        "settings",
        [
            "Settings",
            "Configuración",
            "Paramètres",
            "Einstellungen",
            "الإعدادات",
        ],
    ),
    (
        "about",
        [
            "About Crabby Browser",
            "Acerca de Crabby Browser",
            "À propos de Crabby Browser",
            "Über Crabby Browser",
            "حول متصفح كرابي",
        ],
    ),
    ("menu", ["Menu", "Menú", "Menu", "Menü", "القائمة"]),
    (
        "find",
        [
            "Find in page",
            "Buscar en la página",
            "Rechercher dans la page",
            "Auf der Seite suchen",
            "بحث في الصفحة",
        ],
    ),
    (
        "clear_data",
        [
            "Clear browsing data",
            "Borrar datos de navegación",
            "Effacer les données de navigation",
            "Browserdaten löschen",
            "محو بيانات التصفح",
        ],
    ),
    (
        "clear_now",
        [
            "Clear now",
            "Borrar ahora",
            "Effacer",
            "Jetzt löschen",
            "محو الآن",
        ],
    ),
    (
        "cancel",
        ["Cancel", "Cancelar", "Annuler", "Abbrechen", "إلغاء"],
    ),
    ("ok", ["OK", "Aceptar", "OK", "OK", "حسنًا"]),
    (
        "page_dialog",
        [
            "Page dialog",
            "Diálogo de la página",
            "Boîte de dialogue de la page",
            "Seitendialog",
            "حوار الصفحة",
        ],
    ),
    ("ready", ["Ready", "Listo", "Prêt", "Bereit", "جاهز"]),
    (
        "language",
        ["Language", "Idioma", "Langue", "Sprache", "اللغة"],
    ),
    (
        "language_note",
        [
            "Main chrome is translated; deeper text falls back to English",
            "La interfaz principal está traducida; el resto vuelve al inglés",
            "L'interface principale est traduite ; le reste revient à l'anglais",
            "Die Hauptoberfläche ist übersetzt; Tieferes fällt auf Englisch zurück",
            "الواجهة الرئيسية مترجمة؛ والنصوص الأعمق تعود إلى الإنجليزية",
        ],
    ),
    (
        "reader_view",
        [
            "Reader view",
            "Vista de lectura",
            "Vue lecture",
            "Leseansicht",
            "عرض القراءة",
        ],
    ),
    (
        "reader_mode",
        [
            "Reader mode",
            "Modo de lectura",
            "Mode lecture",
            "Lesemodus",
            "وضع القراءة",
        ],
    ),
    (
        "close_reader",
        [
            "Close reader",
            "Cerrar lector",
            "Fermer le lecteur",
            "Leser schließen",
            "إغلاق القارئ",
        ],
    ),
    (
        "autofill_profile",
        [
            "Autofill profile",
            "Perfil de autocompletado",
            "Profil de remplissage auto",
            "Autofill-Profil",
            "ملف الملء التلقائي",
        ],
    ),
    (
        "print",
        ["Print", "Imprimir", "Imprimer", "Drucken", "طباعة"],
    ),
    (
        "print_pdf",
        [
            "Print / Save as PDF",
            "Imprimir / Guardar como PDF",
            "Imprimer / Enregistrer en PDF",
            "Drucken / Als PDF speichern",
            "طباعة / حفظ كـ PDF",
        ],
    ),
    (
        "save_pdf",
        [
            "Save as PDF",
            "Guardar como PDF",
            "Enregistrer en PDF",
            "Als PDF speichern",
            "حفظ كـ PDF",
        ],
    ),
    (
        "restore_tab",
        [
            "Restore closed tab",
            "Restaurar pestaña cerrada",
            "Restaurer l'onglet fermé",
            "Geschlossenen Tab wiederherstellen",
            "استعادة علامة التبويب المغلقة",
        ],
    ),
    (
        "close_others",
        [
            "Close other tabs",
            "Cerrar otras pestañas",
            "Fermer les autres onglets",
            "Andere Tabs schließen",
            "إغلاق علامات التبويب الأخرى",
        ],
    ),
    (
        "close_tab",
        [
            "Close tab",
            "Cerrar pestaña",
            "Fermer l'onglet",
            "Tab schließen",
            "إغلاق علامة التبويب",
        ],
    ),
    (
        "bookmark_this",
        [
            "Bookmark this page",
            "Marcar esta página",
            "Marquer cette page",
            "Diese Seite als Lesezeichen speichern",
            "إضافة هذه الصفحة إلى الإشارات",
        ],
    ),
    ("zoom", ["Zoom", "Zoom", "Zoom", "Zoom", "التكبير"]),
    (
        "find_placeholder",
        [
            "Find in page",
            "Buscar en la página",
            "Rechercher dans la page",
            "Auf der Seite suchen",
            "بحث في الصفحة",
        ],
    ),
    (
        "no_results",
        [
            "No results",
            "Sin resultados",
            "Aucun résultat",
            "Keine Ergebnisse",
            "لا توجد نتائج",
        ],
    ),
    (
        "no_matches",
        [
            "No matches",
            "Sin coincidencias",
            "Aucune correspondance",
            "Keine Treffer",
            "لا توجد مطابقات",
        ],
    ),
    (
        "next_match",
        [
            "Next match",
            "Coincidencia siguiente",
            "Correspondance suivante",
            "Nächster Treffer",
            "المطابقة التالية",
        ],
    ),
    (
        "prev_match",
        [
            "Previous match",
            "Coincidencia anterior",
            "Correspondance précédente",
            "Vorheriger Treffer",
            "المطابقة السابقة",
        ],
    ),
    (
        "close_find",
        [
            "Close find",
            "Cerrar búsqueda",
            "Fermer la recherche",
            "Suche schließen",
            "إغلاق البحث",
        ],
    ),
    (
        "match_case",
        [
            "Match case",
            "Distinguir mayúsculas",
            "Respecter la casse",
            "Groß-/Kleinschreibung beachten",
            "مطابقة حالة الأحرف",
        ],
    ),
    (
        "whole_word",
        [
            "Whole word",
            "Palabra completa",
            "Mot entier",
            "Ganzes Wort",
            "كلمة كاملة",
        ],
    ),
    (
        "clear_finished",
        [
            "Clear finished",
            "Borrar finalizadas",
            "Effacer les terminés",
            "Fertige löschen",
            "مسح المكتملة",
        ],
    ),
    (
        "clear_finished_downloads",
        [
            "Clear finished downloads",
            "Borrar descargas finalizadas",
            "Effacer les téléchargements terminés",
            "Fertige Downloads löschen",
            "مسح التنزيلات المكتملة",
        ],
    ),
    (
        "search",
        ["Search", "Buscar", "Rechercher", "Suchen", "بحث"],
    ),
    (
        "tracking_protection",
        [
            "Tracking protection",
            "Protección contra rastreo",
            "Protection contre le pistage",
            "Schutz vor Tracking",
            "الحماية من التتبع",
        ],
    ),
    (
        "https_only",
        [
            "HTTPS-only mode",
            "Modo solo HTTPS",
            "Mode HTTPS uniquement",
            "Nur-HTTPS-Modus",
            "وضع HTTPS فقط",
        ],
    ),
    (
        "clear_on_exit",
        [
            "Clear data on exit",
            "Borrar datos al salir",
            "Effacer les données à la sortie",
            "Daten beim Beenden löschen",
            "مسح البيانات عند الخروج",
        ],
    ),
    (
        "search_engine",
        [
            "Search engine",
            "Motor de búsqueda",
            "Moteur de recherche",
            "Suchmaschine",
            "محرك البحث",
        ],
    ),
    (
        "block_cookies",
        [
            "Block third-party cookies",
            "Bloquear cookies de terceros",
            "Bloquer les cookies tiers",
            "Cookies von Drittanbietern blockieren",
            "حظر ملفات تعريف ارتباط الطرف الثالث",
        ],
    ),
    (
        "do_not_track",
        [
            "Send Do Not Track",
            "Enviar «No rastrear»",
            "Envoyer « Ne pas me pister »",
            "Do Not Track senden",
            "إرسال عدم التتبع",
        ],
    ),
    (
        "remove_history",
        [
            "Remove from history",
            "Quitar del historial",
            "Retirer de l'historique",
            "Aus dem Verlauf entfernen",
            "إزالة من السجل",
        ],
    ),
    (
        "remove_bookmark",
        [
            "Remove bookmark",
            "Quitar marcador",
            "Retirer le signet",
            "Lesezeichen entfernen",
            "إزالة الإشارة المرجعية",
        ],
    ),
    (
        "pause_resume_download",
        [
            "Pause or resume download",
            "Pausar o reanudar descarga",
            "Mettre en pause ou reprendre le téléchargement",
            "Download pausieren oder fortsetzen",
            "إيقاف التنزيل مؤقتًا أو استئنافه",
        ],
    ),
    (
        "cancel_download",
        [
            "Cancel download",
            "Cancelar descarga",
            "Annuler le téléchargement",
            "Download abbrechen",
            "إلغاء التنزيل",
        ],
    ),
    (
        "restored_tab",
        [
            "Restored closed tab",
            "Pestaña cerrada restaurada",
            "Onglet fermé restauré",
            "Geschlossener Tab wiederhergestellt",
            "تمت استعادة علامة التبويب المغلقة",
        ],
    ),
    (
        "no_closed_tabs",
        [
            "No closed tabs to restore",
            "No hay pestañas cerradas para restaurar",
            "Aucun onglet fermé à restaurer",
            "Keine geschlossenen Tabs zum Wiederherstellen",
            "لا توجد علامات تبويب مغلقة لاستعادتها",
        ],
    ),
    ("theme", ["Theme", "Tema", "Thème", "Design", "المظهر"]),
    ("theme_light", ["Light", "Claro", "Clair", "Hell", "فاتح"]),
    ("theme_dark", ["Dark", "Oscuro", "Sombre", "Dunkel", "داكن"]),
    (
        "theme_glass",
        ["Glass", "Cristal", "Verre", "Glas", "زجاجي"],
    ),
    ("done", ["Done", "Listo", "Terminé", "Fertig", "تم"]),
    (
        "about_version",
        ["Version", "Versión", "Version", "Version", "الإصدار"],
    ),
    (
        "start_title",
        [
            "New tab",
            "Nueva pestaña",
            "Nouvel onglet",
            "Neuer Tab",
            "علامة تبويب جديدة",
        ],
    ),
    ("print_note", ["Text-extraction print: layout and images are not reproduced. No OS spooler yet - save as PDF, then print the file.", "Impresión de texto extraído: no se reproducen el diseño ni las imágenes. Aún no hay cola del sistema: guarda como PDF e imprime el archivo.", "Impression du texte extrait : la mise en page et les images ne sont pas reproduites. Pas encore de spouleur système : enregistrez en PDF, puis imprimez le fichier.", "Textdruck: Layout und Bilder werden nicht reproduziert. Noch kein System-Druckdienst – als PDF speichern und dann drucken.", "طباعة النص المستخرج: لا يتم إعادة إنتاج التخطيط والصور. لا توجد خدمة طباعة نظام بعد - احفظ كـ PDF ثم اطبع الملف."]),
    ("paper_size", ["Paper size", "Tamaño de papel", "Format de papier", "Papierformat", "حجم الورق"]),
    ("orientation", ["Orientation", "Orientación", "Orientation", "Ausrichtung", "الاتجاه"]),
    ("margins", ["Margins", "Márgenes", "Marges", "Ränder", "الهوامش"]),
    ("headers_footers", ["Headers and footers", "Encabezados y pies", "En-têtes et pieds de page", "Kopf- und Fußzeilen", "الرؤوس والتذييلات"]),
    ("on", ["On", "Activado", "Activé", "Ein", "مفعّل"]),
    ("off", ["Off", "Desactivado", "Désactivé", "Aus", "معطّل"]),
    ("scale", ["Scale", "Escala", "Échelle", "Skalierung", "المقياس"]),
    ("pages_range", ["Pages (blank = all, e.g. 1-3, 5)", "Páginas (vacío = todas, ej. 1-3, 5)", "Pages (vide = toutes, ex. 1-3, 5)", "Seiten (leer = alle, z. B. 1-3, 5)", "الصفحات (فارغ = الكل، مثل 1-3، 5)"]),
    ("all_pages_hint", ["All pages - type to narrow", "Todas las páginas: escribe para filtrar", "Toutes les pages - saisissez pour filtrer", "Alle Seiten – tippen zum Eingrenzen", "كل الصفحات - اكتب للتصفية"]),
    ("start_subtitle", ["A familiar browser shell on Crabby's own pure-Rust UI engine.", "Un navegador familiar sobre el motor de interfaz propio de Crabby en Rust puro.", "Un navigateur familier sur le moteur d'interface propre de Crabby en Rust pur.", "Eine vertraute Browser-Oberfläche auf Crabbys eigener UI-Engine in reinem Rust.", "متصفح مألوف على محرك واجهة كرابي الخاص بلغة Rust النقية."]),
    ("shortcuts", ["Shortcuts", "Accesos directos", "Raccourcis", "Verknüpfungen", "الاختصارات"]),
    ("history_note", ["Stored only on this device. Internal pages are not recorded.", "Guardado solo en este dispositivo. Las páginas internas no se registran.", "Stocké uniquement sur cet appareil. Les pages internes ne sont pas enregistrées.", "Nur auf diesem Gerät gespeichert. Interne Seiten werden nicht aufgezeichnet.", "يُحفظ على هذا الجهاز فقط. لا تُسجَّل الصفحات الداخلية."]),
    ("search_history_hint", ["Search history by title or address", "Buscar en el historial por título o dirección", "Rechercher dans l'historique par titre ou adresse", "Verlauf nach Titel oder Adresse durchsuchen", "ابحث في السجل بالعنوان أو العنوان الإلكتروني"]),
    ("no_history", ["No history yet", "Aún no hay historial", "Aucun historique pour le moment", "Noch kein Verlauf", "لا يوجد سجل بعد"]),
    ("no_history_sub", ["Pages you open will appear here.", "Las páginas que abras aparecerán aquí.", "Les pages que vous ouvrez apparaîtront ici.", "Seiten, die Sie öffnen, erscheinen hier.", "ستظهر الصفحات التي تفتحها هنا."]),
    ("try_other_search", ["Try a different search.", "Prueba otra búsqueda.", "Essayez une autre recherche.", "Versuchen Sie eine andere Suche.", "جرّب بحثًا مختلفًا."]),
    ("bookmarks_note", ["Star a page to save it. Import/export uses the standard Netscape HTML format.", "Marca una página con la estrella para guardarla. Importar/exportar usa el formato HTML estándar de Netscape.", "Marquez une page d'une étoile pour l'enregistrer. L'import/export utilise le format HTML Netscape standard.", "Seite mit Stern speichern. Import/Export nutzt das Standard-Netscape-HTML-Format.", "ضع نجمة على صفحة لحفظها. يستخدم الاستيراد/التصدير تنسيق Netscape HTML القياسي."]),
    ("search_bookmarks_hint", ["Search bookmarks by title, address or folder", "Buscar marcadores por título, dirección o carpeta", "Rechercher des signets par titre, adresse ou dossier", "Lesezeichen nach Titel, Adresse oder Ordner durchsuchen", "ابحث في الإشارات بالعنوان أو العنوان الإلكتروني أو المجلد"]),
    ("no_bookmarks", ["No bookmarks yet", "Aún no hay marcadores", "Aucun signet pour le moment", "Noch keine Lesezeichen", "لا توجد إشارات بعد"]),
    ("bookmarks_bar", ["Bookmarks bar", "Barra de marcadores", "Barre de signets", "Lesezeichenleiste", "شريط الإشارات"]),
    ("downloads_note", ["Files save to your Downloads folder. Completed rows show the saved path.", "Los archivos se guardan en tu carpeta Descargas. Las filas completadas muestran la ruta guardada.", "Les fichiers sont enregistrés dans votre dossier Téléchargements. Les lignes terminées montrent le chemin enregistré.", "Dateien werden im Downloads-Ordner gespeichert. Abgeschlossene Zeilen zeigen den gespeicherten Pfad.", "تُحفظ الملفات في مجلد التنزيلات. تظهر الصفوف المكتملة المسار المحفوظ."]),
    ("search_downloads_hint", ["Search downloads by name or source", "Buscar descargas por nombre o fuente", "Rechercher des téléchargements par nom ou source", "Downloads nach Name oder Quelle durchsuchen", "ابحث في التنزيلات بالاسم أو المصدر"]),
    ("no_downloads", ["No downloads yet", "Aún no hay descargas", "Aucun téléchargement pour le moment", "Noch keine Downloads", "لا توجد تنزيلات بعد"]),
    ("pause", ["Pause", "Pausar", "Pause", "Pause", "إيقاف مؤقت"]),
    ("resume", ["Resume", "Reanudar", "Reprendre", "Fortsetzen", "استئناف"]),
    ("privacy_note", ["Third-party cookie blocking is enforced by the engine. No telemetry.", "El bloqueo de cookies de terceros lo aplica el motor. Sin telemetría.", "Le blocage des cookies tiers est appliqué par le moteur. Aucune télémétrie.", "Blockieren von Drittanbieter-Cookies wird von der Engine erzwungen. Keine Telemetrie.", "يفرض المحرك حظر ملفات تعريف ارتباط الطرف الثالث. لا توجد بيانات قياس عن بُعد."]),
    ("tracking_off", ["Off", "Desactivado", "Désactivé", "Aus", "معطّل"]),
    ("tracking_standard", ["Standard", "Estándar", "Standard", "Standard", "قياسي"]),
    ("tracking_strict", ["Strict", "Estricto", "Strict", "Streng", "صارم"]),
    ("block_cookies_desc", ["Sites cannot set cookies for other sites", "Los sitios no pueden crear cookies para otros sitios", "Les sites ne peuvent pas créer de cookies pour d'autres sites", "Websites können keine Cookies für andere Websites setzen", "لا تستطيع المواقع تعيين ملفات تعريف ارتباط لمواقع أخرى"]),
    ("do_not_track_desc", ["Ask sites not to track you (sites may ignore it)", "Pide a los sitios que no te rastreen (pueden ignorarlo)", "Demander aux sites de ne pas vous pister (ils peuvent l'ignorer)", "Websites bitten, Sie nicht zu verfolgen (sie können es ignorieren)", "اطلب من المواقع عدم تتبعك (قد تتجاهل ذلك)"]),
    ("https_only_desc", ["Upgrade http addresses to https, except localhost", "Actualiza direcciones http a https, excepto localhost", "Mettre à niveau les adresses http vers https, sauf localhost", "http-Adressen auf https aktualisieren, außer localhost", "ترقية عناوين http إلى https، باستثناء localhost"]),
    ("clear_on_exit_desc", ["History, cookies, cache and site storage are cleared when the browser closes", "El historial, las cookies, la caché y el almacenamiento del sitio se borran al cerrar el navegador", "L'historique, les cookies, le cache et le stockage des sites sont effacés à la fermeture du navigateur", "Verlauf, Cookies, Cache und Website-Speicher werden beim Schließen des Browsers gelöscht", "يُمسح السجل وملفات تعريف الارتباط وذاكرة التخزين المؤقت وتخزين المواقع عند إغلاق المتصفح"]),
    ("search_engine_desc", ["Used when the address bar gets words instead of a site", "Se usa cuando la barra de direcciones recibe palabras en vez de un sitio", "Utilisé quand la barre d'adresse reçoit des mots plutôt qu'un site", "Wird verwendet, wenn die Adressleiste Wörter statt einer Website erhält", "يُستخدم عندما يحصل شريط العنوان على كلمات بدلاً من موقع"]),
    ("privacy", ["Privacy", "Privacidad", "Confidentialité", "Datenschutz", "الخصوصية"]),
    ("privacy_settings", ["Privacy settings", "Configuración de privacidad", "Paramètres de confidentialité", "Datenschutzeinstellungen", "إعدادات الخصوصية"]),
    ("bookmark_added", ["Bookmark added", "Marcador añadido", "Signet ajouté", "Lesezeichen hinzugefügt", "تمت إضافة الإشارة"]),
    ("bookmark_removed", ["Bookmark removed", "Marcador eliminado", "Signet retiré", "Lesezeichen entfernt", "تمت إزالة الإشارة"]),
    ("profile_restored", ["Profile restored", "Perfil restaurado", "Profil restauré", "Profil wiederhergestellt", "تمت استعادة الملف الشخصي"]),
    ("blocked_link", ["Blocked link: script and data links are not followed", "Enlace bloqueado: no se siguen enlaces de script ni de datos", "Lien bloqué : les liens script et data ne sont pas suivis", "Blockierter Link: Skript- und Datenlinks werden nicht gefolgt", "رابط محظور: لا يتم اتباع روابط البرامج النصية والبيانات"]),
    ("reading_list", ["Reading list", "Lista de lectura", "Liste de lecture", "Leseliste", "قائمة القراءة"]),
    ("reading_note", ["Pages you saved to read later, on this device.", "Páginas guardadas para leer después, en este dispositivo.", "Pages enregistrées à lire plus tard, sur cet appareil.", "Für später gespeicherte Seiten, auf diesem Gerät.", "صفحات حفظتها لقراءتها لاحقًا على هذا الجهاز."]),
    ("search_reading_hint", ["Search reading list", "Buscar en la lista de lectura", "Rechercher dans la liste de lecture", "Leseliste durchsuchen", "البحث في قائمة القراءة"]),
    ("no_reading", ["Nothing saved yet", "Nada guardado todavía", "Rien d'enregistré pour le moment", "Noch nichts gespeichert", "لا شيء محفوظ بعد"]),
    ("no_reading_sub", ["Use Save for later in the menu to add this page.", "Usa Guardar para después en el menú para añadir esta página.", "Utilisez Enregistrer pour plus tard dans le menu pour ajouter cette page.", "Mit Für später speichern im Menü diese Seite hinzufügen.", "استخدم الحفظ لوقت لاحق في القائمة لإضافة هذه الصفحة."]),
    ("save_for_later", ["Save for later", "Guardar para después", "Enregistrer pour plus tard", "Für später speichern", "الحفظ لوقت لاحق"]),
    ("saved_to_reading", ["Saved to reading list", "Guardado en la lista de lectura", "Enregistré dans la liste de lecture", "In der Leseliste gespeichert", "تم الحفظ في قائمة القراءة"]),
    ("offline_snapshot", ["Offline snapshot", "Copia sin conexión", "Copie hors ligne", "Offline-Kopie", "نسخة دون اتصال"]),
    ("read_offline", ["Read offline", "Leer sin conexión", "Lire hors ligne", "Offline lesen", "اقرأ دون اتصال"]),
    ("snapshot_saved", ["Saved with offline snapshot", "Guardado con copia sin conexión", "Enregistré avec copie hors ligne", "Mit Offline-Kopie gespeichert", "تم الحفظ مع نسخة دون اتصال"]),
    // Leap-19 snapshot export/delete + download retry.
    ("retry", ["Retry", "Reintentar", "Réessayer", "Erneut versuchen", "إعادة المحاولة"]),
    ("delete_snapshot", ["Delete snapshot", "Eliminar copia", "Supprimer la copie", "Kopie löschen", "حذف النسخة"]),
    ("export_snapshot", ["Export snapshot", "Exportar copia", "Exporter la copie", "Kopie exportieren", "تصدير النسخة"]),
    ("snapshot_deleted", ["Offline snapshot deleted; item kept", "Copia sin conexión eliminada; elemento conservado", "Copie hors ligne supprimée ; élément conservé", "Offline-Kopie gelöscht; Eintrag behalten", "حُذفت النسخة دون اتصال؛ بقي العنصر"]),
    ("mark_read", ["Mark read", "Marcar leído", "Marquer comme lu", "Als gelesen markieren", "وضع علامة كمقروء"]),
    ("mark_unread", ["Mark unread", "Marcar no leído", "Marquer comme non lu", "Als ungelesen markieren", "وضع علامة كغير مقروء"]),
    ("clear_read", ["Clear read", "Borrar leídos", "Effacer les lus", "Gelesene löschen", "مسح المقروء"]),
    ("suggestions", ["Suggestions", "Sugerencias", "Suggestions", "Vorschläge", "اقتراحات"]),
    ("bookmark", ["Bookmark", "Marcador", "Signet", "Lesezeichen", "إشارة مرجعية"]),
    ("search_with", ["Search with", "Buscar con", "Rechercher avec", "Suchen mit", "ابحث باستخدام"]),
    ("unread", ["Unread", "No leído", "Non lu", "Ungelesen", "غير مقروء"]),
    // Leap-8 tab groups.
    ("tab_group", ["Tab group", "Grupo de pestañas", "Groupe d'onglets", "Tabgruppe", "مجموعة علامات تبويب"]),
    ("group_this_tab", ["Group this tab", "Agrupar esta pestaña", "Grouper cet onglet", "Diesen Tab gruppieren", "تجميع علامة التبويب هذه"]),
    ("ungroup_this_tab", ["Remove tab from group", "Quitar pestaña del grupo", "Retirer l'onglet du groupe", "Tab aus Gruppe entfernen", "إزالة علامة التبويب من المجموعة"]),
    ("group_by_site", ["Group tabs by site", "Agrupar pestañas por sitio", "Grouper les onglets par site", "Tabs nach Website gruppieren", "تجميع علامات التبويب حسب الموقع"]),
    ("group_created", ["Tab group created", "Grupo de pestañas creado", "Groupe d'onglets créé", "Tabgruppe erstellt", "تم إنشاء مجموعة علامات التبويب"]),
    ("group_removed", ["Tab removed from group", "Pestaña quitada del grupo", "Onglet retiré du groupe", "Tab aus Gruppe entfernt", "تمت إزالة علامة التبويب من المجموعة"]),
    ("groups_by_site_done", ["Tabs grouped by site", "Pestañas agrupadas por sitio", "Onglets groupés par site", "Tabs nach Website gruppiert", "تم تجميع علامات التبويب حسب الموقع"]),
    ("no_groups_by_site", ["No site has two or more ungrouped tabs", "Ningún sitio tiene dos o más pestañas sin agrupar", "Aucun site n'a deux onglets non groupés ou plus", "Keine Website hat zwei oder mehr ungruppierte Tabs", "لا يوجد موقع به علامتا تبويب غير مجمعتين أو أكثر"]),
    ("pinned_not_grouped", ["Pinned tabs cannot be grouped", "Las pestañas fijadas no se pueden agrupar", "Les onglets épinglés ne peuvent pas être groupés", "Angeheftete Tabs können nicht gruppiert werden", "لا يمكن تجميع علامات التبويب المثبتة"]),
    // Leap-9 site permissions.
    ("site_permissions", ["Site permissions", "Permisos de sitios", "Autorisations des sites", "Website-Berechtigungen", "أذونات المواقع"]),
    ("permissions_note", ["Decide what sites may use. Those requests are not implemented yet; decisions are stored and will apply when they are.", "Decide qué pueden usar los sitios. Las solicitudes de cámara, micrófono, ubicación, notificaciones y portapapeles aún no están implementadas; tus decisiones se guardan y se aplicarán cuando lo estén.", "Décidez ce que les sites peuvent utiliser. Les demandes de caméra, micro, position, notifications et presse-papiers ne sont pas encore implémentées ; vos décisions sont enregistrées et s'appliqueront alors.", "Entscheiden Sie, was Websites nutzen dürfen. Kamera-, Mikrofon-, Standort-, Benachrichtigungs- und Zwischenablage-Anfragen sind noch nicht umgesetzt; Ihre Entscheidungen werden gespeichert und gelten dann.", "قرر ما يمكن للمواقع استخدامه. طلبات الكاميرا والميكروفون والموقع والإشعارات والحافظة غير منفذة بعد؛ قراراتك محفوظة وستسري عند تنفيذها."]),
    ("perm_defaults", ["Defaults for new sites", "Valores predeterminados para sitios nuevos", "Valeurs par défaut pour les nouveaux sites", "Standard für neue Websites", "الإعدادات الافتراضية للمواقع الجديدة"]),
    ("perm_sites", ["Sites with their own decision", "Sitios con decisión propia", "Sites avec leur propre décision", "Websites mit eigener Entscheidung", "مواقع لها قرار خاص"]),
    ("perm_camera", ["Camera", "Cámara", "Caméra", "Kamera", "الكاميرا"]),
    ("perm_microphone", ["Microphone", "Micrófono", "Microphone", "Mikrofon", "الميكروفون"]),
    ("perm_location", ["Location", "Ubicación", "Position", "Standort", "الموقع"]),
    ("perm_notifications", ["Notifications", "Notificaciones", "Notifications", "Benachrichtigungen", "الإشعارات"]),
    ("perm_clipboard", ["Clipboard", "Portapapeles", "Presse-papiers", "Zwischenablage", "الحافظة"]),
    ("perm_autoplay", ["Autoplay", "Reproducción automática", "Lecture automatique", "Automatische Wiedergabe", "التشغيل التلقائي"]),
    ("perm_allow", ["Allow", "Permitir", "Autoriser", "Erlauben", "السماح"]),
    ("perm_ask", ["Ask", "Preguntar", "Demander", "Fragen", "السؤال"]),
    ("perm_block", ["Block", "Bloquear", "Bloquer", "Blockieren", "الحظر"]),
    ("no_site_permissions", ["No site has its own decision yet", "Ningún sitio tiene decisión propia aún", "Aucun site n'a encore sa propre décision", "Keine Website hat bisher eine eigene Entscheidung", "لا موقع له قرار خاص بعد"]),
    ("no_site_permissions_sub", ["Sites you decide for will appear here; until then the defaults above apply.", "Los sitios sobre los que decidas aparecerán aquí; hasta entonces se aplican los valores predeterminados.", "Les sites pour lesquels vous décidez apparaîtront ici ; en attendant, les valeurs par défaut s'appliquent.", "Websites, für die Sie entscheiden, erscheinen hier; bis dahin gilt der Standard oben.", "المواقع التي تقرر بشأنها ستظهر هنا؛ وحتى ذلك الحين تسري الإعدادات الافتراضية أعلاه."]),
    ("search_permissions_hint", ["Search site permissions", "Buscar permisos de sitios", "Rechercher des autorisations", "Website-Berechtigungen suchen", "بحث في أذونات المواقع"]),
    ("perm_reset", ["Reset", "Restablecer", "Réinitialiser", "Zurücksetzen", "إعادة تعيين"]),
    ("perm_reset_all", ["Reset all sites", "Restablecer todos los sitios", "Réinitialiser tous les sites", "Alle Websites zurücksetzen", "إعادة تعيين كل المواقع"]),
    ("perm_saved", ["Site permission saved", "Permiso de sitio guardado", "Autorisation enregistrée", "Website-Berechtigung gespeichert", "تم حفظ إذن الموقع"]),
    ("perm_reset_done", ["Site decisions reset to defaults", "Decisiones de sitios restablecidas", "Décisions des sites réinitialisées", "Website-Entscheidungen zurückgesetzt", "أعيد تعيين قرارات المواقع"]),
    // Leap-15 chrome editors (reading item + tab group).
    ("edit", ["Edit", "Editar", "Modifier", "Bearbeiten", "تحرير"]),
    ("edit_reading_item", ["Edit reading item", "Editar elemento de lectura", "Modifier l'élément de lecture", "Leselisteneintrag bearbeiten", "تحرير عنصر القراءة"]),
    ("edit_tab_group", ["Edit tab group", "Editar grupo de pestañas", "Modifier le groupe d'onglets", "Tabgruppe bearbeiten", "تحرير مجموعة علامات التبويب"]),
    ("field_title", ["Title", "Título", "Titre", "Titel", "العنوان"]),
    ("field_tags", ["Tags (comma separated)", "Etiquetas (separadas por comas)", "Étiquettes (séparées par des virgules)", "Tags (kommagetrennt)", "الوسوم (مفصولة بفواصل)"]),
    ("field_note", ["Note", "Nota", "Note", "Notiz", "ملاحظة"]),
    ("field_group_name", ["Group name", "Nombre del grupo", "Nom du groupe", "Gruppenname", "اسم المجموعة"]),
    ("group_color", ["Group color", "Color del grupo", "Couleur du groupe", "Gruppenfarbe", "لون المجموعة"]),
    ("save", ["Save", "Guardar", "Enregistrer", "Speichern", "حفظ"]),
    ("editor_hint", ["Tab moves between fields, Enter saves, Esc cancels", "Tab cambia de campo, Intro guarda, Esc cancela", "Tab change de champ, Entrée enregistre, Échap annule", "Tab wechselt das Feld, Eingabe speichert, Esc bricht ab", "Tab للتنقل بين الحقول، Enter للحفظ، Esc للإلغاء"]),
    ("sort", ["Sort", "Ordenar", "Trier", "Sortieren", "فرز"]),
    ("unread_only", ["Unread only", "Solo no leídos", "Non lus uniquement", "Nur ungelesene", "غير المقروء فقط"]),
    ("all_tags", ["All tags", "Todas las etiquetas", "Toutes les étiquettes", "Alle Tags", "كل الوسوم"]),
    ("import", ["Import", "Importar", "Importer", "Importieren", "استيراد"]),
    ("export", ["Export", "Exportar", "Exporter", "Exportieren", "تصدير"]),
    // Leap-16 drag-to-group / narrow strip / save metadata.
    ("tab_moved", ["Tab moved", "Pestaña movida", "Onglet déplacé", "Tab verschoben", "تم نقل علامة التبويب"]),
    ("tab_grouped", ["Tab added to group", "Pestaña añadida al grupo", "Onglet ajouté au groupe", "Tab zur Gruppe hinzugefügt", "أُضيفت علامة التبويب إلى المجموعة"]),
    ("drag_tab_hint", ["Drag a tab onto a group chip to group it", "Arrastra una pestaña a un grupo para agruparla", "Glissez un onglet sur un groupe pour le grouper", "Tab auf eine Gruppe ziehen, um ihn zu gruppieren", "اسحب علامة تبويب إلى مجموعة لتجميعها"]),
    ("drop_to_group", ["Drop to add to this group", "Suelta para añadir a este grupo", "Déposez pour ajouter à ce groupe", "Loslassen, um zur Gruppe hinzuzufügen", "أفلت للإضافة إلى هذه المجموعة"]),
    ("min_read", ["min read", "min de lectura", "min de lecture", "Min. Lesezeit", "دقيقة قراءة"]),
    ("saved_with_tags", ["Saved to reading list with tags", "Guardado en la lista de lectura con etiquetas", "Enregistré dans la liste de lecture avec étiquettes", "Mit Tags in der Leseliste gespeichert", "تم الحفظ في قائمة القراءة مع الوسوم"]),
    ("move_tab_left", ["Move tab left", "Mover pestaña a la izquierda", "Déplacer l'onglet à gauche", "Tab nach links verschieben", "نقل علامة التبويب لليسار"]),
    ("move_tab_right", ["Move tab right", "Mover pestaña a la derecha", "Déplacer l'onglet à droite", "Tab nach rechts verschieben", "نقل علامة التبويب لليمين"]),
    // Leap-17 multi-select / whole-group drag / tear-off.
    ("tabs_selected", ["tabs selected", "pestañas seleccionadas", "onglets sélectionnés", "Tabs ausgewählt", "علامات تبويب محددة"]),
    ("tabs_moved", ["tabs moved", "pestañas movidas", "onglets déplacés", "Tabs verschoben", "تم نقل علامات التبويب"]),
    ("tabs_grouped", ["tabs added to group", "pestañas añadidas al grupo", "onglets ajoutés au groupe", "Tabs zur Gruppe hinzugefügt", "أُضيفت علامات التبويب إلى المجموعة"]),
    ("group_moved", ["Tab group moved", "Grupo de pestañas movido", "Groupe d'onglets déplacé", "Tabgruppe verschoben", "تم نقل مجموعة علامات التبويب"]),
    ("drag_group_hint", ["Drag the group to move it; click to collapse or expand", "Arrastra el grupo para moverlo; clic para contraer o expandir", "Glissez le groupe pour le déplacer ; cliquez pour réduire ou développer", "Gruppe ziehen zum Verschieben; Klicken zum Ein-/Ausklappen", "اسحب المجموعة لنقلها؛ انقر للطي أو التوسيع"]),
    ("tear_off_hint", ["Release to open in a new window", "Suelta para abrir en una ventana nueva", "Relâchez pour ouvrir dans une nouvelle fenêtre", "Loslassen, um in neuem Fenster zu öffnen", "حرّر للفتح في نافذة جديدة"]),
    ("torn_off", ["tab(s) opened in a new window", "pestaña(s) abiertas en una ventana nueva", "onglet(s) ouvert(s) dans une nouvelle fenêtre", "Tab(s) in neuem Fenster geöffnet", "علامة/علامات تبويب فُتحت في نافذة جديدة"]),
    ("tear_off_failed", ["Could not open a new window; tabs stayed here", "No se pudo abrir una ventana nueva; las pestañas se quedaron aquí", "Impossible d'ouvrir une nouvelle fenêtre ; les onglets sont restés ici", "Neues Fenster konnte nicht geöffnet werden; Tabs blieben hier", "تعذر فتح نافذة جديدة؛ بقيت علامات التبويب هنا"]),
    ("group_selected", ["Group selected tabs", "Agrupar pestañas seleccionadas", "Grouper les onglets sélectionnés", "Ausgewählte Tabs gruppieren", "تجميع علامات التبويب المحددة"]),
    ("move_to_new_window", ["Move to new window", "Mover a una ventana nueva", "Déplacer vers une nouvelle fenêtre", "In neues Fenster verschieben", "النقل إلى نافذة جديدة"]),
    ("close_selected", ["Close selected tabs", "Cerrar pestañas seleccionadas", "Fermer les onglets sélectionnés", "Ausgewählte Tabs schließen", "إغلاق علامات التبويب المحددة"]),
    ("select_tabs_hint", ["Ctrl+click selects more tabs; Shift+click selects a range", "Ctrl+clic selecciona más pestañas; Mayús+clic selecciona un rango", "Ctrl+clic sélectionne plus d'onglets ; Maj+clic sélectionne une plage", "Strg+Klick wählt weitere Tabs; Umschalt+Klick wählt einen Bereich", "Ctrl+نقر يحدد المزيد؛ Shift+نقر يحدد نطاقًا"]),
];

fn catalog() -> MessageCatalog {
    let mut catalog = MessageCatalog::new("en");
    for (key, values) in STRINGS {
        for ((locale, _), value) in LANGUAGES.iter().zip(values.iter()) {
            catalog.add(locale, key, value);
        }
    }
    catalog.add_plural("en", "tabs", PluralCategory::One, "{count} tab");
    catalog.add_plural("en", "tabs", PluralCategory::Other, "{count} tabs");
    catalog.add_plural("es", "tabs", PluralCategory::One, "{count} pestaña");
    catalog.add_plural("es", "tabs", PluralCategory::Other, "{count} pestañas");
    catalog.add_plural("fr", "tabs", PluralCategory::One, "{count} onglet");
    catalog.add_plural("fr", "tabs", PluralCategory::Other, "{count} onglets");
    catalog.add_plural("de", "tabs", PluralCategory::One, "{count} Tab");
    catalog.add_plural("de", "tabs", PluralCategory::Other, "{count} Tabs");
    catalog.add_plural("ar", "tabs", PluralCategory::One, "علامة تبويب واحدة");
    catalog.add_plural("ar", "tabs", PluralCategory::Two, "علامتا تبويب");
    catalog.add_plural("ar", "tabs", PluralCategory::Few, "{count} علامات تبويب");
    catalog.add_plural("ar", "tabs", PluralCategory::Many, "{count} علامة تبويب");
    catalog.add_plural("ar", "tabs", PluralCategory::Other, "{count} علامة تبويب");
    catalog
}

/// Translate one chrome key for `locale` (English fallback).
pub fn tr(locale: &Locale, key: &str) -> String {
    catalog().format(locale, key, &[])
}

/// Pluralized tab count for the tab strip.
pub fn tabs_label(locale: &Locale, count: usize) -> String {
    catalog().format_plural(locale, "tabs", count as f64, &[])
}

/// Locale from an explicit tag, else `CRABBY_LANG`, else the
/// OS `LANG`, else English. Unsupported languages keep their
/// tag (catalog falls back to English; RTL still detected).
pub fn detect_locale(explicit: Option<&str>) -> Locale {
    if let Some(tag) = explicit {
        if !tag.trim().is_empty() {
            return Locale::parse(tag);
        }
    }
    for var in ["CRABBY_LANG", "LANG"] {
        if let Ok(value) = std::env::var(var) {
            let tag = value
                .split(['.', '@'])
                .next()
                .unwrap_or("")
                .replace('_', "-");
            if !tag.is_empty() && tag != "C" && tag != "POSIX" {
                return Locale::parse(&tag);
            }
        }
    }
    Locale::english()
}

/// Next language in the picker cycle after `current` tag.
pub fn next_language(current: &str) -> &'static str {
    let pos = LANGUAGES
        .iter()
        .position(|(id, _)| *id == current)
        .unwrap_or(0);
    LANGUAGES[(pos + 1) % LANGUAGES.len()].0
}

pub fn language_name(tag: &str) -> &'static str {
    LANGUAGES
        .iter()
        .find(|(id, _)| *id == tag)
        .map(|(_, name)| *name)
        .unwrap_or("English")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_translates_and_falls_back() {
        assert_eq!(tr(&Locale::parse("es"), "history"), "Historial");
        assert_eq!(tr(&Locale::parse("fr-CA"), "downloads"), "Téléchargements");
        assert_eq!(tr(&Locale::parse("pt"), "history"), "History");
        assert_eq!(tr(&Locale::parse("ar"), "settings"), "الإعدادات");
        assert!(Locale::parse("ar").is_rtl());
        assert!(!Locale::parse("de").is_rtl());
    }

    #[test]
    fn plural_tabs() {
        assert_eq!(tabs_label(&Locale::english(), 1), "1 tab");
        assert_eq!(tabs_label(&Locale::english(), 3), "3 tabs");
        assert_eq!(tabs_label(&Locale::parse("de"), 2), "2 Tabs");
    }

    #[test]
    fn leap1_keys_translate_fr_de_and_fall_back() {
        // New chrome keys: real fr/de text, not English copies.
        assert_eq!(tr(&Locale::parse("fr"), "reader_view"), "Vue lecture");
        assert_eq!(
            tr(&Locale::parse("de"), "print_pdf"),
            "Drucken / Als PDF speichern"
        );
        assert_eq!(
            tr(&Locale::parse("fr"), "clear_finished"),
            "Effacer les terminés"
        );
        assert_eq!(
            tr(&Locale::parse("de"), "tracking_protection"),
            "Schutz vor Tracking"
        );
        assert_eq!(tr(&Locale::parse("es"), "close_tab"), "Cerrar pestaña");
        assert_eq!(tr(&Locale::parse("ar"), "search_engine"), "محرك البحث");
        // English stays byte-identical to the pre-i18n chrome.
        assert_eq!(tr(&Locale::english(), "reader_view"), "Reader view");
        assert_eq!(tr(&Locale::english(), "zoom"), "Zoom");
        assert_eq!(tr(&Locale::english(), "find_placeholder"), "Find in page");
        // Unsupported locale falls back to English for new keys.
        assert_eq!(
            tr(&Locale::parse("pt"), "restore_tab"),
            "Restore closed tab"
        );
        assert_eq!(tr(&Locale::parse("pt"), "no_results"), "No results");
    }

    #[test]
    fn leap2_keys_translate_es_fr_de() {
        assert_eq!(
            tr(&Locale::parse("es"), "no_history"),
            "Aún no hay historial"
        );
        assert_eq!(tr(&Locale::parse("fr"), "paper_size"), "Format de papier");
        assert_eq!(tr(&Locale::parse("de"), "shortcuts"), "Verknüpfungen");
        assert!(tr(&Locale::parse("fr"), "clear_on_exit_desc").contains("historique"));
        assert!(tr(&Locale::parse("de"), "privacy_note").contains("Telemetrie"));
        assert_eq!(
            tr(&Locale::english(), "clear_on_exit_desc"),
            "History, cookies, cache and site storage are cleared when the browser closes"
        );
        // No leap-2 key silently falls back to English in es/fr/de
        // (except identical cognates like Pause/Standard/Scale-ish).
        for key in [
            "print_note",
            "history_note",
            "bookmarks_note",
            "downloads_note",
            "privacy_note",
        ] {
            for loc in ["es", "fr", "de"] {
                assert_ne!(
                    tr(&Locale::parse(loc), key),
                    tr(&Locale::english(), key),
                    "{key} {loc}"
                );
            }
        }
    }

    #[test]
    fn leap7_omnibox_keys_translate() {
        assert_eq!(tr(&Locale::parse("es"), "suggestions"), "Sugerencias");
        assert_eq!(tr(&Locale::parse("de"), "suggestions"), "Vorschläge");
        assert_eq!(tr(&Locale::parse("fr"), "bookmark"), "Signet");
        assert_eq!(tr(&Locale::english(), "search_with"), "Search with");
        assert_ne!(tr(&Locale::parse("ar"), "suggestions"), "Suggestions");
        assert_eq!(tr(&Locale::parse("pt"), "suggestions"), "Suggestions");
    }

    #[test]
    fn leap8_tab_group_keys_translate() {
        assert_eq!(tr(&Locale::parse("es"), "tab_group"), "Grupo de pestañas");
        assert_eq!(
            tr(&Locale::parse("de"), "group_by_site"),
            "Tabs nach Website gruppieren"
        );
        assert_eq!(tr(&Locale::english(), "group_this_tab"), "Group this tab");
        assert_ne!(tr(&Locale::parse("ar"), "tab_group"), "Tab group");
        assert_eq!(tr(&Locale::parse("pt"), "tab_group"), "Tab group");
    }

    #[test]
    fn leap9_permission_keys_translate() {
        assert_eq!(
            tr(&Locale::parse("es"), "site_permissions"),
            "Permisos de sitios"
        );
        assert_eq!(tr(&Locale::parse("de"), "perm_block"), "Blockieren");
        assert_eq!(tr(&Locale::parse("fr"), "perm_allow"), "Autoriser");
        assert_eq!(tr(&Locale::english(), "perm_camera"), "Camera");
        assert_ne!(
            tr(&Locale::parse("ar"), "site_permissions"),
            "Site permissions"
        );
        assert_eq!(tr(&Locale::parse("pt"), "perm_ask"), "Ask");
        for key in ["perm_defaults", "perm_sites", "permissions_note"] {
            for loc in ["es", "fr", "de", "ar"] {
                assert_ne!(
                    tr(&Locale::parse(loc), key),
                    tr(&Locale::english(), key),
                    "{key} {loc}"
                );
            }
        }
    }

    #[test]
    fn leap15_editor_keys_translate() {
        assert_eq!(
            tr(&Locale::parse("es"), "edit_tab_group"),
            "Editar grupo de pestañas"
        );
        assert_eq!(tr(&Locale::parse("de"), "save"), "Speichern");
        assert_eq!(
            tr(&Locale::english(), "field_tags"),
            "Tags (comma separated)"
        );
        assert_ne!(
            tr(&Locale::parse("ar"), "edit_reading_item"),
            "Edit reading item"
        );
        assert_eq!(tr(&Locale::parse("pt"), "import"), "Import");
        for key in [
            "edit_reading_item",
            "field_group_name",
            "editor_hint",
            "unread_only",
        ] {
            for loc in ["es", "fr", "de", "ar"] {
                assert_ne!(
                    tr(&Locale::parse(loc), key),
                    tr(&Locale::english(), key),
                    "{key} {loc}"
                );
            }
        }
    }

    #[test]
    fn leap16_drag_keys_translate() {
        assert_eq!(
            tr(&Locale::parse("es"), "tab_grouped"),
            "Pestaña añadida al grupo"
        );
        assert_eq!(
            tr(&Locale::parse("de"), "move_tab_left"),
            "Tab nach links verschieben"
        );
        assert_eq!(tr(&Locale::english(), "min_read"), "min read");
        assert_ne!(
            tr(&Locale::parse("ar"), "drag_tab_hint"),
            "Drag a tab onto a group chip to group it"
        );
        assert_eq!(tr(&Locale::parse("pt"), "tab_moved"), "Tab moved");
        for key in [
            "tab_moved",
            "drop_to_group",
            "saved_with_tags",
            "move_tab_right",
        ] {
            for loc in ["es", "fr", "de", "ar"] {
                assert_ne!(
                    tr(&Locale::parse(loc), key),
                    tr(&Locale::english(), key),
                    "{key} {loc}"
                );
            }
        }
    }

    #[test]
    fn leap17_selection_keys_translate() {
        assert_eq!(
            tr(&Locale::parse("es"), "move_to_new_window"),
            "Mover a una ventana nueva"
        );
        assert_eq!(
            tr(&Locale::parse("de"), "tear_off_hint"),
            "Loslassen, um in neuem Fenster zu öffnen"
        );
        for key in [
            "tabs_selected",
            "drag_group_hint",
            "torn_off",
            "group_selected",
            "select_tabs_hint",
        ] {
            for loc in ["es", "fr", "de", "ar"] {
                assert_ne!(
                    tr(&Locale::parse(loc), key),
                    tr(&Locale::english(), key),
                    "{key} {loc}"
                );
            }
        }
    }

    #[test]
    fn every_key_has_every_language() {
        for (key, values) in STRINGS {
            assert!(values.iter().all(|v| !v.is_empty()), "{key}");
        }
    }
}
