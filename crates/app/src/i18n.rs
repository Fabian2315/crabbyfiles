//! App localization: full message catalogs for en/es/fr/de/ru/ja/ar
//! plus partial core catalogs for hi/pt/zh/ko/it (`i18n_extra`,
//! labeled "(partial)" in the picker, English fallback for deeper
//! dialogs) wired
//! into the main chrome (sidebar, toolbar, headers, context menus,
//! status bar, settings, confirm dialogs) and, via
//! `i18n_dialogs`, the deeper dialogs (properties, batch rename,
//! duplicates, nearby, network, speed test, archive, organize,
//! migration, conflict/error/update), language preference +
//! system-locale detection, pluralized counts, and localized
//! number/size/date formatting. Built on `foundation::i18n`.
//!
//! The current locale is process-global (set at startup from the
//! saved preference / `CRABBY_LANG` / OS locale, and live when the
//! user changes it in Settings) because draw code everywhere takes
//! `&self`; threading a locale through every draw/hit-test signature
//! would touch the whole app for no behavioral gain. Strings not yet
//! in the catalog fall back to English via the catalog chain.

use foundation::i18n::{format_date, format_number, Date, Locale, MessageCatalog, PluralCategory};
use std::sync::{OnceLock, RwLock};

/// Languages with a complete catalog (every key in `STRINGS` and
/// `i18n_dialogs`): (id, native name shown in Settings). Row order
/// in those tables matches this order.
pub(crate) const FULL_LANGUAGES: [(&str, &str); 7] = [
    ("en", "English"),
    ("es", "Español"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("ru", "Русский"),
    ("ja", "日本語"),
    ("ar", "العربية"),
];

/// Languages with a partial core catalog (`i18n_extra`): main
/// chrome translated, deeper dialogs fall back to English. The
/// picker label says so in each language. Row order in
/// `EXTRA_STRINGS` matches this order.
pub(crate) const EXTRA_LANGUAGES: [(&str, &str); 5] = [
    ("hi", "हिन्दी (आंशिक)"),
    ("pt", "Português (parcial)"),
    ("zh", "中文（部分）"),
    ("ko", "한국어 (부분)"),
    ("it", "Italiano (parziale)"),
];

/// All shipped languages for the Settings picker: full first,
/// then partial.
pub(crate) const LANGUAGES: [(&str, &str); 12] = [
    FULL_LANGUAGES[0],
    FULL_LANGUAGES[1],
    FULL_LANGUAGES[2],
    FULL_LANGUAGES[3],
    FULL_LANGUAGES[4],
    FULL_LANGUAGES[5],
    FULL_LANGUAGES[6],
    EXTRA_LANGUAGES[0],
    EXTRA_LANGUAGES[1],
    EXTRA_LANGUAGES[2],
    EXTRA_LANGUAGES[3],
    EXTRA_LANGUAGES[4],
];

#[cfg(test)]
fn lang_index(language: &str) -> usize {
    LANGUAGES
        .iter()
        .position(|(id, _)| *id == language)
        .unwrap_or(0)
}

/// Message table: key -> [en, es, fr, de, ru, ja, ar].
/// Every row must have all seven; `catalog_completeness` test enforces
/// non-empty cells so a missing translation is a test failure, not a
/// silent English fallback in the UI.
const STRINGS: &[(&str, [&str; 7])] = &[
    // Sidebar / places
    (
        "sidebar.quick_access",
        [
            "QUICK ACCESS",
            "ACCESO RÁPIDO",
            "ACCÈS RAPIDE",
            "SCHNELLZUGRIFF",
            "БЫСТРЫЙ ДОСТУП",
            "クイックアクセス",
            "الوصول السريع",
        ],
    ),
    (
        "sidebar.network",
        [
            "NETWORK",
            "RED",
            "RÉSEAU",
            "NETZWERK",
            "СЕТЬ",
            "ネットワーク",
            "الشبكة",
        ],
    ),
    (
        "sidebar.saved_searches",
        [
            "SAVED SEARCHES",
            "BÚSQUEDAS GUARDADAS",
            "RECHERCHES ENREGISTRÉES",
            "GESPEICHERTE SUCHEN",
            "СОХРАНЁННЫЕ ПОИСКИ",
            "保存した検索",
            "عمليات بحث محفوظة",
        ],
    ),
    (
        "sidebar.tags",
        [
            "TAGS",
            "ETIQUETAS",
            "ÉTIQUETTES",
            "TAGS",
            "ТЕГИ",
            "タグ",
            "الوسوم",
        ],
    ),
    (
        "sidebar.connect",
        [
            "Connect to server",
            "Conectar a servidor",
            "Connexion serveur",
            "Mit Server verbinden",
            "Подключить к серверу",
            "サーバーに接続",
            "الاتصال بالخادم",
        ],
    ),
    (
        "sidebar.all_items",
        [
            "All items",
            "Todos los elementos",
            "Tous les éléments",
            "Alle Elemente",
            "Все элементы",
            "すべての項目",
            "كل العناصر",
        ],
    ),
    (
        "place.home",
        [
            "Home",
            "Inicio",
            "Accueil",
            "Start",
            "Домой",
            "ホーム",
            "الرئيسية",
        ],
    ),
    (
        "place.desktop",
        [
            "Desktop",
            "Escritorio",
            "Bureau",
            "Desktop",
            "Рабочий стол",
            "デスクトップ",
            "سطح المكتب",
        ],
    ),
    (
        "place.documents",
        [
            "Documents",
            "Documentos",
            "Documents",
            "Dokumente",
            "Документы",
            "ドキュメント",
            "المستندات",
        ],
    ),
    (
        "place.downloads",
        [
            "Downloads",
            "Descargas",
            "Téléchargements",
            "Downloads",
            "Загрузки",
            "ダウンロード",
            "التنزيلات",
        ],
    ),
    (
        "place.pictures",
        [
            "Pictures",
            "Imágenes",
            "Images",
            "Bilder",
            "Изображения",
            "ピクチャ",
            "الصور",
        ],
    ),
    (
        "place.music",
        [
            "Music",
            "Música",
            "Musique",
            "Musik",
            "Музыка",
            "ミュージック",
            "الموسيقى",
        ],
    ),
    (
        "place.videos",
        [
            "Videos",
            "Vídeos",
            "Vidéos",
            "Videos",
            "Видео",
            "ビデオ",
            "مقاطع الفيديو",
        ],
    ),
    (
        "place.computer",
        [
            "Computer (/)",
            "Equipo (/)",
            "Ordinateur (/)",
            "Computer (/)",
            "Компьютер (/)",
            "コンピューター (/)",
            "الكمبيوتر (/)",
        ],
    ),
    // Toolbar / fields
    (
        "field.path",
        ["Path", "Ruta", "Chemin", "Pfad", "Путь", "パス", "المسار"],
    ),
    (
        "field.search_folder",
        [
            "Search this folder",
            "Buscar en esta carpeta",
            "Rechercher dans ce dossier",
            "Diesen Ordner durchsuchen",
            "Поиск в этой папке",
            "このフォルダーを検索",
            "البحث في هذا المجلد",
        ],
    ),
    (
        "top.dark",
        [
            "Dark",
            "Oscuro",
            "Sombre",
            "Dunkel",
            "Тёмная",
            "ダーク",
            "داكن",
        ],
    ),
    (
        "top.light",
        [
            "Light",
            "Claro",
            "Clair",
            "Hell",
            "Светлая",
            "ライト",
            "فاتح",
        ],
    ),
    (
        "top.preview",
        [
            "Preview",
            "Vista previa",
            "Aperçu",
            "Vorschau",
            "Предпросмотр",
            "プレビュー",
            "معاينة",
        ],
    ),
    (
        "top.dual",
        [
            "Dual",
            "Doble",
            "Double",
            "Geteilt",
            "Две панели",
            "デュアル",
            "مزدوج",
        ],
    ),
    (
        "top.term",
        [
            "Term",
            "Terminal",
            "Terminal",
            "Terminal",
            "Терминал",
            "端末",
            "الطرفية",
        ],
    ),
    // Views / columns / header
    (
        "view.list",
        [
            "List",
            "Lista",
            "Liste",
            "Liste",
            "Список",
            "リスト",
            "قائمة",
        ],
    ),
    (
        "view.grid",
        [
            "Grid",
            "Cuadrícula",
            "Grille",
            "Raster",
            "Сетка",
            "グリッド",
            "شبكة",
        ],
    ),
    (
        "view.columns",
        [
            "Columns",
            "Columnas",
            "Colonnes",
            "Spalten",
            "Колонки",
            "カラム",
            "أعمدة",
        ],
    ),
    (
        "view.gallery",
        [
            "Gallery",
            "Galería",
            "Galerie",
            "Galerie",
            "Галерея",
            "ギャラリー",
            "معرض",
        ],
    ),
    (
        "view.grid_hint",
        [
            "Grid view",
            "Vista de cuadrícula",
            "Vue grille",
            "Rasteransicht",
            "Вид сеткой",
            "グリッド表示",
            "عرض الشبكة",
        ],
    ),
    (
        "view.columns_hint",
        [
            "Column view — click a folder to drill in, ← goes back",
            "Columnas: clic en una carpeta para entrar, ← vuelve",
            "Colonnes : cliquez un dossier, ← retour",
            "Spalten: Ordner anklicken, ← zurück",
            "Колонки: щелчок по папке открывает её, ← назад",
            "カラム表示 — フォルダーをクリック、←で戻る",
            "عرض الأعمدة — انقر مجلدًا للدخول، ← للرجوع",
        ],
    ),
    (
        "view.gallery_hint",
        [
            "Gallery view — ← → to browse, double-click to open",
            "Galería: ← → para explorar, doble clic para abrir",
            "Galerie : ← → pour parcourir, double-clic pour ouvrir",
            "Galerie: ← → blättern, Doppelklick zum Öffnen",
            "Галерея: ← → листать, двойной щелчок открывает",
            "ギャラリー — ← →で移動、ダブルクリックで開く",
            "عرض المعرض — ← → للتصفح، نقر مزدوج للفتح",
        ],
    ),
    (
        "col.name",
        ["Name", "Nombre", "Nom", "Name", "Имя", "名前", "الاسم"],
    ),
    (
        "col.type",
        ["Type", "Tipo", "Type", "Typ", "Тип", "種類", "النوع"],
    ),
    (
        "col.size",
        [
            "Size",
            "Tamaño",
            "Taille",
            "Größe",
            "Размер",
            "サイズ",
            "الحجم",
        ],
    ),
    (
        "col.modified",
        [
            "Modified",
            "Modificado",
            "Modifié",
            "Geändert",
            "Изменён",
            "更新日時",
            "تاريخ التعديل",
        ],
    ),
    (
        "col.extension",
        ["Extension", "Extensión", "Extension", "Dateiendung", "Расширение", "拡張子", "الامتداد"],
    ),
    (
        "col.rating",
        ["Rating", "Valoración", "Note", "Bewertung", "Рейтинг", "評価", "التقييم"],
    ),
    (
        "col.tags",
        ["Tags", "Etiquetas", "Étiquettes", "Tags", "Теги", "タグ", "الوسوم"],
    ),
    (
        "col.menu_title",
        ["Columns", "Columnas", "Colonnes", "Spalten", "Столбцы", "列", "الأعمدة"],
    ),
    (
        "col.fit",
        [
            "Size columns to fit",
            "Ajustar columnas al contenido",
            "Ajuster les colonnes au contenu",
            "Spalten an den Inhalt anpassen",
            "Подогнать ширину столбцов",
            "列幅を内容に合わせる",
            "ملاءمة عرض الأعمدة للمحتوى",
        ],
    ),
    (
        "col.reset",
        [
            "Reset columns",
            "Restablecer columnas",
            "Réinitialiser les colonnes",
            "Spalten zurücksetzen",
            "Сбросить столбцы",
            "列をリセット",
            "إعادة تعيين الأعمدة",
        ],
    ),
    (
        "col.shown",
        [
            "{name} column shown",
            "Columna {name} visible",
            "Colonne {name} affichée",
            "Spalte {name} eingeblendet",
            "Столбец {name} показан",
            "{name} 列を表示しました",
            "ظهر عمود {name}",
        ],
    ),
    (
        "col.hidden",
        [
            "{name} column hidden",
            "Columna {name} oculta",
            "Colonne {name} masquée",
            "Spalte {name} ausgeblendet",
            "Столбец {name} скрыт",
            "{name} 列を非表示にしました",
            "اختفى عمود {name}",
        ],
    ),
    (
        "col.fit_done",
        [
            "Columns sized to fit",
            "Columnas ajustadas al contenido",
            "Colonnes ajustées au contenu",
            "Spalten an den Inhalt angepasst",
            "Ширина столбцов подогнана",
            "列幅を内容に合わせました",
            "تمت ملاءمة عرض الأعمدة",
        ],
    ),
    (
        "col.reset_done",
        [
            "Columns reset",
            "Columnas restablecidas",
            "Colonnes réinitialisées",
            "Spalten zurückgesetzt",
            "Столбцы сброшены",
            "列をリセットしました",
            "أُعيد تعيين الأعمدة",
        ],
    ),
    (
        "header.hidden",
        [
            "Hidden",
            "Ocultos",
            "Masqués",
            "Versteckt",
            "Скрытые",
            "隠し",
            "المخفية",
        ],
    ),
    (
        "header.close",
        [
            "Close",
            "Cerrar",
            "Fermer",
            "Schließen",
            "Закрыть",
            "閉じる",
            "إغلاق",
        ],
    ),
    (
        "header.disconnect",
        [
            "Disconnect",
            "Desconectar",
            "Déconnecter",
            "Trennen",
            "Отключить",
            "切断",
            "قطع الاتصال",
        ],
    ),
    (
        "preview.select",
        [
            "Select a file to preview it.",
            "Selecciona un archivo para verlo.",
            "Sélectionnez un fichier pour l'aperçu.",
            "Eine Datei für die Vorschau auswählen.",
            "Выберите файл для предпросмотра.",
            "プレビューするファイルを選択。",
            "اختر ملفًا لمعاينته.",
        ],
    ),
    (
        "sidebar.tags_hint",
        [
            "Right-click a file for tags",
            "Clic derecho → Etiquetas…",
            "Clic droit → Étiquettes…",
            "Rechtsklick auf eine Datei → Tags & Bewertung…",
            "Правый щелчок → Теги и рейтинг…",
            "右クリック → タグと評価…",
            "انقر بزر الفأرة الأيمن ← الوسوم…",
        ],
    ),
    (
        "kind.folder",
        [
            "Folder",
            "Carpeta",
            "Dossier",
            "Ordner",
            "Папка",
            "フォルダー",
            "مجلد",
        ],
    ),
    // Context menu
    (
        "menu.open",
        [
            "Open",
            "Abrir",
            "Ouvrir",
            "Öffnen",
            "Открыть",
            "開く",
            "فتح",
        ],
    ),
    (
        "menu.copy",
        [
            "Copy",
            "Copiar",
            "Copier",
            "Kopieren",
            "Копировать",
            "コピー",
            "نسخ",
        ],
    ),
    (
        "menu.cut",
        [
            "Cut",
            "Cortar",
            "Couper",
            "Ausschneiden",
            "Вырезать",
            "切り取り",
            "قص",
        ],
    ),
    (
        "menu.copy_path",
        [
            "Copy Path",
            "Copiar ruta",
            "Copier le chemin",
            "Pfad kopieren",
            "Копировать путь",
            "パスをコピー",
            "نسخ المسار",
        ],
    ),
    (
        "menu.copy_name",
        [
            "Copy Name",
            "Copiar nombre",
            "Copier le nom",
            "Name kopieren",
            "Копировать имя",
            "名前をコピー",
            "نسخ الاسم",
        ],
    ),
    (
        "menu.copy_current_path",
        [
            "Copy Current Path",
            "Copiar ruta actual",
            "Copier le chemin actuel",
            "Aktuellen Pfad kopieren",
            "Копировать текущий путь",
            "現在のパスをコピー",
            "نسخ المسار الحالي",
        ],
    ),
    (
        "menu.quick_look",
        [
            "Quick Look",
            "Vista rápida",
            "Aperçu rapide",
            "Schnellansicht",
            "Быстрый просмотр",
            "クイックルック",
            "نظرة سريعة",
        ],
    ),
    (
        "menu.rename",
        [
            "Rename",
            "Renombrar",
            "Renommer",
            "Umbenennen",
            "Переименовать",
            "名前を変更",
            "إعادة تسمية",
        ],
    ),
    (
        "menu.batch_rename",
        [
            "Batch Rename…",
            "Renombrar en lote…",
            "Renommer par lot…",
            "Gruppenumbenennung…",
            "Групповое переименование…",
            "一括名前変更…",
            "إعادة تسمية جماعية…",
        ],
    ),
    (
        "menu.nearby",
        [
            "Share Nearby…",
            "Compartir cerca…",
            "Partager à proximité…",
            "In der Nähe teilen…",
            "Поделиться рядом…",
            "近くのデバイスと共有…",
            "مشاركة قريبة…",
        ],
    ),
    (
        "menu.tags",
        [
            "Tags & Rating…",
            "Etiquetas y valoración…",
            "Étiquettes et note…",
            "Tags & Bewertung…",
            "Теги и рейтинг…",
            "タグと評価…",
            "الوسوم والتقييم…",
        ],
    ),
    (
        "menu.add_shelf",
        [
            "Add to Shelf",
            "Añadir al estante",
            "Ajouter à l'étagère",
            "Zur Ablage hinzufügen",
            "Добавить на полку",
            "シェルフに追加",
            "إضافة إلى الرف",
        ],
    ),
    (
        "menu.trash",
        [
            "Delete to Trash",
            "Mover a la papelera",
            "Mettre à la corbeille",
            "In den Papierkorb",
            "В корзину",
            "ゴミ箱へ移動",
            "نقل إلى المهملات",
        ],
    ),
    (
        "menu.properties",
        [
            "Properties",
            "Propiedades",
            "Propriétés",
            "Eigenschaften",
            "Свойства",
            "プロパティ",
            "الخصائص",
        ],
    ),
    (
        "menu.refresh",
        [
            "Refresh",
            "Actualizar",
            "Actualiser",
            "Aktualisieren",
            "Обновить",
            "更新",
            "تحديث",
        ],
    ),
    (
        "menu.settings",
        [
            "Settings…",
            "Ajustes…",
            "Paramètres…",
            "Einstellungen…",
            "Настройки…",
            "設定…",
            "الإعدادات…",
        ],
    ),
    (
        "menu.new_folder",
        [
            "New Folder",
            "Nueva carpeta",
            "Nouveau dossier",
            "Neuer Ordner",
            "Новая папка",
            "新しいフォルダー",
            "مجلد جديد",
        ],
    ),
    (
        "menu.paste",
        [
            "Paste",
            "Pegar",
            "Coller",
            "Einfügen",
            "Вставить",
            "貼り付け",
            "لصق",
        ],
    ),
    (
        "menu.paste_file",
        [
            "Paste Clipboard as File",
            "Pegar portapapeles como archivo",
            "Coller le presse-papiers comme fichier",
            "Zwischenablage als Datei einfügen",
            "Вставить буфер как файл",
            "クリップボードをファイルとして貼り付け",
            "لصق الحافظة كملف",
        ],
    ),
    (
        "menu.shelf",
        [
            "Drag Shelf",
            "Estante",
            "Étagère",
            "Ablage",
            "Полка",
            "シェルフ",
            "الرف",
        ],
    ),
    (
        "menu.duplicates",
        [
            "Find Duplicates",
            "Buscar duplicados",
            "Trouver les doublons",
            "Duplikate finden",
            "Найти дубликаты",
            "重複を検索",
            "البحث عن التكرارات",
        ],
    ),
    (
        "menu.treemap",
        [
            "Disk Usage Treemap",
            "Mapa de uso del disco",
            "Carte d'utilisation du disque",
            "Speicherbelegung (Treemap)",
            "Карта диска",
            "ディスク使用量マップ",
            "خريطة استخدام القرص",
        ],
    ),
    (
        "menu.show_hidden",
        [
            "Show Hidden Files",
            "Mostrar archivos ocultos",
            "Afficher les fichiers masqués",
            "Versteckte Dateien anzeigen",
            "Показывать скрытые файлы",
            "隠しファイルを表示",
            "إظهار الملفات المخفية",
        ],
    ),
    (
        "menu.list_view",
        [
            "List View",
            "Vista de lista",
            "Vue liste",
            "Listenansicht",
            "Вид списком",
            "リスト表示",
            "عرض القائمة",
        ],
    ),
    (
        "menu.grid_view",
        [
            "Grid View",
            "Vista de cuadrícula",
            "Vue grille",
            "Rasteransicht",
            "Вид сеткой",
            "グリッド表示",
            "عرض الشبكة",
        ],
    ),
    (
        "menu.column_view",
        [
            "Column View",
            "Vista de columnas",
            "Vue colonnes",
            "Spaltenansicht",
            "Вид колонками",
            "カラム表示",
            "عرض الأعمدة",
        ],
    ),
    (
        "menu.gallery_view",
        [
            "Gallery View",
            "Vista de galería",
            "Vue galerie",
            "Galerieansicht",
            "Вид галереей",
            "ギャラリー表示",
            "عرض المعرض",
        ],
    ),
    // Group by (Explorer Leap-6)
    (
        "group.by",
        [
            "Group by",
            "Agrupar por",
            "Grouper par",
            "Gruppieren nach",
            "Группировать по",
            "グループ化",
            "تجميع حسب",
        ],
    ),
    (
        "group.none",
        ["None", "Ninguno", "Aucun", "Keine", "Нет", "なし", "بدون"],
    ),
    (
        "group.name",
        ["Name", "Nombre", "Nom", "Name", "Имя", "名前", "الاسم"],
    ),
    (
        "group.type",
        ["Type", "Tipo", "Type", "Typ", "Тип", "種類", "النوع"],
    ),
    (
        "group.size",
        [
            "Size",
            "Tamaño",
            "Taille",
            "Größe",
            "Размер",
            "サイズ",
            "الحجم",
        ],
    ),
    (
        "group.modified",
        [
            "Date modified",
            "Fecha de modificación",
            "Date de modification",
            "Änderungsdatum",
            "Дата изменения",
            "更新日時",
            "تاريخ التعديل",
        ],
    ),
    (
        "group.extension",
        [
            "Extension",
            "Extensión",
            "Extension",
            "Dateiendung",
            "Расширение",
            "拡張子",
            "الامتداد",
        ],
    ),
    (
        "group.collapse_all",
        [
            "Collapse all groups",
            "Contraer todos los grupos",
            "Réduire tous les groupes",
            "Alle Gruppen einklappen",
            "Свернуть все группы",
            "すべてのグループを折りたたむ",
            "طي كل المجموعات",
        ],
    ),
    (
        "group.expand_all",
        [
            "Expand all groups",
            "Expandir todos los grupos",
            "Développer tous les groupes",
            "Alle Gruppen ausklappen",
            "Развернуть все группы",
            "すべてのグループを展開",
            "توسيع كل المجموعات",
        ],
    ),
    (
        "group.off",
        [
            "Grouping off",
            "Agrupación desactivada",
            "Groupement désactivé",
            "Gruppierung aus",
            "Группировка отключена",
            "グループ化オフ",
            "التجميع متوقف",
        ],
    ),
    (
        "group.grouped_by",
        [
            "Grouped by {key}",
            "Agrupado por {key}",
            "Groupé par {key}",
            "Gruppiert nach {key}",
            "Сгруппировано по: {key}",
            "{key}でグループ化",
            "مجموعة حسب {key}",
        ],
    ),
    (
        "group.status",
        [
            "Grouped by {key} · {count} groups",
            "Agrupado por {key} · {count} grupos",
            "Groupé par {key} · {count} groupes",
            "Gruppiert nach {key} · {count} Gruppen",
            "Сгруппировано по: {key} · групп: {count}",
            "{key}でグループ化 · {count} グループ",
            "مجموعة حسب {key} · {count} مجموعات",
        ],
    ),
    (
        "group.hidden",
        [
            "{count} hidden in collapsed groups",
            "{count} ocultos en grupos contraídos",
            "{count} masqués dans les groupes réduits",
            "Ausgeblendete Elemente in eingeklappten Gruppen: {count}",
            "Скрыто в свёрнутых группах: {count}",
            "折りたたまれたグループに {count} 件非表示",
            "{count} مخفية في مجموعات مطوية",
        ],
    ),
    (
        "group.bucket.folders",
        [
            "Folders",
            "Carpetas",
            "Dossiers",
            "Ordner",
            "Папки",
            "フォルダー",
            "المجلدات",
        ],
    ),
    (
        "group.bucket.all_items",
        [
            "All items",
            "Todos los elementos",
            "Tous les éléments",
            "Alle Elemente",
            "Все элементы",
            "すべての項目",
            "كل العناصر",
        ],
    ),
    (
        "group.bucket.unknown_date",
        [
            "Unknown date",
            "Fecha desconocida",
            "Date inconnue",
            "Unbekanntes Datum",
            "Неизвестная дата",
            "不明な日付",
            "تاريخ غير معروف",
        ],
    ),
    (
        "group.bucket.no_extension",
        [
            "No extension",
            "Sin extensión",
            "Sans extension",
            "Keine Dateiendung",
            "Без расширения",
            "拡張子なし",
            "بدون امتداد",
        ],
    ),
    (
        "group.bucket.other",
        [
            "Other",
            "Otros",
            "Autre",
            "Andere",
            "Прочие",
            "その他",
            "أخرى",
        ],
    ),
    (
        "group.bucket.future",
        [
            "Future",
            "Futuro",
            "Futur",
            "Zukunft",
            "Будущее",
            "未来",
            "المستقبل",
        ],
    ),
    (
        "group.bucket.today",
        [
            "Today",
            "Hoy",
            "Aujourd'hui",
            "Heute",
            "Сегодня",
            "今日",
            "اليوم",
        ],
    ),
    (
        "group.bucket.yesterday",
        [
            "Yesterday",
            "Ayer",
            "Hier",
            "Gestern",
            "Вчера",
            "昨日",
            "أمس",
        ],
    ),
    (
        "group.bucket.this_week",
        [
            "This week",
            "Esta semana",
            "Cette semaine",
            "Diese Woche",
            "На этой неделе",
            "今週",
            "هذا الأسبوع",
        ],
    ),
    (
        "group.bucket.last_week",
        [
            "Last week",
            "Semana pasada",
            "Semaine dernière",
            "Letzte Woche",
            "На прошлой неделе",
            "先週",
            "الأسبوع الماضي",
        ],
    ),
    (
        "group.bucket.this_month",
        [
            "This month",
            "Este mes",
            "Ce mois-ci",
            "Diesen Monat",
            "В этом месяце",
            "今月",
            "هذا الشهر",
        ],
    ),
    (
        "group.bucket.last_month",
        [
            "Last month",
            "Mes pasado",
            "Mois dernier",
            "Letzten Monat",
            "В прошлом месяце",
            "先月",
            "الشهر الماضي",
        ],
    ),
    (
        "group.bucket.earlier_this_year",
        [
            "Earlier this year",
            "Antes este año",
            "Plus tôt cette année",
            "Dieses Jahr (früher)",
            "Ранее в этом году",
            "今年の前半",
            "في وقت سابق من هذا العام",
        ],
    ),
    (
        "group.bucket.last_year",
        [
            "Last year",
            "Año pasado",
            "L'année dernière",
            "Letztes Jahr",
            "В прошлом году",
            "昨年",
            "العام الماضي",
        ],
    ),
    (
        "group.bucket.long_ago",
        [
            "A long time ago",
            "Hace mucho tiempo",
            "Il y a longtemps",
            "Vor langer Zeit",
            "Давно",
            "ずっと前",
            "منذ زمن طويل",
        ],
    ),
    (
        "group.bucket.empty",
        [
            "Empty (0 KB)",
            "Vacío (0 KB)",
            "Vide (0 Ko)",
            "Leer (0 KB)",
            "Пустые (0 КБ)",
            "空 (0 KB)",
            "فارغ (0 KB)",
        ],
    ),
    (
        "group.bucket.tiny",
        [
            "Tiny (0 - 16 KB)",
            "Diminuto (0 - 16 KB)",
            "Minuscule (0 - 16 Ko)",
            "Winzig (0 - 16 KB)",
            "Крошечные (0 - 16 КБ)",
            "極小 (0 - 16 KB)",
            "صغير جدًا (0 - 16 KB)",
        ],
    ),
    (
        "group.bucket.small",
        [
            "Small (16 KB - 1 MB)",
            "Pequeño (16 KB - 1 MB)",
            "Petit (16 Ko - 1 Mo)",
            "Klein (16 KB - 1 MB)",
            "Маленькие (16 КБ - 1 МБ)",
            "小 (16 KB - 1 MB)",
            "صغير (16 KB - 1 MB)",
        ],
    ),
    (
        "group.bucket.medium",
        [
            "Medium (1 - 128 MB)",
            "Mediano (1 - 128 MB)",
            "Moyen (1 - 128 Mo)",
            "Mittel (1 - 128 MB)",
            "Средние (1 - 128 МБ)",
            "中 (1 - 128 MB)",
            "متوسط (1 - 128 MB)",
        ],
    ),
    (
        "group.bucket.large",
        [
            "Large (128 MB - 1 GB)",
            "Grande (128 MB - 1 GB)",
            "Grand (128 Mo - 1 Go)",
            "Groß (128 MB - 1 GB)",
            "Большие (128 МБ - 1 ГБ)",
            "大 (128 MB - 1 GB)",
            "كبير (128 MB - 1 GB)",
        ],
    ),
    (
        "group.bucket.huge",
        [
            "Huge (1 - 4 GB)",
            "Enorme (1 - 4 GB)",
            "Énorme (1 - 4 Go)",
            "Riesig (1 - 4 GB)",
            "Огромные (1 - 4 ГБ)",
            "特大 (1 - 4 GB)",
            "ضخم (1 - 4 GB)",
        ],
    ),
    (
        "group.bucket.gigantic",
        [
            "Gigantic (> 4 GB)",
            "Gigantesco (> 4 GB)",
            "Gigantesque (> 4 Go)",
            "Gigantisch (> 4 GB)",
            "Гигантские (> 4 ГБ)",
            "巨大 (> 4 GB)",
            "عملاق (> 4 GB)",
        ],
    ),
    // Filename portability audit (Explorer Leap-7)
    (
        "menu.name_audit",
        [
            "Check Filename Portability",
            "Comprobar portabilidad de nombres",
            "Vérifier la portabilité des noms",
            "Dateinamen auf Kompatibilität prüfen",
            "Проверить переносимость имён",
            "ファイル名の互換性を確認",
            "فحص توافق أسماء الملفات",
        ],
    ),
    (
        "cmd.name_audit",
        [
            "Check Filename Portability in Folder",
            "Comprobar portabilidad de nombres en la carpeta",
            "Vérifier la portabilité des noms du dossier",
            "Dateinamen im Ordner auf Kompatibilität prüfen",
            "Проверить переносимость имён в папке",
            "フォルダー内のファイル名の互換性を確認",
            "فحص توافق أسماء الملفات في المجلد",
        ],
    ),
    (
        "name_audit.clean",
        [
            "Filename check: {count} items scanned, all names portable",
            "Nombres: {count} elementos revisados, todos portables",
            "Noms : {count} éléments vérifiés, tous portables",
            "Dateinamen geprüft: {count} Einträge, alle Namen kompatibel",
            "Имена: проверено {count}, все переносимые",
            "ファイル名チェック: {count} 件確認、すべて互換性あり",
            "فحص الأسماء: تم فحص {count} عنصرًا، كل الأسماء متوافقة",
        ],
    ),
    (
        "name_audit.found",
        [
            "Filename check: {count} problem names in {scanned} items ({detail})",
            "Nombres: {count} nombres problemáticos en {scanned} elementos ({detail})",
            "Noms : {count} noms problématiques sur {scanned} éléments ({detail})",
            "Dateinamen: {count} problematische Namen in {scanned} Einträgen ({detail})",
            "Имена: проблемных имён {count} из {scanned} ({detail})",
            "ファイル名チェック: {scanned} 件中 {count} 件に問題 ({detail})",
            "فحص الأسماء: {count} اسمًا فيه مشكلة من {scanned} عنصرًا ({detail})",
        ],
    ),
    (
        "name_audit.truncated",
        [
            "Filename check stopped early: {count} problem names so far in {scanned} items ({detail})",
            "Revisión detenida antes: {count} nombres problemáticos hasta ahora en {scanned} elementos ({detail})",
            "Vérification interrompue : {count} noms problématiques pour l'instant sur {scanned} éléments ({detail})",
            "Prüfung vorzeitig gestoppt: bisher {count} problematische Namen in {scanned} Einträgen ({detail})",
            "Проверка остановлена досрочно: пока проблемных имён {count} из {scanned} ({detail})",
            "ファイル名チェックを途中で停止: {scanned} 件中 {count} 件に問題 ({detail})",
            "توقف فحص الأسماء مبكرًا: {count} اسمًا فيه مشكلة حتى الآن من {scanned} عنصرًا ({detail})",
        ],
    ),
    // Checksum manifests (Explorer Leap-8)
    (
        "menu.checksum_create",
        [
            "Create Checksum Manifest (SHA256SUMS)",
            "Crear manifiesto de sumas (SHA256SUMS)",
            "Créer un manifeste de sommes (SHA256SUMS)",
            "Prüfsummendatei erstellen (SHA256SUMS)",
            "Создать манифест контрольных сумм (SHA256SUMS)",
            "チェックサムマニフェストを作成 (SHA256SUMS)",
            "إنشاء ملف المجاميع الاختبارية (SHA256SUMS)",
        ],
    ),
    (
        "menu.checksum_verify",
        [
            "Verify Checksum Manifest",
            "Verificar manifiesto de sumas",
            "Vérifier le manifeste de sommes",
            "Prüfsummendatei prüfen",
            "Проверить манифест контрольных сумм",
            "チェックサムマニフェストを検証",
            "التحقق من ملف المجاميع الاختبارية",
        ],
    ),
    (
        "cmd.checksum_create",
        [
            "Create SHA256SUMS for Folder",
            "Crear SHA256SUMS para la carpeta",
            "Créer SHA256SUMS pour le dossier",
            "SHA256SUMS für Ordner erstellen",
            "Создать SHA256SUMS для папки",
            "フォルダーの SHA256SUMS を作成",
            "إنشاء SHA256SUMS للمجلد",
        ],
    ),
    (
        "cmd.checksum_verify",
        [
            "Verify Folder Checksums",
            "Verificar sumas de la carpeta",
            "Vérifier les sommes du dossier",
            "Prüfsummen für Ordner prüfen",
            "Проверить контрольные суммы папки",
            "フォルダーのチェックサムを検証",
            "التحقق من مجاميع المجلد",
        ],
    ),
    (
        "menu.checksum_create_alg",
        [
            "Create Checksum Manifest ({name}, {algorithm})",
            "Crear manifiesto de sumas ({name}, {algorithm})",
            "Créer un manifeste de sommes ({name}, {algorithm})",
            "Prüfsummendatei erstellen ({name}, {algorithm})",
            "Создать манифест контрольных сумм ({name}, {algorithm})",
            "チェックサムマニフェストを作成 ({name}, {algorithm})",
            "إنشاء ملف المجاميع الاختبارية ({name}, {algorithm})",
        ],
    ),
    (
        "cmd.checksum_create_alg",
        [
            "Create {name} for Folder ({algorithm})",
            "Crear {name} para la carpeta ({algorithm})",
            "Créer {name} pour le dossier ({algorithm})",
            "{name} für Ordner erstellen ({algorithm})",
            "Создать {name} для папки ({algorithm})",
            "フォルダーの {name} を作成 ({algorithm})",
            "إنشاء {name} للمجلد ({algorithm})",
        ],
    ),
    (
        "checksum.weak_note",
        [
            "(weak algorithm: corruption check only, not authenticity)",
            "(algoritmo débil: solo detecta daños, no autenticidad)",
            "(algorithme faible : détecte les dommages, pas l'authenticité)",
            "(schwacher Algorithmus: erkennt Beschädigungen, bestätigt keine Echtheit)",
            "(слабый алгоритм: только проверка повреждений, не подлинности)",
            "(弱いアルゴリズム: 破損確認のみで真正性は保証されません)",
            "(خوارزمية ضعيفة: فحص تلف فقط، لا أصالة)",
        ],
    ),
    (
        "checksum.created",
        [
            "Checksum manifest created: {count} files in {name}",
            "Manifiesto creado: {count} archivos en {name}",
            "Manifeste créé : {count} fichiers dans {name}",
            "Prüfsummendatei erstellt: {count} Dateien in {name}",
            "Манифест создан: {count} файлов в {name}",
            "マニフェストを作成しました: {name} に {count} ファイル",
            "تم إنشاء ملف المجاميع: {count} ملفًا في {name}",
        ],
    ),
    (
        "checksum.created_skipped",
        [
            "Checksum manifest created: {count} files in {name}, {skipped} skipped (hidden, links, or unreadable)",
            "Manifiesto creado: {count} archivos en {name}, {skipped} omitidos (ocultos, enlaces o ilegibles)",
            "Manifeste créé : {count} fichiers dans {name}, {skipped} ignorés (cachés, liens ou illisibles)",
            "Prüfsummendatei erstellt: {count} Dateien in {name}, {skipped} übersprungen (versteckte oder unlesbare Dateien, Links)",
            "Манифест создан: {count} файлов в {name}, пропущено {skipped} (скрытые, ссылки или нечитаемые)",
            "マニフェストを作成しました: {name} に {count} ファイル、{skipped} 件スキップ (非表示・リンク・読み取り不可)",
            "تم إنشاء ملف المجاميع: {count} ملفًا في {name}، وتم تخطي {skipped} (مخفية أو روابط أو غير قابلة للقراءة)",
        ],
    ),
    (
        "checksum.exists",
        [
            "{name} already exists here; verify it or remove it first",
            "{name} ya existe aquí; verifíquelo o elimínelo primero",
            "{name} existe déjà ici ; vérifiez-le ou supprimez-le d'abord",
            "{name} ist hier bereits vorhanden. Die Datei zuerst prüfen oder entfernen.",
            "{name} уже существует здесь; сначала проверьте или удалите его",
            "{name} は既に存在します。検証するか先に削除してください",
            "ملف {name} موجود هنا بالفعل؛ تحقق منه أو احذفه أولًا",
        ],
    ),
    (
        "checksum.empty",
        [
            "No files to checksum in this folder",
            "No hay archivos para sumar en esta carpeta",
            "Aucun fichier à sommer dans ce dossier",
            "Keine Dateien zur Prüfsummenberechnung in diesem Ordner",
            "В этой папке нет файлов для контрольных сумм",
            "このフォルダーにチェックサム対象のファイルがありません",
            "لا توجد ملفات لحساب مجاميعها في هذا المجلد",
        ],
    ),
    (
        "checksum.truncated",
        [
            "Folder too large to checksum completely; no manifest written",
            "Carpeta demasiado grande para sumar por completo; no se escribió manifiesto",
            "Dossier trop grand pour un calcul complet ; aucun manifeste écrit",
            "Ordner zu groß, um alle Prüfsummen zu berechnen. Keine Prüfsummendatei erstellt.",
            "Папка слишком велика для полного подсчёта; манифест не записан",
            "フォルダーが大きすぎて完全には計算できません。マニフェストは書き込まれていません",
            "المجلد كبير جدًا لحساب مجاميعه بالكامل؛ لم تتم كتابة أي ملف",
        ],
    ),
    (
        "checksum.none",
        [
            "No checksum manifest (SHA256SUMS, MD5SUMS, .sfv) found in this folder",
            "No se encontró manifiesto (SHA256SUMS, MD5SUMS, .sfv) en esta carpeta",
            "Aucun manifeste (SHA256SUMS, MD5SUMS, .sfv) dans ce dossier",
            "Keine Prüfsummendatei (SHA256SUMS, MD5SUMS, .sfv) in diesem Ordner gefunden",
            "Манифест (SHA256SUMS, MD5SUMS, .sfv) в этой папке не найден",
            "このフォルダーにマニフェスト (SHA256SUMS, MD5SUMS, .sfv) がありません",
            "لم يتم العثور على ملف مجاميع (SHA256SUMS, MD5SUMS, .sfv) في هذا المجلد",
        ],
    ),
    (
        "checksum.clean",
        [
            "Checksums verified: all {count} files OK",
            "Sumas verificadas: los {count} archivos están bien",
            "Sommes vérifiées : les {count} fichiers sont OK",
            "Prüfsummen geprüft: alle {count} Dateien OK",
            "Контрольные суммы проверены: все {count} файлов в порядке",
            "チェックサム検証完了: {count} ファイルすべて OK",
            "تم التحقق من المجاميع: كل الملفات ({count}) سليمة",
        ],
    ),
    (
        "checksum.clean_weak",
        [
            "Checksums verified: all {count} files OK ({weak} via weak MD5/SHA-1/CRC-32; corruption check only, not authenticity)",
            "Sumas verificadas: los {count} archivos están bien ({weak} con MD5/SHA-1/CRC-32 débil; solo detecta daños, no autenticidad)",
            "Sommes vérifiées : les {count} fichiers sont OK ({weak} via MD5/SHA-1/CRC-32 faible ; détecte les dommages, pas l'authenticité)",
            "Prüfsummen geprüft: alle {count} Dateien OK ({weak} mit MD5/SHA-1/CRC-32 auf Beschädigung geprüft; Echtheit unbestätigt)",
            "Контрольные суммы проверены: все {count} файлов в порядке ({weak} через слабый MD5/SHA-1/CRC-32; только проверка повреждений, не подлинности)",
            "チェックサム検証完了: {count} ファイルすべて OK ({weak} 件は弱い MD5/SHA-1/CRC-32; 破損確認のみで真正性は保証されません)",
            "تم التحقق من المجاميع: كل الملفات ({count}) سليمة ({weak} عبر MD5/SHA-1/CRC-32 الضعيف؛ فحص تلف فقط، لا أصالة)",
        ],
    ),
    (
        "checksum.failed",
        [
            "Checksum verification: {ok} OK, {failed} failed ({detail})",
            "Verificación de sumas: {ok} bien, {failed} fallaron ({detail})",
            "Vérification des sommes : {ok} OK, {failed} échecs ({detail})",
            "Prüfsummenprüfung: {ok} OK, {failed} fehlgeschlagen ({detail})",
            "Проверка контрольных сумм: {ok} в порядке, {failed} с ошибками ({detail})",
            "チェックサム検証: {ok} 件 OK、{failed} 件失敗 ({detail})",
            "التحقق من المجاميع: {ok} سليم، {failed} فاشل ({detail})",
        ],
    ),
    (
        "checksum.unreadable",
        [
            "Could not read checksum manifest: {detail}",
            "No se pudo leer el manifiesto: {detail}",
            "Impossible de lire le manifeste : {detail}",
            "Prüfsummendatei nicht lesbar: {detail}",
            "Не удалось прочитать манифест: {detail}",
            "マニフェストを読み取れませんでした: {detail}",
            "تعذرت قراءة ملف المجاميع: {detail}",
        ],
    ),
    (
        "checksum.write_failed",
        [
            "Could not write {name}: {detail}",
            "No se pudo escribir {name}: {detail}",
            "Impossible d'écrire {name} : {detail}",
            "{name} konnte nicht geschrieben werden: {detail}",
            "Не удалось записать {name}: {detail}",
            "{name} を書き込めませんでした: {detail}",
            "تعذرت كتابة {name}: {detail}",
        ],
    ),
    (
        "menu.terminal",
        [
            "Terminal",
            "Terminal",
            "Terminal",
            "Terminal",
            "Терминал",
            "ターミナル",
            "الطرفية",
        ],
    ),
    (
        "menu.open_archive",
        [
            "Open Archive",
            "Abrir archivo comprimido",
            "Ouvrir l'archive",
            "Archiv öffnen",
            "Открыть архив",
            "アーカイブを開く",
            "فتح الأرشيف",
        ],
    ),
    (
        "menu.extract_here",
        [
            "Extract Here",
            "Extraer aquí",
            "Extraire ici",
            "Hier entpacken",
            "Распаковать сюда",
            "ここに展開",
            "استخراج هنا",
        ],
    ),
    (
        "menu.extract_to",
        [
            "Extract to {name}/",
            "Extraer en {name}/",
            "Extraire dans {name}/",
            "Nach {name}/ entpacken",
            "Распаковать в {name}/",
            "{name}/ に展開",
            "استخراج إلى {name}/",
        ],
    ),
    (
        "menu.compress_zip",
        [
            "Compress to ZIP",
            "Comprimir en ZIP",
            "Compresser en ZIP",
            "Als ZIP komprimieren",
            "Сжать в ZIP",
            "ZIPに圧縮",
            "ضغط إلى ZIP",
        ],
    ),
    (
        "menu.compress_targz",
        [
            "Compress to TAR.GZ",
            "Comprimir en TAR.GZ",
            "Compresser en TAR.GZ",
            "Als TAR.GZ komprimieren",
            "Сжать в TAR.GZ",
            "TAR.GZに圧縮",
            "ضغط إلى TAR.GZ",
        ],
    ),
    (
        "menu.compress_7z",
        [
            "Compress to 7Z",
            "Comprimir en 7Z",
            "Compresser en 7Z",
            "Als 7Z komprimieren",
            "Сжать в 7Z",
            "7Zに圧縮",
            "ضغط إلى 7Z",
        ],
    ),
    // Status / transient
    (
        "status.path_copied",
        [
            "Path copied",
            "Ruta copiada",
            "Chemin copié",
            "Pfad kopiert",
            "Путь скопирован",
            "パスをコピーしました",
            "تم نسخ المسار",
        ],
    ),
    (
        "status.name_copied",
        [
            "Name copied",
            "Nombre copiado",
            "Nom copié",
            "Name kopiert",
            "Имя скопировано",
            "名前をコピーしました",
            "تم نسخ الاسم",
        ],
    ),
    (
        "status.refreshed",
        [
            "Refreshed",
            "Actualizado",
            "Actualisé",
            "Aktualisiert",
            "Обновлено",
            "更新しました",
            "تم التحديث",
        ],
    ),
    // Settings
    (
        "settings.title",
        [
            "Settings",
            "Ajustes",
            "Paramètres",
            "Einstellungen",
            "Настройки",
            "設定",
            "الإعدادات",
        ],
    ),
    (
        "settings.appearance",
        [
            "Appearance",
            "Apariencia",
            "Apparence",
            "Darstellung",
            "Внешний вид",
            "外観",
            "المظهر",
        ],
    ),
    (
        "settings.behavior",
        [
            "Behavior",
            "Comportamiento",
            "Comportement",
            "Verhalten",
            "Поведение",
            "動作",
            "السلوك",
        ],
    ),
    (
        "settings.nearby",
        [
            "Nearby",
            "Cercano",
            "À proximité",
            "In der Nähe",
            "Рядом",
            "近くのデバイス",
            "القريب",
        ],
    ),
    (
        "settings.index",
        [
            "Index",
            "Índice",
            "Index",
            "Index",
            "Индекс",
            "インデックス",
            "الفهرس",
        ],
    ),
    (
        "settings.system",
        [
            "System",
            "Sistema",
            "Système",
            "System",
            "Система",
            "システム",
            "النظام",
        ],
    ),
    (
        "settings.about",
        [
            "About",
            "Acerca de",
            "À propos",
            "Info",
            "О программе",
            "情報",
            "حول",
        ],
    ),
    (
        "settings.display",
        [
            "Display",
            "Pantalla",
            "Affichage",
            "Anzeige",
            "Экран",
            "ディスプレイ",
            "الشاشة",
        ],
    ),
    (
        "settings.power",
        [
            "Power",
            "Energía",
            "Alimentation",
            "Energie",
            "Питание",
            "電源",
            "الطاقة",
        ],
    ),
    (
        "settings.privacy",
        [
            "Privacy",
            "Privacidad",
            "Confidentialité",
            "Datenschutz",
            "Конфиденциальность",
            "プライバシー",
            "الخصوصية",
        ],
    ),
    (
        "settings.accessibility",
        [
            "Accessibility",
            "Accesibilidad",
            "Accessibilité",
            "Barrierefreiheit",
            "Специальные возможности",
            "アクセシビリティ",
            "إمكانية الوصول",
        ],
    ),
    (
        "settings.recovery",
        [
            "Recovery",
            "Recuperación",
            "Récupération",
            "Wiederherstellung",
            "Восстановление",
            "回復",
            "الاسترداد",
        ],
    ),
    (
        "settings.theme",
        [
            "Theme",
            "Tema",
            "Thème",
            "Design",
            "Тема",
            "テーマ",
            "السمة",
        ],
    ),
    (
        "settings.theme_sub",
        [
            "System follows your OS",
            "El sistema sigue tu SO",
            "Système suit votre OS",
            "Wie das Betriebssystem",
            "Системная следует ОС",
            "システムはOSに従います",
            "النظام يتبع نظام التشغيل",
        ],
    ),
    (
        "settings.accent",
        [
            "Accent color",
            "Color de acento",
            "Couleur d'accent",
            "Akzentfarbe",
            "Акцентный цвет",
            "アクセントカラー",
            "لون التمييز",
        ],
    ),
    (
        "settings.density",
        [
            "Density",
            "Densidad",
            "Densité",
            "Abstände",
            "Плотность",
            "密度",
            "الكثافة",
        ],
    ),
    (
        "settings.density_sub",
        [
            "Row height + spacing",
            "Altura de fila y espaciado",
            "Hauteur des lignes",
            "Zeilenhöhe und Abstände",
            "Высота строк и отступы",
            "行の高さと間隔",
            "ارتفاع الصف والتباعد",
        ],
    ),
    (
        "settings.font_size",
        [
            "Font size",
            "Tamaño de fuente",
            "Taille de police",
            "Schriftgröße",
            "Размер шрифта",
            "フォントサイズ",
            "حجم الخط",
        ],
    ),
    (
        "settings.ui_scale",
        [
            "UI scale",
            "Escala de la interfaz",
            "Échelle de l'interface",
            "UI-Skalierung",
            "Масштаб интерфейса",
            "UIスケール",
            "مقياس الواجهة",
        ],
    ),
    (
        "settings.ui_scale_sub",
        [
            "Everything, 75-200%",
            "Todo, 75-200 %",
            "Tout, 75-200 %",
            "Gesamte Oberfläche, 75–200 %",
            "Всё, 75-200 %",
            "全体、75-200%",
            "كل شيء، 75-200٪",
        ],
    ),
    (
        "settings.text_scale",
        [
            "Text size",
            "Tamaño del texto",
            "Taille du texte",
            "Textgröße",
            "Размер текста",
            "テキストサイズ",
            "حجم النص",
        ],
    ),
    (
        "settings.text_scale_sub",
        [
            "Text only, 80-225%",
            "Solo texto, 80-225 %",
            "Texte seul, 80-225 %",
            "Nur Text, 80–225 %",
            "Только текст, 80-225 %",
            "テキストのみ、80-225%",
            "النص فقط، 80-225٪",
        ],
    ),
    (
        "settings.preview_pane",
        [
            "Preview pane",
            "Panel de vista previa",
            "Panneau d'aperçu",
            "Vorschaubereich",
            "Панель предпросмотра",
            "プレビューパネル",
            "لوحة المعاينة",
        ],
    ),
    (
        "settings.dual_pane",
        [
            "Dual pane",
            "Doble panel",
            "Double panneau",
            "Geteilte Ansicht",
            "Две панели",
            "デュアルペイン",
            "لوحة مزدوجة",
        ],
    ),
    (
        "settings.language",
        [
            "Language",
            "Idioma",
            "Langue",
            "Sprache",
            "Язык",
            "言語",
            "اللغة",
        ],
    ),
    (
        "settings.language_sub",
        [
            "Interface language",
            "Idioma de la interfaz",
            "Langue de l'interface",
            "Oberflächensprache",
            "Язык интерфейса",
            "インターフェース言語",
            "لغة الواجهة",
        ],
    ),
    (
        "settings.light",
        [
            "Light",
            "Claro",
            "Clair",
            "Hell",
            "Светлая",
            "ライト",
            "فاتح",
        ],
    ),
    (
        "settings.dark",
        [
            "Dark",
            "Oscuro",
            "Sombre",
            "Dunkel",
            "Тёмная",
            "ダーク",
            "داكن",
        ],
    ),
    (
        "settings.glass",
        [
            "Glass",
            "Cristal",
            "Verre",
            "Glas",
            "Стекло",
            "ガラス",
            "زجاجي",
        ],
    ),
    (
        "settings.compact",
        [
            "Compact",
            "Compacto",
            "Compact",
            "Kompakt",
            "Компактная",
            "コンパクト",
            "مضغوط",
        ],
    ),
    (
        "settings.comfortable",
        [
            "Comfortable",
            "Cómodo",
            "Confortable",
            "Standard",
            "Удобная",
            "標準",
            "مريح",
        ],
    ),
    (
        "settings.spacious",
        [
            "Spacious",
            "Amplio",
            "Spacieux",
            "Großzügig",
            "Просторная",
            "ゆったり",
            "واسع",
        ],
    ),
    (
        "settings.show_hidden",
        [
            "Show hidden files",
            "Mostrar archivos ocultos",
            "Afficher les fichiers masqués",
            "Versteckte Dateien anzeigen",
            "Показывать скрытые файлы",
            "隠しファイルを表示",
            "إظهار الملفات المخفية",
        ],
    ),
    (
        "settings.confirm_delete",
        [
            "Confirm before delete",
            "Confirmar antes de eliminar",
            "Confirmer avant suppression",
            "Löschen bestätigen",
            "Подтверждать удаление",
            "削除前に確認",
            "التأكيد قبل الحذف",
        ],
    ),
    (
        "settings.confirm_delete_sub",
        [
            "Ask before moving to trash",
            "Preguntar antes de mover a la papelera",
            "Demander avant la corbeille",
            "„In den Papierkorb?“",
            "Спрашивать перед корзиной",
            "ゴミ箱へ移動前に確認",
            "السؤال قبل النقل إلى المهملات",
        ],
    ),
    (
        "settings.open_with",
        [
            "Open items with",
            "Abrir elementos con",
            "Ouvrir les éléments avec",
            "Elemente öffnen mit",
            "Открывать элементы",
            "開く方法",
            "فتح العناصر بـ",
        ],
    ),
    (
        "settings.single_click",
        [
            "Single click",
            "Un clic",
            "Simple clic",
            "Ein Klick",
            "Один щелчок",
            "シングルクリック",
            "نقرة واحدة",
        ],
    ),
    (
        "settings.double_click",
        [
            "Double click",
            "Doble clic",
            "Double clic",
            "Doppelklick",
            "Двойной щелчок",
            "ダブルクリック",
            "نقرتان",
        ],
    ),
    (
        "settings.verify_copies",
        [
            "Verify copies",
            "Verificar copias",
            "Vérifier les copies",
            "Kopien prüfen",
            "Проверять копии",
            "コピーを検証",
            "التحقق من النسخ",
        ],
    ),
    (
        "settings.verify_copies_sub",
        [
            "SHA-256 check after copying",
            "Comprobación SHA-256 tras copiar",
            "Contrôle SHA-256 après copie",
            "SHA-256-Prüfung nach dem Kopieren",
            "Проверка SHA-256 после копирования",
            "コピー後にSHA-256確認",
            "فحص SHA-256 بعد النسخ",
        ],
    ),
    (
        "settings.device_name",
        [
            "Device name",
            "Nombre del dispositivo",
            "Nom de l'appareil",
            "Gerätename",
            "Имя устройства",
            "デバイス名",
            "اسم الجهاز",
        ],
    ),
    (
        "settings.device_name_sub",
        [
            "Shown to nearby devices",
            "Visible para dispositivos cercanos",
            "Visible par les appareils proches",
            "Für Geräte in der Nähe sichtbar",
            "Видно устройствам рядом",
            "近くのデバイスに表示",
            "يظهر للأجهزة القريبة",
        ],
    ),
    (
        "settings.visibility",
        [
            "Visibility",
            "Visibilidad",
            "Visibilité",
            "Sichtbarkeit",
            "Видимость",
            "表示",
            "الظهور",
        ],
    ),
    (
        "settings.visibility_sub",
        [
            "Who can discover you",
            "Quién puede descubrirte",
            "Qui peut vous découvrir",
            "Wer dieses Gerät finden kann",
            "Кто может вас обнаружить",
            "検出できる相手",
            "من يمكنه اكتشافك",
        ],
    ),
    (
        "settings.everyone",
        [
            "Everyone",
            "Todos",
            "Tout le monde",
            "Jeder",
            "Все",
            "全員",
            "الجميع",
        ],
    ),
    (
        "settings.trusted_only",
        [
            "Trusted only",
            "Solo de confianza",
            "De confiance seulement",
            "Nur vertraute Geräte",
            "Только доверенные",
            "信頼済みのみ",
            "الموثوقة فقط",
        ],
    ),
    (
        "settings.hidden_vis",
        [
            "Hidden",
            "Oculto",
            "Masqué",
            "Versteckt",
            "Скрыт",
            "非表示",
            "مخفي",
        ],
    ),
    (
        "settings.receive_folder",
        [
            "Receive folder",
            "Carpeta de recepción",
            "Dossier de réception",
            "Empfangsordner",
            "Папка приёма",
            "受信フォルダー",
            "مجلد الاستلام",
        ],
    ),
    (
        "settings.receive_folder_sub",
        [
            "Blank = current folder",
            "Vacío = carpeta actual",
            "Vide = dossier actuel",
            "Leer = aktueller Ordner",
            "Пусто = текущая папка",
            "空欄 = 現在のフォルダー",
            "فارغ = المجلد الحالي",
        ],
    ),
    (
        "settings.trusted_devices",
        [
            "Trusted devices",
            "Dispositivos de confianza",
            "Appareils de confiance",
            "Vertraute Geräte",
            "Доверенные устройства",
            "信頼済みデバイス",
            "الأجهزة الموثوقة",
        ],
    ),
    (
        "settings.remove",
        [
            "Remove",
            "Quitar",
            "Retirer",
            "Entfernen",
            "Удалить",
            "削除",
            "إزالة",
        ],
    ),
    (
        "settings.index_roots",
        [
            "Index roots",
            "Raíces del índice",
            "Racines de l'index",
            "Indexordner",
            "Корни индекса",
            "インデックスのルート",
            "جذور الفهرس",
        ],
    ),
    (
        "settings.index_roots_sub",
        [
            "Blank = home folder",
            "Vacío = carpeta personal",
            "Vide = dossier personnel",
            "Leer = persönlicher Ordner",
            "Пусто = домашняя папка",
            "空欄 = ホーム",
            "فارغ = المجلد الرئيسي",
        ],
    ),
    (
        "settings.exclusions",
        [
            "Exclusions",
            "Exclusiones",
            "Exclusions",
            "Ausschlüsse",
            "Исключения",
            "除外",
            "الاستثناءات",
        ],
    ),
    (
        "settings.exclusions_sub",
        [
            "Folders never indexed",
            "Carpetas nunca indexadas",
            "Dossiers jamais indexés",
            "Nie indexierte Ordner",
            "Папки вне индекса",
            "インデックスしないフォルダー",
            "مجلدات لا تُفهرس أبدًا",
        ],
    ),
    (
        "settings.rebuild_index",
        [
            "Rebuild index",
            "Reconstruir índice",
            "Reconstruire l'index",
            "Index neu aufbauen",
            "Перестроить индекс",
            "インデックス再構築",
            "إعادة بناء الفهرس",
        ],
    ),
    (
        "settings.apply_reindex",
        [
            "Apply & reindex",
            "Aplicar y reindexar",
            "Appliquer et réindexer",
            "Anwenden & neu indexieren",
            "Применить и переиндексировать",
            "適用して再構築",
            "تطبيق وإعادة فهرسة",
        ],
    ),
    // Dialogs (generic)
    (
        "dialog.cancel",
        [
            "Cancel",
            "Cancelar",
            "Annuler",
            "Abbrechen",
            "Отмена",
            "キャンセル",
            "إلغاء",
        ],
    ),
    (
        "dialog.delete",
        [
            "Delete",
            "Eliminar",
            "Supprimer",
            "Löschen",
            "Удалить",
            "削除",
            "حذف",
        ],
    ),
    (
        "dialog.ok",
        ["OK", "Aceptar", "OK", "OK", "ОК", "OK", "حسنًا"],
    ),
    (
        "dialog.apply",
        [
            "Apply",
            "Aplicar",
            "Appliquer",
            "Anwenden",
            "Применить",
            "適用",
            "تطبيق",
        ],
    ),
    (
        "dialog.trash_one",
        [
            "Move “{name}” to trash?",
            "¿Mover «{name}» a la papelera?",
            "Mettre « {name} » à la corbeille ?",
            "„{name}“ in den Papierkorb?",
            "Переместить «{name}» в корзину?",
            "「{name}」をゴミ箱へ移動しますか？",
            "نقل «{name}» إلى المهملات؟",
        ],
    ),
    (
        "dialog.trash_many",
        [
            "Move {count} items to trash?",
            "¿Mover {count} elementos a la papelera?",
            "Mettre {count} éléments à la corbeille ?",
            "{count} Elemente in den Papierkorb?",
            "Переместить {count} элементов в корзину?",
            "{count} 項目をゴミ箱へ移動しますか？",
            "نقل {count} عناصر إلى المهملات؟",
        ],
    ),
    (
        "dialog.trash_restore",
        [
            "You can restore them from the trash later.",
            "Puedes restaurarlos desde la papelera más tarde.",
            "Vous pourrez les restaurer plus tard depuis la corbeille.",
            "Die Elemente lassen sich später aus dem Papierkorb wiederherstellen.",
            "Их можно позже восстановить из корзины.",
            "後でゴミ箱から復元できます。",
            "يمكنك استعادتها من المهملات لاحقًا.",
        ],
    ),
    (
        "dialog.move_to_trash",
        [
            "Move to Trash",
            "Mover a la papelera",
            "Mettre à la corbeille",
            "In den Papierkorb verschieben",
            "В корзину",
            "ゴミ箱へ移動",
            "نقل إلى المهملات",
        ],
    ),
    (
        "dialog.confirm_delete_title",
        [
            "Move to Trash?",
            "¿Mover a la papelera?",
            "Mettre à la corbeille ?",
            "In den Papierkorb?",
            "В корзину?",
            "ゴミ箱へ移動しますか？",
            "النقل إلى المهملات؟",
        ],
    ),
];

/// Plural messages: key -> per-language (category, template) lists.
/// `{count}` is locale-formatted by the catalog.
const PLURALS: &[(&str, &[&[(PluralCategory, &str)]])] = &[
    (
        "status.shown",
        &[
            &[
                (PluralCategory::One, "{count} item shown"),
                (PluralCategory::Other, "{count} items shown"),
            ],
            &[
                (PluralCategory::One, "{count} elemento"),
                (PluralCategory::Many, "{count} de elementos"),
                (PluralCategory::Other, "{count} elementos"),
            ],
            &[
                (PluralCategory::One, "{count} élément"),
                (PluralCategory::Other, "{count} éléments"),
            ],
            &[
                (PluralCategory::One, "{count} Element"),
                (PluralCategory::Other, "{count} Elemente"),
            ],
            &[
                (PluralCategory::One, "Показан {count} элемент"),
                (PluralCategory::Few, "Показано {count} элемента"),
                (PluralCategory::Many, "Показано {count} элементов"),
                (PluralCategory::Other, "Показано {count} элемента"),
            ],
            &[(PluralCategory::Other, "{count} 項目")],
            &[
                (PluralCategory::Zero, "لا عناصر"),
                (PluralCategory::One, "عنصر واحد"),
                (PluralCategory::Two, "عنصران"),
                (PluralCategory::Few, "{count} عناصر"),
                (PluralCategory::Many, "{count} عنصرًا"),
                (PluralCategory::Other, "{count} عنصر"),
            ],
        ],
    ),
    (
        "status.selected",
        &[
            &[
                (PluralCategory::One, "{count} selected"),
                (PluralCategory::Other, "{count} selected"),
            ],
            &[
                (PluralCategory::One, "{count} seleccionado"),
                (PluralCategory::Many, "{count} de seleccionados"),
                (PluralCategory::Other, "{count} seleccionados"),
            ],
            &[
                (PluralCategory::One, "{count} sélectionné"),
                (PluralCategory::Other, "{count} sélectionnés"),
            ],
            &[
                (PluralCategory::One, "{count} ausgewählt"),
                (PluralCategory::Other, "{count} ausgewählt"),
            ],
            &[
                (PluralCategory::One, "Выбран {count} элемент"),
                (PluralCategory::Few, "Выбрано {count} элемента"),
                (PluralCategory::Many, "Выбрано {count} элементов"),
                (PluralCategory::Other, "Выбрано {count} элемента"),
            ],
            &[(PluralCategory::Other, "{count} 件選択")],
            &[
                (PluralCategory::Zero, "لا شيء محدد"),
                (PluralCategory::One, "عنصر واحد محدد"),
                (PluralCategory::Two, "عنصران محددان"),
                (PluralCategory::Few, "{count} عناصر محددة"),
                (PluralCategory::Many, "{count} عنصرًا محددًا"),
                (PluralCategory::Other, "{count} عنصر محدد"),
            ],
        ],
    ),
];

fn catalog() -> &'static MessageCatalog {
    static CATALOG: OnceLock<MessageCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let mut cat = MessageCatalog::new("en");
        for (key, row) in STRINGS.iter().chain(crate::i18n_dialogs::all_strings()) {
            for (i, (id, _)) in FULL_LANGUAGES.iter().enumerate() {
                cat.add(id, key, row[i]);
            }
        }
        for (key, row) in crate::i18n_extra::EXTRA_STRINGS {
            for (i, (id, _)) in EXTRA_LANGUAGES.iter().enumerate() {
                cat.add(id, key, row[i]);
            }
        }
        for (key, per_lang) in PLURALS {
            for (i, (id, _)) in FULL_LANGUAGES.iter().enumerate() {
                if let Some(forms) = per_lang.get(i) {
                    for (category, template) in *forms {
                        cat.add_plural(id, key, *category, template);
                    }
                }
            }
        }
        for (key, per_lang) in crate::i18n_extra::EXTRA_PLURALS {
            for (i, (id, _)) in EXTRA_LANGUAGES.iter().enumerate() {
                if let Some(forms) = per_lang.get(i) {
                    for (category, template) in *forms {
                        cat.add_plural(id, key, *category, template);
                    }
                }
            }
        }
        cat
    })
}

fn current() -> &'static RwLock<Locale> {
    static CURRENT: OnceLock<RwLock<Locale>> = OnceLock::new();
    CURRENT.get_or_init(|| RwLock::new(Locale::english()))
}

/// OS locale: `LC_ALL` > `LC_MESSAGES` > `LANG` on Unix (POSIX
/// `es_ES.UTF-8` form), `GetUserDefaultLocaleName` on Windows.
/// `C`/`POSIX`/unset degrade to English.
pub(crate) fn system_locale() -> Locale {
    #[cfg(windows)]
    {
        if let Some(tag) = windows_locale_name() {
            return Locale::parse(&tag);
        }
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(var) {
            let value = value.trim();
            if value.is_empty() || value == "C" || value == "POSIX" {
                continue;
            }
            // Strip encoding/modifier: es_ES.UTF-8@euro -> es_ES
            let tag = value
                .split(['.', '@'])
                .next()
                .unwrap_or(value)
                .replace('_', "-");
            return Locale::parse(&tag);
        }
    }
    Locale::english()
}

#[cfg(windows)]
fn windows_locale_name() -> Option<String> {
    // LOCALE_NAME_MAX_LENGTH is 85 wide chars.
    let mut buf = [0u16; 85];
    extern "system" {
        fn GetUserDefaultLocaleName(name: *mut u16, count: i32) -> i32;
    }
    let written = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if written <= 1 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..(written - 1) as usize]))
}

/// Resolve a preference (`"system"`, `"es"`, `"pt-BR"`, ...) to the
/// effective locale. Unsupported languages keep their tag (numbers/
/// dates/plurals still localize where rules exist) and message
/// lookup falls back to English.
pub(crate) fn resolve(pref: &str) -> Locale {
    if let Ok(forced) = std::env::var("CRABBY_LANG") {
        if !forced.trim().is_empty() {
            return Locale::parse(forced.trim());
        }
    }
    if pref.is_empty() || pref == "system" {
        system_locale()
    } else {
        Locale::parse(pref)
    }
}

/// Set the process locale from a saved preference. Returns the
/// effective locale tag.
pub(crate) fn init(pref: &str) -> String {
    let locale = resolve(pref);
    let tag = locale.tag();
    *current().write().unwrap() = locale;
    tag
}

pub(crate) fn locale() -> Locale {
    current().read().unwrap().clone()
}

pub(crate) fn is_rtl() -> bool {
    current().read().unwrap().is_rtl()
}

/// Translate `key` in the current locale (English fallback).
pub(crate) fn t(key: &str) -> String {
    catalog().format(&locale(), key, &[])
}

/// Translate with `{name}` placeholders.
pub(crate) fn tf(key: &str, args: &[(&str, &str)]) -> String {
    catalog().format(&locale(), key, args)
}

/// Pluralized count message with locale-formatted `{count}`.
pub(crate) fn tn(key: &str, count: usize) -> String {
    catalog().format_plural(&locale(), key, count as f64, &[])
}

/// Localized integer (grouping + digits).
pub(crate) fn fmt_int(value: i64) -> String {
    foundation::i18n::format_integer(&locale(), value)
}

/// Localized byte size: number part localized (decimal separator,
/// grouping, Arabic-Indic digits); unit abbreviations stay Latin
/// (KB/MB/… are near-universal in file managers).
pub(crate) fn fmt_size(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let loc = locale();
    if bytes < 1024 {
        return format!("{} B", fmt_int(bytes as i64));
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{} {}", format_number(&loc, value, 1), UNITS[unit])
}

/// Localized short date from Unix seconds (UTC; std has no tz db).
pub(crate) fn fmt_date(unix_seconds: i64) -> String {
    if unix_seconds <= 0 {
        return "—".to_string();
    }
    let days = unix_seconds.div_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    match Date::new(year as i32, m as u32, d as u32) {
        Some(date) => format_date(&locale(), date),
        None => "—".to_string(),
    }
}

/// Localized file-kind label (core `Kind::label` is English-only).
pub(crate) fn kind_label(kind: crabby_core::Kind) -> String {
    use crabby_core::Kind;
    t(match kind {
        Kind::Folder => "kind.folder",
        Kind::Image => "kind.image",
        Kind::Video => "kind.video",
        Kind::Audio => "kind.audio",
        Kind::Document => "kind.document",
        Kind::Spreadsheet => "kind.spreadsheet",
        Kind::Presentation => "kind.presentation",
        Kind::Archive => "kind.archive",
        Kind::Code => "kind.code",
        Kind::Text => "kind.text",
        Kind::Executable => "kind.executable",
        Kind::Link => "kind.link",
        Kind::Other => "kind.file",
    })
}

/// Localized group-by key label (core `GroupKey::label` is English).
pub(crate) fn group_key_label(key: crabby_core::GroupKey) -> String {
    use crabby_core::GroupKey;
    t(match key {
        GroupKey::None => "group.none",
        GroupKey::Name => "group.name",
        GroupKey::Type => "group.type",
        GroupKey::Size => "group.size",
        GroupKey::Modified => "group.modified",
        GroupKey::Extension => "group.extension",
    })
}

/// Localized group header-band label from the stable core bucket
/// id. Extension (`.txt`), name-range (`A - H`), and unknown ids
/// keep the core label; type buckets map back to kind labels.
pub(crate) fn group_bucket_label(id: &str, fallback: &str) -> String {
    let key = match id {
        "folders" => "group.bucket.folders",
        "all" => "group.bucket.all_items",
        "unknown-date" => "group.bucket.unknown_date",
        "ext:none" => "group.bucket.no_extension",
        "other" => "group.bucket.other",
        "future" => "group.bucket.future",
        "today" => "group.bucket.today",
        "yesterday" => "group.bucket.yesterday",
        "this-week" => "group.bucket.this_week",
        "last-week" => "group.bucket.last_week",
        "this-month" => "group.bucket.this_month",
        "last-month" => "group.bucket.last_month",
        "earlier-this-year" => "group.bucket.earlier_this_year",
        "last-year" => "group.bucket.last_year",
        "long-ago" => "group.bucket.long_ago",
        "empty" => "group.bucket.empty",
        "tiny" => "group.bucket.tiny",
        "small" => "group.bucket.small",
        "medium" => "group.bucket.medium",
        "large" => "group.bucket.large",
        "huge" => "group.bucket.huge",
        "gigantic" => "group.bucket.gigantic",
        _ => {
            if let Some(kind) = id.strip_prefix("type:") {
                return t(match kind {
                    "folder" => "kind.folder",
                    "image" => "kind.image",
                    "video" => "kind.video",
                    "audio" => "kind.audio",
                    "document" => "kind.document",
                    "spreadsheet" => "kind.spreadsheet",
                    "presentation" => "kind.presentation",
                    "archive" => "kind.archive",
                    "code" => "kind.code",
                    "text" => "kind.text",
                    "executable" => "kind.executable",
                    "link" => "kind.link",
                    _ => "kind.file",
                });
            }
            return fallback.to_string();
        }
    };
    t(key)
}

/// Localized label for a core `places()` entry, by its stable icon id.
pub(crate) fn place_label(icon: &str, fallback: &str) -> String {
    let key = match icon {
        "home" => "place.home",
        "desktop" => "place.desktop",
        "documents" => "place.documents",
        "downloads" => "place.downloads",
        "pictures" => "place.pictures",
        "music" => "place.music",
        "videos" => "place.videos",
        "drive" if fallback.starts_with("Computer") => "place.computer",
        _ => return fallback.to_string(),
    };
    t(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placeholders(template: &str) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            if let Some(close) = after.find('}') {
                out.insert(after[..close].to_string());
                rest = &after[close + 1..];
            } else {
                break;
            }
        }
        out
    }

    #[test]
    fn catalog_completeness() {
        // Parity across BOTH tables (main chrome + deeper dialogs):
        // every key translated in all seven languages, no empty cells,
        // no duplicate keys (a duplicate silently overwrites in the
        // catalog), identical {placeholder} sets per row, and each
        // language actually differs from English somewhere (guards
        // against copy-pasted rows).
        let rows: Vec<&(&str, [&str; 7])> = STRINGS
            .iter()
            .chain(crate::i18n_dialogs::all_strings())
            .collect();
        let mut seen = std::collections::HashSet::new();
        for (key, row) in &rows {
            assert!(seen.insert(*key), "duplicate catalog key {key}");
            let expected = placeholders(row[0]);
            for (i, cell) in row.iter().enumerate() {
                assert!(
                    !cell.trim().is_empty(),
                    "{key} missing {}",
                    FULL_LANGUAGES[i].0
                );
                assert_eq!(
                    placeholders(cell),
                    expected,
                    "{key} placeholder mismatch in {}",
                    FULL_LANGUAGES[i].0
                );
            }
        }
        for i in 1..7 {
            let differing = rows.iter().filter(|(_, row)| row[i] != row[0]).count();
            assert!(
                differing > rows.len() * 3 / 4,
                "{} only {differing}/{} rows differ from English",
                FULL_LANGUAGES[i].0,
                rows.len()
            );
        }
        for (key, per_lang) in PLURALS {
            assert_eq!(per_lang.len(), 7, "{key} plural languages");
            for forms in *per_lang {
                assert!(!forms.is_empty(), "{key} empty plural forms");
            }
        }
    }

    #[test]
    fn dialog_catalog_spot_checks() {
        // Deeper-dialog keys resolve in every shipped language and do
        // not leak the raw key or English (except proper nouns).
        let cat = catalog();
        for (id, _) in LANGUAGES {
            for key in [
                "settings.smb_signing",
                "common.cancel",
                "settings.about_license",
            ] {
                let value = cat.format(&Locale::parse(id), key, &[]);
                assert_ne!(value, key, "{key} unresolved in {id}");
                assert!(!value.trim().is_empty(), "{key} empty in {id}");
            }
        }
        assert_eq!(
            cat.format(&Locale::parse("ja"), "settings.reduce_motion", &[]),
            "視差効果を減らす"
        );
        assert_eq!(
            cat.format(
                &Locale::parse("ar"),
                "settings.key_fingerprint",
                &[("fingerprint", "ab:cd")]
            ),
            "بصمة مفتاحك: ab:cd"
        );
        // The settings tab and the theme/language "System" segment are
        // distinct keys (they differ in Russian); neither may shadow
        // the other.
        assert_eq!(
            cat.format(&Locale::parse("ru"), "settings.system", &[]),
            "Система"
        );
        assert_eq!(
            cat.format(&Locale::parse("ru"), "common.system_pref", &[]),
            "Системный"
        );
    }

    #[test]
    fn translations_and_plurals() {
        let cat = catalog();
        assert_eq!(cat.format(&Locale::parse("es"), "menu.open", &[]), "Abrir");
        assert_eq!(
            cat.format(&Locale::parse("de-DE"), "menu.copy", &[]),
            "Kopieren"
        );
        assert_eq!(cat.format(&Locale::parse("ja"), "col.size", &[]), "サイズ");
        // Partial languages resolve core chrome; unsupported
        // languages fall back to English strings.
        assert_eq!(
            cat.format(&Locale::parse("pt-BR"), "menu.open", &[]),
            "Abrir"
        );
        assert_eq!(cat.format(&Locale::parse("hi-IN"), "menu.open", &[]), "खोलें");
        assert_eq!(cat.format(&Locale::parse("zh-CN"), "col.size", &[]), "大小");
        assert_eq!(
            cat.format(&Locale::parse("nl-NL"), "menu.open", &[]),
            "Open"
        );
        // Partial catalogs fall back to English for deeper dialogs.
        assert_eq!(
            cat.format(&Locale::parse("ko"), "settings.smb_signing", &[]),
            "SMB signing"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("pt-BR"), "status.shown", 1.0, &[]),
            "1 item"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("zh"), "status.selected", 3.0, &[]),
            "已选择 3 个"
        );
        // Plural categories: ru few/many, ar zero/two, ja other.
        assert_eq!(
            cat.format_plural(&Locale::parse("ru"), "status.shown", 3.0, &[]),
            "Показано 3 элемента"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("ru"), "status.shown", 5.0, &[]),
            "Показано 5 элементов"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("ar"), "status.shown", 0.0, &[]),
            "لا عناصر"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("ar"), "status.shown", 2.0, &[]),
            "عنصران"
        );
        assert_eq!(
            cat.format_plural(&Locale::parse("es"), "status.selected", 1.0, &[]),
            "1 seleccionado"
        );
        // Placeholder substitution.
        assert_eq!(
            cat.format(&Locale::parse("fr"), "menu.extract_to", &[("name", "docs")]),
            "Extraire dans docs/"
        );
    }

    #[test]
    fn group_by_strings_localized() {
        // Menu/status/bucket strings exist in every full language
        // (catalog_completeness enforces cells/placeholders); spot
        // check actual translations and placeholder substitution.
        let cat = catalog();
        assert_eq!(
            cat.format(&Locale::parse("es"), "group.by", &[]),
            "Agrupar por"
        );
        assert_eq!(
            cat.format(
                &Locale::parse("de"),
                "group.status",
                &[("key", "Größe"), ("count", "3")],
            ),
            "Gruppiert nach Größe · 3 Gruppen"
        );
        assert_eq!(
            cat.format(&Locale::parse("ja"), "group.bucket.today", &[]),
            "今日"
        );
        // Bucket helper: stable ids localize, extension/name-range
        // labels pass through, type ids map to kind labels.
        init("en");
        assert_eq!(group_bucket_label("folders", "Folders"), "Folders");
        assert_eq!(group_bucket_label("ext:txt", ".txt"), ".txt");
        assert_eq!(group_bucket_label("a-h", "A - H"), "A - H");
        assert_eq!(group_bucket_label("type:image", "Image"), "Image");
        assert_eq!(
            group_key_label(crabby_core::GroupKey::Modified),
            "Date modified"
        );
    }

    #[test]
    fn group_and_name_audit_strings_in_partial_languages() {
        // Leap-7 closes the Leap-6 owed item: every group.* key
        // (and the Leap-7 name-audit keys) has a partial-language
        // row, so hi/pt/zh/ko/it no longer fall back to English
        // for the group-by menu/status/bands.
        let extra: std::collections::HashSet<&str> = crate::i18n_extra::EXTRA_STRINGS
            .iter()
            .map(|(key, _)| *key)
            .collect();
        let mut checked = 0;
        for (key, _) in STRINGS {
            if key.starts_with("group.") || key.starts_with("name_audit.") {
                assert!(extra.contains(key), "missing partial row for {key}");
                checked += 1;
            }
        }
        assert_eq!(checked, 38, "35 group + 3 name_audit keys");
        for key in ["menu.name_audit", "cmd.name_audit"] {
            assert!(extra.contains(key), "missing partial row for {key}");
        }
        // Spot-check placeholder substitution in a partial language.
        let cat = catalog();
        assert_eq!(
            cat.format(
                &Locale::parse("zh"),
                "group.status",
                &[("key", "大小"), ("count", "3")],
            ),
            "按大小分组 · 3 个组"
        );
    }

    #[test]
    fn locale_resolution() {
        // Explicit preference wins; region kept for date/number rules.
        std::env::remove_var("CRABBY_LANG");
        assert_eq!(resolve("es").tag(), "es");
        assert_eq!(resolve("de-DE").tag(), "de-DE");
        assert!(resolve("ar").is_rtl());
        assert!(!resolve("ja").is_rtl());
        assert_eq!(lang_index("fr"), 2);
        assert_eq!(lang_index("pt"), 8);
        assert_eq!(lang_index("nl"), 0);
    }

    #[test]
    fn localized_formats() {
        init("de");
        assert_eq!(fmt_size(1536), "1,5 KB");
        assert_eq!(fmt_size(512), "512 B");
        assert_eq!(fmt_date(1_766_000_000), "17.12.2025");
        init("en-US");
        assert_eq!(fmt_size(1536), "1.5 KB");
        assert_eq!(fmt_date(1_766_000_000), "12/17/2025");
        init("ar");
        // Arabic-Indic digits in sizes/dates.
        assert!(fmt_size(1536).contains('١'));
        assert!(fmt_date(1_766_000_000).contains('٢'));
        init("en");
    }
    #[test]
    fn extra_catalog_completeness() {
        // Partial catalogs: every key must exist in the full
        // tables (no orphan translations), placeholder sets match
        // English, cells non-empty and actually translated.
        let english: std::collections::HashMap<&str, &str> = STRINGS
            .iter()
            .chain(crate::i18n_dialogs::all_strings())
            .map(|(key, row)| (*key, row[0]))
            .collect();
        let mut seen = std::collections::HashSet::new();
        for (key, row) in crate::i18n_extra::EXTRA_STRINGS {
            assert!(seen.insert(*key), "duplicate extra key {key}");
            let en = english
                .get(key)
                .unwrap_or_else(|| panic!("extra key {key} not in full catalog"));
            let expected = placeholders(en);
            for (i, cell) in row.iter().enumerate() {
                assert!(
                    !cell.trim().is_empty(),
                    "{key} missing {}",
                    EXTRA_LANGUAGES[i].0
                );
                assert_eq!(
                    placeholders(cell),
                    expected,
                    "{key} placeholder mismatch in {}",
                    EXTRA_LANGUAGES[i].0
                );
            }
        }
        for i in 0..EXTRA_LANGUAGES.len() {
            let differing = crate::i18n_extra::EXTRA_STRINGS
                .iter()
                .filter(|(key, row)| row[i] != english[key])
                .count();
            assert!(
                differing > crate::i18n_extra::EXTRA_STRINGS.len() * 3 / 4,
                "{} only {differing} rows differ from English",
                EXTRA_LANGUAGES[i].0
            );
        }
        assert_eq!(
            LANGUAGES.len(),
            FULL_LANGUAGES.len() + EXTRA_LANGUAGES.len()
        );
        // Partial plurals: keys must be real plural keys, and each
        // language must carry exactly the categories
        // foundation::i18n::plural_category can return for it
        // (hi/pt one/other, zh/ko other, it one/many/other), each
        // template non-empty with {count}. Nothing checked
        // EXTRA_PLURALS before; a missing reachable category would
        // silently fall back at runtime.
        use PluralCategory::*;
        let expected: [&[PluralCategory]; 5] = [
            &[One, Other],
            &[One, Other],
            &[Other],
            &[Other],
            &[One, Many, Other],
        ];
        let mut seen_plurals = std::collections::HashSet::new();
        for (key, per_lang) in crate::i18n_extra::EXTRA_PLURALS {
            assert!(seen_plurals.insert(*key), "duplicate extra plural {key}");
            assert!(
                PLURALS.iter().any(|(k, _)| *k == *key),
                "extra plural {key} not in full PLURALS"
            );
            assert_eq!(per_lang.len(), EXTRA_LANGUAGES.len(), "{key} languages");
            for (i, forms) in per_lang.iter().enumerate() {
                let cats: Vec<PluralCategory> = forms.iter().map(|(cat, _)| *cat).collect();
                assert_eq!(
                    cats, expected[i],
                    "{key} {} plural categories",
                    EXTRA_LANGUAGES[i].0
                );
                for (_, template) in *forms {
                    assert!(
                        !template.trim().is_empty() && template.contains("{count}"),
                        "{key} {} plural template {template:?}",
                        EXTRA_LANGUAGES[i].0
                    );
                }
            }
        }
    }
}
