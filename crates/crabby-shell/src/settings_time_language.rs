//! Crabby Settings: Time & Language model (pure std, no new deps).
//!
//! Standalone model the shell can render generically, mirroring
//! `settings.rs` conventions: every field has a sane default,
//! hand-edited config is validated/clamped on load, and rows say
//! "stored" where no backend applies the preference yet. This file
//! makes no system calls: it does not set the clock, talk NTP, load
//! keymaps, or record audio. A backend (timedated/NTP, compositor
//! keymap + IME, speech service) consumes the validated config.
//!
//! Honesty/privacy rules baked into validation, not just defaults:
//! - Audit logging of agent actions cannot be disabled, and clearing
//!   the audit log can never be pre-approved (`Allow`) for an agent.
//! - Speech recordings are never retained; dictation text is
//!   redacted from the audit log. Both are locked, like telemetry
//!   in `settings.rs` (Crabby collects none).
//! - Timezone offsets in the catalog are *standard-time* offsets for
//!   display/sorting only. DST rules live in the system tz database;
//!   formatting functions take an explicit offset from the caller,
//!   exactly like `format_clock`/`format_date` in `lib.rs`.

// ---------- small shared helpers ----------

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Hostname per RFC 1035 labels (also accepts a bare label / IPv4-ish
/// dotted digits). Used for NTP server validation; no DNS lookup.
pub fn valid_hostname(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.len() > 253 || s.starts_with('.') || s.ends_with('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

// ---------- locales: the 17 supported languages ----------

/// Supported display languages. Deliberately diverse: LTR Latin,
/// Cyrillic, Devanagari, CJK, Hangul, and RTL Arabic, so
/// layout/format code paths for script direction and non-Latin
/// digits/month names are exercised. This list and the app
/// catalog (`crates/app/src/i18n.rs`) now agree on ru/hi/pt/zh/
/// ko/it; the app marks its partial catalogs as such in the picker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Locale {
    EnUs,
    EsEs,
    FrFr,
    DeDe,
    HiIn,
    JaJp,
    ArEg,
    RuRu,
    PtBr,
    ZhCn,
    KoKr,
    ItIt,
    NlNl,
    PlPl,
    TrTr,
    UkUa,
    IdId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleInfo {
    pub locale: Locale,
    /// BCP-47 tag, e.g. "en-US".
    pub code: &'static str,
    pub english_name: &'static str,
    /// Name in the language itself, for the language picker.
    pub native_name: &'static str,
    pub script: &'static str,
    pub rtl: bool,
    pub default_hour_cycle: HourCycle,
    pub default_first_weekday: Weekday,
    pub default_date_format: DateFormat,
}

#[rustfmt::skip]
pub const LOCALES: [LocaleInfo; 17] = [
    LocaleInfo { locale: Locale::EnUs, code: "en-US", english_name: "English (United States)", native_name: "English (United States)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H12, default_first_weekday: Weekday::Sunday, default_date_format: DateFormat::MonthDayYear, },
    LocaleInfo { locale: Locale::EsEs, code: "es-ES", english_name: "Spanish (Spain)", native_name: "Español (España)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::FrFr, code: "fr-FR", english_name: "French (France)", native_name: "Français (France)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::DeDe, code: "de-DE", english_name: "German (Germany)", native_name: "Deutsch (Deutschland)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::HiIn, code: "hi-IN", english_name: "Hindi (India)", native_name: "हिन्दी (भारत)", script: "Devanagari", rtl: false, default_hour_cycle: HourCycle::H12, default_first_weekday: Weekday::Sunday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::JaJp, code: "ja-JP", english_name: "Japanese (Japan)", native_name: "日本語（日本）", script: "Japanese", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Sunday, default_date_format: DateFormat::YearMonthDay, },
    LocaleInfo { locale: Locale::ArEg, code: "ar-EG", english_name: "Arabic (Egypt)", native_name: "العربية (مصر)", script: "Arabic", rtl: true, default_hour_cycle: HourCycle::H12, default_first_weekday: Weekday::Saturday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::RuRu, code: "ru-RU", english_name: "Russian (Russia)", native_name: "Русский (Россия)", script: "Cyrillic", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::PtBr, code: "pt-BR", english_name: "Portuguese (Brazil)", native_name: "Português (Brasil)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Sunday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::ZhCn, code: "zh-CN", english_name: "Chinese (Simplified, China)", native_name: "中文（简体，中国）", script: "Han", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::YearMonthDay, },
    LocaleInfo { locale: Locale::KoKr, code: "ko-KR", english_name: "Korean (South Korea)", native_name: "한국어 (대한민국)", script: "Hangul", rtl: false, default_hour_cycle: HourCycle::H12, default_first_weekday: Weekday::Sunday, default_date_format: DateFormat::YearMonthDay, },
    LocaleInfo { locale: Locale::ItIt, code: "it-IT", english_name: "Italian (Italy)", native_name: "Italiano (Italia)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::NlNl, code: "nl-NL", english_name: "Dutch (Netherlands)", native_name: "Nederlands (Nederland)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::PlPl, code: "pl-PL", english_name: "Polish (Poland)", native_name: "Polski (Polska)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::TrTr, code: "tr-TR", english_name: "Turkish (Türkiye)", native_name: "Türkçe (Türkiye)", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::UkUa, code: "uk-UA", english_name: "Ukrainian (Ukraine)", native_name: "Українська (Україна)", script: "Cyrillic", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
    LocaleInfo { locale: Locale::IdId, code: "id-ID", english_name: "Indonesian (Indonesia)", native_name: "Bahasa Indonesia", script: "Latin", rtl: false, default_hour_cycle: HourCycle::H24, default_first_weekday: Weekday::Monday, default_date_format: DateFormat::DayMonthYear, },
];

impl Locale {
    pub const ALL: [Locale; 17] = [
        Locale::EnUs,
        Locale::EsEs,
        Locale::FrFr,
        Locale::DeDe,
        Locale::HiIn,
        Locale::JaJp,
        Locale::ArEg,
        Locale::RuRu,
        Locale::PtBr,
        Locale::ZhCn,
        Locale::KoKr,
        Locale::ItIt,
        Locale::NlNl,
        Locale::PlPl,
        Locale::TrTr,
        Locale::UkUa,
        Locale::IdId,
    ];
    pub fn info(self) -> &'static LocaleInfo {
        LOCALES.iter().find(|i| i.locale == self).unwrap()
    }
    pub fn code(self) -> &'static str {
        self.info().code
    }
    /// Accepts "en-US", "en_US", "en-us", or a bare language "en"
    /// (maps to the one supported region for that language).
    pub fn from_code(s: &str) -> Option<Locale> {
        let norm = s.trim().replace('_', "-").to_ascii_lowercase();
        LOCALES
            .iter()
            .find(|i| {
                let code = i.code.to_ascii_lowercase();
                code == norm || code.split('-').next() == Some(norm.as_str())
            })
            .map(|i| i.locale)
    }
    pub fn is_rtl(self) -> bool {
        self.info().rtl
    }
    /// Short month names, January first.
    pub fn month_names_short(self) -> [&'static str; 12] {
        match self {
            Locale::EnUs => [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ],
            Locale::EsEs => [
                "ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sept", "oct", "nov", "dic",
            ],
            Locale::FrFr => [
                "janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.",
                "nov.", "déc.",
            ],
            Locale::DeDe => [
                "Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez",
            ],
            Locale::HiIn => [
                "जन॰",
                "फ़र॰",
                "मार्च",
                "अप्रैल",
                "मई",
                "जून",
                "जुल॰",
                "अग॰",
                "सित॰",
                "अक्टू॰",
                "नव॰",
                "दिस॰",
            ],
            Locale::JaJp => [
                "1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月",
                "12月",
            ],
            Locale::ArEg => [
                "يناير",
                "فبراير",
                "مارس",
                "أبريل",
                "مايو",
                "يونيو",
                "يوليو",
                "أغسطس",
                "سبتمبر",
                "أكتوبر",
                "نوفمبر",
                "ديسمبر",
            ],
            Locale::RuRu => [
                "янв.",
                "февр.",
                "мар.",
                "апр.",
                "мая",
                "июн.",
                "июл.",
                "авг.",
                "сент.",
                "окт.",
                "нояб.",
                "дек.",
            ],
            Locale::PtBr => [
                "jan.", "fev.", "mar.", "abr.", "mai.", "jun.", "jul.", "ago.", "set.", "out.",
                "nov.", "dez.",
            ],
            Locale::ZhCn => [
                "1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月",
                "12月",
            ],
            Locale::KoKr => [
                "1월", "2월", "3월", "4월", "5월", "6월", "7월", "8월", "9월", "10월", "11월",
                "12월",
            ],
            Locale::ItIt => [
                "gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic",
            ],
            Locale::NlNl => [
                "jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec",
            ],
            Locale::PlPl => [
                "sty", "lut", "mar", "kwi", "maj", "cze", "lip", "sie", "wrz", "paź", "lis", "gru",
            ],
            Locale::TrTr => [
                "Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara",
            ],
            Locale::UkUa => [
                "січ.",
                "лют.",
                "бер.",
                "квіт.",
                "трав.",
                "черв.",
                "лип.",
                "серп.",
                "вер.",
                "жовт.",
                "лист.",
                "груд.",
            ],
            Locale::IdId => [
                "Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des",
            ],
        }
    }
    /// Short weekday names, Monday first.
    pub fn weekday_names_short(self) -> [&'static str; 7] {
        match self {
            Locale::EnUs => ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
            Locale::EsEs => ["lun", "mar", "mié", "jue", "vie", "sáb", "dom"],
            Locale::FrFr => ["lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim."],
            Locale::DeDe => ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"],
            Locale::HiIn => ["सोम", "मंगल", "बुध", "गुरु", "शुक्र", "शनि", "रवि"],
            Locale::JaJp => ["月", "火", "水", "木", "金", "土", "日"],
            Locale::ArEg => [
                "الاثنين",
                "الثلاثاء",
                "الأربعاء",
                "الخميس",
                "الجمعة",
                "السبت",
                "الأحد",
            ],
            Locale::RuRu => ["пн", "вт", "ср", "чт", "пт", "сб", "вс"],
            Locale::PtBr => ["seg.", "ter.", "qua.", "qui.", "sex.", "sáb.", "dom."],
            Locale::ZhCn => ["周一", "周二", "周三", "周四", "周五", "周六", "周日"],
            Locale::KoKr => ["월", "화", "수", "목", "금", "토", "일"],
            Locale::ItIt => ["lun", "mar", "mer", "gio", "ven", "sab", "dom"],
            Locale::NlNl => ["ma", "di", "wo", "do", "vr", "za", "zo"],
            Locale::PlPl => ["pon.", "wt.", "śr.", "czw.", "pt.", "sob.", "niedz."],
            Locale::TrTr => ["Pzt", "Sal", "Çar", "Per", "Cum", "Cmt", "Paz"],
            Locale::UkUa => ["пн", "вт", "ср", "чт", "пт", "сб", "нд"],
            Locale::IdId => ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"],
        }
    }
}

/// UI strings for this settings page, proving each locale ships with
/// real translations rather than falling back to English silently.
/// Missing keys in a future locale must be added here, not at render.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiKey {
    TimeAndLanguage,
    TimeZone,
    DateAndTime,
    Region,
    Language,
    Keyboard,
    Speech,
    AgentPermissions,
    AuditLog,
}

pub fn ui_string(locale: Locale, key: UiKey) -> &'static str {
    use Locale::*;
    use UiKey::*;
    match (locale, key) {
        (EnUs, TimeAndLanguage) => "Time & language",
        (EnUs, TimeZone) => "Time zone",
        (EnUs, DateAndTime) => "Date & time",
        (EnUs, Region) => "Region",
        (EnUs, Language) => "Language",
        (EnUs, Keyboard) => "Keyboard",
        (EnUs, Speech) => "Speech",
        (EnUs, AgentPermissions) => "Agent permissions",
        (EnUs, AuditLog) => "Audit log",
        (EsEs, TimeAndLanguage) => "Hora e idioma",
        (EsEs, TimeZone) => "Zona horaria",
        (EsEs, DateAndTime) => "Fecha y hora",
        (EsEs, Region) => "Región",
        (EsEs, Language) => "Idioma",
        (EsEs, Keyboard) => "Teclado",
        (EsEs, Speech) => "Voz",
        (EsEs, AgentPermissions) => "Permisos del agente",
        (EsEs, AuditLog) => "Registro de auditoría",
        (FrFr, TimeAndLanguage) => "Heure et langue",
        (FrFr, TimeZone) => "Fuseau horaire",
        (FrFr, DateAndTime) => "Date et heure",
        (FrFr, Region) => "Région",
        (FrFr, Language) => "Langue",
        (FrFr, Keyboard) => "Clavier",
        (FrFr, Speech) => "Parole",
        (FrFr, AgentPermissions) => "Autorisations de l'agent",
        (FrFr, AuditLog) => "Journal d'audit",
        (DeDe, TimeAndLanguage) => "Zeit und Sprache",
        (DeDe, TimeZone) => "Zeitzone",
        (DeDe, DateAndTime) => "Datum und Uhrzeit",
        (DeDe, Region) => "Region",
        (DeDe, Language) => "Sprache",
        (DeDe, Keyboard) => "Tastatur",
        (DeDe, Speech) => "Spracheingabe",
        (DeDe, AgentPermissions) => "Agentenberechtigungen",
        (DeDe, AuditLog) => "Prüfprotokoll",
        (HiIn, TimeAndLanguage) => "समय और भाषा",
        (HiIn, TimeZone) => "समय क्षेत्र",
        (HiIn, DateAndTime) => "दिनांक और समय",
        (HiIn, Region) => "क्षेत्र",
        (HiIn, Language) => "भाषा",
        (HiIn, Keyboard) => "कीबोर्ड",
        (HiIn, Speech) => "वाणी",
        (HiIn, AgentPermissions) => "एजेंट अनुमतियाँ",
        (HiIn, AuditLog) => "ऑडिट लॉग",
        (JaJp, TimeAndLanguage) => "時刻と言語",
        (JaJp, TimeZone) => "タイムゾーン",
        (JaJp, DateAndTime) => "日付と時刻",
        (JaJp, Region) => "地域",
        (JaJp, Language) => "言語",
        (JaJp, Keyboard) => "キーボード",
        (JaJp, Speech) => "音声",
        (JaJp, AgentPermissions) => "エージェントの権限",
        (JaJp, AuditLog) => "監査ログ",
        (ArEg, TimeAndLanguage) => "الوقت واللغة",
        (ArEg, TimeZone) => "المنطقة الزمنية",
        (ArEg, DateAndTime) => "التاريخ والوقت",
        (ArEg, Region) => "المنطقة",
        (ArEg, Language) => "اللغة",
        (ArEg, Keyboard) => "لوحة المفاتيح",
        (ArEg, Speech) => "الكلام",
        (ArEg, AgentPermissions) => "أذونات الوكيل",
        (ArEg, AuditLog) => "سجل التدقيق",
        (RuRu, TimeAndLanguage) => "Время и язык",
        (RuRu, TimeZone) => "Часовой пояс",
        (RuRu, DateAndTime) => "Дата и время",
        (RuRu, Region) => "Регион",
        (RuRu, Language) => "Язык",
        (RuRu, Keyboard) => "Клавиатура",
        (RuRu, Speech) => "Речь",
        (RuRu, AgentPermissions) => "Разрешения агента",
        (RuRu, AuditLog) => "Журнал аудита",
        (PtBr, TimeAndLanguage) => "Hora e idioma",
        (PtBr, TimeZone) => "Fuso horário",
        (PtBr, DateAndTime) => "Data e hora",
        (PtBr, Region) => "Região",
        (PtBr, Language) => "Idioma",
        (PtBr, Keyboard) => "Teclado",
        (PtBr, Speech) => "Fala",
        (PtBr, AgentPermissions) => "Permissões do agente",
        (PtBr, AuditLog) => "Registro de auditoria",
        (ZhCn, TimeAndLanguage) => "时间和语言",
        (ZhCn, TimeZone) => "时区",
        (ZhCn, DateAndTime) => "日期和时间",
        (ZhCn, Region) => "区域",
        (ZhCn, Language) => "语言",
        (ZhCn, Keyboard) => "键盘",
        (ZhCn, Speech) => "语音",
        (ZhCn, AgentPermissions) => "代理权限",
        (ZhCn, AuditLog) => "审计日志",
        (KoKr, TimeAndLanguage) => "시간 및 언어",
        (KoKr, TimeZone) => "표준 시간대",
        (KoKr, DateAndTime) => "날짜 및 시간",
        (KoKr, Region) => "지역",
        (KoKr, Language) => "언어",
        (KoKr, Keyboard) => "키보드",
        (KoKr, Speech) => "음성",
        (KoKr, AgentPermissions) => "에이전트 권한",
        (KoKr, AuditLog) => "감사 로그",
        (ItIt, TimeAndLanguage) => "Ora e lingua",
        (ItIt, TimeZone) => "Fuso orario",
        (ItIt, DateAndTime) => "Data e ora",
        (ItIt, Region) => "Area geografica",
        (ItIt, Language) => "Lingua",
        (ItIt, Keyboard) => "Tastiera",
        (ItIt, Speech) => "Voce",
        (ItIt, AgentPermissions) => "Autorizzazioni agente",
        (ItIt, AuditLog) => "Registro di controllo",
        (NlNl, TimeAndLanguage) => "Tijd en taal",
        (NlNl, TimeZone) => "Tijdzone",
        (NlNl, DateAndTime) => "Datum en tijd",
        (NlNl, Region) => "Regio",
        (NlNl, Language) => "Taal",
        (NlNl, Keyboard) => "Toetsenbord",
        (NlNl, Speech) => "Spraak",
        (NlNl, AgentPermissions) => "Agentmachtigingen",
        (NlNl, AuditLog) => "Auditlogboek",
        (PlPl, TimeAndLanguage) => "Czas i język",
        (PlPl, TimeZone) => "Strefa czasowa",
        (PlPl, DateAndTime) => "Data i godzina",
        (PlPl, Region) => "Region",
        (PlPl, Language) => "Język",
        (PlPl, Keyboard) => "Klawiatura",
        (PlPl, Speech) => "Mowa",
        (PlPl, AgentPermissions) => "Uprawnienia agenta",
        (PlPl, AuditLog) => "Dziennik audytu",
        (TrTr, TimeAndLanguage) => "Saat ve dil",
        (TrTr, TimeZone) => "Saat dilimi",
        (TrTr, DateAndTime) => "Tarih ve saat",
        (TrTr, Region) => "Bölge",
        (TrTr, Language) => "Dil",
        (TrTr, Keyboard) => "Klavye",
        (TrTr, Speech) => "Konuşma",
        (TrTr, AgentPermissions) => "Aracı izinleri",
        (TrTr, AuditLog) => "Denetim günlüğü",
        (UkUa, TimeAndLanguage) => "Час і мова",
        (UkUa, TimeZone) => "Часовий пояс",
        (UkUa, DateAndTime) => "Дата й час",
        (UkUa, Region) => "Регіон",
        (UkUa, Language) => "Мова",
        (UkUa, Keyboard) => "Клавіатура",
        (UkUa, Speech) => "Мовлення",
        (UkUa, AgentPermissions) => "Дозволи агента",
        (UkUa, AuditLog) => "Журнал аудиту",
        (IdId, TimeAndLanguage) => "Waktu & bahasa",
        (IdId, TimeZone) => "Zona waktu",
        (IdId, DateAndTime) => "Tanggal & waktu",
        (IdId, Region) => "Wilayah",
        (IdId, Language) => "Bahasa",
        (IdId, Keyboard) => "Keyboard",
        (IdId, Speech) => "Suara",
        (IdId, AgentPermissions) => "Izin agen",
        (IdId, AuditLog) => "Log audit",
    }
}

// ---------- time: timezone, clock sync, formats ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}
impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Monday,
        Weekday::Tuesday,
        Weekday::Wednesday,
        Weekday::Thursday,
        Weekday::Friday,
        Weekday::Saturday,
        Weekday::Sunday,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Weekday::Monday => "monday",
            Weekday::Tuesday => "tuesday",
            Weekday::Wednesday => "wednesday",
            Weekday::Thursday => "thursday",
            Weekday::Friday => "friday",
            Weekday::Saturday => "saturday",
            Weekday::Sunday => "sunday",
        }
    }
    pub fn from_str(s: &str) -> Option<Weekday> {
        Weekday::ALL
            .iter()
            .copied()
            .find(|d| d.as_str().eq_ignore_ascii_case(s.trim()))
    }
    /// 0 = Monday .. 6 = Sunday (index into `weekday_names_short`).
    pub fn index(self) -> usize {
        Weekday::ALL.iter().position(|d| *d == self).unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HourCycle {
    H12,
    H24,
}
impl HourCycle {
    pub fn as_str(self) -> &'static str {
        match self {
            HourCycle::H12 => "12h",
            HourCycle::H24 => "24h",
        }
    }
    pub fn from_str(s: &str) -> Option<HourCycle> {
        match s.trim().to_ascii_lowercase().as_str() {
            "12h" | "12" | "h12" => Some(HourCycle::H12),
            "24h" | "24" | "h24" => Some(HourCycle::H24),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateFormat {
    /// 2026-12-15 (ISO 8601)
    Iso,
    /// 12/15/2026
    MonthDayYear,
    /// 15/12/2026
    DayMonthYear,
    /// 2026/12/15
    YearMonthDay,
    /// 15 Dec 2026 (localized month name)
    Long,
}
impl DateFormat {
    pub const ALL: [DateFormat; 5] = [
        DateFormat::Iso,
        DateFormat::MonthDayYear,
        DateFormat::DayMonthYear,
        DateFormat::YearMonthDay,
        DateFormat::Long,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            DateFormat::Iso => "iso",
            DateFormat::MonthDayYear => "mdy",
            DateFormat::DayMonthYear => "dmy",
            DateFormat::YearMonthDay => "ymd",
            DateFormat::Long => "long",
        }
    }
    pub fn from_str(s: &str) -> Option<DateFormat> {
        DateFormat::ALL
            .iter()
            .copied()
            .find(|f| f.as_str().eq_ignore_ascii_case(s.trim()))
    }
    pub fn example(self) -> &'static str {
        match self {
            DateFormat::Iso => "2026-12-15",
            DateFormat::MonthDayYear => "12/15/2026",
            DateFormat::DayMonthYear => "15/12/2026",
            DateFormat::YearMonthDay => "2026/12/15",
            DateFormat::Long => "15 Dec 2026",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeZoneInfo {
    /// IANA name, e.g. "America/New_York".
    pub id: &'static str,
    pub label: &'static str,
    /// Standard-time offset from UTC in minutes (no DST; see header).
    pub std_offset_min: i32,
    pub abbrev: &'static str,
}

/// Curated catalog for the picker. The system tz database remains
/// authoritative; unknown-but-well-formed IANA names are rejected
/// here so a typo in config cannot silently select a wrong zone —
/// extend the catalog instead. `Etc/GMT±n` fixed offsets are also
/// accepted (see `timezone_offset_min`).
#[rustfmt::skip]
pub const TIMEZONES: &[TimeZoneInfo] = &[
    TimeZoneInfo { id: "UTC", label: "UTC", std_offset_min: 0, abbrev: "UTC", },
    TimeZoneInfo { id: "Pacific/Auckland", label: "Auckland", std_offset_min: 720, abbrev: "NZST", },
    TimeZoneInfo { id: "Australia/Sydney", label: "Sydney", std_offset_min: 600, abbrev: "AEST", },
    TimeZoneInfo { id: "Asia/Tokyo", label: "Tokyo", std_offset_min: 540, abbrev: "JST", },
    TimeZoneInfo { id: "Asia/Shanghai", label: "Shanghai", std_offset_min: 480, abbrev: "CST", },
    TimeZoneInfo { id: "Asia/Kolkata", label: "Kolkata", std_offset_min: 330, abbrev: "IST", },
    TimeZoneInfo { id: "Asia/Dubai", label: "Dubai", std_offset_min: 240, abbrev: "GST", },
    TimeZoneInfo { id: "Africa/Cairo", label: "Cairo", std_offset_min: 120, abbrev: "EET", },
    TimeZoneInfo { id: "Europe/Berlin", label: "Berlin", std_offset_min: 60, abbrev: "CET", },
    TimeZoneInfo { id: "Europe/Paris", label: "Paris", std_offset_min: 60, abbrev: "CET", },
    TimeZoneInfo { id: "Europe/Madrid", label: "Madrid", std_offset_min: 60, abbrev: "CET", },
    TimeZoneInfo { id: "Europe/London", label: "London", std_offset_min: 0, abbrev: "GMT", },
    TimeZoneInfo { id: "Atlantic/Azores", label: "Azores", std_offset_min: -60, abbrev: "AZOT", },
    TimeZoneInfo { id: "America/Sao_Paulo", label: "São Paulo", std_offset_min: -180, abbrev: "BRT", },
    TimeZoneInfo { id: "America/New_York", label: "New York", std_offset_min: -300, abbrev: "EST", },
    TimeZoneInfo { id: "America/Toronto", label: "Toronto", std_offset_min: -300, abbrev: "EST", },
    TimeZoneInfo { id: "America/Chicago", label: "Chicago", std_offset_min: -360, abbrev: "CST", },
    TimeZoneInfo { id: "America/Denver", label: "Denver", std_offset_min: -420, abbrev: "MST", },
    TimeZoneInfo { id: "America/Los_Angeles", label: "Los Angeles", std_offset_min: -480, abbrev: "PST", },
    TimeZoneInfo { id: "America/Anchorage", label: "Anchorage", std_offset_min: -540, abbrev: "AKST", },
    TimeZoneInfo { id: "Pacific/Honolulu", label: "Honolulu", std_offset_min: -600, abbrev: "HST", },
];

pub fn timezone_info(id: &str) -> Option<&'static TimeZoneInfo> {
    TIMEZONES.iter().find(|t| t.id == id.trim())
}

/// Standard offset in minutes for a catalog zone or `Etc/GMT±n`
/// (note the IANA sign inversion: Etc/GMT+5 is UTC-5). Range is
/// clamped to real-world offsets, UTC-12..UTC+14.
pub fn timezone_offset_min(id: &str) -> Option<i32> {
    if let Some(info) = timezone_info(id) {
        return Some(info.std_offset_min);
    }
    let rest = id.trim().strip_prefix("Etc/GMT")?;
    if rest.is_empty() {
        return Some(0);
    }
    let n: i32 = rest.parse().ok()?;
    if !(-14..=12).contains(&n) {
        return None;
    }
    Some(-n * 60)
}

pub fn valid_timezone(id: &str) -> bool {
    timezone_offset_min(id).is_some()
}

/// "+05:30" / "-05:00" rendering of an offset in minutes.
pub fn format_utc_offset(offset_min: i32) -> String {
    let sign = if offset_min < 0 { '-' } else { '+' };
    let a = offset_min.abs();
    format!("UTC{sign}{:02}:{:02}", a / 60, a % 60)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSync {
    /// NTP against `ntp_servers`.
    Automatic,
    /// User/agent sets the clock by hand; no network time.
    Manual,
    /// Never adjust; clock free-runs (drift warning still applies).
    Off,
}
impl ClockSync {
    pub fn as_str(self) -> &'static str {
        match self {
            ClockSync::Automatic => "automatic",
            ClockSync::Manual => "manual",
            ClockSync::Off => "off",
        }
    }
    pub fn from_str(s: &str) -> Option<ClockSync> {
        match s.trim().to_ascii_lowercase().as_str() {
            "automatic" | "ntp" | "auto" => Some(ClockSync::Automatic),
            "manual" => Some(ClockSync::Manual),
            "off" | "none" => Some(ClockSync::Off),
            _ => None,
        }
    }
}

/// A hand-entered date/time (manual clock set). Validated against
/// the real calendar, including leap years.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualDateTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

pub fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}
pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
impl ManualDateTime {
    pub fn is_valid(self) -> bool {
        (1970..=2100).contains(&self.year)
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
    }
    /// "2026-12-15T17:51:12"
    pub fn to_text(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
    pub fn from_text(s: &str) -> Option<ManualDateTime> {
        let (date, time) = s.trim().split_once('T')?;
        let d: Vec<&str> = date.split('-').collect();
        let t: Vec<&str> = time.split(':').collect();
        if d.len() != 3 || t.len() != 3 {
            return None;
        }
        let dt = ManualDateTime {
            year: d[0].parse().ok()?,
            month: d[1].parse().ok()?,
            day: d[2].parse().ok()?,
            hour: t[0].parse().ok()?,
            minute: t[1].parse().ok()?,
            second: t[2].parse().ok()?,
        };
        dt.is_valid().then_some(dt)
    }
}

/// Last-sync snapshot a backend reports back for display. Pure data;
/// `needs_attention` drives the "clock may be wrong" banner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncStatus {
    pub last_sync_unix: Option<i64>,
    /// Signed drift observed at last sync, seconds.
    pub drift_secs: i64,
    pub consecutive_failures: u32,
}
impl SyncStatus {
    pub fn needs_attention(&self, now_unix: i64, sync: ClockSync, interval_min: u32) -> bool {
        if sync != ClockSync::Automatic {
            return false;
        }
        if self.consecutive_failures >= 3 {
            return true;
        }
        match self.last_sync_unix {
            None => true,
            // A last-sync stamp in the future (beyond a small
            // clock-skew allowance) is bogus and must not suppress
            // the stale warning forever; saturating so a forged
            // i64::MAX stamp cannot overflow the subtraction.
            Some(t) => {
                let age = now_unix.saturating_sub(t);
                age < -300 || age > i64::from(interval_min.max(1)) * 60 * 4
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TimeSettings {
    pub timezone: String,
    /// Detect zone from location/network (stored; backend pending).
    pub auto_timezone: bool,
    pub sync: ClockSync,
    pub ntp_servers: Vec<String>,
    /// Minutes between NTP syncs, 15..=10080 (one week).
    pub sync_interval_min: u32,
    /// Warn when |drift| exceeds this many seconds, 1..=3600.
    pub drift_warn_secs: u32,
    pub hour_cycle: HourCycle,
    pub date_format: DateFormat,
    pub show_seconds: bool,
    pub show_weekday: bool,
    pub first_weekday: Weekday,
    /// Pending hand-set time; only meaningful when sync != Automatic.
    pub manual_datetime: Option<ManualDateTime>,
}
impl Default for TimeSettings {
    fn default() -> Self {
        Self {
            timezone: "UTC".into(),
            auto_timezone: false,
            sync: ClockSync::Automatic,
            ntp_servers: vec!["pool.ntp.org".into()],
            sync_interval_min: 60,
            drift_warn_secs: 60,
            hour_cycle: HourCycle::H24,
            date_format: DateFormat::Iso,
            show_seconds: false,
            show_weekday: true,
            first_weekday: Weekday::Monday,
            manual_datetime: None,
        }
    }
}

// ---------- civil date/time formatting (locale-aware) ----------

/// (year, month, day, hour, minute, second, weekday Mon=0) for a
/// unix timestamp at an explicit offset. Civil-from-days algorithm
/// (Howard Hinnant), same as `lib.rs::civil_from_unix`.
pub fn civil(unix_secs: i64, offset_secs: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let t = unix_secs + offset_secs;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // 1970-01-01 was a Thursday (Mon=0 -> 3).
    let weekday = (days + 3).rem_euclid(7) as usize;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
        weekday,
    )
}

pub fn format_time(unix_secs: i64, offset_secs: i64, cycle: HourCycle, seconds: bool) -> String {
    let (_, _, _, h, mi, s, _) = civil(unix_secs, offset_secs);
    let sec = if seconds {
        format!(":{s:02}")
    } else {
        String::new()
    };
    match cycle {
        HourCycle::H24 => format!("{h:02}:{mi:02}{sec}"),
        HourCycle::H12 => {
            let (h12, ampm) = match h {
                0 => (12, "AM"),
                1..=11 => (h, "AM"),
                12 => (12, "PM"),
                _ => (h - 12, "PM"),
            };
            format!("{h12}:{mi:02}{sec} {ampm}")
        }
    }
}

pub fn format_date(
    unix_secs: i64,
    offset_secs: i64,
    locale: Locale,
    fmt: DateFormat,
    weekday: bool,
) -> String {
    let (y, m, d, _, _, _, wd) = civil(unix_secs, offset_secs);
    let date = match fmt {
        DateFormat::Iso => format!("{y:04}-{m:02}-{d:02}"),
        DateFormat::MonthDayYear => format!("{m:02}/{d:02}/{y:04}"),
        DateFormat::DayMonthYear => format!("{d:02}/{m:02}/{y:04}"),
        DateFormat::YearMonthDay => format!("{y:04}/{m:02}/{d:02}"),
        DateFormat::Long => format!("{d} {} {y}", locale.month_names_short()[(m - 1) as usize]),
    };
    if weekday {
        format!("{} {date}", locale.weekday_names_short()[wd])
    } else {
        date
    }
}

// ---------- region ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasurementUnits {
    Metric,
    Imperial,
}
impl MeasurementUnits {
    pub fn as_str(self) -> &'static str {
        match self {
            MeasurementUnits::Metric => "metric",
            MeasurementUnits::Imperial => "imperial",
        }
    }
    pub fn from_str(s: &str) -> Option<MeasurementUnits> {
        match s.trim().to_ascii_lowercase().as_str() {
            "metric" => Some(MeasurementUnits::Metric),
            "imperial" => Some(MeasurementUnits::Imperial),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemperatureUnit {
    Celsius,
    Fahrenheit,
}
impl TemperatureUnit {
    pub fn as_str(self) -> &'static str {
        match self {
            TemperatureUnit::Celsius => "celsius",
            TemperatureUnit::Fahrenheit => "fahrenheit",
        }
    }
    pub fn from_str(s: &str) -> Option<TemperatureUnit> {
        match s.trim().to_ascii_lowercase().as_str() {
            "celsius" | "c" => Some(TemperatureUnit::Celsius),
            "fahrenheit" | "f" => Some(TemperatureUnit::Fahrenheit),
            _ => None,
        }
    }
    pub fn convert_from_celsius(self, c: f64) -> f64 {
        match self {
            TemperatureUnit::Celsius => c,
            TemperatureUnit::Fahrenheit => c * 9.0 / 5.0 + 32.0,
        }
    }
    pub fn symbol(self) -> &'static str {
        match self {
            TemperatureUnit::Celsius => "°C",
            TemperatureUnit::Fahrenheit => "°F",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperSize {
    A4,
    Letter,
    Legal,
}
impl PaperSize {
    pub fn as_str(self) -> &'static str {
        match self {
            PaperSize::A4 => "a4",
            PaperSize::Letter => "letter",
            PaperSize::Legal => "legal",
        }
    }
    pub fn from_str(s: &str) -> Option<PaperSize> {
        match s.trim().to_ascii_lowercase().as_str() {
            "a4" => Some(PaperSize::A4),
            "letter" => Some(PaperSize::Letter),
            "legal" => Some(PaperSize::Legal),
            _ => None,
        }
    }
    /// (width_mm, height_mm)
    pub fn dimensions_mm(self) -> (u32, u32) {
        match self {
            PaperSize::A4 => (210, 297),
            PaperSize::Letter => (216, 279),
            PaperSize::Legal => (216, 356),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    /// ISO 3166-1 alpha-2.
    pub code: &'static str,
    pub name: &'static str,
    /// Suggested format locale; user may override independently of
    /// display language (e.g. English UI, German number formats).
    pub default_format_locale: Locale,
    /// ISO 4217.
    pub currency: &'static str,
    pub units: MeasurementUnits,
    pub temperature: TemperatureUnit,
    pub paper: PaperSize,
}

#[rustfmt::skip]
pub const REGIONS: &[RegionInfo] = &[
    RegionInfo { code: "US", name: "United States", default_format_locale: Locale::EnUs, currency: "USD", units: MeasurementUnits::Imperial, temperature: TemperatureUnit::Fahrenheit, paper: PaperSize::Letter, },
    RegionInfo { code: "CA", name: "Canada", default_format_locale: Locale::EnUs, currency: "CAD", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::Letter, },
    RegionInfo { code: "GB", name: "United Kingdom", default_format_locale: Locale::EnUs, currency: "GBP", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "DE", name: "Germany", default_format_locale: Locale::DeDe, currency: "EUR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "FR", name: "France", default_format_locale: Locale::FrFr, currency: "EUR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "ES", name: "Spain", default_format_locale: Locale::EsEs, currency: "EUR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "IN", name: "India", default_format_locale: Locale::HiIn, currency: "INR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "JP", name: "Japan", default_format_locale: Locale::JaJp, currency: "JPY", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "EG", name: "Egypt", default_format_locale: Locale::ArEg, currency: "EGP", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "AU", name: "Australia", default_format_locale: Locale::EnUs, currency: "AUD", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "BR", name: "Brazil", default_format_locale: Locale::PtBr, currency: "BRL", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "RU", name: "Russia", default_format_locale: Locale::RuRu, currency: "RUB", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "CN", name: "China", default_format_locale: Locale::ZhCn, currency: "CNY", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "KR", name: "South Korea", default_format_locale: Locale::KoKr, currency: "KRW", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "IT", name: "Italy", default_format_locale: Locale::ItIt, currency: "EUR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "NL", name: "Netherlands", default_format_locale: Locale::NlNl, currency: "EUR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "PL", name: "Poland", default_format_locale: Locale::PlPl, currency: "PLN", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "TR", name: "Türkiye", default_format_locale: Locale::TrTr, currency: "TRY", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "UA", name: "Ukraine", default_format_locale: Locale::UkUa, currency: "UAH", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
    RegionInfo { code: "ID", name: "Indonesia", default_format_locale: Locale::IdId, currency: "IDR", units: MeasurementUnits::Metric, temperature: TemperatureUnit::Celsius, paper: PaperSize::A4, },
];

pub fn region_info(code: &str) -> Option<&'static RegionInfo> {
    REGIONS
        .iter()
        .find(|r| r.code.eq_ignore_ascii_case(code.trim()))
}

/// Currencies the picker offers (subset of ISO 4217 covering
/// `REGIONS` plus common trade currencies).
pub const CURRENCIES: &[&str] = &[
    "USD", "EUR", "GBP", "JPY", "INR", "EGP", "CAD", "AUD", "BRL", "CHF", "CNY", "RUB", "KRW",
    "PLN", "TRY", "UAH", "IDR",
];

pub fn valid_currency(code: &str) -> bool {
    CURRENCIES.contains(&code.trim().to_ascii_uppercase().as_str())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RegionSettings {
    /// ISO alpha-2, must be in `REGIONS`.
    pub country: String,
    /// Number/date format locale; independent of display language.
    pub format_locale: Locale,
    pub currency: String,
    pub units: MeasurementUnits,
    pub temperature: TemperatureUnit,
    pub paper: PaperSize,
}
impl Default for RegionSettings {
    fn default() -> Self {
        Self::for_country("US").unwrap()
    }
}
impl RegionSettings {
    /// Region defaults from the catalog; `None` for unknown codes.
    pub fn for_country(code: &str) -> Option<RegionSettings> {
        region_info(code).map(|r| RegionSettings {
            country: r.code.to_string(),
            format_locale: r.default_format_locale,
            currency: r.currency.to_string(),
            units: r.units,
            temperature: r.temperature,
            paper: r.paper,
        })
    }
    /// Decimal/group separators implied by the format locale.
    /// (decimal, group): de/es use 1.234,56; fr 1 234,56; rest 1,234.56.
    pub fn number_separators(&self) -> (char, char) {
        match self.format_locale {
            Locale::DeDe
            | Locale::EsEs
            | Locale::PtBr
            | Locale::ItIt
            | Locale::NlNl
            | Locale::TrTr
            | Locale::IdId => (',', '.'),
            Locale::FrFr | Locale::RuRu | Locale::PlPl | Locale::UkUa => (',', ' '),
            _ => ('.', ','),
        }
    }
    /// Format with 2 fraction digits and locale grouping, e.g.
    /// en-US "1,234.50", de-DE "1.234,50". Pure string work.
    pub fn format_number(&self, value: f64) -> String {
        let (decimal, group) = self.number_separators();
        let neg = value < 0.0;
        let cents = (value.abs() * 100.0).round() as u64;
        let int_part = (cents / 100).to_string();
        let mut grouped = String::new();
        for (i, c) in int_part.chars().enumerate() {
            if i > 0 && (int_part.len() - i) % 3 == 0 {
                grouped.push(group);
            }
            grouped.push(c);
        }
        format!(
            "{}{grouped}{decimal}{:02}",
            if neg { "-" } else { "" },
            cents % 100
        )
    }
    pub fn format_currency(&self, value: f64) -> String {
        format!("{} {}", self.format_number(value), self.currency)
    }
}

// ---------- language preferences ----------

#[derive(Clone, Debug, PartialEq)]
pub struct LanguageSettings {
    /// Ordered preference list; first entry is the display language.
    /// Never empty after normalization; English is the final fallback
    /// for untranslated strings and is appended if absent.
    pub preferred: Vec<Locale>,
    /// Apply language to the login screen too (stored preference).
    pub apply_to_login: bool,
}
impl Default for LanguageSettings {
    fn default() -> Self {
        Self {
            preferred: vec![Locale::EnUs],
            apply_to_login: false,
        }
    }
}
impl LanguageSettings {
    pub fn display_language(&self) -> Locale {
        self.preferred.first().copied().unwrap_or(Locale::EnUs)
    }
    /// Move/add `locale` to the front (making it display language).
    pub fn set_display_language(&mut self, locale: Locale) {
        self.preferred.retain(|l| *l != locale);
        self.preferred.insert(0, locale);
    }
    /// Append if absent. Returns false if already present or full.
    pub fn add(&mut self, locale: Locale) -> bool {
        if self.preferred.contains(&locale) || self.preferred.len() >= Locale::ALL.len() {
            return false;
        }
        self.preferred.push(locale);
        true
    }
    /// Remove a fallback language. The display language and the last
    /// remaining language cannot be removed (change display first).
    pub fn remove(&mut self, locale: Locale) -> bool {
        if self.preferred.len() <= 1 || self.display_language() == locale {
            return false;
        }
        let before = self.preferred.len();
        self.preferred.retain(|l| *l != locale);
        self.preferred.len() != before
    }
    /// Reorder a fallback language by `delta` positions (clamped;
    /// index 0 is the display language and stays put via this path).
    pub fn move_language(&mut self, locale: Locale, delta: i32) -> bool {
        let Some(pos) = self.preferred.iter().position(|l| *l == locale) else {
            return false;
        };
        if pos == 0 {
            return false;
        }
        let new = (pos as i32 + delta).clamp(1, self.preferred.len() as i32 - 1) as usize;
        if new == pos {
            return false;
        }
        let item = self.preferred.remove(pos);
        self.preferred.insert(new, item);
        true
    }
    /// Fallback chain for a string lookup: preferred order, then
    /// English if not already present.
    pub fn fallback_chain(&self) -> Vec<Locale> {
        let mut chain = self.preferred.clone();
        if !chain.contains(&Locale::EnUs) {
            chain.push(Locale::EnUs);
        }
        chain
    }
}

// ---------- keyboard layouts & IME ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyboardLayout {
    /// xkb-style id, e.g. "us", "de", "in-hi".
    pub id: &'static str,
    pub label: &'static str,
    pub locale: Locale,
    /// True when plain key events cannot produce the script and a
    /// composition/IME layer is required (Devanagari, Japanese, Arabic
    /// shaping) — validation then requires IME to be enabled.
    pub ime_required: bool,
}

#[rustfmt::skip]
pub const KEYBOARD_LAYOUTS: &[KeyboardLayout] = &[
    KeyboardLayout { id: "us", label: "English (US)", locale: Locale::EnUs, ime_required: false, },
    KeyboardLayout { id: "us-intl", label: "English (US, international)", locale: Locale::EnUs, ime_required: false, },
    KeyboardLayout { id: "gb", label: "English (UK)", locale: Locale::EnUs, ime_required: false, },
    KeyboardLayout { id: "es", label: "Spanish", locale: Locale::EsEs, ime_required: false, },
    KeyboardLayout { id: "fr", label: "French (AZERTY)", locale: Locale::FrFr, ime_required: false, },
    KeyboardLayout { id: "de", label: "German (QWERTZ)", locale: Locale::DeDe, ime_required: false, },
    KeyboardLayout { id: "in-hi", label: "Hindi (InScript)", locale: Locale::HiIn, ime_required: true, },
    KeyboardLayout { id: "jp", label: "Japanese", locale: Locale::JaJp, ime_required: true, },
    KeyboardLayout { id: "eg-ar", label: "Arabic (Egypt)", locale: Locale::ArEg, ime_required: true, },
    KeyboardLayout { id: "ru", label: "Russian", locale: Locale::RuRu, ime_required: false, },
    KeyboardLayout { id: "br", label: "Portuguese (Brazil, ABNT2)", locale: Locale::PtBr, ime_required: false, },
    KeyboardLayout { id: "cn", label: "Chinese (Pinyin)", locale: Locale::ZhCn, ime_required: true, },
    KeyboardLayout { id: "kr", label: "Korean", locale: Locale::KoKr, ime_required: true, },
    KeyboardLayout { id: "it", label: "Italian", locale: Locale::ItIt, ime_required: false, },
    KeyboardLayout { id: "nl", label: "Dutch", locale: Locale::NlNl, ime_required: false, },
    KeyboardLayout { id: "pl", label: "Polish (programmers)", locale: Locale::PlPl, ime_required: false, },
    KeyboardLayout { id: "tr", label: "Turkish (Q)", locale: Locale::TrTr, ime_required: false, },
    KeyboardLayout { id: "ua", label: "Ukrainian", locale: Locale::UkUa, ime_required: false, },
    KeyboardLayout { id: "id", label: "Indonesian", locale: Locale::IdId, ime_required: false, },
];

pub fn keyboard_layout(id: &str) -> Option<&'static KeyboardLayout> {
    KEYBOARD_LAYOUTS
        .iter()
        .find(|l| l.id.eq_ignore_ascii_case(id.trim()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImeEngine {
    /// No composition; dead keys only where the layout defines them.
    Off,
    /// Crabby's own composition layer (stored until it ships).
    BuiltIn,
    /// External framework (IBus/Fcitx5) via the compositor.
    External,
}
impl ImeEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            ImeEngine::Off => "off",
            ImeEngine::BuiltIn => "builtin",
            ImeEngine::External => "external",
        }
    }
    pub fn from_str(s: &str) -> Option<ImeEngine> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(ImeEngine::Off),
            "builtin" | "built-in" => Some(ImeEngine::BuiltIn),
            "external" | "ibus" | "fcitx5" => Some(ImeEngine::External),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutSwitchShortcut {
    None,
    SuperSpace,
    AltShift,
    CtrlShift,
    CapsLock,
}
impl LayoutSwitchShortcut {
    pub const ALL: [LayoutSwitchShortcut; 5] = [
        LayoutSwitchShortcut::None,
        LayoutSwitchShortcut::SuperSpace,
        LayoutSwitchShortcut::AltShift,
        LayoutSwitchShortcut::CtrlShift,
        LayoutSwitchShortcut::CapsLock,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            LayoutSwitchShortcut::None => "none",
            LayoutSwitchShortcut::SuperSpace => "super-space",
            LayoutSwitchShortcut::AltShift => "alt-shift",
            LayoutSwitchShortcut::CtrlShift => "ctrl-shift",
            LayoutSwitchShortcut::CapsLock => "caps-lock",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            LayoutSwitchShortcut::None => "None",
            LayoutSwitchShortcut::SuperSpace => "Super+Space",
            LayoutSwitchShortcut::AltShift => "Alt+Shift",
            LayoutSwitchShortcut::CtrlShift => "Ctrl+Shift",
            LayoutSwitchShortcut::CapsLock => "Caps Lock",
        }
    }
    pub fn from_str(s: &str) -> Option<LayoutSwitchShortcut> {
        LayoutSwitchShortcut::ALL
            .iter()
            .copied()
            .find(|k| k.as_str().eq_ignore_ascii_case(s.trim()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyboardSettings {
    /// Ordered layout ids; never empty after normalization.
    pub layouts: Vec<String>,
    /// Index into `layouts`.
    pub active_layout: usize,
    /// Remember layout per window instead of one global layout.
    pub per_window_layout: bool,
    pub switch_shortcut: LayoutSwitchShortcut,
    pub ime: ImeEngine,
    /// Candidates shown per page in the IME candidate window, 3..=9.
    pub ime_candidate_page_size: u8,
    pub ime_prediction: bool,
    pub autocorrect: bool,
    pub spellcheck: bool,
    /// Spellcheck languages; empty means "follow preferred languages".
    pub spellcheck_languages: Vec<Locale>,
    /// Key repeat delay before repeating, 100..=1000 ms.
    pub repeat_delay_ms: u32,
    /// Key repeat rate, 1..=50 repeats/sec.
    pub repeat_rate_per_sec: u32,
    pub numlock_on_startup: bool,
}
impl Default for KeyboardSettings {
    fn default() -> Self {
        Self {
            layouts: vec!["us".into()],
            active_layout: 0,
            per_window_layout: false,
            switch_shortcut: LayoutSwitchShortcut::SuperSpace,
            ime: ImeEngine::BuiltIn,
            ime_candidate_page_size: 5,
            ime_prediction: true,
            autocorrect: false,
            spellcheck: true,
            spellcheck_languages: Vec::new(),
            repeat_delay_ms: 400,
            repeat_rate_per_sec: 25,
            numlock_on_startup: false,
        }
    }
}
impl KeyboardSettings {
    pub fn active(&self) -> Option<&'static KeyboardLayout> {
        self.layouts
            .get(self.active_layout)
            .and_then(|id| keyboard_layout(id))
    }
    /// Add a layout; duplicates and unknown ids are rejected.
    pub fn add_layout(&mut self, id: &str) -> bool {
        let Some(layout) = keyboard_layout(id) else {
            return false;
        };
        if self.layouts.iter().any(|l| l == layout.id) || self.layouts.len() >= 8 {
            return false;
        }
        self.layouts.push(layout.id.to_string());
        true
    }
    /// Remove a layout; the last remaining layout cannot be removed,
    /// and the active index is kept pointing at the same layout.
    pub fn remove_layout(&mut self, id: &str) -> bool {
        if self.layouts.len() <= 1 {
            return false;
        }
        let Some(pos) = self.layouts.iter().position(|l| l.eq_ignore_ascii_case(id)) else {
            return false;
        };
        self.layouts.remove(pos);
        if pos < self.active_layout {
            self.active_layout -= 1;
        }
        if self.active_layout >= self.layouts.len() {
            self.active_layout = self.layouts.len() - 1;
        }
        true
    }
    /// Cycle to the next layout (the switch-shortcut action).
    pub fn cycle_layout(&mut self) -> Option<&'static KeyboardLayout> {
        if self.layouts.is_empty() {
            return None;
        }
        self.active_layout = (self.active_layout + 1) % self.layouts.len();
        self.active()
    }
    pub fn set_active_layout(&mut self, id: &str) -> bool {
        match self.layouts.iter().position(|l| l.eq_ignore_ascii_case(id)) {
            Some(pos) => {
                self.active_layout = pos;
                true
            }
            None => false,
        }
    }
}

// ---------- speech ----------

#[derive(Clone, Debug, PartialEq)]
pub struct SpeechSettings {
    /// Text-to-speech (screen reader / read-aloud) master switch.
    pub tts_enabled: bool,
    pub tts_locale: Locale,
    /// Voice id, e.g. "en-us-female-1"; validated pattern only —
    /// the speech backend owns the real voice catalog.
    pub tts_voice: String,
    /// Percent of normal speed, 50..=200.
    pub tts_rate_pct: u16,
    /// Percent of normal pitch, 50..=200.
    pub tts_pitch_pct: u16,
    pub tts_volume_pct: u8,
    /// Speech-to-text dictation master switch.
    pub dictation_enabled: bool,
    pub dictation_locale: Locale,
    /// Push-to-talk chord label, e.g. "super+space" pattern-checked.
    pub dictation_shortcut: String,
    /// On-device recognition only; no audio leaves the machine.
    /// Default on; turning it off is a high-risk agent action.
    pub offline_only: bool,
    /// Locked false: recordings are never kept. Present in the model
    /// so config/validation can reject attempts to enable it.
    pub retain_recordings: bool,
}
impl Default for SpeechSettings {
    fn default() -> Self {
        Self {
            tts_enabled: false,
            tts_locale: Locale::EnUs,
            tts_voice: "en-us-default".into(),
            tts_rate_pct: 100,
            tts_pitch_pct: 100,
            tts_volume_pct: 80,
            dictation_enabled: false,
            dictation_locale: Locale::EnUs,
            dictation_shortcut: "super+alt+d".into(),
            offline_only: true,
            retain_recordings: false,
        }
    }
}

/// Voice ids: lowercase alnum + hyphens, 3..=64 chars, must start
/// with the locale's language subtag (e.g. "ja-...").
pub fn valid_voice_id(id: &str, locale: Locale) -> bool {
    let id = id.trim();
    let lang = locale.code().split('-').next().unwrap_or("");
    (3..=64).contains(&id.len())
        && id.starts_with(lang)
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Shortcut chords: `mod+mod+key`, modifiers from a fixed set, final
/// key a single alnum char or a named key. Case-insensitive.
pub fn valid_shortcut(s: &str) -> bool {
    let parts: Vec<String> = s
        .trim()
        .to_ascii_lowercase()
        .split('+')
        .map(|p| p.trim().to_string())
        .collect();
    if parts.len() < 2 || parts.len() > 4 {
        return false;
    }
    const MODS: [&str; 5] = ["ctrl", "alt", "shift", "super", "meta"];
    const KEYS: [&str; 8] = ["space", "tab", "esc", "enter", "f1", "f2", "f3", "f4"];
    let (key, mods) = parts.split_last().unwrap();
    mods.iter().all(|m| MODS.contains(&m.as_str()))
        && (key.len() == 1 && key.bytes().all(|b| b.is_ascii_alphanumeric())
            || KEYS.contains(&key.as_str()))
}

// ---------- agent actions, permissions, audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    User,
    Agent,
    System,
}
impl Actor {
    pub fn as_str(self) -> &'static str {
        match self {
            Actor::User => "user",
            Actor::Agent => "agent",
            Actor::System => "system",
        }
    }
}

/// Things an agent may attempt on this settings page. Each maps to a
/// permission the user controls; the user themselves is never gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentAction {
    ChangeTimezone,
    SetClockManually,
    ChangeSyncSettings,
    ChangeRegion,
    ChangeLanguage,
    ChangeKeyboardLayout,
    ChangeImeSettings,
    EnableDictation,
    ChangeSpeechSettings,
    ReadAuditLog,
    ExportAuditLog,
    ClearAuditLog,
    DisableAuditLog,
    /// Editing agent permissions / audit config itself. Ceiling is
    /// Deny: an agent must never grant itself more access.
    ChangeAgentPermissions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
}

impl AgentAction {
    pub const ALL: [AgentAction; 14] = [
        AgentAction::ChangeTimezone,
        AgentAction::SetClockManually,
        AgentAction::ChangeSyncSettings,
        AgentAction::ChangeRegion,
        AgentAction::ChangeLanguage,
        AgentAction::ChangeKeyboardLayout,
        AgentAction::ChangeImeSettings,
        AgentAction::EnableDictation,
        AgentAction::ChangeSpeechSettings,
        AgentAction::ReadAuditLog,
        AgentAction::ExportAuditLog,
        AgentAction::ClearAuditLog,
        AgentAction::DisableAuditLog,
        AgentAction::ChangeAgentPermissions,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::ChangeTimezone => "change-timezone",
            AgentAction::SetClockManually => "set-clock-manually",
            AgentAction::ChangeSyncSettings => "change-sync-settings",
            AgentAction::ChangeRegion => "change-region",
            AgentAction::ChangeLanguage => "change-language",
            AgentAction::ChangeKeyboardLayout => "change-keyboard-layout",
            AgentAction::ChangeImeSettings => "change-ime-settings",
            AgentAction::EnableDictation => "enable-dictation",
            AgentAction::ChangeSpeechSettings => "change-speech-settings",
            AgentAction::ReadAuditLog => "read-audit-log",
            AgentAction::ExportAuditLog => "export-audit-log",
            AgentAction::ClearAuditLog => "clear-audit-log",
            AgentAction::DisableAuditLog => "disable-audit-log",
            AgentAction::ChangeAgentPermissions => "change-agent-permissions",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ChangeTimezone => "Change time zone",
            AgentAction::SetClockManually => "Set clock manually",
            AgentAction::ChangeSyncSettings => "Change clock sync",
            AgentAction::ChangeRegion => "Change region",
            AgentAction::ChangeLanguage => "Change language",
            AgentAction::ChangeKeyboardLayout => "Change keyboard layout",
            AgentAction::ChangeImeSettings => "Change IME settings",
            AgentAction::EnableDictation => "Enable dictation (microphone)",
            AgentAction::ChangeSpeechSettings => "Change speech settings",
            AgentAction::ReadAuditLog => "Read audit log",
            AgentAction::ExportAuditLog => "Export audit log",
            AgentAction::ClearAuditLog => "Clear audit log",
            AgentAction::DisableAuditLog => "Disable audit log",
            AgentAction::ChangeAgentPermissions => "Change agent permissions",
        }
    }
    pub fn from_str(s: &str) -> Option<AgentAction> {
        AgentAction::ALL
            .iter()
            .copied()
            .find(|a| a.as_str().eq_ignore_ascii_case(s.trim()))
    }
    pub fn risk(self) -> Risk {
        match self {
            // Cosmetic/reversible preference changes.
            AgentAction::ChangeRegion
            | AgentAction::ChangeLanguage
            | AgentAction::ChangeKeyboardLayout
            | AgentAction::ChangeSpeechSettings => Risk::Low,
            // Can confuse timestamps, input, or expose history.
            AgentAction::ChangeTimezone
            | AgentAction::ChangeSyncSettings
            | AgentAction::ChangeImeSettings
            | AgentAction::ReadAuditLog => Risk::Medium,
            // Breaks trust in time, opens the microphone, or destroys
            // the evidence trail.
            AgentAction::SetClockManually
            | AgentAction::EnableDictation
            | AgentAction::ExportAuditLog
            | AgentAction::ClearAuditLog
            | AgentAction::DisableAuditLog
            | AgentAction::ChangeAgentPermissions => Risk::High,
        }
    }
    /// Hard ceiling no config can exceed, whatever the user saved:
    /// clearing the log always needs a fresh confirmation, and
    /// disabling it is never permitted to an agent.
    pub fn max_permission(self) -> Permission {
        match self {
            AgentAction::ClearAuditLog => Permission::Ask,
            AgentAction::DisableAuditLog | AgentAction::ChangeAgentPermissions => Permission::Deny,
            _ => Permission::Allow,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}
impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Permission> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(Permission::Deny),
            "ask" => Some(Permission::Ask),
            "allow" => Some(Permission::Allow),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    NeedsConfirmation,
    Denied,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentPermissions {
    entries: Vec<(AgentAction, Permission)>,
}
impl Default for AgentPermissions {
    fn default() -> Self {
        // Safe defaults: low-risk cosmetic changes may proceed,
        // everything else asks, evidence-destroying actions deny.
        let entries = AgentAction::ALL
            .iter()
            .map(|a| {
                let p = match a {
                    AgentAction::ClearAuditLog
                    | AgentAction::DisableAuditLog
                    | AgentAction::ChangeAgentPermissions => Permission::Deny,
                    _ if a.risk() == Risk::Low => Permission::Allow,
                    _ => Permission::Ask,
                };
                (*a, p)
            })
            .collect();
        Self { entries }
    }
}
impl AgentPermissions {
    pub fn get(&self, action: AgentAction) -> Permission {
        let saved = self
            .entries
            .iter()
            .find(|(a, _)| *a == action)
            .map(|(_, p)| *p)
            .unwrap_or(Permission::Ask);
        // Ceiling wins over whatever was persisted.
        saved.min(action.max_permission())
    }
    /// Set a permission, clamped to the action's ceiling. Returns
    /// the effective permission (differs when clamped).
    pub fn set(&mut self, action: AgentAction, permission: Permission) -> Permission {
        let effective = permission.min(action.max_permission());
        match self.entries.iter_mut().find(|(a, _)| *a == action) {
            Some(slot) => slot.1 = effective,
            None => self.entries.push((action, effective)),
        }
        effective
    }
    pub fn iter(&self) -> impl Iterator<Item = (AgentAction, Permission)> + '_ {
        AgentAction::ALL.iter().map(move |a| (*a, self.get(*a)))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    /// Locked true (see header). Modeled so config can be rejected.
    pub enabled: bool,
    /// Days to keep entries, 7..=3650.
    pub retention_days: u32,
    /// Hard cap on stored entries, 100..=100_000.
    pub max_entries: usize,
    /// Also log denied / unconfirmed attempts (default on: the
    /// attempts are exactly what an audit trail is for).
    pub include_denied: bool,
    /// Locked true: dictated text never lands in the log.
    pub redact_speech_text: bool,
}
impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 365,
            max_entries: 10_000,
            include_denied: true,
            redact_speech_text: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentSettings {
    pub permissions: AgentPermissions,
    /// Even where a high-risk action is `Allow`, require a fresh
    /// confirmation. Validation forces this on if any high-risk
    /// action is allowed.
    pub confirm_high_risk: bool,
    pub audit: AuditConfig,
}
impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            permissions: AgentPermissions::default(),
            confirm_high_risk: true,
            audit: AuditConfig::default(),
        }
    }
}
impl AgentSettings {
    /// Gate one agent attempt. `confirmed` means the user just
    /// approved this specific attempt in a prompt.
    pub fn authorize(&self, action: AgentAction, confirmed: bool) -> Decision {
        match self.permissions.get(action) {
            Permission::Deny => Decision::Denied,
            Permission::Ask => {
                if confirmed {
                    Decision::Allowed
                } else {
                    Decision::NeedsConfirmation
                }
            }
            Permission::Allow => {
                if action.risk() == Risk::High && self.confirm_high_risk && !confirmed {
                    Decision::NeedsConfirmation
                } else {
                    Decision::Allowed
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Applied,
    Denied,
    NeedsConfirmation,
    Failed,
}
impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Applied => "applied",
            AuditOutcome::Denied => "denied",
            AuditOutcome::NeedsConfirmation => "needs-confirmation",
            AuditOutcome::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub actor: Actor,
    pub action: AgentAction,
    /// What was targeted, e.g. "timezone=Europe/Berlin". Callers
    /// must not put dictated text here (see `redact_speech_text`).
    pub detail: String,
    pub outcome: AuditOutcome,
    pub prev_hash: u64,
    pub hash: u64,
}

/// FNV-1a 64. Tamper-evidence for a local log, not cryptography:
/// it detects edits/reordering, it does not stop an attacker who
/// can rewrite the whole file and recompute the chain.
fn audit_hash(
    prev: u64,
    seq: u64,
    at: i64,
    actor: Actor,
    action: AgentAction,
    detail: &str,
    outcome: AuditOutcome,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ prev;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&seq.to_le_bytes());
    mix(&at.to_le_bytes());
    mix(actor.as_str().as_bytes());
    mix(action.as_str().as_bytes());
    mix(detail.as_bytes());
    mix(outcome.as_str().as_bytes());
    h
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    /// Hash of the last pruned entry, so the chain stays verifiable
    /// after retention pruning drops old entries.
    anchor_hash: u64,
}
impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            anchor_hash: 0,
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn append(
        &mut self,
        at_unix: i64,
        actor: Actor,
        action: AgentAction,
        detail: &str,
        outcome: AuditOutcome,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.hash)
            .unwrap_or(self.anchor_hash);
        // Keep details single-line and bounded; the log is a record,
        // not a place to stash payloads.
        let detail: String = detail
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .take(200)
            .collect();
        let hash = audit_hash(prev_hash, seq, at_unix, actor, action, &detail, outcome);
        self.entries.push(AuditEntry {
            seq,
            at_unix,
            actor,
            action,
            detail,
            outcome,
            prev_hash,
            hash,
        });
        seq
    }
    /// Recompute the whole chain from the anchor. False means an
    /// entry was edited, removed, or reordered after the fact.
    pub fn verify_chain(&self) -> bool {
        let mut prev = self.anchor_hash;
        let mut last_seq = 0;
        for e in &self.entries {
            if e.prev_hash != prev || e.seq <= last_seq {
                return false;
            }
            if audit_hash(
                e.prev_hash,
                e.seq,
                e.at_unix,
                e.actor,
                e.action,
                &e.detail,
                e.outcome,
            ) != e.hash
            {
                return false;
            }
            prev = e.hash;
            last_seq = e.seq;
        }
        true
    }
    /// Drop entries older than retention or beyond the cap (oldest
    /// first). The newest entry is always kept so the chain head
    /// survives. Returns how many were pruned.
    pub fn prune(&mut self, now_unix: i64, cfg: &AuditConfig) -> usize {
        let cutoff = now_unix - i64::from(cfg.retention_days) * 86_400;
        let mut drop = 0;
        while self.entries.len() - drop > 1
            && (self.entries[drop].at_unix < cutoff
                || self.entries.len() - drop > cfg.max_entries.max(1))
        {
            drop += 1;
        }
        if drop > 0 {
            self.anchor_hash = self.entries[drop - 1].hash;
            self.entries.drain(..drop);
        }
        drop
    }
    /// Tab-separated export, one entry per line, oldest first.
    pub fn export_text(&self) -> String {
        let mut out = String::from("seq\tat_unix\tactor\taction\toutcome\tdetail\thash\n");
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{:016x}\n",
                e.seq,
                e.at_unix,
                e.actor.as_str(),
                e.action.as_str(),
                e.outcome.as_str(),
                e.detail,
                e.hash
            ));
        }
        out
    }
    /// User-initiated clear. The clear itself becomes the first
    /// entry of the new log, so "log was cleared, by whom, when"
    /// is never itself erased. Sequence numbers keep increasing.
    pub fn clear(&mut self, at_unix: i64, actor: Actor) {
        let removed = self.entries.len();
        self.entries.clear();
        self.anchor_hash = 0;
        self.append(
            at_unix,
            actor,
            AgentAction::ClearAuditLog,
            &format!("cleared {removed} entries"),
            AuditOutcome::Applied,
        );
    }
}

// ---------- aggregate settings + validation ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TimeLanguageSettings {
    pub time: TimeSettings,
    pub region: RegionSettings,
    pub language: LanguageSettings,
    pub keyboard: KeyboardSettings,
    pub speech: SpeechSettings,
    pub agent: AgentSettings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    /// Dotted config key, e.g. "time.timezone".
    pub field: &'static str,
    pub message: String,
}
impl ValidationError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

fn dedupe<T: PartialEq + Clone>(items: &mut Vec<T>) {
    let mut seen: Vec<T> = Vec::new();
    items.retain(|i| {
        if seen.contains(i) {
            false
        } else {
            seen.push(i.clone());
            true
        }
    });
}

impl TimeLanguageSettings {
    /// All problems at once (for a settings UI / config lint), in
    /// section order. Empty means the config is safe to apply.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        let mut err =
            |field: &'static str, msg: String| errs.push(ValidationError::new(field, msg));

        // Time
        if !valid_timezone(&self.time.timezone) {
            err(
                "time.timezone",
                format!("unknown time zone {:?}", self.time.timezone),
            );
        }
        if self.time.sync == ClockSync::Automatic {
            if self.time.ntp_servers.is_empty() {
                err(
                    "time.ntp_servers",
                    "automatic sync needs at least one NTP server".into(),
                );
            }
            if self.time.ntp_servers.len() > 4 {
                err("time.ntp_servers", "at most 4 NTP servers".into());
            }
            for server in &self.time.ntp_servers {
                if !valid_hostname(server) {
                    err(
                        "time.ntp_servers",
                        format!("invalid NTP server hostname {server:?}"),
                    );
                }
            }
        }
        if !(15..=10_080).contains(&self.time.sync_interval_min) {
            err(
                "time.sync_interval_min",
                "sync interval must be 15..=10080 minutes".into(),
            );
        }
        if !(1..=3600).contains(&self.time.drift_warn_secs) {
            err(
                "time.drift_warn_secs",
                "drift warning must be 1..=3600 seconds".into(),
            );
        }
        if let Some(dt) = self.time.manual_datetime {
            if !dt.is_valid() {
                err("time.manual_datetime", "not a real date/time".into());
            }
            if self.time.sync == ClockSync::Automatic {
                err(
                    "time.manual_datetime",
                    "manual time is ignored while automatic sync is on".into(),
                );
            }
        }

        // Region
        if region_info(&self.region.country).is_none() {
            err(
                "region.country",
                format!("unknown region {:?}", self.region.country),
            );
        }
        if !valid_currency(&self.region.currency) {
            err(
                "region.currency",
                format!("unknown currency {:?}", self.region.currency),
            );
        }

        // Language
        if self.language.preferred.is_empty() {
            err(
                "language.preferred",
                "at least one preferred language is required".into(),
            );
        }
        let mut langs = self.language.preferred.clone();
        dedupe(&mut langs);
        if langs.len() != self.language.preferred.len() {
            err("language.preferred", "duplicate languages".into());
        }

        // Keyboard / IME
        if self.keyboard.layouts.is_empty() {
            err(
                "keyboard.layouts",
                "at least one keyboard layout is required".into(),
            );
        }
        if self.keyboard.layouts.len() > 8 {
            err("keyboard.layouts", "at most 8 keyboard layouts".into());
        }
        for id in &self.keyboard.layouts {
            if keyboard_layout(id).is_none() {
                err("keyboard.layouts", format!("unknown layout {id:?}"));
            }
        }
        let mut layouts = self.keyboard.layouts.clone();
        dedupe(&mut layouts);
        if layouts.len() != self.keyboard.layouts.len() {
            err("keyboard.layouts", "duplicate layouts".into());
        }
        if !self.keyboard.layouts.is_empty()
            && self.keyboard.active_layout >= self.keyboard.layouts.len()
        {
            err(
                "keyboard.active_layout",
                "active layout out of range".into(),
            );
        }
        if self.keyboard.layouts.len() > 1
            && self.keyboard.switch_shortcut == LayoutSwitchShortcut::None
        {
            err(
                "keyboard.switch_shortcut",
                "multiple layouts need a switch shortcut".into(),
            );
        }
        if let Some(active) = self.keyboard.active() {
            if active.ime_required && self.keyboard.ime == ImeEngine::Off {
                err(
                    "keyboard.ime",
                    format!("layout {} needs an IME/composition engine", active.id),
                );
            }
        }
        if !(3..=9).contains(&self.keyboard.ime_candidate_page_size) {
            err(
                "keyboard.ime_candidate_page_size",
                "candidate page size must be 3..=9".into(),
            );
        }
        if !(100..=1000).contains(&self.keyboard.repeat_delay_ms) {
            err(
                "keyboard.repeat_delay_ms",
                "repeat delay must be 100..=1000 ms".into(),
            );
        }
        if !(1..=50).contains(&self.keyboard.repeat_rate_per_sec) {
            err(
                "keyboard.repeat_rate_per_sec",
                "repeat rate must be 1..=50/sec".into(),
            );
        }

        // Speech
        if !valid_voice_id(&self.speech.tts_voice, self.speech.tts_locale) {
            err(
                "speech.tts_voice",
                format!(
                    "voice {:?} does not match locale {}",
                    self.speech.tts_voice,
                    self.speech.tts_locale.code()
                ),
            );
        }
        if !(50..=200).contains(&self.speech.tts_rate_pct) {
            err("speech.tts_rate_pct", "TTS rate must be 50..=200%".into());
        }
        if !(50..=200).contains(&self.speech.tts_pitch_pct) {
            err("speech.tts_pitch_pct", "TTS pitch must be 50..=200%".into());
        }
        if self.speech.tts_volume_pct > 100 {
            err(
                "speech.tts_volume_pct",
                "TTS volume must be 0..=100%".into(),
            );
        }
        if self.speech.dictation_enabled && !valid_shortcut(&self.speech.dictation_shortcut) {
            err(
                "speech.dictation_shortcut",
                format!("invalid shortcut {:?}", self.speech.dictation_shortcut),
            );
        }
        if self.speech.retain_recordings {
            err(
                "speech.retain_recordings",
                "recordings are never retained in Crabby (locked)".into(),
            );
        }

        // Agent permissions / audit
        if !self.agent.audit.enabled {
            err(
                "agent.audit.enabled",
                "audit logging cannot be disabled (locked)".into(),
            );
        }
        if !self.agent.audit.redact_speech_text {
            err(
                "agent.audit.redact_speech_text",
                "dictated text is always redacted from the audit log (locked)".into(),
            );
        }
        if !(7..=3650).contains(&self.agent.audit.retention_days) {
            err(
                "agent.audit.retention_days",
                "retention must be 7..=3650 days".into(),
            );
        }
        if !(100..=100_000).contains(&self.agent.audit.max_entries) {
            err(
                "agent.audit.max_entries",
                "max entries must be 100..=100000".into(),
            );
        }
        // Raw stored values above the ceiling are a config error even
        // though `get` clamps them at decision time.
        for (action, saved) in &self.agent.permissions.entries {
            if *saved > action.max_permission() {
                err(
                    "agent.permissions",
                    format!(
                        "{} cannot exceed {:?} for an agent",
                        action.as_str(),
                        action.max_permission()
                    ),
                );
            }
        }
        let any_high_allowed = AgentAction::ALL
            .iter()
            .any(|a| a.risk() == Risk::High && self.agent.permissions.get(*a) == Permission::Allow);
        if any_high_allowed && !self.agent.confirm_high_risk {
            err(
                "agent.confirm_high_risk",
                "high-risk actions are allowed, so confirmation must stay on".into(),
            );
        }
        errs
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    /// Repair a loaded config into a safe state (clamp, dedupe, fall
    /// back to defaults) instead of failing startup — same contract
    /// as `settings.rs`. `validate` on the result is empty.
    pub fn normalized(mut self) -> Self {
        if !valid_timezone(&self.time.timezone) {
            self.time.timezone = "UTC".into();
        }
        self.time.ntp_servers.retain(|s| valid_hostname(s));
        dedupe(&mut self.time.ntp_servers);
        self.time.ntp_servers.truncate(4);
        if self.time.ntp_servers.is_empty() {
            self.time.ntp_servers.push("pool.ntp.org".into());
        }
        self.time.sync_interval_min = self.time.sync_interval_min.clamp(15, 10_080);
        self.time.drift_warn_secs = self.time.drift_warn_secs.clamp(1, 3600);
        if self.time.sync == ClockSync::Automatic
            || self.time.manual_datetime.is_some_and(|d| !d.is_valid())
        {
            self.time.manual_datetime = None;
        }

        if region_info(&self.region.country).is_none() {
            self.region = RegionSettings::default();
        } else {
            self.region.country = self.region.country.to_ascii_uppercase();
        }
        self.region.currency = self.region.currency.to_ascii_uppercase();
        if !valid_currency(&self.region.currency) {
            self.region.currency = region_info(&self.region.country)
                .map(|r| r.currency.to_string())
                .unwrap_or_else(|| "USD".into());
        }

        dedupe(&mut self.language.preferred);
        if self.language.preferred.is_empty() {
            self.language.preferred.push(Locale::EnUs);
        }
        self.language.preferred.truncate(Locale::ALL.len());

        self.keyboard
            .layouts
            .retain(|id| keyboard_layout(id).is_some());
        // Canonicalize ids to catalog spelling.
        for id in &mut self.keyboard.layouts {
            if let Some(layout) = keyboard_layout(id) {
                *id = layout.id.to_string();
            }
        }
        dedupe(&mut self.keyboard.layouts);
        self.keyboard.layouts.truncate(8);
        if self.keyboard.layouts.is_empty() {
            self.keyboard.layouts.push("us".into());
        }
        if self.keyboard.active_layout >= self.keyboard.layouts.len() {
            self.keyboard.active_layout = 0;
        }
        if self.keyboard.layouts.len() > 1
            && self.keyboard.switch_shortcut == LayoutSwitchShortcut::None
        {
            self.keyboard.switch_shortcut = LayoutSwitchShortcut::SuperSpace;
        }
        if self.keyboard.active().is_some_and(|l| l.ime_required)
            && self.keyboard.ime == ImeEngine::Off
        {
            self.keyboard.ime = ImeEngine::BuiltIn;
        }
        self.keyboard.ime_candidate_page_size = self.keyboard.ime_candidate_page_size.clamp(3, 9);
        self.keyboard.repeat_delay_ms = self.keyboard.repeat_delay_ms.clamp(100, 1000);
        self.keyboard.repeat_rate_per_sec = self.keyboard.repeat_rate_per_sec.clamp(1, 50);
        dedupe(&mut self.keyboard.spellcheck_languages);

        if !valid_voice_id(&self.speech.tts_voice, self.speech.tts_locale) {
            let lang = self
                .speech
                .tts_locale
                .code()
                .split('-')
                .next()
                .unwrap_or("en");
            self.speech.tts_voice = format!("{lang}-default");
        }
        self.speech.tts_rate_pct = self.speech.tts_rate_pct.clamp(50, 200);
        self.speech.tts_pitch_pct = self.speech.tts_pitch_pct.clamp(50, 200);
        self.speech.tts_volume_pct = self.speech.tts_volume_pct.min(100);
        if !valid_shortcut(&self.speech.dictation_shortcut) {
            self.speech.dictation_shortcut = "super+alt+d".into();
        }
        self.speech.retain_recordings = false;

        for action in AgentAction::ALL {
            let p = self.agent.permissions.get(action);
            self.agent.permissions.set(action, p);
        }
        let any_high_allowed = AgentAction::ALL
            .iter()
            .any(|a| a.risk() == Risk::High && self.agent.permissions.get(*a) == Permission::Allow);
        if any_high_allowed {
            self.agent.confirm_high_risk = true;
        }
        self.agent.audit.enabled = true;
        self.agent.audit.redact_speech_text = true;
        self.agent.audit.retention_days = self.agent.audit.retention_days.clamp(7, 3650);
        self.agent.audit.max_entries = self.agent.audit.max_entries.clamp(100, 100_000);
        self
    }

    /// Switching display language also adopts that locale's default
    /// hour cycle / date format / first weekday and a matching
    /// keyboard layout if none of the installed layouts fits — the
    /// "it just works after changing language" behavior. Region and
    /// format locale are left alone (independent axes).
    pub fn apply_language_defaults(&mut self, locale: Locale) {
        self.language.set_display_language(locale);
        let info = locale.info();
        self.time.hour_cycle = info.default_hour_cycle;
        self.time.date_format = info.default_date_format;
        self.time.first_weekday = info.default_first_weekday;
        if !self
            .keyboard
            .layouts
            .iter()
            .filter_map(|id| keyboard_layout(id))
            .any(|l| l.locale == locale)
        {
            if let Some(layout) = KEYBOARD_LAYOUTS.iter().find(|l| l.locale == locale) {
                if self.keyboard.add_layout(layout.id) {
                    self.keyboard.set_active_layout(layout.id);
                    if layout.ime_required && self.keyboard.ime == ImeEngine::Off {
                        self.keyboard.ime = ImeEngine::BuiltIn;
                    }
                }
            }
        }
    }
}

// ---------- config text (key=value, standalone) ----------
//
// Same spirit as `ShellConfig::parse` in lib.rs: unknown keys are
// ignored for forward compatibility, known keys with bad values are
// reported (parse_with_errors) and fall back to defaults, and the
// result is normalized so a corrupt file never breaks startup.

impl TimeLanguageSettings {
    pub fn parse(text: &str) -> TimeLanguageSettings {
        Self::parse_with_errors(text).0
    }

    pub fn parse_with_errors(text: &str) -> (TimeLanguageSettings, Vec<ValidationError>) {
        let mut s = TimeLanguageSettings::default();
        let mut pending_active: Option<String> = None;
        let mut errs: Vec<ValidationError> = Vec::new();
        let mut bad = |field: &'static str, value: &str| {
            errs.push(ValidationError::new(
                field,
                format!("invalid value {value:?}, using default"),
            ));
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "time.timezone" => {
                    if valid_timezone(v) {
                        s.time.timezone = v.to_string();
                    } else {
                        bad("time.timezone", v);
                    }
                }
                "time.auto_timezone" => match parse_bool(v) {
                    Some(b) => s.time.auto_timezone = b,
                    None => bad("time.auto_timezone", v),
                },
                "time.sync" => match ClockSync::from_str(v) {
                    Some(x) => s.time.sync = x,
                    None => bad("time.sync", v),
                },
                "time.ntp_servers" => {
                    s.time.ntp_servers = v
                        .split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                }
                "time.sync_interval_min" => match v.parse() {
                    Ok(n) => s.time.sync_interval_min = n,
                    Err(_) => bad("time.sync_interval_min", v),
                },
                "time.drift_warn_secs" => match v.parse() {
                    Ok(n) => s.time.drift_warn_secs = n,
                    Err(_) => bad("time.drift_warn_secs", v),
                },
                "time.hour_cycle" => match HourCycle::from_str(v) {
                    Some(x) => s.time.hour_cycle = x,
                    None => bad("time.hour_cycle", v),
                },
                "time.date_format" => match DateFormat::from_str(v) {
                    Some(x) => s.time.date_format = x,
                    None => bad("time.date_format", v),
                },
                "time.show_seconds" => match parse_bool(v) {
                    Some(b) => s.time.show_seconds = b,
                    None => bad("time.show_seconds", v),
                },
                "time.show_weekday" => match parse_bool(v) {
                    Some(b) => s.time.show_weekday = b,
                    None => bad("time.show_weekday", v),
                },
                "time.first_weekday" => match Weekday::from_str(v) {
                    Some(x) => s.time.first_weekday = x,
                    None => bad("time.first_weekday", v),
                },
                "time.manual_datetime" => {
                    if v.is_empty() {
                        s.time.manual_datetime = None;
                    } else {
                        match ManualDateTime::from_text(v) {
                            Some(dt) => s.time.manual_datetime = Some(dt),
                            None => bad("time.manual_datetime", v),
                        }
                    }
                }
                "region.country" => match RegionSettings::for_country(v) {
                    // Changing country re-seeds region defaults; later
                    // keys in the file override individual fields.
                    Some(r) => s.region = r,
                    None => bad("region.country", v),
                },
                "region.format_locale" => match Locale::from_code(v) {
                    Some(x) => s.region.format_locale = x,
                    None => bad("region.format_locale", v),
                },
                "region.currency" => {
                    if valid_currency(v) {
                        s.region.currency = v.to_ascii_uppercase();
                    } else {
                        bad("region.currency", v);
                    }
                }
                "region.units" => match MeasurementUnits::from_str(v) {
                    Some(x) => s.region.units = x,
                    None => bad("region.units", v),
                },
                "region.temperature" => match TemperatureUnit::from_str(v) {
                    Some(x) => s.region.temperature = x,
                    None => bad("region.temperature", v),
                },
                "region.paper" => match PaperSize::from_str(v) {
                    Some(x) => s.region.paper = x,
                    None => bad("region.paper", v),
                },
                "language.preferred" => {
                    let mut langs = Vec::new();
                    for code in v.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                        match Locale::from_code(code) {
                            Some(l) => langs.push(l),
                            None => bad("language.preferred", code),
                        }
                    }
                    if !langs.is_empty() {
                        s.language.preferred = langs;
                    }
                }
                "language.apply_to_login" => match parse_bool(v) {
                    Some(b) => s.language.apply_to_login = b,
                    None => bad("language.apply_to_login", v),
                },
                "keyboard.layouts" => {
                    s.keyboard.layouts = v
                        .split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                }
                "keyboard.active_layout" => {
                    // Stored as a layout id (stable across reordering);
                    // may precede `keyboard.layouts`, so resolve after
                    // the whole file is read.
                    pending_active = Some(v.to_string());
                }
                "keyboard.per_window_layout" => match parse_bool(v) {
                    Some(b) => s.keyboard.per_window_layout = b,
                    None => bad("keyboard.per_window_layout", v),
                },
                "keyboard.switch_shortcut" => match LayoutSwitchShortcut::from_str(v) {
                    Some(x) => s.keyboard.switch_shortcut = x,
                    None => bad("keyboard.switch_shortcut", v),
                },
                "keyboard.ime" => match ImeEngine::from_str(v) {
                    Some(x) => s.keyboard.ime = x,
                    None => bad("keyboard.ime", v),
                },
                "keyboard.ime_candidate_page_size" => match v.parse() {
                    Ok(n) => s.keyboard.ime_candidate_page_size = n,
                    Err(_) => bad("keyboard.ime_candidate_page_size", v),
                },
                "keyboard.ime_prediction" => match parse_bool(v) {
                    Some(b) => s.keyboard.ime_prediction = b,
                    None => bad("keyboard.ime_prediction", v),
                },
                "keyboard.autocorrect" => match parse_bool(v) {
                    Some(b) => s.keyboard.autocorrect = b,
                    None => bad("keyboard.autocorrect", v),
                },
                "keyboard.spellcheck" => match parse_bool(v) {
                    Some(b) => s.keyboard.spellcheck = b,
                    None => bad("keyboard.spellcheck", v),
                },
                "keyboard.spellcheck_languages" => {
                    s.keyboard.spellcheck_languages = v
                        .split(',')
                        .filter_map(|c| Locale::from_code(c.trim()))
                        .collect();
                }
                "keyboard.repeat_delay_ms" => match v.parse() {
                    Ok(n) => s.keyboard.repeat_delay_ms = n,
                    Err(_) => bad("keyboard.repeat_delay_ms", v),
                },
                "keyboard.repeat_rate_per_sec" => match v.parse() {
                    Ok(n) => s.keyboard.repeat_rate_per_sec = n,
                    Err(_) => bad("keyboard.repeat_rate_per_sec", v),
                },
                "keyboard.numlock_on_startup" => match parse_bool(v) {
                    Some(b) => s.keyboard.numlock_on_startup = b,
                    None => bad("keyboard.numlock_on_startup", v),
                },
                "speech.tts_enabled" => match parse_bool(v) {
                    Some(b) => s.speech.tts_enabled = b,
                    None => bad("speech.tts_enabled", v),
                },
                "speech.tts_locale" => match Locale::from_code(v) {
                    Some(x) => s.speech.tts_locale = x,
                    None => bad("speech.tts_locale", v),
                },
                "speech.tts_voice" => s.speech.tts_voice = v.to_string(),
                "speech.tts_rate_pct" => match v.parse() {
                    Ok(n) => s.speech.tts_rate_pct = n,
                    Err(_) => bad("speech.tts_rate_pct", v),
                },
                "speech.tts_pitch_pct" => match v.parse() {
                    Ok(n) => s.speech.tts_pitch_pct = n,
                    Err(_) => bad("speech.tts_pitch_pct", v),
                },
                "speech.tts_volume_pct" => match v.parse() {
                    Ok(n) => s.speech.tts_volume_pct = n,
                    Err(_) => bad("speech.tts_volume_pct", v),
                },
                "speech.dictation_enabled" => match parse_bool(v) {
                    Some(b) => s.speech.dictation_enabled = b,
                    None => bad("speech.dictation_enabled", v),
                },
                "speech.dictation_locale" => match Locale::from_code(v) {
                    Some(x) => s.speech.dictation_locale = x,
                    None => bad("speech.dictation_locale", v),
                },
                "speech.dictation_shortcut" => s.speech.dictation_shortcut = v.to_string(),
                "speech.offline_only" => match parse_bool(v) {
                    Some(b) => s.speech.offline_only = b,
                    None => bad("speech.offline_only", v),
                },
                "speech.retain_recordings" => match parse_bool(v) {
                    Some(b) => {
                        s.speech.retain_recordings = b;
                        if b {
                            bad("speech.retain_recordings", v);
                        }
                    }
                    None => bad("speech.retain_recordings", v),
                },
                "agent.confirm_high_risk" => match parse_bool(v) {
                    Some(b) => s.agent.confirm_high_risk = b,
                    None => bad("agent.confirm_high_risk", v),
                },
                "agent.audit.enabled" => match parse_bool(v) {
                    Some(b) => {
                        s.agent.audit.enabled = b;
                        if !b {
                            bad("agent.audit.enabled", v);
                        }
                    }
                    None => bad("agent.audit.enabled", v),
                },
                "agent.audit.retention_days" => match v.parse() {
                    Ok(n) => s.agent.audit.retention_days = n,
                    Err(_) => bad("agent.audit.retention_days", v),
                },
                "agent.audit.max_entries" => match v.parse() {
                    Ok(n) => s.agent.audit.max_entries = n,
                    Err(_) => bad("agent.audit.max_entries", v),
                },
                "agent.audit.include_denied" => match parse_bool(v) {
                    Some(b) => s.agent.audit.include_denied = b,
                    None => bad("agent.audit.include_denied", v),
                },
                "agent.audit.redact_speech_text" => match parse_bool(v) {
                    Some(b) => {
                        s.agent.audit.redact_speech_text = b;
                        if !b {
                            bad("agent.audit.redact_speech_text", v);
                        }
                    }
                    None => bad("agent.audit.redact_speech_text", v),
                },
                _ => {
                    // agent.permission.<action>=deny|ask|allow
                    if let Some(action_name) = k.strip_prefix("agent.permission.") {
                        match (AgentAction::from_str(action_name), Permission::from_str(v)) {
                            (Some(action), Some(p)) => {
                                if p > action.max_permission() {
                                    bad("agent.permissions", v);
                                }
                                // Store raw; normalized() clamps, and
                                // validate() flags the ceiling breach
                                // before normalization in lint flows.
                                match s
                                    .agent
                                    .permissions
                                    .entries
                                    .iter_mut()
                                    .find(|(a, _)| *a == action)
                                {
                                    Some(slot) => slot.1 = p,
                                    None => s.agent.permissions.entries.push((action, p)),
                                }
                            }
                            _ => bad("agent.permissions", v),
                        }
                    }
                    // Unknown keys ignored (forward compatibility).
                }
            }
        }
        if let Some(id) = pending_active {
            s.keyboard.set_active_layout(&id);
        }
        (s.normalized(), errs)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# Crabby Time & Language settings\n");
        let mut line = |k: &str, v: String| out.push_str(&format!("{k}={v}\n"));
        line("time.timezone", self.time.timezone.clone());
        line("time.auto_timezone", self.time.auto_timezone.to_string());
        line("time.sync", self.time.sync.as_str().into());
        line("time.ntp_servers", self.time.ntp_servers.join(","));
        line(
            "time.sync_interval_min",
            self.time.sync_interval_min.to_string(),
        );
        line(
            "time.drift_warn_secs",
            self.time.drift_warn_secs.to_string(),
        );
        line("time.hour_cycle", self.time.hour_cycle.as_str().into());
        line("time.date_format", self.time.date_format.as_str().into());
        line("time.show_seconds", self.time.show_seconds.to_string());
        line("time.show_weekday", self.time.show_weekday.to_string());
        line(
            "time.first_weekday",
            self.time.first_weekday.as_str().into(),
        );
        line(
            "time.manual_datetime",
            self.time
                .manual_datetime
                .map(|d| d.to_text())
                .unwrap_or_default(),
        );
        line("region.country", self.region.country.clone());
        line(
            "region.format_locale",
            self.region.format_locale.code().into(),
        );
        line("region.currency", self.region.currency.clone());
        line("region.units", self.region.units.as_str().into());
        line(
            "region.temperature",
            self.region.temperature.as_str().into(),
        );
        line("region.paper", self.region.paper.as_str().into());
        line(
            "language.preferred",
            self.language
                .preferred
                .iter()
                .map(|l| l.code())
                .collect::<Vec<_>>()
                .join(","),
        );
        line(
            "language.apply_to_login",
            self.language.apply_to_login.to_string(),
        );
        line("keyboard.layouts", self.keyboard.layouts.join(","));
        line(
            "keyboard.active_layout",
            self.keyboard
                .layouts
                .get(self.keyboard.active_layout)
                .cloned()
                .unwrap_or_else(|| "us".into()),
        );
        line(
            "keyboard.per_window_layout",
            self.keyboard.per_window_layout.to_string(),
        );
        line(
            "keyboard.switch_shortcut",
            self.keyboard.switch_shortcut.as_str().into(),
        );
        line("keyboard.ime", self.keyboard.ime.as_str().into());
        line(
            "keyboard.ime_candidate_page_size",
            self.keyboard.ime_candidate_page_size.to_string(),
        );
        line(
            "keyboard.ime_prediction",
            self.keyboard.ime_prediction.to_string(),
        );
        line(
            "keyboard.autocorrect",
            self.keyboard.autocorrect.to_string(),
        );
        line("keyboard.spellcheck", self.keyboard.spellcheck.to_string());
        line(
            "keyboard.spellcheck_languages",
            self.keyboard
                .spellcheck_languages
                .iter()
                .map(|l| l.code())
                .collect::<Vec<_>>()
                .join(","),
        );
        line(
            "keyboard.repeat_delay_ms",
            self.keyboard.repeat_delay_ms.to_string(),
        );
        line(
            "keyboard.repeat_rate_per_sec",
            self.keyboard.repeat_rate_per_sec.to_string(),
        );
        line(
            "keyboard.numlock_on_startup",
            self.keyboard.numlock_on_startup.to_string(),
        );
        line("speech.tts_enabled", self.speech.tts_enabled.to_string());
        line("speech.tts_locale", self.speech.tts_locale.code().into());
        line("speech.tts_voice", self.speech.tts_voice.clone());
        line("speech.tts_rate_pct", self.speech.tts_rate_pct.to_string());
        line(
            "speech.tts_pitch_pct",
            self.speech.tts_pitch_pct.to_string(),
        );
        line(
            "speech.tts_volume_pct",
            self.speech.tts_volume_pct.to_string(),
        );
        line(
            "speech.dictation_enabled",
            self.speech.dictation_enabled.to_string(),
        );
        line(
            "speech.dictation_locale",
            self.speech.dictation_locale.code().into(),
        );
        line(
            "speech.dictation_shortcut",
            self.speech.dictation_shortcut.clone(),
        );
        line("speech.offline_only", self.speech.offline_only.to_string());
        line(
            "speech.retain_recordings",
            self.speech.retain_recordings.to_string(),
        );
        line(
            "agent.confirm_high_risk",
            self.agent.confirm_high_risk.to_string(),
        );
        line("agent.audit.enabled", self.agent.audit.enabled.to_string());
        line(
            "agent.audit.retention_days",
            self.agent.audit.retention_days.to_string(),
        );
        line(
            "agent.audit.max_entries",
            self.agent.audit.max_entries.to_string(),
        );
        line(
            "agent.audit.include_denied",
            self.agent.audit.include_denied.to_string(),
        );
        line(
            "agent.audit.redact_speech_text",
            self.agent.audit.redact_speech_text.to_string(),
        );
        for (action, permission) in self.agent.permissions.iter() {
            line(
                &format!("agent.permission.{}", action.as_str()),
                permission.as_str().into(),
            );
        }
        out
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    DateTime,
    Region,
    Language,
    Keyboard,
    Speech,
    Agent,
}
impl Section {
    pub const ALL: [Section; 6] = [
        Section::DateTime,
        Section::Region,
        Section::Language,
        Section::Keyboard,
        Section::Speech,
        Section::Agent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::DateTime => "Date & time",
            Section::Region => "Region",
            Section::Language => "Language",
            Section::Keyboard => "Keyboard",
            Section::Speech => "Speech",
            Section::Agent => "Agent permissions & audit",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
        frac: f32,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: false },
    }
}
fn locked_toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: true },
    }
}
fn choice(id: &'static str, label: &str, desc: &str, options: Vec<String>, selected: usize) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice { options, selected },
    }
}

pub fn rows(section: Section, s: &TimeLanguageSettings) -> Vec<Row> {
    match section {
        Section::DateTime => {
            let tz_index = TIMEZONES
                .iter()
                .position(|t| t.id == s.time.timezone)
                .unwrap_or(0);
            let offset = timezone_offset_min(&s.time.timezone).unwrap_or(0);
            vec![
                choice(
                    "time.timezone",
                    "Time zone",
                    "Stored; system zone applied by backend",
                    TIMEZONES
                        .iter()
                        .map(|t| {
                            format!(
                                "{} ({}, {})",
                                t.label,
                                t.abbrev,
                                format_utc_offset(t.std_offset_min)
                            )
                        })
                        .collect(),
                    tz_index,
                ),
                info(
                    "time.offset",
                    "UTC offset",
                    "Standard-time offset; DST from system tz database",
                    format_utc_offset(offset),
                ),
                toggle(
                    "time.auto_timezone",
                    "Set time zone automatically",
                    "Stored; location-based detection pending",
                    s.time.auto_timezone,
                ),
                choice(
                    "time.sync",
                    "Clock sync",
                    "Automatic uses NTP; manual/off never touch the network",
                    vec!["Automatic (NTP)".into(), "Manual".into(), "Off".into()],
                    match s.time.sync {
                        ClockSync::Automatic => 0,
                        ClockSync::Manual => 1,
                        ClockSync::Off => 2,
                    },
                ),
                info(
                    "time.ntp_servers",
                    "NTP servers",
                    "Used only in automatic mode",
                    s.time.ntp_servers.join(", "),
                ),
                choice(
                    "time.hour_cycle",
                    "Clock format",
                    "Applies to shell clock now",
                    vec!["12-hour".into(), "24-hour".into()],
                    usize::from(s.time.hour_cycle == HourCycle::H24),
                ),
                choice(
                    "time.date_format",
                    "Date format",
                    "Applies to shell dates now",
                    DateFormat::ALL.iter().map(|f| f.example().into()).collect(),
                    DateFormat::ALL
                        .iter()
                        .position(|f| *f == s.time.date_format)
                        .unwrap_or(0),
                ),
                toggle(
                    "time.show_seconds",
                    "Show seconds",
                    "In the shell clock",
                    s.time.show_seconds,
                ),
                toggle(
                    "time.show_weekday",
                    "Show weekday",
                    "Next to the date",
                    s.time.show_weekday,
                ),
                choice(
                    "time.first_weekday",
                    "First day of week",
                    "Calendar views",
                    Weekday::ALL
                        .iter()
                        .map(|d| {
                            let mut c = d.as_str().chars();
                            c.next().unwrap().to_uppercase().collect::<String>() + c.as_str()
                        })
                        .collect(),
                    s.time.first_weekday.index(),
                ),
            ]
        }
        Section::Region => vec![
            choice(
                "region.country",
                "Country / region",
                "Seeds format, currency, and unit defaults",
                REGIONS.iter().map(|r| r.name.into()).collect(),
                REGIONS
                    .iter()
                    .position(|r| r.code == s.region.country)
                    .unwrap_or(0),
            ),
            choice(
                "region.format_locale",
                "Regional format",
                "Number and date formats, independent of display language",
                LOCALES.iter().map(|l| l.english_name.into()).collect(),
                Locale::ALL
                    .iter()
                    .position(|l| *l == s.region.format_locale)
                    .unwrap_or(0),
            ),
            info(
                "region.example",
                "Example",
                "How numbers and currency will look",
                format!(
                    "{} · {}",
                    s.region.format_number(1234.5),
                    s.region.format_currency(1234.5)
                ),
            ),
            choice(
                "region.currency",
                "Currency",
                "Stored preference",
                CURRENCIES.iter().map(|c| c.to_string()).collect(),
                CURRENCIES
                    .iter()
                    .position(|c| *c == s.region.currency)
                    .unwrap_or(0),
            ),
            choice(
                "region.units",
                "Measurement units",
                "Stored preference",
                vec!["Metric".into(), "Imperial".into()],
                usize::from(s.region.units == MeasurementUnits::Imperial),
            ),
            choice(
                "region.temperature",
                "Temperature",
                "Stored preference",
                vec!["Celsius".into(), "Fahrenheit".into()],
                usize::from(s.region.temperature == TemperatureUnit::Fahrenheit),
            ),
            choice(
                "region.paper",
                "Paper size",
                "Default for printing",
                vec!["A4".into(), "Letter".into(), "Legal".into()],
                match s.region.paper {
                    PaperSize::A4 => 0,
                    PaperSize::Letter => 1,
                    PaperSize::Legal => 2,
                },
            ),
        ],
        Section::Language => {
            let display = s.language.display_language();
            vec![
                choice(
                    "language.display",
                    "Display language",
                    "Applies to shell text; RTL locales mirror layout",
                    LOCALES.iter().map(|l| l.native_name.into()).collect(),
                    Locale::ALL.iter().position(|l| *l == display).unwrap_or(0),
                ),
                info(
                    "language.preferred",
                    "Preferred languages",
                    "Fallback order for untranslated text",
                    s.language
                        .fallback_chain()
                        .iter()
                        .map(|l| l.code())
                        .collect::<Vec<_>>()
                        .join(" → "),
                ),
                info(
                    "language.script",
                    "Script & direction",
                    "From the display language",
                    format!(
                        "{} · {}",
                        display.info().script,
                        if display.is_rtl() {
                            "right-to-left"
                        } else {
                            "left-to-right"
                        }
                    ),
                ),
                toggle(
                    "language.apply_to_login",
                    "Apply to login screen",
                    "Stored; display-manager wiring pending",
                    s.language.apply_to_login,
                ),
            ]
        }
        Section::Keyboard => vec![
            info(
                "keyboard.layouts",
                "Layouts",
                "Installed layouts, in switch order",
                s.keyboard
                    .layouts
                    .iter()
                    .filter_map(|id| keyboard_layout(id))
                    .map(|l| l.label)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            choice(
                "keyboard.active_layout",
                "Active layout",
                "Stored; compositor keymap applied by backend",
                s.keyboard
                    .layouts
                    .iter()
                    .filter_map(|id| keyboard_layout(id))
                    .map(|l| l.label.into())
                    .collect(),
                s.keyboard.active_layout,
            ),
            choice(
                "keyboard.switch_shortcut",
                "Switch layout shortcut",
                "Cycles installed layouts",
                LayoutSwitchShortcut::ALL
                    .iter()
                    .map(|k| k.label().into())
                    .collect(),
                LayoutSwitchShortcut::ALL
                    .iter()
                    .position(|k| *k == s.keyboard.switch_shortcut)
                    .unwrap_or(0),
            ),
            toggle(
                "keyboard.per_window_layout",
                "Per-window layout",
                "Remember layout for each window",
                s.keyboard.per_window_layout,
            ),
            choice(
                "keyboard.ime",
                "Input method (IME)",
                "Composition for scripts that need it",
                vec!["Off".into(), "Built-in".into(), "External".into()],
                match s.keyboard.ime {
                    ImeEngine::Off => 0,
                    ImeEngine::BuiltIn => 1,
                    ImeEngine::External => 2,
                },
            ),
            toggle(
                "keyboard.ime_prediction",
                "IME prediction",
                "Candidate suggestions while composing",
                s.keyboard.ime_prediction,
            ),
            toggle(
                "keyboard.autocorrect",
                "Autocorrect",
                "Stored preference",
                s.keyboard.autocorrect,
            ),
            toggle(
                "keyboard.spellcheck",
                "Spellcheck",
                "Follows preferred languages unless overridden",
                s.keyboard.spellcheck,
            ),
            Row {
                id: "keyboard.repeat_delay_ms",
                label: "Key repeat delay".into(),
                desc: "Hold time before a key repeats".into(),
                kind: RowKind::Stepper {
                    label: format!("{} ms", s.keyboard.repeat_delay_ms),
                    frac: (s.keyboard.repeat_delay_ms - 100) as f32 / 900.0,
                },
            },
            Row {
                id: "keyboard.repeat_rate_per_sec",
                label: "Key repeat rate".into(),
                desc: "Repeats per second while held".into(),
                kind: RowKind::Stepper {
                    label: format!("{}/s", s.keyboard.repeat_rate_per_sec),
                    frac: s.keyboard.repeat_rate_per_sec as f32 / 50.0,
                },
            },
        ],
        Section::Speech => vec![
            toggle(
                "speech.tts_enabled",
                "Text to speech",
                "Read-aloud / screen reader voice",
                s.speech.tts_enabled,
            ),
            choice(
                "speech.tts_locale",
                "Voice language",
                "Stored; speech backend owns voices",
                LOCALES.iter().map(|l| l.english_name.into()).collect(),
                Locale::ALL
                    .iter()
                    .position(|l| *l == s.speech.tts_locale)
                    .unwrap_or(0),
            ),
            Row {
                id: "speech.tts_rate_pct",
                label: "Speaking rate".into(),
                desc: "Percent of normal speed".into(),
                kind: RowKind::Stepper {
                    label: format!("{}%", s.speech.tts_rate_pct),
                    frac: (s.speech.tts_rate_pct - 50) as f32 / 150.0,
                },
            },
            toggle(
                "speech.dictation_enabled",
                "Dictation",
                "Speech to text; uses the microphone",
                s.speech.dictation_enabled,
            ),
            choice(
                "speech.dictation_locale",
                "Dictation language",
                "Stored preference",
                LOCALES.iter().map(|l| l.english_name.into()).collect(),
                Locale::ALL
                    .iter()
                    .position(|l| *l == s.speech.dictation_locale)
                    .unwrap_or(0),
            ),
            info(
                "speech.dictation_shortcut",
                "Dictation shortcut",
                "Push-to-talk chord",
                s.speech.dictation_shortcut.clone(),
            ),
            toggle(
                "speech.offline_only",
                "On-device recognition only",
                "No audio leaves this machine",
                s.speech.offline_only,
            ),
            locked_toggle(
                "speech.retain_recordings",
                "Keep voice recordings",
                "Crabby never keeps recordings. This cannot be turned on.",
                false,
            ),
        ],
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "agent.confirm_high_risk",
                    "Confirm high-risk agent actions",
                    "Even when a high-risk action is allowed",
                    s.agent.confirm_high_risk,
                ),
                locked_toggle(
                    "agent.audit.enabled",
                    "Audit log",
                    "Agent actions are always logged. This cannot be turned off.",
                    true,
                ),
                Row {
                    id: "agent.audit.retention_days",
                    label: "Audit retention".into(),
                    desc: "How long entries are kept".into(),
                    kind: RowKind::Stepper {
                        label: format!("{} days", s.agent.audit.retention_days),
                        frac: s.agent.audit.retention_days as f32 / 3650.0,
                    },
                },
                toggle(
                    "agent.audit.include_denied",
                    "Log denied attempts",
                    "Record agent actions that were refused",
                    s.agent.audit.include_denied,
                ),
                locked_toggle(
                    "agent.audit.redact_speech_text",
                    "Redact dictated text from log",
                    "Always on; the log records actions, not speech",
                    true,
                ),
            ];
            // One permission row per agent action, ids are stable
            // "agent.permission.<action>" via a leaked-free lookup:
            // rows borrow &'static ids from a const table below.
            for action in AgentAction::ALL {
                v.push(choice(
                    permission_row_id(action),
                    action.label(),
                    match action.risk() {
                        Risk::Low => "Low risk · agent permission",
                        Risk::Medium => "Medium risk · agent permission",
                        Risk::High => "High risk · agent permission",
                    },
                    vec!["Deny".into(), "Ask".into(), "Allow".into()],
                    match s.agent.permissions.get(action) {
                        Permission::Deny => 0,
                        Permission::Ask => 1,
                        Permission::Allow => 2,
                    },
                ));
            }
            v
        }
    }
}

fn permission_row_id(action: AgentAction) -> &'static str {
    match action {
        AgentAction::ChangeTimezone => "agent.permission.change-timezone",
        AgentAction::SetClockManually => "agent.permission.set-clock-manually",
        AgentAction::ChangeSyncSettings => "agent.permission.change-sync-settings",
        AgentAction::ChangeRegion => "agent.permission.change-region",
        AgentAction::ChangeLanguage => "agent.permission.change-language",
        AgentAction::ChangeKeyboardLayout => "agent.permission.change-keyboard-layout",
        AgentAction::ChangeImeSettings => "agent.permission.change-ime-settings",
        AgentAction::EnableDictation => "agent.permission.enable-dictation",
        AgentAction::ChangeSpeechSettings => "agent.permission.change-speech-settings",
        AgentAction::ReadAuditLog => "agent.permission.read-audit-log",
        AgentAction::ExportAuditLog => "agent.permission.export-audit-log",
        AgentAction::ClearAuditLog => "agent.permission.clear-audit-log",
        AgentAction::DisableAuditLog => "agent.permission.disable-audit-log",
        AgentAction::ChangeAgentPermissions => "agent.permission.change-agent-permissions",
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    Choice(usize),
    Step(i32),
}

/// Side effect the shell must perform after `apply` (beyond saving).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    /// Re-render shell text/clock in the new language/format.
    Relocalize,
    /// Push keymap/IME change to the compositor backend.
    Keyboard,
    /// Push timezone/sync change to the time backend.
    TimeBackend,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApplyOutcome {
    pub effect: Effect,
    pub status: String,
    pub decision: Decision,
}

/// Which agent permission gates a row id (`None` = user-only row,
/// e.g. editing permissions themselves: an agent must never be able
/// to grant itself more access, so those rows deny agents outright).
fn gating_action(id: &str) -> Option<AgentAction> {
    Some(match id {
        "time.timezone" | "time.auto_timezone" => AgentAction::ChangeTimezone,
        "time.sync" | "time.ntp_servers" => AgentAction::ChangeSyncSettings,
        "time.hour_cycle" | "time.date_format" | "time.show_seconds" | "time.show_weekday"
        | "time.first_weekday" => AgentAction::ChangeRegion,
        "region.country"
        | "region.format_locale"
        | "region.currency"
        | "region.units"
        | "region.temperature"
        | "region.paper" => AgentAction::ChangeRegion,
        "language.display" | "language.apply_to_login" => AgentAction::ChangeLanguage,
        "keyboard.layouts"
        | "keyboard.active_layout"
        | "keyboard.switch_shortcut"
        | "keyboard.per_window_layout"
        | "keyboard.repeat_delay_ms"
        | "keyboard.repeat_rate_per_sec" => AgentAction::ChangeKeyboardLayout,
        "keyboard.ime"
        | "keyboard.ime_prediction"
        | "keyboard.autocorrect"
        | "keyboard.spellcheck" => AgentAction::ChangeImeSettings,
        "speech.dictation_enabled" => AgentAction::EnableDictation,
        "speech.tts_enabled"
        | "speech.tts_locale"
        | "speech.tts_rate_pct"
        | "speech.dictation_locale"
        | "speech.offline_only" => AgentAction::ChangeSpeechSettings,
        _ => return None,
    })
}

/// Apply one interaction, with permission gating + audit for agents.
/// The user is never gated but their changes are still audited.
/// Locked rows are no-ops with an explanatory status. Every attempt
/// that reaches a real row is appended to `audit` (denied ones only
/// when `include_denied` is on).
pub fn apply(
    s: &mut TimeLanguageSettings,
    id: &str,
    action: Action,
    actor: Actor,
    confirmed: bool,
    now_unix: i64,
    audit: &mut AuditLog,
) -> ApplyOutcome {
    let locked_status = match id {
        "speech.retain_recordings" => Some("Recordings are never kept in Crabby"),
        "agent.audit.enabled" => Some("Audit log is always on in Crabby"),
        "agent.audit.redact_speech_text" => {
            Some("Dictated text is always redacted from the audit log")
        }
        _ => None,
    };
    if let Some(status) = locked_status {
        return ApplyOutcome {
            effect: Effect::None,
            status: status.into(),
            decision: Decision::Denied,
        };
    }

    let gate = gating_action(id);
    if actor == Actor::Agent {
        let decision = match gate {
            // Permission/audit rows and unknown rows: agents may not
            // edit their own permissions or audit configuration.
            None => Decision::Denied,
            Some(a) => s.agent.authorize(a, confirmed),
        };
        if decision != Decision::Allowed {
            if s.agent.audit.include_denied {
                audit.append(
                    now_unix,
                    actor,
                    gate.unwrap_or(AgentAction::ChangeAgentPermissions),
                    &format!("row={id}"),
                    match decision {
                        Decision::Denied => AuditOutcome::Denied,
                        _ => AuditOutcome::NeedsConfirmation,
                    },
                );
            }
            return ApplyOutcome {
                effect: Effect::None,
                status: match decision {
                    Decision::Denied => "Not permitted for agents".into(),
                    _ => "Needs your confirmation".into(),
                },
                decision,
            };
        }
    }

    let (effect, status) = apply_unchecked(s, id, action);
    if !status.is_empty() {
        audit.append(
            now_unix,
            actor,
            gate.unwrap_or(AgentAction::ChangeAgentPermissions),
            &format!("row={id}"),
            AuditOutcome::Applied,
        );
    }
    ApplyOutcome {
        effect,
        status,
        decision: Decision::Allowed,
    }
}

fn apply_unchecked(s: &mut TimeLanguageSettings, id: &str, action: Action) -> (Effect, String) {
    // Permission rows: choice index 0/1/2 = deny/ask/allow, clamped
    // to the action ceiling by `set`.
    if let Some(name) = id.strip_prefix("agent.permission.") {
        if let (Some(agent_action), Action::Choice(i)) = (AgentAction::from_str(name), action) {
            let wanted = [Permission::Deny, Permission::Ask, Permission::Allow]
                .get(i)
                .copied()
                .unwrap_or(Permission::Ask);
            let effective = s.agent.permissions.set(agent_action, wanted);
            return (
                Effect::None,
                if effective != wanted {
                    format!(
                        "{}: {} (capped; agents can never be pre-approved for this)",
                        agent_action.label(),
                        effective.as_str()
                    )
                } else {
                    format!("{}: {}", agent_action.label(), effective.as_str())
                },
            );
        }
        return (Effect::None, String::new());
    }
    match (id, action) {
        ("time.timezone", Action::Choice(i)) => {
            if let Some(tz) = TIMEZONES.get(i) {
                s.time.timezone = tz.id.to_string();
            }
            (
                Effect::TimeBackend,
                format!("Time zone: {} (stored)", s.time.timezone),
            )
        }
        ("time.auto_timezone", Action::Toggle) => {
            s.time.auto_timezone = !s.time.auto_timezone;
            (
                Effect::TimeBackend,
                format!(
                    "Automatic time zone {} (stored)",
                    on_off(s.time.auto_timezone)
                ),
            )
        }
        ("time.sync", Action::Choice(i)) => {
            s.time.sync = [ClockSync::Automatic, ClockSync::Manual, ClockSync::Off]
                .get(i)
                .copied()
                .unwrap_or(s.time.sync);
            if s.time.sync == ClockSync::Automatic {
                s.time.manual_datetime = None;
            }
            (
                Effect::TimeBackend,
                format!("Clock sync: {} (stored)", s.time.sync.as_str()),
            )
        }
        ("time.hour_cycle", Action::Choice(i)) => {
            s.time.hour_cycle = if i == 0 {
                HourCycle::H12
            } else {
                HourCycle::H24
            };
            (
                Effect::Relocalize,
                format!("Clock format: {}", s.time.hour_cycle.as_str()),
            )
        }
        ("time.date_format", Action::Choice(i)) => {
            if let Some(f) = DateFormat::ALL.get(i) {
                s.time.date_format = *f;
            }
            (
                Effect::Relocalize,
                format!("Date format: {}", s.time.date_format.example()),
            )
        }
        ("time.show_seconds", Action::Toggle) => {
            s.time.show_seconds = !s.time.show_seconds;
            (
                Effect::Relocalize,
                format!("Show seconds {}", on_off(s.time.show_seconds)),
            )
        }
        ("time.show_weekday", Action::Toggle) => {
            s.time.show_weekday = !s.time.show_weekday;
            (
                Effect::Relocalize,
                format!("Show weekday {}", on_off(s.time.show_weekday)),
            )
        }
        ("time.first_weekday", Action::Choice(i)) => {
            if let Some(d) = Weekday::ALL.get(i) {
                s.time.first_weekday = *d;
            }
            (
                Effect::Relocalize,
                format!("First day of week: {}", s.time.first_weekday.as_str()),
            )
        }
        ("region.country", Action::Choice(i)) => {
            if let Some(r) = REGIONS.get(i) {
                s.region = RegionSettings::for_country(r.code).unwrap();
            }
            (
                Effect::Relocalize,
                format!("Region: {} (stored)", s.region.country),
            )
        }
        ("region.format_locale", Action::Choice(i)) => {
            if let Some(l) = Locale::ALL.get(i) {
                s.region.format_locale = *l;
            }
            (
                Effect::Relocalize,
                format!("Regional format: {}", s.region.format_locale.code()),
            )
        }
        ("region.currency", Action::Choice(i)) => {
            if let Some(c) = CURRENCIES.get(i) {
                s.region.currency = c.to_string();
            }
            (
                Effect::None,
                format!("Currency: {} (stored)", s.region.currency),
            )
        }
        ("region.units", Action::Choice(i)) => {
            s.region.units = if i == 0 {
                MeasurementUnits::Metric
            } else {
                MeasurementUnits::Imperial
            };
            (
                Effect::None,
                format!("Units: {} (stored)", s.region.units.as_str()),
            )
        }
        ("region.temperature", Action::Choice(i)) => {
            s.region.temperature = if i == 0 {
                TemperatureUnit::Celsius
            } else {
                TemperatureUnit::Fahrenheit
            };
            (
                Effect::None,
                format!("Temperature: {} (stored)", s.region.temperature.as_str()),
            )
        }
        ("region.paper", Action::Choice(i)) => {
            s.region.paper = [PaperSize::A4, PaperSize::Letter, PaperSize::Legal]
                .get(i)
                .copied()
                .unwrap_or(s.region.paper);
            (
                Effect::None,
                format!("Paper size: {} (stored)", s.region.paper.as_str()),
            )
        }
        ("language.display", Action::Choice(i)) => {
            if let Some(l) = Locale::ALL.get(i) {
                s.apply_language_defaults(*l);
            }
            (
                Effect::Relocalize,
                format!(
                    "Language: {}",
                    s.language.display_language().info().native_name
                ),
            )
        }
        ("language.apply_to_login", Action::Toggle) => {
            s.language.apply_to_login = !s.language.apply_to_login;
            (
                Effect::None,
                format!(
                    "Apply to login screen {} (stored)",
                    on_off(s.language.apply_to_login)
                ),
            )
        }
        ("keyboard.active_layout", Action::Choice(i)) => {
            if i < s.keyboard.layouts.len() {
                s.keyboard.active_layout = i;
                if s.keyboard.active().is_some_and(|l| l.ime_required)
                    && s.keyboard.ime == ImeEngine::Off
                {
                    s.keyboard.ime = ImeEngine::BuiltIn;
                }
            }
            (
                Effect::Keyboard,
                format!(
                    "Keyboard layout: {} (stored)",
                    s.keyboard.active().map(|l| l.label).unwrap_or("none")
                ),
            )
        }
        ("keyboard.switch_shortcut", Action::Choice(i)) => {
            if let Some(k) = LayoutSwitchShortcut::ALL.get(i) {
                // Refuse to strand multiple layouts with no shortcut.
                if *k != LayoutSwitchShortcut::None || s.keyboard.layouts.len() <= 1 {
                    s.keyboard.switch_shortcut = *k;
                }
            }
            (
                Effect::Keyboard,
                format!("Switch shortcut: {}", s.keyboard.switch_shortcut.label()),
            )
        }
        ("keyboard.per_window_layout", Action::Toggle) => {
            s.keyboard.per_window_layout = !s.keyboard.per_window_layout;
            (
                Effect::Keyboard,
                format!(
                    "Per-window layout {} (stored)",
                    on_off(s.keyboard.per_window_layout)
                ),
            )
        }
        ("keyboard.ime", Action::Choice(i)) => {
            let wanted = [ImeEngine::Off, ImeEngine::BuiltIn, ImeEngine::External]
                .get(i)
                .copied()
                .unwrap_or(s.keyboard.ime);
            // Refuse Off while the active layout needs composition.
            if wanted != ImeEngine::Off || !s.keyboard.active().is_some_and(|l| l.ime_required) {
                s.keyboard.ime = wanted;
            }
            (
                Effect::Keyboard,
                format!("Input method: {} (stored)", s.keyboard.ime.as_str()),
            )
        }
        ("keyboard.ime_prediction", Action::Toggle) => {
            s.keyboard.ime_prediction = !s.keyboard.ime_prediction;
            (
                Effect::Keyboard,
                format!("IME prediction {}", on_off(s.keyboard.ime_prediction)),
            )
        }
        ("keyboard.autocorrect", Action::Toggle) => {
            s.keyboard.autocorrect = !s.keyboard.autocorrect;
            (
                Effect::None,
                format!("Autocorrect {} (stored)", on_off(s.keyboard.autocorrect)),
            )
        }
        ("keyboard.spellcheck", Action::Toggle) => {
            s.keyboard.spellcheck = !s.keyboard.spellcheck;
            (
                Effect::None,
                format!("Spellcheck {}", on_off(s.keyboard.spellcheck)),
            )
        }
        ("keyboard.repeat_delay_ms", Action::Step(d)) => {
            s.keyboard.repeat_delay_ms =
                (s.keyboard.repeat_delay_ms as i32 + d * 50).clamp(100, 1000) as u32;
            (
                Effect::Keyboard,
                format!("Repeat delay {} ms (stored)", s.keyboard.repeat_delay_ms),
            )
        }
        ("keyboard.repeat_rate_per_sec", Action::Step(d)) => {
            s.keyboard.repeat_rate_per_sec =
                (s.keyboard.repeat_rate_per_sec as i32 + d * 5).clamp(1, 50) as u32;
            (
                Effect::Keyboard,
                format!("Repeat rate {}/s (stored)", s.keyboard.repeat_rate_per_sec),
            )
        }
        ("speech.tts_enabled", Action::Toggle) => {
            s.speech.tts_enabled = !s.speech.tts_enabled;
            (
                Effect::None,
                format!("Text to speech {} (stored)", on_off(s.speech.tts_enabled)),
            )
        }
        ("speech.tts_locale", Action::Choice(i)) => {
            if let Some(l) = Locale::ALL.get(i) {
                s.speech.tts_locale = *l;
                if !valid_voice_id(&s.speech.tts_voice, *l) {
                    let lang = l.code().split('-').next().unwrap_or("en");
                    s.speech.tts_voice = format!("{lang}-default");
                }
            }
            (
                Effect::None,
                format!("Voice language: {} (stored)", s.speech.tts_locale.code()),
            )
        }
        ("speech.tts_rate_pct", Action::Step(d)) => {
            s.speech.tts_rate_pct =
                (i32::from(s.speech.tts_rate_pct) + d * 10).clamp(50, 200) as u16;
            (
                Effect::None,
                format!("Speaking rate {}% (stored)", s.speech.tts_rate_pct),
            )
        }
        ("speech.dictation_enabled", Action::Toggle) => {
            s.speech.dictation_enabled = !s.speech.dictation_enabled;
            (
                Effect::None,
                format!("Dictation {} (stored)", on_off(s.speech.dictation_enabled)),
            )
        }
        ("speech.dictation_locale", Action::Choice(i)) => {
            if let Some(l) = Locale::ALL.get(i) {
                s.speech.dictation_locale = *l;
            }
            (
                Effect::None,
                format!(
                    "Dictation language: {} (stored)",
                    s.speech.dictation_locale.code()
                ),
            )
        }
        ("speech.offline_only", Action::Toggle) => {
            s.speech.offline_only = !s.speech.offline_only;
            (
                Effect::None,
                format!(
                    "On-device recognition only {} (stored)",
                    on_off(s.speech.offline_only)
                ),
            )
        }
        ("agent.confirm_high_risk", Action::Toggle) => {
            // Cannot turn off while a high-risk action is allowed.
            let any_high_allowed = AgentAction::ALL.iter().any(|a| {
                a.risk() == Risk::High && s.agent.permissions.get(*a) == Permission::Allow
            });
            if !(s.agent.confirm_high_risk && any_high_allowed) {
                s.agent.confirm_high_risk = !s.agent.confirm_high_risk;
            }
            (
                Effect::None,
                format!(
                    "Confirm high-risk agent actions {}",
                    on_off(s.agent.confirm_high_risk)
                ),
            )
        }
        ("agent.audit.retention_days", Action::Step(d)) => {
            s.agent.audit.retention_days =
                (s.agent.audit.retention_days as i32 + d * 30).clamp(7, 3650) as u32;
            (
                Effect::None,
                format!("Audit retention {} days", s.agent.audit.retention_days),
            )
        }
        ("agent.audit.include_denied", Action::Toggle) => {
            s.agent.audit.include_denied = !s.agent.audit.include_denied;
            (
                Effect::None,
                format!(
                    "Log denied attempts {}",
                    on_off(s.agent.audit.include_denied)
                ),
            )
        }
        _ => (Effect::None, String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_round_trip() {
        let s = TimeLanguageSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(TimeLanguageSettings::parse(&s.to_text()), s);
        // Unknown keys ignored; garbage values fall back with errors.
        let (parsed, errs) = TimeLanguageSettings::parse_with_errors(
            "future.key=1\ntime.timezone=Mars/Olympus\ntime.sync=banana\n",
        );
        assert_eq!(parsed.time.timezone, "UTC");
        assert_eq!(parsed.time.sync, ClockSync::Automatic);
        assert_eq!(errs.len(), 2);
        assert!(parsed.is_valid());
    }

    #[test]
    fn timezone_catalog_and_fixed_offsets() {
        assert_eq!(timezone_offset_min("Asia/Kolkata"), Some(330));
        assert_eq!(timezone_offset_min("America/New_York"), Some(-300));
        assert_eq!(format_utc_offset(330), "UTC+05:30");
        assert_eq!(format_utc_offset(-300), "UTC-05:00");
        // IANA sign inversion for Etc/GMT.
        assert_eq!(timezone_offset_min("Etc/GMT+5"), Some(-300));
        assert_eq!(timezone_offset_min("Etc/GMT-14"), Some(840));
        assert_eq!(timezone_offset_min("Etc/GMT+13"), None);
        assert!(!valid_timezone("America/New_Yorkk"));
        assert!(!valid_timezone(""));
    }

    #[test]
    fn clock_sync_and_manual_datetime_validation() {
        assert!(valid_hostname("pool.ntp.org"));
        assert!(valid_hostname("time.cloudflare.com"));
        assert!(!valid_hostname("-bad-.example"));
        assert!(!valid_hostname("bad..dots"));
        assert!(!valid_hostname("under_score.example"));
        // Leap years: 2024 and 2000 leap, 1900-style century rule.
        assert!(ManualDateTime::from_text("2024-02-29T23:59:59").is_some());
        assert!(ManualDateTime::from_text("2026-02-29T00:00:00").is_none());
        assert!(ManualDateTime::from_text("2026-04-31T00:00:00").is_none());
        assert!(ManualDateTime::from_text("2026-12-15T24:00:00").is_none());
        let dt = ManualDateTime::from_text("2026-12-15T17:51:12").unwrap();
        assert_eq!(dt.to_text(), "2026-12-15T17:51:12");
        // Manual time + automatic sync is a validation error.
        let mut s = TimeLanguageSettings::default();
        s.time.manual_datetime = Some(dt);
        assert!(s
            .validate()
            .iter()
            .any(|e| e.field == "time.manual_datetime"));
        // Normalized drops it under automatic sync.
        assert_eq!(s.normalized().time.manual_datetime, None);
        // Sync status attention rules.
        let stale = SyncStatus {
            last_sync_unix: Some(0),
            drift_secs: 5,
            consecutive_failures: 0,
        };
        assert!(stale.needs_attention(100_000, ClockSync::Automatic, 60));
        assert!(!stale.needs_attention(100_000, ClockSync::Manual, 60));
        let failing = SyncStatus {
            last_sync_unix: Some(99_999),
            drift_secs: 0,
            consecutive_failures: 3,
        };
        assert!(failing.needs_attention(100_000, ClockSync::Automatic, 60));
    }

    #[test]
    fn localized_date_and_time_formats() {
        // 2026-12-15 17:51:12 UTC (a Tuesday).
        let ts = 1_797_357_072;
        assert_eq!(civil(ts, 0).0, 2026);
        assert_eq!(format_time(ts, 0, HourCycle::H24, false), "17:51");
        assert_eq!(format_time(ts, 0, HourCycle::H12, true), "5:51:12 PM");
        assert_eq!(format_time(0, 0, HourCycle::H12, false), "12:00 AM");
        assert_eq!(format_time(43_200, 0, HourCycle::H12, false), "12:00 PM");
        assert_eq!(
            format_date(ts, 0, Locale::EnUs, DateFormat::Iso, true),
            "Tue 2026-12-15"
        );
        assert_eq!(
            format_date(ts, 0, Locale::DeDe, DateFormat::Long, false),
            "15 Dez 2026"
        );
        assert_eq!(
            format_date(ts, 0, Locale::JaJp, DateFormat::YearMonthDay, false),
            "2026/12/15"
        );
        // Offset can push across midnight / year boundary.
        assert_eq!(
            format_date(0, -3600, Locale::EnUs, DateFormat::Iso, true),
            "Wed 1969-12-31"
        );
    }

    #[test]
    fn seventeen_locales_complete() {
        assert_eq!(Locale::ALL.len(), 17);
        assert_eq!(LOCALES.len(), 17);
        for locale in Locale::ALL {
            assert_eq!(Locale::from_code(locale.code()), Some(locale));
            assert_eq!(
                Locale::from_code(&locale.code().replace('-', "_")),
                Some(locale)
            );
            assert_eq!(locale.month_names_short().len(), 12);
            assert_eq!(locale.weekday_names_short().len(), 7);
            assert!(!locale.info().native_name.is_empty());
            for key in [
                UiKey::TimeAndLanguage,
                UiKey::TimeZone,
                UiKey::DateAndTime,
                UiKey::Region,
                UiKey::Language,
                UiKey::Keyboard,
                UiKey::Speech,
                UiKey::AgentPermissions,
                UiKey::AuditLog,
            ] {
                assert!(!ui_string(locale, key).is_empty());
            }
        }
        assert_eq!(Locale::from_code("hi"), Some(Locale::HiIn));
        assert_eq!(Locale::from_code("pt-BR"), Some(Locale::PtBr));
        assert_eq!(Locale::from_code("ru"), Some(Locale::RuRu));
        assert_eq!(Locale::from_code("zh"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_code("xx-YY"), None);
        assert!(Locale::ArEg.is_rtl());
        assert!(!Locale::JaJp.is_rtl());
        // Non-English UI strings are actually translated.
        assert_ne!(
            ui_string(Locale::DeDe, UiKey::Keyboard),
            ui_string(Locale::EnUs, UiKey::Keyboard)
        );
    }

    #[test]
    fn region_defaults_and_number_formats() {
        let de = RegionSettings::for_country("de").unwrap();
        assert_eq!(de.currency, "EUR");
        assert_eq!(de.format_number(1234.5), "1.234,50");
        assert_eq!(de.format_currency(-12.0), "-12,00 EUR");
        let us = RegionSettings::for_country("US").unwrap();
        assert_eq!(us.format_number(1_234_567.891), "1,234,567.89");
        assert_eq!(us.units, MeasurementUnits::Imperial);
        assert_eq!(us.paper.dimensions_mm(), (216, 279));
        assert!(RegionSettings::for_country("XX").is_none());
        assert!(valid_currency("eur"));
        assert!(!valid_currency("XXX"));
        assert_eq!(
            TemperatureUnit::Fahrenheit.convert_from_celsius(100.0),
            212.0
        );
        // Every region's currency/format locale is in the catalogs.
        for r in REGIONS {
            assert!(valid_currency(r.currency), "{}", r.code);
            assert!(Locale::ALL.contains(&r.default_format_locale));
        }
    }

    #[test]
    fn language_preference_list_rules() {
        let mut lang = LanguageSettings::default();
        assert!(lang.add(Locale::DeDe));
        assert!(!lang.add(Locale::DeDe)); // duplicate
        assert!(lang.add(Locale::JaJp));
        assert_eq!(lang.display_language(), Locale::EnUs);
        assert!(!lang.remove(Locale::EnUs)); // display language stays
        assert!(lang.move_language(Locale::JaJp, -1));
        assert_eq!(
            lang.preferred,
            vec![Locale::EnUs, Locale::JaJp, Locale::DeDe]
        );
        assert!(!lang.move_language(Locale::EnUs, 1)); // index 0 pinned
        lang.set_display_language(Locale::DeDe);
        assert_eq!(lang.display_language(), Locale::DeDe);
        assert!(lang.remove(Locale::JaJp));
        assert_eq!(lang.fallback_chain(), vec![Locale::DeDe, Locale::EnUs]);
    }

    #[test]
    fn applying_language_adopts_locale_defaults_and_layout() {
        let mut s = TimeLanguageSettings::default();
        s.apply_language_defaults(Locale::JaJp);
        assert_eq!(s.language.display_language(), Locale::JaJp);
        assert_eq!(s.time.date_format, DateFormat::YearMonthDay);
        assert_eq!(s.time.first_weekday, Weekday::Sunday);
        assert_eq!(s.keyboard.active().unwrap().id, "jp");
        assert_ne!(s.keyboard.ime, ImeEngine::Off); // jp needs IME
        assert!(s.is_valid(), "{:?}", s.validate());
        // Region is an independent axis and is untouched.
        assert_eq!(s.region.country, "US");
    }

    #[test]
    fn keyboard_layouts_and_ime_rules() {
        let mut kb = KeyboardSettings::default();
        assert!(kb.add_layout("de"));
        assert!(!kb.add_layout("de"));
        assert!(!kb.add_layout("xx"));
        assert_eq!(kb.cycle_layout().unwrap().id, "de");
        assert_eq!(kb.cycle_layout().unwrap().id, "us");
        assert!(kb.set_active_layout("de"));
        assert!(kb.remove_layout("us"));
        assert_eq!(kb.active().unwrap().id, "de"); // active follows
        assert!(!kb.remove_layout("de")); // last layout stays
                                          // IME-required layout with IME off is invalid; normalized fixes.
        let mut s = TimeLanguageSettings::default();
        s.keyboard.layouts = vec!["in-hi".into()];
        s.keyboard.ime = ImeEngine::Off;
        assert!(s.validate().iter().any(|e| e.field == "keyboard.ime"));
        assert_eq!(s.normalized().keyboard.ime, ImeEngine::BuiltIn);
        // Multiple layouts without a switch shortcut is invalid.
        let mut s = TimeLanguageSettings::default();
        s.keyboard.layouts = vec!["us".into(), "fr".into()];
        s.keyboard.switch_shortcut = LayoutSwitchShortcut::None;
        assert!(!s.is_valid());
        assert_eq!(
            s.normalized().keyboard.switch_shortcut,
            LayoutSwitchShortcut::SuperSpace
        );
    }

    #[test]
    fn speech_validation_and_locked_retention() {
        assert!(valid_voice_id("en-us-female-1", Locale::EnUs));
        assert!(!valid_voice_id("ja-default", Locale::EnUs));
        assert!(!valid_voice_id("EN-US-Default", Locale::EnUs));
        assert!(valid_shortcut("super+alt+d"));
        assert!(valid_shortcut("Ctrl+Shift+Space"));
        assert!(!valid_shortcut("d"));
        assert!(!valid_shortcut("super+banana+d"));
        let mut s = TimeLanguageSettings::default();
        s.speech.retain_recordings = true;
        s.speech.tts_rate_pct = 999;
        assert!(!s.is_valid());
        let n = s.normalized();
        assert!(!n.speech.retain_recordings);
        assert_eq!(n.speech.tts_rate_pct, 200);
        assert!(n.is_valid());
    }

    #[test]
    fn agent_permission_defaults_ceilings_and_authorize() {
        let agent = AgentSettings::default();
        // Low-risk cosmetic: allowed. Medium/high: ask. Evidence: deny.
        assert_eq!(
            agent.authorize(AgentAction::ChangeLanguage, false),
            Decision::Allowed
        );
        assert_eq!(
            agent.authorize(AgentAction::ChangeTimezone, false),
            Decision::NeedsConfirmation
        );
        assert_eq!(
            agent.authorize(AgentAction::ChangeTimezone, true),
            Decision::Allowed
        );
        assert_eq!(
            agent.authorize(AgentAction::ClearAuditLog, true),
            Decision::Denied
        );
        assert_eq!(
            agent.authorize(AgentAction::ChangeAgentPermissions, true),
            Decision::Denied
        );
        // Ceilings clamp even explicit attempts to allow.
        let mut perms = AgentPermissions::default();
        assert_eq!(
            perms.set(AgentAction::ClearAuditLog, Permission::Allow),
            Permission::Ask
        );
        assert_eq!(
            perms.set(AgentAction::DisableAuditLog, Permission::Allow),
            Permission::Deny
        );
        assert_eq!(
            perms.set(AgentAction::ChangeAgentPermissions, Permission::Ask),
            Permission::Deny
        );
        // High-risk Allow + confirm_high_risk still asks each time.
        let mut agent = AgentSettings::default();
        agent
            .permissions
            .set(AgentAction::EnableDictation, Permission::Allow);
        assert_eq!(
            agent.authorize(AgentAction::EnableDictation, false),
            Decision::NeedsConfirmation
        );
        assert_eq!(
            agent.authorize(AgentAction::EnableDictation, true),
            Decision::Allowed
        );
        // ...and validation forbids turning confirmation off then.
        agent.confirm_high_risk = false;
        let mut s = TimeLanguageSettings::default();
        s.agent = agent;
        assert!(!s.is_valid());
        assert!(s.normalized().agent.confirm_high_risk);
    }

    #[test]
    fn audit_log_chain_prune_export_clear() {
        let mut log = AuditLog::new();
        log.append(
            100,
            Actor::Agent,
            AgentAction::ChangeLanguage,
            "row=language.display",
            AuditOutcome::Applied,
        );
        log.append(
            200,
            Actor::Agent,
            AgentAction::ClearAuditLog,
            "row=x",
            AuditOutcome::Denied,
        );
        log.append(
            300,
            Actor::User,
            AgentAction::ChangeTimezone,
            "row=time.timezone",
            AuditOutcome::Applied,
        );
        assert!(log.verify_chain());
        assert_eq!(log.entries()[0].seq, 1);
        let export = log.export_text();
        assert!(export.starts_with("seq\tat_unix\t"));
        assert_eq!(export.lines().count(), 4);
        // Tampering with a stored entry breaks the chain.
        let mut tampered = log.clone();
        tampered.entries[0].detail = "row=innocent".into();
        assert!(!tampered.verify_chain());
        // Pruning keeps the head and the chain verifiable via anchor.
        let cfg = AuditConfig {
            retention_days: 7,
            max_entries: 100,
            ..AuditConfig::default()
        };
        let mut pruned = log.clone();
        assert_eq!(pruned.prune(100 + 8 * 86_400, &cfg), 2);
        assert_eq!(pruned.entries().len(), 1);
        assert!(pruned.verify_chain());
        pruned.append(
            400,
            Actor::User,
            AgentAction::ChangeRegion,
            "row=region.country",
            AuditOutcome::Applied,
        );
        assert!(pruned.verify_chain());
        assert_eq!(pruned.entries().last().unwrap().seq, 4);
        // Clear leaves a tombstone entry; seq keeps increasing.
        log.clear(500, Actor::User);
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].action, AgentAction::ClearAuditLog);
        assert_eq!(log.entries()[0].seq, 4);
        assert!(log.verify_chain());
    }

    #[test]
    fn validation_collects_all_errors_and_normalized_repairs() {
        let mut s = TimeLanguageSettings::default();
        s.time.timezone = "Nowhere/Special".into();
        s.time.ntp_servers = vec!["bad host!".into()];
        s.time.sync_interval_min = 1;
        s.region.country = "XX".into();
        s.region.currency = "ZZZ".into();
        s.language.preferred = vec![];
        s.keyboard.layouts = vec!["us".into(), "us".into(), "nope".into()];
        s.keyboard.active_layout = 99;
        s.speech.tts_voice = "xx-voice".into();
        s.agent.audit.enabled = false;
        s.agent.audit.retention_days = 1;
        let errs = s.validate();
        assert!(errs.len() >= 8, "{errs:?}");
        let n = s.normalized();
        assert!(n.is_valid(), "{:?}", n.validate());
        assert_eq!(n.time.timezone, "UTC");
        assert_eq!(n.keyboard.layouts, vec!["us".to_string()]);
        assert!(n.agent.audit.enabled);
    }

    #[test]
    fn config_round_trip_non_default() {
        let mut s = TimeLanguageSettings::default();
        s.time.timezone = "Asia/Kolkata".into();
        s.time.sync = ClockSync::Manual;
        s.time.manual_datetime = ManualDateTime::from_text("2026-12-15T17:51:12");
        s.region = RegionSettings::for_country("DE").unwrap();
        s.language.preferred = vec![Locale::DeDe, Locale::EnUs, Locale::HiIn];
        s.keyboard.layouts = vec!["de".into(), "us".into(), "in-hi".into()];
        s.keyboard.active_layout = 2;
        s.speech.dictation_enabled = true;
        s.speech.dictation_locale = Locale::HiIn;
        s.agent
            .permissions
            .set(AgentAction::ChangeTimezone, Permission::Allow);
        s.agent
            .permissions
            .set(AgentAction::ReadAuditLog, Permission::Deny);
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(TimeLanguageSettings::parse(&s.to_text()), s);
        // Active-layout id before layouts in the file still resolves.
        let reordered = "keyboard.active_layout=de\nkeyboard.layouts=us,de\n";
        let parsed = TimeLanguageSettings::parse(reordered);
        assert_eq!(parsed.keyboard.active().unwrap().id, "de");
        // Locked settings in config are rejected, not honored.
        let (parsed, errs) = TimeLanguageSettings::parse_with_errors(
            "agent.audit.enabled=false\nspeech.retain_recordings=true\nagent.permission.clear-audit-log=allow\n",
        );
        assert_eq!(errs.len(), 3);
        assert!(parsed.agent.audit.enabled);
        assert!(!parsed.speech.retain_recordings);
        assert_eq!(
            parsed.agent.permissions.get(AgentAction::ClearAuditLog),
            Permission::Ask
        );
    }

    #[test]
    fn rows_and_apply_with_agent_gating_and_audit() {
        let mut s = TimeLanguageSettings::default();
        for section in Section::ALL {
            assert!(rows(section, &s).len() >= 4, "{}", section.label());
        }
        let mut audit = AuditLog::new();
        // Agent changing language: low risk, allowed, audited.
        let de_index = Locale::ALL.iter().position(|l| *l == Locale::DeDe).unwrap();
        let out = apply(
            &mut s,
            "language.display",
            Action::Choice(de_index),
            Actor::Agent,
            false,
            1000,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::Allowed);
        assert_eq!(out.effect, Effect::Relocalize);
        assert_eq!(s.language.display_language(), Locale::DeDe);
        // Agent changing timezone: medium risk, needs confirmation,
        // no state change, attempt audited.
        let before = s.time.timezone.clone();
        let out = apply(
            &mut s,
            "time.timezone",
            Action::Choice(8),
            Actor::Agent,
            false,
            1001,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::NeedsConfirmation);
        assert_eq!(s.time.timezone, before);
        // Confirmed: applies.
        let out = apply(
            &mut s,
            "time.timezone",
            Action::Choice(8),
            Actor::Agent,
            true,
            1002,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::Allowed);
        assert_eq!(s.time.timezone, "Europe/Berlin");
        // Agent may never edit its own permissions.
        let out = apply(
            &mut s,
            "agent.permission.clear-audit-log",
            Action::Choice(2),
            Actor::Agent,
            true,
            1003,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::Denied);
        assert_eq!(
            s.agent.permissions.get(AgentAction::ClearAuditLog),
            Permission::Deny
        );
        // User can, but the ceiling caps Allow at Ask.
        let out = apply(
            &mut s,
            "agent.permission.clear-audit-log",
            Action::Choice(2),
            Actor::User,
            false,
            1004,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::Allowed);
        assert!(out.status.contains("capped"));
        assert_eq!(
            s.agent.permissions.get(AgentAction::ClearAuditLog),
            Permission::Ask
        );
        // Locked rows refuse everyone, including the user.
        let out = apply(
            &mut s,
            "agent.audit.enabled",
            Action::Toggle,
            Actor::User,
            false,
            1005,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::Denied);
        assert!(s.agent.audit.enabled);
        // Dictation enable is high risk: agent needs confirmation.
        let out = apply(
            &mut s,
            "speech.dictation_enabled",
            Action::Toggle,
            Actor::Agent,
            false,
            1006,
            &mut audit,
        );
        assert_eq!(out.decision, Decision::NeedsConfirmation);
        assert!(!s.speech.dictation_enabled);
        // Everything above was audited and the chain verifies.
        assert!(audit.entries().len() >= 6);
        assert!(audit.verify_chain());
        assert!(s.is_valid(), "{:?}", s.validate());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply time & language settings to the host
// ---------------------------------------------------------------------
//
// Linux: `timedatectl` (timezone/NTP; polkit decides, failure is
// reported, never sudo), GNOME clock gsettings with read-back,
// `localectl set-locale`, GNOME input-sources for layouts.
// Windows: `tzutil` with an IANA->Windows zone mapping (unmapped
// zones refused, not guessed), HKCU International formats.
// macOS: NSGlobalDomain language/locale/units defaults; timezone
// and NTP need administrator (`systemsetup`) and are refused.
// Setting the clock by hand is privileged everywhere: refused.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// IANA zone -> Windows zone id for `tzutil /s`. Common zones only;
/// anything else is refused rather than approximated.
pub fn windows_timezone_name(iana: &str) -> Option<&'static str> {
    Some(match iana {
        "UTC" | "Etc/UTC" => "UTC",
        "America/New_York" => "Eastern Standard Time",
        "America/Chicago" => "Central Standard Time",
        "America/Denver" => "Mountain Standard Time",
        "America/Phoenix" => "US Mountain Standard Time",
        "America/Los_Angeles" => "Pacific Standard Time",
        "America/Anchorage" => "Alaskan Standard Time",
        "Pacific/Honolulu" => "Hawaiian Standard Time",
        "America/Toronto" => "Eastern Standard Time",
        "America/Mexico_City" => "Central Standard Time (Mexico)",
        "America/Sao_Paulo" => "E. South America Standard Time",
        "Europe/London" => "GMT Standard Time",
        "Europe/Paris" | "Europe/Berlin" | "Europe/Madrid" | "Europe/Rome" => {
            "W. Europe Standard Time"
        }
        "Europe/Moscow" => "Russian Standard Time",
        "Europe/Istanbul" => "Turkey Standard Time",
        "Africa/Cairo" => "Egypt Standard Time",
        "Africa/Lagos" => "W. Central Africa Standard Time",
        "Asia/Dubai" => "Arabian Standard Time",
        "Asia/Karachi" => "Pakistan Standard Time",
        "Asia/Kolkata" | "Asia/Calcutta" => "India Standard Time",
        "Asia/Dhaka" => "Bangladesh Standard Time",
        "Asia/Bangkok" => "SE Asia Standard Time",
        "Asia/Singapore" => "Singapore Standard Time",
        "Asia/Shanghai" => "China Standard Time",
        "Asia/Tokyo" => "Tokyo Standard Time",
        "Asia/Seoul" => "Korea Standard Time",
        "Australia/Sydney" => "AUS Eastern Standard Time",
        "Australia/Perth" => "W. Australia Standard Time",
        "Pacific/Auckland" => "New Zealand Standard Time",
        _ => return None,
    })
}

/// `en-US` -> `en_US.UTF-8` for localectl.
pub fn posix_locale(code: &str) -> Option<String> {
    let (lang, region) = code.split_once('-')?;
    if lang.len() == 2
        && region.len() == 2
        && lang.bytes().all(|b| b.is_ascii_lowercase())
        && region.bytes().all(|b| b.is_ascii_uppercase())
    {
        Some(format!("{lang}_{region}.UTF-8"))
    } else {
        None
    }
}

fn first_weekday_windows(w: Weekday) -> u32 {
    // HKCU International iFirstDayOfWeek: 0 = Monday .. 6 = Sunday.
    match w {
        Weekday::Monday => 0,
        Weekday::Tuesday => 1,
        Weekday::Wednesday => 2,
        Weekday::Thursday => 3,
        Weekday::Friday => 4,
        Weekday::Saturday => 5,
        Weekday::Sunday => 6,
    }
}

pub fn apply_time_language_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &TimeLanguageSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let t = &s.time;
    match os {
        OsKind::Linux => {
            if valid_timezone(&t.timezone) {
                a.command(
                    runner,
                    "time zone",
                    &["timedatectl", "set-timezone", &t.timezone],
                );
            } else {
                a.leg_refused("time zone", "not a valid IANA zone name");
            }
            a.command(
                runner,
                "network time",
                &[
                    "timedatectl",
                    "set-ntp",
                    if t.sync == ClockSync::Automatic {
                        "true"
                    } else {
                        "false"
                    },
                ],
            );
            a.gsettings_bool(
                runner,
                "automatic time zone",
                "org.gnome.desktop.datetime",
                "automatic-timezone",
                t.auto_timezone,
            );
            let iface = "org.gnome.desktop.interface";
            a.gsettings(
                runner,
                "clock format",
                iface,
                "clock-format",
                match t.hour_cycle {
                    HourCycle::H12 => "12h",
                    HourCycle::H24 => "24h",
                },
            );
            a.gsettings_bool(
                runner,
                "show seconds",
                iface,
                "clock-show-seconds",
                t.show_seconds,
            );
            a.gsettings_bool(
                runner,
                "show weekday",
                iface,
                "clock-show-weekday",
                t.show_weekday,
            );
            match s
                .language
                .preferred
                .first()
                .and_then(|l| posix_locale(l.code()))
            {
                Some(lang) => {
                    let arg = format!("LANG={lang}");
                    a.command(runner, "system locale", &["localectl", "set-locale", &arg]);
                }
                None => a.leg_refused("system locale", "no mappable preferred language"),
            }
            // Keyboard layouts as GNOME input sources.
            let layouts: Vec<&str> = s
                .keyboard
                .layouts
                .iter()
                .map(|l| l.as_str())
                .filter(|l| valid_host_token(l))
                .collect();
            if layouts.is_empty() {
                a.leg_refused("keyboard layouts", "no safe layout ids");
            } else {
                let sources = format!(
                    "[{}]",
                    layouts
                        .iter()
                        .map(|l| format!("('xkb', '{l}')"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                a.gsettings(
                    runner,
                    "keyboard layouts",
                    "org.gnome.desktop.input-sources",
                    "sources",
                    &sources,
                );
            }
            a.gsettings(
                runner,
                "layout switch shortcut",
                "org.gnome.desktop.input-sources",
                "xkb-options",
                match s.keyboard.switch_shortcut {
                    LayoutSwitchShortcut::None => "[]",
                    LayoutSwitchShortcut::SuperSpace => "['grp:win_space_toggle']",
                    LayoutSwitchShortcut::AltShift => "['grp:alt_shift_toggle']",
                    LayoutSwitchShortcut::CtrlShift => "['grp:ctrl_shift_toggle']",
                    LayoutSwitchShortcut::CapsLock => "['grp:caps_toggle']",
                },
            );
            a.leg_refused(
                "region units/paper",
                "Linux units follow the locale; no separate stock setting",
            );
            if s.language.apply_to_login {
                a.leg_refused(
                    "apply language to login screen",
                    "login-screen locale is a system setting (administrator)",
                );
            }
        }
        OsKind::Windows => {
            match windows_timezone_name(&t.timezone) {
                Some(zone) => a.command(runner, "time zone", &["tzutil", "/s", zone]),
                None => a.leg_refused(
                    "time zone",
                    "no Windows zone mapping for this IANA zone; not approximated",
                ),
            }
            let intl = r"HKCU\Control Panel\International";
            a.reg_string(
                runner,
                "short date format",
                intl,
                "sShortDate",
                match t.date_format {
                    DateFormat::Iso => "yyyy-MM-dd",
                    DateFormat::MonthDayYear => "M/d/yyyy",
                    DateFormat::DayMonthYear => "dd/MM/yyyy",
                    DateFormat::YearMonthDay => "yyyy/MM/dd",
                    DateFormat::Long => "dd MMM yyyy",
                },
            );
            a.reg_string(
                runner,
                "time format",
                intl,
                "sTimeFormat",
                match (t.hour_cycle, t.show_seconds) {
                    (HourCycle::H12, true) => "h:mm:ss tt",
                    (HourCycle::H12, false) => "h:mm tt",
                    (HourCycle::H24, true) => "HH:mm:ss",
                    (HourCycle::H24, false) => "HH:mm",
                },
            );
            a.reg_string(
                runner,
                "first day of week",
                intl,
                "iFirstDayOfWeek",
                &first_weekday_windows(t.first_weekday).to_string(),
            );
            a.reg_string(
                runner,
                "measurement units",
                intl,
                "iMeasure",
                match s.region.units {
                    MeasurementUnits::Metric => "0",
                    MeasurementUnits::Imperial => "1",
                },
            );
            if let Some(locale) = s.language.preferred.first() {
                a.reg_string(runner, "locale name", intl, "LocaleName", locale.code());
            }
            a.leg_refused(
                "network time",
                "Windows Time service configuration needs administrator (w32tm)",
            );
            a.leg_refused(
                "display language",
                "Windows display language needs a language pack / Settings, no stock command",
            );
            a.leg_refused(
                "keyboard layouts",
                "Windows layouts need the language profile APIs, no stock command",
            );
            a.leg_refused(
                "automatic time zone",
                "tzautoupdate service switch is HKLM (administrator)",
            );
        }
        OsKind::MacOs => {
            let g = "NSGlobalDomain";
            if !s.language.preferred.is_empty() {
                let mut argv: Vec<&str> = vec!["defaults", "write", g, "AppleLanguages", "-array"];
                let codes: Vec<&str> = s.language.preferred.iter().map(|l| l.code()).collect();
                argv.extend(codes.iter().copied());
                a.command(runner, "preferred languages", &argv);
            }
            a.defaults(
                runner,
                "locale",
                g,
                "AppleLocale",
                "-string",
                s.region.format_locale.code(),
            );
            a.defaults_bool(
                runner,
                "metric units",
                g,
                "AppleMetricUnits",
                s.region.units == MeasurementUnits::Metric,
            );
            a.defaults(
                runner,
                "measurement units",
                g,
                "AppleMeasurementUnits",
                "-string",
                match s.region.units {
                    MeasurementUnits::Metric => "Centimeters",
                    MeasurementUnits::Imperial => "Inches",
                },
            );
            a.defaults(
                runner,
                "temperature unit",
                g,
                "AppleTemperatureUnit",
                "-string",
                match s.region.temperature {
                    TemperatureUnit::Celsius => "Celsius",
                    TemperatureUnit::Fahrenheit => "Fahrenheit",
                },
            );
            a.defaults_bool(
                runner,
                "show seconds",
                "com.apple.menuextra.clock",
                "ShowSeconds",
                t.show_seconds,
            );
            a.defaults_bool(
                runner,
                "24-hour clock",
                g,
                "AppleICUForce24HourTime",
                t.hour_cycle == HourCycle::H24,
            );
            a.leg_refused("time zone", "systemsetup -settimezone needs administrator");
            a.leg_refused(
                "network time",
                "systemsetup -setusingnetworktime needs administrator",
            );
            a.leg_refused(
                "keyboard layouts",
                "macOS input sources are a plist of source dicts; not rewritten",
            );
            a.leg_refused("paper size", "default paper is per-printer on macOS");
        }
        OsKind::Other => {
            a.leg_refused("time & language", "no host backend known for this OS");
        }
    }
    if t.manual_datetime.is_some() && os != OsKind::Other {
        a.leg_refused(
            "manual date/time",
            "setting the system clock is privileged on every OS; never sudo",
        );
    }
    a.finish("Time & language")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn zone_and_locale_mapping() {
        assert_eq!(
            windows_timezone_name("Asia/Kolkata"),
            Some("India Standard Time")
        );
        assert_eq!(
            windows_timezone_name("America/New_York"),
            Some("Eastern Standard Time")
        );
        assert_eq!(windows_timezone_name("Mars/Olympus"), None);
        assert_eq!(posix_locale("en-US").as_deref(), Some("en_US.UTF-8"));
        assert_eq!(posix_locale("english"), None);
    }

    #[test]
    fn linux_time_legs() {
        let mut s = TimeLanguageSettings::default();
        s.time.timezone = "Asia/Kolkata".into();
        let probe = apply_time_language_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe
            .attempted
            .iter()
            .any(|a| a == &vec!["timedatectl", "set-timezone", "Asia/Kolkata"]));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" && argv[0] == "gsettings" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            } else {
                let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
                mock = mock.on(&refs, CommandOutput::ok(""));
            }
        }
        let out = apply_time_language_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 8, "{}", out.message);
    }

    #[test]
    fn windows_mac_and_manual_clock_refusals() {
        let mut s = TimeLanguageSettings::default();
        s.time.timezone = "Asia/Kolkata".into();
        s.time.manual_datetime = Some(ManualDateTime {
            year: 2026,
            month: 12,
            day: 18,
            hour: 19,
            minute: 0,
            second: 0,
        });
        let mock = MockRunner::new().on(
            &["tzutil", "/s", "India Standard Time"],
            CommandOutput::ok(""),
        );
        let out = apply_time_language_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.message.contains("manual date/time"), "{}", out.message);
        assert!(out.message.contains("network time"), "{}", out.message);

        s.time.timezone = "Mars/Olympus".into();
        let out = apply_time_language_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(
            out.message.contains("no Windows zone mapping"),
            "{}",
            out.message
        );
        assert!(out.attempted.iter().all(|a| a[0] != "tzutil"));

        let out = apply_time_language_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(
            out.message.contains("needs administrator"),
            "{}",
            out.message
        );

        let out = apply_time_language_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_future_last_sync_needs_attention() {
        let status = SyncStatus {
            last_sync_unix: Some(2_000_000_000),
            drift_secs: 0,
            consecutive_failures: 0,
        };
        assert!(
            status.needs_attention(1_700_000_000, ClockSync::Automatic, 60),
            "a last-sync stamp years in the future suppresses the stale-clock warning forever"
        );
    }
}
