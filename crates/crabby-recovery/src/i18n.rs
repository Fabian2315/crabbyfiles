//! Recovery UI strings, En/Fr/De/Es. Labels only: model/detail
//! text from providers stays English (named limit in README).

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // Well-formed shape only: lang[-_]region[.codeset]
        // [@modifier], every part non-empty and in its
        // charset. Splitting on the first separator accepted
        // any trailing junk ("de-", "de@", "fr-<snowman>").
        if s.is_empty() || s.len() > 64 || !s.is_ascii() {
            return None;
        }
        let (rest, modifier) = match s.split_once('@') {
            Some((r, m)) => (r, Some(m)),
            None => (s, None),
        };
        if modifier.is_some_and(|m| {
            m.is_empty()
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return None;
        }
        let (base, codeset) = match rest.split_once('.') {
            Some((r, c)) => (r, Some(c)),
            None => (rest, None),
        };
        if codeset.is_some_and(|c| {
            c.is_empty()
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return None;
        }
        let (lang, region) = match base.split_once(['-', '_']) {
            Some((l, r)) => (l, Some(r)),
            None => (base, None),
        };
        // Region, plus an optional glibc variant ("en_US_POSIX").
        let region_ok = |r: &str| {
            let (region, variant) = match r.split_once(['-', '_']) {
                Some((region, variant)) => (region, Some(variant)),
                None => (r, None),
            };
            ((region.len() == 2 && region.bytes().all(|b| b.is_ascii_alphabetic()))
                || (region.len() == 3 && region.bytes().all(|b| b.is_ascii_digit())))
                && variant.is_none_or(|v| {
                    (2..=8).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphabetic())
                })
        };
        if region.is_some_and(|r| !region_ok(r)) {
            return None;
        }
        match lang.to_ascii_lowercase().as_str() {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    pub fn from_env() -> Locale {
        Self::from_vars(
            std::env::var("CRABBY_RECOVERY_LOCALE").ok().as_deref(),
            std::env::var("LC_ALL").ok().as_deref(),
            std::env::var("LC_MESSAGES").ok().as_deref(),
            std::env::var("LANG").ok().as_deref(),
        )
    }

    /// Precedence: explicit override, then LC_ALL, then
    /// LC_MESSAGES (these are UI messages), then LANG — the
    /// POSIX category order.
    /// A set-but-unparseable LC_ALL (C, POSIX, an unsupported
    /// language) decides English — POSIX locale precedence says
    /// it overrides LANG, so falling through would resurrect a
    /// language the user explicitly turned off. An unparseable
    /// Crabby override is ignored in favour of the system vars.
    fn from_vars(
        override_: Option<&str>,
        lc_all: Option<&str>,
        lc_messages: Option<&str>,
        lang: Option<&str>,
    ) -> Locale {
        if let Some(l) = override_.and_then(Locale::parse) {
            return l;
        }
        for v in [lc_all, lc_messages, lang] {
            if let Some(v) = v.filter(|v| !v.trim().is_empty()) {
                return Locale::parse(v).unwrap_or(Locale::En);
            }
        }
        Locale::En
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Points,
    Backup,
    Startup,
    Reset,
    Drive,
    Providers,
    Disabled,
    CreatePoint,
    RestoreSelected,
    PlanDrive,
    WriteDrive,
    ResetDisabled,
    Refresh,
    Close,
    ReadOnlyScan,
    SampleData,
    AuditEntries,
    Health,
    Recommendations,
    RetentionPlan,
    ExportInventory,
}

pub fn tr(locale: Locale, key: Key) -> &'static str {
    use Key::*;
    use Locale::*;
    match (locale, key) {
        (En, Points) => "Restore points",
        (Fr, Points) => "Points de restauration",
        (De, Points) => "Wiederherstellungspunkte",
        (Es, Points) => "Puntos de restauración",
        (En, Backup) => "Backup status",
        (Fr, Backup) => "État de la sauvegarde",
        (De, Backup) => "Sicherungsstatus",
        (Es, Backup) => "Estado de la copia",
        (En, Startup) => "Startup repair",
        (Fr, Startup) => "Réparation du démarrage",
        (De, Startup) => "Startreparatur",
        (Es, Startup) => "Reparación de inicio",
        (En, Reset) => "System reset",
        (Fr, Reset) => "Réinitialisation",
        (De, Reset) => "System zurücksetzen",
        (Es, Reset) => "Restablecer sistema",
        (En, Drive) => "Recovery drive",
        (Fr, Drive) => "Lecteur de récupération",
        (De, Drive) => "Wiederherstellungslaufwerk",
        (Es, Drive) => "Unidad de recuperación",
        (En, Providers) => "PROVIDERS",
        (Fr, Providers) => "FOURNISSEURS",
        (De, Providers) => "ANBIETER",
        (Es, Providers) => "PROVEEDORES",
        (En, Disabled) => "DISABLED",
        (Fr, Disabled) => "DÉSACTIVÉ",
        (De, Disabled) => "DEAKTIVIERT",
        (Es, Disabled) => "DESACTIVADO",
        (En, CreatePoint) => "Create restore point…",
        (Fr, CreatePoint) => "Créer un point…",
        (De, CreatePoint) => "Punkt erstellen…",
        (Es, CreatePoint) => "Crear punto…",
        (En, RestoreSelected) => "Restore selected",
        (Fr, RestoreSelected) => "Restaurer la sélection",
        (De, RestoreSelected) => "Auswahl wiederherstellen",
        (Es, RestoreSelected) => "Restaurar selección",
        (En, PlanDrive) => "Plan recovery drive…",
        (Fr, PlanDrive) => "Planifier le lecteur…",
        (De, PlanDrive) => "Laufwerk planen…",
        (Es, PlanDrive) => "Planificar unidad…",
        (En, WriteDrive) => "Write drive",
        (Fr, WriteDrive) => "Écrire le lecteur",
        (De, WriteDrive) => "Laufwerk schreiben",
        (Es, WriteDrive) => "Escribir unidad",
        (En, ResetDisabled) => "Reset (disabled)",
        (Fr, ResetDisabled) => "Réinitialiser (désactivé)",
        (De, ResetDisabled) => "Zurücksetzen (deaktiviert)",
        (Es, ResetDisabled) => "Restablecer (desactivado)",
        (En, Refresh) => "Refresh",
        (Fr, Refresh) => "Actualiser",
        (De, Refresh) => "Aktualisieren",
        (Es, Refresh) => "Actualizar",
        (En, Close) => "Close",
        (Fr, Close) => "Fermer",
        (De, Close) => "Schließen",
        (Es, Close) => "Cerrar",
        (En, ReadOnlyScan) => {
            "Read-only scan complete. Restore, reset and drive writes are disabled in this build."
        }
        (Fr, ReadOnlyScan) => {
            "Analyse en lecture seule terminée. Restauration, réinitialisation et écriture désactivées."
        }
        (De, ReadOnlyScan) => {
            "Nur-Lese-Prüfung fertig. Wiederherstellung, Zurücksetzen und Schreiben sind deaktiviert."
        }
        (Es, ReadOnlyScan) => {
            "Análisis de solo lectura completo. Restauración, restablecimiento y escritura desactivados."
        }
        (En, SampleData) => {
            "Sample data (--demo): not read from this machine. Destructive actions stay disabled."
        }
        (Fr, SampleData) => {
            "Données d'exemple (--demo) : pas lues sur cette machine. Actions destructives désactivées."
        }
        (De, SampleData) => {
            "Beispieldaten (--demo): nicht von diesem Rechner. Destruktive Aktionen bleiben deaktiviert."
        }
        (Es, SampleData) => {
            "Datos de ejemplo (--demo): no leídos de esta máquina. Acciones destructivas desactivadas."
        }
        (En, AuditEntries) => "audit entries",
        (Fr, AuditEntries) => "entrées d'audit",
        (De, AuditEntries) => "Audit-Einträge",
        (Es, AuditEntries) => "entradas de auditoría",
        (En, Health) => "Recovery health",
        (Fr, Health) => "Santé de la récupération",
        (De, Health) => "Wiederherstellungszustand",
        (Es, Health) => "Salud de recuperación",
        (En, Recommendations) => "Recommendations",
        (Fr, Recommendations) => "Recommandations",
        (De, Recommendations) => "Empfehlungen",
        (Es, Recommendations) => "Recomendaciones",
        (En, RetentionPlan) => "Retention plan",
        (Fr, RetentionPlan) => "Plan de rétention",
        (De, RetentionPlan) => "Aufbewahrungsplan",
        (Es, RetentionPlan) => "Plan de retención",
        (En, ExportInventory) => "Export inventory",
        (Fr, ExportInventory) => "Exporter l'inventaire",
        (De, ExportInventory) => "Inventar exportieren",
        (Es, ExportInventory) => "Exportar inventario",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locale_parse_and_strings() {
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
        for l in [Locale::En, Locale::Fr, Locale::De, Locale::Es] {
            assert!(!tr(l, Key::Points).is_empty());
            assert_eq!(Locale::parse(l.code()), Some(l));
        }
        assert_ne!(tr(Locale::Fr, Key::Reset), tr(Locale::En, Key::Reset));
        // LC_ALL=C/POSIX overrides LANG instead of falling through.
        assert_eq!(
            Locale::from_vars(
                None,
                Some("C.UTF-8"),
                Some("fr_FR.UTF-8"),
                Some("fr_FR.UTF-8")
            ),
            Locale::En
        );
        assert_eq!(
            Locale::from_vars(None, Some("de_DE.UTF-8"), None, Some("fr_FR.UTF-8")),
            Locale::De
        );
        assert_eq!(
            Locale::from_vars(Some("es"), Some("de_DE.UTF-8"), None, None),
            Locale::Es
        );
        assert_eq!(
            Locale::from_vars(Some("bogus"), None, None, Some("fr_FR.UTF-8")),
            Locale::Fr
        );
        // LC_MESSAGES beats LANG; LC_ALL=C beats both.
        assert_eq!(
            Locale::from_vars(None, None, Some("fr_FR.UTF-8"), Some("de_DE.UTF-8")),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_vars(None, Some("C"), Some("fr_FR.UTF-8"), None),
            Locale::En
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_locale_encoding_and_modifier_suffixes() {
        assert_eq!(Locale::parse("fr@euro"), Some(Locale::Fr));
        assert_eq!(Locale::parse("de.UTF-8"), Some(Locale::De));
        assert_eq!(Locale::parse("es_ES.UTF-8@valencia"), Some(Locale::Es));
        assert_eq!(Locale::parse("C.UTF-8"), None);
        assert_eq!(Locale::parse("fr\tevil"), None);
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_locale_shape_not_trailing_junk() {
        // Splitting on the first separator accepted any junk
        // after it: "de-", "de@", "fr-<snowman>" all named a
        // language. Only a well-formed locale shape does.
        for bad in [
            "de-",
            "de_",
            "de@",
            "de.",
            "de..UTF-8",
            "fr-\u{2603}",
            "es_ES@",
            "de_DE.UTF-8@euro@x",
            "de_DE.UTF-8@",
            "fr_FR.UTF-8 ",
            " fr_FR.UTF-8",
        ] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse("es_ES.UTF-8@valencia"), Some(Locale::Es));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
    }
}
