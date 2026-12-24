//! Settings deep links: `crabby-settings://<page>` (optionally
//! `crabby-settings://<page>/<row-id>` to focus one row), and
//! the registry/agent-search spelling
//! `settings://<category>/<row-id>` for the same target.
//!
//! This is the contract Crabby Search's settings catalog emits
//! (its `settings:<slug>` items carry the link in preview
//! metadata) and the shell resolves on launch
//! (`--open-settings=<link>` / `--settings-page=<slug>`).
//! Resolution is pure and total: unknown pages, hostile
//! characters, over-long input and extra path segments are
//! rejected with a reason, never guessed. Aliases cover the
//! search catalog slugs (`appearance`, `accounts`, `keyboard`,
//! `search`, `about`, `wallpaper`, `notifications`) beside the
//! sixteen real settings categories, extension-module slugs
//! (`notifications`, `search`, `multitasking`, ...), and core
//! page ids (`system.display`), so every catalog entry lands
//! on a real page — the category the registry actually hosts
//! the module under. A row id is carried through for the
//! settings UI to focus; it is validated as an identifier and
//! never executed or used as a path.

use crate::settings::Category;
use crate::{settings_core, settings_registry};

/// Longest accepted link; anything longer is not a deep link.
pub const MAX_DEEPLINK_CHARS: usize = 256;
/// Longest accepted row id.
pub const MAX_ROW_ID_CHARS: usize = 96;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsDeepLink {
    pub category: Category,
    /// Canonical slug (round-trips through [`Self::to_uri`]).
    pub slug: &'static str,
    /// Optional settings row to focus on open.
    pub row: Option<String>,
}

/// Canonical slug per category (stable public contract).
pub fn category_slug(category: Category) -> &'static str {
    match category {
        Category::Display => "display",
        Category::Sound => "sound",
        Category::Network => "network",
        Category::Power => "power",
        Category::Storage => "storage",
        Category::Bluetooth => "bluetooth",
        Category::Printers => "printers",
        Category::DefaultApps => "default-apps",
        Category::Startup => "startup",
        Category::Personalization => "personalization",
        Category::Gaming => "gaming",
        Category::Users => "users",
        Category::TimeLanguage => "time-language",
        Category::Update => "update",
        Category::Privacy => "privacy",
        Category::Accessibility => "accessibility",
    }
}

/// Every accepted page slug/alias and where it lands. Search
/// catalog slugs are included so no catalog entry is a dead end.
const PAGE_ALIASES: &[(&str, Category)] = &[
    ("display", Category::Display),
    ("sound", Category::Sound),
    ("audio", Category::Sound),
    ("network", Category::Network),
    ("wifi", Category::Network),
    ("wi-fi", Category::Network),
    ("power", Category::Power),
    ("battery", Category::Power),
    ("storage", Category::Storage),
    ("disk", Category::Storage),
    ("bluetooth", Category::Bluetooth),
    ("devices", Category::Bluetooth),
    ("printers", Category::Printers),
    ("printer", Category::Printers),
    ("default-apps", Category::DefaultApps),
    ("apps", Category::DefaultApps),
    ("startup", Category::Startup),
    ("autostart", Category::Startup),
    ("personalization", Category::Personalization),
    ("appearance", Category::Personalization),
    ("wallpaper", Category::Personalization),
    ("theme", Category::Personalization),
    ("gaming", Category::Gaming),
    ("users", Category::Users),
    ("accounts", Category::Users),
    ("account", Category::Users),
    ("time-language", Category::TimeLanguage),
    ("time", Category::TimeLanguage),
    ("language", Category::TimeLanguage),
    ("keyboard", Category::TimeLanguage),
    ("update", Category::Update),
    ("updates", Category::Update),
    ("privacy", Category::Privacy),
    ("security", Category::Privacy),
    ("accessibility", Category::Accessibility),
    // Catalog pages without a dedicated category land where
    // the registry hosts their extension module
    // (notifications under Sound, search under Startup), so a
    // deep link and the panel agree; the module header row is
    // focused by the parser below.
    ("notifications", Category::Sound),
    ("search", Category::Startup),
    ("about", Category::Update),
];

/// Resolve a bare page slug/alias (search catalog form).
pub fn category_for_slug(slug: &str) -> Option<Category> {
    let key = slug.trim().to_ascii_lowercase();
    PAGE_ALIASES
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, cat)| *cat)
        .or_else(|| Category::from_name(&key))
}

fn valid_row_id(row: &str) -> bool {
    !row.is_empty()
        && row.chars().count() <= MAX_ROW_ID_CHARS
        && row
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        && !row.starts_with(['.', ':'])
        && !row.ends_with(['.', ':'])
        && !row.contains("..")
        && !row.contains("::")
}

impl SettingsDeepLink {
    pub fn to_uri(&self) -> String {
        // Re-derive the slug from the category and carry only
        // a valid row (proof21): pub fields let a forged link
        // mint a URI with extra segments/lines that re-parses
        // to a different page.
        let slug = category_slug(self.category);
        match &self.row {
            Some(row) if valid_row_id(row) => format!("crabby-settings://{slug}/{row}"),
            _ => format!("crabby-settings://{slug}"),
        }
    }
}

/// Resolve a page head that is not a category slug/alias: an
/// extension-module slug or a core page id. Returns the host
/// category and the row to focus when the link names no row
/// (the module header, or the page id itself for sibling /
/// locked pages with no extension section).
fn resolve_module_or_core_page(head: &str) -> Option<(Category, Option<String>)> {
    if let Some(page) = settings_core::page_by_id(head) {
        let row = match page.ext_module {
            Some(module) => format!("ext.{module}.__header"),
            None => page.id.to_string(),
        };
        return Some((page.category, Some(row)));
    }
    if let Some(page) = settings_registry::page_for_module(head) {
        return Some((page.category, Some(format!("ext.{}.__header", page.module))));
    }
    None
}

/// Parse a settings deep link in any spelling the shell,
/// registry, or agent search emits:
///
/// - `crabby-settings://<page>[/<row>]` (canonical)
/// - `settings://<category>/<row>` (registry / agent search)
/// - `settings:<slug>` (search item id) and bare slugs
/// - extension-module slugs (`notifications`, `search`,
///   `multitasking`, `config_editor`, ...) with or without a
///   row (`settings://notifications/notifications.dnd`)
/// - core page ids (`system.display`, also as
///   `settings://system.display`)
/// - row ids containing `:` (`startup.entry:foo.desktop`)
pub fn parse_settings_deeplink(raw: &str) -> Result<SettingsDeepLink, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty settings link".into());
    }
    if text.chars().count() > MAX_DEEPLINK_CHARS {
        return Err(format!(
            "settings link longer than {MAX_DEEPLINK_CHARS} chars"
        ));
    }
    if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("settings link contains whitespace or control characters".into());
    }
    // Scheme is case-insensitive (URI rule) and both spellings
    // in circulation resolve: `crabby-settings://` (search
    // catalog / CLI) and `settings://` (the registry's
    // `deep_link` form the shell status line and agent verbs
    // emit), plus the bare `settings:<slug>` item id. Without
    // this a link the shell itself printed was rejected by
    // `--open-settings`.
    let lower = text.to_ascii_lowercase();
    let rest = ["crabby-settings://", "settings://", "settings:"]
        .iter()
        .find(|scheme| lower.starts_with(**scheme))
        .map(|scheme| &text[scheme.len()..])
        .unwrap_or(text);
    if rest.contains(['?', '#', '\\', '@']) {
        return Err("settings link must be crabby-settings://<page>[/<row>]".into());
    }
    let mut parts = rest.split('/');
    // Page heads are identifiers, not display text: module slugs
    // and core page ids are lower-case, so `SETTINGS://Display`,
    // `Multitasking` and `System.Display` must land where their
    // lower-case spellings do instead of resolving the category
    // (via the alias table) but losing the module-header focus,
    // or failing outright for module/core heads. Row ids keep
    // their case: they can carry file names.
    let page_owned = parts.next().unwrap_or("").to_ascii_lowercase();
    let page = page_owned.as_str();
    let row = parts.next();
    if parts.next().is_some() {
        return Err("settings link has too many path segments".into());
    }
    if page.is_empty() {
        return Err("settings link names no page".into());
    }
    // A bare extension row id (`ext.<module>.<row>`, the form
    // search hits carry) resolves through its module.
    if row.is_none() {
        if let Some(category) = settings_registry::category_for_ext_id(page) {
            if !valid_row_id(page) {
                return Err("invalid settings row id in link".into());
            }
            // `ext.<module>` alone means the module header.
            let row_id = if page.matches('.').count() == 1 {
                format!("{page}.__header")
            } else {
                page.to_string()
            };
            return Ok(SettingsDeepLink {
                category,
                slug: category_slug(category),
                row: Some(row_id),
            });
        }
    }
    let (category, default_row) = match category_for_slug(page) {
        // Canonical category slugs name the category alone;
        // alias/module slugs that are also extension modules
        // (notifications, search, apps, accounts, devices...)
        // focus that module's header so the link lands on the
        // section it named, not the top of the category.
        Some(category) => {
            let default_row = if category_slug(category) == page {
                None
            } else {
                settings_registry::page_for_module(page)
                    .filter(|p| p.category == category)
                    .map(|p| format!("ext.{}.__header", p.module))
            };
            (category, default_row)
        }
        None => resolve_module_or_core_page(page)
            .ok_or_else(|| format!("unknown settings page '{page}'"))?,
    };
    let row = match row {
        None => default_row,
        Some(r) if valid_row_id(r) => {
            // `settings://<module>/<native-row>` and the
            // pages-listing form `settings://<cat>/ext.<module>`
            // normalize to the full registry row id.
            // A case variant of the ext. prefix is not a
            // native row either (proof19).
            if r.split('.')
                .next()
                .is_some_and(|seg| seg.eq_ignore_ascii_case("ext") && seg != "ext")
            {
                return Err("settings row belongs to a different category".into());
            }
            // A case variant of a known module/core row is
            // not that row (proof25): the UI row id is the
            // exact spelling, so focus would silently miss.
            if case_variant_known_row(r, category) {
                return Err("settings row belongs to a different category".into());
            }
            if let Some(module) = r.strip_prefix("ext.") {
                // An ext row must name a known module hosted in
                // this link's category (proof14: a display link
                // carrying ext.notifications.* landed on the
                // wrong category, and ext.unknownmodule was
                // accepted as a row).
                let module = module.split('.').next().unwrap_or("");
                // Hosted = registry page in this category, or a
                // core page in this category naming the module
                // (apps.startup hosts ext.apps under Startup).
                let hosted = settings_registry::PAGES
                    .iter()
                    .any(|p| p.module == module && p.category == category)
                    || settings_core::CORE_PAGES
                        .iter()
                        .any(|p| p.ext_module == Some(module) && p.category == category);
                match hosted.then_some(()) {
                    Some(()) => {
                        if r.matches('.').count() == 1 {
                            Some(format!("ext.{module}.__header"))
                        } else {
                            Some(r.to_string())
                        }
                    }
                    _ => return Err("settings row belongs to a different category".into()),
                }
            } else if native_row_crosses_category(r, category) {
                // Bare native row (`notifications.dnd`) naming a
                // module hosted in another category: refuse,
                // exactly as the `ext.*` form does, instead of
                // landing the row on the wrong page (or, under a
                // module head, re-homing it under that module).
                // Unknown prefixes stay plausible rows and parse.
                return Err("settings row belongs to a different category".into());
            } else if settings_registry::page_for_module(page).is_some()
                && category_slug(category) != page
                && !r.starts_with("ext.")
            {
                Some(format!("ext.{page}.{r}"))
            } else {
                Some(r.to_string())
            }
        }
        Some(_) => return Err("invalid settings row id in link".into()),
    };
    // Normalization can lengthen a row (`notifications/<row>`
    // becomes `ext.notifications.<row>`). Re-validate the final
    // form so every accepted link round-trips through `to_uri`:
    // previously a 96-char row under a module head produced a
    // canonical URI that this same parser then rejected.
    if let Some(r) = &row {
        if !valid_row_id(r) {
            return Err("invalid settings row id in link".into());
        }
    }
    Ok(SettingsDeepLink {
        category,
        slug: category_slug(category),
        row,
    })
}

/// Whether `row` is a case variant (not the exact spelling)
/// of a known module prefix or core page id (proof25).
fn case_variant_known_row(row: &str, category: Category) -> bool {
    // Known setting ids in this category, bare or ext.-prefixed.
    let bare = row.strip_prefix("ext.").unwrap_or(row);
    if crate::settings::category_setting_ids(category)
        .iter()
        .any(|id| id.eq_ignore_ascii_case(bare) && *id != bare)
    {
        return true;
    }
    if settings_core::CORE_PAGES
        .iter()
        .any(|p| p.id.eq_ignore_ascii_case(row) && p.id != row)
    {
        return true;
    }
    let Some((prefix, _)) = row.split_once('.') else {
        return false;
    };
    // ext.<module>.<row>: the module segment must be exact.
    let module_seg = if prefix == "ext" {
        row.split('.').nth(1).unwrap_or("")
    } else {
        prefix
    };
    settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(module_seg) && p.module != module_seg)
        || settings_core::CORE_PAGES.iter().any(|p| {
            p.ext_module
                .is_some_and(|m| m.eq_ignore_ascii_case(module_seg) && m != module_seg)
        })
}

/// Whether a bare native row id (`<module>.<row>`) names a
/// known module that is not hosted in `category`. Hosted =
/// a registry page in this category, or a core page in this
/// category naming the module as its extension (the same
/// rule the `ext.*` branch applies). A prefix that names no
/// known module is an unknown-but-plausible row, not a
/// cross-category one.
fn native_row_crosses_category(row: &str, category: Category) -> bool {
    // An exact core page id is hosted by that page's category
    // even when its prefix names a module hosted elsewhere
    // (`devices.printers` is the Printers page; the devices
    // module lives under Bluetooth).
    if let Some(page) = settings_core::CORE_PAGES
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(row))
    {
        return page.category != category;
    }
    let Some((prefix, _)) = row.split_once('.') else {
        return false;
    };
    let known = settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(prefix))
        || settings_core::CORE_PAGES
            .iter()
            .any(|p| p.ext_module.is_some_and(|m| m.eq_ignore_ascii_case(prefix)));
    if !known {
        return false;
    }
    let hosted = settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(prefix) && p.category == category)
        || settings_core::CORE_PAGES.iter().any(|p| {
            p.ext_module.is_some_and(|m| m.eq_ignore_ascii_case(prefix)) && p.category == category
        });
    !hosted
}

/// All canonical links, for help text and catalog checks.
pub fn all_deeplinks() -> Vec<String> {
    Category::ALL
        .iter()
        .map(|c| format!("crabby-settings://{}", category_slug(*c)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_links_round_trip() {
        assert_eq!(all_deeplinks().len(), 16);
        for cat in Category::ALL {
            let link =
                parse_settings_deeplink(&format!("crabby-settings://{}", category_slug(cat)))
                    .unwrap();
            assert_eq!(link.category, cat);
            assert_eq!(
                link.to_uri(),
                format!("crabby-settings://{}", category_slug(cat))
            );
        }
    }

    #[test]
    fn search_catalog_slugs_all_resolve() {
        // Every slug Crabby Search's settings catalog emits.
        for slug in [
            "appearance",
            "wallpaper",
            "display",
            "network",
            "bluetooth",
            "sound",
            "notifications",
            "privacy",
            "accounts",
            "accessibility",
            "keyboard",
            "search",
            "about",
            "power",
            "storage",
            "printers",
            "default-apps",
            "startup",
            "gaming",
            "time-language",
            "update",
        ] {
            let link = parse_settings_deeplink(&format!("settings:{slug}"))
                .unwrap_or_else(|e| panic!("{slug}: {e}"));
            assert!(link.to_uri().starts_with("crabby-settings://"));
        }
        assert_eq!(
            parse_settings_deeplink("crabby-settings://appearance")
                .unwrap()
                .category,
            Category::Personalization
        );
        assert_eq!(
            parse_settings_deeplink("wifi").unwrap().category,
            Category::Network
        );
    }

    #[test]
    fn row_focus_and_hostile_input() {
        let link = parse_settings_deeplink("crabby-settings://display/night-light").unwrap();
        assert_eq!(link.row.as_deref(), Some("night-light"));
        assert_eq!(link.to_uri(), "crabby-settings://display/night-light");
        for bad in [
            "",
            "crabby-settings://",
            "crabby-settings://nope",
            "crabby-settings://display/a/b",
            "crabby-settings://display/../etc",
            "crabby-settings://display?x=1",
            "crabby-settings://display#frag",
            "crabby-settings://dis play",
            "https://example.com/display",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} must fail");
        }
        assert!(parse_settings_deeplink(&"x".repeat(300)).is_err());
    }

    #[test]
    fn registry_and_uppercase_schemes_resolve() {
        // The registry's deep_link form and URI case-insensitive
        // schemes must land on the same page as the canonical
        // crabby-settings:// form.
        for link in [
            "settings://display/display.brightness",
            "SETTINGS://Display/display.brightness",
            "Crabby-Settings://display/display.brightness",
            "settings:display",
        ] {
            let parsed = parse_settings_deeplink(link).unwrap_or_else(|e| panic!("{link}: {e}"));
            assert_eq!(parsed.category, Category::Display, "{link}");
        }
        assert_eq!(
            parse_settings_deeplink("settings://display/display.brightness")
                .unwrap()
                .row
                .as_deref(),
            Some("display.brightness")
        );
        for bad in [
            "settings://display/.hidden",
            "settings://display/trail.",
            "settings://display/a..b",
            "settings://display/%2e%2e",
            "crabby-settings://display\\brightness",
            "crabby-settings://display@evil",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} must fail");
        }
    }

    #[test]
    fn chunk3_registry_and_agent_spellings_round_trip() {
        // settings://<category>/<row> as the registry and agent
        // search emit it, including colon row ids.
        let link = parse_settings_deeplink("settings://display/display.brightness").unwrap();
        assert_eq!(link.category, Category::Display);
        assert_eq!(link.row.as_deref(), Some("display.brightness"));
        let link = parse_settings_deeplink("settings://startup/startup.entry:foo.desktop").unwrap();
        assert_eq!(link.category, Category::Startup);
        assert_eq!(link.row.as_deref(), Some("startup.entry:foo.desktop"));
        // Round-trip: canonical URI parses back to the same link.
        for raw in [
            "settings://display/ext.display.__header",
            "crabby-settings://sound/ext.notifications.__header",
            "settings://startup/startup.entry:foo.desktop",
        ] {
            let link = parse_settings_deeplink(raw).unwrap();
            assert_eq!(
                parse_settings_deeplink(&link.to_uri()).unwrap(),
                link,
                "{raw}"
            );
        }
        // Every registry deep link parses and lands on its own
        // category (the unification invariant).
        for page in settings_registry::PAGES {
            let raw = settings_registry::deep_link(
                page.category,
                &format!("ext.{}.__header", page.module),
            );
            let link = parse_settings_deeplink(&raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(link.category, page.category, "{raw}");
            assert_eq!(
                link.row.as_deref(),
                Some(format!("ext.{}.__header", page.module).as_str()),
                "{raw}"
            );
        }
        // Every core page deep link parses to its host category.
        for page in settings_core::CORE_PAGES {
            let raw = settings_core::deep_link(page);
            let link = parse_settings_deeplink(&raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(link.category, page.category, "{raw}");
        }
    }

    #[test]
    fn chunk3_module_slugs_core_ids_and_alias_agreement() {
        // Aliases agree with registry hosting.
        let n = parse_settings_deeplink("notifications").unwrap();
        assert_eq!(n.category, Category::Sound);
        assert_eq!(n.row.as_deref(), Some("ext.notifications.__header"));
        let s = parse_settings_deeplink("settings://search").unwrap();
        assert_eq!(s.category, Category::Startup);
        assert_eq!(s.row.as_deref(), Some("ext.search.__header"));
        // Extension-module slugs, bare and with a native row.
        let m = parse_settings_deeplink("multitasking").unwrap();
        assert_eq!(m.category, Category::Personalization);
        assert_eq!(m.row.as_deref(), Some("ext.multitasking.__header"));
        let m = parse_settings_deeplink("settings://notifications/notifications.dnd").unwrap();
        assert_eq!(m.category, Category::Sound);
        assert_eq!(
            m.row.as_deref(),
            Some("ext.notifications.notifications.dnd")
        );
        let c = parse_settings_deeplink("config_editor").unwrap();
        assert_eq!(c.category, Category::Update);
        // Core page ids, bare and in URI form.
        for raw in [
            "system.display",
            "settings://system.display",
            "crabby-settings://system.display",
        ] {
            let link = parse_settings_deeplink(raw).unwrap();
            assert_eq!(link.category, Category::Display, "{raw}");
            assert_eq!(link.row.as_deref(), Some("ext.display.__header"), "{raw}");
        }
        let sib = parse_settings_deeplink("devices.device-manager").unwrap();
        assert_eq!(sib.category, Category::Bluetooth);
        assert_eq!(sib.row.as_deref(), Some("devices.device-manager"));
        // Bare ext row id and module-only ext form.
        let e = parse_settings_deeplink("ext.privacy_security.privacy.location").unwrap();
        assert_eq!(e.category, Category::Privacy);
        let e = parse_settings_deeplink("settings://display/ext.display").unwrap();
        assert_eq!(e.row.as_deref(), Some("ext.display.__header"));
        // Hostile row ids still refused.
        for bad in [
            "settings://display/:evil",
            "settings://display/evil:",
            "settings://display/a::b",
            "settings://display/..",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn case_insensitive_heads_and_round_trip_row_bound() {
        // Module/core heads resolve in any case, with focus.
        let m = parse_settings_deeplink("MULTITASKING").unwrap();
        assert_eq!(m.row.as_deref(), Some("ext.multitasking.__header"));
        let c = parse_settings_deeplink("settings://System.Display").unwrap();
        assert_eq!(c.category, Category::Display);
        let d = parse_settings_deeplink("SETTINGS://DISPLAY").unwrap();
        assert_eq!(d.category, Category::Display);
        assert_eq!(d.row, None);
        // A row that only exceeds the bound after module
        // normalization is rejected up front, so every accepted
        // link round-trips through to_uri.
        let long_row = "a".repeat(MAX_ROW_ID_CHARS);
        assert!(parse_settings_deeplink(&format!("settings://notifications/{long_row}")).is_err());
        let ok_row = "a".repeat(MAX_ROW_ID_CHARS - "ext.notifications.".len());
        let link = parse_settings_deeplink(&format!("settings://notifications/{ok_row}")).unwrap();
        assert_eq!(parse_settings_deeplink(&link.to_uri()).unwrap(), link);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_ext_row_must_belong_to_link_category() {
        for link in [
            "crabby-settings://display/ext.notifications.dnd",
            "crabby-settings://display/ext.unknownmodule.dnd",
            "crabby-settings://display/ext.unknownmodule",
        ] {
            assert!(
                parse_settings_deeplink(link).is_err(),
                "{link} accepted: {:?}",
                parse_settings_deeplink(link)
            );
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_cross_category_native_rows_refused() {
        // Positive control: notifications is hosted under Sound
        // in the registry, so its native row resolves there.
        let ok = parse_settings_deeplink("settings://sound/notifications.dnd")
            .expect("hosted native row must parse");
        assert_eq!(ok.category, Category::Sound);
        // Native rows naming a module hosted in another
        // category must not land on the wrong page (the ext.*
        // form already refuses this; the bare form must too).
        for link in [
            "crabby-settings://display/notifications.dnd",
            "settings://notifications/display.brightness",
        ] {
            assert!(
                parse_settings_deeplink(link).is_err(),
                "{link} accepted: {:?}",
                parse_settings_deeplink(link)
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_deeplink_ext_case_variant_does_not_cross_category() {
        // Lowercase ext.notifications.* on Display is
        // refused; the EXT. case variant landed the row on
        // the wrong category.
        assert!(
            parse_settings_deeplink("settings://display/EXT.notifications.dnd").is_err(),
            "EXT. row crossed category"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_forged_link_to_uri_cannot_inject_segments() {
        let forged = SettingsDeepLink {
            category: Category::Display,
            slug: "display/../../privacy",
            row: Some("x\nsettings://privacy".into()),
        };
        let uri = forged.to_uri();
        let back = parse_settings_deeplink(&uri);
        assert!(
            back.is_err() || back.unwrap().category == Category::Display,
            "forged link URI re-parsed to another page: {uri:?}"
        );
        assert!(!uri.contains('\n'), "forged row injected a line: {uri:?}");
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_case_variant_known_row_refused() {
        assert!(parse_settings_deeplink("settings://sound/Notifications.DND").is_err());
        assert!(parse_settings_deeplink("crabby-settings://sound/ext.notifications.DND").is_err());
        assert!(parse_settings_deeplink("settings://notifications/Notifications.DND").is_err());
        // Exact spellings still parse.
        assert!(
            parse_settings_deeplink("settings://sound/notifications.dnd").is_ok()
                || parse_settings_deeplink("settings://notifications/notifications.dnd").is_ok()
        );
    }
}
