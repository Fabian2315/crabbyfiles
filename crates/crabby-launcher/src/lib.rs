//! Crabby Launcher core: the Crabby suite app registry plus
//! discovered system apps (`.desktop` files, Start Menu
//! entries), pinned / recent / frequent ordering, categories,
//! ranked search, shell-free launch plans, Start-menu style
//! preferences, and a semantic agent API with permissions and
//! audit.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a Start-menu window on the shared Crabby UI engine with
//! switchable Windows-style, Linux-style and Crabby layouts.
//!
//! Honest limits: binary `.lnk` shortcuts are parsed for their
//! target, but only plain local programs are launchable here
//! (documents, batch/installer and network targets, elevation
//! requests and advertised MSI shortcuts are shown with the
//! reason they are not spawned; malformed files are listed by
//! name only), URL shortcuts open through the OS handler rather
//! than a direct spawn, and the agent API is a library facade,
//! not a network endpoint.

pub mod agent;
pub mod discover;
pub mod launch;
pub mod lnk;
pub mod persist;
pub mod ranking;
pub use crabby_suite_ui::png;
pub mod registry;
pub mod start;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, MAX_AUDIT_ENTRIES};
pub use discover::{
    demo_discovered_fixtures, discover_desktop_apps, discover_desktop_in_dirs,
    discover_start_menu_apps, discover_start_menu_in_dirs, exec_argv, lnk_placeholder,
    parse_desktop_entry, parse_lnk_shortcut, parse_shortcut_fixture, parse_url_shortcut,
    split_windows_args, MAX_DISCOVERED_ENTRIES, MAX_DISCOVER_BYTES,
};
pub use launch::{
    execute, live_process_names, plan_for, program_basename, running_ids_from_process_names,
    LaunchOutcome, LaunchPlan, MAX_PLAN_ARGS, MAX_PLAN_ARG_CHARS,
};
pub use lnk::{parse_lnk, LnkShortcut, MAX_LNK_BYTES};
pub use persist::{
    clean_app_id, default_store_path, default_store_path_from, load_prefs, save_prefs,
    LauncherPrefs, StartStyle, MAX_ID_CHARS, MAX_PINS, MAX_STORE_BYTES, MAX_USAGE_ROWS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use ranking::{
    acronym, frecency_boost, frecency_score, fuzzy_subsequence_score, within_one_edit,
};
pub use registry::{
    known_suite_slugs, slugify, suite_entries, AppEntry, AppSource, Category, IconGlyph, Registry,
    Usage, DEFAULT_PINNED,
};
pub use start::{
    letter_index, power_menu, recommended, PinGroup, PowerMenuItem, RecentFile, RecommendedItem,
    RecommendedKind, StartFocus, StartLayout, StartSection,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Canonical invisible/format spoof set (proof94, parity with
/// auth/widgets extended set): Mongolian vowel separators,
/// line/paragraph separators, Hangul/braille fillers, shorthand
/// and musical format controls, tag characters and variation
/// selectors supplement. Every launcher hand-list delegates
/// here so a narrower list cannot split identity/display.
pub(crate) fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

#[cfg(test)]
mod proof94_tests {
    use super::*;
    const EXT: &[char] = &[
        '\u{180b}',
        '\u{180f}',
        '\u{2028}',
        '\u{2029}',
        '\u{115f}',
        '\u{1160}',
        '\u{2800}',
        '\u{3164}',
        '\u{ffa0}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{e0000}',
        '\u{e0002}',
        '\u{e0100}',
    ];
    #[test]
    fn proof94_extended_format_set_everywhere() {
        for c in EXT {
            assert_eq!(clean_app_id(&format!("app{c}x")), None, "id {c:?}");
            assert!(!slugify(&format!("Fire{c}fox")).contains(*c), "slug {c:?}");
            assert!(
                parse_url_shortcut(
                    "[InternetShortcut]\nURL=https://example.com/\n",
                    &format!("Bank{c}login")
                )
                .is_none(),
                "url name {c:?}"
            );
            assert!(
                parse_url_shortcut(
                    &format!("[InternetShortcut]\nURL=https://example.com/{c}\n"),
                    "Bank"
                )
                .is_none(),
                "url {c:?}"
            );
        }
        assert_eq!(slugify("Fire\u{3164}fox"), "fire-fox");
        assert_eq!(acronym("\u{3164}Task Manager"), "tm");
    }
    #[test]
    fn proof94_registry_refuses_format_spoofed_discovered_name() {
        let mut reg = Registry::with_suite();
        let mut e = suite_entries()[0].clone();
        e.id = "discovered:evil".into();
        e.source = AppSource::DesktopFile;
        e.name = "Bank\u{202e}login".into();
        assert_eq!(reg.add_discovered(vec![e]), 0);
        let mut e2 = suite_entries()[0].clone();
        e2.id = "discovered:evil2".into();
        e2.source = AppSource::DesktopFile;
        e2.name = "Crabby\u{180b}Files".into();
        assert_eq!(reg.add_discovered(vec![e2]), 0);
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
}
