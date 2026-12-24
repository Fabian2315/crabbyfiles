//! Operating-system locale detection for Language `/AS`
//! usage applications: the reader locale a document's
//! language-managed layers should follow before the reader
//! types one by hand.
//!
//! Detection reads the POSIX locale environment, which is
//! what Linux and macOS desktop sessions publish and what
//! Windows shells that set `LANG` mimic:
//!
//! - `LC_ALL` wins over everything (and a `C`/`POSIX`
//!   `LC_ALL` means "no reader locale", with no fallback).
//! - Otherwise the GNU gettext `LANGUAGE` priority list
//!   (`fr_CA:fr:en`) wins over `LC_MESSAGES`/`LANG`, except
//!   that `LANGUAGE` is ignored when the effective locale is
//!   `C`/`POSIX`, matching gettext.
//! - Otherwise `LC_MESSAGES`, then `LANG`.
//!
//! POSIX values (`fr_CA.UTF-8`, `de_DE@euro`, `sr_RS@latin`)
//! are converted to the BCP 47-ish tag the layer model
//! matches (`fr-CA`, `de-DE`, `sr-Latn-RS`): encoding and
//! modifier suffixes are dropped, except the `latin` /
//! `cyrillic` script modifiers, which become script
//! subtags. `C`, `POSIX` and empty values mean no reader
//! locale (`None`): language-managed layers then follow the
//! document's `/Preferred` recommendation, exactly as when
//! the reader clears the Language row by hand.
//!
//! Honest limit: this is environment detection only. There
//! is no platform locale API call (no `setlocale`, no
//! `defaults read`, no Win32 `GetUserDefaultLocaleName`) in
//! the pure-Rust reader, so a desktop session that does not
//! publish its locale in the environment is seen as
//! document-default until the reader enters a locale in the
//! Layers panel (which always wins over detection).

use crate::optional_content::parse_layer_language_input;

/// Convert one POSIX locale value to a normalised language
/// tag, or `None` for `C`/`POSIX`/empty/malformed values.
pub fn parse_posix_locale(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    // Split off the @modifier, then the .encoding.
    let (base, modifier) = match value.split_once('@') {
        Some((base, modifier)) => (base, Some(modifier.trim())),
        None => (value, None),
    };
    let base = base.split('.').next().unwrap_or(base).trim();
    if base.is_empty() || base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX") {
        return None;
    }
    let tag = parse_layer_language_input(base).ok()??;
    // Script modifiers are the only ones that change the
    // language tag; @euro and friends are dropped.
    let script = match modifier.map(str::to_ascii_lowercase).as_deref() {
        Some("latin") => Some("Latn"),
        Some("cyrillic") => Some("Cyrl"),
        _ => None,
    };
    match script {
        Some(script) => {
            let mut parts: Vec<&str> = tag.split('-').collect();
            // A script subtag is four letters in second
            // place (sr-Latn-RS): the explicit modifier
            // replaces it instead of stacking a second
            // script (sr-Latn-Latn-RS / sr-Latn-Cyrl-RS).
            let has_script = parts
                .get(1)
                .is_some_and(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_alphabetic()));
            if has_script {
                parts[1] = script;
            } else {
                parts.insert(1, script);
            }
            Some(parts.join("-"))
        }
        None => Some(tag),
    }
}

/// Detect the OS reader locale from an environment lookup
/// (injected so the precedence rules are testable without
/// mutating the process environment). See the module docs
/// for the `LC_ALL` / `LANGUAGE` / `LC_MESSAGES` / `LANG`
/// precedence and the `C`-locale rules.
pub fn detect_os_locale_from(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    let present = |name: &str| get(name).filter(|v| !v.trim().is_empty());
    if let Some(lc_all) = present("LC_ALL") {
        // LC_ALL is absolute: C/POSIX there means no locale,
        // never a fallthrough to LANG.
        return parse_posix_locale(&lc_all);
    }
    // A malformed LC_MESSAGES is not an explicit C locale:
    // it must not block the LANG fallback (or LANGUAGE).
    // An explicit C/POSIX LC_MESSAGES still blocks both.
    let is_c = |v: &str| {
        let base = v.trim().split(['@', '.']).next().unwrap_or("");
        base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX")
    };
    let effective_tag = match present("LC_MESSAGES") {
        Some(v) if is_c(&v) => None,
        Some(v) => {
            parse_posix_locale(&v).or_else(|| present("LANG").and_then(|l| parse_posix_locale(&l)))
        }
        None => present("LANG").and_then(|l| parse_posix_locale(&l)),
    };
    if let Some(language) = present("LANGUAGE") {
        // gettext ignores LANGUAGE under the C locale; an
        // unset effective locale is C, so it is ignored too.
        if effective_tag.is_some() {
            if let Some(tag) = language.split(':').find_map(parse_posix_locale) {
                return Some(tag);
            }
        }
    }
    effective_tag
}

/// Detect the OS reader locale from the process
/// environment. `None` = no reader locale detected
/// (document `/Preferred` language applies).
pub fn detect_os_locale() -> Option<String> {
    detect_os_locale_from(|name| std::env::var(name).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn posix_locale_values_convert_to_language_tags() {
        assert_eq!(parse_posix_locale("fr_CA.UTF-8").as_deref(), Some("fr-CA"));
        assert_eq!(parse_posix_locale("de_DE@euro").as_deref(), Some("de-DE"));
        assert_eq!(
            parse_posix_locale("sr_RS@latin").as_deref(),
            Some("sr-Latn-RS")
        );
        assert_eq!(
            parse_posix_locale("sr_RS.UTF-8@cyrillic").as_deref(),
            Some("sr-Cyrl-RS")
        );
        assert_eq!(parse_posix_locale("en-US").as_deref(), Some("en-US"));
        assert_eq!(
            parse_posix_locale("zh_Hans_CN").as_deref(),
            Some("zh-Hans-CN")
        );
        for none in [
            "",
            "  ",
            "C",
            "C.UTF-8",
            "POSIX",
            "c",
            "not a locale",
            "@euro",
        ] {
            assert_eq!(parse_posix_locale(none), None, "{none:?} is no locale");
        }
    }

    #[test]
    fn os_locale_precedence_follows_posix_and_gettext() {
        // Nothing set: no reader locale.
        assert_eq!(detect_os_locale_from(env(&[])), None);
        // LANG alone, LC_MESSAGES over LANG.
        assert_eq!(
            detect_os_locale_from(env(&[("LANG", "fr_FR.UTF-8")])).as_deref(),
            Some("fr-FR")
        );
        assert_eq!(
            detect_os_locale_from(env(&[
                ("LANG", "fr_FR.UTF-8"),
                ("LC_MESSAGES", "de_DE.UTF-8"),
            ]))
            .as_deref(),
            Some("de-DE")
        );
        // LC_ALL over everything, including LANGUAGE; a C
        // LC_ALL suppresses every fallback.
        assert_eq!(
            detect_os_locale_from(env(&[
                ("LC_ALL", "es_ES.UTF-8"),
                ("LANGUAGE", "fr"),
                ("LANG", "de_DE.UTF-8"),
            ]))
            .as_deref(),
            Some("es-ES")
        );
        assert_eq!(
            detect_os_locale_from(env(&[("LC_ALL", "C"), ("LANG", "fr_FR.UTF-8")])),
            None
        );
        // LANGUAGE priority list wins over LANG, first
        // usable entry; ignored under a C/unset locale.
        assert_eq!(
            detect_os_locale_from(env(
                &[("LANGUAGE", "fr_CA:fr:en"), ("LANG", "en_US.UTF-8"),]
            ))
            .as_deref(),
            Some("fr-CA")
        );
        assert_eq!(
            detect_os_locale_from(env(&[("LANGUAGE", "fr"), ("LANG", "C")])),
            None
        );
        assert_eq!(detect_os_locale_from(env(&[("LANGUAGE", "fr")])), None);
        // Empty values are unset, not a C locale that blocks
        // the next source.
        assert_eq!(
            detect_os_locale_from(env(&[("LC_ALL", ""), ("LANG", "it_IT.UTF-8")])).as_deref(),
            Some("it-IT")
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_script_modifier_does_not_duplicate_script() {
        assert_eq!(
            parse_posix_locale("sr_Latn_RS@latin").as_deref(),
            Some("sr-Latn-RS")
        );
        // An explicit modifier replaces a conflicting
        // script subtag instead of stacking both.
        assert_eq!(
            parse_posix_locale("sr_Cyrl_RS@latin").as_deref(),
            Some("sr-Latn-RS")
        );
        assert_eq!(
            parse_posix_locale("sr_RS@latin").as_deref(),
            Some("sr-Latn-RS")
        );
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_malformed_lc_messages_falls_back_to_lang() {
        let get = |name: &str| match name {
            "LC_MESSAGES" => Some("not a locale".to_string()),
            "LANG" => Some("fr_FR.UTF-8".to_string()),
            "LANGUAGE" => Some("de_DE".to_string()),
            _ => None,
        };
        assert_eq!(detect_os_locale_from(get).as_deref(), Some("de-DE"));
        // An explicit C LC_MESSAGES still blocks fallback.
        let get_c = |name: &str| match name {
            "LC_MESSAGES" => Some("C.UTF-8".to_string()),
            "LANG" => Some("fr_FR.UTF-8".to_string()),
            _ => None,
        };
        assert_eq!(detect_os_locale_from(get_c), None);
    }
}
