//! Internationalization basics: locale tags with fallback, message
//! catalogs with named placeholders, CLDR-style plural rules, per-locale
//! number/date formatting, and RTL detection. Std only, no external data
//! files: the handful of locales we ship rules for are baked in, and
//! unknown locales degrade gracefully to English conventions.

use std::collections::HashMap;

/// A parsed BCP-47-ish locale tag: `language[-script][-region]`,
/// e.g. `en`, `en-US`, `pt-BR`, `zh-Hans-CN`. Underscores are accepted
/// (`en_US`) since that is what POSIX `LANG` uses.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Locale {
    pub language: String,
    pub script: Option<String>,
    pub region: Option<String>,
}

impl Locale {
    pub fn parse(tag: &str) -> Locale {
        parse_locale(tag).unwrap_or_else(|| Locale {
            language: "en".to_string(),
            script: None,
            region: None,
        })
    }

    pub fn english() -> Locale {
        Locale::parse("en")
    }

    /// Language subtag canonicalized for matching: public fields
    /// may hold un-normalized values (`"DE"`, `"de-DE"`).
    fn canonical_language(&self) -> String {
        // Public fields may hold spoofed fragments; only a real
        // 2..=8-letter language survives, else English.
        let lang = primary_language(&self.language);
        if (2..=8).contains(&lang.len()) && lang.bytes().all(|b| b.is_ascii_alphabetic()) {
            lang
        } else {
            "en".to_string()
        }
    }

    fn canonical_script(&self) -> Option<String> {
        // No padding repair: a padded script field is a spoofed
        // fragment, not a script identity.
        let s = self.script.as_ref()?;
        if s.len() != 4 || !s.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        let mut out = s.to_ascii_lowercase();
        out[..1].make_ascii_uppercase();
        Some(out)
    }

    fn canonical_region(&self) -> Option<String> {
        let r = self.region.as_ref()?;
        let ok = (r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()))
            || (r.len() == 3 && r.bytes().all(|b| b.is_ascii_digit()));
        ok.then(|| r.to_ascii_uppercase())
    }

    /// Canonical tag, e.g. `zh-Hans-CN`.
    pub fn tag(&self) -> String {
        let mut out = self.canonical_language();
        if let Some(s) = self.canonical_script() {
            if !s.is_empty() {
                out.push('-');
                out.push_str(&s);
            }
        }
        if let Some(r) = self.canonical_region() {
            if !r.is_empty() {
                out.push('-');
                out.push_str(&r);
            }
        }
        out
    }

    /// Fallback chain from most to least specific, always ending in `en`:
    /// `pt-BR -> [pt-BR, pt, en]`, `zh-Hans-CN -> [zh-Hans-CN, zh-Hans, zh, en]`.
    pub fn fallback_chain(&self) -> Vec<String> {
        let language = self.canonical_language();
        let mut chain = vec![self.tag()];
        if self.canonical_region().is_some() {
            let mut l = self.clone();
            l.region = None;
            chain.push(l.tag());
        }
        if self.canonical_script().is_some() {
            chain.push(language.clone());
        }
        if language != "en" {
            chain.push("en".to_string());
        }
        chain.retain(|t| !t.is_empty());
        chain.dedup();
        chain
    }

    pub fn is_rtl(&self) -> bool {
        // Script wins over language: az-Arab is RTL, ar-Latn is not.
        match self.canonical_script().as_deref() {
            Some("Arab" | "Hebr" | "Thaa" | "Syrc" | "Nkoo" | "Mand" | "Samr" | "Adlm") => true,
            Some("Latn" | "Cyrl" | "Grek" | "Armn" | "Geor") => false,
            _ => is_rtl_language(&self.language),
        }
    }

    pub fn direction(&self) -> Direction {
        if self.is_rtl() {
            Direction::Rtl
        } else {
            Direction::Ltr
        }
    }
}

/// Primary language subtag, canonicalized: `"fr-FR"`, `"FR"` and
/// `"fr_FR.UTF-8"` all name the same language rules.
fn primary_language(language: &str) -> String {
    language
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .split(['-', '_', '.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Strict locale parse: `None` for empty/invalid/conflicting tags.
/// [`Locale::parse`] degrades those wholly to English (retaining a
/// script/region fragment of a nonsense tag, or letting the first
/// of two conflicting scripts/regions win, fabricates a locale the
/// input never named); catalog writes use this directly so an
/// invalid locale cannot pollute the English catalog. POSIX
/// `C`/`POSIX` are valid and name English.
fn parse_locale(tag: &str) -> Option<Locale> {
    // POSIX forms: en_US.UTF-8, de_DE@euro, sr_RS@latin, C, POSIX.
    // ASCII padding only: Unicode whitespace is not tag padding.
    let tag = tag.trim_matches(|c: char| c.is_ascii_whitespace());
    if tag.is_empty() {
        return None;
    }
    let (tag, modifier) = match tag.split_once('@') {
        Some((t, m)) => {
            // One modifier only, a plain token: trailing junk
            // after a dot is not silently discarded.
            if m.is_empty()
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            (t, Some(m))
        }
        None => (tag, None),
    };
    // Encoding suffix (en_US.UTF-8) must be a plain token too.
    let tag = match tag.split_once('.') {
        Some((t, encoding)) => {
            if encoding.is_empty()
                || !encoding
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            t
        }
        None => tag,
    };
    if tag.len() > 128 {
        return None;
    }
    // BCP-47 '-' and POSIX '_' separators do not mix in one tag
    // ("zh_Hans-CN" names no canonical locale).
    if tag.contains('-') && tag.contains('_') {
        return None;
    }
    if tag.eq_ignore_ascii_case("c") || tag.eq_ignore_ascii_case("posix") {
        return Some(Locale {
            language: "en".to_string(),
            script: None,
            region: None,
        });
    }
    // No empty subtags: "de--DE" / "-de" / "de-" are malformed,
    // not spellings of de-DE/de.
    let parts: Vec<&str> = tag.split(['-', '_']).collect();
    if parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let raw_language = parts[0];
    // Language subtag: 2-8 ASCII letters; anything else (digits,
    // punctuation, a bare region) is invalid as a whole.
    if !(2..=8).contains(&raw_language.len())
        || !raw_language.chars().all(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    let language = raw_language.to_ascii_lowercase();
    let mut script: Option<String> = None;
    let mut region: Option<String> = None;
    let mut extlang_seen = false;
    let mut variants: Vec<String> = Vec::new();
    let mut extensions_seen: Vec<u8> = Vec::new();
    let mut idx = 1;
    while idx < parts.len() {
        let part = parts[idx];
        idx += 1;
        let alpha = part.chars().all(|c| c.is_ascii_alphabetic());
        let alnum = part.chars().all(|c| c.is_ascii_alphanumeric());
        if part.len() == 1 && alnum {
            // Extension/private-use singleton (u, x, a, ...):
            // everything after it is extension data, never a
            // script/region this parser may claim -- but it must
            // still be well-formed: at least one 2..=8 alnum
            // subtag, no duplicate singleton.
            let singleton = part.as_bytes()[0].to_ascii_lowercase();
            if extensions_seen.contains(&singleton) {
                return None;
            }
            extensions_seen.push(singleton);
            let mut subtags = 0;
            while idx < parts.len() && parts[idx].len() != 1 {
                let sub = parts[idx];
                if !(2..=8).contains(&sub.len()) || !sub.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return None;
                }
                subtags += 1;
                idx += 1;
            }
            if subtags == 0 {
                return None;
            }
            // Re-enter the loop at the next singleton, if any;
            // extension data after private-use (x) ends the tag.
            if singleton == b'x' {
                if idx < parts.len() {
                    return None;
                }
                break;
            }
            continue;
        } else if part.len() == 4 && alpha {
            // Script: exactly one, before region/variants.
            if script.is_some() || region.is_some() || !variants.is_empty() {
                return None;
            }
            let mut s = part.to_ascii_lowercase();
            s[..1].make_ascii_uppercase();
            script = Some(s);
        } else if (part.len() == 2 && alpha)
            || (part.len() == 3 && part.chars().all(|c| c.is_ascii_digit()))
        {
            // Region: exactly one, before variants.
            if region.is_some() || !variants.is_empty() {
                return None;
            }
            region = Some(part.to_ascii_uppercase());
        } else if part.len() == 3 && alpha {
            // Extlang: at most one, before script/region/variants.
            if extlang_seen || script.is_some() || region.is_some() || !variants.is_empty() {
                return None;
            }
            extlang_seen = true;
        } else if alnum
            && ((5..=8).contains(&part.len())
                || (part.len() == 4 && part.as_bytes()[0].is_ascii_digit()))
        {
            // Variant (1901, posix, ...): accepted and ignored,
            // but a duplicate variant is a conflicting tag.
            let variant = part.to_ascii_lowercase();
            if variants.contains(&variant) {
                return None;
            }
            variants.push(variant);
        } else {
            return None;
        }
    }
    // A POSIX script modifier must agree with an explicit script.
    let modifier_script = match modifier.map(|m| m.to_ascii_lowercase()).as_deref() {
        Some("latin") => Some("Latn"),
        Some("cyrillic") => Some("Cyrl"),
        _ => None,
    };
    if let Some(modifier_script) = modifier_script {
        match &script {
            Some(explicit) if explicit != modifier_script => return None,
            Some(_) => {}
            None => script = Some(modifier_script.to_string()),
        }
    }
    Some(Locale {
        language,
        script,
        region,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Ltr,
    Rtl,
}

/// Languages written right-to-left (ISO 639 primary subtags).
pub fn is_rtl_language(language: &str) -> bool {
    matches!(
        primary_language(language).as_str(),
        "ar" | "arc"
            | "ckb"
            | "dv"
            | "fa"
            | "ha"
            | "he"
            | "iw"
            | "khw"
            | "ks"
            | "ku"
            | "ps"
            | "sd"
            | "ug"
            | "ur"
            | "yi"
            | "nqo"
            | "rhg"
            | "prs"
            | "mzn"
            | "glk"
            | "lrc"
            | "azb"
    )
}

// ---------- Plural rules (CLDR cardinal categories) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl PluralCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            PluralCategory::Zero => "zero",
            PluralCategory::One => "one",
            PluralCategory::Two => "two",
            PluralCategory::Few => "few",
            PluralCategory::Many => "many",
            PluralCategory::Other => "other",
        }
    }
}

/// CLDR cardinal plural category for `count` in `language`.
/// Covers the shipped catalog languages plus the common CLDR
/// families (no-plural, one/other, Slavic few/many, Polish,
/// Czech/Slovak, Lithuanian, Latvian, Romanian, Hebrew, Hindi,
/// Italian/Spanish millions); unknown languages use the English
/// rule. Rules follow CLDR cardinal definitions for integer
/// counts, with non-integers falling to `other` where CLDR says so.
pub fn plural_category(language: &str, count: f64) -> PluralCategory {
    use PluralCategory::*;
    if !count.is_finite() {
        return Other;
    }
    let n = count.abs();
    // Digit rules use f64 remainders, exact for integer-valued f64
    // at any magnitude; a saturating i64 cast would give wrong last
    // digits past i64::MAX. `i` is only for small comparisons.
    let i = n.trunc() as i64;
    let is_int = n.fract() == 0.0;
    let mod10 = (n % 10.0) as i64;
    let mod100 = (n % 100.0) as i64;
    match primary_language(language).as_str() {
        // No-plural languages: always other.
        "ja" | "zh" | "ko" | "vi" | "th" | "id" | "ms" | "lo" | "km" | "my" | "bo" | "dz"
        | "jv" | "su" | "yo" | "ig" => Other,
        // French/Portuguese family: i = 0,1 is "one".
        "fr" | "pt" | "am" | "zu" | "ak" | "ln" | "mg" | "ti" | "wa" => {
            // CLDR: one when i = 0,1 (so 1.5 is "one" in French).
            if i == 0 || i == 1 {
                One
            } else {
                Other
            }
        }
        // Hindi family + Persian: one when i = 0 or n = 1 exactly
        // (1.5 is "other", unlike French).
        "hi" | "bn" | "gu" | "kn" | "mr" | "pa" | "ta" | "te" | "as" | "or" | "ml" | "fa" => {
            if i == 0 || n == 1.0 {
                One
            } else {
                Other
            }
        }
        // Spanish/Italian/Catalan: 1 is one; exact millions are many.
        "es" | "it" | "ca" => {
            if n == 1.0 {
                One
            } else if is_int && i != 0 && n % 1_000_000.0 == 0.0 {
                Many
            } else {
                Other
            }
        }
        // Polish: one / few (2-4, not 12-14) / many.
        "pl" => {
            if !is_int {
                return Other;
            }
            if i == 1 {
                One
            } else if (2..=4).contains(&mod10) && !(12..=14).contains(&mod100) {
                Few
            } else if i != 1
                && ((0..=1).contains(&mod10)
                    || (5..=9).contains(&mod10)
                    || (12..=14).contains(&mod100))
            {
                Many
            } else {
                Other
            }
        }
        // Czech/Slovak: one / few (2-4) / many (non-integers).
        "cs" | "sk" => {
            if !is_int {
                Many
            } else if i == 1 {
                One
            } else if (2..=4).contains(&i) {
                Few
            } else {
                Other
            }
        }
        // Lithuanian: one (ends 1, not 11) / few (ends 2-9, not
        // 12-19) / many (non-integers).
        "lt" => {
            if !is_int {
                return Many;
            }
            if mod10 == 1 && !(11..=19).contains(&mod100) {
                One
            } else if (2..=9).contains(&mod10) && !(11..=19).contains(&mod100) {
                Few
            } else {
                Other
            }
        }
        // Latvian: zero (ends 0 or 11-19) / one (ends 1, not 11).
        "lv" => {
            if !is_int {
                return Other;
            }
            if mod10 == 0 || (11..=19).contains(&mod100) {
                Zero
            } else if mod10 == 1 && mod100 != 11 {
                One
            } else {
                Other
            }
        }
        // Romanian/Moldovan: one / few (0 or ends 1-19) / other.
        "ro" | "mo" => {
            if !is_int {
                return Few;
            }
            if i == 1 {
                One
            } else if i == 0 || (1..=19).contains(&mod100) {
                Few
            } else {
                Other
            }
        }
        // Hebrew: one / two / many (multiples of 10 above 10).
        "he" | "iw" => {
            if n == 1.0 {
                One
            } else if n == 2.0 {
                Two
            } else if is_int && n > 10.0 && mod10 == 0 {
                Many
            } else {
                Other
            }
        }
        // Slovenian: one / two / few (3-4 endings) / other.
        "sl" => {
            if !is_int {
                return Other;
            }
            match mod100 {
                1 => One,
                2 => Two,
                3 | 4 => Few,
                _ => Other,
            }
        }
        // Croatian/Serbian/Bosnian: like Russian but non-integers
        // with a 2-4 fraction digit are few; integers follow ru.
        "hr" | "sr" | "bs" | "sh" => {
            if !is_int {
                let frac10 = ((n * 10.0).round() as i64) % 10;
                return if (2..=4).contains(&frac10) {
                    Few
                } else {
                    Other
                };
            }
            if mod10 == 1 && mod100 != 11 {
                One
            } else if (2..=4).contains(&mod10) && !(12..=14).contains(&mod100) {
                Few
            } else {
                Other
            }
        }
        // Russian/Ukrainian/Belarusian: one/few/many by last digits.
        "ru" | "uk" | "be" => {
            if !is_int {
                return Other;
            }
            if mod10 == 1 && mod100 != 11 {
                One
            } else if (2..=4).contains(&mod10) && !(12..=14).contains(&mod100) {
                Few
            } else if mod10 == 0 || (5..=9).contains(&mod10) || (11..=14).contains(&mod100) {
                Many
            } else {
                Other
            }
        }
        // Arabic: the full six-category system.
        "ar" => {
            if n == 0.0 {
                Zero
            } else if n == 1.0 {
                One
            } else if n == 2.0 {
                Two
            } else if is_int {
                if (3..=10).contains(&mod100) {
                    Few
                } else if (11..=99).contains(&mod100) {
                    Many
                } else {
                    Other
                }
            } else {
                Other
            }
        }
        // English, German, Dutch, Italian, ...: 1 is one.
        _ => {
            if n == 1.0 {
                One
            } else {
                Other
            }
        }
    }
}

// ---------- Message catalog ----------

/// Translated strings keyed by locale tag, then message key.
/// Templates use `{name}` placeholders; `{{` and `}}` escape braces.
#[derive(Clone, Debug, Default)]
pub struct MessageCatalog {
    default_locale: String,
    messages: HashMap<String, HashMap<String, String>>,
}

impl MessageCatalog {
    pub fn new(default_locale: &str) -> Self {
        MessageCatalog {
            default_locale: Locale::parse(default_locale).tag(),
            messages: HashMap::new(),
        }
    }

    pub fn add(&mut self, locale: &str, key: &str, template: &str) {
        // An invalid locale must not write into the English
        // catalog (Locale::parse's degradation), and an
        // empty/whitespace/invisible key can never be addressed
        // distinctly from a missing message.
        let Some(locale) = parse_locale(locale) else {
            return;
        };
        if !valid_message_key(key) {
            return;
        }
        self.messages
            .entry(locale.tag())
            .or_default()
            .insert(key.to_string(), template.to_string());
    }

    /// Add a pluralized message: stored under `key.<category>`.
    pub fn add_plural(
        &mut self,
        locale: &str,
        key: &str,
        category: PluralCategory,
        template: &str,
    ) {
        if valid_message_key(key) {
            self.add(locale, &format!("{key}.{}", category.as_str()), template);
        }
    }

    fn lookup(&self, locale: &Locale, key: &str) -> Option<&str> {
        for tag in locale.fallback_chain() {
            if let Some(template) = self.messages.get(&tag).and_then(|m| m.get(key)) {
                return Some(template);
            }
        }
        self.messages
            .get(&self.default_locale)
            .and_then(|m| m.get(key))
            .map(String::as_str)
    }

    /// Format `key` for `locale`, substituting `{name}` from `args`.
    /// Falls back through the locale chain, then the default locale,
    /// then returns the key itself so missing strings are visible.
    pub fn format(&self, locale: &Locale, key: &str, args: &[(&str, &str)]) -> String {
        match self.lookup(locale, key) {
            Some(template) => render_template(template, args),
            None => key.to_string(),
        }
    }

    /// Plural-aware format: picks `key.<category>` for `count`
    /// (falling back to `key.other`, then `key`), and provides a
    /// locale-formatted `{count}` placeholder automatically.
    pub fn format_plural(
        &self,
        locale: &Locale,
        key: &str,
        count: f64,
        args: &[(&str, &str)],
    ) -> String {
        let category = plural_category(&locale.language, count);
        let count_str = format_number(locale, count, 0);
        let mut all_args: Vec<(&str, &str)> = vec![("count", count_str.as_str())];
        all_args.extend_from_slice(args);
        for candidate in [
            format!("{key}.{}", category.as_str()),
            format!("{key}.other"),
            key.to_string(),
        ] {
            if let Some(template) = self.lookup(locale, &candidate) {
                return render_template(template, &all_args);
            }
        }
        key.to_string()
    }

    pub fn contains(&self, locale: &Locale, key: &str) -> bool {
        self.lookup(locale, key).is_some()
    }
    /// Message keys for one exact locale tag, sorted.
    pub fn keys(&self, locale: &str) -> Vec<String> {
        let Some(locale) = parse_locale(locale) else {
            return Vec::new();
        };
        let mut keys: Vec<String> = self
            .messages
            .get(&locale.tag())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        keys.sort();
        keys
    }
    pub fn remove(&mut self, locale: &str, key: &str) -> bool {
        let Some(locale) = parse_locale(locale) else {
            return false;
        };
        self.messages
            .get_mut(&locale.tag())
            .map_or(false, |m| m.remove(key).is_some())
    }
    pub fn locales(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.messages.keys().cloned().collect();
        tags.sort();
        tags
    }
}

fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

fn valid_message_key(key: &str) -> bool {
    // No control/format characters anywhere in the key: a
    // trailing zero-width char is a second, visually identical
    // identity for the same message.
    !key.is_empty()
        && key.len() <= 256
        && key.trim() == key
        && key.chars().any(|c| !c.is_whitespace())
        && !key.chars().any(|c| c.is_control() || is_format_char(c))
}

fn render_template(template: &str, args: &[(&str, &str)]) -> String {
    // Bounded expansion: a template repeating one placeholder
    // over a huge argument must not allocate without limit.
    const MAX_RENDERED: usize = 64 * 1024;
    let mut out = String::with_capacity(template.len().min(MAX_RENDERED));
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut name = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    name.push(c);
                }
                if closed
                    && !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                {
                    match args.iter().find(|(k, _)| *k == name) {
                        Some((_, value)) => out.push_str(value),
                        None => {
                            out.push('{');
                            out.push_str(&name);
                            out.push('}');
                        }
                    }
                } else {
                    out.push('{');
                    out.push_str(&name);
                    if closed {
                        out.push('}');
                    }
                }
            }
            _ => out.push(c),
        }
        if out.len() > MAX_RENDERED {
            break;
        }
    }
    if out.len() > MAX_RENDERED {
        let mut cut = MAX_RENDERED;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str(" [truncated]");
    }
    out
}

// ---------- Number formatting ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Grouping {
    /// 1,234,567
    Western,
    /// Indian system: 12,34,567 (lakh/crore grouping).
    Indian,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Digits {
    Latin,
    /// Arabic-Indic ٠١٢ (ar).
    ArabicIndic,
    /// Extended Arabic-Indic ۰۱۲ (fa, ur, ps).
    ExtendedArabicIndic,
}

struct NumberStyle {
    group: &'static str,
    decimal: &'static str,
    grouping: Grouping,
    digits: Digits,
}

fn number_style(locale: &Locale) -> NumberStyle {
    use Digits::*;
    use Grouping::*;
    let style = |group, decimal, grouping, digits| NumberStyle {
        group,
        decimal,
        grouping,
        digits,
    };
    match locale.canonical_language().as_str() {
        "de" | "es" | "it" | "nl" | "pt" | "da" | "id" | "tr" | "vi" | "el" | "hr" | "sr"
        | "bs" | "sl" | "ro" | "lt" => style(".", ",", Western, Latin),
        "fr" => style("\u{202f}", ",", Western, Latin),
        "ru" | "uk" | "pl" | "cs" | "sk" | "sv" | "fi" | "nb" | "nn" | "no" | "et" | "lv"
        | "hu" | "bg" | "mk" | "be" | "kk" | "uz" => style("\u{00a0}", ",", Western, Latin),
        "ar" => style("\u{066c}", "\u{066b}", Western, ArabicIndic),
        "fa" | "ur" | "ps" => style("\u{066c}", "\u{066b}", Western, ExtendedArabicIndic),
        // Indian numbering system grouping (hi-IN and friends).
        "hi" | "bn" | "ta" | "te" | "mr" | "gu" | "pa" | "kn" | "ml" | "or" | "as" | "ne" => {
            style(",", ".", Indian, Latin)
        }
        // en, ja, zh, ko, he and everything else: 1,234.56
        _ => style(",", ".", Western, Latin),
    }
}

fn shape_digits(s: &str, digits: Digits) -> String {
    let base = match digits {
        Digits::Latin => return s.to_string(),
        Digits::ArabicIndic => 0x0660,
        Digits::ExtendedArabicIndic => 0x06F0,
    };
    s.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                char::from_u32(base + (c as u32 - '0' as u32)).unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}

fn group_integer(int_part: &str, style: &NumberStyle) -> String {
    let mut grouped = String::new();
    let len = int_part.len();
    for (idx, c) in int_part.chars().enumerate() {
        let from_right = len - idx;
        let boundary = match style.grouping {
            Grouping::Western => idx > 0 && from_right % 3 == 0,
            // Last group of 3, then groups of 2: 12,34,567.
            Grouping::Indian => {
                idx > 0 && (from_right == 3 || (from_right > 3 && (from_right - 3) % 2 == 0))
            }
        };
        if boundary {
            grouped.push_str(style.group);
        }
        grouped.push(c);
    }
    grouped
}

/// Format with thousands grouping and exactly `decimals` fraction digits,
/// using the locale's separators (and Arabic-Indic digits for `ar`).
pub fn format_number(locale: &Locale, value: f64, decimals: usize) -> String {
    // Cap fraction digits: an unbounded `decimals` from hostile
    // settings would force a giant allocation.
    let decimals = decimals.min(100);
    let style = number_style(locale);
    if !value.is_finite() {
        return if value.is_nan() {
            "NaN".to_string()
        } else if value > 0.0 {
            "\u{221e}".to_string()
        } else {
            "-\u{221e}".to_string()
        };
    }
    let rendered = format!("{:.*}", decimals, value.abs());
    // Suppress "-0" when the rounded magnitude is zero.
    let negative = value < 0.0 && rendered.chars().any(|c| ('1'..='9').contains(&c));
    let (int_part, frac_part) = match rendered.split_once('.') {
        Some((i, f)) => (i.to_string(), Some(f.to_string())),
        None => (rendered, None),
    };
    let grouped = group_integer(&int_part, &style);
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.push_str(&grouped);
    if let Some(frac) = frac_part {
        out.push_str(style.decimal);
        out.push_str(&frac);
    }
    shape_digits(&out, style.digits)
}

pub fn format_integer(locale: &Locale, value: i64) -> String {
    // Exact path: routing through f64 loses digits past 2^53.
    let style = number_style(locale);
    let digits = value.unsigned_abs().to_string();
    let mut out = String::new();
    if value < 0 {
        out.push('-');
    }
    out.push_str(&group_integer(&digits, &style));
    shape_digits(&out, style.digits)
}

/// Percentage: `format_percent(en, 0.1234, 1)` = "12.3%".
pub fn format_percent(locale: &Locale, fraction: f64, decimals: usize) -> String {
    let scaled = fraction * 100.0;
    if fraction.is_finite() && !scaled.is_finite() {
        // A finite fraction near f64::MAX must not render as
        // infinity percent; scientific notation stays honest.
        let decimals = decimals.min(100);
        let rendered = format!("{:.*e}", decimals, fraction);
        if let Some((mantissa, exponent)) = rendered.split_once('e') {
            if let Ok(exponent) = exponent.parse::<i32>() {
                return format!("{mantissa}e{}%", exponent + 2);
            }
        }
    }
    format!("{}%", format_number(locale, scaled, decimals))
}

/// Byte-size style compact count: 1234 -> "1.2K", 5_600_000 -> "5.6M"
/// (locale decimal separator, Latin suffixes).
pub fn format_compact(locale: &Locale, value: f64) -> String {
    if !value.is_finite() {
        return format_number(locale, value, 0);
    }
    let abs = value.abs();
    const UNITS: [(f64, &str); 8] = [
        (1e24, "Y"),
        (1e21, "Z"),
        (1e18, "E"),
        (1e15, "P"),
        (1e12, "T"),
        (1e9, "B"),
        (1e6, "M"),
        (1e3, "K"),
    ];
    // 999.9 rounds to "1,000" at zero decimals: promote it to
    // the K unit ("1.0K") like the in-loop promotion below.
    let Some(mut idx) = UNITS
        .iter()
        .position(|(unit, _)| abs >= *unit)
        .or_else(|| (abs.round() >= 1000.0).then_some(UNITS.len() - 1))
    else {
        return format_number(locale, value, 0);
    };
    loop {
        let (unit, suffix) = UNITS[idx];
        let scaled = value / unit;
        let decimals = if scaled.abs() >= 100.0 { 0 } else { 1 };
        // 999_999 must read "1.0M", not "1000K": if rounding pushes
        // the scaled value to 1000, promote to the next unit.
        let rounded =
            (scaled.abs() * 10f64.powi(decimals as i32)).round() / 10f64.powi(decimals as i32);
        if rounded >= 1000.0 && idx > 0 {
            idx -= 1;
            continue;
        }
        return format!("{}{suffix}", format_number(locale, scaled, decimals));
    }
}

// ---------- Date formatting ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    pub fn new(year: i32, month: u32, day: u32) -> Option<Date> {
        if !(1..=12).contains(&month) {
            return None;
        }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => unreachable!(),
        };
        if day == 0 || day > days {
            return None;
        }
        Some(Date { year, month, day })
    }

    pub fn is_leap_year(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    }
    pub fn days_in_month(year: i32, month: u32) -> u32 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if Self::is_leap_year(year) => 29,
            2 => 28,
            _ => 0,
        }
    }
    pub fn is_valid(&self) -> bool {
        Date::new(self.year, self.month, self.day).is_some()
    }
    /// Days since 1970-01-01 (civil-from-days algorithm, exact for
    /// negative years too). Invalid fields are clamped into range
    /// rather than panicking: `Date` fields are public.
    pub fn to_epoch_days(&self) -> i64 {
        let month = self.month.clamp(1, 12) as i64;
        let day = self
            .day
            .clamp(1, Self::days_in_month(self.year, month as u32)) as i64;
        let mut y = self.year as i64;
        if month <= 2 {
            y -= 1;
        }
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }
    pub fn from_epoch_days(days: i64) -> Date {
        // Clamp to the range whose year fits i32 (about +-2.1e9
        // years) instead of overflowing/truncating on hostile input.
        let days = days.clamp(-784_000_000_000, 784_000_000_000);
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        Date {
            year: (if month <= 2 { y + 1 } else { y }) as i32,
            month,
            day,
        }
    }
    pub fn add_days(&self, days: i64) -> Date {
        Date::from_epoch_days(self.to_epoch_days().saturating_add(days))
    }
    /// Signed days from `other` to `self`.
    pub fn days_since(&self, other: Date) -> i64 {
        self.to_epoch_days() - other.to_epoch_days()
    }
    pub fn day_of_year(&self) -> u32 {
        let jan1 = Date {
            year: self.year,
            month: 1,
            day: 1,
        };
        (self.days_since(jan1) + 1).clamp(1, 366) as u32
    }
    /// (year, month, day) with public-field garbage clamped into
    /// range, as `to_epoch_days` already does: formatting must
    /// never render a false-ready "2026-13-99".
    fn clamped_ymd(&self) -> (i32, u32, u32) {
        let month = self.month.clamp(1, 12);
        let day = self.day.clamp(1, Self::days_in_month(self.year, month));
        (self.year, month, day)
    }
    /// `2026-12-13` (ISO 8601 calendar date).
    pub fn to_iso(&self) -> String {
        let (year, month, day) = self.clamped_ymd();
        // Sign outside the zero padding: -44 is "-0044", not
        // the "-044" that {:04} on a negative value produces.
        if year < 0 {
            format!("-{:04}-{month:02}-{day:02}", year.unsigned_abs())
        } else {
            format!("{year:04}-{month:02}-{day:02}")
        }
    }
    /// Strict inverse of [`Date::to_iso`]: exactly the canonical
    /// spelling it emits (4+-digit year, 2-digit month/day, no
    /// sign/whitespace/leading-zero variants), so a stored date
    /// string has one identity. Every `to_iso` output, including
    /// `i32::MIN` years, round-trips.
    pub fn from_iso(s: &str) -> Option<Date> {
        let (negative, s) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let mut parts = s.split('-');
        let year_part = parts.next()?;
        let month_part = parts.next()?;
        let day_part = parts.next()?;
        if parts.next().is_some()
            || year_part.len() < 4
            || !year_part.bytes().all(|b| b.is_ascii_digit())
            || (year_part.len() > 4 && year_part.starts_with('0'))
            || month_part.len() != 2
            || !month_part.bytes().all(|b| b.is_ascii_digit())
            || day_part.len() != 2
            || !day_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let magnitude: i64 = year_part.parse().ok()?;
        if negative && magnitude == 0 {
            return None; // "-0000" is not a canonical year
        }
        let year = i32::try_from(if negative { -magnitude } else { magnitude }).ok()?;
        Date::new(year, month_part.parse().ok()?, day_part.parse().ok()?)
    }
    /// 0 = Sunday .. 6 = Saturday. Epoch day 0 (1970-01-01) was a
    /// Thursday; rem_euclid keeps pre-1970/negative years correct
    /// (the old Sakamoto form returned huge values there and
    /// panicked on out-of-range public fields).
    pub fn weekday(&self) -> u32 {
        (self.to_epoch_days() + 4).rem_euclid(7) as u32
    }
}

const MONTHS_SHORT: &[(&str, [&str; 12])] = &[
    (
        "en",
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ],
    ),
    (
        "de",
        [
            "Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez",
        ],
    ),
    (
        "es",
        [
            "ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic",
        ],
    ),
    (
        "fr",
        [
            "janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.",
            "nov.", "déc.",
        ],
    ),
    (
        "ru",
        [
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
    ),
    (
        "ja",
        [
            "1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月", "12月",
        ],
    ),
    (
        "ar",
        [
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
    ),
    (
        "pt",
        [
            "jan.", "fev.", "mar.", "abr.", "mai.", "jun.", "jul.", "ago.", "set.", "out.", "nov.",
            "dez.",
        ],
    ),
    (
        "it",
        [
            "gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic",
        ],
    ),
    (
        "nl",
        [
            "jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec",
        ],
    ),
    (
        "pl",
        [
            "sty", "lut", "mar", "kwi", "maj", "cze", "lip", "sie", "wrz", "paź", "lis", "gru",
        ],
    ),
    (
        "cs",
        [
            "led", "úno", "bře", "dub", "kvě", "čvn", "čvc", "srp", "zář", "říj", "lis", "pro",
        ],
    ),
    (
        "uk",
        [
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
    ),
    (
        "hi",
        [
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
    ),
    (
        "zh",
        [
            "1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月", "12月",
        ],
    ),
    (
        "ko",
        [
            "1월", "2월", "3월", "4월", "5월", "6월", "7월", "8월", "9월", "10월", "11월", "12월",
        ],
    ),
    (
        "tr",
        [
            "Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara",
        ],
    ),
    (
        "id",
        [
            "Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des",
        ],
    ),
    (
        "sv",
        [
            "jan.", "feb.", "mars", "apr.", "maj", "juni", "juli", "aug.", "sep.", "okt.", "nov.",
            "dec.",
        ],
    ),
    (
        "da",
        [
            "jan.", "feb.", "mar.", "apr.", "maj", "jun.", "jul.", "aug.", "sep.", "okt.", "nov.",
            "dec.",
        ],
    ),
    (
        "fi",
        [
            "tammi", "helmi", "maalis", "huhti", "touko", "kesä", "heinä", "elo", "syys", "loka",
            "marras", "joulu",
        ],
    ),
    (
        "nb",
        [
            "jan.", "feb.", "mars", "apr.", "mai", "juni", "juli", "aug.", "sep.", "okt.", "nov.",
            "des.",
        ],
    ),
    (
        "el",
        [
            "Ιαν", "Φεβ", "Μαρ", "Απρ", "Μάι", "Ιουν", "Ιουλ", "Αυγ", "Σεπ", "Οκτ", "Νοε", "Δεκ",
        ],
    ),
    (
        "he",
        [
            "ינו׳", "פבר׳", "מרץ", "אפר׳", "מאי", "יוני", "יולי", "אוג׳", "ספט׳", "אוק׳", "נוב׳",
            "דצמ׳",
        ],
    ),
    (
        "ro",
        [
            "ian.", "feb.", "mar.", "apr.", "mai", "iun.", "iul.", "aug.", "sept.", "oct.", "nov.",
            "dec.",
        ],
    ),
    (
        "hu",
        [
            "jan.", "febr.", "márc.", "ápr.", "máj.", "jún.", "júl.", "aug.", "szept.", "okt.",
            "nov.", "dec.",
        ],
    ),
    (
        "vi",
        [
            "thg 1", "thg 2", "thg 3", "thg 4", "thg 5", "thg 6", "thg 7", "thg 8", "thg 9",
            "thg 10", "thg 11", "thg 12",
        ],
    ),
];

pub fn month_name_short(locale: &Locale, month: u32) -> &'static str {
    let language = locale.canonical_language();
    let table = MONTHS_SHORT
        .iter()
        .find(|(lang, _)| *lang == language)
        .unwrap_or(&MONTHS_SHORT[0]);
    table.1[((month.max(1).min(12)) - 1) as usize]
}

/// Short weekday names, Sunday first (matching [`Date::weekday`]).
const WEEKDAYS_SHORT: &[(&str, [&str; 7])] = &[
    ("en", ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]),
    ("de", ["So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"]),
    ("es", ["dom", "lun", "mar", "mié", "jue", "vie", "sáb"]),
    (
        "fr",
        ["dim.", "lun.", "mar.", "mer.", "jeu.", "ven.", "sam."],
    ),
    ("ru", ["вс", "пн", "вт", "ср", "чт", "пт", "сб"]),
    ("ja", ["日", "月", "火", "水", "木", "金", "土"]),
    (
        "ar",
        [
            "الأحد",
            "الاثنين",
            "الثلاثاء",
            "الأربعاء",
            "الخميس",
            "الجمعة",
            "السبت",
        ],
    ),
    (
        "pt",
        ["dom.", "seg.", "ter.", "qua.", "qui.", "sex.", "sáb."],
    ),
    ("it", ["dom", "lun", "mar", "mer", "gio", "ven", "sab"]),
    ("nl", ["zo", "ma", "di", "wo", "do", "vr", "za"]),
    (
        "pl",
        ["niedz.", "pon.", "wt.", "śr.", "czw.", "pt.", "sob."],
    ),
    ("cs", ["ne", "po", "út", "st", "čt", "pá", "so"]),
    ("uk", ["нд", "пн", "вт", "ср", "чт", "пт", "сб"]),
    ("hi", ["रवि", "सोम", "मंगल", "बुध", "गुरु", "शुक्र", "शनि"]),
    (
        "zh",
        ["周日", "周一", "周二", "周三", "周四", "周五", "周六"],
    ),
    ("ko", ["일", "월", "화", "수", "목", "금", "토"]),
    ("tr", ["Paz", "Pzt", "Sal", "Çar", "Per", "Cum", "Cmt"]),
    ("id", ["Min", "Sen", "Sel", "Rab", "Kam", "Jum", "Sab"]),
    ("sv", ["sön", "mån", "tis", "ons", "tors", "fre", "lör"]),
    (
        "da",
        ["søn.", "man.", "tir.", "ons.", "tor.", "fre.", "lør."],
    ),
    ("fi", ["su", "ma", "ti", "ke", "to", "pe", "la"]),
    (
        "nb",
        ["søn.", "man.", "tir.", "ons.", "tor.", "fre.", "lør."],
    ),
    ("el", ["Κυρ", "Δευ", "Τρί", "Τετ", "Πέμ", "Παρ", "Σάβ"]),
    (
        "he",
        [
            "יום א׳",
            "יום ב׳",
            "יום ג׳",
            "יום ד׳",
            "יום ה׳",
            "יום ו׳",
            "שבת",
        ],
    ),
    (
        "ro",
        ["dum.", "lun.", "mar.", "mie.", "joi", "vin.", "sâm."],
    ),
    ("hu", ["V", "H", "K", "Sze", "Cs", "P", "Szo"]),
    ("vi", ["CN", "T2", "T3", "T4", "T5", "T6", "T7"]),
];

/// Short weekday name for `weekday` (0 = Sunday .. 6 = Saturday,
/// as [`Date::weekday`] returns), in the locale's language with
/// English fallback.
pub fn weekday_name_short(locale: &Locale, weekday: u32) -> &'static str {
    let language = locale.canonical_language();
    let table = WEEKDAYS_SHORT
        .iter()
        .find(|(lang, _)| *lang == language)
        .unwrap_or(&WEEKDAYS_SHORT[0]);
    table.1[(weekday % 7) as usize]
}

/// Languages with baked-in month/weekday names (for pickers and
/// coverage reporting); everything else falls back to English
/// names while numbers/dates/plurals still localize where rules
/// exist.
pub fn has_date_names(language: &str) -> bool {
    let language = primary_language(language);
    MONTHS_SHORT.iter().any(|(lang, _)| *lang == language)
}
pub fn has_weekday_names(language: &str) -> bool {
    let language = primary_language(language);
    WEEKDAYS_SHORT.iter().any(|(lang, _)| *lang == language)
}

/// Short numeric date in the locale's field order:
/// en-US `12/13/2026`, most of Europe `13.12.2026` / `13/12/2026`,
/// ja `2026/12/13`.
pub fn format_date(locale: &Locale, date: Date) -> String {
    let (y, m, d) = date.clamped_ymd();
    let language = locale.canonical_language();
    let region = locale.canonical_region();
    let out = match (language.as_str(), region.as_deref()) {
        ("en", Some("US")) | ("en", None) => format!("{m:02}/{d:02}/{y}"),
        ("ja" | "zh" | "ko" | "hu" | "lt", _) => format!("{y}/{m:02}/{d:02}"),
        ("sv" | "fi", _) => format!("{y}-{m:02}-{d:02}"),
        (
            "de" | "ru" | "uk" | "pl" | "cs" | "sk" | "tr" | "hr" | "sr" | "bs" | "sl" | "bg"
            | "mk" | "et" | "lv",
            _,
        ) => format!("{d:02}.{m:02}.{y}"),
        _ => format!("{d:02}/{m:02}/{y}"),
    };
    shape_digits(&out, number_style(locale).digits)
}

/// Long date with a month name: en-US `Dec 13, 2026`, de `13. Dez 2026`,
/// ja `2026年12月13日`.
pub fn format_date_long(locale: &Locale, date: Date) -> String {
    let (year, month_num, day) = date.clamped_ymd();
    let month = month_name_short(locale, month_num);
    let out = match locale.canonical_language().as_str() {
        "ja" => format!("{year}年{month_num}月{day}日"),
        "zh" => format!("{year}年{month_num}月{day}日"),
        "ko" => format!("{year}년 {month_num}월 {day}일"),
        "en" => format!("{month} {day}, {year}"),
        "de" | "ru" | "uk" => format!("{day}. {month} {year}"),
        _ => format!("{day} {month} {year}"),
    };
    shape_digits(&out, number_style(locale).digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_parse_and_fallback() {
        let l = Locale::parse("zh-Hans-CN");
        assert_eq!(l.language, "zh");
        assert_eq!(l.script.as_deref(), Some("Hans"));
        assert_eq!(l.region.as_deref(), Some("CN"));
        assert_eq!(l.tag(), "zh-Hans-CN");
        assert_eq!(
            l.fallback_chain(),
            vec!["zh-Hans-CN", "zh-Hans", "zh", "en"]
        );
        assert_eq!(Locale::parse("pt_BR").tag(), "pt-BR");
        assert_eq!(
            Locale::parse("pt-BR").fallback_chain(),
            vec!["pt-BR", "pt", "en"]
        );
        assert_eq!(Locale::parse("en-US").fallback_chain(), vec!["en-US", "en"]);
        assert_eq!(Locale::parse("en").fallback_chain(), vec!["en"]);
    }

    #[test]
    fn catalog_fallback_and_placeholders() {
        let mut cat = MessageCatalog::new("en");
        cat.add("en", "greeting", "Hello, {name}!");
        cat.add("pt", "greeting", "Olá, {name}!");
        cat.add("en", "only.en", "Only English");
        assert_eq!(
            cat.format(&Locale::parse("pt-BR"), "greeting", &[("name", "Ana")]),
            "Olá, Ana!"
        );
        assert_eq!(
            cat.format(&Locale::parse("de-DE"), "greeting", &[("name", "Ana")]),
            "Hello, Ana!"
        );
        assert_eq!(
            cat.format(&Locale::parse("fr"), "only.en", &[]),
            "Only English"
        );
        assert_eq!(
            cat.format(&Locale::parse("fr"), "missing.key", &[]),
            "missing.key"
        );
        // Unknown placeholder stays visible; braces escape.
        cat.add("en", "esc", "{{count}} = {count}");
        assert_eq!(
            cat.format(&Locale::english(), "esc", &[("count", "3")]),
            "{count} = 3"
        );
    }

    #[test]
    fn plural_rules() {
        use PluralCategory::*;
        assert_eq!(plural_category("en", 1.0), One);
        assert_eq!(plural_category("en", 0.0), Other);
        assert_eq!(plural_category("de", 2.0), Other);
        assert_eq!(plural_category("fr", 0.0), One);
        assert_eq!(plural_category("fr", 1.5), One);
        assert_eq!(plural_category("es", 1_000_000.0), Many);
        assert_eq!(plural_category("ja", 1.0), Other);
        assert_eq!(plural_category("ru", 1.0), One);
        assert_eq!(plural_category("ru", 3.0), Few);
        assert_eq!(plural_category("ru", 5.0), Many);
        assert_eq!(plural_category("ru", 11.0), Many);
        assert_eq!(plural_category("ru", 21.0), One);
        assert_eq!(plural_category("ru", 1.5), Other);
        assert_eq!(plural_category("ar", 0.0), Zero);
        assert_eq!(plural_category("ar", 2.0), Two);
        assert_eq!(plural_category("ar", 5.0), Few);
        assert_eq!(plural_category("ar", 20.0), Many);
        assert_eq!(plural_category("ar", 100.0), Other);
    }

    #[test]
    fn plural_messages() {
        let mut cat = MessageCatalog::new("en");
        cat.add_plural("en", "files", PluralCategory::One, "{count} file");
        cat.add_plural("en", "files", PluralCategory::Other, "{count} files");
        cat.add_plural("ru", "files", PluralCategory::One, "{count} файл");
        cat.add_plural("ru", "files", PluralCategory::Few, "{count} файла");
        cat.add_plural("ru", "files", PluralCategory::Many, "{count} файлов");
        let en = Locale::english();
        assert_eq!(cat.format_plural(&en, "files", 1.0, &[]), "1 file");
        assert_eq!(cat.format_plural(&en, "files", 1_234.0, &[]), "1,234 files");
        let ru = Locale::parse("ru");
        assert_eq!(cat.format_plural(&ru, "files", 3.0, &[]), "3 файла");
        assert_eq!(cat.format_plural(&ru, "files", 5.0, &[]), "5 файлов");
    }

    #[test]
    fn number_formatting() {
        assert_eq!(
            format_number(&Locale::parse("en-US"), 1234567.891, 2),
            "1,234,567.89"
        );
        assert_eq!(
            format_number(&Locale::parse("de-DE"), 1234567.891, 2),
            "1.234.567,89"
        );
        assert_eq!(format_number(&Locale::parse("es"), -1234.5, 1), "-1.234,5");
        assert_eq!(
            format_number(&Locale::parse("fr-FR"), 1234.5, 1),
            "1\u{202f}234,5"
        );
        assert_eq!(
            format_number(&Locale::parse("ru-RU"), 1234.5, 1),
            "1\u{00a0}234,5"
        );
        assert_eq!(format_integer(&Locale::parse("ja"), 1234567), "1,234,567");
        // Arabic-Indic digits with Arabic separators.
        assert_eq!(
            format_number(&Locale::parse("ar-EG"), 1234.5, 1),
            "١\u{066c}٢٣٤\u{066b}٥"
        );
        assert_eq!(format_number(&Locale::english(), 0.0, 2), "0.00");
    }

    #[test]
    fn date_formatting_and_validation() {
        let d = Date::new(2026, 12, 13).unwrap();
        assert_eq!(d.weekday(), 0); // Sunday
        assert_eq!(format_date(&Locale::parse("en-US"), d), "12/13/2026");
        assert_eq!(format_date(&Locale::parse("en-GB"), d), "13/12/2026");
        assert_eq!(format_date(&Locale::parse("de-DE"), d), "13.12.2026");
        assert_eq!(format_date(&Locale::parse("ja-JP"), d), "2026/12/13");
        assert_eq!(format_date_long(&Locale::parse("en-US"), d), "Dec 13, 2026");
        assert_eq!(format_date_long(&Locale::parse("de"), d), "13. Dez 2026");
        assert_eq!(format_date_long(&Locale::parse("ja"), d), "2026年12月13日");
        assert!(Date::new(2024, 2, 29).is_some());
        assert!(Date::new(2026, 2, 29).is_none());
        assert!(Date::new(2026, 13, 1).is_none());
    }

    #[test]
    fn rtl_detection() {
        assert!(Locale::parse("ar-EG").is_rtl());
        assert!(Locale::parse("he").is_rtl());
        assert!(Locale::parse("fa").is_rtl());
        assert!(!Locale::parse("en-US").is_rtl());
        assert_eq!(Locale::parse("ur").direction(), Direction::Rtl);
        assert_eq!(Locale::parse("de").direction(), Direction::Ltr);
    }
    #[test]
    fn plural_rules_expanded_locales() {
        use PluralCategory::*;
        // Polish / Czech / Lithuanian / Latvian / Romanian / Hebrew.
        assert_eq!(plural_category("pl", 1.0), One);
        assert_eq!(plural_category("pl", 3.0), Few);
        assert_eq!(plural_category("pl", 5.0), Many);
        assert_eq!(plural_category("pl", 12.0), Many);
        assert_eq!(plural_category("pl", 22.0), Few);
        assert_eq!(plural_category("cs", 3.0), Few);
        assert_eq!(plural_category("cs", 1.5), Many);
        assert_eq!(plural_category("lt", 21.0), One);
        assert_eq!(plural_category("lt", 11.0), Other);
        assert_eq!(plural_category("lt", 5.0), Few);
        assert_eq!(plural_category("lv", 0.0), Zero);
        assert_eq!(plural_category("lv", 21.0), One);
        assert_eq!(plural_category("lv", 11.0), Zero);
        assert_eq!(plural_category("ro", 0.0), Few);
        assert_eq!(plural_category("ro", 20.0), Other);
        assert_eq!(plural_category("he", 2.0), Two);
        assert_eq!(plural_category("he", 20.0), Many);
        assert_eq!(plural_category("sl", 102.0), Two);
        assert_eq!(plural_category("hi", 0.0), One);
        assert_eq!(plural_category("it", 1_000_000.0), Many);
        assert_eq!(plural_category("zh", 1.0), Other);
        assert_eq!(plural_category("ko", 2.0), Other);
        assert_eq!(plural_category("uk", 3.0), Few);
    }

    #[test]
    fn number_and_date_expanded_locales() {
        // Indian grouping: 12,34,567.89
        assert_eq!(
            format_number(&Locale::parse("hi-IN"), 1234567.891, 2),
            "12,34,567.89"
        );
        assert_eq!(format_integer(&Locale::parse("hi-IN"), 100000), "1,00,000");
        assert_eq!(format_integer(&Locale::parse("hi-IN"), 1000), "1,000");
        // Extended Arabic-Indic digits for fa/ur.
        assert_eq!(
            format_number(&Locale::parse("fa-IR"), 1234.5, 1),
            "\u{06f1}\u{066c}\u{06f2}\u{06f3}\u{06f4}\u{066b}\u{06f5}"
        );
        assert_eq!(
            format_number(&Locale::parse("pt-BR"), 1234567.891, 2),
            "1.234.567,89"
        );
        assert_eq!(
            format_number(&Locale::parse("pl-PL"), 1234.5, 1),
            "1\u{00a0}234,5"
        );
        let d = Date::new(2026, 12, 13).unwrap(); // Sunday
        assert_eq!(format_date(&Locale::parse("zh-CN"), d), "2026/12/13");
        assert_eq!(format_date(&Locale::parse("sv-SE"), d), "2026-12-13");
        assert_eq!(format_date(&Locale::parse("tr-TR"), d), "13.12.2026");
        assert_eq!(
            format_date_long(&Locale::parse("ko-KR"), d),
            "2026년 12월 13일"
        );
        assert_eq!(format_date_long(&Locale::parse("pt-BR"), d), "13 dez. 2026");
        assert_eq!(weekday_name_short(&Locale::parse("hi-IN"), 0), "रवि");
        assert_eq!(weekday_name_short(&Locale::parse("zh-CN"), 1), "周一");
        assert_eq!(weekday_name_short(&Locale::parse("xx"), 6), "Sat");
        assert!(has_date_names("pt"));
        assert!(!has_date_names("xx"));
    }
    #[test]
    fn weekday_english_and_negative_years() {
        // Unknown languages fall back to English names.
        assert_eq!(weekday_name_short(&Locale::parse("en"), 0), "Sun");
        assert_eq!(weekday_name_short(&Locale::parse("xx"), 6), "Sat");
        assert_eq!(Date::new(1970, 1, 1).unwrap().weekday(), 4); // Thu
        assert_eq!(Date::new(1969, 12, 31).unwrap().weekday(), 3); // Wed
        assert_eq!(Date::new(1, 1, 1).unwrap().weekday(), 1); // Mon (proleptic)
                                                              // Public-field garbage must not panic.
        let _ = Date {
            year: 2026,
            month: 0,
            day: 0,
        }
        .weekday();
        let _ = Date {
            year: -44,
            month: 99,
            day: 99,
        }
        .weekday();
    }

    #[test]
    fn date_arithmetic_round_trip() {
        for days in [-719_468, -1, 0, 1, 20_000, 100_000, -100_000] {
            assert_eq!(Date::from_epoch_days(days).to_epoch_days(), days);
        }
        let d = Date::new(2024, 2, 28).unwrap();
        assert_eq!(d.add_days(1), Date::new(2024, 2, 29).unwrap());
        assert_eq!(d.add_days(366), Date::new(2025, 2, 28).unwrap());
        assert_eq!(Date::new(2026, 12, 13).unwrap().days_since(d), 1019);
        assert_eq!(Date::new(2024, 12, 31).unwrap().day_of_year(), 366);
        assert_eq!(Date::from_iso("2026-12-13"), Date::new(2026, 12, 13));
        assert_eq!(Date::from_iso("2026-02-30"), None);
        assert_eq!(Date::from_iso("2026-12-13-x"), None);
        assert_eq!(d.to_iso(), "2024-02-28");
        assert!(!Date::is_leap_year(1900) && Date::is_leap_year(2000));
    }

    #[test]
    fn locale_hostile_and_posix() {
        assert_eq!(Locale::parse("en_US.UTF-8").tag(), "en-US");
        assert_eq!(Locale::parse("de_DE@euro").tag(), "de-DE");
        assert_eq!(Locale::parse("C").tag(), "en");
        assert_eq!(Locale::parse("POSIX").tag(), "en");
        assert_eq!(Locale::parse("123-!!!").language, "en");
        assert_eq!(Locale::parse("de-1901").tag(), "de");
        assert_eq!(Locale::parse("en-US-u-ca-buddhist").tag(), "en-US");
        assert_eq!(Locale::parse("es-419").region.as_deref(), Some("419"));
        assert!(Locale::parse("az-Arab").is_rtl());
        assert!(!Locale::parse("ar-Latn").is_rtl());
    }

    #[test]
    fn numbers_exact_and_hostile() {
        let en = Locale::parse("en-US");
        assert_eq!(format_integer(&en, i64::MAX), "9,223,372,036,854,775,807");
        assert_eq!(format_integer(&en, i64::MIN), "-9,223,372,036,854,775,808");
        assert_eq!(format_number(&en, -0.001, 0), "0");
        assert_eq!(format_number(&en, 1.5, usize::MAX).len() < 120, true);
        assert_eq!(format_percent(&en, 0.1234, 1), "12.3%");
        assert_eq!(format_compact(&en, 1234.0), "1.2K");
        assert_eq!(format_compact(&en, 5_600_000.0), "5.6M");
        assert_eq!(plural_category("fr", 1.5), PluralCategory::One);
        assert_eq!(plural_category("hi", 1.5), PluralCategory::Other);
        assert_eq!(plural_category("en", f64::NAN), PluralCategory::Other);
        assert_eq!(plural_category("ru", 1e20), PluralCategory::Many);
        // 2^60+256 ends in 32: Few by last digits (a saturating i64
        // cast would end in 07 and wrongly give Many).
        assert_eq!(
            plural_category("ru", (1u64 << 60) as f64 + 256.0),
            PluralCategory::Few
        );
        assert_eq!(format_compact(&en, 999_999.0), "1.0M");
        assert_eq!(format_compact(&en, 999.0), "999");
        assert_eq!(Locale::parse("sr_RS@latin").tag(), "sr-Latn-RS");
        assert_eq!(Date::from_iso("-0044-03-15").map(|d| d.year), Some(-44));
        let _ = Date::from_epoch_days(i64::MAX).add_days(i64::MAX);
        let _ = Date {
            year: 2026,
            month: 1,
            day: 99,
        }
        .to_epoch_days();
    }

    #[test]
    fn proof56_locale_conflicts_degrade_wholly() {
        // Invalid/conflicting tags must not retain script/region
        // fragments: "123-DE" is not en-DE, and a second script or
        // region must not silently lose to the first.
        for bad in [
            "123-DE",
            "e-DE",
            "de--DE",
            "-de-DE",
            "de-DE-",
            "zh-Hans-Hant-CN",
            "de-DE-FR",
            "de-1901-DE",
            "de-DE-Latn",
            "de-DE-1901-1901",
            "sr-Cyrl_RS@latin",
            "de_DE@latin@cyrillic",
            "de_DE@",
            "\u{feff}de-DE",
        ] {
            assert_eq!(Locale::parse(bad).tag(), "en", "{bad:?}");
        }
        // Legitimate forms keep working.
        assert_eq!(Locale::parse("zh-Hans-CN").tag(), "zh-Hans-CN");
        assert_eq!(Locale::parse("de-1901").tag(), "de");
        assert_eq!(Locale::parse("en-US-u-ca-buddhist").tag(), "en-US");
        assert_eq!(Locale::parse("sr_RS@latin").tag(), "sr-Latn-RS");
        assert_eq!(Locale::parse("es-419").tag(), "es-419");
        // Extension data is never claimed as script/region.
        assert_eq!(Locale::parse("de-a-DE").tag(), "de");
        assert_eq!(Locale::parse("de-DE-a-FR").tag(), "de-DE");
    }

    #[test]
    fn proof56_catalog_invalid_locale_and_key_do_not_pollute_english() {
        let mut cat = MessageCatalog::new("en");
        cat.add("en", "greeting", "Hello");
        for bad_locale in ["", "123", "!!!", "de-DE-FR"] {
            cat.add(bad_locale, "greeting", "Polluted");
            assert!(cat.keys(bad_locale).is_empty(), "{bad_locale:?}");
            assert!(!cat.remove(bad_locale, "greeting"), "{bad_locale:?}");
        }
        assert_eq!(cat.format(&Locale::english(), "greeting", &[]), "Hello");
        for bad_key in ["", " ", "\t", "\u{200b}"] {
            cat.add("en", bad_key, "invisible");
            assert!(!cat.contains(&Locale::english(), bad_key), "{bad_key:?}");
        }
        cat.add_plural("en", "", PluralCategory::One, "invisible");
        assert!(!cat.contains(&Locale::english(), ".one"));
    }

    #[test]
    fn proof56_language_helpers_canonicalize() {
        assert_eq!(plural_category("FR", 0.0), PluralCategory::One);
        assert_eq!(plural_category("fr-FR", 0.0), PluralCategory::One);
        assert_eq!(plural_category("ru_RU", 3.0), PluralCategory::Few);
        assert!(is_rtl_language("AR"));
        assert!(is_rtl_language("ar-EG"));
        assert!(has_date_names("DE"));
        assert!(has_date_names("de-DE"));
        assert!(has_weekday_names("DE"));
        // Public-field Locale values canonicalize the same way.
        let raw = Locale {
            language: "DE".to_string(),
            script: Some("latn".to_string()),
            region: Some("de".to_string()),
        };
        assert_eq!(raw.tag(), "de-Latn-DE");
        assert_eq!(
            format_date(&raw, Date::new(2026, 12, 13).unwrap()),
            "13.12.2026"
        );
        assert_eq!(month_name_short(&raw, 12), "Dez");
    }

    #[test]
    fn proof56_date_iso_canonical_and_clamped_formatting() {
        for bad in [
            "2026-1-01",
            "2026-01-1",
            "+2026-01-01",
            "02026-01-01",
            "2026-+1-01",
            " 2026-01-01",
            "2026-01-01 ",
            "-0000-01-01",
        ] {
            assert_eq!(Date::from_iso(bad), None, "{bad:?}");
        }
        // to_iso output always round-trips, extremes included.
        for d in [
            Date::new(i32::MIN, 1, 1).unwrap(),
            Date::new(i32::MAX, 12, 31).unwrap(),
            Date::new(0, 2, 29).unwrap(),
            Date::new(-44, 3, 15).unwrap(),
        ] {
            assert_eq!(Date::from_iso(&d.to_iso()), Some(d), "{}", d.to_iso());
        }
        // Invalid public fields clamp like to_epoch_days, never
        // render a false-ready "13/99" date.
        let bad = Date {
            year: 2026,
            month: 13,
            day: 99,
        };
        assert_eq!(bad.to_iso(), "2026-12-31");
        assert_eq!(format_date(&Locale::english(), bad), "12/31/2026");
        assert_eq!(format_date_long(&Locale::english(), bad), "Dec 31, 2026");
        let en = Locale::english();
        assert_eq!(format_compact(&en, 999_900_000_000_000.0), "1.0P");
        assert!(!format_percent(&en, 1e307, 1).contains('\u{221e}'));
    }

    #[test]
    fn proof97_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2800}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert!(!valid_message_key(&format!("app{c}title")), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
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
            assert!(is_format_char(c), "{c:?} allowed");
        }
    }
    #[test]
    fn proof136_locale_no_unicode_padding_or_mixed_separators() {
        // Unicode whitespace is not tag padding, and BCP-47 '-'
        // and POSIX '_' separators do not mix in one tag: either
        // fabricates a locale the input never canonically named,
        // so the whole tag degrades to English.
        for bad in [
            "\u{a0}de-DE",
            "de-DE\u{2003}",
            "zh_Hans-CN",
            "de-DE_posix",
            "zh-Hans_CN",
        ] {
            assert_eq!(Locale::parse(bad).tag(), "en", "{bad:?}");
        }
        // Public fields padded with Unicode whitespace mint no
        // script/region/language identity either.
        let spoofed = Locale {
            language: "de\u{a0}".to_string(),
            script: Some("\u{a0}Hans".to_string()),
            region: Some("CN\u{a0}".to_string()),
        };
        assert_eq!(spoofed.tag(), "en");
        // A Unicode-padded catalog locale must not pollute de.
        let mut cat = MessageCatalog::new("en");
        cat.add("en", "greeting", "Hello");
        cat.add("\u{a0}de", "greeting", "Hallo");
        assert_eq!(
            cat.format(&Locale::parse("de-DE"), "greeting", &[]),
            "Hello"
        );
        // Canonical pins: POSIX underscore form, BCP-47 hyphens,
        // plain ASCII padding.
        assert_eq!(Locale::parse("de_DE.UTF-8").tag(), "de-DE");
        assert_eq!(Locale::parse("sr_RS@latin").tag(), "sr-Latn-RS");
        assert_eq!(Locale::parse("zh-Hans-CN").tag(), "zh-Hans-CN");
        assert_eq!(Locale::parse(" de-DE ").tag(), "de-DE");
    }
}
