//! Search overlay depth: the global-hotkey chord model, the
//! overlay open/query/selection state machine, provider-health
//! aggregation with honest empty states, and recent-query
//! persistence.
//!
//! Search had ranking and providers but no hotkey model (the
//! crate doc said "no global hotkey yet"), no shared overlay
//! state rules (Escape clearing vs closing, selection clamping
//! as results shrink), and empty results could not distinguish
//! "nothing matched" from "the providers that could match are
//! not wired". This module is that layer.
//!
//! Honest limits: registering the chord with the OS
//! (RegisterHotKey / X11 grab / Wayland portal) is the shell's
//! platform job; this module parses, validates, formats and
//! conflict-checks chords so every surface agrees on them.

use crate::model::{SourceStatus, MAX_SEARCH_QUERY_CHARS};

/// Longest provider label kept for the honest provider strip.
pub const MAX_PROVIDER_LABEL_CHARS: usize = 64;
/// Most providers aggregated into one health summary.
pub const MAX_PROVIDERS: usize = 64;

/// Clean user/pasted query text for a single-line search box:
/// control and bidi-override characters are dropped (a pasted
/// query must not reorder its own rendering or forge a second
/// line in recents/history), tabs become spaces, and the result
/// is capped at the engine's query bound.
pub fn sanitize_query_text(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if c.is_control() || crate::model::is_format_char(c) => None,
            c => Some(c),
        })
        .take(MAX_SEARCH_QUERY_CHARS)
        .collect()
}

// ---------- hotkey chord ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotkeyChord {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
    /// Normalized key name: single char upper-cased, or a named
    /// key ("Space", "Tab", "F1".."F12", "Escape", ...).
    pub key: String,
}

impl HotkeyChord {
    /// The default search chord: Super (Windows key) alone is
    /// Start's; search defaults to Ctrl+Space (Spotlight-like
    /// muscle memory without stealing Super).
    pub fn default_search() -> Self {
        HotkeyChord {
            ctrl: true,
            alt: false,
            shift: false,
            meta: false,
            key: "Space".into(),
        }
    }

    /// Parse "ctrl+shift+space", "Super+K", "alt+f2" etc.
    /// Modifier aliases: control, super/win/meta/cmd, option.
    pub fn parse(text: &str) -> Result<HotkeyChord, String> {
        if text.chars().count() > 64 {
            return Err("hotkey chord is too long".into());
        }
        let mut chord = HotkeyChord {
            ctrl: false,
            alt: false,
            shift: false,
            meta: false,
            key: String::new(),
        };
        let parts: Vec<&str> = text.split('+').map(str::trim).collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err("empty part in hotkey chord".into());
        }
        for (i, part) in parts.iter().enumerate() {
            let lower = part.to_ascii_lowercase();
            let is_last = i + 1 == parts.len();
            let dup = match lower.as_str() {
                "ctrl" | "control" => chord.ctrl,
                "alt" | "option" => chord.alt,
                "shift" => chord.shift,
                "meta" | "super" | "win" | "cmd" | "command" => chord.meta,
                _ => false,
            };
            if dup {
                return Err("duplicate modifier in hotkey chord".into());
            }
            match lower.as_str() {
                "ctrl" | "control" => chord.ctrl = true,
                "alt" | "option" => chord.alt = true,
                "shift" => chord.shift = true,
                "meta" | "super" | "win" | "cmd" | "command" => chord.meta = true,
                _ if is_last => chord.key = normalize_key(part),
                _ => return Err("unknown modifier in hotkey chord".into()),
            }
        }
        if chord.key.is_empty() {
            return Err("hotkey chord has no key (modifiers only)".into());
        }
        chord.validate()?;
        Ok(chord)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.key.is_empty()
            || self.key.chars().count() > 32
            || self
                .key
                .chars()
                .any(|c| c.is_control() || crate::model::is_format_char(c))
            || normalize_key(&self.key) != self.key
        {
            return Err("hotkey key is empty, over-long, or not normalized".into());
        }
        // Any bare or Shift-only key would swallow typing or
        // navigation everywhere (Tab/Space/Enter/F-keys too,
        // not just printable characters).
        if !self.ctrl && !self.alt && !self.meta {
            return Err("hotkey needs Ctrl, Alt or Super so it does not swallow typing".into());
        }
        if self.key == "Escape" {
            return Err("Escape cannot be a global hotkey".into());
        }
        Ok(())
    }

    pub fn format(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        if self.meta {
            parts.push("Super");
        }
        let mut out = parts.join("+");
        if !out.is_empty() {
            out.push('+');
        }
        out.push_str(&self.key);
        out
    }

    /// Chords the shell/OS already owns; binding search to one
    /// would fight Start/Alt-Tab/lock. Returns the owner.
    pub fn reserved_owner(&self) -> Option<&'static str> {
        let bare = |meta: bool, ctrl: bool, alt: bool, shift: bool, key: &str| {
            self.meta == meta
                && self.ctrl == ctrl
                && self.alt == alt
                && self.shift == shift
                && self.key == key
        };
        if bare(true, false, false, false, "L") {
            Some("Lock")
        } else if bare(false, false, true, false, "Tab") || bare(false, false, true, true, "Tab") {
            Some("Alt-Tab window switcher")
        } else if bare(false, true, true, false, "Delete") {
            Some("Secure attention (Ctrl+Alt+Delete)")
        } else if bare(true, false, false, false, "Tab") {
            Some("Task view")
        } else {
            None
        }
    }
}

fn normalize_key(part: &str) -> String {
    let lower = part.to_ascii_lowercase();
    match lower.as_str() {
        "space" => "Space".into(),
        "tab" => "Tab".into(),
        "escape" | "esc" => "Escape".into(),
        "enter" | "return" => "Enter".into(),
        "delete" | "del" => "Delete".into(),
        "backspace" => "Backspace".into(),
        _ if lower.len() >= 2
            && lower.starts_with('f')
            && lower[1..]
                .parse::<u32>()
                .is_ok_and(|n| (1..=12).contains(&n)) =>
        {
            format!("F{}", lower[1..].parse::<u32>().unwrap_or(0))
        }
        _ if part.chars().count() == 1 => part.to_ascii_uppercase(),
        _ => {
            // Named key: capitalize first letter, keep the rest.
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        }
    }
}

/// Check a candidate chord against existing bindings
/// (name, chord). Returns the conflicting binding's name.
pub fn hotkey_conflict<'a>(
    candidate: &HotkeyChord,
    bindings: &'a [(&'a str, HotkeyChord)],
) -> Option<&'a str> {
    if let Some(owner) = candidate.reserved_owner() {
        return Some(owner);
    }
    bindings
        .iter()
        .find(|(_, chord)| chord == candidate)
        .map(|(name, _)| *name)
}

// ---------- overlay state ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeResult {
    /// Query was non-empty: cleared, overlay stays open.
    ClearedQuery,
    /// Overlay closed.
    Closed,
    /// Overlay was not open.
    NotOpen,
}

/// Overlay open/query/selection rules shared by the search
/// window and the shell's Start search box.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayState {
    pub open: bool,
    pub query: String,
    pub selected: usize,
    pub result_count: usize,
}

impl OverlayState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn show(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected = 0;
    }
    pub fn hide(&mut self) {
        self.open = false;
    }
    pub fn toggle(&mut self) -> bool {
        if self.open {
            self.hide();
            false
        } else {
            self.show();
            true
        }
    }
    /// Typing resets selection to the best match.
    pub fn set_query(&mut self, query: &str) {
        self.query = sanitize_query_text(query);
        self.selected = 0;
    }
    /// Results shrank/grew: clamp selection into range.
    pub fn set_result_count(&mut self, count: usize) {
        self.result_count = count;
        if count == 0 {
            self.selected = 0;
        } else if self.selected >= count {
            self.selected = count - 1;
        }
    }
    pub fn move_selection(&mut self, delta: i32) -> Option<usize> {
        if self.result_count == 0 {
            return None;
        }
        // i64 arithmetic: result_count/selected are public fields
        // and a hostile or buggy host could set values past i32,
        // where the old cast wrapped and selection jumped.
        // Cap the count before the i64 cast: usize::MAX as i64
        // is -1, and clamp(0, -1) panics.
        let count = self.result_count.min(i64::MAX as usize);
        let next = (self.selected.min(count - 1) as i64).saturating_add(i64::from(delta));
        self.selected = next.clamp(0, count as i64 - 1) as usize;
        Some(self.selected)
    }
    /// Escape first clears a query, then closes (Spotlight /
    /// Windows Search behaviour).
    pub fn escape(&mut self) -> EscapeResult {
        if !self.open {
            return EscapeResult::NotOpen;
        }
        if !self.query.is_empty() {
            self.set_query("");
            EscapeResult::ClearedQuery
        } else {
            self.hide();
            EscapeResult::Closed
        }
    }
}

// ---------- provider health + empty states ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProviderHealth {
    pub live: usize,
    pub demo: usize,
    pub catalog: usize,
    pub not_wired: usize,
    /// Labels of not-wired providers, for the honest note.
    pub not_wired_labels: Vec<String>,
}

impl ProviderHealth {
    pub fn from_notes(notes: &[(String, SourceStatus, String)]) -> Self {
        let mut health = ProviderHealth {
            live: 0,
            demo: 0,
            catalog: 0,
            not_wired: 0,
            not_wired_labels: Vec::new(),
        };
        for (label, status, _) in notes.iter().take(MAX_PROVIDERS) {
            match status {
                SourceStatus::Live => health.live += 1,
                SourceStatus::Demo => health.demo += 1,
                SourceStatus::Catalog => health.catalog += 1,
                SourceStatus::NotWired => {
                    health.not_wired += 1;
                    health.not_wired_labels.push(
                        sanitize_query_text(label)
                            .trim()
                            .chars()
                            .take(MAX_PROVIDER_LABEL_CHARS)
                            .collect(),
                    );
                }
            }
        }
        health
    }

    pub fn summary_line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.live > 0 {
            parts.push(format!("{} live", self.live));
        }
        if self.catalog > 0 {
            parts.push(format!("{} catalog", self.catalog));
        }
        if self.demo > 0 {
            parts.push(format!("{} demo", self.demo));
        }
        if self.not_wired > 0 {
            parts.push(format!("{} not wired yet", self.not_wired));
        }
        if parts.is_empty() {
            "No search providers".into()
        } else {
            format!("Providers: {}", parts.join(", "))
        }
    }
}

/// Honest empty-state text: distinguishes no-match from
/// providers-that-could-match not being wired, and from an
/// empty query (recents surface).
pub fn empty_state_message(
    query: &str,
    result_count: usize,
    health: &ProviderHealth,
) -> Option<String> {
    if result_count > 0 {
        return None;
    }
    if query.trim().is_empty() {
        return Some(
            "Start typing to search apps, files and settings. Recent items will appear here."
                .into(),
        );
    }
    // Echo a bounded, cleaned form: this string is rendered and
    // announced to assistive tech, so it must not carry a pasted
    // megabyte or bidi overrides from the query.
    let shown: String = sanitize_query_text(query).trim().chars().take(80).collect();
    if health.live == 0 && health.catalog == 0 && health.not_wired > 0 {
        return Some(format!(
            "No results for {shown:?}. The providers that could match ({}) are not wired yet, \
             so this is not proof nothing exists.",
            health.not_wired_labels.join(", ")
        ));
    }
    if health.not_wired > 0 {
        return Some(format!(
            "No results for {shown:?} in the wired providers. {} not wired yet: {}.",
            health.not_wired,
            health.not_wired_labels.join(", ")
        ));
    }
    Some(format!("No results for {shown:?}."))
}

// ---------- recent queries ----------

pub const MAX_RECENT_QUERIES: usize = 20;

/// Recent search queries, most recent first, deduplicated
/// case-insensitively. Queries are user text: stored locally
/// only, never sent anywhere, and clearable in one call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecentQueries {
    queries: Vec<String>,
}

impl RecentQueries {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(&mut self, query: &str) {
        // Trim before the cap so padding cannot eat the budget.
        let q = sanitize_query_text(query.trim());
        let q = q.trim();
        if q.is_empty() {
            return;
        }
        self.queries
            .retain(|existing| !existing.eq_ignore_ascii_case(q));
        self.queries.insert(0, q.to_string());
        self.queries.truncate(MAX_RECENT_QUERIES);
    }
    pub fn list(&self) -> &[String] {
        &self.queries
    }
    pub fn clear(&mut self) -> usize {
        let n = self.queries.len();
        self.queries.clear();
        n
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-search-queries\t1\n");
        for q in &self.queries {
            out.push_str(
                &q.replace('%', "%25")
                    .replace('\t', "%09")
                    .replace('\n', "%0A")
                    .replace('\r', "%0D"),
            );
            out.push('\n');
        }
        out
    }
    pub fn deserialize(text: &str) -> RecentQueries {
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-search-queries\t1") => {}
            _ => return RecentQueries::new(),
        }
        let mut out = RecentQueries::new();
        // Bounded scan with the same hygiene as `record`: the old
        // loop walked (and unescaped) every line of a hostile
        // file even after the cap filled, kept duplicates and
        // control characters, and kept over-long queries whole.
        for line in lines.take(MAX_RECENT_QUERIES * 4) {
            if out.queries.len() >= MAX_RECENT_QUERIES {
                break;
            }
            if line.chars().count() > MAX_SEARCH_QUERY_CHARS * 3 {
                continue;
            }
            // Only the escapes `serialize` emits, decoded in
            // one pass: a foreign %XX is corruption, and a
            // decoded '%' never starts a second escape.
            let Some(raw) = strict_percent_unescape(line) else {
                continue;
            };
            let q = sanitize_query_text(&raw);
            let q = q.trim();
            if !q.is_empty() && !out.queries.iter().any(|e| e.eq_ignore_ascii_case(q)) {
                out.queries.push(q.to_string());
            }
        }
        out
    }
}

fn strict_percent_unescape(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match (chars.next()?, chars.next()?) {
                ('2', '5') => out.push('%'),
                ('0', '9') => out.push('\t'),
                ('0', 'A') => out.push('\n'),
                ('0', 'D') => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chord_parse_format_and_validation() {
        let c = HotkeyChord::parse("ctrl+shift+space").unwrap();
        assert_eq!(c.format(), "Ctrl+Shift+Space");
        assert_eq!(HotkeyChord::parse("Super+k").unwrap().format(), "Super+K");
        assert_eq!(HotkeyChord::parse("alt+f2").unwrap().key, "F2");
        assert!(HotkeyChord::parse("k").is_err());
        assert!(HotkeyChord::parse("ctrl+alt").is_err());
        assert!(HotkeyChord::parse("hyper+k").is_err());
        assert!(HotkeyChord::parse("").is_err());
        assert_eq!(HotkeyChord::default_search().format(), "Ctrl+Space");
    }

    #[test]
    fn chord_reserved_and_conflicts() {
        let lock = HotkeyChord::parse("super+l").unwrap();
        assert_eq!(lock.reserved_owner(), Some("Lock"));
        let alttab = HotkeyChord::parse("alt+tab").unwrap();
        assert_eq!(
            hotkey_conflict(&alttab, &[]),
            Some("Alt-Tab window switcher")
        );
        let mine = HotkeyChord::parse("ctrl+space").unwrap();
        let bindings = vec![("Search", HotkeyChord::default_search())];
        assert_eq!(hotkey_conflict(&mine, &bindings), Some("Search"));
        let other = HotkeyChord::parse("ctrl+shift+space").unwrap();
        assert_eq!(hotkey_conflict(&other, &bindings), None);
    }

    #[test]
    fn overlay_escape_and_selection_rules() {
        let mut o = OverlayState::new();
        assert_eq!(o.escape(), EscapeResult::NotOpen);
        o.show();
        o.set_query("files");
        o.set_result_count(3);
        assert_eq!(o.move_selection(5), Some(2));
        assert_eq!(o.move_selection(-1), Some(1));
        o.set_result_count(1);
        assert_eq!(o.selected, 0);
        assert_eq!(o.escape(), EscapeResult::ClearedQuery);
        assert!(o.open);
        assert_eq!(o.escape(), EscapeResult::Closed);
        assert!(!o.open);
        o.set_result_count(0);
        assert_eq!(o.move_selection(1), None);
    }

    #[test]
    fn provider_health_and_empty_states() {
        let notes = vec![
            ("Apps".into(), SourceStatus::Live, String::new()),
            ("Files".into(), SourceStatus::NotWired, String::new()),
            ("Settings".into(), SourceStatus::Catalog, String::new()),
        ];
        let health = ProviderHealth::from_notes(&notes);
        assert_eq!(health.live, 1);
        assert_eq!(health.not_wired_labels, vec!["Files".to_string()]);
        assert!(health.summary_line().contains("1 live"));
        let msg = empty_state_message("report", 0, &health).unwrap();
        assert!(msg.contains("Files"), "{msg}");
        assert!(empty_state_message("report", 2, &health).is_none());
        assert!(empty_state_message("", 0, &health)
            .unwrap()
            .contains("Start typing"));
        let unwired_only =
            ProviderHealth::from_notes(&[("Files".into(), SourceStatus::NotWired, String::new())]);
        assert!(empty_state_message("x", 0, &unwired_only)
            .unwrap()
            .contains("not proof nothing exists"));
    }

    #[test]
    fn recent_queries_dedupe_cap_and_round_trip() {
        let mut r = RecentQueries::new();
        r.record("Files");
        r.record("mail");
        r.record("files");
        assert_eq!(r.list(), &["files".to_string(), "mail".to_string()]);
        r.record("  ");
        assert_eq!(r.list().len(), 2);
        let back = RecentQueries::deserialize(&r.serialize());
        assert_eq!(back, r);
        assert_eq!(RecentQueries::deserialize("junk").list().len(), 0);
        assert_eq!(r.clear(), 2);
    }

    #[test]
    fn hostile_query_selection_and_recents_are_bounded() {
        let mut o = OverlayState::new();
        o.show();
        o.set_query(&format!("a\u{202e}b\nc\t{}", "x".repeat(5_000)));
        assert!(!o.query.contains('\u{202e}'));
        assert!(!o.query.contains('\n'));
        assert_eq!(o.query.chars().count(), MAX_SEARCH_QUERY_CHARS);
        // Selection arithmetic does not wrap past i32.
        o.set_result_count(usize::MAX / 2);
        o.selected = usize::MAX / 2 - 1;
        assert_eq!(o.move_selection(5), Some(usize::MAX / 2 - 1));
        assert_eq!(o.move_selection(-3), Some(usize::MAX / 2 - 4));

        let mut r = RecentQueries::new();
        r.record(&format!("  {}  ", "q".repeat(5_000)));
        assert_eq!(r.list()[0].chars().count(), MAX_SEARCH_QUERY_CHARS);
        let mut text = String::from("crabby-search-queries\t1\n");
        for _ in 0..1_000 {
            text.push_str("same\n");
        }
        text.push_str("other\n");
        let back = RecentQueries::deserialize(&text);
        assert_eq!(back.list(), &["same".to_string()]);
        let msg = empty_state_message(&"z".repeat(5_000), 0, &ProviderHealth::default()).unwrap();
        assert!(msg.chars().count() < 120, "{msg}");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_recents_strict_escapes_and_format_sanitize() {
        let text =
            "crabby-search-queries\t1\ngood%25query\nbad%0aescape\nforeign%2Fescape\ntrailing%\n";
        let back = RecentQueries::deserialize(text);
        assert_eq!(back.list(), &["good%query".to_string()]);
        assert_eq!(sanitize_query_text("a\u{2061}b\u{fff9}c\u{3164}d"), "abcd");
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_hotkey_bare_named_keys_and_strict_chords() {
        // Bare/shift-only named keys swallow typing/navigation.
        for bad in [
            "tab",
            "space",
            "enter",
            "delete",
            "f1",
            "shift+tab",
            "shift+space",
            "ctrl++space",
            "ctrl+ctrl+space",
            "+ctrl+space",
            "ctrl+space+",
            "ctrl+\u{7}",
            "ctrl+escape",
        ] {
            assert!(HotkeyChord::parse(bad).is_err(), "{bad:?}");
        }
        assert!(HotkeyChord::parse(&format!("ctrl+{}", "a".repeat(500))).is_err());
        // F-key spelling canonicalizes so conflicts compare equal.
        assert_eq!(HotkeyChord::parse("ctrl+f01").unwrap().key, "F1");
        assert_eq!(
            HotkeyChord::parse("ctrl+f01").unwrap(),
            HotkeyChord::parse("ctrl+f1").unwrap()
        );
        // Directly-constructed chords validate the same way.
        let esc = HotkeyChord {
            ctrl: true,
            alt: false,
            shift: false,
            meta: false,
            key: "escape".into(),
        };
        assert!(esc.validate().is_err());
        let empty = HotkeyChord {
            ctrl: true,
            alt: false,
            shift: false,
            meta: false,
            key: String::new(),
        };
        assert!(empty.validate().is_err());
        // Selection at the usize ceiling must not panic in clamp.
        let mut o = OverlayState::new();
        o.result_count = usize::MAX;
        o.selected = usize::MAX - 1;
        assert!(o.move_selection(1).is_some());
        assert!(o.selected < usize::MAX);
    }
}
