//! Keyboard shortcut registry: chord parsing/formatting,
//! conflict detection, and the default Crabby WM keymap.
//! Registration is model-only until a compositor/global-hotkey
//! channel exists (see `probe`); conflicts are still detected
//! here so the keymap is always internally consistent.

use crate::model::{Direction, LayoutKind, SnapZone};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Chord {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub sup: bool,
    /// Canonical key name: "Tab", "Left", "1", "H", "Space", ...
    pub key: String,
}

impl Chord {
    pub fn new(key: &str) -> Chord {
        Chord {
            ctrl: false,
            alt: false,
            shift: false,
            sup: false,
            key: canonical_key(key),
        }
    }
    pub fn alt(key: &str) -> Chord {
        Chord {
            alt: true,
            ..Chord::new(key)
        }
    }
    pub fn sup(key: &str) -> Chord {
        Chord {
            sup: true,
            ..Chord::new(key)
        }
    }
    pub fn sup_shift(key: &str) -> Chord {
        Chord {
            sup: true,
            shift: true,
            ..Chord::new(key)
        }
    }

    /// Parse "Super+Shift+1", "Alt+Tab", "Ctrl+Alt+T".
    /// "Win"/"Meta"/"Cmd" are accepted aliases for Super.
    pub fn parse(s: &str) -> Result<Chord, String> {
        let mut chord = Chord::new("");
        // Empty parts are malformed (`Super++`, `Alt+`), not
        // silently dropped into a different chord.
        let parts: Vec<&str> = s.split('+').map(|p| p.trim()).collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err("chord has an empty part".into());
        }
        if parts.is_empty() {
            return Err("empty chord".into());
        }
        for part in &parts[..parts.len() - 1] {
            // Duplicate modifiers (incl. alias spellings) are
            // malformed, not silently the same chord.
            let slot = match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => &mut chord.ctrl,
                "alt" => &mut chord.alt,
                "shift" => &mut chord.shift,
                "super" | "win" | "meta" | "cmd" | "command" => &mut chord.sup,
                other => return Err(format!("unknown modifier {other:?}")),
            };
            if *slot {
                return Err(format!("duplicate modifier {part:?}"));
            }
            *slot = true;
        }
        let raw_key = parts[parts.len() - 1];
        // Bounded plain key name: no controls, spaces or
        // absurd function-key numbers.
        // ASCII key names only: slicing a multibyte key at
        // byte 1 panicked, and a non-ASCII "key" is not a
        // key name this registry can bind. F-keys are
        // canonical (F1..F35, no leading zero).
        let f_key_bad = raw_key.len() > 1
            && raw_key.as_bytes()[0].eq_ignore_ascii_case(&b'f')
            && raw_key[1..].bytes().all(|b| b.is_ascii_digit())
            && (raw_key[1..].starts_with('0')
                || raw_key[1..]
                    .parse::<u32>()
                    .map_or(true, |n| !(1..=35).contains(&n)));
        if raw_key.len() > 16
            || !raw_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || f_key_bad
        {
            return Err(format!("bad key {raw_key:?}"));
        }
        chord.key = canonical_key(raw_key);
        if chord.key.is_empty() || is_modifier_name(&chord.key) {
            return Err("chord has no key".into());
        }
        Ok(chord)
    }

    pub fn format(&self) -> String {
        let mut out = String::new();
        if self.ctrl {
            out.push_str("Ctrl+");
        }
        if self.alt {
            out.push_str("Alt+");
        }
        if self.sup {
            out.push_str("Super+");
        }
        if self.shift {
            out.push_str("Shift+");
        }
        out.push_str(&self.key);
        out
    }
}

fn is_modifier_name(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "ctrl" | "control" | "alt" | "shift" | "super" | "win" | "meta" | "cmd" | "command"
    )
}

impl Chord {
    /// Canonical form for registry comparisons: a forged
    /// struct literal (`key: "tab"`) is the same physical
    /// chord as `Chord::alt("Tab")` and must conflict.
    fn canonical(&self) -> Chord {
        Chord {
            key: canonical_key(&self.key),
            ..*self
        }
    }
    fn is_valid(&self) -> bool {
        // Same key grammar as parse (proof20): registering a
        // forged Chord must not install un-fireable keys
        // (F99, spaces, controls, non-ASCII) parse refuses.
        let key = &self.key;
        if key.is_empty() || key.len() > 16 || is_modifier_name(key) {
            return false;
        }
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
        let f_key_bad = key.len() > 1
            && key.as_bytes()[0].eq_ignore_ascii_case(&b'f')
            && key[1..].bytes().all(|b| b.is_ascii_digit())
            && (key[1..].starts_with('0')
                || key[1..]
                    .parse::<u32>()
                    .map_or(true, |n| !(1..=35).contains(&n)));
        !f_key_bad
    }
}

fn canonical_key(k: &str) -> String {
    match k.trim().to_ascii_lowercase().as_str() {
        "tab" => "Tab".into(),
        "space" => "Space".into(),
        "enter" | "return" => "Enter".into(),
        "escape" | "esc" => "Escape".into(),
        "left" => "Left".into(),
        "right" => "Right".into(),
        "up" => "Up".into(),
        "down" => "Down".into(),
        "home" => "Home".into(),
        "end" => "End".into(),
        other if other.len() == 1 => other.to_ascii_uppercase(),
        other => {
            let mut c = other.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum WmAction {
    AltTabNext,
    AltTabPrev,
    SwitchWorkspace(usize),
    MoveWindowToWorkspace(usize),
    FocusDirection(Direction),
    Snap(SnapZone),
    ToggleMaximize,
    Minimize,
    ToggleFullscreen,
    ToggleFloating,
    SetLayout(LayoutKind),
    /// Always routed through a confirmation dialog; the
    /// registry itself never closes anything.
    CloseWindow,
    WorkspaceOverview,
    NewWorkspace,
}

impl WmAction {
    pub fn describe(&self) -> String {
        match self {
            WmAction::AltTabNext => "Alt-Tab switcher (next)".into(),
            WmAction::AltTabPrev => "Alt-Tab switcher (previous)".into(),
            WmAction::SwitchWorkspace(i) => format!("Switch to workspace {}", i.saturating_add(1)),
            WmAction::MoveWindowToWorkspace(i) => {
                format!("Move window to workspace {}", i.saturating_add(1))
            }
            WmAction::FocusDirection(d) => format!("Focus {d:?}"),
            WmAction::Snap(z) => format!("Snap: {}", z.label()),
            WmAction::ToggleMaximize => "Maximize / restore".into(),
            WmAction::Minimize => "Minimize".into(),
            WmAction::ToggleFullscreen => "Fullscreen".into(),
            WmAction::ToggleFloating => "Toggle floating".into(),
            WmAction::SetLayout(l) => format!("Layout: {}", l.label()),
            WmAction::CloseWindow => "Close window (asks first)".into(),
            WmAction::WorkspaceOverview => "Workspace overview".into(),
            WmAction::NewWorkspace => "New workspace".into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ShortcutRegistry {
    entries: Vec<(Chord, WmAction)>,
}

impl ShortcutRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register, refusing a chord that is already bound (the
    /// existing binding is named in the error).
    pub fn register(&mut self, chord: Chord, action: WmAction) -> Result<(), String> {
        let chord = chord.canonical();
        // A workspace index at/past the model cap can never
        // exist; installing it reports a live binding that can
        // never fire (proof21).
        if let WmAction::SwitchWorkspace(i) | WmAction::MoveWindowToWorkspace(i) = action {
            if i >= crate::model::MAX_WORKSPACES {
                return Err(format!("workspace index {i} is uncreatable"));
            }
        }
        if !chord.is_valid() {
            return Err(format!("invalid chord {:?}", chord.format()));
        }
        if let Some((_, existing)) = self.entries.iter().find(|(c, _)| c.canonical() == chord) {
            return Err(format!(
                "{} is already bound to {:?}",
                chord.format(),
                existing.describe()
            ));
        }
        self.entries.push((chord, action));
        Ok(())
    }

    /// Rebind: replace any existing binding for the chord.
    /// An invalid chord (empty / modifier-only, as `register`
    /// refuses) is a no-op: rebind must not become the
    /// back door that installs un-fireable bindings.
    pub fn rebind(&mut self, chord: Chord, action: WmAction) {
        let chord = chord.canonical();
        if let WmAction::SwitchWorkspace(i) | WmAction::MoveWindowToWorkspace(i) = action {
            if i >= crate::model::MAX_WORKSPACES {
                return;
            }
        }
        if !chord.is_valid() {
            return;
        }
        self.entries.retain(|(c, _)| c.canonical() != chord);
        self.entries.push((chord, action));
    }

    pub fn unregister(&mut self, chord: &Chord) -> bool {
        let chord = chord.canonical();
        let before = self.entries.len();
        self.entries.retain(|(c, _)| c.canonical() != chord);
        self.entries.len() != before
    }

    pub fn lookup(&self, chord: &Chord) -> Option<&WmAction> {
        let chord = chord.canonical();
        self.entries
            .iter()
            .find(|(c, _)| c.canonical() == chord)
            .map(|(_, a)| a)
    }

    pub fn entries(&self) -> &[(Chord, WmAction)] {
        &self.entries
    }

    pub fn defaults() -> ShortcutRegistry {
        let mut r = ShortcutRegistry::new();
        let mut add = |chord: Chord, action: WmAction| {
            r.register(chord, action)
                .expect("default keymap has no conflicts");
        };
        add(Chord::alt("Tab"), WmAction::AltTabNext);
        add(
            Chord {
                alt: true,
                shift: true,
                ..Chord::new("Tab")
            },
            WmAction::AltTabPrev,
        );
        for i in 0..9 {
            add(
                Chord::sup(&(i + 1).to_string()),
                WmAction::SwitchWorkspace(i),
            );
            add(
                Chord::sup_shift(&(i + 1).to_string()),
                WmAction::MoveWindowToWorkspace(i),
            );
        }
        add(Chord::sup("H"), WmAction::FocusDirection(Direction::Left));
        add(Chord::sup("L"), WmAction::FocusDirection(Direction::Right));
        add(Chord::sup("K"), WmAction::FocusDirection(Direction::Up));
        add(Chord::sup("J"), WmAction::FocusDirection(Direction::Down));
        add(Chord::sup("Left"), WmAction::Snap(SnapZone::LeftHalf));
        add(Chord::sup("Right"), WmAction::Snap(SnapZone::RightHalf));
        add(Chord::sup("Up"), WmAction::ToggleMaximize);
        add(Chord::sup("Down"), WmAction::Minimize);
        add(Chord::sup("F"), WmAction::ToggleFullscreen);
        add(Chord::sup("Space"), WmAction::ToggleFloating);
        add(Chord::sup("Q"), WmAction::CloseWindow);
        add(Chord::sup("Tab"), WmAction::WorkspaceOverview);
        add(Chord::sup("N"), WmAction::NewWorkspace);
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("1")
            },
            WmAction::SetLayout(LayoutKind::Bsp),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("2")
            },
            WmAction::SetLayout(LayoutKind::Grid),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("3")
            },
            WmAction::SetLayout(LayoutKind::MasterStack),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("4")
            },
            WmAction::SetLayout(LayoutKind::Floating),
        );
        r
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_noncanonical_chord_conflict_and_modifier_key_refused() {
        let mut r = ShortcutRegistry::new();
        let forged = Chord {
            ctrl: false,
            alt: true,
            shift: false,
            sup: false,
            key: "tab".into(),
        };
        r.register(forged, WmAction::AltTabNext).unwrap();
        assert!(r.register(Chord::alt("Tab"), WmAction::AltTabPrev).is_err());
        assert_eq!(
            r.lookup(&Chord::alt("TAB")).map(|a| format!("{a:?}")),
            Some("AltTabNext".into())
        );
        assert!(Chord::parse("Super++").is_err());
        assert!(Chord::parse("Alt+").is_err());
        assert!(Chord::parse("Super").is_err());
    }
    use super::*;

    #[test]
    fn chord_parse_format_roundtrip() {
        for s in [
            "Alt+Tab",
            "Super+Shift+1",
            "Ctrl+Alt+T",
            "Super+Space",
            "Super+H",
        ] {
            assert_eq!(Chord::parse(s).unwrap().format(), s);
        }
        assert_eq!(Chord::parse("win+left").unwrap(), Chord::sup("Left"));
        assert_eq!(Chord::parse("meta+esc").unwrap().key, "Escape");
        assert!(Chord::parse("Hyper+X").is_err());
        assert!(Chord::parse("").is_err());
    }

    #[test]
    fn registry_conflicts_and_defaults() {
        let mut r = ShortcutRegistry::defaults();
        assert_eq!(r.lookup(&Chord::alt("Tab")), Some(&WmAction::AltTabNext));
        assert_eq!(
            r.lookup(&Chord::sup("3")),
            Some(&WmAction::SwitchWorkspace(2))
        );
        assert_eq!(
            r.lookup(&Chord::sup_shift("3")),
            Some(&WmAction::MoveWindowToWorkspace(2))
        );
        // Duplicate registration is refused and names the holder.
        let err = r
            .register(Chord::alt("Tab"), WmAction::Minimize)
            .unwrap_err();
        assert!(err.contains("Alt+Tab"), "{err}");
        // Rebind replaces; unregister removes.
        r.rebind(Chord::alt("Tab"), WmAction::WorkspaceOverview);
        assert_eq!(
            r.lookup(&Chord::alt("Tab")),
            Some(&WmAction::WorkspaceOverview)
        );
        assert!(r.unregister(&Chord::alt("Tab")));
        assert!(r.lookup(&Chord::alt("Tab")).is_none());
        // Every default chord is unique (register would have
        // panicked otherwise) and described.
        assert!(r.entries().len() > 30);
        for (_, a) in r.entries() {
            assert!(!a.describe().is_empty());
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_rebind_refuses_invalid_chords_and_describe_saturates() {
        let mut r = ShortcutRegistry::new();
        r.rebind(Chord::new("Shift"), WmAction::Minimize);
        r.rebind(Chord::new(""), WmAction::Minimize);
        assert!(r.lookup(&Chord::new("Shift")).is_none());
        assert!(r.lookup(&Chord::new("")).is_none());
        assert!(r.entries().is_empty());
        // Valid rebind still replaces.
        r.rebind(Chord::sup("1"), WmAction::Minimize);
        r.rebind(Chord::sup("1"), WmAction::ToggleMaximize);
        assert_eq!(r.entries().len(), 1);
        assert!(!WmAction::SwitchWorkspace(usize::MAX).describe().is_empty());
        assert!(!WmAction::MoveWindowToWorkspace(usize::MAX)
            .describe()
            .is_empty());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_chord_duplicate_modifiers_and_junk_keys_refused() {
        assert!(Chord::parse("Ctrl+Alt+T").is_ok());
        for bad in [
            "Ctrl+Ctrl+T",
            "Super+Win+T",
            "Ctrl+Control+T",
            "Ctrl+\u{1}",
            "Ctrl+My Key",
            "Ctrl+F999999",
            "Ctrl+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_chord_multibyte_key_refused_not_panic() {
        assert!(Chord::parse("Ctrl+\u{e9}").is_err());
        assert!(Chord::parse("Ctrl+\u{1f600}").is_err());
        assert!(
            Chord::parse("Ctrl+F01").is_err(),
            "non-canonical F01 accepted"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_registry_refuses_unparseable_keys() {
        let mut r = ShortcutRegistry::new();
        assert!(r.register(Chord::new("F99"), WmAction::Minimize).is_err());
        assert!(r.register(Chord::new("a b"), WmAction::Minimize).is_err());
        assert!(r.register(Chord::new("+"), WmAction::Minimize).is_err());
        r.rebind(Chord::new("F99"), WmAction::Minimize);
        assert!(r.entries().is_empty(), "invalid chords installed");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_registry_refuses_uncreatable_workspace_actions() {
        let mut r = ShortcutRegistry::new();
        assert!(r
            .register(Chord::sup("0"), WmAction::SwitchWorkspace(12))
            .is_err());
        assert!(r
            .register(Chord::sup("9"), WmAction::MoveWindowToWorkspace(usize::MAX))
            .is_err());
        r.rebind(Chord::sup("8"), WmAction::SwitchWorkspace(usize::MAX));
        assert!(
            r.entries().is_empty(),
            "unfireable bindings installed: {:?}",
            r.entries()
        );
        assert!(r
            .register(Chord::sup("1"), WmAction::SwitchWorkspace(11))
            .is_ok());
    }
}
