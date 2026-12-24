//! Persisted Recovery preferences: theme, last section, locale.
//! Plain key=value under the per-user state dir; corruption in
//! one line never loses the rest, unknown keys are ignored.

use std::path::PathBuf;

use crate::i18n::Locale;
use crate::{Section, ThemeChoice};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefs {
    pub theme: ThemeChoice,
    pub section: Section,
    pub locale: Locale,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: ThemeChoice::Glass,
            section: Section::Points,
            locale: Locale::En,
        }
    }
}

impl Prefs {
    pub fn parse(text: &str) -> Prefs {
        let mut p = Prefs::default();
        if text.len() > 64 * 1024 {
            return p;
        }
        // No BOM repair: serialize() never emits one, so a
        // BOM-prefixed first line is not a writer line and
        // must not be stripped into an applied key.
        // A duplicated key with conflicting (or valid-then-
        // invalid) values is ambiguous evidence: that key
        // falls back to its default instead of last-wins.
        // Identical duplicates are not a conflict.
        fn fold<T: PartialEq + Copy>(
            slot: &mut T,
            seen: &mut Option<Option<T>>,
            parsed: Option<T>,
            default: T,
        ) {
            match seen {
                None => {
                    *seen = Some(parsed);
                    if let Some(v) = parsed {
                        *slot = v;
                    }
                }
                Some(first) if *first == parsed => {}
                Some(_) => *slot = default,
            }
        }
        let (mut theme_seen, mut section_seen, mut locale_seen) = (None, None, None);
        // Exact writer spelling `key=value` per line: trim()
        // (and lines() eating CR) repaired padded/NBSP/CRLF
        // spellings into applied preferences. split('\n')
        // keeps a CR in the value, where it fails to parse.
        for line in text.split('\n') {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            // Exact writer values only: CLI/env leniency
            // (parse_theme/Section::parse case-folding and
            // restore/boot aliases, Locale::parse region/
            // codeset spellings) must not repair persisted
            // values serialize() never emits.
            match (k, v) {
                ("theme", v) => fold(
                    &mut p.theme,
                    &mut theme_seen,
                    match v {
                        "light" => Some(ThemeChoice::Light),
                        "dark" => Some(ThemeChoice::Dark),
                        "glass" => Some(ThemeChoice::Glass),
                        _ => None,
                    },
                    ThemeChoice::Glass,
                ),
                ("section", v) => fold(
                    &mut p.section,
                    &mut section_seen,
                    match v {
                        "points" => Some(Section::Points),
                        "backup" => Some(Section::Backup),
                        "startup" => Some(Section::Startup),
                        "reset" => Some(Section::Reset),
                        "drive" => Some(Section::Drive),
                        _ => None,
                    },
                    Section::Points,
                ),
                ("locale", v) => fold(
                    &mut p.locale,
                    &mut locale_seen,
                    match v {
                        "en" => Some(Locale::En),
                        "fr" => Some(Locale::Fr),
                        "de" => Some(Locale::De),
                        "es" => Some(Locale::Es),
                        _ => None,
                    },
                    Locale::En,
                ),
                _ => {}
            }
        }
        p
    }

    pub fn serialize(&self) -> String {
        let theme = match self.theme {
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::Glass => "glass",
        };
        let section = match self.section {
            Section::Points => "points",
            Section::Backup => "backup",
            Section::Startup => "startup",
            Section::Reset => "reset",
            Section::Drive => "drive",
        };
        format!(
            "theme={theme}\nsection={section}\nlocale={}\n",
            self.locale.code()
        )
    }

    pub fn path() -> Option<PathBuf> {
        Self::resolve_path(
            std::env::var_os("CRABBY_RECOVERY_PREFS"),
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("HOME"),
        )
    }

    /// Absolute paths only: a relative override or HOME would
    /// resolve under the session cwd, so prefs would be read
    /// from and written to whatever directory the app happened
    /// to launch in.
    fn resolve_path(
        env_prefs: Option<std::ffi::OsString>,
        xdg_state: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
    ) -> Option<PathBuf> {
        // Absolute and traversal-free: a '..' component would
        // let the resolved prefs land outside the named tree
        // (and alias past the symlink-component check).
        let usable = |p: &PathBuf| {
            p.is_absolute()
                && !p.components().any(|c| c == std::path::Component::ParentDir)
                && !p
                    .to_string_lossy()
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
        };
        if let Some(p) = env_prefs.map(PathBuf::from) {
            // An explicit override that is relative refuses
            // outright instead of silently writing the default
            // location the caller did not name.
            return if usable(&p) { Some(p) } else { None };
        }
        let base = xdg_state
            .map(PathBuf::from)
            .filter(|p| usable(p))
            .or_else(|| {
                home.map(PathBuf::from)
                    .filter(|p| usable(p))
                    .map(|h| h.join(".local/state"))
            })?;
        Some(base.join("crabby-recovery").join("prefs.txt"))
    }

    pub fn load() -> Prefs {
        let Some(path) = Self::path() else {
            return Prefs::default();
        };
        Self::load_from(&path)
    }

    fn load_from(path: &std::path::Path) -> Prefs {
        use std::io::Read;
        // Parity with save: a relative/traversing path or a
        // symlinked parent component is never read through.
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Prefs::default();
        }
        if let Some(parent) = path.parent() {
            if check_parent_components(parent).is_err() {
                return Prefs::default();
            }
        }
        // Bounded load: an oversized or non-UTF8 prefs file is
        // ignored (defaults), never read whole into memory. A
        // symlinked prefs file is not read through (save
        // replaces it by rename, so load must not trust a
        // target save would never write), and a fifo at the
        // prefs path refuses instead of blocking on open.
        // Defaults cover every refusal.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
            // Linux/Android vs macOS/BSD, as in crabby-login.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = 0o400000 | 0o4000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let flags = 0x0100 | 0x0004;
            options.custom_flags(flags);
        }
        let Ok(file) = options.open(path) else {
            return Prefs::default();
        };
        if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Prefs::default();
        }
        let mut buf = Vec::new();
        if file.take(64 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 {
            return Prefs::default();
        }
        String::from_utf8(buf)
            .map(|t| Prefs::parse(&t))
            .unwrap_or_default()
    }

    /// Best-effort save; failure is reported, never fatal.
    /// Atomic: unique create_new temp (0600 on Unix) + fsync +
    /// rename, so a symlink at the prefs path is replaced, never
    /// followed, and a crash cannot leave a torn file. A
    /// symlinked or non-directory component of the parent path
    /// refuses before anything is created: rename would
    /// otherwise land the prefs inside the link target.
    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no state directory available")?;
        self.save_to(&path)
    }

    fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err("prefs path is not absolute".to_string());
        }
        let parent = path.parent().ok_or("prefs path has no parent")?;
        check_parent_components(parent)?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        // Re-check after creation: a component swapped for a
        // symlink between the preflight and mkdir must not
        // redirect the temp+rename either.
        check_parent_components(parent)?;
        let mut attempt = 0u32;
        let (tmp, mut file) = loop {
            let cand = parent.join(format!(".prefs.txt.tmp-{}-{attempt}", std::process::id()));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&cand) {
                Ok(f) => break (cand, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        let result = (|| -> Result<(), String> {
            file.write_all(self.serialize().as_bytes())
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);
            std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
            // Fsync the parent so the rename itself is durable.
            #[cfg(unix)]
            {
                let dir = std::fs::File::open(parent).map_err(|e| e.to_string())?;
                dir.sync_all().map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

/// Every existing component of `parent` must be a plain
/// directory. macOS's own /tmp, /var and /etc links to their
/// canonical /private targets are exempt so state under a
/// runner temp dir keeps working.
fn check_parent_components(parent: &std::path::Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue; // not created yet; create_dir_all makes it
        };
        if md.file_type().is_symlink() {
            if is_macos_canonical_link(&cur) {
                continue;
            }
            return Err(format!(
                "prefs directory component is a symlink: {}",
                cur.display()
            ));
        }
        if !md.is_dir() {
            return Err(format!(
                "prefs directory component is not a directory: {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

fn is_macos_canonical_link(path: &std::path::Path) -> bool {
    // macOS only: on Linux a planted /tmp -> private/tmp link is
    // exactly the symlink escape this check exists to refuse.
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    matches!(
        (path.to_str(), target.to_str()),
        (Some("/tmp"), Some("private/tmp"))
            | (Some("/var"), Some("private/var"))
            | (Some("/etc"), Some("private/etc"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefs_roundtrip_and_corruption() {
        let p = Prefs {
            theme: ThemeChoice::Dark,
            section: Section::Drive,
            locale: Locale::Fr,
        };
        assert_eq!(Prefs::parse(&p.serialize()), p);
        let messy = "theme=dark\ngarbage line\nsection=nope\nlocale=de\nfuture=1\n";
        let q = Prefs::parse(messy);
        assert_eq!(q.theme, ThemeChoice::Dark);
        assert_eq!(q.section, Section::Points);
        assert_eq!(q.locale, Locale::De);
        // proof158: a BOM is not stripped into a writer key.
        assert_eq!(
            Prefs::parse("\u{feff}theme=dark\n").theme,
            ThemeChoice::Glass
        );
    }

    #[test]
    fn resolve_path_absolute_only() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        #[cfg(not(windows))]
        let (abs, home) = ("/abs/prefs.txt", "/home/u");
        #[cfg(windows)]
        let (abs, home) = (r"C:\abs\prefs.txt", r"C:\home\u");
        // Relative override and relative HOME are ignored, never
        // resolved under the session cwd.
        assert_eq!(
            Prefs::resolve_path(os("rel/prefs.txt"), None, os("relhome")),
            None
        );
        assert_eq!(
            Prefs::resolve_path(os(abs), None, None),
            Some(PathBuf::from(abs))
        );
        assert_eq!(
            Prefs::resolve_path(None, os("relstate"), os(home)),
            Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("crabby-recovery")
                    .join("prefs.txt")
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlinked_parent_dir() {
        let base =
            std::env::temp_dir().join(format!("crabby-recovery-prefs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "keep").unwrap();
        let state = base.join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("crabby-recovery")).unwrap();
        let p = Prefs::default();
        let err = p
            .save_to(&state.join("crabby-recovery").join("prefs.txt"))
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Nothing written through the link.
        assert!(!victim.join("prefs.txt").exists());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep"
        );
        // A plain parent saves fine, and a symlinked prefs file
        // itself is replaced, never followed.
        let plain = base.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::os::unix::fs::symlink(victim.join("keep.txt"), plain.join("prefs.txt")).unwrap();
        p.save_to(&plain.join("prefs.txt")).unwrap();
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep"
        );
        assert_eq!(
            Prefs::parse(&std::fs::read_to_string(plain.join("prefs.txt")).unwrap()),
            p
        );
        // Relative destination refuses outright.
        assert!(p.save_to(std::path::Path::new("rel/prefs.txt")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlinked_and_fifo_prefs() {
        let base =
            std::env::temp_dir().join(format!("crabby-recovery-prefs-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Marked prefs at the link target: load must not trust
        // a target save would never write.
        let target = base.join("target.txt");
        std::fs::write(&target, "theme=dark\nsection=reset\n").unwrap();
        let link = base.join("prefs.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(Prefs::load_from(&link), Prefs::default());
        // A fifo prefs file loads as defaults, never blocks.
        let fifo = base.join("fifo.txt");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert_eq!(Prefs::load_from(&fifo), Prefs::default());
        // A plain prefs file still loads.
        assert_eq!(Prefs::load_from(&target).theme, ThemeChoice::Dark);
        // Symlinked parent: load parity with save (defaults).
        let linkdir = base.join("linkdir");
        std::os::unix::fs::symlink(&base, &linkdir).unwrap();
        assert_eq!(
            Prefs::load_from(&linkdir.join("target.txt")),
            Prefs::default()
        );
        // Relative path loads as defaults.
        assert_eq!(
            Prefs::load_from(std::path::Path::new("rel/prefs.txt")),
            Prefs::default()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_duplicate_conflicting_keys_fall_back_to_default() {
        // Last-wins on a duplicated key is ambiguous evidence:
        // the conflicting key falls back to its default, other
        // keys still apply, identical duplicates are fine.
        let p = Prefs::parse("theme=dark\ntheme=light\nsection=drive\nlocale=fr\nlocale=de\n");
        assert_eq!(p.theme, ThemeChoice::Glass);
        assert_eq!(p.section, Section::Drive);
        assert_eq!(p.locale, Locale::En);
        // Valid then invalid (or the reverse) is still a conflict.
        assert_eq!(
            Prefs::parse("theme=dark\ntheme=bogus\n").theme,
            ThemeChoice::Glass
        );
        assert_eq!(
            Prefs::parse("section=bogus\nsection=reset\n").section,
            Section::Points
        );
        // Identical duplicates are not conflicts; proof158:
        // case/region-variant spellings are not writer values,
        // so they conflict with the canonical duplicate.
        let p = Prefs::parse("theme=dark\ntheme=dark\nlocale=fr\nlocale=fr\n");
        assert_eq!(p.theme, ThemeChoice::Dark);
        assert_eq!(p.locale, Locale::Fr);
        let p = Prefs::parse("theme=dark\ntheme=DARK\nlocale=fr\nlocale=fr_FR.UTF-8\n");
        assert_eq!(p.theme, ThemeChoice::Glass);
        assert_eq!(p.locale, Locale::En);
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_prefs_parent_traversal_refused() {
        #[cfg(not(windows))]
        {
            let os = |s: &str| Some(std::ffi::OsString::from(s));
            assert_eq!(
                Prefs::resolve_path(os("/tmp/../etc/prefs.txt"), None, None),
                None
            );
            assert_eq!(Prefs::resolve_path(None, os("/tmp/../etc"), None), None);
            assert!(Prefs::default()
                .save_to(std::path::Path::new("/tmp/../etc/prefs.txt"))
                .is_err());
            assert_eq!(
                Prefs::load_from(std::path::Path::new("/tmp/../etc/prefs.txt")),
                Prefs::default()
            );
        }
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_prefs_exact_key_value_spelling() {
        // trim() on key and value (plus lines() eating CR)
        // repaired padded/NBSP/CRLF spellings the writer never
        // emits into applied preferences.
        assert_eq!(Prefs::parse("theme=dark\n").theme, ThemeChoice::Dark);
        for text in [
            "theme = dark\n",
            " theme=dark\n",
            "theme=dark \n",
            "theme=dark\r\n",
            "\u{a0}theme=dark\n",
            "theme=\u{a0}dark\n",
            "\ttheme=dark\n",
        ] {
            assert_eq!(Prefs::parse(text).theme, ThemeChoice::Glass, "{text:?}");
        }
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_prefs_exact_writer_values_and_no_bom_repair() {
        // serialize() emits exact lower-case theme/section and
        // Locale::code(), with no BOM. CLI/env leniency
        // (case-folding, section aliases restore/boot, locale
        // region/codeset spellings) must not repair persisted
        // values, and a BOM must not be stripped into a key.
        let p = Prefs::parse("theme=dark\nsection=drive\nlocale=fr\n");
        assert_eq!(p.theme, ThemeChoice::Dark);
        assert_eq!(p.section, Section::Drive);
        assert_eq!(p.locale, Locale::Fr);
        for text in ["theme=DARK\n", "theme=Dark\n", "\u{feff}theme=dark\n"] {
            assert_eq!(Prefs::parse(text).theme, ThemeChoice::Glass, "{text:?}");
        }
        for text in ["section=restore\n", "section=boot\n", "section=DRIVE\n"] {
            assert_eq!(Prefs::parse(text).section, Section::Points, "{text:?}");
        }
        for text in ["locale=FR\n", "locale=fr-FR\n", "locale=fr_FR.UTF-8\n"] {
            assert_eq!(Prefs::parse(text).locale, Locale::En, "{text:?}");
        }
        // An alias duplicate is now a conflicting duplicate,
        // not an identical one: the key falls back to default.
        assert_eq!(
            Prefs::parse("theme=dark\ntheme=DARK\n").theme,
            ThemeChoice::Glass
        );
        assert_eq!(
            Prefs::parse("locale=fr\nlocale=fr_FR.UTF-8\n").locale,
            Locale::En
        );
    }
}
