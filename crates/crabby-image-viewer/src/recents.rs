//! Recent photos: the last opened files, persisted as a small
//! text list beside the slideshow settings so relaunching the
//! viewer offers one-click reopening from the empty state.
//! Most-recent first, de-duplicated, capped; missing files are
//! pruned on load (a recent that no longer exists is a broken
//! promise). Paths are stored one per line with backslash
//! escaping for newline/backslash in names.

use std::path::PathBuf;

pub const MAX_RECENTS: usize = 12;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recents {
    pub paths: Vec<PathBuf>,
}

impl Recents {
    /// Record an opened photo (moves it to the front).
    pub fn record(&mut self, path: PathBuf) {
        if path.as_os_str().is_empty() {
            return; // an empty path is not a recent
        }
        // Normalise forged state (empty/duplicate/alias
        // entries) before capping: truncating first dropped
        // a unique entry behind twelve copies of one path.
        // Identity is the library's lexical normalisation,
        // so `sub/../a.jpg` is the same recent as `a.jpg`.
        // Raw-spelling duplicates short-circuit before
        // normalisation allocates per forged copy; the
        // recorded path's identity is computed once.
        let path_identity = crate::library::normalized_path(&path);
        let mut seen: std::collections::HashSet<PathBuf> = Default::default();
        let mut kept: Vec<PathBuf> = Vec::new();
        for p in self.paths.drain(..) {
            if kept.len() >= MAX_RECENTS {
                break;
            }
            // Exact copies of a kept/recorded path skip
            // normalisation (kept is capped at MAX_RECENTS,
            // so this stays a tiny memcmp loop).
            if p.as_os_str().is_empty()
                || p.as_os_str() == path.as_os_str()
                || kept.iter().any(|k| k.as_os_str() == p.as_os_str())
            {
                continue;
            }
            let identity = crate::library::normalized_path(&p);
            if identity == path_identity || !seen.insert(identity) {
                continue;
            }
            kept.push(p);
        }
        self.paths = kept;
        self.paths.insert(0, path);
        self.paths.truncate(MAX_RECENTS);
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# Crabby Image Viewer recent photos\n");
        let mut written: Vec<PathBuf> = Vec::new();
        let mut written_raw: Vec<&std::path::Path> = Vec::new();
        for p in self.paths.iter() {
            if written.len() >= MAX_RECENTS {
                break;
            }
            // Skip what the loader would drop or dedupe
            // (empty/duplicate paths) so the persisted list
            // matches the in-memory one, and stay inside the
            // bounded-load cap: one forged huge path used to
            // make the whole file unloadable.
            // Alias identity, like record/loader: exact
            // dedupe let twelve spellings of one file crowd
            // a unique recent out at the cap.
            // Oversized paths are skipped before any
            // normalisation/encoding materialises them:
            // escaped form is never shorter than the raw
            // path, so past the load cap it cannot fit.
            if p.as_os_str().is_empty()
                || written_raw.iter().any(|w| w.as_os_str() == p.as_os_str())
                || p.as_os_str().len() as u64 > crate::safeio::MAX_PREFS_BYTES
                || written.contains(&crate::library::normalized_path(p))
            {
                continue;
            }
            let mark = out.len();
            // A path equal to the header line (or starting
            // with '#') is escaped so the loader does not
            // read it as the header/comment.
            #[cfg(unix)]
            let starts_hash = {
                use std::os::unix::ffi::OsStrExt;
                p.as_os_str().as_bytes().first() == Some(&b'#')
            };
            #[cfg(not(unix))]
            let starts_hash = p.to_str().is_some_and(|s| s.starts_with('#'));
            if starts_hash {
                out.push('\\');
            }
            // display() mangled non-UTF8 names into U+FFFD,
            // so the recent reopened a different (or no)
            // file. Valid-UTF8 paths keep the readable form;
            // other Unix paths round-trip byte-exact as
            // \xNN escapes.
            #[cfg(unix)]
            let raw: Option<Vec<u8>> = {
                use std::os::unix::ffi::OsStrExt;
                let bytes = p.as_os_str().as_bytes();
                if std::str::from_utf8(bytes).is_ok() {
                    None
                } else {
                    Some(bytes.to_vec())
                }
            };
            #[cfg(not(unix))]
            let raw: Option<Vec<u8>> = None;
            if let Some(bytes) = raw {
                for &b in &bytes {
                    match b {
                        b'\\' => out.push_str("\\\\"),
                        b'\n' => out.push_str("\\n"),
                        b'\r' => out.push_str("\\r"),
                        0x20..=0x7e => out.push(b as char),
                        _ => out.push_str(&format!("\\x{b:02x}")),
                    }
                }
            } else {
                for c in p.display().to_string().chars() {
                    match c {
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        // Raw control bytes (NUL, ESC, tab)
                        // in the file are log/terminal
                        // injection; \xNN round-trips them.
                        c if c.is_control() && (c as u32) < 0x80 => {
                            out.push_str(&format!("\\x{:02x}", c as u32))
                        }
                        // C1 controls are multi-byte UTF-8:
                        // escape the bytes like bidi chars,
                        // a raw \x85 byte is invalid UTF-8.
                        c if c.is_control() => {
                            let mut buf = [0u8; 4];
                            for &b in c.encode_utf8(&mut buf).as_bytes() {
                                out.push_str(&format!("\\x{b:02x}"));
                            }
                        }
                        // Bidi overrides likewise: escape the
                        // UTF-8 bytes, the loader rebuilds
                        // the exact path.
                        c if matches!(
                            c,
                            '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                        ) =>
                        {
                            let mut buf = [0u8; 4];
                            for &b in c.encode_utf8(&mut buf).as_bytes() {
                                out.push_str(&format!("\\x{b:02x}"));
                            }
                        }
                        c => out.push(c),
                    }
                }
            }
            out.push('\n');
            if out.len() as u64 > crate::safeio::MAX_PREFS_BYTES {
                // Skip this entry, not every later valid
                // recent: one forged huge path dropped the
                // rest of the list while save reported Ok.
                out.truncate(mark);
                continue;
            }
            written.push(crate::library::normalized_path(p));
            written_raw.push(p.as_path());
        }
        out
    }

    pub fn from_text(text: &str) -> Self {
        if text.len() as u64 > crate::safeio::MAX_PREFS_BYTES {
            return Self::default();
        }
        let mut r = Recents::default();
        for line in text.lines() {
            // No trimming and no comment skipping beyond the
            // exact header: a path may legitimately start with
            // '#' or carry leading/trailing spaces, and the old
            // trim/'#' skip silently dropped such recents.
            if line.is_empty() || line == "# Crabby Image Viewer recent photos" {
                continue;
            }
            // The writer escapes control/bidi/invisible
            // characters; a raw one is not a line it
            // produced (terminal/log injection in the file).
            if line.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
            }) {
                continue;
            }
            // Decode to bytes so \xNN escapes restore
            // non-UTF8 Unix paths exactly; plain text is
            // its own UTF-8 bytes.
            let mut bytes: Vec<u8> = Vec::new();
            let mut chars = line.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('n') => bytes.push(b'\n'),
                        Some('r') => bytes.push(b'\r'),
                        Some('x') => {
                            // Peek, don't consume: an invalid
                            // escape (`\xZZ`) used to eat the
                            // following characters, mangling
                            // the path instead of keeping it
                            // literal.
                            let mut probe = chars.clone();
                            // Canonical escapes only, as the
                            // writer emits: lowercase hex for
                            // a byte outside printable ASCII
                            // (control/bidi/non-UTF8). `\x61`
                            // aliasing `a.jpg` and uppercase
                            // `\x2F` stay literal.
                            let digit = |c: Option<char>| {
                                c.filter(|c| c.is_ascii_digit() || ('a'..='f').contains(c))
                                    .and_then(|c| c.to_digit(16))
                            };
                            let hi = digit(probe.next());
                            let lo = digit(probe.next());
                            match (hi, lo) {
                                (Some(hi), Some(lo))
                                    if !matches!(
                                        (hi * 16 + lo) as u8,
                                        0x20..=0x7e | b'\n' | b'\r'
                                    ) =>
                                {
                                    chars = probe;
                                    bytes.push((hi * 16 + lo) as u8);
                                }
                                _ => bytes.extend_from_slice(b"\\x"),
                            }
                        }
                        // Only the escapes the writer produces
                        // (\\, \n, \r, \xNN, \#) decode; an
                        // unknown escape keeps both characters
                        // instead of silently deleting the
                        // backslash and naming another file.
                        Some(other @ ('#' | '\\')) => {
                            let mut buf = [0u8; 4];
                            bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                        }
                        Some(other) => {
                            bytes.push(b'\\');
                            let mut buf = [0u8; 4];
                            bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                        }
                        None => bytes.push(b'\\'),
                    }
                } else {
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
            #[cfg(unix)]
            let p = {
                use std::os::unix::ffi::OsStringExt;
                PathBuf::from(std::ffi::OsString::from_vec(bytes))
            };
            #[cfg(not(unix))]
            let p = PathBuf::from(String::from_utf8_lossy(&bytes).into_owned());
            if !r
                .paths
                .iter()
                .any(|q| crate::library::normalized_path(q) == crate::library::normalized_path(&p))
            {
                r.paths.push(p);
            }
            if r.paths.len() >= MAX_RECENTS {
                break;
            }
        }
        r
    }

    /// Load + prune entries whose file is gone. Bounded read:
    /// a hostile or corrupted recents file must not force an
    /// unbounded allocation (12 short paths never need 64 KiB).
    pub fn load(path: &std::path::Path) -> Self {
        // Bounded, all-or-nothing: oversized = defaults, never
        // a partially-applied prefix.
        let mut r =
            crate::safeio::read_text_bounded(path, crate::safeio::MAX_PREFS_BYTES, "recents")
                .map(|t| Self::from_text(&t))
                .unwrap_or_default();
        r.paths.retain(|p| p.is_file());
        r
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        crate::safeio::write_prefs_atomic(path, &self.to_text())
    }
}

/// `$CRABBY_IMAGE_RECENTS` override (tests/QA), else
/// `~/.config/crabby/image-viewer-recents.txt`.
pub fn default_recents_path() -> Option<PathBuf> {
    // var_os: a non-UTF8 override is a valid Unix path,
    // not "unset" (env::var fell through to the default
    // file and loaded/saved the wrong one).
    if let Some(p) = std::env::var_os("CRABBY_IMAGE_RECENTS") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    crate::safeio::home_config_path("image-viewer-recents.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recents_dedupe_cap_and_roundtrip() {
        let mut r = Recents::default();
        for i in 0..20 {
            r.record(PathBuf::from(format!("/photos/{i}.jpg")));
        }
        assert_eq!(r.paths.len(), MAX_RECENTS);
        assert_eq!(r.paths[0], PathBuf::from("/photos/19.jpg"));
        r.record(PathBuf::from("/photos/15.jpg"));
        assert_eq!(r.paths[0], PathBuf::from("/photos/15.jpg"));
        assert_eq!(
            r.paths
                .iter()
                .filter(|p| **p == PathBuf::from("/photos/15.jpg"))
                .count(),
            1
        );
        let weird = PathBuf::from("/photos/back\\slash\nnewline.jpg");
        r.record(weird.clone());
        let back = Recents::from_text(&r.to_text());
        assert_eq!(back.paths, r.paths);
        assert_eq!(back.paths[0], weird);
        // Leading '#', surrounding spaces and CR survive too.
        let mut r2 = Recents::default();
        for p in ["#hashtag.jpg", " spaced .jpg", "/photos/cr\r.jpg"] {
            r2.record(PathBuf::from(p));
        }
        assert_eq!(Recents::from_text(&r2.to_text()).paths, r2.paths);
    }
}
