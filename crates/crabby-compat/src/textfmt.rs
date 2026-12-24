//! Shared helpers for the crate's tab-separated text stores:
//! escaping, and the symlinked-parent guard their atomic saves share.
//! (failure learning, prefix registry, profiles, VM images).
//! Fields may contain spaces and paths, never raw tabs/newlines.

pub(crate) fn esc(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    for ch in field.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape stored/untrusted text for one-line display (the
/// `profile_copy` rule set): backslash, tab, newline, and carriage
/// return get their usual escapes; every other control character
/// (ESC included), the Unicode line/paragraph separators, and
/// bidi/format controls become `\\u{...}`. Stored text rendered
/// through this can neither forge extra verdict lines nor drive
/// the terminal. This is stricter than [`esc`], which is only a
/// store-format escaper.
/// Invisible format/bidi/separator characters that spoof
/// displayed text without being control characters: soft
/// hyphen, combining grapheme joiner, Arabic letter mark,
/// Khmer inherent vowels, Mongolian vowel separator, zero
/// width/bidi marks and embeddings/isolates, line/paragraph
/// separators, word joiner and deprecated format controls,
/// Braille blank, Hangul filler, variation selectors, BOM,
/// halfwidth Hangul filler, interlinear annotation anchors,
/// and tag characters. One shared set so every display
/// escaper and name/title/id validator refuses the same
/// spoofing alphabet.
pub(crate) fn is_format_char(c: char) -> bool {
    // Canonical extended set (proof106-114 parity, completed
    // proof145): Hangul fillers, Mongolian separators,
    // shorthand/musical format chars, tag + variation-selector
    // supplement, Egyptian format controls, unassigned
    // specials and plane noncharacters were still missing.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

pub fn esc_display(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Strict inverse of [`esc`], the only decoder for store fields:: only the escapes `esc` can emit
/// (`\\`, `\t`, `\n`, `\r`) decode. An unknown escape or a
/// trailing backslash is corrupt/forged store text, not a field
/// to silently rewrite (`\q` -> `q` changed identities/paths).
pub(crate) fn unesc_strict(field: &str) -> Option<String> {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// `Some(true)`/`Some(false)`/`None` as `1`/`0`/`-` for tri-state
/// profile fields (unset means "inherit", which must round-trip
/// distinctly from an explicit off).
pub(crate) fn tri(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "1",
        Some(false) => "0",
        None => "-",
    }
}

pub(crate) fn parse_tri(s: &str) -> Option<Option<bool>> {
    match s {
        "1" => Some(Some(true)),
        "0" => Some(Some(false)),
        "-" => Some(None),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_round_trips() {
        for s in [
            "plain",
            "a\tb",
            "back\\slash",
            "line\nbreak",
            "C:\\Games\\x.exe",
        ] {
            assert_eq!(unesc_strict(&esc(s)).as_deref(), Some(s));
        }
        assert_eq!(parse_tri(tri(Some(true))), Some(Some(true)));
        assert_eq!(parse_tri(tri(None)), Some(None));
        assert_eq!(parse_tri("?"), None);
    }

    #[test]
    fn esc_display_covers_controls_bidi_and_separators() {
        assert_eq!(
            esc_display("a\\b\tc\nd\re\u{1b}[2Kf"),
            "a\\\\b\\tc\\nd\\re\\u{1b}[2Kf"
        );
        for (raw, escaped) in [
            ('\u{2028}', "\\u{2028}"),
            ('\u{2029}', "\\u{2029}"),
            ('\u{202e}', "\\u{202e}"),
            ('\u{2066}', "\\u{2066}"),
            ('\u{200b}', "\\u{200b}"),
            ('\u{200f}', "\\u{200f}"),
            ('\u{feff}', "\\u{feff}"),
            ('\u{7f}', "\\u{7f}"),
        ] {
            let rendered = esc_display(&format!("x{raw}status: ready"));
            assert_eq!(rendered, format!("x{escaped}status: ready"));
            assert!(!rendered.contains(raw));
        }
        assert_eq!(esc_display("plain name (1)"), "plain name (1)");
    }
}

/// Refuse a store path whose existing parent components include a
/// symlink or a non-directory. The atomic temp+rename saves refuse
/// a symlinked target file, but a symlinked parent directory would
/// still redirect the temp file and the rename into the link
/// target, clobbering a same-named file there. Components that do
/// not exist yet are left to the save itself (it creates nothing,
/// so the temp open fails honestly). The macOS canonical system
/// links (`/tmp`, `/var`, `/etc` -> `/private/...`) are exempt at
/// exactly those spelled paths, matching the recovery prefs guard;
/// anything below them is still checked.
pub(crate) fn refuse_symlinked_store_parent(
    path: &std::path::Path,
    what: &str,
) -> std::io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        if matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc")) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write {what} through symlinked parent {}",
                        cur.display()
                    ),
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write {what}: parent {} is not a directory",
                        cur.display()
                    ),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Cap for user-supplied text inputs (snapshot listings, gaming
/// settings, mimeapps/desktop files): the same 1 MiB the text
/// stores enforce, so no compat read loads an unbounded file.
pub const MAX_TEXT_INPUT_BYTES: u64 = 1024 * 1024;

/// Open `path` for reading only if the opened object is a
/// regular file. The open itself is O_NONBLOCK on Unix: a fifo
/// (planted directly, or swapped in after a caller's stat)
/// would otherwise block `open` forever before any metadata
/// check could refuse it. Symlinks to a regular file are
/// followed; callers that must refuse links check
/// `symlink_metadata` first (and the ticket reader additionally
/// opens O_NOFOLLOW). O_NONBLOCK is a no-op for regular files.
pub fn open_regular_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(target_os = "linux"))]
        const O_NONBLOCK: i32 = 0x0004;
        opts.custom_flags(O_NONBLOCK);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Open a text-store file for reading, refusing symlinks and
/// non-regular files without a stat-then-open window: the open
/// itself is O_NOFOLLOW|O_NONBLOCK on Unix, so a symlink or
/// fifo planted at (or swapped into) the store path is refused
/// instead of followed or blocking forever, matching the
/// save-side refusal to write through a link. `what` names the
/// store for the refusal messages. A missing file propagates
/// NotFound so loaders can treat it as an empty store.
pub fn open_store_file(path: &std::path::Path, what: &str) -> std::io::Result<std::fs::File> {
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(path) {
        Err(e) => return Err(e),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to read {what} through a symlink"),
            ));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{what} exists and is not a file"),
            ));
        }
        Ok(_) => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        opts.custom_flags(FLAGS);
    }
    let file = opts.open(path).map_err(|e| {
        // ELOOP is how O_NOFOLLOW reports a final symlink.
        #[cfg(target_os = "linux")]
        let eloop = e.raw_os_error() == Some(40);
        #[cfg(all(unix, not(target_os = "linux")))]
        let eloop = e.raw_os_error() == Some(62);
        #[cfg(not(unix))]
        let eloop = false;
        if eloop {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to read {what} through a symlink"),
            )
        } else {
            e
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} exists and is not a file"),
        ));
    }
    Ok(file)
}

/// Read a whole text file, refusing non-regular files (a fifo
/// would block the open; a device could stream forever) and
/// anything over `cap` bytes. The size is proven by reading
/// cap+1, never by trusting metadata alone.
pub fn read_bounded_text(path: &std::path::Path, cap: u64) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    open_regular_file(path)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} exceeds the {cap}-byte limit", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8", path.display()),
        )
    })
}

/// Read at most `n` head bytes (classification only ever needs
/// the header); non-regular files and unreadable paths yield an
/// empty head, matching the previous whole-read fallback.
pub fn read_head_bytes(path: &std::path::Path, n: u64) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::new();
    match open_regular_file(path) {
        Ok(f) => {
            let _ = f.take(n).read_to_end(&mut buf);
            buf
        }
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod parent_guard_tests {
    use super::refuse_symlinked_store_parent;

    use std::path::PathBuf;

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-compat-parent-guard-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn plain_and_missing_parents_pass() {
        let dir = fixture("plain");
        assert!(refuse_symlinked_store_parent(&dir.join("store.txt"), "store").is_ok());
        assert!(
            refuse_symlinked_store_parent(&dir.join("nope/store.txt"), "store").is_ok(),
            "missing parent is the save's own honest failure, not a guard refusal"
        );
        assert!(refuse_symlinked_store_parent(std::path::Path::new("store.txt"), "store").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_component_is_refused() {
        let dir = fixture("link");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
        let err = refuse_symlinked_store_parent(&dir.join("link/store.txt"), "store")
            .expect_err("symlinked parent must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // Nested below a plain dir is refused too.
        std::fs::create_dir_all(dir.join("plain")).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("plain/link")).unwrap();
        assert!(refuse_symlinked_store_parent(&dir.join("plain/link/store.txt"), "store").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_text_read_refuses_oversize_and_non_regular() {
        let dir = fixture("bounded");
        let small = dir.join("small.txt");
        std::fs::write(&small, "hello").unwrap();
        assert_eq!(super::read_bounded_text(&small, 16).unwrap(), "hello");
        // cap == u64::MAX must not overflow computing cap+1.
        assert_eq!(super::read_bounded_text(&small, u64::MAX).unwrap(), "hello");
        let big = dir.join("big.txt");
        std::fs::write(&big, "x".repeat(64)).unwrap();
        assert!(super::read_bounded_text(&big, 16).is_err());
        assert!(
            super::read_bounded_text(&dir, 16).is_err(),
            "directory refused"
        );
        assert!(super::read_bounded_text(&dir.join("missing"), 16).is_err());
        // Head read caps at n and tolerates missing/non-regular.
        assert_eq!(super::read_head_bytes(&big, 8).len(), 8);
        assert!(super::read_head_bytes(&dir, 8).is_empty());
        assert!(super::read_head_bytes(&dir.join("missing"), 8).is_empty());
        #[cfg(unix)]
        {
            // A fifo must refuse, not block the open forever.
            let fifo = dir.join("pipe");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert!(super::read_bounded_text(&fifo, 16).is_err());
            assert!(super::read_head_bytes(&fifo, 8).is_empty());
            assert!(super::open_regular_file(&fifo).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_open_refuses_symlink_and_fifo() {
        let dir = fixture("store-open");
        let real = dir.join("store.txt");
        std::fs::write(&real, "keep me").unwrap();
        assert!(super::open_store_file(&real, "store").is_ok());
        // Missing propagates NotFound (loaders treat as empty).
        let err = super::open_store_file(&dir.join("missing"), "store").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(super::open_store_file(&dir, "store").is_err());
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = super::open_store_file(&link, "store").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("through a symlink"), "{err}");
            // Dangling link refuses the same way.
            let dangling = dir.join("dangling.txt");
            std::os::unix::fs::symlink(dir.join("gone"), &dangling).unwrap();
            assert!(super::open_store_file(&dangling, "store").is_err());
            // A fifo store must refuse, not block the open.
            let fifo = dir.join("pipe");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert!(super::open_store_file(&fifo, "store").is_err());
            assert_eq!(std::fs::read_to_string(&real).unwrap(), "keep me");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_directory_parent_is_refused() {
        let dir = fixture("file");
        std::fs::write(dir.join("afile"), "x").unwrap();
        assert!(refuse_symlinked_store_parent(&dir.join("afile/store.txt"), "store").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_esc_display_extended_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{17b4}',
            '\u{180e}',
            '\u{2060}',
            '\u{2061}',
            '\u{2065}',
            '\u{206a}',
            '\u{206f}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fffc}',
            '\u{e0001}',
            '\u{e0020}',
        ] {
            let out = esc_display(&format!("x{c}ready"));
            assert!(!out.contains(c), "U+{:04X} leaked raw: {out:?}", c as u32);
        }
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    #[test]
    fn proof145_canonical_format_set_parity() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180d}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0100}',
            '\u{e01ef}',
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
            assert!(is_format_char(c), "U+{:04X} not format", c as u32);
            assert!(
                !esc_display(&format!("a{c}b")).contains(c),
                "U+{:04X} unescaped",
                c as u32
            );
        }
        assert!(!is_format_char('a'));
    }
}
