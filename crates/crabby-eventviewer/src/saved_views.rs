//! Saved views: named, persisted filter presets (source, levels,
//! query, provider, time window, sort). Plain-text format, one
//! `key=value` per line inside `[view]` blocks, so users can inspect
//! and hand-edit. Writes are atomic (temp file + rename) and never
//! touch OS logs — this is viewer state only.

use std::path::{Path, PathBuf};

use crate::analytics::EventSort;
use crate::{Filter, Level, LevelSet};

pub const MAX_VIEWS: usize = 64;
pub const MAX_NAME: usize = 64;
pub const MAX_FIELD: usize = 512;
pub const MAX_VIEWS_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedView {
    pub name: String,
    pub source: Option<String>,
    pub filter: Filter,
    pub sort: EventSort,
}

impl SavedView {
    pub fn new(
        name: &str,
        source: Option<String>,
        filter: Filter,
        sort: EventSort,
    ) -> Result<Self, String> {
        // ASCII padding only, extended format set, and no silent
        // repair: an over-long field, unknown level bits, or an
        // inverted time window is refused, never truncated/masked
        // into a different view than the one requested.
        let name = name.trim_matches(|c| c == ' ' || c == '\t');
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return Err(format!("view name must be 1..={MAX_NAME} characters"));
        }
        let bad_text = |v: &str| {
            v.chars().any(|c| {
                c.is_control()
                    || (c as u32 & 0xffff) >= 0xfffe
                    || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fffc}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
            })
        };
        if bad_text(name) || name.contains(['[', ']']) {
            return Err("view name contains illegal characters".into());
        }
        let check_field = |v: &str| -> Result<String, String> {
            if v.chars().count() > MAX_FIELD || bad_text(v) {
                return Err(format!(
                    "view field must be at most {MAX_FIELD} clean characters"
                ));
            }
            Ok(v.to_string())
        };
        if filter.levels.0 & !0b1_1111 != 0 {
            return Err("view levels contain unknown level bits".into());
        }
        if let (Some(from), Some(to)) = (filter.from_key, filter.to_key) {
            if from > to {
                return Err("view time window is inverted (from after to)".into());
            }
        }
        let mut filter = filter;
        filter.query = check_field(&filter.query)?;
        filter.provider = filter.provider.as_deref().map(check_field).transpose()?;
        filter.source = filter.source.as_deref().map(check_field).transpose()?;
        Ok(SavedView {
            name: name.to_string(),
            source: source.as_deref().map(check_field).transpose()?,
            filter,
            sort,
        })
    }

    /// One-line summary for lists/agent output.
    pub fn summary(&self) -> String {
        let levels: Vec<&str> = Level::ALL
            .iter()
            .filter(|l| self.filter.levels.contains(**l))
            .map(|l| l.label())
            .collect();
        format!(
            "{}: source={} levels={} query={:?} provider={} sort={}",
            self.name,
            self.source.as_deref().unwrap_or("any"),
            if levels.is_empty() {
                "none".into()
            } else {
                levels.join("+")
            },
            self.filter.query,
            self.filter.provider.as_deref().unwrap_or("any"),
            self.sort.label(),
        )
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of `esc`: only `\\`, `\n`, `\r` decode. A foreign
/// escape (`\q`) or trailing backslash is malformed, never an
/// identity rewrite of the stored value.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Canonical decimal: optional `-`, digits, no `+`, no leading zeros,
/// no `-0`. `serialize_views` only ever writes this form.
fn canonical_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

pub fn serialize_views(views: &[SavedView]) -> String {
    let mut out = String::from("# Crabby Event Viewer saved views v1\n");
    for v in views.iter().take(MAX_VIEWS) {
        out.push_str("[view]\n");
        out.push_str(&format!("name={}\n", esc(&v.name)));
        if let Some(s) = &v.source {
            out.push_str(&format!("source={}\n", esc(s)));
        }
        out.push_str(&format!("levels={}\n", v.filter.levels.0 & 0b1_1111));
        if !v.filter.query.is_empty() {
            out.push_str(&format!("query={}\n", esc(&v.filter.query)));
        }
        if let Some(p) = &v.filter.provider {
            out.push_str(&format!("provider={}\n", esc(p)));
        }
        if let Some(f) = v.filter.from_key {
            out.push_str(&format!("from={f}\n"));
        }
        if let Some(t) = v.filter.to_key {
            out.push_str(&format!("to={t}\n"));
        }
        out.push_str(&format!("sort={}\n", v.sort.label()));
    }
    out
}

/// Tolerant parse: malformed blocks/keys are skipped, never fatal;
/// duplicate names keep the first. Returns (views, skipped_blocks).
pub fn parse_views(text: &str) -> (Vec<SavedView>, usize) {
    let mut views: Vec<SavedView> = Vec::new();
    let mut skipped = 0usize;
    // (name, source, filter, sort, seen keys, malformed)
    type Cur = (String, Option<String>, Filter, EventSort, Vec<String>, bool);
    let mut cur: Option<Cur> = None;
    let flush = |cur: &mut Option<Cur>, views: &mut Vec<SavedView>, skipped: &mut usize| {
        if let Some((name, source, filter, sort, _seen, bad)) = cur.take() {
            match SavedView::new(&name, source, filter, sort) {
                Ok(v)
                    if !bad
                        && !views
                            .iter()
                            .any(|x: &SavedView| x.name.eq_ignore_ascii_case(&v.name))
                        && views.len() < MAX_VIEWS =>
                {
                    views.push(v)
                }
                _ => *skipped += 1,
            }
        }
    };
    for line in text.split('\n') {
        // Exact writer grammar: LF lines, no trim repair. A
        // padded/NBSP/CRLF line poisons its block (or, before any
        // block, is skipped as junk that mints nothing).
        if line.contains('\r') {
            if let Some((.., bad)) = cur.as_mut() {
                *bad = true;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[view]" {
            flush(&mut cur, &mut views, &mut skipped);
            cur = Some((
                String::new(),
                None,
                Filter::default(),
                EventSort::Newest,
                Vec::new(),
                false,
            ));
            continue;
        }
        let Some((k, val)) = line.split_once('=') else {
            // Junk line inside a block poisons it; before any
            // block it mints nothing.
            if let Some((.., bad)) = cur.as_mut() {
                *bad = true;
            }
            continue;
        };
        let Some((name, source, filter, sort, seen, bad)) = cur.as_mut() else {
            continue;
        };
        // Exact keys, no duplicates, no unknown keys: a second
        // occurrence or foreign key poisons the block rather
        // than first-wins/defaulting into a different view.
        // Malformed values likewise skip the whole block.
        if k.trim() != k
            || seen.iter().any(|x| x == k)
            || !matches!(
                k,
                "name" | "source" | "levels" | "query" | "provider" | "from" | "to" | "sort"
            )
        {
            *bad = true;
            continue;
        }
        seen.push(k.to_string());
        // Writer never pads name/numeric/sort values (name is
        // trimmed on construction); padded spellings poison.
        // Free-text fields may legitimately carry edge spaces.
        if matches!(k, "name" | "levels" | "from" | "to" | "sort") && val.trim() != val {
            *bad = true;
            continue;
        }
        match k {
            "name" => match unesc(val) {
                Some(v) => *name = v,
                None => *bad = true,
            },
            "source" => match unesc(val) {
                Some(v) => *source = Some(v),
                None => *bad = true,
            },
            "levels" => match canonical_i64(val) {
                Some(n) if (0..=31).contains(&n) => filter.levels = LevelSet(n as u8),
                _ => *bad = true,
            },
            "query" => match unesc(val) {
                Some(v) => filter.query = v,
                None => *bad = true,
            },
            "provider" => match unesc(val) {
                Some(v) => filter.provider = Some(v),
                None => *bad = true,
            },
            "from" => match canonical_i64(val) {
                Some(n) => filter.from_key = Some(n),
                None => *bad = true,
            },
            "to" => match canonical_i64(val) {
                Some(n) => filter.to_key = Some(n),
                None => *bad = true,
            },
            "sort" => match EventSort::parse(val) {
                Some(v) => *sort = v,
                None => *bad = true,
            },
            _ => {}
        }
    }
    flush(&mut cur, &mut views, &mut skipped);
    (views, skipped)
}

/// Default state path: `$CRABBY_EV_VIEWS`, else
/// `$XDG_CONFIG_HOME/crabby/eventviewer-views.txt`, else
/// `$HOME/.config/crabby/eventviewer-views.txt`.
pub fn default_views_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CRABBY_EV_VIEWS") {
        // Absolute only: a relative path resolves against the cwd,
        // where a planted views file could be read/overwritten.
        let p = PathBuf::from(p);
        if p.is_absolute() {
            return Some(p);
        }
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        let x = PathBuf::from(x);
        if x.is_absolute() {
            return Some(x.join("crabby/eventviewer-views.txt"));
        }
    }
    std::env::var("HOME")
        .ok()
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .map(|h| h.join(".config/crabby/eventviewer-views.txt"))
}

pub fn load_views(path: &Path) -> Result<Vec<SavedView>, String> {
    use std::io::Read;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read saved views {}: {e}", path.display())),
    };
    if !meta.is_file() {
        return Err(format!(
            "saved views {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_VIEWS_BYTES {
        return Err(format!(
            "saved views {} exceeds {MAX_VIEWS_BYTES} bytes; refusing to load",
            path.display()
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_VIEWS_BYTES).read_to_string(&mut text))
        .map_err(|e| format!("cannot read saved views {}: {e}", path.display()))?;
    Ok(parse_views(&text).0)
}

/// Atomic save: write sibling temp file, rename over target.
pub fn save_views(path: &Path, views: &[SavedView]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    // Unique create_new temp (never follow a planted symlink at a
    // predictable path), owner-only on Unix, fsync before rename.
    let mut tmp = path.with_extension("txt.tmp");
    let mut file = None;
    for n in 0..100u32 {
        tmp = path.with_extension(format!("txt.tmp.{}-{n}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        }
    }
    let mut file =
        file.ok_or_else(|| format!("cannot create temp file beside {}", path.display()))?;
    use std::io::Write;
    file.write_all(serialize_views(views).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

/// Insert or replace by name (case-insensitive); enforces MAX_VIEWS.
pub fn upsert_view(views: &mut Vec<SavedView>, view: SavedView) -> Result<(), String> {
    if let Some(slot) = views
        .iter_mut()
        .find(|v| v.name.eq_ignore_ascii_case(&view.name))
    {
        *slot = view;
        return Ok(());
    }
    if views.len() >= MAX_VIEWS {
        return Err(format!("saved-view limit ({MAX_VIEWS}) reached"));
    }
    views.push(view);
    Ok(())
}

pub fn delete_view(views: &mut Vec<SavedView>, name: &str) -> bool {
    let before = views.len();
    views.retain(|v| !v.name.eq_ignore_ascii_case(name.trim()));
    views.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SavedView {
        SavedView::new(
            "Errors only",
            Some("journal".into()),
            Filter {
                query: "sshd failed".into(),
                levels: LevelSet::at_least(Level::Error),
                source: None,
                provider: Some("sshd".into()),
                from_key: Some(100),
                to_key: Some(200),
            },
            EventSort::Oldest,
        )
        .unwrap()
    }

    #[test]
    fn round_trip() {
        let views = vec![sample()];
        let (back, skipped) = parse_views(&serialize_views(&views));
        assert_eq!(skipped, 0);
        assert_eq!(back, views);
    }

    #[test]
    fn tolerant_parse_skips_bad_and_dupes() {
        // Unknown key poisons its block (proof150 exact grammar).
        let text = "[view]\nname=\n[view]\nname=Ok\nlevels=31\n[view]\nname=ok\n[view]\nname=Masked\nlevels=99\n";
        let (views, skipped) = parse_views(text);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].filter.levels.0, 0b1_1111);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn name_validation_and_upsert_delete() {
        assert!(SavedView::new("  ", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("[x]", None, Filter::default(), EventSort::Newest).is_err());
        let mut views = vec![sample()];
        let mut v2 = sample();
        v2.filter.query = "changed".into();
        upsert_view(&mut views, v2).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].filter.query, "changed");
        assert!(delete_view(&mut views, "errors ONLY"));
        assert!(!delete_view(&mut views, "errors only"));
    }

    #[test]
    fn oversized_views_file_refused_and_fields_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-views-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("views.txt");
        std::fs::write(&path, "x".repeat((MAX_VIEWS_BYTES + 1) as usize)).unwrap();
        assert!(load_views(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(SavedView::new(
            "Ok",
            Some("s".repeat(5000)),
            Filter {
                query: "q".repeat(5000),
                ..Default::default()
            },
            EventSort::Newest,
        )
        .is_err());
        assert!(SavedView::new(
            "bad\u{202e}name",
            None,
            Filter::default(),
            EventSort::Newest
        )
        .is_err());
    }

    #[test]
    fn file_save_load_atomic() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-views-{}", std::process::id()));
        let path = dir.join("views.txt");
        save_views(&path, &[sample()]).unwrap();
        assert_eq!(load_views(&path).unwrap(), vec![sample()]);
        assert!(std::fs::read_dir(&dir).unwrap().count() == 1);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_views(&path).unwrap().is_empty());
    }
    #[test]
    fn proof38_strict_escapes_first_wins_canonical() {
        // Foreign escape must not launder identity (name "a\qb" != "aqb").
        let (v, skipped) = parse_views("[view]\nname=a\\qb\n");
        assert!(v.is_empty() && skipped == 1, "{v:?}");
        let (v, _) = parse_views("[view]\nname=Ok\\\n");
        assert!(v.is_empty(), "trailing backslash refused: {v:?}");
        // Duplicate keys poison the block (proof150): appended
        // lines cannot rewrite, and first-wins mints no identity.
        let (v, skipped) = parse_views("[view]\nname=First\nname=Second\nquery=keep\nquery=evil\nlevels=1\nlevels=31\nsort=oldest\nsort=newest\n");
        assert!(v.is_empty() && skipped == 1, "{v:?}");
        // Non-canonical numerics / bad sort skip the block.
        for bad in [
            "levels=+1",
            "levels=01",
            "from=+1",
            "from=001",
            "from=-0",
            "to= 1x",
            "sort=bogus",
        ] {
            let (v, skipped) = parse_views(&format!("[view]\nname=Ok\n{bad}\n"));
            assert!(v.is_empty() && skipped == 1, "{bad}: {v:?}");
        }
        // Format-char name spoofing refused.
        assert!(SavedView::new("a\u{200b}b", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("a\u{2060}b", None, Filter::default(), EventSort::Newest).is_err());
        assert!(SavedView::new("a\u{00ad}b", None, Filter::default(), EventSort::Newest).is_err());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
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
            assert!(
                SavedView::new(
                    &format!("a{c}b"),
                    None,
                    Filter::default(),
                    EventSort::Newest
                )
                .is_err(),
                "{c:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_views_exact_writer_grammar() {
        // No trim repair: padded/NBSP/CRLF lines, keys or values poison.
        for text in [
            " [view]\nname=Ok\n",
            "[view] \nname=Ok\n",
            "\u{00a0}[view]\nname=Ok\n",
            "[view]\r\nname=Ok\r\n",
            "[view]\n name=Ok\n",
            "[view]\nname =Ok\n",
            "[view]\nname= Ok\n",
            "[view]\nname=Ok \n",
            "[view]\nname=\u{00a0}Ok\n",
        ] {
            let (v, skipped) = parse_views(text);
            assert!(v.is_empty(), "{text:?}: {v:?} skipped={skipped}");
        }
        // Unknown keys, junk lines and duplicate keys poison the block.
        for text in [
            "[view]\nname=Ok\nbogus=x\n",
            "[view]\nname=Ok\njunkline\n",
            "[view]\nname=First\nname=Second\n",
            "[view]\nname=Ok\nlevels=1\nlevels=31\n",
            "name=Ok\n[view]\nname=Real\n",
        ] {
            let (v, _) = parse_views(text);
            assert!(v.iter().all(|x| x.name == "Real"), "{text:?}: {v:?}");
            if !text.contains("Real") {
                assert!(v.is_empty(), "{text:?}: {v:?}");
            }
        }
        // Writer output and comment/blank lines still parse.
        let (v, skipped) = parse_views(
            "# Crabby Event Viewer saved views v1\n\n[view]\nname=Ok\nlevels=31\nsort=Newest first\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(skipped, 0);
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_sort_exact_writer_label() {
        for (val, ok) in [
            ("Newest first", true),
            ("Oldest first", true),
            ("Severity", true),
            ("Provider", true),
            ("newest", false),
            ("newest first", false),
            ("NEWEST FIRST", false),
            ("oldest", false),
        ] {
            let (v, _) = parse_views(&format!("[view]\nname=Ok\nsort={val}\n"));
            assert_eq!(!v.is_empty(), ok, "{val:?}");
        }
    }
}
