//! Wishlist / collections (Leap-32): a local-only list of
//! catalog apps the user wants later, grouped by a named
//! collection. Nothing is transmitted, purchased, downloaded
//! or installed by wishing; there is no account, sharing or
//! sync backend, and the surface says so. Persistence is a
//! strict text file in the store home: atomic owner-only
//! write, symlink and corrupt files refused, bounds refuse
//! rather than clamp.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const WISHLIST_FILE: &str = "wishlist.txt";
pub const MAX_WISHLIST_ENTRIES: usize = 256;
pub const MAX_WISHLIST_BYTES: usize = 256 * 1024;
pub const DEFAULT_COLLECTION: &str = "Later";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wishlist {
    /// app_id -> collection name, sorted by app_id.
    pub entries: BTreeMap<String, String>,
}

pub fn valid_collection(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 40
        && name.trim() == name
        && name.chars().all(|c| {
            (c.is_alphanumeric() || matches!(c, ' ' | '-' | '_')) && !crate::is_format_char(c)
        })
}

impl Wishlist {
    pub fn contains(&self, app_id: &str) -> bool {
        self.entries.contains_key(app_id)
    }

    /// Toggle one app. Returns true when it is now wished.
    /// Re-wishing into a different collection moves it.
    pub fn toggle(&mut self, app_id: &str, collection: &str) -> Result<bool, String> {
        if !crate::state::valid_app_id(app_id) {
            return Err(format!("invalid app id {app_id:?}"));
        }
        if !valid_collection(collection) {
            return Err(format!(
                "invalid collection {collection:?}: 1-40 letters, digits, spaces, '-' or '_'"
            ));
        }
        if self.entries.get(app_id).map(String::as_str) == Some(collection) {
            self.entries.remove(app_id);
            return Ok(false);
        }
        if !self.entries.contains_key(app_id) && self.entries.len() >= MAX_WISHLIST_ENTRIES {
            return Err(format!(
                "wishlist is full ({MAX_WISHLIST_ENTRIES} entries); remove one first"
            ));
        }
        self.entries
            .insert(app_id.to_string(), collection.to_string());
        Ok(true)
    }

    /// (collection, sorted app ids) groups, collection-sorted.
    pub fn collections(&self) -> Vec<(String, Vec<String>)> {
        let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (app, collection) in &self.entries {
            groups
                .entry(collection.clone())
                .or_default()
                .push(app.clone());
        }
        groups.into_iter().collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} wished app(s) in {} collection(s)",
            self.entries.len(),
            self.collections().len()
        )
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-wishlist v1\n");
        for (app, collection) in &self.entries {
            out.push_str(&format!("wish: {app}|{collection}\n"));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Wishlist, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-wishlist v1") {
            return Err("wishlist file has an unknown header".into());
        }
        let mut wishlist = Wishlist::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("wish: ") else {
                return Err(format!("wishlist file has an unknown record {line:?}"));
            };
            let Some((app, collection)) = rest.split_once('|') else {
                return Err(format!("wishlist record {line:?} is malformed"));
            };
            if !crate::state::valid_app_id(app) || !valid_collection(collection) {
                return Err(format!("wishlist record {line:?} is invalid"));
            }
            if wishlist.entries.len() >= MAX_WISHLIST_ENTRIES {
                return Err("wishlist file exceeds the entry bound".into());
            }
            if wishlist
                .entries
                .insert(app.to_string(), collection.to_string())
                .is_some()
            {
                return Err(format!("wishlist file duplicates {app:?}"));
            }
        }
        Ok(wishlist)
    }
}

pub fn wishlist_path(home: &Path) -> PathBuf {
    home.join(WISHLIST_FILE)
}

/// `Ok(None)` = no wishlist file yet. A symlink, oversized or
/// malformed file is an error, never a silent reset.
pub fn load_wishlist(home: &Path) -> Result<Option<Wishlist>, String> {
    let path = wishlist_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "wishlist {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_WISHLIST_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_WISHLIST_BYTES {
        return Err(format!("wishlist file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("wishlist file {} is not UTF-8", path.display()))?;
    Wishlist::decode(&text).map(Some)
}

/// Atomic owner-only save. Refuses to replace a symlink.
pub fn save_wishlist(home: &Path, wishlist: &Wishlist) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = wishlist_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "wishlist {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".wishlist.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(wishlist.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-wishlist-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn toggle_move_remove_and_collections() {
        let mut w = Wishlist::default();
        assert!(w.toggle("com.crabbyfiles.notes", "Later").unwrap());
        assert!(w.toggle("com.crabbyfiles.mail", "Work").unwrap());
        // Move between collections, then toggle off.
        assert!(w.toggle("com.crabbyfiles.notes", "Work").unwrap());
        assert_eq!(
            w.collections(),
            vec![(
                "Work".to_string(),
                vec![
                    "com.crabbyfiles.mail".to_string(),
                    "com.crabbyfiles.notes".to_string()
                ]
            )]
        );
        assert!(!w.toggle("com.crabbyfiles.notes", "Work").unwrap());
        assert!(w.toggle("bad id!", "Later").is_err());
        assert!(w.toggle("com.crabbyfiles.notes", "bad|name").is_err());
        assert!(w.toggle("com.crabbyfiles.notes", "").is_err());
    }

    #[test]
    fn encode_decode_strict_and_persistence_refusals() {
        let mut w = Wishlist::default();
        w.toggle("com.crabbyfiles.notes", "Later").unwrap();
        assert_eq!(Wishlist::decode(&w.encode()).unwrap(), w);
        assert!(Wishlist::decode("nope\n").is_err());
        assert!(
            Wishlist::decode("crabby-store-wishlist v1\nwish: a.b|Later\nwish: a.b|Work\n")
                .is_err()
        );
        assert!(Wishlist::decode("crabby-store-wishlist v1\nbogus: 1\n").is_err());

        let home = temp_home("persist");
        assert_eq!(load_wishlist(&home).unwrap(), None);
        save_wishlist(&home, &w).unwrap();
        assert_eq!(load_wishlist(&home).unwrap(), Some(w.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(wishlist_path(&home))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            // Symlink target is refused on load and save.
            let target = home.join("elsewhere.txt");
            fs::write(&target, w.encode()).unwrap();
            fs::remove_file(wishlist_path(&home)).unwrap();
            std::os::unix::fs::symlink(&target, wishlist_path(&home)).unwrap();
            assert!(load_wishlist(&home).is_err());
            assert!(save_wishlist(&home, &w).is_err());
        }
        let _ = fs::remove_dir_all(&home);
    }
}
