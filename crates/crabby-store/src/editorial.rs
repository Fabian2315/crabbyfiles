//! Editorial collections (Leap-39): recorded curated
//! collections (curator, blurb, ordered apps, draft /
//! published / archived states) shared by the detail
//! dialog, the `--editorial` CLI and the `editorial_list` /
//! `editorial_record` agent verbs.
//!
//! Honest scope: collections are recorded locally. No store
//! server publishes them, no app is featured to anyone else
//! and publishing here is a local state transition only.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const EDITORIAL_FILE: &str = "editorial.txt";
pub const MAX_EDITORIAL_BYTES: usize = 256 * 1024;
pub const MAX_COLLECTIONS: usize = 200;
pub const MAX_APPS_PER_COLLECTION: usize = 200;
pub const MAX_LABEL_CHARS: usize = 240;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("editorial {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("editorial {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("editorial {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "editorial {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_id(text: &str, what: &str) -> Result<(), String> {
    valid_text(text, what, 120)?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "editorial {what} {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectionState {
    Draft,
    Published,
    Archived,
}

impl CollectionState {
    pub fn parse(text: &str) -> Result<CollectionState, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "draft" => Ok(CollectionState::Draft),
            "published" => Ok(CollectionState::Published),
            "archived" => Ok(CollectionState::Archived),
            other => Err(format!(
                "editorial state wants draft|published|archived, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            CollectionState::Draft => "draft",
            CollectionState::Published => "published",
            CollectionState::Archived => "archived",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: String,
    pub title: String,
    pub curator: String,
    pub blurb: String,
    pub app_ids: Vec<String>,
    pub featured: bool,
    pub state: CollectionState,
}

impl Collection {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.id, "collection id")?;
        valid_text(&self.title, "title", 120)?;
        valid_text(&self.curator, "curator", 120)?;
        if !self.blurb.is_empty() {
            valid_text(&self.blurb, "blurb", MAX_LABEL_CHARS)?;
        }
        if self.app_ids.len() > MAX_APPS_PER_COLLECTION {
            return Err(format!(
                "collection {:?} names {} apps; refusing (max {MAX_APPS_PER_COLLECTION})",
                self.id,
                self.app_ids.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for app_id in &self.app_ids {
            valid_id(app_id, "app id")?;
            let key = app_id.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "collection {:?} repeats app {app_id:?}; refusing",
                    self.id
                ));
            }
            seen.push(key);
        }
        if self.state == CollectionState::Published {
            self.publish_ready()?;
        }
        Ok(())
    }

    fn publish_ready(&self) -> Result<(), String> {
        if self.app_ids.is_empty() {
            return Err(format!(
                "collection {:?} names no apps; refusing to publish an empty collection",
                self.id
            ));
        }
        if self.blurb.trim().is_empty() {
            return Err(format!(
                "collection {:?} has no blurb; refusing to publish without one",
                self.id
            ));
        }
        Ok(())
    }

    /// Spec: `id|title|curator|blurb|app,app|featured|state`.
    pub fn parse_spec(spec: &str) -> Result<Collection, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "collection spec {spec:?} wants id|title|curator|blurb|apps|featured|state"
            ));
        }
        let collection = Collection {
            id: parts[0].trim().to_string(),
            title: parts[1].trim().to_string(),
            curator: parts[2].trim().to_string(),
            blurb: parts[3].trim().to_string(),
            app_ids: parts[4]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            featured: match parts[5].trim() {
                "yes" => true,
                "no" => false,
                other => return Err(format!("editorial featured wants yes or no, got {other:?}")),
            },
            state: CollectionState::parse(parts[6])?,
        };
        collection.validate()?;
        Ok(collection)
    }

    pub fn line(&self) -> String {
        format!(
            "{}: {:?} by {} ({}{}, {} app(s): {})",
            self.id,
            self.title,
            self.curator,
            self.state.key(),
            if self.featured { ", featured" } else { "" },
            self.app_ids.len(),
            if self.app_ids.is_empty() {
                "none yet".to_string()
            } else {
                self.app_ids.join(", ")
            }
        )
    }

    /// Legal transitions: draft -> published (ready only),
    /// draft/published -> archived, archived -> draft.
    /// Everything else refuses and changes nothing.
    pub fn transition(&mut self, next: CollectionState) -> Result<Vec<String>, String> {
        let legal = matches!(
            (self.state, next),
            (CollectionState::Draft, CollectionState::Published)
                | (CollectionState::Draft, CollectionState::Archived)
                | (CollectionState::Published, CollectionState::Archived)
                | (CollectionState::Archived, CollectionState::Draft)
        );
        if !legal {
            return Err(format!(
                "collection {:?} cannot go {} -> {}; refusing the illegal transition",
                self.id,
                self.state.key(),
                next.key()
            ));
        }
        if next == CollectionState::Published {
            self.publish_ready()?;
        }
        let from = self.state;
        self.state = next;
        Ok(vec![
            format!(
                "Collection {:?} ({:?}) moved {} -> {} in this local model.",
                self.id,
                self.title,
                from.key(),
                next.key()
            ),
            "Local state only: no store server published anything and no app was featured to anyone else."
                .into(),
        ])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditorialBook {
    pub collections: Vec<Collection>,
}

impl EditorialBook {
    pub fn record(&mut self, collection: Collection) -> Result<String, String> {
        collection.validate()?;
        if self
            .collections
            .iter()
            .any(|c| c.id.eq_ignore_ascii_case(&collection.id))
        {
            return Err(format!(
                "editorial collection {:?} is already recorded; refusing a duplicate",
                collection.id
            ));
        }
        if self.collections.len() >= MAX_COLLECTIONS {
            return Err(format!("already {MAX_COLLECTIONS} collections; refusing"));
        }
        let line = collection.line();
        self.collections.push(collection);
        Ok(line)
    }

    pub fn get(&self, id: &str) -> Option<&Collection> {
        self.collections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(id))
    }

    /// Add one app to a draft collection (order preserved).
    /// Published/archived collections refuse edits.
    pub fn add_app(&mut self, collection_id: &str, app_id: &str) -> Result<Vec<String>, String> {
        valid_id(collection_id, "collection id")?;
        valid_id(app_id, "app id")?;
        let collection = self
            .collections
            .iter_mut()
            .find(|c| c.id.eq_ignore_ascii_case(collection_id))
            .ok_or_else(|| {
                format!("no editorial collection {collection_id:?} recorded; refusing to guess one")
            })?;
        if collection.state != CollectionState::Draft {
            return Err(format!(
                "collection {:?} is {}; only drafts can gain apps, refusing",
                collection.id,
                collection.state.key()
            ));
        }
        if collection
            .app_ids
            .iter()
            .any(|a| a.eq_ignore_ascii_case(app_id))
        {
            return Err(format!(
                "collection {:?} already lists {app_id:?}; refusing a duplicate",
                collection.id
            ));
        }
        if collection.app_ids.len() >= MAX_APPS_PER_COLLECTION {
            return Err(format!(
                "collection {:?} already lists {MAX_APPS_PER_COLLECTION} apps; refusing",
                collection.id
            ));
        }
        collection.app_ids.push(app_id.to_string());
        Ok(vec![
            format!(
                "Added {app_id:?} to draft collection {:?} at position {}.",
                collection.id,
                collection.app_ids.len()
            ),
            "Local record only: nothing was published or featured.".into(),
        ])
    }

    pub fn transition(
        &mut self,
        collection_id: &str,
        next: CollectionState,
    ) -> Result<Vec<String>, String> {
        valid_id(collection_id, "collection id")?;
        let collection = self
            .collections
            .iter_mut()
            .find(|c| c.id.eq_ignore_ascii_case(collection_id))
            .ok_or_else(|| {
                format!("no editorial collection {collection_id:?} recorded; refusing to guess one")
            })?;
        collection.transition(next)
    }

    /// Publish plan naming the exact collection, its apps in
    /// order and any readiness gaps. Plan only.
    pub fn publish_plan(&self, collection_id: &str) -> Result<Vec<String>, String> {
        valid_id(collection_id, "collection id")?;
        let collection = self.get(collection_id).ok_or_else(|| {
            format!("no editorial collection {collection_id:?} recorded; refusing to guess one")
        })?;
        let mut lines = vec![
            format!(
                "Publish plan for collection {:?} ({:?} by {}, currently {}):",
                collection.id,
                collection.title,
                collection.curator,
                collection.state.key()
            ),
            format!(
                "  blurb: {}",
                if collection.blurb.is_empty() {
                    "(missing)"
                } else {
                    &collection.blurb
                }
            ),
        ];
        for (i, app_id) in collection.app_ids.iter().enumerate() {
            lines.push(format!("  {}. {}", i + 1, app_id));
        }
        match collection.publish_ready() {
            Ok(()) => lines.push("Ready on recorded facts: apps and blurb present.".into()),
            Err(e) => lines.push(format!("Not ready: {e}")),
        }
        if collection.state != CollectionState::Draft {
            lines.push(format!(
                "State is {}; only a draft can be published.",
                collection.state.key()
            ));
        }
        lines.push(
            "Plan only: publishing is a local state transition, no store server is involved."
                .into(),
        );
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "editorial: {} collection(s) ({} draft, {} published, {} archived, {} featured)",
            self.collections.len(),
            self.collections
                .iter()
                .filter(|c| c.state == CollectionState::Draft)
                .count(),
            self.collections
                .iter()
                .filter(|c| c.state == CollectionState::Published)
                .count(),
            self.collections
                .iter()
                .filter(|c| c.state == CollectionState::Archived)
                .count(),
            self.collections.iter().filter(|c| c.featured).count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.collections.is_empty() {
            lines.push("No editorial collections recorded yet.".into());
        }
        for collection in self.collections.iter().take(max) {
            lines.push(collection.line());
            if !collection.blurb.is_empty() {
                lines.push(format!("  {}", collection.blurb));
            }
        }
        lines.push("Recorded locally only: no store server publishes these collections.".into());
        lines
    }

    pub fn demo() -> EditorialBook {
        let mut book = EditorialBook::default();
        let _ = book.record(
            Collection::parse_spec(
                "staff-picks|Staff picks|Crabby editors|Small tools the editors reach for every day.|com.example.photo-editor,com.example.field-notes|yes|published",
            )
            .expect("demo collection is valid"),
        );
        let _ = book.record(
            Collection::parse_spec(
                "field-work|Field work|Crabby editors||com.example.field-notes|no|draft",
            )
            .expect("demo draft is valid"),
        );
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-editorial v1\n");
        for c in &self.collections {
            out.push_str(&format!(
                "collection: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&c.id),
                esc(&c.title),
                esc(&c.curator),
                esc(&c.blurb),
                c.app_ids
                    .iter()
                    .map(|a| esc(a))
                    .collect::<Vec<_>>()
                    .join(","),
                if c.featured { "yes" } else { "no" },
                c.state.key()
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<EditorialBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-editorial v1") {
            return Err("editorial file has an unknown header".into());
        }
        let mut book = EditorialBook::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("collection: ") else {
                return Err(format!("editorial file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 7 {
                return Err(format!("editorial record {line:?} is malformed"));
            }
            let mut app_ids: Vec<String> = Vec::new();
            if !parts[4].is_empty() {
                for app_id in parts[4].split(',') {
                    app_ids.push(unesc(app_id)?);
                }
            }
            book.record(Collection {
                id: unesc(parts[0])?,
                title: unesc(parts[1])?,
                curator: unesc(parts[2])?,
                blurb: unesc(parts[3])?,
                app_ids,
                featured: match parts[5] {
                    "yes" => true,
                    "no" => false,
                    other => return Err(format!("editorial featured flag {other:?} is malformed")),
                },
                state: CollectionState::parse(parts[6])?,
            })?;
        }
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, true)
}

pub fn editorial_path(home: &Path) -> PathBuf {
    home.join(EDITORIAL_FILE)
}

pub fn load_editorial(home: &Path) -> Result<Option<EditorialBook>, String> {
    let path = editorial_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "editorial {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_EDITORIAL_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_EDITORIAL_BYTES {
        return Err(format!("editorial file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("editorial file {} is not UTF-8", path.display()))?;
    EditorialBook::decode(&text).map(Some)
}

pub fn save_editorial(home: &Path, book: &EditorialBook) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = editorial_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "editorial {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".editorial.tmp-{}-{}",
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
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(home) {
                let _ = d.sync_all();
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

    #[test]
    fn states_publish_readiness_and_plan() {
        let mut book = EditorialBook::demo();
        let plan = book.publish_plan("field-work").unwrap().join("\n");
        assert!(plan.contains("Not ready"), "{plan}");
        assert!(plan.contains("no blurb"), "{plan}");
        assert!(
            book.transition("field-work", CollectionState::Published)
                .is_err(),
            "empty blurb refuses publish"
        );
        assert!(
            book.transition("staff-picks", CollectionState::Draft)
                .is_err(),
            "published -> draft is illegal"
        );
        book.transition("staff-picks", CollectionState::Archived)
            .unwrap();
        book.transition("staff-picks", CollectionState::Draft)
            .unwrap();
        let lines = book.lines(10).join("\n");
        assert!(lines.contains("Staff picks"), "{lines}");
    }

    #[test]
    fn duplicates_and_published_edits_refuse() {
        let mut book = EditorialBook::demo();
        let dup = book.collections[0].clone();
        assert!(book.record(dup).is_err());
        assert!(book.add_app("staff-picks", "com.example.new").is_err());
        assert!(book
            .add_app("field-work", "com.example.field-notes")
            .is_err());
        book.add_app("field-work", "com.example.photo-editor")
            .unwrap();
        assert!(Collection::parse_spec("x|T|C||com.example.a|yes|published").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = EditorialBook::demo();
        assert_eq!(EditorialBook::decode(&book.encode()).unwrap(), book);
        assert!(EditorialBook::decode("nope\n").is_err());
        assert!(EditorialBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-editorial-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_editorial(&dir).unwrap(), None);
        save_editorial(&dir, &book).unwrap();
        assert_eq!(load_editorial(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(editorial_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(editorial_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, editorial_path(&dir)).unwrap();
            assert!(load_editorial(&dir).is_err());
            assert!(save_editorial(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
