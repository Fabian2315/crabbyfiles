//! App detail media gallery + permissions/privacy
//! declarations (Leap-37): the shared model behind the
//! Store detail dialog, the `--app-detail` CLI and the
//! `app_detail_list` / `app_detail_declare` agent verbs.
//!
//! Records per app: media items (kind, label, alt text,
//! dimensions), permission declarations (name, purpose,
//! required/optional) and privacy declarations (data
//! category, collected/shared/not-collected, purpose).
//! Honest scope: declarations are what was recorded here —
//! there is no store server, review process or runtime
//! permission backend, so nothing is verified against the
//! app binary, published, or granted. Media labels are
//! local names only; remote URLs and credential/token
//! material are refused, so nothing is fetched and no
//! secret is stored. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const APP_DETAIL_FILE: &str = "app-detail.txt";
pub const MAX_APP_DETAIL_BYTES: usize = 512 * 1024;
pub const MAX_DECLARATIONS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 160;
pub const MAX_DIMENSION: u64 = 100_000;

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("app detail {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "app detail {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("app detail {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key="] {
        if lower.contains(marker) {
            return Err(format!(
                "app detail {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Screenshot,
    Video,
    Icon,
    Banner,
}

impl MediaKind {
    pub fn token(&self) -> &'static str {
        match self {
            MediaKind::Screenshot => "screenshot",
            MediaKind::Video => "video",
            MediaKind::Icon => "icon",
            MediaKind::Banner => "banner",
        }
    }
    pub fn parse(text: &str) -> Result<MediaKind, String> {
        match text {
            "screenshot" => Ok(MediaKind::Screenshot),
            "video" => Ok(MediaKind::Video),
            "icon" => Ok(MediaKind::Icon),
            "banner" => Ok(MediaKind::Banner),
            other => Err(format!(
                "unknown media kind {other:?} (screenshot|video|icon|banner)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyUse {
    Collected,
    Shared,
    NotCollected,
}

impl PrivacyUse {
    pub fn token(&self) -> &'static str {
        match self {
            PrivacyUse::Collected => "collected",
            PrivacyUse::Shared => "shared",
            PrivacyUse::NotCollected => "not-collected",
        }
    }
    pub fn parse(text: &str) -> Result<PrivacyUse, String> {
        match text {
            "collected" => Ok(PrivacyUse::Collected),
            "shared" => Ok(PrivacyUse::Shared),
            "not-collected" => Ok(PrivacyUse::NotCollected),
            other => Err(format!(
                "unknown privacy use {other:?} (collected|shared|not-collected)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaItem {
    pub app_id: String,
    pub kind: MediaKind,
    pub label: String,
    pub alt_text: String,
    pub width: u64,
    pub height: u64,
}

impl MediaItem {
    pub fn line(&self) -> String {
        format!(
            "media {} [{}] {} ({}x{}): alt {:?}",
            self.app_id,
            self.kind.token(),
            self.label,
            self.width,
            self.height,
            self.alt_text
        )
    }
    fn validate(&self) -> Result<(), String> {
        valid_label(&self.app_id, "app id")?;
        valid_label(&self.label, "media label")?;
        valid_label(&self.alt_text, "media alt text")?;
        let lower = self.label.to_ascii_lowercase();
        if lower.contains("://") {
            return Err(
                "app detail media label is a remote URL; refusing (local labels only, nothing is fetched)"
                    .into(),
            );
        }
        if self.width == 0
            || self.height == 0
            || self.width > MAX_DIMENSION
            || self.height > MAX_DIMENSION
        {
            return Err(format!(
                "app detail media dimensions {}x{} outside 1..={MAX_DIMENSION}; refusing",
                self.width, self.height
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionDeclaration {
    pub app_id: String,
    pub name: String,
    pub purpose: String,
    pub required: bool,
}

impl PermissionDeclaration {
    pub fn line(&self) -> String {
        format!(
            "permission {}: {} ({}) - {}",
            self.app_id,
            self.name,
            if self.required {
                "required"
            } else {
                "optional"
            },
            self.purpose
        )
    }
    fn validate(&self) -> Result<(), String> {
        valid_label(&self.app_id, "app id")?;
        valid_label(&self.name, "permission name")?;
        valid_label(&self.purpose, "permission purpose")?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyDeclaration {
    pub app_id: String,
    pub category: String,
    pub use_: PrivacyUse,
    pub purpose: String,
}

impl PrivacyDeclaration {
    pub fn line(&self) -> String {
        format!(
            "privacy {}: {} {} - {}",
            self.app_id,
            self.category,
            self.use_.token(),
            self.purpose
        )
    }
    fn validate(&self) -> Result<(), String> {
        valid_label(&self.app_id, "app id")?;
        valid_label(&self.category, "privacy category")?;
        // A not-collected category needs no purpose claim;
        // collected/shared must say why.
        if self.use_ != PrivacyUse::NotCollected {
            valid_label(&self.purpose, "privacy purpose")?;
        } else if !self.purpose.is_empty() {
            valid_label(&self.purpose, "privacy purpose")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppDetail {
    pub media: Vec<MediaItem>,
    pub permissions: Vec<PermissionDeclaration>,
    pub privacy: Vec<PrivacyDeclaration>,
}

impl AppDetail {
    fn check_room(&self) -> Result<(), String> {
        if self.media.len() + self.permissions.len() + self.privacy.len() >= MAX_DECLARATIONS {
            return Err(format!(
                "app detail already records {MAX_DECLARATIONS} declarations; refusing"
            ));
        }
        Ok(())
    }

    pub fn record_media(&mut self, item: MediaItem) -> Result<String, String> {
        item.validate()?;
        if self
            .media
            .iter()
            .any(|m| m.app_id == item.app_id && m.label.eq_ignore_ascii_case(&item.label))
        {
            return Err(format!(
                "app detail already records media {:?} for {}; refusing a duplicate",
                item.label, item.app_id
            ));
        }
        self.check_room()?;
        let line = item.line();
        self.media.push(item);
        Ok(line)
    }

    pub fn record_permission(
        &mut self,
        declaration: PermissionDeclaration,
    ) -> Result<String, String> {
        declaration.validate()?;
        if self.permissions.iter().any(|p| {
            p.app_id == declaration.app_id && p.name.eq_ignore_ascii_case(&declaration.name)
        }) {
            return Err(format!(
                "app detail already declares permission {:?} for {}; refusing a duplicate",
                declaration.name, declaration.app_id
            ));
        }
        self.check_room()?;
        let line = declaration.line();
        self.permissions.push(declaration);
        Ok(line)
    }

    pub fn record_privacy(&mut self, declaration: PrivacyDeclaration) -> Result<String, String> {
        declaration.validate()?;
        if self.privacy.iter().any(|p| {
            p.app_id == declaration.app_id && p.category.eq_ignore_ascii_case(&declaration.category)
        }) {
            return Err(format!(
                "app detail already declares privacy category {:?} for {}; refusing a duplicate",
                declaration.category, declaration.app_id
            ));
        }
        self.check_room()?;
        let line = declaration.line();
        self.privacy.push(declaration);
        Ok(line)
    }

    /// Declaration completeness plan for one app: exact
    /// counts, gaps named, honest no-backend note. Planning
    /// mutates nothing.
    pub fn declare_plan(&self, app_id: &str) -> Result<Vec<String>, String> {
        valid_label(app_id, "app id")?;
        let media = self.media.iter().filter(|m| m.app_id == app_id).count();
        let permissions = self
            .permissions
            .iter()
            .filter(|p| p.app_id == app_id)
            .count();
        let required = self
            .permissions
            .iter()
            .filter(|p| p.app_id == app_id && p.required)
            .count();
        let privacy = self.privacy.iter().filter(|p| p.app_id == app_id).count();
        let mut lines = vec![format!(
            "Declaration plan for {app_id}: {media} media item(s), {permissions} permission(s) ({required} required), {privacy} privacy categor(ies)"
        )];
        if media == 0 {
            lines.push(format!("Gap: no media gallery recorded for {app_id}."));
        }
        if permissions == 0 {
            lines.push(format!(
                "Gap: no permission declarations recorded for {app_id}."
            ));
        }
        if privacy == 0 {
            lines.push(format!(
                "Gap: no privacy declarations recorded for {app_id}."
            ));
        }
        for item in self.media.iter().filter(|m| m.app_id == app_id) {
            lines.push(item.line());
        }
        for declaration in self.permissions.iter().filter(|p| p.app_id == app_id) {
            lines.push(declaration.line());
        }
        for declaration in self.privacy.iter().filter(|p| p.app_id == app_id) {
            lines.push(declaration.line());
        }
        lines.push(
            "Recorded declarations only: no store server, review process or runtime permission backend exists, so nothing is verified against the app, published, or granted."
                .into(),
        );
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "app detail: {} media item(s), {} permission(s), {} privacy declaration(s)",
            self.media.len(),
            self.permissions.len(),
            self.privacy.len()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.media.is_empty() && self.permissions.is_empty() && self.privacy.is_empty() {
            lines.push("No media, permission or privacy declarations recorded yet.".into());
        }
        for item in self.media.iter().take(max) {
            lines.push(item.line());
        }
        for declaration in self.permissions.iter().take(max) {
            lines.push(declaration.line());
        }
        for declaration in self.privacy.iter().take(max) {
            lines.push(declaration.line());
        }
        lines.push(
            "Recorded declarations only: nothing is verified, published or granted; no store server or permission backend exists."
                .into(),
        );
        lines
    }

    pub fn demo() -> AppDetail {
        let mut detail = AppDetail::default();
        let _ = detail.record_media(MediaItem {
            app_id: "com.example.photo-editor".into(),
            kind: MediaKind::Screenshot,
            label: "editor-canvas.png".into(),
            alt_text: "Photo editor canvas with layers panel".into(),
            width: 1920,
            height: 1080,
        });
        let _ = detail.record_media(MediaItem {
            app_id: "com.example.photo-editor".into(),
            kind: MediaKind::Icon,
            label: "app-icon.png".into(),
            alt_text: "Photo editor app icon".into(),
            width: 512,
            height: 512,
        });
        let _ = detail.record_permission(PermissionDeclaration {
            app_id: "com.example.photo-editor".into(),
            name: "files".into(),
            purpose: "open and save photos the user picks".into(),
            required: true,
        });
        let _ = detail.record_permission(PermissionDeclaration {
            app_id: "com.example.photo-editor".into(),
            name: "network".into(),
            purpose: "optional update checks".into(),
            required: false,
        });
        let _ = detail.record_privacy(PrivacyDeclaration {
            app_id: "com.example.photo-editor".into(),
            category: "photos".into(),
            use_: PrivacyUse::NotCollected,
            purpose: String::new(),
        });
        let _ = detail.record_privacy(PrivacyDeclaration {
            app_id: "com.example.photo-editor".into(),
            category: "diagnostics".into(),
            use_: PrivacyUse::Collected,
            purpose: "crash reports the user opts into".into(),
        });
        detail
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-app-detail v1\n");
        for m in &self.media {
            out.push_str(&format!(
                "media: {}|{}|{}|{}|{}|{}\n",
                esc(&m.app_id),
                m.kind.token(),
                esc(&m.label),
                esc(&m.alt_text),
                m.width,
                m.height
            ));
        }
        for p in &self.permissions {
            out.push_str(&format!(
                "permission: {}|{}|{}|{}\n",
                esc(&p.app_id),
                esc(&p.name),
                if p.required { "required" } else { "optional" },
                esc(&p.purpose)
            ));
        }
        for p in &self.privacy {
            out.push_str(&format!(
                "privacy: {}|{}|{}|{}\n",
                esc(&p.app_id),
                esc(&p.category),
                p.use_.token(),
                esc(&p.purpose)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<AppDetail, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-app-detail v1") {
            return Err("app detail file has an unknown header".into());
        }
        let mut detail = AppDetail::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("media: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 6 {
                    return Err(format!("app detail media record {line:?} is malformed"));
                }
                detail.record_media(MediaItem {
                    app_id: unesc(parts[0])?,
                    kind: MediaKind::parse(parts[1])?,
                    label: unesc(parts[2])?,
                    alt_text: unesc(parts[3])?,
                    width: crate::parse_canonical_u64(parts[4]).ok_or_else(|| {
                        format!("app detail media record {line:?} has a bad width")
                    })?,
                    height: crate::parse_canonical_u64(parts[5]).ok_or_else(|| {
                        format!("app detail media record {line:?} has a bad height")
                    })?,
                })?;
            } else if let Some(rest) = line.strip_prefix("permission: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!(
                        "app detail permission record {line:?} is malformed"
                    ));
                }
                detail.record_permission(PermissionDeclaration {
                    app_id: unesc(parts[0])?,
                    name: unesc(parts[1])?,
                    required: match parts[2] {
                        "required" => true,
                        "optional" => false,
                        other => {
                            return Err(format!(
                                "app detail permission record {line:?} has unknown requirement {other:?}"
                            ))
                        }
                    },
                    purpose: unesc(parts[3])?,
                })?;
            } else if let Some(rest) = line.strip_prefix("privacy: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!("app detail privacy record {line:?} is malformed"));
                }
                detail.record_privacy(PrivacyDeclaration {
                    app_id: unesc(parts[0])?,
                    category: unesc(parts[1])?,
                    use_: PrivacyUse::parse(parts[2])?,
                    purpose: unesc(parts[3])?,
                })?;
            } else {
                return Err(format!("app detail file has an unknown record {line:?}"));
            }
        }
        Ok(detail)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}

pub fn app_detail_path(home: &Path) -> PathBuf {
    home.join(APP_DETAIL_FILE)
}

pub fn load_app_detail(home: &Path) -> Result<Option<AppDetail>, String> {
    let path = app_detail_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "app detail {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_APP_DETAIL_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_APP_DETAIL_BYTES {
        return Err(format!("app detail file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("app detail file {} is not UTF-8", path.display()))?;
    AppDetail::decode(&text).map(Some)
}

pub fn save_app_detail(home: &Path, detail: &AppDetail) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = app_detail_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "app detail {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".app-detail.tmp-{}-{}",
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
        f.write_all(detail.encode().as_bytes())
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
    fn declare_plan_names_counts_gaps_and_no_backend() {
        let detail = AppDetail::demo();
        let plan = detail
            .declare_plan("com.example.photo-editor")
            .unwrap()
            .join("\n");
        assert!(plan.contains("2 media item(s)"), "{plan}");
        assert!(plan.contains("1 required"), "{plan}");
        assert!(plan.contains("nothing is verified"), "{plan}");
        let empty = detail.declare_plan("com.example.other").unwrap().join("\n");
        assert!(empty.contains("Gap: no media gallery"), "{empty}");
        assert!(empty.contains("Gap: no privacy"), "{empty}");
    }

    #[test]
    fn validation_duplicates_and_remote_media_refuse() {
        let mut detail = AppDetail::demo();
        assert!(detail
            .record_media(MediaItem {
                app_id: "com.example.photo-editor".into(),
                kind: MediaKind::Screenshot,
                label: "https://example.invalid/shot.png".into(),
                alt_text: "shot".into(),
                width: 100,
                height: 100,
            })
            .is_err());
        assert!(detail
            .record_media(MediaItem {
                app_id: "com.example.photo-editor".into(),
                kind: MediaKind::Screenshot,
                label: "editor-canvas.png".into(),
                alt_text: "dup".into(),
                width: 100,
                height: 100,
            })
            .is_err());
        // Alt text is required; dimensions refuse, never clamp.
        assert!(detail
            .record_media(MediaItem {
                app_id: "com.example.x".into(),
                kind: MediaKind::Icon,
                label: "icon.png".into(),
                alt_text: "".into(),
                width: 0,
                height: 10,
            })
            .is_err());
        // Collected privacy data must state a purpose.
        assert!(detail
            .record_privacy(PrivacyDeclaration {
                app_id: "com.example.x".into(),
                category: "location".into(),
                use_: PrivacyUse::Collected,
                purpose: "".into(),
            })
            .is_err());
    }

    #[test]
    fn lines_summary() {
        let text = AppDetail::demo().lines(20).join("\n");
        assert!(
            text.contains("permission com.example.photo-editor: files (required)"),
            "{text}"
        );
        assert!(text.contains("photos not-collected"), "{text}");
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let detail = AppDetail::demo();
        assert_eq!(AppDetail::decode(&detail.encode()).unwrap(), detail);
        assert!(AppDetail::decode("nope\n").is_err());
        assert!(AppDetail::decode(&format!("{}junk\n", detail.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-store-detail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_app_detail(&dir).unwrap(), None);
        save_app_detail(&dir, &detail).unwrap();
        assert_eq!(load_app_detail(&dir).unwrap(), Some(detail.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(app_detail_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, detail.encode()).unwrap();
            fs::remove_file(app_detail_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, app_detail_path(&dir)).unwrap();
            assert!(load_app_detail(&dir).is_err());
            assert!(save_app_detail(&dir, &detail).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
