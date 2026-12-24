//! Settings complete-OS depth: Registry Editor — configuration
//! tree model.
//!
//! Crabby has no binary registry; configuration lives in plain
//! local config files. The Registry Editor equivalent is a
//! tree editor over those settings: keys are dotted paths,
//! values are typed (string / number / bool / string list),
//! system-owned subtrees are read-only, and export/import uses
//! a bounded text form. This module is the pure model: tree
//! operations, search, protected-prefix refusal, and
//! export/import. It performs no I/O — writing the config files
//! is the settings backend's job, behind confirmation for
//! sensitive keys.

pub const MAX_KEYS: usize = 4096;
pub const MAX_DEPTH: usize = 8;
pub const MAX_SEGMENT_LEN: usize = 64;
pub const MAX_VALUE_LEN: usize = 4096;
pub const MAX_LIST_ITEMS: usize = 128;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Subtrees owned by the system: visible, never editable here.
/// Editing them goes through their own settings pages so the
/// change is validated in context.
pub const PROTECTED_PREFIXES: &[&str] = &["system.", "security.", "agent.permissions"];

/// The settings wrapper's own serialized key. It must never
/// also live in the tree: export would emit two lines with
/// one key and import could not tell which owner meant it.
/// It is a leaf bool, so its whole segment-boundary subtree
/// is reserved too — a child key would plant entries under
/// the wrapper's own key.
pub const RESERVED_WRAPPER_KEY: &str = "config_editor.show_protected";

/// Reserved wrapper key or a dotted descendant of it. A
/// sibling segment sharing the spelling
/// (`config_editor.show_protectedx`) stays editable, as with
/// protected prefixes.
pub fn is_reserved(path: &str) -> bool {
    path == RESERVED_WRAPPER_KEY
        || path
            .strip_prefix(RESERVED_WRAPPER_KEY)
            .is_some_and(|rest| rest.starts_with('.'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigValue {
    Str(String),
    Number(i64),
    Bool(bool),
    List(Vec<String>),
}

impl ConfigValue {
    pub fn kind_label(&self) -> &'static str {
        match self {
            ConfigValue::Str(_) => "String",
            ConfigValue::Number(_) => "Number",
            ConfigValue::Bool(_) => "Boolean",
            ConfigValue::List(_) => "String list",
        }
    }
    pub fn display(&self) -> String {
        match self {
            ConfigValue::Str(s) => s.clone(),
            ConfigValue::Number(n) => n.to_string(),
            ConfigValue::Bool(b) => b.to_string(),
            ConfigValue::List(items) => items.join(", "),
        }
    }
    fn to_text(&self) -> String {
        match self {
            ConfigValue::Str(s) => format!("str:{}", esc(s)),
            ConfigValue::Number(n) => format!("num:{n}"),
            ConfigValue::Bool(b) => format!("bool:{b}"),
            ConfigValue::List(items) => {
                let joined: Vec<String> = items.iter().map(|i| esc(i)).collect();
                format!("list:{}", joined.join("|"))
            }
        }
    }
    fn from_text(text: &str) -> Option<ConfigValue> {
        let (kind, rest) = text.split_once(':')?;
        match kind {
            "str" => Some(ConfigValue::Str(unesc(rest))),
            "num" => rest.parse().ok().map(ConfigValue::Number),
            "bool" => match rest {
                "true" => Some(ConfigValue::Bool(true)),
                "false" => Some(ConfigValue::Bool(false)),
                _ => None,
            },
            "list" => {
                if rest.is_empty() {
                    return Some(ConfigValue::List(Vec::new()));
                }
                let items: Vec<String> = rest.split('|').map(unesc).collect();
                if items.len() > MAX_LIST_ITEMS {
                    return None;
                }
                Some(ConfigValue::List(items))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidPath(String),
    Protected(String),
    NotFound(String),
    TreeFull,
    ValueTooLong(usize),
    TextTooLong(usize),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::InvalidPath(p) => write!(f, "invalid key path: {p:?}"),
            ConfigError::Protected(p) => {
                write!(f, "key {p} is system-owned; edit it from its settings page")
            }
            ConfigError::NotFound(p) => write!(f, "no such key: {p}"),
            ConfigError::TreeFull => write!(f, "configuration tree holds {MAX_KEYS} keys"),
            ConfigError::ValueTooLong(n) => write!(f, "value is {n} bytes (max {MAX_VALUE_LEN})"),
            ConfigError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for ConfigError {}

/// Dotted path of `[a-z0-9_-]` segments, depth-bounded.
pub fn valid_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_DEPTH * (MAX_SEGMENT_LEN + 1) {
        return false;
    }
    let segments: Vec<&str> = path.split('.').collect();
    segments.len() <= MAX_DEPTH
        && segments.iter().all(|s| {
            !s.is_empty()
                && s.len() <= MAX_SEGMENT_LEN
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        })
}

pub fn is_protected(path: &str) -> bool {
    // Segment boundary: the exact root or a dotted child.
    // A sibling segment that merely shares the spelling
    // (`agent.permissionsx`, `agent.permissions-extra`) is a
    // different subtree and stays editable.
    PROTECTED_PREFIXES.iter().any(|p| {
        let root = p.trim_end_matches('.');
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

fn validate_value(value: &ConfigValue) -> Result<(), ConfigError> {
    let len = match value {
        ConfigValue::Str(s) => s.len(),
        ConfigValue::List(items) => {
            if items.len() > MAX_LIST_ITEMS {
                return Err(ConfigError::ValueTooLong(items.len()));
            }
            items.iter().map(|i| i.len()).sum()
        }
        _ => 0,
    };
    if len > MAX_VALUE_LEN {
        return Err(ConfigError::ValueTooLong(len));
    }
    let control = match value {
        ConfigValue::Str(s) => s.chars().any(|c| c.is_control() && c != '\t'),
        ConfigValue::List(items) => items
            .iter()
            .any(|i| i.chars().any(|c| c.is_control() && c != '\t')),
        _ => false,
    };
    if control {
        return Err(ConfigError::ValueTooLong(len));
    }
    Ok(())
}

/// The configuration tree: flat path -> value map kept sorted
/// for display, which is all a tree editor needs to render
/// (parent keys are path prefixes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigTree {
    pub entries: Vec<(String, ConfigValue)>,
}

impl ConfigTree {
    pub fn get(&self, path: &str) -> Option<&ConfigValue> {
        self.entries.iter().find(|(p, _)| p == path).map(|(_, v)| v)
    }

    pub fn set(&mut self, path: &str, value: ConfigValue) -> Result<(), ConfigError> {
        if !valid_path(path) {
            return Err(ConfigError::InvalidPath(path.into()));
        }
        if is_protected(path) || is_reserved(path) {
            return Err(ConfigError::Protected(path.into()));
        }
        validate_value(&value)?;
        if self.entries.iter().any(|(p, _)| p == path) {
            // Collapse forged duplicates (proof22): a stale
            // second copy must not resurrect after remove.
            let mut first = true;
            self.entries.retain(|(p, _)| {
                if p == path {
                    let keep = first;
                    first = false;
                    keep
                } else {
                    true
                }
            });
            if let Some(slot) = self.entries.iter_mut().find(|(p, _)| p == path) {
                slot.1 = value;
            }
            return Ok(());
        }
        if self.entries.len() >= MAX_KEYS {
            return Err(ConfigError::TreeFull);
        }
        self.entries.push((path.to_string(), value));
        self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(())
    }

    /// Seed a system-owned value (backend only; the editor UI
    /// path goes through `set` and is refused for these).
    pub fn seed(&mut self, path: &str, value: ConfigValue) {
        // Seeding is for system-owned subtrees, not for
        // shadowing the wrapper's own key (same collision
        // `set` refuses). Unexportable values refuse too
        // (proof18): stored-then-dropped on export was a
        // silent vanish.
        if valid_path(path) && !is_reserved(path) && validate_value(&value).is_ok() {
            if self.entries.iter().any(|(p, _)| p == path) {
                let mut first = true;
                self.entries.retain(|(p, _)| {
                    if p == path {
                        let keep = first;
                        first = false;
                        keep
                    } else {
                        true
                    }
                });
                if let Some(slot) = self.entries.iter_mut().find(|(p, _)| p == path) {
                    slot.1 = value;
                }
            } else if self.entries.len() < MAX_KEYS {
                self.entries.push((path.to_string(), value));
                self.entries.sort_by(|a, b| a.0.cmp(&b.0));
            }
        }
    }

    pub fn remove(&mut self, path: &str) -> Result<ConfigValue, ConfigError> {
        // The wrapper's own key is refused here exactly as in
        // `set`/`seed`: it never lives in the tree, so a forged
        // copy is not the editor's to delete either.
        if is_protected(path) || is_reserved(path) {
            return Err(ConfigError::Protected(path.into()));
        }
        match self.entries.iter().position(|(p, _)| p == path) {
            Some(i) => {
                let value = self.entries.remove(i).1;
                // Remove every copy (proof22).
                self.entries.retain(|(p, _)| p != path);
                Ok(value)
            }
            None => Err(ConfigError::NotFound(path.into())),
        }
    }

    /// Remove a whole subtree; returns how many keys went.
    /// Refused if any key under the prefix is protected.
    pub fn remove_subtree(&mut self, prefix: &str) -> Result<usize, ConfigError> {
        if !valid_path(prefix) {
            return Err(ConfigError::InvalidPath(prefix.into()));
        }
        if is_protected(prefix) || is_reserved(prefix) {
            return Err(ConfigError::Protected(prefix.into()));
        }
        let dotted = format!("{prefix}.");
        if self.entries.iter().any(|(p, _)| {
            (p == prefix || p.starts_with(&dotted)) && (is_protected(p) || is_reserved(p))
        }) {
            return Err(ConfigError::Protected(prefix.into()));
        }
        let before = self.entries.len();
        self.entries
            .retain(|(p, _)| !(p == prefix || p.starts_with(&dotted)));
        Ok(before - self.entries.len())
    }

    /// Immediate child key names under `prefix` ("" = root),
    /// sorted — the tree pane's expansion step.
    pub fn children(&self, prefix: &str) -> Vec<String> {
        let dotted = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}.")
        };
        let mut out: Vec<String> = Vec::new();
        for (path, _) in &self.entries {
            if let Some(rest) = path.strip_prefix(&dotted) {
                if !rest.is_empty() {
                    let child = rest.split('.').next().unwrap_or(rest).to_string();
                    if !out.contains(&child) {
                        out.push(child);
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// Case-insensitive substring search over paths and string
    /// values, bounded result count.
    pub fn search(&self, query: &str, limit: usize) -> Vec<String> {
        let q = query.to_lowercase();
        self.entries
            .iter()
            .filter(|(p, v)| {
                p.to_lowercase().contains(&q) || v.display().to_lowercase().contains(&q)
            })
            .take(limit)
            .map(|(p, _)| p.clone())
            .collect()
    }

    pub fn export(&self) -> String {
        // Forged entries must not inject lines or duplicate
        // keys into the export: valid paths/values only,
        // first copy of a path wins, capped like set().
        let mut seen: Vec<&str> = Vec::new();
        self.entries
            .iter()
            .filter(|(p, v)| {
                // Only a valid entry claims the key
                // (proof25): an invalid first copy must not
                // block the valid twin.
                let valid = valid_path(p)
                    && !is_reserved(p)
                    // Seeded protected values are re-seeded
                    // by the backend each load, never
                    // persisted (proof18): exporting them
                    // made our own file count as corrupt on
                    // import and could leak system values.
                    && !is_protected(p)
                    && validate_value(v).is_ok();
                let first = valid && !seen.contains(&p.as_str());
                if first {
                    seen.push(p.as_str());
                }
                first
            })
            .take(MAX_KEYS)
            .map(|(p, v)| format!("{p}={}", v.to_text()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Bounded import: oversize refused whole; corrupt or
    /// protected lines skipped and counted, never applied.
    pub fn import(text: &str) -> Result<(ConfigTree, usize), ConfigError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(ConfigError::TextTooLong(text.len()));
        }
        let mut tree = ConfigTree::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (path, value) = line.split_once('=')?;
                // Duplicate keys: first wins, later copies are
                // counted skipped instead of silently
                // overriding the earlier value.
                if tree.get(path).is_some() {
                    return None;
                }
                let value = ConfigValue::from_text(value)?;
                tree.set(path, value).ok()?;
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        Ok((tree, skipped))
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('\t', "%09")
}

fn unesc(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%7C", "|")
        .replace("%25", "%")
}

/// Page preferences rendered as the Registry Editor rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigEditorSettings {
    pub tree: ConfigTree,
    /// Show system-owned (read-only) subtrees in the tree pane.
    pub show_protected: bool,
}

impl Default for ConfigEditorSettings {
    fn default() -> Self {
        ConfigEditorSettings {
            tree: ConfigTree::default(),
            show_protected: true,
        }
    }
}

impl ConfigEditorSettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "config_editor.show_protected={}",
            self.show_protected
        )];
        let tree = self.tree.export();
        if !tree.is_empty() {
            lines.push(tree);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently defaults), an invalid
    /// boolean is counted (never silently false), and tree
    /// corruption adds to the count.
    pub fn from_text_counted(text: &str) -> Result<(ConfigEditorSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "config editor settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = ConfigEditorSettings::default();
        let mut skipped = 0usize;
        // Duplicate wrapper lines: first valid wins, later
        // copies counted (an appended line must not flip it).
        let mut seen_wrapper = false;
        let mut rest = Vec::new();
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("config_editor.show_protected", v)) => match v.trim() {
                    "true" | "false" if !seen_wrapper => {
                        seen_wrapper = true;
                        s.show_protected = v.trim() == "true";
                    }
                    _ => skipped += 1,
                },
                _ => rest.push(line),
            }
        }
        let (tree, tree_skipped) =
            ConfigTree::import(&rest.join("\n")).map_err(|e| e.to_string())?;
        s.tree = tree;
        skipped += tree_skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> ConfigEditorSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn chief1341_protected_prefix_segment_boundary() {
        // Exact roots and dotted children stay protected.
        for p in [
            "system",
            "system.version",
            "security",
            "security.lock",
            "agent.permissions",
            "agent.permissions.files",
        ] {
            assert!(is_protected(p), "{p} must stay protected");
        }
        // Sibling segments that merely share the spelling are
        // different subtrees, not protected ones.
        for p in [
            "systemx",
            "systemx.version",
            "security2",
            "agent.permissionsx",
            "agent.permissions2",
            "agent.permissions-extra",
            "agent.permissions_extra.files",
        ] {
            assert!(!is_protected(p), "{p} must not be protected");
        }
        // And such a sibling key is editable end to end.
        let mut tree = ConfigTree::default();
        tree.set("agent.permissionsx.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        assert_eq!(
            tree.get("agent.permissionsx.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
    }

    #[test]
    fn chief1411_reserved_wrapper_key_remove_refused() {
        // `set`/`seed`/`export` all refuse the wrapper's own
        // key; removal must too, or a forged entry can be
        // deleted out from under the wrapper directly or via
        // its ancestor subtree (the protected-descendant rule
        // `remove_subtree` already applies to system keys).
        let mut tree = ConfigTree {
            entries: vec![
                (RESERVED_WRAPPER_KEY.into(), ConfigValue::Bool(false)),
                ("config_editor.note".into(), ConfigValue::Str("mine".into())),
                (
                    "config_editorx.note".into(),
                    ConfigValue::Str("sibling".into()),
                ),
            ],
        };
        assert!(matches!(
            tree.remove(RESERVED_WRAPPER_KEY),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree(RESERVED_WRAPPER_KEY),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("config_editor"),
            Err(ConfigError::Protected(_))
        ));
        assert_eq!(tree.entries.len(), 3, "refused removals deleted entries");
        // Sibling segment and ordinary user keys stay removable.
        assert_eq!(tree.remove_subtree("config_editorx").unwrap(), 1);
        assert!(tree.remove("config_editor.note").is_ok());
        assert_eq!(tree.entries.len(), 1);
    }

    #[test]
    fn chief1441_reserved_wrapper_descendants_refused() {
        // The reserved wrapper key is a leaf bool owned by the
        // wrapper, so its whole segment-boundary subtree is
        // reserved exactly like a protected prefix: a child
        // key (`config_editor.show_protected.child`) must not
        // be settable/seedable/importable/exportable/removable
        // through the tree, or planted entries live under the
        // wrapper's own key and materialize for consumers.
        let child = "config_editor.show_protected.child";
        let mut tree = ConfigTree::default();
        assert!(matches!(
            tree.set(child, ConfigValue::Str("planted".into())),
            Err(ConfigError::Protected(_))
        ));
        tree.seed(child, ConfigValue::Str("planted".into()));
        assert_eq!(tree.get(child), None, "seeded reserved child stored");
        let (imported, skipped) =
            ConfigTree::import("config_editor.show_protected.child=str:planted\nui.theme=str:dark")
                .unwrap();
        assert_eq!(imported.get(child), None, "imported reserved child");
        assert_eq!(skipped, 1, "reserved child import not counted");
        assert_eq!(
            imported.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        // Forged copies already in the tree: export must not
        // emit them and removal must refuse, directly and via
        // the ancestor subtree.
        let mut forged = ConfigTree {
            entries: vec![
                (child.into(), ConfigValue::Str("planted".into())),
                ("config_editor.note".into(), ConfigValue::Str("mine".into())),
            ],
        };
        assert_eq!(forged.export(), "config_editor.note=str:mine");
        assert!(matches!(
            forged.remove(child),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            forged.remove_subtree("config_editor"),
            Err(ConfigError::Protected(_))
        ));
        assert_eq!(forged.entries.len(), 2, "refused removals deleted entries");
        // Sibling segments sharing the spelling stay editable,
        // as with protected prefixes (segment boundary only).
        for p in [
            "config_editor.show_protectedx",
            "config_editor.show_protected-extra.child",
            "config_editor.note",
        ] {
            tree.set(p, ConfigValue::Bool(true)).unwrap();
            assert!(tree.remove(p).is_ok(), "{p} must stay removable");
        }
    }

    #[test]
    fn proof8_remove_protected_subtree_empty_still_refused() {
        let mut tree = ConfigTree::default();
        assert!(matches!(
            tree.remove_subtree("security"),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("agent.permissions"),
            Err(ConfigError::Protected(_))
        ));
    }

    #[test]
    fn proof8_export_forged_entries_cannot_inject_or_duplicate() {
        let tree = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
                ("x\nsecurity.evil".into(), ConfigValue::Str("pwned".into())),
                ("ui.note".into(), ConfigValue::Str("a\nb".into())),
            ],
        };
        let (back, skipped) = ConfigTree::import(&tree.export()).unwrap();
        assert_eq!(back.get("ui.theme"), Some(&ConfigValue::Str("dark".into())));
        assert_eq!(back.entries.len(), 1);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn proof8_import_duplicate_first_wins_and_counts() {
        let (tree, skipped) = ConfigTree::import("ui.theme=str:dark\nui.theme=str:light").unwrap();
        assert_eq!(tree.get("ui.theme"), Some(&ConfigValue::Str("dark".into())));
        assert_eq!(skipped, 1);
    }
    use super::*;

    #[test]
    fn tree_ops_children_and_search() {
        let mut tree = ConfigTree::default();
        tree.set("apps.editor.font-size", ConfigValue::Number(13))
            .unwrap();
        tree.set("apps.editor.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        tree.set("apps.terminal.shell", ConfigValue::Str("/bin/sh".into()))
            .unwrap();
        assert_eq!(tree.children(""), vec!["apps"]);
        assert_eq!(tree.children("apps"), vec!["editor", "terminal"]);
        assert_eq!(
            tree.get("apps.editor.font-size"),
            Some(&ConfigValue::Number(13))
        );
        assert_eq!(tree.search("DARK", 10), vec!["apps.editor.theme"]);
        assert_eq!(tree.remove_subtree("apps.editor").unwrap(), 2);
        assert_eq!(tree.entries.len(), 1);
        assert!(matches!(
            tree.remove("apps.editor.theme"),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn protected_and_invalid_refused() {
        let mut tree = ConfigTree::default();
        tree.seed("system.version", ConfigValue::Str("0.2.0".into()));
        assert!(matches!(
            tree.set("system.version", ConfigValue::Str("9".into())),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("system"),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.set("Bad Path!", ConfigValue::Bool(true)),
            Err(ConfigError::InvalidPath(_))
        ));
        assert!(matches!(
            tree.set("a.b.c.d.e.f.g.h.i", ConfigValue::Bool(true)),
            Err(ConfigError::InvalidPath(_))
        ));
        // The seeded value is still readable.
        assert_eq!(
            tree.get("system.version"),
            Some(&ConfigValue::Str("0.2.0".into()))
        );
    }

    #[test]
    fn export_import_round_trip_and_bounds() {
        let mut s = ConfigEditorSettings::default();
        s.tree
            .set(
                "apps.editor.recent",
                ConfigValue::List(vec!["a|b".into(), "c%d".into()]),
            )
            .unwrap();
        s.tree.set("ui.glass", ConfigValue::Bool(true)).unwrap();
        assert_eq!(ConfigEditorSettings::from_text(&s.to_text()), s);
        let (tree, skipped) = ConfigTree::import(
            "ui.glass=bool:true\nsystem.version=str:hacked\ngarbage\nui.bad=wat:1",
        )
        .unwrap();
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 3);
        assert!(ConfigTree::import(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ConfigEditorSettings {
    /// Native Settings rows. The show-protected id matches the
    /// serialized text key; the tree itself renders as a count
    /// (values can be sensitive and stay in the editor).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        vec![
            row_toggle(
                "config_editor.show_protected",
                "Show system subtrees",
                "Show system-owned (read-only) subtrees in the tree pane; stored preference",
                self.show_protected,
            ),
            row_info(
                "config_editor.entry_count",
                "Configuration entries",
                "Plain config tree; protected system subtrees are read-only",
                format!("{} entries", self.tree.entries.len()),
            ),
            row_info(
                "config_editor.export_note",
                "Export / import",
                "Bounded export and import of the config tree",
                "Available in editor".into(),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = ConfigEditorSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "config_editor.show_protected"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_and_oversize() {
        let (s, skipped) =
            ConfigEditorSettings::from_text_counted("config_editor.show_protected=banana\n")
                .unwrap();
        assert_eq!(skipped, 1);
        assert!(s.show_protected, "garbage keeps default, counted");
        assert!(
            ConfigEditorSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err()
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_reserved_wrapper_key_and_duplicate_wrapper_first_wins() {
        // `config_editor.show_protected` is the settings wrapper's
        // own serialized key; storing it in the tree as well
        // makes export/import ambiguous (two owners, one line).
        let mut tree = ConfigTree::default();
        assert!(
            tree.set(
                "config_editor.show_protected",
                ConfigValue::Str("shadow".into())
            )
            .is_err(),
            "reserved wrapper key accepted into tree: {:?}",
            tree.get("config_editor.show_protected")
        );
        // Duplicate wrapper lines: first wins, later copy is
        // counted skipped instead of silently flipping the pref.
        let (s, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\n\
             config_editor.show_protected=true\n",
        )
        .unwrap();
        assert!(!s.show_protected, "duplicate wrapper line last-won");
        assert!(skipped >= 1, "duplicate wrapper not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_seeded_protected_value_round_trips_clean() {
        let mut settings = ConfigEditorSettings::default();
        settings
            .tree
            .seed("system.version", ConfigValue::Str("0.2.0".into()));
        let text = settings.to_text();
        let (back, skipped) = ConfigEditorSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 0, "own export counted corrupt: {text}");
        // Seeded protected values are not persisted; the
        // backend re-seeds them each load.
        assert_eq!(back.tree.get("system.version"), None);
        assert!(!text.contains("system.version"), "{text}");
    }

    #[test]
    fn proof18_seed_refuses_unexportable_value() {
        let mut tree = ConfigTree::default();
        tree.seed("ui.label", ConfigValue::Str("a\nb".into()));
        assert_eq!(tree.get("ui.label"), None, "control-char seed stored");
        tree.seed("ui.big", ConfigValue::Str("x".repeat(100_000)));
        assert_eq!(tree.get("ui.big"), None, "overlong seed stored");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_duplicate_entries_do_not_resurrect_after_remove() {
        let mut t = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
            ],
        };
        t.set("ui.theme", ConfigValue::Str("blue".into())).unwrap();
        t.remove("ui.theme").unwrap();
        assert_eq!(t.get("ui.theme"), None);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_export_invalid_first_entry_does_not_claim_key() {
        let tree = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("a\nb".into())),
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
            ],
        };
        assert_eq!(tree.export(), "ui.theme=str:dark");
        // First valid copy still wins over a later valid twin.
        let tree2 = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
            ],
        };
        assert_eq!(tree2.export(), "ui.theme=str:dark");
    }
}
