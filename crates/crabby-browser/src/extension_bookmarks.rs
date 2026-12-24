//! Extension bookmark-tree backing model: the tree behind
//! `chrome.bookmarks` that the dispatch core
//! ([`crate::extension_api`]) calls into and the shell will
//! render.
//!
//! This closes the "`bookmarks` namespace has no backing
//! model" item in GAPS.md (the namespace was catalogued in
//! the dispatch core and refused by name). Semantics modeled
//! on Chrome:
//! - One profile-global tree (not per-extension: every
//!   extension holding the `bookmarks` permission sees and
//!   edits the same tree, as in Chrome) with the permanent
//!   folders root (`"0"`), Bookmarks bar (`"1"`), Other
//!   bookmarks (`"2"`) and Mobile bookmarks (`"3"`), stable
//!   string IDs, `parentId`/`index` ordering among siblings,
//!   `dateAdded` and folder `dateGroupModified`.
//! - `create` / `update` / `move` / `remove` /
//!   `removeTree`, `get` / `getChildren` / `getRecent` /
//!   `getSubTree` / `getTree`, and `search` (free-text
//!   token-AND over title+URL, or a `{title, url}` query
//!   object matched exactly). Permanent folders and
//!   policy-managed nodes (`unmodifiable: "managed"`, set
//!   only through [`BookmarkTree::set_managed`]) refuse
//!   modification, moves, and removal by name; creating or
//!   moving into the root or the managed folder refuses.
//! - Change events (`onCreated` / `onRemoved` / `onChanged`
//!   / `onMoved` / `onChildrenReordered`) returned as values
//!   for the dispatch core to deliver to listeners, with
//!   `onImportBegan` / `onImportEnded` bracketing bulk
//!   imports whose per-node events are suppressed.
//! - A bridge to and from the shell's flat
//!   [`crate::library::Bookmarks`] model, so the tree and
//!   the existing bookmarks page share data instead of
//!   forking it.
//! - Bounded persistence re-validated whole on load: a
//!   tampered state file that any `create` path would refuse
//!   (hostile URL, cycle, duplicate ID, reparented permanent
//!   folder, over-cap title) is refused entire, never
//!   partially applied.
//!
//! Honest scope: this is the model only. No extension code
//! executes, the shell bookmarks page still reads the flat
//! library model until shell wiring adopts the tree, and
//! there is no sync transport. Caps below are labeled subset
//! limits where they differ from Chrome; `javascript:` /
//! `data:` bookmark URLs refuse (the library model's
//! click-to-run rule), where Chrome accepts bookmarklets.

use std::collections::{BTreeMap, BTreeSet};

use crate::library::{
    clean_display_text, query_tokens, storable_url, Bookmark as LibraryBookmark,
    Bookmarks as LibraryBookmarks, MAX_BOOKMARKS, MAX_TITLE_CHARS, MAX_URL_BYTES,
};

/// Nodes in the tree, permanent folders included (labeled
/// subset cap, aligned with the library model).
pub const MAX_BOOKMARK_NODES: usize = MAX_BOOKMARKS;
/// Tree depth below the root (labeled subset cap; permanent
/// folders are depth 1).
pub const MAX_BOOKMARK_DEPTH: usize = 32;
/// Title length in characters (aligned with the library
/// model; over-cap titles refuse instead of truncating).
pub const MAX_BOOKMARK_TITLE_CHARS: usize = MAX_TITLE_CHARS;
/// `getRecent` count cap (labeled subset cap).
pub const MAX_BOOKMARK_RECENT: usize = 1_000;
/// Managed entries accepted from policy (labeled subset cap).
pub const MAX_MANAGED_BOOKMARKS: usize = 1_000;
/// Persisted bookmark state size cap.
pub const MAX_BOOKMARK_STATE_BYTES: usize = 4 * 1024 * 1024;

/// The root node ID.
pub const ROOT_ID: &str = "0";
/// The Bookmarks bar folder ID.
pub const BOOKMARKS_BAR_ID: &str = "1";
/// The Other bookmarks folder ID (the `create` default
/// parent, as in Chrome).
pub const OTHER_BOOKMARKS_ID: &str = "2";
/// The Mobile bookmarks folder ID.
pub const MOBILE_BOOKMARKS_ID: &str = "3";
/// The policy-managed folder ID, present only while managed
/// entries are set.
pub const MANAGED_BOOKMARKS_ID: &str = "4";

const PERMANENT: [(&str, &str); 4] = [
    (ROOT_ID, ""),
    (BOOKMARKS_BAR_ID, "Bookmarks bar"),
    (OTHER_BOOKMARKS_ID, "Other bookmarks"),
    (MOBILE_BOOKMARKS_ID, "Mobile bookmarks"),
];
const MANAGED_TITLE: &str = "Managed bookmarks";

/// Why a node cannot be modified by extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookmarkUnmodifiable {
    /// A permanent folder (root / bar / other / mobile).
    Permanent,
    /// Set by enterprise policy (`unmodifiable: "managed"`
    /// in Chrome's node shape).
    Managed,
}

impl BookmarkUnmodifiable {
    pub fn label(self) -> &'static str {
        match self {
            BookmarkUnmodifiable::Permanent => "permanent",
            BookmarkUnmodifiable::Managed => "managed",
        }
    }
    fn parse(raw: &str) -> Option<BookmarkUnmodifiable> {
        match raw {
            "permanent" => Some(BookmarkUnmodifiable::Permanent),
            "managed" => Some(BookmarkUnmodifiable::Managed),
            _ => None,
        }
    }
}

/// One node as `chrome.bookmarks` hands it out. `children`
/// is `Some` only for folder views built by
/// [`BookmarkTree::get_tree`] / [`BookmarkTree::get_sub_tree`]
/// (and the subtree carried by a removal event); flat reads
/// leave it `None`, as Chrome does outside tree reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub index: usize,
    pub title: String,
    pub url: Option<String>,
    pub date_added_ms: u64,
    pub date_group_modified_ms: Option<u64>,
    pub unmodifiable: Option<BookmarkUnmodifiable>,
    pub children: Option<Vec<BookmarkNode>>,
}

impl BookmarkNode {
    pub fn is_folder(&self) -> bool {
        self.url.is_none()
    }
}

/// A tree change, shaped for the dispatch core to deliver to
/// `bookmarks.on*` listeners. Payloads mirror Chrome's event
/// arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookmarkEvent {
    Created {
        node: BookmarkNode,
    },
    Removed {
        id: String,
        parent_id: String,
        index: usize,
        node: BookmarkNode,
    },
    Changed {
        id: String,
        title: String,
        url: Option<String>,
    },
    Moved {
        id: String,
        parent_id: String,
        index: usize,
        old_parent_id: String,
        old_index: usize,
    },
    ChildrenReordered {
        id: String,
        child_ids: Vec<String>,
    },
    ImportBegan,
    ImportEnded,
}

impl BookmarkEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            BookmarkEvent::Created { .. } => "bookmarks.onCreated",
            BookmarkEvent::Removed { .. } => "bookmarks.onRemoved",
            BookmarkEvent::Changed { .. } => "bookmarks.onChanged",
            BookmarkEvent::Moved { .. } => "bookmarks.onMoved",
            BookmarkEvent::ChildrenReordered { .. } => "bookmarks.onChildrenReordered",
            BookmarkEvent::ImportBegan => "bookmarks.onImportBegan",
            BookmarkEvent::ImportEnded => "bookmarks.onImportEnded",
        }
    }
}

/// `chrome.bookmarks.create` properties.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkCreate {
    pub parent_id: Option<String>,
    pub index: Option<usize>,
    pub title: Option<String>,
    pub url: Option<String>,
}

/// `chrome.bookmarks.update` changes. `None` leaves the
/// field alone; there is no way to clear a URL (a bookmark
/// cannot become a folder through update, labeled).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkUpdate {
    pub title: Option<String>,
    pub url: Option<String>,
}

/// `chrome.bookmarks.move` destination. `index` is the
/// position in the destination's final child list (after
/// the node leaves its old parent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkDestination {
    pub parent_id: Option<String>,
    pub index: Option<usize>,
}

/// `chrome.bookmarks.search` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookmarkSearch {
    /// Free text: every whitespace token must appear in the
    /// title or URL (case-insensitive).
    Text(String),
    /// Query object: each present field must match exactly
    /// (the URL after the same normalization storage uses).
    Query {
        title: Option<String>,
        url: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    id: String,
    parent_id: Option<String>,
    title: String,
    url: Option<String>,
    date_added_ms: u64,
    date_group_modified_ms: Option<u64>,
    unmodifiable: Option<BookmarkUnmodifiable>,
    children: Vec<String>,
}

/// The profile bookmark tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkTree {
    nodes: BTreeMap<String, Node>,
    next_id: u64,
    import_depth: usize,
}

impl Default for BookmarkTree {
    fn default() -> Self {
        BookmarkTree::new()
    }
}

fn clean_title(raw: &str) -> Result<String, String> {
    if raw.chars().count() > MAX_BOOKMARK_TITLE_CHARS {
        return Err(format!(
            "bookmark title past the {MAX_BOOKMARK_TITLE_CHARS}-character cap"
        ));
    }
    Ok(clean_display_text(raw, MAX_BOOKMARK_TITLE_CHARS))
}

fn clean_url(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_URL_BYTES {
        return Err(format!("bookmark URL past the {MAX_URL_BYTES}-byte cap"));
    }
    storable_url(raw, true).ok_or_else(|| {
        format!(
            "bookmark URL refused: only http/https/file and crabby:// internal pages are storable (\"{}\" is not)",
            raw.chars().take(64).collect::<String>()
        )
    })
}

impl BookmarkTree {
    pub fn new() -> BookmarkTree {
        let mut tree = BookmarkTree {
            nodes: BTreeMap::new(),
            next_id: 5,
            import_depth: 0,
        };
        for (id, title) in PERMANENT {
            tree.nodes.insert(
                id.to_string(),
                Node {
                    id: id.to_string(),
                    parent_id: if id == ROOT_ID {
                        None
                    } else {
                        Some(ROOT_ID.to_string())
                    },
                    title: title.to_string(),
                    url: None,
                    date_added_ms: 0,
                    date_group_modified_ms: None,
                    unmodifiable: Some(BookmarkUnmodifiable::Permanent),
                    children: Vec::new(),
                },
            );
        }
        tree.nodes.get_mut(ROOT_ID).unwrap().children = vec![
            BOOKMARKS_BAR_ID.to_string(),
            OTHER_BOOKMARKS_ID.to_string(),
            MOBILE_BOOKMARKS_ID.to_string(),
        ];
        tree
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= PERMANENT.len()
    }
    pub fn importing(&self) -> bool {
        self.import_depth > 0
    }

    fn node(&self, id: &str) -> Result<&Node, String> {
        self.nodes
            .get(id)
            .ok_or_else(|| format!("no bookmark node with ID \"{id}\""))
    }

    fn view(&self, node: &Node) -> BookmarkNode {
        let index = match &node.parent_id {
            Some(parent) => self
                .nodes
                .get(parent)
                .and_then(|p| p.children.iter().position(|c| c == &node.id))
                .unwrap_or(0),
            None => 0,
        };
        BookmarkNode {
            id: node.id.clone(),
            parent_id: node.parent_id.clone(),
            index,
            title: node.title.clone(),
            url: node.url.clone(),
            date_added_ms: node.date_added_ms,
            date_group_modified_ms: node.date_group_modified_ms,
            unmodifiable: node.unmodifiable,
            children: None,
        }
    }

    fn tree_view(&self, id: &str) -> BookmarkNode {
        let node = &self.nodes[id];
        let mut view = self.view(node);
        if node.url.is_none() {
            view.children = Some(node.children.iter().map(|c| self.tree_view(c)).collect());
        }
        view
    }

    fn depth_of(&self, id: &str) -> usize {
        let mut depth = 0;
        let mut current = self.nodes.get(id);
        while let Some(node) = current {
            match &node.parent_id {
                Some(parent) => {
                    depth += 1;
                    current = self.nodes.get(parent);
                }
                None => break,
            }
        }
        depth
    }

    fn subtree_ids(&self, id: &str, out: &mut Vec<String>) {
        out.push(id.to_string());
        if let Some(node) = self.nodes.get(id) {
            for child in &node.children {
                self.subtree_ids(child, out);
            }
        }
    }

    fn touch_folder(&mut self, folder_id: &str, now_ms: u64) {
        if let Some(folder) = self.nodes.get_mut(folder_id) {
            if folder.url.is_none() {
                folder.date_group_modified_ms = Some(now_ms);
            }
        }
    }

    fn events(&self, event: BookmarkEvent) -> Vec<BookmarkEvent> {
        // Per-node events are suppressed inside an import
        // bracket; the bracket events themselves always fire.
        if self.importing()
            && !matches!(
                event,
                BookmarkEvent::ImportBegan | BookmarkEvent::ImportEnded
            )
        {
            Vec::new()
        } else {
            vec![event]
        }
    }

    fn check_modifiable(&self, id: &str, verb: &str) -> Result<(), String> {
        let node = self.node(id)?;
        match node.unmodifiable {
            Some(BookmarkUnmodifiable::Permanent) => {
                Err(format!("cannot {verb} a permanent bookmark folder"))
            }
            Some(BookmarkUnmodifiable::Managed) => Err(format!("cannot {verb} a managed bookmark")),
            None => Ok(()),
        }
    }

    /// A folder extensions may create/move nodes into:
    /// exists, is a folder, and is neither the root nor
    /// inside the managed subtree.
    fn check_destination(&self, parent_id: &str) -> Result<(), String> {
        let parent = self.node(parent_id)?;
        if parent.url.is_some() {
            return Err(format!("bookmark node \"{parent_id}\" is not a folder"));
        }
        if parent_id == ROOT_ID {
            return Err("cannot create or move bookmarks into the root".into());
        }
        let mut current = Some(parent);
        while let Some(node) = current {
            if node.unmodifiable == Some(BookmarkUnmodifiable::Managed) {
                return Err("cannot create or move bookmarks into the managed folder".into());
            }
            current = node.parent_id.as_deref().and_then(|p| self.nodes.get(p));
        }
        Ok(())
    }

    // ------------------------------------------------------------ reads

    /// `bookmarks.get`: one node, or several by ID list. Any
    /// unknown ID refuses the whole call, as in Chrome.
    pub fn get(&self, ids: &[String]) -> Result<Vec<BookmarkNode>, String> {
        if ids.is_empty() {
            return Err("bookmarks.get needs at least one ID".into());
        }
        ids.iter()
            .map(|id| self.node(id).map(|n| self.view(n)))
            .collect()
    }

    pub fn get_children(&self, id: &str) -> Result<Vec<BookmarkNode>, String> {
        let node = self.node(id)?;
        if node.url.is_some() {
            return Err(format!("bookmark node \"{id}\" is not a folder"));
        }
        Ok(node
            .children
            .iter()
            .map(|child| self.view(&self.nodes[child]))
            .collect())
    }

    pub fn get_tree(&self) -> Vec<BookmarkNode> {
        vec![self.tree_view(ROOT_ID)]
    }

    pub fn get_sub_tree(&self, id: &str) -> Result<Vec<BookmarkNode>, String> {
        self.node(id)?;
        Ok(vec![self.tree_view(id)])
    }

    /// Most recently added bookmarks (URL nodes only),
    /// newest first; ties break by descending ID so the
    /// order is deterministic.
    pub fn get_recent(&self, count: usize) -> Result<Vec<BookmarkNode>, String> {
        if count > MAX_BOOKMARK_RECENT {
            return Err(format!(
                "bookmarks.getRecent count past the {MAX_BOOKMARK_RECENT} cap"
            ));
        }
        let mut urls: Vec<&Node> = self.nodes.values().filter(|n| n.url.is_some()).collect();
        urls.sort_by(|a, b| {
            b.date_added_ms
                .cmp(&a.date_added_ms)
                .then_with(|| numeric_id(&b.id).cmp(&numeric_id(&a.id)))
        });
        urls.truncate(count);
        Ok(urls.into_iter().map(|n| self.view(n)).collect())
    }

    pub fn search(&self, query: &BookmarkSearch) -> Result<Vec<BookmarkNode>, String> {
        let mut out = Vec::new();
        // Deterministic walk: depth-first from the root, so
        // results read in tree order.
        let mut order = Vec::new();
        self.subtree_ids(ROOT_ID, &mut order);
        match query {
            BookmarkSearch::Text(text) => {
                let tokens = query_tokens(text);
                if tokens.is_empty() {
                    return Ok(Vec::new());
                }
                for id in order {
                    let node = &self.nodes[&id];
                    if node.unmodifiable == Some(BookmarkUnmodifiable::Permanent) {
                        continue;
                    }
                    let title = node.title.to_lowercase();
                    let url = node.url.as_deref().unwrap_or_default().to_lowercase();
                    if tokens
                        .iter()
                        .all(|t| title.contains(t.as_str()) || url.contains(t.as_str()))
                    {
                        out.push(self.view(node));
                    }
                }
            }
            BookmarkSearch::Query { title, url } => {
                if title.is_none() && url.is_none() {
                    return Err("bookmarks.search query object needs a title or a url".into());
                }
                let want_url = match url {
                    Some(raw) => Some(clean_url(raw)?),
                    None => None,
                };
                for id in order {
                    let node = &self.nodes[&id];
                    if node.unmodifiable == Some(BookmarkUnmodifiable::Permanent) {
                        continue;
                    }
                    if let Some(title) = title {
                        if &node.title != title {
                            continue;
                        }
                    }
                    if let Some(want) = &want_url {
                        if node.url.as_deref() != Some(want.as_str()) {
                            continue;
                        }
                    }
                    out.push(self.view(node));
                }
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------ writes

    pub fn create(
        &mut self,
        create: &BookmarkCreate,
        now_ms: u64,
    ) -> Result<(BookmarkNode, Vec<BookmarkEvent>), String> {
        let parent_id = create
            .parent_id
            .clone()
            .unwrap_or_else(|| OTHER_BOOKMARKS_ID.to_string());
        self.check_destination(&parent_id)?;
        if self.nodes.len() >= MAX_BOOKMARK_NODES {
            return Err(format!(
                "bookmark tree is full ({MAX_BOOKMARK_NODES} nodes)"
            ));
        }
        if self.depth_of(&parent_id) + 1 > MAX_BOOKMARK_DEPTH {
            return Err(format!(
                "bookmark tree deeper than the {MAX_BOOKMARK_DEPTH}-level cap"
            ));
        }
        let title = clean_title(create.title.as_deref().unwrap_or_default())?;
        let url = match &create.url {
            Some(raw) => Some(clean_url(raw)?),
            None => None,
        };
        let child_count = self.nodes[&parent_id].children.len();
        let index = create.index.unwrap_or(child_count);
        if index > child_count {
            return Err(format!(
                "bookmark index {index} past the end of folder \"{parent_id}\" ({child_count} children)"
            ));
        }
        let id = self.next_id.to_string();
        self.next_id = self.next_id.saturating_add(1);
        self.nodes.insert(
            id.clone(),
            Node {
                id: id.clone(),
                parent_id: Some(parent_id.clone()),
                title,
                url,
                date_added_ms: now_ms,
                date_group_modified_ms: None,
                unmodifiable: None,
                children: Vec::new(),
            },
        );
        self.nodes
            .get_mut(&parent_id)
            .unwrap()
            .children
            .insert(index, id.clone());
        self.touch_folder(&parent_id, now_ms);
        let view = self.view(&self.nodes[&id]);
        let events = self.events(BookmarkEvent::Created { node: view.clone() });
        Ok((view, events))
    }

    pub fn update(
        &mut self,
        id: &str,
        update: &BookmarkUpdate,
        now_ms: u64,
    ) -> Result<(BookmarkNode, Vec<BookmarkEvent>), String> {
        self.check_modifiable(id, "modify")?;
        let is_folder = self.nodes[id].url.is_none();
        let title = match &update.title {
            Some(raw) => Some(clean_title(raw)?),
            None => None,
        };
        let url = match &update.url {
            Some(raw) => {
                if is_folder {
                    return Err("cannot set a URL on a bookmark folder".into());
                }
                Some(clean_url(raw)?)
            }
            None => None,
        };
        let node = self.nodes.get_mut(id).unwrap();
        let mut changed = false;
        if let Some(title) = title {
            if node.title != title {
                node.title = title;
                changed = true;
            }
        }
        if let Some(url) = url {
            if node.url.as_deref() != Some(url.as_str()) {
                node.url = Some(url);
                changed = true;
            }
        }
        let view = self.view(&self.nodes[id]);
        let events = if changed {
            if let Some(parent) = view.parent_id.clone() {
                self.touch_folder(&parent, now_ms);
            }
            self.events(BookmarkEvent::Changed {
                id: id.to_string(),
                title: view.title.clone(),
                url: view.url.clone(),
            })
        } else {
            Vec::new()
        };
        Ok((view, events))
    }

    pub fn move_node(
        &mut self,
        id: &str,
        destination: &BookmarkDestination,
        now_ms: u64,
    ) -> Result<(BookmarkNode, Vec<BookmarkEvent>), String> {
        self.check_modifiable(id, "move")?;
        let old_parent_id = self.nodes[id]
            .parent_id
            .clone()
            .ok_or_else(|| "cannot move the bookmark root".to_string())?;
        let parent_id = destination
            .parent_id
            .clone()
            .unwrap_or_else(|| old_parent_id.clone());
        self.check_destination(&parent_id)?;
        // Cycle refusal: the destination may not be the node
        // itself or inside its subtree.
        let mut subtree = Vec::new();
        self.subtree_ids(id, &mut subtree);
        if subtree.iter().any(|s| s == &parent_id) {
            return Err("cannot move a bookmark folder into itself or its subtree".into());
        }
        // Depth: the deepest descendant must stay within cap.
        let subtree_height = subtree
            .iter()
            .map(|s| self.depth_of(s) - self.depth_of(id))
            .max()
            .unwrap_or(0);
        if self.depth_of(&parent_id) + 1 + subtree_height > MAX_BOOKMARK_DEPTH {
            return Err(format!(
                "bookmark tree deeper than the {MAX_BOOKMARK_DEPTH}-level cap"
            ));
        }
        let old_index = self.nodes[&old_parent_id]
            .children
            .iter()
            .position(|c| c == id)
            .unwrap_or(0);
        // Final-list index semantics: validate against the
        // destination length after the node leaves its old
        // parent.
        let dest_len =
            self.nodes[&parent_id].children.len() - usize::from(parent_id == old_parent_id);
        let index = destination.index.unwrap_or(dest_len);
        if index > dest_len {
            return Err(format!(
                "bookmark index {index} past the end of folder \"{parent_id}\" ({dest_len} children)"
            ));
        }
        if parent_id == old_parent_id && index == old_index {
            // No-op move: Chrome still reports the node; no
            // event for a position that did not change.
            return Ok((self.view(&self.nodes[id]), Vec::new()));
        }
        self.nodes
            .get_mut(&old_parent_id)
            .unwrap()
            .children
            .retain(|c| c != id);
        self.nodes
            .get_mut(&parent_id)
            .unwrap()
            .children
            .insert(index, id.to_string());
        self.nodes.get_mut(id).unwrap().parent_id = Some(parent_id.clone());
        self.touch_folder(&old_parent_id, now_ms);
        self.touch_folder(&parent_id, now_ms);
        let view = self.view(&self.nodes[id]);
        let events = self.events(BookmarkEvent::Moved {
            id: id.to_string(),
            parent_id,
            index,
            old_parent_id,
            old_index,
        });
        Ok((view, events))
    }

    /// Remove a bookmark or an empty folder. A non-empty
    /// folder refuses (that is `removeTree`, as in Chrome).
    pub fn remove(&mut self, id: &str, now_ms: u64) -> Result<Vec<BookmarkEvent>, String> {
        self.check_modifiable(id, "remove")?;
        if !self.nodes[id].children.is_empty() {
            return Err(format!(
                "bookmark folder \"{id}\" is not empty; use removeTree"
            ));
        }
        Ok(self.remove_subtree(id, now_ms))
    }

    pub fn remove_tree(&mut self, id: &str, now_ms: u64) -> Result<Vec<BookmarkEvent>, String> {
        self.check_modifiable(id, "remove")?;
        Ok(self.remove_subtree(id, now_ms))
    }

    fn remove_subtree(&mut self, id: &str, now_ms: u64) -> Vec<BookmarkEvent> {
        let parent_id = self.nodes[id].parent_id.clone().unwrap_or_default();
        let index = self
            .nodes
            .get(&parent_id)
            .and_then(|p| p.children.iter().position(|c| c == id))
            .unwrap_or(0);
        let view = self.tree_view(id);
        let mut ids = Vec::new();
        self.subtree_ids(id, &mut ids);
        if let Some(parent) = self.nodes.get_mut(&parent_id) {
            parent.children.retain(|c| c != id);
        }
        for gone in ids {
            self.nodes.remove(&gone);
        }
        self.touch_folder(&parent_id, now_ms);
        self.events(BookmarkEvent::Removed {
            id: id.to_string(),
            parent_id,
            index,
            node: view,
        })
    }

    /// Shell-facing reorder (drag in the bookmarks page):
    /// `child_ids` must be an exact permutation of the
    /// folder's current children.
    pub fn reorder_children(
        &mut self,
        id: &str,
        child_ids: &[String],
        now_ms: u64,
    ) -> Result<Vec<BookmarkEvent>, String> {
        let node = self.node(id)?;
        if node.url.is_some() {
            return Err(format!("bookmark node \"{id}\" is not a folder"));
        }
        if id == ROOT_ID {
            return Err("cannot reorder the permanent bookmark folders".into());
        }
        if node.unmodifiable == Some(BookmarkUnmodifiable::Managed) {
            return Err("cannot reorder the managed bookmark folder".into());
        }
        let current: BTreeSet<&String> = node.children.iter().collect();
        let wanted: BTreeSet<&String> = child_ids.iter().collect();
        if current.len() != node.children.len()
            || wanted.len() != child_ids.len()
            || current != wanted
        {
            return Err("reorder must list every child of the folder exactly once".into());
        }
        if node.children == child_ids {
            return Ok(Vec::new());
        }
        self.nodes.get_mut(id).unwrap().children = child_ids.to_vec();
        self.touch_folder(id, now_ms);
        Ok(self.events(BookmarkEvent::ChildrenReordered {
            id: id.to_string(),
            child_ids: child_ids.to_vec(),
        }))
    }

    // ------------------------------------------------------------ managed / import

    /// Replace the policy-managed subtree. Entries are
    /// `(title, url)` pairs; a `None` URL makes an (empty)
    /// managed folder. An empty list removes the managed
    /// folder. Managed changes fire no per-node events
    /// (policy application is not an extension edit, labeled).
    pub fn set_managed(
        &mut self,
        entries: &[(String, Option<String>)],
        now_ms: u64,
    ) -> Result<usize, String> {
        if entries.len() > MAX_MANAGED_BOOKMARKS {
            return Err(format!(
                "managed bookmarks past the {MAX_MANAGED_BOOKMARKS} cap"
            ));
        }
        // Validate everything before mutating.
        let mut cleaned = Vec::with_capacity(entries.len());
        for (title, url) in entries {
            let title = clean_title(title)?;
            let url = match url {
                Some(raw) => Some(clean_url(raw)?),
                None => None,
            };
            cleaned.push((title, url));
        }
        if self.nodes.contains_key(MANAGED_BOOKMARKS_ID) {
            let mut ids = Vec::new();
            self.subtree_ids(MANAGED_BOOKMARKS_ID, &mut ids);
            self.nodes
                .get_mut(ROOT_ID)
                .unwrap()
                .children
                .retain(|c| c != MANAGED_BOOKMARKS_ID);
            for gone in ids {
                self.nodes.remove(&gone);
            }
        }
        if cleaned.is_empty() {
            return Ok(0);
        }
        if self.nodes.len() + 1 + cleaned.len() > MAX_BOOKMARK_NODES {
            return Err(format!(
                "bookmark tree is full ({MAX_BOOKMARK_NODES} nodes)"
            ));
        }
        self.nodes.insert(
            MANAGED_BOOKMARKS_ID.to_string(),
            Node {
                id: MANAGED_BOOKMARKS_ID.to_string(),
                parent_id: Some(ROOT_ID.to_string()),
                title: MANAGED_TITLE.to_string(),
                url: None,
                date_added_ms: now_ms,
                date_group_modified_ms: Some(now_ms),
                unmodifiable: Some(BookmarkUnmodifiable::Managed),
                children: Vec::new(),
            },
        );
        self.nodes
            .get_mut(ROOT_ID)
            .unwrap()
            .children
            .push(MANAGED_BOOKMARKS_ID.to_string());
        for (title, url) in cleaned {
            let id = self.next_id.to_string();
            self.next_id = self.next_id.saturating_add(1);
            self.nodes.insert(
                id.clone(),
                Node {
                    id: id.clone(),
                    parent_id: Some(MANAGED_BOOKMARKS_ID.to_string()),
                    title,
                    url,
                    date_added_ms: now_ms,
                    date_group_modified_ms: None,
                    unmodifiable: Some(BookmarkUnmodifiable::Managed),
                    children: Vec::new(),
                },
            );
            self.nodes
                .get_mut(MANAGED_BOOKMARKS_ID)
                .unwrap()
                .children
                .push(id);
        }
        Ok(entries.len())
    }

    pub fn begin_import(&mut self) -> Result<Vec<BookmarkEvent>, String> {
        if self.importing() {
            return Err("a bookmark import is already in progress".into());
        }
        self.import_depth = 1;
        Ok(vec![BookmarkEvent::ImportBegan])
    }

    /// Abandon an import bracket without an event (browser
    /// restart mid-import: the bracket is session state).
    pub fn cancel_import(&mut self) {
        self.import_depth = 0;
    }

    pub fn end_import(&mut self) -> Result<Vec<BookmarkEvent>, String> {
        if !self.importing() {
            return Err("no bookmark import is in progress".into());
        }
        self.import_depth = 0;
        Ok(vec![BookmarkEvent::ImportEnded])
    }

    // ------------------------------------------------------------ library bridge

    /// Build a tree from the shell's flat library model:
    /// unfiled bookmarks land in Other bookmarks, each named
    /// folder becomes a folder under Other bookmarks.
    pub fn from_library(library: &LibraryBookmarks) -> BookmarkTree {
        let mut tree = BookmarkTree::new();
        let mut folder_ids: BTreeMap<String, String> = BTreeMap::new();
        for item in library.items() {
            let parent = if item.folder.is_empty() {
                OTHER_BOOKMARKS_ID.to_string()
            } else if let Some(id) = folder_ids.get(&item.folder) {
                id.clone()
            } else {
                let created = tree.create(
                    &BookmarkCreate {
                        parent_id: Some(OTHER_BOOKMARKS_ID.to_string()),
                        title: Some(item.folder.clone()),
                        ..BookmarkCreate::default()
                    },
                    item.added.saturating_mul(1_000),
                );
                match created {
                    Ok((node, _)) => {
                        folder_ids.insert(item.folder.clone(), node.id.clone());
                        node.id
                    }
                    Err(_) => continue,
                }
            };
            let _ = tree.create(
                &BookmarkCreate {
                    parent_id: Some(parent),
                    title: Some(item.title.clone()),
                    url: Some(item.url.clone()),
                    ..BookmarkCreate::default()
                },
                item.added.saturating_mul(1_000),
            );
        }
        tree
    }

    /// Import the flat library model into this tree inside
    /// an import bracket, skipping URLs already bookmarked
    /// anywhere in the tree. Returns `(created, skipped,
    /// events)`; events are the bracket pair only.
    pub fn import_library(
        &mut self,
        library: &LibraryBookmarks,
        now_ms: u64,
    ) -> Result<(usize, usize, Vec<BookmarkEvent>), String> {
        let mut events = self.begin_import()?;
        let existing: BTreeSet<String> =
            self.nodes.values().filter_map(|n| n.url.clone()).collect();
        let mut folder_ids: BTreeMap<String, String> = BTreeMap::new();
        let (mut created, mut skipped) = (0usize, 0usize);
        for item in library.items() {
            let normalized = storable_url(&item.url, true);
            match &normalized {
                Some(url) if !existing.contains(url) => {}
                _ => {
                    skipped += 1;
                    continue;
                }
            }
            let parent = if item.folder.is_empty() {
                OTHER_BOOKMARKS_ID.to_string()
            } else if let Some(id) = folder_ids.get(&item.folder) {
                id.clone()
            } else {
                match self.create(
                    &BookmarkCreate {
                        parent_id: Some(OTHER_BOOKMARKS_ID.to_string()),
                        title: Some(item.folder.clone()),
                        ..BookmarkCreate::default()
                    },
                    now_ms,
                ) {
                    Ok((node, _)) => {
                        folder_ids.insert(item.folder.clone(), node.id.clone());
                        node.id
                    }
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                }
            };
            match self.create(
                &BookmarkCreate {
                    parent_id: Some(parent),
                    title: Some(item.title.clone()),
                    url: Some(item.url.clone()),
                    ..BookmarkCreate::default()
                },
                now_ms,
            ) {
                Ok(_) => created += 1,
                Err(_) => skipped += 1,
            }
        }
        events.extend(self.end_import()?);
        Ok((created, skipped, events))
    }

    /// Flatten back to the shell's library model. Managed
    /// nodes are excluded (policy, not user bookmarks);
    /// nested folders join into a `Parent/Child` folder
    /// label; duplicate URLs keep the first occurrence (the
    /// library model is URL-keyed).
    pub fn to_library(&self) -> LibraryBookmarks {
        let mut items = Vec::new();
        let mut walk: Vec<(String, String)> = Vec::new();
        for top in [BOOKMARKS_BAR_ID, OTHER_BOOKMARKS_ID, MOBILE_BOOKMARKS_ID] {
            for child in &self.nodes[top].children {
                walk.push((child.clone(), String::new()));
            }
        }
        let mut cursor = 0;
        // Depth-first with an explicit stack of (id, folder
        // path); children push in reverse to keep tree order.
        let mut stack: Vec<(String, String)> = walk.into_iter().rev().collect();
        while let Some((id, folder)) = stack.pop() {
            cursor += 1;
            if cursor > MAX_BOOKMARK_NODES {
                break;
            }
            let node = &self.nodes[&id];
            match &node.url {
                Some(url) => items.push(LibraryBookmark {
                    id: 0,
                    title: node.title.clone(),
                    url: url.clone(),
                    folder: folder.clone(),
                    added: node.date_added_ms / 1_000,
                }),
                None => {
                    let path = if folder.is_empty() {
                        node.title.clone()
                    } else {
                        format!("{folder}/{}", node.title)
                    };
                    for child in node.children.iter().rev() {
                        stack.push((child.clone(), path.clone()));
                    }
                }
            }
        }
        let mut library = LibraryBookmarks::new();
        library.restore(items);
        library
    }

    // ------------------------------------------------------------ persistence

    /// Length-prefixed fields, parents before children;
    /// [`Self::from_state`] re-validates everything through
    /// the same rules `create` enforces.
    pub fn save_state(&self) -> String {
        fn field(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        }
        fn opt_field(out: &mut String, value: Option<&str>) {
            match value {
                Some(value) => {
                    field(out, "1");
                    field(out, value);
                }
                None => field(out, "0"),
            }
        }
        let mut order = Vec::new();
        self.subtree_ids(ROOT_ID, &mut order);
        let mut out = String::from("CRABBY-EXTENSION-BOOKMARKS 1\n");
        field(&mut out, &self.next_id.to_string());
        field(&mut out, &order.len().to_string());
        for id in order {
            let node = &self.nodes[&id];
            field(&mut out, &node.id);
            opt_field(&mut out, node.parent_id.as_deref());
            field(&mut out, &node.title);
            opt_field(&mut out, node.url.as_deref());
            field(&mut out, &node.date_added_ms.to_string());
            opt_field(
                &mut out,
                node.date_group_modified_ms
                    .map(|v| v.to_string())
                    .as_deref(),
            );
            opt_field(&mut out, node.unmodifiable.map(|u| u.label()));
        }
        out
    }

    pub fn from_state(state: &str) -> Result<BookmarkTree, String> {
        if state.len() > MAX_BOOKMARK_STATE_BYTES {
            return Err(format!(
                "extension bookmark state exceeds {MAX_BOOKMARK_STATE_BYTES} bytes"
            ));
        }
        let mut reader = BookmarkStateReader { rest: state };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-BOOKMARKS 1" {
            return Err(format!(
                "unknown extension bookmark state header \"{header}\""
            ));
        }
        let next_id: u64 = reader
            .field()?
            .parse()
            .map_err(|_| "invalid next-id counter in bookmark state".to_string())?;
        let count = reader.count(MAX_BOOKMARK_NODES, "bookmark nodes")?;
        if count < PERMANENT.len() {
            return Err("bookmark state is missing permanent folders".into());
        }
        let mut tree = BookmarkTree {
            nodes: BTreeMap::new(),
            next_id,
            import_depth: 0,
        };
        let mut max_numeric_id = 0u64;
        for _ in 0..count {
            let id = reader.field()?;
            let numeric = numeric_id(&id);
            if id.is_empty() || id != numeric.to_string() {
                return Err(format!("invalid bookmark ID \"{id}\" in state"));
            }
            max_numeric_id = max_numeric_id.max(numeric);
            if tree.nodes.contains_key(&id) {
                return Err(format!("duplicate bookmark ID \"{id}\" in state"));
            }
            let parent_id = reader.opt_field()?;
            let title = reader.field()?;
            if clean_title(&title)? != title {
                return Err(format!("bookmark title for \"{id}\" is not clean in state"));
            }
            let url = reader.opt_field()?;
            if let Some(raw) = &url {
                if clean_url(raw)? != *raw {
                    return Err(format!(
                        "bookmark URL for \"{id}\" is not canonical in state"
                    ));
                }
            }
            let date_added_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid dateAdded in bookmark state".to_string())?;
            let date_group_modified_ms = match reader.opt_field()? {
                Some(raw) => Some(
                    raw.parse()
                        .map_err(|_| "invalid dateGroupModified in bookmark state".to_string())?,
                ),
                None => None,
            };
            let unmodifiable = match reader.opt_field()? {
                Some(raw) => Some(BookmarkUnmodifiable::parse(&raw).ok_or_else(|| {
                    format!("unknown unmodifiable value \"{raw}\" in bookmark state")
                })?),
                None => None,
            };
            // Parent must already exist (parents are written
            // first), which also makes cycles unrepresentable.
            if let Some(parent) = &parent_id {
                let parent_node = tree
                    .nodes
                    .get(parent)
                    .ok_or_else(|| format!("bookmark \"{id}\" has unknown parent in state"))?;
                if parent_node.url.is_some() {
                    return Err(format!("bookmark \"{id}\" parent is not a folder in state"));
                }
            }
            tree.nodes.insert(
                id.clone(),
                Node {
                    id: id.clone(),
                    parent_id: parent_id.clone(),
                    title,
                    url,
                    date_added_ms,
                    date_group_modified_ms,
                    unmodifiable,
                    children: Vec::new(),
                },
            );
            if let Some(parent) = parent_id {
                tree.nodes.get_mut(&parent).unwrap().children.push(id);
            }
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in extension bookmark state".into());
        }
        if next_id <= max_numeric_id || next_id < 5 {
            return Err("bookmark next-id counter does not clear stored IDs".into());
        }
        tree.validate_loaded()?;
        Ok(tree)
    }

    /// Whole-tree invariants a loaded state must satisfy:
    /// permanent folders exact, managed subtree consistent,
    /// depth within cap, every node reachable from the root.
    fn validate_loaded(&self) -> Result<(), String> {
        for (id, title) in PERMANENT {
            let node = self
                .nodes
                .get(id)
                .ok_or_else(|| format!("bookmark state is missing permanent folder \"{id}\""))?;
            let want_parent = if id == ROOT_ID { None } else { Some(ROOT_ID) };
            if node.parent_id.as_deref() != want_parent
                || node.title != title
                || node.url.is_some()
                || node.unmodifiable != Some(BookmarkUnmodifiable::Permanent)
            {
                return Err(format!(
                    "permanent bookmark folder \"{id}\" was tampered with in state"
                ));
            }
        }
        let root_children = &self.nodes[ROOT_ID].children;
        let mut want_root = vec![
            BOOKMARKS_BAR_ID.to_string(),
            OTHER_BOOKMARKS_ID.to_string(),
            MOBILE_BOOKMARKS_ID.to_string(),
        ];
        if self.nodes.contains_key(MANAGED_BOOKMARKS_ID) {
            want_root.push(MANAGED_BOOKMARKS_ID.to_string());
        }
        if *root_children != want_root {
            return Err("bookmark root children were tampered with in state".into());
        }
        for node in self.nodes.values() {
            let managed = node.unmodifiable == Some(BookmarkUnmodifiable::Managed);
            let in_managed = {
                let mut current = Some(node);
                let mut found = false;
                while let Some(n) = current {
                    if n.id == MANAGED_BOOKMARKS_ID {
                        found = true;
                        break;
                    }
                    current = n.parent_id.as_deref().and_then(|p| self.nodes.get(p));
                }
                found
            };
            if managed != in_managed {
                return Err(format!(
                    "bookmark \"{}\" managed marking does not match its subtree in state",
                    node.id
                ));
            }
            if node.id == MANAGED_BOOKMARKS_ID
                && (node.title != MANAGED_TITLE || node.url.is_some())
            {
                return Err("managed bookmark folder was tampered with in state".into());
            }
            if self.depth_of(&node.id) > MAX_BOOKMARK_DEPTH {
                return Err("bookmark tree deeper than cap in state".into());
            }
        }
        let mut reachable = Vec::new();
        self.subtree_ids(ROOT_ID, &mut reachable);
        if reachable.len() != self.nodes.len() {
            return Err("bookmark state holds nodes unreachable from the root".into());
        }
        Ok(())
    }
}

fn numeric_id(id: &str) -> u64 {
    id.parse().unwrap_or(0)
}

struct BookmarkStateReader<'a> {
    rest: &'a str,
}

impl<'a> BookmarkStateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let (line, rest) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| "truncated extension bookmark state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in extension bookmark state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated extension bookmark state".into());
        }
        if !self.rest.is_char_boundary(len) {
            return Err("malformed extension bookmark state field".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed extension bookmark state field".to_string())?;
        self.rest = rest;
        Ok(value.to_string())
    }
    fn opt_field(&mut self) -> Result<Option<String>, String> {
        match self.field()?.as_str() {
            "0" => Ok(None),
            "1" => Ok(Some(self.field()?)),
            _ => Err("invalid optional field in extension bookmark state".into()),
        }
    }
    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let count: usize = self
            .field()?
            .parse()
            .map_err(|_| format!("invalid {what} count in bookmark state"))?;
        if count > cap {
            return Err(format!("{what} count past cap in bookmark state"));
        }
        Ok(count)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn create(
        tree: &mut BookmarkTree,
        parent: Option<&str>,
        title: &str,
        url: Option<&str>,
        now: u64,
    ) -> BookmarkNode {
        tree.create(
            &BookmarkCreate {
                parent_id: parent.map(str::to_string),
                index: None,
                title: Some(title.to_string()),
                url: url.map(str::to_string),
            },
            now,
        )
        .unwrap()
        .0
    }

    #[test]
    fn permanent_folders_and_create_defaults() {
        let mut tree = BookmarkTree::new();
        let roots = tree.get_tree();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].id, ROOT_ID);
        let children = roots[0].children.as_ref().unwrap();
        let titles: Vec<&str> = children.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(
            titles,
            vec!["Bookmarks bar", "Other bookmarks", "Mobile bookmarks"]
        );
        // Default parent is Other bookmarks; first ID is "5"
        // ("4" is reserved for the managed folder).
        let (node, events) = tree
            .create(
                &BookmarkCreate {
                    title: Some("Example".into()),
                    url: Some("https://example.com/".into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .unwrap();
        assert_eq!(node.id, "5");
        assert_eq!(node.parent_id.as_deref(), Some(OTHER_BOOKMARKS_ID));
        assert_eq!(node.index, 0);
        assert_eq!(node.date_added_ms, 1_000);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name(), "bookmarks.onCreated");
        // Folder creation + indexed insert.
        let folder = create(&mut tree, Some(BOOKMARKS_BAR_ID), "Dev", None, 1_100);
        let first = create(
            &mut tree,
            Some(&folder.id),
            "Rust",
            Some("https://www.rust-lang.org/"),
            1_200,
        );
        let (inserted, _) = tree
            .create(
                &BookmarkCreate {
                    parent_id: Some(folder.id.clone()),
                    index: Some(0),
                    title: Some("Docs".into()),
                    url: Some("https://doc.rust-lang.org/".into()),
                },
                1_300,
            )
            .unwrap();
        assert_eq!(inserted.index, 0);
        let kids = tree.get_children(&folder.id).unwrap();
        assert_eq!(kids[0].id, inserted.id);
        assert_eq!(kids[1].id, first.id);
        assert_eq!(kids[1].index, 1);
        // dateGroupModified tracks direct-child changes.
        let folder_view = tree.get(&[folder.id.clone()]).unwrap().remove(0);
        assert_eq!(folder_view.date_group_modified_ms, Some(1_300));
        // get with an unknown ID refuses whole.
        assert!(tree.get(&["5".into(), "999".into()]).is_err());
        assert!(tree.get(&[]).is_err());
        assert!(tree.get_children("5").is_err(), "bookmark is not a folder");
    }

    #[test]
    fn hostile_creates_refuse_and_mutate_nothing() {
        let mut tree = BookmarkTree::new();
        let before = tree.save_state();
        for url in [
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "chrome://settings",
            "about:config",
            "ftp://example.com/",
            "",
            "https://exa mple.com/",
        ] {
            let result = tree.create(
                &BookmarkCreate {
                    title: Some("x".into()),
                    url: Some(url.into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            );
            assert!(result.is_err(), "url {url:?} must refuse");
        }
        // Credentials never persist; the stored URL is the
        // normalized spelling.
        let node = create(
            &mut tree,
            None,
            "Cred",
            Some("https://user:secret@example.com/path"),
            1_000,
        );
        assert_eq!(node.url.as_deref(), Some("https://example.com/path"));
        // Root / unknown / bookmark parents refuse.
        for parent in [ROOT_ID, "999"] {
            assert!(tree
                .create(
                    &BookmarkCreate {
                        parent_id: Some(parent.into()),
                        title: Some("x".into()),
                        ..BookmarkCreate::default()
                    },
                    1_000,
                )
                .is_err());
        }
        assert!(tree
            .create(
                &BookmarkCreate {
                    parent_id: Some(node.id.clone()),
                    title: Some("x".into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .is_err());
        // Index past the end and over-cap title refuse.
        assert!(tree
            .create(
                &BookmarkCreate {
                    index: Some(99),
                    title: Some("x".into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .is_err());
        assert!(tree
            .create(
                &BookmarkCreate {
                    title: Some("t".repeat(MAX_BOOKMARK_TITLE_CHARS + 1)),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .is_err());
        // Bidi/control spoofing is stripped from titles.
        let spoof = create(&mut tree, None, "Safe\u{202e}evil\u{7}", None, 1_000);
        assert_eq!(spoof.title, "Safeevil");
        assert_ne!(tree.save_state(), before);
        // Depth cap: nest folders to the cap, then refuse.
        let mut parent = OTHER_BOOKMARKS_ID.to_string();
        for depth in 0..MAX_BOOKMARK_DEPTH - 1 {
            let folder = create(&mut tree, Some(&parent), &format!("d{depth}"), None, 1_000);
            parent = folder.id;
        }
        assert!(tree
            .create(
                &BookmarkCreate {
                    parent_id: Some(parent),
                    title: Some("too deep".into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .is_err());
    }

    #[test]
    fn update_move_remove_and_events() {
        let mut tree = BookmarkTree::new();
        let a = create(&mut tree, None, "A", Some("https://a.example/"), 100);
        let b = create(&mut tree, None, "B", Some("https://b.example/"), 200);
        let folder = create(&mut tree, None, "F", None, 300);
        let inner = create(
            &mut tree,
            Some(&folder.id),
            "Inner",
            Some("https://inner.example/"),
            400,
        );
        // Update: change fires once; a no-op update fires
        // nothing; folder URL and permanent edits refuse.
        let (view, events) = tree
            .update(
                &a.id,
                &BookmarkUpdate {
                    title: Some("A2".into()),
                    url: None,
                },
                500,
            )
            .unwrap();
        assert_eq!(view.title, "A2");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_name(), "bookmarks.onChanged");
        let (_, events) = tree
            .update(
                &a.id,
                &BookmarkUpdate {
                    title: Some("A2".into()),
                    url: None,
                },
                600,
            )
            .unwrap();
        assert!(events.is_empty());
        assert!(tree
            .update(
                &folder.id,
                &BookmarkUpdate {
                    title: None,
                    url: Some("https://x.example/".into()),
                },
                600,
            )
            .is_err());
        assert!(tree
            .update(
                BOOKMARKS_BAR_ID,
                &BookmarkUpdate {
                    title: Some("Hacked".into()),
                    url: None,
                },
                600,
            )
            .is_err());
        // Move B into the folder at index 0; event carries
        // old and new positions.
        let (moved, events) = tree
            .move_node(
                &b.id,
                &BookmarkDestination {
                    parent_id: Some(folder.id.clone()),
                    index: Some(0),
                },
                700,
            )
            .unwrap();
        assert_eq!(moved.parent_id.as_deref(), Some(folder.id.as_str()));
        match &events[0] {
            BookmarkEvent::Moved {
                parent_id,
                index,
                old_parent_id,
                old_index,
                ..
            } => {
                assert_eq!(parent_id, &folder.id);
                assert_eq!(*index, 0);
                assert_eq!(old_parent_id, OTHER_BOOKMARKS_ID);
                assert_eq!(*old_index, 1);
            }
            other => panic!("expected Moved, got {other:?}"),
        }
        // Cycle + root + permanent moves refuse.
        assert!(tree
            .move_node(
                &folder.id,
                &BookmarkDestination {
                    parent_id: Some(folder.id.clone()),
                    index: None,
                },
                800,
            )
            .is_err());
        assert!(tree
            .move_node(
                &a.id,
                &BookmarkDestination {
                    parent_id: Some(ROOT_ID.into()),
                    index: None,
                },
                800,
            )
            .is_err());
        assert!(tree
            .move_node(
                &BOOKMARKS_BAR_ID.to_string(),
                &BookmarkDestination::default(),
                800
            )
            .is_err());
        // Same-parent reorder via move uses final-list index.
        let kids = tree.get_children(&folder.id).unwrap();
        assert_eq!(kids[0].id, b.id);
        assert_eq!(kids[1].id, inner.id);
        tree.move_node(
            &b.id,
            &BookmarkDestination {
                parent_id: None,
                index: Some(1),
            },
            900,
        )
        .unwrap();
        let kids = tree.get_children(&folder.id).unwrap();
        assert_eq!(kids[0].id, inner.id);
        assert_eq!(kids[1].id, b.id);
        // remove refuses a non-empty folder; removeTree
        // takes the subtree and reports it.
        assert!(tree.remove(&folder.id, 1_000).is_err());
        let events = tree.remove_tree(&folder.id, 1_000).unwrap();
        match &events[0] {
            BookmarkEvent::Removed { node, .. } => {
                assert_eq!(node.children.as_ref().unwrap().len(), 2);
            }
            other => panic!("expected Removed, got {other:?}"),
        }
        assert!(tree.get(&[inner.id.clone()]).is_err());
        assert!(tree.remove(OTHER_BOOKMARKS_ID, 1_000).is_err());
        // Reorder: exact permutation only.
        let c = create(&mut tree, None, "C", Some("https://c.example/"), 1_100);
        let events = tree
            .reorder_children(OTHER_BOOKMARKS_ID, &[c.id.clone(), a.id.clone()], 1_200)
            .unwrap();
        assert_eq!(events[0].event_name(), "bookmarks.onChildrenReordered");
        assert!(tree
            .reorder_children(OTHER_BOOKMARKS_ID, &[a.id.clone()], 1_300)
            .is_err());
        assert!(tree
            .reorder_children(OTHER_BOOKMARKS_ID, &[a.id.clone(), a.id.clone()], 1_300,)
            .is_err());
        assert!(tree
            .reorder_children(ROOT_ID, &[OTHER_BOOKMARKS_ID.into()], 1_300)
            .is_err());
    }

    #[test]
    fn search_and_recent() {
        let mut tree = BookmarkTree::new();
        create(
            &mut tree,
            Some(BOOKMARKS_BAR_ID),
            "Rust async book",
            Some("https://rust-lang.org/async"),
            100,
        );
        create(
            &mut tree,
            None,
            "Rust reference",
            Some("https://doc.rust-lang.org/reference"),
            300,
        );
        create(
            &mut tree,
            None,
            "Cooking",
            Some("https://food.example/"),
            200,
        );
        create(&mut tree, None, "Rust folder", None, 400);
        // Free text: token-AND across title and URL.
        let hits = tree
            .search(&BookmarkSearch::Text("rust async".into()))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Rust async book");
        let hits = tree.search(&BookmarkSearch::Text("RUST".into())).unwrap();
        assert_eq!(hits.len(), 3, "folder titles match too");
        assert!(tree
            .search(&BookmarkSearch::Text("  ".into()))
            .unwrap()
            .is_empty());
        // Query object: exact title and/or normalized URL.
        let hits = tree
            .search(&BookmarkSearch::Query {
                title: Some("Cooking".into()),
                url: None,
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        let hits = tree
            .search(&BookmarkSearch::Query {
                title: None,
                url: Some("https://user:pw@food.example/".into()),
            })
            .unwrap();
        assert_eq!(hits.len(), 1, "credentials normalize away before match");
        assert!(tree
            .search(&BookmarkSearch::Query {
                title: None,
                url: None,
            })
            .is_err());
        assert!(tree
            .search(&BookmarkSearch::Query {
                title: None,
                url: Some("javascript:alert(1)".into()),
            })
            .is_err());
        // Recent: URL nodes only, newest first.
        let recent = tree.get_recent(2).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].title, "Rust reference");
        assert_eq!(recent[1].title, "Cooking");
        assert!(tree.get_recent(MAX_BOOKMARK_RECENT + 1).is_err());
        assert!(tree.get_recent(0).unwrap().is_empty());
    }

    #[test]
    fn managed_nodes_are_unmodifiable() {
        let mut tree = BookmarkTree::new();
        let count = tree
            .set_managed(
                &[
                    ("Intranet".into(), Some("https://intranet.example/".into())),
                    ("Policies".into(), None),
                ],
                1_000,
            )
            .unwrap();
        assert_eq!(count, 2);
        let managed = tree.get_children(MANAGED_BOOKMARKS_ID).unwrap();
        assert_eq!(managed.len(), 2);
        assert_eq!(managed[0].unmodifiable, Some(BookmarkUnmodifiable::Managed));
        // Extensions cannot touch managed nodes or create
        // into the managed folder.
        assert!(tree.remove(&managed[0].id, 1_100).is_err());
        assert!(tree
            .update(
                &managed[0].id,
                &BookmarkUpdate {
                    title: Some("x".into()),
                    url: None,
                },
                1_100,
            )
            .is_err());
        assert!(tree
            .create(
                &BookmarkCreate {
                    parent_id: Some(MANAGED_BOOKMARKS_ID.into()),
                    title: Some("x".into()),
                    ..BookmarkCreate::default()
                },
                1_100,
            )
            .is_err());
        assert!(tree.remove_tree(MANAGED_BOOKMARKS_ID, 1_100).is_err());
        // Hostile managed entries refuse whole, old subtree
        // stays.
        assert!(tree
            .set_managed(&[("Bad".into(), Some("javascript:alert(1)".into()))], 1_200,)
            .is_err());
        assert_eq!(tree.get_children(MANAGED_BOOKMARKS_ID).unwrap().len(), 2);
        // Clearing removes the folder; IDs are not reused.
        tree.set_managed(&[], 1_300).unwrap();
        assert!(tree.get(&[MANAGED_BOOKMARKS_ID.into()]).is_err());
        let node = create(&mut tree, None, "After", Some("https://a.example/"), 1_400);
        assert!(numeric_id(&node.id) > numeric_id(&managed[1].id));
    }

    #[test]
    fn import_bracket_suppresses_node_events() {
        let mut tree = BookmarkTree::new();
        assert!(tree.end_import().is_err());
        let began = tree.begin_import().unwrap();
        assert_eq!(began[0].event_name(), "bookmarks.onImportBegan");
        assert!(tree.begin_import().is_err(), "nested import refuses");
        let (_, events) = tree
            .create(
                &BookmarkCreate {
                    title: Some("Imported".into()),
                    url: Some("https://imported.example/".into()),
                    ..BookmarkCreate::default()
                },
                1_000,
            )
            .unwrap();
        assert!(events.is_empty(), "onCreated suppressed during import");
        let ended = tree.end_import().unwrap();
        assert_eq!(ended[0].event_name(), "bookmarks.onImportEnded");
        let (_, events) = tree
            .create(
                &BookmarkCreate {
                    title: Some("After".into()),
                    url: Some("https://after.example/".into()),
                    ..BookmarkCreate::default()
                },
                1_100,
            )
            .unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn library_bridge_round_trip_and_import_dedupe() {
        let mut library = LibraryBookmarks::new();
        library.add("Example", "https://example.com/", "", 10);
        library.add("Rust", "https://www.rust-lang.org/", "Dev", 20);
        library.add("Docs", "https://doc.rust-lang.org/", "Dev", 30);
        let mut tree = BookmarkTree::from_library(&library);
        let other = tree.get_children(OTHER_BOOKMARKS_ID).unwrap();
        assert_eq!(other.len(), 2, "unfiled bookmark + Dev folder");
        let back = tree.to_library();
        assert_eq!(back.len(), 3);
        assert!(back.contains("https://www.rust-lang.org/"));
        let dev: Vec<&str> = back
            .items()
            .iter()
            .filter(|b| b.folder == "Dev")
            .map(|b| b.title.as_str())
            .collect();
        assert_eq!(dev, vec!["Rust", "Docs"]);
        // Importing the same library again creates nothing.
        let (created, skipped, events) = tree.import_library(&library, 5_000).unwrap();
        assert_eq!((created, skipped), (0, 3));
        assert_eq!(events.len(), 2, "bracket pair only");
        // A new entry imports; managed nodes never flatten
        // into the library model.
        library.add("New", "https://new.example/", "", 40);
        let (created, _, _) = tree.import_library(&library, 6_000).unwrap();
        assert_eq!(created, 1);
        tree.set_managed(
            &[("Intranet".into(), Some("https://intranet.example/".into()))],
            7_000,
        )
        .unwrap();
        assert!(!tree.to_library().contains("https://intranet.example/"));
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let mut tree = BookmarkTree::new();
        let folder = create(&mut tree, Some(BOOKMARKS_BAR_ID), "Dev", None, 100);
        create(
            &mut tree,
            Some(&folder.id),
            "Rust",
            Some("https://www.rust-lang.org/"),
            200,
        );
        create(
            &mut tree,
            None,
            "Example",
            Some("https://example.com/"),
            300,
        );
        tree.set_managed(
            &[("Intranet".into(), Some("https://intranet.example/".into()))],
            400,
        )
        .unwrap();
        let saved = tree.save_state();
        let loaded = BookmarkTree::from_state(&saved).unwrap();
        assert_eq!(loaded.save_state(), saved);
        assert_eq!(loaded.get_tree(), tree.get_tree());
        // Truncation, trailing junk, wrong header, oversize.
        assert!(BookmarkTree::from_state(&saved[..saved.len() - 3]).is_err());
        assert!(BookmarkTree::from_state(&format!("{saved}junk")).is_err());
        assert!(BookmarkTree::from_state("NOPE 1\n").is_err());
        assert!(BookmarkTree::from_state(&"x".repeat(MAX_BOOKMARK_STATE_BYTES + 1)).is_err());
        // Tampered permanent title refuses whole.
        let hostile = saved.replacen("Bookmarks bar", "Bookmarks baz", 1);
        assert!(BookmarkTree::from_state(&hostile).is_err());
        // A script URL smuggled into state refuses (length
        // prefix fixed up so only the URL rule can catch it).
        let url = "https://example.com/";
        let evil = "javascript:alert(1)";
        let hostile = saved.replacen(
            &format!("{}\n{url}\n", url.len()),
            &format!("{}\n{evil}\n", evil.len()),
            1,
        );
        assert!(BookmarkTree::from_state(&hostile).is_err());
        // Seeded mutation sweep: single-byte flips in the
        // payload never panic and never load a tree whose
        // re-save differs from a fresh load of itself.
        let bytes = saved.as_bytes();
        let mut seed = 0x2545_u64;
        for _ in 0..200 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pos = (seed >> 33) as usize % bytes.len();
            let mut mutated = bytes.to_vec();
            mutated[pos] ^= 0x20;
            if let Ok(text) = std::str::from_utf8(&mutated) {
                if let Ok(loaded) = BookmarkTree::from_state(text) {
                    let resaved = loaded.save_state();
                    let reloaded = BookmarkTree::from_state(&resaved).unwrap();
                    assert_eq!(reloaded.save_state(), resaved);
                }
            }
        }
    }

    #[test]
    fn seeded_operation_sweep_keeps_tree_valid() {
        // Deterministic pseudo-random create/move/update/
        // remove/search mix; after every step the tree must
        // round-trip through persistence unchanged.
        let mut tree = BookmarkTree::new();
        let mut seed = 0x9e37_79b9_u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let mut live: Vec<String> = vec![
            BOOKMARKS_BAR_ID.into(),
            OTHER_BOOKMARKS_ID.into(),
            MOBILE_BOOKMARKS_ID.into(),
        ];
        for step in 0..300u64 {
            let parent = live[next() % live.len()].clone();
            match next() % 5 {
                0 => {
                    if let Ok((node, _)) = tree.create(
                        &BookmarkCreate {
                            parent_id: Some(parent),
                            title: Some(format!("folder {step}")),
                            ..BookmarkCreate::default()
                        },
                        1_000 + step,
                    ) {
                        live.push(node.id);
                    }
                }
                1 => {
                    let _ = tree.create(
                        &BookmarkCreate {
                            parent_id: Some(parent),
                            title: Some(format!("page {step}")),
                            url: Some(format!("https://example.com/{step}")),
                            ..BookmarkCreate::default()
                        },
                        1_000 + step,
                    );
                }
                2 => {
                    let id = live[next() % live.len()].clone();
                    let _ = tree.move_node(
                        &id,
                        &BookmarkDestination {
                            parent_id: Some(parent),
                            index: None,
                        },
                        1_000 + step,
                    );
                }
                3 => {
                    let id = live[next() % live.len()].clone();
                    if tree.remove_tree(&id, 1_000 + step).is_ok() {
                        live.retain(|l| l != &id);
                        if live.is_empty() {
                            live.push(OTHER_BOOKMARKS_ID.into());
                        }
                    }
                }
                _ => {
                    let _ = tree.search(&BookmarkSearch::Text("page".into()));
                    let _ = tree.get_recent(10);
                }
            }
            let saved = tree.save_state();
            let loaded =
                BookmarkTree::from_state(&saved).unwrap_or_else(|e| panic!("step {step}: {e}"));
            assert_eq!(loaded.save_state(), saved, "step {step}");
        }
    }
}
