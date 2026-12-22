//! Browser Leap-4: reading list (save-for-later) model.
//!
//! Plain data with the same storage discipline as history and
//! bookmarks: only normalized http/https/file URLs persist
//! (via [`crate::library::storable_url`], so credentials,
//! `data:` bodies and `javascript:` payloads are refused),
//! titles/tags are cleaned display text, and every list is
//! capped. Entries dedupe by normalized URL — saving the
//! same page twice refreshes it instead of duplicating it —
//! and carry read state, tags, and an optional note.
//! Serialization is a bounded, escaped line format the
//! profile layer can store; parsing never panics on hostile
//! input and drops invalid lines instead of failing whole.
//!
//! Leap-16 adds save-time metadata: [`derive_save_metadata`]
//! turns the loaded page's reader paragraphs into a site tag,
//! a length tag, and an excerpt note, so Save for later no
//! longer stores a bare title/URL until the user edits it.
//! Auto metadata never overwrites tags or a note the user
//! already set on the item.
//!
//! Leap-18 adds offline snapshots: saving a loaded page
//! captures its reader paragraphs (capped, cleaned, hashed)
//! on the item, so the reading list can reopen the article
//! with no network and paint a thumbnail tile derived from
//! the capture. Snapshots persist in the profile line format
//! (v2; v1 files still load), refresh on re-save when new
//! page text is known, and survive editor/import merges.
//! The Netscape export deliberately excludes snapshot bodies
//! (bookmark files are not article archives); Leap-19 adds a
//! separate standalone snapshot archive export (one item or
//! all snapshots, escaped, script-free, favicon inlined as
//! a data URI) plus real favicon capture on the item
//! ([`crate::favicon`], profile format v3; v1/v2 load).
//!
//! Wired end to end since Leap-5: shell UI
//! (`crabby://reading-list`, menu save-for-later), profile
//! persistence (reading block in profile.txt), and agent
//! verbs. Leap-6 adds the editor backend (title/tags/note
//! update), token-AND search with tag/read filters and sort
//! orders, and Netscape HTML import/export (tags, notes and
//! read state round-trip; Chrome/Firefox bookmark files
//! import as unread items). Nothing here fetches or renders
//! a page; opening an item navigates the shell like any
//! other link.

use crate::library::{
    clean_display_text, html_escape, matches_tokens, parse_netscape_links, query_tokens,
    storable_url, stored_host,
};

pub const MAX_READING_ITEMS: usize = 5_000;
pub const MAX_TAGS_PER_ITEM: usize = 16;
pub const MAX_TAG_CHARS: usize = 48;
pub const MAX_NOTE_CHARS: usize = 1_000;
/// Snapshot caps (Leap-18): paragraphs kept per item, chars
/// per paragraph, and total snapshot chars per item. The
/// profile file stays bounded even with a full list.
pub const MAX_SNAPSHOT_PARAGRAPHS: usize = 40;
pub const MAX_SNAPSHOT_PARA_CHARS: usize = 2_000;
pub const MAX_SNAPSHOT_CHARS: usize = 24_000;
const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadingItem {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub tags: Vec<String>,
    pub note: String,
    pub added_unix: u64,
    /// `None` = unread.
    pub read_unix: Option<u64>,
    /// Offline reader snapshot captured at save time
    /// (Leap-18); `None` when the page was not loaded.
    pub snapshot: Option<ReadingSnapshot>,
    /// Real favicon captured at save time (Leap-19);
    /// `None` keeps the generated initial/hue tile.
    pub favicon: Option<crate::favicon::Favicon>,
}

/// Offline snapshot of a saved page's reader extraction
/// (Leap-18). Paragraphs are display-cleaned and capped;
/// `sha256` pins the exact captured text so a corrupt or
/// hand-edited profile line is detected on load and the
/// snapshot dropped (the item itself survives).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadingSnapshot {
    pub captured_unix: u64,
    pub paragraphs: Vec<String>,
    pub word_count: usize,
    pub sha256: String,
}

impl ReadingSnapshot {
    /// Capture from reader paragraphs. `None` when there is
    /// no substantial text (an empty snapshot would promise
    /// offline reading it cannot deliver).
    pub fn capture(paragraphs: &[String], now: u64) -> Option<ReadingSnapshot> {
        let mut kept: Vec<String> = Vec::new();
        let mut chars = 0usize;
        let mut word_count = 0usize;
        for para in paragraphs.iter().take(200) {
            if kept.len() >= MAX_SNAPSHOT_PARAGRAPHS {
                break;
            }
            let cleaned = clean_display_text(para, MAX_SNAPSHOT_PARA_CHARS);
            if cleaned.chars().count() < 20 {
                continue;
            }
            let n = cleaned.chars().count();
            if chars + n > MAX_SNAPSHOT_CHARS {
                break;
            }
            chars += n;
            word_count += cleaned.split_whitespace().count();
            kept.push(cleaned);
        }
        if kept.is_empty() || word_count < 20 {
            return None;
        }
        let sha256 = crate::downloads::sha256_hex(kept.join("\n\n").as_bytes());
        Some(ReadingSnapshot {
            captured_unix: now,
            paragraphs: kept,
            word_count,
            sha256,
        })
    }

    pub fn reading_minutes(&self) -> usize {
        self.word_count.div_ceil(200).max(1)
    }

    /// First paragraph, for the thumbnail card excerpt.
    pub fn excerpt(&self) -> &str {
        self.paragraphs.first().map(|p| p.as_str()).unwrap_or("")
    }

    fn verify(&self) -> bool {
        !self.paragraphs.is_empty()
            && self.paragraphs.len() <= MAX_SNAPSHOT_PARAGRAPHS
            && self.sha256 == crate::downloads::sha256_hex(self.paragraphs.join("\n\n").as_bytes())
    }
}

/// Thumbnail tile spec for a reading row (Leap-18): a
/// deterministic site tile -- initial letter plus a hue
/// derived from the host -- so rows are recognizable at a
/// glance without fetching a favicon. Honest scope: this is
/// a generated tile, not a captured page image; the
/// snapshot excerpt beside it is the real captured text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thumbnail {
    pub initial: char,
    /// 0..360 hue for the tile background.
    pub hue: u16,
    pub has_snapshot: bool,
    /// A real captured favicon exists; paint it instead of
    /// the generated initial (Leap-19).
    pub has_favicon: bool,
}

pub fn thumbnail_for(item: &ReadingItem) -> Thumbnail {
    let host = item.host().trim_start_matches("www.");
    let seed = if host.is_empty() {
        item.title.as_str()
    } else {
        host
    };
    // FNV-1a over the seed: stable across runs/profiles.
    let mut hash: u32 = 0x811c_9dc5;
    for b in seed.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let initial = seed
        .chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('?')
        .to_uppercase()
        .next()
        .unwrap_or('?');
    Thumbnail {
        initial,
        hue: (hash % 360) as u16,
        has_snapshot: item.snapshot.is_some(),
        has_favicon: item.favicon.is_some(),
    }
}

impl ReadingItem {
    pub fn is_unread(&self) -> bool {
        self.read_unix.is_none()
    }
    /// Host portion for display/grouping, empty for file URLs
    /// without a host. IPv6 literals keep their brackets.
    pub fn host(&self) -> &str {
        stored_host(&self.url)
    }
}

fn clean_tags(tags: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags {
        // Commas are the tag separator in both the profile
        // line format and Netscape TAGS, and a leading '#'
        // is display syntax, not part of the tag: neither may
        // survive into storage or a round-trip would split
        // or rename the tag.
        let cleaned = clean_display_text(&tag.replace(',', " "), MAX_TAG_CHARS)
            .trim_start_matches('#')
            .trim()
            .to_lowercase();
        if !cleaned.is_empty() && !out.contains(&cleaned) && out.len() < MAX_TAGS_PER_ITEM {
            out.push(cleaned);
        }
    }
    out
}

/// Display orders for [`ReadingList::sorted`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadingSort {
    /// Most recently saved first (list order).
    #[default]
    Recent,
    Oldest,
    Title,
    Host,
    UnreadFirst,
}

impl ReadingSort {
    /// Every order, in the shell sort button's cycle order.
    pub const ALL: [ReadingSort; 5] = [
        ReadingSort::Recent,
        ReadingSort::UnreadFirst,
        ReadingSort::Title,
        ReadingSort::Host,
        ReadingSort::Oldest,
    ];

    /// Next order in the cycle (wraps).
    pub fn next(self) -> ReadingSort {
        let pos = Self::ALL.iter().position(|s| *s == self).unwrap_or(0);
        Self::ALL[(pos + 1) % Self::ALL.len()]
    }

    /// Short English label for the sort button / status line.
    pub fn label(self) -> &'static str {
        match self {
            ReadingSort::Recent => "Recent",
            ReadingSort::Oldest => "Oldest",
            ReadingSort::Title => "Title",
            ReadingSort::Host => "Site",
            ReadingSort::UnreadFirst => "Unread first",
        }
    }
}

/// Metadata derived at save time (Leap-16): what Save for
/// later can honestly know about a page without fetching
/// anything new -- the site, how long it reads, and a short
/// excerpt. All fields are display-cleaned and capped with
/// the same discipline as user-entered tags/notes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveMetadata {
    /// Auto tags: site label first, then a length tag
    /// (`quick-read` / `long-read`) when the page text is
    /// known, then `article` for multi-paragraph pages.
    pub tags: Vec<String>,
    /// Excerpt note (first substantial paragraph, truncated
    /// at a word boundary). Empty when no page text is known
    /// or the excerpt would just repeat the title.
    pub note: String,
    /// Estimated reading time at 200 wpm; 0 when the page
    /// text is unknown (never guessed from the URL).
    pub reading_minutes: usize,
    /// Words counted across the supplied paragraphs (bounded).
    pub word_count: usize,
    /// Host without a leading `www.`, empty for file URLs.
    pub host: String,
}

/// Site tag for a host: the registrable label, so
/// `docs.rust-lang.org` tags `rust-lang` and
/// `www.bbc.co.uk` tags `bbc`. IP literals and empty hosts
/// get no tag -- a tag nobody would filter by is noise.
fn site_tag(host: &str) -> Option<String> {
    let host = host.trim().trim_matches(['[', ']']).to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if host.is_empty()
        || host
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == ':')
    {
        return None;
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    let label = match labels.len() {
        0 => return None,
        1 => labels[0],
        2 => labels[0],
        n => {
            // Two-part public suffixes (co.uk, com.au, ...):
            // the site label sits one step further left.
            let suffix2 = labels[n - 2];
            if labels[n - 1].len() == 2
                && matches!(suffix2, "co" | "com" | "org" | "net" | "ac" | "gov" | "edu")
            {
                labels[n - 3]
            } else {
                labels[n - 2]
            }
        }
    };
    let cleaned = clean_display_text(label, MAX_TAG_CHARS).to_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Derive save-time metadata from a page's reader paragraphs
/// (empty when the page is not loaded -- then only the site
/// tag is known, and the note/minutes stay honestly empty).
/// Input is bounded: at most 200 paragraphs are counted, so
/// a hostile page cannot make saving expensive.
pub fn derive_save_metadata(url: &str, title: &str, paragraphs: &[String]) -> SaveMetadata {
    let host = stored_host(url)
        .trim()
        .trim_matches(['[', ']'])
        .to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let mut word_count = 0usize;
    let mut excerpt = String::new();
    let mut longest = String::new();
    let mut substantial = 0usize;
    for para in paragraphs.iter().take(200) {
        let cleaned = clean_display_text(para, 4_000);
        if cleaned.is_empty() {
            continue;
        }
        // Count words on the raw paragraph (bounded), not the
        // excerpt-capped cleaning, or long pages read short.
        word_count += para.split_whitespace().take(20_000).count();
        if cleaned.chars().count() >= 80 {
            substantial += 1;
            if excerpt.is_empty() {
                excerpt = cleaned.clone();
            }
        }
        if cleaned.chars().count() > longest.chars().count() {
            longest = cleaned;
        }
    }
    if excerpt.is_empty() {
        excerpt = longest;
    }
    // Truncate at a word boundary so the note never ends
    // mid-word; the ellipsis marks the cut honestly.
    let note = if excerpt.chars().count() > 240 {
        let cut: String = excerpt.chars().take(240).collect();
        let trimmed = cut
            .rsplit_once(' ')
            .map(|(head, _)| head)
            .unwrap_or(&cut)
            .trim_end();
        format!("{trimmed}\u{2026}")
    } else {
        excerpt
    };
    let note = if note.eq_ignore_ascii_case(title.trim()) {
        String::new()
    } else {
        clean_display_text(&note, MAX_NOTE_CHARS)
    };
    let reading_minutes = if word_count == 0 {
        0
    } else {
        word_count.div_ceil(200).max(1)
    };
    let mut tags: Vec<String> = Vec::new();
    if let Some(tag) = site_tag(&host) {
        tags.push(tag);
    }
    if reading_minutes > 0 && reading_minutes <= 2 {
        tags.push("quick-read".into());
    } else if reading_minutes >= 10 {
        tags.push("long-read".into());
    }
    if substantial >= 3 {
        tags.push("article".into());
    }
    SaveMetadata {
        tags: clean_tags(&tags.iter().map(|t| t.as_str()).collect::<Vec<_>>()),
        note,
        reading_minutes,
        word_count,
        host,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadingList {
    items: Vec<ReadingItem>,
    next_id: u64,
}

impl ReadingList {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
        }
    }

    pub fn items(&self) -> &[ReadingItem] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn unread_count(&self) -> usize {
        self.items.iter().filter(|i| i.is_unread()).count()
    }

    /// Save a page. Returns the item id, or `None` when the
    /// URL is not storable or the list is full. Re-saving an
    /// already-listed URL refreshes title/tags/note, moves it
    /// to the front, and marks it unread again (saving is an
    /// intent to read), keeping the original id and added time.
    pub fn save(
        &mut self,
        url: &str,
        title: &str,
        tags: &[&str],
        note: &str,
        now: u64,
    ) -> Option<u64> {
        let url = storable_url(url, false)?;
        let title = {
            let cleaned = clean_display_text(title, crate::library::MAX_TITLE_CHARS);
            if cleaned.is_empty() {
                url.clone()
            } else {
                cleaned
            }
        };
        let tags = clean_tags(tags);
        let note = clean_display_text(note, MAX_NOTE_CHARS);
        if let Some(pos) = self.items.iter().position(|i| i.url == url) {
            let mut item = self.items.remove(pos);
            item.title = title;
            if !tags.is_empty() {
                item.tags = tags;
            }
            if !note.is_empty() {
                item.note = note;
            }
            item.read_unix = None;
            let id = item.id;
            self.items.insert(0, item);
            return Some(id);
        }
        if self.items.len() >= MAX_READING_ITEMS {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.items.insert(
            0,
            ReadingItem {
                id,
                url,
                title,
                tags,
                note,
                added_unix: now,
                read_unix: None,
                snapshot: None,
                favicon: None,
            },
        );
        Some(id)
    }

    pub fn contains_url(&self, url: &str) -> bool {
        match storable_url(url, false) {
            Some(normalized) => self.items.iter().any(|i| i.url == normalized),
            None => false,
        }
    }

    /// Save with Leap-16 metadata derived from the loaded
    /// page's reader paragraphs. Like [`Self::save`] this
    /// dedupes by normalized URL, moves the item to the
    /// front, and marks it unread -- but auto metadata only
    /// fills empty fields: tags or a note the user already
    /// set (via the editor) survive a re-save untouched.
    /// Returns the item id and the derived metadata (for the
    /// shell's status line), or None for an unstorable URL /
    /// a full list.
    pub fn save_with_metadata(
        &mut self,
        url: &str,
        title: &str,
        paragraphs: &[String],
        now: u64,
    ) -> Option<(u64, SaveMetadata)> {
        let normalized = storable_url(url, false)?;
        let metadata = derive_save_metadata(&normalized, title, paragraphs);
        let snapshot = ReadingSnapshot::capture(paragraphs, now);
        let tag_refs: Vec<&str> = metadata.tags.iter().map(|t| t.as_str()).collect();
        if let Some(pos) = self.items.iter().position(|i| i.url == normalized) {
            let mut item = self.items.remove(pos);
            let cleaned_title = clean_display_text(title, crate::library::MAX_TITLE_CHARS);
            if !cleaned_title.is_empty() {
                item.title = cleaned_title;
            }
            if item.tags.is_empty() {
                item.tags = clean_tags(&tag_refs);
            }
            if item.note.is_empty() {
                item.note = metadata.note.clone();
            }
            item.read_unix = None;
            // A re-save with fresh page text refreshes the
            // snapshot; without text the old capture stays.
            if snapshot.is_some() {
                item.snapshot = snapshot;
            }
            let id = item.id;
            self.items.insert(0, item);
            return Some((id, metadata));
        }
        let id = self.save(url, title, &tag_refs, &metadata.note, now)?;
        if let Some(item) = self.items.iter_mut().find(|i| i.id == id) {
            item.snapshot = snapshot;
        }
        Some((id, metadata))
    }

    pub fn mark_read(&mut self, id: u64, now: u64) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.read_unix = Some(now);
                true
            }
            None => false,
        }
    }

    pub fn mark_unread(&mut self, id: u64) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.read_unix = None;
                true
            }
            None => false,
        }
    }

    /// The offline snapshot for one item, if captured.
    pub fn snapshot_for(&self, id: u64) -> Option<&ReadingSnapshot> {
        self.items
            .iter()
            .find(|i| i.id == id)
            .and_then(|i| i.snapshot.as_ref())
    }

    /// How many items can be read offline.
    pub fn snapshot_count(&self) -> usize {
        self.items.iter().filter(|i| i.snapshot.is_some()).count()
    }

    /// Drop one item's snapshot (frees profile space; the
    /// item, tags and note stay).
    pub fn clear_snapshot(&mut self, id: u64) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => item.snapshot.take().is_some(),
            None => false,
        }
    }

    /// Attach (or clear) the real favicon captured for one
    /// item. Returns false when the id does not exist.
    pub fn set_favicon(&mut self, id: u64, favicon: Option<crate::favicon::Favicon>) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.favicon = favicon;
                true
            }
            None => false,
        }
    }

    pub fn favicon_count(&self) -> usize {
        self.items.iter().filter(|i| i.favicon.is_some()).count()
    }

    /// Standalone HTML archive of one item's offline
    /// snapshot (Leap-19): escaped reader paragraphs, source
    /// link, capture metadata and the favicon inlined as a
    /// data URI. Script-free with a deny-all CSP. `None`
    /// when the item has no snapshot -- the Netscape export
    /// remains the bookmark-file format and never carries
    /// snapshot bodies.
    pub fn export_snapshot_html(&self, id: u64) -> Option<String> {
        let item = self.items.iter().find(|i| i.id == id)?;
        let snap = item.snapshot.as_ref()?;
        Some(snapshot_archive_html(
            &item.title,
            &snapshot_article_html(item, snap),
        ))
    }

    /// Standalone HTML archive of every held snapshot, in
    /// list order. Items without snapshots are excluded
    /// (count them via [`Self::snapshot_count`]).
    pub fn export_snapshots_html(&self) -> String {
        let mut articles = String::new();
        for item in &self.items {
            if let Some(snap) = &item.snapshot {
                articles.push_str(&snapshot_article_html(item, snap));
            }
        }
        if articles.is_empty() {
            articles.push_str("<p>No offline snapshots are saved yet.</p>\n");
        }
        snapshot_archive_html("Crabby Browser offline snapshots", &articles)
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.id != id);
        self.items.len() != before
    }

    /// Remove every read item; returns how many went.
    pub fn clear_read(&mut self) -> usize {
        let before = self.items.len();
        self.items.retain(|i| i.is_unread());
        before - self.items.len()
    }

    pub fn set_tags(&mut self, id: u64, tags: &[&str]) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.tags = clean_tags(tags);
                true
            }
            None => false,
        }
    }

    pub fn set_note(&mut self, id: u64, note: &str) -> bool {
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.note = clean_display_text(note, MAX_NOTE_CHARS);
                true
            }
            None => false,
        }
    }

    /// Rename; an empty/whitespace title is refused so an
    /// item never loses its label to an accidental clear.
    pub fn set_title(&mut self, id: u64, title: &str) -> bool {
        let cleaned = clean_display_text(title, crate::library::MAX_TITLE_CHARS);
        if cleaned.is_empty() {
            return false;
        }
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(item) => {
                item.title = cleaned;
                true
            }
            None => false,
        }
    }

    /// The tags/notes editor backend: replace title, tags
    /// and note atomically. `None` leaves a field untouched;
    /// `Some("")` clears tags/note (title clearing is refused
    /// by [`Self::set_title`] rules and leaves it unchanged).
    /// Returns false only when the id does not exist.
    pub fn update(
        &mut self,
        id: u64,
        title: Option<&str>,
        tags: Option<&[&str]>,
        note: Option<&str>,
    ) -> bool {
        if !self.items.iter().any(|i| i.id == id) {
            return false;
        }
        if let Some(title) = title {
            self.set_title(id, title);
        }
        if let Some(tags) = tags {
            self.set_tags(id, tags);
        }
        if let Some(note) = note {
            self.set_note(id, note);
        }
        true
    }

    /// All tags in use, sorted, with counts — for filter chips.
    pub fn tag_counts(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<(String, usize)> = Vec::new();
        for item in &self.items {
            for tag in &item.tags {
                match counts.iter_mut().find(|(t, _)| t == tag) {
                    Some((_, n)) => *n += 1,
                    None => counts.push((tag.clone(), 1)),
                }
            }
        }
        counts.sort_by(|a, b| a.0.cmp(&b.0));
        counts
    }

    /// Token-AND search over title, URL, tags and note:
    /// every whitespace-separated token must appear in some
    /// field, so "rust async" matches across fields. Empty
    /// query returns everything, in list order (most
    /// recently saved first).
    pub fn search(&self, query: &str) -> Vec<&ReadingItem> {
        self.search_filtered(query, None, false)
    }

    /// [`Self::search`] plus an exact-tag filter (the filter
    /// chips) and/or unread-only.
    pub fn search_filtered(
        &self,
        query: &str,
        tag: Option<&str>,
        unread_only: bool,
    ) -> Vec<&ReadingItem> {
        let tokens = query_tokens(query);
        let tag = tag.map(|t| t.trim().trim_start_matches('#').to_lowercase());
        self.items
            .iter()
            .filter(|i| {
                (!unread_only || i.is_unread())
                    && tag
                        .as_deref()
                        .is_none_or(|want| i.tags.iter().any(|t| t == want))
                    && matches_tokens(
                        std::iter::once(i.title.as_str())
                            .chain(std::iter::once(i.url.as_str()))
                            .chain(std::iter::once(i.note.as_str()))
                            .chain(i.tags.iter().map(|t| t.as_str()))
                            // Offline snapshot text is searchable
                            // too: finding a saved article by a
                            // phrase inside it is the point of
                            // keeping the capture.
                            .chain(
                                i.snapshot
                                    .iter()
                                    .flat_map(|s| s.paragraphs.iter().map(|p| p.as_str())),
                            ),
                        &tokens,
                    )
            })
            .collect()
    }

    /// Items in a chosen order, without disturbing list
    /// order (which stays most-recently-saved first).
    pub fn sorted(&self, order: ReadingSort) -> Vec<&ReadingItem> {
        let mut out: Vec<&ReadingItem> = self.items.iter().collect();
        match order {
            ReadingSort::Recent => {}
            ReadingSort::Oldest => {
                out.sort_by_key(|i| (i.added_unix, i.id));
            }
            ReadingSort::Title => {
                out.sort_by(|a, b| {
                    a.title
                        .to_lowercase()
                        .cmp(&b.title.to_lowercase())
                        .then(b.added_unix.cmp(&a.added_unix))
                });
            }
            ReadingSort::Host => {
                out.sort_by(|a, b| {
                    a.host()
                        .to_lowercase()
                        .cmp(&b.host().to_lowercase())
                        .then(b.added_unix.cmp(&a.added_unix))
                });
            }
            ReadingSort::UnreadFirst => {
                out.sort_by_key(|i| (!i.is_unread(), std::cmp::Reverse(i.added_unix)));
            }
        }
        out
    }

    /// The reading page's one query (Leap-15 shell wiring):
    /// token-AND search + exact-tag filter + unread-only, in a
    /// chosen sort order. Filtering and ordering compose here
    /// so the shell never re-implements either half.
    pub fn search_filtered_sorted(
        &self,
        query: &str,
        tag: Option<&str>,
        unread_only: bool,
        order: ReadingSort,
    ) -> Vec<&ReadingItem> {
        let keep: Vec<u64> = self
            .search_filtered(query, tag, unread_only)
            .iter()
            .map(|i| i.id)
            .collect();
        self.sorted(order)
            .into_iter()
            .filter(|i| keep.contains(&i.id))
            .collect()
    }

    /// Hosts in use, most items first (ties alphabetical) —
    /// for grouping/filter UI. Empty hosts (file URLs) skip.
    pub fn host_counts(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<(String, usize)> = Vec::new();
        for item in &self.items {
            let host = item.host().to_lowercase();
            if host.is_empty() {
                continue;
            }
            match counts.iter_mut().find(|(h, _)| *h == host) {
                Some((_, n)) => *n += 1,
                None => counts.push((host, 1)),
            }
        }
        counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        counts
    }

    /// Drop read items read before `cutoff` (housekeeping
    /// that never touches unread items, however old).
    /// Returns how many went.
    pub fn prune_read_before(&mut self, cutoff: u64) -> usize {
        let before = self.items.len();
        self.items
            .retain(|i| i.read_unix.is_none_or(|read| read >= cutoff));
        before - self.items.len()
    }

    pub fn unread(&self) -> Vec<&ReadingItem> {
        self.items.iter().filter(|i| i.is_unread()).collect()
    }

    /// Netscape HTML export (the bookmark-file format every
    /// browser imports): `ADD_DATE`, Firefox-style `TAGS`,
    /// the note as a `<DD>` description, and read state in a
    /// `CRABBY_READ_DATE` attribute other browsers ignore.
    /// List order (most recently saved first) is preserved.
    pub fn export_html(&self) -> String {
        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" \
             CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Reading List</TITLE>\n\
             <H1>Reading List</H1>\n<DL><p>\n",
        );
        for item in &self.items {
            out.push_str(&format!(
                "    <DT><A HREF=\"{}\" ADD_DATE=\"{}\"",
                html_escape(&item.url),
                item.added_unix,
            ));
            if !item.tags.is_empty() {
                out.push_str(&format!(" TAGS=\"{}\"", html_escape(&item.tags.join(","))));
            }
            if let Some(read) = item.read_unix {
                out.push_str(&format!(" CRABBY_READ_DATE=\"{read}\""));
            }
            out.push_str(&format!(">{}</A>\n", html_escape(&item.title)));
            if !item.note.is_empty() {
                out.push_str(&format!("    <DD>{}\n", html_escape(&item.note)));
            }
        }
        out.push_str("</DL><p>\n");
        out
    }

    /// Import a Netscape file (our export, or a Chrome/
    /// Firefox bookmark export): new URLs are added with
    /// their `ADD_DATE`, tags, note and read state; a folder
    /// path becomes a tag so grouping is not lost. Existing
    /// URLs merge instead of duplicating — tags union, an
    /// empty note fills in, and read state is never reset
    /// by an import (unlike re-saving, importing is not an
    /// intent to re-read). Non-storable schemes are refused.
    /// Returns how many items were newly added.
    pub fn import_html(&mut self, html: &str, now: u64) -> usize {
        let mut added = 0;
        // File order is oldest-first in bookmark exports and
        // most-recent-first in ours; either way, appending
        // then restoring list order by added date keeps the
        // invariant that the front is most recently saved.
        for link in parse_netscape_links(html) {
            let Some(url) = storable_url(&link.url, false) else {
                continue;
            };
            let mut tag_refs: Vec<&str> = link.tags.iter().map(|t| t.as_str()).collect();
            if !link.folder.is_empty() {
                tag_refs.push(&link.folder);
            }
            let tags = clean_tags(&tag_refs);
            if let Some(item) = self.items.iter_mut().find(|i| i.url == url) {
                for tag in tags {
                    if !item.tags.contains(&tag) && item.tags.len() < MAX_TAGS_PER_ITEM {
                        item.tags.push(tag);
                    }
                }
                if item.note.is_empty() {
                    item.note = clean_display_text(&link.note, MAX_NOTE_CHARS);
                }
                continue;
            }
            if self.items.len() >= MAX_READING_ITEMS {
                break;
            }
            let title = {
                let cleaned = clean_display_text(&link.title, crate::library::MAX_TITLE_CHARS);
                if cleaned.is_empty() {
                    url.clone()
                } else {
                    cleaned
                }
            };
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.items.push(ReadingItem {
                id,
                url,
                title,
                tags,
                note: clean_display_text(&link.note, MAX_NOTE_CHARS),
                added_unix: link.added.unwrap_or(now),
                read_unix: link.read,
                snapshot: None,
                favicon: None,
            });
            added += 1;
        }
        if added > 0 {
            // Stable sort: equal dates keep file order.
            self.items.sort_by_key(|i| std::cmp::Reverse(i.added_unix));
        }
        added
    }

    /// Serialize to the bounded line format (v3):
    /// `id \t added \t read|- \t url \t title \t tags,csv \t note \t snapshot|- \t favicon|-`
    /// with `\`, tab and newline escaped in text fields. The
    /// snapshot field is `captured,words,sha256:para1<RS>para2`
    /// and the favicon field `w,h,sha256,source<RS>base64png`
    /// (record-separator joined, escaped as one field). v1
    /// (7 fields) and v2 (8 fields) files still load.
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-reading-list v3\n");
        for item in &self.items {
            let read = item
                .read_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".to_string());
            let snapshot = match &item.snapshot {
                Some(snap) => escape(&format!(
                    "{},{},{}:{}",
                    snap.captured_unix,
                    snap.word_count,
                    snap.sha256,
                    snap.paragraphs.join("\u{1e}")
                )),
                None => "-".to_string(),
            };
            let favicon = match &item.favicon {
                Some(fav) => escape(&format!(
                    "{},{},{},{}|{}",
                    fav.width, fav.height, fav.sha256, fav.source_url, fav.png_base64
                )),
                None => "-".to_string(),
            };
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                item.id,
                item.added_unix,
                read,
                escape(&item.url),
                escape(&item.title),
                escape(&item.tags.join(",")),
                escape(&item.note),
                snapshot,
                favicon,
            ));
        }
        out
    }

    /// Parse the line format. Hostile or corrupt input drops
    /// bad lines (bad numbers, unstorable URLs, duplicate
    /// ids/URLs) instead of failing; caps are re-applied.
    pub fn deserialize(text: &str) -> ReadingList {
        let mut list = ReadingList::new();
        if text.len() > MAX_SERIALIZED_BYTES {
            return list;
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-reading-list v1")
            | Some("crabby-reading-list v2")
            | Some("crabby-reading-list v3") => {}
            _ => return list,
        }
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_urls = std::collections::HashSet::new();
        for line in lines {
            if list.items.len() >= MAX_READING_ITEMS {
                break;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if !(7..=9).contains(&fields.len()) {
                continue;
            }
            let (Ok(id), Ok(added)) = (fields[0].parse::<u64>(), fields[1].parse::<u64>()) else {
                continue;
            };
            let read_unix = if fields[2] == "-" {
                None
            } else {
                match fields[2].parse::<u64>() {
                    Ok(t) => Some(t),
                    Err(_) => continue,
                }
            };
            let Some(url) = storable_url(&unescape(fields[3]), false) else {
                continue;
            };
            if id == 0 || !seen_ids.insert(id) || !seen_urls.insert(url.clone()) {
                continue;
            }
            let title = {
                let cleaned =
                    clean_display_text(&unescape(fields[4]), crate::library::MAX_TITLE_CHARS);
                if cleaned.is_empty() {
                    url.clone()
                } else {
                    cleaned
                }
            };
            let tag_text = unescape(fields[5]);
            let tag_refs: Vec<&str> = tag_text.split(',').collect();
            list.next_id = list.next_id.max(id.saturating_add(1));
            // Snapshot field (v2): any malformation, cap
            // breach or hash mismatch drops the snapshot,
            // never the item.
            let snapshot = if fields.len() >= 8 && fields[7] != "-" {
                parse_snapshot_field(&unescape(fields[7]))
            } else {
                None
            };
            // Favicon field (v3): malformation or hash
            // mismatch drops the icon, never the item.
            let favicon = if fields.len() == 9 && fields[8] != "-" {
                parse_favicon_field(&unescape(fields[8]))
            } else {
                None
            };
            list.items.push(ReadingItem {
                id,
                url,
                title,
                tags: clean_tags(&tag_refs),
                note: clean_display_text(&unescape(fields[6]), MAX_NOTE_CHARS),
                added_unix: added,
                read_unix,
                snapshot,
                favicon,
            });
        }
        list
    }
}

fn parse_favicon_field(raw: &str) -> Option<crate::favicon::Favicon> {
    let (head, png_base64) = raw.rsplit_once('|')?;
    let mut parts = head.splitn(4, ',');
    let width: u32 = parts.next()?.parse().ok()?;
    let height: u32 = parts.next()?.parse().ok()?;
    let sha256 = parts.next()?;
    let source_url = parts.next()?;
    crate::favicon::Favicon::from_stored(source_url, width, height, sha256, png_base64)
}

/// Standalone snapshot archive filename for one item:
/// slugified title, never path separators or leading dots.
pub fn snapshot_export_filename(item: &ReadingItem) -> String {
    let mut slug = String::new();
    for c in item.title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
        if slug.len() >= 60 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("crabby-snapshot-{}.html", item.id)
    } else {
        format!("{slug}-snapshot.html")
    }
}

fn snapshot_article_html(item: &ReadingItem, snap: &ReadingSnapshot) -> String {
    let mut out = String::new();
    out.push_str("<article>\n");
    if let Some(fav) = &item.favicon {
        out.push_str(&format!(
            "<p><img alt=\"\" width=\"32\" height=\"32\" src=\"{}\"></p>\n",
            html_escape(&fav.data_uri())
        ));
    }
    out.push_str(&format!("<h1>{}</h1>\n", html_escape(&item.title)));
    out.push_str(&format!(
        "<p class=\"meta\">Source: <a href=\"{0}\">{0}</a> · captured {1} · {2} words · {3} min read · snapshot SHA-256 {4}</p>\n",
        html_escape(&item.url),
        snap.captured_unix,
        snap.word_count,
        snap.reading_minutes(),
        html_escape(&snap.sha256),
    ));
    if !item.tags.is_empty() {
        out.push_str(&format!(
            "<p class=\"meta\">Tags: {}</p>\n",
            html_escape(&item.tags.join(", "))
        ));
    }
    if !item.note.is_empty() {
        out.push_str(&format!(
            "<p class=\"meta\">Note: {}</p>\n",
            html_escape(&item.note)
        ));
    }
    for para in &snap.paragraphs {
        out.push_str(&format!("<p>{}</p>\n", html_escape(para)));
    }
    out.push_str("</article>\n");
    out
}

fn snapshot_archive_html(title: &str, articles: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">\n         <title>{}</title>\n<style>body{{font-family:Georgia,serif;max-width:44em;margin:2em auto;padding:0 1em;line-height:1.6;color:#1a1d24;background:#f7f3ec}}article{{margin-bottom:3em}}.meta{{color:#5d6b80;font-size:.9em;overflow-wrap:anywhere}}</style>\n         </head>\n<body>\n{}</body>\n</html>\n",
        html_escape(title),
        articles
    )
}

fn parse_snapshot_field(raw: &str) -> Option<ReadingSnapshot> {
    let (head, body) = raw.split_once(':')?;
    let mut head_parts = head.split(',');
    let captured_unix: u64 = head_parts.next()?.parse().ok()?;
    let word_count: usize = head_parts.next()?.parse().ok()?;
    let sha256 = head_parts.next()?.to_string();
    if head_parts.next().is_some() || sha256.len() != 64 {
        return None;
    }
    let mut paragraphs: Vec<String> = Vec::new();
    let mut chars = 0usize;
    for para in body.split('\u{1e}') {
        if paragraphs.len() >= MAX_SNAPSHOT_PARAGRAPHS {
            return None;
        }
        let cleaned = clean_display_text(para, MAX_SNAPSHOT_PARA_CHARS);
        if cleaned.is_empty() {
            continue;
        }
        chars += cleaned.chars().count();
        if chars > MAX_SNAPSHOT_CHARS {
            return None;
        }
        paragraphs.push(cleaned);
    }
    let snap = ReadingSnapshot {
        captured_unix,
        paragraphs,
        word_count,
        sha256,
    };
    if snap.verify() {
        Some(snap)
    } else {
        None
    }
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_dedupes_by_normalized_url_and_refreshes() {
        let mut list = ReadingList::new();
        let id = list
            .save("https://example.com/article", "Article", &["Rust"], "", 100)
            .unwrap();
        list.mark_read(id, 200);
        let again = list
            .save(
                "https://EXAMPLE.com/article",
                "Article v2",
                &["web"],
                "read later",
                300,
            )
            .unwrap();
        assert_eq!(id, again);
        assert_eq!(list.len(), 1);
        let item = &list.items()[0];
        assert_eq!(item.title, "Article v2");
        assert_eq!(item.tags, vec!["web"]);
        assert_eq!(item.added_unix, 100);
        assert!(item.is_unread(), "re-saving marks unread again");
        assert!(list.contains_url("https://example.com/article"));
    }

    #[test]
    fn hostile_urls_are_refused() {
        let mut list = ReadingList::new();
        assert!(list.save("javascript:alert(1)", "x", &[], "", 1).is_none());
        assert!(list.save("data:text/html,hi", "x", &[], "", 1).is_none());
        assert!(list.save("", "x", &[], "", 1).is_none());
        assert!(list.is_empty());
    }

    #[test]
    fn read_state_tags_search_and_clear() {
        let mut list = ReadingList::new();
        let a = list
            .save("https://a.example/1", "Alpha post", &["rust", "web"], "", 1)
            .unwrap();
        let _b = list
            .save(
                "https://b.example/2",
                "Beta notes",
                &["web"],
                "about alpha",
                2,
            )
            .unwrap();
        assert_eq!(list.unread_count(), 2);
        assert!(list.mark_read(a, 10));
        assert_eq!(list.unread_count(), 1);
        assert_eq!(
            list.tag_counts(),
            vec![("rust".to_string(), 1), ("web".to_string(), 2)]
        );
        assert_eq!(list.search("ALPHA").len(), 2);
        assert_eq!(list.search("rust").len(), 1);
        assert_eq!(list.search("").len(), 2);
        assert_eq!(list.clear_read(), 1);
        assert_eq!(list.len(), 1);
        assert!(list.mark_unread(list.items()[0].id));
        assert!(!list.remove(9999));
    }

    #[test]
    fn serialize_round_trip_with_escapes() {
        let mut list = ReadingList::new();
        let id = list
            .save(
                "https://example.com/a?x=1",
                "Title\twith\\escapes",
                &["One", "two"],
                "note line",
                42,
            )
            .unwrap();
        list.mark_read(id, 99);
        let text = list.serialize();
        let back = ReadingList::deserialize(&text);
        assert_eq!(back.len(), 1);
        let item = &back.items()[0];
        assert_eq!(item.url, "https://example.com/a?x=1");
        assert_eq!(item.tags, vec!["one", "two"]);
        assert_eq!(item.read_unix, Some(99));
        assert_eq!(item.added_unix, 42);
        // New saves after load do not collide with loaded ids.
        let mut back = back;
        let new_id = back
            .save("https://example.com/b", "B", &[], "", 100)
            .unwrap();
        assert_ne!(new_id, id);
    }

    #[test]
    fn deserialize_drops_hostile_lines() {
        let text = "crabby-reading-list v1\n\
            1\t10\t-\thttps://ok.example/\tOK\t\t\n\
            2\t10\t-\tjavascript:alert(1)\tBad\t\t\n\
            1\t10\t-\thttps://dup.example/\tDup id\t\t\n\
            nope\n\
            3\tbad\t-\thttps://x.example/\tBad num\t\t\n";
        let list = ReadingList::deserialize(text);
        assert_eq!(list.len(), 1);
        assert_eq!(list.items()[0].title, "OK");
        assert!(ReadingList::deserialize("garbage").is_empty());
        assert!(ReadingList::deserialize("").is_empty());
    }

    #[test]
    fn host_extraction() {
        let mut list = ReadingList::new();
        list.save("https://sub.example.com:8443/path", "T", &[], "", 1)
            .unwrap();
        assert_eq!(list.items()[0].host(), "sub.example.com");
    }

    #[test]
    fn leap6_editor_filters_sort_and_prune() {
        let mut list = ReadingList::new();
        let a = list
            .save(
                "https://b.example/async",
                "Async Rust",
                &["#Rust", "a,b"],
                "",
                30,
            )
            .unwrap();
        let b = list
            .save(
                "https://a.example/cooking",
                "Cooking",
                &["food"],
                "try it",
                10,
            )
            .unwrap();
        let c = list
            .save("https://b.example/other", "Other", &["rust"], "", 20)
            .unwrap();
        // '#' and commas never survive into stored tags.
        let item_a = list.items().iter().find(|i| i.id == a).unwrap();
        assert_eq!(item_a.tags, vec!["rust", "a b"]);
        // Editor backend: partial update, title clear refused.
        assert!(list.update(a, Some(""), Some(&["web"]), Some("note text")));
        let item_a = list.items().iter().find(|i| i.id == a).unwrap();
        assert_eq!(item_a.title, "Async Rust");
        assert_eq!(item_a.tags, vec!["web"]);
        assert_eq!(item_a.note, "note text");
        assert!(!list.update(999, Some("x"), None, None));
        assert!(list.set_note(b, ""));
        // Token-AND + tag filter + unread-only.
        assert_eq!(list.search("async b.example").len(), 1);
        assert_eq!(list.search_filtered("", Some("#RUST"), false).len(), 1);
        list.mark_read(c, 100);
        assert_eq!(list.search_filtered("", None, true).len(), 2);
        // Sort orders do not disturb list order.
        let titles: Vec<&str> = list
            .sorted(ReadingSort::Title)
            .iter()
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(titles, vec!["Async Rust", "Cooking", "Other"]);
        let unread_first: Vec<u64> = list
            .sorted(ReadingSort::UnreadFirst)
            .iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(unread_first[2], c);
        assert_eq!(
            list.host_counts(),
            vec![("b.example".to_string(), 2), ("a.example".to_string(), 1)]
        );
        // Prune only old read items.
        assert_eq!(list.prune_read_before(50), 0);
        assert_eq!(list.prune_read_before(101), 1);
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn leap6_export_import_roundtrip_and_merge() {
        let mut list = ReadingList::new();
        let a = list
            .save(
                "https://example.com/a?x=1&y=2",
                "A & B",
                &["rust", "web"],
                "read <this>",
                100,
            )
            .unwrap();
        list.save("https://example.org/b", "B", &[], "", 200)
            .unwrap();
        list.mark_read(a, 300);
        let html = list.export_html();
        assert!(html.contains("TAGS=\"rust,web\""));
        assert!(html.contains("CRABBY_READ_DATE=\"300\""));
        assert!(html.contains("<DD>read &lt;this&gt;"));

        let mut imported = ReadingList::new();
        assert_eq!(imported.import_html(&html, 999), 2);
        // Most recently added first, read state/tags/note kept.
        assert_eq!(imported.items()[0].title, "B");
        let back_a = &imported.items()[1];
        assert_eq!(back_a.title, "A & B");
        assert_eq!(back_a.tags, vec!["rust", "web"]);
        assert_eq!(back_a.note, "read <this>");
        assert_eq!(back_a.read_unix, Some(300));
        assert_eq!(back_a.added_unix, 100);
        // Re-import merges: no duplicates, read state kept,
        // new tags union in.
        let merge = "<DT><A HREF=\"https://example.com/a?x=1&amp;y=2\" \
            TAGS=\"extra\">A again</A>";
        assert_eq!(imported.import_html(merge, 1000), 0);
        assert_eq!(imported.len(), 2);
        let back_a = imported
            .items()
            .iter()
            .find(|i| i.url.contains("example.com"))
            .unwrap();
        assert_eq!(back_a.read_unix, Some(300));
        assert!(back_a.tags.contains(&"extra".to_string()));

        // A Firefox bookmark file imports as unread items;
        // folder becomes a tag; script URLs refused.
        let firefox = "<DL><p><DT><H3>Toolbar</H3><DL><p>\
            <DT><A HREF=\"https://ff.example/\" ADD_DATE=\"1700000000\" \
            TAGS=\"one,two\">FF</A><DD>desc</DL><p>\
            <DT><A HREF=\"javascript:alert(1)\">x</A></DL><p>";
        let mut from_ff = ReadingList::new();
        assert_eq!(from_ff.import_html(firefox, 5), 1);
        assert!(from_ff.items()[0].is_unread());
        assert_eq!(from_ff.items()[0].note, "desc");
        assert!(from_ff.items()[0].tags.contains(&"toolbar".to_string()));
        assert_eq!(from_ff.items()[0].added_unix, 1_700_000_000);
    }

    #[test]
    fn leap15_filtered_sorted_query_composes() {
        let mut list = ReadingList::new();
        let b = list
            .save("https://b.example/", "Beta", &["rust"], "", 200)
            .unwrap();
        list.save("https://a.example/", "Alpha", &["rust"], "", 300)
            .unwrap();
        list.save("https://c.example/", "Gamma", &["docs"], "", 400)
            .unwrap();
        list.mark_read(b, 500);
        // Tag filter + title order.
        let titles: Vec<&str> = list
            .search_filtered_sorted("", Some("rust"), false, ReadingSort::Title)
            .iter()
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(titles, vec!["Alpha", "Beta"]);
        // Unread-only drops the read item whatever the order.
        let titles: Vec<&str> = list
            .search_filtered_sorted("", None, true, ReadingSort::Oldest)
            .iter()
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(titles, vec!["Alpha", "Gamma"]);
        // Search text still applies on top of the filters.
        assert!(list
            .search_filtered_sorted("gamma", Some("rust"), false, ReadingSort::Recent)
            .is_empty());
        // Sort cycle wraps through every order exactly once.
        let mut seen = Vec::new();
        let mut order = ReadingSort::Recent;
        for _ in 0..ReadingSort::ALL.len() {
            seen.push(order.label());
            order = order.next();
        }
        assert_eq!(order, ReadingSort::Recent);
        assert_eq!(
            seen,
            vec!["Recent", "Unread first", "Title", "Site", "Oldest"]
        );
    }

    #[test]
    fn leap6_ipv6_host() {
        let mut list = ReadingList::new();
        list.save("http://[::1]:8080/page", "Local", &[], "", 1)
            .unwrap();
        assert_eq!(list.items()[0].host(), "[::1]");
    }
    #[test]
    fn leap16_save_metadata_derives_site_length_and_excerpt() {
        let paras = vec![
            "Short intro.".to_string(),
            "After a quiet winter, the tide pools below the lighthouse are busy              again, and every rock pool now holds a small, determined tenant              that keeps its neighbours honest through the whole spring season."
                .to_string(),
            "Biologists credit the mild spring and the new no-take zone along              the eastern shore for the recovery, which they call the best in              a decade of careful counting along this stretch of coast."
                .to_string(),
            "Visitors are asked to look without lifting, because a turned rock              is a roof removed and the tenants, however small, notice at once              and take days to settle again afterwards."
                .to_string(),
        ];
        let meta = derive_save_metadata(
            "https://www.docs.rust-lang.org/book/ch01.html",
            "The Rust Book",
            &paras,
        );
        assert_eq!(meta.host, "docs.rust-lang.org");
        assert_eq!(meta.tags.first().map(|t| t.as_str()), Some("rust-lang"));
        assert!(meta.tags.contains(&"quick-read".to_string()));
        assert!(meta.tags.contains(&"article".to_string()));
        assert_eq!(meta.reading_minutes, 1);
        assert!(meta.note.starts_with("After a quiet winter"));
        assert!(meta.note.chars().count() <= 241);
        // Two-part suffix + no page text: site tag only, no
        // invented minutes or note.
        let meta = derive_save_metadata("https://www.bbc.co.uk/news/x", "News", &[]);
        assert_eq!(meta.tags, vec!["bbc"]);
        assert_eq!(meta.reading_minutes, 0);
        assert!(meta.note.is_empty());
        // IP / file hosts get no site tag; long pages tag long.
        let long = vec!["word ".repeat(2_400)];
        let meta = derive_save_metadata("http://127.0.0.1:8080/a", "Local", &long);
        assert!(!meta.tags.iter().any(|t| t.contains("127")));
        assert!(meta.tags.contains(&"long-read".to_string()));
        assert_eq!(meta.reading_minutes, 12);
        assert!(meta.note.ends_with('\u{2026}'));
    }

    #[test]
    fn leap16_save_with_metadata_fills_but_never_overwrites_user_fields() {
        let mut list = ReadingList::new();
        let paras = vec![
            "A substantial paragraph about crabs and tide pools that runs              well past eighty characters so it qualifies as the excerpt              for this saved page in the reading list."
                .to_string(),
        ];
        let (id, meta) = list
            .save_with_metadata("https://example.com/tide", "Tide Pools", &paras, 100)
            .unwrap();
        assert_eq!(meta.tags.first().map(|t| t.as_str()), Some("example"));
        let item = &list.items()[0];
        assert!(item.tags.contains(&"example".to_string()));
        assert!(item.note.starts_with("A substantial paragraph"));
        // User edits, then re-saves: their fields survive.
        list.set_tags(id, &["mine"]);
        list.set_note(id, "my own note");
        list.mark_read(id, 200);
        let (again, _) = list
            .save_with_metadata("https://example.com/tide", "Tide Pools v2", &paras, 300)
            .unwrap();
        assert_eq!(again, id);
        let item = &list.items()[0];
        assert_eq!(item.tags, vec!["mine"]);
        assert_eq!(item.note, "my own note");
        assert_eq!(item.title, "Tide Pools v2");
        assert!(item.is_unread());
        // Unstorable URLs still refuse, metadata or not.
        assert!(list
            .save_with_metadata("javascript:alert(1)", "x", &paras, 1)
            .is_none());
    }

    fn article_paras() -> Vec<String> {
        vec![
            "The tide pools below the lighthouse fill twice a day, and every              filling brings a new arrangement of crabs, anemones and small              silver fish into the rock basins along the shore."
                .to_string(),
            "Local naturalists have counted the pools for thirty years, and              their notebooks now form the longest continuous record of              intertidal life anywhere on this coast."
                .to_string(),
        ]
    }

    #[test]
    fn leap18_snapshot_capture_persist_and_offline_search() {
        let mut list = ReadingList::new();
        let (id, _) = list
            .save_with_metadata(
                "https://example.com/tide",
                "Tide Pools",
                &article_paras(),
                1_000,
            )
            .unwrap();
        let snap = list.snapshot_for(id).expect("snapshot captured");
        assert_eq!(snap.captured_unix, 1_000);
        assert_eq!(snap.paragraphs.len(), 2);
        assert!(snap.word_count >= 40);
        assert_eq!(list.snapshot_count(), 1);
        // Searchable by a phrase that only exists in the body.
        assert_eq!(list.search("intertidal notebooks").len(), 1);
        assert!(list.search("volcano").is_empty());
        // Round-trip through the v2 profile format.
        let text = list.serialize();
        assert!(text.starts_with("crabby-reading-list v3"));
        let back = ReadingList::deserialize(&text);
        assert_eq!(back.snapshot_for(id), list.snapshot_for(id));
        // Thumbnail tile is deterministic per host.
        let thumb = thumbnail_for(&list.items()[0]);
        assert_eq!(thumb.initial, 'E');
        assert!(thumb.has_snapshot);
        assert_eq!(thumb, thumbnail_for(&back.items()[0]));
        // Clearing frees the snapshot, keeps the item.
        assert!(list.clear_snapshot(id));
        assert!(list.snapshot_for(id).is_none());
        assert_eq!(list.len(), 1);
        assert!(!list.clear_snapshot(id));
    }

    #[test]
    fn leap18_snapshot_refresh_and_honest_absence() {
        let mut list = ReadingList::new();
        // No page text: no snapshot is invented.
        let (id, _) = list
            .save_with_metadata("https://example.com/a", "A", &[], 10)
            .unwrap();
        assert!(list.snapshot_for(id).is_none());
        // Re-save loaded: snapshot appears; re-save unloaded:
        // the capture survives.
        list.save_with_metadata("https://example.com/a", "A", &article_paras(), 20)
            .unwrap();
        assert_eq!(list.snapshot_for(id).unwrap().captured_unix, 20);
        list.save_with_metadata("https://example.com/a", "A", &[], 30)
            .unwrap();
        assert_eq!(list.snapshot_for(id).unwrap().captured_unix, 20);
        // Thin text never captures.
        assert!(ReadingSnapshot::capture(&["short".to_string()], 1).is_none());
        assert!(ReadingSnapshot::capture(&[], 1).is_none());
        // Caps hold on hostile paragraph counts.
        let many = vec!["word ".repeat(500); 500];
        let snap = ReadingSnapshot::capture(&many, 1).unwrap();
        assert!(snap.paragraphs.len() <= MAX_SNAPSHOT_PARAGRAPHS);
        assert!(
            snap.paragraphs
                .iter()
                .map(|p| p.chars().count())
                .sum::<usize>()
                <= MAX_SNAPSHOT_CHARS
        );
    }

    #[test]
    fn leap18_v1_loads_and_corrupt_snapshot_drops_alone() {
        let v1 = "crabby-reading-list v1\n1\t100\t-\thttps://example.com/x\tOld\t\t\n";
        let list = ReadingList::deserialize(v1);
        assert_eq!(list.len(), 1);
        assert!(list.items()[0].snapshot.is_none());
        // Tamper with the captured text: hash mismatch drops
        // the snapshot, the item survives.
        let mut list = ReadingList::new();
        list.save_with_metadata(
            "https://example.com/tide",
            "Tide Pools",
            &article_paras(),
            5,
        )
        .unwrap();
        let text = list.serialize().replace("lighthouse", "volcano");
        let back = ReadingList::deserialize(&text);
        assert_eq!(back.len(), 1);
        assert!(back.items()[0].snapshot.is_none());
        // Export never carries the snapshot body.
        assert!(!list.export_html().contains("intertidal"));
    }
    #[test]
    fn leap19_favicon_persist_and_snapshot_archive_export() {
        let mut list = ReadingList::new();
        let paras = vec![
            "The <script>alert(1)</script> tide pools below the lighthouse are busy again, and every rock pool holds a small tenant that keeps its neighbours honest.".to_string(),
            "Visitors are asked to look without lifting, because a turned rock is a roof removed and the tenants notice at once.".to_string(),
        ];
        let (id, _) = list
            .save_with_metadata("https://example.com/tides", "Tide Pools!", &paras, 100)
            .unwrap();
        let png = crabby_suite_ui::png::encode_png_argb(&vec![0xff20_4060; 32 * 32], 32, 32);
        let fav = crate::favicon::capture("https://example.com/favicon.png", &png).unwrap();
        assert!(list.set_favicon(id, Some(fav.clone())));
        assert_eq!(list.favicon_count(), 1);
        assert!(thumbnail_for(&list.items()[0]).has_favicon);
        // v3 round-trip keeps snapshot + favicon.
        let text = list.serialize();
        assert!(text.starts_with("crabby-reading-list v3"));
        let back = ReadingList::deserialize(&text);
        assert_eq!(back.items()[0].favicon.as_ref(), Some(&fav));
        assert_eq!(back.snapshot_for(id), list.snapshot_for(id));
        // Corrupt favicon field drops the icon alone.
        let corrupt = text.replacen(&fav.sha256, &"0".repeat(64), 1);
        let back = ReadingList::deserialize(&corrupt);
        assert!(back.items()[0].favicon.is_none());
        assert!(back.snapshot_for(id).is_some());
        // Archive export: escaped, script-free, favicon inlined.
        let html = list.export_snapshot_html(id).expect("archive");
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("data:image/png;base64,"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("https://example.com/tides"));
        assert_eq!(
            snapshot_export_filename(&list.items()[0]),
            "tide-pools-snapshot.html"
        );
        let all = list.export_snapshots_html();
        assert!(all.contains("Tide Pools!"));
        // No snapshot: no archive invented.
        let bare = list
            .save("https://example.org/bare", "Bare", &[], "", 101)
            .unwrap();
        assert!(list.export_snapshot_html(bare).is_none());
        assert!(list.export_snapshot_html(9999).is_none());
    }
}
