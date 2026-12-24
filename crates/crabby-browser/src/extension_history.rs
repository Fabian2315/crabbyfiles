//! `chrome.history` backing model: the visit history an
//! extension may search and mutate through `history.search` /
//! `getVisits` / `addUrl` / `deleteUrl` / `deleteRange` /
//! `deleteAll`, with `onVisited` / `onVisitRemoved` change
//! planning.
//!
//! Semantics modeled on Chrome's history API:
//! - One [`HistoryItem`] per URL (normalized through the same
//!   `storable_url` rule as the library history, so credentials
//!   never persist and `data:`/`javascript:`/internal pages are
//!   refused by name), carrying `visitCount`, `typedCount`
//!   (visits whose transition is `typed`), and
//!   `lastVisitTime`. Each navigation is a [`VisitItem`] with
//!   its own ID, the referring visit's ID (`"0"` for none), a
//!   transition type, and `isLocal` (always true here: there is
//!   no account sync, and the model says so rather than
//!   implying synced visits exist).
//! - `search` is token-AND over title and URL (the library
//!   search rule), restricted to items with at least one visit
//!   inside the time window, most recent visit first, capped
//!   by `maxResults`. Counts and `lastVisitTime` on a result
//!   are the item's totals, not windowed subtotals. The
//!   dispatch layer applies Chrome's defaults (last 24 hours,
//!   100 results) when the caller omits them.
//! - `deleteRange` removes the visits inside the inclusive
//!   window; an item whose visits all go is removed from
//!   history and named in the `onVisitRemoved` record, while
//!   an item with visits outside the window stays with its
//!   counts decremented. `deleteAll` reports
//!   `allHistory: true` with no URL list, as Chrome does.
//! - Incognito visits are never recorded: the shell passes
//!   the flag to [`ExtensionHistory::record_visit`] and gets
//!   `None` back, so no item, visit, or event exists for them.
//!   There is no incognito history store to leak.
//! - The shell can seed the model from the library history
//!   ([`ExtensionHistory::seed_from_library`]); seeded items
//!   keep their library visit count even though only the most
//!   recent visit is materialized, so counts may exceed the
//!   number of stored visits for seeded items. That is stated
//!   here rather than fabricating backdated visits.
//! - Persistence is bounded and re-validated whole on load:
//!   any hostile or corrupt line (unknown transition,
//!   non-canonical URL, duplicate ID/URL, dangling referring
//!   visit, counts that contradict the visits) refuses the
//!   whole state instead of loading a partial history.
//!
//! Honest scope: this is the decision/model layer. The API
//! host owns the store and exposes it for the shell to adopt
//! (seed from the library, record live navigations, persist
//! [`ExtensionHistory::serialize`] beside the profile); that
//! live wiring, and executing extension code, remain owed
//! (see GAPS.md). Caps below are labeled subset limits.

use std::collections::BTreeSet;

use crate::library::{
    clean_display_text, matches_tokens, query_tokens, storable_url, History, MAX_TITLE_CHARS,
};

/// History items kept (labeled subset cap; oldest-visited
/// items are evicted past it).
pub const MAX_HISTORY_ITEMS: usize = 10_000;
/// Visits kept across all items (labeled subset cap; oldest
/// visits are pruned past it).
pub const MAX_HISTORY_VISITS: usize = 100_000;
/// Persisted history state size cap.
pub const MAX_HISTORY_STATE_BYTES: usize = 8 * 1024 * 1024;
/// Largest `maxResults` a search may ask for (labeled subset
/// cap; Chrome's default is 100).
pub const MAX_HISTORY_SEARCH_RESULTS: usize = 10_000;
/// Longest accepted search text, in characters.
pub const MAX_HISTORY_SEARCH_CHARS: usize = 1_024;
/// Latest accepted visit time: 9999-12-31 in epoch ms.
const MAX_VISIT_TIME_MS: u64 = 253_402_300_799_999;

// ---------------------------------------------------------------- types

/// Chrome's transition types, in Chrome's spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransitionType {
    Link,
    Typed,
    AutoBookmark,
    AutoSubframe,
    ManualSubframe,
    Generated,
    AutoToplevel,
    FormSubmit,
    Reload,
    Keyword,
    KeywordGenerated,
}

impl TransitionType {
    pub fn label(self) -> &'static str {
        match self {
            TransitionType::Link => "link",
            TransitionType::Typed => "typed",
            TransitionType::AutoBookmark => "auto_bookmark",
            TransitionType::AutoSubframe => "auto_subframe",
            TransitionType::ManualSubframe => "manual_subframe",
            TransitionType::Generated => "generated",
            TransitionType::AutoToplevel => "auto_toplevel",
            TransitionType::FormSubmit => "form_submit",
            TransitionType::Reload => "reload",
            TransitionType::Keyword => "keyword",
            TransitionType::KeywordGenerated => "keyword_generated",
        }
    }

    pub fn parse(label: &str) -> Option<TransitionType> {
        Some(match label {
            "link" => TransitionType::Link,
            "typed" => TransitionType::Typed,
            "auto_bookmark" => TransitionType::AutoBookmark,
            "auto_subframe" => TransitionType::AutoSubframe,
            "manual_subframe" => TransitionType::ManualSubframe,
            "generated" => TransitionType::Generated,
            "auto_toplevel" => TransitionType::AutoToplevel,
            "form_submit" => TransitionType::FormSubmit,
            "reload" => TransitionType::Reload,
            "keyword" => TransitionType::Keyword,
            "keyword_generated" => TransitionType::KeywordGenerated,
            _ => return None,
        })
    }
}

/// Chrome's `HistoryItem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryItem {
    pub id: String,
    pub url: String,
    pub title: String,
    pub last_visit_time_ms: Option<u64>,
    pub visit_count: u32,
    pub typed_count: u32,
}

/// Chrome's `VisitItem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisitItem {
    /// The owning history item's ID.
    pub id: String,
    pub visit_id: String,
    pub visit_time_ms: Option<u64>,
    /// `"0"` when the visit had no referrer.
    pub referring_visit_id: String,
    pub transition: TransitionType,
    /// Always true: no account sync exists to import visits.
    pub is_local: bool,
}

/// A validated `history.search` query. The dispatch layer
/// fills Chrome's defaults before constructing this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistorySearchQuery {
    pub text: String,
    pub start_time_ms: u64,
    pub end_time_ms: u64,
    pub max_results: usize,
}

/// The `onVisitRemoved` record a mutation caused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRemoved {
    pub all_history: bool,
    /// URLs removed from history entirely; empty (and not
    /// shaped into the payload) when `all_history` is true.
    pub urls: Vec<String>,
}

/// What one recorded visit changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOutcome {
    pub item: HistoryItem,
    pub visit: VisitItem,
    /// Items evicted by the caps to make room, if any; the
    /// dispatch layer plans `onVisitRemoved` for them.
    pub evicted: Option<HistoryRemoved>,
}

/// What a range deletion changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRangeOutcome {
    pub visits_removed: usize,
    /// Set only when at least one item left history entirely.
    pub removed: Option<HistoryRemoved>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Visit {
    visit_id: u64,
    visit_time_ms: u64,
    referring_visit_id: u64,
    transition: TransitionType,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    id: u64,
    url: String,
    title: String,
    visit_count: u32,
    typed_count: u32,
    visits: Vec<Visit>,
}

impl Item {
    fn last_visit_time_ms(&self) -> Option<u64> {
        self.visits.iter().map(|v| v.visit_time_ms).max()
    }
    fn view(&self) -> HistoryItem {
        HistoryItem {
            id: self.id.to_string(),
            url: self.url.clone(),
            title: self.title.clone(),
            last_visit_time_ms: self.last_visit_time_ms(),
            visit_count: self.visit_count,
            typed_count: self.typed_count,
        }
    }
}

/// The `chrome.history` store. One per browser profile; the
/// API host owns it and the shell adopts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionHistory {
    items: Vec<Item>,
    next_item_id: u64,
    next_visit_id: u64,
}

impl Default for ExtensionHistory {
    fn default() -> Self {
        ExtensionHistory::new()
    }
}

impl ExtensionHistory {
    pub fn new() -> ExtensionHistory {
        ExtensionHistory {
            items: Vec::new(),
            next_item_id: 1,
            next_visit_id: 1,
        }
    }

    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    pub fn visit_count(&self) -> usize {
        self.items.iter().map(|i| i.visits.len()).sum()
    }

    fn canonical(url: &str) -> Result<String, String> {
        storable_url(url, false).ok_or_else(|| {
            format!("\"{url}\" is not a history URL (http, https, or file only; credentials and internal/data/script URLs are refused)")
        })
    }

    fn check_time(now_ms: u64) -> Result<(), String> {
        if now_ms > MAX_VISIT_TIME_MS {
            return Err(format!("visit time {now_ms} is past the accepted range"));
        }
        Ok(())
    }

    /// Record one navigation. Incognito visits record nothing
    /// and return `Ok(None)`. `referring_visit_id` must name
    /// an existing visit (`"0"` or `None` for none); a dangling
    /// referrer is refused rather than silently dropped, so a
    /// caller bug cannot rewrite the visit graph.
    pub fn record_visit(
        &mut self,
        url: &str,
        title: &str,
        transition: TransitionType,
        referring_visit_id: Option<&str>,
        incognito: bool,
        now_ms: u64,
    ) -> Result<Option<RecordOutcome>, String> {
        if incognito {
            return Ok(None);
        }
        Self::check_time(now_ms)?;
        let url = Self::canonical(url)?;
        let referring = match referring_visit_id {
            None | Some("0") => 0,
            Some(raw) => {
                let id: u64 = raw
                    .parse()
                    .map_err(|_| format!("referringVisitId \"{raw}\" is not a visit ID"))?;
                if id == 0
                    || !self
                        .items
                        .iter()
                        .any(|i| i.visits.iter().any(|v| v.visit_id == id))
                {
                    return Err(format!(
                        "referringVisitId \"{raw}\" does not name an existing visit"
                    ));
                }
                id
            }
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        let visit = Visit {
            visit_id: self.next_visit_id,
            visit_time_ms: now_ms,
            referring_visit_id: referring,
            transition,
        };
        self.next_visit_id = self
            .next_visit_id
            .checked_add(1)
            .ok_or_else(|| "history visit IDs exhausted".to_string())?;
        let pos = match self.items.iter().position(|i| i.url == url) {
            Some(pos) => pos,
            None => {
                let id = self.next_item_id;
                self.next_item_id = self
                    .next_item_id
                    .checked_add(1)
                    .ok_or_else(|| "history item IDs exhausted".to_string())?;
                self.items.push(Item {
                    id,
                    url: url.clone(),
                    title: String::new(),
                    visit_count: 0,
                    typed_count: 0,
                    visits: Vec::new(),
                });
                self.items.len() - 1
            }
        };
        let item = &mut self.items[pos];
        if !title.is_empty() {
            item.title = title;
        }
        item.visit_count = item.visit_count.saturating_add(1);
        if transition == TransitionType::Typed {
            item.typed_count = item.typed_count.saturating_add(1);
        }
        item.visits.push(visit.clone());
        let view = item.view();
        let visit_view = VisitItem {
            id: view.id.clone(),
            visit_id: visit.visit_id.to_string(),
            visit_time_ms: Some(visit.visit_time_ms),
            referring_visit_id: visit.referring_visit_id.to_string(),
            transition: visit.transition,
            is_local: true,
        };
        let evicted = self.enforce_caps();
        Ok(Some(RecordOutcome {
            item: view,
            visit: visit_view,
            evicted,
        }))
    }

    /// `history.addUrl`: a visit at `now_ms` with no title and
    /// no referrer. The transition is recorded as `link`
    /// (Chrome does not let the caller choose; labeled here).
    pub fn add_url(&mut self, url: &str, now_ms: u64) -> Result<RecordOutcome, String> {
        self.record_visit(url, "", TransitionType::Link, None, false, now_ms)?
            .ok_or_else(|| "addUrl recorded nothing".to_string())
    }

    /// Evict least-recently-visited items and prune oldest
    /// visits until both caps hold. Returns the removal record
    /// for items that left history entirely, if any. The most
    /// recent visit overall is never pruned by this pass, so
    /// the visit that triggered it survives.
    fn enforce_caps(&mut self) -> Option<HistoryRemoved> {
        let mut urls = Vec::new();
        while self.items.len() > MAX_HISTORY_ITEMS {
            let oldest = self
                .items
                .iter()
                .enumerate()
                .min_by_key(|(_, i)| (i.last_visit_time_ms().unwrap_or(0), i.id))
                .map(|(pos, _)| pos)?;
            urls.push(self.items.remove(oldest).url);
        }
        while self.visit_count() > MAX_HISTORY_VISITS {
            // Oldest visit that is not its item's only visit;
            // if every item has one visit, evict the oldest
            // item whole instead.
            let mut target: Option<(usize, usize, u64)> = None;
            for (pos, item) in self.items.iter().enumerate() {
                if item.visits.len() < 2 {
                    continue;
                }
                for (vpos, visit) in item.visits.iter().enumerate() {
                    let key = visit.visit_time_ms;
                    if target.is_none_or(|(_, _, t)| key < t) {
                        target = Some((pos, vpos, key));
                    }
                }
            }
            match target {
                Some((pos, vpos, _)) => {
                    let visit = self.items[pos].visits.remove(vpos);
                    let item = &mut self.items[pos];
                    item.visit_count = item.visit_count.saturating_sub(1).max(1);
                    if visit.transition == TransitionType::Typed {
                        item.typed_count = item.typed_count.saturating_sub(1);
                    }
                }
                None => {
                    let oldest = self
                        .items
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, i)| (i.last_visit_time_ms().unwrap_or(0), i.id))
                        .map(|(pos, _)| pos)?;
                    urls.push(self.items.remove(oldest).url);
                }
            }
        }
        if urls.is_empty() {
            None
        } else {
            urls.sort();
            Some(HistoryRemoved {
                all_history: false,
                urls,
            })
        }
    }

    /// `history.search` over an explicit window.
    pub fn search(&self, query: &HistorySearchQuery) -> Result<Vec<HistoryItem>, String> {
        if query.text.chars().count() > MAX_HISTORY_SEARCH_CHARS {
            return Err(format!(
                "search text is past the {MAX_HISTORY_SEARCH_CHARS}-character subset cap"
            ));
        }
        if query.start_time_ms > query.end_time_ms {
            return Err("startTime is after endTime".into());
        }
        if query.max_results > MAX_HISTORY_SEARCH_RESULTS {
            return Err(format!(
                "maxResults is past the {MAX_HISTORY_SEARCH_RESULTS} subset cap"
            ));
        }
        let tokens = query_tokens(&query.text);
        let mut hits: Vec<&Item> = self
            .items
            .iter()
            .filter(|item| {
                item.visits.iter().any(|v| {
                    v.visit_time_ms >= query.start_time_ms && v.visit_time_ms <= query.end_time_ms
                }) && matches_tokens([item.title.as_str(), item.url.as_str()], &tokens)
            })
            .collect();
        hits.sort_by(|a, b| {
            b.last_visit_time_ms()
                .cmp(&a.last_visit_time_ms())
                .then(b.id.cmp(&a.id))
        });
        hits.truncate(query.max_results);
        Ok(hits.into_iter().map(|i| i.view()).collect())
    }

    /// `history.getVisits`: every stored visit to one URL,
    /// oldest first. An unvisited (but valid) URL is an empty
    /// list, as in Chrome; an invalid URL refuses by name.
    pub fn get_visits(&self, url: &str) -> Result<Vec<VisitItem>, String> {
        let url = Self::canonical(url)?;
        let Some(item) = self.items.iter().find(|i| i.url == url) else {
            return Ok(Vec::new());
        };
        let mut visits: Vec<&Visit> = item.visits.iter().collect();
        visits.sort_by_key(|v| (v.visit_time_ms, v.visit_id));
        Ok(visits
            .into_iter()
            .map(|v| VisitItem {
                id: item.id.to_string(),
                visit_id: v.visit_id.to_string(),
                visit_time_ms: Some(v.visit_time_ms),
                referring_visit_id: v.referring_visit_id.to_string(),
                transition: v.transition,
                is_local: true,
            })
            .collect())
    }

    /// `history.deleteUrl`. Deleting a URL that is not in
    /// history is a no-op with no removal record.
    pub fn delete_url(&mut self, url: &str) -> Result<Option<HistoryRemoved>, String> {
        let url = Self::canonical(url)?;
        let Some(pos) = self.items.iter().position(|i| i.url == url) else {
            return Ok(None);
        };
        let item = self.items.remove(pos);
        Ok(Some(HistoryRemoved {
            all_history: false,
            urls: vec![item.url],
        }))
    }

    /// `history.deleteRange` over the inclusive window.
    pub fn delete_range(
        &mut self,
        start_time_ms: u64,
        end_time_ms: u64,
    ) -> Result<DeleteRangeOutcome, String> {
        if start_time_ms > end_time_ms {
            return Err("startTime is after endTime".into());
        }
        let mut visits_removed = 0usize;
        let mut urls = Vec::new();
        let mut kept = Vec::with_capacity(self.items.len());
        for mut item in std::mem::take(&mut self.items) {
            let before = item.visits.len();
            let mut typed_removed = 0u32;
            item.visits.retain(|v| {
                let inside = v.visit_time_ms >= start_time_ms && v.visit_time_ms <= end_time_ms;
                if inside && v.transition == TransitionType::Typed {
                    typed_removed += 1;
                }
                !inside
            });
            let gone = before - item.visits.len();
            visits_removed += gone;
            if item.visits.is_empty() && gone > 0 {
                urls.push(item.url);
                continue;
            }
            if gone > 0 {
                // Seeded counts may exceed stored visits; only
                // the visits actually removed come off.
                item.visit_count = item
                    .visit_count
                    .saturating_sub(gone as u32)
                    .max(item.visits.len() as u32);
                item.typed_count = item.typed_count.saturating_sub(typed_removed);
            }
            kept.push(item);
        }
        self.items = kept;
        urls.sort();
        Ok(DeleteRangeOutcome {
            visits_removed,
            removed: if urls.is_empty() {
                None
            } else {
                Some(HistoryRemoved {
                    all_history: false,
                    urls,
                })
            },
        })
    }

    /// `history.deleteAll`. Always reports `allHistory`, even
    /// when the store was already empty, as Chrome fires the
    /// event for the call.
    pub fn delete_all(&mut self) -> HistoryRemoved {
        self.items.clear();
        HistoryRemoved {
            all_history: true,
            urls: Vec::new(),
        }
    }

    /// Seed from the library history (shell adoption). Items
    /// already present keep their stored visits and counts;
    /// only missing URLs are added, with one materialized
    /// visit at the library's last-visited time (seconds
    /// there, milliseconds here) and the library visit count
    /// preserved. Returns how many items were added.
    pub fn seed_from_library(&mut self, library: &History) -> usize {
        let mut added = 0usize;
        // Library entries are most-recent-first; seed oldest
        // first so IDs increase with recency.
        for entry in library.entries().iter().rev() {
            if self.items.iter().any(|i| i.url == entry.url) {
                continue;
            }
            let Some(url) = storable_url(&entry.url, false) else {
                continue;
            };
            if url != entry.url {
                continue;
            }
            let visit_time_ms = entry.last_visited.saturating_mul(1_000);
            if visit_time_ms > MAX_VISIT_TIME_MS {
                continue;
            }
            let id = self.next_item_id;
            let visit_id = self.next_visit_id;
            let (Some(next_item), Some(next_visit)) = (
                self.next_item_id.checked_add(1),
                self.next_visit_id.checked_add(1),
            ) else {
                break;
            };
            self.next_item_id = next_item;
            self.next_visit_id = next_visit;
            self.items.push(Item {
                id,
                url,
                title: clean_display_text(&entry.title, MAX_TITLE_CHARS),
                visit_count: entry.visit_count.max(1),
                typed_count: 0,
                visits: vec![Visit {
                    visit_id,
                    visit_time_ms,
                    referring_visit_id: 0,
                    transition: TransitionType::Link,
                }],
            });
            added += 1;
        }
        self.enforce_caps();
        added
    }

    // -- persistence (bounded, re-validated whole on load)

    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-extension-history v1\n");
        out.push_str(&format!(
            "next\t{}\t{}\n",
            self.next_item_id, self.next_visit_id
        ));
        let mut items: Vec<&Item> = self.items.iter().collect();
        items.sort_by_key(|i| i.id);
        for item in &items {
            out.push_str(&format!(
                "item\t{}\t{}\t{}\t{}\t{}\n",
                item.id,
                item.visit_count,
                item.typed_count,
                escape(&item.url),
                escape(&item.title)
            ));
        }
        let mut visits: Vec<(&Item, &Visit)> = items
            .iter()
            .flat_map(|item| item.visits.iter().map(move |v| (*item, v)))
            .collect();
        visits.sort_by_key(|(_, v)| v.visit_id);
        for (item, visit) in visits {
            out.push_str(&format!(
                "visit\t{}\t{}\t{}\t{}\t{}\n",
                visit.visit_id,
                item.id,
                visit.visit_time_ms,
                visit.referring_visit_id,
                visit.transition.label()
            ));
        }
        out
    }

    pub fn deserialize(text: &str) -> Result<ExtensionHistory, String> {
        if text.len() > MAX_HISTORY_STATE_BYTES {
            return Err("persisted history state is past the size cap".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("# crabby-extension-history v1") {
            return Err("persisted history state has an unknown header".into());
        }
        let next = lines
            .next()
            .ok_or_else(|| "persisted history state is truncated".to_string())?;
        let mut fields = next.split('\t');
        if fields.next() != Some("next") {
            return Err("persisted history state is missing its ID counters".into());
        }
        let next_item_id = parse_u64(fields.next(), "next item ID")?;
        let next_visit_id = parse_u64(fields.next(), "next visit ID")?;
        if fields.next().is_some() || next_item_id == 0 || next_visit_id == 0 {
            return Err("persisted history ID counters are malformed".into());
        }
        let mut items: Vec<Item> = Vec::new();
        let mut item_ids = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut pending_visits: Vec<(u64, u64, Visit)> = Vec::new();
        let mut visit_ids = BTreeSet::new();
        for line in lines {
            if line.is_empty() {
                return Err("persisted history state has a blank line".into());
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.first().copied() {
                Some("item") => {
                    if fields.len() != 6 {
                        return Err("persisted history item line is malformed".into());
                    }
                    let id = parse_u64(Some(fields[1]), "item ID")?;
                    let visit_count = parse_u32(fields[2], "visit count")?;
                    let typed_count = parse_u32(fields[3], "typed count")?;
                    let url = unescape(fields[4])?;
                    let title = unescape(fields[5])?;
                    if id == 0 || id >= next_item_id || !item_ids.insert(id) {
                        return Err(format!("persisted history item ID {id} is invalid"));
                    }
                    if storable_url(&url, false).as_deref() != Some(url.as_str())
                        || !urls.insert(url.clone())
                    {
                        return Err(format!(
                            "persisted history URL \"{url}\" is not canonical or is duplicated"
                        ));
                    }
                    if clean_display_text(&title, MAX_TITLE_CHARS) != title {
                        return Err("persisted history title is not cleaned".into());
                    }
                    if visit_count == 0 || typed_count > visit_count {
                        return Err("persisted history counts contradict each other".into());
                    }
                    items.push(Item {
                        id,
                        url,
                        title,
                        visit_count,
                        typed_count,
                        visits: Vec::new(),
                    });
                    if items.len() > MAX_HISTORY_ITEMS {
                        return Err("persisted history carries too many items".into());
                    }
                }
                Some("visit") => {
                    if fields.len() != 6 {
                        return Err("persisted history visit line is malformed".into());
                    }
                    let visit_id = parse_u64(Some(fields[1]), "visit ID")?;
                    let item_id = parse_u64(Some(fields[2]), "visit item ID")?;
                    let visit_time_ms = parse_u64(Some(fields[3]), "visit time")?;
                    let referring_visit_id = parse_u64(Some(fields[4]), "referring visit ID")?;
                    let transition = TransitionType::parse(fields[5]).ok_or_else(|| {
                        format!("persisted history transition \"{}\" is unknown", fields[5])
                    })?;
                    if visit_id == 0
                        || visit_id >= next_visit_id
                        || !visit_ids.insert(visit_id)
                        || referring_visit_id == visit_id
                        || referring_visit_id >= next_visit_id
                    {
                        return Err(format!("persisted history visit ID {visit_id} is invalid"));
                    }
                    Self::check_time(visit_time_ms)?;
                    pending_visits.push((
                        visit_id,
                        item_id,
                        Visit {
                            visit_id,
                            visit_time_ms,
                            referring_visit_id,
                            transition,
                        },
                    ));
                    if pending_visits.len() > MAX_HISTORY_VISITS {
                        return Err("persisted history carries too many visits".into());
                    }
                }
                _ => return Err("persisted history state has an unknown line".into()),
            }
        }
        for (_, item_id, visit) in pending_visits {
            if visit.referring_visit_id != 0 && !visit_ids.contains(&visit.referring_visit_id) {
                return Err(format!(
                    "persisted history visit {} refers to missing visit {}",
                    visit.visit_id, visit.referring_visit_id
                ));
            }
            let item = items
                .iter_mut()
                .find(|i| i.id == item_id)
                .ok_or_else(|| format!("persisted history visit names missing item {item_id}"))?;
            item.visits.push(visit);
        }
        for item in &items {
            if item.visits.is_empty() {
                return Err(format!("persisted history item {} has no visits", item.id));
            }
            if (item.visit_count as usize) < item.visits.len() {
                return Err(format!(
                    "persisted history item {} count is below its visits",
                    item.id
                ));
            }
            let typed_stored = item
                .visits
                .iter()
                .filter(|v| v.transition == TransitionType::Typed)
                .count();
            if (item.typed_count as usize) < typed_stored {
                return Err(format!(
                    "persisted history item {} typed count is below its typed visits",
                    item.id
                ));
            }
        }
        Ok(ExtensionHistory {
            items,
            next_item_id,
            next_visit_id,
        })
    }
}

fn parse_u64(raw: Option<&str>, what: &str) -> Result<u64, String> {
    raw.and_then(|r| r.parse().ok())
        .ok_or_else(|| format!("persisted history {what} is malformed"))
}

fn parse_u32(raw: &str, what: &str) -> Result<u32, String> {
    raw.parse()
        .map_err(|_| format!("persisted history {what} is malformed"))
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape(value: &str) -> Result<String, String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            _ => return Err("persisted history field has a bad escape".into()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000_000;

    fn query(text: &str) -> HistorySearchQuery {
        HistorySearchQuery {
            text: text.into(),
            start_time_ms: 0,
            end_time_ms: u64::MAX.min(MAX_VISIT_TIME_MS),
            max_results: 100,
        }
    }

    #[test]
    fn record_search_and_visits_round_trip() {
        let mut h = ExtensionHistory::new();
        let first = h
            .record_visit(
                "https://Example.com/rust",
                "Rust Async",
                TransitionType::Typed,
                None,
                false,
                T0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(first.item.url, "https://example.com/rust");
        assert_eq!(first.item.visit_count, 1);
        assert_eq!(first.item.typed_count, 1);
        assert_eq!(first.visit.referring_visit_id, "0");
        assert!(first.visit.is_local);
        let second = h
            .record_visit(
                "https://example.com/rust",
                "",
                TransitionType::Link,
                Some(&first.visit.visit_id),
                false,
                T0 + 1_000,
            )
            .unwrap()
            .unwrap();
        assert_eq!(second.item.id, first.item.id);
        assert_eq!(second.item.title, "Rust Async");
        assert_eq!(second.item.visit_count, 2);
        assert_eq!(second.item.typed_count, 1);
        assert_eq!(second.item.last_visit_time_ms, Some(T0 + 1_000));
        h.add_url("https://rust-lang.org/", T0 + 2_000).unwrap();

        // Token-AND across title and URL, most recent first.
        let hits = h.search(&query("rust async")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://example.com/rust");
        let all = h.search(&query("")).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].url, "https://rust-lang.org/");
        // Window excludes items with no visit inside it.
        let mut windowed = query("");
        windowed.start_time_ms = T0 + 1_500;
        assert_eq!(h.search(&windowed).unwrap().len(), 1);
        // maxResults caps; zero is an empty result, not an error.
        let mut capped = query("");
        capped.max_results = 1;
        assert_eq!(h.search(&capped).unwrap().len(), 1);
        capped.max_results = 0;
        assert!(h.search(&capped).unwrap().is_empty());

        let visits = h.get_visits("https://EXAMPLE.com/rust").unwrap();
        assert_eq!(visits.len(), 2);
        assert_eq!(visits[0].transition, TransitionType::Typed);
        assert_eq!(visits[1].referring_visit_id, visits[0].visit_id);
        assert!(h
            .get_visits("https://unvisited.example/")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn hostile_and_incognito_visits_never_record() {
        let mut h = ExtensionHistory::new();
        for url in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "crabby://history",
            "https://user:pass@example.com/",
            "",
            "not a url",
        ] {
            // The credential spelling canonicalizes (credentials
            // stripped) rather than refusing; the rest refuse.
            let result = h.add_url(url, T0);
            if url.contains("user:pass") {
                let out = result.unwrap();
                assert_eq!(out.item.url, "https://example.com/");
                assert!(!out.item.url.contains("pass"));
            } else {
                assert!(result.is_err(), "{url} must refuse");
            }
        }
        assert_eq!(h.item_count(), 1);
        let incognito = h
            .record_visit(
                "https://secret.example/",
                "Secret",
                TransitionType::Typed,
                None,
                true,
                T0,
            )
            .unwrap();
        assert!(incognito.is_none());
        assert!(h.search(&query("secret")).unwrap().is_empty());
        // Dangling referrer refuses whole.
        assert!(h
            .record_visit(
                "https://example.com/",
                "",
                TransitionType::Link,
                Some("999"),
                false,
                T0,
            )
            .is_err());
        assert!(h
            .record_visit(
                "https://example.com/",
                "",
                TransitionType::Link,
                Some("bogus"),
                false,
                T0,
            )
            .is_err());
        assert_eq!(h.visit_count(), 1);
    }

    #[test]
    fn delete_url_range_and_all() {
        let mut h = ExtensionHistory::new();
        h.record_visit(
            "https://a.example/",
            "A",
            TransitionType::Typed,
            None,
            false,
            T0,
        )
        .unwrap();
        h.record_visit(
            "https://a.example/",
            "A",
            TransitionType::Link,
            None,
            false,
            T0 + 10_000,
        )
        .unwrap();
        h.add_url("https://b.example/", T0 + 5_000).unwrap();

        // Partial range: item stays, counts decrement, no
        // removal record for it; b leaves entirely.
        let out = h.delete_range(T0 + 4_000, T0 + 6_000).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert_eq!(out.removed.unwrap().urls, vec!["https://b.example/"]);
        let out = h.delete_range(T0, T0).unwrap();
        assert_eq!(out.visits_removed, 1);
        assert!(out.removed.is_none());
        let hits = h.search(&query("")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].visit_count, 1);
        assert_eq!(hits[0].typed_count, 0);

        assert!(h.delete_range(T0 + 1, T0).is_err());
        let removed = h.delete_url("https://A.example/").unwrap().unwrap();
        assert_eq!(removed.urls, vec!["https://a.example/"]);
        assert!(!removed.all_history);
        assert!(h.delete_url("https://a.example/").unwrap().is_none());

        h.add_url("https://c.example/", T0).unwrap();
        let removed = h.delete_all();
        assert!(removed.all_history);
        assert!(removed.urls.is_empty());
        assert_eq!(h.item_count(), 0);
    }

    #[test]
    fn seed_from_library_preserves_counts() {
        let mut library = History::new();
        library.record("https://a.example/", "A", 1_700_000_000);
        library.record("https://a.example/", "A", 1_700_000_100);
        library.record("https://b.example/", "B", 1_700_000_200);
        let mut h = ExtensionHistory::new();
        assert_eq!(h.seed_from_library(&library), 2);
        // Re-seeding is a no-op for known URLs.
        assert_eq!(h.seed_from_library(&library), 0);
        let hits = h.search(&query("")).unwrap();
        assert_eq!(hits[0].url, "https://b.example/");
        assert_eq!(hits[1].visit_count, 2);
        assert_eq!(hits[1].last_visit_time_ms, Some(1_700_000_100_000));
        assert_eq!(h.get_visits("https://a.example/").unwrap().len(), 1);
    }

    #[test]
    fn persistence_round_trip_and_hostile_refusal() {
        let mut h = ExtensionHistory::new();
        let first = h
            .record_visit(
                "https://a.example/x?q=1",
                "Title\twith\\escapes",
                TransitionType::Typed,
                None,
                false,
                T0,
            )
            .unwrap()
            .unwrap();
        h.record_visit(
            "https://b.example/",
            "B",
            TransitionType::FormSubmit,
            Some(&first.visit.visit_id),
            false,
            T0 + 1,
        )
        .unwrap();
        let text = h.serialize();
        let loaded = ExtensionHistory::deserialize(&text).unwrap();
        assert_eq!(loaded, h);
        // IDs continue past the loaded counters.
        let mut loaded = loaded;
        let next = loaded.add_url("https://c.example/", T0 + 2).unwrap();
        assert_eq!(next.item.id, "3");
        assert_eq!(next.visit.visit_id, "3");

        for hostile in [
            text.replacen("typed", "bogus_transition", 1),
            text.replacen("https://a.example/x?q=1", "javascript:alert(1)", 1),
            text.replacen("item\t1\t1\t1", "item\t1\t1\t2", 1),
            text.replacen("visit\t2\t2", "visit\t2\t99", 1),
            text.replacen("\t0\ttyped", "\t77\ttyped", 1),
            format!("{text}item\t1\t1\t0\thttps://dup.example/\tDup\n"),
            text.replacen("# crabby-extension-history v1", "# other v9", 1),
            text[..text.len() - 5].to_string(),
        ] {
            assert!(
                ExtensionHistory::deserialize(&hostile).is_err(),
                "hostile state must refuse whole: {hostile}"
            );
        }
        // Mutation fuzz: truncations and byte flips never panic.
        for cut in (0..text.len()).step_by(7) {
            let _ = ExtensionHistory::deserialize(&text[..cut]);
        }
        let mut bytes = text.clone().into_bytes();
        for i in (0..bytes.len()).step_by(11) {
            bytes[i] ^= 0xff;
            let _ = ExtensionHistory::deserialize(&String::from_utf8_lossy(&bytes));
            bytes[i] ^= 0xff;
        }
    }

    #[test]
    fn transition_labels_round_trip() {
        for transition in [
            TransitionType::Link,
            TransitionType::Typed,
            TransitionType::AutoBookmark,
            TransitionType::AutoSubframe,
            TransitionType::ManualSubframe,
            TransitionType::Generated,
            TransitionType::AutoToplevel,
            TransitionType::FormSubmit,
            TransitionType::Reload,
            TransitionType::Keyword,
            TransitionType::KeywordGenerated,
        ] {
            assert_eq!(TransitionType::parse(transition.label()), Some(transition));
        }
        assert_eq!(TransitionType::parse("LINK"), None);
    }
}
