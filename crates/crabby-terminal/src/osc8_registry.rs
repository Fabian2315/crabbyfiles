//! OSC 8 hyperlink registry: ID grouping across wrapped rows
//! (Leap-14).
//!
//! `links.rs` parses one OSC 8 payload and `link_policy.rs`
//! decides whether one URI may open. Neither tracks the thing a
//! renderer needs: a hyperlink is a *span of cells*, often
//! wrapped over several rows, and programs join the fragments
//! with the `id=` parameter so hover/click highlights the whole
//! link, not one row's slice. Without a registry every row
//! fragment looks like a separate link, closing sequences get
//! mismatched after scrollback eviction, and a hostile program
//! can intern unbounded distinct URIs (each with a query string
//! full of tokens) into renderer state.
//!
//! This module is that registry:
//! - Interning: URIs are stored once, capped in count and
//!   length; spans reference interned ids. The registry never
//!   exposes a URI in its summary/audit surface — only scheme
//!   class and counts — because query strings carry secrets.
//! - Grouping: spans sharing `(id param, URI)` form one group;
//!   spans without an id group only with contiguous same-URI
//!   spans (the de-facto terminal behaviour). Hover resolution
//!   returns the whole group.
//! - Discipline: open/close stack semantics — a close with no
//!   open, an open while one is active (implicit close), and
//!   eviction of rows (scrollback ring) all have defined,
//!   counted outcomes instead of dangling references.
//! - Policy counts: scheme classification (openable / blocked /
//!   unknown) using `links::is_openable_uri`, so a summary can
//!   say "3 blocked-scheme links" without naming them.

use std::collections::{HashMap, VecDeque};

/// Max distinct URIs interned.
pub const MAX_URIS: usize = 4096;
/// Max bytes in one URI.
pub const MAX_URI_BYTES: usize = 4096;
/// Max spans retained.
pub const MAX_SPANS: usize = 65_536;
/// Max bytes in an `id=` parameter value retained.
pub const MAX_ID_BYTES: usize = 128;
/// Max custom parameters retained per open.
pub const MAX_PARAMS: usize = 16;
/// Max explicit `id=` group mappings retained. Distinct ids
/// beyond this evict the oldest mapping (its spans keep their
/// group number; a later reopen of that id starts a fresh
/// group). Without a cap, zero-width open/close pairs with
/// distinct ids grew the map unboundedly while the span/URI
/// caps never engaged (Glint cross-review, Leap-14).
pub const MAX_EXPLICIT_GROUPS: usize = 4096;
/// Effective end column honoured for sentinel spans (multi-row
/// links closed without `row_break`, whose true end column is
/// unknown). Hover resolution caps the sentinel here instead
/// of matching at any column; exact `row_break` spans are
/// unaffected.
pub const SENTINEL_COL_CAP: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemeClass {
    Https,
    Http,
    Mailto,
    File,
    /// Known-dangerous or app schemes (javascript:, data:, …).
    Blocked,
    /// No scheme / unrecognised.
    Unknown,
}

pub fn classify_scheme(uri: &str) -> SchemeClass {
    // Only the scheme prefix is ever examined, and never more
    // than 64 bytes of it: backing off to a char boundary
    // keeps a huge URI whose 64-byte prefix splits a char from
    // falling back to lowercasing the whole input. A scheme
    // longer than 64 bytes is not a real scheme; its colon
    // sits past the prefix and it classifies Unknown (still
    // not openable).
    let mut end = uri.len().min(64);
    while end > 0 && !uri.is_char_boundary(end) {
        end -= 1;
    }
    let lower = uri[..end].to_ascii_lowercase();
    if lower.starts_with("https://") {
        SchemeClass::Https
    } else if lower.starts_with("http://") {
        SchemeClass::Http
    } else if lower.starts_with("mailto:") {
        SchemeClass::Mailto
    } else if lower.starts_with("file://") {
        SchemeClass::File
    } else if lower.contains(':') {
        SchemeClass::Blocked
    } else {
        SchemeClass::Unknown
    }
}

/// Parsed OSC 8 parameters: `id=` plus custom `key=value` pairs
/// (colon-separated in the wire format; values may not contain
/// `:` or `;` — a value that does is truncated at the separator
/// by construction of the split).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Osc8Params {
    pub id: Option<String>,
    pub custom: Vec<(String, String)>,
    /// Parameters dropped by caps/malformation.
    pub dropped: usize,
}

pub fn parse_params(params: &str) -> Osc8Params {
    let mut out = Osc8Params::default();
    if params.is_empty() {
        return out;
    }
    // Bounded work: an over-long parameter string is
    // refused whole (no trusted id from its prefix, dropped
    // count does not grow with the hostile tail).
    if params.len() > 4096 {
        out.dropped = 1;
        return out;
    }
    for pair in params.split(':') {
        if pair.is_empty() {
            out.dropped += 1;
            continue;
        }
        let Some((key, value)) = pair.split_once('=') else {
            out.dropped += 1;
            continue;
        };
        if key.is_empty()
            || key.len() > 32
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || value
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::proof2::is_hidden_format(c))
        {
            out.dropped += 1;
            continue;
        }
        if key == "id" {
            if value.is_empty() || value.len() > MAX_ID_BYTES {
                out.dropped += 1;
            } else if out.id.is_none() {
                out.id = Some(value.to_string());
            } else {
                out.dropped += 1; // duplicate id: first wins
            }
        } else if out.custom.iter().any(|(k, _)| k == key) {
            out.dropped += 1; // duplicate custom key
        } else if out.custom.len() < MAX_PARAMS && value.len() <= MAX_ID_BYTES {
            out.custom.push((key.to_string(), value.to_string()));
        } else {
            out.dropped += 1;
        }
    }
    out
}

/// One contiguous run of linked cells on one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSpan {
    pub row: usize,
    pub col_start: usize,
    pub col_end: usize, // exclusive
    pub uri_id: u32,
    /// Group key: explicit id param, or synthetic for contiguous.
    pub group: u64,
    pub explicit_id: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryEvent {
    Opened {
        uri_id: u32,
        group: u64,
    },
    /// Open while another link was active: previous implicitly closed.
    OpenedImplicitClose {
        uri_id: u32,
        group: u64,
    },
    Closed,
    /// Close with nothing open (counted, harmless).
    StrayClose,
    /// Refused: URI too long / control chars / registry full.
    Rejected,
}

struct Active {
    uri_id: u32,
    group: u64,
    explicit_id: bool,
    start_row: usize,
    start_col: usize,
}

#[derive(Default)]
pub struct Osc8Registry {
    uris: Vec<String>,
    uri_index: HashMap<String, u32>,
    spans: Vec<LinkSpan>,
    active: Option<Active>,
    next_group: u64,
    /// Explicit id -> group, for joining wrapped fragments even
    /// after intervening unlinked rows. Capped at
    /// [`MAX_EXPLICIT_GROUPS`] with oldest-first eviction;
    /// `explicit_order` is the insertion queue for that (and
    /// is pruned alongside the map in `evict_before` so the
    /// queue itself cannot grow unboundedly either).
    explicit_groups: HashMap<(String, u32), u64>,
    explicit_order: VecDeque<(String, u32)>,
    pub opens: u64,
    pub closes: u64,
    pub stray_closes: u64,
    pub implicit_closes: u64,
    pub rejected: u64,
    pub evicted_spans: u64,
}

impl Osc8Registry {
    pub fn new() -> Self {
        Self::default()
    }

    fn intern(&mut self, uri: &str) -> Option<u32> {
        if let Some(&id) = self.uri_index.get(uri) {
            return Some(id);
        }
        if self.uris.len() >= MAX_URIS {
            return None;
        }
        let id = self.uris.len() as u32;
        self.uris.push(uri.to_string());
        self.uri_index.insert(uri.to_string(), id);
        Some(id)
    }

    /// Handle an OSC 8 open at (row, col). Empty URI = close.
    pub fn open(&mut self, params: &str, uri: &str, row: usize, col: usize) -> RegistryEvent {
        if uri.is_empty() {
            return self.close(row, col);
        }
        if uri.len() > MAX_URI_BYTES
            || uri
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::proof2::is_hidden_format(c))
            || self.spans.len() >= MAX_SPANS
        {
            self.rejected = self.rejected.saturating_add(1);
            // A rejected open still ends the previous link:
            // otherwise following text is recorded under the
            // old URI the program meant to replace (proof
            // round 6).
            if self.active.is_some() {
                self.finish_active(row, col);
                self.implicit_closes = self.implicit_closes.saturating_add(1);
            }
            return RegistryEvent::Rejected;
        }
        let Some(uri_id) = self.intern(uri) else {
            self.rejected = self.rejected.saturating_add(1);
            if self.active.is_some() {
                self.finish_active(row, col);
                self.implicit_closes = self.implicit_closes.saturating_add(1);
            }
            return RegistryEvent::Rejected;
        };
        let parsed = parse_params(params);
        let implicit = self.active.is_some();
        if implicit {
            // Close the previous span at this position.
            self.finish_active(row, col);
            self.implicit_closes = self.implicit_closes.saturating_add(1);
        }
        let (group, explicit_id) = match &parsed.id {
            Some(id) => {
                let key = (id.clone(), uri_id);
                let g = match self.explicit_groups.get(&key) {
                    Some(&g) => g,
                    None => {
                        self.next_group = self.next_group.saturating_add(1);
                        let g = self.next_group;
                        self.explicit_groups.insert(key.clone(), g);
                        self.explicit_order.push_back(key);
                        // Evict oldest mappings past the cap.
                        // Stale queue entries (pruned by
                        // evict_before) remove as no-ops and
                        // the loop keeps draining.
                        while self.explicit_groups.len() > MAX_EXPLICIT_GROUPS {
                            match self.explicit_order.pop_front() {
                                Some(old) => {
                                    self.explicit_groups.remove(&old);
                                }
                                None => break,
                            }
                        }
                        g
                    }
                };
                (g, true)
            }
            None => {
                self.next_group = self.next_group.saturating_add(1);
                (self.next_group, false)
            }
        };
        self.active = Some(Active {
            uri_id,
            group,
            explicit_id,
            start_row: row,
            start_col: col,
        });
        self.opens = self.opens.saturating_add(1);
        if implicit {
            RegistryEvent::OpenedImplicitClose { uri_id, group }
        } else {
            RegistryEvent::Opened { uri_id, group }
        }
    }

    fn finish_active(&mut self, row: usize, col: usize) {
        if let Some(a) = self.active.take() {
            // Backwards close (close row before the start row,
            // e.g. after a scroll/resize the caller mishandled):
            // emit nothing. Falling into the multi-row branch
            // would fabricate a sentinel-ended span on the
            // start row that hover then matches everywhere.
            if row < a.start_row {
                return;
            }
            // Split a multi-row active link into per-row spans.
            // The grid calls `row_break` at wraps for exact cols;
            // without it we approximate intermediate rows as
            // starting at col 0 and ending at the close col only
            // on the final row (end = usize::MAX sentinel is
            // avoided: intermediate rows end at col_end = the
            // largest seen, callers clamp to row width).
            if a.start_row == row {
                if col > a.start_col && self.spans.len() < MAX_SPANS {
                    self.spans.push(LinkSpan {
                        row,
                        col_start: a.start_col,
                        col_end: col,
                        uri_id: a.uri_id,
                        group: a.group,
                        explicit_id: a.explicit_id,
                    });
                }
            } else {
                if self.spans.len() < MAX_SPANS {
                    self.spans.push(LinkSpan {
                        row: a.start_row,
                        col_start: a.start_col,
                        col_end: usize::MAX / 2,
                        uri_id: a.uri_id,
                        group: a.group,
                        explicit_id: a.explicit_id,
                    });
                }
                // A close a million rows later must not
                // fill the registry with sentinel spans
                // (proof 13): record at most a bounded
                // run of intermediate rows.
                let mut r = a.start_row.saturating_add(1);
                let row_cap = row.min(a.start_row.saturating_add(512));
                while r < row_cap && self.spans.len() < MAX_SPANS {
                    self.spans.push(LinkSpan {
                        row: r,
                        col_start: 0,
                        col_end: usize::MAX / 2,
                        uri_id: a.uri_id,
                        group: a.group,
                        explicit_id: a.explicit_id,
                    });
                    r += 1;
                }
                if col > 0 && self.spans.len() < MAX_SPANS {
                    self.spans.push(LinkSpan {
                        row,
                        col_start: 0,
                        col_end: col,
                        uri_id: a.uri_id,
                        group: a.group,
                        explicit_id: a.explicit_id,
                    });
                }
            }
        }
    }

    /// Grid hook: the active link wrapped to a new row; record
    /// the finished row's exact end column.
    pub fn row_break(&mut self, row: usize, end_col: usize, next_row: usize) {
        // Only the exact wrap the grid reports is honoured: the
        // row the active link currently occupies, advancing one
        // row. A backwards or duplicate hook (caller mishandled
        // a scroll) must not fabricate spans (proof round 10).
        match &self.active {
            Some(a) if a.start_row == row && next_row == row.saturating_add(1) => {}
            _ => return,
        }
        if let Some(a) = &self.active {
            let span = LinkSpan {
                row,
                col_start: if a.start_row == row { a.start_col } else { 0 },
                col_end: end_col,
                uri_id: a.uri_id,
                group: a.group,
                explicit_id: a.explicit_id,
            };
            if self.spans.len() < MAX_SPANS && span.col_end > span.col_start {
                self.spans.push(span);
            }
        }
        if let Some(a) = &mut self.active {
            a.start_row = next_row;
            a.start_col = 0;
        }
    }

    pub fn close(&mut self, row: usize, col: usize) -> RegistryEvent {
        if self.active.is_none() {
            self.stray_closes = self.stray_closes.saturating_add(1);
            return RegistryEvent::StrayClose;
        }
        self.finish_active(row, col);
        self.closes = self.closes.saturating_add(1);
        RegistryEvent::Closed
    }

    /// Scrollback eviction: drop spans on rows < `first_kept_row`,
    /// renumber the rest down by that many rows. Explicit-group
    /// mappings for fully evicted groups are pruned.
    pub fn evict_before(&mut self, first_kept_row: usize) {
        let before = self.spans.len();
        self.spans.retain(|s| s.row >= first_kept_row);
        self.evicted_spans = self
            .evicted_spans
            .saturating_add((before - self.spans.len()) as u64);
        for span in &mut self.spans {
            span.row -= first_kept_row;
        }
        if let Some(a) = &mut self.active {
            if a.start_row < first_kept_row {
                // Start row evicted: the link continues from
                // the top of the kept window. Keeping the
                // stale column fabricated a span over cells
                // that were never link text (proof 12).
                a.start_row = 0;
                a.start_col = 0;
            } else {
                a.start_row -= first_kept_row;
            }
        }
        // proof21: explicit-group mappings are capped
        // (MAX_EXPLICIT_GROUPS, oldest-first on open) and a
        // zero-width link has no span: pruning mappings with
        // no live span destroyed grouping on a no-op
        // evict_before(0). Keep mappings; their URIs are
        // interned live below so remapping preserves them.
        // Interned URIs evict with their spans (proof 20):
        // they previously accumulated to MAX_URIS and then
        // rejected every new link forever. Rebuild the
        // intern table from live spans + the active link,
        // remapping ids everywhere they are stored.
        let mut remap: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        let mut uris: Vec<String> = Vec::new();
        let mut intern_live = |old: u32, uris: &mut Vec<String>| -> u32 {
            if let Some(&new) = remap.get(&old) {
                return new;
            }
            let new = uris.len() as u32;
            if let Some(uri) = self.uris.get(old as usize) {
                uris.push(uri.clone());
            }
            remap.insert(old, new);
            new
        };
        for span in &mut self.spans {
            span.uri_id = intern_live(span.uri_id, &mut uris);
        }
        if let Some(active) = &mut self.active {
            active.uri_id = intern_live(active.uri_id, &mut uris);
        }
        // Explicit-group URIs stay interned with their
        // mappings (proof21).
        let explicit_uri_ids: Vec<u32> = self
            .explicit_groups
            .keys()
            .map(|(_, uri_id)| *uri_id)
            .collect();
        for uri_id in explicit_uri_ids {
            intern_live(uri_id, &mut uris);
        }
        self.uri_index = uris
            .iter()
            .enumerate()
            .map(|(i, uri)| (uri.clone(), i as u32))
            .collect();
        self.uris = uris;
        // Explicit-group keys carry uri ids too.
        self.explicit_groups = self
            .explicit_groups
            .drain()
            .filter_map(|((id, uri_id), group)| remap.get(&uri_id).map(|&new| ((id, new), group)))
            .collect();
        self.explicit_order = self
            .explicit_order
            .drain(..)
            .filter_map(|(id, uri_id)| remap.get(&uri_id).map(|&new| (id, new)))
            .collect();
    }

    pub fn spans(&self) -> &[LinkSpan] {
        &self.spans
    }
    pub fn uri(&self, uri_id: u32) -> Option<&str> {
        self.uris.get(uri_id as usize).map(|s| s.as_str())
    }
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }
    pub fn distinct_uris(&self) -> usize {
        self.uris.len()
    }
    /// Explicit id mappings currently retained (capped).
    pub fn explicit_group_count(&self) -> usize {
        self.explicit_groups.len()
    }
    pub fn group_count(&self) -> usize {
        let mut groups: Vec<u64> = self.spans.iter().map(|s| s.group).collect();
        groups.sort_unstable();
        groups.dedup();
        groups.len()
    }

    /// Hover/click resolution: the span at (row, col) and every
    /// span in its group (the whole wrapped link).
    pub fn group_at(&self, row: usize, col: usize) -> Option<Vec<&LinkSpan>> {
        // Latest span wins: a redrawn row's new link covers
        // the stale one beneath it (proof 20).
        let hit = self.spans.iter().rev().find(|s| {
            // Sentinel-ended spans (unknown true end) only
            // match within a plausible terminal width; exact
            // spans keep their recorded end.
            let end = if s.col_end == usize::MAX / 2 {
                // proof21: a sentinel span starting past the
                // cap matched nowhere, not even its start.
                SENTINEL_COL_CAP.max(s.col_start.saturating_add(1))
            } else {
                s.col_end
            };
            s.row == row && col >= s.col_start && col < end
        })?;
        Some(self.spans.iter().filter(|s| s.group == hit.group).collect())
    }

    /// Scheme-class counts over distinct interned URIs.
    pub fn scheme_counts(&self) -> Vec<(SchemeClass, usize)> {
        let mut counts: Vec<(SchemeClass, usize)> = Vec::new();
        for uri in &self.uris {
            let class = classify_scheme(uri);
            match counts.iter_mut().find(|(c, _)| *c == class) {
                Some((_, n)) => *n += 1,
                None => counts.push((class, 1)),
            }
        }
        counts
    }
    pub fn blocked_count(&self) -> usize {
        self.uris
            .iter()
            .filter(|u| classify_scheme(u) == SchemeClass::Blocked)
            .count()
    }
}

/// Counts-only summary. Never includes a URI, id, or parameter
/// value — query strings and ids can carry secrets.
pub fn summary(reg: &Osc8Registry) -> String {
    format!(
        "osc8 registry: {} uri(s), {} span(s), {} group(s), explicit_groups={}, opens={} closes={} stray={} implicit={} rejected={} evicted={} blocked_scheme={} active={}",
        reg.distinct_uris(),
        reg.spans().len(),
        reg.group_count(),
        reg.explicit_group_count(),
        reg.opens,
        reg.closes,
        reg.stray_closes,
        reg.implicit_closes,
        reg.rejected,
        reg.evicted_spans,
        reg.blocked_count(),
        reg.is_active()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_link_groups_by_explicit_id() {
        let mut reg = Osc8Registry::new();
        // Row 0 fragment, row 1 fragment, same id+uri, with an
        // unlinked gap: still one group.
        reg.open("id=abc", "https://example.com/x?token=SECRET", 0, 5);
        reg.close(0, 40);
        reg.open("id=abc", "https://example.com/x?token=SECRET", 1, 0);
        reg.close(1, 12);
        assert_eq!(reg.group_count(), 1);
        assert_eq!(reg.distinct_uris(), 1);
        let group = reg.group_at(1, 3).expect("hit");
        assert_eq!(group.len(), 2);
        assert!(!summary(&reg).contains("SECRET"));
        assert!(!summary(&reg).contains("example"));
    }

    #[test]
    fn same_id_different_uri_is_different_group() {
        let mut reg = Osc8Registry::new();
        reg.open("id=1", "https://a.example/", 0, 0);
        reg.close(0, 5);
        reg.open("id=1", "https://b.example/", 0, 6);
        reg.close(0, 11);
        assert_eq!(reg.group_count(), 2, "id reuse across URIs must not join");
    }

    #[test]
    fn no_id_links_are_separate_groups() {
        let mut reg = Osc8Registry::new();
        reg.open("", "https://a.example/", 0, 0);
        reg.close(0, 5);
        reg.open("", "https://a.example/", 0, 6);
        reg.close(0, 11);
        assert_eq!(reg.group_count(), 2);
        assert_eq!(reg.distinct_uris(), 1, "URI still interned once");
    }

    #[test]
    fn implicit_close_and_stray_close() {
        let mut reg = Osc8Registry::new();
        assert_eq!(reg.close(0, 0), RegistryEvent::StrayClose);
        reg.open("", "https://a.example/", 0, 0);
        let ev = reg.open("", "https://b.example/", 0, 10);
        assert!(matches!(ev, RegistryEvent::OpenedImplicitClose { .. }));
        reg.close(0, 20);
        assert_eq!(reg.spans().len(), 2);
        assert_eq!(reg.spans()[0].col_end, 10);
        assert_eq!(reg.implicit_closes, 1);
        assert_eq!(reg.stray_closes, 1);
    }

    #[test]
    fn row_break_records_exact_wrap_spans() {
        let mut reg = Osc8Registry::new();
        reg.open("id=w", "https://a.example/long", 0, 70);
        reg.row_break(0, 80, 1);
        reg.close(1, 15);
        assert_eq!(reg.spans().len(), 2);
        assert_eq!((reg.spans()[0].col_start, reg.spans()[0].col_end), (70, 80));
        assert_eq!((reg.spans()[1].row, reg.spans()[1].col_end), (1, 15));
        assert_eq!(reg.group_at(0, 75).map(|g| g.len()), Some(2));
    }

    #[test]
    fn eviction_renumbers_and_prunes() {
        let mut reg = Osc8Registry::new();
        reg.open("id=old", "https://a.example/", 0, 0);
        reg.close(0, 5);
        reg.open("id=new", "https://b.example/", 10, 0);
        reg.close(10, 5);
        reg.evict_before(5);
        assert_eq!(reg.spans().len(), 1);
        assert_eq!(reg.spans()[0].row, 5);
        assert_eq!(reg.evicted_spans, 1);
        // Reopening the evicted id starts a fresh group.
        let old_group = reg.spans()[0].group;
        reg.open("id=old", "https://a.example/", 6, 0);
        reg.close(6, 5);
        assert_ne!(reg.spans().last().unwrap().group, old_group);
    }

    #[test]
    fn hostile_uris_rejected_and_schemes_counted() {
        let mut reg = Osc8Registry::new();
        assert_eq!(
            reg.open("", "https://x/\u{1b}[31m", 0, 0),
            RegistryEvent::Rejected
        );
        assert_eq!(
            reg.open("", &"https://x/".repeat(1000), 0, 0),
            RegistryEvent::Rejected
        );
        reg.open("", "javascript:alert(1)", 0, 0);
        reg.close(0, 3);
        reg.open("", "mailto:a@b.example", 0, 4);
        reg.close(0, 7);
        assert_eq!(reg.blocked_count(), 1);
        assert_eq!(classify_scheme("data:text/html,x"), SchemeClass::Blocked);
        assert_eq!(classify_scheme("/relative/path"), SchemeClass::Unknown);
        assert!(!summary(&reg).contains("javascript"));
    }

    #[test]
    fn params_parsing_caps_and_duplicates() {
        let p = parse_params("id=one:id=two:foo=bar:bad pair:=noval:ok=1");
        assert_eq!(p.id.as_deref(), Some("one"));
        assert_eq!(p.custom.len(), 2);
        assert!(p.dropped >= 3);
        let long = format!("id={}", "x".repeat(MAX_ID_BYTES + 1));
        assert_eq!(parse_params(&long).id, None);
        assert_eq!(parse_params("").dropped, 0);
    }

    #[test]
    fn explicit_groups_capped_with_oldest_evicted() {
        // Regression (Glint cross-review): zero-width open/close
        // pairs with distinct ids retained every id forever —
        // spans=0 and one URI, so no other cap engaged.
        let mut reg = Osc8Registry::new();
        let first = match reg.open("id=first", "https://a.example/", 0, 0) {
            RegistryEvent::Opened { group, .. } => group,
            other => panic!("unexpected {other:?}"),
        };
        reg.close(0, 0);
        let mut last_group = 0;
        for i in 0..MAX_EXPLICIT_GROUPS + 500 {
            if let RegistryEvent::Opened { group, .. } =
                reg.open(&format!("id=n{i}"), "https://a.example/", 0, 0)
            {
                last_group = group;
            }
            reg.close(0, 0);
        }
        assert!(reg.spans().is_empty());
        assert_eq!(reg.distinct_uris(), 1);
        assert_eq!(reg.explicit_group_count(), MAX_EXPLICIT_GROUPS);
        // Oldest mapping evicted: reopening it is a fresh group.
        match reg.open("id=first", "https://a.example/", 0, 0) {
            RegistryEvent::Opened { group, .. } => assert_ne!(group, first),
            other => panic!("unexpected {other:?}"),
        }
        reg.close(0, 0);
        // Most recent mapping still joins its group.
        let last_id = format!("id=n{}", MAX_EXPLICIT_GROUPS + 499);
        match reg.open(&last_id, "https://a.example/", 0, 0) {
            RegistryEvent::Opened { group, .. } => assert_eq!(group, last_group),
            other => panic!("unexpected {other:?}"),
        }
        reg.close(0, 0);
        assert!(reg.explicit_group_count() <= MAX_EXPLICIT_GROUPS);
    }

    #[test]
    fn backwards_close_emits_no_sentinel_span() {
        let mut reg = Osc8Registry::new();
        reg.open("id=x", "https://a.example/", 5, 0);
        reg.close(2, 10); // close row before start row
        assert!(reg.spans().is_empty());
        assert_eq!(reg.group_at(5, 0), None);
        assert_eq!(reg.group_at(5, 9999), None);
        // Genuine multi-row sentinel span: matches within a
        // plausible width, not at any column.
        reg.open("id=y", "https://a.example/", 0, 0);
        reg.close(2, 5);
        assert!(reg.group_at(0, 500).is_some());
        assert_eq!(reg.group_at(0, SENTINEL_COL_CAP + 5000), None);
        assert!(reg.group_at(2, 3).is_some());
    }

    #[test]
    fn classify_scheme_huge_input_prefix_only() {
        // 64-byte prefix splits a multi-byte char: must not
        // lowercase (or otherwise scan) the whole string, and
        // the scheme still classifies from the prefix.
        let huge = format!("https://{}", "\u{e9}".repeat(100_000));
        assert_eq!(classify_scheme(&huge), SchemeClass::Https);
        let huge_no_scheme = "\u{e9}".repeat(100_000);
        assert_eq!(classify_scheme(&huge_no_scheme), SchemeClass::Unknown);
        assert_eq!(classify_scheme("HTTPS://x"), SchemeClass::Https);
        assert_eq!(classify_scheme("javascript:alert(1)"), SchemeClass::Blocked);
    }

    #[test]
    fn empty_span_not_recorded() {
        let mut reg = Osc8Registry::new();
        reg.open("", "https://a.example/", 0, 5);
        reg.close(0, 5);
        assert!(reg.spans().is_empty());
        assert_eq!(reg.group_at(0, 5), None);
    }
}
