//! Outline navigation model: breadcrumb path for the current
//! page, active-section detection, section page spans, next /
//! previous section jumps, outline text search, and search-hit
//! grouping for the results panel.
//!
//! Honest scope: this works on the outline the scan layer could
//! read (see [`crate::scan`]); items whose destination did not
//! resolve (`page: None`) are listed and searchable but never
//! become the active section and are skipped by section jumps.
//! Search grouping segments the *extracted-text snippet* into
//! before/match/after for highlighting in the results list; it
//! does not invent on-page glyph rectangles, which the render
//! crate does not expose yet.

use crate::scan::OutlineItem;
use crate::search::SearchHit;
use std::collections::BTreeSet;

/// One flattened outline row with its ancestor path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineRow {
    pub title: String,
    pub page: Option<usize>,
    pub depth: usize,
    /// Titles from the root down to (and including) this item.
    pub path: Vec<String>,
    pub has_children: bool,
    /// Last page of this section (inclusive), when computable:
    /// the page before the next item at the same or shallower
    /// depth, or the document's last page.
    pub end_page: Option<usize>,
}

impl OutlineRow {
    pub fn page_span_label(&self) -> Option<String> {
        let start = self.page?.saturating_add(1);
        match self.end_page {
            Some(end) if end.saturating_add(1) > start => {
                Some(format!("pp. {start}–{}", end.saturating_add(1)))
            }
            _ => Some(format!("p. {start}")),
        }
    }
}

/// Flatten the outline depth-first, computing ancestor paths and
/// section end pages against `page_count`.
pub fn outline_rows(outline: &[OutlineItem], page_count: usize) -> Vec<OutlineRow> {
    fn walk(items: &[OutlineItem], path: &mut Vec<String>, out: &mut Vec<OutlineRow>) {
        for item in items {
            path.push(item.title.clone());
            out.push(OutlineRow {
                title: item.title.clone(),
                page: item.page,
                depth: item.depth,
                path: path.clone(),
                has_children: !item.children.is_empty(),
                end_page: None,
            });
            walk(&item.children, path, out);
            path.pop();
        }
    }
    let mut rows = Vec::new();
    walk(outline, &mut Vec::new(), &mut rows);
    // Section ends in one pass (scanning forward from
    // every row is quadratic on a deeply nested outline):
    // a resolved row closes every still-open section at
    // its depth or deeper, since it is the first resolved
    // peer/ancestor for each of them. Unresolved rows
    // close nothing. Ends clamp to the document's last
    // page: a next destination outside the document must
    // not stretch a section past the end.
    let last_page = page_count.saturating_sub(1);
    let mut open: std::collections::BTreeMap<usize, Vec<usize>> = std::collections::BTreeMap::new();
    for i in 0..rows.len() {
        let Some(page) = rows[i].page else { continue };
        let depth = rows[i].depth;
        let closing: Vec<usize> = open.range(depth..).map(|(d, _)| *d).collect();
        for d in closing {
            if let Some(indices) = open.remove(&d) {
                for idx in indices {
                    let start = rows[idx].page.unwrap_or(0);
                    rows[idx].end_page =
                        Some(page.saturating_sub(1).clamp(start, last_page.max(start)));
                }
            }
        }
        if page < page_count {
            open.entry(depth).or_default().push(i);
        }
        // Destination outside the document: no span to
        // claim (end_page stays None, like unresolved),
        // but it still closes earlier sections above.
    }
    for indices in open.into_values() {
        for idx in indices {
            rows[idx].end_page = Some(last_page);
        }
    }
    rows
}

/// The deepest outline row whose section contains `page`:
/// the last row (in document order) starting at or before it,
/// preferring greater depth on ties. `None` before the first
/// bookmark or when the outline is empty/unresolved.
pub fn active_row<'a>(rows: &'a [OutlineRow], page: usize) -> Option<&'a OutlineRow> {
    // Prefer a section that actually contains the page: a
    // child section that already ended must not shadow its
    // still-open parent in the breadcrumb. Rows with no
    // known end count as containing; if no row contains
    // the page (forged ends), fall back to the last row
    // starting at or before it.
    let mut best: Option<&OutlineRow> = None;
    let mut best_containing = false;
    for row in rows {
        let Some(start) = row.page else { continue };
        if start > page {
            continue;
        }
        let containing = row.end_page.is_none_or(|end| end >= page);
        let better = match best {
            None => true,
            Some(b) => {
                if containing != best_containing {
                    containing
                } else {
                    let b_start = b.page.unwrap_or(0);
                    start > b_start || (start == b_start && row.depth >= b.depth)
                }
            }
        };
        if better {
            best = Some(row);
            best_containing = containing;
        }
    }
    best
}

/// `Chapter 2 › Methods › Setup` for the status/breadcrumb bar.
pub fn breadcrumb(rows: &[OutlineRow], page: usize) -> Option<String> {
    active_row(rows, page).map(|r| r.path.join(" › "))
}

/// Progress through the active section: `(pages_in, section_pages)`,
/// 1-based. `None` when there is no active section.
pub fn section_progress(rows: &[OutlineRow], page: usize) -> Option<(usize, usize)> {
    let row = active_row(rows, page)?;
    let start = row.page?;
    let end = row.end_page.unwrap_or(start).max(start);
    // A page past the section end (stale/forged rows)
    // clamps to the end instead of reporting progress
    // beyond the section length.
    let page = page.clamp(start, end);
    Some((
        page.saturating_sub(start).saturating_add(1),
        end.saturating_sub(start).saturating_add(1),
    ))
}

/// Start page of the next section after `page` (strictly greater),
/// for Ctrl+Down-style section jumps. Unresolved items skipped.
pub fn next_section_page(rows: &[OutlineRow], page: usize) -> Option<usize> {
    rows.iter()
        .filter_map(|r| r.page)
        .filter(|p| *p > page)
        .min()
}

/// Start page of the section before the one containing `page`:
/// if `page` is mid-section, that section's start; if exactly at
/// a section start, the previous section's start.
pub fn prev_section_page(rows: &[OutlineRow], page: usize) -> Option<usize> {
    let mut starts: Vec<usize> = rows.iter().filter_map(|r| r.page).collect();
    starts.sort_unstable();
    starts.dedup();
    starts.into_iter().filter(|p| *p < page).max()
}

/// Case-insensitive substring search over outline titles; returns
/// rows with their full path so same-named sections stay distinct.
pub fn search_outline<'a>(rows: &'a [OutlineRow], query: &str) -> Vec<&'a OutlineRow> {
    // Same case folding as document search (ß -> ss,
    // ligatures, final sigma): "strasse" must find a
    // "Straße" section, not only in page text.
    let query = query.trim();
    if query.is_empty() {
        return Vec::new();
    }
    let options = crate::search::SearchOptions::default();
    let (needle, _) = crate::search::normalize_mapped(query, options);
    rows.iter()
        .filter(|r| {
            let (hay, _) = crate::search::normalize_mapped(&r.title, options);
            let mut found = false;
            crate::search::for_each_match(&hay, &needle, &mut |_| {
                found = true;
                false
            });
            found
        })
        .collect()
}

/// Rows visible when some parents are collapsed. `collapsed`
/// holds paths (joined with `\u{1f}`) of collapsed rows; a row is
/// hidden when any ancestor path is collapsed.
pub fn visible_rows<'a>(
    rows: &'a [OutlineRow],
    collapsed: &BTreeSet<String>,
) -> Vec<&'a OutlineRow> {
    rows.iter()
        .filter(|row| {
            // Build ancestor keys incrementally: joining
            // every prefix from scratch is quadratic in
            // path depth and title length.
            let mut key = String::new();
            for (n, title) in row.path.iter().enumerate() {
                if n + 1 >= row.path.len() {
                    break;
                }
                if n > 0 {
                    key.push('\u{1f}');
                }
                push_escaped_title(&mut key, title);
                if collapsed.contains(&key) {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Escape the separator (and the escape char) inside a
/// title so a title containing `\u{1f}` cannot forge the
/// collapse key of a deeper ancestor path.
fn push_escaped_title(key: &mut String, title: &str) {
    for c in title.chars() {
        match c {
            '\\' => key.push_str("\\\\"),
            '\u{1f}' => key.push_str("\\u{1f}"),
            _ => key.push(c),
        }
    }
}

pub fn collapse_key(row: &OutlineRow) -> String {
    let mut key = String::new();
    for (n, title) in row.path.iter().enumerate() {
        if n > 0 {
            key.push('\u{1f}');
        }
        push_escaped_title(&mut key, title);
    }
    key
}

/// Search hits grouped by page for the results panel, pages in
/// ascending order, hits in document order within a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HitGroup {
    pub page: usize,
    /// Indices into the original hits slice.
    pub hit_indices: Vec<usize>,
}

pub fn group_hits_by_page(hits: &[SearchHit]) -> Vec<HitGroup> {
    // BTreeMap: linear-scan grouping is quadratic when
    // hits span many pages; map order is the sorted-page
    // order the panel wants, indices stay in hit order.
    let mut by_page: std::collections::BTreeMap<usize, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (i, hit) in hits.iter().enumerate() {
        by_page.entry(hit.page).or_default().push(i);
    }
    by_page
        .into_iter()
        .map(|(page, hit_indices)| HitGroup { page, hit_indices })
        .collect()
}

/// Split a hit snippet into (before, matched, after) for
/// highlighted rendering in the results list. The match is found
/// case-insensitively when `case_sensitive` is false; when it
/// cannot be located verbatim (whitespace-collapsed extraction),
/// the whole snippet is `before` and the match segment is empty —
/// never a fabricated highlight.
pub fn highlight_segments(
    snippet: &str,
    query: &str,
    case_sensitive: bool,
) -> (String, String, String) {
    let query = query.trim();
    if query.is_empty() {
        return (snippet.to_string(), String::new(), String::new());
    }
    // Normalise both sides with document search's exact
    // folding (lowercase expansion İ -> i + combining dot,
    // ß/ẞ -> ss, ligatures, final sigma) and KMP-scan the
    // normalised sequence, mapping the match back to whole
    // original chars. Highlighting with plain lowercase
    // reported no match for hits search itself found
    // ("strasse" in "Straße"). Linear, where a per-position
    // rescan was quadratic on a cap-length query.
    let orig: Vec<char> = snippet.chars().collect();
    let options = crate::search::SearchOptions {
        case_sensitive,
        whole_word: false,
    };
    let (hay, map) = crate::search::normalize_mapped(snippet, options);
    let (needle, _) = crate::search::normalize_mapped(query, options);
    if needle.is_empty() || needle.len() > hay.len() {
        return (snippet.to_string(), String::new(), String::new());
    }
    // KMP failure table.
    let mut fail = vec![0usize; needle.len()];
    let mut k = 0usize;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = fail[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        fail[i] = k;
    }
    let mut k = 0usize;
    for (i, c) in hay.iter().enumerate() {
        while k > 0 && *c != needle[k] {
            k = fail[k - 1];
        }
        if *c == needle[k] {
            k += 1;
        }
        if k == needle.len() {
            let start = map[i + 1 - needle.len()];
            let end = map[i] + 1;
            return (
                orig[..start].iter().collect(),
                orig[start..end].iter().collect(),
                orig[end..].iter().collect(),
            );
        }
    }
    (snippet.to_string(), String::new(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{find_all, SearchOptions};

    fn item(
        title: &str,
        page: Option<usize>,
        depth: usize,
        children: Vec<OutlineItem>,
    ) -> OutlineItem {
        OutlineItem {
            title: title.into(),
            page,
            depth,
            children,
        }
    }

    fn outline() -> Vec<OutlineItem> {
        vec![
            item("Welcome", Some(0), 0, vec![]),
            item(
                "Guide",
                Some(1),
                0,
                vec![
                    item("Setup", Some(1), 1, vec![]),
                    item("Advanced", Some(4), 1, vec![]),
                    item("Named dest", None, 1, vec![]),
                ],
            ),
            item("Appendix", Some(7), 0, vec![]),
        ]
    }

    #[test]
    fn rows_paths_spans_and_breadcrumb() {
        let rows = outline_rows(&outline(), 10);
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[2].path, vec!["Guide", "Setup"]);
        assert_eq!(rows[1].end_page, Some(6), "Guide ends before Appendix");
        assert_eq!(rows[2].end_page, Some(3), "Setup ends before Advanced");
        assert_eq!(rows[5].end_page, Some(9), "Appendix runs to doc end");
        assert_eq!(rows[1].page_span_label().as_deref(), Some("pp. 2–7"));
        assert_eq!(breadcrumb(&rows, 0).as_deref(), Some("Welcome"));
        assert_eq!(breadcrumb(&rows, 2).as_deref(), Some("Guide › Setup"));
        assert_eq!(breadcrumb(&rows, 5).as_deref(), Some("Guide › Advanced"));
        assert_eq!(section_progress(&rows, 5), Some((2, 3)));
    }

    #[test]
    fn section_jumps_skip_unresolved() {
        let rows = outline_rows(&outline(), 10);
        assert_eq!(next_section_page(&rows, 0), Some(1));
        assert_eq!(next_section_page(&rows, 1), Some(4));
        assert_eq!(next_section_page(&rows, 9), None);
        assert_eq!(
            prev_section_page(&rows, 5),
            Some(4),
            "mid-section: its start"
        );
        assert_eq!(prev_section_page(&rows, 4), Some(1), "at start: previous");
        assert_eq!(prev_section_page(&rows, 0), None);
        assert_eq!(search_outline(&rows, "setup").len(), 1);
        assert_eq!(search_outline(&rows, "  ").len(), 0);
    }

    #[test]
    fn collapsed_parents_hide_children() {
        let rows = outline_rows(&outline(), 10);
        let mut collapsed = BTreeSet::new();
        collapsed.insert(collapse_key(&rows[1])); // Guide
        let visible: Vec<&str> = visible_rows(&rows, &collapsed)
            .iter()
            .map(|r| r.title.as_str())
            .collect();
        assert_eq!(visible, vec!["Welcome", "Guide", "Appendix"]);
    }

    #[test]
    fn hit_grouping_and_highlight_segments() {
        let pages = vec![
            "Crabby PDF reader".to_string(),
            "nothing here".to_string(),
            "crabby again, Crabby twice".to_string(),
        ];
        let hits = find_all(&pages, "crabby", SearchOptions::default());
        let groups = group_hits_by_page(&hits);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].page, 0);
        assert_eq!(groups[1].hit_indices.len(), 2);
        let (before, matched, after) = highlight_segments("the Crabby suite", "crabby", false);
        assert_eq!(
            (before.as_str(), matched.as_str(), after.as_str()),
            ("the ", "Crabby", " suite")
        );
        // No verbatim match: no fabricated highlight.
        let (before, matched, _) = highlight_segments("line one two", "one  two", false);
        assert_eq!(before, "line one two");
        assert!(matched.is_empty());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    fn row(page: Option<usize>, end: Option<usize>) -> OutlineRow {
        OutlineRow {
            title: "T".into(),
            page,
            depth: 0,
            path: vec!["T".into()],
            has_children: false,
            end_page: end,
        }
    }
    #[test]
    fn proof2_forged_pages_do_not_panic_or_overclaim() {
        assert!(row(Some(usize::MAX), Some(usize::MAX))
            .page_span_label()
            .is_some());
        assert_eq!(
            section_progress(&[row(Some(2), Some(4))], 100),
            Some((3, 3))
        );
        let item = OutlineItem {
            title: "X".into(),
            page: Some(50),
            depth: 0,
            children: Vec::new(),
        };
        assert_eq!(outline_rows(&[item], 10)[0].end_page, None);
        let item = OutlineItem {
            title: "X".into(),
            page: Some(0),
            depth: 0,
            children: Vec::new(),
        };
        assert_eq!(outline_rows(&[item], 0)[0].end_page, None);
    }
    #[test]
    fn proof2_group_hits_many_pages() {
        let hits: Vec<SearchHit> = (0..5000)
            .rev()
            .map(|p| SearchHit {
                page: p,
                offset: 0,
                len: 1,
                snippet: String::new(),
            })
            .collect();
        let groups = group_hits_by_page(&hits);
        assert_eq!(groups.len(), 5000);
        assert_eq!(groups[0].page, 0);
        assert_eq!(groups[4999].page, 4999);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    fn item(title: &str, page: Option<usize>, depth: usize) -> OutlineItem {
        OutlineItem {
            title: title.into(),
            page,
            depth,
            children: Vec::new(),
        }
    }
    #[test]
    fn proof14_section_end_never_past_document_end() {
        // Next section destination outside the document
        // must not stretch this section past the last page.
        let rows = outline_rows(&[item("A", Some(0), 0), item("B", Some(50), 0)], 10);
        assert_eq!(rows[0].end_page, Some(9));
        assert_eq!(rows[0].page_span_label().as_deref(), Some("pp. 1–10"));
        // Unresolved peer does not end a section; the
        // resolved ancestor after it does.
        let rows = outline_rows(
            &[
                item("A", Some(0), 1),
                item("B", None, 1),
                item("C", Some(4), 0),
            ],
            10,
        );
        assert_eq!(rows[0].end_page, Some(3));
        // Deeply nested rows all end before the closing peer.
        let mut outline: Vec<OutlineItem> = (0..2000).map(|i| item("N", Some(0), i)).collect();
        outline.push(item("End", Some(5), 0));
        let rows = outline_rows(&outline, 10);
        assert!(rows[..2000].iter().all(|r| r.end_page == Some(4)));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    fn row(title: &str, page: usize, depth: usize, end: Option<usize>) -> OutlineRow {
        OutlineRow {
            title: title.into(),
            page: Some(page),
            depth,
            path: vec![title.into()],
            has_children: false,
            end_page: end,
        }
    }
    #[test]
    fn proof17_active_row_prefers_containing_section() {
        // Child section ended at p.3; p.5 is inside the
        // parent, so the breadcrumb must not claim the child.
        let rows = vec![row("Parent", 0, 0, Some(9)), row("Child", 2, 1, Some(3))];
        assert_eq!(
            active_row(&rows, 5).map(|r| r.title.as_str()),
            Some("Parent")
        );
        assert_eq!(
            active_row(&rows, 3).map(|r| r.title.as_str()),
            Some("Child")
        );
        assert_eq!(section_progress(&rows, 5), Some((6, 10)));
    }
    #[test]
    fn proof17_highlight_lowercase_expansion_matches_search() {
        // Search matches "i" inside İ (lowercase expansion);
        // highlight must segment the same character, not
        // report no verbatim match.
        let (before, matched, after) = highlight_segments("xİy", "i", false);
        assert_eq!(
            (before.as_str(), matched.as_str(), after.as_str()),
            ("x", "İ", "y")
        );
        let (_, matched, _) = highlight_segments("xİy", "i\u{307}", false);
        assert_eq!(matched, "İ");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    fn row(path: &[&str]) -> OutlineRow {
        OutlineRow {
            title: path.last().unwrap().to_string(),
            page: Some(0),
            depth: path.len() - 1,
            path: path.iter().map(|s| s.to_string()).collect(),
            has_children: false,
            end_page: None,
        }
    }
    #[test]
    fn proof21_collapse_key_separator_in_title_cannot_forge_ancestor() {
        // A title containing the \u{1f} join separator forged
        // the collapse key of a two-level ancestor path, so
        // collapsing A>B also hid an unrelated section.
        let parent = row(&["A", "B"]);
        let child = row(&["A", "B", "C"]);
        let forged = row(&["A\u{1f}B", "X"]);
        let rows = vec![parent.clone(), child, forged];
        let mut collapsed = BTreeSet::new();
        collapsed.insert(collapse_key(&parent));
        let visible: Vec<&str> = visible_rows(&rows, &collapsed)
            .iter()
            .map(|r| r.title.as_str())
            .collect();
        assert_eq!(visible, vec!["B", "X"]);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_highlight_folds_sharp_s_like_search() {
        // Owed from proof21: search finds "strasse" in
        // "Straße" (ß folds to ss); the snippet highlight
        // must segment the same match, not report none.
        let (before, matched, after) = highlight_segments("Die Straße ist lang", "strasse", false);
        assert_eq!(
            (before.as_str(), matched.as_str(), after.as_str()),
            ("Die ", "Straße", " ist lang")
        );
        // And the reverse: query ß against an ss snippet.
        let (_, matched, _) = highlight_segments("Die Strasse", "straße", false);
        assert_eq!(matched, "Strasse");
        // Ligatures and final sigma fold the same way.
        let (_, matched, _) = highlight_segments("a ﬁle", "file", false);
        assert_eq!(matched, "ﬁle");
        let (_, matched, _) = highlight_segments("Σίσυφος", "σίσυφοσ", false);
        assert_eq!(matched, "Σίσυφος");
        // Case-sensitive search does not fold.
        let (_, matched, _) = highlight_segments("Die Straße", "strasse", true);
        assert!(matched.is_empty());
    }
    #[test]
    fn proof24_outline_search_folds_sharp_s() {
        let rows = outline_rows(
            &[OutlineItem {
                title: "Die Straße".into(),
                page: Some(0),
                depth: 0,
                children: Vec::new(),
            }],
            1,
        );
        assert_eq!(search_outline(&rows, "strasse").len(), 1);
        assert_eq!(search_outline(&rows, "STRASSE").len(), 1);
    }
}

#[cfg(test)]
mod hostile_outline_tests {
    use super::*;
    use crate::scan::{decode_pdf_string, scan};

    /// Minimal uncompressed PDF 1.4 builder with valid xref table.
    /// Objects are 1-indexed (`objects[0]` is object `1 0 obj`).
    fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::from(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".as_slice());
        let mut offsets = Vec::with_capacity(objects.len());
        for (idx, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_offset = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for off in offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    fn base_catalog() -> Vec<Vec<u8>> {
        vec![
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ]
    }

    #[test]
    fn outline_self_reference_next_and_first_terminate() {
        // Self-referencing /Next on object 5.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 1 >>".to_vec());
        objects
            .push(b"<< /Title (SelfNext) /Parent 4 0 R /Next 5 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 1);
        assert_eq!(s.outline[0].title, "SelfNext");
        assert!(!s.complete);
        assert!(
            s.error
                .as_deref()
                .is_some_and(|e| e.contains("revisits object 5")),
            "unexpected error: {:?}",
            s.error
        );
        let rows = outline_rows(&s.outline, s.page_objects.len());
        assert_eq!(rows.len(), 1);

        // Self-referencing /First on object 5.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 1 >>".to_vec());
        objects.push(
            b"<< /Title (SelfFirst) /Parent 4 0 R /First 5 0 R /Dest [3 0 R /Fit] >>".to_vec(),
        );
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 1);
        assert!(s.outline[0].children.is_empty());
        assert!(!s.complete);
        assert!(
            s.error
                .as_deref()
                .is_some_and(|e| e.contains("revisits object 5")),
            "unexpected error: {:?}",
            s.error
        );
    }

    #[test]
    fn outline_next_child_parent_and_shared_node_cycles_terminate() {
        // 2-node /Next cycle: 5 -> 6 -> 5.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 2 >>".to_vec());
        objects.push(b"<< /Title (A) /Parent 4 0 R /Next 6 0 R /Dest [3 0 R /Fit] >>".to_vec());
        objects.push(b"<< /Title (B) /Parent 4 0 R /Next 5 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 2);
        assert_eq!(s.outline[0].title, "A");
        assert_eq!(s.outline[1].title, "B");
        assert!(!s.complete);
        assert!(s
            .error
            .as_deref()
            .is_some_and(|e| e.contains("revisits object 5")));

        // Child /First points back to parent: 5 -> First 6 -> First 5.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 2 >>".to_vec());
        objects
            .push(b"<< /Title (Parent) /Parent 4 0 R /First 6 0 R /Dest [3 0 R /Fit] >>".to_vec());
        objects
            .push(b"<< /Title (Child) /Parent 5 0 R /First 5 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 1);
        assert_eq!(s.outline[0].children.len(), 1);
        assert!(s.outline[0].children[0].children.is_empty());
        assert!(!s.complete);
        assert!(s
            .error
            .as_deref()
            .is_some_and(|e| e.contains("revisits object 5")));

        // Shared DAG node: both 5 and 6 list 7 as /First.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 3 >>".to_vec());
        objects.push(
            b"<< /Title (Left) /Parent 4 0 R /First 7 0 R /Next 6 0 R /Dest [3 0 R /Fit] >>"
                .to_vec(),
        );
        objects
            .push(b"<< /Title (Right) /Parent 4 0 R /First 7 0 R /Dest [3 0 R /Fit] >>".to_vec());
        objects.push(b"<< /Title (Shared) /Parent 5 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let s = scan(&build_pdf(&objects));
        let mut flat = Vec::new();
        OutlineItem::flatten(&s.outline, &mut flat);
        assert_eq!(flat.len(), 3);
        assert!(!s.complete);
        assert!(s
            .error
            .as_deref()
            .is_some_and(|e| e.contains("revisits object 7")));
    }

    #[test]
    fn outline_depth_and_sibling_count_caps_are_enforced() {
        // Depth cap: walk_outline stops when depth > 16 (keeps levels 0..=16 = 17 items).
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 22 >>".to_vec());
        for i in 0..22u32 {
            let num = 5 + i;
            let first = if i < 21 {
                format!(" /First {} 0 R", num + 1)
            } else {
                String::new()
            };
            objects.push(
                format!("<< /Title (D{i}) /Parent 4 0 R /Dest [3 0 R /Fit]{first} >>").into_bytes(),
            );
        }
        let s = scan(&build_pdf(&objects));
        let mut flat = Vec::new();
        OutlineItem::flatten(&s.outline, &mut flat);
        assert_eq!(flat.len(), 17, "expected depths 0..=16 retained");
        assert_eq!(flat.last().map(|o| o.depth), Some(16));
        assert!(!s.complete);
        assert!(s
            .error
            .as_deref()
            .is_some_and(|e| e.contains("deeper than 16 levels")));

        // Sibling count cap: walk_outline breaks when items.len() > 4096 (keeps 4097 entries).
        let total = 4120u32;
        let mut objects = base_catalog();
        objects.push(format!("<< /Type /Outlines /First 5 0 R /Count {total} >>").into_bytes());
        for i in 0..total {
            let num = 5 + i;
            let next = if i + 1 < total {
                format!(" /Next {} 0 R", num + 1)
            } else {
                String::new()
            };
            objects.push(format!("<< /Title (S{i}) /Parent 4 0 R{next} >>").into_bytes());
        }
        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 4097, "expected >4096 cap at 4097 items");
        assert!(!s.complete);
        assert!(s
            .error
            .as_deref()
            .is_some_and(|e| e.contains("more than 4096 entries")));
    }

    #[test]
    fn outline_dangling_destinations_and_missing_refs() {
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 4 >>".to_vec());
        objects.push(
            b"<< /Title (BadPageRef) /Parent 4 0 R /Dest [999 0 R /Fit] /Next 6 0 R >>".to_vec(),
        );
        objects.push(
            b"<< /Title (MissingNamed) /Parent 4 0 R /Dest /NoSuchDest /Next 7 0 R >>".to_vec(),
        );
        objects.push(
            b"<< /Title (BadGoTo) /Parent 4 0 R /A << /S /GoTo /D [999 0 R /Fit] >> /Next 8 0 R >>"
                .to_vec(),
        );
        objects.push(
            b"<< /Title (MissingChild) /Parent 4 0 R /First 998 0 R /Next 997 0 R >>".to_vec(),
        );

        let s = scan(&build_pdf(&objects));
        assert_eq!(s.outline.len(), 4);
        assert!(s.outline.iter().all(|item| item.page.is_none()));
        assert!(!s.complete);
        let err = s.error.as_deref().unwrap_or("");
        assert!(err.contains("object 998 is missing"), "err: {err:?}");
        assert!(err.contains("object 997 is missing"), "err: {err:?}");

        let rows = outline_rows(&s.outline, s.page_objects.len());
        assert_eq!(rows.len(), 4);
        assert_eq!(active_row(&rows, 0), None);
        assert_eq!(next_section_page(&rows, 0), None);
        assert_eq!(prev_section_page(&rows, 0), None);
        assert_eq!(search_outline(&rows, "BadGoTo").len(), 1);
    }

    #[test]
    fn outline_title_decoding_pdfdoc_utf16be_and_raw_bytes() {
        // UTF-16BE with BOM (Latin-1 + CJK + surrogate pair emoji).
        let utf16_cafe = [0xfe, 0xff, 0x00, b'C', 0x00, b'a', 0x00, b'f', 0x00, 0xe9];
        assert_eq!(decode_pdf_string(&utf16_cafe), "Café");

        let utf16_cjk = [0xfe, 0xff, 0x65, 0xe5, 0x67, 0x2c, 0x8a, 0x9e];
        assert_eq!(decode_pdf_string(&utf16_cjk), "日本語");

        // Odd trailing byte and lone high surrogate do not panic.
        assert_eq!(decode_pdf_string(&[0xfe, 0xff, 0x00, b'A', 0x00]), "A");
        assert_eq!(decode_pdf_string(&[0xfe, 0xff, 0xd8, 0x00]), "\u{fffd}");

        // PDFDocEncoding / WinAnsi punctuation range.
        let win_ansi = [
            0x91, b'q', 0x92, b' ', 0x93, b'x', 0x94, b' ', 0x96, b' ', 0x97,
        ];
        assert_eq!(decode_pdf_string(&win_ansi), "‘q’ “x” – —");

        // High raw byte (non-UTF-8 in isolation) decodes cleanly as Latin-1 char.
        assert_eq!(decode_pdf_string(&[0xff, 0xfe, b'Z']), "\u{ff}\u{fe}Z");

        // End-to-end through outline scan + outline_nav search.
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 3 >>".to_vec());
        objects.push(
            b"<< /Title <FEFF00430061006600E9> /Parent 4 0 R /Dest [3 0 R /Fit] /Next 6 0 R >>"
                .to_vec(),
        );
        objects.push(
            b"<< /Title <93436861707465722031942097205365747570> /Parent 4 0 R /Dest [3 0 R /Fit] /Next 7 0 R >>"
                .to_vec(),
        );
        objects.push(b"<< /Title (\xff\xfeRawTitle) /Parent 4 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let s = scan(&build_pdf(&objects));
        assert!(s.complete, "unexpected error: {:?}", s.error);
        assert_eq!(s.outline.len(), 3);
        assert_eq!(s.outline[0].title, "Café");
        assert_eq!(s.outline[1].title, "“Chapter 1” — Setup");
        assert!(s.outline[2].title.ends_with("RawTitle"));

        let rows = outline_rows(&s.outline, s.page_objects.len());
        assert_eq!(search_outline(&rows, "café").len(), 1);
        assert_eq!(search_outline(&rows, "setup").len(), 1);
    }

    #[test]
    fn outline_pdf_truncation_sweep_never_panics() {
        let mut objects = base_catalog();
        objects.push(b"<< /Type /Outlines /First 5 0 R /Count 2 >>".to_vec());
        objects.push(
            b"<< /Title <FEFF00480065006C006C006F> /Parent 4 0 R /First 6 0 R /Dest [3 0 R /Fit] >>"
                .to_vec(),
        );
        objects.push(b"<< /Title (Nested) /Parent 5 0 R /Dest [3 0 R /Fit] >>".to_vec());
        let pdf = build_pdf(&objects);
        for len in 0..=pdf.len() {
            let s = scan(&pdf[..len]);
            let rows = outline_rows(&s.outline, s.page_objects.len());
            let _ = active_row(&rows, 0);
            let _ = breadcrumb(&rows, 0);
            let _ = next_section_page(&rows, 0);
            let _ = prev_section_page(&rows, 0);
            let _ = search_outline(&rows, "hello");
        }
    }
}
