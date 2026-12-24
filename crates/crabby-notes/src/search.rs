//! Full-text search over the note store.
//!
//! An inverted index maps each token to per-note field counts
//! (title / tags / body). Queries are whitespace-separated terms
//! combined with AND; a term matches a token exactly or as a
//! prefix (`mark` finds `markdown`), `#tag` terms restrict to a
//! tag, `"quoted phrases"` require those exact tokens adjacent
//! (in order) in the title or body, and a leading `-` excludes a
//! term, phrase or tag (`-draft`, `-"rough draft"`, `-#wip`).
//! Field filters: `is:pinned`, `is:archived`, `is:unfiled`,
//! `has:attachment`, `has:image`, `has:checklist`,
//! `has:incomplete-checklist`, `has:link`,
//! `before:YYYY-MM-DD` / `after:YYYY-MM-DD` (on `updated_at`,
//! UTC day boundaries; `after:` is inclusive of that day,
//! `before:` exclusive), `created-before:` / `created-after:`,
//! `has:reminder`, `is:reminder-done`, `due-before:` /
//! `due-after:` (pending reminder due date),
//! (same, on `created_at`), `notebook:<name-or-id>` (name is
//! matched case-insensitively with spaces as `-`, so
//! `notebook:my-work` finds "My Work"), `tag:<tag>` (alias of
//! `#tag`), and `words:>N` / `words:>=N` / `words:<N` /
//! `words:<=N` / `words:=N` on the body word count, each
//! negatable with `-`. Unknown `key:value` tokens degrade to
//! plain terms, never to a guessed filter.
//! An unterminated quote treats the rest of the query as the
//! phrase. Case folding is Unicode lowercase plus the common
//! full-fold extras `ß` -> `ss` and final sigma `ς` -> `σ`, so
//! `strasse` finds `Straße` and `οδοσ` finds `ΟΔΟΣ`; accents are
//! not stripped (`cafe` does not find `café`). Ranking weights
//! title hits highest, then tags, then
//! body, with pinned and recently-updated notes breaking ties.
//! Trashed notes are never indexed; archived notes are indexed
//! but flagged so the UI can show them separately.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::markdown;
use crate::model::{Id, Note, Store};

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub note_id: Id,
    pub score: f64,
    pub archived: bool,
    /// Body excerpt centred on the first matching term.
    pub snippet: String,
}

#[derive(Default)]
struct FieldCounts {
    title: u32,
    tags: u32,
    body: u32,
}

#[derive(Default)]
pub struct SearchIndex {
    /// Ordered by token so a term's exact + prefix matches are
    /// one contiguous range, not a scan of the whole vocabulary
    /// (which made every term/exclusion O(vocabulary)).
    postings: BTreeMap<String, HashMap<Id, FieldCounts>>,
    /// Note metadata needed for ranking/snippets without borrowing
    /// the store during a query.
    meta: HashMap<Id, Meta>,
}

#[derive(Clone)]
struct Meta {
    pinned: bool,
    archived: bool,
    notebook_id: Option<Id>,
    has_attachment: bool,
    has_image: bool,
    has_checklist: bool,
    has_incomplete_checklist: bool,
    has_link: bool,
    created_at: i64,
    updated_at: i64,
    word_count: usize,
    reminder_at: Option<i64>,
    reminder_done: bool,
    reminder_repeating: bool,
    notebook_name: Option<String>,
    body_plain: String,
    tags: Vec<String>,
    /// Token streams kept for phrase (adjacency) matching.
    title_tokens: Vec<String>,
    body_tokens: Vec<String>,
}

/// A parsed search query (see module docs for the syntax).
/// Shared with the agent facade so its metadata-only search
/// speaks the same query language without touching bodies.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedQuery {
    pub terms: Vec<String>,
    pub phrases: Vec<Vec<String>>,
    pub tag_filters: Vec<String>,
    pub excluded_terms: Vec<String>,
    pub excluded_phrases: Vec<Vec<String>>,
    pub excluded_tags: Vec<String>,
    pub field_filters: Vec<FieldFilter>,
    pub excluded_field_filters: Vec<FieldFilter>,
}

/// Word-count comparison for `words:>N` style filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordCmp {
    Gt(usize),
    Ge(usize),
    Lt(usize),
    Le(usize),
    Eq(usize),
}

/// A structured field filter (`is:`/`has:`/dates/`notebook:`/
/// `words:`; see module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldFilter {
    Pinned,
    Archived,
    Unfiled,
    HasAttachment,
    HasImage,
    HasChecklist,
    HasIncompleteChecklist,
    HasLink,
    /// Pending reminder (`has:reminder`); done ones are
    /// `is:reminder-done`.
    HasReminder,
    ReminderDone,
    /// Pending repeating reminder (`is:reminder-repeating`).
    ReminderRepeating,
    /// Pending reminder due before / at-or-after this Unix
    /// second (UTC day start): `due-before:` / `due-after:`.
    DueBefore(i64),
    DueAfter(i64),
    /// `updated_at` before this Unix second (UTC day start).
    Before(i64),
    /// `updated_at` at/after this Unix second (UTC day start).
    After(i64),
    CreatedBefore(i64),
    CreatedAfter(i64),
    /// Notebook name (normalised: lowercase, spaces as `-`) or
    /// the notebook's numeric id as text.
    Notebook(String),
    Words(WordCmp),
}

impl FieldFilter {
    /// True when judging this filter needs body/attachment
    /// contents, so a metadata-only caller must not use it as
    /// an oracle in either polarity.
    pub fn is_body_derived(&self) -> bool {
        matches!(
            self,
            FieldFilter::HasAttachment
                | FieldFilter::HasImage
                | FieldFilter::HasChecklist
                | FieldFilter::HasIncompleteChecklist
                | FieldFilter::HasLink
                | FieldFilter::Words(_)
        )
    }
}

/// Everything a field filter can judge about one note. Shared
/// by the index and the agent facade's metadata-only search so
/// both speak exactly the same filter language.
#[derive(Clone, Copy, Debug, Default)]
pub struct FilterContext<'a> {
    pub pinned: bool,
    pub archived: bool,
    pub notebook_id: Option<Id>,
    pub notebook_name: Option<&'a str>,
    pub has_attachment: bool,
    pub has_image: bool,
    pub has_checklist: bool,
    pub has_incomplete_checklist: bool,
    pub has_link: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub word_count: usize,
    pub reminder_at: Option<i64>,
    pub reminder_done: bool,
    pub reminder_repeating: bool,
}

/// Append `ch` case-folded to `out`: Unicode lowercase, plus
/// the full-fold extras lowercase alone misses (`ß`/`ẞ` -> `ss`,
/// final sigma `ς` -> `σ`). Shared by tokenising and notebook
/// matching so index and query sides always agree.
pub(crate) fn push_folded(out: &mut String, ch: char) {
    for lower in ch.to_lowercase() {
        match lower {
            'ß' => out.push_str("ss"),
            'ς' => out.push('σ'),
            other => out.push(other),
        }
    }
}

/// Case-fold a whole string (see [`push_folded`]).
pub(crate) fn fold_case(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        push_folded(&mut out, ch);
    }
    out
}

/// Normalise a notebook name for `notebook:` matching.
pub fn normalize_notebook_name(name: &str) -> String {
    fold_case(name.trim())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
}

impl FieldFilter {
    pub fn matches(&self, ctx: &FilterContext) -> bool {
        match self {
            FieldFilter::Pinned => ctx.pinned,
            FieldFilter::Archived => ctx.archived,
            FieldFilter::Unfiled => ctx.notebook_id.is_none(),
            FieldFilter::HasAttachment => ctx.has_attachment,
            FieldFilter::HasImage => ctx.has_image,
            FieldFilter::HasChecklist => ctx.has_checklist,
            FieldFilter::HasIncompleteChecklist => ctx.has_incomplete_checklist,
            FieldFilter::HasLink => ctx.has_link,
            FieldFilter::HasReminder => ctx.reminder_at.is_some() && !ctx.reminder_done,
            FieldFilter::ReminderDone => ctx.reminder_at.is_some() && ctx.reminder_done,
            FieldFilter::ReminderRepeating => ctx.reminder_repeating && !ctx.reminder_done,
            FieldFilter::DueBefore(t) => {
                !ctx.reminder_done && ctx.reminder_at.is_some_and(|at| at < *t)
            }
            FieldFilter::DueAfter(t) => {
                !ctx.reminder_done && ctx.reminder_at.is_some_and(|at| at >= *t)
            }
            FieldFilter::Before(t) => ctx.updated_at < *t,
            FieldFilter::After(t) => ctx.updated_at >= *t,
            FieldFilter::CreatedBefore(t) => ctx.created_at < *t,
            FieldFilter::CreatedAfter(t) => ctx.created_at >= *t,
            FieldFilter::Notebook(want) => {
                ctx.notebook_id.is_some_and(|id| id.to_string() == *want)
                    || ctx
                        .notebook_name
                        .is_some_and(|name| normalize_notebook_name(name) == *want)
            }
            FieldFilter::Words(cmp) => match cmp {
                WordCmp::Gt(n) => ctx.word_count > *n,
                WordCmp::Ge(n) => ctx.word_count >= *n,
                WordCmp::Lt(n) => ctx.word_count < *n,
                WordCmp::Le(n) => ctx.word_count <= *n,
                WordCmp::Eq(n) => ctx.word_count == *n,
            },
        }
    }
}

/// `YYYY-MM-DD` -> Unix seconds at UTC day start, sane dates only.
fn parse_day(s: &str) -> Option<i64> {
    // Exact YYYY-MM-DD with a real calendar day (2023-02-31
    // degrades to plain terms, never a shifted filter).
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = &s[r];
        part.chars()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (y, m, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days_in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1970..=9999).contains(&y) || !(1..=days_in_month).contains(&day) {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400)
}

fn parse_field_filter(raw: &str) -> Option<FieldFilter> {
    let (key, value) = raw.split_once(':')?;
    let key = key.to_ascii_lowercase();
    // Notebook names fold Unicode-wide like the names they match
    // (`notebook:CAFÉ`, `notebook:STRASSE`); the other filters'
    // values are ASCII keywords/dates/digits.
    if key == "notebook" {
        let folded = fold_case(value);
        return (!folded.is_empty()).then_some(FieldFilter::Notebook(folded));
    }
    let value_lc = value.to_ascii_lowercase();
    match (key.as_str(), value_lc.as_str()) {
        ("is", "pinned") => Some(FieldFilter::Pinned),
        ("is", "archived") => Some(FieldFilter::Archived),
        ("is", "unfiled") => Some(FieldFilter::Unfiled),
        ("has", "attachment") => Some(FieldFilter::HasAttachment),
        ("has", "image") => Some(FieldFilter::HasImage),
        ("has", "checklist") => Some(FieldFilter::HasChecklist),
        ("has", "incomplete-checklist") => Some(FieldFilter::HasIncompleteChecklist),
        ("has", "link") => Some(FieldFilter::HasLink),
        ("has", "reminder") => Some(FieldFilter::HasReminder),
        ("is", "reminder-done") => Some(FieldFilter::ReminderDone),
        ("is", "reminder-repeating") => Some(FieldFilter::ReminderRepeating),
        ("due-before", v) => parse_day(v).map(FieldFilter::DueBefore),
        ("due-after", v) => parse_day(v).map(FieldFilter::DueAfter),
        ("before", v) => parse_day(v).map(FieldFilter::Before),
        ("after", v) => parse_day(v).map(FieldFilter::After),
        ("created-before", v) => parse_day(v).map(FieldFilter::CreatedBefore),
        ("created-after", v) => parse_day(v).map(FieldFilter::CreatedAfter),
        ("words", v) => {
            let (cmp, digits): (fn(usize) -> WordCmp, &str) = if let Some(d) = v.strip_prefix(">=")
            {
                (WordCmp::Ge, d)
            } else if let Some(d) = v.strip_prefix("<=") {
                (WordCmp::Le, d)
            } else if let Some(d) = v.strip_prefix('>') {
                (WordCmp::Gt, d)
            } else if let Some(d) = v.strip_prefix('<') {
                (WordCmp::Lt, d)
            } else if let Some(d) = v.strip_prefix('=') {
                (WordCmp::Eq, d)
            } else {
                return None;
            };
            // Bounded, digits only: words:>999999999999 is a
            // plain term, not an overflow trap.
            if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            digits
                .parse::<usize>()
                .ok()
                .map(|n| FieldFilter::Words(cmp(n)))
        }
        _ => None,
    }
}

impl ParsedQuery {
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
            && self.phrases.is_empty()
            && self.tag_filters.is_empty()
            && self.excluded_terms.is_empty()
            && self.excluded_phrases.is_empty()
            && self.excluded_tags.is_empty()
            && self.field_filters.is_empty()
            && self.excluded_field_filters.is_empty()
    }
}

/// Hostile-query bounds: each term scans the posting lists, so
/// an unbounded query (agent-supplied, or pasted) is a CPU
/// multiplier. Only the first [`MAX_QUERY_BYTES`] bytes and
/// [`MAX_QUERY_CLAUSES`] clauses are honoured; phrase length is
/// capped so phrase matching stays linear-ish in token count.
pub const MAX_QUERY_BYTES: usize = 8 * 1024;
pub const MAX_QUERY_CLAUSES: usize = 128;
const MAX_PHRASE_TOKENS: usize = 32;

fn clause_count(p: &ParsedQuery) -> usize {
    p.terms.len()
        + p.phrases.len()
        + p.tag_filters.len()
        + p.excluded_terms.len()
        + p.excluded_phrases.len()
        + p.excluded_tags.len()
        + p.field_filters.len()
        + p.excluded_field_filters.len()
}

/// Parse `query` into terms / phrases / tag filters / exclusions.
/// A one-token phrase degrades to a plain term; empty phrases and
/// a lone `-` are ignored. Input past the bounds above is ignored.
pub fn parse_query(query: &str) -> ParsedQuery {
    let query = if query.len() > MAX_QUERY_BYTES {
        let mut end = MAX_QUERY_BYTES;
        while !query.is_char_boundary(end) {
            end -= 1;
        }
        &query[..end]
    } else {
        query
    };
    let mut parsed = ParsedQuery::default();
    let chars: Vec<char> = query.chars().collect();
    let mut i = 0;
    while i < chars.len() && clause_count(&parsed) < MAX_QUERY_CLAUSES {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut excluded = false;
        if chars[i] == '-' && i + 1 < chars.len() && !chars[i + 1].is_whitespace() {
            excluded = true;
            i += 1;
        }
        if i < chars.len() && chars[i] == '"' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            let phrase: String = chars[start..i].iter().collect();
            if i < chars.len() {
                i += 1; // closing quote
            }
            let mut tokens = tokenize(&phrase);
            tokens.truncate(MAX_PHRASE_TOKENS);
            match tokens.len() {
                0 => {}
                1 if excluded => parsed.excluded_terms.push(tokens[0].clone()),
                1 => parsed.terms.push(tokens[0].clone()),
                _ if excluded => parsed.excluded_phrases.push(tokens),
                _ => parsed.phrases.push(tokens),
            }
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            if let Some(tag) = raw.strip_prefix('#') {
                let tag = crate::model::normalize_tag(tag);
                if !tag.is_empty() {
                    if excluded {
                        parsed.excluded_tags.push(tag);
                    } else {
                        parsed.tag_filters.push(tag);
                    }
                }
            } else if let Some(tag) = raw
                .split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("tag"))
                .map(|(_, v)| crate::model::normalize_tag(v))
                .filter(|t| !t.is_empty())
            {
                if excluded {
                    parsed.excluded_tags.push(tag);
                } else {
                    parsed.tag_filters.push(tag);
                }
            } else if let Some(filter) = parse_field_filter(&raw) {
                if excluded {
                    parsed.excluded_field_filters.push(filter);
                } else {
                    parsed.field_filters.push(filter);
                }
            } else {
                // One raw token can tokenise into many terms
                // (`a-a-a-...`); cap the expansion too.
                let room = MAX_QUERY_CLAUSES.saturating_sub(clause_count(&parsed));
                let mut tokens = tokenize(&raw);
                tokens.truncate(room);
                if excluded {
                    parsed.excluded_terms.extend(tokens);
                } else {
                    parsed.terms.extend(tokens);
                }
            }
        }
    }
    parsed
}

/// Count adjacent, in-order occurrences of `phrase` in `tokens`
/// (exact token match; overlapping occurrences each count).
/// Knuth-Morris-Pratt over the token stream: linear in the
/// token count even for a repetitive phrase over a repetitive
/// body, where comparing every window is O(tokens x phrase).
pub fn phrase_occurrences(tokens: &[String], phrase: &[String]) -> usize {
    if phrase.is_empty() || tokens.len() < phrase.len() {
        return 0;
    }
    // Prefix function: longest proper prefix of phrase[..=i]
    // that is also a suffix of it.
    let mut pi = vec![0usize; phrase.len()];
    let mut len = 0usize;
    for i in 1..phrase.len() {
        while len > 0 && phrase[i] != phrase[len] {
            len = pi[len - 1];
        }
        if phrase[i] == phrase[len] {
            len += 1;
        }
        pi[i] = len;
    }
    let mut count = 0usize;
    let mut matched = 0usize;
    for token in tokens {
        while matched > 0 && *token != phrase[matched] {
            matched = pi[matched - 1];
        }
        if *token == phrase[matched] {
            matched += 1;
        }
        if matched == phrase.len() {
            count += 1;
            matched = pi[matched - 1];
        }
    }
    count
}

/// Case-folded alphanumeric tokens (Unicode-aware, see
/// [`push_folded`]); `#tag` in body text tokenises to `tag`.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            push_folded(&mut cur, ch);
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

impl SearchIndex {
    pub fn build(store: &Store) -> Self {
        let mut index = Self::default();
        for note in &store.notes {
            index.upsert(note);
            // upsert alone cannot know the notebook's name;
            // build fills it so notebook:<name> filters work.
            if let (Some(meta), Some(nb)) = (
                index.meta.get_mut(&note.id),
                note.notebook_id.and_then(|id| store.notebook(id)),
            ) {
                meta.notebook_name = Some(nb.name.clone());
            }
        }
        index
    }

    /// Insert or replace one note (trashed notes are removed).
    /// A notebook name learned at `build` time survives an
    /// upsert of the same note in the same notebook (an edit
    /// must not silently break `notebook:<name>`); moving the
    /// note to another notebook clears it until the next build,
    /// since `upsert` alone cannot know the new name.
    pub fn upsert(&mut self, note: &Note) {
        let kept_notebook_name = self
            .meta
            .get(&note.id)
            .filter(|meta| meta.notebook_id == note.notebook_id)
            .and_then(|meta| meta.notebook_name.clone());
        self.remove(note.id);
        if note.trashed {
            return;
        }
        let body_plain = markdown::plain_text(&note.body);
        let title_tokens = tokenize(&note.title);
        let body_tokens = tokenize(&body_plain);
        for token in &title_tokens {
            self.postings
                .entry(token.clone())
                .or_default()
                .entry(note.id)
                .or_default()
                .title += 1;
        }
        for tag in &note.tags {
            for token in tokenize(tag) {
                self.postings
                    .entry(token)
                    .or_default()
                    .entry(note.id)
                    .or_default()
                    .tags += 1;
            }
        }
        for token in &body_tokens {
            self.postings
                .entry(token.clone())
                .or_default()
                .entry(note.id)
                .or_default()
                .body += 1;
        }
        self.meta.insert(
            note.id,
            Meta {
                pinned: note.pinned,
                archived: note.archived,
                notebook_id: note.notebook_id,
                has_attachment: !note.attachments.is_empty(),
                has_image: note.attachments.iter().any(|a| a.is_image()),
                has_checklist: note.checklist_progress().1 > 0,
                has_incomplete_checklist: {
                    let (done, total) = note.checklist_progress();
                    total > 0 && done < total
                },
                has_link: !crate::links::parse_wiki_links(&note.body).is_empty(),
                created_at: note.created_at,
                updated_at: note.updated_at,
                word_count: note.word_count(),
                reminder_at: note.reminder.map(|r| r.at),
                reminder_done: note.reminder.is_some_and(|r| r.done),
                reminder_repeating: note.reminder.is_some_and(|r| r.is_repeating()),
                notebook_name: kept_notebook_name,
                body_plain,
                tags: note.tags.clone(),
                title_tokens,
                body_tokens,
            },
        );
    }

    pub fn remove(&mut self, note_id: Id) {
        let Some(meta) = self.meta.remove(&note_id) else {
            return;
        };
        // Drop only this note's own tokens. Retaining over the
        // whole vocabulary made `build` (one upsert per note)
        // and every edit quadratic in vocabulary size.
        let mut own: HashSet<&str> = HashSet::new();
        own.extend(meta.title_tokens.iter().map(String::as_str));
        own.extend(meta.body_tokens.iter().map(String::as_str));
        let tag_tokens: Vec<Vec<String>> = meta.tags.iter().map(|t| tokenize(t)).collect();
        own.extend(
            tag_tokens
                .iter()
                .flat_map(|tokens| tokens.iter().map(String::as_str)),
        );
        for token in own {
            if let Some(notes) = self.postings.get_mut(token) {
                notes.remove(&note_id);
                if notes.is_empty() {
                    self.postings.remove(token);
                }
            }
        }
    }

    /// Postings for `term` exactly and by prefix: one contiguous
    /// range of the ordered token map.
    fn prefix_postings<'a>(
        &'a self,
        term: &'a str,
    ) -> impl Iterator<Item = (&'a String, &'a HashMap<Id, FieldCounts>)> + 'a {
        self.postings
            .range(term.to_string()..)
            .take_while(move |(token, _)| token.starts_with(term))
    }

    pub fn len(&self) -> usize {
        self.meta.len()
    }

    pub fn is_empty(&self) -> bool {
        self.meta.is_empty()
    }

    /// Run a query. Empty query returns no hits (the UI shows the
    /// current view instead). Results are best-first. A query of
    /// only exclusions (or only tag filters) starts from every
    /// indexed note and filters.
    pub fn search(&self, query: &str) -> Vec<Hit> {
        let parsed = parse_query(query);
        if parsed.is_empty() {
            return Vec::new();
        }
        let terms = &parsed.terms;

        // Score every candidate, requiring all terms to match (AND).
        let mut scores: HashMap<Id, f64> = HashMap::new();
        let mut matched_terms: HashMap<Id, usize> = HashMap::new();
        for term in terms {
            let mut per_note: HashMap<Id, f64> = HashMap::new();
            for (token, notes) in self.prefix_postings(term) {
                let exact = token == term;
                // Prefix matches count for less than exact ones.
                let factor = if exact { 1.0 } else { 0.5 };
                for (id, counts) in notes {
                    let field_score = counts.title as f64 * 5.0
                        + counts.tags as f64 * 4.0
                        + (counts.body as f64).min(8.0);
                    *per_note.entry(*id).or_default() += field_score * factor;
                }
            }
            for (id, score) in per_note {
                *scores.entry(id).or_default() += score;
                *matched_terms.entry(id).or_default() += 1;
            }
        }

        // Notes an excluded term touches (exact or prefix, any
        // field) are out, however well they otherwise score.
        let mut excluded_ids: HashSet<Id> = Default::default();
        for term in &parsed.excluded_terms {
            for (_, notes) in self.prefix_postings(term) {
                excluded_ids.extend(notes.keys().copied());
            }
        }

        let candidates: Vec<Id> = if terms.is_empty() && !parsed.phrases.is_empty() {
            // Phrase-only query: a matching note carries every
            // phrase token in its title/tags/body postings, so
            // intersect those instead of phrase-scanning every
            // indexed note. (Tags make this a superset; the
            // adjacency check below still decides.)
            let phrase = &parsed.phrases[0];
            let mut sets: Vec<&HashMap<Id, FieldCounts>> = Vec::with_capacity(phrase.len());
            for token in phrase {
                match self.postings.get(token) {
                    Some(notes) => sets.push(notes),
                    None => {
                        sets.clear();
                        break;
                    }
                }
            }
            if sets.len() < phrase.len() {
                Vec::new()
            } else {
                sets.sort_by_key(|notes| notes.len());
                let (smallest, rest) = sets.split_first().expect("phrase is non-empty");
                smallest
                    .keys()
                    .copied()
                    .filter(|id| rest.iter().all(|notes| notes.contains_key(id)))
                    .collect()
            }
        } else if terms.is_empty() {
            self.meta.keys().copied().collect()
        } else {
            matched_terms
                .iter()
                .filter(|(_, n)| **n == terms.len())
                .map(|(id, _)| *id)
                .collect()
        };

        // Snippet centres on a plain term, else a phrase's head.
        let mut snippet_terms: Vec<String> = terms.clone();
        snippet_terms.extend(parsed.phrases.iter().filter_map(|p| p.first().cloned()));

        let mut hits: Vec<Hit> = candidates
            .into_iter()
            .filter_map(|id| {
                if excluded_ids.contains(&id) {
                    return None;
                }
                let meta = self.meta.get(&id)?;
                if !parsed.tag_filters.iter().all(|t| meta.tags.contains(t)) {
                    return None;
                }
                if parsed.excluded_tags.iter().any(|t| meta.tags.contains(t)) {
                    return None;
                }
                let ctx = FilterContext {
                    pinned: meta.pinned,
                    archived: meta.archived,
                    notebook_id: meta.notebook_id,
                    notebook_name: meta.notebook_name.as_deref(),
                    has_attachment: meta.has_attachment,
                    has_image: meta.has_image,
                    has_checklist: meta.has_checklist,
                    has_incomplete_checklist: meta.has_incomplete_checklist,
                    has_link: meta.has_link,
                    created_at: meta.created_at,
                    updated_at: meta.updated_at,
                    word_count: meta.word_count,
                    reminder_at: meta.reminder_at,
                    reminder_done: meta.reminder_done,
                    reminder_repeating: meta.reminder_repeating,
                };
                let field_ok = |f: &FieldFilter| f.matches(&ctx);
                if !parsed.field_filters.iter().all(&field_ok)
                    || parsed.excluded_field_filters.iter().any(&field_ok)
                {
                    return None;
                }
                // Every phrase must occur adjacently in title or
                // body; no excluded phrase may occur at all.
                let mut phrase_score = 0.0;
                for phrase in &parsed.phrases {
                    let in_title = phrase_occurrences(&meta.title_tokens, phrase);
                    let in_body = phrase_occurrences(&meta.body_tokens, phrase);
                    if in_title + in_body == 0 {
                        return None;
                    }
                    phrase_score += in_title as f64 * 10.0 + (in_body as f64).min(4.0) * 3.0;
                }
                for phrase in &parsed.excluded_phrases {
                    if phrase_occurrences(&meta.title_tokens, phrase)
                        + phrase_occurrences(&meta.body_tokens, phrase)
                        > 0
                    {
                        return None;
                    }
                }
                let mut score = scores.get(&id).copied().unwrap_or(1.0) + phrase_score;
                if meta.pinned {
                    score += 2.0;
                }
                Some(Hit {
                    note_id: id,
                    score,
                    archived: meta.archived,
                    snippet: snippet(&meta.body_plain, &snippet_terms),
                })
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(
                    self.meta[&b.note_id]
                        .updated_at
                        .cmp(&self.meta[&a.note_id].updated_at),
                )
                // Equal score and timestamp must not inherit
                // hash-map iteration order.
                .then(a.note_id.cmp(&b.note_id))
        });
        hits
    }
}

/// Excerpt of `body` around the first term occurrence. The
/// match is a case-folded token-prefix match in the original
/// text (the same semantics as the index: `art` centres on
/// `article`, not on the middle of `party`), and only the
/// excerpt window is flattened — copying and lowercasing the
/// whole body per hit made a many-hit search over large notes
/// allocate O(total body) and mis-centred excerpts wherever
/// lowercasing changed byte lengths (e.g. `İ`).
fn snippet(body: &str, terms: &[String]) -> String {
    let mut match_at: Option<usize> = None;
    if !terms.is_empty() {
        // Only a folded prefix as long as the longest term can
        // decide a prefix match; a hostile mega-token must not
        // be folded whole for every hit.
        let max_term_len = terms.iter().map(String::len).max().unwrap_or(0);
        let mut token_start: Option<usize> = None;
        let mut folded = String::new();
        for (at, ch) in body.char_indices().chain([(body.len(), ' ')]) {
            if ch.is_alphanumeric() {
                if token_start.is_none() {
                    token_start = Some(at);
                    folded.clear();
                }
                if folded.len() < max_term_len {
                    push_folded(&mut folded, ch);
                }
            } else if let Some(start) = token_start.take() {
                if terms.iter().any(|term| folded.starts_with(term.as_str())) {
                    match_at = Some(start);
                    break;
                }
            }
        }
    }
    // Window of ~140 bytes ending/starting around the match,
    // snapped to char boundaries, whitespace flattened.
    let centre = match_at.unwrap_or(0);
    let mut start = centre.saturating_sub(40);
    while start > 0 && !body.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 140).min(body.len());
    while end < body.len() && !body.is_char_boundary(end) {
        end += 1;
    }
    let flat = body[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if flat.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.push_str(&flat);
    if end < body.len() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Store;

    fn seeded() -> (Store, Id, Id, Id) {
        let mut s = Store::new();
        let a = s.create_note(
            "Markdown guide",
            "Notes are markdown. Markdown is plain text.",
            None,
            100,
        );
        let b = s.create_note("Shopping", "Buy markdown-shaped cookies", None, 200);
        let c = s.create_note("Other", "Nothing relevant", None, 300);
        s.add_tag(a, "docs", 100);
        s.add_tag(b, "home", 200);
        (s, a, b, c)
    }

    #[test]
    fn hostile_query_is_bounded() {
        let q = "term ".repeat(10_000);
        let parsed = parse_query(&q);
        assert!(parsed.terms.len() <= MAX_QUERY_CLAUSES);
        let q = "a-".repeat(4_000);
        assert!(parse_query(&q).terms.len() <= MAX_QUERY_CLAUSES);
        let phrase = format!("\"{}\"", "word ".repeat(500));
        let parsed = parse_query(&phrase);
        assert_eq!(parsed.phrases.len(), 1);
        assert!(parsed.phrases[0].len() <= MAX_PHRASE_TOKENS);
        // Multibyte input straddling the byte cap must not panic.
        let q = "\u{1f980}".repeat(4_000);
        let _ = parse_query(&q);
    }

    #[test]
    fn title_beats_body_and_prefix_matches() {
        let (s, a, b, _) = seeded();
        let index = SearchIndex::build(&s);
        let hits = index.search("markdown");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].note_id, a, "title hit ranks first");
        assert_eq!(hits[1].note_id, b);
        assert!(hits[0].snippet.to_lowercase().contains("markdown"));
        // Prefix search.
        assert_eq!(index.search("mark")[0].note_id, a);
    }

    #[test]
    fn and_semantics_and_tag_filter() {
        let (s, a, _, _) = seeded();
        let index = SearchIndex::build(&s);
        assert_eq!(index.search("markdown plain").len(), 1);
        assert!(index.search("markdown zzz").is_empty());
        let tagged = index.search("#docs markdown");
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].note_id, a);
        assert_eq!(index.search("#home").len(), 1);
        assert!(index.search("").is_empty());
        assert!(index.search("   ").is_empty());
    }

    #[test]
    fn trash_excluded_archive_flagged_and_upsert() {
        let (mut s, a, b, c) = seeded();
        s.trash(b, 400);
        s.set_archived(c, true, 400);
        s.set_body(c, "markdown in the archive", 400);
        let mut index = SearchIndex::build(&s);
        let hits = index.search("markdown");
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.note_id == c && h.archived));
        assert!(!hits.iter().any(|h| h.note_id == b));

        // Upsert picks up edits; remove drops the note.
        s.set_title(a, "Renamed", 500);
        s.set_body(a, "no keyword here", 500);
        index.upsert(s.note(a).unwrap());
        assert!(!index.search("markdown").iter().any(|h| h.note_id == a));
        index.remove(c);
        assert!(index.search("markdown").is_empty());
    }

    #[test]
    fn parse_query_phrases_and_exclusions() {
        let q = parse_query(r#"markdown "plain text" -draft -"rough draft" #docs -#wip"#);
        assert_eq!(q.terms, vec!["markdown"]);
        assert_eq!(q.phrases, vec![vec!["plain", "text"]]);
        assert_eq!(q.excluded_terms, vec!["draft"]);
        assert_eq!(q.excluded_phrases, vec![vec!["rough", "draft"]]);
        assert_eq!(q.tag_filters, vec!["docs"]);
        assert_eq!(q.excluded_tags, vec!["wip"]);
        // One-token phrase is a term; unterminated quote runs to
        // the end; empty phrase and lone dash are ignored.
        assert_eq!(parse_query(r#""solo""#).terms, vec!["solo"]);
        assert_eq!(
            parse_query(r#"keep "plain text"#).phrases,
            vec![vec!["plain", "text"]]
        );
        assert!(parse_query(r#""" -"#).is_empty());
        assert_eq!(
            phrase_occurrences(&tokenize("a a a"), &tokenize("a a")),
            2,
            "overlapping occurrences count"
        );
    }

    #[test]
    fn phrase_requires_adjacent_tokens() {
        let mut s = Store::new();
        let adjacent = s.create_note("Guide", "markdown is plain text here", None, 100);
        let _scattered = s.create_note("Other", "plain words then text later", None, 200);
        let titled = s.create_note("Plain text notes", "nothing", None, 300);
        let index = SearchIndex::build(&s);
        let hits = index.search(r#""plain text""#);
        let ids: Vec<Id> = hits.iter().map(|h| h.note_id).collect();
        assert_eq!(ids.len(), 2, "scattered tokens do not match a phrase");
        assert!(ids.contains(&adjacent) && ids.contains(&titled));
        assert_eq!(hits[0].note_id, titled, "title phrase outranks body phrase");
        // Phrase ANDs with plain terms and tag filters.
        assert_eq!(index.search(r#"markdown "plain text""#).len(), 1);
        assert!(index.search(r#""text plain""#).is_empty(), "order matters");
    }

    #[test]
    fn exclusions_terms_phrases_and_tags() {
        let (s, a, b, c) = seeded();
        let index = SearchIndex::build(&s);
        // -term drops the cookie note, keeps the guide.
        let hits = index.search("markdown -cookies");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].note_id, a);
        // Exclusion matches by prefix, like positive terms.
        assert_eq!(index.search("markdown -cook").len(), 1);
        // Excluded phrase only drops adjacent occurrences.
        assert_eq!(index.search(r#"markdown -"plain text""#)[0].note_id, b);
        assert_eq!(index.search(r#"markdown -"text plain""#).len(), 2);
        // -#tag and a query of only exclusions.
        assert_eq!(index.search("markdown -#home").len(), 1);
        let rest = index.search("-markdown");
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].note_id, c);
        assert!(index.search("-#docs -#home -relevant").is_empty());
    }

    #[test]
    fn tokenize_handles_punctuation_and_unicode() {
        assert_eq!(
            tokenize("Hello, #Deep-Work! Café"),
            vec!["hello", "deep", "work", "café"]
        );
    }
    #[test]
    fn field_filters() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 1);
        let a = s.create_note(
            "Pinned plan",
            "- [ ] ship\n[[Other]]",
            Some(nb),
            1_700_000_000,
        );
        s.set_pinned(a, true);
        s.add_attachment(a, "x.png", 3, None, "attachments/x.png", 1_700_000_000);
        let b = s.create_note("Loose", "plain", None, 1_800_000_000);
        let idx = SearchIndex::build(&s);
        let ids = |q: &str| idx.search(q).iter().map(|h| h.note_id).collect::<Vec<_>>();
        assert_eq!(ids("is:pinned"), vec![a]);
        assert_eq!(ids("is:unfiled"), vec![b]);
        assert_eq!(ids("has:attachment has:checklist has:link"), vec![a]);
        assert_eq!(ids("-is:pinned"), vec![b]);
        assert_eq!(ids("after:2023-11-14"), vec![a, b]); // pinned boost first
        assert_eq!(ids("before:2023-11-15"), vec![a]);
        assert!(ids("is:bogus").is_empty() || ids("before:not-a-date").len() <= 2);
        // Unknown field:value degrades to plain terms, never a filter.
        assert!(parse_query("is:bogus").field_filters.is_empty());
        assert!(parse_query("before:2023-13-40").field_filters.is_empty());
        assert!(parse_query("before:2023-02-31").field_filters.is_empty());
        assert!(parse_query("before:2023-2-3").field_filters.is_empty());
        assert!(!parse_query("after:2024-02-29").field_filters.is_empty());
    }
    #[test]
    fn leap2_field_filters() {
        let mut s = Store::new();
        let nb = s.create_notebook("My Work", 1);
        let a = s.create_note(
            "Plan",
            "- [ ] ship it\n- [x] draft\nseveral more words here now",
            Some(nb),
            1_700_000_000,
        );
        s.add_attachment(
            a,
            "shot.png",
            3,
            None,
            "attachments/shot.png",
            1_700_000_000,
        );
        s.add_tag(a, "release", 1_700_000_000);
        let b = s.create_note("Tiny", "hi", None, 1_800_000_000);
        s.set_body(b, "hi there", 1_800_100_000);
        let idx = SearchIndex::build(&s);
        let ids = |q: &str| idx.search(q).iter().map(|h| h.note_id).collect::<Vec<_>>();
        assert_eq!(ids("notebook:my-work"), vec![a]);
        assert_eq!(ids(&format!("notebook:{nb}")), vec![a]);
        assert_eq!(ids("-notebook:my-work"), vec![b]);
        assert_eq!(ids("tag:release"), vec![a]);
        assert_eq!(ids("-tag:release"), vec![b]);
        assert_eq!(ids("has:image"), vec![a]);
        assert_eq!(ids("has:incomplete-checklist"), vec![a]);
        assert_eq!(ids("words:>5"), vec![a]);
        assert_eq!(ids("words:<=2"), vec![b]);
        assert_eq!(ids("words:=2"), vec![b]);
        assert_eq!(ids("created-before:2024-01-01"), vec![a]);
        assert_eq!(ids("created-after:2024-01-01"), vec![b]);
        // Malformed filters degrade to terms, never guess.
        for q in [
            "words:>x",
            "words:5",
            "words:>9999999999",
            "notebook:",
            "tag:",
        ] {
            let parsed = parse_query(q);
            assert!(parsed.field_filters.is_empty(), "{q}");
        }
        assert!(parse_query("words:>5").field_filters[0].is_body_derived());
        assert!(!parse_query("notebook:my-work").field_filters[0].is_body_derived());
        assert!(!parse_query("created-after:2024-01-01").field_filters[0].is_body_derived());
    }

    #[test]
    fn large_corpus_phrase_exclusion_and_filters() {
        // Backlog: phrase/exclusion correctness on a large
        // corpus. Deterministic synthetic vault: every 10th
        // note carries the adjacent phrase, every 7th the
        // excluded term, tags cycle over 5 values.
        let mut s = Store::new();
        let nb = s.create_notebook("Bulk", 1);
        for i in 0..2_000i64 {
            let mut body = format!("common filler words for note {i} alpha beta gamma");
            if i % 10 == 0 {
                body.push_str(" the quick brown fox");
            }
            if i % 7 == 0 {
                body.push_str(" draft");
            }
            let id = s.create_note(&format!("Note {i}"), &body, Some(nb), 1_700_000_000 + i);
            s.add_tag(id, &format!("t{}", i % 5), 1_700_000_000 + i);
        }
        let idx = SearchIndex::build(&s);
        assert_eq!(idx.len(), 2_000);
        assert_eq!(idx.search("common").len(), 2_000);
        assert_eq!(idx.search(r#""quick brown fox""#).len(), 200);
        assert_eq!(
            idx.search(r#""brown quick""#).len(),
            0,
            "order matters at scale"
        );
        // Phrase minus excluded term: i%10==0 and i%7!=0.
        let expected = (0..2_000).filter(|i| i % 10 == 0 && i % 7 != 0).count();
        assert_eq!(idx.search(r#""quick brown" -draft"#).len(), expected);
        assert_eq!(idx.search("#t3 common").len(), 400);
        assert_eq!(idx.search("notebook:bulk -#t0 -#t1 -#t2 -#t3").len(), 400);
        assert_eq!(idx.search("words:>12").len(), 200);
    }

    #[test]
    fn large_unicode_corpus_search_returns_exact_notes() {
        const NOTE_COUNT: usize = 5_000;
        const PLANTED_BODIES: [&str; 12] = [
            "Café, Straße—ΟΔΟΣ",
            "CAFÉ STRAẞE\nοδος",
            "Café scenic Straße ΟΔΟΣ",
            "ΟΔΟΣ Straße Café",
            "Cafe Straße ΟΔΟΣ",
            "Café Straßen ΟΔΟΣ",
            "Café Straße ΟΔΟΣ draftsmanship",
            "Café Straße ΟΔΟΣ rough—draft",
            "Café Straße ΟΔΟΣ rough current draft",
            "Café Straße",
            "Café ΟΔΟΣ",
            "Café Straße ΟΔΟΣ",
        ];
        let mut store = Store::new();
        let mut planted: [Vec<Id>; PLANTED_BODIES.len()] = Default::default();
        let mut seed = 0x673a_214bu32;
        for i in 0..NOTE_COUNT {
            // Seeded xorshift32 varies the filler vocabulary independently of the matches.
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let mut body = format!("common field log sample{seed:08x}");
            // Plant one of each variant per 50 notes, for 100 copies of each.
            let variant = i % 50;
            if let Some(fragment) = PLANTED_BODIES.get(variant) {
                body.push(' ');
                body.push_str(fragment);
            }
            let id = store.create_note(&format!("Log {i}"), &body, None, 1_700_000_000);
            if let Some(ids) = planted.get_mut(variant) {
                ids.push(id);
            }
        }

        let index = SearchIndex::build(&store);
        assert_eq!(index.len(), NOTE_COUNT);
        let [punctuation, newline, separate, reversed, unaccented, prefix, excluded_term, excluded_phrase, separate_exclusion, _, _, adjacent] =
            &planted;
        let assert_hits = |query: &str, groups: &[&[Id]]| {
            let mut expected: Vec<Id> = groups.iter().flat_map(|ids| ids.iter().copied()).collect();
            let mut actual: Vec<Id> = index
                .search(query)
                .into_iter()
                .map(|hit| hit.note_id)
                .collect();
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(actual.len(), expected.len(), "hit count for {query:?}");
            assert_eq!(actual, expected, "note IDs for {query:?}");
        };

        assert_hits(
            "CAFÉ! STRASSE, οδος",
            &[
                punctuation,
                newline,
                separate,
                reversed,
                prefix,
                excluded_term,
                excluded_phrase,
                separate_exclusion,
                adjacent,
            ],
        );
        assert_hits(
            r#""café strasse οδοσ""#,
            &[
                punctuation,
                newline,
                excluded_term,
                excluded_phrase,
                separate_exclusion,
                adjacent,
            ],
        );
        assert_hits(r#""cafe strasse οδοσ""#, &[unaccented]);
        assert_hits(
            r#"common "café strasse οδοσ" -drafts -"rough draft""#,
            &[punctuation, newline, separate_exclusion, adjacent],
        );
    }

    #[test]
    fn reminder_field_filters() {
        let mut s = Store::new();
        let a = s.create_note("Alpha", "body", None, 1_700_000_000);
        let b = s.create_note("Beta", "body", None, 1_700_000_000);
        let c = s.create_note("Gamma", "body", None, 1_700_000_000);
        // 2023-11-20 / 2023-12-01 UTC.
        s.set_reminder(a, 1_700_438_400, 1_700_000_000);
        s.set_reminder(b, 1_701_388_800, 1_700_000_000);
        s.set_reminder(c, 1_700_438_400, 1_700_000_000);
        s.set_reminder_done(c, true, 1_700_000_000);
        let index = SearchIndex::build(&s);
        let ids = |q: &str| {
            let mut v: Vec<Id> = index.search(q).iter().map(|h| h.note_id).collect();
            v.sort_unstable();
            v
        };
        assert_eq!(ids("has:reminder"), vec![a, b]);
        assert_eq!(ids("is:reminder-done"), vec![c]);
        assert_eq!(ids("due-before:2023-11-25"), vec![a]);
        assert_eq!(ids("due-after:2023-11-25"), vec![b]);
        assert_eq!(ids("-has:reminder"), vec![c]);
        assert!(parse_query("due-before:not-a-date")
            .field_filters
            .is_empty());
    }

    #[test]
    fn unicode_case_folding_and_notebook_filter() {
        let mut s = Store::new();
        let nb = s.create_notebook("Café Straße", 1);
        let a = s.create_note("ΟΔΟΣ", "Die Straße ist lang", Some(nb), 100);
        let _b = s.create_note("Other", "plain", None, 200);
        let idx = SearchIndex::build(&s);
        // Full-fold extras: ß -> ss, final sigma -> σ, both ways.
        assert_eq!(
            tokenize("Straße ΟΔΟΣ οδος"),
            vec!["strasse", "οδοσ", "οδοσ"]
        );
        assert_eq!(idx.search("strasse")[0].note_id, a);
        assert_eq!(idx.search("straße")[0].note_id, a);
        assert_eq!(idx.search("οδος")[0].note_id, a);
        // Notebook filter folds Unicode on both sides.
        assert_eq!(idx.search("notebook:café-strasse")[0].note_id, a);
        assert_eq!(idx.search("notebook:CAFÉ-STRASSE")[0].note_id, a);
        // Accents are not stripped (documented limit).
        assert!(idx.search("cafe").is_empty());
    }

    #[test]
    fn snippet_centres_on_token_prefix_not_substring() {
        let mut s = Store::new();
        let body = format!(
            "{} party artichoke {}",
            "filler ".repeat(30),
            "tail ".repeat(30)
        );
        let a = s.create_note("T", &body, None, 100);
        // İ lowercases to two chars; byte offsets from a
        // lowercased copy would mis-centre this excerpt.
        let b = s.create_note(
            "U",
            &format!("{} İstanbul needle {}", "İ ".repeat(40), "x ".repeat(40)),
            None,
            200,
        );
        let idx = SearchIndex::build(&s);
        let hits = idx.search("art");
        assert_eq!(hits[0].note_id, a);
        assert!(
            hits[0].snippet.contains("artichoke"),
            "centred on the token match, not inside `party`: {}",
            hits[0].snippet
        );
        let hits = idx.search("needle");
        assert_eq!(hits[0].note_id, b);
        assert!(hits[0].snippet.contains("needle"), "{}", hits[0].snippet);
    }

    #[test]
    fn upsert_keeps_notebook_name_and_remove_is_exact() {
        let mut s = Store::new();
        let nb = s.create_notebook("My Work", 1);
        let a = s.create_note("Alpha", "shared uniquetoken", Some(nb), 100);
        let b = s.create_note("Beta", "shared other", Some(nb), 200);
        s.add_tag(a, "deep-work", 100);
        let mut idx = SearchIndex::build(&s);
        assert_eq!(idx.search("notebook:my-work").len(), 2);
        // Edit + upsert in the same notebook: name survives.
        s.set_body(a, "shared edited", 300);
        idx.upsert(s.note(a).unwrap());
        assert_eq!(idx.search("notebook:my-work").len(), 2);
        assert!(idx.search("uniquetoken").is_empty(), "stale token dropped");
        assert_eq!(idx.search("shared").len(), 2, "shared token kept");
        // Tag tokens are removed with the note too.
        idx.remove(a);
        assert!(idx.search("deep").is_empty());
        assert_eq!(idx.search("shared")[0].note_id, b);
        // Moving notebooks clears the stale name until rebuild.
        let nb2 = s.create_notebook("Home", 2);
        s.set_notebook(b, Some(nb2), 400);
        idx.upsert(s.note(b).unwrap());
        assert!(idx.search("notebook:my-work").is_empty());
        assert!(idx.search(&format!("notebook:{nb2}")).len() == 1);
    }

    #[test]
    fn phrase_occurrences_repetitive_streams() {
        let tokens = vec!["a".to_string(); 100_000];
        let phrase = vec!["a".to_string(); 32];
        assert_eq!(phrase_occurrences(&tokens, &phrase), 100_000 - 31);
        let tokens = tokenize(&"a b ".repeat(10_000));
        assert_eq!(
            phrase_occurrences(&tokens, &tokenize("a b a")),
            9_999,
            "overlapping KMP matches"
        );
        assert_eq!(phrase_occurrences(&tokens, &tokenize("b b")), 0);
    }

    #[test]
    fn large_corpus_prefix_exclusion_only_and_determinism() {
        // 4,000 notes, each with a unique token, a common token,
        // and (every 10th) an adjacent phrase; expected counts
        // are computed from the fixture rule, not the index.
        let mut s = Store::new();
        for i in 0..4_000i64 {
            let mut body = format!("common tok{i} filler");
            if i % 10 == 0 {
                body.push_str(" red fox runs");
            }
            if i % 10 == 5 {
                body.push_str(" red dog fox"); // scattered, not a phrase
            }
            s.create_note(&format!("Note {i}"), &body, None, 1_700_000_000);
        }
        // Phrase tokens only in tags must not satisfy a phrase.
        let tagged = s.create_note("Tagged", "nothing here", None, 1_700_000_000);
        s.add_tag(tagged, "red", 1);
        s.add_tag(tagged, "fox", 1);
        let idx = SearchIndex::build(&s);
        assert_eq!(idx.len(), 4_001);
        // Prefix: tok123 plus tok1230..=tok1239.
        let expected_prefix = (0..4_000)
            .filter(|i| format!("tok{i}").starts_with("tok123"))
            .count();
        assert_eq!(expected_prefix, 11);
        assert_eq!(idx.search("tok123").len(), expected_prefix);
        // Exclusion-only starts from the whole corpus.
        assert_eq!(idx.search("-tok123").len(), 4_001 - expected_prefix);
        assert_eq!(idx.search("-common").len(), 1, "only the tagged note");
        // Phrase-only (postings-prefiltered) still requires
        // adjacency in title/body, not tags or scattered tokens.
        assert_eq!(idx.search(r#""red fox""#).len(), 400);
        assert_eq!(idx.search(r#"-"red fox" common"#).len(), 3_600);
        // Duplicate terms behave like one term for matching.
        assert_eq!(idx.search("common common").len(), 4_000);
        // Equal score + timestamp: deterministic id order.
        let hits = idx.search("common");
        let ids: Vec<Id> = hits.iter().map(|h| h.note_id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
    }
}
