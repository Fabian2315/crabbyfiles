//! Mail Leap-4: a real inverted search index plus a query
//! language, replacing the linear scan in
//! [`crate::MailStore::search`] for large mailboxes.
//!
//! The Leap-1..3 search lowercased every subject/body on every
//! query and substring-matched whitespace tokens. That is fine
//! for a demo mailbox and quadratic-feeling for a real one, and
//! it cannot express `from:alice has:attachment before:2026-01-01
//! -label:bulk "quarterly report" OR invoice`.
//!
//! This module is local and deterministic like the rest of the
//! crate: an in-memory inverted index (term -> postings with
//! field, term frequency and token positions), incremental
//! add/remove/update, a bounded query parser (field operators,
//! quoted phrases, negation, `OR` groups, date/size/flag
//! filters), ranked results (field-weighted term frequency,
//! phrase-adjacency bonus, recency tiebreak), prefix
//! suggestions for the search box, and a rules dry-run preview
//! so a filter can be checked before it moves real mail.
//! Nothing here talks to a server; the index is rebuilt from
//! the local store and never persisted as a source of truth.

use crate::{days_from_civil, Message, MessageId, Rule};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Bounds (Leap-2 discipline): a hostile message or query
/// cannot grow the index or a result set without limit.
pub const MAX_INDEXED_MESSAGES: usize = 200_000;
pub const MAX_TERMS_PER_MESSAGE: usize = 4_096;
pub const MAX_POSITIONS_PER_POSTING: usize = 64;
pub const MAX_QUERY_CLAUSES: usize = 64;
pub const MAX_QUERY_BYTES: usize = 2_048;
pub const MAX_HITS: usize = 1_000;
const MAX_BODY_INDEX_CHARS: usize = 65_536;

/// Which part of a message a term came from. Weights make a
/// subject hit outrank a body hit, as every mail client does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndexField {
    Subject,
    From,
    To,
    Label,
    Attachment,
    Body,
}

impl IndexField {
    pub fn weight(self) -> f64 {
        match self {
            IndexField::Subject => 8.0,
            IndexField::From => 6.0,
            IndexField::To => 4.0,
            IndexField::Label => 5.0,
            IndexField::Attachment => 4.0,
            IndexField::Body => 1.0,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            IndexField::Subject => "subject",
            IndexField::From => "from",
            IndexField::To => "to",
            IndexField::Label => "label",
            IndexField::Attachment => "attachment",
            IndexField::Body => "body",
        }
    }
    fn from_operator(op: &str) -> Option<IndexField> {
        match op {
            "subject" => Some(IndexField::Subject),
            "from" => Some(IndexField::From),
            "to" | "cc" => Some(IndexField::To),
            "label" => Some(IndexField::Label),
            "filename" | "attachment" => Some(IndexField::Attachment),
            "body" => Some(IndexField::Body),
            _ => None,
        }
    }
}

/// Split text into index terms: Unicode-lowercased runs of
/// alphanumeric characters. Email addresses therefore index as
/// their local part, domain labels and TLD separately, so
/// `from:alice`, `from:example` and `from:alice@example.com`
/// (parsed as three ANDed terms) all find the message.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                cur.push(lower);
            }
            if cur.chars().count() > 64 {
                cur = cur.chars().take(64).collect();
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
struct Posting {
    message_id: MessageId,
    field: IndexField,
    positions: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq)]
struct DocMeta {
    date_unix: i64,
    folder_id: String,
    unread: bool,
    flagged: bool,
    has_attachment: bool,
    size_bytes: u64,
    /// Terms this doc contributed, so removal is exact.
    terms: Vec<String>,
}

/// Inverted index over a set of messages.
#[derive(Clone, Debug, Default)]
pub struct SearchIndex {
    postings: HashMap<String, Vec<Posting>>,
    docs: HashMap<MessageId, DocMeta>,
}

impl SearchIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn build(messages: &[Message]) -> SearchIndex {
        let mut index = SearchIndex::new();
        for message in messages.iter().take(MAX_INDEXED_MESSAGES) {
            index.add_message(message);
        }
        index
    }

    pub fn message_count(&self) -> usize {
        self.docs.len()
    }
    pub fn term_count(&self) -> usize {
        self.postings.len()
    }
    pub fn contains(&self, id: &str) -> bool {
        self.docs.contains_key(id)
    }

    /// Rough in-memory footprint, for the storage/settings
    /// surface. Honest estimate, not an allocator measurement.
    pub fn approx_bytes(&self) -> usize {
        let posting_bytes: usize = self
            .postings
            .iter()
            .map(|(term, list)| {
                term.len()
                    + 48
                    + list
                        .iter()
                        .map(|p| p.message_id.len() + 32 + p.positions.len() * 4)
                        .sum::<usize>()
            })
            .sum();
        posting_bytes + self.docs.len() * 128
    }

    fn field_tokens(message: &Message) -> Vec<(IndexField, Vec<String>)> {
        let mut to_text = String::new();
        for addr in message.to.iter().chain(&message.cc) {
            to_text.push_str(&addr.display());
            to_text.push(' ');
            to_text.push_str(&addr.email);
            to_text.push(' ');
        }
        let body: String = message
            .display_body()
            .chars()
            .take(MAX_BODY_INDEX_CHARS)
            .collect();
        vec![
            (IndexField::Subject, tokenize(&message.subject)),
            (
                IndexField::From,
                tokenize(&format!(
                    "{} {}",
                    message.from.display(),
                    message.from.email
                )),
            ),
            (IndexField::To, tokenize(&to_text)),
            (IndexField::Label, tokenize(&message.labels.join(" "))),
            (
                IndexField::Attachment,
                tokenize(
                    &message
                        .attachments
                        .iter()
                        .map(|a| a.filename.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            ),
            (IndexField::Body, tokenize(&body)),
        ]
    }

    /// Index one message, replacing any previous version of it.
    /// Returns false when the index is at capacity and this is a
    /// new message (never silently evicts another message).
    pub fn add_message(&mut self, message: &Message) -> bool {
        if !self.docs.contains_key(&message.id) && self.docs.len() >= MAX_INDEXED_MESSAGES {
            return false;
        }
        self.remove_message(&message.id);
        let mut contributed: HashSet<String> = HashSet::new();
        let mut budget = MAX_TERMS_PER_MESSAGE;
        for (field, tokens) in Self::field_tokens(message) {
            // term -> positions within this field
            let mut per_term: BTreeMap<String, Vec<u32>> = BTreeMap::new();
            for (pos, token) in tokens.into_iter().enumerate() {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                let positions = per_term.entry(token).or_default();
                if positions.len() < MAX_POSITIONS_PER_POSTING {
                    positions.push(pos as u32);
                }
            }
            for (term, positions) in per_term {
                contributed.insert(term.clone());
                self.postings.entry(term).or_default().push(Posting {
                    message_id: message.id.clone(),
                    field,
                    positions,
                });
            }
        }
        let size_bytes = message.body_text.len() as u64
            + message
                .attachments
                .iter()
                .map(|a| a.size_bytes)
                .sum::<u64>();
        self.docs.insert(
            message.id.clone(),
            DocMeta {
                date_unix: message.date_unix,
                folder_id: message.folder_id.clone(),
                unread: message.is_unread(),
                flagged: message.flags.flagged,
                has_attachment: message.has_attachment(),
                size_bytes,
                terms: contributed.into_iter().collect(),
            },
        );
        true
    }

    /// Remove a message from the index. True when it was present.
    pub fn remove_message(&mut self, id: &str) -> bool {
        let Some(meta) = self.docs.remove(id) else {
            return false;
        };
        for term in &meta.terms {
            if let Some(list) = self.postings.get_mut(term) {
                list.retain(|p| p.message_id != id);
                if list.is_empty() {
                    self.postings.remove(term);
                }
            }
        }
        true
    }

    /// Prefix suggestions for the search box, most widely used
    /// terms first. Bounded and deterministic.
    pub fn suggest(&self, prefix: &str, limit: usize) -> Vec<String> {
        let prefix = prefix.trim().to_lowercase();
        if prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut hits: Vec<(&String, usize)> = self
            .postings
            .iter()
            .filter(|(term, _)| term.starts_with(&prefix) && term.as_str() != prefix)
            .map(|(term, list)| {
                let docs: HashSet<&str> = list.iter().map(|p| p.message_id.as_str()).collect();
                (term, docs.len())
            })
            .collect();
        hits.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        hits.into_iter()
            .take(limit.min(50))
            .map(|(term, _)| term.clone())
            .collect()
    }

    fn postings_for(&self, term: &str, field: Option<IndexField>) -> Vec<&Posting> {
        match self.postings.get(term) {
            None => Vec::new(),
            Some(list) => list
                .iter()
                .filter(|p| field.is_none() || field == Some(p.field))
                .collect(),
        }
    }

    /// Run a parsed query. Groups are ORed, clauses inside a
    /// group are ANDed, negated clauses exclude. A query with
    /// only filters (e.g. `is:unread has:attachment`) matches
    /// every doc passing them, scored by recency alone.
    pub fn search(&self, query: &ParsedQuery, limit: usize) -> Vec<SearchHit> {
        let limit = limit.min(MAX_HITS);
        if limit == 0 || query.groups.is_empty() {
            return Vec::new();
        }
        // id -> (score, matched fields)
        let mut best: HashMap<MessageId, (f64, HashSet<IndexField>)> = HashMap::new();
        for group in &query.groups {
            let mut candidates: Option<HashMap<MessageId, (f64, HashSet<IndexField>)>> = None;
            for clause in group {
                let matched = self.eval_clause(clause);
                candidates = Some(match candidates {
                    None => matched,
                    Some(prev) => prev
                        .into_iter()
                        .filter_map(|(id, (score, mut fields))| {
                            matched.get(&id).map(|(s2, f2)| {
                                fields.extend(f2.iter().copied());
                                (id, (score + s2, fields))
                            })
                        })
                        .collect(),
                });
                if candidates.as_ref().is_some_and(|c| c.is_empty()) {
                    break;
                }
            }
            for (id, (score, fields)) in candidates.unwrap_or_default() {
                let entry = best.entry(id).or_insert((0.0, HashSet::new()));
                if score > entry.0 {
                    entry.0 = score;
                }
                entry.1.extend(fields);
            }
        }
        let mut hits: Vec<SearchHit> = best
            .into_iter()
            .map(|(id, (score, fields))| {
                let date = self.docs.get(&id).map(|d| d.date_unix).unwrap_or(0);
                let mut matched: Vec<IndexField> = fields.into_iter().collect();
                matched.sort();
                SearchHit {
                    message_id: id,
                    score,
                    date_unix: date,
                    matched_fields: matched,
                }
            })
            .collect();
        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.date_unix.cmp(&a.date_unix))
                .then_with(|| a.message_id.cmp(&b.message_id))
        });
        hits.truncate(limit);
        hits
    }

    pub fn search_text(&self, text: &str, limit: usize) -> Result<Vec<SearchHit>, String> {
        Ok(self.search(&parse_query(text)?, limit))
    }

    fn eval_clause(&self, clause: &Clause) -> HashMap<MessageId, (f64, HashSet<IndexField>)> {
        let positive = self.eval_positive(clause);
        if !clause.negated {
            return positive;
        }
        // Negation: every indexed doc the positive form does
        // not match, at zero score.
        self.docs
            .keys()
            .filter(|id| !positive.contains_key(*id))
            .map(|id| (id.clone(), (0.0, HashSet::new())))
            .collect()
    }

    fn eval_positive(&self, clause: &Clause) -> HashMap<MessageId, (f64, HashSet<IndexField>)> {
        let mut out: HashMap<MessageId, (f64, HashSet<IndexField>)> = HashMap::new();
        match &clause.kind {
            ClauseKind::Term { field, term } => {
                for posting in self.postings_for(term, *field) {
                    let tf = posting.positions.len() as f64;
                    let score = posting.field.weight() * (1.0 + tf.ln());
                    let entry = out
                        .entry(posting.message_id.clone())
                        .or_insert((0.0, HashSet::new()));
                    entry.0 += score;
                    entry.1.insert(posting.field);
                }
            }
            ClauseKind::Phrase { field, terms } => {
                if terms.is_empty() {
                    return out;
                }
                // Candidates contain the first term; adjacency of
                // the rest (consecutive positions, same field)
                // earns the phrase bonus. A doc with all terms
                // scattered still matches, at plain term score.
                let mut per_doc: HashMap<MessageId, Vec<(IndexField, Vec<u32>)>> = HashMap::new();
                for term in terms {
                    for posting in self.postings_for(term, *field) {
                        per_doc
                            .entry(posting.message_id.clone())
                            .or_default()
                            .push((posting.field, posting.positions.clone()));
                    }
                }
                for (id, postings) in per_doc {
                    let mut score = 0.0;
                    let mut fields = HashSet::new();
                    for (f, positions) in &postings {
                        score += f.weight() * (1.0 + (positions.len() as f64).ln());
                        fields.insert(*f);
                    }
                    if self.phrase_is_adjacent(&id, terms, *field) {
                        score *= 2.0;
                    } else if !self.doc_has_all_terms(&id, terms, *field) {
                        continue;
                    }
                    out.insert(id, (score, fields));
                }
            }
            ClauseKind::Filter(filter) => {
                for (id, meta) in &self.docs {
                    if filter.matches(meta) {
                        out.insert(id.clone(), (0.0, HashSet::new()));
                    }
                }
            }
        }
        out
    }

    fn doc_has_all_terms(&self, id: &str, terms: &[String], field: Option<IndexField>) -> bool {
        terms.iter().all(|term| {
            self.postings_for(term, field)
                .iter()
                .any(|p| p.message_id == id)
        })
    }

    fn phrase_is_adjacent(&self, id: &str, terms: &[String], field: Option<IndexField>) -> bool {
        if terms.len() < 2 {
            return self.doc_has_all_terms(id, terms, field);
        }
        // For each field, collect position sets per term.
        let fields: Vec<IndexField> = match field {
            Some(f) => vec![f],
            None => vec![
                IndexField::Subject,
                IndexField::From,
                IndexField::To,
                IndexField::Label,
                IndexField::Attachment,
                IndexField::Body,
            ],
        };
        for f in fields {
            let sets: Vec<HashSet<u32>> = terms
                .iter()
                .map(|term| {
                    self.postings_for(term, Some(f))
                        .into_iter()
                        .filter(|p| p.message_id == id)
                        .flat_map(|p| p.positions.iter().copied())
                        .collect()
                })
                .collect();
            if sets.iter().any(|s| s.is_empty()) {
                continue;
            }
            if sets[0]
                .iter()
                .any(|start| (1..terms.len()).all(|i| sets[i].contains(&(start + i as u32))))
            {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub message_id: MessageId,
    pub score: f64,
    pub date_unix: i64,
    pub matched_fields: Vec<IndexField>,
}

// ---------------- query language ----------------

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    Unread,
    Read,
    Flagged,
    HasAttachment,
    Before(i64),
    After(i64),
    LargerThan(u64),
    SmallerThan(u64),
    InFolder(String),
}

impl Filter {
    fn matches(&self, meta: &DocMeta) -> bool {
        match self {
            Filter::Unread => meta.unread,
            Filter::Read => !meta.unread,
            Filter::Flagged => meta.flagged,
            Filter::HasAttachment => meta.has_attachment,
            Filter::Before(t) => meta.date_unix < *t,
            Filter::After(t) => meta.date_unix >= *t,
            Filter::LargerThan(n) => meta.size_bytes > *n,
            Filter::SmallerThan(n) => meta.size_bytes < *n,
            Filter::InFolder(f) => meta.folder_id.eq_ignore_ascii_case(f),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ClauseKind {
    Term {
        field: Option<IndexField>,
        term: String,
    },
    Phrase {
        field: Option<IndexField>,
        terms: Vec<String>,
    },
    Filter(Filter),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Clause {
    pub kind: ClauseKind,
    pub negated: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedQuery {
    /// OR of AND-groups.
    pub groups: Vec<Vec<Clause>>,
}

impl ParsedQuery {
    pub fn clause_count(&self) -> usize {
        self.groups.iter().map(|g| g.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.clause_count() == 0
    }
}

fn parse_date_value(value: &str) -> Option<i64> {
    // YYYY-MM-DD (UTC midnight) or a raw unix timestamp.
    if let Ok(ts) = value.parse::<i64>() {
        return Some(ts);
    }
    let mut parts = value.split(['-', '/']);
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

fn parse_size_value(value: &str) -> Option<u64> {
    let value = value.trim().to_ascii_lowercase();
    let (num, mult) = if let Some(n) = value.strip_suffix("mb") {
        (n, 1024 * 1024)
    } else if let Some(n) = value.strip_suffix("kb") {
        (n, 1024)
    } else if let Some(n) = value.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = value.strip_suffix('k') {
        (n, 1024)
    } else if let Some(n) = value.strip_suffix('b') {
        (n, 1)
    } else {
        (value.as_str(), 1)
    };
    let n: f64 = num.trim().parse().ok()?;
    if !(0.0..=1e12).contains(&n) {
        return None;
    }
    Some((n * mult as f64) as u64)
}

/// Lex the query into raw tokens, keeping quoted phrases and
/// `operator:"quoted value"` together.
fn lex_query(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut token = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                break;
            }
            chars.next();
            if ch == '"' {
                token.push(ch);
                let mut closed = false;
                for inner in chars.by_ref() {
                    token.push(inner);
                    if inner == '"' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated quoted phrase in search".into());
                }
            } else {
                token.push(ch);
            }
        }
        tokens.push(token);
        if tokens.len() > MAX_QUERY_CLAUSES * 2 {
            return Err("search has too many terms".into());
        }
    }
    Ok(tokens)
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Parse the search-box query language:
///
/// - bare terms and `"quoted phrases"` (ANDed)
/// - `from:` `to:` `cc:` `subject:` `body:` `label:`
///   `filename:` field operators (value may be quoted)
/// - `is:unread|read|flagged|starred`, `has:attachment`
/// - `before:2026-01-31`, `after:2026-01-01`
/// - `larger:1mb`, `smaller:500kb`, `in:folder-id`
/// - `-term` / `-from:x` negation, `OR` between groups
///
/// Unknown operators are an error, never silently treated as
/// text (a typo'd operator returning everything is worse than
/// a message). An empty query parses to zero groups.
pub fn parse_query(input: &str) -> Result<ParsedQuery, String> {
    if input.len() > MAX_QUERY_BYTES {
        return Err("search is too long".into());
    }
    let tokens = lex_query(input)?;
    let mut groups: Vec<Vec<Clause>> = vec![Vec::new()];
    for token in tokens {
        if token == "OR" {
            if groups.last().is_some_and(|g| g.is_empty()) {
                return Err("OR needs a search term on both sides".into());
            }
            groups.push(Vec::new());
            continue;
        }
        let (negated, token) = match token.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, token),
        };
        let clauses = parse_token(&token, negated)?;
        groups.last_mut().expect("group exists").extend(clauses);
        if groups.iter().map(|g| g.len()).sum::<usize>() > MAX_QUERY_CLAUSES {
            return Err("search has too many terms".into());
        }
    }
    if groups.len() > 1 && groups.last().is_some_and(|g| g.is_empty()) {
        return Err("OR needs a search term on both sides".into());
    }
    groups.retain(|g| !g.is_empty());
    Ok(ParsedQuery { groups })
}

fn parse_token(token: &str, negated: bool) -> Result<Vec<Clause>, String> {
    // Quoted phrase, no operator.
    if token.starts_with('"') {
        let terms = tokenize(unquote(token));
        if terms.is_empty() {
            return Err("empty quoted phrase in search".into());
        }
        return Ok(vec![Clause {
            kind: ClauseKind::Phrase { field: None, terms },
            negated,
        }]);
    }
    if let Some((op, value)) = token.split_once(':') {
        let op = op.to_ascii_lowercase();
        let value = unquote(value);
        if value.is_empty() {
            return Err(format!("search operator {op}: needs a value"));
        }
        if let Some(field) = IndexField::from_operator(&op) {
            let terms = tokenize(value);
            if terms.is_empty() {
                return Err(format!("search operator {op}: needs a value"));
            }
            // A multi-term field value (an email address, a
            // quoted name) is a phrase when quoted, ANDed terms
            // otherwise.
            if token.contains('"') && terms.len() > 1 {
                return Ok(vec![Clause {
                    kind: ClauseKind::Phrase {
                        field: Some(field),
                        terms,
                    },
                    negated,
                }]);
            }
            return Ok(terms
                .into_iter()
                .map(|term| Clause {
                    kind: ClauseKind::Term {
                        field: Some(field),
                        term,
                    },
                    negated,
                })
                .collect());
        }
        let filter = match op.as_str() {
            "is" => match value.to_ascii_lowercase().as_str() {
                "unread" => Filter::Unread,
                "read" => Filter::Read,
                "flagged" | "starred" => Filter::Flagged,
                other => return Err(format!("unknown is: value {other:?}")),
            },
            "has" => match value.to_ascii_lowercase().as_str() {
                "attachment" | "attachments" => Filter::HasAttachment,
                other => return Err(format!("unknown has: value {other:?}")),
            },
            "before" => Filter::Before(
                parse_date_value(value).ok_or_else(|| format!("bad before: date {value:?}"))?,
            ),
            "after" => Filter::After(
                parse_date_value(value).ok_or_else(|| format!("bad after: date {value:?}"))?,
            ),
            "larger" => Filter::LargerThan(
                parse_size_value(value).ok_or_else(|| format!("bad larger: size {value:?}"))?,
            ),
            "smaller" => Filter::SmallerThan(
                parse_size_value(value).ok_or_else(|| format!("bad smaller: size {value:?}"))?,
            ),
            "in" => Filter::InFolder(value.to_string()),
            _ => return Err(format!("unknown search operator {op}:")),
        };
        return Ok(vec![Clause {
            kind: ClauseKind::Filter(filter),
            negated,
        }]);
    }
    let terms = tokenize(token);
    if terms.is_empty() {
        return Err(format!("unusable search term {token:?}"));
    }
    Ok(terms
        .into_iter()
        .map(|term| Clause {
            kind: ClauseKind::Term { field: None, term },
            negated,
        })
        .collect())
}

// ---------------- rules dry-run ----------------

/// What one rule would do, without doing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulePreview {
    pub rule_id: String,
    pub rule_name: String,
    pub enabled: bool,
    pub matched_count: usize,
    /// Matching message ids, newest first, capped.
    pub matched_ids: Vec<MessageId>,
    /// Action descriptions in rule order.
    pub actions: Vec<String>,
    /// Validation problems; a rule with problems previews as
    /// matching nothing, exactly as applying it would behave
    /// for its structural errors.
    pub problems: Vec<String>,
}

pub const MAX_PREVIEW_IDS: usize = 100;

/// Dry-run every rule over `messages` (typically one folder):
/// which messages each rule would touch, in order, with
/// `stop_processing` honoured across rules per message — the
/// same semantics as [`crate::apply_rules`], minus the doing.
/// This is the "preview before you save a filter that archives
/// your whole inbox" surface.
pub fn preview_rules(rules: &[Rule], messages: &[Message]) -> Vec<RulePreview> {
    let mut stopped: HashSet<&str> = HashSet::new();
    let mut previews = Vec::new();
    for rule in rules {
        let problems = rule.validate();
        let mut matched: Vec<&Message> = Vec::new();
        if problems.is_empty() {
            for message in messages {
                if stopped.contains(message.id.as_str()) {
                    continue;
                }
                if rule.matches(message) {
                    matched.push(message);
                }
            }
        }
        if rule.stop_processing && problems.is_empty() {
            for message in &matched {
                stopped.insert(message.id.as_str());
            }
        }
        matched.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| b.id.cmp(&a.id)));
        previews.push(RulePreview {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            enabled: rule.enabled,
            matched_count: matched.len(),
            matched_ids: matched
                .iter()
                .take(MAX_PREVIEW_IDS)
                .map(|m| m.id.clone())
                .collect(),
            actions: rule.actions.iter().map(|a| a.describe()).collect(),
            problems,
        });
    }
    previews
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Attachment, Condition, Flags, MatchMode, RuleAction};

    fn msg(id: &str, from: &str, subject: &str, body: &str, date: i64) -> Message {
        Message {
            id: id.into(),
            account_id: "acc".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(None, from),
            to: vec![Address::new(None, "me@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.into(),
            date_unix: date,
            body_text: body.into(),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    fn corpus() -> Vec<Message> {
        let mut a = msg(
            "a",
            "alice@example.com",
            "Quarterly report",
            "the quarterly report is attached",
            1_700_000_000,
        );
        a.attachments.push(Attachment {
            filename: "report.pdf".into(),
            content_type: "application/pdf".into(),
            size_bytes: 2_000_000,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        });
        let mut b = msg(
            "b",
            "bob@news.example",
            "Weekly digest",
            "quarterly things and a report of sorts",
            1_700_100_000,
        );
        b.labels.push("bulk".into());
        b.flags.read = true;
        let c = msg(
            "c",
            "alice@example.com",
            "Lunch?",
            "sandwich at noon",
            1_700_200_000,
        );
        vec![a, b, c]
    }

    #[test]
    fn tokenize_splits_addresses_and_folds_case() {
        assert_eq!(
            tokenize("Alice@Example.COM"),
            vec!["alice", "example", "com"]
        );
        assert_eq!(tokenize("  "), Vec::<String>::new());
    }

    #[test]
    fn field_operators_and_filters() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("from:alice", 10).unwrap();
        assert_eq!(hits.len(), 2);
        let hits = index
            .search_text("from:alice has:attachment larger:1mb", 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "a");
        let hits = index.search_text("is:read label:bulk", 10).unwrap();
        assert_eq!(hits[0].message_id, "b");
        assert!(index
            .search_text("is:unread label:bulk", 10)
            .unwrap()
            .is_empty());
        assert!(index.search_text("bogus:x", 10).is_err());
        assert!(index.search_text("before:not-a-date", 10).is_err());
    }

    #[test]
    fn phrase_outranks_scattered_terms() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("\"quarterly report\"", 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].message_id, "a", "adjacent phrase wins");
        assert!(hits[0].score > hits[1].score);
    }

    #[test]
    fn negation_and_or_groups() {
        let index = SearchIndex::build(&corpus());
        let hits = index.search_text("quarterly -label:bulk", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "a");
        let hits = index.search_text("sandwich OR digest", 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(parse_query("OR digest").is_err());
        assert!(parse_query("digest OR").is_err());
    }

    #[test]
    fn date_filters_use_utc_midnight() {
        let index = SearchIndex::build(&corpus());
        // a/b/c are Nov 2023; after:2024-01-01 excludes all.
        assert!(index
            .search_text("after:2024-01-01", 10)
            .unwrap()
            .is_empty());
        assert_eq!(index.search_text("before:2024-01-01", 10).unwrap().len(), 3);
    }

    #[test]
    fn incremental_update_and_remove_are_exact() {
        let mut index = SearchIndex::build(&corpus());
        assert_eq!(index.message_count(), 3);
        let mut changed = corpus().remove(2);
        changed.subject = "Quarterly lunch".into();
        index.add_message(&changed);
        assert_eq!(index.message_count(), 3, "replace, not duplicate");
        assert_eq!(index.search_text("subject:quarterly", 10).unwrap().len(), 2);
        assert!(index.remove_message("c"));
        assert!(!index.remove_message("c"));
        assert_eq!(index.search_text("sandwich", 10).unwrap().len(), 0);
        assert!(index.suggest("quar", 5).contains(&"quarterly".to_string()));
    }

    #[test]
    fn rules_preview_honours_stop_processing() {
        let messages = corpus();
        let rules = vec![
            Rule {
                id: "r1".into(),
                name: "Alice".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::FromDomain("example.com".into())],
                actions: vec![RuleAction::AddLabel("alice".into())],
                stop_processing: true,
            },
            Rule {
                id: "r2".into(),
                name: "Reports".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::SubjectContains("report".into())],
                actions: vec![RuleAction::Flag],
                stop_processing: false,
            },
            Rule {
                id: "r3".into(),
                name: "Broken".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: Vec::new(),
                actions: vec![RuleAction::Flag],
                stop_processing: false,
            },
        ];
        let previews = preview_rules(&rules, &messages);
        assert_eq!(previews[0].matched_count, 2);
        // "a" matched r1 and r1 stops processing, so r2 sees
        // nothing even though a's subject contains "report".
        assert_eq!(previews[1].matched_count, 0);
        assert!(!previews[2].problems.is_empty());
        assert_eq!(previews[2].matched_count, 0);
    }
}
