//! History, bookmarks and downloads models.
//!
//! All three are plain data with search/prune/transition rules —
//! the shell renders them as internal pages. Timestamps are Unix
//! seconds supplied by the caller so the models stay testable.

use std::collections::BTreeSet;

/// Bounds so a hostile page, import file, agent call or corrupt
/// profile cannot grow the library (and the profile file on
/// disk) without limit. Titles/folders are display text, URLs
/// are capped well above any real address.
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_TITLE_CHARS: usize = 512;
pub const MAX_BOOKMARKS: usize = 10_000;
pub const MAX_DOWNLOADS: usize = 1_000;

/// Strip control/bidi-format characters (title spoofing, profile
/// line injection) and cap length on a char boundary.
pub fn clean_display_text(text: &str, max_chars: usize) -> String {
    // ZWJ/ZWNJ are kept (emoji sequences, Persian/Arabic
    // orthography); the invisible format characters around
    // them are spoofing surface and go.
    let cleaned: String = text
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{ad}'
                        | '\u{61c}'
                        | '\u{180e}'
                        | '\u{200b}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .collect();
    // Trim before capping so leading padding cannot eat the
    // whole budget and erase real text.
    cleaned
        .trim()
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// A URL safe to store in history/bookmarks/downloads: http,
/// https or file (plus crabby:// for bookmarks), normalized
/// through the URL parser so userinfo credentials never persist
/// and hostile spellings canonicalize. `data:`/`javascript:`
/// and friends are refused: a stored script/data URL is a
/// click-to-run payload and leaks its whole body into history.
pub fn storable_url(url: &str, allow_internal: bool) -> Option<String> {
    let cleaned = crate::url::preprocess_url_input(url);
    if cleaned.is_empty() || cleaned.len() > MAX_URL_BYTES {
        return None;
    }
    if allow_internal && cleaned.to_ascii_lowercase().starts_with("crabby://") {
        let name = cleaned[9..].split(['/', '?', '#']).next().unwrap_or("");
        return crate::url::InternalPage::from_name(&name.to_ascii_lowercase())
            .map(|page| page.url().to_string());
    }
    let parsed = crate::url::parse_absolute(&cleaned)?;
    if matches!(parsed.scheme.as_str(), "http" | "https" | "file") {
        Some(parsed.display())
    } else {
        None
    }
}

/// Split a manager/agent search query into lowercase tokens.
/// Search is token-AND across fields (every token must appear
/// somewhere in title/URL/folder/tags/note), so "rust async"
/// finds a page titled "Async" on rust-lang.org. Tokens are
/// capped so a hostile query cannot make search quadratic.
pub(crate) fn query_tokens(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .take(16)
        .map(|t| t.to_lowercase())
        .collect()
}

pub(crate) fn matches_tokens<'a>(
    fields: impl IntoIterator<Item = &'a str>,
    tokens: &[String],
) -> bool {
    if tokens.is_empty() {
        return true;
    }
    let hay: Vec<String> = fields.into_iter().map(|f| f.to_lowercase()).collect();
    tokens
        .iter()
        .all(|t| hay.iter().any(|f| f.contains(t.as_str())))
}

/// Host of a stored URL for grouping/forgetting, bracket-aware
/// for IPv6 literals; empty for file URLs without a host.
pub(crate) fn stored_host(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or("");
    if let Some(stripped) = rest.strip_prefix('[') {
        return match stripped.find(']') {
            Some(end) => &rest[..end + 2],
            None => rest,
        };
    }
    rest.split(['/', '?', '#', ':']).next().unwrap_or("")
}

// ---------------- history ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub last_visited: u64,
    pub visit_count: u32,
}

#[derive(Clone, Debug, Default)]
pub struct History {
    entries: Vec<HistoryEntry>, // most recent first
    pub max_entries: usize,
}

impl History {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            max_entries: 5_000,
        }
    }

    /// Record a visit. Internal/data/script pages are not
    /// history. Re-visiting a URL bumps its count and moves it
    /// to the front. Credentials in the URL never persist.
    pub fn record(&mut self, url: &str, title: &str, now: u64) {
        let Some(url) = storable_url(url, false) else {
            return;
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        if let Some(pos) = self.entries.iter().position(|e| e.url == url) {
            let mut e = self.entries.remove(pos);
            e.visit_count = e.visit_count.saturating_add(1);
            e.last_visited = now;
            if !title.is_empty() {
                e.title = title;
            }
            self.entries.insert(0, e);
            return;
        }
        self.entries.insert(
            0,
            HistoryEntry {
                title: if title.is_empty() { url.clone() } else { title },
                url,
                last_visited: now,
                visit_count: 1,
            },
        );
        let cap = if self.max_entries == 0 {
            5_000
        } else {
            self.max_entries
        };
        self.entries.truncate(cap);
    }

    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Token-AND search over title and URL; empty query
    /// returns everything, most recent first.
    pub fn search(&self, query: &str) -> Vec<&HistoryEntry> {
        let tokens = query_tokens(query);
        self.entries
            .iter()
            .filter(|e| matches_tokens([e.title.as_str(), e.url.as_str()], &tokens))
            .collect()
    }

    /// Most-visited first (ties broken by recency) — start-page tiles.
    pub fn top_sites(&self, n: usize) -> Vec<&HistoryEntry> {
        let mut sorted: Vec<&HistoryEntry> = self.entries.iter().collect();
        sorted.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then(b.last_visited.cmp(&a.last_visited))
        });
        sorted.truncate(n);
        sorted
    }

    /// Remove one URL. The input is normalized the same way
    /// recording normalized it, so a differently-cased or
    /// credential-bearing spelling of a stored URL still
    /// removes it (the credentials themselves never stored).
    pub fn remove(&mut self, url: &str) -> bool {
        let target = storable_url(url, false).unwrap_or_else(|| url.to_string());
        let before = self.entries.len();
        self.entries.retain(|e| e.url != target);
        self.entries.len() != before
    }

    /// Forget every entry from one host (case-insensitive,
    /// port-insensitive; IPv6 literals with or without
    /// brackets). Returns how many entries went. This is the
    /// "forget this site" privacy operation: bookmarks and
    /// the reading list are user-saved and untouched.
    pub fn forget_host(&mut self, host: &str) -> usize {
        // Accept "example.com:8443", "[::1]:8080", a root-dot
        // spelling, and a whole URL: this is a privacy
        // operation, so a spelling the caller plausibly hands
        // over must not silently leave entries behind.
        let host = host.trim();
        let from_url;
        let host = if host.contains("://") {
            from_url = crate::url::parse_absolute(host).map(|u| u.host);
            match &from_url {
                Some(h) => h.as_str(),
                None => return 0,
            }
        } else {
            let authority = host.split(['/', '?', '#']).next().unwrap_or("");
            let authority = authority.rsplit('@').next().unwrap_or(authority);
            if authority.starts_with('[') {
                authority.split(']').next().unwrap_or(authority)
            } else {
                authority.split(':').next().unwrap_or(authority)
            }
        };
        let want = host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_lowercase();
        if want.is_empty() {
            return 0;
        }
        let before = self.entries.len();
        self.entries
            .retain(|e| stored_host(&e.url).trim_matches(['[', ']']).to_lowercase() != want);
        before - self.entries.len()
    }

    /// Drop entries last visited before `cutoff`. Returns count.
    pub fn prune_before(&mut self, cutoff: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.last_visited >= cutoff);
        before - self.entries.len()
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Replace contents from a loaded profile (most-recent-first).
    pub fn restore(&mut self, entries: Vec<HistoryEntry>) {
        if self.max_entries == 0 {
            self.max_entries = 5_000;
        }
        // A corrupt/hostile profile gets the same rules as live
        // recording: storable URLs only, deduped, capped.
        let mut seen = std::collections::HashSet::new();
        self.entries = entries
            .into_iter()
            .filter_map(|mut e| {
                e.url = storable_url(&e.url, false)?;
                e.title = clean_display_text(&e.title, MAX_TITLE_CHARS);
                if e.title.is_empty() {
                    e.title = e.url.clone();
                }
                e.visit_count = e.visit_count.max(1);
                seen.insert(e.url.clone()).then_some(e)
            })
            .take(self.max_entries)
            .collect();
    }
}

// ---------------- bookmarks ----------------

/// Day bucket label for the history manager ("Today",
/// "Yesterday", "Earlier"). UTC days; the shell has no local
/// timezone source yet, and the label says so nowhere false --
/// buckets are by UTC calendar day.
pub fn history_day_label(last_visited: u64, now: u64) -> &'static str {
    let day = |t: u64| t / 86_400;
    if day(last_visited) >= day(now) {
        "Today"
    } else if day(last_visited) + 1 == day(now) {
        "Yesterday"
    } else {
        "Earlier"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub folder: String,
    pub added: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Bookmarks {
    items: Vec<Bookmark>,
    next_id: u64,
}

impl Bookmarks {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
        }
    }

    /// Add, or update the title/folder if the URL is already
    /// saved. Returns true when a new bookmark was created.
    /// Non-storable schemes (javascript:/data:/...) are refused
    /// outright, so an import or agent call cannot plant a
    /// click-to-run bookmark; credentials never persist.
    pub fn add(&mut self, title: &str, url: &str, folder: &str, now: u64) -> bool {
        let Some(url) = storable_url(url, true) else {
            return false;
        };
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        let folder = clean_display_text(folder, 128);
        if let Some(existing) = self.items.iter_mut().find(|b| b.url == url) {
            if !title.is_empty() {
                existing.title = title;
            }
            existing.folder = folder;
            return false;
        }
        if self.items.len() >= MAX_BOOKMARKS {
            return false;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.items.push(Bookmark {
            id,
            title: if title.is_empty() { url.clone() } else { title },
            url,
            folder,
            added: now,
        });
        true
    }

    pub fn contains(&self, url: &str) -> bool {
        match storable_url(url, true) {
            Some(normalized) => self.items.iter().any(|b| b.url == normalized),
            None => false,
        }
    }

    /// Star-button behavior. Returns true if now bookmarked.
    pub fn toggle(&mut self, title: &str, url: &str, now: u64) -> bool {
        if self.contains(url) {
            let normalized = storable_url(url, true).unwrap_or_default();
            self.items.retain(|b| b.url != normalized);
            false
        } else {
            // Report the truth: a refused add (script URL,
            // full list) is not "now bookmarked".
            self.add(title, url, "", now);
            self.contains(url)
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|b| b.id != id);
        self.items.len() != before
    }

    pub fn rename(&mut self, id: u64, title: &str) -> bool {
        // A title that cleans to nothing (format characters
        // only) is not a rename and must not blank the old one.
        let title = clean_display_text(title, MAX_TITLE_CHARS);
        if title.is_empty() {
            return false;
        }
        match self.items.iter_mut().find(|b| b.id == id) {
            Some(b) => {
                b.title = title;
                true
            }
            None => false,
        }
    }
    pub fn set_folder(&mut self, id: u64, folder: &str) -> bool {
        match self.items.iter_mut().find(|b| b.id == id) {
            Some(b) => {
                b.folder = clean_display_text(folder, 128);
                true
            }
            _ => false,
        }
    }
    pub fn items(&self) -> &[Bookmark] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn folders(&self) -> Vec<String> {
        self.items
            .iter()
            .map(|b| b.folder.clone())
            .filter(|f| !f.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn in_folder<'a>(&'a self, folder: &'a str) -> Vec<&'a Bookmark> {
        self.items.iter().filter(|b| b.folder == folder).collect()
    }

    /// Token-AND search over title, URL and folder.
    pub fn search(&self, query: &str) -> Vec<&Bookmark> {
        let tokens = query_tokens(query);
        self.items
            .iter()
            .filter(|b| {
                matches_tokens(
                    [b.title.as_str(), b.url.as_str(), b.folder.as_str()],
                    &tokens,
                )
            })
            .collect()
    }

    /// Replace contents from a loaded profile.
    pub fn restore(&mut self, items: Vec<Bookmark>) {
        let mut seen = std::collections::HashSet::new();
        self.items = items
            .into_iter()
            .filter_map(|mut b| {
                b.url = storable_url(&b.url, true)?;
                b.title = clean_display_text(&b.title, MAX_TITLE_CHARS);
                if b.title.is_empty() {
                    b.title = b.url.clone();
                }
                b.folder = clean_display_text(&b.folder, 128);
                seen.insert(b.url.clone()).then_some(b)
            })
            .take(MAX_BOOKMARKS)
            .collect();
        // Renumber: profile ids may collide after filtering.
        for (i, b) in self.items.iter_mut().enumerate() {
            b.id = (i + 1) as u64;
        }
        self.next_id = self.items.len() as u64 + 1;
    }

    /// Netscape bookmark-file export (the format every browser
    /// imports). Ungrouped bookmarks first, then one
    /// `<H3>folder</H3><DL>` group per folder (first-appearance
    /// order, add order inside), so folders round-trip through
    /// [`Self::import_html`] and other browsers.
    pub fn export_html(&self) -> String {
        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" \
             CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n\
             <H1>Bookmarks</H1>\n<DL><p>\n",
        );
        let line = |out: &mut String, b: &Bookmark, indent: &str| {
            out.push_str(&format!(
                "{indent}<DT><A HREF=\"{}\" ADD_DATE=\"{}\">{}</A>\n",
                html_escape(&b.url),
                b.added,
                html_escape(&b.title),
            ));
        };
        for b in self.items.iter().filter(|b| b.folder.is_empty()) {
            line(&mut out, b, "    ");
        }
        let mut folders: Vec<&str> = Vec::new();
        for b in &self.items {
            if !b.folder.is_empty() && !folders.contains(&b.folder.as_str()) {
                folders.push(&b.folder);
            }
        }
        for folder in folders {
            out.push_str(&format!(
                "    <DT><H3>{}</H3>\n    <DL><p>\n",
                html_escape(folder)
            ));
            for b in self.items.iter().filter(|b| b.folder == folder) {
                line(&mut out, b, "        ");
            }
            out.push_str("    </DL><p>\n");
        }
        out.push_str("</DL><p>\n");
        out
    }

    /// Import the same format (also reads Chrome/Firefox
    /// exports): anchors become bookmarks with their folder
    /// path (nested `<H3>`/`<DL>` groups joined with `/`) and
    /// `ADD_DATE` preserved. Non-storable schemes
    /// (`javascript:`/`data:`/...) are refused by the same
    /// gate as live adds, so an import file cannot plant a
    /// click-to-run bookmark. Returns count of newly added
    /// bookmarks; re-importing updates titles/folders in
    /// place and adds nothing.
    pub fn import_html(&mut self, html: &str, now: u64) -> usize {
        let mut added = 0;
        for link in parse_netscape_links(html) {
            // An ungrouped re-import must not wipe a folder the
            // user already filed the bookmark under.
            let folder = if link.folder.is_empty() {
                match storable_url(&link.url, true) {
                    Some(normalized) => self
                        .items
                        .iter()
                        .find(|b| b.url == normalized)
                        .map(|b| b.folder.clone())
                        .unwrap_or_default(),
                    None => String::new(),
                }
            } else {
                link.folder.clone()
            };
            if self.add(&link.title, &link.url, &folder, link.added.unwrap_or(now)) {
                added += 1;
            }
        }
        added
    }
}

/// One anchor from a Netscape bookmark/reading-list file.
/// Shared by bookmark and reading-list import so both read
/// Chrome/Firefox exports (folders, `ADD_DATE`, Firefox
/// `TAGS`, `<DD>` descriptions) the same way.
pub(crate) struct ImportedLink {
    pub url: String,
    pub title: String,
    pub folder: String,
    pub tags: Vec<String>,
    pub note: String,
    pub added: Option<u64>,
    /// Crabby reading-list extension attribute; other
    /// browsers ignore it, and their files simply import
    /// as unread.
    pub read: Option<u64>,
}

/// Bound the import scan: a multi-GB "bookmark file" is not one.
pub(crate) const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_IMPORT_LINKS: usize = MAX_BOOKMARKS;
/// 2100-01-01: `ADD_DATE` values past this are corrupt, not dates.
const MAX_IMPORT_DATE: u64 = 4_102_444_800;

fn find_ascii_ci(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len())
        .find(|&i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// Text between tags with inner markup removed and entities
/// decoded. Bounded by the caller's slice.
fn strip_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_tag = false;
    for c in text.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    html_unescape(out.trim())
}

/// Parse `name=value` attributes from a tag body (the part
/// between the tag name and `>`). Values may be double-,
/// single- or unquoted; names match case-insensitively.
fn tag_attr(body: &str, want: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &body[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = &body[value_start..i];
                i = (i + 1).min(bytes.len());
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = &body[value_start..i];
            }
        }
        if name.eq_ignore_ascii_case(want) {
            return Some(html_unescape(value));
        }
        if i == name_start {
            i += 1; // never spin on hostile punctuation
        }
    }
    None
}

fn import_date(value: Option<String>) -> Option<u64> {
    value?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|&t| t > 0 && t <= MAX_IMPORT_DATE)
}

/// Hostile-input-safe Netscape parser. It scans bytes with
/// ASCII case-insensitive tag matching instead of indexing a
/// lowercased copy (lowercasing can change byte lengths and
/// misalign every later slice), truncates on a char boundary,
/// caps links, and never panics: malformed tags are skipped,
/// unclosed anchors/folders just end the useful input.
pub(crate) fn parse_netscape_links(html: &str) -> Vec<ImportedLink> {
    let mut end = html.len().min(MAX_IMPORT_BYTES);
    while end > 0 && !html.is_char_boundary(end) {
        end -= 1;
    }
    let html = &html[..end];
    let bytes = html.as_bytes();
    let mut links: Vec<ImportedLink> = Vec::new();
    // One entry per open <DL>: the folder heading that
    // introduced it, if any.
    let mut stack: Vec<Option<String>> = Vec::new();
    let mut pending_folder: Option<String> = None;
    let mut i = 0;
    while i < bytes.len() && links.len() < MAX_IMPORT_LINKS {
        let Some(lt) = bytes[i..].iter().position(|&b| b == b'<').map(|r| i + r) else {
            break;
        };
        // Tag end, respecting quoted attribute values.
        let mut j = lt + 1;
        let mut quote = 0u8;
        while j < bytes.len() {
            let b = bytes[j];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            break; // unclosed tag: nothing trustworthy after it
        }
        let inner = &html[lt + 1..j];
        let (closing, rest) = match inner.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        let name = &rest[..name_len];
        let body = &rest[name_len..];
        i = j + 1;
        if name.eq_ignore_ascii_case("dl") {
            if closing {
                stack.pop();
            } else {
                stack.push(pending_folder.take());
            }
        } else if !closing && name.eq_ignore_ascii_case("h3") {
            let window = &bytes[..bytes.len().min(i + 4096)];
            if let Some(close) = find_ascii_ci(window, i, b"</h3") {
                pending_folder = Some(clean_display_text(&strip_tags(&html[i..close]), 128));
                i = close;
            }
        } else if !closing && name.eq_ignore_ascii_case("a") {
            let Some(url) = tag_attr(body, "href") else {
                continue;
            };
            let window = &bytes[..bytes.len().min(i + 65_536)];
            let (title, after) = match find_ascii_ci(window, i, b"</a") {
                Some(close) => (strip_tags(&html[i..close]), close),
                None => (String::new(), i),
            };
            i = after;
            // Optional <DD> description right after the anchor
            // is the note (Firefox writes bookmark descriptions
            // this way; our reading-list export does too).
            let mut note = String::new();
            // Start after the </A> close tag itself.
            let after_close = bytes[i..]
                .iter()
                .position(|&b| b == b'>')
                .map(|r| i + r + 1)
                .unwrap_or(i);
            let window = &bytes[..bytes.len().min(after_close + 512)];
            if let Some(dd) = find_ascii_ci(window, after_close, b"<dd") {
                let between = &html[after_close..dd];
                let only_markup = between
                    .chars()
                    .all(|c| c.is_whitespace() || "<>/pP".contains(c));
                if only_markup {
                    if let Some(gt) = bytes[dd..].iter().position(|&b| b == b'>') {
                        let text_start = dd + gt + 1;
                        let text_end = bytes[text_start..]
                            .iter()
                            .position(|&b| b == b'<')
                            .map(|r| text_start + r)
                            .unwrap_or(bytes.len());
                        note = strip_tags(&html[text_start..text_end]);
                        i = text_end;
                    }
                }
            }
            let folder = stack
                .iter()
                .filter_map(|f| f.as_deref())
                .filter(|f| !f.is_empty())
                .collect::<Vec<_>>()
                .join("/");
            links.push(ImportedLink {
                url,
                title,
                folder,
                tags: tag_attr(body, "tags")
                    .map(|t| t.split(',').map(|t| t.trim().to_string()).collect())
                    .unwrap_or_default(),
                note,
                added: import_date(tag_attr(body, "add_date")),
                read: import_date(tag_attr(body, "crabby_read_date")),
            });
        }
    }
    links
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Single-pass entity decoding: named entities plus decimal
/// and hex numeric references (`&#8212;`, `&#x2014;`, as
/// Chrome/Firefox exports write non-ASCII titles). Unknown or
/// malformed entities stay literal; decoding never recurses,
/// so `&amp;lt;` becomes `&lt;`, not `<`.
pub fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let decoded = tail[1..]
            .find(';')
            .filter(|&semi| semi <= 10)
            .and_then(|semi| {
                let entity = &tail[1..1 + semi];
                let ch = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ => entity
                        .strip_prefix('#')
                        .and_then(|num| {
                            num.strip_prefix(['x', 'X'])
                                .map(|hex| u32::from_str_radix(hex, 16))
                                .unwrap_or_else(|| num.parse::<u32>())
                                .ok()
                        })
                        .and_then(char::from_u32)
                        .filter(|c| *c != '\0'),
                }?;
                Some((ch, semi + 2))
            });
        match decoded {
            Some((ch, consumed)) => {
                out.push(ch);
                rest = &tail[consumed..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------- downloads ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadState {
    Queued,
    Active,
    Paused,
    Complete,
    Failed,
    Cancelled,
}

impl DownloadState {
    pub fn label(self) -> &'static str {
        match self {
            DownloadState::Queued => "Queued",
            DownloadState::Active => "Downloading",
            DownloadState::Paused => "Paused",
            DownloadState::Complete => "Complete",
            DownloadState::Failed => "Failed",
            DownloadState::Cancelled => "Cancelled",
        }
    }
    pub fn is_finished(self) -> bool {
        matches!(
            self,
            DownloadState::Complete | DownloadState::Failed | DownloadState::Cancelled
        )
    }
}

#[derive(Clone, Debug)]
pub struct Download {
    pub id: u64,
    pub filename: String,
    pub source_url: String,
    pub total_bytes: Option<u64>,
    pub received_bytes: u64,
    pub state: DownloadState,
    pub started: u64,
    pub error: Option<String>,
    /// Where the completed file was saved (real downloads);
    /// None for list-only/legacy entries.
    pub saved_path: Option<String>,
    /// HTTP validators from the response that produced the
    /// bytes held so far. Resume is only safe with one of
    /// these (`If-Range`); without, a retry must restart.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// Fetch attempts so far (1 = first try). Bounded by
    /// [`MAX_DOWNLOAD_ATTEMPTS`] so retry cannot loop forever.
    pub attempts: u32,
    /// SHA-256 (lowercase hex) of the saved bytes, recorded
    /// only after verification at completion.
    pub sha256: Option<String>,
    /// Optional caller-pinned SHA-256 the saved bytes must
    /// match; a mismatch fails the download before saving.
    pub expected_sha256: Option<String>,
}

/// Retry bound: a download that keeps failing stays failed
/// instead of hammering the server on every resume click.
pub const MAX_DOWNLOAD_ATTEMPTS: u32 = 5;
/// Validator strings are server-controlled; cap them.
pub const MAX_VALIDATOR_CHARS: usize = 256;

/// Clean an HTTP validator (ETag / Last-Modified) for storage
/// and later `If-Range` use: control/bidi chars stripped,
/// length capped, empty becomes None. Weak ETags (`W/"..."`)
/// are kept verbatim -- If-Range must send the exact value,
/// and the resume planner refuses weak validators (RFC 9110:
/// If-Range requires a strong validator).
pub fn clean_validator(value: Option<&str>) -> Option<String> {
    let cleaned = clean_display_text(value?, MAX_VALIDATOR_CHARS);
    (!cleaned.is_empty()).then_some(cleaned)
}

/// A validated SHA-256 pin: exactly 64 hex chars, normalized
/// to lowercase. Anything else is refused, never stored.
pub fn clean_sha256(value: &str) -> Option<String> {
    let v = value.trim();
    (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then(|| v.to_ascii_lowercase())
}

/// How a paused/failed download may continue. The fetch layer
/// is whole-body today, so this is the contract a streaming
/// resume must obey; it is also what `retry` uses to decide
/// whether held bytes may be kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumePlan {
    /// Nothing held (or nothing trustworthy): fetch from byte 0.
    Fresh { reason: &'static str },
    /// Send `Range: bytes=<from>-` with `If-Range: <validator>`.
    /// A 200 (not 206) answer means the resource changed:
    /// discard held bytes, never append.
    Range { from: u64, if_range: String },
    /// All bytes already held; only verification remains.
    VerifyOnly,
    /// Complete/cancelled/attempts exhausted: no resume.
    NotResumable { reason: &'static str },
}

impl Download {
    pub fn progress(&self) -> Option<f32> {
        match self.total_bytes {
            Some(total) if total > 0 => {
                Some((self.received_bytes as f32 / total as f32).clamp(0.0, 1.0))
            }
            _ => None,
        }
    }
    pub fn eta_seconds(&self, bytes_per_sec: u64) -> Option<u64> {
        let total = self.total_bytes?;
        if bytes_per_sec == 0 || self.state != DownloadState::Active {
            return None;
        }
        Some(total.saturating_sub(self.received_bytes) / bytes_per_sec)
    }
    /// Strong validator usable for If-Range: a strong ETag
    /// first, else Last-Modified. Weak ETags never qualify.
    pub fn strong_validator(&self) -> Option<&str> {
        if let Some(etag) = &self.etag {
            if !etag.starts_with("W/") {
                return Some(etag);
            }
        }
        self.last_modified.as_deref()
    }

    pub fn resume_plan(&self) -> ResumePlan {
        match self.state {
            DownloadState::Complete => {
                return ResumePlan::NotResumable {
                    reason: "already complete",
                }
            }
            DownloadState::Cancelled => {
                return ResumePlan::NotResumable {
                    reason: "cancelled downloads restart as a new download",
                }
            }
            DownloadState::Active | DownloadState::Queued => {
                return ResumePlan::NotResumable {
                    reason: "already in progress",
                }
            }
            DownloadState::Paused | DownloadState::Failed => {}
        }
        if self.attempts >= MAX_DOWNLOAD_ATTEMPTS {
            return ResumePlan::NotResumable {
                reason: "retry limit reached",
            };
        }
        if self.received_bytes == 0 {
            return ResumePlan::Fresh {
                reason: "no bytes held",
            };
        }
        if let Some(total) = self.total_bytes {
            if self.received_bytes >= total {
                return ResumePlan::VerifyOnly;
            }
        }
        match self.strong_validator() {
            Some(v) => ResumePlan::Range {
                from: self.received_bytes,
                if_range: v.to_string(),
            },
            None => ResumePlan::Fresh {
                reason: "no strong validator; appending could splice two versions",
            },
        }
    }

    pub fn size_label(&self) -> String {
        match self.total_bytes {
            Some(total) => format!(
                "{} of {}",
                human_bytes(self.received_bytes),
                human_bytes(total)
            ),
            None => human_bytes(self.received_bytes),
        }
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Last path segment of a URL as a safe local filename: query and
/// fragment dropped, percent-escapes decoded for common cases,
/// path separators and Windows-illegal characters replaced, and
/// `..`/empty results fall back to `download`.
pub fn filename_from_url(url: &str) -> String {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .trim_end_matches('/');
    let last = path.rsplit('/').next().unwrap_or("");
    sanitize_filename(&percent_decode(last))
}

pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            // Bidi/format controls can spoof the displayed name
            // (e.g. U+202E reversing the extension).
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}' => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches(['.', ' ']).trim();
    // A leading dash reads as a flag to tools that open the file.
    let trimmed = trimmed.strip_prefix('-').unwrap_or(trimmed).trim_start();
    if trimmed.is_empty() {
        return "download".to_string();
    }
    // Windows reserved device stems cannot be created there.
    let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
    let mut name = if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM0"
            | "LPT0"
            | "CONIN$"
            | "CONOUT$"
    ) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    };
    // Cap well under the 255-byte filesystem limit, keeping a
    // short extension, on a char boundary.
    const MAX_NAME_BYTES: usize = 200;
    if name.len() > MAX_NAME_BYTES {
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| !e.is_empty() && e.len() <= 10)
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let mut cut = MAX_NAME_BYTES - ext.len();
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        name.truncate(cut);
        name.push_str(&ext);
    }
    name
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Byte-based: slicing the &str here panics when the
        // two bytes after '%' split a multi-byte char.
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => Some(hi * 16 + lo),
                _ => None,
            }
        } else {
            None
        };
        if let Some(v) = decoded {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Debug, Default)]
pub struct Downloads {
    items: Vec<Download>, // newest first
    next_id: u64,
}

impl Downloads {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
        }
    }

    pub fn start(&mut self, url: &str, total_bytes: Option<u64>, now: u64) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        // Cap the list: prune oldest finished first, then oldest.
        while self.items.len() >= MAX_DOWNLOADS {
            let victim = self
                .items
                .iter()
                .rposition(|d| d.state.is_finished())
                .unwrap_or(self.items.len() - 1);
            self.items.remove(victim);
        }
        // A data: source URL is the file body itself; never
        // persist it into the profile/download list.
        let source_url =
            storable_url(url, false).unwrap_or_else(|| "data: (embedded download)".to_string());
        self.items.insert(
            0,
            Download {
                id,
                filename: filename_from_url(url),
                source_url,
                total_bytes,
                received_bytes: 0,
                state: DownloadState::Active,
                started: now,
                error: None,
                saved_path: None,
                etag: None,
                last_modified: None,
                attempts: 1,
                sha256: None,
                expected_sha256: None,
            },
        );
        id
    }

    /// Start with a server/link-suggested filename (already
    /// sanitized by the caller; sanitized again here).
    pub fn start_named(
        &mut self,
        url: &str,
        filename: &str,
        total_bytes: Option<u64>,
        now: u64,
    ) -> u64 {
        let id = self.start(url, total_bytes, now);
        if let Some(d) = self.get_mut(id) {
            d.filename = sanitize_filename(filename);
        }
        id
    }

    /// Record response metadata (total + validators) for a
    /// download in flight. Validators are cleaned/capped;
    /// a later response replaces them (the bytes held then
    /// belong to that response).
    pub fn note_response(
        &mut self,
        id: u64,
        total_bytes: Option<u64>,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                if total_bytes.is_some() {
                    d.total_bytes = total_bytes;
                }
                if let Some(v) = clean_validator(etag) {
                    d.etag = Some(v);
                }
                if let Some(v) = clean_validator(last_modified) {
                    d.last_modified = Some(v);
                }
                true
            }
            _ => false,
        }
    }

    /// Pin the SHA-256 the finished bytes must match.
    /// Refused (false) for malformed pins or finished rows.
    pub fn set_expected_sha256(&mut self, id: u64, hex: &str) -> bool {
        let Some(pin) = clean_sha256(hex) else {
            return false;
        };
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.expected_sha256 = Some(pin);
                true
            }
            _ => false,
        }
    }

    /// Verify candidate bytes against the recorded total and
    /// the optional SHA-256 pin BEFORE they are saved.
    /// Returns the bytes' SHA-256 hex on success; on failure
    /// the download is marked Failed with the reason and
    /// nothing may be saved. This is what stops a truncated
    /// or substituted body from being recorded Complete.
    pub fn verify_bytes(&mut self, id: u64, bytes: &[u8]) -> Result<String, String> {
        let Some(d) = self.get_mut(id) else {
            return Err(format!("no download with id {id}"));
        };
        if d.state.is_finished() {
            return Err(format!("download {id} is already finished"));
        }
        let digest = crate::downloads::sha256_hex(bytes);
        let problem = if let Some(total) = d.total_bytes {
            (bytes.len() as u64 != total).then(|| {
                format!(
                    "size mismatch: server promised {} but {} arrived; nothing was saved",
                    human_bytes(total),
                    human_bytes(bytes.len() as u64)
                )
            })
        } else {
            None
        }
        .or_else(|| {
            d.expected_sha256
                .as_ref()
                .filter(|pin| *pin != &digest)
                .map(|pin| {
                    format!("SHA-256 mismatch: expected {pin}, got {digest}; nothing was saved")
                })
        });
        match problem {
            Some(msg) => {
                d.state = DownloadState::Failed;
                d.error = Some(clean_display_text(&msg, MAX_TITLE_CHARS));
                Err(msg)
            }
            None => Ok(digest),
        }
    }

    /// Mark complete with the path the bytes were saved to.
    /// A known total that disagrees with `received` is a
    /// truncation, not a completion: the row fails instead
    /// of silently rewriting the total to whatever arrived.
    pub fn complete(&mut self, id: u64, received: u64, saved_path: &str) -> bool {
        self.complete_verified(id, received, saved_path, None)
    }

    /// [`complete`](Self::complete) plus the verified SHA-256
    /// of the saved bytes (from [`verify_bytes`](Self::verify_bytes)).
    /// A digest that contradicts a pinned expectation fails
    /// the row even if the caller skipped verification.
    pub fn complete_verified(
        &mut self,
        id: u64,
        received: u64,
        saved_path: &str,
        sha256: Option<&str>,
    ) -> bool {
        let Some(d) = self.get_mut(id) else {
            return false;
        };
        if d.state.is_finished() {
            return false;
        }
        let digest = sha256.and_then(clean_sha256);
        let problem = if let Some(total) = d.total_bytes {
            (received != total).then(|| {
                format!(
                    "size mismatch: expected {} but {} was saved",
                    human_bytes(total),
                    human_bytes(received)
                )
            })
        } else {
            None
        }
        .or_else(|| match (&d.expected_sha256, &digest) {
            (Some(pin), Some(got)) if pin != got => {
                Some(format!("SHA-256 mismatch: expected {pin}, got {got}"))
            }
            (Some(_), None) => {
                Some("a SHA-256 was pinned but completion carried no verified digest".into())
            }
            _ => None,
        });
        if let Some(msg) = problem {
            d.state = DownloadState::Failed;
            d.error = Some(clean_display_text(&msg, MAX_TITLE_CHARS));
            return false;
        }
        d.received_bytes = received;
        d.total_bytes = Some(received);
        d.state = DownloadState::Complete;
        d.saved_path = Some(saved_path.to_string());
        d.error = None;
        if digest.is_some() {
            d.sha256 = digest;
        }
        // The saved name may differ (collision suffix).
        if let Some(name) = std::path::Path::new(saved_path).file_name() {
            d.filename = name.to_string_lossy().into_owned();
        }
        true
    }

    /// Retry a paused/failed download within the attempt
    /// bound. Held bytes are kept only when the resume plan
    /// can range-request them safely; otherwise the retry
    /// restarts from byte 0 (validators dropped with them).
    /// Returns the plan the fetch layer must follow.
    pub fn retry(&mut self, id: u64) -> Option<ResumePlan> {
        let plan = self.items.iter().find(|d| d.id == id)?.resume_plan();
        if matches!(plan, ResumePlan::NotResumable { .. }) {
            return None;
        }
        let d = self.get_mut(id)?;
        d.attempts = d.attempts.saturating_add(1);
        d.error = None;
        d.state = DownloadState::Queued;
        if matches!(plan, ResumePlan::Fresh { .. }) {
            d.received_bytes = 0;
            d.etag = None;
            d.last_modified = None;
        }
        Some(plan)
    }

    pub fn get(&self, id: u64) -> Option<&Download> {
        self.items.iter().find(|d| d.id == id)
    }

    /// Queued (retry planned) -> Active: the GUI ranged
    /// fetch is about to run (Leap-19).
    pub fn activate(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Queued => {
                d.state = DownloadState::Active;
                true
            }
            _ => false,
        }
    }

    /// Record the exact held `.part` size from disk and
    /// hold the row Paused (Leap-19 pause wiring): resume
    /// planning trusts `received_bytes`, so it must be the
    /// on-disk truth, never a stale progress report. Held
    /// bytes clamp to a known total; finished rows refuse.
    pub fn hold_paused(&mut self, id: u64, held: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.received_bytes = match d.total_bytes {
                    Some(total) => held.min(total),
                    None => held,
                };
                d.state = DownloadState::Paused;
                true
            }
            _ => false,
        }
    }

    /// Sync held bytes after a ranged append/restart
    /// without completing the row (verification/publish
    /// decides completion, not progress).
    pub fn note_held(&mut self, id: u64, held: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.received_bytes = match d.total_bytes {
                    Some(total) => held.min(total),
                    None => held,
                };
                true
            }
            _ => false,
        }
    }

    pub fn resume_plan(&self, id: u64) -> Option<ResumePlan> {
        self.items
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.resume_plan())
    }

    pub fn items(&self) -> &[Download] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn active_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.state == DownloadState::Active)
            .count()
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut Download> {
        self.items.iter_mut().find(|d| d.id == id)
    }

    /// Advance progress; reaching the total completes the download.
    pub fn advance(&mut self, id: u64, received: u64) {
        if let Some(d) = self.get_mut(id) {
            if d.state == DownloadState::Active {
                // Progress never regresses: a stale/duplicate
                // report must not rewind held bytes (resume
                // planning trusts this number).
                d.received_bytes = d.received_bytes.max(received);
                if let Some(total) = d.total_bytes {
                    if d.received_bytes >= total {
                        d.received_bytes = total;
                        d.state = DownloadState::Complete;
                    }
                }
            }
        }
    }

    pub fn pause(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Active => {
                d.state = DownloadState::Paused;
                true
            }
            _ => false,
        }
    }
    pub fn resume(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if d.state == DownloadState::Paused => {
                d.state = DownloadState::Active;
                true
            }
            _ => false,
        }
    }
    pub fn cancel(&mut self, id: u64) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.state = DownloadState::Cancelled;
                true
            }
            _ => false,
        }
    }
    pub fn fail(&mut self, id: u64, error: impl Into<String>) -> bool {
        match self.get_mut(id) {
            Some(d) if !d.state.is_finished() => {
                d.state = DownloadState::Failed;
                d.error = Some(clean_display_text(&error.into(), MAX_TITLE_CHARS));
                true
            }
            _ => false,
        }
    }

    /// Remove finished entries from the list (files untouched).
    /// Token-AND search over filename, source URL and state
    /// label, so "complete pdf" narrows by both.
    pub fn search(&self, query: &str) -> Vec<&Download> {
        let tokens = query_tokens(query);
        self.items
            .iter()
            .filter(|d| {
                matches_tokens(
                    [d.filename.as_str(), d.source_url.as_str(), d.state.label()],
                    &tokens,
                )
            })
            .collect()
    }
    pub fn clear_finished(&mut self) -> usize {
        let before = self.items.len();
        self.items.retain(|d| !d.state.is_finished());
        before - self.items.len()
    }

    pub fn clear_all(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        n
    }

    /// Replace contents from a loaded profile.
    pub fn restore(&mut self, items: Vec<Download>) {
        self.items = items
            .into_iter()
            .map(|mut d| {
                d.filename = sanitize_filename(&d.filename);
                d.source_url = storable_url(&d.source_url, false)
                    .unwrap_or_else(|| "data: (embedded download)".to_string());
                d.error = d.error.map(|e| clean_display_text(&e, MAX_TITLE_CHARS));
                d.etag = clean_validator(d.etag.as_deref());
                d.last_modified = clean_validator(d.last_modified.as_deref());
                d.sha256 = d.sha256.as_deref().and_then(clean_sha256);
                d.expected_sha256 = d.expected_sha256.as_deref().and_then(clean_sha256);
                d.attempts = d.attempts.clamp(1, MAX_DOWNLOAD_ATTEMPTS);
                if d.state == DownloadState::Active {
                    d.state = DownloadState::Paused;
                }
                // Held bytes cannot exceed the promised total,
                // and a Complete row whose sizes disagree is a
                // truncated save, not a completion.
                if let Some(total) = d.total_bytes {
                    if d.state == DownloadState::Complete && d.received_bytes != total {
                        d.state = DownloadState::Failed;
                        d.error = Some(
                            "restored as failed: saved size disagrees with the recorded total"
                                .into(),
                        );
                    }
                    d.received_bytes = d.received_bytes.min(total);
                }
                d
            })
            .take(MAX_DOWNLOADS)
            .collect();
        for (i, d) in self.items.iter_mut().enumerate() {
            d.id = (i + 1) as u64;
        }
        self.next_id = self.items.len() as u64 + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_dedupes_counts_and_skips_internal() {
        let mut h = History::new();
        h.record("crabby://history", "History", 10);
        assert!(h.is_empty());
        h.record("https://example.com/", "Example", 10);
        h.record("https://example.org/", "Org", 20);
        h.record("https://example.com/", "Example Domain", 30);
        assert_eq!(h.len(), 2);
        assert_eq!(h.entries()[0].url, "https://example.com/");
        assert_eq!(h.entries()[0].visit_count, 2);
        assert_eq!(h.entries()[0].title, "Example Domain");
        assert_eq!(h.search("ORG").len(), 1);
        assert_eq!(h.top_sites(1)[0].url, "https://example.com/");
        assert_eq!(h.prune_before(25), 1);
        assert!(h.remove("https://example.com/"));
        assert!(h.is_empty());
    }

    #[test]
    fn bookmark_toggle_and_folders() {
        let mut b = Bookmarks::new();
        assert!(b.toggle("CrabbyFiles", "https://crabbyfiles.com/", 1));
        assert!(b.contains("https://crabbyfiles.com/"));
        assert!(!b.toggle("CrabbyFiles", "https://crabbyfiles.com/", 2));
        b.add("Docs", "https://example.com/docs", "Reading", 3);
        b.add("Docs v2", "https://example.com/docs", "Reading", 4);
        assert_eq!(b.len(), 1);
        assert_eq!(b.items()[0].title, "Docs v2");
        assert_eq!(b.folders(), vec!["Reading".to_string()]);
        assert_eq!(b.in_folder("Reading").len(), 1);
    }

    #[test]
    fn bookmark_export_import_roundtrip() {
        let mut b = Bookmarks::new();
        b.add("A & B", "https://example.com/?a=1&b=2", "", 100);
        b.add("Plain", "https://example.org/", "", 101);
        let html = b.export_html();
        assert!(html.contains("NETSCAPE-Bookmark-file-1"));
        let mut imported = Bookmarks::new();
        assert_eq!(imported.import_html(&html, 200), 2);
        assert_eq!(imported.items()[0].title, "A & B");
        assert_eq!(imported.items()[0].url, "https://example.com/?a=1&b=2");
        // Re-import adds nothing new.
        assert_eq!(imported.import_html(&html, 201), 0);
    }

    #[test]
    fn download_lifecycle_and_progress() {
        let mut d = Downloads::new();
        let id = d.start(
            "https://example.com/files/report%20final.pdf?dl=1",
            Some(1000),
            5,
        );
        assert_eq!(d.items()[0].filename, "report final.pdf");
        d.advance(id, 250);
        assert_eq!(d.items()[0].progress(), Some(0.25));
        assert_eq!(d.items()[0].eta_seconds(250), Some(3));
        assert!(d.pause(id));
        d.advance(id, 900); // paused: no progress
        assert_eq!(d.items()[0].received_bytes, 250);
        assert!(d.resume(id));
        d.advance(id, 5000); // overshoot clamps and completes
        assert_eq!(d.items()[0].state, DownloadState::Complete);
        assert_eq!(d.items()[0].received_bytes, 1000);
        assert!(!d.cancel(id)); // finished downloads cannot cancel
        assert_eq!(d.clear_finished(), 1);
        assert!(d.is_empty());
    }

    #[test]
    fn filename_safety() {
        assert_eq!(
            filename_from_url("https://x.example/../../etc/passwd"),
            "passwd"
        );
        assert_eq!(filename_from_url("https://x.example/"), "x.example");
        assert_eq!(sanitize_filename(".."), "download");
        assert_eq!(sanitize_filename("a/b:c*.txt"), "a_b_c_.txt");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn manager_search_rename_and_day_labels() {
        let mut d = Downloads::new();
        d.start("https://example.com/files/Field-Guide.pdf", Some(10), 1);
        d.start("https://example.com/app.zip", Some(10), 2);
        assert_eq!(d.search("field").len(), 1);
        assert_eq!(d.search("EXAMPLE").len(), 2);
        assert_eq!(d.search("").len(), 2);
        let mut b = Bookmarks::new();
        b.add("Old", "https://example.com/", "", 1);
        let id = b.items()[0].id;
        assert!(b.rename(id, "New name"));
        assert!(b.set_folder(id, "Reading"));
        assert_eq!(b.items()[0].title, "New name");
        assert_eq!(b.folders(), vec!["Reading".to_string()]);
        assert!(!b.rename(999, "x"));
        let now = 86_400 * 100 + 3600;
        assert_eq!(history_day_label(now, now), "Today");
        assert_eq!(history_day_label(now - 86_400, now), "Yesterday");
        assert_eq!(history_day_label(now - 86_400 * 9, now), "Earlier");
    }

    #[test]
    fn leap2_library_privacy_and_bounds() {
        let mut h = History::new();
        h.record("data:text/html,<h1>secret</h1>", "Data", 1);
        h.record("javascript:alert(1)", "JS", 2);
        h.record(
            "https://user:pass@example.com/a?x=1",
            "Ex\nample\u{202e}",
            3,
        );
        assert_eq!(h.len(), 1);
        assert_eq!(h.entries()[0].url, "https://example.com/a?x=1");
        assert!(!h.entries()[0].title.contains('\n'));
        let mut b = Bookmarks::new();
        assert!(!b.add("Evil", "javascript:alert(1)", "", 1));
        assert!(!b.add("Evil", "data:text/html,hi", "", 1));
        assert!(b.add("Ok", "https://user:pass@example.com/", "", 1));
        assert_eq!(b.items()[0].url, "https://example.com/");
        // Import cannot plant script bookmarks either.
        let html =
            "<DT><A HREF=\"javascript:alert(1)\">x</A><DT><A HREF=\"https://ok.example/\">ok</A>";
        assert_eq!(b.import_html(html, 2), 1);
        // Restore filters hostile profile rows.
        let mut b2 = Bookmarks::new();
        b2.restore(vec![Bookmark {
            id: 9,
            title: "x".into(),
            url: "javascript:alert(1)".into(),
            folder: "".into(),
            added: 0,
        }]);
        assert!(b2.is_empty());
        // Filename spoofing / reserved / flag names.
        assert_eq!(sanitize_filename("-rf.txt"), "rf.txt");
        assert_eq!(sanitize_filename("CONIN$.txt"), "_CONIN$.txt");
        assert!(!sanitize_filename("report\u{202e}fdp.exe").contains('\u{202e}'));
        assert_eq!(sanitize_filename("name.txt. ."), "name.txt");
    }

    #[test]
    fn leap3_resume_plan_and_retry_bounds() {
        let mut d = Downloads::new();
        let id = d.start("https://example.com/big.zip", Some(1000), 1);
        d.advance(id, 400);
        d.advance(id, 100); // regression ignored
        assert_eq!(d.items()[0].received_bytes, 400);
        assert!(d.pause(id));
        // No validator: appending could splice versions.
        assert!(matches!(d.resume_plan(id), Some(ResumePlan::Fresh { .. })));
        // Weak ETag does not qualify for If-Range.
        assert!(d.note_response(id, None, Some("W/\"abc\""), None));
        assert!(matches!(d.resume_plan(id), Some(ResumePlan::Fresh { .. })));
        // Strong ETag: range resume from held offset.
        assert!(d.note_response(id, None, Some("\"abc\""), None));
        assert_eq!(
            d.resume_plan(id),
            Some(ResumePlan::Range {
                from: 400,
                if_range: "\"abc\"".into()
            })
        );
        let plan = d.retry(id).unwrap();
        assert!(matches!(plan, ResumePlan::Range { from: 400, .. }));
        assert_eq!(d.items()[0].state, DownloadState::Queued);
        assert_eq!(d.items()[0].received_bytes, 400);
        assert_eq!(d.items()[0].attempts, 2);
        // Exhaust attempts: no further retry.
        for _ in 0..MAX_DOWNLOAD_ATTEMPTS {
            d.fail(id, "boom");
            let _ = d.retry(id);
        }
        d.fail(id, "boom");
        assert!(d.retry(id).is_none());
        assert!(matches!(
            d.resume_plan(id),
            Some(ResumePlan::NotResumable { .. })
        ));
        // Fresh retry drops held bytes and validators.
        let mut d2 = Downloads::new();
        let id2 = d2.start("https://example.com/a.bin", Some(10), 1);
        d2.advance(id2, 5);
        d2.fail(id2, "net");
        assert!(matches!(d2.retry(id2), Some(ResumePlan::Fresh { .. })));
        assert_eq!(d2.items()[0].received_bytes, 0);
        assert!(d2.items()[0].error.is_none());
    }

    #[test]
    fn leap3_verification_gates_completion() {
        let mut d = Downloads::new();
        let id = d.start("https://example.com/f.bin", Some(5), 1);
        // Truncated body: verification fails, row Failed.
        assert!(d.verify_bytes(id, b"abc").is_err());
        assert_eq!(d.items()[0].state, DownloadState::Failed);
        // complete() no longer rewrites the total to hide it.
        let id2 = d.start("https://example.com/g.bin", Some(5), 2);
        assert!(!d.complete(id2, 3, "/tmp/g.bin"));
        assert_eq!(d.items()[0].state, DownloadState::Failed);
        assert_eq!(d.items()[0].total_bytes, Some(5));
        // Pinned digest: wrong bytes refused, right bytes pass
        // and the digest is recorded.
        let id3 = d.start("https://example.com/h.bin", Some(3), 3);
        let good = crate::downloads::sha256_hex(b"abc");
        assert!(!d.set_expected_sha256(id3, "not-hex"));
        assert!(d.set_expected_sha256(id3, &good.to_uppercase()));
        assert!(d.verify_bytes(id3, b"xyz").is_err());
        let id4 = d.start("https://example.com/h.bin", Some(3), 4);
        assert!(d.set_expected_sha256(id4, &good));
        let digest = d.verify_bytes(id4, b"abc").unwrap();
        assert_eq!(digest, good);
        assert!(d.complete_verified(id4, 3, "/tmp/h.bin", Some(&digest)));
        assert_eq!(d.items()[0].sha256.as_deref(), Some(good.as_str()));
        // Pinned but no digest at completion: refused.
        let id5 = d.start("https://example.com/i.bin", Some(3), 5);
        assert!(d.set_expected_sha256(id5, &good));
        assert!(!d.complete(id5, 3, "/tmp/i.bin"));
    }

    #[test]
    fn leap3_restore_sanitizes_resume_state() {
        let mut d = Downloads::new();
        d.restore(vec![Download {
            id: 9,
            filename: "x.zip".into(),
            source_url: "https://example.com/x.zip".into(),
            total_bytes: Some(100),
            received_bytes: 500,
            state: DownloadState::Complete,
            started: 1,
            error: None,
            saved_path: Some("/tmp/x.zip".into()),
            etag: Some("bad\u{202e}etag".into()),
            last_modified: None,
            attempts: 99,
            sha256: Some("zz".into()),
            expected_sha256: None,
        }]);
        let item = &d.items()[0];
        // Complete-but-size-disagreeing restores as Failed,
        // held bytes clamp, attempts clamp, bad digest drops.
        assert_eq!(item.state, DownloadState::Failed);
        assert_eq!(item.received_bytes, 100);
        assert_eq!(item.attempts, MAX_DOWNLOAD_ATTEMPTS);
        assert!(item.sha256.is_none());
        assert!(!item.etag.as_deref().unwrap_or("").contains('\u{202e}'));
    }

    #[test]
    fn leap6_token_search_forget_host_and_normalized_remove() {
        let mut h = History::new();
        h.record("https://rust-lang.org/async", "Async book", 10);
        h.record("https://example.com/rust", "Rust notes", 20);
        h.record("https://sub.example.com:8443/x", "Sub", 30);
        h.record("http://[::1]:8080/local", "Local", 40);
        // Token-AND across title and URL.
        assert_eq!(h.search("async rust-lang").len(), 1);
        assert_eq!(h.search("rust async").len(), 1);
        assert_eq!(h.search("rust missing").len(), 0);
        // Forget one host: port-insensitive, subdomains kept.
        assert_eq!(h.forget_host("EXAMPLE.com"), 1);
        assert_eq!(h.len(), 3);
        assert_eq!(h.forget_host("[::1]:8080"), 1);
        assert_eq!(h.forget_host(""), 0);
        // Remove accepts a differently-spelled stored URL.
        assert!(h.remove("https://RUST-LANG.org/async"));
        assert!(!h.remove("https://rust-lang.org/async"));

        let mut b = Bookmarks::new();
        b.add(
            "Async book",
            "https://rust-lang.org/async",
            "Reading/Rust",
            1,
        );
        assert_eq!(b.search("async reading").len(), 1);
        assert_eq!(b.search("async cooking").len(), 0);

        let mut d = Downloads::new();
        let id = d.start("https://example.com/field-guide.pdf", Some(4), 1);
        d.advance(id, 4);
        assert_eq!(d.search("complete pdf").len(), 1);
        assert_eq!(d.search("failed pdf").len(), 0);
    }

    #[test]
    fn leap6_bookmark_folders_dates_and_hostile_import() {
        // Folder groups + ADD_DATE round-trip.
        let mut b = Bookmarks::new();
        b.add("Loose", "https://loose.example/", "", 100);
        b.add("Grouped", "https://grouped.example/", "Reading/Rust", 200);
        b.add("Also grouped", "https://also.example/", "Reading/Rust", 300);
        let html = b.export_html();
        assert!(html.contains("<H3>Reading/Rust</H3>"));
        let mut imported = Bookmarks::new();
        assert_eq!(imported.import_html(&html, 999), 3);
        let grouped = imported
            .items()
            .iter()
            .find(|x| x.title == "Grouped")
            .unwrap();
        assert_eq!(grouped.folder, "Reading/Rust");
        assert_eq!(grouped.added, 200);
        // Ungrouped re-import does not wipe the folder.
        let loose = "<DT><A HREF=\"https://grouped.example/\">Grouped v2</A>";
        assert_eq!(imported.import_html(loose, 1000), 0);
        let grouped = imported
            .items()
            .iter()
            .find(|x| x.url == "https://grouped.example/")
            .unwrap();
        assert_eq!(grouped.folder, "Reading/Rust");
        assert_eq!(grouped.title, "Grouped v2");

        // Chrome/Firefox shape: nested folders, single-quoted
        // and unquoted hrefs, numeric entities, ADD_DATE.
        // The dotted capital I lowercases to two chars, which
        // used to misalign slices taken from a lowercased copy.
        let chrome = "<DL><p>\n<DT><H3 ADD_DATE=\"1700000000\">İSTANBUL</H3>\n\
            <DL><p>\n<DT><H3>Inner</H3>\n<DL><p>\n\
            <DT><A HREF='https://one.example/' ADD_DATE=\"1700000100\">One &#8212; &#x201C;quoted&#x201D;</A>\n\
            </DL><p>\n<DT><A HREF=https://two.example/>Two</A>\n</DL><p>\n</DL><p>";
        let mut b2 = Bookmarks::new();
        assert_eq!(b2.import_html(chrome, 5), 2);
        assert_eq!(b2.items()[0].folder, "İSTANBUL/Inner");
        assert_eq!(b2.items()[0].title, "One — “quoted”");
        assert_eq!(b2.items()[0].added, 1_700_000_100);
        assert_eq!(b2.items()[1].folder, "İSTANBUL");

        // Hostile: script/data schemes refused, unclosed tag
        // ends input, absurd dates fall back to now, entity
        // decoding does not recurse.
        let hostile = "<DT><A HREF=\"javascript:alert(1)\">x</A>\
            <DT><A HREF=\"data:text/html,hi\">y</A>\
            <DT><A HREF=\"https://ok.example/\" ADD_DATE=\"99999999999999\">&amp;lt;ok&amp;gt;</A>\
            <DT><A HREF=\"https://never.example/\"";
        let mut b3 = Bookmarks::new();
        assert_eq!(b3.import_html(hostile, 42), 1);
        assert_eq!(b3.items()[0].title, "&lt;ok&gt;");
        assert_eq!(b3.items()[0].added, 42);
        assert_eq!(html_unescape("&#0;&#xD800;&bogus;"), "&#0;&#xD800;&bogus;");
    }
    #[test]
    fn leap19_hold_activate_and_note_held() {
        let mut d = Downloads::new();
        let id = d.start_named("https://example.com/f.bin", "f.bin", Some(100), 1);
        d.note_response(id, Some(100), Some("\"v1\""), None);
        // Pause records on-disk truth (clamped to total).
        assert!(d.hold_paused(id, 40));
        assert_eq!(d.get(id).unwrap().received_bytes, 40);
        assert_eq!(d.get(id).unwrap().state, DownloadState::Paused);
        assert!(matches!(
            d.resume_plan(id),
            Some(ResumePlan::Range { from: 40, .. })
        ));
        let plan = d.retry(id).unwrap();
        assert!(matches!(plan, ResumePlan::Range { from: 40, .. }));
        assert!(d.activate(id));
        assert!(!d.activate(id));
        assert!(d.note_held(id, 100));
        // Progress alone never completes: publish verifies.
        assert_eq!(d.get(id).unwrap().state, DownloadState::Active);
        assert!(d.hold_paused(id, 10_000));
        assert_eq!(d.get(id).unwrap().received_bytes, 100);
    }

    #[test]
    fn chief0025_library_false_ready_and_spoofing() {
        // Format characters beyond the bidi controls (ZWSP,
        // word joiner, Arabic letter mark, Mongolian vowel
        // separator, soft hyphen) must not survive display
        // cleaning; leading padding must not eat the cap.
        assert_eq!(
            clean_display_text("a\u{200b}b\u{2060}c\u{61c}d\u{180e}e\u{ad}f", 512),
            "abcdef"
        );
        assert_eq!(
            clean_display_text(&format!("{}abc", " ".repeat(600)), 512),
            "abc"
        );
        assert!(!sanitize_filename("re\u{61c}port\u{180e}.pdf")
            .chars()
            .any(|c| matches!(c, '\u{61c}' | '\u{180e}')));
        // Toggle must not claim "bookmarked" when the add was
        // refused (script URL here; full list is the same path).
        let mut b = Bookmarks::new();
        assert!(!b.toggle("Evil", "javascript:alert(1)", 1));
        assert!(b.is_empty());
        // Rename to format-characters only is not a rename.
        assert!(b.add("Real", "https://example.com/", "", 2));
        let id = b.items()[0].id;
        assert!(!b.rename(id, "\u{202e}\u{200b}"));
        assert_eq!(b.items()[0].title, "Real");
        // Forget-this-site (privacy) must match the spellings
        // a caller can hand it: root dot, port, userinfo, a
        // whole URL. Missing one leaves history behind.
        let mut h = History::new();
        h.record("https://example.com/a", "A", 10);
        h.record("https://sub.example.com/b", "B", 20);
        h.record("https://other.example/c", "C", 30);
        assert_eq!(h.forget_host("https://user@EXAMPLE.com.:8443/a"), 1);
        assert_eq!(h.forget_host("sub.example.com."), 1);
        assert_eq!(h.len(), 1);
        assert_eq!(h.entries()[0].url, "https://other.example/c");
    }
}
