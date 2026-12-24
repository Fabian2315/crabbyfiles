//! `chrome.webNavigation` backing model: the frame tree and
//! navigation lifecycle an extension observes through
//! `webNavigation.getFrame` / `getAllFrames` and the nine
//! `webNavigation.on*` events.
//!
//! Semantics modeled on Chrome's webNavigation API:
//! - One record per (tab, frame). Frame 0 is the outermost
//!   frame (`parentFrameId: -1`); subframes name an existing
//!   parent frame in the same tab. Each record carries the
//!   current URL, `documentId` / `parentDocumentId`,
//!   `documentLifecycle` (`active` here; prerender/cached
//!   lifecycles are not modeled and never claimed),
//!   `frameType` (`outermost_frame` / `sub_frame`; fenced
//!   frames are not modeled), and `errorOccurred`.
//! - The lifecycle is a checked state machine, not a log the
//!   shell can scribble on: `onBeforeNavigate` opens a pending
//!   navigation, `onCommitted` (with transition type and
//!   qualifiers, reusing [`TransitionType`] from
//!   [`crate::extension_history`]) commits it — pruning the
//!   frame's old subframe subtree, as a real navigation does —
//!   then `onDOMContentLoaded`, then `onCompleted`.
//!   `onErrorOccurred` ends a pending/committed load with the
//!   error named. `onHistoryStateUpdated` and
//!   `onReferenceFragmentUpdated` are same-document updates on
//!   a committed frame; the fragment variant refuses a URL
//!   whose pre-fragment part changed, because that is a real
//!   navigation, not a fragment update. Out-of-order feeds
//!   (completed before committed, a second commit, events for
//!   a frame that does not exist, time going backwards inside
//!   one frame) refuse by name and change nothing.
//! - `onCreatedNavigationTarget` validates its source frame
//!   and `onTabReplaced` moves the whole frame tree to the
//!   replacement tab ID (refusing a target tab that already
//!   has frames, so two trees never merge silently).
//! - Listener URL filters are Chrome's `events.UrlFilter`:
//!   every criterion in one filter must match (AND), any one
//!   filter in the list matching is enough (OR). Host/path/
//!   query/url contains/equals/prefix/suffix, `schemes`,
//!   `ports` (single ports and `[min, max]` ranges, matched
//!   against the effective port including scheme defaults),
//!   and `urlMatches` / `originAndPathMatches` regular
//!   expressions evaluated by our own [`crate::regex`] engine
//!   against the fragment-free URL / origin+path, as Chrome
//!   specifies. An invalid pattern refuses at registration,
//!   never at delivery time. `onTabReplaced` carries no URL,
//!   so filters cannot apply to it and it is delivered
//!   unfiltered; that is stated here rather than hidden.
//! - Incognito tabs are tracked with their flag; reads and
//!   event planning take an explicit `include_incognito`
//!   decision from the dispatch layer (manifest incognito
//!   access), so a frame tree from an incognito tab never
//!   leaks to an extension without that access. Nothing here
//!   persists: frame trees are session state by nature.
//!
//! Honest scope: this is the decision/model layer. The API
//! host owns the store and exposes shell feeds for it; the
//! running shell does not feed real navigations into it yet,
//! and no extension code executes (see GAPS.md). URLs with
//! embedded credentials, `javascript:` / `vbscript:` /
//! `data:` navigations, and control/space characters refuse
//! by name (labeled subset choices: credentials must never
//! be handed to extensions, and script/data navigations are
//! not frame navigations Chrome reports this way). Generated
//! document IDs are `doc-<n>`, not UUIDs. Caps below are
//! labeled subset limits.

use std::collections::BTreeMap;

use crate::extension_history::TransitionType;
use crate::regex::Regex;
use crate::url::parse_absolute;

/// Tabs with tracked frame trees (labeled subset cap).
pub const MAX_NAV_TABS: usize = 512;
/// Frames tracked across all tabs (labeled subset cap).
pub const MAX_NAV_FRAMES: usize = 8_192;
/// Frames tracked in one tab (labeled subset cap).
pub const MAX_NAV_FRAMES_PER_TAB: usize = 1_024;
/// Longest accepted navigation URL, in bytes.
pub const MAX_NAV_URL_BYTES: usize = 16_384;
/// Longest accepted error string, in characters.
pub const MAX_NAV_ERROR_CHARS: usize = 512;
/// Longest accepted document ID, in characters.
pub const MAX_DOCUMENT_ID_CHARS: usize = 128;
/// URL filters one listener may register (labeled cap).
pub const MAX_URL_FILTERS: usize = 64;
/// Longest accepted filter criterion, in characters.
pub const MAX_FILTER_CRITERION_CHARS: usize = 2_048;
/// Schemes one filter may name (labeled cap).
pub const MAX_FILTER_SCHEMES: usize = 32;
/// Port entries one filter may name (labeled cap).
pub const MAX_FILTER_PORTS: usize = 64;

// ---------------------------------------------------------------- types

/// Chrome's transition qualifiers, in Chrome's spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransitionQualifier {
    ClientRedirect,
    ServerRedirect,
    ForwardBack,
    FromAddressBar,
}

impl TransitionQualifier {
    pub fn label(self) -> &'static str {
        match self {
            TransitionQualifier::ClientRedirect => "client_redirect",
            TransitionQualifier::ServerRedirect => "server_redirect",
            TransitionQualifier::ForwardBack => "forward_back",
            TransitionQualifier::FromAddressBar => "from_address_bar",
        }
    }

    pub fn parse(label: &str) -> Option<TransitionQualifier> {
        Some(match label {
            "client_redirect" => TransitionQualifier::ClientRedirect,
            "server_redirect" => TransitionQualifier::ServerRedirect,
            "forward_back" => TransitionQualifier::ForwardBack,
            "from_address_bar" => TransitionQualifier::FromAddressBar,
            _ => return None,
        })
    }
}

/// Chrome's `FrameInfo` as `getFrame` / `getAllFrames`
/// return it, plus the tab/incognito facts the dispatch
/// layer needs for gating (not shaped into the API value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavFrame {
    pub tab_id: i64,
    pub frame_id: i64,
    pub parent_frame_id: i64,
    pub url: String,
    pub document_id: String,
    pub parent_document_id: Option<String>,
    pub error_occurred: bool,
    pub incognito: bool,
}

impl NavFrame {
    /// Chrome `frameType`: only outermost/sub are modeled.
    pub fn frame_type(&self) -> &'static str {
        if self.parent_frame_id == -1 {
            "outermost_frame"
        } else {
            "sub_frame"
        }
    }
    /// Chrome `documentLifecycle`: only `active` is modeled.
    pub fn document_lifecycle(&self) -> &'static str {
        "active"
    }
}

/// One planned `webNavigation.on*` event. The dispatch layer
/// shapes these into API payloads and plans deliveries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavEvent {
    BeforeNavigate {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        document_id: String,
        parent_document_id: Option<String>,
        incognito: bool,
    },
    Committed {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        transition_type: TransitionType,
        transition_qualifiers: Vec<TransitionQualifier>,
        document_id: String,
        parent_document_id: Option<String>,
        incognito: bool,
    },
    DomContentLoaded {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        document_id: String,
        incognito: bool,
    },
    Completed {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        document_id: String,
        incognito: bool,
    },
    ErrorOccurred {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        error: String,
        document_id: String,
        incognito: bool,
    },
    HistoryStateUpdated {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        transition_type: TransitionType,
        transition_qualifiers: Vec<TransitionQualifier>,
        document_id: String,
        incognito: bool,
    },
    ReferenceFragmentUpdated {
        tab_id: i64,
        frame_id: i64,
        parent_frame_id: i64,
        url: String,
        process_id: i64,
        time_ms: u64,
        transition_type: TransitionType,
        transition_qualifiers: Vec<TransitionQualifier>,
        document_id: String,
        incognito: bool,
    },
    CreatedNavigationTarget {
        source_tab_id: i64,
        source_frame_id: i64,
        source_process_id: i64,
        url: String,
        tab_id: i64,
        time_ms: u64,
        incognito: bool,
    },
    TabReplaced {
        replaced_tab_id: i64,
        tab_id: i64,
        time_ms: u64,
        incognito: bool,
    },
}

impl NavEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            NavEvent::BeforeNavigate { .. } => "webNavigation.onBeforeNavigate",
            NavEvent::Committed { .. } => "webNavigation.onCommitted",
            NavEvent::DomContentLoaded { .. } => "webNavigation.onDOMContentLoaded",
            NavEvent::Completed { .. } => "webNavigation.onCompleted",
            NavEvent::ErrorOccurred { .. } => "webNavigation.onErrorOccurred",
            NavEvent::HistoryStateUpdated { .. } => "webNavigation.onHistoryStateUpdated",
            NavEvent::ReferenceFragmentUpdated { .. } => "webNavigation.onReferenceFragmentUpdated",
            NavEvent::CreatedNavigationTarget { .. } => "webNavigation.onCreatedNavigationTarget",
            NavEvent::TabReplaced { .. } => "webNavigation.onTabReplaced",
        }
    }

    /// The URL listener filters match against; `None` only
    /// for `onTabReplaced`, which Chrome gives no URL.
    pub fn filter_url(&self) -> Option<&str> {
        match self {
            NavEvent::BeforeNavigate { url, .. }
            | NavEvent::Committed { url, .. }
            | NavEvent::DomContentLoaded { url, .. }
            | NavEvent::Completed { url, .. }
            | NavEvent::ErrorOccurred { url, .. }
            | NavEvent::HistoryStateUpdated { url, .. }
            | NavEvent::ReferenceFragmentUpdated { url, .. }
            | NavEvent::CreatedNavigationTarget { url, .. } => Some(url),
            NavEvent::TabReplaced { .. } => None,
        }
    }

    pub fn incognito(&self) -> bool {
        match self {
            NavEvent::BeforeNavigate { incognito, .. }
            | NavEvent::Committed { incognito, .. }
            | NavEvent::DomContentLoaded { incognito, .. }
            | NavEvent::Completed { incognito, .. }
            | NavEvent::ErrorOccurred { incognito, .. }
            | NavEvent::HistoryStateUpdated { incognito, .. }
            | NavEvent::ReferenceFragmentUpdated { incognito, .. }
            | NavEvent::CreatedNavigationTarget { incognito, .. }
            | NavEvent::TabReplaced { incognito, .. } => *incognito,
        }
    }
}

/// Shell feed opening one navigation (`onBeforeNavigate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavigationStart {
    pub tab_id: i64,
    pub frame_id: i64,
    pub parent_frame_id: i64,
    pub url: String,
    pub process_id: i64,
    pub time_ms: u64,
    /// Shell-supplied document ID; generated when `None`.
    pub document_id: Option<String>,
    pub incognito: bool,
}

// ---------------------------------------------------------------- url filter

/// Chrome's `events.UrlFilter`. All set criteria must match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NavUrlFilter {
    pub host_contains: Option<String>,
    pub host_equals: Option<String>,
    pub host_prefix: Option<String>,
    pub host_suffix: Option<String>,
    pub path_contains: Option<String>,
    pub path_equals: Option<String>,
    pub path_prefix: Option<String>,
    pub path_suffix: Option<String>,
    pub query_contains: Option<String>,
    pub query_equals: Option<String>,
    pub query_prefix: Option<String>,
    pub query_suffix: Option<String>,
    pub url_contains: Option<String>,
    pub url_equals: Option<String>,
    pub url_prefix: Option<String>,
    pub url_suffix: Option<String>,
    pub url_matches: Option<String>,
    pub origin_and_path_matches: Option<String>,
    pub schemes: Vec<String>,
    /// Single ports as `(p, p)`, ranges as `(min, max)`.
    pub ports: Vec<(u16, u16)>,
}

impl NavUrlFilter {
    /// Validate criteria and compile the regexes, so a bad
    /// filter refuses at registration, never at delivery.
    pub fn validate(&self) -> Result<(), String> {
        let criteria = [
            ("hostContains", &self.host_contains),
            ("hostEquals", &self.host_equals),
            ("hostPrefix", &self.host_prefix),
            ("hostSuffix", &self.host_suffix),
            ("pathContains", &self.path_contains),
            ("pathEquals", &self.path_equals),
            ("pathPrefix", &self.path_prefix),
            ("pathSuffix", &self.path_suffix),
            ("queryContains", &self.query_contains),
            ("queryEquals", &self.query_equals),
            ("queryPrefix", &self.query_prefix),
            ("querySuffix", &self.query_suffix),
            ("urlContains", &self.url_contains),
            ("urlEquals", &self.url_equals),
            ("urlPrefix", &self.url_prefix),
            ("urlSuffix", &self.url_suffix),
            ("urlMatches", &self.url_matches),
            ("originAndPathMatches", &self.origin_and_path_matches),
        ];
        for (name, value) in criteria {
            if let Some(text) = value {
                if text.chars().count() > MAX_FILTER_CRITERION_CHARS {
                    return Err(format!(
                        "url filter {name} exceeds the {MAX_FILTER_CRITERION_CHARS}-character subset cap"
                    ));
                }
                if text.chars().any(|c| c.is_control()) {
                    return Err(format!("url filter {name} contains control characters"));
                }
            }
        }
        for (name, pattern) in [
            ("urlMatches", &self.url_matches),
            ("originAndPathMatches", &self.origin_and_path_matches),
        ] {
            if let Some(pattern) = pattern {
                Regex::compile(pattern, "")
                    .map_err(|e| format!("url filter {name} is not a valid pattern: {e}"))?;
            }
        }
        if self.schemes.len() > MAX_FILTER_SCHEMES {
            return Err(format!(
                "url filter schemes exceeds the {MAX_FILTER_SCHEMES}-entry subset cap"
            ));
        }
        for scheme in &self.schemes {
            if !valid_scheme(scheme) || scheme != &scheme.to_ascii_lowercase() {
                return Err(format!(
                    "url filter scheme \"{scheme}\" is not a lowercase scheme name"
                ));
            }
        }
        if self.ports.len() > MAX_FILTER_PORTS {
            return Err(format!(
                "url filter ports exceeds the {MAX_FILTER_PORTS}-entry subset cap"
            ));
        }
        for (min, max) in &self.ports {
            if min > max {
                return Err(format!("url filter port range [{min}, {max}] is inverted"));
            }
        }
        Ok(())
    }

    /// Whether `url` satisfies every set criterion. A filter
    /// that was never validated treats an uncompilable regex
    /// as non-matching rather than panicking; registration
    /// through the API host always validates first.
    pub fn matches(&self, url: &str) -> bool {
        let parsed = parse_absolute(url);
        let scheme = match &parsed {
            Some(p) => p.scheme.clone(),
            None => url
                .split_once(':')
                .map(|(s, _)| s.to_ascii_lowercase())
                .unwrap_or_default(),
        };
        let host = parsed.as_ref().map(|p| p.host.as_str()).unwrap_or("");
        let path = parsed.as_ref().map(|p| p.path.as_str()).unwrap_or("");
        let query = parsed
            .as_ref()
            .and_then(|p| p.query.as_deref())
            .unwrap_or("");
        fn check(
            value: &str,
            contains: &Option<String>,
            equals: &Option<String>,
            prefix: &Option<String>,
            suffix: &Option<String>,
        ) -> bool {
            contains.as_ref().is_none_or(|c| value.contains(c.as_str()))
                && equals.as_ref().is_none_or(|e| value == e.as_str())
                && prefix
                    .as_ref()
                    .is_none_or(|p| value.starts_with(p.as_str()))
                && suffix.as_ref().is_none_or(|s| value.ends_with(s.as_str()))
        }
        if !check(
            host,
            &self.host_contains,
            &self.host_equals,
            &self.host_prefix,
            &self.host_suffix,
        ) || !check(
            path,
            &self.path_contains,
            &self.path_equals,
            &self.path_prefix,
            &self.path_suffix,
        ) || !check(
            query,
            &self.query_contains,
            &self.query_equals,
            &self.query_prefix,
            &self.query_suffix,
        ) || !check(
            url,
            &self.url_contains,
            &self.url_equals,
            &self.url_prefix,
            &self.url_suffix,
        ) {
            return false;
        }
        if !self.schemes.is_empty() && !self.schemes.iter().any(|s| s == &scheme) {
            return false;
        }
        if !self.ports.is_empty() {
            let effective = parsed
                .as_ref()
                .and_then(|p| p.port)
                .or(match scheme.as_str() {
                    "http" | "ws" => Some(80),
                    "https" | "wss" => Some(443),
                    "ftp" => Some(21),
                    _ => None,
                });
            match effective {
                Some(port)
                    if self
                        .ports
                        .iter()
                        .any(|(min, max)| port >= *min && port <= *max) => {}
                _ => return false,
            }
        }
        let fragment_free = url.split('#').next().unwrap_or(url);
        if let Some(pattern) = &self.url_matches {
            match Regex::compile(pattern, "") {
                Ok(re) if re.is_match(fragment_free) => {}
                _ => return false,
            }
        }
        if let Some(pattern) = &self.origin_and_path_matches {
            let origin_and_path = match &parsed {
                Some(p) => format!("{}{}", p.origin(), p.path),
                None => fragment_free.to_string(),
            };
            match Regex::compile(pattern, "") {
                Ok(re) if re.is_match(&origin_and_path) => {}
                _ => return false,
            }
        }
        true
    }
}

/// Whether any filter in the list matches (Chrome OR rule);
/// an empty/absent list matches everything.
pub fn nav_filters_match(filters: Option<&[NavUrlFilter]>, url: Option<&str>) -> bool {
    match (filters, url) {
        (None, _) | (Some([]), _) => true,
        // onTabReplaced has no URL to filter on (see module docs).
        (Some(_), None) => true,
        (Some(list), Some(url)) => list.iter().any(|f| f.matches(url)),
    }
}

// ---------------------------------------------------------------- validation

fn valid_scheme(scheme: &str) -> bool {
    !scheme.is_empty()
        && scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
}

fn validate_nav_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("navigation url must not be empty".into());
    }
    if url.len() > MAX_NAV_URL_BYTES {
        return Err(format!(
            "navigation url exceeds the {MAX_NAV_URL_BYTES}-byte subset cap"
        ));
    }
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return Err("navigation url contains control or space characters".into());
    }
    let (scheme, rest) = url
        .split_once(':')
        .ok_or_else(|| format!("navigation url \"{url}\" has no scheme"))?;
    if !valid_scheme(scheme) {
        return Err(format!("navigation url \"{url}\" has an invalid scheme"));
    }
    match scheme.to_ascii_lowercase().as_str() {
        "javascript" | "vbscript" | "data" => {
            return Err(format!(
                "{scheme}: navigations are not reported through webNavigation in Crabby"
            ));
        }
        _ => {}
    }
    // Embedded credentials must never reach extensions.
    if let Some(authority) = rest.strip_prefix("//") {
        let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
        if authority.contains('@') {
            return Err(
                "navigation url contains embedded credentials, which are never reported".into(),
            );
        }
    }
    Ok(())
}

fn validate_document_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.chars().count() > MAX_DOCUMENT_ID_CHARS {
        return Err(format!(
            "documentId must be 1..={MAX_DOCUMENT_ID_CHARS} characters"
        ));
    }
    if id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("documentId contains control or whitespace characters".into());
    }
    Ok(())
}

fn validate_qualifiers(qualifiers: &[TransitionQualifier]) -> Result<(), String> {
    let mut seen = Vec::new();
    for qualifier in qualifiers {
        if seen.contains(qualifier) {
            return Err(format!(
                "transition qualifier \"{}\" is listed twice",
                qualifier.label()
            ));
        }
        seen.push(*qualifier);
    }
    Ok(())
}

// ---------------------------------------------------------------- store

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FramePhase {
    Pending,
    Committed,
    DomContentLoaded,
    Completed,
    Errored,
}

impl FramePhase {
    fn label(self) -> &'static str {
        match self {
            FramePhase::Pending => "pending (beforeNavigate without commit)",
            FramePhase::Committed => "committed",
            FramePhase::DomContentLoaded => "DOMContentLoaded",
            FramePhase::Completed => "completed",
            FramePhase::Errored => "errored",
        }
    }
}

#[derive(Clone, Debug)]
struct FrameRecord {
    frame: NavFrame,
    process_id: i64,
    phase: FramePhase,
    last_time_ms: u64,
}

/// The frame-tree store. Session-only; one per profile.
#[derive(Default)]
pub struct ExtensionWebNavigation {
    frames: BTreeMap<(i64, i64), FrameRecord>,
    next_document: u64,
}

impl ExtensionWebNavigation {
    pub fn new() -> ExtensionWebNavigation {
        ExtensionWebNavigation::default()
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn tab_count(&self) -> usize {
        self.frames
            .keys()
            .map(|(tab, _)| *tab)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    /// `webNavigation.getFrame`: `None` for a frame that does
    /// not exist (Chrome resolves `null`), and for incognito
    /// frames when the caller has no incognito access.
    pub fn get_frame(
        &self,
        tab_id: i64,
        frame_id: i64,
        include_incognito: bool,
    ) -> Option<NavFrame> {
        self.frames
            .get(&(tab_id, frame_id))
            .filter(|record| include_incognito || !record.frame.incognito)
            .map(|record| record.frame.clone())
    }

    /// `webNavigation.getAllFrames`: every frame in the tab,
    /// outermost first; empty for an unknown tab.
    pub fn get_all_frames(&self, tab_id: i64, include_incognito: bool) -> Vec<NavFrame> {
        self.frames
            .values()
            .filter(|record| {
                record.frame.tab_id == tab_id && (include_incognito || !record.frame.incognito)
            })
            .map(|record| record.frame.clone())
            .collect()
    }

    fn tab_incognito(&self, tab_id: i64) -> Option<bool> {
        self.frames
            .values()
            .find(|record| record.frame.tab_id == tab_id)
            .map(|record| record.frame.incognito)
    }

    fn check_time(record: &FrameRecord, time_ms: u64, what: &str) -> Result<(), String> {
        if time_ms < record.last_time_ms {
            return Err(format!(
                "{what} time {time_ms} is before this frame's last event time {}",
                record.last_time_ms
            ));
        }
        Ok(())
    }

    /// Shell feed: a navigation is about to happen in a frame.
    pub fn before_navigate(&mut self, start: NavigationStart) -> Result<Vec<NavEvent>, String> {
        if start.tab_id < 0 {
            return Err(format!("tabId {} is not a valid tab id", start.tab_id));
        }
        if start.frame_id < 0 {
            return Err(format!(
                "frameId {} is not a valid frame id",
                start.frame_id
            ));
        }
        if start.process_id < 0 {
            return Err(format!(
                "processId {} is not a valid process id",
                start.process_id
            ));
        }
        if start.frame_id == 0 && start.parent_frame_id != -1 {
            return Err("the outermost frame (frameId 0) must have parentFrameId -1".into());
        }
        if start.frame_id > 0
            && (start.parent_frame_id < 0 || start.parent_frame_id == start.frame_id)
        {
            return Err(format!(
                "subframe {} must name a different parent frame",
                start.frame_id
            ));
        }
        validate_nav_url(&start.url)?;
        if let Some(id) = &start.document_id {
            validate_document_id(id)?;
        }
        // A tab's incognito-ness is fixed by its first frame.
        if let Some(existing) = self.tab_incognito(start.tab_id) {
            if existing != start.incognito {
                return Err(format!(
                    "tab {} is {} but this navigation claims {}",
                    start.tab_id,
                    if existing {
                        "incognito"
                    } else {
                        "not incognito"
                    },
                    if start.incognito {
                        "incognito"
                    } else {
                        "not incognito"
                    },
                ));
            }
        } else if self.tab_count() >= MAX_NAV_TABS {
            return Err(format!(
                "tracked-tab cap exceeded ({MAX_NAV_TABS}, labeled subset limit)"
            ));
        }
        let parent_document_id = if start.parent_frame_id == -1 {
            None
        } else {
            let parent = self
                .frames
                .get(&(start.tab_id, start.parent_frame_id))
                .ok_or_else(|| {
                    format!(
                        "parent frame {} does not exist in tab {}",
                        start.parent_frame_id, start.tab_id
                    )
                })?;
            Some(parent.frame.document_id.clone())
        };
        let key = (start.tab_id, start.frame_id);
        if !self.frames.contains_key(&key) {
            if self.frames.len() >= MAX_NAV_FRAMES {
                return Err(format!(
                    "tracked-frame cap exceeded ({MAX_NAV_FRAMES}, labeled subset limit)"
                ));
            }
            let in_tab = self
                .frames
                .keys()
                .filter(|(tab, _)| *tab == start.tab_id)
                .count();
            if in_tab >= MAX_NAV_FRAMES_PER_TAB {
                return Err(format!(
                    "per-tab frame cap exceeded ({MAX_NAV_FRAMES_PER_TAB}, labeled subset limit)"
                ));
            }
        }
        if let Some(existing) = self.frames.get(&key) {
            Self::check_time(existing, start.time_ms, "onBeforeNavigate")?;
            if existing.phase == FramePhase::Pending {
                return Err(format!(
                    "frame {} in tab {} already has a pending navigation",
                    start.frame_id, start.tab_id
                ));
            }
        }
        let document_id = match start.document_id {
            Some(id) => id,
            None => {
                self.next_document += 1;
                format!("doc-{}", self.next_document)
            }
        };
        let frame = NavFrame {
            tab_id: start.tab_id,
            frame_id: start.frame_id,
            parent_frame_id: start.parent_frame_id,
            url: start.url.clone(),
            document_id: document_id.clone(),
            parent_document_id: parent_document_id.clone(),
            error_occurred: false,
            incognito: start.incognito,
        };
        self.frames.insert(
            key,
            FrameRecord {
                frame,
                process_id: start.process_id,
                phase: FramePhase::Pending,
                last_time_ms: start.time_ms,
            },
        );
        Ok(vec![NavEvent::BeforeNavigate {
            tab_id: start.tab_id,
            frame_id: start.frame_id,
            parent_frame_id: start.parent_frame_id,
            url: start.url,
            process_id: start.process_id,
            time_ms: start.time_ms,
            document_id,
            parent_document_id,
            incognito: start.incognito,
        }])
    }

    fn record_mut(&mut self, tab_id: i64, frame_id: i64) -> Result<&mut FrameRecord, String> {
        self.frames
            .get_mut(&(tab_id, frame_id))
            .ok_or_else(|| format!("frame {frame_id} does not exist in tab {tab_id}"))
    }

    /// Drop every descendant of `frame_id` in the tab (a
    /// committing frame's old subframe subtree goes away).
    fn prune_descendants(&mut self, tab_id: i64, frame_id: i64) {
        let mut doomed: Vec<i64> = Vec::new();
        let mut frontier = vec![frame_id];
        while let Some(parent) = frontier.pop() {
            for record in self.frames.values() {
                if record.frame.tab_id == tab_id
                    && record.frame.parent_frame_id == parent
                    && !doomed.contains(&record.frame.frame_id)
                {
                    doomed.push(record.frame.frame_id);
                    frontier.push(record.frame.frame_id);
                }
            }
        }
        for frame in doomed {
            self.frames.remove(&(tab_id, frame));
        }
    }

    /// Shell feed: the navigation committed (redirects may
    /// have changed the URL since `before_navigate`).
    #[allow(clippy::too_many_arguments)]
    pub fn committed(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        validate_nav_url(url)?;
        validate_qualifiers(qualifiers)?;
        let (parent_frame_id, process_id, document_id, parent_document_id, incognito) = {
            let record = self.record_mut(tab_id, frame_id)?;
            if record.phase != FramePhase::Pending {
                return Err(format!(
                    "onCommitted for frame {frame_id} in tab {tab_id} but the frame is {}",
                    record.phase.label()
                ));
            }
            Self::check_time(record, time_ms, "onCommitted")?;
            record.frame.url = url.to_string();
            record.phase = FramePhase::Committed;
            record.last_time_ms = time_ms;
            (
                record.frame.parent_frame_id,
                record.process_id,
                record.frame.document_id.clone(),
                record.frame.parent_document_id.clone(),
                record.frame.incognito,
            )
        };
        self.prune_descendants(tab_id, frame_id);
        Ok(vec![NavEvent::Committed {
            tab_id,
            frame_id,
            parent_frame_id,
            url: url.to_string(),
            process_id,
            time_ms,
            transition_type,
            transition_qualifiers: qualifiers.to_vec(),
            document_id,
            parent_document_id,
            incognito,
        }])
    }

    fn advance(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        time_ms: u64,
        what: &str,
        from: &[FramePhase],
        to: FramePhase,
    ) -> Result<(i64, String, i64, String, bool), String> {
        let record = self.record_mut(tab_id, frame_id)?;
        if !from.contains(&record.phase) {
            return Err(format!(
                "{what} for frame {frame_id} in tab {tab_id} but the frame is {}",
                record.phase.label()
            ));
        }
        Self::check_time(record, time_ms, what)?;
        record.phase = to;
        record.last_time_ms = time_ms;
        Ok((
            record.frame.parent_frame_id,
            record.frame.url.clone(),
            record.process_id,
            record.frame.document_id.clone(),
            record.frame.incognito,
        ))
    }

    /// Shell feed: DOMContentLoaded fired in the frame.
    pub fn dom_content_loaded(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        let (parent_frame_id, url, process_id, document_id, incognito) = self.advance(
            tab_id,
            frame_id,
            time_ms,
            "onDOMContentLoaded",
            &[FramePhase::Committed],
            FramePhase::DomContentLoaded,
        )?;
        Ok(vec![NavEvent::DomContentLoaded {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            document_id,
            incognito,
        }])
    }

    /// Shell feed: the frame finished loading.
    pub fn completed(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        let (parent_frame_id, url, process_id, document_id, incognito) = self.advance(
            tab_id,
            frame_id,
            time_ms,
            "onCompleted",
            &[FramePhase::Committed, FramePhase::DomContentLoaded],
            FramePhase::Completed,
        )?;
        Ok(vec![NavEvent::Completed {
            tab_id,
            frame_id,
            parent_frame_id,
            url,
            process_id,
            time_ms,
            document_id,
            incognito,
        }])
    }

    /// Shell feed: the load failed; `error` is Chrome's
    /// `net::ERR_*`-style string, named in the event.
    pub fn error_occurred(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        error: &str,
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        validate_nav_url(url)?;
        if error.is_empty() || error.chars().count() > MAX_NAV_ERROR_CHARS {
            return Err(format!(
                "error must be 1..={MAX_NAV_ERROR_CHARS} characters"
            ));
        }
        if error.chars().any(|c| c.is_control()) {
            return Err("error contains control characters".into());
        }
        let record = self.record_mut(tab_id, frame_id)?;
        if matches!(record.phase, FramePhase::Completed | FramePhase::Errored) {
            return Err(format!(
                "onErrorOccurred for frame {frame_id} in tab {tab_id} but the frame is {}",
                record.phase.label()
            ));
        }
        Self::check_time(record, time_ms, "onErrorOccurred")?;
        record.frame.url = url.to_string();
        record.frame.error_occurred = true;
        record.phase = FramePhase::Errored;
        record.last_time_ms = time_ms;
        Ok(vec![NavEvent::ErrorOccurred {
            tab_id,
            frame_id,
            parent_frame_id: record.frame.parent_frame_id,
            url: url.to_string(),
            process_id: record.process_id,
            time_ms,
            error: error.to_string(),
            document_id: record.frame.document_id.clone(),
            incognito: record.frame.incognito,
        }])
    }

    fn same_document_update(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
        fragment_only: bool,
    ) -> Result<NavEvent, String> {
        validate_nav_url(url)?;
        validate_qualifiers(qualifiers)?;
        let record = self.record_mut(tab_id, frame_id)?;
        if matches!(record.phase, FramePhase::Pending | FramePhase::Errored) {
            return Err(format!(
                "same-document update for frame {frame_id} in tab {tab_id} but the frame is {}",
                record.phase.label()
            ));
        }
        Self::check_time(record, time_ms, "same-document update")?;
        if fragment_only {
            let old_base = record.frame.url.split('#').next().unwrap_or_default();
            let new_base = url.split('#').next().unwrap_or_default();
            if old_base != new_base {
                return Err(
                    "onReferenceFragmentUpdated url changes more than the fragment; \
                     that is a navigation, not a fragment update"
                        .into(),
                );
            }
        }
        record.frame.url = url.to_string();
        record.last_time_ms = time_ms;
        let fields = (
            record.frame.parent_frame_id,
            record.process_id,
            record.frame.document_id.clone(),
            record.frame.incognito,
        );
        Ok(if fragment_only {
            NavEvent::ReferenceFragmentUpdated {
                tab_id,
                frame_id,
                parent_frame_id: fields.0,
                url: url.to_string(),
                process_id: fields.1,
                time_ms,
                transition_type,
                transition_qualifiers: qualifiers.to_vec(),
                document_id: fields.2,
                incognito: fields.3,
            }
        } else {
            NavEvent::HistoryStateUpdated {
                tab_id,
                frame_id,
                parent_frame_id: fields.0,
                url: url.to_string(),
                process_id: fields.1,
                time_ms,
                transition_type,
                transition_qualifiers: qualifiers.to_vec(),
                document_id: fields.2,
                incognito: fields.3,
            }
        })
    }

    /// Shell feed: `history.pushState`/`replaceState` in a
    /// committed frame.
    #[allow(clippy::too_many_arguments)]
    pub fn history_state_updated(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        Ok(vec![self.same_document_update(
            tab_id,
            frame_id,
            url,
            transition_type,
            qualifiers,
            time_ms,
            false,
        )?])
    }

    /// Shell feed: only the reference fragment changed.
    #[allow(clippy::too_many_arguments)]
    pub fn reference_fragment_updated(
        &mut self,
        tab_id: i64,
        frame_id: i64,
        url: &str,
        transition_type: TransitionType,
        qualifiers: &[TransitionQualifier],
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        Ok(vec![self.same_document_update(
            tab_id,
            frame_id,
            url,
            transition_type,
            qualifiers,
            time_ms,
            true,
        )?])
    }

    /// Shell feed: a frame created a new tab/window target.
    pub fn created_navigation_target(
        &self,
        source_tab_id: i64,
        source_frame_id: i64,
        url: &str,
        tab_id: i64,
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        validate_nav_url(url)?;
        if tab_id < 0 {
            return Err(format!("tabId {tab_id} is not a valid tab id"));
        }
        let source = self
            .frames
            .get(&(source_tab_id, source_frame_id))
            .ok_or_else(|| {
                format!("source frame {source_frame_id} does not exist in tab {source_tab_id}")
            })?;
        Ok(vec![NavEvent::CreatedNavigationTarget {
            source_tab_id,
            source_frame_id,
            source_process_id: source.process_id,
            url: url.to_string(),
            tab_id,
            time_ms,
            incognito: source.frame.incognito,
        }])
    }

    /// Shell feed: a tab was replaced (prerender/adoption);
    /// the frame tree moves to the new tab ID whole.
    pub fn tab_replaced(
        &mut self,
        replaced_tab_id: i64,
        tab_id: i64,
        time_ms: u64,
    ) -> Result<Vec<NavEvent>, String> {
        if tab_id < 0 || replaced_tab_id < 0 {
            return Err("tab ids must not be negative".into());
        }
        if replaced_tab_id == tab_id {
            return Err("a tab cannot replace itself".into());
        }
        let incognito = self
            .tab_incognito(replaced_tab_id)
            .ok_or_else(|| format!("replaced tab {replaced_tab_id} has no tracked frames"))?;
        if self.tab_incognito(tab_id).is_some() {
            return Err(format!(
                "replacement tab {tab_id} already has tracked frames; refusing to merge trees"
            ));
        }
        let keys: Vec<(i64, i64)> = self
            .frames
            .keys()
            .filter(|(tab, _)| *tab == replaced_tab_id)
            .copied()
            .collect();
        for key in keys {
            if let Some(mut record) = self.frames.remove(&key) {
                record.frame.tab_id = tab_id;
                self.frames.insert((tab_id, key.1), record);
            }
        }
        Ok(vec![NavEvent::TabReplaced {
            replaced_tab_id,
            tab_id,
            time_ms,
            incognito,
        }])
    }

    /// Shell feed: the tab closed; its frame tree is dropped.
    /// Returns how many frames were tracked for it.
    pub fn tab_closed(&mut self, tab_id: i64) -> usize {
        let before = self.frames.len();
        self.frames.retain(|(tab, _), _| *tab != tab_id);
        before - self.frames.len()
    }

    /// Browser restart: frame trees are session state.
    pub fn browser_restart(&mut self) {
        self.frames.clear();
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn start(tab: i64, frame: i64, parent: i64, url: &str, time: u64) -> NavigationStart {
        NavigationStart {
            tab_id: tab,
            frame_id: frame,
            parent_frame_id: parent,
            url: url.into(),
            process_id: 42,
            time_ms: time,
            document_id: None,
            incognito: false,
        }
    }

    #[test]
    fn lifecycle_tree_pruning_and_hostile_feeds() {
        let mut nav = ExtensionWebNavigation::new();
        nav.before_navigate(start(1, 0, -1, "https://example.com/", 100))
            .unwrap();
        nav.committed(
            1,
            0,
            "https://example.com/",
            TransitionType::Typed,
            &[],
            110,
        )
        .unwrap();
        nav.before_navigate(start(1, 2, 0, "https://example.com/frame", 120))
            .unwrap();
        nav.committed(
            1,
            2,
            "https://example.com/frame",
            TransitionType::AutoSubframe,
            &[],
            130,
        )
        .unwrap();
        nav.before_navigate(start(1, 3, 2, "https://example.com/nested", 140))
            .unwrap();
        assert_eq!(nav.get_all_frames(1, false).len(), 3);
        let nested = nav.get_frame(1, 3, false).unwrap();
        assert_eq!(nested.frame_type(), "sub_frame");
        assert!(nested.parent_document_id.is_some());
        // Root re-navigation commit prunes the old subtree.
        nav.before_navigate(start(1, 0, -1, "https://example.com/next", 200))
            .unwrap();
        nav.committed(
            1,
            0,
            "https://example.com/next",
            TransitionType::Link,
            &[],
            210,
        )
        .unwrap();
        assert_eq!(nav.get_all_frames(1, false).len(), 1);
        // Out-of-order and hostile feeds refuse whole.
        assert!(nav.completed(1, 0, 220).is_ok());
        assert!(nav.completed(1, 0, 230).is_err(), "second completed");
        assert!(
            nav.dom_content_loaded(1, 0, 240).is_err(),
            "dcl after completed"
        );
        assert!(nav
            .committed(
                1,
                0,
                "https://example.com/x",
                TransitionType::Link,
                &[],
                250
            )
            .is_err());
        assert!(nav
            .before_navigate(start(1, 5, 99, "https://example.com/", 260))
            .is_err());
        assert!(nav
            .before_navigate(start(2, 0, 0, "https://example.com/", 260))
            .is_err());
        assert!(nav
            .before_navigate(start(2, 0, -1, "javascript:alert(1)", 260))
            .is_err());
        assert!(nav
            .before_navigate(start(2, 0, -1, "https://user:pass@example.com/", 260))
            .is_err());
        assert!(nav
            .before_navigate(start(2, 0, -1, "https://example.com/a b", 260))
            .is_err());
        // Fragment-only rule and history updates.
        nav.reference_fragment_updated(
            1,
            0,
            "https://example.com/next#part",
            TransitionType::Link,
            &[],
            300,
        )
        .unwrap();
        assert!(nav
            .reference_fragment_updated(
                1,
                0,
                "https://example.com/other#part",
                TransitionType::Link,
                &[],
                310,
            )
            .is_err());
        nav.history_state_updated(
            1,
            0,
            "https://example.com/spa",
            TransitionType::Link,
            &[],
            320,
        )
        .unwrap();
        assert_eq!(
            nav.get_frame(1, 0, false).unwrap().url,
            "https://example.com/spa"
        );
        // Time regression inside a frame refuses.
        assert!(nav
            .history_state_updated(
                1,
                0,
                "https://example.com/spa2",
                TransitionType::Link,
                &[],
                319
            )
            .is_err());
        // Tab replacement moves the tree; merging refuses.
        nav.before_navigate(start(9, 0, -1, "https://example.org/", 100))
            .unwrap();
        assert!(nav.tab_replaced(1, 9, 400).is_err());
        nav.tab_replaced(1, 8, 400).unwrap();
        assert!(nav.get_frame(8, 0, false).is_some());
        assert!(nav.get_frame(1, 0, false).is_none());
        assert_eq!(nav.tab_closed(8), 1);
        // Error path marks the frame.
        nav.before_navigate(start(3, 0, -1, "https://down.example/", 100))
            .unwrap();
        let events = nav
            .error_occurred(
                3,
                0,
                "https://down.example/",
                "net::ERR_NAME_NOT_RESOLVED",
                110,
            )
            .unwrap();
        assert_eq!(events[0].event_name(), "webNavigation.onErrorOccurred");
        assert!(nav.get_frame(3, 0, false).unwrap().error_occurred);
    }

    #[test]
    fn incognito_frames_hide_without_access() {
        let mut nav = ExtensionWebNavigation::new();
        let mut s = start(4, 0, -1, "https://secret.example/", 100);
        s.incognito = true;
        nav.before_navigate(s).unwrap();
        assert!(nav.get_frame(4, 0, false).is_none());
        assert!(nav.get_frame(4, 0, true).is_some());
        assert!(nav.get_all_frames(4, false).is_empty());
        // Incognito-ness cannot flip mid-tab.
        assert!(nav
            .before_navigate(start(4, 2, 0, "https://secret.example/f", 110))
            .is_err());
    }

    #[test]
    fn url_filters_and_or_and_regex() {
        let filter = NavUrlFilter {
            host_suffix: Some("example.com".into()),
            schemes: vec!["https".into()],
            ports: vec![(443, 443)],
            path_prefix: Some("/docs".into()),
            ..NavUrlFilter::default()
        };
        filter.validate().unwrap();
        assert!(filter.matches("https://www.example.com/docs/intro?x=1"));
        assert!(!filter.matches("http://www.example.com/docs/intro"));
        assert!(!filter.matches("https://www.example.com/blog"));
        assert!(!filter.matches("https://example.org/docs"));
        let ranged = NavUrlFilter {
            ports: vec![(8000, 9000)],
            url_matches: Some(r"example\.com:\d+/items/\d+".into()),
            ..NavUrlFilter::default()
        };
        ranged.validate().unwrap();
        assert!(ranged.matches("http://example.com:8080/items/42#frag"));
        assert!(!ranged.matches("http://example.com/items/42"));
        let origin = NavUrlFilter {
            origin_and_path_matches: Some(r"^https://example\.com/a$".into()),
            ..NavUrlFilter::default()
        };
        assert!(origin.matches("https://example.com/a?query=1#frag"));
        assert!(!origin.matches("https://example.com/ab"));
        // OR across the list; absent list matches all.
        let list = vec![filter, ranged];
        assert!(nav_filters_match(
            Some(&list),
            Some("http://example.com:8080/items/7")
        ));
        assert!(!nav_filters_match(
            Some(&list),
            Some("https://other.example/")
        ));
        assert!(nav_filters_match(None, Some("https://other.example/")));
        assert!(
            nav_filters_match(Some(&list), None),
            "tabReplaced unfiltered"
        );
        // Hostile filters refuse at validation.
        let bad = NavUrlFilter {
            url_matches: Some("([".into()),
            ..NavUrlFilter::default()
        };
        assert!(bad.validate().is_err());
        let inverted = NavUrlFilter {
            ports: vec![(9000, 8000)],
            ..NavUrlFilter::default()
        };
        assert!(inverted.validate().is_err());
        let scheme = NavUrlFilter {
            schemes: vec!["HTTPS".into()],
            ..NavUrlFilter::default()
        };
        assert!(scheme.validate().is_err());
    }
}
