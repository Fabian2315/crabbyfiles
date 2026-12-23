//! Content-script injection planning (AI-assisted,
//! Roshan-directed).
//!
//! The registry already answers "which manifest content
//! scripts match this URL". This module is the layer above
//! that query: given a tab's frame tree and the enabled
//! extensions' static (manifest) plus dynamic
//! (`chrome.scripting.registerContentScripts`) registrations,
//! it produces the deterministic, phase-ordered list of
//! injections a runtime would perform, and tracks which of
//! them a document has already received so re-planning a
//! phase never double-injects.
//!
//! Honest limit: this is the planning/lifecycle model only.
//! Nothing here executes a script or applies a stylesheet;
//! there is still no extension runtime or `chrome.*` JS
//! surface dispatching into it (see GAPS.md). A plan step is
//! recorded as injected when the plan is produced, on the
//! contract that the host either performs it or calls
//! [`ContentScriptEngine::release_step`] to make it
//! plannable again after a failure.
//!
//! Rules modelled, following Chrome's documented behaviour
//! where it is public and labelling subset choices where it
//! is not:
//! - `run_at` phases `document_start` < `document_end` <
//!   `document_idle`; within one registration entry CSS steps
//!   precede JS steps, each in declared order.
//! - `all_frames: false` entries inject into the top frame
//!   only; `all_frames: true` into every frame whose URL
//!   matches.
//! - `about:blank` / `srcdoc` / `data:` frames inherit their
//!   creator frame's URL for matching only when the entry
//!   sets `match_about_blank`; `match_origin_as_fallback`
//!   additionally covers `blob:`/`filesystem:` frames and
//!   matches by creator origin. Without either flag such
//!   frames never match (their own URL has no matchable
//!   scheme).
//! - Restricted pages never receive injections: `chrome:`,
//!   `chrome-extension:`, `devtools:`, `view-source:`,
//!   `about:` (other than the inherited blank case) and
//!   internal pages, whatever the patterns say. `file:` URLs
//!   require the per-extension file-access toggle.
//! - Granted host access gates every injection: the
//!   effective (possibly inherited) URL must match one of
//!   the extension's granted host patterns, so a revoked
//!   pattern stops injection even though the manifest or a
//!   dynamic registration still names the site.
//! - Worlds: `ISOLATED` (default; one isolated world per
//!   extension per frame, identity carried on the step) and
//!   `MAIN` (the page's own world).
//! - Dynamic registrations: register / update / unregister /
//!   get, per-extension ID uniqueness, `persistAcrossSessions`
//!   (session-only registrations die on browser restart),
//!   and bounded persistence that re-validates whole on load.
//! - One-off `chrome.scripting.executeScript` / `insertCSS`
//!   planning with target-frame selection, `injectImmediately`
//!   phase handling, and host-permission or `activeTab`
//!   gating. Function injection is refused by name: there is
//!   no runtime to serialize a function into.
//! - Navigation lifecycle: a new document in a frame drops
//!   that frame's injection records; a same-document
//!   (history) navigation does not re-inject; closing a tab
//!   or removing a frame drops its records; disabling or
//!   uninstalling an extension drops its dynamic
//!   registrations and records.

use std::collections::{BTreeMap, BTreeSet};

use crate::extensions::{glob_match, parse_match_pattern, ContentScript, MatchPattern};
use crate::url::{parse_absolute, ParsedUrl};

/// Cap on dynamic registrations per extension (labelled
/// subset limit; Chrome's exact cap is not public-stable).
pub const MAX_DYNAMIC_CONTENT_SCRIPTS: usize = 100;
/// Cap on frames in one tab tree handed to the planner.
pub const MAX_FRAMES_PER_TAB: usize = 512;
/// Cap on steps in one produced plan.
pub const MAX_PLAN_STEPS: usize = 8192;
/// Cap on persisted dynamic-registration state.
pub const MAX_DYNAMIC_STATE_BYTES: usize = 1 << 20;
/// Cap on one registration ID, in chars.
pub const MAX_REGISTRATION_ID_CHARS: usize = 128;
/// Cap on match/exclude patterns in one dynamic registration.
pub const MAX_REGISTRATION_PATTERNS: usize = 256;
/// Cap on js/css files in one dynamic registration.
pub const MAX_REGISTRATION_FILES: usize = 256;

/// When in a document's life an entry injects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunAt {
    DocumentStart,
    DocumentEnd,
    DocumentIdle,
}

impl RunAt {
    pub fn parse(raw: &str) -> Option<RunAt> {
        match raw {
            "document_start" => Some(RunAt::DocumentStart),
            "document_end" => Some(RunAt::DocumentEnd),
            "document_idle" => Some(RunAt::DocumentIdle),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            RunAt::DocumentStart => "document_start",
            RunAt::DocumentEnd => "document_end",
            RunAt::DocumentIdle => "document_idle",
        }
    }
}

/// Which JavaScript world an injection runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScriptWorld {
    /// The extension's own isolated world (default).
    Isolated,
    /// The page's main world.
    Main,
}

impl ScriptWorld {
    /// Empty means the manifest default (`ISOLATED`); a
    /// hand-built [`ContentScript`] may carry an empty world.
    pub fn parse(raw: &str) -> Option<ScriptWorld> {
        match raw {
            "" | "ISOLATED" => Some(ScriptWorld::Isolated),
            "MAIN" => Some(ScriptWorld::Main),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            ScriptWorld::Isolated => "ISOLATED",
            ScriptWorld::Main => "MAIN",
        }
    }
}

/// What kind of document a frame holds, for inheritance
/// matching. `Normal` frames match on their own URL; the
/// rest have no matchable URL of their own and can only
/// match through their creator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Normal,
    AboutBlank,
    Srcdoc,
    Data,
    Blob,
    Filesystem,
}

impl FrameKind {
    fn inherits_with_match_about_blank(&self) -> bool {
        matches!(
            self,
            FrameKind::AboutBlank | FrameKind::Srcdoc | FrameKind::Data
        )
    }
    fn inherits_with_origin_fallback(&self) -> bool {
        !matches!(self, FrameKind::Normal)
    }
}

/// One frame in a tab's frame tree, as the shell reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameNode {
    pub frame_id: u64,
    /// `None` for the top frame.
    pub parent_frame_id: Option<u64>,
    pub kind: FrameKind,
    /// The frame's own URL (for `Normal` frames). For
    /// inherited kinds this is informational (`about:blank`,
    /// a `data:`/`blob:` URL) and never matched directly.
    pub url: String,
    /// URL of the frame that created this one; the match
    /// target for inherited kinds. `None` when unknown, in
    /// which case inherited frames match nothing.
    pub creator_url: Option<String>,
}

impl FrameNode {
    pub fn top(frame_id: u64, url: &str) -> FrameNode {
        FrameNode {
            frame_id,
            parent_frame_id: None,
            kind: FrameKind::Normal,
            url: url.to_string(),
            creator_url: None,
        }
    }
    pub fn child(frame_id: u64, parent_frame_id: u64, url: &str) -> FrameNode {
        FrameNode {
            frame_id,
            parent_frame_id: Some(parent_frame_id),
            kind: FrameKind::Normal,
            url: url.to_string(),
            creator_url: None,
        }
    }
    pub fn inherited(
        frame_id: u64,
        parent_frame_id: u64,
        kind: FrameKind,
        url: &str,
        creator_url: &str,
    ) -> FrameNode {
        FrameNode {
            frame_id,
            parent_frame_id: Some(parent_frame_id),
            kind,
            url: url.to_string(),
            creator_url: Some(creator_url.to_string()),
        }
    }
    pub fn is_top(&self) -> bool {
        self.parent_frame_id.is_none()
    }
}

/// One extension's injection inputs, assembled by the caller
/// from the registry (enabled state, granted host patterns,
/// file-access toggle, manifest content scripts). Dynamic
/// registrations live in the engine, keyed by extension ID.
#[derive(Clone, Debug, Default)]
pub struct ExtensionScriptSource {
    pub extension_id: String,
    pub enabled: bool,
    /// Granted (not merely declared) host patterns.
    pub granted_host_patterns: Vec<MatchPattern>,
    /// The per-extension "allow access to file URLs" toggle.
    pub allow_file_access: bool,
    /// Manifest `content_scripts`, in declared order.
    pub static_scripts: Vec<ContentScript>,
}

impl ExtensionScriptSource {
    fn has_host_access(&self, url: &ParsedUrl) -> bool {
        self.granted_host_patterns.iter().any(|p| p.matches(url))
    }
}

/// A `chrome.scripting` dynamic registration, as supplied by
/// the (future) API surface. Patterns are raw strings here
/// and are parsed/validated by the engine, so a bad pattern
/// is refused by name at registration time, not at injection
/// time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredContentScript {
    pub id: String,
    pub matches: Vec<String>,
    pub exclude_matches: Vec<String>,
    pub js: Vec<String>,
    pub css: Vec<String>,
    pub run_at: RunAt,
    pub all_frames: bool,
    pub match_about_blank: bool,
    pub match_origin_as_fallback: bool,
    pub persist_across_sessions: bool,
    pub world: ScriptWorld,
}

impl Default for RegisteredContentScript {
    fn default() -> Self {
        RegisteredContentScript {
            id: String::new(),
            matches: Vec::new(),
            exclude_matches: Vec::new(),
            js: Vec::new(),
            css: Vec::new(),
            run_at: RunAt::DocumentIdle,
            all_frames: false,
            match_about_blank: false,
            match_origin_as_fallback: false,
            persist_across_sessions: true,
            world: ScriptWorld::Isolated,
        }
    }
}

/// A validated dynamic registration held by the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DynamicEntry {
    script: RegisteredContentScript,
    matches: Vec<MatchPattern>,
    exclude_matches: Vec<MatchPattern>,
}

impl DynamicEntry {
    fn as_content_script(&self) -> ContentScript {
        ContentScript {
            matches: self.matches.clone(),
            exclude_matches: self.exclude_matches.clone(),
            js: self.script.js.clone(),
            css: self.script.css.clone(),
            run_at: self.script.run_at.as_str().to_string(),
            all_frames: self.script.all_frames,
            match_about_blank: self.script.match_about_blank,
            match_origin_as_fallback: self.script.match_origin_as_fallback,
            world: self.script.world.as_str().to_string(),
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
        }
    }
}

/// Where a planned injection came from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InjectionOrigin {
    /// Manifest entry, by index.
    Static(usize),
    /// Dynamic registration, by ID.
    Dynamic(String),
    /// One-off `executeScript`/`insertCSS`.
    OneOff,
}

/// One file to inject into one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectionStep {
    pub extension_id: String,
    pub frame_id: u64,
    pub origin: InjectionOrigin,
    pub run_at: RunAt,
    pub world: ScriptWorld,
    /// `true` for a stylesheet step, `false` for a script.
    pub is_css: bool,
    /// Package-relative file path.
    pub file: String,
    /// The URL the entry matched (the creator URL for
    /// inherited frames). Counts/URLs only; never file
    /// contents.
    pub matched_url: String,
}

/// Why a candidate entry did not inject into a frame.
/// Reported so a consent/debug surface can explain a
/// non-injection instead of guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    ExtensionDisabled,
    NotTopFrame,
    RestrictedScheme,
    FileAccessDenied,
    NoHostAccess,
    PatternMismatch,
    Excluded,
    InheritedFrameNotMatched,
    AlreadyInjected,
    PlanCapReached,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedInjection {
    pub extension_id: String,
    pub frame_id: u64,
    pub origin: InjectionOrigin,
    pub reason: SkipReason,
}

/// The result of planning one phase (or all phases) for a tab.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InjectionPlan {
    pub steps: Vec<InjectionStep>,
    pub skipped: Vec<SkippedInjection>,
}

impl InjectionPlan {
    pub fn css_steps(&self) -> usize {
        self.steps.iter().filter(|s| s.is_css).count()
    }
    pub fn js_steps(&self) -> usize {
        self.steps.iter().filter(|s| !s.is_css).count()
    }
}

/// Identity of one injected file within one document, for
/// dedup. Two entries of the same extension naming the same
/// file for the same frame/world/phase inject it once
/// (labelled subset choice: Chrome re-runs a file named by
/// two entries; dedup is the safer default for a planner
/// whose host cannot yet report execution results, and
/// `release_step` exists for the retry path).
type InjectedKey = (String, u64, RunAt, ScriptWorld, bool, String);

#[derive(Clone, Debug, Default)]
struct DocumentRecord {
    generation: u64,
    injected: BTreeSet<InjectedKey>,
}

/// The injection planner + dynamic-registration store.
#[derive(Clone, Debug, Default)]
pub struct ContentScriptEngine {
    /// extension_id -> registration id -> entry.
    dynamic: BTreeMap<String, BTreeMap<String, DynamicEntry>>,
    /// (tab_id, frame_id) -> current document record.
    documents: BTreeMap<(i64, u64), DocumentRecord>,
    next_generation: u64,
}

fn validate_registration_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("content script registration id is empty".into());
    }
    if id.chars().count() > MAX_REGISTRATION_ID_CHARS {
        return Err(format!(
            "content script registration id past the cap of {MAX_REGISTRATION_ID_CHARS} chars"
        ));
    }
    if id.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err("content script registration id contains control characters".into());
    }
    Ok(())
}

fn validate_script_file(path: &str, css: bool) -> Result<String, String> {
    let kind = if css { "css" } else { "js" };
    if path.is_empty() || path.len() > 1024 {
        return Err(format!(
            "content script {kind} file path is empty or past the cap"
        ));
    }
    if path.contains('\\') || path.chars().any(|c| (c as u32) < 0x20) {
        return Err(format!(
            "content script {kind} file \"{path}\" contains backslash/control"
        ));
    }
    let clean = path.trim_start_matches('/');
    if clean
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "content script {kind} file \"{path}\" is not a contained package-relative path"
        ));
    }
    let lower = clean.to_ascii_lowercase();
    let ext_ok = if css {
        lower.ends_with(".css")
    } else {
        lower.ends_with(".js") || lower.ends_with(".mjs")
    };
    if !ext_ok {
        return Err(format!(
            "content script {kind} file \"{path}\" has the wrong extension"
        ));
    }
    Ok(clean.to_string())
}

fn validate_registration(script: &RegisteredContentScript) -> Result<DynamicEntry, String> {
    validate_registration_id(&script.id)?;
    if script.matches.is_empty() {
        return Err(format!(
            "content script registration \"{}\" has no matches",
            script.id
        ));
    }
    if script.matches.len() > MAX_REGISTRATION_PATTERNS
        || script.exclude_matches.len() > MAX_REGISTRATION_PATTERNS
    {
        return Err(format!(
            "content script registration \"{}\" past the pattern cap of {MAX_REGISTRATION_PATTERNS}",
            script.id
        ));
    }
    if script.js.len() > MAX_REGISTRATION_FILES || script.css.len() > MAX_REGISTRATION_FILES {
        return Err(format!(
            "content script registration \"{}\" past the file cap of {MAX_REGISTRATION_FILES}",
            script.id
        ));
    }
    if script.js.is_empty() && script.css.is_empty() {
        return Err(format!(
            "content script registration \"{}\" declares neither js nor css",
            script.id
        ));
    }
    let mut matches = Vec::new();
    for raw in &script.matches {
        matches.push(
            parse_match_pattern(raw).map_err(|e| {
                format!("content script registration \"{}\" matches: {e}", script.id)
            })?,
        );
    }
    let mut exclude_matches = Vec::new();
    for raw in &script.exclude_matches {
        exclude_matches.push(parse_match_pattern(raw).map_err(|e| {
            format!(
                "content script registration \"{}\" exclude_matches: {e}",
                script.id
            )
        })?);
    }
    let mut cleaned = script.clone();
    cleaned.js = script
        .js
        .iter()
        .map(|f| validate_script_file(f, false))
        .collect::<Result<_, _>>()?;
    cleaned.css = script
        .css
        .iter()
        .map(|f| validate_script_file(f, true))
        .collect::<Result<_, _>>()?;
    Ok(DynamicEntry {
        script: cleaned,
        matches,
        exclude_matches,
    })
}

/// Schemes no extension may inject into, whatever it declares.
fn is_restricted_scheme(scheme: &str) -> bool {
    matches!(
        scheme,
        "chrome"
            | "chrome-extension"
            | "chrome-untrusted"
            | "devtools"
            | "view-source"
            | "about"
            | "crabby"
            | "internal"
    )
}

/// The URL an entry matches against for one frame, or the
/// reason there is none. `origin_fallback` distinguishes the
/// two inheritance flags; the returned URL is the creator
/// URL for inherited frames.
fn effective_url(
    frame: &FrameNode,
    match_about_blank: bool,
    match_origin_as_fallback: bool,
) -> Result<ParsedUrl, SkipReason> {
    if frame.kind == FrameKind::Normal {
        let parsed = parse_absolute(&frame.url).ok_or(SkipReason::PatternMismatch)?;
        if is_restricted_scheme(&parsed.scheme) {
            return Err(SkipReason::RestrictedScheme);
        }
        return Ok(parsed);
    }
    let allowed = (match_about_blank && frame.kind.inherits_with_match_about_blank())
        || (match_origin_as_fallback && frame.kind.inherits_with_origin_fallback());
    if !allowed {
        return Err(SkipReason::InheritedFrameNotMatched);
    }
    let creator = frame
        .creator_url
        .as_deref()
        .ok_or(SkipReason::InheritedFrameNotMatched)?;
    let parsed = parse_absolute(creator).ok_or(SkipReason::InheritedFrameNotMatched)?;
    if is_restricted_scheme(&parsed.scheme) {
        return Err(SkipReason::RestrictedScheme);
    }
    Ok(parsed)
}

impl ContentScriptEngine {
    pub fn new() -> ContentScriptEngine {
        ContentScriptEngine::default()
    }

    // ------------------------------------------------ dynamic registration

    /// `chrome.scripting.registerContentScripts`. The whole
    /// batch is validated before anything is stored; a
    /// duplicate ID (within the batch or already registered)
    /// refuses the batch by name.
    pub fn register_dynamic(
        &mut self,
        extension_id: &str,
        scripts: Vec<RegisteredContentScript>,
    ) -> Result<(), String> {
        let existing = self.dynamic.get(extension_id);
        let existing_len = existing.map_or(0, |m| m.len());
        if existing_len + scripts.len() > MAX_DYNAMIC_CONTENT_SCRIPTS {
            return Err(format!(
                "extension {extension_id} would pass the dynamic content-script cap of {MAX_DYNAMIC_CONTENT_SCRIPTS}"
            ));
        }
        let mut validated = Vec::new();
        let mut seen = BTreeSet::new();
        for script in &scripts {
            let entry = validate_registration(script)?;
            if !seen.insert(script.id.clone())
                || existing.is_some_and(|m| m.contains_key(&script.id))
            {
                return Err(format!(
                    "content script registration id \"{}\" is already registered for extension {extension_id}",
                    script.id
                ));
            }
            validated.push(entry);
        }
        let slot = self.dynamic.entry(extension_id.to_string()).or_default();
        for entry in validated {
            slot.insert(entry.script.id.clone(), entry);
        }
        Ok(())
    }

    /// `chrome.scripting.updateContentScripts`: every named
    /// ID must already exist; the batch is all-or-nothing.
    pub fn update_dynamic(
        &mut self,
        extension_id: &str,
        scripts: Vec<RegisteredContentScript>,
    ) -> Result<(), String> {
        let mut validated = Vec::new();
        let mut seen = BTreeSet::new();
        for script in &scripts {
            let entry = validate_registration(script)?;
            if !seen.insert(script.id.clone()) {
                return Err(format!(
                    "content script registration id \"{}\" named twice in one update",
                    script.id
                ));
            }
            if !self
                .dynamic
                .get(extension_id)
                .is_some_and(|m| m.contains_key(&script.id))
            {
                return Err(format!(
                    "content script registration id \"{}\" is not registered for extension {extension_id}",
                    script.id
                ));
            }
            validated.push(entry);
        }
        let slot = self.dynamic.entry(extension_id.to_string()).or_default();
        for entry in validated {
            slot.insert(entry.script.id.clone(), entry);
        }
        Ok(())
    }

    /// `chrome.scripting.unregisterContentScripts`. `None`
    /// unregisters everything for the extension; naming an
    /// unknown ID refuses by name and removes nothing.
    pub fn unregister_dynamic(
        &mut self,
        extension_id: &str,
        ids: Option<&[String]>,
    ) -> Result<usize, String> {
        match ids {
            None => Ok(self.dynamic.remove(extension_id).map_or(0, |m| m.len())),
            Some(ids) => {
                for id in ids {
                    if !self
                        .dynamic
                        .get(extension_id)
                        .is_some_and(|m| m.contains_key(id))
                    {
                        return Err(format!(
                            "content script registration id \"{id}\" is not registered for extension {extension_id}"
                        ));
                    }
                }
                let mut removed = 0;
                if let Some(slot) = self.dynamic.get_mut(extension_id) {
                    for id in ids {
                        if slot.remove(id).is_some() {
                            removed += 1;
                        }
                    }
                    if slot.is_empty() {
                        self.dynamic.remove(extension_id);
                    }
                }
                Ok(removed)
            }
        }
    }

    /// `chrome.scripting.getRegisteredContentScripts`,
    /// optionally filtered to the named IDs (unknown IDs in
    /// the filter are simply absent, as in Chrome).
    pub fn registered_dynamic(
        &self,
        extension_id: &str,
        ids: Option<&[String]>,
    ) -> Vec<RegisteredContentScript> {
        let Some(slot) = self.dynamic.get(extension_id) else {
            return Vec::new();
        };
        slot.values()
            .filter(|e| ids.is_none_or(|ids| ids.contains(&e.script.id)))
            .map(|e| e.script.clone())
            .collect()
    }

    pub fn dynamic_count(&self, extension_id: &str) -> usize {
        self.dynamic.get(extension_id).map_or(0, |m| m.len())
    }

    /// Browser restart: session-only registrations die,
    /// persistent ones survive; all document records die.
    pub fn browser_restart(&mut self) {
        self.dynamic.retain(|_, slot| {
            slot.retain(|_, e| e.script.persist_across_sessions);
            !slot.is_empty()
        });
        self.documents.clear();
    }

    /// Extension disabled or uninstalled: its dynamic
    /// registrations and injection records are dropped.
    /// (Re-enabling does not resurrect session registrations;
    /// persistent ones are the caller's to restore from
    /// [`Self::serialize_dynamic`] state.)
    pub fn extension_removed(&mut self, extension_id: &str) {
        self.dynamic.remove(extension_id);
        for record in self.documents.values_mut() {
            record.injected.retain(|key| key.0 != extension_id);
        }
    }

    // ------------------------------------------------ navigation lifecycle

    /// A frame committed a new document: prior injection
    /// records for that frame are dropped and the generation
    /// advances. Returns the new generation.
    pub fn begin_document(&mut self, tab_id: i64, frame_id: u64) -> u64 {
        self.next_generation += 1;
        let generation = self.next_generation;
        self.documents.insert(
            (tab_id, frame_id),
            DocumentRecord {
                generation,
                injected: BTreeSet::new(),
            },
        );
        generation
    }

    /// Same-document (history) navigation: records stand, so
    /// re-planning injects nothing new. Returns the current
    /// generation, beginning a document if none exists.
    pub fn same_document_navigation(&mut self, tab_id: i64, frame_id: u64) -> u64 {
        if let Some(record) = self.documents.get(&(tab_id, frame_id)) {
            return record.generation;
        }
        self.begin_document(tab_id, frame_id)
    }

    pub fn frame_removed(&mut self, tab_id: i64, frame_id: u64) {
        self.documents.remove(&(tab_id, frame_id));
    }

    pub fn tab_closed(&mut self, tab_id: i64) {
        self.documents.retain(|(tab, _), _| *tab != tab_id);
    }

    pub fn document_generation(&self, tab_id: i64, frame_id: u64) -> Option<u64> {
        self.documents
            .get(&(tab_id, frame_id))
            .map(|r| r.generation)
    }

    /// A planned step failed in the host: make it plannable
    /// again for the same document.
    pub fn release_step(&mut self, tab_id: i64, step: &InjectionStep) {
        if let Some(record) = self.documents.get_mut(&(tab_id, step.frame_id)) {
            record.injected.remove(&step_key(step));
        }
    }

    // ------------------------------------------------ planning

    /// Plan every phase for a tab's frame tree. Steps are
    /// ordered by phase, then frame depth (parents before
    /// children), then extension ID, then static-before-
    /// dynamic, then declared order, CSS before JS within an
    /// entry. Produced steps are recorded as injected for
    /// their documents (see module docs).
    pub fn plan_tab(
        &mut self,
        tab_id: i64,
        frames: &[FrameNode],
        sources: &[ExtensionScriptSource],
    ) -> Result<InjectionPlan, String> {
        self.plan(tab_id, frames, sources, None)
    }

    /// Plan one `run_at` phase. Planning a later phase does
    /// not backfill earlier phases: a `document_start` entry
    /// first planned at `document_idle` is skipped as already
    /// past its phase only if the caller says so by planning
    /// phases in order; this method simply plans the named
    /// phase (the host owns phase timing).
    pub fn plan_phase(
        &mut self,
        tab_id: i64,
        frames: &[FrameNode],
        sources: &[ExtensionScriptSource],
        phase: RunAt,
    ) -> Result<InjectionPlan, String> {
        self.plan(tab_id, frames, sources, Some(phase))
    }

    fn plan(
        &mut self,
        tab_id: i64,
        frames: &[FrameNode],
        sources: &[ExtensionScriptSource],
        phase: Option<RunAt>,
    ) -> Result<InjectionPlan, String> {
        if frames.len() > MAX_FRAMES_PER_TAB {
            return Err(format!(
                "frame tree past the cap of {MAX_FRAMES_PER_TAB} frames"
            ));
        }
        let mut frame_ids = BTreeSet::new();
        for frame in frames {
            if !frame_ids.insert(frame.frame_id) {
                return Err(format!(
                    "duplicate frame id {} in frame tree",
                    frame.frame_id
                ));
            }
        }
        // Depth by walking parents; a cycle or a missing
        // parent is refused by name rather than guessed at.
        let by_id: BTreeMap<u64, &FrameNode> = frames.iter().map(|f| (f.frame_id, f)).collect();
        let mut depths: BTreeMap<u64, usize> = BTreeMap::new();
        for frame in frames {
            let mut depth = 0usize;
            let mut cursor = frame;
            let mut guard = BTreeSet::new();
            while let Some(parent) = cursor.parent_frame_id {
                if !guard.insert(cursor.frame_id) {
                    return Err(format!("frame tree cycle through frame {}", frame.frame_id));
                }
                cursor = by_id.get(&parent).ok_or_else(|| {
                    format!(
                        "frame {} names missing parent frame {parent}",
                        frame.frame_id
                    )
                })?;
                depth += 1;
                if depth > MAX_FRAMES_PER_TAB {
                    return Err("frame tree past the depth cap".into());
                }
            }
            depths.insert(frame.frame_id, depth);
        }
        let mut ordered_frames: Vec<&FrameNode> = frames.iter().collect();
        ordered_frames.sort_by_key(|f| (depths[&f.frame_id], f.frame_id));

        let mut ordered_sources: Vec<&ExtensionScriptSource> = sources.iter().collect();
        ordered_sources.sort_by(|a, b| a.extension_id.cmp(&b.extension_id));

        // Candidate steps carry their sort key until the end.
        struct Candidate {
            key: (RunAt, usize, u64, String, u8, usize, u8, usize),
            step: InjectionStep,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut skipped: Vec<SkippedInjection> = Vec::new();

        for source in &ordered_sources {
            // (origin, entry) pairs: static in declared order,
            // then dynamic in registration-ID order.
            let mut entries: Vec<(InjectionOrigin, ContentScript)> = source
                .static_scripts
                .iter()
                .enumerate()
                .map(|(i, cs)| (InjectionOrigin::Static(i), cs.clone()))
                .collect();
            if let Some(slot) = self.dynamic.get(&source.extension_id) {
                for entry in slot.values() {
                    entries.push((
                        InjectionOrigin::Dynamic(entry.script.id.clone()),
                        entry.as_content_script(),
                    ));
                }
            }
            for (entry_order, (origin, entry)) in entries.iter().enumerate() {
                let Some(run_at) = RunAt::parse(&entry.run_at) else {
                    continue; // manifest validation already refused this
                };
                if phase.is_some_and(|p| p != run_at) {
                    continue;
                }
                let world = ScriptWorld::parse(&entry.world).unwrap_or(ScriptWorld::Isolated);
                for frame in &ordered_frames {
                    let skip = |reason: SkipReason| SkippedInjection {
                        extension_id: source.extension_id.clone(),
                        frame_id: frame.frame_id,
                        origin: origin.clone(),
                        reason,
                    };
                    if !source.enabled {
                        skipped.push(skip(SkipReason::ExtensionDisabled));
                        continue;
                    }
                    if !entry.all_frames && !frame.is_top() {
                        skipped.push(skip(SkipReason::NotTopFrame));
                        continue;
                    }
                    let url = match effective_url(
                        frame,
                        entry.match_about_blank,
                        entry.match_origin_as_fallback,
                    ) {
                        Ok(url) => url,
                        Err(reason) => {
                            skipped.push(skip(reason));
                            continue;
                        }
                    };
                    if url.scheme == "file" && !source.allow_file_access {
                        skipped.push(skip(SkipReason::FileAccessDenied));
                        continue;
                    }
                    if !entry_applies(entry, &url) {
                        let reason = if entry.exclude_matches.iter().any(|p| p.matches(&url))
                            || entry
                                .exclude_globs
                                .iter()
                                .any(|g| glob_match(g, &url.display()))
                        {
                            SkipReason::Excluded
                        } else {
                            SkipReason::PatternMismatch
                        };
                        skipped.push(skip(reason));
                        continue;
                    }
                    if !source.has_host_access(&url) {
                        skipped.push(skip(SkipReason::NoHostAccess));
                        continue;
                    }
                    let origin_rank = match origin {
                        InjectionOrigin::Static(_) => 0u8,
                        InjectionOrigin::Dynamic(_) => 1,
                        InjectionOrigin::OneOff => 2,
                    };
                    for (file_order, (is_css, file)) in entry
                        .css
                        .iter()
                        .map(|f| (true, f))
                        .chain(entry.js.iter().map(|f| (false, f)))
                        .enumerate()
                    {
                        candidates.push(Candidate {
                            key: (
                                run_at,
                                depths[&frame.frame_id],
                                frame.frame_id,
                                source.extension_id.clone(),
                                origin_rank,
                                entry_order,
                                if is_css { 0 } else { 1 },
                                file_order,
                            ),
                            step: InjectionStep {
                                extension_id: source.extension_id.clone(),
                                frame_id: frame.frame_id,
                                origin: origin.clone(),
                                run_at,
                                world,
                                is_css,
                                file: file.clone(),
                                matched_url: url.display(),
                            },
                        });
                    }
                }
            }
        }

        candidates.sort_by(|a, b| a.key.cmp(&b.key));
        let mut plan = InjectionPlan {
            steps: Vec::new(),
            skipped,
        };
        for candidate in candidates {
            let step = candidate.step;
            let key = step_key(&step);
            let record = self
                .documents
                .entry((tab_id, step.frame_id))
                .or_insert_with(|| DocumentRecord {
                    generation: 0,
                    injected: BTreeSet::new(),
                });
            if record.injected.contains(&key) {
                plan.skipped.push(SkippedInjection {
                    extension_id: step.extension_id.clone(),
                    frame_id: step.frame_id,
                    origin: step.origin.clone(),
                    reason: SkipReason::AlreadyInjected,
                });
                continue;
            }
            if plan.steps.len() >= MAX_PLAN_STEPS {
                plan.skipped.push(SkippedInjection {
                    extension_id: step.extension_id.clone(),
                    frame_id: step.frame_id,
                    origin: step.origin.clone(),
                    reason: SkipReason::PlanCapReached,
                });
                continue;
            }
            record.injected.insert(key);
            plan.steps.push(step);
        }
        Ok(plan)
    }

    // ------------------------------------------------ one-off injection

    /// Plan a one-off `chrome.scripting.executeScript` /
    /// `insertCSS`. Exactly one of `js_files` / `css_files`
    /// may be non-empty per call in this model (Chrome takes
    /// them as separate calls); `function` injection is
    /// refused by name. Gating: granted host access to every
    /// target frame's effective URL, or an `activeTab` grant
    /// covering the tab (top frame and its subframes).
    /// One-off steps are not deduped against document
    /// records: calling `executeScript` twice runs twice.
    pub fn plan_one_off(
        &self,
        request: &OneOffInjection,
        frames: &[FrameNode],
        source: &ExtensionScriptSource,
    ) -> Result<InjectionPlan, String> {
        if request.function {
            return Err(
                "function injection is refused: no extension runtime to serialize a function into"
                    .into(),
            );
        }
        if !request.js_files.is_empty() && !request.css_files.is_empty() {
            return Err("one-off injection takes js or css files, not both in one call".into());
        }
        if request.js_files.is_empty() && request.css_files.is_empty() {
            return Err("one-off injection names no files".into());
        }
        if request.js_files.len() > MAX_REGISTRATION_FILES
            || request.css_files.len() > MAX_REGISTRATION_FILES
        {
            return Err("one-off injection past the file cap".into());
        }
        if !source.enabled {
            return Err(format!(
                "extension {} is disabled; one-off injection refused",
                source.extension_id
            ));
        }
        let js: Vec<String> = request
            .js_files
            .iter()
            .map(|f| validate_script_file(f, false))
            .collect::<Result<_, _>>()?;
        let css: Vec<String> = request
            .css_files
            .iter()
            .map(|f| validate_script_file(f, true))
            .collect::<Result<_, _>>()?;

        let targets: Vec<&FrameNode> = match &request.target {
            OneOffTarget::TopFrame => frames.iter().filter(|f| f.is_top()).collect(),
            OneOffTarget::AllFrames => frames.iter().collect(),
            OneOffTarget::FrameIds(ids) => {
                let mut out = Vec::new();
                for id in ids {
                    let frame = frames
                        .iter()
                        .find(|f| f.frame_id == *id)
                        .ok_or_else(|| format!("one-off injection names unknown frame {id}"))?;
                    out.push(frame);
                }
                out
            }
        };
        if targets.is_empty() {
            return Err("one-off injection target selects no frames".into());
        }

        let run_at = if request.inject_immediately {
            RunAt::DocumentStart
        } else {
            RunAt::DocumentIdle
        };
        let mut plan = InjectionPlan::default();
        for frame in targets {
            let url = match effective_url(
                frame,
                request.match_about_blank,
                request.match_origin_as_fallback,
            ) {
                Ok(url) => url,
                Err(reason) => {
                    plan.skipped.push(SkippedInjection {
                        extension_id: source.extension_id.clone(),
                        frame_id: frame.frame_id,
                        origin: InjectionOrigin::OneOff,
                        reason,
                    });
                    continue;
                }
            };
            if url.scheme == "file" && !source.allow_file_access {
                plan.skipped.push(SkippedInjection {
                    extension_id: source.extension_id.clone(),
                    frame_id: frame.frame_id,
                    origin: InjectionOrigin::OneOff,
                    reason: SkipReason::FileAccessDenied,
                });
                continue;
            }
            if !request.active_tab_grant && !source.has_host_access(&url) {
                plan.skipped.push(SkippedInjection {
                    extension_id: source.extension_id.clone(),
                    frame_id: frame.frame_id,
                    origin: InjectionOrigin::OneOff,
                    reason: SkipReason::NoHostAccess,
                });
                continue;
            }
            for (is_css, file) in css
                .iter()
                .map(|f| (true, f))
                .chain(js.iter().map(|f| (false, f)))
            {
                if plan.steps.len() >= MAX_PLAN_STEPS {
                    return Err("one-off injection past the plan step cap".into());
                }
                plan.steps.push(InjectionStep {
                    extension_id: source.extension_id.clone(),
                    frame_id: frame.frame_id,
                    origin: InjectionOrigin::OneOff,
                    run_at,
                    world: request.world,
                    is_css,
                    file: file.clone(),
                    matched_url: url.display(),
                });
            }
        }
        Ok(plan)
    }

    // ------------------------------------------------ persistence

    /// Serialize persistent dynamic registrations (session-
    /// only ones are excluded by design). Length-prefixed
    /// fields; [`Self::load_dynamic`] re-validates whole.
    pub fn serialize_dynamic(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CRABBY-DYNCS-1\n");
        for (extension_id, slot) in &self.dynamic {
            for entry in slot.values() {
                if !entry.script.persist_across_sessions {
                    continue;
                }
                let s = &entry.script;
                push_field(&mut out, extension_id);
                push_field(&mut out, &s.id);
                push_list(&mut out, &s.matches);
                push_list(&mut out, &s.exclude_matches);
                push_list(&mut out, &s.js);
                push_list(&mut out, &s.css);
                push_field(&mut out, s.run_at.as_str());
                push_field(
                    &mut out,
                    &format!(
                        "{}{}{}",
                        s.all_frames as u8,
                        s.match_about_blank as u8,
                        s.match_origin_as_fallback as u8
                    ),
                );
                push_field(&mut out, s.world.as_str());
            }
        }
        out
    }

    /// Load persisted dynamic registrations, replacing the
    /// current dynamic store. Any malformed record refuses
    /// the whole load and leaves the engine untouched.
    pub fn load_dynamic(&mut self, bytes: &[u8]) -> Result<usize, String> {
        if bytes.len() > MAX_DYNAMIC_STATE_BYTES {
            return Err("persisted dynamic content-script state past the cap".into());
        }
        let mut reader = Reader { bytes, pos: 0 };
        let magic = reader.line()?;
        if magic != "CRABBY-DYNCS-1" {
            return Err("persisted dynamic content-script state has a bad header".into());
        }
        let mut loaded: BTreeMap<String, BTreeMap<String, DynamicEntry>> = BTreeMap::new();
        let mut count = 0usize;
        while reader.pos < bytes.len() {
            let extension_id = reader.field()?;
            if extension_id.is_empty() || extension_id.len() > 256 {
                return Err("persisted dynamic state carries a bad extension id".into());
            }
            let id = reader.field()?;
            let matches = reader.list()?;
            let exclude_matches = reader.list()?;
            let js = reader.list()?;
            let css = reader.list()?;
            let run_at_raw = reader.field()?;
            let flags = reader.field()?;
            let world_raw = reader.field()?;
            let run_at = RunAt::parse(&run_at_raw).ok_or_else(|| {
                format!("persisted dynamic state has bad run_at \"{run_at_raw}\"")
            })?;
            let flag_bytes = flags.as_bytes();
            if flag_bytes.len() != 3 || !flag_bytes.iter().all(|b| *b == b'0' || *b == b'1') {
                return Err("persisted dynamic state has bad flags".into());
            }
            let world = ScriptWorld::parse(&world_raw)
                .filter(|_| !world_raw.is_empty())
                .ok_or_else(|| format!("persisted dynamic state has bad world \"{world_raw}\""))?;
            let script = RegisteredContentScript {
                id,
                matches,
                exclude_matches,
                js,
                css,
                run_at,
                all_frames: flag_bytes[0] == b'1',
                match_about_blank: flag_bytes[1] == b'1',
                match_origin_as_fallback: flag_bytes[2] == b'1',
                persist_across_sessions: true,
                world,
            };
            let entry = validate_registration(&script)
                .map_err(|e| format!("persisted dynamic state refused: {e}"))?;
            let slot = loaded.entry(extension_id.clone()).or_default();
            if slot.len() >= MAX_DYNAMIC_CONTENT_SCRIPTS {
                return Err("persisted dynamic state past the per-extension cap".into());
            }
            if slot.insert(entry.script.id.clone(), entry).is_some() {
                return Err(format!(
                    "persisted dynamic state duplicates registration id for extension {extension_id}"
                ));
            }
            count += 1;
        }
        self.dynamic = loaded;
        Ok(count)
    }

    /// Counts-only health summary; never IDs, patterns or
    /// file names.
    pub fn stats(&self) -> ContentScriptStats {
        ContentScriptStats {
            extensions_with_dynamic: self.dynamic.len(),
            dynamic_registrations: self.dynamic.values().map(|m| m.len()).sum(),
            persistent_registrations: self
                .dynamic
                .values()
                .flat_map(|m| m.values())
                .filter(|e| e.script.persist_across_sessions)
                .count(),
            tracked_documents: self.documents.len(),
            recorded_injections: self.documents.values().map(|r| r.injected.len()).sum(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentScriptStats {
    pub extensions_with_dynamic: usize,
    pub dynamic_registrations: usize,
    pub persistent_registrations: usize,
    pub tracked_documents: usize,
    pub recorded_injections: usize,
}

/// Target selection for a one-off injection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OneOffTarget {
    TopFrame,
    AllFrames,
    FrameIds(Vec<u64>),
}

/// A `chrome.scripting.executeScript` / `insertCSS` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneOffInjection {
    pub target: OneOffTarget,
    pub js_files: Vec<String>,
    pub css_files: Vec<String>,
    /// `func:` injection; refused by name in this model.
    pub function: bool,
    pub world: ScriptWorld,
    pub inject_immediately: bool,
    /// An `activeTab` grant covering this tab.
    pub active_tab_grant: bool,
    pub match_about_blank: bool,
    pub match_origin_as_fallback: bool,
}

impl Default for OneOffInjection {
    fn default() -> Self {
        OneOffInjection {
            target: OneOffTarget::TopFrame,
            js_files: Vec::new(),
            css_files: Vec::new(),
            function: false,
            world: ScriptWorld::Isolated,
            inject_immediately: false,
            active_tab_grant: false,
            match_about_blank: false,
            match_origin_as_fallback: false,
        }
    }
}

fn step_key(step: &InjectionStep) -> InjectedKey {
    (
        step.extension_id.clone(),
        step.frame_id,
        step.run_at,
        step.world,
        step.is_css,
        step.file.clone(),
    )
}

/// Entry match test shared by static and dynamic entries:
/// matches must hit, excludes/globs must not. (Same rule as
/// [`ContentScript::applies_to`], restated so the planner
/// can report *why* an entry missed.)
fn entry_applies(entry: &ContentScript, url: &ParsedUrl) -> bool {
    entry.applies_to(url)
}

fn push_field(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
}

fn push_list(out: &mut Vec<u8>, values: &[String]) {
    push_field(out, &values.len().to_string());
    for value in values {
        push_field(out, value);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn line(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("persisted dynamic state is truncated".into());
        }
        let line = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "persisted dynamic state is not UTF-8".to_string())?
            .to_string();
        self.pos += 1;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        // `<len>:<bytes>\n`
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
            if self.pos - start > 10 {
                return Err("persisted dynamic state field length is absurd".into());
            }
        }
        if self.pos == start || self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
            return Err("persisted dynamic state field is malformed".into());
        }
        let len: usize = std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or("persisted dynamic state field length is malformed")?;
        self.pos += 1;
        if len > MAX_DYNAMIC_STATE_BYTES || self.pos + len >= self.bytes.len() {
            return Err("persisted dynamic state field overruns the state".into());
        }
        let value = std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
            .map_err(|_| "persisted dynamic state field is not UTF-8".to_string())?
            .to_string();
        self.pos += len;
        if self.bytes[self.pos] != b'\n' {
            return Err("persisted dynamic state field is not terminated".into());
        }
        self.pos += 1;
        Ok(value)
    }
    fn list(&mut self) -> Result<Vec<String>, String> {
        let count: usize = self
            .field()?
            .parse()
            .map_err(|_| "persisted dynamic state list count is malformed".to_string())?;
        if count > MAX_REGISTRATION_PATTERNS.max(MAX_REGISTRATION_FILES) {
            return Err("persisted dynamic state list past the cap".into());
        }
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(self.field()?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(raw: &str) -> MatchPattern {
        parse_match_pattern(raw).unwrap()
    }

    fn static_entry(matches: &str, js: &[&str], run_at: &str) -> ContentScript {
        ContentScript {
            matches: vec![pattern(matches)],
            js: js.iter().map(|s| s.to_string()).collect(),
            run_at: run_at.to_string(),
            world: "ISOLATED".to_string(),
            ..Default::default()
        }
    }

    fn source(id: &str, scripts: Vec<ContentScript>) -> ExtensionScriptSource {
        ExtensionScriptSource {
            extension_id: id.to_string(),
            enabled: true,
            granted_host_patterns: vec![pattern("*://*/*")],
            allow_file_access: false,
            static_scripts: scripts,
        }
    }

    fn dynamic(id: &str, matches: &str) -> RegisteredContentScript {
        RegisteredContentScript {
            id: id.to_string(),
            matches: vec![matches.to_string()],
            js: vec!["dyn.js".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn phase_frame_and_file_ordering() {
        let mut engine = ContentScriptEngine::new();
        let mut start = static_entry("https://example.com/*", &["a.js"], "document_start");
        start.css = vec!["a.css".into()];
        start.all_frames = true;
        let idle = static_entry("https://example.com/*", &["b.js"], "document_idle");
        let frames = vec![
            FrameNode::top(1, "https://example.com/"),
            FrameNode::child(2, 1, "https://example.com/frame"),
        ];
        let plan = engine
            .plan_tab(7, &frames, &[source("exta", vec![idle, start])])
            .unwrap();
        let got: Vec<(u64, &str, bool)> = plan
            .steps
            .iter()
            .map(|s| (s.frame_id, s.file.as_str(), s.is_css))
            .collect();
        // document_start first (top frame CSS, JS, then child
        // CSS, JS), then document_idle top-frame only.
        assert_eq!(
            got,
            vec![
                (1, "a.css", true),
                (1, "a.js", false),
                (2, "a.css", true),
                (2, "a.js", false),
                (1, "b.js", false),
            ]
        );
        // Re-planning the same documents injects nothing.
        let again = engine
            .plan_tab(
                7,
                &frames,
                &[source(
                    "exta",
                    vec![static_entry(
                        "https://example.com/*",
                        &["b.js"],
                        "document_idle",
                    )],
                )],
            )
            .unwrap();
        assert!(again.steps.is_empty());
        assert!(again
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::AlreadyInjected));
    }

    #[test]
    fn host_access_and_excludes_gate() {
        let mut engine = ContentScriptEngine::new();
        let mut entry = static_entry("https://example.com/*", &["a.js"], "document_idle");
        entry.exclude_matches = vec![pattern("https://example.com/private/*")];
        let mut src = source("exta", vec![entry]);
        src.granted_host_patterns = vec![pattern("https://other.example/*")];
        let frames = vec![FrameNode::top(1, "https://example.com/")];
        let plan = engine.plan_tab(1, &frames, &[src.clone()]).unwrap();
        assert!(plan.steps.is_empty());
        assert_eq!(plan.skipped[0].reason, SkipReason::NoHostAccess);

        src.granted_host_patterns = vec![pattern("https://example.com/*")];
        let frames = vec![FrameNode::top(1, "https://example.com/private/x")];
        let plan = engine.plan_tab(1, &frames, &[src]).unwrap();
        assert!(plan.steps.is_empty());
        assert_eq!(plan.skipped[0].reason, SkipReason::Excluded);
    }

    #[test]
    fn inherited_frames_need_flags() {
        let frames = vec![
            FrameNode::top(1, "https://example.com/"),
            FrameNode::inherited(
                2,
                1,
                FrameKind::AboutBlank,
                "about:blank",
                "https://example.com/",
            ),
            FrameNode::inherited(
                3,
                1,
                FrameKind::Blob,
                "blob:https://example.com/id",
                "https://example.com/",
            ),
        ];
        let mut plain = static_entry("https://example.com/*", &["a.js"], "document_idle");
        plain.all_frames = true;
        let mut engine = ContentScriptEngine::new();
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![plain.clone()])])
            .unwrap();
        assert_eq!(plan.steps.len(), 1, "top frame only without flags");

        plain.match_about_blank = true;
        let mut engine = ContentScriptEngine::new();
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![plain.clone()])])
            .unwrap();
        assert_eq!(plan.steps.len(), 2, "about:blank inherits, blob does not");
        assert_eq!(plan.steps[1].matched_url, "https://example.com/");

        plain.match_origin_as_fallback = true;
        let mut engine = ContentScriptEngine::new();
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![plain])])
            .unwrap();
        assert_eq!(plan.steps.len(), 3, "origin fallback covers blob too");
    }

    #[test]
    fn restricted_and_file_frames_refuse() {
        let mut engine = ContentScriptEngine::new();
        let mut entry = static_entry("<all_urls>", &["a.js"], "document_idle");
        entry.all_frames = true;
        let frames = vec![
            FrameNode::top(1, "chrome://extensions/"),
            FrameNode::child(2, 1, "file:///tmp/x.html"),
        ];
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![entry.clone()])])
            .unwrap();
        assert!(plan.steps.is_empty());
        assert!(plan
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::RestrictedScheme));
        assert!(plan
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::FileAccessDenied));

        let mut src = source("exta", vec![entry]);
        src.allow_file_access = true;
        src.granted_host_patterns = vec![pattern("file:///*")];
        let frames = vec![FrameNode::top(1, "file:///tmp/x.html")];
        let plan = engine.plan_tab(2, &frames, &[src]).unwrap();
        assert_eq!(plan.steps.len(), 1);
    }

    #[test]
    fn dynamic_registration_lifecycle() {
        let mut engine = ContentScriptEngine::new();
        engine
            .register_dynamic("exta", vec![dynamic("one", "https://example.com/*")])
            .unwrap();
        // Duplicate and invalid batches refuse whole.
        assert!(engine
            .register_dynamic("exta", vec![dynamic("one", "https://example.com/*")])
            .is_err());
        assert!(engine
            .register_dynamic("exta", vec![dynamic("two", "not a pattern")])
            .is_err());
        assert_eq!(engine.dynamic_count("exta"), 1);
        // Traversal file refused by name.
        let mut bad = dynamic("bad", "https://example.com/*");
        bad.js = vec!["../evil.js".into()];
        assert!(engine.register_dynamic("exta", vec![bad]).is_err());

        // Update requires an existing ID.
        let mut upd = dynamic("one", "https://example.com/*");
        upd.js = vec!["v2.js".into()];
        engine.update_dynamic("exta", vec![upd]).unwrap();
        assert!(engine
            .update_dynamic("exta", vec![dynamic("ghost", "https://example.com/*")])
            .is_err());
        let got = engine.registered_dynamic("exta", None);
        assert_eq!(got[0].js, vec!["v2.js".to_string()]);

        // Dynamic entries plan alongside static ones.
        let frames = vec![FrameNode::top(1, "https://example.com/")];
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![])])
            .unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].origin, InjectionOrigin::Dynamic("one".into()));

        // Unregister unknown refuses and removes nothing.
        assert!(engine
            .unregister_dynamic("exta", Some(&["ghost".to_string()]))
            .is_err());
        assert_eq!(engine.dynamic_count("exta"), 1);
        assert_eq!(engine.unregister_dynamic("exta", None).unwrap(), 1);
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let mut engine = ContentScriptEngine::new();
        let mut persistent = dynamic("keep", "https://example.com/*");
        persistent.css = vec!["k.css".into()];
        persistent.all_frames = true;
        persistent.world = ScriptWorld::Main;
        let mut session = dynamic("temp", "https://example.com/*");
        session.persist_across_sessions = false;
        engine
            .register_dynamic("exta", vec![persistent, session])
            .unwrap();

        let bytes = engine.serialize_dynamic();
        let mut restored = ContentScriptEngine::new();
        assert_eq!(restored.load_dynamic(&bytes).unwrap(), 1);
        let got = restored.registered_dynamic("exta", None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "keep");
        assert!(got[0].all_frames);
        assert_eq!(got[0].world, ScriptWorld::Main);
        assert_eq!(got[0].css, vec!["k.css".to_string()]);

        // Restart keeps persistent, drops session-only.
        engine.browser_restart();
        assert_eq!(engine.dynamic_count("exta"), 1);

        // Tampered state refuses whole and leaves engine as-is.
        let mut tampered = bytes.clone();
        let pos = tampered.windows(4).position(|w| w == b"keep").unwrap();
        tampered[pos] = b'X';
        // Still well-formed (a different ID) -- mutate a length instead.
        let mut broken = bytes;
        broken[16] = b'9';
        broken[17] = b'9';
        assert!(restored.load_dynamic(&broken).is_err());
        assert_eq!(restored.dynamic_count("exta"), 1);
        let _ = tampered;
    }

    #[test]
    fn navigation_lifecycle() {
        let mut engine = ContentScriptEngine::new();
        let frames = vec![FrameNode::top(1, "https://example.com/")];
        let src = || {
            source(
                "exta",
                vec![static_entry(
                    "https://example.com/*",
                    &["a.js"],
                    "document_idle",
                )],
            )
        };
        let g1 = engine.begin_document(5, 1);
        assert_eq!(
            engine.plan_tab(5, &frames, &[src()]).unwrap().steps.len(),
            1
        );
        // Same-document navigation: no re-injection.
        assert_eq!(engine.same_document_navigation(5, 1), g1);
        assert!(engine
            .plan_tab(5, &frames, &[src()])
            .unwrap()
            .steps
            .is_empty());
        // New document: injects again.
        let g2 = engine.begin_document(5, 1);
        assert!(g2 > g1);
        assert_eq!(
            engine.plan_tab(5, &frames, &[src()]).unwrap().steps.len(),
            1
        );
        // Failed step releases for retry.
        let plan = engine.plan_tab(6, &frames, &[src()]).unwrap();
        engine.release_step(6, &plan.steps[0]);
        assert_eq!(
            engine.plan_tab(6, &frames, &[src()]).unwrap().steps.len(),
            1
        );
        // Tab close drops records.
        engine.tab_closed(5);
        assert_eq!(engine.document_generation(5, 1), None);
    }

    #[test]
    fn one_off_gating() {
        let engine = ContentScriptEngine::new();
        let frames = vec![
            FrameNode::top(1, "https://example.com/"),
            FrameNode::child(2, 1, "https://other.example/"),
        ];
        let mut src = source("exta", vec![]);
        src.granted_host_patterns = vec![pattern("https://example.com/*")];
        let mut req = OneOffInjection {
            target: OneOffTarget::AllFrames,
            js_files: vec!["once.js".into()],
            ..Default::default()
        };
        let plan = engine.plan_one_off(&req, &frames, &src).unwrap();
        assert_eq!(plan.steps.len(), 1, "host access gates the subframe");
        assert_eq!(plan.skipped[0].reason, SkipReason::NoHostAccess);

        req.active_tab_grant = true;
        let plan = engine.plan_one_off(&req, &frames, &src).unwrap();
        assert_eq!(plan.steps.len(), 2, "activeTab covers subframes");

        req.function = true;
        assert!(engine.plan_one_off(&req, &frames, &src).is_err());
        req.function = false;
        req.target = OneOffTarget::FrameIds(vec![99]);
        assert!(engine.plan_one_off(&req, &frames, &src).is_err());
    }

    #[test]
    fn frame_tree_hostile_shapes_refuse() {
        let mut engine = ContentScriptEngine::new();
        let cyclic = vec![
            FrameNode::child(1, 2, "https://example.com/"),
            FrameNode::child(2, 1, "https://example.com/"),
        ];
        assert!(engine.plan_tab(1, &cyclic, &[]).is_err());
        let orphan = vec![FrameNode::child(1, 99, "https://example.com/")];
        assert!(engine.plan_tab(1, &orphan, &[]).is_err());
        let dup = vec![
            FrameNode::top(1, "https://example.com/"),
            FrameNode::top(1, "https://example.com/"),
        ];
        assert!(engine.plan_tab(1, &dup, &[]).is_err());
    }

    #[test]
    fn seeded_differential_against_registry_query_rule() {
        // For random-ish single-frame cases, the planner must
        // inject exactly when the entry applies and host
        // access holds (the registry query rule), never more.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let hosts = [
            "example.com",
            "sub.example.com",
            "other.example",
            "example.org",
        ];
        let paths = ["/", "/a", "/private/x", "/app/page?q=1"];
        for _ in 0..2000 {
            let host = hosts[(next() % 4) as usize];
            let path = paths[(next() % 4) as usize];
            let url = format!("https://{host}{path}");
            let mut entry = static_entry("https://*.example.com/*", &["a.js"], "document_idle");
            if next() % 2 == 0 {
                entry.exclude_matches = vec![pattern("https://*.example.com/private/*")];
            }
            let granted = next() % 2 == 0;
            let mut src = source("exta", vec![entry.clone()]);
            src.granted_host_patterns = if granted {
                vec![pattern("https://*.example.com/*")]
            } else {
                vec![pattern("https://unrelated.example/*")]
            };
            let parsed = parse_absolute(&url).unwrap();
            let expect = entry.applies_to(&parsed)
                && src.granted_host_patterns.iter().any(|p| p.matches(&parsed));
            let mut engine = ContentScriptEngine::new();
            let plan = engine
                .plan_tab(1, &[FrameNode::top(1, &url)], &[src])
                .unwrap();
            assert_eq!(!plan.steps.is_empty(), expect, "url {url}");
        }
    }

    #[test]
    fn caps_and_worlds() {
        let mut engine = ContentScriptEngine::new();
        let batch: Vec<RegisteredContentScript> = (0..=MAX_DYNAMIC_CONTENT_SCRIPTS)
            .map(|i| dynamic(&format!("s{i}"), "https://example.com/*"))
            .collect();
        assert!(engine.register_dynamic("exta", batch).is_err());
        assert_eq!(engine.dynamic_count("exta"), 0);

        let mut main_world = static_entry("https://example.com/*", &["m.js"], "document_idle");
        main_world.world = "MAIN".into();
        let frames = vec![FrameNode::top(1, "https://example.com/")];
        let plan = engine
            .plan_tab(1, &frames, &[source("exta", vec![main_world])])
            .unwrap();
        assert_eq!(plan.steps[0].world, ScriptWorld::Main);
        let stats = engine.stats();
        assert_eq!(stats.recorded_injections, 1);
    }
}
