//! Optional-content (layer) visibility evaluation, ISO 32000
//! §8.11, for the scan/layout text layers. Page rendering
//! applies the same rules in `render::PdfDocument`.
//!
//! The catalog `/OCProperties` dictionary registers every
//! optional content group (`/OCGs`) and carries the default
//! configuration (`/D`) a reader applies on open: `/BaseState`
//! (`/ON` default, `/OFF`, or `/Unchanged` — in the default
//! configuration there is no earlier state to keep, so it
//! starts from ON), then the `/ON` and `/OFF` exception lists
//! (a group in both ends OFF, with a warning), then any
//! `/AS` usage applications for the View event whose
//! `/Category` includes `/View` (the group's
//! `/Usage << /View << /ViewState … >> >>` recommendation is
//! applied to the listed groups), and finally `/RBGroups`
//! radio-button exclusivity (first ON member wins).
//!
//! A group only affects visibility when one of its `/Intent`
//! names (default `/View`) matches the configuration's
//! `/Intent` (default `/View`; `/All` on either side matches
//! everything). A `/Design`-only group therefore does not
//! hide content in the ordinary viewing context — matching
//! Acrobat/PDFium, though Poppler 24.02 ignores intent and
//! hides such a group when it is listed in `/OFF` (verified
//! against the committed fixtures in `tests/fixtures/`
//! (`crabby-layers.pdf`, `crabby-layers-context.pdf`,
//! re-checked by `check-third-party.sh`); the core
//! BaseState/ON/OFF, OCMD-policy, `/VE` and nesting
//! behaviour matches Poppler's `pdftotext`/`pdftoppm`
//! output, while Poppler additionally does not evaluate
//! Zoom/Language/User `/AS` applications in `pdftotext`
//! at all -- every such group extracts under BaseState
//! `/ON`. Acrobat itself is not available on the QA VM, so
//! no Acrobat cross-check is claimed; the fixtures are the
//! files to run through it when one exists).
//!
//! Content joins a group through `/OC /name BDC … EMC`
//! marked content (the name resolves in the current
//! `/Resources /Properties`), an inline property dictionary,
//! or an `/OC` entry on a Form XObject. The value is either
//! one group or an optional content membership dictionary
//! (OCMD): `/OCGs` plus a `/P` policy (`/AnyOn` default,
//! `/AllOn`, `/AnyOff`, `/AllOff`), or a `/VE` visibility
//! expression (`[/And …]`, `[/Or …]`, `[/Not …]` over group
//! and membership references, arbitrarily nested), which
//! takes precedence over `/OCGs`/`/P` when present.
//!
//! Honest failure modes, all reported through
//! [`OptionalContent::warnings`] rather than silently faked:
//! an unsupported or malformed `/VE` expression or `/P`
//! policy evaluates hidden (content is not leaked on the
//! strength of an expression we cannot prove visible);
//! a missing property-list name or a reference to a deleted
//! object is ignored (visible), as the specification requires
//! for null/deleted OCMD entries; `/AS` categories other
//! than View/Zoom/Language/User and Print/Export events
//! are not applied to
//! on-screen extraction/rendering and are warned about. A
//! Zoom category application (ISO 32000 Table 101) sets each
//! listed group ON exactly when the reader's current zoom
//! factor lies in the group's `/Usage /Zoom` range
//! (`/min` inclusive, `/max` exclusive, either bound
//! optional); the reader supplies the factor through
//! [`OptionalContent::set_usage_zoom`] (100% until the UI
//! reports otherwise), so zooming re-evaluates the groups
//! the document marked zoom-managed. Applications apply in
//! `/AS` array order, categories in `/Category` order, so a
//! later recommendation wins over an earlier one. A
//! Language category application (Table 102) sets each
//! listed group ON when its `/Usage /Language /Lang` tag
//! matches the reader's selected locale (case-insensitive,
//! primary-subtag aware: `fr` matches `fr-CA` and vice
//! versa); with no locale selected, `/Preferred true`
//! groups show (the document's preferred language) and the
//! rest hide. The locale is reader state supplied through
//! [`OptionalContent::set_usage_language`], defaulting to
//! the detected OS locale ([`crate::locale::detect_os_locale`])
//! until the reader overrides it; the panel accepts
//! free text (validated/normalised by
//! [`parse_layer_language_input`]) as well as the tags the
//! document names, so a reader locale such as `fr-CA` can be
//! entered against a document that only names `fr`. A User category
//! application (Table 103) sets each listed group ON when
//! the reader's selected identity matches the group's
//! `/Usage /User` entry: `/Type` (`/Ind` individual,
//! `/Title` job title, `/Org` organization) must match
//! when present, and the identity name must be one of the
//! `/Name` strings (case-insensitive, trimmed); with no
//! identity selected, user-managed groups hide. The panel
//! accepts free text (`Name`, `Ind:Name`, `Title:Name` or
//! `Org:Name`, validated by [`parse_layer_identity_input`])
//! as well as the identities the document names
//! ([`OptionalContent::set_usage_user`]), so an identity the
//! document does not list honestly matches nothing rather
//! than being unenterable. Print and Export `/AS` applications are
//! precomputed per configuration and applied only on the
//! print/export paths ([`OptionalContent::event_states`],
//! [`OptionalContent::with_event_applied`]): a Print event
//! with `/Category [/Print]` applies each listed group's
//! `/Usage /Print /PrintState`, an Export event likewise
//! `/ExportState`; on-screen View state is untouched, and
//! session view toggles do not carry into print/export
//! (the event application is the document's instruction
//! for that output). Alternate `/Configs` configurations are
//! parsed in full (name, `/BaseState`, `/ON`/`/OFF`, `/AS`,
//! `/Locked`, `/RBGroups`, `/Intent`, `/Order`); the default
//! `/D` governs on open, and the Layers panel can select an
//! alternate for the session
//! ([`OptionalContent::select_configuration`]). Applying a
//! configuration whose `/BaseState` is `/Unchanged` keeps
//! the current ON/OFF states for groups its `/ON`/`/OFF`
//! lists and `/AS` applications do not name, as the
//! specification requires; re-selecting the default always
//! recomputes from scratch, so Reset is exact. Selecting a
//! configuration drops session toggles made under the
//! previous one.
//!
//! The Layers panel toggles groups through session-only
//! overrides ([`OptionalContent::set_override`]): an override
//! replaces the default-configuration ON/OFF state for
//! extraction and rendering until reset or document close --
//! it is never written back to the file. Groups listed in
//! the default configuration's `/Locked` array refuse
//! overrides, intent-exempt groups (no matching `/Intent`)
//! cannot be hidden in this viewing context, and turning a
//! `/RBGroups` member ON turns its radio siblings OFF. The
//! panel lists groups in the configuration `/Order` display
//! tree when present: nested arrays become indented rows
//! under their text-string heading (a nested array headed by
//! a group reference, as some producers write parent layers,
//! indents the remaining entries under that group), and
//! registered groups `/Order` never mentions are appended
//! in registration order, as the specification requires.
//! Duplicate or unregistered `/Order` entries are skipped
//! with a warning; headings left with no groups under them
//! are dropped. Without `/Order` the panel falls back to
//! `/OCGs` registration order.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use crate::scan::{decode_hex_bytes, decode_pdf_string, read_literal, unescape_name};

/// Deepest `/VE` / OCMD nesting evaluated. Real expressions
/// nest a handful deep; the cap (with cycle detection) stops
/// a self-referencing membership dictionary from recursing
/// forever. Past the cap the expression is unsupported and
/// evaluates hidden, with a warning.
const MAX_EXPRESSION_DEPTH: usize = 50;
/// Cap on distinct warnings retained (a hostile file must not
/// grow the list without bound; warnings are deduplicated).
const MAX_WARNINGS: usize = 64;
/// Cap on alternate `/Configs` configurations retained (a
/// hostile file must not make the panel build an unbounded
/// selector; entries past the cap are ignored with a
/// warning).
const MAX_CONFIGS: usize = 64;
/// Cap on `/Order` tree nodes walked (a hostile file must not
/// make the panel build an unbounded row list; entries past
/// the cap are skipped with a warning and their groups are
/// appended as unlisted).
const MAX_ORDER_NODES: usize = 8192;

/// One registered optional content group, in `/OCGs` order.
#[derive(Clone, Debug, PartialEq)]
pub struct OptionalContentGroup {
    /// Indirect object number of the group dictionary.
    pub object: u32,
    /// `/Name`, for a layers UI; empty when absent/malformed.
    pub name: String,
    /// Raw ON/OFF state from the default configuration.
    pub on: bool,
    /// Effective visibility in the viewing context: `on`, or
    /// true when the group's intent does not match the
    /// configuration intent (the group then has no effect).
    pub visible: bool,
    /// `/Intent` names (default `["View"]`).
    pub intents: Vec<String>,
    /// Listed in the default configuration's `/Locked`
    /// array: the reader must not let the user toggle it.
    pub locked: bool,
}

/// One row of the Layers panel display tree, built from the
/// default configuration's `/Order` array (see module docs).
/// `path` holds the heading (or parent-group) labels above
/// the row, outermost first, so a toggle's accessible name
/// can say which group it belongs to; `depth` is the
/// indentation level (`path.len()` except for unlabelled
/// nested arrays, which indent without adding a label).
#[derive(Clone, Debug, PartialEq)]
pub enum LayerDisplayRow {
    /// A text-string heading from a nested `/Order` array.
    /// Headings are presentation only: not toggleable, and
    /// keyboard traversal skips them.
    Heading {
        label: String,
        depth: usize,
        path: Vec<String>,
    },
    /// A registered group; `index` is its position in
    /// [`OptionalContent::groups`].
    Group {
        index: usize,
        depth: usize,
        path: Vec<String>,
    },
}

impl LayerDisplayRow {
    pub fn depth(&self) -> usize {
        match self {
            LayerDisplayRow::Heading { depth, .. } | LayerDisplayRow::Group { depth, .. } => *depth,
        }
    }

    pub fn path(&self) -> &[String] {
        match self {
            LayerDisplayRow::Heading { path, .. } | LayerDisplayRow::Group { path, .. } => path,
        }
    }

    /// Group index for toggle rows, `None` for headings.
    pub fn group_index(&self) -> Option<usize> {
        match self {
            LayerDisplayRow::Group { index, .. } => Some(*index),
            LayerDisplayRow::Heading { .. } => None,
        }
    }

    pub fn heading_label(&self) -> Option<&str> {
        match self {
            LayerDisplayRow::Heading { label, .. } => Some(label),
            LayerDisplayRow::Group { .. } => None,
        }
    }
}

/// One selectable optional-content configuration: the
/// default (`/D`, always first) or an alternate from
/// `/Configs`. `name` is the configuration's `/Name`, or a
/// generated label when the file omits it; `creator` is
/// its `/Creator` when present. `display_name` is what a
/// selector should show: duplicate names are disambiguated
/// with the creator (`Name — Creator`), or a positional
/// suffix (`Name (2)`) when creators do not distinguish
/// them, so two same-named configurations never present
/// as identical rows.
#[derive(Clone, Debug, PartialEq)]
pub struct LayerConfiguration {
    pub name: String,
    pub creator: Option<String>,
    pub display_name: String,
    pub is_default: bool,
}

/// An `/AS` usage-application event (ISO 32000 Table 99):
/// when the event occurs, the configuration's applications
/// for it set listed groups from their `/Usage` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerEvent {
    View,
    Print,
    Export,
}

impl LayerEvent {
    pub fn name(&self) -> &'static str {
        match self {
            LayerEvent::View => "View",
            LayerEvent::Print => "Print",
            LayerEvent::Export => "Export",
        }
    }
    /// `/Usage` subdictionary key + state key for the event.
    fn usage_keys(&self) -> (&'static str, &'static str) {
        match self {
            LayerEvent::View => ("View", "ViewState"),
            LayerEvent::Print => ("Print", "PrintState"),
            LayerEvent::Export => ("Export", "ExportState"),
        }
    }
}

/// Runtime context `/AS` usage applications are evaluated
/// against: the reader's current zoom factor (1.0 = 100%)
/// and selected locale tag (`None` = document default).
/// Session-only; never written back to the file.
/// `/Usage /User /Type`: what the identity name denotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerUserType {
    /// `/Ind`: an individual person.
    Individual,
    /// `/Title`: a job title / role.
    Title,
    /// `/Org`: an organization.
    Organization,
}

impl LayerUserType {
    pub fn name(&self) -> &'static str {
        match self {
            LayerUserType::Individual => "Ind",
            LayerUserType::Title => "Title",
            LayerUserType::Organization => "Org",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            LayerUserType::Individual => "individual",
            LayerUserType::Title => "title",
            LayerUserType::Organization => "organization",
        }
    }
}

/// A reader identity for User `/AS` applications.
#[derive(Clone, Debug, PartialEq)]
pub struct LayerUser {
    pub user_type: LayerUserType,
    pub name: String,
}

impl LayerUser {
    pub fn display(&self) -> String {
        format!("{} ({})", self.name, self.user_type.name())
    }
}

/// Parse free-text reader-locale entry for Language `/AS`
/// applications. Empty input means the document default
/// (`Ok(None)`). A non-empty tag is normalised to BCP 47
/// casing (`fr_ca` -> `fr-CA`, `zh-hans-cn` ->
/// `zh-Hans-CN`); malformed tags (spaces, empty or over-long
/// subtags, a one-letter primary subtag other than the
/// private-use `x`) are rejected with a reader-facing reason
/// instead of being silently stored as a locale that can
/// never match. This is syntax validation only: a well-formed
/// tag the document does not name is accepted and simply
/// matches no (or, by primary subtag, a regional) group.
pub fn parse_layer_language_input(input: &str) -> Result<Option<String>, &'static str> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    if input.chars().count() > 64 {
        return Err("locale tag is too long (64 characters maximum)");
    }
    let subtags: Vec<&str> = input.split(['-', '_']).collect();
    if subtags.len() > 8 {
        return Err("locale tag has too many subtags");
    }
    let primary = subtags[0];
    if primary.eq_ignore_ascii_case("x") {
        if subtags.len() < 2 {
            return Err("private-use locale needs a subtag after x-");
        }
    } else if !(2..=8).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return Err("locale must start with a 2-8 letter language code, e.g. fr or fr-CA");
    }
    let mut out: Vec<String> = Vec::with_capacity(subtags.len());
    for (index, subtag) in subtags.iter().enumerate() {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("locale subtags must be 1-8 letters or digits separated by -");
        }
        let normalised = if index == 0 {
            subtag.to_ascii_lowercase()
        } else if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            // Script subtag: Titlecase (Hans, Latn).
            let lower = subtag.to_ascii_lowercase();
            let mut chars = lower.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => lower,
            }
        } else if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            // Region subtag: uppercase (CA, 419).
            subtag.to_ascii_uppercase()
        } else {
            subtag.to_ascii_lowercase()
        };
        out.push(normalised);
    }
    Ok(Some(out.join("-")))
}

/// Parse free-text reader-identity entry for User `/AS`
/// applications. Empty input means no identity (`Ok(None)`).
/// Accepted forms are `Name` (an individual) and
/// `Ind:Name` / `Title:Name` / `Org:Name` (the long forms
/// `individual:` / `title:` / `organization:` also work,
/// case-insensitively). An unrecognised `Type:` prefix is
/// rejected with the accepted forms named, rather than being
/// stored as an individual whose name contains a colon and
/// can never match. Names are trimmed, capped at 128
/// characters, and may not contain control characters. A
/// well-formed identity the document does not name is
/// accepted and matches no user-managed group.
pub fn parse_layer_identity_input(input: &str) -> Result<Option<LayerUser>, &'static str> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    if input.chars().any(char::is_control) {
        return Err("identity may not contain control characters");
    }
    // Bidi/format spoofing characters are not control
    // chars, but an identity carrying them displays as a
    // different name than the one that matches.
    if input.chars().any(|c| {
        matches!(c,
        '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
        | '\u{feff}')
    }) {
        return Err("identity may not contain invisible format characters");
    }
    let (user_type, name) = match input.split_once(':') {
        Some((prefix, rest)) => {
            let kind =
                match prefix.trim().to_ascii_lowercase().as_str() {
                    "ind" | "individual" => LayerUserType::Individual,
                    "title" => LayerUserType::Title,
                    "org" | "organization" | "organisation" => LayerUserType::Organization,
                    _ => return Err(
                        "identity type must be Ind, Title or Org (e.g. Title:Engineering Manager)",
                    ),
                };
            (kind, rest.trim())
        }
        None => (LayerUserType::Individual, input),
    };
    if name.is_empty() {
        return Err("identity name is empty");
    }
    if name.chars().count() > 128 {
        return Err("identity name is too long (128 characters maximum)");
    }
    Ok(Some(LayerUser {
        user_type,
        name: name.to_string(),
    }))
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayerUsageContext {
    pub zoom: f64,
    pub language: Option<String>,
    pub user: Option<LayerUser>,
}

impl Default for LayerUsageContext {
    fn default() -> Self {
        LayerUsageContext {
            zoom: 1.0,
            language: None,
            user: None,
        }
    }
}

/// Language-tag match: case-insensitive, `_` treated as
/// `-`, and a primary tag matches its regional variants in
/// either direction (`fr` ~ `fr-CA`).
fn language_matches(rule: &str, selected: &str) -> bool {
    let norm = |tag: &str| tag.trim().replace('_', "-").to_lowercase();
    let (rule, selected) = (norm(rule), norm(selected));
    // Malformed tags (empty, leading/trailing/doubled
    // hyphens, non-alphanumeric subtags) match nothing:
    // "-fr" prefix-matched an empty selection, and "fr-"
    // matched "fr", leaking language-managed groups.
    let well_formed = |tag: &str| {
        !tag.is_empty()
            && tag
                .split('-')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    if !well_formed(&rule) || !well_formed(&selected) {
        return false;
    }
    rule == selected
        || selected
            .strip_prefix(&rule)
            .is_some_and(|rest| rest.starts_with('-'))
        || rule
            .strip_prefix(&selected)
            .is_some_and(|rest| rest.starts_with('-'))
}

/// One `/AS` `/Category` recommendation for one group,
/// parsed from the group's `/Usage` dictionary.
#[derive(Clone, Debug, PartialEq)]
enum UsageRule {
    /// View/Print/Export state recommendation.
    State(bool),
    /// Zoom range: ON when `min <= zoom < max`; an absent
    /// bound is unbounded on that side.
    Zoom { min: Option<f64>, max: Option<f64> },
    /// Language tag + document-preferred flag.
    Language { lang: String, preferred: bool },
    /// User identity match: type (when the document names
    /// one) plus any of the listed names.
    User {
        user_type: Option<LayerUserType>,
        names: Vec<String>,
    },
}

impl UsageRule {
    fn evaluate(&self, context: &LayerUsageContext) -> bool {
        match self {
            UsageRule::State(on) => *on,
            UsageRule::Zoom { min, max } => {
                min.is_none_or(|min| context.zoom >= min)
                    && max.is_none_or(|max| context.zoom < max)
            }
            UsageRule::Language { lang, preferred } => match &context.language {
                Some(selected) => language_matches(lang, selected),
                None => *preferred,
            },
            UsageRule::User { user_type, names } => match &context.user {
                Some(user) => {
                    user_type.is_none_or(|t| t == user.user_type)
                        && names
                            .iter()
                            .any(|name| name.trim().eq_ignore_ascii_case(user.name.trim()))
                }
                None => false,
            },
        }
    }
}

/// One parsed `/AS` usage application: its event plus, per
/// `/Category` in listed order, the recommendation for each
/// listed group that carries that usage entry. Evaluated
/// against the runtime context whenever the event occurs
/// (View on open/zoom/configuration change, Print/Export on
/// those output paths).
#[derive(Clone, Debug)]
struct UsageApplication {
    event: LayerEvent,
    categories: Vec<Vec<(u32, UsageRule)>>,
}

/// `/BaseState` of a configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BaseState {
    On,
    Off,
    /// Keep the states in effect when the configuration is
    /// applied (for the default on open, that is all-ON).
    Unchanged,
}

/// A parsed configuration, ready to apply: everything that
/// differs between configurations, precomputed at parse
/// time so switching needs no object resolver. `exceptions`
/// is the merged `/ON` + `/OFF` result; `/AS` applications
/// are kept ordered and evaluated against the runtime
/// context at apply time; `/RBGroups` exclusivity is
/// applied over the merged states at selection time (it
/// depends on `/BaseState`).
#[derive(Clone, Debug)]
struct ConfigState {
    name: String,
    creator: Option<String>,
    is_default: bool,
    intents: Vec<String>,
    base: BaseState,
    exceptions: HashMap<u32, bool>,
    /// Ordered `/AS` usage applications for this
    /// configuration (all events).
    usage_apps: Vec<UsageApplication>,
    locked: HashSet<u32>,
    rb_groups: Vec<Vec<u32>>,
    display_rows: Vec<LayerDisplayRow>,
}

/// The document's optional-content model: registered groups
/// with their default-configuration states, plus warnings
/// accumulated while parsing and evaluating. Evaluation takes
/// `&self` (warnings use interior mutability) so the flat
/// extractor, the layout extractor and their form resolvers
/// can share one model without borrow fights.
#[derive(Clone, Debug, Default)]
pub struct OptionalContent {
    present: bool,
    groups: Vec<OptionalContentGroup>,
    /// Effective visibility by group object number.
    states: HashMap<u32, bool>,
    config_intents: Vec<String>,
    /// Parsed configurations, default first; empty when the
    /// catalog carries no `/OCProperties`.
    configs: Vec<ConfigState>,
    /// Index into `configs` of the configuration in effect.
    selected_config: usize,
    /// Warning prefix while parsing an alternate
    /// configuration, so its warnings name it.
    warn_prefix: String,
    /// Session-only user toggles by group object number,
    /// replacing the default-configuration state.
    overrides: HashMap<u32, bool>,
    /// `/RBGroups` radio-button sets, for toggle exclusivity.
    rb_groups: Vec<Vec<u32>>,
    /// Layers panel rows in `/Order` display order (headings
    /// plus every registered group exactly once).
    display_rows: Vec<LayerDisplayRow>,
    /// Runtime context for `/AS` evaluation.
    usage_context: LayerUsageContext,
    /// States in effect before the selected configuration
    /// was applied, so a context change can recompute an
    /// `/BaseState /Unchanged` configuration exactly.
    applied_current: HashMap<u32, bool>,
    warnings: RefCell<Vec<String>>,
}

/// A parsed PDF value from dictionary text (the scan layer
/// stores object dictionaries as latin-1 text). Only the
/// shapes optional-content dictionaries use are modelled
/// precisely; anything else is `Other`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Name(String),
    Str(Vec<u8>),
    Array(Vec<Value>),
    Dict(Vec<(String, Value)>),
    Ref(u32),
    Number(f64),
    Other,
}

impl Value {
    pub(crate) fn as_dict(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }
    fn as_name(&self) -> Option<&str> {
        match self {
            Value::Name(n) => Some(n),
            _ => None,
        }
    }
    fn as_number(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            _ => None,
        }
    }
}

pub(crate) fn dict_get<'a>(dict: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    // Duplicate keys are ambiguous (first-wins here vs
    // last-wins in another reader is a spoof, and an
    // escaped spelling unescapes to the same key): poison
    // the value instead of honouring either occurrence.
    let mut found = None;
    for (k, v) in dict {
        if k == key {
            if found.is_some() {
                return None;
            }
            found = Some(v);
        }
    }
    found
}

/// PDF number grammar: optional sign, digits with an
/// optional fractional part (or a bare fraction). No
/// exponent: `1e2` is not a PDF number and must not mint
/// a zoom bound another reader rejects.
fn pdf_number(tok: &str) -> Option<f64> {
    let body = tok.strip_prefix(['+', '-']).unwrap_or(tok);
    let (int, frac) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !digits(int) || frac.is_some_and(|f| !digits(f)) {
        return None;
    }
    if int.is_empty() && frac.is_none_or(|f| f.is_empty()) {
        return None;
    }
    tok.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn plain_uint(tok: &str) -> Option<u32> {
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    tok.parse::<u32>().ok()
}

/// Parse one PDF value from dictionary text. Returns `None`
/// on malformed input. Depth-capped; trailing content after
/// the value (a stream dictionary's `stream` keyword never
/// reaches here — the scan layer strips it) is ignored.
pub(crate) fn parse_value(text: &str) -> Option<Value> {
    let bytes: Vec<u8> = text.chars().map(|c| c as u32 as u8).collect();
    let mut parser = Parser {
        bytes: &bytes,
        pos: 0,
    };
    parser.value(0)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'%' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn keyword(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && !self.bytes[self.pos].is_ascii_whitespace()
            && !matches!(
                self.bytes[self.pos],
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
            )
        {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > 64 {
            return None;
        }
        self.skip_ws();
        let b = *self.bytes.get(self.pos)?;
        match b {
            b'<' if self.bytes.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut dict = Vec::new();
                loop {
                    self.skip_ws();
                    if self.bytes.get(self.pos) == Some(&b'>')
                        && self.bytes.get(self.pos + 1) == Some(&b'>')
                    {
                        self.pos += 2;
                        return Some(Value::Dict(dict));
                    }
                    let key = match self.value(depth + 1)? {
                        Value::Name(n) => n,
                        _ => return None,
                    };
                    let value = self.value(depth + 1)?;
                    dict.push((key, value));
                    if dict.len() > 4096 {
                        return None;
                    }
                }
            }
            b'<' => {
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'>' {
                    self.pos += 1;
                }
                if self.pos >= self.bytes.len() {
                    // Unterminated hex string: not a string.
                    return Some(Value::Other);
                }
                let raw = &self.bytes[start..self.pos];
                self.pos += 1; // '>'
                               // Hex junk was filtered out, minting a
                               // different string (a /Lang or /Name
                               // identity) from the digits that remained.
                if !raw
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
                {
                    return Some(Value::Other);
                }
                Some(Value::Str(decode_hex_bytes(raw)))
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(b']') => {
                            self.pos += 1;
                            return Some(Value::Array(items));
                        }
                        None => return None,
                        _ => items.push(self.value(depth + 1)?),
                    }
                    if items.len() > 65536 {
                        return None;
                    }
                }
            }
            b'/' => {
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && !self.bytes[self.pos].is_ascii_whitespace()
                    && !matches!(
                        self.bytes[self.pos],
                        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                    )
                {
                    self.pos += 1;
                }
                let raw = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
                Some(Value::Name(unescape_name(&raw)))
            }
            b'(' => {
                let (bytes, used) = read_literal(self.bytes, self.pos + 1);
                self.pos += 1 + used;
                Some(Value::Str(bytes))
            }
            _ => {
                let tok = self.keyword()?;
                match tok.as_str() {
                    "true" => return Some(Value::Bool(true)),
                    "false" => return Some(Value::Bool(false)),
                    "null" => return Some(Value::Null),
                    _ => {}
                }
                // Object 0 is the free head, never a group,
                // and a signed spelling is not a reference.
                if let Some(num) = plain_uint(&tok).filter(|n| *n > 0) {
                    // Look ahead for "gen R".
                    let save = self.pos;
                    if let Some(gen) = self.keyword() {
                        if plain_uint(&gen).is_some() {
                            let save2 = self.pos;
                            if self.keyword().as_deref() == Some("R") {
                                return Some(Value::Ref(num));
                            }
                            self.pos = save2;
                        }
                    }
                    self.pos = save;
                }
                if let Some(num) = pdf_number(&tok) {
                    return Some(Value::Number(num));
                }
                Some(Value::Other)
            }
        }
    }
}

/// Resolves an indirect object number to its dictionary text.
pub(crate) type ObjectResolver<'a> = dyn Fn(u32) -> Option<String> + 'a;

/// A configuration's `/Name`, when present and non-empty.
fn config_name(config: &[(String, Value)]) -> Option<String> {
    config_string(config, "Name")
}

/// A configuration's `/Creator`, when present and non-empty.
fn config_creator(config: &[(String, Value)]) -> Option<String> {
    config_string(config, "Creator")
}

fn config_string(config: &[(String, Value)], key: &str) -> Option<String> {
    match dict_get(config, key) {
        Some(Value::Str(bytes)) => {
            let name = decode_pdf_string(bytes).trim().to_string();
            (!name.is_empty()).then_some(name)
        }
        _ => None,
    }
}

impl OptionalContent {
    /// True when the catalog carries `/OCProperties`.
    pub fn is_present(&self) -> bool {
        self.present
    }

    /// Registered groups in `/OCGs` order, with effective
    /// viewing visibility under the default configuration.
    pub fn groups(&self) -> &[OptionalContentGroup] {
        &self.groups
    }

    /// Layers panel rows in display order: `/Order` headings
    /// and groups (indented by nesting), then any registered
    /// groups `/Order` did not mention, in registration
    /// order. Every registered group appears exactly once.
    pub fn display_rows(&self) -> &[LayerDisplayRow] {
        &self.display_rows
    }

    /// Group indices in display order (headings skipped) --
    /// the keyboard traversal order for the Layers panel.
    pub fn display_group_order(&self) -> Vec<usize> {
        self.display_rows
            .iter()
            .filter_map(LayerDisplayRow::group_index)
            .collect()
    }

    /// Number of alternate `/Configs` configurations.
    pub fn alternate_configs(&self) -> usize {
        self.configs.len().saturating_sub(1)
    }

    /// Selectable configurations, default first. Empty when
    /// the document has no optional content; a single entry
    /// means only the default configuration exists.
    pub fn configurations(&self) -> Vec<LayerConfiguration> {
        // Duplicate names (case-insensitive) get a creator
        // or positional suffix in display_name; the raw
        // name/creator stay available separately.
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut totals: HashMap<String, usize> = HashMap::new();
        for c in &self.configs {
            *totals.entry(c.name.to_lowercase()).or_default() += 1;
        }
        // Display names already handed out, so a creator
        // suffix that still collides falls back to position.
        let mut used: HashSet<String> = HashSet::new();
        self.configs
            .iter()
            .map(|c| {
                let key = c.name.to_lowercase();
                let occurrence = {
                    let n = seen.entry(key.clone()).or_default();
                    *n += 1;
                    *n
                };
                let mut display_name = if totals[&key] > 1 {
                    match &c.creator {
                        Some(creator) => format!("{} \u{2014} {creator}", c.name),
                        None => format!("{} ({occurrence})", c.name),
                    }
                } else {
                    c.name.clone()
                };
                if !used.insert(display_name.to_lowercase()) {
                    display_name = format!("{display_name} ({occurrence})");
                    used.insert(display_name.to_lowercase());
                }
                LayerConfiguration {
                    name: c.name.clone(),
                    creator: c.creator.clone(),
                    display_name,
                    is_default: c.is_default,
                }
            })
            .collect()
    }

    /// Index into [`Self::configurations`] of the
    /// configuration currently in effect (0 = default).
    pub fn selected_configuration(&self) -> usize {
        self.selected_config
    }

    /// Apply configuration `index` for this session:
    /// recomputes group ON/OFF states (`/BaseState`, then
    /// `/ON`/`/OFF`/`/AS` exceptions, then `/RBGroups`
    /// exclusivity), `/Locked`, configuration `/Intent` and
    /// the `/Order` display rows. Session toggles made under
    /// the previous configuration are dropped. Returns
    /// false -- changing nothing -- for an out-of-range
    /// index or the configuration already in effect. The
    /// file is never modified.
    pub fn select_configuration(&mut self, index: usize) -> bool {
        if index >= self.configs.len() || index == self.selected_config {
            return false;
        }
        // `/BaseState /Unchanged` keeps the states in effect
        // now; re-selecting the default recomputes from
        // all-ON so Reset restores the document exactly.
        let current: HashMap<u32, bool> = if index == 0 {
            HashMap::new()
        } else {
            self.groups.iter().map(|g| (g.object, g.on)).collect()
        };
        self.overrides.clear();
        self.apply_configuration(index, &current);
        true
    }

    /// Back to the default configuration with no session
    /// toggles. Returns true when anything was reset.
    pub fn reset_to_default(&mut self) -> bool {
        let had_overrides = self.has_overrides();
        if self.selected_config != 0 {
            self.select_configuration(0);
            true
        } else {
            self.clear_overrides() || had_overrides
        }
    }

    /// Raw ON/OFF state of every registered group under the
    /// selected configuration (before session toggles), for
    /// syncing the render engine.
    pub fn configuration_states(&self) -> Vec<(u32, bool)> {
        self.groups.iter().map(|g| (g.object, g.on)).collect()
    }

    /// `/Intent` names of the selected configuration.
    pub fn configuration_intents(&self) -> &[String] {
        &self.config_intents
    }

    /// Raw ON/OFF state of every registered group when
    /// `event` occurs: the selected configuration's states
    /// with that event's `/AS` applications merged over
    /// them. View returns the viewing states; Print/Export
    /// ignore session view toggles (see module docs).
    pub fn event_states(&self, event: LayerEvent) -> Vec<(u32, bool)> {
        let mut states: HashMap<u32, bool> = self.groups.iter().map(|g| (g.object, g.on)).collect();
        if event != LayerEvent::View {
            if let Some(config) = self.configs.get(self.selected_config) {
                for app in config.usage_apps.iter().filter(|a| a.event == event) {
                    for category in &app.categories {
                        for (object, rule) in category {
                            states.insert(*object, rule.evaluate(&self.usage_context));
                        }
                    }
                }
            }
        }
        self.groups
            .iter()
            .map(|g| (g.object, states.get(&g.object).copied().unwrap_or(g.on)))
            .collect()
    }

    /// The runtime context `/AS` applications evaluate
    /// against right now.
    pub fn usage_context(&self) -> LayerUsageContext {
        self.usage_context.clone()
    }

    /// True when the selected configuration carries a Zoom
    /// `/AS` application (the Layers panel shows its zoom
    /// control only then).
    pub fn has_zoom_applications(&self) -> bool {
        self.configs.get(self.selected_config).is_some_and(|c| {
            c.usage_apps.iter().any(|app| {
                app.categories
                    .iter()
                    .flatten()
                    .any(|(_, rule)| matches!(rule, UsageRule::Zoom { .. }))
            })
        })
    }

    /// Report the reader's current zoom factor (1.0 =
    /// 100%) and re-evaluate Zoom `/AS` applications.
    /// Returns true when any group's ON/OFF state changed
    /// (extraction/rendering must refresh). A non-finite or
    /// non-positive factor is ignored.
    pub fn set_usage_zoom(&mut self, zoom: f64) -> bool {
        if !zoom.is_finite() || zoom <= 0.0 || (zoom - self.usage_context.zoom).abs() < 1e-9 {
            return false;
        }
        self.usage_context.zoom = zoom;
        self.recompute_context()
    }

    /// True when the selected configuration carries a
    /// Language `/AS` application.
    pub fn has_language_applications(&self) -> bool {
        self.configs.get(self.selected_config).is_some_and(|c| {
            c.usage_apps.iter().any(|app| {
                app.categories
                    .iter()
                    .flatten()
                    .any(|(_, rule)| matches!(rule, UsageRule::Language { .. }))
            })
        })
    }

    /// Language tags the selected configuration's Language
    /// applications name, in first-seen order: the locale
    /// choices the panel offers.
    pub fn available_languages(&self) -> Vec<String> {
        let mut langs: Vec<String> = Vec::new();
        if let Some(config) = self.configs.get(self.selected_config) {
            for app in &config.usage_apps {
                for (_, rule) in app.categories.iter().flatten() {
                    if let UsageRule::Language { lang, .. } = rule {
                        if !langs.iter().any(|l| l.eq_ignore_ascii_case(lang)) {
                            langs.push(lang.clone());
                        }
                    }
                }
            }
        }
        langs
    }

    /// Select the reader locale for Language `/AS`
    /// applications (`None`/empty = document default, where
    /// `/Preferred` groups show). Returns true when any
    /// group's ON/OFF state changed.
    pub fn set_usage_language(&mut self, language: Option<&str>) -> bool {
        let language = language
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .map(str::to_string);
        if language == self.usage_context.language {
            return false;
        }
        self.usage_context.language = language;
        self.recompute_context()
    }

    /// True when the selected configuration carries a User
    /// `/AS` application.
    pub fn has_user_applications(&self) -> bool {
        self.configs.get(self.selected_config).is_some_and(|c| {
            c.usage_apps.iter().any(|app| {
                app.categories
                    .iter()
                    .flatten()
                    .any(|(_, rule)| matches!(rule, UsageRule::User { .. }))
            })
        })
    }

    /// Identities the selected configuration's User
    /// applications name, in first-seen order: the choices
    /// the panel offers. A rule without `/Type` offers its
    /// names as individuals.
    pub fn available_users(&self) -> Vec<LayerUser> {
        let mut users: Vec<LayerUser> = Vec::new();
        if let Some(config) = self.configs.get(self.selected_config) {
            for app in &config.usage_apps {
                for (_, rule) in app.categories.iter().flatten() {
                    if let UsageRule::User { user_type, names } = rule {
                        for name in names {
                            let user = LayerUser {
                                user_type: user_type.unwrap_or(LayerUserType::Individual),
                                name: name.clone(),
                            };
                            if !users.iter().any(|u| {
                                u.user_type == user.user_type
                                    && u.name.eq_ignore_ascii_case(&user.name)
                            }) {
                                users.push(user);
                            }
                        }
                    }
                }
            }
        }
        users
    }

    /// Select the reader identity for User `/AS`
    /// applications (`None` = no identity; user-managed
    /// groups hide). Returns true when a state changed.
    pub fn set_usage_user(&mut self, user: Option<LayerUser>) -> bool {
        let user = user.and_then(|mut user| {
            user.name = user.name.trim().to_string();
            (!user.name.is_empty()).then_some(user)
        });
        if user == self.usage_context.user {
            return false;
        }
        self.usage_context.user = user;
        self.recompute_context()
    }

    /// Re-apply the selected configuration under the
    /// current runtime context; true when a state flipped.
    fn recompute_context(&mut self) -> bool {
        if self.configs.is_empty() {
            return false;
        }
        let before: Vec<bool> = self.groups.iter().map(|g| g.on).collect();
        let current = self.applied_current.clone();
        self.apply_configuration(self.selected_config, &current);
        self.groups.iter().map(|g| g.on).collect::<Vec<_>>() != before
    }

    /// True when `event` would change any group's state
    /// versus the viewing configuration (print dialog /
    /// export status can say so honestly).
    pub fn event_changes_states(&self, event: LayerEvent) -> bool {
        self.event_states(event)
            .iter()
            .zip(&self.groups)
            .any(|((_, on), g)| *on != g.on)
    }

    /// A clone of this model with `event` applied: group
    /// states/visibility recomputed under the event (intent
    /// still exempts), session toggles dropped. Extraction
    /// under the clone yields the print/export text without
    /// disturbing the viewing model.
    pub fn with_event_applied(&self, event: LayerEvent) -> Self {
        let mut model = self.clone();
        model.overrides.clear();
        let states: HashMap<u32, bool> = self.event_states(event).into_iter().collect();
        let matches: Vec<bool> = model
            .groups
            .iter()
            .map(|g| model.intent_matches(&g.intents))
            .collect();
        for (group, matches) in model.groups.iter_mut().zip(matches) {
            group.on = states.get(&group.object).copied().unwrap_or(group.on);
            group.visible = !matches || group.on;
            model.states.insert(group.object, group.visible);
        }
        model
    }

    /// Deduplicated warnings from parsing/evaluation.
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.borrow().clone()
    }

    /// Effective on-screen visibility of a group right now:
    /// the session override when one is set and the group's
    /// intent matches this viewing context, else the
    /// default-configuration visibility.
    pub fn effective_visible(&self, group: &OptionalContentGroup) -> bool {
        match self.overrides.get(&group.object) {
            Some(on) if self.intent_matches(&group.intents) => *on,
            _ => group.visible,
        }
    }

    /// True when the Layers panel may toggle this group:
    /// registered, not `/Locked`, and its intent matches the
    /// viewing context (an intent-exempt group cannot be
    /// hidden here, so offering a toggle would lie).
    pub fn is_toggleable(&self, group: &OptionalContentGroup) -> bool {
        !group.locked && self.intent_matches(&group.intents)
    }

    /// The session override for a group, when toggled.
    pub fn override_for(&self, object: u32) -> Option<bool> {
        self.overrides.get(&object).copied()
    }

    /// True when any group carries a session override.
    pub fn has_overrides(&self) -> bool {
        !self.overrides.is_empty()
    }

    /// Set (`Some(on)`) or clear (`None`) a group's session
    /// override. Returns false -- changing nothing -- for an
    /// unregistered, `/Locked` or intent-exempt group.
    /// Turning a radio-button member ON also overrides its
    /// unlocked siblings OFF, matching reader behaviour.
    pub fn set_override(&mut self, object: u32, on: Option<bool>) -> bool {
        let Some(group) = self.groups.iter().find(|g| g.object == object) else {
            return false;
        };
        if !self.is_toggleable(group) {
            return false;
        }
        match on {
            Some(on) => {
                self.overrides.insert(object, on);
                if on {
                    let siblings: Vec<u32> = self
                        .rb_groups
                        .iter()
                        .filter(|members| members.contains(&object))
                        .flat_map(|members| members.iter().copied())
                        .filter(|member| *member != object)
                        .collect();
                    for sibling in siblings {
                        let toggleable = self
                            .groups
                            .iter()
                            .find(|g| g.object == sibling)
                            .is_some_and(|g| self.is_toggleable(g));
                        if toggleable {
                            self.overrides.insert(sibling, false);
                        }
                    }
                }
            }
            None => {
                self.overrides.remove(&object);
            }
        }
        true
    }

    /// Drop every session override, back to the default
    /// configuration. Returns true when any were set.
    pub fn clear_overrides(&mut self) -> bool {
        let had = !self.overrides.is_empty();
        self.overrides.clear();
        had
    }

    pub(crate) fn warn(&self, message: String) {
        let message = if self.warn_prefix.is_empty() {
            message
        } else {
            format!("{}{message}", self.warn_prefix)
        };
        let mut warnings = self.warnings.borrow_mut();
        if warnings.len() < MAX_WARNINGS && !warnings.contains(&message) {
            warnings.push(message);
        }
    }

    /// Parse the catalog's `/OCProperties` (inline or
    /// referenced) and compute default-configuration states.
    pub(crate) fn from_catalog(catalog_dict: &str, resolve: &ObjectResolver<'_>) -> Self {
        let mut oc = OptionalContent {
            config_intents: vec!["View".to_string()],
            ..OptionalContent::default()
        };
        let Some(catalog) = parse_value(catalog_dict) else {
            return oc;
        };
        let Some(catalog) = catalog.as_dict() else {
            return oc;
        };
        let Some(props_value) = dict_get(catalog, "OCProperties") else {
            return oc;
        };
        oc.present = true;
        let Some(props) = oc.resolve_dict(props_value, resolve) else {
            oc.warn(
                "catalog /OCProperties is not a readable dictionary; \
                     optional-content visibility not applied"
                    .to_string(),
            );
            return oc;
        };

        // Registered groups.
        let mut group_dicts: Vec<(u32, Vec<(String, Value)>)> = Vec::new();
        match dict_get(&props, "OCGs") {
            Some(Value::Array(items)) => {
                let mut seen = HashSet::new();
                for item in items {
                    match item {
                        Value::Ref(num) => {
                            if !seen.insert(*num) {
                                oc.warn(format!(
                                    "optional content group {num} 0 R is registered twice in /OCGs"
                                ));
                                continue;
                            }
                            match oc.resolve_dict(item, resolve) {
                                Some(dict) => group_dicts.push((*num, dict)),
                                None => oc.warn(format!(
                                    "optional content group {num} 0 R in /OCGs is missing or unreadable"
                                )),
                            }
                        }
                        Value::Null => {}
                        _ => {
                            oc.warn("/OCGs entry is not an indirect reference; ignored".to_string())
                        }
                    }
                }
            }
            Some(_) => oc.warn("/OCProperties /OCGs is not an array; no groups registered".into()),
            None => oc.warn("/OCProperties has no /OCGs array; no groups registered".into()),
        }

        // Group metadata first: configuration parsing needs
        // names for /Order rows and dictionaries for /AS.
        for (num, dict) in &group_dicts {
            if dict_get(dict, "Type").and_then(Value::as_name) != Some("OCG") {
                oc.warn(format!(
                    "registered optional content object {num} 0 R has no /Type /OCG"
                ));
            }
            let name = match dict_get(dict, "Name") {
                Some(Value::Str(bytes)) => decode_pdf_string(bytes),
                _ => String::new(),
            };
            let intents = match dict_get(dict, "Intent") {
                // An empty /Intent [] is malformed, not
                // intent-exempt: it made OFF groups visible.
                Some(value) => match name_list(value, resolve) {
                    Some(names) if !names.is_empty() => names,
                    _ => {
                        oc.warn(format!(
                            "group {num} 0 R /Intent is malformed; assuming /View"
                        ));
                        vec!["View".to_string()]
                    }
                },
                None => vec!["View".to_string()],
            };
            oc.groups.push(OptionalContentGroup {
                object: *num,
                name,
                on: true,
                visible: true,
                intents,
                locked: false,
            });
        }

        // Configurations: the default /D first, then every
        // alternate in /Configs, each parsed in full so the
        // panel can switch without a resolver.
        let mut config_dicts: Vec<(String, bool, Vec<(String, Value)>)> = Vec::new();
        let default_config = match dict_get(&props, "D") {
            Some(value) => match oc.resolve_dict(value, resolve) {
                Some(dict) => dict,
                None => {
                    oc.warn(
                        "/OCProperties /D is not a readable dictionary; \
                         all groups start ON"
                            .into(),
                    );
                    Vec::new()
                }
            },
            None => {
                oc.warn(
                    "/OCProperties has no default configuration /D; all groups start ON".into(),
                );
                Vec::new()
            }
        };
        let default_name = config_name(&default_config).unwrap_or_else(|| "Default".into());
        config_dicts.push((default_name, true, default_config));
        if let Some(configs_value) = dict_get(&props, "Configs") {
            match oc.resolve_value(configs_value, resolve) {
                Value::Array(items) => {
                    for item in &items {
                        if config_dicts.len() > MAX_CONFIGS {
                            oc.warn(format!(
                                "/Configs lists more than {MAX_CONFIGS} configurations; \
                                 the rest are ignored"
                            ));
                            break;
                        }
                        match oc.resolve_dict(item, resolve) {
                            Some(dict) => {
                                let fallback = format!("Configuration {}", config_dicts.len());
                                let name = config_name(&dict).unwrap_or(fallback);
                                config_dicts.push((name, false, dict));
                            }
                            None => oc.warn(
                                "/Configs entry is not a readable dictionary; ignored".into(),
                            ),
                        }
                    }
                }
                Value::Null => {}
                _ => oc.warn("/OCProperties /Configs is not an array; ignored".into()),
            }
        }
        for (name, is_default, dict) in &config_dicts {
            oc.warn_prefix = if *is_default {
                String::new()
            } else {
                format!("configuration '{name}': ")
            };
            let state = oc.parse_configuration(name, *is_default, dict, &group_dicts, resolve);
            oc.configs.push(state);
        }
        oc.warn_prefix.clear();
        oc.apply_configuration(0, &HashMap::new());
        oc
    }

    /// Parse one configuration dictionary into its
    /// precomputed state (see [`ConfigState`]). Warnings go
    /// through `warn_prefix`, set by the caller.
    fn parse_configuration(
        &self,
        name: &str,
        is_default: bool,
        config: &[(String, Value)],
        group_dicts: &[(u32, Vec<(String, Value)>)],
        resolve: &ObjectResolver<'_>,
    ) -> ConfigState {
        let intents = match dict_get(config, "Intent") {
            Some(intent) => match name_list(intent, resolve) {
                Some(names) if !names.is_empty() => names,
                Some(_) => {
                    self.warn(
                        "configuration /Intent is empty; optional content has no effect".into(),
                    );
                    Vec::new()
                }
                None => {
                    self.warn("configuration /Intent is malformed; assuming /View".into());
                    vec!["View".to_string()]
                }
            },
            None => vec!["View".to_string()],
        };
        let base = match dict_get(config, "BaseState").and_then(Value::as_name) {
            None | Some("ON") => BaseState::On,
            Some("OFF") => BaseState::Off,
            Some("Unchanged") => BaseState::Unchanged,
            Some(other) => {
                self.warn(format!(
                    "configuration /BaseState /{other} is not ON/OFF/Unchanged; assuming ON"
                ));
                BaseState::On
            }
        };
        let registered: HashSet<u32> = group_dicts.iter().map(|(num, _)| *num).collect();
        let mut exceptions: HashMap<u32, bool> = HashMap::new();
        let on_list = self.ref_list(config, "ON", resolve);
        let off_list = self.ref_list(config, "OFF", resolve);
        for num in &on_list {
            if registered.contains(num) {
                exceptions.insert(*num, true);
            } else {
                self.warn(format!(
                    "configuration /ON lists unregistered group {num} 0 R"
                ));
            }
        }
        for num in &off_list {
            if on_list.contains(num) {
                self.warn(format!("group {num} 0 R is in both /ON and /OFF; OFF wins"));
            }
            if registered.contains(num) {
                exceptions.insert(*num, false);
            } else {
                self.warn(format!(
                    "configuration /OFF lists unregistered group {num} 0 R"
                ));
            }
        }
        // /AS usage applications stay ordered; View ones
        // merge over /ON//OFF at apply time, Print/Export
        // ones only on their output paths.
        let mut usage_apps = Vec::new();
        if let Some(Value::Array(apps)) = dict_get(config, "AS") {
            for app in apps {
                if let Some(parsed) = self.parse_usage_application(app, group_dicts, resolve) {
                    usage_apps.push(parsed);
                }
            }
        }
        let locked: HashSet<u32> = self
            .ref_list(config, "Locked", resolve)
            .into_iter()
            .collect();
        let mut rb_groups = Vec::new();
        if let Some(Value::Array(groups)) = dict_get(config, "RBGroups") {
            for rb in groups {
                if let Value::Array(items) = rb {
                    rb_groups.push(
                        items
                            .iter()
                            .filter_map(|item| match item {
                                Value::Ref(num) => Some(*num),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
        let display_rows = self.build_display_rows(config, resolve);
        ConfigState {
            name: name.to_string(),
            creator: config_creator(config),
            is_default,
            intents,
            base,
            exceptions,
            usage_apps,
            locked,
            rb_groups,
            display_rows,
        }
    }

    /// Make configuration `index` the one in effect,
    /// recomputing group states over `current` ON/OFF states
    /// (only consulted for `/BaseState /Unchanged`).
    fn apply_configuration(&mut self, index: usize, current: &HashMap<u32, bool>) {
        let Some(config) = self.configs.get(index).cloned() else {
            return;
        };
        self.selected_config = index;
        self.applied_current = current.clone();
        self.config_intents = config.intents.clone();
        self.rb_groups = config.rb_groups.clone();
        self.display_rows = config.display_rows.clone();
        let mut on_state: HashMap<u32, bool> = self
            .groups
            .iter()
            .map(|g| {
                let base = match config.base {
                    BaseState::On => true,
                    BaseState::Off => false,
                    BaseState::Unchanged => current.get(&g.object).copied().unwrap_or(true),
                };
                (
                    g.object,
                    config.exceptions.get(&g.object).copied().unwrap_or(base),
                )
            })
            .collect();
        // View-event /AS applications, in array order,
        // categories in listed order: later wins.
        for app in config
            .usage_apps
            .iter()
            .filter(|a| a.event == LayerEvent::View)
        {
            for category in &app.categories {
                for (object, rule) in category {
                    on_state.insert(*object, rule.evaluate(&self.usage_context));
                }
            }
        }
        // /RBGroups radio-button exclusivity: first ON
        // member wins.
        for members in &config.rb_groups {
            let mut kept_on = false;
            for num in members {
                if on_state.get(num) == Some(&true) {
                    if kept_on {
                        on_state.insert(*num, false);
                        let prefix = if config.is_default {
                            String::new()
                        } else {
                            format!("configuration '{}': ", config.name)
                        };
                        self.warn(format!(
                            "{prefix}radio-button group has several ON members; \
                             {num} 0 R turned OFF"
                        ));
                    } else {
                        kept_on = true;
                    }
                }
            }
        }
        let intent_matches: Vec<bool> = self
            .groups
            .iter()
            .map(|g| self.intent_matches(&g.intents))
            .collect();
        for (group, matches) in self.groups.iter_mut().zip(intent_matches) {
            group.on = on_state.get(&group.object).copied().unwrap_or(true);
            group.locked = config.locked.contains(&group.object);
            group.visible = !matches || group.on;
            self.states.insert(group.object, group.visible);
        }
    }

    /// Build the Layers panel rows from a configuration's
    /// `/Order` array (see module docs).
    /// Groups are already registered when this runs, so
    /// entries resolve against `self.groups`.
    fn build_display_rows(
        &self,
        config: &[(String, Value)],
        resolve: &ObjectResolver<'_>,
    ) -> Vec<LayerDisplayRow> {
        let mut rows: Vec<LayerDisplayRow> = Vec::new();
        let mut seen: HashSet<usize> = HashSet::new();
        if let Some(order) = dict_get(config, "Order") {
            match self.resolve_value(order, resolve) {
                Value::Array(items) => {
                    let mut budget = MAX_ORDER_NODES;
                    self.walk_order(&items, 0, &[], &mut rows, &mut seen, &mut budget, resolve);
                }
                Value::Null => {}
                _ => self.warn(
                    "configuration /Order is not an array; \
                     layers listed in registration order"
                        .into(),
                ),
            }
        }
        // Drop headings with no group under them (an empty
        // collection, or one whose groups were all skipped).
        let mut kept: Vec<LayerDisplayRow> = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            if let LayerDisplayRow::Heading { depth, .. } = row {
                let has_group = rows[i + 1..]
                    .iter()
                    .take_while(|next| next.depth() > *depth)
                    .any(|next| next.group_index().is_some());
                if !has_group {
                    continue;
                }
            }
            kept.push(row.clone());
        }
        // Registered groups /Order never mentioned are
        // appended in registration order.
        for index in 0..self.groups.len() {
            if seen.insert(index) {
                kept.push(LayerDisplayRow::Group {
                    index,
                    depth: 0,
                    path: Vec::new(),
                });
            }
        }
        kept
    }

    /// Walk one `/Order` array level, appending rows.
    #[allow(clippy::too_many_arguments)]
    fn walk_order(
        &self,
        items: &[Value],
        depth: usize,
        path: &[String],
        rows: &mut Vec<LayerDisplayRow>,
        seen: &mut HashSet<usize>,
        budget: &mut usize,
        resolve: &ObjectResolver<'_>,
    ) {
        for item in items {
            if *budget == 0 {
                self.warn(
                    "configuration /Order is very large; \
                     remaining entries ignored"
                        .into(),
                );
                return;
            }
            *budget -= 1;
            match item {
                Value::Ref(num) => match self.groups.iter().position(|g| g.object == *num) {
                    Some(index) => self.push_order_group(index, depth, path, rows, seen),
                    None => match self.resolve_value(item, resolve) {
                        // A nested array or heading string
                        // reached through a reference.
                        Value::Array(nested) => self
                            .walk_order_nested(&nested, depth, path, rows, seen, budget, resolve),
                        Value::Str(bytes) => self.push_order_heading(&bytes),
                        _ => self.warn(format!(
                            "/Order lists unregistered group {num} 0 R; skipped"
                        )),
                    },
                },
                Value::Array(nested) => {
                    self.walk_order_nested(nested, depth, path, rows, seen, budget, resolve)
                }
                Value::Str(bytes) => self.push_order_heading(bytes),
                Value::Null => {}
                _ => self.warn(
                    "/Order entry is not a group reference, heading or nested array; skipped"
                        .into(),
                ),
            }
        }
    }

    /// Walk a nested `/Order` array: a leading text string is
    /// the collection heading, a leading group reference is a
    /// parent layer; either way the remaining entries indent
    /// one level under it. An unlabelled nested array indents
    /// its entries without adding a heading or path label.
    #[allow(clippy::too_many_arguments)]
    fn walk_order_nested(
        &self,
        items: &[Value],
        depth: usize,
        path: &[String],
        rows: &mut Vec<LayerDisplayRow>,
        seen: &mut HashSet<usize>,
        budget: &mut usize,
        resolve: &ObjectResolver<'_>,
    ) {
        let Some((first, rest)) = items.split_first() else {
            return;
        };
        match first {
            Value::Str(bytes) => {
                let label = decode_pdf_string(bytes).trim().to_string();
                if label.is_empty() {
                    self.warn("/Order heading is empty; its layers are listed ungrouped".into());
                    self.walk_order(rest, depth, path, rows, seen, budget, resolve);
                } else {
                    rows.push(LayerDisplayRow::Heading {
                        label: label.clone(),
                        depth,
                        path: path.to_vec(),
                    });
                    let mut child_path = path.to_vec();
                    child_path.push(label);
                    self.walk_order(rest, depth + 1, &child_path, rows, seen, budget, resolve);
                }
            }
            Value::Ref(num) => match self.groups.iter().position(|g| g.object == *num) {
                Some(index) => {
                    self.push_order_group(index, depth, path, rows, seen);
                    let name = &self.groups[index].name;
                    let label = if name.trim().is_empty() {
                        format!("Layer {num} 0 R")
                    } else {
                        name.clone()
                    };
                    let mut child_path = path.to_vec();
                    child_path.push(label);
                    self.walk_order(rest, depth + 1, &child_path, rows, seen, budget, resolve);
                }
                None => {
                    self.walk_order(items, depth + 1, path, rows, seen, budget, resolve);
                }
            },
            _ => {
                self.walk_order(items, depth + 1, path, rows, seen, budget, resolve);
            }
        }
    }

    fn push_order_group(
        &self,
        index: usize,
        depth: usize,
        path: &[String],
        rows: &mut Vec<LayerDisplayRow>,
        seen: &mut HashSet<usize>,
    ) {
        if seen.insert(index) {
            rows.push(LayerDisplayRow::Group {
                index,
                depth,
                path: path.to_vec(),
            });
        } else {
            self.warn(format!(
                "/Order lists group {} 0 R more than once; later entries skipped",
                self.groups[index].object
            ));
        }
    }

    /// A heading string is only meaningful as the first
    /// element of a nested array (handled in
    /// [`Self::walk_order_nested`]); anywhere else it names
    /// no collection, so it is skipped with a warning.
    fn push_order_heading(&self, bytes: &[u8]) {
        let label = decode_pdf_string(bytes).trim().to_string();
        if label.is_empty() {
            self.warn("/Order heading is empty; skipped".into());
        } else {
            self.warn(format!(
                "/Order heading '{label}' is not the first element of a nested array; skipped"
            ));
        }
    }

    fn intent_matches(&self, group_intents: &[String]) -> bool {
        if self.config_intents.is_empty() {
            return false;
        }
        group_intents.iter().any(|intent| {
            intent == "All"
                || self
                    .config_intents
                    .iter()
                    .any(|config| config == "All" || config == intent)
        })
    }

    /// Parse one `/AS` usage application into ordered
    /// per-category recommendations. Categories evaluated:
    /// the event's own state category (View/Print/Export),
    /// Zoom, Language and User; anything else is warned
    /// about and skipped.
    fn parse_usage_application(
        &self,
        app: &Value,
        group_dicts: &[(u32, Vec<(String, Value)>)],
        resolve: &ObjectResolver<'_>,
    ) -> Option<UsageApplication> {
        let Some(app) = self.resolve_dict(app, resolve) else {
            self.warn("/AS usage application is not a readable dictionary; ignored".into());
            return None;
        };
        let event = match dict_get(&app, "Event").and_then(Value::as_name) {
            Some("View") => LayerEvent::View,
            Some("Print") => LayerEvent::Print,
            Some("Export") => LayerEvent::Export,
            other => {
                self.warn(format!(
                    "/AS usage application has unsupported /Event {}; ignored",
                    other
                        .map(|n| format!("/{n}"))
                        .unwrap_or_else(|| "(missing)".into())
                ));
                return None;
            }
        };
        let categories = match dict_get(&app, "Category") {
            Some(value) => name_list(value, resolve).unwrap_or_default(),
            None => Vec::new(),
        };
        let Some(Value::Array(members)) = dict_get(&app, "OCGs") else {
            self.warn(format!(
                "/AS {} application lists no /OCGs; no groups automatically managed",
                event.name()
            ));
            return None;
        };
        let mut parsed_categories = Vec::new();
        for category in &categories {
            if category != event.name()
                && category != "Zoom"
                && category != "Language"
                && category != "User"
            {
                self.warn(format!(
                    "/AS {} application category /{category} is not evaluated \
                     (only /{}, /Zoom, /Language and /User usage recommendations are applied)",
                    event.name(),
                    event.name()
                ));
                continue;
            }
            let mut rules = Vec::new();
            for member in members {
                let Value::Ref(num) = member else { continue };
                let Some((_, group)) = group_dicts.iter().find(|(n, _)| n == num) else {
                    self.warn(format!(
                        "/AS {} application lists unregistered group {num} 0 R",
                        event.name()
                    ));
                    continue;
                };
                let usage = dict_get(group, "Usage")
                    .and_then(|usage| self.resolve_dict(usage, resolve))
                    .and_then(|usage| {
                        dict_get(&usage, category).and_then(|u| self.resolve_dict(u, resolve))
                    });
                let Some(usage) = usage else { continue };
                if category == "Zoom" {
                    if let Some(rule) = self.zoom_rule(*num, &usage, resolve) {
                        rules.push((*num, rule));
                    }
                } else if category == "Language" {
                    if let Some(rule) = self.language_rule(*num, &usage, resolve) {
                        rules.push((*num, rule));
                    }
                } else if category == "User" {
                    if let Some(rule) = self.user_rule(*num, &usage, resolve) {
                        rules.push((*num, rule));
                    }
                } else {
                    let (_, state_key) = event.usage_keys();
                    let state = dict_get(&usage, state_key)
                        .and_then(Value::as_name)
                        .map(str::to_string);
                    match state.as_deref() {
                        Some("ON") => rules.push((*num, UsageRule::State(true))),
                        Some("OFF") => rules.push((*num, UsageRule::State(false))),
                        Some(other) => self.warn(format!(
                            "group {num} 0 R /Usage /{category} /{state_key} /{other} is not ON/OFF; ignored"
                        )),
                        None => {}
                    }
                }
            }
            parsed_categories.push(rules);
        }
        (!parsed_categories.is_empty()).then_some(UsageApplication {
            event,
            categories: parsed_categories,
        })
    }

    /// A group's `/Usage /Zoom` range. Bounds are zoom
    /// factors (1.0 = 100%); `/min` defaults to 0 and
    /// `/max` to infinity when absent. Malformed bounds
    /// (non-number, negative, non-finite, or an empty
    /// `min >= max` range) are warned about and the rule
    /// dropped, leaving the group unmanaged by zoom.
    fn zoom_rule(
        &self,
        num: u32,
        usage: &[(String, Value)],
        resolve: &ObjectResolver<'_>,
    ) -> Option<UsageRule> {
        let bound = |key: &str| -> Option<Option<f64>> {
            match dict_get(usage, key) {
                None => Some(None),
                Some(value) => match self.resolve_value(value, resolve).as_number() {
                    Some(n) if n >= 0.0 => Some(Some(n)),
                    _ => {
                        self.warn(format!(
                            "group {num} 0 R /Usage /Zoom /{key} is not a non-negative number; \
                             zoom management ignored for this group"
                        ));
                        None
                    }
                },
            }
        };
        let min = bound("min")?;
        let max = bound("max")?;
        if let (Some(min), Some(max)) = (min, max) {
            if min >= max {
                self.warn(format!(
                    "group {num} 0 R /Usage /Zoom range {min}..{max} is empty; \
                     zoom management ignored for this group"
                ));
                return None;
            }
        }
        Some(UsageRule::Zoom { min, max })
    }

    /// A group's `/Usage /Language` entry: `/Lang` tag
    /// (required, non-empty string) and `/Preferred` flag
    /// (default false). Malformed entries are warned about
    /// and the rule dropped.
    fn language_rule(
        &self,
        num: u32,
        usage: &[(String, Value)],
        resolve: &ObjectResolver<'_>,
    ) -> Option<UsageRule> {
        let lang = match dict_get(usage, "Lang") {
            Some(value) => match self.resolve_value(value, resolve) {
                Value::Str(bytes) => decode_pdf_string(&bytes).trim().to_string(),
                _ => String::new(),
            },
            None => String::new(),
        };
        if lang.is_empty() {
            self.warn(format!(
                "group {num} 0 R /Usage /Language has no /Lang tag; \
                 language management ignored for this group"
            ));
            return None;
        }
        let preferred = match dict_get(usage, "Preferred") {
            None => false,
            Some(value) => match self.resolve_value(value, resolve) {
                Value::Bool(flag) => flag,
                _ => {
                    self.warn(format!(
                        "group {num} 0 R /Usage /Language /Preferred is not a boolean; \
                         assuming false"
                    ));
                    false
                }
            },
        };
        Some(UsageRule::Language { lang, preferred })
    }

    /// A group's `/Usage /User` entry: `/Type` name
    /// (`/Ind`, `/Title`, `/Org`; absent = any type) and
    /// `/Name` (array of strings, or a single string).
    /// Malformed entries are warned about and dropped.
    fn user_rule(
        &self,
        num: u32,
        usage: &[(String, Value)],
        resolve: &ObjectResolver<'_>,
    ) -> Option<UsageRule> {
        let user_type = match dict_get(usage, "Type") {
            None => None,
            Some(value) => match self.resolve_value(value, resolve).as_name() {
                Some("Ind") => Some(LayerUserType::Individual),
                Some("Title") => Some(LayerUserType::Title),
                Some("Org") => Some(LayerUserType::Organization),
                other => {
                    self.warn(format!(
                        "group {num} 0 R /Usage /User /Type {} is not /Ind, /Title or /Org; \
                         user management ignored for this group",
                        other
                            .map(|n| format!("/{n}"))
                            .unwrap_or_else(|| "(malformed)".into())
                    ));
                    return None;
                }
            },
        };
        let mut names: Vec<String> = Vec::new();
        match dict_get(usage, "Name") {
            Some(value) => match self.resolve_value(value, resolve) {
                Value::Str(bytes) => names.push(decode_pdf_string(&bytes)),
                Value::Array(items) => {
                    for item in &items {
                        if let Value::Str(bytes) = self.resolve_value(item, resolve) {
                            names.push(decode_pdf_string(&bytes));
                        }
                    }
                }
                _ => {}
            },
            None => {}
        }
        names.retain(|name| !name.trim().is_empty());
        if names.is_empty() {
            self.warn(format!(
                "group {num} 0 R /Usage /User lists no /Name; \
                 user management ignored for this group"
            ));
            return None;
        }
        Some(UsageRule::User { user_type, names })
    }

    /// Reference list under `key` (array of refs, or a single
    /// ref); nulls ignored, anything else warned about.
    fn ref_list(
        &self,
        dict: &[(String, Value)],
        key: &str,
        resolve: &ObjectResolver<'_>,
    ) -> Vec<u32> {
        let Some(value) = dict_get(dict, key) else {
            return Vec::new();
        };
        let value = self.resolve_value(value, resolve);
        match value {
            Value::Array(items) => items
                .iter()
                .filter_map(|item| match item {
                    Value::Ref(num) => Some(*num),
                    Value::Null => None,
                    _ => {
                        self.warn(format!(
                            "/{key} entry is not an indirect reference; ignored"
                        ));
                        None
                    }
                })
                .collect(),
            Value::Ref(num) => vec![num],
            Value::Null => Vec::new(),
            _ => {
                self.warn(format!("/{key} is not an array of references; ignored"));
                Vec::new()
            }
        }
    }

    /// Follow indirect references (bounded) to a direct value.
    pub(crate) fn resolve_value(&self, value: &Value, resolve: &ObjectResolver<'_>) -> Value {
        let mut current = value.clone();
        for _ in 0..16 {
            match current {
                Value::Ref(num) => match resolve(num).and_then(|text| parse_value(&text)) {
                    Some(next) => current = next,
                    None => return Value::Null,
                },
                other => return other,
            }
        }
        Value::Null
    }

    pub(crate) fn resolve_dict(
        &self,
        value: &Value,
        resolve: &ObjectResolver<'_>,
    ) -> Option<Vec<(String, Value)>> {
        match self.resolve_value(value, resolve) {
            Value::Dict(dict) => Some(dict),
            _ => None,
        }
    }

    /// Visibility of an `/OC` value: a group reference, an
    /// inline group/membership dictionary, or a reference to
    /// either. Missing/deleted references are visible (no
    /// effect); malformed membership expressions are hidden
    /// with a warning (see module docs).
    pub(crate) fn visibility_of_value(&self, value: &Value, resolve: &ObjectResolver<'_>) -> bool {
        let mut seen = HashSet::new();
        self.eval_value(value, resolve, 0, &mut seen)
            .unwrap_or(true)
    }

    /// Visibility of an inline marked-content property
    /// dictionary: either the dictionary itself is a group /
    /// membership dictionary, or it carries an `/OC` entry
    /// naming one.
    pub(crate) fn visibility_of_property_dict_text(
        &self,
        text: &str,
        resolve: &ObjectResolver<'_>,
    ) -> bool {
        let Some(value) = parse_value(text) else {
            self.warn("marked-content property dictionary is malformed; treated as visible".into());
            return true;
        };
        if let Some(dict) = value.as_dict() {
            let is_oc = matches!(
                dict_get(dict, "Type").and_then(Value::as_name),
                Some("OCG") | Some("OCMD")
            ) || dict_get(dict, "OCGs").is_some()
                || dict_get(dict, "VE").is_some();
            if !is_oc {
                if let Some(oc) = dict_get(dict, "OC") {
                    return self.visibility_of_value(oc, resolve);
                }
            }
        }
        self.visibility_of_value(&value, resolve)
    }

    /// Visibility named by a dictionary's `/OC` entry (a Form
    /// XObject dictionary, say); absent entry = visible.
    pub(crate) fn visibility_of_dict_oc_entry(
        &self,
        dict_text: &str,
        resolve: &ObjectResolver<'_>,
    ) -> bool {
        let Some(value) = parse_value(dict_text) else {
            return true;
        };
        let Some(dict) = value.as_dict() else {
            return true;
        };
        match dict_get(dict, "OC") {
            Some(oc) => self.visibility_of_value(oc, resolve),
            None => true,
        }
    }

    /// `None` = no effect (null/deleted/not optional content);
    /// callers that need a verdict treat that as visible,
    /// while OCMD policy evaluation ignores such entries.
    fn eval_value(
        &self,
        value: &Value,
        resolve: &ObjectResolver<'_>,
        depth: usize,
        seen: &mut HashSet<u32>,
    ) -> Option<bool> {
        if depth > MAX_EXPRESSION_DEPTH {
            self.warn(
                "optional-content visibility expression nested too deeply; treated as hidden"
                    .into(),
            );
            return Some(false);
        }
        match value {
            Value::Null => None,
            Value::Ref(num) => {
                if let Some(group) = self.groups.iter().find(|g| g.object == *num) {
                    return Some(self.effective_visible(group));
                }
                if let Some(visible) = self.states.get(num) {
                    return Some(*visible);
                }
                if !seen.insert(*num) {
                    self.warn(format!(
                        "optional-content membership reference {num} 0 R is cyclic; treated as hidden"
                    ));
                    return Some(false);
                }
                let resolved = resolve(*num).and_then(|text| parse_value(&text));
                let result = match resolved {
                    Some(dict_value) => {
                        let result = self.eval_dict_value(&dict_value, resolve, depth + 1, seen);
                        if result.is_none() {
                            // An unregistered group dictionary: it
                            // cannot be in /ON or /OFF, so it is
                            // ON unless its intent exempts it
                            // (also visible). Warn once.
                            self.warn(format!(
                                "optional content group {num} 0 R is not registered in /OCProperties; treated as ON"
                            ));
                            Some(true)
                        } else {
                            result
                        }
                    }
                    None => None, // deleted/missing: no effect
                };
                seen.remove(num);
                result
            }
            Value::Dict(_) => self.eval_dict_value(value, resolve, depth, seen),
            _ => {
                self.warn("optional-content value is not a group or membership dictionary; treated as visible".into());
                Some(true)
            }
        }
    }

    fn eval_dict_value(
        &self,
        value: &Value,
        resolve: &ObjectResolver<'_>,
        depth: usize,
        seen: &mut HashSet<u32>,
    ) -> Option<bool> {
        let dict = value.as_dict()?;
        match dict_get(dict, "Type").and_then(Value::as_name) {
            Some("OCG") => {
                // Inline (or unregistered) group: no configured
                // state can name it, so ON; intent can only
                // exempt it, which is also visible.
                Some(true)
            }
            Some("OCMD") => Some(self.eval_ocmd(dict, resolve, depth, seen)),
            _ if dict_get(dict, "OCGs").is_some() || dict_get(dict, "VE").is_some() => {
                self.warn("optional content membership dictionary has no /Type /OCMD".into());
                Some(self.eval_ocmd(dict, resolve, depth, seen))
            }
            _ => None,
        }
    }

    fn eval_ocmd(
        &self,
        dict: &[(String, Value)],
        resolve: &ObjectResolver<'_>,
        depth: usize,
        seen: &mut HashSet<u32>,
    ) -> bool {
        if let Some(ve) = dict_get(dict, "VE") {
            let ve = self.resolve_value(ve, resolve);
            return self.eval_expression(&ve, resolve, depth + 1, seen);
        }
        let policy = dict_get(dict, "P").and_then(Value::as_name);
        if let Some(other) = policy {
            if !matches!(other, "AnyOn" | "AllOn" | "AnyOff" | "AllOff") {
                self.warn(format!(
                    "optional content membership /P /{other} is not a known policy; treated as hidden"
                ));
                return false;
            }
        }
        let mut states: Vec<bool> = Vec::new();
        match dict_get(dict, "OCGs") {
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(visible) = self.eval_value(item, resolve, depth + 1, seen) {
                        states.push(visible);
                    }
                }
            }
            Some(single) => {
                if let Some(visible) = self.eval_value(single, resolve, depth + 1, seen) {
                    states.push(visible);
                }
            }
            None => {}
        }
        if states.is_empty() {
            // No groups (or only null/deleted): no effect.
            return true;
        }
        match policy {
            Some("AllOn") => states.iter().all(|v| *v),
            Some("AnyOff") => states.iter().any(|v| !*v),
            Some("AllOff") => states.iter().all(|v| !*v),
            _ => states.iter().any(|v| *v), // AnyOn (default)
        }
    }

    fn eval_expression(
        &self,
        value: &Value,
        resolve: &ObjectResolver<'_>,
        depth: usize,
        seen: &mut HashSet<u32>,
    ) -> bool {
        if depth > MAX_EXPRESSION_DEPTH {
            self.warn(
                "optional-content /VE expression nested too deeply; treated as hidden".into(),
            );
            return false;
        }
        let Value::Array(items) = value else {
            self.warn("optional-content /VE is not an array; treated as hidden".into());
            return false;
        };
        let Some(operator) = items.first().and_then(Value::as_name) else {
            self.warn(
                "optional-content /VE does not start with /And, /Or or /Not; treated as hidden"
                    .into(),
            );
            return false;
        };
        if !matches!(operator, "And" | "Or" | "Not") {
            self.warn(format!(
                "optional-content /VE operator /{operator} is unsupported; treated as hidden"
            ));
            return false;
        }
        let operands = &items[1..];
        if operands.is_empty() || (operator == "Not" && operands.len() != 1) {
            self.warn(format!(
                "optional-content /VE /{operator} has {} operand(s); treated as hidden",
                operands.len()
            ));
            return false;
        }
        let mut values = Vec::with_capacity(operands.len());
        for operand in operands {
            let value = match operand {
                Value::Array(_) => self.eval_expression(operand, resolve, depth + 1, seen),
                Value::Ref(_) | Value::Dict(_) => {
                    match self.eval_value(operand, resolve, depth + 1, seen) {
                        Some(visible) => visible,
                        None => {
                            self.warn(
                                "optional-content /VE operand is missing or deleted; treated as hidden"
                                    .into(),
                            );
                            return false;
                        }
                    }
                }
                _ => {
                    self.warn(
                        "optional-content /VE operand is not a group, membership dictionary or nested expression; treated as hidden"
                            .into(),
                    );
                    return false;
                }
            };
            values.push(value);
        }
        match operator {
            "And" => values.iter().all(|v| *v),
            "Or" => values.iter().any(|v| *v),
            _ => !values[0], // Not
        }
    }
}

/// Name or array-of-names value (`/Intent`, `/Category`),
/// following references. `None` when malformed.
fn name_list(value: &Value, resolve: &ObjectResolver<'_>) -> Option<Vec<String>> {
    let resolved;
    let value = match value {
        Value::Ref(num) => {
            resolved = resolve(*num).and_then(|text| parse_value(&text))?;
            &resolved
        }
        other => other,
    };
    match value {
        Value::Name(name) => Some(vec![name.clone()]),
        Value::Array(items) => {
            let mut names = Vec::new();
            for item in items {
                match item {
                    Value::Name(name) => names.push(name.clone()),
                    Value::Ref(num) => match resolve(*num).and_then(|text| parse_value(&text)) {
                        Some(Value::Name(name)) => names.push(name),
                        _ => return None,
                    },
                    _ => return None,
                }
            }
            Some(names)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(objects: &[(u32, &str)], catalog: &str) -> OptionalContent {
        let map: HashMap<u32, String> = objects
            .iter()
            .map(|(n, text)| (*n, text.to_string()))
            .collect();
        OptionalContent::from_catalog(catalog, &|num| map.get(&num).cloned())
    }

    #[test]
    fn base_state_on_off_and_intent() {
        let objects = [
            (6, "<< /Type /OCG /Name (On) >>"),
            (7, "<< /Type /OCG /Name (Off) >>"),
            (8, "<< /Type /OCG /Name (Design) /Intent /Design >>"),
            (9, "<< /Type /OCG /Name (Plain) >>"),
        ];
        let catalog = "<< /Type /Catalog /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] \
                       /D << /BaseState /OFF /ON [6 0 R] /OFF [7 0 R 8 0 R] >> >> >>";
        let oc = model(&objects, catalog);
        assert!(oc.is_present());
        let visible: Vec<bool> = oc.groups().iter().map(|g| g.visible).collect();
        // On: listed ON. Off: listed OFF. Design: OFF but
        // intent-exempt in the View context. Plain: BaseState OFF.
        assert_eq!(visible, [true, false, true, false]);
        assert_eq!(oc.groups()[0].name, "On");
        assert!(!oc.groups()[2].on && oc.groups()[2].visible);
        assert!(oc.warnings().is_empty(), "{:?}", oc.warnings());
    }

    #[test]
    fn ocmd_policies_ve_and_unsupported_expression() {
        let objects = [
            (6, "<< /Type /OCG /Name (On) >>"),
            (7, "<< /Type /OCG /Name (Off) >>"),
            (10, "<< /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AllOn >>"),
            (11, "<< /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AnyOff >>"),
            (12, "<< /Type /OCMD /VE [/Or 7 0 R [/Not 6 0 R]] >>"),
            (
                13,
                "<< /Type /OCMD /VE [/Xor 6 0 R 7 0 R] /OCGs [6 0 R] /P /AnyOn >>",
            ),
            (14, "<< /Type /OCMD /OCGs [99 0 R null] >>"),
            (15, "<< /Type /OCMD /OCGs [6 0 R] /P /Sometimes >>"),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R] \
                       /D << /BaseState /ON /OFF [7 0 R] >> >> >>";
        let oc = model(&objects, catalog);
        let map: HashMap<u32, String> = objects
            .iter()
            .map(|(n, text)| (*n, text.to_string()))
            .collect();
        let resolve = |num: u32| map.get(&num).cloned();
        assert!(!oc.visibility_of_value(&Value::Ref(10), &resolve), "AllOn");
        assert!(oc.visibility_of_value(&Value::Ref(11), &resolve), "AnyOff");
        assert!(
            !oc.visibility_of_value(&Value::Ref(12), &resolve),
            "VE Or/Not"
        );
        assert!(
            !oc.visibility_of_value(&Value::Ref(13), &resolve),
            "unsupported VE operator hides, no policy fallback"
        );
        assert!(
            oc.visibility_of_value(&Value::Ref(14), &resolve),
            "only deleted/null groups: no effect"
        );
        assert!(
            !oc.visibility_of_value(&Value::Ref(15), &resolve),
            "unknown policy"
        );
        let warnings = oc.warnings();
        assert!(warnings.iter().any(|w| w.contains("/Xor")), "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("/Sometimes")),
            "{warnings:?}"
        );
    }

    #[test]
    fn overrides_locked_intent_and_radio_toggles() {
        let objects = [
            (6, "<< /Type /OCG /Name (Base) >>"),
            (7, "<< /Type /OCG /Name (Draft) >>"),
            (8, "<< /Type /OCG /Name (Frame) >>"),
            (9, "<< /Type /OCG /Name (Design) /Intent /Design >>"),
            (10, "<< /Type /OCG /Name (Radio A) >>"),
            (11, "<< /Type /OCG /Name (Radio B) >>"),
            (12, "<< /Type /OCMD /OCGs [6 0 R 7 0 R] /P /AllOn >>"),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R 10 0 R 11 0 R] \
                       /D << /BaseState /ON /OFF [7 0 R 9 0 R 11 0 R] /Locked [8 0 R] \
                       /RBGroups [[10 0 R 11 0 R]] >> >> >>";
        let mut oc = model(&objects, catalog);
        let map: HashMap<u32, String> = objects
            .iter()
            .map(|(n, text)| (*n, text.to_string()))
            .collect();
        let resolve = |num: u32| map.get(&num).cloned();
        let eff = |oc: &OptionalContent| -> Vec<bool> {
            oc.groups()
                .iter()
                .map(|g| oc.effective_visible(g))
                .collect()
        };
        assert_eq!(eff(&oc), [true, false, true, true, true, false]);
        assert!(oc.groups()[2].locked);
        assert!(
            !oc.visibility_of_value(&Value::Ref(12), &resolve),
            "AllOn draft off"
        );

        // Toggle the hidden draft on: membership follows.
        assert!(oc.set_override(7, Some(true)));
        assert_eq!(eff(&oc), [true, true, true, true, true, false]);
        assert!(oc.visibility_of_value(&Value::Ref(12), &resolve));
        assert_eq!(oc.override_for(7), Some(true));
        assert!(oc.has_overrides());

        // Locked and intent-exempt groups refuse; unknown too.
        assert!(!oc.set_override(8, Some(false)), "locked");
        assert!(!oc.set_override(9, Some(false)), "intent-exempt");
        assert!(!oc.set_override(99, Some(true)), "unregistered");
        assert_eq!(eff(&oc), [true, true, true, true, true, false]);

        // Radio exclusivity: B on turns A off.
        assert!(oc.set_override(11, Some(true)));
        assert_eq!(eff(&oc), [true, true, true, true, false, true]);

        // Clearing one override, then all, restores defaults.
        assert!(oc.set_override(7, None));
        assert_eq!(oc.override_for(7), None);
        assert!(oc.clear_overrides());
        assert!(!oc.has_overrides());
        assert_eq!(eff(&oc), [true, false, true, true, true, false]);
        assert!(!oc.clear_overrides(), "nothing left to clear");
    }

    #[test]
    fn as_view_application_and_radio_groups() {
        let objects = [
            (
                6,
                "<< /Type /OCG /Name (Usage) /Usage << /View << /ViewState /OFF >> >> >>",
            ),
            (7, "<< /Type /OCG /Name (Radio A) >>"),
            (8, "<< /Type /OCG /Name (Radio B) >>"),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R] /D << /BaseState /ON \
                       /AS [<< /Event /View /Category [/View /Zoom] /OCGs [6 0 R] >> \
                            << /Event /Print /Category [/Print] /OCGs [7 0 R] >>] \
                       /RBGroups [[7 0 R 8 0 R]] >> >> >>";
        let oc = model(&objects, catalog);
        let visible: Vec<bool> = oc.groups().iter().map(|g| g.visible).collect();
        assert_eq!(visible, [false, true, false]);
        let warnings = oc.warnings();
        // Zoom is evaluated now; this group carries no
        // /Usage /Zoom entry, so nothing warns.
        assert!(
            !warnings.iter().any(|w| w.contains("/Zoom")),
            "{warnings:?}"
        );
        // Print applications are applied on the print path
        // now, not warned about on screen.
        assert!(
            !warnings.iter().any(|w| w.contains("Print")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("radio-button")),
            "{warnings:?}"
        );
    }

    fn row_summary(oc: &OptionalContent) -> Vec<(String, usize, String)> {
        oc.display_rows()
            .iter()
            .map(|row| {
                let what = match row {
                    LayerDisplayRow::Heading { label, .. } => format!("heading:{label}"),
                    LayerDisplayRow::Group { index, .. } => {
                        format!("group:{}", oc.groups()[*index].name)
                    }
                };
                (what, row.depth(), row.path().join(">"))
            })
            .collect()
    }

    #[test]
    fn order_tree_nested_headings_and_unlisted_appended() {
        let objects = [
            (6, "<< /Type /OCG /Name (Base) >>"),
            (7, "<< /Type /OCG /Name (Notes) >>"),
            (8, "<< /Type /OCG /Name (Draft) >>"),
            (9, "<< /Type /OCG /Name (Frame) >>"),
            (10, "<< /Type /OCG /Name (Marks) >>"),
            // The /Order array itself may be indirect.
            (20, "[[(Artwork) 8 0 R [(Review) 7 0 R]] 6 0 R]"),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R 10 0 R] \
                       /D << /BaseState /ON /Order 20 0 R >> >> >>";
        let oc = model(&objects, catalog);
        assert_eq!(
            row_summary(&oc),
            [
                ("heading:Artwork".into(), 0, "".into()),
                ("group:Draft".into(), 1, "Artwork".into()),
                ("heading:Review".into(), 1, "Artwork".into()),
                ("group:Notes".into(), 2, "Artwork>Review".into()),
                ("group:Base".into(), 0, "".into()),
                // Frame and Marks are unlisted: appended in
                // registration order.
                ("group:Frame".into(), 0, "".into()),
                ("group:Marks".into(), 0, "".into()),
            ]
        );
        // Keyboard traversal follows display order.
        assert_eq!(oc.display_group_order(), [2, 1, 0, 3, 4]);
        assert!(oc.warnings().is_empty(), "{:?}", oc.warnings());
    }

    #[test]
    fn order_parent_group_duplicates_and_bad_entries() {
        let objects = [
            (6, "<< /Type /OCG /Name (Base) >>"),
            (7, "<< /Type /OCG /Name (Notes) >>"),
            (8, "<< /Type /OCG /Name (Draft) >>"),
            (9, "<< /Type /OCG /Name (Frame) >>"),
            (10, "<< /Type /OCG /Name (Marks) >>"),
        ];
        // Parent-group nesting, an empty collection, a
        // duplicate, an unregistered reference, a stray
        // heading string and an empty heading label.
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R 10 0 R] \
                       /D << /BaseState /ON \
                       /Order [[6 0 R 7 0 R] [(Empty)] 8 0 R 8 0 R 99 0 R (Stray) [( ) 9 0 R]] >> >> >>";
        let oc = model(&objects, catalog);
        assert_eq!(
            row_summary(&oc),
            [
                ("group:Base".into(), 0, "".into()),
                ("group:Notes".into(), 1, "Base".into()),
                ("group:Draft".into(), 0, "".into()),
                ("group:Frame".into(), 0, "".into()),
                ("group:Marks".into(), 0, "".into()),
            ],
            "empty heading dropped, duplicate/unregistered/stray skipped"
        );
        let warnings = oc.warnings();
        assert!(
            warnings.iter().any(|w| w.contains("more than once")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("unregistered group 99")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("'Stray'")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("heading is empty")),
            "{warnings:?}"
        );
    }

    #[test]
    fn order_absent_or_malformed_falls_back_to_registration() {
        let objects = [
            (6, "<< /Type /OCG /Name (Base) >>"),
            (7, "<< /Type /OCG /Name (Notes) >>"),
        ];
        let oc = model(
            &objects,
            "<< /OCProperties << /OCGs [7 0 R 6 0 R] /D << /BaseState /ON >> >> >>",
        );
        assert_eq!(oc.display_group_order(), [0, 1]);
        assert_eq!(oc.groups()[0].name, "Notes");
        assert!(oc.warnings().is_empty(), "{:?}", oc.warnings());

        let oc = model(
            &objects,
            "<< /OCProperties << /OCGs [6 0 R 7 0 R] \
             /D << /BaseState /ON /Order /Flat >> >> >>",
        );
        assert_eq!(oc.display_group_order(), [0, 1]);
        assert!(
            oc.warnings()
                .iter()
                .any(|w| w.contains("/Order is not an array")),
            "{:?}",
            oc.warnings()
        );
    }
    #[test]
    fn duplicate_config_names_disambiguate_by_creator_then_position() {
        let objects = [(6, "<< /Type /OCG /Name (Base) >>")];
        let catalog = "<< /OCProperties << /OCGs [6 0 R]                        /D << /Name (Proof) /Creator (Acme) >>                        /Configs [<< /Name (Proof) /Creator (Acme) >>                                  << /Name (proof) >>                                  << /Name (Solo) /Creator (Acme) >>] >> >>";
        let oc = model(&objects, catalog);
        let displays: Vec<String> = oc
            .configurations()
            .iter()
            .map(|c| c.display_name.clone())
            .collect();
        // Same name+creator still collides -> positional;
        // creator-less duplicate -> positional; unique name
        // is shown bare.
        assert_eq!(
            displays,
            [
                "Proof \u{2014} Acme",
                "Proof \u{2014} Acme (2)",
                "proof (3)",
                "Solo"
            ]
        );
        assert_eq!(oc.configurations()[0].creator.as_deref(), Some("Acme"));
        assert_eq!(oc.configurations()[2].creator, None);
    }

    #[test]
    fn zoom_as_range_boundaries_and_ordering() {
        let objects = [
            (
                6,
                "<< /Type /OCG /Name (Detail) /Usage << /Zoom << /min 1.5 /max 4 >> >> >>",
            ),
            (
                7,
                "<< /Type /OCG /Name (Overview) /Usage << /Zoom << /max 1.5 >> >> >>",
            ),
            (
                8,
                "<< /Type /OCG /Name (Bad) /Usage << /Zoom << /min 3 /max 2 >> >> >>",
            ),
            (
                9,
                "<< /Type /OCG /Name (Both) /Usage << /View << /ViewState /OFF >> \
                   /Zoom << /min 2 >> >> >>",
            ),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] \
                       /D << /BaseState /ON \
                       /AS [<< /Event /View /Category [/Zoom] /OCGs [6 0 R 7 0 R 8 0 R] >> \
                            << /Event /View /Category [/View /Zoom] /OCGs [9 0 R] >>] >> >> >>";
        let mut oc = model(&objects, catalog);
        let on = |oc: &OptionalContent| oc.groups().iter().map(|g| g.on).collect::<Vec<_>>();
        assert!(oc.has_zoom_applications());
        // Default context is 100%: detail hidden, overview
        // shown, malformed range unmanaged (stays ON), the
        // later Zoom category wins over ViewState OFF only
        // once zoom reaches its range.
        assert_eq!(on(&oc), [false, true, true, false]);
        assert!(
            oc.warnings().iter().any(|w| w.contains("range 3..2")),
            "{:?}",
            oc.warnings()
        );
        // /min is inclusive.
        assert!(oc.set_usage_zoom(1.5));
        assert_eq!(on(&oc), [true, false, true, false]);
        assert!(!oc.set_usage_zoom(1.5), "same factor, no change");
        assert!(!oc.set_usage_zoom(f64::NAN));
        assert!(!oc.set_usage_zoom(0.0));
        assert!(oc.set_usage_zoom(2.0));
        assert_eq!(on(&oc), [true, false, true, true]);
        // /max is exclusive.
        assert!(oc.set_usage_zoom(4.0));
        assert_eq!(on(&oc), [false, false, true, true]);
        // Session toggles ride on top of zoom state.
        assert!(oc.set_override(6, Some(true)));
        assert!(oc.effective_visible(&oc.groups()[0]));
        assert!(oc.set_usage_zoom(1.0));
        assert_eq!(on(&oc), [false, true, true, false]);
        assert!(
            oc.effective_visible(&oc.groups()[0]),
            "toggle survives zoom re-evaluation"
        );
    }

    #[test]
    fn language_as_preferred_matching_and_choices() {
        let objects = [
            (
                6,
                "<< /Type /OCG /Name (English) /Usage << /Language << /Lang (en) /Preferred true >> >> >>",
            ),
            (
                7,
                "<< /Type /OCG /Name (French) /Usage << /Language << /Lang (fr) /Preferred false >> >> >>",
            ),
            (
                8,
                "<< /Type /OCG /Name (Quebec) /Usage << /Language << /Lang (fr-CA) >> >> >>",
            ),
            (
                9,
                "<< /Type /OCG /Name (Bad) /Usage << /Language << /Preferred true >> >> >>",
            ),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] \
                       /D << /BaseState /ON \
                       /AS [<< /Event /View /Category [/Language] \
                               /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] >>] >> >> >>";
        let mut oc = model(&objects, catalog);
        let on = |oc: &OptionalContent| oc.groups().iter().map(|g| g.on).collect::<Vec<_>>();
        assert!(oc.has_language_applications());
        assert_eq!(oc.available_languages(), ["en", "fr", "fr-CA"]);
        // No locale: preferred (English) shows, others hide;
        // the malformed entry is unmanaged and stays ON.
        assert_eq!(on(&oc), [true, false, false, true]);
        assert!(
            oc.warnings().iter().any(|w| w.contains("no /Lang")),
            "{:?}",
            oc.warnings()
        );
        // fr matches fr and fr-CA (primary subtag).
        assert!(oc.set_usage_language(Some("FR")));
        assert_eq!(on(&oc), [false, true, true, true]);
        assert!(!oc.set_usage_language(Some("FR")), "unchanged");
        // A regional selection matches the primary rule too.
        assert!(oc.set_usage_language(Some("en_US")));
        assert_eq!(on(&oc), [true, false, false, true]);
        // Unknown locale hides every managed language;
        // clearing restores the preferred default.
        assert!(oc.set_usage_language(Some("de")));
        assert_eq!(on(&oc), [false, false, false, true]);
        assert!(oc.set_usage_language(None));
        assert_eq!(on(&oc), [true, false, false, true]);
        assert!(!oc.set_usage_language(Some("  ")), "empty = default");
    }

    #[test]
    fn user_as_type_name_matching_and_choices() {
        let objects = [
            (
                6,
                "<< /Type /OCG /Name (Reviewer) /Usage << /User << /Type /Ind \
                   /Name [(Ada Lovelace) (Grace Hopper)] >> >> >>",
            ),
            (
                7,
                "<< /Type /OCG /Name (Managers) /Usage << /User << /Type /Title \
                   /Name (Engineering Manager) >> >> >>",
            ),
            (
                8,
                "<< /Type /OCG /Name (AnyType) /Usage << /User << /Name [(Crabby)] >> >> >>",
            ),
            (
                9,
                "<< /Type /OCG /Name (Bad) /Usage << /User << /Type /Robot /Name [(R2)] >> >> >>",
            ),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] \
                       /D << /BaseState /ON \
                       /AS [<< /Event /View /Category [/User] \
                               /OCGs [6 0 R 7 0 R 8 0 R 9 0 R] >>] >> >> >>";
        let mut oc = model(&objects, catalog);
        let on = |oc: &OptionalContent| oc.groups().iter().map(|g| g.on).collect::<Vec<_>>();
        assert!(oc.has_user_applications());
        let users: Vec<String> = oc.available_users().iter().map(|u| u.display()).collect();
        assert_eq!(
            users,
            [
                "Ada Lovelace (Ind)",
                "Grace Hopper (Ind)",
                "Engineering Manager (Title)",
                "Crabby (Ind)"
            ]
        );
        // No identity: managed groups hide; malformed /Type
        // is unmanaged and stays ON.
        assert_eq!(on(&oc), [false, false, false, true]);
        assert!(
            oc.warnings().iter().any(|w| w.contains("/Robot")),
            "{:?}",
            oc.warnings()
        );
        let user = |t, name: &str| {
            Some(LayerUser {
                user_type: t,
                name: name.into(),
            })
        };
        // Name match is case-insensitive; type must match.
        assert!(oc.set_usage_user(user(LayerUserType::Individual, " grace hopper ")));
        assert_eq!(on(&oc), [true, false, false, true]);
        assert!(oc.set_usage_user(user(LayerUserType::Title, "Grace Hopper")));
        assert_eq!(on(&oc), [false, false, false, true]);
        assert!(oc.set_usage_user(user(LayerUserType::Title, "Engineering Manager")));
        assert_eq!(on(&oc), [false, true, false, true]);
        // A typeless rule matches any identity type.
        assert!(oc.set_usage_user(user(LayerUserType::Organization, "Crabby")));
        assert_eq!(on(&oc), [false, false, true, true]);
        assert!(oc.set_usage_user(None));
        assert_eq!(on(&oc), [false, false, false, true]);
    }

    #[test]
    fn alternate_configs_apply_switch_and_reset() {
        let objects = [
            (
                6,
                "<< /Type /OCG /Name (Base) /Usage << /View << /ViewState /OFF >> >> >>",
            ),
            (7, "<< /Type /OCG /Name (Notes) >>"),
            (8, "<< /Type /OCG /Name (Draft) >>"),
            (9, "<< /Type /OCG /Name (Frame) >>"),
            (10, "<< /Type /OCG /Name (Marks) /Intent /Design >>"),
        ];
        let catalog = "<< /OCProperties << /OCGs [6 0 R 7 0 R 8 0 R 9 0 R 10 0 R] \
                       /D << /Name (Working view) /BaseState /ON /OFF [8 0 R 10 0 R] \
                             /Locked [9 0 R] \
                             /Order [[(Artwork) 6 0 R [(Review) 7 0 R 8 0 R]] 9 0 R] >> \
                       /Configs [<< /Name (Print proof) /BaseState /OFF \
                                    /ON [6 0 R 9 0 R 10 0 R] /Locked [9 0 R] \
                                    /Intent [/View /Design] \
                                    /Order [[(Proof) 10 0 R 6 0 R] 9 0 R 7 0 R 8 0 R] >> \
                                 << /Name (Review only) /BaseState /Unchanged \
                                    /ON [6 0 R 8 0 R] \
                                    /AS [<< /Event /View /Category [/View] \
                                            /OCGs [6 0 R] >>] \
                                    /Order [7 0 R 8 0 R 6 0 R 9 0 R] >> \
                                 42 \
                                 << /BaseState /OFF >>] >> >>";
        let eff = |oc: &OptionalContent| -> Vec<bool> {
            oc.groups()
                .iter()
                .map(|g| oc.effective_visible(g))
                .collect()
        };
        let mut oc = model(&objects, catalog);
        let configs = oc.configurations();
        assert_eq!(
            configs
                .iter()
                .map(|c| (c.name.as_str(), c.is_default))
                .collect::<Vec<_>>(),
            [
                ("Working view", true),
                ("Print proof", false),
                ("Review only", false),
                ("Configuration 3", false),
            ],
            "malformed /Configs entry skipped, unnamed gets a label"
        );
        assert_eq!(oc.alternate_configs(), 3);
        assert_eq!(oc.selected_configuration(), 0);
        assert_eq!(eff(&oc), [true, true, false, true, true]);
        assert!(
            oc.warnings()
                .iter()
                .any(|w| w.contains("/Configs entry is not a readable dictionary")),
            "{:?}",
            oc.warnings()
        );

        // Same / out-of-range selection changes nothing.
        assert!(!oc.select_configuration(0));
        assert!(!oc.select_configuration(99));

        // Print proof: BaseState OFF + ON list; Design intent
        // now matches, so Marks is toggleable; Frame locked;
        // /Order follows the configuration.
        assert!(oc.select_configuration(1));
        assert_eq!(eff(&oc), [true, false, false, true, true]);
        assert!(oc.groups()[3].locked);
        assert!(oc.is_toggleable(&oc.groups()[4]), "Design intent in scope");
        assert_eq!(oc.display_group_order(), [4, 0, 3, 1, 2]);
        assert!(oc.set_override(10, Some(false)));
        assert_eq!(eff(&oc), [true, false, false, true, false]);

        // Review only, chained from Print proof: /Unchanged
        // keeps Notes OFF, Draft turns ON, the View /AS
        // application turns Base OFF despite /ON, Frame is
        // no longer locked, Marks is intent-exempt again,
        // and the toggle from Print proof is dropped.
        assert!(oc.select_configuration(2));
        assert!(!oc.has_overrides(), "toggles do not carry across configs");
        assert_eq!(eff(&oc), [false, false, true, true, true]);
        assert!(!oc.groups()[3].locked);
        assert!(!oc.is_toggleable(&oc.groups()[4]));
        assert_eq!(oc.display_group_order(), [1, 2, 0, 3, 4]);

        // Unnamed all-OFF configuration: only the
        // intent-exempt Marks group still shows.
        assert!(oc.select_configuration(3));
        assert_eq!(eff(&oc), [false, false, false, false, true]);

        // Reset recomputes the default exactly.
        assert!(oc.reset_to_default());
        assert_eq!(oc.selected_configuration(), 0);
        assert_eq!(eff(&oc), [true, true, false, true, true]);
        assert_eq!(oc.display_group_order(), [0, 1, 2, 3, 4]);
        assert!(!oc.reset_to_default(), "nothing left to reset");

        // /Unchanged applied straight from the default keeps
        // Notes ON instead.
        let mut oc = model(&objects, catalog);
        assert!(oc.select_configuration(2));
        assert_eq!(eff(&oc), [false, true, true, true, true]);
    }

    #[test]
    fn free_text_language_and_identity_input_parsing() {
        // Language: empty = document default; well-formed tags
        // the document may not name are accepted and
        // normalised; malformed tags are rejected by name.
        assert_eq!(parse_layer_language_input("  "), Ok(None));
        assert_eq!(
            parse_layer_language_input("fr_ca"),
            Ok(Some("fr-CA".into()))
        );
        assert_eq!(
            parse_layer_language_input("ZH-hans-cn"),
            Ok(Some("zh-Hans-CN".into()))
        );
        assert_eq!(
            parse_layer_language_input("es-419"),
            Ok(Some("es-419".into()))
        );
        assert_eq!(
            parse_layer_language_input("x-crabby"),
            Ok(Some("x-crabby".into()))
        );
        for bad in ["f", "fr CA", "fr--CA", "-fr", "fr-", "fr/Ca", "x", "123"] {
            assert!(parse_layer_language_input(bad).is_err(), "{bad:?} rejected");
        }
        assert!(parse_layer_language_input(&"a".repeat(65)).is_err());

        // Identity: bare name = individual; typed prefixes
        // (short and long, any case) select the /Type; an
        // unknown prefix is an error, not a colon-named
        // individual that can never match.
        assert_eq!(parse_layer_identity_input(""), Ok(None));
        assert_eq!(
            parse_layer_identity_input("  Grace Hopper "),
            Ok(Some(LayerUser {
                user_type: LayerUserType::Individual,
                name: "Grace Hopper".into(),
            }))
        );
        assert_eq!(
            parse_layer_identity_input("title:Engineering Manager"),
            Ok(Some(LayerUser {
                user_type: LayerUserType::Title,
                name: "Engineering Manager".into(),
            }))
        );
        assert_eq!(
            parse_layer_identity_input("Organization:Crabby"),
            Ok(Some(LayerUser {
                user_type: LayerUserType::Organization,
                name: "Crabby".into(),
            }))
        );
        for bad in ["Robot:R2", "Title:", "Ind:  ", "Ada\u{7}Lovelace"] {
            assert!(parse_layer_identity_input(bad).is_err(), "{bad:?} rejected");
        }
        assert!(parse_layer_identity_input(&"n".repeat(129)).is_err());
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_language_match_rejects_malformed_tags() {
        assert!(!language_matches("-fr", ""));
        assert!(!language_matches("fr-", "fr"));
        assert!(!language_matches("fr--CA", "fr"));
        assert!(language_matches("fr", "fr-CA"));
        assert!(parse_layer_identity_input("Ada\u{202e}Admin").is_err());
        assert!(parse_layer_identity_input("Ada Admin").is_ok());
    }
    #[test]
    fn proof30_empty_intent_does_not_leak_off_group() {
        let objects = [(6u32, "<< /Type /OCG /Name (Off) /Intent [] >>".to_string())];
        let map: HashMap<u32, String> = objects.into_iter().collect();
        let catalog = "<< /OCProperties << /OCGs [6 0 R] /D << /BaseState /OFF >> >> >>";
        let oc = OptionalContent::from_catalog(catalog, &|n| map.get(&n).cloned());
        assert!(!oc.groups()[0].visible, "empty /Intent leaked OFF group");
        assert!(!oc.warnings().is_empty());
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    fn dict_of(text: &str) -> Vec<(String, Value)> {
        match parse_value(text) {
            Some(Value::Dict(d)) => d,
            other => panic!("not a dict: {other:?}"),
        }
    }

    #[test]
    fn proof174_oc_duplicate_dict_keys_poison() {
        // dict_get was last-wins: a planted second /BaseState
        // (or an escaped spelling of it) silently replaced
        // the first, so layer visibility depended on which
        // occurrence a reader honoured.
        let d = dict_of("<< /BaseState /ON /BaseState /OFF >>");
        assert_eq!(dict_get(&d, "BaseState"), None);
        let d = dict_of("<< /BaseState /ON /Base#53tate /OFF >>");
        assert_eq!(dict_get(&d, "BaseState"), None);
        // Nested duplicates poison only their own key.
        let d = dict_of("<< /D << /BaseState /ON /BaseState /OFF >> /OCGs [6 0 R] >>");
        assert!(dict_get(&d, "OCGs").is_some());
        let Some(Value::Dict(inner)) = dict_get(&d, "D") else {
            panic!("inner dict missing");
        };
        assert_eq!(dict_get(inner, "BaseState"), None);
        // A single occurrence still resolves.
        let d = dict_of("<< /BaseState /OFF >>");
        assert_eq!(
            dict_get(&d, "BaseState").and_then(Value::as_name),
            Some("OFF")
        );
    }

    #[test]
    fn proof174_oc_value_grammar_exact() {
        // PDF numbers have no exponent; object 0 is the free
        // head, not a group; a signed ref is not a ref; and
        // hex-string junk must not be filtered into a
        // different string (a /Lang or /Name identity).
        assert_eq!(parse_value("1e2"), Some(Value::Other));
        assert_eq!(parse_value("+1.5"), Some(Value::Number(1.5)));
        assert_eq!(parse_value(".5"), Some(Value::Number(0.5)));
        assert_eq!(parse_value("0 0 R"), Some(Value::Number(0.0)));
        assert_ne!(parse_value("+6 0 R"), Some(Value::Ref(6)));
        assert_eq!(parse_value("6 0 R"), Some(Value::Ref(6)));
        assert_eq!(parse_value("<ZZ>"), Some(Value::Other));
        assert_eq!(parse_value("<4Z41>"), Some(Value::Other));
        assert_eq!(parse_value("<4142"), Some(Value::Other));
        assert_eq!(parse_value("<41 42>"), Some(Value::Str(b"AB".to_vec())));
    }
}
