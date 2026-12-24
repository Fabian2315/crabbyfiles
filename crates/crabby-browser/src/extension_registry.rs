//! Installed-extension registry: the layer between a verified
//! package ([`crate::extension_package`]) and everything that
//! would act on it. It owns consent-gated install / update /
//! uninstall, enable/disable, granted required+optional
//! permissions and host patterns, static-ruleset enablement,
//! atomic dynamic/session declarativeNetRequest rule updates,
//! cross-extension request evaluation with per-extension
//! permission and host-access enforcement, matched-rule
//! feedback, content-script and web-accessible-resource
//! queries, and bounded persistence of the whole registry.
//!
//! Honest scope: this registry *decides*; it does not execute.
//! There is still no extension runtime -- no content-script
//! injection, no background service-worker hosting, no
//! `chrome.*`/`browser.*` API surface, no options/popup/action
//! UI, and no install/consent UI driving this layer (the
//! caller supplies the consent decision). Request evaluation
//! returns a decision for the network stack; wiring that
//! decision into the live fetch path is owed with the runtime,
//! so nothing is blocked or rewritten by this module alone.
//! Evaluation runs through a compiled rule index per pool
//! ([`crate::declarative_net::CompiledRuleIndex`]): candidate
//! narrowing only, every candidate still fully checked, and a
//! pool mutated behind its index is re-indexed on the next
//! evaluation rather than narrowed by stale buckets. The caps
//! below are labeled subset limits where they differ from
//! Chrome.

use std::collections::{BTreeMap, BTreeSet};

use crate::declarative_net::{
    parse_ruleset, resolve_redirect, CompiledRuleIndex, Decision, HeaderOp, RequestContext,
    ResourceType, Rule, RuleAction, RuleIndexStats, Ruleset, MAX_RULES,
};
use crate::extension_package::{
    is_valid_extension_id, PackageFormat, PackageReport, SignatureStatus,
};
use crate::extensions::{
    glob_match, parse_json_capped, parse_manifest, parse_match_pattern, ExtensionManifest, Json,
    MatchPattern, MAX_JSON_DEPTH,
};
use crate::url::ParsedUrl;

/// Installed extensions kept at once (labeled subset cap).
pub const MAX_INSTALLED_EXTENSIONS: usize = 256;
/// Static rulesets one extension may declare (Chrome limit).
pub const MAX_STATIC_RULESETS: usize = 100;
/// Static rulesets enabled at once per extension (Chrome limit).
pub const MAX_ENABLED_STATIC_RULESETS: usize = 50;
/// Dynamic rules per extension (Chrome limit).
pub const MAX_DYNAMIC_RULES: usize = 5_000;
/// Session rules per extension (Chrome limit). Session rules
/// are never persisted; they clear with the browser session.
pub const MAX_SESSION_RULES: usize = 5_000;
/// Regex rules across dynamic+session per extension (Chrome
/// limit for the dynamic/session pool).
pub const MAX_DYNAMIC_SESSION_REGEX_RULES: usize = 1_000;
/// Enabled static rules across the whole registry (labeled
/// subset cap; evaluation is index-narrowed, but index memory
/// and always-checked rules still scale with rule count).
pub const MAX_ENABLED_STATIC_RULES_TOTAL: usize = 300_000;
/// Matched-rule feedback entries retained (ring; oldest drop).
pub const MAX_MATCHED_RULE_HISTORY: usize = 1_000;
/// Matched/suppressed refs returned per evaluation.
pub const MAX_EVALUATION_REFS: usize = 1_024;
/// Header operations merged into one modifyHeaders decision.
pub const MAX_MERGED_HEADER_OPS: usize = 512;
/// Persisted registry state accepted by [`ExtensionRegistry::from_state`].
pub const MAX_REGISTRY_STATE_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------- consent / install

/// Where an installed extension came from. Recorded so a later
/// update cannot silently weaken how the extension was vetted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallSource {
    /// CRX3 with every proof verified and identity bound.
    VerifiedCrx,
    /// Legacy CRX2 with a SHA-256-verified signature.
    LegacyCrx2,
    /// Unsigned zip the user explicitly sideloaded.
    UnsignedSideload,
    /// Unpacked directory (developer mode); ID from its path.
    UnpackedDev,
}

impl InstallSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::VerifiedCrx => "verified CRX",
            Self::LegacyCrx2 => "legacy CRX2 (SHA-256 verified)",
            Self::UnsignedSideload => "unsigned sideload",
            Self::UnpackedDev => "unpacked (developer mode)",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::VerifiedCrx => "verified-crx",
            Self::LegacyCrx2 => "legacy-crx2",
            Self::UnsignedSideload => "unsigned-sideload",
            Self::UnpackedDev => "unpacked-dev",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "verified-crx" => Self::VerifiedCrx,
            "legacy-crx2" => Self::LegacyCrx2,
            "unsigned-sideload" => Self::UnsignedSideload,
            "unpacked-dev" => Self::UnpackedDev,
            _ => return None,
        })
    }
    /// How strongly the package identity was vetted; an update
    /// may not drop below the installed level without explicit
    /// consent.
    fn vetting_rank(self) -> u8 {
        match self {
            Self::VerifiedCrx => 3,
            Self::LegacyCrx2 => 2,
            Self::UnsignedSideload | Self::UnpackedDev => 1,
        }
    }
}

/// The caller's consent decision for one install/update.
/// Everything defaults to denied: installing requires
/// `granted`, an unsigned package additionally requires
/// `allow_unsigned`, a version downgrade `allow_downgrade`, and
/// a vetting-level drop `allow_signature_downgrade`. Optional
/// permissions/host patterns are granted only when named here
/// (and only when the manifest actually declares them optional).
#[derive(Clone, Debug, Default)]
pub struct InstallConsent {
    pub granted: bool,
    pub allow_unsigned: bool,
    pub allow_downgrade: bool,
    pub allow_signature_downgrade: bool,
    pub granted_optional_permissions: Vec<String>,
    pub granted_optional_host_patterns: Vec<String>,
}

impl InstallConsent {
    /// Consent to a verified package with no optional grants.
    pub fn granted() -> Self {
        Self {
            granted: true,
            ..Self::default()
        }
    }
}

/// What one install/update did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOutcome {
    pub extension_id: String,
    /// Version replaced, when this was an update/reinstall.
    pub replaced_version: Option<String>,
    /// Non-fatal findings (added permissions on update, DNR
    /// extension-path redirects to files not in the package,
    /// rulesets shipped disabled, ...).
    pub warnings: Vec<String>,
    pub enabled_rulesets: usize,
    pub static_rule_count: usize,
}

/// One static ruleset as installed, with its enablement state
/// and source JSON (kept so persistence can rebuild it).
#[derive(Clone, Debug)]
pub struct InstalledRuleset {
    pub id: String,
    pub path: String,
    pub enabled: bool,
    pub rules: Ruleset,
    pub source_json: String,
    /// Compiled candidate index over `rules.rules`. Kept in
    /// sync by the registry; if `rules` is mutated directly,
    /// the next evaluation detects the fingerprint mismatch
    /// and recompiles before narrowing.
    pub index: CompiledRuleIndex,
}

/// One package file in the installed inventory. Bytes are not
/// retained; the unpacked tree on disk is the content store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledFile {
    pub path: String,
    pub size: usize,
    pub sha256_hex: String,
}

/// One installed extension and everything granted to it.
#[derive(Clone, Debug)]
pub struct InstalledExtension {
    pub id: String,
    pub manifest: ExtensionManifest,
    /// Manifest name with `__MSG_...__` resolved, when known.
    pub resolved_name: Option<String>,
    pub resolved_short_name: Option<String>,
    pub resolved_description: Option<String>,
    pub format: PackageFormat,
    pub signature: SignatureStatus,
    pub source: InstallSource,
    pub enabled: bool,
    pub installed_at_ms: u64,
    pub updated_at_ms: u64,
    /// Required permissions plus granted optional ones.
    pub granted_permissions: BTreeSet<String>,
    /// Required host patterns, content-script match patterns,
    /// and granted optional host patterns, minus any the user
    /// revoked. This is the set host-access checks consult.
    pub granted_host_patterns: Vec<MatchPattern>,
    pub static_rulesets: Vec<InstalledRuleset>,
    pub dynamic_rules: Vec<Rule>,
    pub session_rules: Vec<Rule>,
    /// Candidate indexes over the dynamic/session pools, same
    /// refresh-on-mutation contract as
    /// [`InstalledRuleset::index`].
    dynamic_index: CompiledRuleIndex,
    session_index: CompiledRuleIndex,
    pub files: Vec<InstalledFile>,
    manifest_json: String,
    dynamic_rule_json: Vec<Json>,
    session_rule_json: Vec<Json>,
}

impl InstalledExtension {
    pub fn display_name(&self) -> &str {
        self.resolved_name.as_deref().unwrap_or(&self.manifest.name)
    }
    pub fn has_permission(&self, name: &str) -> bool {
        self.granted_permissions.contains(name)
    }
    /// Any granted host pattern covers `url`.
    pub fn has_granted_host_access(&self, url: &ParsedUrl) -> bool {
        self.granted_host_patterns.iter().any(|p| p.matches(url))
    }
    pub fn enabled_static_rule_count(&self) -> usize {
        self.static_rulesets
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.rules.rules.len())
            .sum()
    }
    fn file_exists(&self, path: &str) -> bool {
        self.files.iter().any(|f| f.path == path)
    }
}

/// Row for a management UI / agent inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub source: InstallSource,
    pub granted_permissions: Vec<String>,
    pub granted_host_patterns: Vec<String>,
    pub static_rulesets: usize,
    pub enabled_static_rulesets: usize,
    pub static_rules: usize,
    pub dynamic_rules: usize,
    pub session_rules: usize,
}

// ---------------------------------------------------------------- evaluation types

/// Which rule pool a matched rule came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleSource {
    Static { ruleset_id: String },
    Dynamic,
    Session,
}

impl RuleSource {
    pub fn label(&self) -> String {
        match self {
            Self::Static { ruleset_id } => format!("static ruleset \"{ruleset_id}\""),
            Self::Dynamic => "dynamic rules".into(),
            Self::Session => "session rules".into(),
        }
    }
}

/// A rule that matched a request, with its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRuleRef {
    pub extension_id: String,
    pub source: RuleSource,
    pub rule_id: u32,
    pub priority: u32,
    pub action: &'static str,
}

/// A rule whose condition matched but which was inert: the
/// extension lacks the permission or host access the action
/// needs. Recorded so feedback can explain a non-block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuppressedRule {
    pub extension_id: String,
    pub source: RuleSource,
    pub rule_id: u32,
    pub reason: &'static str,
}

/// Cross-extension verdict for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryDecision {
    pub decision: Decision,
    /// Extension owning the winning rule, when one matched.
    pub extension_id: Option<String>,
    pub source: Option<RuleSource>,
    /// Every rule that matched and was eligible, winner first
    /// (capped at [`MAX_EVALUATION_REFS`]).
    pub matched: Vec<MatchedRuleRef>,
    /// Condition-matched but permission/host-inert rules.
    pub suppressed: Vec<SuppressedRule>,
    /// True when matched/suppressed/header-op lists were capped.
    pub truncated: bool,
}

impl RegistryDecision {
    fn no_match() -> Self {
        Self {
            decision: Decision::NoMatch,
            extension_id: None,
            source: None,
            matched: Vec::new(),
            suppressed: Vec::new(),
            truncated: false,
        }
    }
}

/// One matched-rule feedback entry (`getMatchedRules` model).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRuleRecord {
    pub extension_id: String,
    pub source: RuleSource,
    pub rule_id: u32,
    pub action: &'static str,
    pub tab_id: Option<i64>,
    pub url: String,
    pub time_ms: u64,
}

/// A content script that would inject into a URL (query only;
/// nothing injects yet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentScriptMatch {
    pub extension_id: String,
    pub script_index: usize,
    pub js: Vec<String>,
    pub css: Vec<String>,
    pub run_at: String,
    pub all_frames: bool,
}

/// A `chrome-extension://<id>/<path>` resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionResource {
    pub extension_id: String,
    pub path: String,
    pub exists: bool,
    pub size: Option<usize>,
}

// ---------------------------------------------------------------- registry

/// The installed-extension registry. Extensions are keyed by
/// ID; iteration order is ID order everywhere so decisions and
/// listings are deterministic.
#[derive(Clone, Debug, Default)]
pub struct ExtensionRegistry {
    extensions: BTreeMap<String, InstalledExtension>,
    matched_history: Vec<MatchedRuleRecord>,
    matched_dropped: usize,
    /// tab_id -> (extension_id, rule_id, source) for an active
    /// allowAllRequests frame grant.
    frame_allow_all: BTreeMap<i64, (String, u32, RuleSource)>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn version_cmp(a: &[u16], b: &[u16]) -> std::cmp::Ordering {
    for i in 0..4 {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.extensions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
    }
    pub fn get(&self, id: &str) -> Option<&InstalledExtension> {
        self.extensions.get(id)
    }
    pub fn summaries(&self) -> Vec<ExtensionSummary> {
        let mut out: Vec<ExtensionSummary> = self
            .extensions
            .values()
            .map(|ext| ExtensionSummary {
                id: ext.id.clone(),
                name: ext.display_name().to_string(),
                version: ext.manifest.version.clone(),
                enabled: ext.enabled,
                source: ext.source,
                granted_permissions: ext.granted_permissions.iter().cloned().collect(),
                granted_host_patterns: ext
                    .granted_host_patterns
                    .iter()
                    .map(|p| p.raw.clone())
                    .collect(),
                static_rulesets: ext.static_rulesets.len(),
                enabled_static_rulesets: ext.static_rulesets.iter().filter(|r| r.enabled).count(),
                static_rules: ext
                    .static_rulesets
                    .iter()
                    .map(|r| r.rules.rules.len())
                    .sum(),
                dynamic_rules: ext.dynamic_rules.len(),
                session_rules: ext.session_rules.len(),
            })
            .collect();
        out.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then(a.id.cmp(&b.id))
        });
        out
    }

    /// Install or update from an inspected package. The package
    /// must be installable ([`PackageReport::is_installable`]);
    /// a keyless zip needs `assigned_id` (the unpack-path ID).
    /// Updates preserve enablement, still-declared optional
    /// grants, dynamic/session rules, and per-ruleset
    /// enablement by ID. Nothing is installed on any error.
    pub fn install(
        &mut self,
        report: &PackageReport,
        assigned_id: Option<&str>,
        consent: &InstallConsent,
        now_ms: u64,
    ) -> Result<InstallOutcome, String> {
        if !consent.granted {
            return Err("install refused: consent was not granted".into());
        }
        if !report.is_installable() {
            let first = report
                .errors()
                .next()
                .map(|d| format!("{}: {}", d.path, d.message))
                .unwrap_or_else(|| "package is not installable".into());
            return Err(format!("install refused: {first}"));
        }
        let package = report
            .package
            .as_ref()
            .ok_or("install refused: no package could be built")?;
        let manifest = package
            .manifest_report
            .manifest
            .clone()
            .ok_or("install refused: no manifest could be built")?;
        let id = match (&package.extension_id, assigned_id) {
            (Some(id), Some(assigned)) if id != assigned => {
                return Err(format!(
                    "install refused: assigned ID {assigned} does not match package identity {id}"
                ));
            }
            (Some(id), _) => id.clone(),
            (None, Some(assigned)) => {
                if !is_valid_extension_id(assigned) {
                    return Err(format!(
                        "install refused: assigned ID \"{assigned}\" is not a valid extension ID"
                    ));
                }
                assigned.to_string()
            }
            (None, None) => {
                return Err(
                    "install refused: package carries no identity and no ID was assigned".into(),
                );
            }
        };
        let source = match package.signature {
            SignatureStatus::Verified { .. } => InstallSource::VerifiedCrx,
            SignatureStatus::LegacyCrx2Verified => InstallSource::LegacyCrx2,
            SignatureStatus::Unsigned => {
                if assigned_id.is_some() && package.extension_id.is_none() {
                    InstallSource::UnpackedDev
                } else {
                    InstallSource::UnsignedSideload
                }
            }
            SignatureStatus::LegacyCrx2Unverified | SignatureStatus::Invalid => {
                return Err("install refused: package signature is not installable".into());
            }
        };
        if source.vetting_rank() == 1 && !consent.allow_unsigned {
            return Err(
                "install refused: unsigned/unpacked package needs explicit allow_unsigned consent"
                    .into(),
            );
        }
        let existing = self.extensions.get(&id);
        if existing.is_none() && self.extensions.len() >= MAX_INSTALLED_EXTENSIONS {
            return Err(format!(
                "install refused: registry already holds {MAX_INSTALLED_EXTENSIONS} extensions"
            ));
        }
        let mut warnings: Vec<String> = Vec::new();
        if let Some(old) = existing {
            if version_cmp(&manifest.version_parts, &old.manifest.version_parts)
                == std::cmp::Ordering::Less
                && !consent.allow_downgrade
            {
                return Err(format!(
                    "update refused: version {} is older than installed {} (downgrade needs explicit consent)",
                    manifest.version, old.manifest.version
                ));
            }
            if source.vetting_rank() < old.source.vetting_rank()
                && !consent.allow_signature_downgrade
            {
                return Err(format!(
                    "update refused: installed from {} but new package is {} (vetting downgrade needs explicit consent)",
                    old.source.label(),
                    source.label()
                ));
            }
            // Permission escalation is named, never silent. The
            // consent that authorized this install covers it;
            // the warning is what a consent UI shows.
            for permission in &manifest.permissions {
                if !old
                    .manifest
                    .permissions
                    .iter()
                    .any(|p| p.name == permission.name)
                {
                    warnings.push(format!(
                        "update adds permission \"{}\" ({})",
                        permission.name, permission.description
                    ));
                }
            }
            for pattern in &manifest.host_permissions {
                if !old
                    .manifest
                    .host_permissions
                    .iter()
                    .any(|p| p.raw == pattern.raw)
                {
                    warnings.push(format!("update adds host access \"{}\"", pattern.raw));
                }
            }
        }

        // Optional grants must be declared optional; naming an
        // undeclared permission is an error, not a silent grant.
        let mut granted_permissions: BTreeSet<String> = manifest
            .permissions
            .iter()
            .map(|p| p.name.clone())
            .collect();
        for name in &consent.granted_optional_permissions {
            if manifest
                .optional_permissions
                .iter()
                .any(|p| &p.name == name)
            {
                granted_permissions.insert(name.clone());
            } else if granted_permissions.contains(name) {
                // Already required; naming it is harmless.
            } else {
                return Err(format!(
                    "install refused: optional permission \"{name}\" is not declared optional in the manifest"
                ));
            }
        }
        let mut granted_host_patterns: Vec<MatchPattern> = Vec::new();
        let mut push_pattern = |pattern: &MatchPattern, list: &mut Vec<MatchPattern>| {
            if !list.iter().any(|p: &MatchPattern| p.raw == pattern.raw) {
                list.push(pattern.clone());
            }
        };
        for pattern in &manifest.host_permissions {
            push_pattern(pattern, &mut granted_host_patterns);
        }
        for script in &manifest.content_scripts {
            for pattern in &script.matches {
                push_pattern(pattern, &mut granted_host_patterns);
            }
        }
        for raw in &consent.granted_optional_host_patterns {
            match manifest
                .optional_host_permissions
                .iter()
                .find(|p| &p.raw == raw)
            {
                Some(pattern) => push_pattern(pattern, &mut granted_host_patterns),
                None => {
                    return Err(format!(
                        "install refused: optional host pattern \"{raw}\" is not declared optional in the manifest"
                    ));
                }
            }
        }
        // Preserve still-declared optional grants across updates.
        if let Some(old) = existing {
            for name in &old.granted_permissions {
                if manifest
                    .optional_permissions
                    .iter()
                    .any(|p| &p.name == name)
                {
                    granted_permissions.insert(name.clone());
                }
            }
            for pattern in &old.granted_host_patterns {
                if manifest
                    .optional_host_permissions
                    .iter()
                    .any(|p| p.raw == pattern.raw)
                {
                    push_pattern(pattern, &mut granted_host_patterns);
                }
            }
            // Host patterns the user revoked stay revoked when
            // the update declares the same required pattern.
            let revoked: Vec<String> = old
                .manifest
                .host_permissions
                .iter()
                .chain(
                    old.manifest
                        .content_scripts
                        .iter()
                        .flat_map(|s| s.matches.iter()),
                )
                .filter(|p| !old.granted_host_patterns.iter().any(|g| g.raw == p.raw))
                .map(|p| p.raw.clone())
                .collect();
            if !revoked.is_empty() {
                granted_host_patterns.retain(|p| !revoked.contains(&p.raw));
                warnings.push(format!(
                    "kept user-revoked host access revoked across update: {}",
                    revoked.join(", ")
                ));
            }
        }

        if package.rulesets.len() > MAX_STATIC_RULESETS {
            return Err(format!(
                "install refused: {} static rulesets exceeds the {MAX_STATIC_RULESETS} limit",
                package.rulesets.len()
            ));
        }
        let mut static_rulesets: Vec<InstalledRuleset> = Vec::new();
        for loaded in &package.rulesets {
            if !loaded.report.is_valid() {
                return Err(format!(
                    "install refused: static ruleset \"{}\" is invalid",
                    loaded.id
                ));
            }
            let source_json = package
                .file(&loaded.path)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .unwrap_or_default()
                .to_string();
            // Per-ruleset enablement survives updates by ID.
            let enabled = existing
                .and_then(|old| {
                    old.static_rulesets
                        .iter()
                        .find(|r| r.id == loaded.id)
                        .map(|r| r.enabled)
                })
                .unwrap_or(loaded.enabled);
            let rules = loaded.report.ruleset.clone();
            let index = rules.compile_index();
            static_rulesets.push(InstalledRuleset {
                id: loaded.id.clone(),
                path: loaded.path.clone(),
                enabled,
                rules,
                source_json,
                index,
            });
        }
        let enabled_rulesets = static_rulesets.iter().filter(|r| r.enabled).count();
        if enabled_rulesets > MAX_ENABLED_STATIC_RULESETS {
            return Err(format!(
                "install refused: {enabled_rulesets} enabled static rulesets exceeds the {MAX_ENABLED_STATIC_RULESETS} limit"
            ));
        }
        let static_rule_count: usize = static_rulesets.iter().map(|r| r.rules.rules.len()).sum();
        let other_enabled: usize = self
            .extensions
            .values()
            .filter(|e| e.id != id)
            .map(|e| e.enabled_static_rule_count())
            .sum();
        let this_enabled: usize = static_rulesets
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.rules.rules.len())
            .sum();
        if other_enabled + this_enabled > MAX_ENABLED_STATIC_RULES_TOTAL {
            return Err(format!(
                "install refused: enabled static rules would exceed the registry cap of {MAX_ENABLED_STATIC_RULES_TOTAL}"
            ));
        }
        // DNR redirects into the package must name a real file;
        // a missing target is a warning (the request would fail
        // at runtime), never silently dropped.
        let files: Vec<InstalledFile> = package
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| InstalledFile {
                path: e.path.clone(),
                size: e.bytes.len(),
                sha256_hex: hex_lower(&e.sha256),
            })
            .collect();
        for ruleset in &static_rulesets {
            for rule in &ruleset.rules.rules {
                if let RuleAction::Redirect(crate::declarative_net::Redirect::ExtensionPath(path)) =
                    &rule.action
                {
                    let rel = path.trim_start_matches('/');
                    if !files.iter().any(|f| f.path == rel) {
                        warnings.push(format!(
                            "ruleset \"{}\" rule {} redirects to extension path \"{path}\" which is not in the package",
                            ruleset.id, rule.id
                        ));
                    }
                }
            }
        }
        let manifest_json = package
            .file("manifest.json")
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
            .to_string();
        let replaced_version = existing.map(|old| old.manifest.version.clone());
        let (
            enabled,
            installed_at_ms,
            dynamic_rules,
            dynamic_rule_json,
            session_rules,
            session_rule_json,
        ) = match existing {
            Some(old) => (
                old.enabled,
                old.installed_at_ms,
                old.dynamic_rules.clone(),
                old.dynamic_rule_json.clone(),
                old.session_rules.clone(),
                old.session_rule_json.clone(),
            ),
            None => (true, now_ms, Vec::new(), Vec::new(), Vec::new(), Vec::new()),
        };
        self.extensions.insert(
            id.clone(),
            InstalledExtension {
                id: id.clone(),
                manifest,
                resolved_name: package.resolved_name.clone(),
                resolved_short_name: package.resolved_short_name.clone(),
                resolved_description: package.resolved_description.clone(),
                format: package.format,
                signature: package.signature,
                source,
                enabled,
                installed_at_ms,
                updated_at_ms: now_ms,
                granted_permissions,
                granted_host_patterns,
                static_rulesets,
                dynamic_index: CompiledRuleIndex::compile(&dynamic_rules),
                session_index: CompiledRuleIndex::compile(&session_rules),
                dynamic_rules,
                session_rules,
                files,
                manifest_json,
                dynamic_rule_json,
                session_rule_json,
            },
        );
        Ok(InstallOutcome {
            extension_id: id,
            replaced_version,
            warnings,
            enabled_rulesets,
            static_rule_count,
        })
    }

    /// Remove an extension and everything granted to it,
    /// including its frame grants and feedback history.
    pub fn uninstall(&mut self, id: &str) -> Result<ExtensionSummary, String> {
        let summary = self
            .summaries()
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        self.extensions.remove(id);
        self.frame_allow_all.retain(|_, (ext, _, _)| ext != id);
        self.matched_history.retain(|r| r.extension_id != id);
        Ok(summary)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        ext.enabled = enabled;
        if !enabled {
            self.frame_allow_all.retain(|_, (owner, _, _)| owner != id);
        }
        Ok(())
    }

    // ------------------------------------------------------------ grants

    /// Grant a declared optional permission after install.
    pub fn grant_optional_permission(&mut self, id: &str, name: &str) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if !ext
            .manifest
            .optional_permissions
            .iter()
            .any(|p| p.name == name)
        {
            return Err(format!(
                "permission \"{name}\" is not declared optional by extension {id}"
            ));
        }
        ext.granted_permissions.insert(name.to_string());
        Ok(())
    }

    /// Revoke a granted optional permission. Required
    /// permissions cannot be revoked (disable/uninstall is the
    /// remedy); host patterns revoke via
    /// [`Self::revoke_host_pattern`].
    pub fn revoke_optional_permission(&mut self, id: &str, name: &str) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if ext.manifest.permissions.iter().any(|p| p.name == name) {
            return Err(format!(
                "permission \"{name}\" is required by extension {id} and cannot be revoked"
            ));
        }
        if !ext.granted_permissions.remove(name) {
            return Err(format!(
                "permission \"{name}\" is not granted to extension {id}"
            ));
        }
        Ok(())
    }

    /// Grant a declared optional host pattern after install.
    pub fn grant_optional_host_pattern(&mut self, id: &str, raw: &str) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        let pattern = ext
            .manifest
            .optional_host_permissions
            .iter()
            .find(|p| p.raw == raw)
            .cloned()
            .ok_or_else(|| {
                format!("host pattern \"{raw}\" is not declared optional by extension {id}")
            })?;
        if !ext.granted_host_patterns.iter().any(|p| p.raw == raw) {
            ext.granted_host_patterns.push(pattern);
        }
        Ok(())
    }

    /// Revoke granted host access (required, content-script, or
    /// optional). The pattern stays declared; re-grant a
    /// required/content pattern with [`Self::grant_host_pattern`].
    pub fn revoke_host_pattern(&mut self, id: &str, raw: &str) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        let before = ext.granted_host_patterns.len();
        ext.granted_host_patterns.retain(|p| p.raw != raw);
        if ext.granted_host_patterns.len() == before {
            return Err(format!(
                "host pattern \"{raw}\" is not granted to extension {id}"
            ));
        }
        Ok(())
    }

    /// Re-grant a declared host pattern (required,
    /// content-script match, or optional) after revocation.
    pub fn grant_host_pattern(&mut self, id: &str, raw: &str) -> Result<(), String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        let declared = ext
            .manifest
            .host_permissions
            .iter()
            .chain(ext.manifest.optional_host_permissions.iter())
            .chain(
                ext.manifest
                    .content_scripts
                    .iter()
                    .flat_map(|s| s.matches.iter()),
            )
            .find(|p| p.raw == raw)
            .cloned();
        let pattern = declared
            .ok_or_else(|| format!("host pattern \"{raw}\" is not declared by extension {id}"))?;
        if !ext.granted_host_patterns.iter().any(|p| p.raw == raw) {
            ext.granted_host_patterns.push(pattern);
        }
        Ok(())
    }

    // ------------------------------------------------------------ rulesets / dynamic / session

    /// `updateEnabledRulesets` model: enable/disable static
    /// rulesets by ID, atomically. Unknown IDs and exceeding
    /// the enabled-ruleset cap refuse the whole update.
    pub fn update_enabled_rulesets(
        &mut self,
        id: &str,
        enable_ids: &[&str],
        disable_ids: &[&str],
    ) -> Result<Vec<String>, String> {
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        for wanted in enable_ids.iter().chain(disable_ids.iter()) {
            if !ext.static_rulesets.iter().any(|r| &r.id == wanted) {
                return Err(format!("extension {id} has no static ruleset \"{wanted}\""));
            }
        }
        let mut next: Vec<bool> = ext.static_rulesets.iter().map(|r| r.enabled).collect();
        for (i, ruleset) in ext.static_rulesets.iter().enumerate() {
            if enable_ids.contains(&ruleset.id.as_str()) {
                next[i] = true;
            }
            if disable_ids.contains(&ruleset.id.as_str()) {
                next[i] = false;
            }
        }
        if next.iter().filter(|e| **e).count() > MAX_ENABLED_STATIC_RULESETS {
            return Err(format!(
                "enabling would exceed the {MAX_ENABLED_STATIC_RULESETS} enabled-ruleset limit"
            ));
        }
        for (ruleset, enabled) in ext.static_rulesets.iter_mut().zip(next) {
            ruleset.enabled = enabled;
        }
        Ok(ext
            .static_rulesets
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.id.clone())
            .collect())
    }

    pub fn update_dynamic_rules(
        &mut self,
        id: &str,
        add_rules_json: &str,
        remove_rule_ids: &[u32],
    ) -> Result<usize, String> {
        self.update_rule_pool(id, true, add_rules_json, remove_rule_ids)
    }

    pub fn update_session_rules(
        &mut self,
        id: &str,
        add_rules_json: &str,
        remove_rule_ids: &[u32],
    ) -> Result<usize, String> {
        self.update_rule_pool(id, false, add_rules_json, remove_rule_ids)
    }

    /// Atomic add/remove over one pool. Added rules arrive as a
    /// JSON array (the `chrome.declarativeNetRequest` shape)
    /// and go through the same validation as static rulesets;
    /// any invalid rule, duplicate ID, unknown removal, or cap
    /// breach refuses the whole update with nothing applied.
    fn update_rule_pool(
        &mut self,
        id: &str,
        dynamic: bool,
        add_rules_json: &str,
        remove_rule_ids: &[u32],
    ) -> Result<usize, String> {
        let pool_name = if dynamic { "dynamic" } else { "session" };
        let cap = if dynamic {
            MAX_DYNAMIC_RULES
        } else {
            MAX_SESSION_RULES
        };
        let (added_rules, added_json) =
            if add_rules_json.trim().is_empty() || add_rules_json.trim() == "[]" {
                (Vec::new(), Vec::new())
            } else {
                let report = parse_ruleset(add_rules_json);
                if !report.is_valid() {
                    let first = report
                        .errors()
                        .next()
                        .map(|d| format!("{}: {}", d.path, d.message))
                        .unwrap_or_else(|| "invalid rules".into());
                    return Err(format!("{pool_name} rule update refused: {first}"));
                }
                let (json, _) = parse_json_capped(
                    add_rules_json,
                    crate::declarative_net::MAX_RULESET_JSON_NODES,
                )
                .map_err(|e| format!("{pool_name} rule update refused: {e}"))?;
                let elements = match json {
                    Json::Arr(elements) => elements,
                    _ => return Err(format!("{pool_name} rules must be a JSON array")),
                };
                if elements.len() != report.ruleset.rules.len() {
                    return Err(format!(
                        "{pool_name} rule update refused: rule count mismatch after validation"
                    ));
                }
                (report.ruleset.rules, elements)
            };
        let ext = self
            .extensions
            .get_mut(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if !ext.has_permission("declarativeNetRequest")
            && !ext.has_permission("declarativeNetRequestWithHostAccess")
        {
            return Err(format!(
                "extension {id} does not hold a declarativeNetRequest permission"
            ));
        }
        let (rules, jsons) = if dynamic {
            (&mut ext.dynamic_rules, &mut ext.dynamic_rule_json)
        } else {
            (&mut ext.session_rules, &mut ext.session_rule_json)
        };
        for remove_id in remove_rule_ids {
            if !rules.iter().any(|r| r.id == *remove_id) {
                return Err(format!(
                    "{pool_name} rule update refused: no rule with ID {remove_id} to remove"
                ));
            }
        }
        let mut next_rules: Vec<Rule> = Vec::new();
        let mut next_json: Vec<Json> = Vec::new();
        for (rule, json) in rules.iter().zip(jsons.iter()) {
            if !remove_rule_ids.contains(&rule.id) {
                next_rules.push(rule.clone());
                next_json.push(json.clone());
            }
        }
        for (rule, json) in added_rules.into_iter().zip(added_json) {
            if next_rules.iter().any(|r| r.id == rule.id) {
                return Err(format!(
                    "{pool_name} rule update refused: duplicate rule ID {}",
                    rule.id
                ));
            }
            next_rules.push(rule);
            next_json.push(json);
        }
        if next_rules.len() > cap {
            return Err(format!(
                "{pool_name} rule update refused: {} rules exceeds the {cap} limit",
                next_rules.len()
            ));
        }
        // Regex cap spans both pools.
        let other_regex = if dynamic {
            ext.session_rules
                .iter()
                .filter(|r| r.condition.regex_filter.is_some())
                .count()
        } else {
            ext.dynamic_rules
                .iter()
                .filter(|r| r.condition.regex_filter.is_some())
                .count()
        };
        let this_regex = next_rules
            .iter()
            .filter(|r| r.condition.regex_filter.is_some())
            .count();
        if other_regex + this_regex > MAX_DYNAMIC_SESSION_REGEX_RULES {
            return Err(format!(
                "{pool_name} rule update refused: regex rules would exceed the {MAX_DYNAMIC_SESSION_REGEX_RULES} dynamic/session limit"
            ));
        }
        let count = next_rules.len();
        if dynamic {
            ext.dynamic_index = CompiledRuleIndex::compile(&next_rules);
            ext.dynamic_rules = next_rules;
            ext.dynamic_rule_json = next_json;
        } else {
            ext.session_index = CompiledRuleIndex::compile(&next_rules);
            ext.session_rules = next_rules;
            ext.session_rule_json = next_json;
        }
        Ok(count)
    }

    // ------------------------------------------------------------ evaluation

    /// Aggregate compiled-index shape over the pools
    /// evaluation consults (enabled extensions; enabled
    /// static rulesets plus dynamic/session). Indexes are
    /// refreshed first, so the counts describe the rules as
    /// they are now, not as they were at install. For health /
    /// summary UI: a large `always_checked` share means most
    /// rules carry no discriminating positive constraint and
    /// evaluation still scans them.
    pub fn rule_index_stats(&mut self) -> RuleIndexStats {
        let mut total = RuleIndexStats::default();
        let mut add = |stats: RuleIndexStats| {
            total.rules += stats.rules;
            total.always_checked += stats.always_checked;
            total.domain_indexed += stats.domain_indexed;
            total.literal_indexed += stats.literal_indexed;
            total.domain_buckets += stats.domain_buckets;
            total.domain_entries += stats.domain_entries;
            total.automaton_nodes += stats.automaton_nodes;
        };
        for ext in self.extensions.values_mut().filter(|e| e.enabled) {
            for ruleset in ext.static_rulesets.iter_mut().filter(|r| r.enabled) {
                ruleset.index.refresh(&ruleset.rules.rules);
                add(ruleset.index.stats());
            }
            ext.dynamic_index.refresh(&ext.dynamic_rules);
            add(ext.dynamic_index.stats());
            ext.session_index.refresh(&ext.session_rules);
            add(ext.session_index.stats());
        }
        total
    }

    /// Evaluate one request across every enabled extension.
    ///
    /// Eligibility, per extension: a plain
    /// `declarativeNetRequest` grant lets block/allow/
    /// allowAllRequests/upgradeScheme rules act anywhere;
    /// `declarativeNetRequestWithHostAccess` alone acts only
    /// where the extension holds granted host access to the
    /// request URL; redirect/modifyHeaders additionally need
    /// host access to the request URL (or the WithHostAccess
    /// grant). Condition-matched but ineligible rules are
    /// reported as suppressed, never silently counted.
    ///
    /// Precedence across extensions follows the within-ruleset
    /// model: priority first, then action precedence
    /// (allow/allowAllRequests > block > upgradeScheme >
    /// redirect > modifyHeaders), then extension ID and rule
    /// ID for determinism. modifyHeaders ops merge across every
    /// matching eligible rule when no stronger action wins.
    /// allowAllRequests records a per-tab frame grant that
    /// allows that tab's later subresources until the next
    /// main-frame request for the tab or [`Self::clear_tab`].
    pub fn evaluate(&mut self, request: &RequestContext, now_ms: u64) -> RegistryDecision {
        if request.resource_type == ResourceType::MainFrame {
            if let Some(tab_id) = request.tab_id {
                self.frame_allow_all.remove(&tab_id);
            }
        } else if let Some(tab_id) = request.tab_id {
            if let Some((ext_id, rule_id, source)) = self.frame_allow_all.get(&tab_id).cloned() {
                let still_enabled = self.extensions.get(&ext_id).is_some_and(|e| e.enabled);
                if still_enabled && !request.resource_type.is_frame() {
                    let record = MatchedRuleRecord {
                        extension_id: ext_id.clone(),
                        source: source.clone(),
                        rule_id,
                        action: "allowAllRequests",
                        tab_id: request.tab_id,
                        url: request.url.display(),
                        time_ms: now_ms,
                    };
                    self.record_matched(record);
                    return RegistryDecision {
                        decision: Decision::Allow { rule_id },
                        extension_id: Some(ext_id.clone()),
                        source: Some(source.clone()),
                        matched: vec![MatchedRuleRef {
                            extension_id: ext_id,
                            source,
                            rule_id,
                            priority: 0,
                            action: "allowAllRequests",
                        }],
                        suppressed: Vec::new(),
                        truncated: false,
                    };
                }
            }
        }

        // Phase 1 (mutable): refresh each enabled pool's
        // compiled index if its rules changed behind the
        // registry's back, and collect candidate indices per
        // pool. Phase 2 (immutable) then walks exactly those
        // candidates in the original extension/pool/rule
        // order, so matched/suppressed ordering and truncation
        // are identical to the old linear scan; non-candidates
        // provably cannot match (see CompiledRuleIndex).
        // (source, static-ruleset position when static, candidates)
        let mut pool_candidates: Vec<Vec<(RuleSource, Option<usize>, Vec<u32>)>> =
            Vec::with_capacity(self.extensions.len());
        for ext in self.extensions.values_mut() {
            if !ext.enabled {
                pool_candidates.push(Vec::new());
                continue;
            }
            let mut pools: Vec<(RuleSource, Option<usize>, Vec<u32>)> = Vec::new();
            for (position, ruleset) in ext
                .static_rulesets
                .iter_mut()
                .enumerate()
                .filter(|(_, r)| r.enabled)
            {
                ruleset.index.refresh(&ruleset.rules.rules);
                pools.push((
                    RuleSource::Static {
                        ruleset_id: ruleset.id.clone(),
                    },
                    Some(position),
                    ruleset.index.candidate_indices(request),
                ));
            }
            ext.dynamic_index.refresh(&ext.dynamic_rules);
            pools.push((
                RuleSource::Dynamic,
                None,
                ext.dynamic_index.candidate_indices(request),
            ));
            ext.session_index.refresh(&ext.session_rules);
            pools.push((
                RuleSource::Session,
                None,
                ext.session_index.candidate_indices(request),
            ));
            pool_candidates.push(pools);
        }

        struct Candidate<'a> {
            ext_id: &'a str,
            source: RuleSource,
            rule: &'a Rule,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut suppressed: Vec<SuppressedRule> = Vec::new();
        let mut truncated = false;
        for (ext, pools) in self.extensions.values().zip(pool_candidates) {
            if !ext.enabled {
                continue;
            }
            let plain_dnr = ext.has_permission("declarativeNetRequest");
            let host_dnr = ext.has_permission("declarativeNetRequestWithHostAccess");
            let host_access = ext.has_granted_host_access(&request.url);
            for (source, static_position, candidate_indices) in pools {
                let rules: &[Rule] = match (&source, static_position) {
                    (RuleSource::Static { .. }, Some(position)) => ext
                        .static_rulesets
                        .get(position)
                        .map(|r| r.rules.rules.as_slice())
                        .unwrap_or(&[]),
                    (RuleSource::Dynamic, _) => &ext.dynamic_rules,
                    (RuleSource::Session, _) => &ext.session_rules,
                    (RuleSource::Static { .. }, None) => &[],
                };
                for rule in candidate_indices
                    .iter()
                    .filter_map(|&i| rules.get(i as usize))
                {
                    if matches!(rule.action, RuleAction::AllowAllRequests)
                        && !request.resource_type.is_frame()
                    {
                        continue;
                    }
                    if !rule.condition.matches(request) {
                        continue;
                    }
                    let reason: Option<&'static str> = if !plain_dnr && !host_dnr {
                        Some("extension holds no declarativeNetRequest permission")
                    } else if !plain_dnr && !host_access {
                        Some(
                            "declarativeNetRequestWithHostAccess without granted host access to the request URL",
                        )
                    } else if rule.action.needs_host_access() && !host_access && !host_dnr {
                        Some("redirect/modifyHeaders needs host access to the request URL")
                    } else {
                        None
                    };
                    match reason {
                        Some(reason) => {
                            if suppressed.len() < MAX_EVALUATION_REFS {
                                suppressed.push(SuppressedRule {
                                    extension_id: ext.id.clone(),
                                    source: source.clone(),
                                    rule_id: rule.id,
                                    reason,
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        None => candidates.push(Candidate {
                            ext_id: &ext.id,
                            source: source.clone(),
                            rule,
                        }),
                    }
                }
            }
        }
        if candidates.is_empty() {
            let mut decision = RegistryDecision::no_match();
            decision.suppressed = suppressed;
            decision.truncated = truncated;
            return decision;
        }
        candidates.sort_by(|a, b| {
            b.rule
                .priority
                .cmp(&a.rule.priority)
                .then(b.rule.action.precedence().cmp(&a.rule.action.precedence()))
                .then(a.ext_id.cmp(b.ext_id))
                .then(a.rule.id.cmp(&b.rule.id))
        });
        let mut matched: Vec<MatchedRuleRef> = Vec::new();
        for candidate in &candidates {
            if matched.len() >= MAX_EVALUATION_REFS {
                truncated = true;
                break;
            }
            matched.push(MatchedRuleRef {
                extension_id: candidate.ext_id.to_string(),
                source: candidate.source.clone(),
                rule_id: candidate.rule.id,
                priority: candidate.rule.priority,
                action: candidate.rule.action.type_name(),
            });
        }
        // Feedback history records the winner (and, for merged
        // header rules, every contributing rule).
        let winner = &candidates[0];
        let winner_ext = winner.ext_id.to_string();
        let winner_source = winner.source.clone();
        let decision = match &winner.rule.action {
            RuleAction::Block => Decision::Block {
                rule_id: winner.rule.id,
            },
            RuleAction::Allow => Decision::Allow {
                rule_id: winner.rule.id,
            },
            RuleAction::AllowAllRequests => Decision::AllowAllRequests {
                rule_id: winner.rule.id,
            },
            RuleAction::UpgradeScheme => Decision::UpgradeScheme {
                rule_id: winner.rule.id,
            },
            RuleAction::Redirect(redirect) => Decision::Redirect {
                rule_id: winner.rule.id,
                target: resolve_redirect(redirect, winner.rule, request),
            },
            RuleAction::ModifyHeaders { .. } => {
                let mut rule_ids = Vec::new();
                let mut request_ops: Vec<HeaderOp> = Vec::new();
                let mut response_ops: Vec<HeaderOp> = Vec::new();
                for candidate in &candidates {
                    if let RuleAction::ModifyHeaders {
                        request: req,
                        response: resp,
                    } = &candidate.rule.action
                    {
                        rule_ids.push(candidate.rule.id);
                        for op in req {
                            if request_ops.len() + response_ops.len() < MAX_MERGED_HEADER_OPS {
                                request_ops.push(op.clone());
                            } else {
                                truncated = true;
                            }
                        }
                        for op in resp {
                            if request_ops.len() + response_ops.len() < MAX_MERGED_HEADER_OPS {
                                response_ops.push(op.clone());
                            } else {
                                truncated = true;
                            }
                        }
                    }
                }
                Decision::ModifyHeaders {
                    rule_ids,
                    request: request_ops,
                    response: response_ops,
                }
            }
        };
        if matches!(decision, Decision::AllowAllRequests { .. }) {
            if let Some(tab_id) = request.tab_id {
                self.frame_allow_all.insert(
                    tab_id,
                    (winner_ext.clone(), winner.rule.id, winner_source.clone()),
                );
            }
        }
        // Record feedback after releasing candidate borrows.
        let records: Vec<MatchedRuleRecord> = match &decision {
            Decision::ModifyHeaders { .. } => candidates
                .iter()
                .filter(|c| matches!(c.rule.action, RuleAction::ModifyHeaders { .. }))
                .map(|c| MatchedRuleRecord {
                    extension_id: c.ext_id.to_string(),
                    source: c.source.clone(),
                    rule_id: c.rule.id,
                    action: "modifyHeaders",
                    tab_id: request.tab_id,
                    url: request.url.display(),
                    time_ms: now_ms,
                })
                .collect(),
            _ => vec![MatchedRuleRecord {
                extension_id: winner_ext.clone(),
                source: winner_source.clone(),
                rule_id: winner.rule.id,
                action: winner.rule.action.type_name(),
                tab_id: request.tab_id,
                url: request.url.display(),
                time_ms: now_ms,
            }],
        };
        drop(candidates);
        for record in records {
            self.record_matched(record);
        }
        RegistryDecision {
            decision,
            extension_id: Some(winner_ext),
            source: Some(winner_source),
            matched,
            suppressed,
            truncated,
        }
    }

    fn record_matched(&mut self, record: MatchedRuleRecord) {
        if self.matched_history.len() >= MAX_MATCHED_RULE_HISTORY {
            self.matched_history.remove(0);
            self.matched_dropped += 1;
        }
        self.matched_history.push(record);
    }

    /// Drop a tab's allowAllRequests frame grant (tab closed /
    /// navigated by the shell).
    pub fn clear_tab(&mut self, tab_id: i64) {
        self.frame_allow_all.remove(&tab_id);
    }

    /// `getMatchedRules` model: feedback for one extension,
    /// newest last. Requires the
    /// `declarativeNetRequestFeedback` grant; without it the
    /// extension learns nothing about what matched.
    pub fn matched_rules(
        &self,
        id: &str,
        tab_id: Option<i64>,
        since_ms: u64,
    ) -> Result<Vec<MatchedRuleRecord>, String> {
        let ext = self
            .extensions
            .get(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if !ext.has_permission("declarativeNetRequestFeedback") {
            return Err(format!(
                "extension {id} does not hold the declarativeNetRequestFeedback permission"
            ));
        }
        Ok(self
            .matched_history
            .iter()
            .filter(|r| {
                r.extension_id == id
                    && r.time_ms >= since_ms
                    && tab_id.is_none_or(|tab| r.tab_id == Some(tab))
            })
            .cloned()
            .collect())
    }

    /// Feedback entries dropped because the history ring filled.
    pub fn matched_history_dropped(&self) -> usize {
        self.matched_dropped
    }

    // ------------------------------------------------------------ runtime queries

    /// Content scripts of enabled extensions that would inject
    /// into `url`: the script's own match/exclude/glob rules
    /// plus granted host access (a revoked host pattern stops
    /// injection even though the manifest still declares it).
    pub fn content_scripts_for(&self, url: &ParsedUrl) -> Vec<ContentScriptMatch> {
        let mut out = Vec::new();
        for ext in self.extensions.values() {
            if !ext.enabled || !ext.has_granted_host_access(url) {
                continue;
            }
            for (index, script) in ext.manifest.content_scripts.iter().enumerate() {
                if script.applies_to(url) {
                    out.push(ContentScriptMatch {
                        extension_id: ext.id.clone(),
                        script_index: index,
                        js: script.js.clone(),
                        css: script.css.clone(),
                        run_at: script.run_at.clone(),
                        all_frames: script.all_frames,
                    });
                }
            }
        }
        out
    }

    /// Whether `resource` (package-relative path) of extension
    /// `id` is web-accessible to `requester`. MV3 entries gate
    /// on their match patterns; MV2 entries (no matches) are
    /// accessible to any requester. Disabled extensions expose
    /// nothing.
    pub fn is_web_accessible(
        &self,
        id: &str,
        resource: &str,
        requester: Option<&ParsedUrl>,
    ) -> bool {
        let Some(ext) = self.extensions.get(id) else {
            return false;
        };
        if !ext.enabled {
            return false;
        }
        let resource = resource.trim_start_matches('/');
        if resource.split('/').any(|seg| seg == ".." || seg.is_empty()) {
            return false;
        }
        ext.manifest.web_accessible_resources.iter().any(|entry| {
            entry
                .resources
                .iter()
                .any(|glob| glob_match(glob.trim_start_matches('/'), resource))
                && (entry.matches.is_empty()
                    || requester.is_some_and(|url| entry.matches.iter().any(|p| p.matches(url))))
        })
    }

    /// Resolve `chrome-extension://<id>/<path>` (also
    /// `moz-extension://`) against the installed inventory.
    /// Traversal, backslashes, and unknown/disabled extensions
    /// refuse by name.
    pub fn resolve_extension_url(&self, url: &str) -> Result<ExtensionResource, String> {
        let rest = url
            .strip_prefix("chrome-extension://")
            .or_else(|| url.strip_prefix("moz-extension://"))
            .ok_or_else(|| format!("not an extension URL: {url}"))?;
        let (id, path) = match rest.split_once('/') {
            Some((id, path)) => (id, path),
            None => (rest, ""),
        };
        if !is_valid_extension_id(id) {
            return Err(format!("invalid extension ID in URL: {id}"));
        }
        let ext = self
            .extensions
            .get(id)
            .ok_or_else(|| format!("no installed extension with ID {id}"))?;
        if !ext.enabled {
            return Err(format!("extension {id} is disabled"));
        }
        let path = path
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_string();
        if path.contains('\\') || path.split('/').any(|seg| seg == ".." || seg == ".") {
            return Err(format!("extension resource path refused: {path}"));
        }
        let file = ext.files.iter().find(|f| f.path == path);
        Ok(ExtensionResource {
            extension_id: id.to_string(),
            exists: file.is_some(),
            size: file.map(|f| f.size),
            path,
        })
    }

    /// The `chrome-extension://` URL for a package file, when
    /// the file exists in the installed inventory.
    pub fn extension_url(&self, id: &str, path: &str) -> Option<String> {
        let ext = self.extensions.get(id)?;
        let rel = path.trim_start_matches('/');
        if ext.file_exists(rel) {
            Some(format!("chrome-extension://{id}/{rel}"))
        } else {
            None
        }
    }

    // ------------------------------------------------------------ persistence

    /// Serialize the registry (session rules and feedback
    /// history excluded by design). Length-prefixed fields;
    /// [`Self::from_state`] re-validates everything through
    /// the manifest/ruleset models, so a tampered state file
    /// cannot smuggle in rules the models would refuse.
    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-EXTENSION-REGISTRY 1\n");
        let mut field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.extensions.len().to_string());
        for ext in self.extensions.values() {
            field(&mut out, &ext.id);
            field(
                &mut out,
                match ext.format {
                    PackageFormat::Crx3 => "crx3",
                    PackageFormat::Crx2 => "crx2",
                    PackageFormat::Zip => "zip",
                },
            );
            field(
                &mut out,
                &match ext.signature {
                    SignatureStatus::Verified {
                        rsa_proofs,
                        ecdsa_proofs,
                    } => format!("verified:{rsa_proofs}:{ecdsa_proofs}"),
                    SignatureStatus::LegacyCrx2Verified => "legacy-verified".into(),
                    SignatureStatus::LegacyCrx2Unverified => "legacy-unverified".into(),
                    SignatureStatus::Unsigned => "unsigned".into(),
                    SignatureStatus::Invalid => "invalid".into(),
                },
            );
            field(&mut out, ext.source.code());
            field(&mut out, if ext.enabled { "1" } else { "0" });
            field(&mut out, &ext.installed_at_ms.to_string());
            field(&mut out, &ext.updated_at_ms.to_string());
            field(&mut out, &ext.manifest_json);
            for opt in [
                &ext.resolved_name,
                &ext.resolved_short_name,
                &ext.resolved_description,
            ] {
                match opt {
                    Some(value) => {
                        field(&mut out, "1");
                        field(&mut out, value);
                    }
                    None => field(&mut out, "0"),
                }
            }
            field(&mut out, &ext.granted_permissions.len().to_string());
            for name in &ext.granted_permissions {
                field(&mut out, name);
            }
            field(&mut out, &ext.granted_host_patterns.len().to_string());
            for pattern in &ext.granted_host_patterns {
                field(&mut out, &pattern.raw);
            }
            field(&mut out, &ext.files.len().to_string());
            for file in &ext.files {
                field(&mut out, &file.path);
                field(&mut out, &file.size.to_string());
                field(&mut out, &file.sha256_hex);
            }
            field(&mut out, &ext.static_rulesets.len().to_string());
            for ruleset in &ext.static_rulesets {
                field(&mut out, &ruleset.id);
                field(&mut out, &ruleset.path);
                field(&mut out, if ruleset.enabled { "1" } else { "0" });
                field(&mut out, &ruleset.source_json);
            }
            field(
                &mut out,
                &json_to_string(&Json::Arr(ext.dynamic_rule_json.clone())),
            );
        }
        out
    }

    /// Rebuild a registry from [`Self::save_state`] output.
    /// Atomic: any malformed field, invalid manifest/ruleset,
    /// undeclared grant, duplicate ID, or cap breach refuses
    /// the whole state. Session rules start empty.
    pub fn from_state(state: &str) -> Result<Self, String> {
        if state.len() > MAX_REGISTRY_STATE_BYTES {
            return Err(format!(
                "registry state of {} bytes exceeds the {MAX_REGISTRY_STATE_BYTES} cap",
                state.len()
            ));
        }
        let mut reader = StateReader {
            bytes: state.as_bytes(),
            pos: 0,
        };
        let header = reader.line()?;
        if header != "CRABBY-EXTENSION-REGISTRY 1" {
            return Err(format!("unrecognized registry state header: {header}"));
        }
        let count = reader.count(MAX_INSTALLED_EXTENSIONS, "extension count")?;
        let mut registry = ExtensionRegistry::new();
        for _ in 0..count {
            let id = reader.field()?.to_string();
            if !is_valid_extension_id(&id) {
                return Err(format!(
                    "registry state carries invalid extension ID \"{id}\""
                ));
            }
            if registry.extensions.contains_key(&id) {
                return Err(format!("registry state repeats extension ID {id}"));
            }
            let format = match reader.field()? {
                "crx3" => PackageFormat::Crx3,
                "crx2" => PackageFormat::Crx2,
                "zip" => PackageFormat::Zip,
                other => {
                    return Err(format!(
                        "unknown package format \"{other}\" in registry state"
                    ))
                }
            };
            let signature = parse_signature(reader.field()?)?;
            if matches!(
                signature,
                SignatureStatus::Invalid | SignatureStatus::LegacyCrx2Unverified
            ) {
                return Err(format!(
                    "registry state carries a non-installable signature for {id}"
                ));
            }
            let source = InstallSource::from_code(reader.field()?)
                .ok_or("unknown install source in registry state")?;
            let enabled = reader.flag()?;
            let installed_at_ms = reader.u64()?;
            let updated_at_ms = reader.u64()?;
            let manifest_json = reader.field()?.to_string();
            let manifest_report = parse_manifest(&manifest_json);
            if !manifest_report.is_valid() {
                return Err(format!("registry state manifest for {id} is invalid"));
            }
            let manifest = manifest_report
                .manifest
                .ok_or_else(|| format!("registry state manifest for {id} could not be built"))?;
            let mut resolved = Vec::new();
            for _ in 0..3 {
                if reader.flag()? {
                    resolved.push(Some(reader.field()?.to_string()));
                } else {
                    resolved.push(None);
                }
            }
            let perm_count = reader.count(1024, "granted permission count")?;
            let mut granted_permissions = BTreeSet::new();
            for _ in 0..perm_count {
                let name = reader.field()?.to_string();
                let declared = manifest.permissions.iter().any(|p| p.name == name)
                    || manifest.optional_permissions.iter().any(|p| p.name == name);
                if !declared {
                    return Err(format!(
                        "registry state grants undeclared permission \"{name}\" to {id}"
                    ));
                }
                granted_permissions.insert(name);
            }
            let host_count = reader.count(4096, "granted host pattern count")?;
            let mut granted_host_patterns = Vec::new();
            for _ in 0..host_count {
                let raw = reader.field()?.to_string();
                let declared = manifest
                    .host_permissions
                    .iter()
                    .chain(manifest.optional_host_permissions.iter())
                    .chain(
                        manifest
                            .content_scripts
                            .iter()
                            .flat_map(|s| s.matches.iter()),
                    )
                    .any(|p| p.raw == raw);
                if !declared {
                    return Err(format!(
                        "registry state grants undeclared host pattern \"{raw}\" to {id}"
                    ));
                }
                let pattern = parse_match_pattern(&raw)
                    .map_err(|e| format!("registry state host pattern \"{raw}\": {e}"))?;
                if !granted_host_patterns
                    .iter()
                    .any(|p: &MatchPattern| p.raw == raw)
                {
                    granted_host_patterns.push(pattern);
                }
            }
            let file_count = reader.count(20_000, "file count")?;
            let mut files = Vec::new();
            for _ in 0..file_count {
                let path = reader.field()?.to_string();
                let size = reader.usize()?;
                let sha256_hex = reader.field()?.to_string();
                if path.is_empty()
                    || path.starts_with('/')
                    || path.contains('\\')
                    || path.split('/').any(|seg| seg == ".." || seg.is_empty())
                {
                    return Err(format!("registry state file path refused: {path}"));
                }
                if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("registry state file hash refused for {path}"));
                }
                files.push(InstalledFile {
                    path,
                    size,
                    sha256_hex,
                });
            }
            let ruleset_count = reader.count(MAX_STATIC_RULESETS, "static ruleset count")?;
            let mut static_rulesets = Vec::new();
            for _ in 0..ruleset_count {
                let ruleset_id = reader.field()?.to_string();
                let path = reader.field()?.to_string();
                let ruleset_enabled = reader.flag()?;
                let source_json = reader.field()?.to_string();
                if static_rulesets
                    .iter()
                    .any(|r: &InstalledRuleset| r.id == ruleset_id)
                {
                    return Err(format!(
                        "registry state repeats ruleset \"{ruleset_id}\" for {id}"
                    ));
                }
                let report = parse_ruleset(&source_json);
                if !report.is_valid() {
                    return Err(format!(
                        "registry state ruleset \"{ruleset_id}\" for {id} is invalid"
                    ));
                }
                if report.ruleset.rules.len() > MAX_RULES {
                    return Err(format!(
                        "registry state ruleset \"{ruleset_id}\" exceeds the rule cap"
                    ));
                }
                let index = report.ruleset.compile_index();
                static_rulesets.push(InstalledRuleset {
                    id: ruleset_id,
                    path,
                    enabled: ruleset_enabled,
                    rules: report.ruleset,
                    source_json,
                    index,
                });
            }
            if static_rulesets.iter().filter(|r| r.enabled).count() > MAX_ENABLED_STATIC_RULESETS {
                return Err(format!("registry state enables too many rulesets for {id}"));
            }
            let dynamic_json_text = reader.field()?.to_string();
            let dynamic_report = parse_ruleset(&dynamic_json_text);
            if !dynamic_report.is_valid() {
                return Err(format!("registry state dynamic rules for {id} are invalid"));
            }
            if dynamic_report.ruleset.rules.len() > MAX_DYNAMIC_RULES {
                return Err(format!(
                    "registry state dynamic rules for {id} exceed the cap"
                ));
            }
            let (dynamic_json, _) = parse_json_capped(
                &dynamic_json_text,
                crate::declarative_net::MAX_RULESET_JSON_NODES,
            )
            .map_err(|e| format!("registry state dynamic rules for {id}: {e}"))?;
            let dynamic_rule_json = match dynamic_json {
                Json::Arr(elements) => elements,
                _ => {
                    return Err(format!(
                        "registry state dynamic rules for {id} are not an array"
                    ))
                }
            };
            if dynamic_rule_json.len() != dynamic_report.ruleset.rules.len() {
                return Err(format!(
                    "registry state dynamic rule count mismatch for {id}"
                ));
            }
            let dynamic_rules = dynamic_report.ruleset.rules;
            let dynamic_index = CompiledRuleIndex::compile(&dynamic_rules);
            let mut resolved = resolved.into_iter();
            registry.extensions.insert(
                id.clone(),
                InstalledExtension {
                    id,
                    manifest,
                    resolved_name: resolved.next().flatten(),
                    resolved_short_name: resolved.next().flatten(),
                    resolved_description: resolved.next().flatten(),
                    format,
                    signature,
                    source,
                    enabled,
                    installed_at_ms,
                    updated_at_ms,
                    granted_permissions,
                    granted_host_patterns,
                    static_rulesets,
                    dynamic_rules,
                    session_rules: Vec::new(),
                    dynamic_index,
                    session_index: CompiledRuleIndex::default(),
                    files,
                    manifest_json,
                    dynamic_rule_json,
                    session_rule_json: Vec::new(),
                },
            );
        }
        if reader.pos != reader.bytes.len() {
            return Err("registry state has trailing bytes".into());
        }
        let enabled_total: usize = registry
            .extensions
            .values()
            .map(|e| e.enabled_static_rule_count())
            .sum();
        if enabled_total > MAX_ENABLED_STATIC_RULES_TOTAL {
            return Err("registry state exceeds the enabled static rule cap".into());
        }
        Ok(registry)
    }
}

fn parse_signature(text: &str) -> Result<SignatureStatus, String> {
    Ok(match text {
        "legacy-verified" => SignatureStatus::LegacyCrx2Verified,
        "legacy-unverified" => SignatureStatus::LegacyCrx2Unverified,
        "unsigned" => SignatureStatus::Unsigned,
        "invalid" => SignatureStatus::Invalid,
        other => {
            let mut parts = other.split(':');
            if parts.next() != Some("verified") {
                return Err(format!(
                    "unknown signature state \"{other}\" in registry state"
                ));
            }
            let rsa: usize = parts
                .next()
                .and_then(|p| p.parse().ok())
                .ok_or("malformed verified signature state")?;
            let ecdsa: usize = parts
                .next()
                .and_then(|p| p.parse().ok())
                .ok_or("malformed verified signature state")?;
            if parts.next().is_some() || rsa + ecdsa == 0 {
                return Err("malformed verified signature state".into());
            }
            SignatureStatus::Verified {
                rsa_proofs: rsa,
                ecdsa_proofs: ecdsa,
            }
        }
    })
}

struct StateReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("registry state is truncated".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "registry state is not UTF-8".to_string())?;
        self.pos += 1;
        Ok(text)
    }
    fn field(&mut self) -> Result<&'a str, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "registry state field length is not a number".to_string())?;
        if len > MAX_REGISTRY_STATE_BYTES {
            return Err("registry state field exceeds the cap".into());
        }
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end < self.bytes.len())
            .ok_or("registry state is truncated")?;
        if self.bytes[end] != b'\n' {
            return Err("registry state field is not newline-terminated".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..end])
            .map_err(|_| "registry state field is not UTF-8".to_string())?;
        self.pos = end + 1;
        Ok(text)
    }
    fn count(&mut self, cap: usize, what: &str) -> Result<usize, String> {
        let value: usize = self
            .field()?
            .parse()
            .map_err(|_| format!("registry state {what} is not a number"))?;
        if value > cap {
            return Err(format!(
                "registry state {what} {value} exceeds the cap {cap}"
            ));
        }
        Ok(value)
    }
    fn usize(&mut self) -> Result<usize, String> {
        self.field()?
            .parse()
            .map_err(|_| "registry state number is malformed".to_string())
    }
    fn u64(&mut self) -> Result<u64, String> {
        self.field()?
            .parse()
            .map_err(|_| "registry state timestamp is malformed".to_string())
    }
    fn flag(&mut self) -> Result<bool, String> {
        match self.field()? {
            "1" => Ok(true),
            "0" => Ok(false),
            other => Err(format!("registry state flag \"{other}\" is not 0/1")),
        }
    }
}

/// Serialize the strict-parser JSON value back to JSON text
/// (dynamic-rule persistence). Depth is bounded by the parser
/// cap that produced the value.
fn json_to_string(value: &Json) -> String {
    fn write(value: &Json, out: &mut String, depth: usize) {
        if depth > MAX_JSON_DEPTH + 2 {
            out.push_str("null");
            return;
        }
        match value {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Num(raw) => out.push_str(raw),
            Json::Str(text) => write_json_string(text, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(item, out, depth + 1);
                }
                out.push(']');
            }
            Json::Obj(pairs) => {
                out.push('{');
                for (i, (key, item)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    write(item, out, depth + 1);
                }
                out.push('}');
            }
        }
    }
    fn write_json_string(text: &str, out: &mut String) {
        out.push('"');
        for ch in text.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0c}' => out.push_str("\\f"),
                ch if (ch as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", ch as u32));
                }
                ch => out.push(ch),
            }
        }
        out.push('"');
    }
    let mut out = String::new();
    write(value, &mut out, 0);
    out
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_package::{inspect_package, unpacked_extension_id};
    use crate::gzip::crc32;
    use crate::url::parse_absolute;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let crc = crc32(data);
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0800u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0x21u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// Manifest with a DNR ruleset, content script, optional
    /// permission/host, and a web-accessible resource.
    fn manifest(name: &str, version: &str, permissions: &str, host_permissions: &str) -> String {
        format!(
            r#"{{"manifest_version":3,"name":"{name}","version":"{version}",
            "permissions":[{permissions}],
            "host_permissions":[{host_permissions}],
            "optional_permissions":["tabs","declarativeNetRequestFeedback"],
            "optional_host_permissions":["https://*.example.org/*"],
            "content_scripts":[{{"matches":["https://example.com/*"],"js":["content.js"],"run_at":"document_idle"}}],
            "web_accessible_resources":[{{"resources":["public/*.png"],"matches":["https://example.com/*"]}}],
            "declarative_net_request":{{"rule_resources":[
              {{"id":"ruleset_1","enabled":true,"path":"rules.json"}},
              {{"id":"ruleset_2","enabled":false,"path":"rules2.json"}}]}}}}"#
        )
    }

    fn package(manifest_json: &str, rules: &str, rules2: &str) -> PackageReport {
        let zip = build_zip(&[
            ("manifest.json", manifest_json.as_bytes()),
            ("content.js", b"// content"),
            ("rules.json", rules.as_bytes()),
            ("rules2.json", rules2.as_bytes()),
            ("public/logo.png", b"png"),
            ("blocked.html", b"<p>blocked</p>"),
        ]);
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "fixture package must be installable: {:?}",
            report.diagnostics
        );
        report
    }

    fn consent() -> InstallConsent {
        InstallConsent {
            granted: true,
            allow_unsigned: true,
            ..InstallConsent::default()
        }
    }

    fn install(
        registry: &mut ExtensionRegistry,
        report: &PackageReport,
        path: &str,
    ) -> InstallOutcome {
        let id = unpacked_extension_id(path);
        registry
            .install(report, Some(&id), &consent(), 1_000)
            .expect("install")
    }

    fn request(url: &str) -> RequestContext {
        RequestContext {
            url: parse_absolute(url).expect("url"),
            initiator_host: Some("example.com".into()),
            resource_type: ResourceType::Script,
            method: "GET".into(),
            tab_id: Some(7),
            allow_all_requests_active: false,
        }
    }

    const BLOCK_ADS: &str = r#"[{"id":1,"priority":1,"action":{"type":"block"},
        "condition":{"urlFilter":"||ads.example.com/"}}]"#;
    const EMPTY: &str = "[]";

    #[test]
    fn install_requires_consent_unsigned_opt_in_and_identity() {
        let report = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            BLOCK_ADS,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = unpacked_extension_id("/ext/blocker");
        // No consent at all.
        assert!(registry
            .install(&report, Some(&id), &InstallConsent::default(), 0)
            .unwrap_err()
            .contains("consent"));
        // Consent but no unsigned opt-in.
        assert!(registry
            .install(&report, Some(&id), &InstallConsent::granted(), 0)
            .unwrap_err()
            .contains("allow_unsigned"));
        // No identity assigned for a keyless zip.
        assert!(registry
            .install(&report, None, &consent(), 0)
            .unwrap_err()
            .contains("no identity"));
        // Invalid assigned ID.
        assert!(registry
            .install(&report, Some("not-an-id"), &consent(), 0)
            .unwrap_err()
            .contains("not a valid extension ID"));
        // Undeclared optional grant named in consent.
        let mut bad = consent();
        bad.granted_optional_permissions.push("history".into());
        assert!(registry
            .install(&report, Some(&id), &bad, 0)
            .unwrap_err()
            .contains("not declared optional"));
        assert!(registry.is_empty(), "failed installs install nothing");
        let outcome = install(&mut registry, &report, "/ext/blocker");
        assert_eq!(outcome.extension_id, id);
        assert_eq!(outcome.replaced_version, None);
        assert_eq!(outcome.enabled_rulesets, 1);
        assert_eq!(outcome.static_rule_count, 1);
        let ext = registry.get(&id).unwrap();
        assert_eq!(ext.source, InstallSource::UnpackedDev);
        assert!(ext.has_permission("declarativeNetRequest"));
        assert!(
            !ext.has_permission("tabs"),
            "optional not granted by default"
        );
    }

    #[test]
    fn static_rules_evaluate_and_runtime_queries_answer() {
        let report = package(
            &manifest(
                "Blocker",
                "1.0",
                r#""declarativeNetRequest""#,
                r#""https://example.com/*""#,
            ),
            BLOCK_ADS,
            r#"[{"id":9,"action":{"type":"block"},"condition":{"urlFilter":"||tracker.example.net/"}}]"#,
        );
        let mut registry = ExtensionRegistry::new();
        let outcome = install(&mut registry, &report, "/ext/blocker");
        let id = outcome.extension_id;

        let decision = registry.evaluate(&request("https://ads.example.com/banner.js"), 10);
        assert_eq!(decision.decision, Decision::Block { rule_id: 1 });
        assert_eq!(decision.extension_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            decision.source,
            Some(RuleSource::Static {
                ruleset_id: "ruleset_1".into()
            })
        );
        // Disabled ruleset_2 does not act.
        let decision = registry.evaluate(&request("https://tracker.example.net/t.js"), 11);
        assert_eq!(decision.decision, Decision::NoMatch);
        // Enabling it makes it act; unknown IDs refuse atomically.
        assert!(registry
            .update_enabled_rulesets(&id, &["nope"], &[])
            .is_err());
        let enabled = registry
            .update_enabled_rulesets(&id, &["ruleset_2"], &[])
            .unwrap();
        assert_eq!(enabled, vec!["ruleset_1", "ruleset_2"]);
        let decision = registry.evaluate(&request("https://tracker.example.net/t.js"), 12);
        assert_eq!(decision.decision, Decision::Block { rule_id: 9 });

        // Content scripts, web-accessible resources, extension URLs.
        let page = parse_absolute("https://example.com/page").unwrap();
        let scripts = registry.content_scripts_for(&page);
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].js, vec!["content.js"]);
        assert!(registry.is_web_accessible(&id, "public/logo.png", Some(&page)));
        let other = parse_absolute("https://other.example/page").unwrap();
        assert!(!registry.is_web_accessible(&id, "public/logo.png", Some(&other)));
        assert!(!registry.is_web_accessible(&id, "../secret", Some(&page)));
        assert_eq!(
            registry.extension_url(&id, "blocked.html").as_deref(),
            Some(format!("chrome-extension://{id}/blocked.html").as_str())
        );
        let resolved = registry
            .resolve_extension_url(&format!("chrome-extension://{id}/blocked.html"))
            .unwrap();
        assert!(resolved.exists);
        assert!(registry
            .resolve_extension_url(&format!("chrome-extension://{id}/../etc/passwd"))
            .is_err());
        assert!(registry
            .resolve_extension_url("https://example.com/")
            .is_err());

        let summaries = registry.summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name, "Blocker");
        assert_eq!(summaries[0].static_rules, 2);
    }

    #[test]
    fn redirect_and_modify_headers_need_host_access() {
        let rules = r#"[
          {"id":1,"priority":2,"action":{"type":"redirect","redirect":{"extensionPath":"/blocked.html"}},
           "condition":{"urlFilter":"||ads.example.org/"}},
          {"id":2,"priority":1,"action":{"type":"block"},
           "condition":{"urlFilter":"||ads.example.org/"}}]"#;
        let report = package(
            &manifest("Redirector", "1.0", r#""declarativeNetRequest""#, ""),
            rules,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/redirector").extension_id;
        // No host access to ads.example.org: redirect is inert
        // (and reported suppressed), the block rule wins.
        let decision = registry.evaluate(&request("https://ads.example.org/x.js"), 10);
        assert_eq!(decision.decision, Decision::Block { rule_id: 2 });
        assert_eq!(decision.suppressed.len(), 1);
        assert_eq!(decision.suppressed[0].rule_id, 1);
        assert!(decision.suppressed[0].reason.contains("host access"));
        // Grant the declared optional host pattern: redirect wins.
        registry
            .grant_optional_host_pattern(&id, "https://*.example.org/*")
            .unwrap();
        let decision = registry.evaluate(&request("https://ads.example.org/x.js"), 11);
        assert_eq!(
            decision.decision,
            Decision::Redirect {
                rule_id: 1,
                target: crate::declarative_net::RedirectTarget::ExtensionPath(
                    "/blocked.html".into()
                ),
            }
        );
        // Revoking restores the block.
        registry
            .revoke_host_pattern(&id, "https://*.example.org/*")
            .unwrap();
        let decision = registry.evaluate(&request("https://ads.example.org/x.js"), 12);
        assert_eq!(decision.decision, Decision::Block { rule_id: 2 });
    }

    #[test]
    fn with_host_access_only_and_no_permission_are_inert_elsewhere() {
        let host_only = package(
            &manifest(
                "HostOnly",
                "1.0",
                r#""declarativeNetRequestWithHostAccess""#,
                r#""https://example.com/*""#,
            ),
            BLOCK_ADS,
            EMPTY,
        );
        let no_perm = package(&manifest("NoPerm", "1.0", "", ""), BLOCK_ADS, EMPTY);
        let mut registry = ExtensionRegistry::new();
        install(&mut registry, &host_only, "/ext/hostonly");
        // ads.example.com is outside the granted host pattern
        // (content-script match is example.com only): inert.
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 10);
        assert_eq!(decision.decision, Decision::NoMatch);
        assert_eq!(decision.suppressed.len(), 1);

        let mut registry = ExtensionRegistry::new();
        install(&mut registry, &no_perm, "/ext/noperm");
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 10);
        assert_eq!(decision.decision, Decision::NoMatch);
        assert!(decision.suppressed[0]
            .reason
            .contains("no declarativeNetRequest permission"));
        // Dynamic rules also refuse without the permission.
        let id = unpacked_extension_id("/ext/noperm");
        assert!(registry
            .update_dynamic_rules(&id, BLOCK_ADS, &[])
            .unwrap_err()
            .contains("does not hold"));
    }

    #[test]
    fn cross_extension_precedence_and_header_merge() {
        let blocker = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            r#"[{"id":1,"priority":1,"action":{"type":"block"},
                "condition":{"urlFilter":"||ads.example.com/"}},
               {"id":2,"priority":1,"action":{"type":"modifyHeaders",
                 "requestHeaders":[{"header":"x-a","operation":"set","value":"1"}]},
                "condition":{"urlFilter":"||cdn.example.com/"}}]"#,
            EMPTY,
        );
        let allower = package(
            &manifest(
                "Allower",
                "1.0",
                r#""declarativeNetRequest""#,
                r#""https://cdn.example.com/*""#,
            ),
            r#"[{"id":1,"priority":1,"action":{"type":"allow"},
                "condition":{"urlFilter":"||ads.example.com/good.js"}},
               {"id":2,"priority":5,"action":{"type":"modifyHeaders",
                 "responseHeaders":[{"header":"x-b","operation":"set","value":"2"}]},
                "condition":{"urlFilter":"||cdn.example.com/"}}]"#,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        install(&mut registry, &blocker, "/ext/blocker");
        install(&mut registry, &allower, "/ext/allower");
        // Equal priority: allow beats block across extensions.
        let decision = registry.evaluate(&request("https://ads.example.com/good.js"), 10);
        assert_eq!(decision.decision, Decision::Allow { rule_id: 1 });
        assert_eq!(decision.matched.len(), 2);
        // Block still applies where the allow does not match.
        let decision = registry.evaluate(&request("https://ads.example.com/bad.js"), 11);
        assert_eq!(decision.decision, Decision::Block { rule_id: 1 });
        // modifyHeaders merges across extensions, highest
        // priority first. The blocker lacks host access to
        // cdn.example.com, so only the allower's op merges and
        // the blocker's rule is reported suppressed.
        let decision = registry.evaluate(&request("https://cdn.example.com/lib.js"), 12);
        match &decision.decision {
            Decision::ModifyHeaders {
                rule_ids,
                request: req_ops,
                response: resp_ops,
            } => {
                assert_eq!(rule_ids, &vec![2]);
                assert!(req_ops.is_empty());
                assert_eq!(resp_ops.len(), 1);
                assert_eq!(resp_ops[0].header, "x-b");
            }
            other => panic!("expected modifyHeaders, got {other:?}"),
        }
        assert_eq!(decision.suppressed.len(), 1);
    }

    #[test]
    fn dynamic_and_session_updates_are_atomic() {
        let report = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            EMPTY,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/blocker").extension_id;
        assert_eq!(
            registry.update_dynamic_rules(&id, BLOCK_ADS, &[]).unwrap(),
            1
        );
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 10);
        assert_eq!(decision.decision, Decision::Block { rule_id: 1 });
        assert_eq!(decision.source, Some(RuleSource::Dynamic));
        // Duplicate ID refuses, pool unchanged.
        assert!(registry
            .update_dynamic_rules(&id, BLOCK_ADS, &[])
            .unwrap_err()
            .contains("duplicate"));
        // Unknown removal refuses, pool unchanged.
        assert!(registry
            .update_dynamic_rules(&id, "[]", &[99])
            .unwrap_err()
            .contains("no rule with ID 99"));
        // Invalid rule refuses the whole batch.
        assert!(registry
            .update_dynamic_rules(
                &id,
                r#"[{"id":2,"action":{"type":"bogus"},"condition":{}}]"#,
                &[]
            )
            .is_err());
        assert_eq!(registry.get(&id).unwrap().dynamic_rules.len(), 1);
        // Remove + add in one atomic update; session pool is
        // independent.
        assert_eq!(
            registry
                .update_dynamic_rules(
                    &id,
                    r#"[{"id":5,"action":{"type":"block"},"condition":{"urlFilter":"||pop.example.com/"}}]"#,
                    &[1]
                )
                .unwrap(),
            1
        );
        assert_eq!(
            registry
                .update_session_rules(
                    &id,
                    r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||sess.example.com/"}}]"#,
                    &[]
                )
                .unwrap(),
            1
        );
        let decision = registry.evaluate(&request("https://sess.example.com/a.js"), 11);
        assert_eq!(decision.source, Some(RuleSource::Session));
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 12);
        assert_eq!(decision.decision, Decision::NoMatch);
    }

    #[test]
    fn update_preserves_state_and_refuses_downgrade() {
        let v1 = package(
            &manifest(
                "Blocker",
                "1.0",
                r#""declarativeNetRequest""#,
                r#""https://example.com/*""#,
            ),
            BLOCK_ADS,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &v1, "/ext/blocker").extension_id;
        registry.grant_optional_permission(&id, "tabs").unwrap();
        registry
            .update_dynamic_rules(
                &id,
                r#"[{"id":7,"action":{"type":"block"},"condition":{"urlFilter":"||pop.example.com/"}}]"#,
                &[],
            )
            .unwrap();
        registry
            .update_enabled_rulesets(&id, &["ruleset_2"], &[])
            .unwrap();
        registry
            .revoke_host_pattern(&id, "https://example.com/*")
            .unwrap();

        // v2 adds a permission and host pattern: named in
        // warnings; dynamic rules, optional grant, ruleset
        // enablement, and the host revocation all survive.
        let v2 = package(
            &manifest(
                "Blocker",
                "2.0",
                r#""declarativeNetRequest","storage""#,
                r#""https://example.com/*","https://news.example.com/*""#,
            ),
            BLOCK_ADS,
            EMPTY,
        );
        let outcome = registry.install(&v2, Some(&id), &consent(), 2_000).unwrap();
        assert_eq!(outcome.replaced_version.as_deref(), Some("1.0"));
        assert!(outcome
            .warnings
            .iter()
            .any(|w| w.contains("adds permission \"storage\"")));
        assert!(outcome
            .warnings
            .iter()
            .any(|w| w.contains("adds host access")));
        let ext = registry.get(&id).unwrap();
        assert!(ext.has_permission("tabs"), "optional grant preserved");
        assert!(ext.has_permission("storage"));
        assert_eq!(ext.dynamic_rules.len(), 1, "dynamic rules preserved");
        assert!(
            ext.static_rulesets[1].enabled,
            "ruleset enablement preserved"
        );
        assert!(
            !ext.granted_host_patterns
                .iter()
                .any(|p| p.raw == "https://example.com/*"),
            "revoked host stays revoked"
        );
        assert_eq!(ext.installed_at_ms, 1_000);
        assert_eq!(ext.updated_at_ms, 2_000);

        // Downgrade refuses without explicit consent.
        assert!(registry
            .install(&v1, Some(&id), &consent(), 3_000)
            .unwrap_err()
            .contains("downgrade"));
        let mut downgrade = consent();
        downgrade.allow_downgrade = true;
        assert!(registry.install(&v1, Some(&id), &downgrade, 3_000).is_ok());
    }

    #[test]
    fn allow_all_requests_frame_grant_lifecycle() {
        let rules = r#"[
          {"id":1,"priority":2,"action":{"type":"allowAllRequests"},
           "condition":{"urlFilter":"||example.com/","resourceTypes":["main_frame","sub_frame"]}},
          {"id":2,"priority":1,"action":{"type":"block"},
           "condition":{"urlFilter":"||ads.example.com/"}}]"#;
        let report = package(
            &manifest("Allower", "1.0", r#""declarativeNetRequest""#, ""),
            rules,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        install(&mut registry, &report, "/ext/allower");
        let mut frame = request("https://example.com/");
        frame.resource_type = ResourceType::MainFrame;
        let decision = registry.evaluate(&frame, 10);
        assert_eq!(decision.decision, Decision::AllowAllRequests { rule_id: 1 });
        // Subresource in the same tab is allowed by the grant.
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 11);
        assert_eq!(decision.decision, Decision::Allow { rule_id: 1 });
        // Another tab is not.
        let mut other_tab = request("https://ads.example.com/a.js");
        other_tab.tab_id = Some(8);
        let decision = registry.evaluate(&other_tab, 12);
        assert_eq!(decision.decision, Decision::Block { rule_id: 2 });
        // A new main-frame navigation clears the grant; this
        // frame does not re-grant (different host), so the
        // subresource blocks again.
        let mut nav = request("https://elsewhere.example/");
        nav.resource_type = ResourceType::MainFrame;
        registry.evaluate(&nav, 13);
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 14);
        assert_eq!(decision.decision, Decision::Block { rule_id: 2 });
    }

    #[test]
    fn matched_rules_feedback_is_permission_gated() {
        let report = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            BLOCK_ADS,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/blocker").extension_id;
        registry.evaluate(&request("https://ads.example.com/a.js"), 100);
        assert!(registry
            .matched_rules(&id, None, 0)
            .unwrap_err()
            .contains("declarativeNetRequestFeedback"));
        registry
            .grant_optional_permission(&id, "declarativeNetRequestFeedback")
            .unwrap();
        let records = registry.matched_rules(&id, Some(7), 0).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rule_id, 1);
        assert_eq!(records[0].action, "block");
        assert!(registry.matched_rules(&id, Some(8), 0).unwrap().is_empty());
        assert!(registry.matched_rules(&id, None, 200).unwrap().is_empty());
    }

    #[test]
    fn optional_grants_and_disable_uninstall() {
        let report = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            BLOCK_ADS,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/blocker").extension_id;
        assert!(registry.grant_optional_permission(&id, "history").is_err());
        registry.grant_optional_permission(&id, "tabs").unwrap();
        assert!(registry.get(&id).unwrap().has_permission("tabs"));
        assert!(registry
            .revoke_optional_permission(&id, "declarativeNetRequest")
            .unwrap_err()
            .contains("required"));
        registry.revoke_optional_permission(&id, "tabs").unwrap();
        assert!(!registry.get(&id).unwrap().has_permission("tabs"));

        registry.set_enabled(&id, false).unwrap();
        let decision = registry.evaluate(&request("https://ads.example.com/a.js"), 10);
        assert_eq!(decision.decision, Decision::NoMatch);
        assert!(registry
            .content_scripts_for(&parse_absolute("https://example.com/").unwrap())
            .is_empty());
        registry.set_enabled(&id, true).unwrap();
        let summary = registry.uninstall(&id).unwrap();
        assert_eq!(summary.name, "Blocker");
        assert!(registry.is_empty());
        assert!(registry.uninstall(&id).is_err());
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let report = package(
            &manifest(
                "Blocker",
                "1.0",
                r#""declarativeNetRequest""#,
                r#""https://example.com/*""#,
            ),
            BLOCK_ADS,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/blocker").extension_id;
        registry.grant_optional_permission(&id, "tabs").unwrap();
        registry
            .update_dynamic_rules(
                &id,
                r#"[{"id":7,"action":{"type":"block"},"condition":{"urlFilter":"||pop.example.com/"}}]"#,
                &[],
            )
            .unwrap();
        registry
            .update_session_rules(
                &id,
                r#"[{"id":8,"action":{"type":"block"},"condition":{"urlFilter":"||sess.example.com/"}}]"#,
                &[],
            )
            .unwrap();
        registry.set_enabled(&id, false).unwrap();

        let state = registry.save_state();
        let mut restored = ExtensionRegistry::from_state(&state).unwrap();
        let ext = restored.get(&id).unwrap();
        assert!(!ext.enabled);
        assert!(ext.has_permission("tabs"));
        assert_eq!(ext.dynamic_rules.len(), 1, "dynamic rules persist");
        assert_eq!(ext.session_rules.len(), 0, "session rules do not persist");
        assert_eq!(ext.static_rulesets.len(), 2);
        assert_eq!(ext.files.len(), 6);
        restored.set_enabled(&id, true).unwrap();
        let decision = restored.evaluate(&request("https://pop.example.com/a.js"), 10);
        assert_eq!(decision.decision, Decision::Block { rule_id: 7 });

        // Tamper cases refuse the whole state.
        assert!(ExtensionRegistry::from_state("nonsense").is_err());
        assert!(ExtensionRegistry::from_state(&format!("{state}trailing")).is_err());
        let tampered = state.replace("tabs", "history");
        assert!(
            ExtensionRegistry::from_state(&tampered).is_err(),
            "undeclared grant in state must refuse"
        );
        // Truncation/mutation never panics.
        for cut in (0..state.len()).step_by(37) {
            let _ = ExtensionRegistry::from_state(&state[..cut]);
        }
        let mut bytes = state.clone().into_bytes();
        for i in (0..bytes.len()).step_by(53) {
            bytes[i] ^= 0x5a;
            let mutated = String::from_utf8_lossy(&bytes);
            let _ = ExtensionRegistry::from_state(&mutated);
            bytes[i] ^= 0x5a;
        }
    }

    #[test]
    fn missing_redirect_target_warns_at_install() {
        let rules = r#"[{"id":1,"action":{"type":"redirect","redirect":{"extensionPath":"/nope.html"}},
            "condition":{"urlFilter":"||ads.example.com/"}}]"#;
        let report = package(
            &manifest(
                "Redirector",
                "1.0",
                r#""declarativeNetRequest""#,
                r#""https://ads.example.com/*""#,
            ),
            rules,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let outcome = install(&mut registry, &report, "/ext/redirector");
        assert!(outcome
            .warnings
            .iter()
            .any(|w| w.contains("not in the package")));
    }

    #[test]
    fn evaluation_uses_compiled_index_and_refreshes_on_mutation() {
        // 2,000 domain-bucketed static rules plus five
        // host-access-starved redirects on one host: evaluation
        // must find the one matching block, report the five
        // suppressed redirects in rule order, and never let the
        // index narrow away a rule mutated in behind it.
        let mut rules = String::from("[");
        for i in 0..2_000u32 {
            if i > 0 {
                rules.push(',');
            }
            rules.push_str(&format!(
                r#"{{"id":{},"action":{{"type":"block"}},"condition":{{"requestDomains":["ads{i}.example.com"]}}}}"#,
                i + 1
            ));
        }
        for i in 0..5u32 {
            rules.push_str(&format!(
                r#",{{"id":{},"priority":2,"action":{{"type":"redirect","redirect":{{"url":"https://example.com/blocked"}}}},"condition":{{"urlFilter":"||ads7.example.com/"}}}}"#,
                3001 + i
            ));
        }
        rules.push(']');
        let report = package(
            &manifest("Blocker", "1.0", r#""declarativeNetRequest""#, ""),
            &rules,
            EMPTY,
        );
        let mut registry = ExtensionRegistry::new();
        let id = install(&mut registry, &report, "/ext/blocker").extension_id;

        let stats = registry.rule_index_stats();
        assert_eq!(stats.rules, 2_005);
        assert_eq!(stats.domain_indexed, 2_000);
        assert_eq!(stats.literal_indexed, 5);
        assert_eq!(stats.always_checked, 0);

        let decision = registry.evaluate(&request("https://ads7.example.com/x.js"), 10);
        assert_eq!(decision.decision, Decision::Block { rule_id: 8 });
        assert_eq!(
            decision
                .suppressed
                .iter()
                .map(|s| s.rule_id)
                .collect::<Vec<_>>(),
            vec![3001, 3002, 3003, 3004, 3005],
            "suppressed order is rule order through the index"
        );
        let decision = registry.evaluate(&request("https://clean.example.org/x.js"), 11);
        assert_eq!(decision.decision, Decision::NoMatch);
        assert!(decision.suppressed.is_empty());

        // Dynamic pool through the index, then a rule pushed
        // directly into the public pool behind its index.
        registry
            .update_dynamic_rules(
                &id,
                r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||dyn.example.com/"}}]"#,
                &[],
            )
            .unwrap();
        let decision = registry.evaluate(&request("https://dyn.example.com/x.js"), 12);
        assert_eq!(decision.decision, Decision::Block { rule_id: 1 });
        assert_eq!(decision.source, Some(RuleSource::Dynamic));
        {
            let ext = registry.extensions.get_mut(&id).unwrap();
            ext.dynamic_rules.push(Rule {
                id: 2,
                priority: 1,
                action: RuleAction::Block,
                condition: crate::declarative_net::RuleCondition {
                    request_domains: vec!["sneaky.example.com".into()],
                    ..crate::declarative_net::RuleCondition::default()
                },
            });
            // And a static rule's filter rewritten in place.
            ext.static_rulesets[0].rules.rules[0]
                .condition
                .request_domains = vec!["moved.example.com".into()];
        }
        let decision = registry.evaluate(&request("https://sneaky.example.com/x.js"), 13);
        assert_eq!(decision.decision, Decision::Block { rule_id: 2 });
        let decision = registry.evaluate(&request("https://moved.example.com/x.js"), 14);
        assert_eq!(decision.decision, Decision::Block { rule_id: 1 });
        let decision = registry.evaluate(&request("https://ads0.example.com/x.js"), 15);
        assert_eq!(decision.decision, Decision::NoMatch);
        // Stats refresh too: the pushed rule is counted.
        assert_eq!(registry.rule_index_stats().rules, 2_007);
    }
}
