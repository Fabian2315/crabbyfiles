//! Extension install / consent / management flow model: the
//! layer between an inspected package
//! ([`crate::extension_package`]) and the installed-extension
//! registry ([`crate::extension_registry`]) that decides what
//! the user is shown before anything is installed, what needs a
//! separate explicit acknowledgement, and how management
//! actions (enable, disable, uninstall) are gated.
//!
//! The registry install API takes a raw consent decision from
//! its caller; this module is that caller made explicit. A
//! shell renders an [`InstallProposal`] (identity, source and
//! vetting, the manifest consent inventory ordered by risk,
//! required vs optional permissions and host patterns, the
//! capability inventory, package diagnostics, and -- on update
//! -- the escalation diff against the installed extension),
//! collects the user's decision, and hands it back. Consent is
//! bound to a fingerprint of the exact package (identity,
//! version, manifest surface, and every entry's path, size, and
//! SHA-256), is single-use, and expires: a swapped or mutated
//! package cannot reuse consent given for another one, and a
//! decision naming acknowledgements or optional grants the
//! proposal did not offer is refused whole.
//!
//! Acknowledgements are separate from the accept decision
//! itself. A fresh install always needs an explicit accept; on
//! top of that, unsigned/unpacked sources, a version
//! downgrade, a vetting downgrade, permission or host-access
//! escalation on update, all-urls access, unknown permissions,
//! critical permissions, chrome URL overrides, a devtools
//! page, and externally-connectable exposure each require
//! their own named acknowledgement, so a shell cannot collapse
//! them into one generic "Install" click. An update with no
//! escalation, no downgrade, and no vetting drop needs no
//! acknowledgement and is marked silent-update-eligible; the
//! shell may still show it.
//!
//! Enterprise policy is evaluated here, not in the registry:
//! a blocklist (with reasons), an optional allowlist,
//! force-installed IDs (which the user may not disable or
//! uninstall, and whose install acknowledgements are waived
//! because the decision was the administrator's, recorded in
//! the audit log), whether unsigned sideloading is permitted
//! at all, and developer mode, without which unpacked loads
//! are blocked. Management plans name their blockers and, for
//! uninstall, the data-cleanup steps the shell must perform
//! beside the registry removal (per-extension storage areas,
//! dynamic/session rules, matched-rule history, unpacked
//! files, and shell-owned per-extension state such as alarms
//! and action state) so nothing is silently orphaned.
//!
//! Honest scope: this is the flow/decision model a shell UI
//! renders. No GUI prompt is drawn here, no package is
//! fetched, and no extension code executes; the registry
//! install runs only after this model issues consent, through
//! the registry's existing consent-gated API. Pending
//! proposals are session-only (consent never survives a
//! restart); policy, developer mode, and the bounded audit
//! log persist in a bounded state format re-validated whole
//! on load. Caps below are labeled subset limits.

use std::collections::{BTreeMap, BTreeSet};

use crate::downloads::sha256_hex;
use crate::extension_package::{is_valid_extension_id, PackageReport, SignatureStatus};
use crate::extension_registry::{
    ExtensionRegistry, InstallConsent, InstallOutcome, InstallSource, InstalledExtension,
};
use crate::extensions::{Background, ExtensionManifest, HostAccess, Risk, Severity};

/// Pending proposals held at once (labeled subset cap).
pub const MAX_PENDING_PROPOSALS: usize = 32;
/// Audit entries retained (ring; oldest drop, drops counted).
pub const MAX_INSTALL_AUDIT_ENTRIES: usize = 1_000;
/// How long a proposal stays decidable (labeled subset choice;
/// consent prompts should not sit actionable indefinitely).
pub const PROPOSAL_TTL_MS: u64 = 10 * 60 * 1_000;
/// IDs in one policy list (blocklist/allowlist/force-installed).
pub const MAX_POLICY_IDS: usize = 1_024;
/// Persisted install-flow state accepted by
/// [`ExtensionInstallFlow::from_state`].
pub const MAX_INSTALL_STATE_BYTES: usize = 4 * 1024 * 1024;
/// Longest policy reason / audit detail retained, in chars.
pub const MAX_INSTALL_TEXT_CHARS: usize = 512;

// ---------------------------------------------------------------- channel / policy

/// How the package reached the browser. Declared by the shell;
/// validated against the package signature and policy, so a
/// sideload cannot dress itself as a store install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallChannel {
    /// Verified package from a store/update service.
    Store,
    /// User-opened package file (CRX or zip) from disk/download.
    SideloadFile,
    /// Unpacked directory loaded in developer mode.
    UnpackedDev,
    /// Administrator force-install.
    EnterprisePolicy,
    /// Update check offer for an already-installed extension.
    UpdateCheck,
}

impl InstallChannel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::SideloadFile => "sideloaded file",
            Self::UnpackedDev => "unpacked (developer mode)",
            Self::EnterprisePolicy => "enterprise policy",
            Self::UpdateCheck => "update check",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::SideloadFile => "sideload-file",
            Self::UnpackedDev => "unpacked-dev",
            Self::EnterprisePolicy => "enterprise-policy",
            Self::UpdateCheck => "update-check",
        }
    }
}

/// Administrator policy over extension installs. Defaults are
/// the consumer posture: sideloading allowed with explicit
/// acknowledgement, developer mode off, no lists.
#[derive(Clone, Debug)]
pub struct ExtensionPolicy {
    pub developer_mode: bool,
    pub allow_unsigned_sideload: bool,
    /// IDs that may never install or stay enabled, with the
    /// reason shown to the user.
    pub blocked: BTreeMap<String, String>,
    /// When present, only these IDs may install.
    pub allowlist: Option<BTreeSet<String>>,
    /// IDs an administrator force-installed: the user may not
    /// disable or uninstall them.
    pub force_installed: BTreeSet<String>,
}

impl Default for ExtensionPolicy {
    fn default() -> Self {
        Self {
            developer_mode: false,
            allow_unsigned_sideload: true,
            blocked: BTreeMap::new(),
            allowlist: None,
            force_installed: BTreeSet::new(),
        }
    }
}

impl ExtensionPolicy {
    fn validate(&self) -> Result<(), String> {
        for (name, len) in [
            ("blocklist", self.blocked.len()),
            ("allowlist", self.allowlist.as_ref().map_or(0, |s| s.len())),
            ("force-installed list", self.force_installed.len()),
        ] {
            if len > MAX_POLICY_IDS {
                return Err(format!(
                    "policy {name} holds {len} IDs, over the {MAX_POLICY_IDS} cap"
                ));
            }
        }
        let ids = self
            .blocked
            .keys()
            .chain(self.allowlist.iter().flat_map(|s| s.iter()))
            .chain(self.force_installed.iter());
        for id in ids {
            if !is_valid_extension_id(id) {
                return Err(format!("policy names invalid extension ID \"{id}\""));
            }
        }
        for reason in self.blocked.values() {
            if reason.chars().count() > MAX_INSTALL_TEXT_CHARS {
                return Err("policy block reason is over the text cap".into());
            }
        }
        // An ID cannot be both force-installed and blocked; the
        // contradiction is refused rather than resolved silently.
        for id in &self.force_installed {
            if self.blocked.contains_key(id) {
                return Err(format!(
                    "policy both force-installs and blocks extension {id}"
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- proposal

/// One acknowledgement the user must give separately from the
/// accept decision. Named, never a generic "I understand".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AckKind {
    UnsignedSource,
    UnpackedDev,
    VersionDowngrade,
    VettingDowngrade,
    PermissionEscalation,
    HostEscalation,
    AllUrlsAccess,
    UnknownPermission,
    CriticalPermission,
    ChromeUrlOverride,
    DevtoolsPage,
    ExternallyConnectable,
}

impl AckKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::UnsignedSource => "unsigned package",
            Self::UnpackedDev => "unpacked developer-mode extension",
            Self::VersionDowngrade => "version downgrade",
            Self::VettingDowngrade => "weaker package vetting than the installed copy",
            Self::PermissionEscalation => "new permissions on update",
            Self::HostEscalation => "wider site access on update",
            Self::AllUrlsAccess => "access to all websites",
            Self::UnknownPermission => "unrecognized permission",
            Self::CriticalPermission => "critical-risk permission",
            Self::ChromeUrlOverride => "replaces a built-in browser page",
            Self::DevtoolsPage => "adds a developer-tools panel",
            Self::ExternallyConnectable => "websites can message this extension",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::UnsignedSource => "unsigned-source",
            Self::UnpackedDev => "unpacked-dev",
            Self::VersionDowngrade => "version-downgrade",
            Self::VettingDowngrade => "vetting-downgrade",
            Self::PermissionEscalation => "permission-escalation",
            Self::HostEscalation => "host-escalation",
            Self::AllUrlsAccess => "all-urls-access",
            Self::UnknownPermission => "unknown-permission",
            Self::CriticalPermission => "critical-permission",
            Self::ChromeUrlOverride => "chrome-url-override",
            Self::DevtoolsPage => "devtools-page",
            Self::ExternallyConnectable => "externally-connectable",
        }
    }
}

/// One line of the consent prompt, widest/highest-risk first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentItem {
    pub risk: Risk,
    pub title: String,
    pub detail: String,
    /// The acknowledgement this line demands, when any.
    pub ack: Option<AckKind>,
}

/// An optional permission/host pattern the user may grant at
/// install time. Ungranted optionals stay ungranted; they can
/// be granted later through the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionalChoice {
    pub name: String,
    pub is_host_pattern: bool,
    pub risk: Risk,
    pub description: String,
}

/// What an update changes versus the installed copy. Empty
/// escalation fields mean the update asks for nothing new.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscalationDiff {
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub added_host_patterns: Vec<String>,
    pub removed_host_patterns: Vec<String>,
    pub host_access_before: Option<HostAccess>,
    pub host_access_after: Option<HostAccess>,
    pub added_content_script_matches: Vec<String>,
    pub new_chrome_url_overrides: Vec<String>,
    pub gained_devtools_page: bool,
    pub gained_background: bool,
}

impl EscalationDiff {
    pub fn escalates_permissions(&self) -> bool {
        !self.added_permissions.is_empty()
    }
    pub fn escalates_hosts(&self) -> bool {
        !self.added_host_patterns.is_empty()
            || !self.added_content_script_matches.is_empty()
            || matches!(
                (self.host_access_before, self.host_access_after),
                (Some(before), Some(after)) if after > before
            )
    }
    pub fn is_empty(&self) -> bool {
        !self.escalates_permissions()
            && !self.escalates_hosts()
            && self.new_chrome_url_overrides.is_empty()
            && !self.gained_devtools_page
            && !self.gained_background
    }
}

/// Capability inventory shown beside the consent lines: what
/// surfaces the extension declares, whether or not a runtime
/// hosts them yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityInventory {
    pub background: Option<String>,
    pub content_scripts: usize,
    pub action: Option<String>,
    pub options_page: Option<String>,
    pub devtools_page: Option<String>,
    pub chrome_url_overrides: Vec<String>,
    pub omnibox_keyword: Option<String>,
    pub commands: Vec<String>,
    pub web_accessible_resources: usize,
    pub declarative_rulesets: usize,
    pub sandbox_pages: usize,
    pub externally_connectable_patterns: usize,
    pub unknown_manifest_keys: Vec<String>,
}

/// A decidable install/update proposal. The shell renders it;
/// [`ExtensionInstallFlow::decide`] consumes it exactly once.
#[derive(Clone, Debug)]
pub struct InstallProposal {
    /// Consent-binding fingerprint of the exact package.
    pub fingerprint: String,
    pub extension_id: String,
    pub name: String,
    pub description: Option<String>,
    pub version: String,
    /// Installed version being replaced, on update/reinstall.
    pub replacing_version: Option<String>,
    pub channel: InstallChannel,
    pub source: InstallSource,
    pub manifest_version: u8,
    pub max_risk: Risk,
    pub host_access: HostAccess,
    /// Consent lines, highest risk first.
    pub items: Vec<ConsentItem>,
    /// Acknowledgements the accept decision must name.
    pub required_acks: BTreeSet<AckKind>,
    pub optional_choices: Vec<OptionalChoice>,
    pub capabilities: CapabilityInventory,
    pub escalation: EscalationDiff,
    /// Package/manifest warnings, shown but not blocking.
    pub warnings: Vec<String>,
    /// Why this proposal cannot be accepted at all (policy,
    /// channel/signature mismatch, not installable). Empty
    /// means decidable.
    pub blockers: Vec<String>,
    /// Update asking for nothing new: no acknowledgement is
    /// required and the shell may apply it without a prompt.
    pub silent_update_eligible: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

impl InstallProposal {
    pub fn is_decidable(&self) -> bool {
        self.blockers.is_empty()
    }
}

/// The user's decision on one proposal.
#[derive(Clone, Debug, Default)]
pub struct InstallDecision {
    pub accept: bool,
    pub acknowledged: BTreeSet<AckKind>,
    pub granted_optional_permissions: Vec<String>,
    pub granted_optional_host_patterns: Vec<String>,
}

/// What a decided proposal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionOutcome {
    Installed(InstallOutcome),
    Cancelled { extension_id: String },
}

// ---------------------------------------------------------------- audit

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditEvent {
    Proposed,
    Installed,
    Cancelled,
    Expired,
    Refused,
    Enabled,
    Disabled,
    Uninstalled,
    PolicyChanged,
    DeveloperModeChanged,
}

impl AuditEvent {
    pub fn label(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Installed => "installed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Refused => "refused",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Uninstalled => "uninstalled",
            Self::PolicyChanged => "policy-changed",
            Self::DeveloperModeChanged => "developer-mode-changed",
        }
    }
    fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "proposed" => Self::Proposed,
            "installed" => Self::Installed,
            "cancelled" => Self::Cancelled,
            "expired" => Self::Expired,
            "refused" => Self::Refused,
            "enabled" => Self::Enabled,
            "disabled" => Self::Disabled,
            "uninstalled" => Self::Uninstalled,
            "policy-changed" => Self::PolicyChanged,
            "developer-mode-changed" => Self::DeveloperModeChanged,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_ms: u64,
    pub event: AuditEvent,
    pub extension_id: Option<String>,
    pub detail: String,
}

// ---------------------------------------------------------------- management

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagementAction {
    Enable,
    Disable,
    Uninstall,
}

/// One data-cleanup step the shell performs beside an
/// uninstall, so per-extension state is never orphaned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupStep {
    /// Registry entry, grants, rules, matched-rule history.
    RegistryEntry,
    /// Per-extension storage areas (local/sync/session).
    ExtensionStorage,
    /// Unpacked package files on disk.
    PackageFiles,
    /// Shell-owned per-extension state (alarms, action state,
    /// listeners, ports) held outside the registry.
    ShellState,
    /// Background/content contexts, once a runtime hosts them.
    RunningContexts,
}

impl CleanupStep {
    pub fn label(self) -> &'static str {
        match self {
            Self::RegistryEntry => "registry entry, grants, rules and matched-rule history",
            Self::ExtensionStorage => "per-extension storage (local, sync and session areas)",
            Self::PackageFiles => "unpacked package files",
            Self::ShellState => "shell state (alarms, action state, listeners, ports)",
            Self::RunningContexts => "running extension contexts",
        }
    }
}

/// A gated management decision for one installed extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementPlan {
    pub extension_id: String,
    pub name: String,
    pub action: ManagementAction,
    /// Why the action cannot proceed (force-installed,
    /// blocklisted enable, already in that state, ...).
    pub blockers: Vec<String>,
    pub requires_confirmation: bool,
    /// Uninstall only: cleanup the shell must perform.
    pub cleanup: Vec<CleanupStep>,
    pub warnings: Vec<String>,
}

impl ManagementPlan {
    pub fn is_allowed(&self) -> bool {
        self.blockers.is_empty()
    }
}

// ---------------------------------------------------------------- flow

fn truncate_text(text: &str) -> String {
    if text.chars().count() <= MAX_INSTALL_TEXT_CHARS {
        return text.to_string();
    }
    text.chars().take(MAX_INSTALL_TEXT_CHARS).collect()
}

fn version_cmp(a: &[u16], b: &[u16]) -> std::cmp::Ordering {
    for i in 0..4 {
        match a
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&b.get(i).copied().unwrap_or(0))
        {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn vetting_rank(source: InstallSource) -> u8 {
    match source {
        InstallSource::VerifiedCrx => 3,
        InstallSource::LegacyCrx2 => 2,
        InstallSource::UnsignedSideload | InstallSource::UnpackedDev => 1,
    }
}

fn source_for(report: &PackageReport, assigned_id: Option<&str>) -> Option<InstallSource> {
    let package = report.package.as_ref()?;
    Some(match package.signature {
        SignatureStatus::Verified { .. } => InstallSource::VerifiedCrx,
        SignatureStatus::LegacyCrx2Verified => InstallSource::LegacyCrx2,
        SignatureStatus::Unsigned => {
            if assigned_id.is_some() && package.extension_id.is_none() {
                InstallSource::UnpackedDev
            } else {
                InstallSource::UnsignedSideload
            }
        }
        SignatureStatus::LegacyCrx2Unverified | SignatureStatus::Invalid => return None,
    })
}

/// Fingerprint binding consent to the exact package: identity,
/// channel, version, the full manifest consent surface, and
/// every entry's path/size/SHA-256, length-prefixed so field
/// boundaries cannot be smuggled.
fn package_fingerprint(
    report: &PackageReport,
    extension_id: &str,
    channel: InstallChannel,
) -> Option<String> {
    let package = report.package.as_ref()?;
    let manifest = package.manifest_report.manifest.as_ref()?;
    let mut material = Vec::new();
    let mut push = |bytes: &[u8]| {
        material.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        material.extend_from_slice(bytes);
    };
    push(extension_id.as_bytes());
    push(channel.code().as_bytes());
    push(package.format.label().as_bytes());
    push(manifest.name.as_bytes());
    push(manifest.version.as_bytes());
    push(&[manifest.manifest_version]);
    for permission in &manifest.permissions {
        push(b"perm");
        push(permission.name.as_bytes());
    }
    for permission in &manifest.optional_permissions {
        push(b"opt-perm");
        push(permission.name.as_bytes());
    }
    for pattern in &manifest.host_permissions {
        push(b"host");
        push(pattern.raw.as_bytes());
    }
    for pattern in &manifest.optional_host_permissions {
        push(b"opt-host");
        push(pattern.raw.as_bytes());
    }
    for script in &manifest.content_scripts {
        push(b"content-script");
        for pattern in &script.matches {
            push(pattern.raw.as_bytes());
        }
        for file in script.js.iter().chain(script.css.iter()) {
            push(file.as_bytes());
        }
    }
    let mut entries: Vec<_> = package.entries.iter().collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    for entry in entries {
        push(b"entry");
        push(entry.path.as_bytes());
        push(&(entry.bytes.len() as u64).to_le_bytes());
        push(&entry.sha256);
    }
    Some(sha256_hex(&material))
}

fn capabilities(manifest: &ExtensionManifest) -> CapabilityInventory {
    CapabilityInventory {
        background: manifest.background.as_ref().map(|b| match b {
            Background::ServiceWorker { path, module } => {
                format!(
                    "service worker {path}{}",
                    if *module { " (module)" } else { "" }
                )
            }
            Background::Scripts { paths, persistent } => format!(
                "{} background script(s){}",
                paths.len(),
                if *persistent { ", persistent" } else { "" }
            ),
            Background::Page { path, persistent } => format!(
                "background page {path}{}",
                if *persistent { ", persistent" } else { "" }
            ),
        }),
        content_scripts: manifest.content_scripts.len(),
        action: manifest.action.as_ref().map(|a| a.kind.clone()),
        options_page: manifest.options_page.clone(),
        devtools_page: manifest.devtools_page.clone(),
        chrome_url_overrides: manifest
            .chrome_url_overrides
            .iter()
            .map(|(k, v)| format!("{k} -> {v}"))
            .collect(),
        omnibox_keyword: manifest.omnibox_keyword.clone(),
        commands: manifest.commands.clone(),
        web_accessible_resources: manifest.web_accessible_resources.len(),
        declarative_rulesets: manifest.declarative_net_request_rulesets.len(),
        sandbox_pages: manifest.sandbox_pages.len(),
        externally_connectable_patterns: manifest.externally_connectable_matches.len(),
        unknown_manifest_keys: manifest.unknown_keys.clone(),
    }
}

fn escalation_diff(old: &InstalledExtension, new: &ExtensionManifest) -> EscalationDiff {
    let old_perms: BTreeSet<&str> = old
        .manifest
        .permissions
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    let new_perms: BTreeSet<&str> = new.permissions.iter().map(|p| p.name.as_str()).collect();
    let old_hosts: BTreeSet<&str> = old
        .manifest
        .host_permissions
        .iter()
        .map(|p| p.raw.as_str())
        .collect();
    let new_hosts: BTreeSet<&str> = new
        .host_permissions
        .iter()
        .map(|p| p.raw.as_str())
        .collect();
    let old_matches: BTreeSet<&str> = old
        .manifest
        .content_scripts
        .iter()
        .flat_map(|s| s.matches.iter().map(|p| p.raw.as_str()))
        .collect();
    let new_matches: BTreeSet<&str> = new
        .content_scripts
        .iter()
        .flat_map(|s| s.matches.iter().map(|p| p.raw.as_str()))
        .collect();
    let old_overrides: BTreeSet<&str> = old
        .manifest
        .chrome_url_overrides
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    EscalationDiff {
        added_permissions: new_perms
            .difference(&old_perms)
            .map(|s| s.to_string())
            .collect(),
        removed_permissions: old_perms
            .difference(&new_perms)
            .map(|s| s.to_string())
            .collect(),
        added_host_patterns: new_hosts
            .difference(&old_hosts)
            .map(|s| s.to_string())
            .collect(),
        removed_host_patterns: old_hosts
            .difference(&new_hosts)
            .map(|s| s.to_string())
            .collect(),
        host_access_before: Some(old.manifest.host_access()),
        host_access_after: Some(new.host_access()),
        added_content_script_matches: new_matches
            .difference(&old_matches)
            .map(|s| s.to_string())
            .collect(),
        new_chrome_url_overrides: new
            .chrome_url_overrides
            .iter()
            .filter(|(k, _)| !old_overrides.contains(k.as_str()))
            .map(|(k, v)| format!("{k} -> {v}"))
            .collect(),
        gained_devtools_page: old.manifest.devtools_page.is_none() && new.devtools_page.is_some(),
        gained_background: old.manifest.background.is_none() && new.background.is_some(),
    }
}

/// The install/consent/management flow: policy, pending
/// proposals, and the audit log. One per profile; the shell
/// owns rendering and the registry.
#[derive(Clone, Debug, Default)]
pub struct ExtensionInstallFlow {
    policy: ExtensionPolicy,
    pending: BTreeMap<String, InstallProposal>,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
    next_seq: u64,
    last_now_ms: u64,
}

impl ExtensionInstallFlow {
    pub fn new(policy: ExtensionPolicy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            policy,
            ..Self::default()
        })
    }

    pub fn policy(&self) -> &ExtensionPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: ExtensionPolicy, now_ms: u64) -> Result<(), String> {
        policy.validate()?;
        let dev_changed = policy.developer_mode != self.policy.developer_mode;
        self.policy = policy;
        // Pending proposals were judged under the old policy;
        // none may be decided under the new one.
        self.pending.clear();
        self.record(
            now_ms,
            AuditEvent::PolicyChanged,
            None,
            "policy replaced; pending proposals cleared",
        );
        if dev_changed {
            self.record(
                now_ms,
                AuditEvent::DeveloperModeChanged,
                None,
                if self.policy.developer_mode {
                    "developer mode on"
                } else {
                    "developer mode off"
                },
            );
        }
        Ok(())
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn record(&mut self, at_ms: u64, event: AuditEvent, id: Option<&str>, detail: &str) {
        self.next_seq += 1;
        if self.audit.len() >= MAX_INSTALL_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        self.audit.push(AuditEntry {
            seq: self.next_seq,
            at_ms,
            event,
            extension_id: id.map(str::to_string),
            detail: truncate_text(detail),
        });
    }

    fn check_clock(&mut self, now_ms: u64) -> Result<(), String> {
        if now_ms < self.last_now_ms {
            return Err(format!(
                "clock moved backwards ({now_ms} < {}); refusing to judge consent timing",
                self.last_now_ms
            ));
        }
        self.last_now_ms = now_ms;
        Ok(())
    }

    /// Build and register a proposal for one inspected package.
    /// Errors only when no proposal can be shown at all (no
    /// package/manifest/identity); policy and installability
    /// problems ride on the proposal as named blockers so the
    /// shell can show why.
    pub fn propose(
        &mut self,
        report: &PackageReport,
        assigned_id: Option<&str>,
        channel: InstallChannel,
        registry: &ExtensionRegistry,
        now_ms: u64,
    ) -> Result<InstallProposal, String> {
        self.check_clock(now_ms)?;
        self.expire(now_ms);
        let package = report
            .package
            .as_ref()
            .ok_or("cannot propose install: no package could be built")?;
        let manifest = package
            .manifest_report
            .manifest
            .as_ref()
            .ok_or("cannot propose install: no manifest could be built")?;
        let extension_id = match (&package.extension_id, assigned_id) {
            (Some(id), Some(assigned)) if id != assigned => {
                return Err(format!(
                    "cannot propose install: assigned ID {assigned} does not match package identity {id}"
                ));
            }
            (Some(id), _) => id.clone(),
            (None, Some(assigned)) => {
                if !is_valid_extension_id(assigned) {
                    return Err(format!(
                        "cannot propose install: assigned ID \"{assigned}\" is not a valid extension ID"
                    ));
                }
                assigned.to_string()
            }
            (None, None) => {
                return Err(
                    "cannot propose install: package carries no identity and no ID was assigned"
                        .into(),
                );
            }
        };
        let source = source_for(report, assigned_id)
            .ok_or("cannot propose install: package signature is not installable")?;
        let fingerprint = package_fingerprint(report, &extension_id, channel)
            .ok_or("cannot propose install: package cannot be fingerprinted")?;
        if self.pending.contains_key(&fingerprint) {
            return Err("an identical proposal is already pending".into());
        }
        if self.pending.len() >= MAX_PENDING_PROPOSALS {
            return Err(format!(
                "too many pending install proposals (cap {MAX_PENDING_PROPOSALS}); decide or cancel one first"
            ));
        }

        let existing = registry.get(&extension_id);
        let mut blockers: Vec<String> = Vec::new();
        if !report.is_installable() {
            let first = report
                .errors()
                .next()
                .map(|d| format!("{}: {}", d.path, d.message))
                .unwrap_or_else(|| "package is not installable".into());
            blockers.push(format!("package is not installable: {first}"));
        }
        // Channel/signature consistency.
        match channel {
            InstallChannel::Store if vetting_rank(source) < 2 => {
                blockers.push(
                    "store channel requires a verified package; this package is unsigned".into(),
                );
            }
            InstallChannel::UnpackedDev if source != InstallSource::UnpackedDev => {
                blockers.push("unpacked channel requires an unpacked directory package".into());
            }
            InstallChannel::UpdateCheck if existing.is_none() => {
                blockers
                    .push("update-check channel requires an already-installed extension".into());
            }
            InstallChannel::EnterprisePolicy
                if !self.policy.force_installed.contains(&extension_id) =>
            {
                blockers.push(
                    "enterprise channel requires the ID to be force-installed by policy".into(),
                );
            }
            _ => {}
        }
        if source == InstallSource::UnpackedDev && !self.policy.developer_mode {
            blockers.push("unpacked extensions require developer mode, which is off".into());
        }
        if source == InstallSource::UnsignedSideload && !self.policy.allow_unsigned_sideload {
            blockers.push("unsigned sideloading is disabled by policy".into());
        }
        if let Some(reason) = self.policy.blocked.get(&extension_id) {
            blockers.push(format!("blocked by policy: {reason}"));
        }
        if let Some(allowlist) = &self.policy.allowlist {
            if !allowlist.contains(&extension_id)
                && !self.policy.force_installed.contains(&extension_id)
            {
                blockers.push("extension is not on the policy allowlist".into());
            }
        }

        let escalation = existing
            .map(|old| escalation_diff(old, manifest))
            .unwrap_or_default();
        let downgrade = existing.is_some_and(|old| {
            version_cmp(&manifest.version_parts, &old.manifest.version_parts)
                == std::cmp::Ordering::Less
        });
        let vetting_downgrade =
            existing.is_some_and(|old| vetting_rank(source) < vetting_rank(old.source));

        let mut required_acks: BTreeSet<AckKind> = BTreeSet::new();
        let mut items: Vec<ConsentItem> = Vec::new();
        let mut item = |risk: Risk, title: String, detail: String, ack: Option<AckKind>| {
            if let Some(ack) = ack {
                required_acks.insert(ack);
            }
            items.push(ConsentItem {
                risk,
                title,
                detail,
                ack,
            });
        };
        // Standing-property acknowledgements fire on a fresh
        // install, and on update only when the property is
        // newly gained; an update that asks for nothing new
        // must not re-demand consent already given.
        let fresh = existing.is_none();
        let source_changed = existing.is_some_and(|old| old.source != source);
        let gained_all_urls =
            fresh || existing.is_some_and(|old| old.manifest.host_access() != HostAccess::AllUrls);
        let perm_is_new =
            |name: &str| fresh || escalation.added_permissions.iter().any(|n| n == name);
        match source {
            InstallSource::UnsignedSideload => item(
                Risk::High,
                "Unsigned package".into(),
                "No signature verifies who made this package or that it was not modified.".into(),
                (fresh || source_changed).then_some(AckKind::UnsignedSource),
            ),
            InstallSource::UnpackedDev => item(
                Risk::High,
                "Unpacked developer-mode extension".into(),
                "Loaded from a local directory; its code can change on disk without a new install prompt.".into(),
                (fresh || source_changed).then_some(AckKind::UnpackedDev),
            ),
            InstallSource::LegacyCrx2 => item(
                Risk::Medium,
                "Legacy CRX2 package".into(),
                "Signature verified under SHA-256; the format is legacy.".into(),
                None,
            ),
            InstallSource::VerifiedCrx => {}
        }
        if downgrade {
            item(
                Risk::High,
                "Version downgrade".into(),
                format!(
                    "Version {} is older than the installed {}.",
                    manifest.version,
                    existing.map(|o| o.manifest.version.as_str()).unwrap_or("?")
                ),
                Some(AckKind::VersionDowngrade),
            );
        }
        if vetting_downgrade {
            item(
                Risk::High,
                "Weaker vetting than the installed copy".into(),
                format!(
                    "Installed from {}; this package is {}.",
                    existing.map(|o| o.source.label()).unwrap_or("?"),
                    source.label()
                ),
                Some(AckKind::VettingDowngrade),
            );
        }
        if escalation.escalates_permissions() {
            item(
                Risk::High,
                "New permissions".into(),
                format!(
                    "This update adds: {}.",
                    escalation.added_permissions.join(", ")
                ),
                Some(AckKind::PermissionEscalation),
            );
        }
        if escalation.escalates_hosts() {
            let mut parts = escalation.added_host_patterns.clone();
            parts.extend(escalation.added_content_script_matches.iter().cloned());
            item(
                Risk::High,
                "Wider site access".into(),
                format!("This update adds access to: {}.", parts.join(", ")),
                Some(AckKind::HostEscalation),
            );
        }
        // Manifest consent inventory, widest/highest first.
        match manifest.host_access() {
            HostAccess::AllUrls => item(
                Risk::Critical,
                "Read and change all your data on all websites".into(),
                "Host access covers every site.".into(),
                gained_all_urls.then_some(AckKind::AllUrlsAccess),
            ),
            HostAccess::WildcardSubdomain => item(
                Risk::High,
                "Read and change your data on matching sites".into(),
                "Host patterns include subdomain wildcards.".into(),
                None,
            ),
            HostAccess::Specific => {
                let hosts: Vec<&str> = manifest
                    .host_permissions
                    .iter()
                    .map(|p| p.raw.as_str())
                    .collect();
                if !hosts.is_empty() {
                    item(
                        Risk::Medium,
                        "Read and change your data on named sites".into(),
                        hosts.join(", "),
                        None,
                    );
                }
            }
            HostAccess::None => {}
        }
        let mut permissions: Vec<_> = manifest.permissions.iter().collect();
        permissions.sort_by(|a, b| b.risk.cmp(&a.risk).then(a.name.cmp(&b.name)));
        for permission in permissions {
            if !permission.known {
                item(
                    Risk::High,
                    format!("Unrecognized permission \"{}\"", permission.name),
                    "This browser does not know what this permission allows.".into(),
                    perm_is_new(&permission.name).then_some(AckKind::UnknownPermission),
                );
            } else if permission.risk == Risk::Critical {
                item(
                    Risk::Critical,
                    permission.description.clone(),
                    format!("Permission: {}", permission.name),
                    perm_is_new(&permission.name).then_some(AckKind::CriticalPermission),
                );
            } else {
                item(
                    permission.risk,
                    permission.description.clone(),
                    format!("Permission: {}", permission.name),
                    None,
                );
            }
        }
        if !manifest.chrome_url_overrides.is_empty() {
            item(
                Risk::High,
                "Replaces a built-in browser page".into(),
                manifest
                    .chrome_url_overrides
                    .iter()
                    .map(|(k, v)| format!("{k} -> {v}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                (fresh || !escalation.new_chrome_url_overrides.is_empty())
                    .then_some(AckKind::ChromeUrlOverride),
            );
        }
        if let Some(page) = &manifest.devtools_page {
            item(
                Risk::Medium,
                "Adds a developer-tools panel".into(),
                page.clone(),
                (fresh || escalation.gained_devtools_page).then_some(AckKind::DevtoolsPage),
            );
        }
        if !manifest.externally_connectable_matches.is_empty() {
            item(
                Risk::Medium,
                "Websites can message this extension".into(),
                manifest
                    .externally_connectable_matches
                    .iter()
                    .map(|p| p.raw.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                (fresh
                    || existing
                        .is_some_and(|old| old.manifest.externally_connectable_matches.is_empty()))
                .then_some(AckKind::ExternallyConnectable),
            );
        }
        items.sort_by(|a, b| b.risk.cmp(&a.risk).then(a.title.cmp(&b.title)));

        let mut optional_choices: Vec<OptionalChoice> = manifest
            .optional_permissions
            .iter()
            .map(|p| OptionalChoice {
                name: p.name.clone(),
                is_host_pattern: false,
                risk: p.risk,
                description: if p.known {
                    p.description.clone()
                } else {
                    format!("Unrecognized permission \"{}\"", p.name)
                },
            })
            .collect();
        optional_choices.extend(manifest.optional_host_permissions.iter().map(|p| {
            OptionalChoice {
                name: p.raw.clone(),
                is_host_pattern: true,
                risk: if p.is_all_hosts() {
                    Risk::Critical
                } else {
                    Risk::Medium
                },
                description: format!("Access {}", p.raw),
            }
        }));

        let warnings: Vec<String> = report
            .diagnostics
            .iter()
            .chain(package.manifest_report.diagnostics.iter())
            .filter(|d| d.severity == Severity::Warning)
            .map(|d| truncate_text(&format!("{}: {}", d.path, d.message)))
            .collect();

        let silent_update_eligible = existing.is_some()
            && blockers.is_empty()
            && required_acks.is_empty()
            && escalation.is_empty()
            && !downgrade
            && !vetting_downgrade;

        // Enterprise force-install: the administrator decided;
        // user acknowledgements are waived and the waiver is
        // audited at decide time. Blockers still apply.
        if channel == InstallChannel::EnterprisePolicy {
            required_acks.clear();
            for it in &mut items {
                it.ack = None;
            }
        }

        let proposal = InstallProposal {
            fingerprint: fingerprint.clone(),
            extension_id: extension_id.clone(),
            name: package
                .resolved_name
                .clone()
                .unwrap_or_else(|| manifest.name.clone()),
            description: package
                .resolved_description
                .clone()
                .or_else(|| manifest.description.clone()),
            version: manifest.version.clone(),
            replacing_version: existing.map(|o| o.manifest.version.clone()),
            channel,
            source,
            manifest_version: manifest.manifest_version,
            max_risk: manifest.max_risk(),
            host_access: manifest.host_access(),
            items,
            required_acks,
            optional_choices,
            capabilities: capabilities(manifest),
            escalation,
            warnings,
            blockers,
            silent_update_eligible,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(PROPOSAL_TTL_MS),
        };
        self.pending.insert(fingerprint, proposal.clone());
        self.record(
            now_ms,
            AuditEvent::Proposed,
            Some(&extension_id),
            &format!(
                "{} {} via {} ({} acknowledgement(s), {} blocker(s))",
                proposal.name,
                proposal.version,
                channel.label(),
                proposal.required_acks.len(),
                proposal.blockers.len()
            ),
        );
        Ok(proposal)
    }

    /// Drop expired proposals, auditing each. Returns how many.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| now_ms > p.expires_at_ms)
            .map(|(fp, _)| fp.clone())
            .collect();
        for fp in &expired {
            if let Some(p) = self.pending.remove(fp) {
                self.record(
                    now_ms,
                    AuditEvent::Expired,
                    Some(&p.extension_id),
                    "proposal expired undecided",
                );
            }
        }
        expired.len()
    }

    /// Decide one pending proposal. The package is re-presented
    /// and re-fingerprinted: consent given for one package can
    /// never install another. A refused decision (missing
    /// acknowledgement, undeclared optional grant, blockers)
    /// leaves the proposal pending until expiry; a fingerprint
    /// mismatch cancels it outright. Accepting consumes the
    /// proposal exactly once and drives the registry install.
    pub fn decide(
        &mut self,
        fingerprint: &str,
        report: &PackageReport,
        assigned_id: Option<&str>,
        decision: &InstallDecision,
        registry: &mut ExtensionRegistry,
        now_ms: u64,
    ) -> Result<DecisionOutcome, String> {
        self.check_clock(now_ms)?;
        self.expire(now_ms);
        let proposal = self
            .pending
            .get(fingerprint)
            .cloned()
            .ok_or("no such pending proposal (unknown, decided, or expired)")?;
        if !decision.accept {
            self.pending.remove(fingerprint);
            self.record(
                now_ms,
                AuditEvent::Cancelled,
                Some(&proposal.extension_id),
                "user cancelled",
            );
            return Ok(DecisionOutcome::Cancelled {
                extension_id: proposal.extension_id,
            });
        }
        // Consent binding: the presented package must be the
        // proposed package, byte for byte in the fingerprint.
        match package_fingerprint(report, &proposal.extension_id, proposal.channel) {
            Some(fp) if fp == fingerprint => {}
            _ => {
                self.pending.remove(fingerprint);
                self.record(
                    now_ms,
                    AuditEvent::Refused,
                    Some(&proposal.extension_id),
                    "presented package does not match the consented proposal; proposal cancelled",
                );
                return Err(
                    "install refused: presented package does not match the consented proposal"
                        .into(),
                );
            }
        }
        if !proposal.blockers.is_empty() {
            self.record(
                now_ms,
                AuditEvent::Refused,
                Some(&proposal.extension_id),
                &proposal.blockers.join("; "),
            );
            return Err(format!("install refused: {}", proposal.blockers.join("; ")));
        }
        let missing: Vec<&str> = proposal
            .required_acks
            .difference(&decision.acknowledged)
            .map(|a| a.label())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "install refused: missing acknowledgement(s): {}",
                missing.join(", ")
            ));
        }
        let extra: Vec<&str> = decision
            .acknowledged
            .difference(&proposal.required_acks)
            .map(|a| a.code())
            .collect();
        if !extra.is_empty() {
            return Err(format!(
                "install refused: acknowledgement(s) not offered by this proposal: {}",
                extra.join(", ")
            ));
        }
        for name in &decision.granted_optional_permissions {
            if !proposal
                .optional_choices
                .iter()
                .any(|c| !c.is_host_pattern && &c.name == name)
            {
                return Err(format!(
                    "install refused: optional permission \"{name}\" was not offered by this proposal"
                ));
            }
        }
        for raw in &decision.granted_optional_host_patterns {
            if !proposal
                .optional_choices
                .iter()
                .any(|c| c.is_host_pattern && &c.name == raw)
            {
                return Err(format!(
                    "install refused: optional host pattern \"{raw}\" was not offered by this proposal"
                ));
            }
        }
        let consent = InstallConsent {
            granted: true,
            allow_unsigned: matches!(
                proposal.source,
                InstallSource::UnsignedSideload | InstallSource::UnpackedDev
            ),
            allow_downgrade: proposal.required_acks.contains(&AckKind::VersionDowngrade)
                || proposal.channel == InstallChannel::EnterprisePolicy,
            allow_signature_downgrade: proposal.required_acks.contains(&AckKind::VettingDowngrade)
                || proposal.channel == InstallChannel::EnterprisePolicy,
            granted_optional_permissions: decision.granted_optional_permissions.clone(),
            granted_optional_host_patterns: decision.granted_optional_host_patterns.clone(),
        };
        let outcome = registry.install(report, assigned_id, &consent, now_ms)?;
        self.pending.remove(fingerprint);
        self.record(
            now_ms,
            AuditEvent::Installed,
            Some(&proposal.extension_id),
            &format!(
                "{} {} via {}{}",
                proposal.name,
                proposal.version,
                proposal.channel.label(),
                if proposal.channel == InstallChannel::EnterprisePolicy {
                    " (acknowledgements waived by policy)"
                } else {
                    ""
                }
            ),
        );
        Ok(DecisionOutcome::Installed(outcome))
    }

    /// Cancel a pending proposal without a package present.
    pub fn cancel(&mut self, fingerprint: &str, now_ms: u64) -> Result<String, String> {
        self.check_clock(now_ms)?;
        self.expire(now_ms);
        let proposal = self
            .pending
            .remove(fingerprint)
            .ok_or("no such pending proposal (unknown, decided, or expired)")?;
        self.record(
            now_ms,
            AuditEvent::Cancelled,
            Some(&proposal.extension_id),
            "user cancelled",
        );
        Ok(proposal.extension_id)
    }

    // ------------------------------------------------------------ management

    /// Judge one management action without performing it.
    pub fn plan_management(
        &self,
        registry: &ExtensionRegistry,
        extension_id: &str,
        action: ManagementAction,
    ) -> Result<ManagementPlan, String> {
        let ext = registry
            .get(extension_id)
            .ok_or_else(|| format!("no installed extension with ID {extension_id}"))?;
        let mut blockers = Vec::new();
        let mut warnings = Vec::new();
        let forced = self.policy.force_installed.contains(extension_id);
        match action {
            ManagementAction::Enable => {
                if ext.enabled {
                    blockers.push("extension is already enabled".into());
                }
                if let Some(reason) = self.policy.blocked.get(extension_id) {
                    blockers.push(format!("blocked by policy: {reason}"));
                }
                if ext.source == InstallSource::UnpackedDev && !self.policy.developer_mode {
                    blockers
                        .push("unpacked extensions require developer mode, which is off".into());
                }
            }
            ManagementAction::Disable => {
                if !ext.enabled {
                    blockers.push("extension is already disabled".into());
                }
                if forced {
                    blockers
                        .push("installed by enterprise policy; the user cannot disable it".into());
                }
            }
            ManagementAction::Uninstall => {
                if forced {
                    blockers.push(
                        "installed by enterprise policy; the user cannot uninstall it".into(),
                    );
                }
                if ext.source == InstallSource::UnpackedDev {
                    warnings.push(
                        "unpacked extension: removing it does not delete the source directory"
                            .into(),
                    );
                }
            }
        }
        Ok(ManagementPlan {
            extension_id: extension_id.to_string(),
            name: ext.display_name().to_string(),
            action,
            blockers,
            requires_confirmation: action == ManagementAction::Uninstall,
            cleanup: if action == ManagementAction::Uninstall {
                vec![
                    CleanupStep::RunningContexts,
                    CleanupStep::ShellState,
                    CleanupStep::ExtensionStorage,
                    CleanupStep::PackageFiles,
                    CleanupStep::RegistryEntry,
                ]
            } else {
                Vec::new()
            },
            warnings,
        })
    }

    /// Perform a management action through its plan. Uninstall
    /// requires `confirmed`; the returned plan's cleanup steps
    /// are the shell's checklist beside the registry removal
    /// performed here.
    pub fn apply_management(
        &mut self,
        registry: &mut ExtensionRegistry,
        extension_id: &str,
        action: ManagementAction,
        confirmed: bool,
        now_ms: u64,
    ) -> Result<ManagementPlan, String> {
        self.check_clock(now_ms)?;
        let plan = self.plan_management(registry, extension_id, action)?;
        if !plan.blockers.is_empty() {
            self.record(
                now_ms,
                AuditEvent::Refused,
                Some(extension_id),
                &plan.blockers.join("; "),
            );
            return Err(plan.blockers.join("; "));
        }
        if plan.requires_confirmation && !confirmed {
            return Err("uninstall requires explicit confirmation".into());
        }
        match action {
            ManagementAction::Enable => {
                registry.set_enabled(extension_id, true)?;
                self.record(now_ms, AuditEvent::Enabled, Some(extension_id), &plan.name);
            }
            ManagementAction::Disable => {
                registry.set_enabled(extension_id, false)?;
                self.record(now_ms, AuditEvent::Disabled, Some(extension_id), &plan.name);
            }
            ManagementAction::Uninstall => {
                registry.uninstall(extension_id)?;
                self.record(
                    now_ms,
                    AuditEvent::Uninstalled,
                    Some(extension_id),
                    &plan.name,
                );
            }
        }
        Ok(plan)
    }

    /// Extensions policy says must not stay enabled (blocklisted,
    /// or unpacked while developer mode is off). The shell
    /// disables these at startup/policy change; force-installed
    /// extensions are never listed.
    pub fn must_disable(&self, registry: &ExtensionRegistry) -> Vec<(String, String)> {
        registry
            .summaries()
            .into_iter()
            .filter(|s| s.enabled && !self.policy.force_installed.contains(&s.id))
            .filter_map(|s| {
                if let Some(reason) = self.policy.blocked.get(&s.id) {
                    Some((s.id, format!("blocked by policy: {reason}")))
                } else if s.source == InstallSource::UnpackedDev && !self.policy.developer_mode {
                    Some((s.id, "developer mode is off".to_string()))
                } else {
                    None
                }
            })
            .collect()
    }

    // ------------------------------------------------------------ persistence

    /// Persist policy + audit. Pending proposals are
    /// session-only by design: consent never survives restart.
    pub fn save_state(&self) -> String {
        let mut out = String::from("crabby-extension-install-flow-v1\n");
        out.push_str(&format!(
            "developer-mode\t{}\nallow-unsigned-sideload\t{}\nnext-seq\t{}\naudit-dropped\t{}\n",
            u8::from(self.policy.developer_mode),
            u8::from(self.policy.allow_unsigned_sideload),
            self.next_seq,
            self.audit_dropped
        ));
        for (id, reason) in &self.policy.blocked {
            out.push_str(&format!("blocked\t{id}\t{}\n", escape(reason)));
        }
        if let Some(allowlist) = &self.policy.allowlist {
            out.push_str("allowlist-present\t1\n");
            for id in allowlist {
                out.push_str(&format!("allowlist\t{id}\n"));
            }
        }
        for id in &self.policy.force_installed {
            out.push_str(&format!("force-installed\t{id}\n"));
        }
        for entry in &self.audit {
            out.push_str(&format!(
                "audit\t{}\t{}\t{}\t{}\t{}\n",
                entry.seq,
                entry.at_ms,
                entry.event.label(),
                entry.extension_id.as_deref().unwrap_or("-"),
                escape(&entry.detail)
            ));
        }
        out
    }

    /// Restore policy + audit, re-validating the whole state:
    /// unknown lines, bad IDs, duplicate audit sequence numbers,
    /// caps, and trailing junk refuse the load whole.
    pub fn from_state(state: &str) -> Result<Self, String> {
        if state.len() > MAX_INSTALL_STATE_BYTES {
            return Err("install-flow state is over the size cap".into());
        }
        let mut lines = state.lines();
        if lines.next() != Some("crabby-extension-install-flow-v1") {
            return Err("install-flow state has an unknown header".into());
        }
        let mut flow = Self::default();
        let mut allowlist: Option<BTreeSet<String>> = None;
        let mut seen_seq: BTreeSet<u64> = BTreeSet::new();
        let mut last_seq = 0u64;
        for line in lines {
            if line.is_empty() {
                return Err("install-flow state has a blank line".into());
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["developer-mode", v] => flow.policy.developer_mode = parse_bool(v)?,
                ["allow-unsigned-sideload", v] => {
                    flow.policy.allow_unsigned_sideload = parse_bool(v)?
                }
                ["next-seq", v] => {
                    flow.next_seq = v.parse().map_err(|_| "bad next-seq in state")?;
                }
                ["audit-dropped", v] => {
                    flow.audit_dropped = v.parse().map_err(|_| "bad audit-dropped in state")?;
                }
                ["blocked", id, reason] => {
                    if !is_valid_extension_id(id) {
                        return Err(format!("state blocks invalid extension ID \"{id}\""));
                    }
                    let reason = unescape(reason)?;
                    if flow.policy.blocked.insert(id.to_string(), reason).is_some() {
                        return Err(format!("state blocks extension {id} twice"));
                    }
                }
                ["allowlist-present", "1"] => {
                    if allowlist.is_some() {
                        return Err("state repeats allowlist-present".into());
                    }
                    allowlist = Some(BTreeSet::new());
                }
                ["allowlist", id] => {
                    if !is_valid_extension_id(id) {
                        return Err(format!("state allowlists invalid extension ID \"{id}\""));
                    }
                    let set = allowlist
                        .as_mut()
                        .ok_or("state allowlist entry before allowlist-present")?;
                    if !set.insert(id.to_string()) {
                        return Err(format!("state allowlists extension {id} twice"));
                    }
                }
                ["force-installed", id] => {
                    if !is_valid_extension_id(id) {
                        return Err(format!(
                            "state force-installs invalid extension ID \"{id}\""
                        ));
                    }
                    if !flow.policy.force_installed.insert(id.to_string()) {
                        return Err(format!("state force-installs extension {id} twice"));
                    }
                }
                ["audit", seq, at, event, id, detail] => {
                    let seq: u64 = seq.parse().map_err(|_| "bad audit seq in state")?;
                    let at_ms: u64 = at.parse().map_err(|_| "bad audit time in state")?;
                    let event =
                        AuditEvent::from_label(event).ok_or("unknown audit event in state")?;
                    if seq == 0 || seq <= last_seq || !seen_seq.insert(seq) {
                        return Err("audit sequence numbers are not strictly increasing".into());
                    }
                    last_seq = seq;
                    let extension_id = if *id == "-" {
                        None
                    } else if is_valid_extension_id(id) {
                        Some(id.to_string())
                    } else {
                        return Err(format!("audit names invalid extension ID \"{id}\""));
                    };
                    let detail = unescape(detail)?;
                    if detail.chars().count() > MAX_INSTALL_TEXT_CHARS {
                        return Err("audit detail is over the text cap".into());
                    }
                    flow.audit.push(AuditEntry {
                        seq,
                        at_ms,
                        event,
                        extension_id,
                        detail,
                    });
                    if flow.audit.len() > MAX_INSTALL_AUDIT_ENTRIES {
                        return Err("audit log is over its cap".into());
                    }
                }
                _ => return Err(format!("unknown install-flow state line: {line:.60}")),
            }
        }
        flow.policy.allowlist = allowlist;
        flow.policy.validate()?;
        if flow.next_seq < last_seq {
            return Err("next-seq is behind the audit log".into());
        }
        Ok(flow)
    }
}

fn parse_bool(v: &str) -> Result<bool, String> {
    match v {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("bad boolean in state: \"{v}\"")),
    }
}

fn escape(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hex: String = chars.by_ref().take(2).collect();
            match hex.as_str() {
                "25" => out.push('%'),
                "09" => out.push('\t'),
                "0A" => out.push('\n'),
                "0D" => out.push('\r'),
                _ => return Err(format!("bad escape %{hex} in state")),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_package::{inspect_package, unpacked_extension_id};
    use crate::gzip::crc32;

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

    fn manifest(version: &str, permissions: &str, hosts: &str, extra: &str) -> String {
        format!(
            r#"{{"manifest_version":3,"name":"Fixture","version":"{version}",
            "permissions":[{permissions}],"host_permissions":[{hosts}],
            "optional_permissions":["tabs"],
            "optional_host_permissions":["https://*.example.org/*"]{extra}}}"#
        )
    }

    fn package(manifest_json: &str) -> PackageReport {
        let zip = build_zip(&[
            ("manifest.json", manifest_json.as_bytes()),
            ("content.js", b"// content"),
            ("options.html", b"<p>options</p>"),
            ("devtools.html", b"<p>devtools</p>"),
            ("newtab.html", b"<p>newtab</p>"),
        ]);
        let report = inspect_package(&zip);
        assert!(
            report.is_installable(),
            "fixture installable: {:?}",
            report.diagnostics
        );
        report
    }

    fn dev_flow() -> ExtensionInstallFlow {
        ExtensionInstallFlow::new(ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        })
        .unwrap()
    }

    fn accept_all(proposal: &InstallProposal) -> InstallDecision {
        InstallDecision {
            accept: true,
            acknowledged: proposal.required_acks.clone(),
            ..InstallDecision::default()
        }
    }

    fn install_fixture(
        flow: &mut ExtensionInstallFlow,
        registry: &mut ExtensionRegistry,
        report: &PackageReport,
        path: &str,
        now: u64,
    ) -> InstallProposal {
        let id = unpacked_extension_id(path);
        let proposal = flow
            .propose(
                report,
                Some(&id),
                InstallChannel::UnpackedDev,
                registry,
                now,
            )
            .unwrap();
        let decision = accept_all(&proposal);
        flow.decide(
            &proposal.fingerprint,
            report,
            Some(&id),
            &decision,
            registry,
            now + 1,
        )
        .unwrap();
        proposal
    }

    #[test]
    fn fresh_unpacked_proposal_names_every_acknowledgement() {
        let report = package(&manifest(
            "1.0",
            r#""storage","history","madeUpPermission""#,
            r#""<all_urls>""#,
            r#","chrome_url_overrides":{"newtab":"newtab.html"},"devtools_page":"devtools.html",
               "externally_connectable":{"matches":["https://example.com/*"]},
               "options_page":"options.html""#,
        ));
        let registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        assert!(proposal.is_decidable(), "{:?}", proposal.blockers);
        for ack in [
            AckKind::UnpackedDev,
            AckKind::AllUrlsAccess,
            AckKind::UnknownPermission,
            AckKind::CriticalPermission,
            AckKind::ChromeUrlOverride,
            AckKind::DevtoolsPage,
            AckKind::ExternallyConnectable,
        ] {
            assert!(proposal.required_acks.contains(&ack), "missing {ack:?}");
        }
        assert_eq!(proposal.max_risk, Risk::Critical);
        assert_eq!(proposal.host_access, HostAccess::AllUrls);
        assert_eq!(
            proposal.capabilities.devtools_page.as_deref(),
            Some("devtools.html")
        );
        assert_eq!(proposal.optional_choices.len(), 2);
        // Highest risk first.
        assert_eq!(proposal.items[0].risk, Risk::Critical);
        assert!(!proposal.silent_update_eligible);
    }

    #[test]
    fn accept_installs_once_and_missing_ack_refuses_without_consuming() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        // Accept with no acknowledgements: refused, still pending.
        let bare = InstallDecision {
            accept: true,
            ..InstallDecision::default()
        };
        let err = flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &bare,
                &mut registry,
                1_100,
            )
            .unwrap_err();
        assert!(err.contains("missing acknowledgement"), "{err}");
        assert!(registry.is_empty());
        assert_eq!(flow.pending_count(), 1);
        // Acknowledgement not offered: refused.
        let mut extra = accept_all(&proposal);
        extra.acknowledged.insert(AckKind::AllUrlsAccess);
        assert!(flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &extra,
                &mut registry,
                1_200
            )
            .unwrap_err()
            .contains("not offered"));
        // Full decision with an optional grant installs.
        let mut decision = accept_all(&proposal);
        decision.granted_optional_permissions.push("tabs".into());
        let outcome = flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &decision,
                &mut registry,
                1_300,
            )
            .unwrap();
        assert!(matches!(outcome, DecisionOutcome::Installed(_)));
        assert!(registry.get(&id).unwrap().has_permission("tabs"));
        // Single use: deciding again finds nothing.
        assert!(flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &decision,
                &mut registry,
                1_400
            )
            .unwrap_err()
            .contains("no such pending proposal"));
    }

    #[test]
    fn swapped_package_cannot_reuse_consent() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let swapped = package(&manifest("1.0", r#""storage","history""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        let decision = accept_all(&proposal);
        let err = flow
            .decide(
                &proposal.fingerprint,
                &swapped,
                Some(&id),
                &decision,
                &mut registry,
                1_100,
            )
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(registry.is_empty());
        assert_eq!(flow.pending_count(), 0, "mismatch cancels the proposal");
    }

    #[test]
    fn cancel_and_expiry_are_audited() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        assert_eq!(flow.cancel(&proposal.fingerprint, 1_100).unwrap(), id);
        let again = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_200,
            )
            .unwrap();
        assert_eq!(flow.expire(again.expires_at_ms + 1), 1);
        let events: Vec<_> = flow.audit().iter().map(|e| e.event).collect();
        assert_eq!(
            events,
            vec![
                AuditEvent::Proposed,
                AuditEvent::Cancelled,
                AuditEvent::Proposed,
                AuditEvent::Expired
            ]
        );
    }

    #[test]
    fn undeclared_optional_grants_refuse() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        let mut decision = accept_all(&proposal);
        decision.granted_optional_permissions.push("history".into());
        assert!(flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &decision,
                &mut registry,
                1_100
            )
            .unwrap_err()
            .contains("not offered"));
        let mut decision = accept_all(&proposal);
        decision
            .granted_optional_host_patterns
            .push("https://evil.example/*".into());
        assert!(flow
            .decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &decision,
                &mut registry,
                1_200
            )
            .unwrap_err()
            .contains("not offered"));
        assert!(registry.is_empty());
    }

    #[test]
    fn update_escalation_diff_requires_reconsent() {
        let v1 = package(&manifest(
            "1.0",
            r#""storage""#,
            r#""https://example.com/*""#,
            "",
        ));
        let v2 = package(&manifest(
            "2.0",
            r#""storage","bookmarks""#,
            r#""https://example.com/*","https://*.example.net/*""#,
            "",
        ));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        install_fixture(&mut flow, &mut registry, &v1, "/ext/fixture", 1_000);
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &v2,
                Some(&id),
                InstallChannel::UpdateCheck,
                &registry,
                2_000,
            )
            .unwrap();
        assert_eq!(proposal.replacing_version.as_deref(), Some("1.0"));
        assert_eq!(proposal.escalation.added_permissions, vec!["bookmarks"]);
        assert_eq!(
            proposal.escalation.added_host_patterns,
            vec!["https://*.example.net/*"]
        );
        assert!(proposal
            .required_acks
            .contains(&AckKind::PermissionEscalation));
        assert!(proposal.required_acks.contains(&AckKind::HostEscalation));
        assert!(!proposal.silent_update_eligible);
        // No-acknowledgement accept refuses; full accept updates.
        let bare = InstallDecision {
            accept: true,
            ..InstallDecision::default()
        };
        assert!(flow
            .decide(
                &proposal.fingerprint,
                &v2,
                Some(&id),
                &bare,
                &mut registry,
                2_100
            )
            .is_err());
        let decision = accept_all(&proposal);
        flow.decide(
            &proposal.fingerprint,
            &v2,
            Some(&id),
            &decision,
            &mut registry,
            2_200,
        )
        .unwrap();
        assert_eq!(registry.get(&id).unwrap().manifest.version, "2.0");
    }

    #[test]
    fn quiet_update_is_silent_eligible_and_downgrade_is_not() {
        let v1 = package(&manifest("1.0", r#""storage""#, "", ""));
        let v2 = package(&manifest("2.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        install_fixture(&mut flow, &mut registry, &v1, "/ext/fixture", 1_000);
        let id = unpacked_extension_id("/ext/fixture");
        let proposal = flow
            .propose(
                &v2,
                Some(&id),
                InstallChannel::UpdateCheck,
                &registry,
                2_000,
            )
            .unwrap();
        assert!(
            proposal.silent_update_eligible,
            "{:?}",
            proposal.required_acks
        );
        assert!(proposal.required_acks.is_empty());
        let bare = InstallDecision {
            accept: true,
            ..InstallDecision::default()
        };
        flow.decide(
            &proposal.fingerprint,
            &v2,
            Some(&id),
            &bare,
            &mut registry,
            2_100,
        )
        .unwrap();
        // Going back to 1.0 is a downgrade needing its ack.
        let back = flow
            .propose(
                &v1,
                Some(&id),
                InstallChannel::UpdateCheck,
                &registry,
                3_000,
            )
            .unwrap();
        assert!(back.required_acks.contains(&AckKind::VersionDowngrade));
        assert!(!back.silent_update_eligible);
        assert!(flow
            .decide(
                &back.fingerprint,
                &v1,
                Some(&id),
                &bare,
                &mut registry,
                3_100
            )
            .unwrap_err()
            .contains("missing acknowledgement"));
        let decision = accept_all(&back);
        flow.decide(
            &back.fingerprint,
            &v1,
            Some(&id),
            &decision,
            &mut registry,
            3_200,
        )
        .unwrap();
        assert_eq!(registry.get(&id).unwrap().manifest.version, "1.0");
    }

    #[test]
    fn policy_blockers_developer_mode_blocklist_allowlist_store_channel() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let registry = ExtensionRegistry::new();
        let id = unpacked_extension_id("/ext/fixture");
        // Developer mode off blocks unpacked.
        let mut flow = ExtensionInstallFlow::default();
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        assert!(proposal
            .blockers
            .iter()
            .any(|b| b.contains("developer mode")));
        // Store channel refuses an unsigned package.
        let proposal = flow
            .propose(&report, Some(&id), InstallChannel::Store, &registry, 1_100)
            .unwrap();
        assert!(proposal
            .blockers
            .iter()
            .any(|b| b.contains("store channel")));
        // Blocklist names its reason.
        let mut policy = ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        };
        policy.blocked.insert(id.clone(), "known malware".into());
        let mut flow = ExtensionInstallFlow::new(policy).unwrap();
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_200,
            )
            .unwrap();
        assert!(proposal
            .blockers
            .iter()
            .any(|b| b.contains("known malware")));
        // Allowlist excluding the ID blocks; including it passes.
        let mut policy = ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        };
        policy.allowlist = Some(BTreeSet::new());
        let mut flow = ExtensionInstallFlow::new(policy).unwrap();
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_300,
            )
            .unwrap();
        assert!(proposal.blockers.iter().any(|b| b.contains("allowlist")));
        // Contradictory policy refuses construction.
        let mut policy = ExtensionPolicy::default();
        policy.blocked.insert(id.clone(), "x".into());
        policy.force_installed.insert(id.clone());
        assert!(ExtensionInstallFlow::new(policy).is_err());
    }

    #[test]
    fn enterprise_force_install_waives_acks_and_locks_management() {
        let report = package(&manifest(
            "1.0",
            r#""storage","history""#,
            r#""<all_urls>""#,
            "",
        ));
        let mut registry = ExtensionRegistry::new();
        let id = unpacked_extension_id("/ext/fixture");
        let mut policy = ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        };
        policy.force_installed.insert(id.clone());
        let mut flow = ExtensionInstallFlow::new(policy).unwrap();
        let proposal = flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::EnterprisePolicy,
                &registry,
                1_000,
            )
            .unwrap();
        assert!(proposal.required_acks.is_empty(), "admin decided");
        assert!(proposal.is_decidable(), "{:?}", proposal.blockers);
        let bare = InstallDecision {
            accept: true,
            ..InstallDecision::default()
        };
        flow.decide(
            &proposal.fingerprint,
            &report,
            Some(&id),
            &bare,
            &mut registry,
            1_100,
        )
        .unwrap();
        assert!(flow
            .audit()
            .iter()
            .any(|e| e.detail.contains("waived by policy")));
        // User cannot disable or uninstall it.
        for action in [ManagementAction::Disable, ManagementAction::Uninstall] {
            let plan = flow.plan_management(&registry, &id, action).unwrap();
            assert!(!plan.is_allowed());
            assert!(flow
                .apply_management(&mut registry, &id, action, true, 1_200)
                .is_err());
        }
        assert!(registry.get(&id).unwrap().enabled);
    }

    #[test]
    fn management_disable_uninstall_confirmation_and_cleanup_plan() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        install_fixture(&mut flow, &mut registry, &report, "/ext/fixture", 1_000);
        let id = unpacked_extension_id("/ext/fixture");
        // Already enabled: enable plan blocked.
        assert!(!flow
            .plan_management(&registry, &id, ManagementAction::Enable)
            .unwrap()
            .is_allowed());
        flow.apply_management(&mut registry, &id, ManagementAction::Disable, false, 1_100)
            .unwrap();
        assert!(!registry.get(&id).unwrap().enabled);
        flow.apply_management(&mut registry, &id, ManagementAction::Enable, false, 1_200)
            .unwrap();
        // Uninstall needs confirmation and names cleanup.
        let plan = flow
            .plan_management(&registry, &id, ManagementAction::Uninstall)
            .unwrap();
        assert!(plan.requires_confirmation);
        assert_eq!(plan.cleanup.len(), 5);
        assert!(plan.warnings.iter().any(|w| w.contains("source directory")));
        assert!(flow
            .apply_management(
                &mut registry,
                &id,
                ManagementAction::Uninstall,
                false,
                1_300
            )
            .unwrap_err()
            .contains("confirmation"));
        flow.apply_management(&mut registry, &id, ManagementAction::Uninstall, true, 1_400)
            .unwrap();
        assert!(registry.is_empty());
        assert!(flow
            .plan_management(&registry, &id, ManagementAction::Disable)
            .is_err());
    }

    #[test]
    fn must_disable_lists_blocked_and_unpacked_without_dev_mode() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        install_fixture(&mut flow, &mut registry, &report, "/ext/fixture", 1_000);
        let id = unpacked_extension_id("/ext/fixture");
        assert!(flow.must_disable(&registry).is_empty());
        // Turning developer mode off lists it, and clears pending.
        flow.set_policy(ExtensionPolicy::default(), 1_100).unwrap();
        let listed = flow.must_disable(&registry);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, id);
        // Blocklist reason wins the listing.
        let mut policy = ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        };
        policy.blocked.insert(id.clone(), "compromised".into());
        flow.set_policy(policy, 1_200).unwrap();
        assert!(flow.must_disable(&registry)[0].1.contains("compromised"));
        // Enable plan for a blocked extension is refused.
        registry.set_enabled(&id, false).unwrap();
        assert!(!flow
            .plan_management(&registry, &id, ManagementAction::Enable)
            .unwrap()
            .is_allowed());
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let report = package(&manifest("1.0", r#""storage""#, "", ""));
        let mut registry = ExtensionRegistry::new();
        let mut policy = ExtensionPolicy {
            developer_mode: true,
            ..ExtensionPolicy::default()
        };
        let blocked_id = unpacked_extension_id("/ext/blocked");
        policy
            .blocked
            .insert(blocked_id.clone(), "bad\tactor\n100%".into());
        policy.allowlist = Some(
            [unpacked_extension_id("/ext/fixture")]
                .into_iter()
                .collect(),
        );
        let mut flow = ExtensionInstallFlow::new(policy).unwrap();
        install_fixture(&mut flow, &mut registry, &report, "/ext/fixture", 1_000);
        let state = flow.save_state();
        let restored = ExtensionInstallFlow::from_state(&state).unwrap();
        assert!(restored.policy().developer_mode);
        assert_eq!(
            restored
                .policy()
                .blocked
                .get(&blocked_id)
                .map(String::as_str),
            Some("bad\tactor\n100%")
        );
        assert_eq!(restored.audit().len(), flow.audit().len());
        assert_eq!(restored.pending_count(), 0, "consent never persists");
        // Tampering refuses whole.
        for bad in [
            state.replace("developer-mode\t1", "developer-mode\t2"),
            format!("{state}surprise\tline\n"),
            state.replace("audit\t1\t", "audit\t9\t"),
            state.replacen("crabby-extension-install-flow-v1", "other-v9", 1),
            format!("{state}blocked\tnot-an-id\treason\n"),
        ] {
            assert!(ExtensionInstallFlow::from_state(&bad).is_err(), "{bad:.80}");
        }
    }

    #[test]
    fn pending_cap_and_clock_regression_refuse() {
        let registry = ExtensionRegistry::new();
        let mut flow = dev_flow();
        for i in 0..MAX_PENDING_PROPOSALS {
            let report = package(&manifest(&format!("1.{i}"), r#""storage""#, "", ""));
            let id = unpacked_extension_id(&format!("/ext/fixture{i}"));
            flow.propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000,
            )
            .unwrap();
        }
        let report = package(&manifest("9.9", r#""storage""#, "", ""));
        let id = unpacked_extension_id("/ext/one-too-many");
        assert!(flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                1_000
            )
            .unwrap_err()
            .contains("too many pending"));
        assert!(flow
            .propose(
                &report,
                Some(&id),
                InstallChannel::UnpackedDev,
                &registry,
                999
            )
            .unwrap_err()
            .contains("clock moved backwards"));
    }

    #[test]
    fn seeded_hostile_decisions_never_install_without_full_consent() {
        // Deterministic sweep over acknowledgement subsets and
        // optional-grant names: install happens only when every
        // required ack is present and optionals were offered.
        let report = package(&manifest(
            "1.0",
            r#""storage","history","madeUpPermission""#,
            r#""<all_urls>""#,
            "",
        ));
        let id = unpacked_extension_id("/ext/fixture");
        let all_acks = [
            AckKind::UnsignedSource,
            AckKind::UnpackedDev,
            AckKind::VersionDowngrade,
            AckKind::VettingDowngrade,
            AckKind::PermissionEscalation,
            AckKind::HostEscalation,
            AckKind::AllUrlsAccess,
            AckKind::UnknownPermission,
            AckKind::CriticalPermission,
            AckKind::ChromeUrlOverride,
            AckKind::DevtoolsPage,
            AckKind::ExternallyConnectable,
        ];
        let mut seed: u64 = 0x1511_2026;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..2_000u64 {
            let mut registry = ExtensionRegistry::new();
            let mut flow = dev_flow();
            let proposal = flow
                .propose(
                    &report,
                    Some(&id),
                    InstallChannel::UnpackedDev,
                    &registry,
                    1_000,
                )
                .unwrap();
            let mut decision = InstallDecision {
                accept: true,
                ..InstallDecision::default()
            };
            for ack in all_acks {
                if next() % 2 == 0 {
                    decision.acknowledged.insert(ack);
                }
            }
            if next() % 3 == 0 {
                decision.granted_optional_permissions.push("tabs".into());
            }
            if next() % 5 == 0 {
                decision.granted_optional_permissions.push("history".into());
            }
            let should_install = proposal.required_acks.is_subset(&decision.acknowledged)
                && decision.acknowledged.is_subset(&proposal.required_acks)
                && !decision
                    .granted_optional_permissions
                    .iter()
                    .any(|n| n == "history");
            let result = flow.decide(
                &proposal.fingerprint,
                &report,
                Some(&id),
                &decision,
                &mut registry,
                1_100,
            );
            assert_eq!(
                result.is_ok(),
                should_install,
                "round {round}: acks {:?} optionals {:?}",
                decision.acknowledged,
                decision.granted_optional_permissions
            );
            assert_eq!(registry.len(), usize::from(should_install), "round {round}");
        }
    }
}
