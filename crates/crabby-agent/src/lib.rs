//! Crabby suite semantic action bus.
//!
//! One registry unifying every suite app's semantic actions
//! (files, calculator, clock, clipboard, paint, terminal,
//! task manager, text editor, image viewer, the P1 apps
//! browser/mail/calendar/notes/media/pdf/archive/backup/store,
//! shell, settings, system tools, shell-adjacent apps, and
//! read-only auth/login/lock status — never unlock, sign-in,
//! or credential verbs) behind
//! deny-by-default grants, confirmation prompts, dry-run
//! plans, an audit log, and undo ids — exposed to agents via
//! MCP over stdio ([`mcp`]) and to local processes via an
//! authenticated Unix-socket IPC ([`ipc`]). Both transports go
//! through the host gate ([`host`]): host-owned sessions,
//! transport-derived actor identity, and single-use,
//! plan-bound confirmation tokens the agent cannot
//! self-approve. No network listener exists in this crate.
//!
//! See `docs/AGENT_BUS.md` for the operator/agent guide and
//! `docs/AGENT_MCP_HOST.md` for the host security model.

pub mod apps;
pub mod apps_p1;
pub mod audit_export;
pub mod auth_status;
pub mod bus;
pub mod host;
pub mod ipc;
pub mod json;
pub mod live;
pub mod mcp;
pub mod policy;
pub mod shell_apps;
pub mod ttev;

pub use apps::SuiteHostOptions;
pub use audit_export::{
    export_audit_file, export_entries, load_audit_file, redact_text, summarize, timeline,
    AuditFilter, AuditSummary, ExportFormat, ExportOptions, TimelineBucket, MAX_AUDIT_LOG_BYTES,
};
pub use auth_status::{
    register_auth_status, register_auth_status_unavailable, AuthAccessNode, AuthApp,
    AuthBackendState, AuthCredentialKind, AuthDiagnostic, AuthStatus, AuthStatusProvider, LockApp,
    LockNetworkKind, LockStatus, LockoutPolicySnapshot, LoginApp, LoginSessionKind, LoginStatus,
    SharedAuthStatusProvider, UnavailableAuthStatusProvider,
};
pub use bus::{
    ActionDescriptor, AuditEntry, AuditOutcome, BusError, CallOptions, PlannedAction, Prompt,
    Registry, SemanticApp,
};
pub use host::{
    approval_prompt_text, ApprovalDecision, ApprovalRequest, ApprovalStatus, ConfirmationToken,
    Host, HostError, PendingPlan, PendingSummary, RequestOutcome, SessionId, SessionQuota,
    APPROVAL_ARGUMENTS_DISPLAY_LIMIT, MAX_PENDING_CONFIRMATIONS,
    MAX_PENDING_CONFIRMATIONS_PER_SESSION,
};
pub use json::Json;
pub use policy::{
    facade_audit_of, simulate_descriptor, ApproverAssumption, CheckStatus, FacadeAudit,
    PolicyCheck, PolicyDecision, SessionAssumption, Simulation, SimulationContext, TokenAssumption,
};

use std::path::PathBuf;

use crabby_core::{validate_audit_file_outside_roots, Access, AgentPolicy};

/// Host configuration shared by the MCP server and CLI.
/// Everything defaults to denied; flags opt in explicitly.
#[derive(Clone, Debug, Default)]
pub struct HostOptions {
    pub read_only_roots: Vec<PathBuf>,
    pub read_write_roots: Vec<PathBuf>,
    pub allow_trash: bool,
    pub allow_content_search: bool,
    /// High-risk facade capabilities (see `ttev`); all
    /// default off and are separate from bus grants.
    pub allow_terminal_output: bool,
    pub allow_terminal_execute: bool,
    pub allow_task_cmdline: bool,
    pub allow_task_kill: bool,
    pub allow_editor_body: bool,
    pub allow_editor_save: bool,
    pub allow_viewer_exif: bool,
    pub allow_viewer_location: bool,
    /// Host opt-in for the OS installed-apps inventory in
    /// `search.query` (software-list disclosure). Default off;
    /// search file results are scoped to the granted roots
    /// either way, and `search.query` itself is a sensitive
    /// verb that `readonly` does not grant.
    pub allow_search_installed_apps: bool,
    /// Grant patterns: `readonly`, `files.*`, `files.list`, `*`.
    pub grants: Vec<String>,
    /// Deprecated for agent transports: caller-asserted
    /// confirmation is never honored behind the host gate.
    /// Kept only for in-process CLI/demo registry use.
    pub trust_client_confirmation: bool,
    /// Host pre-approval policy: the host approver approves
    /// every planned confirmation-gated mutation in the
    /// session. This is a host decision made at launch, not
    /// something an agent can request; tokens stay single-use
    /// and plan-bound. Appropriate only when the operator
    /// accepts unattended mutations within the grants.
    pub preapprove_confirmations: bool,
    /// Confirmation token lifetime in seconds (clamped by the
    /// host gate). `None` uses the default.
    pub confirmation_ttl_secs: Option<i64>,
    /// Persistent hash-chained audit log path (see
    /// `docs/AGENT_AUDIT_PERSISTENCE.md`). The MCP host defaults
    /// this to [`default_audit_file`] unless `--no-audit-file`.
    pub audit_file: Option<PathBuf>,
    pub no_audit_file: bool,
    pub trash_dir: Option<PathBuf>,
    pub export_root: Option<PathBuf>,
    pub actor: String,
    /// Live app hosting: load/persist the real suite app
    /// stores instead of demo/empty facades (see `live`).
    pub live: bool,
    /// Put every live store under this directory (implies
    /// `live`); otherwise env/GUI-default locations are used.
    pub live_dir: Option<PathBuf>,
    /// Sensitive P1 facade surfaces (history, bodies, text,
    /// overwrite, prune, scan, store key). Default: all off.
    pub p1: apps_p1::P1Options,
}

impl HostOptions {
    pub fn parse(args: &[String]) -> Result<HostOptions, String> {
        let mut opts = HostOptions {
            actor: "agent".into(),
            p1: apps_p1::P1Options::new(),
            ..Default::default()
        };
        let mut i = 0;
        let mut seen_singletons: Vec<&str> = Vec::new();
        while i < args.len() {
            let arg = &args[i];
            // Singleton options must not silently last-win, and
            // --audit-file/--no-audit-file must not coexist:
            // the operator's stated audit posture is ambiguous.
            const SINGLETONS: &[&str] = &[
                "--confirmation-ttl",
                "--audit-file",
                "--no-audit-file",
                "--trash-dir",
                "--export-root",
                "--actor",
                "--live-dir",
                "--archive-root",
                "--store-channel",
                "--store-key-hex",
            ];
            if SINGLETONS.contains(&arg.as_str()) {
                if seen_singletons.contains(&arg.as_str()) {
                    return Err(format!("{arg} given more than once"));
                }
                seen_singletons.push(arg.as_str());
            }
            let mut value = |opts: &HostOptions| -> Result<String, String> {
                let _ = opts;
                i += 1;
                let v = args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                // A flag-like or empty token is a missing value,
                // not a path/actor/channel named "--allow-all"
                // or "" that later defaults somewhere else.
                if v.is_empty() || v.starts_with("--") {
                    return Err(format!("{arg} requires a non-empty value"));
                }
                Ok(v)
            };
            match arg.as_str() {
                "--root-ro" => opts.read_only_roots.push(value(&opts)?.into()),
                "--root-rw" => opts.read_write_roots.push(value(&opts)?.into()),
                "--allow" => {
                    let grant = value(&opts)?;
                    if !crate::bus::is_valid_grant_pattern(&grant) {
                        return Err(format!(
                            "invalid grant pattern {grant:?} (valid: *, readonly, app.*, app.action)"
                        ));
                    }
                    opts.grants.push(grant);
                }
                "--readonly" => opts.grants.push("readonly".into()),
                "--allow-all" => opts.grants.push("*".into()),
                "--allow-trash" => opts.allow_trash = true,
                "--allow-content-search" => opts.allow_content_search = true,
                "--allow-terminal-output" => opts.allow_terminal_output = true,
                "--allow-terminal-execute" => opts.allow_terminal_execute = true,
                "--allow-task-cmdline" => opts.allow_task_cmdline = true,
                "--allow-task-kill" => opts.allow_task_kill = true,
                "--allow-editor-body" => opts.allow_editor_body = true,
                "--allow-editor-save" => opts.allow_editor_save = true,
                "--allow-viewer-exif" => opts.allow_viewer_exif = true,
                "--allow-viewer-location" => opts.allow_viewer_location = true,
                "--allow-search-installed-apps" => opts.allow_search_installed_apps = true,
                "--trust-client-confirmation" => opts.trust_client_confirmation = true,
                "--preapprove-confirmations" => opts.preapprove_confirmations = true,
                "--confirmation-ttl" => {
                    let ttl: i64 = value(&opts)?
                        .parse()
                        .map_err(|_| "--confirmation-ttl requires seconds".to_string())?;
                    // Reject rather than silently clamp: a TTL
                    // of 0 or 99999 is an operator error, not a
                    // request for the nearest bound.
                    if !(crate::host::MIN_CONFIRMATION_TTL_SECS
                        ..=crate::host::MAX_CONFIRMATION_TTL_SECS)
                        .contains(&ttl)
                    {
                        return Err(format!(
                            "--confirmation-ttl must be {}..={} seconds",
                            crate::host::MIN_CONFIRMATION_TTL_SECS,
                            crate::host::MAX_CONFIRMATION_TTL_SECS
                        ));
                    }
                    opts.confirmation_ttl_secs = Some(ttl);
                }
                "--audit-file" => opts.audit_file = Some(value(&opts)?.into()),
                "--no-audit-file" => opts.no_audit_file = true,
                "--trash-dir" => opts.trash_dir = Some(value(&opts)?.into()),
                "--export-root" => opts.export_root = Some(value(&opts)?.into()),
                "--actor" => {
                    let actor = value(&opts)?;
                    if actor != actor.trim()
                        || actor.contains("  ")
                        || actor.chars().count() > 128
                        || actor.chars().any(|c| {
                            c.is_control()
                                || (c.is_whitespace() && c != ' ')
                                || crabby_agent_types::is_invisible_format_char(c)
                        })
                    {
                        return Err(
                            "--actor must be 1-128 chars, unpadded, with no control or invisible format characters"
                                .to_string(),
                        );
                    }
                    opts.actor = actor;
                }
                "--live" => opts.live = true,
                "--live-dir" => {
                    opts.live = true;
                    opts.live_dir = Some(value(&opts)?.into());
                }
                "--allow-history" => opts.p1.allow_history = true,
                "--allow-mail-body" => opts.p1.allow_mail_body = true,
                "--allow-mail-queue" => opts.p1.allow_mail_queue = true,
                "--allow-calendar-details" => opts.p1.allow_calendar_details = true,
                "--allow-notes-body" => opts.p1.allow_notes_body = true,
                "--allow-pdf-text" => opts.p1.allow_pdf_text = true,
                "--allow-archive-content" => opts.p1.allow_archive_content = true,
                "--allow-overwrite" => opts.p1.allow_overwrite = true,
                "--allow-backup-prune" => opts.p1.allow_backup_prune = true,
                "--allow-media-scan" => opts.p1.allow_media_scan = true,
                "--archive-root" => opts.p1.archive_root = Some(value(&opts)?.into()),
                "--store-channel" => {
                    let channel = value(&opts)?;
                    if channel.len() > 64
                        || matches!(channel.as_str(), "." | "..")
                        || !channel
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    {
                        return Err(format!("invalid --store-channel {channel:?}"));
                    }
                    opts.p1.store_channel = channel;
                }
                "--store-key-hex" => {
                    let hex = value(&opts)?;
                    opts.p1.store_pinned_key = Some(parse_key_hex(&hex)?);
                }
                other => return Err(format!("unknown option {other:?}\n{}", usage())),
            }
            i += 1;
        }
        if opts.audit_file.is_some() && opts.no_audit_file {
            return Err("--audit-file and --no-audit-file conflict".to_string());
        }
        Ok(opts)
    }

    /// Build a registry with the full suite registered and the
    /// configured grants applied. Files roots come from the
    /// host options; with no roots, every files action is
    /// denied by the core policy even if granted on the bus.
    pub fn build_registry(&self) -> Result<Registry, BusError> {
        // The bus audit sink lives outside the core agent, so
        // the core's audit-vs-roots enforcement does not cover
        // it: run the same check here against every root the
        // agent can reach (file roots, plus the paint export /
        // archive roots other facades write under). Without
        // this, `--root-rw $HOME` with the default per-user
        // audit file would hand the agent its own trail to
        // read, move, or trash through files.*. Fail at
        // startup, before anything is registered or created.
        if let Some(file) = &self.audit_file {
            let mut roots: Vec<PathBuf> = self
                .read_only_roots
                .iter()
                .chain(self.read_write_roots.iter())
                .cloned()
                .collect();
            if let Some(export) = &self.export_root {
                roots.push(export.clone());
            }
            if let Some(archive) = &self.p1.archive_root {
                roots.push(archive.clone());
            }
            // The agent trash is agent-reachable by construction
            // (trash/undo move files through it): an audit file
            // inside it, or a trash dir planted on an audit
            // sidecar path, puts the trail in the agent's hands
            // even when no file root covers it.
            if let Some(trash) = &self.trash_dir {
                roots.push(trash.clone());
            }
            validate_audit_file_outside_roots(file, &roots).map_err(|e| BusError::Failed {
                reason: format!(
                    "{e}; move the audit file outside the granted roots, \
                     narrow the roots, or pass --no-audit-file"
                ),
            })?;
        }
        let mut policy = AgentPolicy::default()
            .with_trash(self.allow_trash)
            .with_content_search(self.allow_content_search);
        for root in &self.read_only_roots {
            policy = policy.grant(root.clone(), Access::ReadOnly);
        }
        for root in &self.read_write_roots {
            policy = policy.grant(root.clone(), Access::ReadWrite);
        }
        let trash_dir = self.trash_dir.clone().unwrap_or_else(|| {
            std::env::temp_dir().join(format!("crabby-agent-trash-{}", std::process::id()))
        });
        let export_root = self
            .export_root
            .clone()
            .or_else(|| self.read_write_roots.first().cloned());
        let mut registry = Registry::new();
        let mut read_roots = self.read_only_roots.clone();
        read_roots.extend(self.read_write_roots.iter().cloned());
        let caps = ttev::SuiteCapabilities {
            terminal_read_output: self.allow_terminal_output,
            terminal_execute: self.allow_terminal_execute,
            task_read_cmdline: self.allow_task_cmdline,
            task_kill: self.allow_task_kill,
            editor_read_body: self.allow_editor_body,
            editor_save: self.allow_editor_save,
            viewer_read_exif: self.allow_viewer_exif,
            viewer_read_location: self.allow_viewer_location,
            read_roots,
            write_roots: self.read_write_roots.clone(),
            ..Default::default()
        };
        let mut p1 = self.p1.clone();
        if p1.store_channel.is_empty() {
            p1.store_channel = "stable".into();
        }
        if p1.archive_root.is_none() {
            p1.archive_root = export_root.clone();
        }
        let suite_options = apps::SuiteHostOptions {
            actor: self.actor.clone(),
            policy,
            trash_dir,
            export_root,
            ttev: caps,
            p1,
            // No host provider in this process: auth/login/
            // lock status stays honestly not_available.
            auth_status: None,
            allow_search_installed_apps: self.allow_search_installed_apps,
            now_unix: now_unix(),
        };
        if self.live {
            let paths = live::LivePaths::resolve(self.live_dir.as_deref())
                .map_err(|e| BusError::Failed { reason: e })?;
            // Live stores are the user's real app data: never
            // let a granted file root cover them, or the agent
            // could read/trash its own host's stores through
            // files.* (same rule as the audit file above).
            let mut roots: Vec<PathBuf> = self
                .read_only_roots
                .iter()
                .chain(self.read_write_roots.iter())
                .cloned()
                .collect();
            if let Some(export) = &suite_options.export_root {
                roots.push(export.clone());
            }
            for (app, store) in paths.stores() {
                // And the audit sink must not collide with a live
                // store either: facades persist stores on mutation,
                // so an audit file at (or under) a store path would
                // be overwritten by app data, and vice versa.
                if let Some(file) = &self.audit_file {
                    validate_audit_file_outside_roots(file, std::slice::from_ref(&store)).map_err(
                        |e| BusError::Failed {
                            reason: format!(
                                "audit file {} collides with live {app} store {} ({e}); \
                                 move the audit file or pass --live-dir elsewhere",
                                file.display(),
                                store.display()
                            ),
                        },
                    )?;
                }
                validate_audit_file_outside_roots(&store, &roots).map_err(|e| {
                    BusError::Failed {
                        reason: format!(
                            "live {app} store {} is inside a granted root ({e});                              narrow the roots or pass --live-dir outside them",
                            store.display()
                        ),
                    }
                })?;
            }
            let report = live::register_live_suite(&mut registry, suite_options, &paths)?;
            for line in report.summary_lines() {
                eprintln!("crabby-agent live: {line}");
            }
        } else {
            apps::register_suite(&mut registry, suite_options)?;
        }
        for grant in &self.grants {
            registry.grant(grant.clone());
        }
        registry.set_trust_client_confirmation(self.trust_client_confirmation);
        if let Some(file) = &self.audit_file {
            registry.set_audit_file(file.clone())?;
        }
        Ok(registry)
    }

    /// Build the host gate transports must use: registry plus
    /// session/token policy. Client-confirmation trust is
    /// disabled by the gate regardless of host options;
    /// `--preapprove-confirmations` installs a host approver
    /// that approves every planned mutation.
    pub fn build_host(&self) -> Result<Host, BusError> {
        let mut host = Host::new(self.build_registry()?);
        if let Some(ttl) = self.confirmation_ttl_secs {
            host.set_confirmation_ttl(ttl);
        }
        if self.preapprove_confirmations {
            host.set_approver(Box::new(|_| ApprovalDecision::Approve));
        }
        Ok(host)
    }

    /// Open the transport session for these options: actor and
    /// grants come from the host's launch flags, never from
    /// agent input.
    pub fn open_session(&self, host: &mut Host) -> Result<SessionId, HostError> {
        host.open_session(self.actor.clone(), self.grants.clone())
    }
}

pub fn usage() -> &'static str {
    "host options:\n\
     \x20 --root-ro DIR        grant read-only file root (repeatable)\n\
     \x20 --root-rw DIR        grant read-write file root (repeatable)\n\
     \x20 --readonly           grant every non-mutating action\n\
     \x20 --allow PATTERN      grant action id, app.*, readonly, or * (repeatable)\n\
     \x20 --allow-all          grant every action (confirmation still applies)\n\
     \x20 --allow-trash        enable files.trash (needs a read-write root)\n\
     \x20 --allow-content-search  enable content: search phrases\n\
     \x20 --allow-terminal-output  terminal screen-text reads (sensitive)\n\
     \x20 --allow-terminal-execute  terminal open_tab/run_argv (host confirmation only)\n\
     \x20 --allow-task-cmdline  process command-line reads (sensitive)\n\
     \x20 --allow-task-kill     task_manager.kill_process (host confirmation only)\n\
     \x20 --allow-editor-body   editor document-body reads/search (sensitive)\n\
     \x20 --allow-editor-save   editor save/save_as (host confirmation only)\n\
     \x20 --allow-viewer-exif   image EXIF reads (sensitive)\n\
     \x20 --allow-viewer-location  GPS field inside EXIF (needs --allow-viewer-exif)\n\
     \x20 --allow-search-installed-apps  OS installed-apps inventory in search.query (sensitive)\n\
     \x20 --preapprove-confirmations  host approves every planned mutation (unattended; tokens stay single-use)\n\
     \x20 --confirmation-ttl SECS  confirmation token lifetime (default 120)\n\
     \x20 --trust-client-confirmation  deprecated: ignored by MCP/IPC host gate (in-process CLI only)\n\
     \x20 --audit-file FILE    persistent hash-chained audit log (anchor: FILE.head)\n\
     \x20 --no-audit-file      MCP host: do not default to the per-user audit log\n\
     \x20 --trash-dir DIR      agent trash directory\n\
     \x20 --export-root DIR    confine paint.export here (default: first --root-rw)\n\
     \x20 --actor NAME         actor name recorded in audit\n\
     \x20 --live               host the real suite app stores (load + persist on mutation)\n\
     \x20 --live-dir DIR       live stores under DIR (implies --live; portable/tests)\n\
     \x20 --allow-history      enable browser history reads (audited)\n\
     \x20 --allow-mail-body    enable mail body reads (audited)\n\
     \x20 --allow-mail-queue   enable queueing drafts to Outbox (never sends)\n\
     \x20 --allow-calendar-details  enable event details/export (audited)\n\
     \x20 --allow-notes-body   enable note body reads (audited)\n\
     \x20 --allow-pdf-text     enable PDF text reads (audited)\n\
     \x20 --allow-archive-content  enable archive entry reads (audited)\n\
     \x20 --allow-overwrite    enable archive/backup overwrite verbs\n\
     \x20 --allow-backup-prune enable backup retention pruning\n\
     \x20 --allow-media-scan   enable media filesystem scan\n\
     \x20 --archive-root DIR   confine archive extract/create (default: export root)\n\
     \x20 --store-key-hex HEX  pin store Ed25519 signing key (64 hex chars; none = no installs)\n\
     \x20 --store-channel NAME expected store manifest channel (default stable)"
}

/// Default per-user audit log location for hosts that persist by
/// default (the MCP server): `$XDG_DATA_HOME/crabby-agent/audit.jsonl`
/// or `~/.local/share/...` on Unix, `%LOCALAPPDATA%\\CrabbyAgent\\audit.jsonl`
/// on Windows, `~/Library/Application Support/CrabbyAgent/audit.jsonl`
/// on macOS. `None` when no home/data dir can be determined. The
/// parent directory is NOT created here; the host creates it so a
/// failure is reported in host context.
pub fn default_audit_file() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|d| d.is_absolute())
            .map(|d| d.join("CrabbyAgent").join("audit.jsonl"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())
            .map(|h| h.join("Library/Application Support/CrabbyAgent/audit.jsonl"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Relative XDG/HOME would put the audit trail under
        // the process cwd, possibly inside a granted root.
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|v| v.is_absolute())
        {
            return Some(xdg.join("crabby-agent/audit.jsonl"));
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())
            .map(|h| h.join(".local/share/crabby-agent/audit.jsonl"))
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn parse_key_hex(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("--store-key-hex needs exactly 64 hex characters".into());
    }
    let mut key = [0u8; 32];
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let nib = |b: u8| -> Result<u8, String> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err("--store-key-hex must be hex".to_string()),
            }
        };
        key[i] = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    if key == [0u8; 32] {
        return Err("--store-key-hex must not be the all-zero key".into());
    }
    Ok(key)
}
