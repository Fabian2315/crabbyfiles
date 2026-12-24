//! Adapters plugging each suite app's semantic facade into the
//! bus. Descriptors are derived from the apps' own `actions()`
//! where they exist, so the registry cannot drift from what the
//! app actually enforces; schemas and mutation flags are added
//! here, once.
//!
//! Adapter permission stance: the bus gate (grants +
//! confirmation) is the deciding layer, so facades are built
//! with control allowed and confirmation required, and the
//! bus-resolved `confirmed` flag is passed through — both
//! layers audit the same decision. The exceptions are
//! capability restrictions the bus cannot express: clipboard
//! sensitive reads stay off unless the host enables them, and
//! paint export is confined to a host-chosen root (or denied).

use std::path::PathBuf;

use crabby_core::{
    Access, Agent, AgentConflict, AgentEntry, AgentError, AgentPolicy, AgentRequest, AgentResponse,
    KeepRule, KeeperPolicy, OrganizeCollision, OrganizeRuleSpec, TransferConflict, VerifyMode,
};

use crate::bus::{
    arg_bool, arg_f64, arg_str, arg_u64, classify, opt_arr, opt_bool, opt_bool_opt, opt_f64,
    opt_i64, opt_str, opt_str_arr, opt_u64, schema, ActionDescriptor, BusError, CallOutcome,
    SemanticApp, UndoToken,
};
use crate::json::Json;

fn desc(
    app: &str,
    name: &str,
    description: &str,
    mutates: bool,
    requires_confirmation: bool,
    input_schema: Json,
) -> ActionDescriptor {
    ActionDescriptor {
        id: format!("{app}.{name}"),
        app: app.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        mutates,
        requires_confirmation,
        available: true,
        sensitive: false,
        host_confirmation_only: false,
        input_schema,
    }
}

/// Sensitive variant: excluded from `readonly`, audit detail
/// redacted. Clipboard contents are personal data even when an
/// entry is not flagged sensitive (the flag only controls the
/// facade's own masking); listing/reading them must not be a
/// `readonly` capability while the shell clipboard verbs are
/// sensitive.
fn desc_sensitive(
    app: &str,
    name: &str,
    description: &str,
    input_schema: Json,
) -> ActionDescriptor {
    ActionDescriptor {
        sensitive: true,
        ..desc(app, name, description, false, false, input_schema)
    }
}

/// Sensitive mutating variant (Leap-35): confirmation-gated
/// write over sensitive content.
fn desc_sensitive_mutating(
    app: &str,
    name: &str,
    description: &str,
    input_schema: Json,
) -> ActionDescriptor {
    ActionDescriptor {
        sensitive: true,
        ..desc(app, name, description, true, true, input_schema)
    }
}

// ---------------------------------------------------------------- files

fn parse_hash_mode(args: &Json) -> Result<crabby_core::folder_compare::FolderHashMode, BusError> {
    match opt_str(args, "hash")?.unwrap_or("when_size_matches") {
        "never" => Ok(crabby_core::folder_compare::FolderHashMode::Never),
        "when_size_matches" => Ok(crabby_core::folder_compare::FolderHashMode::WhenSizeMatches),
        "always" => Ok(crabby_core::folder_compare::FolderHashMode::Always),
        other => Err(BusError::InvalidInput {
            reason: format!("unknown hash mode {other:?} (never|when_size_matches|always)"),
        }),
    }
}

/// CrabbyFiles file actions over `crabby_core::agent`. The
/// core policy (granted roots, trash/content grants, caps) is
/// enforced inside the core agent on every call; bus grants
/// decide which verbs a caller may even attempt.
pub struct FilesApp {
    agent: Agent,
}

impl FilesApp {
    pub fn new(actor: &str, policy: AgentPolicy, trash_dir: PathBuf) -> Result<FilesApp, BusError> {
        let agent = Agent::new(actor, policy, trash_dir).map_err(|e| classify(e.to_string()))?;
        Ok(FilesApp { agent })
    }

    fn request(&self, action: &str, args: &Json) -> Result<AgentRequest, BusError> {
        let path =
            |key: &str| -> Result<PathBuf, BusError> { Ok(PathBuf::from(arg_str(args, key)?)) };
        // Parsed only for copy/move, the verbs that declare
        // it: transfer_plan declares a different conflict
        // enum (block|skip|overwrite|...), and reading the
        // key for every verb rejected its documented values
        // while silently ignoring it on reads.
        let conflict = || -> Result<AgentConflict, BusError> {
            match opt_str(args, "conflict")?.unwrap_or("fail") {
                "fail" => Ok(AgentConflict::Fail),
                "skip" => Ok(AgentConflict::Skip),
                "rename" => Ok(AgentConflict::Rename),
                other => Err(BusError::InvalidInput {
                    reason: format!("unknown conflict policy {other:?} (fail|skip|rename)"),
                }),
            }
        };
        Ok(match action {
            "list" => AgentRequest::List {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "stat" => AgentRequest::Stat {
                path: path("path")?,
            },
            "search" => AgentRequest::Search {
                root: path("root")?,
                query: arg_str(args, "query")?.to_string(),
                include_hidden: opt_bool(args, "include_hidden", false)?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "read_text" => AgentRequest::ReadText {
                path: path("path")?,
                max_bytes: opt_u64(args, "max_bytes")?.map(|n| n as usize),
            },
            "hash" => AgentRequest::Hash {
                path: path("path")?,
            },
            "usage" => AgentRequest::Usage {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
            },
            "index_status" => AgentRequest::IndexStatus {
                path: path("path")?,
            },
            "saved_searches" => AgentRequest::SavedSearches {
                path: path("path")?,
            },
            "properties" => AgentRequest::Properties {
                path: path("path")?,
            },
            "folder_customization" => AgentRequest::FolderCustomization {
                path: path("path")?,
            },
            "preview" => AgentRequest::Preview {
                path: path("path")?,
                max_lines: opt_u64(args, "max_lines")?.map(|n| n as usize),
            },
            "trash_status" => AgentRequest::TrashStatus {
                path: path("path")?,
                max_age_days: args.get("max_age_days").and_then(Json::as_i64),
            },
            "drop_plan" => AgentRequest::DropPlan {
                sources: match args.get("sources") {
                    Some(Json::Arr(rows)) => rows
                        .iter()
                        .map(|row| {
                            row.as_str()
                                .map(PathBuf::from)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason: "each sources entry must be a string path".into(),
                                })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "missing array argument \"sources\"".into(),
                        })
                    }
                },
                dest: path("dest")?,
                effect: match opt_str(args, "effect")?.unwrap_or("move") {
                    "copy" => crabby_core::drag_drop::DropEffect::Copy,
                    "move" => crabby_core::drag_drop::DropEffect::Move,
                    "link" => crabby_core::drag_drop::DropEffect::Link,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown drop effect {other:?} (copy|move|link)"),
                        })
                    }
                },
            },

            "compare_folders" => AgentRequest::CompareFolders {
                left: path("left")?,
                right: path("right")?,
                hash: parse_hash_mode(args)?,
                include_hidden: opt_bool(args, "include_hidden", true)?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "sync_plan" => AgentRequest::SyncPlan {
                left: path("left")?,
                right: path("right")?,
                mode: match opt_str(args, "mode")?.unwrap_or("update_left_to_right") {
                    "mirror_left_to_right" => {
                        crabby_core::folder_compare::FolderSyncMode::MirrorLeftToRight
                    }
                    "mirror_right_to_left" => {
                        crabby_core::folder_compare::FolderSyncMode::MirrorRightToLeft
                    }
                    "update_left_to_right" => {
                        crabby_core::folder_compare::FolderSyncMode::UpdateLeftToRight
                    }
                    "update_right_to_left" => {
                        crabby_core::folder_compare::FolderSyncMode::UpdateRightToLeft
                    }
                    "two_way_newest" => crabby_core::folder_compare::FolderSyncMode::TwoWayNewest,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown sync mode {other:?}"),
                        })
                    }
                },
                hash: parse_hash_mode(args)?,
                include_hidden: opt_bool(args, "include_hidden", true)?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "name_audit" => AgentRequest::NameAudit {
                path: path("path")?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "link_scan" => AgentRequest::LinkScan {
                path: path("path")?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "journal_status" => AgentRequest::JournalStatus {
                path: path("path")?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "copy" => AgentRequest::Copy {
                src: path("src")?,
                dest: path("dest")?,
                conflict: conflict()?,
            },
            "move" => AgentRequest::Move {
                src: path("src")?,
                dest: path("dest")?,
                conflict: conflict()?,
            },
            "rename" => AgentRequest::Rename {
                path: path("path")?,
                new_name: arg_str(args, "new_name")?.to_string(),
            },
            // Leap-11: read-only batch rename preview. Each row
            // is {"path": ..., "new_name": <bare name>};
            // execution stays with the host/GUI journal.
            "batch_rename_plan" => AgentRequest::BatchRenamePlan {
                renames: match args.get("renames") {
                    Some(Json::Arr(rows)) => rows
                        .iter()
                        .map(|row| {
                            let path =
                                opt_str(row, "path")?.ok_or_else(|| BusError::InvalidInput {
                                    reason: "each renames row needs a string path".into(),
                                })?;
                            let new_name = opt_str(row, "new_name")?.ok_or_else(|| {
                                BusError::InvalidInput {
                                    reason: "each renames row needs a string new_name".into(),
                                }
                            })?;
                            Ok((PathBuf::from(path), new_name.to_string()))
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "missing array argument \"renames\"".into(),
                        })
                    }
                },
            },
            "create_dir" => AgentRequest::CreateDir {
                path: path("path")?,
            },
            "checksum_create" => AgentRequest::ChecksumCreate {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                // SHA-256 unless explicitly named; weak
                // algorithms (sha1|md5|crc32) only by name and
                // labelled weak in plan/response. Unknown tags
                // refuse by name, never guess.
                algorithm: match opt_str(args, "algorithm")? {
                    None => crabby_core::ChecksumAlg::Sha256,
                    Some(tag) => crabby_core::ChecksumAlg::from_tag(tag).ok_or_else(|| {
                        BusError::InvalidInput {
                            reason: format!(
                                "unknown checksum algorithm {tag:?} \
                                 (sha256|sha512|sha384|blake2b512|blake2s256|sha224|sha1|md5|crc32)"
                            ),
                        }
                    })?,
                },
            },
            "checksum_verify" => AgentRequest::ChecksumVerify {
                path: path("path")?,
            },
            "duplicates_find" => AgentRequest::DuplicatesFind {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                rule: match opt_str(args, "rule")?.unwrap_or("newest") {
                    label => KeepRule::from_label(label).ok_or_else(|| BusError::InvalidInput {
                        reason: format!(
                            "unknown keep rule {label:?} \
                                 (newest|oldest|shortest-path|longest-path|first-path)"
                        ),
                    })?,
                },
            },
            // Leap-12: metadata-only duplicate-detection plan
            // (pre-grouping, hash-tier escalation, keeper and
            // delete-safety gates); no content read, nothing
            // removed, groups pending host hash confirmation.
            "duplicates_detect_plan" => AgentRequest::DuplicatesDetectPlan {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                keeper: match opt_str(args, "keeper")?.unwrap_or("newest") {
                    label => {
                        KeeperPolicy::from_label(label).ok_or_else(|| BusError::InvalidInput {
                            reason: format!(
                                "unknown keeper policy {label:?} \
                                 (newest|oldest|shortest-path|preferred-root)"
                            ),
                        })?
                    }
                },
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            // Leap-13: organize-by-rules dry-run plan. Rules
            // are caller-supplied objects; the core planner
            // validates them and reports issues in-plan rather
            // than failing the preview. Nothing is moved.
            "organize_plan" => AgentRequest::OrganizePlan {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                rules: match opt_arr(args, "rules")? {
                    Some(rows) => rows
                        .iter()
                        .map(|row| {
                            let text = |key: &str| -> Result<Option<String>, BusError> {
                                Ok(opt_str(row, key)?.map(str::to_string))
                            };
                            let strs = |key: &str| opt_str_arr(row, key);
                            let collision = match text("collision")?.as_deref() {
                                None => None,
                                Some("block") => Some(OrganizeCollision::Block),
                                Some("skip") => Some(OrganizeCollision::Skip),
                                Some("rename-suffix") => Some(OrganizeCollision::RenameSuffix),
                                Some(other) => {
                                    return Err(BusError::InvalidInput {
                                        reason: format!(
                                            "unknown rule collision {other:?} \
                                             (block|skip|rename-suffix)"
                                        ),
                                    })
                                }
                            };
                            let mut rule = OrganizeRuleSpec::new(
                                text("name")?.unwrap_or_default(),
                                text("dest_template")?.unwrap_or_default(),
                            );
                            rule.enabled = opt_bool_opt(row, "enabled")?.unwrap_or(true);
                            rule.extensions = strs("extensions")?;
                            rule.name_contains = text("name_contains")?;
                            rule.name_prefix = text("name_prefix")?;
                            rule.name_suffix = text("name_suffix")?;
                            rule.name_glob = text("name_glob")?;
                            rule.exclude_glob = text("exclude_glob")?;
                            rule.min_size = opt_u64(row, "min_size")?;
                            rule.max_size = opt_u64(row, "max_size")?;
                            rule.modified_after = opt_i64(row, "modified_after")?;
                            rule.modified_before = opt_i64(row, "modified_before")?;
                            rule.older_than_days = opt_i64(row, "older_than_days")?;
                            rule.newer_than_days = opt_i64(row, "newer_than_days")?;
                            rule.match_dirs = opt_bool_opt(row, "match_dirs")?.unwrap_or(false);
                            rule.rename_template = text("rename_template")?;
                            rule.collision = collision;
                            Ok(rule)
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    None => Vec::new(),
                },
                collision: match opt_str(args, "collision")?.unwrap_or("block") {
                    "block" => OrganizeCollision::Block,
                    "skip" => OrganizeCollision::Skip,
                    "rename-suffix" => OrganizeCollision::RenameSuffix,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "unknown collision policy {other:?} \
                                 (block|skip|rename-suffix)"
                            ),
                        })
                    }
                },
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            // Leap-14: transfer-queue/copy-engine dry-run plan.
            // Nothing is copied; conflict/verify policies are
            // caller-chosen, execution stays with the host.
            "transfer_plan" => AgentRequest::TransferPlan {
                path: path("path")?,
                dest: path("dest")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                conflict: match opt_str(args, "conflict")?.unwrap_or("block") {
                    "block" => TransferConflict::Block,
                    "skip" => TransferConflict::Skip,
                    "overwrite" => TransferConflict::Overwrite,
                    "rename_suffix" => TransferConflict::RenameSuffix,
                    "keep_newer" => TransferConflict::KeepNewer,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "unknown transfer conflict policy {other:?} \
                                 (block|skip|overwrite|rename_suffix|keep_newer)"
                            ),
                        })
                    }
                },
                verify: match opt_str(args, "verify")?.unwrap_or("size_and_mtime") {
                    "none" => VerifyMode::None,
                    "size_and_mtime" => VerifyMode::SizeAndMtime,
                    "sampled_hash" => VerifyMode::SampledHash,
                    "full_hash" => VerifyMode::FullHash,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "unknown verify mode {other:?} \
                                 (none|size_and_mtime|sampled_hash|full_hash)"
                            ),
                        })
                    }
                },
                workers: opt_u64(args, "workers")?.map(|n| n as usize),
                bandwidth_bps: opt_u64(args, "bandwidth_bps")?,
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "storage_analyze" => AgentRequest::StorageAnalyze {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                stale_days: opt_u64(args, "stale_days")?.map(|n| n as u32),
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            // Cleanup recommendations preview (read-only):
            // candidates/totals/fingerprint only; nothing is
            // trashed by this verb.
            "cleanup_plan" => AgentRequest::CleanupPlan {
                path: path("path")?,
                include_hidden: opt_bool(args, "include_hidden", false)?,
                categories: match opt_arr(args, "categories")? {
                    Some(rows) => rows
                        .iter()
                        .map(|row| {
                            let tag = row.as_str().ok_or_else(|| BusError::InvalidInput {
                                reason: "categories rows must be strings".into(),
                            })?;
                            crabby_core::cleanup::CleanupCategory::parse_tag(tag).ok_or_else(|| {
                                BusError::InvalidInput {
                                    reason: format!(
                                        "unknown cleanup category {tag:?} \
                                         (temporary|cache|logs|installers|old-large|\
                                         empty-files|empty-folders|broken-symlinks)"
                                    ),
                                }
                            })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    None => Vec::new(),
                },
                limit: opt_u64(args, "limit")?.map(|n| n as usize),
            },
            "trash" => AgentRequest::Trash {
                path: path("path")?,
            },
            other => {
                return Err(BusError::UnknownAction {
                    id: format!("files.{other}"),
                })
            }
        })
    }
}

impl FilesApp {
    /// Read-only health summary. Deliberately exposes counts and
    /// caps only, never granted root paths: a caller granted
    /// `readonly` should not learn the host's directory layout
    /// beyond what it can already list.
    fn health_json(&self) -> Json {
        let policy = self.agent.policy();
        let count = |want: Access| {
            self.agent
                .roots()
                .iter()
                .filter(|r| r.access == want)
                .count()
        };
        Json::obj(vec![
            ("roots_total", Json::Num(self.agent.roots().len() as f64)),
            ("roots_read_only", Json::Num(count(Access::ReadOnly) as f64)),
            (
                "roots_read_write",
                Json::Num(count(Access::ReadWrite) as f64),
            ),
            ("allow_trash", Json::Bool(policy.allow_trash)),
            (
                "allow_content_search",
                Json::Bool(policy.allow_content_search),
            ),
            (
                "allow_sensitive_read",
                Json::Bool(policy.allow_sensitive_read),
            ),
            ("max_entries", Json::Num(policy.max_entries as f64)),
            (
                "max_search_visited",
                Json::Num(policy.max_search_visited as f64),
            ),
            ("max_copy_bytes", Json::Num(policy.max_copy_bytes as f64)),
            ("max_copy_files", Json::Num(policy.max_copy_files as f64)),
            ("max_read_bytes", Json::Num(policy.max_read_bytes as f64)),
            (
                "audit_sink_healthy",
                Json::Bool(self.agent.audit_sink_error().is_none()),
            ),
            ("can_undo", Json::Bool(self.agent.can_undo())),
            ("can_redo", Json::Bool(self.agent.can_redo())),
        ])
    }
}

fn entry_json(e: &AgentEntry) -> Json {
    Json::obj(vec![
        ("name", Json::s(&e.name)),
        ("path", Json::s(e.path.to_string_lossy())),
        ("is_dir", Json::Bool(e.is_dir)),
        ("is_symlink", Json::Bool(e.is_symlink)),
        ("is_hidden", Json::Bool(e.is_hidden)),
        ("size", Json::Num(e.size as f64)),
        ("modified_unix", Json::Num(e.modified_unix as f64)),
        ("kind", Json::s(e.kind)),
        ("extension", Json::s(&e.extension)),
    ])
}

fn response_json(r: &AgentResponse) -> Json {
    let opt_path = |p: &Option<PathBuf>| match p {
        Some(p) => Json::s(p.to_string_lossy()),
        None => Json::Null,
    };
    match r {
        AgentResponse::Listing {
            path,
            entries,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            (
                "entries",
                Json::Arr(entries.iter().map(entry_json).collect()),
            ),
            ("truncated", Json::Bool(*truncated)),
        ]),
        AgentResponse::Entry(e) => Json::obj(vec![("entry", entry_json(e))]),
        AgentResponse::SearchResults {
            root,
            entries,
            visited,
            truncated,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            (
                "entries",
                Json::Arr(entries.iter().map(entry_json).collect()),
            ),
            ("visited", Json::Num(*visited as f64)),
            ("truncated", Json::Bool(*truncated)),
        ]),
        AgentResponse::Text {
            path,
            text,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("text", Json::s(text)),
            ("truncated", Json::Bool(*truncated)),
        ]),
        AgentResponse::Hashed {
            path,
            sha256_hex,
            size,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("sha256", Json::s(sha256_hex)),
            ("size", Json::Num(*size as f64)),
        ]),
        AgentResponse::Usage {
            path,
            files,
            dirs,
            symlinks,
            bytes,
            visited,
            skipped,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("files", Json::Num(*files as f64)),
            ("dirs", Json::Num(*dirs as f64)),
            ("symlinks", Json::Num(*symlinks as f64)),
            ("bytes", Json::Num(*bytes as f64)),
            ("visited", Json::Num(*visited as f64)),
            ("skipped", Json::Num(*skipped as f64)),
            ("truncated", Json::Bool(*truncated)),
        ]),
        AgentResponse::Copied { src, dest } => Json::obj(vec![
            ("src", Json::s(src.to_string_lossy())),
            ("dest", opt_path(dest)),
        ]),
        AgentResponse::Moved { src, dest } => Json::obj(vec![
            ("src", Json::s(src.to_string_lossy())),
            ("dest", opt_path(dest)),
        ]),
        AgentResponse::Renamed { from, to } => Json::obj(vec![
            ("from", Json::s(from.to_string_lossy())),
            ("to", Json::s(to.to_string_lossy())),
        ]),
        AgentResponse::BatchRenamePlanned { plan } => Json::obj(vec![
            ("can_execute", Json::Bool(plan.can_execute())),
            (
                "summary",
                Json::obj(vec![
                    ("ready", Json::Num(plan.summary.ready as f64)),
                    ("unchanged", Json::Num(plan.summary.unchanged as f64)),
                    ("blocked", Json::Num(plan.summary.blocked as f64)),
                    ("skipped", Json::Num(plan.summary.skipped as f64)),
                    ("suffixed", Json::Num(plan.summary.suffixed as f64)),
                    ("staged", Json::Num(plan.summary.staged as f64)),
                ]),
            ),
            (
                "rows",
                Json::Arr(
                    plan.rows
                        .iter()
                        .map(|r| {
                            Json::obj(vec![
                                ("index", Json::Num(r.index as f64)),
                                ("from", Json::s(r.from.to_string_lossy())),
                                (
                                    "requested_to",
                                    Json::s(r.requested_to.to_string_lossy()),
                                ),
                                (
                                    "final_to",
                                    r.final_to
                                        .as_ref()
                                        .map(|t| Json::s(t.to_string_lossy()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "issue",
                                    r.issue
                                        .as_ref()
                                        .map(|i| Json::s(i.label()))
                                        .unwrap_or(Json::Null),
                                ),
                                ("suffixed", Json::Bool(r.suffixed)),
                                ("skipped", Json::Bool(r.skipped)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "steps",
                Json::Arr(
                    plan.steps
                        .iter()
                        .map(|step| {
                            Json::obj(vec![
                                ("from", Json::s(step.from.to_string_lossy())),
                                ("to", Json::s(step.to.to_string_lossy())),
                                (
                                    "kind",
                                    Json::s(match step.kind {
                                        crabby_core::opjournal::StepKind::Direct => "direct",
                                        crabby_core::opjournal::StepKind::StageToTemp => {
                                            "stage_to_temp"
                                        }
                                        crabby_core::opjournal::StepKind::FromTemp => "from_temp",
                                    }),
                                ),
                                ("row", Json::Num(step.row as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s(
                    "read-only plan preview; nothing renamed - execution stays with the host/GUI journal",
                ),
            ),
        ]),
        AgentResponse::CreatedDir { path } => {
            Json::obj(vec![("path", Json::s(path.to_string_lossy()))])
        }
        AgentResponse::ChecksumCreated {
            root,
            manifest,
            algorithm,
            entries,
            skipped,
            skipped_by_tag,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("manifest", Json::s(manifest.to_string_lossy())),
            ("algorithm", Json::s(algorithm.tag())),
            ("weak", Json::Bool(algorithm.is_weak())),
            ("entries", Json::Num(*entries as f64)),
            ("skipped", Json::Num(*skipped as f64)),
            (
                "skipped_by_tag",
                Json::Arr(
                    skipped_by_tag
                        .iter()
                        .map(|(tag, n)| {
                            Json::obj(vec![("tag", Json::s(tag)), ("count", Json::Num(*n as f64))])
                        })
                        .collect(),
                ),
            ),
        ]),
        AgentResponse::ChecksumVerified {
            root,
            manifest,
            ok,
            failed,
            parse_errors,
            clean,
            weak_ok,
            failures,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("manifest", Json::s(manifest.to_string_lossy())),
            ("ok", Json::Num(*ok as f64)),
            ("failed", Json::Num(*failed as f64)),
            ("parse_errors", Json::Num(*parse_errors as f64)),
            ("clean", Json::Bool(*clean)),
            ("weak_ok", Json::Num(*weak_ok as f64)),
            (
                "failures",
                Json::Arr(failures.iter().map(Json::s).collect()),
            ),
        ]),
        AgentResponse::DuplicatesFound {
            root,
            rule,
            groups,
            files_scanned,
            excluded_copies,
            reclaimable_bytes,
            truncated,
            plan_fingerprint,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("rule", Json::s(rule.label())),
            (
                "groups",
                Json::Arr(
                    groups
                        .iter()
                        .map(|g| {
                            Json::obj(vec![
                                ("size", Json::Num(g.size as f64)),
                                ("sha256", Json::s(&g.sha256_hex)),
                                ("keep", Json::s(g.keep.to_string_lossy())),
                                (
                                    "remove",
                                    Json::Arr(
                                        g.remove
                                            .iter()
                                            .map(|p| Json::s(p.to_string_lossy()))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("files_scanned", Json::Num(*files_scanned as f64)),
            ("excluded_copies", Json::Num(*excluded_copies as f64)),
            ("reclaimable_bytes", Json::Num(*reclaimable_bytes as f64)),
            ("truncated", Json::Bool(*truncated)),
            ("plan_fingerprint", Json::s(plan_fingerprint)),
            (
                "note",
                Json::s(
                    "read-only plan preview; nothing removed - trash remove paths                      individually under the trash grant to clean up",
                ),
            ),
        ]),
        AgentResponse::DuplicatesDetectPlanned {
            root,
            plan,
            files_scanned,
            excluded_copies,
            truncated,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("keeper_policy", Json::s(plan.keeper_policy.label())),
            ("name_grouping", Json::s(plan.name_grouping.label())),
            (
                "groups",
                Json::Arr(
                    plan.groups
                        .iter()
                        .map(|g| {
                            Json::obj(vec![
                                ("size", Json::Num(g.size as f64)),
                                ("stage", Json::s(g.stage.label())),
                                ("display_name", Json::s(&g.display_name)),
                                ("name_match", Json::Bool(g.name_match)),
                                (
                                    "keeper",
                                    g.keeper
                                        .as_ref()
                                        .map(|p| Json::s(p.to_string_lossy()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "members",
                                    Json::Arr(
                                        g.members
                                            .iter()
                                            .map(|m| {
                                                Json::obj(vec![
                                                    (
                                                        "path",
                                                        Json::s(m.path.to_string_lossy()),
                                                    ),
                                                    (
                                                        "display_name",
                                                        Json::s(&m.display_name),
                                                    ),
                                                    (
                                                        "disposition",
                                                        Json::s(m.disposition.label()),
                                                    ),
                                                    ("protected", Json::Bool(m.protected)),
                                                    (
                                                        "system_path",
                                                        Json::Bool(m.system_path),
                                                    ),
                                                    (
                                                        "hardlink_alias",
                                                        Json::Bool(m.hardlink_alias),
                                                    ),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                                ("total_members", Json::Num(g.total_members as f64)),
                                ("omitted_members", Json::Num(g.omitted_members as f64)),
                                (
                                    "escalation",
                                    Json::Arr(
                                        g.escalation
                                            .iter()
                                            .map(|step| {
                                                Json::obj(vec![
                                                    (
                                                        "path",
                                                        Json::s(step.path.to_string_lossy()),
                                                    ),
                                                    ("tier", Json::s(step.tier.label())),
                                                    (
                                                        "bytes_to_read",
                                                        Json::Num(step.bytes_to_read as f64),
                                                    ),
                                                    (
                                                        "conditional",
                                                        Json::Bool(step.conditional),
                                                    ),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                                (
                                    "gates",
                                    Json::Arr(
                                        g.gates.iter().map(|gate| Json::s(gate.label())).collect(),
                                    ),
                                ),
                                (
                                    "reclaimable_bytes",
                                    Json::Num(g.reclaimable_bytes as f64),
                                ),
                                (
                                    "potential_reclaimable_bytes",
                                    Json::Num(g.potential_reclaimable_bytes as f64),
                                ),
                                (
                                    "delete_candidates",
                                    Json::Num(g.delete_candidates as f64),
                                ),
                                (
                                    "provisional_delete_candidates",
                                    Json::Num(g.provisional_delete_candidates as f64),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "summary",
                Json::obj(vec![
                    (
                        "input_candidates",
                        Json::Num(plan.summary.input_candidates as f64),
                    ),
                    (
                        "accepted_candidates",
                        Json::Num(plan.summary.accepted_candidates as f64),
                    ),
                    (
                        "excluded_candidates",
                        Json::Num(plan.summary.excluded_candidates as f64),
                    ),
                    (
                        "excluded_by_reason",
                        Json::Arr(
                            plan.summary
                                .excluded_by_reason
                                .iter()
                                .map(|(reason, count)| {
                                    Json::obj(vec![
                                        ("reason", Json::s(reason)),
                                        ("count", Json::Num(*count as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("groups", Json::Num(plan.summary.groups as f64)),
                    (
                        "confirmed_groups",
                        Json::Num(plan.summary.confirmed_groups as f64),
                    ),
                    (
                        "pending_groups",
                        Json::Num(plan.summary.pending_groups as f64),
                    ),
                    (
                        "omitted_groups",
                        Json::Num(plan.summary.omitted_groups as f64),
                    ),
                    (
                        "delete_candidates",
                        Json::Num(plan.summary.delete_candidates as f64),
                    ),
                    (
                        "provisional_delete_candidates",
                        Json::Num(plan.summary.provisional_delete_candidates as f64),
                    ),
                    (
                        "reclaimable_bytes",
                        Json::Num(plan.summary.reclaimable_bytes as f64),
                    ),
                    (
                        "potential_reclaimable_bytes",
                        Json::Num(plan.summary.potential_reclaimable_bytes as f64),
                    ),
                    (
                        "planned_hash_bytes",
                        Json::Num(plan.summary.planned_hash_bytes as f64),
                    ),
                    (
                        "conditional_hash_bytes",
                        Json::Num(plan.summary.conditional_hash_bytes as f64),
                    ),
                    (
                        "input_truncated",
                        Json::Bool(plan.summary.input_truncated),
                    ),
                    (
                        "output_truncated",
                        Json::Bool(plan.summary.output_truncated),
                    ),
                ]),
            ),
            ("files_scanned", Json::Num(*files_scanned as f64)),
            ("excluded_copies", Json::Num(*excluded_copies as f64)),
            ("truncated", Json::Bool(*truncated)),
            (
                "note",
                Json::s(
                    "read-only metadata-only plan; no content read and nothing removed - groups are pending host hash confirmation, reclaim is potential, no delete list is releasable from this plan",
                ),
            ),
        ]),
        AgentResponse::OrganizePlanned {
            root,
            plan,
            files_scanned,
            excluded_entries,
            truncated,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("base", Json::s(plan.base.to_string_lossy())),
            ("collision", Json::s(plan.collision.label())),
            ("can_execute", Json::Bool(plan.can_execute())),
            (
                "moves",
                Json::Arr(
                    plan.moves
                        .iter()
                        .map(|m| {
                            Json::obj(vec![
                                ("from", Json::s(m.from.to_string_lossy())),
                                ("to", Json::s(m.to.to_string_lossy())),
                                ("desired_to", Json::s(m.desired_to.to_string_lossy())),
                                ("rule_index", Json::Num(m.rule_index as f64)),
                                ("rule_name", Json::s(&m.rule_name)),
                                ("size", Json::Num(m.size as f64)),
                                ("kind", Json::s(m.kind.label())),
                                ("status", Json::s(m.status.label())),
                                (
                                    "renamed_for_collision",
                                    Json::Bool(m.renamed_for_collision),
                                ),
                                (
                                    "depends_on_vacating",
                                    m.depends_on_vacating
                                        .as_ref()
                                        .map(|p| Json::s(p.to_string_lossy()))
                                        .unwrap_or(Json::Null),
                                ),
                                ("needs_temp_staging", Json::Bool(m.needs_temp_staging)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "execution_order",
                Json::Arr(
                    plan.execution_order
                        .iter()
                        .map(|i| Json::Num(*i as f64))
                        .collect(),
                ),
            ),
            (
                "dirs_to_create",
                Json::Arr(
                    plan.dirs_to_create
                        .iter()
                        .map(|p| Json::s(p.to_string_lossy()))
                        .collect(),
                ),
            ),
            (
                "dirs_to_remove",
                Json::Arr(
                    plan.dirs_to_remove
                        .iter()
                        .map(|p| Json::s(p.to_string_lossy()))
                        .collect(),
                ),
            ),
            (
                "folders",
                Json::Arr(
                    plan.folders
                        .iter()
                        .map(|f| {
                            Json::obj(vec![
                                ("folder", Json::s(f.folder.to_string_lossy())),
                                ("moves", Json::Num(f.moves as f64)),
                                ("bytes", Json::Num(f.bytes as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "rule_reports",
                Json::Arr(
                    plan.rule_reports
                        .iter()
                        .map(|r| {
                            Json::obj(vec![
                                ("rule_index", Json::Num(r.rule_index as f64)),
                                ("rule_name", Json::s(&r.rule_name)),
                                ("enabled", Json::Bool(r.enabled)),
                                ("valid", Json::Bool(r.valid)),
                                ("would_match", Json::Num(r.would_match as f64)),
                                ("matched", Json::Num(r.matched as f64)),
                                ("ready", Json::Num(r.ready as f64)),
                                ("blocked", Json::Num(r.blocked as f64)),
                                ("skipped", Json::Num(r.skipped as f64)),
                                ("unchanged", Json::Num(r.unchanged as f64)),
                                ("shadowed", Json::Bool(r.shadowed)),
                                ("unused", Json::Bool(r.unused)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "rule_issues",
                Json::Arr(
                    plan.rule_issues
                        .iter()
                        .map(|i| {
                            Json::obj(vec![
                                ("rule_index", Json::Num(i.rule_index as f64)),
                                ("rule_name", Json::s(&i.rule_name)),
                                ("issue", Json::s(i.kind.label())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "unmatched",
                Json::Arr(
                    plan.unmatched
                        .iter()
                        .map(|p| Json::s(p.to_string_lossy()))
                        .collect(),
                ),
            ),
            (
                "excluded",
                Json::Arr(
                    plan.excluded
                        .iter()
                        .map(|e| {
                            Json::obj(vec![
                                ("path", Json::s(e.path.to_string_lossy())),
                                ("reason", Json::s(e.reason.label())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "summary",
                Json::obj(vec![
                    ("candidates", Json::Num(plan.summary.candidates as f64)),
                    ("matched", Json::Num(plan.summary.matched as f64)),
                    ("ready", Json::Num(plan.summary.ready as f64)),
                    ("unchanged", Json::Num(plan.summary.unchanged as f64)),
                    ("skipped", Json::Num(plan.summary.skipped as f64)),
                    ("blocked", Json::Num(plan.summary.blocked as f64)),
                    ("unmatched", Json::Num(plan.summary.unmatched as f64)),
                    ("excluded", Json::Num(plan.summary.excluded as f64)),
                    ("ready_bytes", Json::Num(plan.summary.ready_bytes as f64)),
                    (
                        "folders_to_create",
                        Json::Num(plan.summary.folders_to_create as f64),
                    ),
                    ("invalid_rules", Json::Num(plan.summary.invalid_rules as f64)),
                    (
                        "input_truncated",
                        Json::Bool(plan.summary.input_truncated),
                    ),
                    (
                        "output_truncated",
                        Json::Bool(plan.summary.output_truncated),
                    ),
                ]),
            ),
            ("files_scanned", Json::Num(*files_scanned as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("truncated", Json::Bool(*truncated)),
            (
                "note",
                Json::s(
                    "read-only organize-by-rules dry-run plan; nothing moved or created, execution stays with the host/GUI after confirmation",
                ),
            ),
        ]),
        AgentResponse::TransferPlanned {
            root,
            dest,
            plan,
            files_scanned,
            excluded_entries,
            truncated,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("dest", Json::s(dest.to_string_lossy())),
            ("conflict", Json::s(plan.conflict.label())),
            ("verify", Json::s(plan.verify.label())),
            ("order", Json::s(plan.order.label())),
            ("workers", Json::Num(plan.workers as f64)),
            (
                "bandwidth_bps",
                plan.bandwidth_bps
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            ("chunk_bytes", Json::Num(plan.chunk_bytes as f64)),
            ("can_execute", Json::Bool(plan.can_execute())),
            (
                "entries",
                Json::Arr(
                    plan.entries
                        .iter()
                        .map(|e| {
                            Json::obj(vec![
                                ("src", Json::s(e.src.to_string_lossy())),
                                ("rel", Json::s(e.rel.to_string_lossy())),
                                ("dest", Json::s(e.dest.to_string_lossy())),
                                ("size", Json::Num(e.size as f64)),
                                ("bytes_to_write", Json::Num(e.bytes_to_write as f64)),
                                ("action", Json::s(e.action.label())),
                                (
                                    "resume_offset",
                                    match e.action {
                                        crabby_core::transfer_plan::TransferAction::Resume {
                                            offset,
                                        } => Json::Num(offset as f64),
                                        _ => Json::Null,
                                    },
                                ),
                                (
                                    "block_reason",
                                    match e.action {
                                        crabby_core::transfer_plan::TransferAction::Blocked(
                                            r,
                                        ) => Json::s(r.label()),
                                        _ => Json::Null,
                                    },
                                ),
                                (
                                    "exclude_reason",
                                    match e.action {
                                        crabby_core::transfer_plan::TransferAction::Excluded(
                                            r,
                                        ) => Json::s(r.label()),
                                        _ => Json::Null,
                                    },
                                ),
                                (
                                    "resume_rejected",
                                    e.resume_rejected
                                        .map(|r| Json::s(r.label()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "sequence",
                                    e.sequence
                                        .map(|n| Json::Num(n as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "worker",
                                    e.worker
                                        .map(|n| Json::Num(n as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                ("chunks", Json::Num(e.chunks as f64)),
                                (
                                    "checkpoints",
                                    Json::Arr(
                                        e.checkpoints
                                            .iter()
                                            .map(|n| Json::Num(*n as f64))
                                            .collect(),
                                    ),
                                ),
                                ("verify_mode", Json::s(e.verify.mode.label())),
                                (
                                    "verify_ranges",
                                    Json::Arr(
                                        e.verify
                                            .ranges
                                            .iter()
                                            .map(|(a, b)| {
                                                Json::Arr(vec![
                                                    Json::Num(*a as f64),
                                                    Json::Num(*b as f64),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                                (
                                    "verify_bytes_to_read",
                                    Json::Num(e.verify.bytes_to_read as f64),
                                ),
                                (
                                    "eta_millis",
                                    e.eta_millis
                                        .map(|n| Json::Num(n as f64))
                                        .unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "lanes",
                Json::Arr(
                    plan.lanes
                        .iter()
                        .map(|l| {
                            Json::obj(vec![
                                ("worker", Json::Num(l.worker as f64)),
                                ("entries", Json::Num(l.entries as f64)),
                                ("bytes_to_write", Json::Num(l.bytes_to_write as f64)),
                                (
                                    "eta_millis",
                                    l.eta_millis
                                        .map(|n| Json::Num(n as f64))
                                        .unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "dirs_to_create",
                Json::Arr(
                    plan.dirs_to_create
                        .iter()
                        .map(|d| Json::s(d.to_string_lossy()))
                        .collect(),
                ),
            ),
            (
                "summary",
                Json::obj(vec![
                    ("candidates", Json::Num(plan.summary.candidates as f64)),
                    ("actionable", Json::Num(plan.summary.actionable as f64)),
                    ("copy", Json::Num(plan.summary.copy as f64)),
                    ("resume", Json::Num(plan.summary.resume as f64)),
                    ("overwrite", Json::Num(plan.summary.overwrite as f64)),
                    ("rename_to", Json::Num(plan.summary.rename_to as f64)),
                    (
                        "skip_identical",
                        Json::Num(plan.summary.skip_identical as f64),
                    ),
                    (
                        "skip_conflict",
                        Json::Num(plan.summary.skip_conflict as f64),
                    ),
                    (
                        "skip_newer_dest",
                        Json::Num(plan.summary.skip_newer_dest as f64),
                    ),
                    ("blocked", Json::Num(plan.summary.blocked as f64)),
                    ("excluded", Json::Num(plan.summary.excluded as f64)),
                    ("dirs", Json::Num(plan.summary.dirs as f64)),
                    (
                        "resume_rejected",
                        Json::Num(plan.summary.resume_rejected as f64),
                    ),
                    ("total_bytes", Json::Num(plan.summary.total_bytes as f64)),
                    (
                        "bytes_to_write",
                        Json::Num(plan.summary.bytes_to_write as f64),
                    ),
                    (
                        "bytes_saved_identical",
                        Json::Num(plan.summary.bytes_saved_identical as f64),
                    ),
                    (
                        "bytes_saved_resume",
                        Json::Num(plan.summary.bytes_saved_resume as f64),
                    ),
                    ("verify_bytes", Json::Num(plan.summary.verify_bytes as f64)),
                    (
                        "dirs_to_create",
                        Json::Num(plan.summary.dirs_to_create as f64),
                    ),
                    (
                        "eta_millis",
                        plan.summary
                            .eta_millis
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "free_space_ok",
                        plan.summary
                            .free_space_ok
                            .map(Json::Bool)
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "free_space_shortfall",
                        Json::Num(plan.summary.free_space_shortfall as f64),
                    ),
                    ("input_truncated", Json::Bool(plan.summary.input_truncated)),
                    (
                        "existing_truncated",
                        Json::Bool(plan.summary.existing_truncated),
                    ),
                    (
                        "output_truncated",
                        Json::Bool(plan.summary.output_truncated),
                    ),
                ]),
            ),
            ("files_scanned", Json::Num(*files_scanned as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("truncated", Json::Bool(*truncated)),
            (
                "note",
                Json::s(
                    "read-only transfer dry-run plan; nothing copied or created, actionable entries release only against the confirmation token and host re-validation",
                ),
            ),
        ]),
        AgentResponse::StorageAnalyzed {
            root,
            files,
            dirs,
            symlinks,
            logical_bytes,
            unique_bytes,
            allocated_bytes,
            visited,
            skipped,
            truncated,
            folders,
            categories,
            extensions,
            largest,
            stale,
            stale_count,
            stale_bytes,
        } => {
            let file_json = |f: &crabby_core::AgentStorageFile| {
                Json::obj(vec![
                    ("path", Json::s(f.path.to_string_lossy())),
                    ("size", Json::Num(f.size as f64)),
                    ("modified_unix", Json::Num(f.modified_unix as f64)),
                    ("hardlink_duplicate", Json::Bool(f.hardlink_duplicate)),
                ])
            };
            let rollup = |rows: &[(String, u64, u64)]| {
                Json::Arr(
                    rows.iter()
                        .map(|(name, count, bytes)| {
                            Json::obj(vec![
                                ("name", Json::s(name)),
                                ("files", Json::Num(*count as f64)),
                                ("bytes", Json::Num(*bytes as f64)),
                            ])
                        })
                        .collect(),
                )
            };
            Json::obj(vec![
                ("root", Json::s(root.to_string_lossy())),
                ("files", Json::Num(*files as f64)),
                ("dirs", Json::Num(*dirs as f64)),
                ("symlinks", Json::Num(*symlinks as f64)),
                ("logical_bytes", Json::Num(*logical_bytes as f64)),
                ("unique_bytes", Json::Num(*unique_bytes as f64)),
                ("allocated_bytes", Json::Num(*allocated_bytes as f64)),
                ("visited", Json::Num(*visited as f64)),
                ("skipped", Json::Num(*skipped as f64)),
                ("truncated", Json::Bool(*truncated)),
                (
                    "folders",
                    Json::Arr(
                        folders
                            .iter()
                            .map(|f| {
                                Json::obj(vec![
                                    ("path", Json::s(f.path.to_string_lossy())),
                                    ("total_files", Json::Num(f.total_files as f64)),
                                    (
                                        "total_logical_bytes",
                                        Json::Num(f.total_logical_bytes as f64),
                                    ),
                                    (
                                        "total_unique_bytes",
                                        Json::Num(f.total_unique_bytes as f64),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("categories", rollup(categories)),
                ("extensions", rollup(extensions)),
                (
                    "largest",
                    Json::Arr(largest.iter().map(file_json).collect()),
                ),
                ("stale", Json::Arr(stale.iter().map(file_json).collect())),
                ("stale_count", Json::Num(*stale_count as f64)),
                ("stale_bytes", Json::Num(*stale_bytes as f64)),
                (
                    "note",
                    Json::s("read-only storage analysis; nothing moved or deleted"),
                ),
            ])
        }
        AgentResponse::CleanupPlanned {
            root,
            scanned_at_unix,
            visited,
            files,
            dirs,
            symlinks,
            candidates,
            totals,
            reclaimable_bytes,
            preselected_bytes,
            excluded_entries,
            skipped_hidden,
            depth_limited_dirs,
            error_count,
            truncated,
            plan_fingerprint,
        } => Json::obj(vec![
            ("root", Json::s(root.to_string_lossy())),
            ("scanned_at_unix", Json::Num(*scanned_at_unix as f64)),
            ("visited", Json::Num(*visited as f64)),
            ("files", Json::Num(*files as f64)),
            ("dirs", Json::Num(*dirs as f64)),
            ("symlinks", Json::Num(*symlinks as f64)),
            (
                "candidates",
                Json::Arr(
                    candidates
                        .iter()
                        .map(|c| {
                            Json::obj(vec![
                                ("path", Json::s(c.path.to_string_lossy())),
                                ("category", Json::s(c.category.tag())),
                                ("size", Json::Num(c.size as f64)),
                                (
                                    "reclaimable_bytes",
                                    Json::Num(c.reclaimable_bytes as f64),
                                ),
                                ("modified_unix", Json::Num(c.modified_unix as f64)),
                                ("is_dir", Json::Bool(c.is_dir)),
                                ("is_symlink", Json::Bool(c.is_symlink)),
                                ("link_count", Json::Num(c.link_count as f64)),
                                ("preselected", Json::Bool(c.preselected)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "totals",
                Json::Arr(
                    totals
                        .iter()
                        .map(|t| {
                            Json::obj(vec![
                                ("category", Json::s(t.category.tag())),
                                ("label", Json::s(t.category.label())),
                                ("items", Json::Num(t.items as f64)),
                                ("logical_bytes", Json::Num(t.logical_bytes as f64)),
                                (
                                    "reclaimable_bytes",
                                    Json::Num(t.reclaimable_bytes as f64),
                                ),
                                ("listed", Json::Num(t.listed as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("reclaimable_bytes", Json::Num(*reclaimable_bytes as f64)),
            ("preselected_bytes", Json::Num(*preselected_bytes as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("skipped_hidden", Json::Num(*skipped_hidden as f64)),
            (
                "depth_limited_dirs",
                Json::Num(*depth_limited_dirs as f64),
            ),
            ("error_count", Json::Num(*error_count as f64)),
            ("truncated", Json::Bool(*truncated)),
            (
                "complete",
                Json::Bool(!*truncated && *error_count == 0 && *depth_limited_dirs == 0),
            ),
            ("plan_fingerprint", Json::s(plan_fingerprint)),
            (
                "note",
                Json::s(
                    "read-only cleanup recommendations; nothing trashed - execution stays with the human in Explorer or files.trash, one path at a time",
                ),
            ),
        ]),
        AgentResponse::IndexStatus {
            path,
            file_bytes,
            status,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("file_bytes", Json::Num(*file_bytes as f64)),
            ("root_count", Json::Num(status.root_count() as f64)),
            ("entries", Json::Num(status.entries as f64)),
            ("files", Json::Num(status.files as f64)),
            ("folders", Json::Num(status.folders as f64)),
            ("symlinks", Json::Num(status.symlinks as f64)),
            ("hidden", Json::Num(status.hidden as f64)),
            ("total_bytes", Json::Num(status.total_bytes as f64)),
            ("content_docs", Json::Num(status.content_docs as f64)),
            ("content_terms", Json::Num(status.content_terms as f64)),
            ("built_unix", Json::Num(status.built_unix as f64)),
            ("truncated", Json::Bool(status.truncated)),
            (
                "estimated_memory_bytes",
                Json::Num(status.estimated_memory_bytes as f64),
            ),
        ]),
        AgentResponse::SavedSearches { path, collections } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            (
                "collections",
                Json::Arr(
                    collections
                        .iter()
                        .map(|c| {
                            Json::obj(vec![
                                ("name", Json::s(&c.name)),
                                ("query", Json::s(&c.query)),
                                ("root_count", Json::Num(c.root_count as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
        AgentResponse::Properties {
            path,
            properties,
            tag_format,
            tags,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("name", Json::s(&properties.name)),
            ("extension", Json::s(&properties.extension)),
            ("kind", Json::s(&properties.kind_label)),
            ("is_dir", Json::Bool(properties.is_dir)),
            ("is_symlink", Json::Bool(properties.is_symlink)),
            ("link_broken", Json::Bool(properties.link_broken)),
            (
                "link_target",
                properties
                    .link_target
                    .as_ref()
                    .map(|t| Json::s(t.to_string_lossy()))
                    .unwrap_or(Json::Null),
            ),
            ("size", Json::Num(properties.size as f64)),
            (
                "size_on_disk",
                properties
                    .size_on_disk
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "created_unix",
                properties
                    .created_unix
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "modified_unix",
                properties
                    .modified_unix
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "accessed_unix",
                properties
                    .accessed_unix
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            ("readonly", Json::Bool(properties.readonly)),
            ("hidden", Json::Bool(properties.hidden)),
            (
                "unix_mode",
                properties
                    .unix_mode
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "unix_mode_symbolic",
                properties
                    .unix_mode_symbolic
                    .as_ref()
                    .map(Json::s)
                    .unwrap_or(Json::Null),
            ),
            ("tag_format", Json::s(tag_format)),
            (
                "tags",
                Json::Arr(
                    tags.iter()
                        .map(|(k, v)| {
                            Json::obj(vec![("field", Json::s(k)), ("value", Json::s(v))])
                        })
                        .collect(),
                ),
            ),
        ]),
        AgentResponse::FolderCustomization {
            path,
            customization,
        } => {
            let display = |text: &Option<crabby_core::folder_custom::DisplayText>| match text {
                None => Json::Null,
                Some(crabby_core::folder_custom::DisplayText::Plain(value)) => Json::obj(vec![
                    ("kind", Json::s("plain")),
                    ("text", Json::s(value)),
                ]),
                Some(crabby_core::folder_custom::DisplayText::Resource { module, id }) => {
                    Json::obj(vec![
                        ("kind", Json::s("resource")),
                        ("module", Json::s(module)),
                        ("id", Json::Num(*id as f64)),
                    ])
                }
            };
            Json::obj(vec![
                ("path", Json::s(path.to_string_lossy())),
                ("display_name", display(&customization.display_name)),
                (
                    "localized_names",
                    Json::Arr(
                        customization
                            .localized_names
                            .iter()
                            .map(|(locale, name)| {
                                Json::obj(vec![
                                    ("locale", Json::s(locale)),
                                    ("name", Json::s(name)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("info_tip", display(&customization.info_tip)),
                (
                    "icon",
                    customization
                        .icon
                        .as_ref()
                        .map(|icon| {
                            Json::obj(vec![
                                ("raw", Json::s(&icon.raw)),
                                ("path", Json::s(&icon.path)),
                                ("index", Json::Num(icon.index as f64)),
                                ("kind", Json::s(icon.kind.label())),
                                ("leaves_folder", Json::Bool(icon.kind.leaves_folder())),
                            ])
                        })
                        .unwrap_or(Json::Null),
                ),
                (
                    "folder_type",
                    customization
                        .folder_type
                        .as_ref()
                        .map(Json::s)
                        .unwrap_or(Json::Null),
                ),
                (
                    "confirm_file_op",
                    customization
                        .confirm_file_op
                        .map(Json::Bool)
                        .unwrap_or(Json::Null),
                ),
                (
                    "no_sharing",
                    customization.no_sharing.map(Json::Bool).unwrap_or(Json::Null),
                ),
                (
                    "clsid",
                    customization.clsid.as_ref().map(Json::s).unwrap_or(Json::Null),
                ),
                (
                    "default_drop_effect",
                    customization
                        .default_drop_effect
                        .map(|n| Json::Num(n as f64))
                        .unwrap_or(Json::Null),
                ),
                (
                    "sort_role",
                    customization
                        .sort_role
                        .as_ref()
                        .map(Json::s)
                        .unwrap_or(Json::Null),
                ),
                (
                    "view_mode",
                    customization
                        .view_mode
                        .as_ref()
                        .map(Json::s)
                        .unwrap_or(Json::Null),
                ),
                (
                    "sources",
                    Json::Arr(
                        customization
                            .sources
                            .iter()
                            .map(|source| Json::s(source.label()))
                            .collect(),
                    ),
                ),
                (
                    "diagnostics",
                    Json::Arr(customization.diagnostics.iter().map(Json::s).collect()),
                ),
                (
                    "note",
                    Json::s(
                        "read-only; resource strings reported not resolved, icon classified not loaded, symlinked customization files refused",
                    ),
                ),
            ])
        }
        AgentResponse::Preview {
            path,
            handler,
            handler_label,
            lines,
            fields,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("handler", Json::s(handler)),
            ("handler_label", Json::s(handler_label)),
            ("lines", Json::Arr(lines.iter().map(Json::s).collect())),
            (
                "fields",
                Json::Arr(
                    fields
                        .iter()
                        .map(|(k, v)| {
                            Json::obj(vec![("label", Json::s(k)), ("value", Json::s(v))])
                        })
                        .collect(),
                ),
            ),
            ("truncated", Json::Bool(*truncated)),
        ]),
        AgentResponse::TrashStatus {
            path,
            stats,
            healthy_items,
            orphan_files,
            orphan_infos,
            malformed_infos,
            prune_candidates,
            prune_bytes,
            max_age_days,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("items", Json::Num(stats.items as f64)),
            ("dirs", Json::Num(stats.dirs as f64)),
            ("total_bytes", Json::Num(stats.total_bytes as f64)),
            ("total_files", Json::Num(stats.total_files as f64)),
            (
                "oldest_unix",
                stats
                    .oldest_unix
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "newest_unix",
                stats
                    .newest_unix
                    .map(|n| Json::Num(n as f64))
                    .unwrap_or(Json::Null),
            ),
            ("truncated", Json::Bool(stats.truncated)),
            ("healthy_items", Json::Num(*healthy_items as f64)),
            ("orphan_files", Json::Num(*orphan_files as f64)),
            ("orphan_infos", Json::Num(*orphan_infos as f64)),
            ("malformed_infos", Json::Num(*malformed_infos as f64)),
            ("prune_candidates", Json::Num(*prune_candidates as f64)),
            ("prune_bytes", Json::Num(*prune_bytes as f64)),
            ("max_age_days", Json::Num(*max_age_days as f64)),
            (
                "note",
                Json::s("counts only; original names/paths never disclosed, nothing deleted"),
            ),
        ]),
        AgentResponse::DropPlan {
            dest,
            effect,
            accepted,
            rejected,
            legal,
            description,
        } => Json::obj(vec![
            ("dest", Json::s(dest.to_string_lossy())),
            (
                "effect",
                Json::s(match effect {
                    crabby_core::drag_drop::DropEffect::Copy => "copy",
                    crabby_core::drag_drop::DropEffect::Move => "move",
                    crabby_core::drag_drop::DropEffect::Link => "link",
                    crabby_core::drag_drop::DropEffect::None => "none",
                }),
            ),
            ("legal", Json::Bool(*legal)),
            ("description", Json::s(description)),
            (
                "accepted",
                Json::Arr(
                    accepted
                        .iter()
                        .map(|p| Json::s(p.to_string_lossy()))
                        .collect(),
                ),
            ),
            (
                "rejected",
                Json::Arr(
                    rejected
                        .iter()
                        .map(|(p, reason)| {
                            Json::obj(vec![
                                ("path", Json::s(p.to_string_lossy())),
                                ("reason", Json::s(reason)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s("read-only drop validation; nothing copied, moved, or linked"),
            ),
        ]),

        AgentResponse::CompareFolders {
            left,
            right,
            summary,
            entries,
            total_differences,
            excluded_entries,
            failures,
            truncated,
            case_collisions,
            normalization_collisions,
            non_utf8_entries,
        } => Json::obj(vec![
            ("left", Json::s(left.to_string_lossy())),
            ("right", Json::s(right.to_string_lossy())),
            ("only_left", Json::Num(summary.only_left as f64)),
            ("only_right", Json::Num(summary.only_right as f64)),
            ("identical", Json::Num(summary.identical as f64)),
            ("different", Json::Num(summary.different as f64)),
            ("type_conflicts", Json::Num(summary.type_conflicts as f64)),
            ("left_bytes", Json::Num(summary.left_bytes as f64)),
            ("right_bytes", Json::Num(summary.right_bytes as f64)),
            ("differing_bytes", Json::Num(summary.differing_bytes as f64)),
            ("total_differences", Json::Num(*total_differences as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("failures", Json::Num(*failures as f64)),
            ("truncated", Json::Bool(*truncated)),
            ("case_collisions", Json::Num(*case_collisions as f64)),
            (
                "normalization_collisions",
                Json::Num(*normalization_collisions as f64),
            ),
            ("non_utf8_entries", Json::Num(*non_utf8_entries as f64)),
            (
                "entries",
                Json::Arr(
                    entries
                        .iter()
                        .map(|e| {
                            Json::obj(vec![
                                ("rel", Json::s(&e.rel)),
                                ("status", Json::s(e.status.label())),
                                (
                                    "left_size",
                                    e.left.as_ref().map(|i| Json::Num(i.size as f64)).unwrap_or(Json::Null),
                                ),
                                (
                                    "right_size",
                                    e.right.as_ref().map(|i| Json::Num(i.size as f64)).unwrap_or(Json::Null),
                                ),
                                ("reason", Json::s(&e.reason)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s("read-only comparison; credential-named entries excluded and counted, never named"),
            ),
        ]),
        AgentResponse::SyncPlan {
            left,
            right,
            mode,
            summary,
            actions,
            total_actions,
            excluded_entries,
            from_partial_scan,
        } => Json::obj(vec![
            ("left", Json::s(left.to_string_lossy())),
            ("right", Json::s(right.to_string_lossy())),
            ("mode", Json::s(mode.label())),
            ("copies", Json::Num(summary.copies as f64)),
            ("deletes", Json::Num(summary.deletes as f64)),
            ("conflicts", Json::Num(summary.conflicts as f64)),
            ("skips", Json::Num(summary.skips as f64)),
            ("copy_bytes", Json::Num(summary.copy_bytes as f64)),
            ("delete_bytes", Json::Num(summary.delete_bytes as f64)),
            ("total_actions", Json::Num(*total_actions as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("from_partial_scan", Json::Bool(*from_partial_scan)),
            (
                "actions",
                Json::Arr(
                    actions
                        .iter()
                        .map(|a| {
                            Json::obj(vec![
                                ("rel", Json::s(&a.rel)),
                                ("kind", Json::s(a.kind.label())),
                                ("entry_kind", Json::s(a.entry_kind.label())),
                                ("bytes", Json::Num(a.bytes as f64)),
                                ("reason", Json::s(&a.reason)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s("read-only dry run; nothing copied or deleted, execution needs host/GUI confirmation"),
            ),
        ]),
        AgentResponse::NameAudit {
            path,
            scanned,
            truncated,
            issues,
            total_issues,
            excluded_entries,
            counts_by_tag,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("scanned", Json::Num(*scanned as f64)),
            ("truncated", Json::Bool(*truncated)),
            ("total_issues", Json::Num(*total_issues as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            (
                "counts_by_tag",
                Json::Arr(
                    counts_by_tag
                        .iter()
                        .map(|(tag, count)| {
                            Json::obj(vec![
                                ("tag", Json::s(*tag)),
                                ("count", Json::Num(*count as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "issues",
                Json::Arr(
                    issues
                        .iter()
                        .map(|i| {
                            Json::obj(vec![
                                ("path", Json::s(i.path.to_string_lossy())),
                                ("name", Json::s(&i.name)),
                                ("tag", Json::s(i.kind.tag())),
                                ("label", Json::s(i.kind.label())),
                                (
                                    "suggestion",
                                    i.suggestion.as_ref().map(|s| Json::s(s)).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s("read-only audit; nothing renamed, credential-named entries excluded and counted"),
            ),
        ]),
        AgentResponse::LinkScan {
            path,
            entries_seen,
            links_seen,
            ok_links,
            problems,
            total_problems,
            excluded_entries,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("entries_seen", Json::Num(*entries_seen as f64)),
            ("links_seen", Json::Num(*links_seen as f64)),
            ("ok_links", Json::Num(*ok_links as f64)),
            ("total_problems", Json::Num(*total_problems as f64)),
            ("excluded_entries", Json::Num(*excluded_entries as f64)),
            ("truncated", Json::Bool(*truncated)),
            (
                "problems",
                Json::Arr(
                    problems
                        .iter()
                        .map(|info| {
                            Json::obj(vec![
                                ("path", Json::s(info.path.to_string_lossy())),
                                (
                                    "state",
                                    Json::s(match info.state {
                                        crabby_core::links::LinkState::Broken => "broken",
                                        crabby_core::links::LinkState::Loop => "loop",
                                        crabby_core::links::LinkState::Ok => "ok",
                                        crabby_core::links::LinkState::NotALink => "not_a_link",
                                    }),
                                ),
                                (
                                    "stored_target",
                                    info.stored_target
                                        .as_ref()
                                        .map(|t| Json::s(t.to_string_lossy()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "final_target",
                                    info.final_target
                                        .as_ref()
                                        .map(|t| Json::s(t.to_string_lossy()))
                                        .unwrap_or(Json::Null),
                                ),
                                ("chain_hops", Json::Num(info.chain.len() as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "note",
                Json::s("read-only scan; nothing repointed or removed, credential-named links and targets excluded and counted, never named"),
            ),
        ]),
        AgentResponse::JournalStatus {
            path,
            file_bytes,
            dropped_lines,
            summary,
            recent,
            excluded_transactions,
            truncated,
        } => Json::obj(vec![
            ("path", Json::s(path.to_string_lossy())),
            ("file_bytes", Json::Num(*file_bytes as f64)),
            ("dropped_lines", Json::Num(*dropped_lines as f64)),
            (
                "summary",
                Json::obj(vec![
                    ("transactions", Json::Num(summary.transactions as f64)),
                    ("steps", Json::Num(summary.steps as f64)),
                    ("planned", Json::Num(summary.planned as f64)),
                    ("in_progress", Json::Num(summary.in_progress as f64)),
                    ("committed", Json::Num(summary.committed as f64)),
                    (
                        "partially_applied",
                        Json::Num(summary.partially_applied as f64),
                    ),
                    ("undone", Json::Num(summary.undone as f64)),
                    ("redone", Json::Num(summary.redone as f64)),
                    ("aborted", Json::Num(summary.aborted as f64)),
                    ("needs_recovery", Json::Num(summary.needs_recovery as f64)),
                    ("failed_steps", Json::Num(summary.failed_steps as f64)),
                    ("undoable", Json::Bool(summary.undoable)),
                    ("redoable", Json::Bool(summary.redoable)),
                    ("latest_id", Json::Num(summary.latest_id as f64)),
                ]),
            ),
            (
                "recent",
                Json::Arr(
                    recent
                        .iter()
                        .map(|txn| {
                            Json::obj(vec![
                                ("id", Json::Num(txn.id as f64)),
                                ("created_unix", Json::Num(txn.created_unix as f64)),
                                ("state", Json::s(txn.state.label())),
                                ("steps", Json::Num(txn.steps as f64)),
                                ("done_steps", Json::Num(txn.done_steps as f64)),
                                ("failed_steps", Json::Num(txn.failed_steps as f64)),
                                (
                                    "kinds",
                                    Json::Arr(
                                        txn.kinds
                                            .iter()
                                            .map(|(kind, count)| {
                                                Json::obj(vec![
                                                    ("kind", Json::s(*kind)),
                                                    ("count", Json::Num(*count as f64)),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "excluded_transactions",
                Json::Num(*excluded_transactions as f64),
            ),
            ("truncated", Json::Bool(*truncated)),
            (
                "note",
                Json::s("read-only journal status; recorded paths and labels never disclosed, credential-named transactions excluded and counted, recovery/undo execution stays with the host/GUI"),
            ),
        ]),
        AgentResponse::Trashed { original, trashed } => Json::obj(vec![
            ("original", Json::s(original.to_string_lossy())),
            ("trashed", Json::s(trashed.to_string_lossy())),
        ]),
        AgentResponse::Undone { description } | AgentResponse::Redone { description } => {
            Json::obj(vec![("description", Json::s(description))])
        }
    }
}

fn agent_error(e: AgentError) -> BusError {
    match e {
        AgentError::OutsideRoot { .. } | AgentError::PermissionDenied { .. } => {
            BusError::PermissionDenied {
                reason: e.to_string(),
            }
        }
        AgentError::NotFound { .. } => BusError::NotFound {
            reason: e.to_string(),
        },
        AgentError::Conflict { .. } => BusError::Conflict {
            reason: e.to_string(),
        },
        AgentError::InvalidInput { .. } | AgentError::LimitExceeded { .. } => {
            BusError::InvalidInput {
                reason: e.to_string(),
            }
        }
        other => BusError::Failed {
            reason: other.to_string(),
        },
    }
}

impl SemanticApp for FilesApp {
    fn app_id(&self) -> &'static str {
        "files"
    }

    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let p = |extra: &[(&str, &str, bool)]| schema(extra);
        vec![
            desc(
                "files",
                "list",
                "List a directory inside a granted root",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "stat",
                "Metadata for one path inside a granted root",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "search",
                "Recursive name search (ext:pdf, size:>1mb, !draft); content: needs its own grant",
                false,
                false,
                p(&[
                    ("root", "string", true),
                    ("query", "string", true),
                    ("include_hidden", "boolean", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "read_text",
                "Read a text file, capped by policy",
                false,
                false,
                p(&[("path", "string", true), ("max_bytes", "integer", false)]),
            ),
            desc(
                "files",
                "hash",
                "SHA-256 of one regular file inside a granted root (credential-named files denied)",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "usage",
                "Recursive folder totals (files/dirs/symlinks/bytes); denied/sensitive/hidden skipped and counted",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                ]),
            ),
            desc(
                "files",
                "checksum_verify",
                "Verify a folder (or manifest file) against its checksum manifest (SHA256SUMS/B2SUMS/B2SSUMS/MD5SUMS/.sfv/... strongest first); read-only, malformed/denied entries count as failures, weak cleans counted in weak_ok",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "duplicates_find",
                "Find duplicate files under a folder (size pre-filter + SHA-256) and return a keep/remove plan preview; read-only, nothing removed, sensitive/denied/hidden copies excluded and counted (rule: newest|oldest|shortest-path|longest-path|first-path)",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("rule", "string", false),
                ]),
            ),
            desc(
                "files",
                "duplicates_detect_plan",
                "Plan duplicate detection under a folder from metadata only (size/name pre-grouping, hash-tier escalation schedule, keeper policy, reclaimable vs potential accounting, delete-safety gates); read-only, no content read, nothing removed, sensitive/denied/hidden excluded and counted (keeper: newest|oldest|shortest-path|preferred-root)",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("keeper", "string", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "organize_plan",
                "Dry-run organize-by-rules plan under a folder (caller-supplied rules with extension/name/size/date conditions, destination and rename templates, collision policy block|skip|rename-suffix, execution order, folder creation, rule issues); read-only, nothing moved, sensitive/denied/hidden excluded and counted",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("rules", "array", false),
                    ("collision", "string", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "transfer_plan",
                "Dry-run transfer plan for a folder tree into a destination folder (conflict policy block|skip|overwrite|rename_suffix|keep_newer, verify none|size_and_mtime|sampled_hash|full_hash, worker lanes, bandwidth ETAs, checkpoints); read-only, nothing copied, sensitive/denied/hidden excluded on both sides and counted",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("dest", "string", true),
                    ("include_hidden", "boolean", false),
                    ("conflict", "string", false),
                    ("verify", "string", false),
                    ("workers", "integer", false),
                    ("bandwidth_bps", "integer", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "storage_analyze",
                "Storage analytics for a folder: logical/unique/allocated bytes, folder/category/extension rollups, largest and stale files; read-only, sensitive/denied/hidden excluded and counted",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("stale_days", "integer", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "cleanup_plan",
                "Cleanup recommendations preview for a folder (temporary/cache/old-log/installer/old-large/empty/broken-link candidates, per-category totals, honest hard-link reclaimable bytes, plan fingerprint); read-only, nothing trashed, sensitive/denied/hidden excluded during the walk and counted only, escaping links excluded entirely (categories: temporary|cache|logs|installers|old-large|empty-files|empty-folders|broken-symlinks)",
                false,
                false,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("categories", "array", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "health",
                "Grant counts/caps, trash/content/sensitive flags, audit and undo state (no root paths exposed)",
                false,
                false,
                p(&[]),
            ),
            desc(
                "files",
                "index_status",
                "Status of a persisted search-index file inside a granted root (counts only, indexed root paths never disclosed); read-only",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "saved_searches",
                "List saved searches/collections in a library sidecar inside a granted root (name, query, root count; root paths never disclosed); read-only",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "properties",
                "Property snapshot for one path inside a granted root (kind, size, dates, mode, link state, embedded-tag format/fields); read-only, credential-named paths refused",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "folder_customization",
                "Folder customization for one folder inside a granted root (Windows desktop.ini + KDE .directory merged: display name/tooltip with resource references reported not resolved, icon reference classified relative/escaping/absolute/UNC/env-var/resource/theme without loading it, folder type, ConfirmFileOp/NoSharing/CLSID/drop-effect, Dolphin sort/view, parse diagnostics); read-only, symlinked customization files refused",
                false,
                false,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "preview",
                "Preview-handler document for one file (handler identity, capped lines/fields; private-key material redacted by core handlers); read-only, credential-named paths refused",
                false,
                false,
                p(&[("path", "string", true), ("max_lines", "integer", false)]),
            ),
            desc(
                "files",
                "trash_status",
                "Status of a trash root inside a granted root (item/size stats, health counts, retention-prune candidate count); read-only, counts only, original names/paths never disclosed",
                false,
                false,
                p(&[("path", "string", true), ("max_age_days", "integer", false)]),
            ),
            desc(
                "files",
                "drop_plan",
                "Validate a drag/drop (sources, dest, effect copy|move|link): accepted sources and per-source rejection reasons; read-only, nothing copied/moved/linked",
                false,
                false,
                p(&[
                    ("sources", "array", true),
                    ("dest", "string", true),
                    ("effect", "string", false),
                ]),
            ),
            desc(
                "files",
                "compare_folders",
                "Compare two folders inside a granted root (only-left/only-right/different/type-conflict/identical, hash never|when_size_matches|always); read-only, credential-named entries excluded and counted, never named",
                false,
                false,
                p(&[
                    ("left", "string", true),
                    ("right", "string", true),
                    ("hash", "string", false),
                    ("include_hidden", "boolean", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "sync_plan",
                "Dry-run sync plan between two folders (mode mirror_left_to_right|mirror_right_to_left|update_left_to_right|update_right_to_left|two_way_newest): copy/delete/conflict/skip actions with bytes; read-only, nothing copied or deleted",
                false,
                false,
                p(&[
                    ("left", "string", true),
                    ("right", "string", true),
                    ("mode", "string", false),
                    ("hash", "string", false),
                    ("include_hidden", "boolean", false),
                    ("limit", "integer", false),
                ]),
            ),
            desc(
                "files",
                "name_audit",
                "Audit filename portability under a folder (Windows reserved/invalid/trailing issues, case and canonical-normalization sibling collisions, safe-rename suggestions); read-only, nothing renamed, credential-named entries excluded and counted",
                false,
                false,
                p(&[("path", "string", true), ("limit", "integer", false)]),
            ),
            desc(
                "files",
                "link_scan",
                "Scan a folder tree for broken or looping symbolic links (stored/final targets, chain hops); read-only, nothing repointed or removed, credential-named links and targets excluded and counted, never named",
                false,
                false,
                p(&[("path", "string", true), ("limit", "integer", false)]),
            ),
            desc(
                "files",
                "journal_status",
                "Report operation-journal status (transaction/state counts, recovery need, recent transaction metadata); read-only, recorded paths and labels never disclosed, credential-named transactions excluded and counted",
                false,
                false,
                p(&[("path", "string", true), ("limit", "integer", false)]),
            ),
            desc(
                "files",
                "copy",
                "Copy a file/folder; never overwrites (conflict: fail|skip|rename)",
                true,
                true,
                p(&[
                    ("src", "string", true),
                    ("dest", "string", true),
                    ("conflict", "string", false),
                ]),
            ),
            desc(
                "files",
                "move",
                "Move a file/folder; never overwrites",
                true,
                true,
                p(&[
                    ("src", "string", true),
                    ("dest", "string", true),
                    ("conflict", "string", false),
                ]),
            ),
            desc(
                "files",
                "rename",
                "Rename in place (bare new name)",
                true,
                true,
                p(&[("path", "string", true), ("new_name", "string", true)]),
            ),
            desc(
                "files",
                "batch_rename_plan",
                "Preview a batch rename (chains/cycles/collisions validated, ordered steps incl. temp staging); read-only, nothing renamed, execution stays with the host/GUI journal (renames: [{path, new_name}])",
                false,
                false,
                p(&[("renames", "array", true)]),
            ),
            desc(
                "files",
                "create_dir",
                "Create one directory (parent must exist)",
                true,
                true,
                p(&[("path", "string", true)]),
            ),
            desc(
                "files",
                "checksum_create",
                "Create a checksum manifest in a read-write folder (bounded recursive hashing, GNU/SFV format; algorithm sha256 default, or sha512|sha384|blake2b512|blake2s256|sha224|sha1|md5|crc32 written as SHA512SUMS|SHA384SUMS|B2SUMS|B2SSUMS|SHA224SUMS|SHA1SUMS|MD5SUMS|checksums.sfv, weak ones labelled weak; never overwrites, sensitive/denied entries excluded and counted)",
                true,
                true,
                p(&[
                    ("path", "string", true),
                    ("include_hidden", "boolean", false),
                    ("algorithm", "string", false),
                ]),
            ),
            desc(
                "files",
                "trash",
                "Move to agent trash (needs trash grant; undoable, never permanent delete)",
                true,
                true,
                p(&[("path", "string", true)]),
            ),
        ]
    }

    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        if action == "health" {
            return Ok("report files grant counts/caps and audit/undo state (read-only)".into());
        }
        let request = self.request(action, args)?;
        let plan = self.agent.plan(&request).map_err(agent_error)?;
        Ok(plan.description)
    }

    fn call(
        &mut self,
        action: &str,
        args: &Json,
        _confirmed: bool,
        _now_unix: i64,
    ) -> Result<CallOutcome, BusError> {
        if action == "health" {
            return Ok(CallOutcome::read(self.health_json()));
        }
        let request = self.request(action, args)?;
        let mutates = request.is_mutation();
        let response = self.agent.execute(request).map_err(agent_error)?;
        let result = response_json(&response);
        if !mutates {
            return Ok(CallOutcome::read(result));
        }
        // Undo token pins the core agent's top-of-stack record;
        // undo refuses if a later files mutation is on top, so
        // an undo_id can never revert the wrong operation.
        let undo = self.agent.peek_undo().map(|description| UndoToken {
            description: description.clone(),
            payload: Json::obj(vec![("expected", Json::s(description))]),
        });
        let note = if undo.is_none() {
            Some("nothing mutated (skipped); no undo recorded".into())
        } else {
            None
        };
        Ok(CallOutcome::mutated(result, undo, note))
    }

    fn undo(&mut self, token: &UndoToken, _now_unix: i64) -> Result<Json, BusError> {
        let expected = opt_str(&token.payload, "expected")?;
        if self.agent.peek_undo().as_deref() != expected {
            return Err(BusError::Conflict {
                reason: "a later files mutation is on top of the undo stack; undo it first".into(),
            });
        }
        let response = self
            .agent
            .execute(AgentRequest::Undo)
            .map_err(agent_error)?;
        Ok(response_json(&response))
    }
}

// ------------------------------------------------------------ calculator

pub struct CalculatorApp {
    api: crabby_calculator::AgentApi,
}

impl CalculatorApp {
    pub fn new(calc: crabby_calculator::Calculator) -> CalculatorApp {
        CalculatorApp {
            api: crabby_calculator::AgentApi::new(
                calc,
                crabby_calculator::AgentPermissions {
                    can_control: true,
                    ..crabby_calculator::AgentPermissions::default()
                },
            ),
        }
    }
}

/// Largest integer this bus's JSON number (f64) holds exactly:
/// 2^53. Above it, adjacent integers collapse to the same f64,
/// so a numeric programmer operand would already be corrupted
/// before it reaches the calculator — the full u64 range is
/// only reachable as a decimal string.
const MAX_EXACT_JSON_INT: f64 = 9_007_199_254_740_992.0;

/// One `calculator.programmer` operand (`a`/`b`): an integer
/// number up to 2^53, or a decimal string covering the full
/// u64 range. `Ok(None)` only when the key is absent; a
/// present-but-invalid value (fraction, negative, >2^53 number,
/// non-decimal/overflowing string, null, bool, …) is an error,
/// never silently defaulted.
fn programmer_operand(args: &Json, key: &str) -> Result<Option<u64>, BusError> {
    let invalid = |reason: String| BusError::InvalidInput { reason };
    match args.get(key) {
        None => Ok(None),
        Some(Json::Num(n)) => {
            if !n.is_finite() || n.fract() != 0.0 || *n < 0.0 {
                Err(invalid(format!(
                    "{key} must be a non-negative integer or a decimal string"
                )))
            } else if *n > MAX_EXACT_JSON_INT {
                Err(invalid(format!(
                    "{key} exceeds 2^53, where JSON numbers stop being exact; \
                     pass it as a decimal string"
                )))
            } else {
                Ok(Some(*n as u64))
            }
        }
        Some(Json::Str(s)) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid(format!(
                    "{key} string must be decimal digits only (0..=18446744073709551615)"
                )));
            }
            s.parse::<u64>().map(Some).map_err(|_| {
                invalid(format!(
                    "{key} string exceeds the u64 range (max 18446744073709551615)"
                ))
            })
        }
        Some(_) => Err(invalid(format!(
            "{key} must be a non-negative integer or a decimal string"
        ))),
    }
}

/// Input schema for `calculator.programmer`: operands are an
/// exact-range integer or a full-range decimal string (see
/// [`programmer_operand`]); the result `value` is likewise a
/// decimal string, since a 64-bit result does not survive f64.
fn programmer_schema() -> Json {
    let operand = || {
        Json::obj(vec![(
            "anyOf",
            Json::Arr(vec![
                Json::obj(vec![
                    ("type", Json::s("integer")),
                    ("minimum", Json::Num(0.0)),
                    ("maximum", Json::Num(MAX_EXACT_JSON_INT)),
                ]),
                Json::obj(vec![
                    ("type", Json::s("string")),
                    ("pattern", Json::s("^[0-9]+$")),
                    (
                        "description",
                        Json::s("decimal string form of a u64; required above 2^53, where JSON numbers lose integer precision"),
                    ),
                ]),
            ]),
        )])
    };
    Json::obj(vec![
        ("type", Json::s("object")),
        (
            "properties",
            Json::obj(vec![
                ("op", Json::obj(vec![("type", Json::s("string"))])),
                ("a", operand()),
                ("b", operand()),
                ("bits", Json::obj(vec![("type", Json::s("integer"))])),
            ]),
        ),
        (
            "required",
            Json::Arr(vec![Json::s("op"), Json::s("a"), Json::s("bits")]),
        ),
    ])
}

impl SemanticApp for CalculatorApp {
    fn app_id(&self) -> &'static str {
        "calculator"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc(
                "calculator",
                "evaluate",
                "Evaluate an expression (angle_mode: deg|rad)",
                false,
                false,
                schema(&[
                    ("expression", "string", true),
                    ("angle_mode", "string", false),
                ]),
            ),
            desc(
                "calculator",
                "convert",
                "Convert between units in a category",
                false,
                false,
                schema(&[
                    ("category", "string", true),
                    ("value", "number", true),
                    ("from", "string", true),
                    ("to", "string", true),
                ]),
            ),
            desc(
                "calculator",
                "history",
                "Calculation history tape",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "calculator",
                "memory",
                "Memory register value",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "calculator",
                "convert_typed",
                "Convert a typed quantity (e.g. 26.2 mi) to a named unit",
                false,
                false,
                schema(&[("text", "string", true), ("to", "string", true)]),
            ),
            desc(
                "calculator",
                "stats",
                "Summary statistics for a typed dataset (refuses overflow/non-finite results)",
                false,
                false,
                schema(&[("dataset", "string", true)]),
            ),
            desc(
                "calculator",
                "graph_roots",
                "Roots of an expression in x over [lo, hi]",
                false,
                false,
                schema(&[
                    ("expression", "string", true),
                    ("lo", "number", true),
                    ("hi", "number", true),
                ]),
            ),
            desc(
                "calculator",
                "graph_integrate",
                "Definite integral of an expression in x over [lo, hi]",
                false,
                false,
                schema(&[
                    ("expression", "string", true),
                    ("lo", "number", true),
                    ("hi", "number", true),
                ]),
            ),
            desc(
                "calculator",
                "date_diff",
                "Days, business days and breakdown between YYYY-MM-DD dates",
                false,
                false,
                schema(&[("from", "string", true), ("to", "string", true)]),
            ),
            desc(
                "calculator",
                "programmer",
                "Bitwise operation within a word size (8/16/32/64); a/b are integers up to 2^53 or decimal strings (full u64), value is a decimal string",
                false,
                false,
                programmer_schema(),
            ),
            desc(
                "calculator",
                "health",
                "Health summary: counts, caps and policy flags (no content)",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "calculator",
                "factor",
                "Prime factorisation of an exact integer in 2..=2^53",
                false,
                false,
                schema(&[("n", "integer", true)]),
            ),
            desc(
                "calculator",
                "anova",
                "One-way ANOVA over groups separated by ';' (F, df, p, eta-squared)",
                false,
                false,
                schema(&[("groups", "string", true)]),
            ),
            desc(
                "calculator",
                "quadratic",
                "Roots of a*x^2 + b*x + c = 0 (real, double, complex, linear, none, identity)",
                false,
                false,
                schema(&[
                    ("a", "number", true),
                    ("b", "number", true),
                    ("c", "number", true),
                ]),
            ),
            desc(
                "calculator",
                "clear_history",
                "Clear the history tape (not undoable)",
                true,
                true,
                schema(&[]),
            ),
            desc(
                "calculator",
                "set_memory",
                "Set or clear (value: null) the memory register",
                true,
                true,
                schema(&[("value", "number", false)]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "evaluate" => {
                let mode = match opt_str(args, "angle_mode")?.unwrap_or("deg") {
                    "deg" => crabby_calculator::AngleMode::Deg,
                    "rad" => crabby_calculator::AngleMode::Rad,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("angle_mode must be deg|rad, got {other:?}"),
                        })
                    }
                };
                let v = self
                    .api
                    .evaluate(arg_str(args, "expression")?, mode, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("value", Json::Num(v))])))
            }
            "convert" => {
                let v = self
                    .api
                    .convert(
                        arg_str(args, "category")?,
                        arg_f64(args, "value")?,
                        arg_str(args, "from")?,
                        arg_str(args, "to")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("value", Json::Num(v))])))
            }
            "history" => {
                let entries: Vec<Json> = self
                    .api
                    .history()
                    .map_err(classify)?
                    .iter()
                    .map(|h| {
                        Json::obj(vec![
                            ("expression", Json::s(&h.expression)),
                            ("result", Json::Num(h.result)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "entries",
                    Json::Arr(entries),
                )])))
            }
            "memory" => {
                let v = self.api.memory().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "value",
                    v.map(Json::Num).unwrap_or(Json::Null),
                )])))
            }
            "convert_typed" => {
                let v = self
                    .api
                    .convert_typed(arg_str(args, "text")?, arg_str(args, "to")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("value", Json::Num(v))])))
            }
            "stats" => {
                let s = self
                    .api
                    .stats(arg_str(args, "dataset")?, now)
                    .map_err(|e| {
                        // The calculator facade refuses non-finite
                        // summaries itself (naming the fields); that
                        // is a property of the caller's dataset, so
                        // it is invalid_input on the bus, not a
                        // generic failure.
                        if e.contains("statistics overflow") {
                            BusError::InvalidInput { reason: e }
                        } else {
                            classify(e)
                        }
                    })?;
                // JSON has no infinity/NaN: a non-finite field
                // would serialize as a silent null, indistinct
                // from a legitimately absent sample statistic.
                // Refuse the whole result and name the fields
                // that overflowed instead.
                let fields: [(&str, Option<f64>); 14] = [
                    ("sum", Some(s.sum)),
                    ("mean", Some(s.mean)),
                    ("median", Some(s.median)),
                    ("min", Some(s.min)),
                    ("max", Some(s.max)),
                    ("range", Some(s.range)),
                    ("variance_population", Some(s.variance_population)),
                    ("variance_sample", s.variance_sample),
                    ("stdev_population", Some(s.stdev_population)),
                    ("stdev_sample", s.stdev_sample),
                    ("q1", Some(s.q1)),
                    ("q3", Some(s.q3)),
                    ("iqr", Some(s.iqr)),
                    ("modes", s.modes.iter().copied().find(|m| !m.is_finite())),
                ];
                let overflowed: Vec<&str> = fields
                    .iter()
                    .filter(|(_, v)| v.is_some_and(|v| !v.is_finite()))
                    .map(|(name, _)| *name)
                    .collect();
                if !overflowed.is_empty() {
                    return Err(BusError::InvalidInput {
                        reason: format!(
                            "statistics overflow: {} not finite for this dataset; \
                             refusing to report null",
                            overflowed.join(", ")
                        ),
                    });
                }
                let opt = |v: Option<f64>| v.map(Json::Num).unwrap_or(Json::Null);
                Ok(CallOutcome::read(Json::obj(vec![
                    ("count", Json::Num(s.count as f64)),
                    ("sum", Json::Num(s.sum)),
                    ("mean", Json::Num(s.mean)),
                    ("median", Json::Num(s.median)),
                    (
                        "modes",
                        Json::Arr(s.modes.iter().map(|m| Json::Num(*m)).collect()),
                    ),
                    ("min", Json::Num(s.min)),
                    ("max", Json::Num(s.max)),
                    ("range", Json::Num(s.range)),
                    ("variance_population", Json::Num(s.variance_population)),
                    ("variance_sample", opt(s.variance_sample)),
                    ("stdev_population", Json::Num(s.stdev_population)),
                    ("stdev_sample", opt(s.stdev_sample)),
                    ("q1", Json::Num(s.q1)),
                    ("q3", Json::Num(s.q3)),
                    ("iqr", Json::Num(s.iqr)),
                ])))
            }
            "graph_roots" => {
                let roots = self
                    .api
                    .graph_roots(
                        arg_str(args, "expression")?,
                        arg_f64(args, "lo")?,
                        arg_f64(args, "hi")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "roots",
                    Json::Arr(roots.iter().map(|r| Json::Num(*r)).collect()),
                )])))
            }
            "graph_integrate" => {
                let v = self
                    .api
                    .graph_integrate(
                        arg_str(args, "expression")?,
                        arg_f64(args, "lo")?,
                        arg_f64(args, "hi")?,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![("value", Json::Num(v))])))
            }
            "date_diff" => {
                let parse = |key: &str| -> Result<crabby_calculator::analysis::Date, BusError> {
                    let text = arg_str(args, key)?;
                    let mut parts = text.split('-');
                    let (y, m, d) = (parts.next(), parts.next(), parts.next());
                    let parsed = match (y, m, d, parts.next()) {
                        (Some(y), Some(m), Some(d), None) => {
                            match (y.parse::<i64>(), m.parse::<u32>(), d.parse::<u32>()) {
                                (Ok(y), Ok(m), Ok(d)) => {
                                    crabby_calculator::analysis::Date::new(y, m, d)
                                }
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    parsed.ok_or_else(|| BusError::InvalidInput {
                        reason: format!("{key} must be a valid YYYY-MM-DD date"),
                    })
                };
                let (days, business, breakdown) = self
                    .api
                    .date_diff(parse("from")?, parse("to")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("days", Json::Num(days as f64)),
                    ("business_days", Json::Num(business as f64)),
                    (
                        "breakdown",
                        breakdown
                            .map(|(y, m, d)| {
                                Json::obj(vec![
                                    ("years", Json::Num(y as f64)),
                                    ("months", Json::Num(m as f64)),
                                    ("days", Json::Num(d as f64)),
                                ])
                            })
                            .unwrap_or(Json::Null),
                    ),
                ])))
            }
            "programmer" => {
                let bits = arg_u64(args, "bits")?;
                let bits = u32::try_from(bits).map_err(|_| BusError::InvalidInput {
                    reason: "bits must be 8, 16, 32 or 64".into(),
                })?;
                // Absent `b` defaults to 0 (unary ops); a
                // present-but-invalid `b` is an error, never a
                // silent 0. The result is a decimal string: as
                // an f64 JSON number a 64-bit value above 2^53
                // would come back corrupted.
                let a = programmer_operand(args, "a")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"a\"".into(),
                })?;
                let b = programmer_operand(args, "b")?.unwrap_or(0);
                let v = self
                    .api
                    .programmer(arg_str(args, "op")?, a, b, bits, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "value",
                    Json::s(v.to_string()),
                )])))
            }
            "health" => {
                let h = self.api.health(now).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("history_entries", Json::Num(h.history_entries as f64)),
                    ("memory_set", Json::Bool(h.memory_set)),
                    ("angle_mode", Json::s(h.angle_mode)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                    (
                        "max_expression_bytes",
                        Json::Num(h.max_expression_bytes as f64),
                    ),
                    (
                        "max_expression_depth",
                        Json::Num(h.max_expression_depth as f64),
                    ),
                    ("can_control", Json::Bool(h.can_control)),
                    ("require_confirmation", Json::Bool(h.require_confirmation)),
                ])))
            }
            "factor" => {
                let factors = self
                    .api
                    .factor(arg_u64(args, "n")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "factors",
                    Json::Arr(
                        factors
                            .iter()
                            .map(|(prime, exponent)| {
                                Json::obj(vec![
                                    ("prime", Json::s(prime.to_string())),
                                    ("exponent", Json::Num(*exponent as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "anova" => {
                let a = self
                    .api
                    .anova(arg_str(args, "groups")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("f_statistic", Json::Num(a.f_statistic)),
                    ("df_between", Json::Num(a.df_between)),
                    ("df_within", Json::Num(a.df_within)),
                    ("p_value", Json::Num(a.p_value)),
                    ("eta_squared", Json::Num(a.eta_squared)),
                ])))
            }
            "quadratic" => {
                use crabby_calculator::analysis::QuadraticRoots;
                let roots = self
                    .api
                    .quadratic(
                        arg_f64(args, "a")?,
                        arg_f64(args, "b")?,
                        arg_f64(args, "c")?,
                        now,
                    )
                    .map_err(classify)?;
                let body = match roots {
                    QuadraticRoots::TwoReal(x, y) => Json::obj(vec![
                        ("kind", Json::s("two_real")),
                        ("roots", Json::Arr(vec![Json::Num(x), Json::Num(y)])),
                    ]),
                    QuadraticRoots::Double(x) => Json::obj(vec![
                        ("kind", Json::s("double")),
                        ("roots", Json::Arr(vec![Json::Num(x)])),
                    ]),
                    QuadraticRoots::Complex { re, im } => Json::obj(vec![
                        ("kind", Json::s("complex")),
                        ("re", Json::Num(re)),
                        ("im", Json::Num(im)),
                    ]),
                    QuadraticRoots::Linear(x) => Json::obj(vec![
                        ("kind", Json::s("linear")),
                        ("roots", Json::Arr(vec![Json::Num(x)])),
                    ]),
                    QuadraticRoots::NoSolution => Json::obj(vec![("kind", Json::s("no_solution"))]),
                    QuadraticRoots::Identity => Json::obj(vec![("kind", Json::s("identity"))]),
                };
                Ok(CallOutcome::read(body))
            }
            "clear_history" => {
                let snapshot: Vec<Json> = self
                    .api
                    .calc
                    .history
                    .iter()
                    .map(|h| {
                        Json::obj(vec![
                            ("expression", Json::s(&h.expression)),
                            ("result", Json::Num(h.result)),
                        ])
                    })
                    .collect();
                let n = self.api.clear_history(confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("cleared", Json::Num(n as f64))]),
                    (n > 0).then(|| UndoToken {
                        description: format!("Restore {n} calculator history entries"),
                        payload: Json::obj(vec![
                            ("op", Json::s("restore_history")),
                            ("entries", Json::Arr(snapshot)),
                        ]),
                    }),
                    None,
                ))
            }
            "set_memory" => {
                let before = self.api.memory().map_err(classify)?;
                let value = match args.get("value") {
                    Some(Json::Num(n)) => Some(*n),
                    Some(Json::Null) | None => None,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "value must be a number or null".into(),
                        })
                    }
                };
                self.api
                    .set_memory(value, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("value", value.map(Json::Num).unwrap_or(Json::Null))]),
                    Some(UndoToken {
                        description: format!("Restore memory to {before:?}"),
                        payload: Json::obj(vec![
                            ("op", Json::s("set_memory")),
                            ("value", before.map(Json::Num).unwrap_or(Json::Null)),
                        ]),
                    }),
                    None,
                ))
            }
            other => Err(BusError::UnknownAction {
                id: format!("calculator.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("restore_history") => {
                let entries = opt_arr(&token.payload, "entries")?
                    .map(|a| a.to_vec())
                    .unwrap_or_default();
                let mut restored = 0;
                for entry in entries.iter().rev() {
                    let expression = opt_str(entry, "expression")?.unwrap_or("").to_string();
                    if !self
                        .api
                        .calc
                        .history
                        .iter()
                        .any(|h| h.expression == expression)
                    {
                        self.api.calc.history.insert(
                            0,
                            crabby_calculator::HistoryEntry {
                                expression,
                                result: opt_f64(entry, "result")?.unwrap_or(0.0),
                            },
                        );
                        restored += 1;
                    }
                }
                Ok(Json::obj(vec![("restored", Json::Num(restored as f64))]))
            }
            _ => {
                let value = opt_f64(&token.payload, "value")?;
                self.api.set_memory(value, true, now).map_err(classify)?;
                Ok(Json::obj(vec![(
                    "value",
                    value.map(Json::Num).unwrap_or(Json::Null),
                )]))
            }
        }
    }
}

// ----------------------------------------------------------------- clock

pub struct ClockApp {
    api: crabby_clock::AgentApi,
    store: Option<PathBuf>,
}

impl ClockApp {
    pub fn new(
        alarms: Vec<crabby_clock::Alarm>,
        timers: Vec<crabby_clock::CountdownTimer>,
        offset_min: i32,
    ) -> ClockApp {
        ClockApp {
            store: None,
            api: crabby_clock::AgentApi::new(
                alarms,
                timers,
                offset_min,
                crabby_clock::AgentPermissions {
                    can_read: true,
                    can_control: true,
                    require_confirmation: true,
                },
            ),
        }
    }
}

impl ClockApp {
    /// Live hosting: persist alarms to `path` after every
    /// mutation/undo (same file format as Crabby Clock's
    /// `--store` / `CRABBY_CLOCK_STORE`).
    pub fn with_store(mut self, path: PathBuf) -> ClockApp {
        self.store = Some(path);
        self
    }
}

fn alarm_json(a: &crabby_clock::Alarm) -> Json {
    Json::obj(vec![
        ("id", Json::Num(a.id as f64)),
        ("label", Json::s(&a.label)),
        ("hour", Json::Num(a.hour as f64)),
        ("minute", Json::Num(a.minute as f64)),
        (
            "days",
            Json::Arr(a.days.iter().map(|d| Json::Bool(*d)).collect()),
        ),
        ("enabled", Json::Bool(a.enabled)),
    ])
}

impl SemanticApp for ClockApp {
    fn app_id(&self) -> &'static str {
        "clock"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc(
                "clock",
                "health",
                "Counts-only health summary (no labels or location)",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "clock",
                "list_alarms",
                "List alarms with schedule and enabled state",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "clock",
                "list_timers",
                "List countdown timers",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "clock",
                "next_alarm",
                "Next alarm trigger (unix seconds)",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "clock",
                "upcoming_alarms",
                "Merged upcoming alarm occurrences, soonest first (count capped at 64)",
                false,
                false,
                schema(&[("count", "integer", false)]),
            ),
            desc(
                "clock",
                "city_transitions",
                "A city's next DST transitions (instant and direction, count capped at 24)",
                false,
                false,
                schema(&[("name", "string", true), ("count", "integer", false)]),
            ),
            desc(
                "clock",
                "focus_plan",
                "Back-to-back focus phase plan from now (earliest-finish projection)",
                false,
                false,
                schema(&[("count", "integer", false)]),
            ),
            desc(
                "clock",
                "parse_when",
                "Parse a natural when expression (tomorrow 7am, in 2 hours, friday) to a unix instant",
                false,
                false,
                schema(&[("text", "string", true)]),
            ),
            desc(
                "clock",
                "sleep_options",
                "Sleep-cycle bedtime options for a wake time (planning heuristic, not medical advice)",
                false,
                false,
                schema(&[
                    ("wake_unix", "integer", true),
                    ("cycle_min", "integer", false),
                    ("fall_asleep_min", "integer", false),
                    ("count", "integer", false),
                ]),
            ),
            desc(
                "clock",
                "daylight_year",
                "A city's daylight extremes and totals for one year",
                false,
                false,
                schema(&[("name", "string", true), ("year", "integer", true)]),
            ),
            desc(
                "clock",
                "dst_year",
                "A city's DST transitions and offset summary for one year",
                false,
                false,
                schema(&[("name", "string", true), ("year", "integer", true)]),
            ),
            desc(
                "clock",
                "offset_timeline",
                "Contiguous UTC-offset segments for a city over a window",
                false,
                false,
                schema(&[
                    ("name", "string", true),
                    ("from_unix", "integer", true),
                    ("to_unix", "integer", true),
                ]),
            ),
            desc(
                "clock",
                "alarm_dst_impacts",
                "Dates in a year where a daily alarm time hits a DST gap or fold in a city",
                false,
                false,
                schema(&[
                    ("name", "string", true),
                    ("hour", "integer", true),
                    ("minute", "integer", true),
                    ("year", "integer", true),
                ]),
            ),
            desc(
                "clock",
                "timer_timeline",
                "Every timer-cycle finish within a horizon, soonest first",
                false,
                false,
                schema(&[("horizon_secs", "integer", false)]),
            ),
            desc(
                "clock",
                "pace_plan",
                "Target-pace lap plan against the stopwatch's recorded laps",
                false,
                false,
                schema(&[
                    ("target_total_ms", "integer", true),
                    ("total_laps", "integer", true),
                ]),
            ),
            desc(
                "clock",
                "add_alarm",
                "Create an alarm (label, hour, minute, days[7] Sun..Sat)",
                true,
                true,
                schema(&[
                    ("label", "string", true),
                    ("hour", "integer", true),
                    ("minute", "integer", true),
                    ("days", "array", false),
                ]),
            ),
            desc(
                "clock",
                "set_alarm_enabled",
                "Enable or disable an alarm by id",
                true,
                true,
                schema(&[("id", "integer", true), ("enabled", "boolean", true)]),
            ),
            desc(
                "clock",
                "delete_alarm",
                "Delete an alarm by id",
                true,
                true,
                schema(&[("id", "integer", true)]),
            ),
            desc(
                "clock",
                "add_timer",
                "Create a countdown timer (label, duration_ms)",
                true,
                true,
                schema(&[("label", "string", true), ("duration_ms", "integer", true)]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("alarms", Json::Num(h.alarms as f64)),
                    ("enabled_alarms", Json::Num(h.enabled_alarms as f64)),
                    ("timers", Json::Num(h.timers as f64)),
                    ("running_timers", Json::Num(h.running_timers as f64)),
                    ("alarm_cap", Json::Num(h.alarm_cap as f64)),
                    ("timer_cap", Json::Num(h.timer_cap as f64)),
                    ("can_read", Json::Bool(h.can_read)),
                    ("can_control", Json::Bool(h.can_control)),
                    ("require_confirmation", Json::Bool(h.require_confirmation)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                ])))
            }
            "list_alarms" => {
                let alarms: Vec<Json> = self
                    .api
                    .list_alarms()
                    .map_err(classify)?
                    .iter()
                    .map(alarm_json)
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "alarms",
                    Json::Arr(alarms),
                )])))
            }
            "list_timers" => {
                let timers: Vec<Json> = self
                    .api
                    .list_timers()
                    .map_err(classify)?
                    .iter()
                    .map(|t| {
                        Json::obj(vec![
                            ("id", Json::Num(t.id as f64)),
                            ("label", Json::s(&t.label)),
                            ("duration_ms", Json::Num(t.duration_ms as f64)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "timers",
                    Json::Arr(timers),
                )])))
            }
            "next_alarm" => {
                let next = self.api.next_alarm(now).map_err(classify)?;
                Ok(CallOutcome::read(match next {
                    Some((id, at)) => Json::obj(vec![
                        ("id", Json::Num(id as f64)),
                        ("at_unix", Json::Num(at as f64)),
                    ]),
                    None => Json::obj(vec![("id", Json::Null), ("at_unix", Json::Null)]),
                }))
            }
            "upcoming_alarms" => {
                let count = opt_u64(args, "count")?.unwrap_or(16) as usize;
                let occurrences = self
                    .api
                    .upcoming_alarms(now, count)
                    .map_err(classify)?
                    .into_iter()
                    .map(|(id, at)| {
                        Json::obj(vec![
                            ("id", Json::Num(id as f64)),
                            ("at_unix", Json::Num(at as f64)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "occurrences",
                    Json::Arr(occurrences),
                )])))
            }
            "city_transitions" => {
                let name = arg_str(args, "name")?;
                let count = opt_u64(args, "count")?.unwrap_or(4) as usize;
                match self
                    .api
                    .city_transitions(name, now, count)
                    .map_err(classify)?
                {
                    Some(transitions) => Ok(CallOutcome::read(Json::obj(vec![
                        ("name", Json::s(name)),
                        (
                            "transitions",
                            Json::Arr(
                                transitions
                                    .into_iter()
                                    .map(|(at, dst_after)| {
                                        Json::obj(vec![
                                            ("at_unix", Json::Num(at as f64)),
                                            ("dst_after", Json::Bool(dst_after)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: format!("unknown city {name:?}"),
                    }),
                }
            }
            "focus_plan" => {
                let count = opt_u64(args, "count")?.unwrap_or(8) as usize;
                let plan = self
                    .api
                    .focus_plan(now, count)
                    .map_err(classify)?
                    .into_iter()
                    .map(|entry| {
                        Json::obj(vec![
                            ("phase", Json::s(entry.phase.label())),
                            ("starts_at_ms", Json::Num(entry.starts_at_ms as f64)),
                            ("ends_at_ms", Json::Num(entry.ends_at_ms as f64)),
                        ])
                    })
                    .collect();
                Ok(CallOutcome::read(Json::obj(vec![(
                    "plan",
                    Json::Arr(plan),
                )])))
            }
            "parse_when" => {
                let parsed = self
                    .api
                    .parse_when(arg_str(args, "text")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("unix", Json::Num(parsed.unix as f64)),
                    ("kind", Json::s(format!("{:?}", parsed.kind))),
                    ("label", Json::s(&parsed.label)),
                ])))
            }
            "sleep_options" => {
                let wake = opt_i64(args, "wake_unix")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"wake_unix\"".into(),
                })?;
                let options = self
                    .api
                    .sleep_options(
                        wake,
                        opt_i64(args, "cycle_min")?.unwrap_or(90),
                        opt_i64(args, "fall_asleep_min")?.unwrap_or(15),
                        opt_u64(args, "count")?.unwrap_or(6) as u32,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "options",
                    Json::Arr(
                        options
                            .iter()
                            .map(|o| {
                                Json::obj(vec![
                                    ("bedtime_unix", Json::Num(o.bedtime_unix as f64)),
                                    ("wake_unix", Json::Num(o.wake_unix as f64)),
                                    ("cycles", Json::Num(o.cycles as f64)),
                                    ("sleep_minutes", Json::Num(o.sleep_minutes as f64)),
                                    (
                                        "fall_asleep_minutes",
                                        Json::Num(o.fall_asleep_minutes as f64),
                                    ),
                                    ("recommended", Json::Bool(o.recommended)),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "daylight_year" => {
                let name = arg_str(args, "name")?;
                let year = opt_i64(args, "year")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"year\"".into(),
                })?;
                let date = |d: crabby_clock::CivilDate| {
                    Json::s(format!("{:04}-{:02}-{:02}", d.year, d.month, d.day))
                };
                let moment = |m: Option<(crabby_clock::CivilDate, f64)>| match m {
                    Some((d, mins)) => {
                        Json::obj(vec![("date", date(d)), ("minutes", Json::Num(mins))])
                    }
                    None => Json::Null,
                };
                match self.api.daylight_year(name, year).map_err(classify)? {
                    Some(y) => Ok(CallOutcome::read(Json::obj(vec![
                        ("name", Json::s(name)),
                        ("year", Json::Num(y.year as f64)),
                        ("longest_date", date(y.longest_date)),
                        ("longest_min", Json::Num(y.longest_min)),
                        ("shortest_date", date(y.shortest_date)),
                        ("shortest_min", Json::Num(y.shortest_min)),
                        ("earliest_sunrise", moment(y.earliest_sunrise)),
                        ("latest_sunrise", moment(y.latest_sunrise)),
                        ("earliest_sunset", moment(y.earliest_sunset)),
                        ("latest_sunset", moment(y.latest_sunset)),
                        ("polar_day_count", Json::Num(y.polar_day_count as f64)),
                        ("polar_night_count", Json::Num(y.polar_night_count as f64)),
                        ("total_daylight_min", Json::Num(y.total_daylight_min)),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: format!("unknown city {name:?} or year out of range"),
                    }),
                }
            }
            "dst_year" => {
                let name = arg_str(args, "name")?;
                let year = opt_i64(args, "year")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"year\"".into(),
                })?;
                match self.api.dst_year(name, year).map_err(classify)? {
                    Some(y) => Ok(CallOutcome::read(Json::obj(vec![
                        ("name", Json::s(name)),
                        ("year", Json::Num(y.year as f64)),
                        (
                            "transitions",
                            Json::Arr(
                                y.transitions
                                    .iter()
                                    .map(|(at, dst_after)| {
                                        Json::obj(vec![
                                            ("at_unix", Json::Num(*at as f64)),
                                            ("dst_after", Json::Bool(*dst_after)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        ("dst_seconds", Json::Num(y.dst_seconds as f64)),
                        ("standard_seconds", Json::Num(y.standard_seconds as f64)),
                        ("min_offset_min", Json::Num(y.min_offset_min as f64)),
                        ("max_offset_min", Json::Num(y.max_offset_min as f64)),
                        (
                            "spring_forward",
                            y.spring_forward
                                .map(|n| Json::Num(n as f64))
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "fall_back",
                            y.fall_back
                                .map(|n| Json::Num(n as f64))
                                .unwrap_or(Json::Null),
                        ),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: format!("unknown city {name:?} or year out of range"),
                    }),
                }
            }
            "offset_timeline" => {
                let name = arg_str(args, "name")?;
                let from = opt_i64(args, "from_unix")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"from_unix\"".into(),
                })?;
                let to = opt_i64(args, "to_unix")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"to_unix\"".into(),
                })?;
                match self.api.offset_timeline(name, from, to).map_err(classify)? {
                    Some(segments) => Ok(CallOutcome::read(Json::obj(vec![
                        ("name", Json::s(name)),
                        (
                            "segments",
                            Json::Arr(
                                segments
                                    .iter()
                                    .map(|seg| {
                                        Json::obj(vec![
                                            ("from_unix", Json::Num(seg.from_unix as f64)),
                                            ("to_unix", Json::Num(seg.to_unix as f64)),
                                            ("offset_min", Json::Num(seg.offset_min as f64)),
                                            ("is_dst", Json::Bool(seg.is_dst)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: format!("unknown city {name:?}"),
                    }),
                }
            }
            "alarm_dst_impacts" => {
                let name = arg_str(args, "name")?;
                let year = opt_i64(args, "year")?.ok_or_else(|| BusError::InvalidInput {
                    reason: "missing integer argument \"year\"".into(),
                })?;
                let hour =
                    u32::try_from(arg_u64(args, "hour")?).map_err(|_| BusError::InvalidInput {
                        reason: "hour out of range".into(),
                    })?;
                let minute = u32::try_from(arg_u64(args, "minute")?).map_err(|_| {
                    BusError::InvalidInput {
                        reason: "minute out of range".into(),
                    }
                })?;
                match self
                    .api
                    .alarm_dst_impacts(name, hour, minute, year)
                    .map_err(classify)?
                {
                    Some(days) => Ok(CallOutcome::read(Json::obj(vec![
                        ("name", Json::s(name)),
                        (
                            "days",
                            Json::Arr(
                                days.iter()
                                    .map(|d| {
                                        Json::obj(vec![
                                            (
                                                "date",
                                                Json::s(format!(
                                                    "{:04}-{:02}-{:02}",
                                                    d.date.year, d.date.month, d.date.day
                                                )),
                                            ),
                                            ("hour", Json::Num(d.hour as f64)),
                                            ("minute", Json::Num(d.minute as f64)),
                                            ("kind", Json::s(format!("{:?}", d.kind))),
                                            ("unix", Json::Num(d.unix as f64)),
                                            (
                                                "second_unix",
                                                d.second_unix
                                                    .map(|n| Json::Num(n as f64))
                                                    .unwrap_or(Json::Null),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: format!("unknown city {name:?} or year out of range"),
                    }),
                }
            }
            "timer_timeline" => {
                let horizon = opt_i64(args, "horizon_secs")?.unwrap_or(86_400);
                let finishes = self.api.timer_timeline(now, horizon).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "finishes",
                    Json::Arr(
                        finishes
                            .iter()
                            .map(|f| {
                                Json::obj(vec![
                                    ("timer_id", Json::Num(f.timer_id as f64)),
                                    ("label", Json::s(&f.label)),
                                    ("cycle", Json::Num(f.cycle as f64)),
                                    ("finish_ms", Json::Num(f.finish_ms as f64)),
                                    ("projected", Json::Bool(f.projected)),
                                ])
                            })
                            .collect(),
                    ),
                )])))
            }
            "pace_plan" => {
                let target =
                    opt_i64(args, "target_total_ms")?.ok_or_else(|| BusError::InvalidInput {
                        reason: "missing integer argument \"target_total_ms\"".into(),
                    })?;
                let laps = arg_u64(args, "total_laps")? as usize;
                match self.api.pace_plan(target, laps).map_err(classify)? {
                    Some(plan) => Ok(CallOutcome::read(Json::obj(vec![
                        ("target_total_ms", Json::Num(plan.target_total_ms as f64)),
                        ("total_laps", Json::Num(plan.total_laps as f64)),
                        ("strategy", Json::s(format!("{:?}", plan.strategy))),
                        ("per_lap_ms", Json::Num(plan.per_lap_ms)),
                        ("completed_laps", Json::Num(plan.completed_laps as f64)),
                        (
                            "required_remaining_per_lap_ms",
                            plan.required_remaining_per_lap_ms
                                .map(Json::Num)
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "projected_total_ms",
                            plan.projected_total_ms
                                .map(|n| Json::Num(n as f64))
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "splits",
                            Json::Arr(
                                plan.splits
                                    .iter()
                                    .map(|sp| {
                                        Json::obj(vec![
                                            ("lap", Json::Num(sp.lap as f64)),
                                            (
                                                "target_cumulative_ms",
                                                Json::Num(sp.target_cumulative_ms as f64),
                                            ),
                                            (
                                                "actual_cumulative_ms",
                                                sp.actual_cumulative_ms
                                                    .map(|n| Json::Num(n as f64))
                                                    .unwrap_or(Json::Null),
                                            ),
                                            (
                                                "delta_ms",
                                                sp.delta_ms
                                                    .map(|n| Json::Num(n as f64))
                                                    .unwrap_or(Json::Null),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]))),
                    None => Err(BusError::InvalidInput {
                        reason: "pace plan needs a positive target and lap count".into(),
                    }),
                }
            }
            "add_alarm" => {
                let mut days = [false; 7];
                if let Some(arr) = opt_arr(args, "days")? {
                    if arr.len() != 7 {
                        return Err(BusError::InvalidInput {
                            reason: "days must have 7 entries (Sun..Sat)".into(),
                        });
                    }
                    for (i, d) in arr.iter().enumerate() {
                        days[i] = d.as_bool().ok_or_else(|| BusError::InvalidInput {
                            reason: "days must be 7 booleans (Sun..Sat)".into(),
                        })?;
                    }
                }
                let id = self
                    .api
                    .add_alarm(
                        arg_str(args, "label")?,
                        u32::try_from(arg_u64(args, "hour")?).map_err(|_| {
                            BusError::InvalidInput {
                                reason: "hour out of range".into(),
                            }
                        })?,
                        u32::try_from(arg_u64(args, "minute")?).map_err(|_| {
                            BusError::InvalidInput {
                                reason: "minute out of range".into(),
                            }
                        })?,
                        days,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                    Some(UndoToken {
                        description: format!("Delete alarm {id}"),
                        payload: Json::obj(vec![
                            ("op", Json::s("delete_alarm")),
                            ("id", Json::Num(id as f64)),
                        ]),
                    }),
                    None,
                ))
            }
            "set_alarm_enabled" => {
                let id = arg_u64(args, "id")?;
                let enabled =
                    opt_bool_opt(args, "enabled")?.ok_or_else(|| BusError::InvalidInput {
                        reason: "missing boolean argument \"enabled\"".into(),
                    })?;
                let before = self
                    .api
                    .alarms
                    .iter()
                    .find(|a| a.id == id)
                    .map(|a| a.enabled);
                self.api
                    .set_alarm_enabled(id, enabled, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("id", Json::Num(id as f64)),
                        ("enabled", Json::Bool(enabled)),
                    ]),
                    before.map(|b| UndoToken {
                        description: format!("Set alarm {id} enabled={b}"),
                        payload: Json::obj(vec![
                            ("op", Json::s("set_alarm_enabled")),
                            ("id", Json::Num(id as f64)),
                            ("enabled", Json::Bool(b)),
                        ]),
                    }),
                    None,
                ))
            }
            "delete_alarm" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self.api.alarms.iter().find(|a| a.id == id).map(alarm_json);
                self.api
                    .delete_alarm(id, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("deleted", Json::Num(id as f64))]),
                    snapshot.map(|snap| UndoToken {
                        description: format!("Recreate alarm {id} (new id)"),
                        payload: Json::obj(vec![
                            ("op", Json::s("recreate_alarm")),
                            ("alarm", snap),
                        ]),
                    }),
                    None,
                ))
            }
            "add_timer" => {
                let id = self
                    .api
                    .add_timer(
                        arg_str(args, "label")?,
                        i64::try_from(arg_u64(args, "duration_ms")?).map_err(|_| {
                            BusError::InvalidInput {
                                reason: "duration_ms out of range".into(),
                            }
                        })?,
                        confirmed,
                        now,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                    Some(UndoToken {
                        description: format!("Delete timer {id}"),
                        payload: Json::obj(vec![
                            ("op", Json::s("delete_timer")),
                            ("id", Json::Num(id as f64)),
                        ]),
                    }),
                    None,
                ))
            }
            other => Err(BusError::UnknownAction {
                id: format!("clock.{other}"),
            }),
        }
    }
    fn persist(&mut self) -> Result<(), String> {
        match &self.store {
            None => Ok(()),
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create {}: {e}", parent.display()))?;
                    }
                }
                crabby_clock::save_alarms(&self.api.alarms, path)
            }
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("delete_timer") => {
                let id = arg_u64(&token.payload, "id")?;
                let before = self.api.timers.len();
                self.api.timers.retain(|t| t.id != id);
                if self.api.timers.len() == before {
                    return Err(BusError::Failed {
                        reason: format!("timer {id} no longer exists"),
                    });
                }
                Ok(Json::obj(vec![("deleted", Json::Num(id as f64))]))
            }
            Some("delete_alarm") => {
                let id = arg_u64(&token.payload, "id")?;
                self.api.delete_alarm(id, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("deleted", Json::Num(id as f64))]))
            }
            Some("set_alarm_enabled") => {
                let id = arg_u64(&token.payload, "id")?;
                let enabled = opt_bool(&token.payload, "enabled", true)?;
                self.api
                    .set_alarm_enabled(id, enabled, true, now)
                    .map_err(classify)?;
                Ok(Json::obj(vec![
                    ("id", Json::Num(id as f64)),
                    ("enabled", Json::Bool(enabled)),
                ]))
            }
            Some("recreate_alarm") => {
                let snap = token.payload.get("alarm").cloned().unwrap_or(Json::Null);
                let mut days = [false; 7];
                if let Some(arr) = opt_arr(&snap, "days")? {
                    for (i, d) in arr.iter().take(7).enumerate() {
                        days[i] = d.as_bool().ok_or_else(|| BusError::InvalidInput {
                            reason: "alarm undo token days must be booleans".into(),
                        })?;
                    }
                }
                let id = self
                    .api
                    .add_alarm(
                        opt_str(&snap, "label")?.unwrap_or("Alarm"),
                        u32::try_from(opt_u64(&snap, "hour")?.unwrap_or(0)).unwrap_or(u32::MAX),
                        u32::try_from(opt_u64(&snap, "minute")?.unwrap_or(0)).unwrap_or(u32::MAX),
                        days,
                        true,
                        now,
                    )
                    .map_err(classify)?;
                if !opt_bool(&snap, "enabled", true)? {
                    self.api
                        .set_alarm_enabled(id, false, true, now)
                        .map_err(classify)?;
                }
                Ok(Json::obj(vec![("id", Json::Num(id as f64))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown clock undo token".into(),
            }),
        }
    }
}

// ------------------------------------------------------------- clipboard

pub struct ClipboardApp {
    api: crabby_clipboard::AgentApi,
    store: Option<PathBuf>,
    /// History shared with `image_viewer.copy_to_clipboard`;
    /// synced in before and out after every call/undo so both
    /// adapters always see the same entries.
    shared: Option<crate::ttev::SharedClipboardHistory>,
}

impl ClipboardApp {
    /// Sensitive reads are off unless `can_read_sensitive` is
    /// explicitly enabled by the host.
    pub fn new(history: crabby_clipboard::History, can_read_sensitive: bool) -> ClipboardApp {
        ClipboardApp {
            store: None,
            shared: None,
            api: crabby_clipboard::AgentApi::new(
                history,
                crabby_clipboard::AgentPermissions {
                    can_read: true,
                    can_read_sensitive,
                    can_control: true,
                    require_confirmation: true,
                },
            ),
        }
    }
}

impl ClipboardApp {
    /// Live hosting: persist history to `path` after every
    /// mutation/undo (same format as Crabby Clipboard's
    /// `--store`; sensitive entries are withheld by the
    /// serializer, exactly as in the GUI app).
    pub fn with_store(mut self, path: PathBuf) -> ClipboardApp {
        self.store = Some(path);
        self
    }

    /// Share the history with the image viewer's
    /// `copy_to_clipboard` (see `ttev::SharedClipboardHistory`).
    /// The shared history wins at wiring time.
    pub fn with_shared(mut self, shared: crate::ttev::SharedClipboardHistory) -> ClipboardApp {
        if let Ok(history) = shared.lock() {
            self.api.history = history.clone();
        }
        self.shared = Some(shared);
        self
    }

    fn sync_in(&mut self) {
        if let Some(shared) = &self.shared {
            if let Ok(history) = shared.lock() {
                self.api.history = history.clone();
            }
        }
    }

    fn sync_out(&mut self) {
        if let Some(shared) = &self.shared {
            if let Ok(mut history) = shared.lock() {
                *history = self.api.history.clone();
            }
        }
    }
}

fn entry_view_json(v: &crabby_clipboard::EntryView) -> Json {
    Json::obj(vec![
        ("id", Json::Num(v.id as f64)),
        ("kind", Json::s(&v.kind)),
        ("pinned", Json::Bool(v.pinned)),
        ("sensitive", Json::Bool(v.sensitive)),
        ("created_unix", Json::Num(v.created_unix as f64)),
        ("text", Json::s(&v.text)),
    ])
}

impl SemanticApp for ClipboardApp {
    fn app_id(&self) -> &'static str {
        "clipboard"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc_sensitive(
                "clipboard",
                "list",
                "List/search history (sensitive entries masked)",
                schema(&[("query", "string", false)]),
            ),
            desc_sensitive(
                "clipboard",
                "get",
                "Read one entry; sensitive needs the host's sensitive grant",
                schema(&[("id", "integer", true)]),
            ),
            desc(
                "clipboard",
                "add",
                "Add an entry to history",
                true,
                false,
                schema(&[("text", "string", true)]),
            ),
            desc(
                "clipboard",
                "delete",
                "Delete an entry by id",
                true,
                true,
                schema(&[("id", "integer", true)]),
            ),
            desc(
                "clipboard",
                "clear_unpinned",
                "Clear all unpinned entries",
                true,
                true,
                schema(&[]),
            ),
            // Leap-1 wiring of facade verbs that existed but
            // were unreachable from the bus. Pin is reversible
            // (undo pins back) so no confirmation; the facade
            // audits it, refuses to pin sensitive entries, and
            // refuses an unpin that would evict entries.
            // clear_sensitive destroys pinned secrets too and
            // retains nothing for undo, so it requires
            // confirmation. stats includes the sensitive-entry
            // count and full totals, so it is sensitive-class;
            // health totals exclude sensitive entries entirely
            // and carry no content, so it is a plain read.
            desc(
                "clipboard",
                "pin",
                "Pin or unpin an entry by id (sensitive entries cannot be pinned; an unpin that would evict is refused)",
                true,
                false,
                schema(&[("id", "integer", true), ("pinned", "boolean", true)]),
            ),
            desc(
                "clipboard",
                "clear_sensitive",
                "Remove every sensitive entry, pinned included",
                true,
                true,
                schema(&[]),
            ),
            desc_sensitive(
                "clipboard",
                "stats",
                "History counts and byte totals (no content)",
                schema(&[]),
            ),
            desc(
                "clipboard",
                "health",
                "Non-sensitive counts, caps and masking posture (no content, sensitive entries excluded from totals)",
                false,
                false,
                schema(&[]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        self.sync_in();
        let result = self.call_inner(action, args, confirmed, now);
        self.sync_out();
        result
    }
    fn persist(&mut self) -> Result<(), String> {
        self.sync_in();
        match &self.store {
            None => Ok(()),
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create {}: {e}", parent.display()))?;
                    }
                }
                crabby_clipboard::save_history(&self.api.history, path).map(|_| ())
            }
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        self.sync_in();
        let result = self.undo_inner(token, now);
        self.sync_out();
        result
    }
}

impl ClipboardApp {
    fn call_inner(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "list" => {
                let views = self
                    .api
                    .list(opt_str(args, "query")?.unwrap_or(""))
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "entries",
                    Json::Arr(views.iter().map(entry_view_json).collect()),
                )])))
            }
            "get" => {
                let view = self.api.get(arg_u64(args, "id")?, now).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "entry",
                    entry_view_json(&view),
                )])))
            }
            "add" => {
                let id = self
                    .api
                    .add(arg_str(args, "text")?, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                    Some(UndoToken {
                        description: format!("Delete clipboard entry {id}"),
                        payload: Json::obj(vec![
                            ("op", Json::s("delete")),
                            ("id", Json::Num(id as f64)),
                        ]),
                    }),
                    None,
                ))
            }
            "delete" => {
                let id = arg_u64(args, "id")?;
                // Capture for undo — but never retain sensitive
                // text in an undo token. Effective sensitivity
                // (flag OR re-detection), never the stored flag
                // alone: a hand-edited store could clear the
                // flag on secret-looking text.
                let captured = self
                    .api
                    .history
                    .get(id)
                    .filter(|e| !e.is_sensitive())
                    .map(|e| e.text.clone());
                let sensitive = self.api.history.get(id).is_some_and(|e| e.is_sensitive());
                self.api.delete(id, confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("deleted", Json::Num(id as f64))]),
                    captured.map(|text| UndoToken {
                        description: format!("Restore clipboard entry {id} (new id)"),
                        payload: Json::obj(vec![
                            ("op", Json::s("restore")),
                            ("texts", Json::Arr(vec![Json::s(text)])),
                        ]),
                    }),
                    sensitive.then(|| "sensitive entry deleted; not retained for undo".to_string()),
                ))
            }
            "clear_unpinned" => {
                let captured: Vec<Json> = self
                    .api
                    .history
                    .entries
                    .iter()
                    .filter(|e| !e.pinned && !e.is_sensitive())
                    .map(|e| Json::s(&e.text))
                    .collect();
                let skipped_sensitive = self
                    .api
                    .history
                    .entries
                    .iter()
                    .any(|e| !e.pinned && e.is_sensitive());
                let removed = self.api.clear_unpinned(confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("removed", Json::Num(removed as f64))]),
                    (!captured.is_empty()).then(|| UndoToken {
                        description: format!(
                            "Restore {} clipboard entries (new ids)",
                            captured.len()
                        ),
                        payload: Json::obj(vec![
                            ("op", Json::s("restore")),
                            ("texts", Json::Arr(captured)),
                        ]),
                    }),
                    skipped_sensitive
                        .then(|| "sensitive entries were not retained for undo".to_string()),
                ))
            }
            "pin" => {
                let id = arg_u64(args, "id")?;
                // Strict: missing/non-boolean is InvalidInput,
                // never a defaulted unpin.
                let pinned = arg_bool(args, "pinned")?;
                let previous = self.api.history.get(id).map(|e| e.pinned);
                // Effective sensitivity, never the flag alone.
                // Unpinning a sensitive entry cannot be undone
                // (the facade refuses to pin sensitive entries),
                // so offer no undo token that would only fail.
                let sensitive = self.api.history.get(id).is_some_and(|e| e.is_sensitive());
                let now_pinned = self.api.pin(id, pinned, now).map_err(classify)?;
                let undoable = previous.filter(|prev| !(*prev && sensitive));
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("id", Json::Num(id as f64)),
                        ("pinned", Json::Bool(now_pinned)),
                    ]),
                    undoable.map(|prev| UndoToken {
                        description: format!(
                            "{} clipboard entry {id}",
                            if prev { "Re-pin" } else { "Unpin" }
                        ),
                        payload: Json::obj(vec![
                            ("op", Json::s("pin")),
                            ("id", Json::Num(id as f64)),
                            ("pinned", Json::Bool(prev)),
                        ]),
                    }),
                    (sensitive && previous == Some(true) && !now_pinned).then(|| {
                        "sensitive entry unpinned; agents cannot re-pin it, so no undo".to_string()
                    }),
                ))
            }
            "clear_sensitive" => {
                let removed = self.api.clear_sensitive(confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("removed", Json::Num(removed as f64))]),
                    // Nothing is retained for undo: the removed
                    // entries are sensitive by definition.
                    None,
                    Some("sensitive entries removed; not retained for undo".to_string()),
                ))
            }
            "stats" => {
                let st = self.api.stats().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("total", Json::Num(st.total as f64)),
                    ("pinned", Json::Num(st.pinned as f64)),
                    ("sensitive", Json::Num(st.sensitive as f64)),
                    ("total_bytes", Json::Num(st.total_bytes as f64)),
                    ("unpinned_bytes", Json::Num(st.unpinned_bytes as f64)),
                    ("byte_budget", Json::Num(st.byte_budget as f64)),
                    ("total_copies", Json::Num(st.total_copies as f64)),
                ])))
            }
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("total", Json::Num(h.total as f64)),
                    ("pinned", Json::Num(h.pinned as f64)),
                    ("total_bytes", Json::Num(h.total_bytes as f64)),
                    ("unpinned_bytes", Json::Num(h.unpinned_bytes as f64)),
                    ("byte_budget", Json::Num(h.byte_budget as f64)),
                    ("entry_cap", Json::Num(h.entry_cap as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                    (
                        "sensitive_masked_in_list",
                        Json::Bool(h.sensitive_masked_in_list),
                    ),
                    (
                        "sensitive_never_stored",
                        Json::Bool(h.sensitive_never_stored),
                    ),
                ])))
            }
            other => Err(BusError::UnknownAction {
                id: format!("clipboard.{other}"),
            }),
        }
    }
    fn undo_inner(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("delete") => {
                let id = arg_u64(&token.payload, "id")?;
                self.api.delete(id, true, now).map_err(classify)?;
                Ok(Json::obj(vec![("deleted", Json::Num(id as f64))]))
            }
            Some("pin") => {
                let id = arg_u64(&token.payload, "id")?;
                // Same strictness as the call path: a malformed
                // token must not default to unpin.
                let pinned = arg_bool(&token.payload, "pinned")?;
                let now_pinned = self.api.pin(id, pinned, now).map_err(classify)?;
                Ok(Json::obj(vec![
                    ("id", Json::Num(id as f64)),
                    ("pinned", Json::Bool(now_pinned)),
                ]))
            }
            Some("restore") => {
                let mut ids = Vec::new();
                for text in opt_str_arr(&token.payload, "texts")? {
                    ids.push(Json::Num(self.api.add(&text, now).map_err(classify)? as f64));
                }
                Ok(Json::obj(vec![("restored_ids", Json::Arr(ids))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown clipboard undo token".into(),
            }),
        }
    }
}

// ----------------------------------------------------------------- paint

pub struct PaintApp {
    api: crabby_paint::AgentApi,
    /// Export confinement: `None` denies export entirely.
    export_root: Option<PathBuf>,
}

impl PaintApp {
    pub fn new(canvas: crabby_paint::Canvas, export_root: Option<PathBuf>) -> PaintApp {
        PaintApp {
            api: crabby_paint::AgentApi::new(
                canvas,
                crabby_paint::AgentPermissions {
                    can_read: true,
                    can_control: true,
                    require_confirmation: true,
                },
            ),
            export_root,
        }
    }
}

impl SemanticApp for PaintApp {
    fn app_id(&self) -> &'static str {
        "paint"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc(
                "paint",
                "info",
                "Canvas size and undo state",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "paint",
                "pick",
                "Read one pixel colour (ARGB integer)",
                false,
                false,
                schema(&[("x", "integer", true), ("y", "integer", true)]),
            ),
            desc(
                "paint",
                "health",
                "Canvas/history/audit counts, permission and export-grant flags (no pixel content or paths)",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "paint",
                "image_stats",
                "Canvas image statistics: counted/transparent pixels, channel mean/stddev/min/max, entropy, luma percentiles, dominant colours (top_n); read-only",
                false,
                false,
                schema(&[("top_n", "integer", false)]),
            ),
            desc(
                "paint",
                "wand_probe",
                "Preview a magic-wand/fill region without changing it (metric chebyshev|euclidean|redmean|luma, tolerance, contiguous); read-only",
                false,
                false,
                schema(&[
                    ("x", "integer", true),
                    ("y", "integer", true),
                    ("tolerance", "integer", false),
                    ("metric", "string", false),
                    ("contiguous", "boolean", false),
                ]),
            ),
            desc(
                "paint",
                "seam_score",
                "Tile edge-seam score of the canvas (vertical/horizontal/overall/max edge diff); read-only",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "paint",
                "measure",
                "Distance/angle between two canvas points in a physical unit (unit px|mm|cm|in|pt|pc, dpi); read-only",
                false,
                false,
                schema(&[
                    ("x1", "number", true),
                    ("y1", "number", true),
                    ("x2", "number", true),
                    ("y2", "number", true),
                    ("dpi", "number", false),
                    ("unit", "string", false),
                ]),
            ),
            desc(
                "paint",
                "dither_preview",
                "Preview what dithering to a palette (ARGB integers) with a method (bayer2|bayer4|bayer8|clustereddot|atkinson|burkes|jarvis|stucki|sierra|sierralite) would change; read-only, nothing dithered",
                false,
                false,
                schema(&[
                    ("palette", "array", true),
                    ("method", "string", false),
                    ("strength", "number", false),
                ]),
            ),
            desc(
                "paint",
                "path_stats",
                "Path summary for caller-supplied points ([[x,y],...]): length, bounds, simplified count, closed area, centroid; read-only",
                false,
                false,
                schema(&[("points", "array", true), ("epsilon", "number", false)]),
            ),
            desc(
                "paint",
                "export",
                "Export PNG/BMP inside the host-granted export root; never overwrites",
                true,
                true,
                schema(&[("path", "string", true)]),
            ),
            desc(
                "paint",
                "clear",
                "Clear the canvas to a colour (ARGB integer, undoable)",
                true,
                true,
                schema(&[("color", "integer", true)]),
            ),
            desc(
                "paint",
                "apply_filter",
                "invert|grayscale|sepia|blur|sharpen|flip-horizontal|flip-vertical|rotate-90|rotate-90-ccw (undoable)",
                true,
                true,
                schema(&[("name", "string", true)]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        match action {
            "info" => {
                let info = self.api.info().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("width", Json::Num(info.width as f64)),
                    ("height", Json::Num(info.height as f64)),
                    ("undo_depth", Json::Num(info.undo_depth as f64)),
                    ("can_undo", Json::Bool(info.can_undo)),
                    ("can_redo", Json::Bool(info.can_redo)),
                ])))
            }
            "health" => {
                let h = self.api.health().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("width", Json::Num(h.width as f64)),
                    ("height", Json::Num(h.height as f64)),
                    ("pixels", Json::Num(h.pixels as f64)),
                    ("undo_depth", Json::Num(h.undo_depth as f64)),
                    ("redo_depth", Json::Num(h.redo_depth as f64)),
                    ("can_undo", Json::Bool(h.can_undo)),
                    ("can_redo", Json::Bool(h.can_redo)),
                    ("audit_entries", Json::Num(h.audit_entries as f64)),
                    ("audit_dropped", Json::Num(h.audit_dropped as f64)),
                    ("export_granted", Json::Bool(self.export_root.is_some())),
                    ("can_read", Json::Bool(h.can_read)),
                    ("can_control", Json::Bool(h.can_control)),
                    ("require_confirmation", Json::Bool(h.require_confirmation)),
                    ("consistent", Json::Bool(h.consistent)),
                ])))
            }
            "pick" => {
                // try_from, never `as`: 2^32 must not wrap to a
                // valid in-canvas coordinate.
                let coord = |key: &str| -> Result<i32, BusError> {
                    let raw = args.get(key).and_then(Json::as_i64).ok_or_else(|| {
                        BusError::InvalidInput {
                            reason: format!("missing integer argument {key:?}"),
                        }
                    })?;
                    i32::try_from(raw).map_err(|_| BusError::InvalidInput {
                        reason: format!("argument {key:?} out of range"),
                    })
                };
                let color = self.api.pick(coord("x")?, coord("y")?).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![(
                    "color",
                    Json::Num(color as f64),
                )])))
            }
            "image_stats" => {
                let top_n = opt_u64(args, "top_n")?.unwrap_or(8) as usize;
                let st = self.api.image_stats(top_n).map_err(classify)?;
                let f32s =
                    |v: &[f32]| Json::Arr(v.iter().map(|n| Json::Num(f64::from(*n))).collect());
                let u8s =
                    |v: &[u8]| Json::Arr(v.iter().map(|n| Json::Num(f64::from(*n))).collect());
                Ok(CallOutcome::read(Json::obj(vec![
                    ("counted", Json::Num(st.counted as f64)),
                    ("transparent", Json::Num(st.transparent as f64)),
                    ("mean", f32s(&st.mean)),
                    ("stddev", f32s(&st.stddev)),
                    ("min", u8s(&st.min)),
                    ("max", u8s(&st.max)),
                    ("mean_alpha", Json::Num(f64::from(st.mean_alpha))),
                    ("entropy_bits", f32s(&st.entropy_bits)),
                    ("luma_percentiles", u8s(&st.luma_percentiles)),
                    (
                        "dominant",
                        Json::Arr(
                            st.dominant
                                .iter()
                                .map(|d| {
                                    Json::obj(vec![
                                        ("color", Json::Num(d.color as f64)),
                                        ("count", Json::Num(d.count as f64)),
                                        ("fraction", Json::Num(f64::from(d.fraction))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("distinct_colors", Json::Num(st.distinct_colors as f64)),
                    ("dominant_truncated", Json::Bool(st.dominant_truncated)),
                    (
                        "note",
                        Json::s("read-only canvas statistics; nothing changed"),
                    ),
                ])))
            }
            "wand_probe" => {
                let coord = |key: &str| -> Result<i32, BusError> {
                    let raw = args.get(key).and_then(Json::as_i64).ok_or_else(|| {
                        BusError::InvalidInput {
                            reason: format!("missing integer argument {key:?}"),
                        }
                    })?;
                    i32::try_from(raw).map_err(|_| BusError::InvalidInput {
                        reason: format!("argument {key:?} out of range"),
                    })
                };
                let tolerance =
                    u16::try_from(opt_u64(args, "tolerance")?.unwrap_or(0)).map_err(|_| {
                        BusError::InvalidInput {
                            reason: "argument \"tolerance\" out of range (u16)".into(),
                        }
                    })?;
                let metric = match opt_str(args, "metric")?.unwrap_or("chebyshev") {
                    "chebyshev" => crabby_paint::FillMetric::Chebyshev,
                    "euclidean" => crabby_paint::FillMetric::Euclidean,
                    "redmean" => crabby_paint::FillMetric::Redmean,
                    "luma" => crabby_paint::FillMetric::Luma,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "unknown fill metric {other:?} \
                                 (chebyshev|euclidean|redmean|luma)"
                            ),
                        })
                    }
                };
                let r = self
                    .api
                    .wand_probe(
                        coord("x")?,
                        coord("y")?,
                        tolerance,
                        metric,
                        opt_bool(args, "contiguous", true)?,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("seed_color", Json::Num(r.seed_color as f64)),
                    ("matched", Json::Num(r.matched as f64)),
                    ("fraction", Json::Num(f64::from(r.fraction))),
                    (
                        "bounds",
                        r.bounds
                            .map(|b| {
                                Json::obj(vec![
                                    ("x", Json::Num(b.x as f64)),
                                    ("y", Json::Num(b.y as f64)),
                                    ("width", Json::Num(b.width as f64)),
                                    ("height", Json::Num(b.height as f64)),
                                ])
                            })
                            .unwrap_or(Json::Null),
                    ),
                    ("mean_color", Json::Num(r.mean_color as f64)),
                    ("perimeter", Json::Num(r.perimeter as f64)),
                    ("touches_border", Json::Bool(r.touches_border)),
                    ("changed", Json::Num(r.changed as f64)),
                    (
                        "note",
                        Json::s("read-only wand preview; nothing filled or changed"),
                    ),
                ])))
            }
            "seam_score" => {
                let s = self.api.seam_score().map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("vertical_seam", Json::Num(f64::from(s.vertical_seam))),
                    ("horizontal_seam", Json::Num(f64::from(s.horizontal_seam))),
                    ("overall", Json::Num(f64::from(s.overall))),
                    ("max_edge_diff", Json::Num(f64::from(s.max_edge_diff))),
                    (
                        "note",
                        Json::s("read-only tile-seam score; nothing changed"),
                    ),
                ])))
            }
            "measure" => {
                let unit_name = opt_str(args, "unit")?.unwrap_or("px");
                let unit = crabby_paint::pro_tools::MeasureUnit::from_name(unit_name).ok_or_else(
                    || BusError::InvalidInput {
                        reason: format!("unknown measure unit {unit_name:?} (px|mm|cm|in|pt|pc)"),
                    },
                )?;
                let dpi = opt_f64(args, "dpi")?.unwrap_or(96.0) as f32;
                let m = self
                    .api
                    .measure(
                        (arg_f64(args, "x1")? as f32, arg_f64(args, "y1")? as f32),
                        (arg_f64(args, "x2")? as f32, arg_f64(args, "y2")? as f32),
                        dpi,
                        unit,
                    )
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("dx_px", Json::Num(f64::from(m.dx_px))),
                    ("dy_px", Json::Num(f64::from(m.dy_px))),
                    ("distance_px", Json::Num(f64::from(m.distance_px))),
                    ("angle_deg", Json::Num(f64::from(m.angle_deg))),
                    ("distance", Json::Num(f64::from(m.distance))),
                    ("unit", Json::s(m.unit.label())),
                    ("note", Json::s("read-only measurement; nothing changed")),
                ])))
            }
            "dither_preview" => {
                let palette: Vec<u32> = match args.get("palette") {
                    Some(Json::Arr(rows)) if !rows.is_empty() && rows.len() <= 256 => rows
                        .iter()
                        .map(|row| {
                            row.as_f64()
                                .filter(|n| *n >= 0.0 && *n <= f64::from(u32::MAX))
                                .map(|n| n as u32)
                                .ok_or_else(|| BusError::InvalidInput {
                                    reason:
                                        "palette entries must be ARGB integers (0..=4294967295)"
                                            .into(),
                                })
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "missing array argument \"palette\" (1..=256 ARGB integers)"
                                .into(),
                        })
                    }
                };
                let method_name = opt_str(args, "method")?.unwrap_or("bayer4");
                let method =
                    crabby_paint::pro_tools::DitherMethod::from_name(method_name).ok_or_else(
                        || BusError::InvalidInput {
                            reason: format!(
                                "unknown dither method {method_name:?} \
                                 (bayer2|bayer4|bayer8|clustereddot|atkinson|burkes|jarvis|stucki|sierra|sierralite)"
                            ),
                        },
                    )?;
                let strength = opt_f64(args, "strength")?.unwrap_or(1.0) as f32;
                let r = self
                    .api
                    .dither_preview(&palette, method, strength)
                    .map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("changed", Json::Num(r.changed as f64)),
                    ("opaque_pixels", Json::Num(r.opaque_pixels as f64)),
                    ("mean_abs_error", Json::Num(f64::from(r.mean_abs_error))),
                    ("method", Json::s(method.label())),
                    (
                        "note",
                        Json::s("read-only dither preview; nothing dithered or changed"),
                    ),
                ])))
            }
            "path_stats" => {
                let points: Vec<(f32, f32)> = match args.get("points") {
                    Some(Json::Arr(rows)) if rows.len() <= 4096 => rows
                        .iter()
                        .map(|row| match row {
                            Json::Arr(pair) if pair.len() == 2 => {
                                let x = pair[0].as_f64().ok_or_else(|| BusError::InvalidInput {
                                    reason: "each point must be [x, y] numbers".into(),
                                })?;
                                let y = pair[1].as_f64().ok_or_else(|| BusError::InvalidInput {
                                    reason: "each point must be [x, y] numbers".into(),
                                })?;
                                Ok((x as f32, y as f32))
                            }
                            _ => Err(BusError::InvalidInput {
                                reason: "each point must be [x, y] numbers".into(),
                            }),
                        })
                        .collect::<Result<Vec<_>, BusError>>()?,
                    _ => {
                        return Err(BusError::InvalidInput {
                            reason: "missing array argument \"points\" (at most 4096 [x, y] pairs)"
                                .into(),
                        })
                    }
                };
                let epsilon = opt_f64(args, "epsilon")?.unwrap_or(1.0) as f32;
                let r = self.api.path_stats(&points, epsilon).map_err(classify)?;
                Ok(CallOutcome::read(Json::obj(vec![
                    ("input_points", Json::Num(r.input_points as f64)),
                    ("simplified_points", Json::Num(r.simplified_points as f64)),
                    ("length_px", Json::Num(f64::from(r.length_px))),
                    (
                        "bounds",
                        r.bounds
                            .map(|b| {
                                Json::Arr(vec![
                                    Json::Num(f64::from(b.0)),
                                    Json::Num(f64::from(b.1)),
                                    Json::Num(f64::from(b.2)),
                                    Json::Num(f64::from(b.3)),
                                ])
                            })
                            .unwrap_or(Json::Null),
                    ),
                    ("closed_area_px2", Json::Num(f64::from(r.closed_area_px2))),
                    (
                        "centroid",
                        r.centroid
                            .map(|c| {
                                Json::Arr(vec![
                                    Json::Num(f64::from(c.0)),
                                    Json::Num(f64::from(c.1)),
                                ])
                            })
                            .unwrap_or(Json::Null),
                    ),
                    ("note", Json::s("read-only path summary; nothing changed")),
                ])))
            }
            "export" => {
                let Some(root) = &self.export_root else {
                    return Err(BusError::PermissionDenied {
                        reason: "paint export is not granted (no export root configured)".into(),
                    });
                };
                let raw_path = arg_str(args, "path")?;
                // Cap and reject control characters before any
                // filesystem work or error echo (log injection /
                // unbounded caller strings); the facade rechecks.
                if raw_path.len() > 4096 || raw_path.chars().any(|c| c.is_control()) {
                    return Err(BusError::InvalidInput {
                        reason: "export path too long or contains control characters".into(),
                    });
                }
                let dest = PathBuf::from(raw_path);
                let parent = dest
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."));
                let canonical_root = std::fs::canonicalize(root).map_err(|e| BusError::Failed {
                    reason: format!("export root: {e}"),
                })?;
                let canonical_parent =
                    std::fs::canonicalize(&parent).map_err(|_| BusError::NotFound {
                        reason: "export parent directory not found".into(),
                    })?;
                if !canonical_parent.starts_with(&canonical_root) {
                    return Err(BusError::PermissionDenied {
                        reason: "export path is outside the granted export root".into(),
                    });
                }
                let resolved = canonical_parent.join(dest.file_name().ok_or_else(|| {
                    BusError::InvalidInput {
                        reason: "export path has no file name".into(),
                    }
                })?);
                if resolved.exists() {
                    return Err(BusError::Conflict {
                        reason: format!(
                            "{} already exists; export never overwrites",
                            resolved.display()
                        ),
                    });
                }
                let bytes = self
                    .api
                    .export(&resolved, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("path", Json::s(resolved.to_string_lossy())),
                        ("bytes", Json::Num(bytes as f64)),
                    ]),
                    None,
                    Some(
                        "exported file is left in place; delete it via files.trash to undo".into(),
                    ),
                ))
            }
            "clear" => {
                // try_from, never `as`: >u32::MAX must not wrap
                // to a different colour than the caller named.
                let color =
                    u32::try_from(arg_u64(args, "color")?).map_err(|_| BusError::InvalidInput {
                        reason: "argument \"color\" out of range (ARGB u32)".into(),
                    })?;
                // The facade reports whether it changed: a
                // no-op clear (already that colour) pushes no
                // history, and issuing a token would let undo
                // revert an earlier, unrelated change. Never
                // infer this from an undo-depth delta — at the
                // history byte cap a push trims the oldest
                // snapshot, so depth stays flat across a real
                // change and the token would be wrongly withheld.
                let changed = self.api.clear(color, confirmed, now).map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("color", Json::Num(color as f64))]),
                    changed.then(|| UndoToken {
                        description: "Restore canvas before clear".into(),
                        payload: Json::obj(vec![("op", Json::s("canvas_undo"))]),
                    }),
                    (!changed).then(|| "canvas already that colour; nothing to undo".to_string()),
                ))
            }
            "apply_filter" => {
                let name = arg_str(args, "name")?;
                // Bounded before allocation/echo (the result and
                // undo description repeat the name); facade caps too.
                if name.len() > 64 {
                    return Err(BusError::InvalidInput {
                        reason: "filter name too long".into(),
                    });
                }
                let name = name.to_string();
                self.api
                    .apply_filter(&name, confirmed, now)
                    .map_err(classify)?;
                Ok(CallOutcome::mutated(
                    Json::obj(vec![("filter", Json::s(&name))]),
                    Some(UndoToken {
                        description: format!("Restore canvas before {name}"),
                        payload: Json::obj(vec![("op", Json::s("canvas_undo"))]),
                    }),
                    None,
                ))
            }
            other => Err(BusError::UnknownAction {
                id: format!("paint.{other}"),
            }),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        if opt_str(&token.payload, "op")? == Some("canvas_undo") {
            // Through the facade (gate + audit + canvas
            // sanitising), never by driving history/canvas
            // fields directly around it.
            self.api.host_undo(now).map_err(classify)?;
            return Ok(Json::obj(vec![("canvas_restored", Json::Bool(true))]));
        }
        Err(BusError::Failed {
            reason: "canvas undo unavailable".into(),
        })
    }
}

/// Host-supplied options for registering the full suite: the
// ------------------------------------------------------------ office

/// Crabby Office (Writer/Sheets/Slides) over
/// `crabby_office::OfficeAgent`. The adapter holds in-process
/// models (demo documents unless the host constructs it with
/// live state via [`OfficeApp::new`]); mutations affect that
/// state only and never touch files — the facade deliberately
/// has no file, network or shell action, so opening/saving/
/// exporting stay host/user actions. Bus grants are
/// deny-by-default and every write verb requires confirmation;
/// the facade capability is granted read-write here because the
/// bus gate is the deciding layer (same stance as calculator);
/// the six read verbs are sensitive (document titles/headings,
/// cell inputs/values, speaker notes are personal content, like
/// text_editor.read_document/search), so `readonly` cannot read
/// them and bus audit detail is redacted,
/// and the facade still bounds text and audits every attempt.
pub struct OfficeApp {
    agent: crabby_office::OfficeAgent,
    doc: crabby_office::Document,
    sheets: Vec<crabby_office::Sheet>,
    deck: crabby_office::Deck,
}

impl OfficeApp {
    pub fn new(
        doc: crabby_office::Document,
        sheets: Vec<crabby_office::Sheet>,
        deck: crabby_office::Deck,
    ) -> OfficeApp {
        let mut agent = crabby_office::OfficeAgent::new();
        agent.set_capability(crabby_office::Capability::ReadWrite);
        OfficeApp {
            agent,
            doc,
            sheets,
            deck,
        }
    }

    /// Demo documents, labelled as such by the models
    /// themselves; used by `register_suite`.
    pub fn demo() -> OfficeApp {
        OfficeApp::new(
            crabby_office::Document::demo(),
            vec![crabby_office::Sheet::demo()],
            crabby_office::Deck::demo(),
        )
    }

    fn run(&mut self, action: crabby_office::OfficeAction) -> Result<CallOutcome, BusError> {
        // Pivot materialise with confirm=false is a plan: it
        // writes nothing, so it reports as a read, not a
        // mutation.
        let write = action.is_write()
            && !matches!(
                action,
                crabby_office::OfficeAction::SheetPivotMaterialise { confirm: false, .. }
            );
        let mut models = crabby_office::OfficeModels {
            doc: &mut self.doc,
            sheets: &mut self.sheets,
            deck: &mut self.deck,
        };
        let summary = self.agent.execute(&mut models, action).map_err(classify)?;
        let result = Json::obj(vec![("summary", Json::s(&summary))]);
        if write {
            // The facade has no undo; say so instead of faking a
            // token. In-window Ctrl+Z still covers user edits.
            Ok(CallOutcome::mutated(
                result,
                None,
                Some("not undoable through the agent bus".into()),
            ))
        } else {
            Ok(CallOutcome::read(result))
        }
    }
}

impl SemanticApp for OfficeApp {
    fn app_id(&self) -> &'static str {
        "office"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc_sensitive(
                "office",
                "writer_summary",
                "Writer document title, word/block counts and headings (in-process state) (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "writer_find",
                "Case-insensitive find in the Writer document: match count + block indexes (sensitive: document content, explicit grant)",
                schema(&[("needle", "string", true)]),
            ),
            desc(
                "office",
                "writer_append_paragraph",
                "Append a paragraph to the Writer document (in-process state, not undoable)",
                true,
                true,
                schema(&[("text", "string", true)]),
            ),
            desc(
                "office",
                "writer_replace_all",
                "Replace all occurrences in the Writer document (in-process state, not undoable)",
                true,
                true,
                schema(&[("needle", "string", true), ("replacement", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "sheets_summary",
                "Workbook sheet names, used ranges and active sheet (in-process state) (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "sheets_get_cell",
                "Input + displayed value of one cell, e.g. B2 (sheet is a 0-based tab index) (sensitive: document content, explicit grant)",
                schema(&[("sheet", "integer", true), ("addr", "string", true)]),
            ),
            desc(
                "office",
                "sheets_set_cell",
                "Set one cell's input (value or =formula) (in-process state, not undoable)",
                true,
                true,
                schema(&[
                    ("sheet", "integer", true),
                    ("addr", "string", true),
                    ("input", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "slides_summary",
                "Deck title, slide count and slide titles (in-process state) (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "slides_notes",
                "Speaker notes of one slide (0-based index) (sensitive: document content, explicit grant)",
                schema(&[("slide", "integer", true)]),
            ),
            desc(
                "office",
                "slides_add",
                "Append a Title+Content slide (in-process state, not undoable)",
                true,
                true,
                schema(&[("title", "string", true), ("body", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "history_plan",
                "Document-history dry run over encoded history entries: keep/prune summary plus crash-recovery candidate; read-only, deletes nothing (sensitive: document history, explicit grant)",
                schema(&[
                    ("entries_text", "string", true),
                    ("now_unix", "integer", false),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_compare_plan",
                "Compare the Writer document against supplied plain text (one paragraph per line): added/removed/modified/formatting-only counts and similarity; read-only, mutates neither side (sensitive: document content, explicit grant)",
                schema(&[("other_text", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_merge_plan",
                "Three-way merge plan with the Writer document as ours against supplied base and theirs plain text (manual policy): conflicts reported, never applied (sensitive: document content, explicit grant)",
                schema(&[
                    ("base_text", "string", true),
                    ("theirs_text", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_pivot",
                "Build a pivot over a sheet range (spec like rows:Region values:sum:Sales): summary + CSV, read-only, materialises nothing (sensitive: document content, explicit grant)",
                schema(&[
                    ("sheet", "integer", true),
                    ("range", "string", true),
                    ("spec", "string", true),
                ]),
            ),
            desc(
                "office",
                "sheets_pivot_materialise",
                "Materialise pivot values into an existing target sheet: confirm=false returns the target rectangle + overwrite verdict and writes nothing, confirm=true writes refusing whole on stored content (values materialised, not a live pivotTable; in-process state, not undoable)",
                true,
                true,
                schema(&[
                    ("sheet", "integer", true),
                    ("range", "string", true),
                    ("spec", "string", true),
                    ("target_sheet", "integer", true),
                    ("target_addr", "string", true),
                    ("confirm", "boolean", false),
                ]),
            ),
            desc_sensitive(
                "office",
                "lint_plan",
                "Document lint plan across Writer/Sheets/Slides (heading structure, placeholders, tables, sheet names/formula errors, slide density) with score and first findings; read-only, fixes nothing (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "sheets_dv_choices",
                "Data-validation dropdown choices for one cell plus its current value (sheet is a 0-based tab index); honest refusal with no dropdown list rule (sensitive: document content, explicit grant)",
                schema(&[("sheet", "integer", true), ("addr", "string", true)]),
            ),
            desc(
                "office",
                "sheets_dv_apply_choice",
                "Apply an exact listed dropdown choice to one cell through validation (Stop rules honoured, unlisted/wrong-case refused; in-process state, not undoable)",
                true,
                true,
                schema(&[
                    ("sheet", "integer", true),
                    ("addr", "string", true),
                    ("choice", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_contents",
                "Writer table of contents from headings with model-pagination page numbers, Letter 1-inch margins (bounded rows, exact total) (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc(
                "office",
                "writer_insert_contents",
                "Insert a generated table of contents at a block index (clamped; honest refusal with no headings; in-process state, not undoable)",
                true,
                true,
                schema(&[("at", "integer", false)]),
            ),
            desc_sensitive(
                "office",
                "writer_toc",
                "Writer table of contents entries (heading level + text, no page numbers); read-only (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "writer_stats",
                "Writer document statistics (words/chars/sentences/paragraphs/headings/tables, reading/speaking minutes); read-only (sensitive: document content, explicit grant)",
                schema(&[]),
            ),
            desc(
                "office",
                "writer_insert_toc",
                "Insert a generated Contents section after the Writer title block (in-process state, not undoable through the bus)",
                true,
                true,
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "slides_find",
                "Case-insensitive find across slide shapes + speaker notes: match count + slide numbers; read-only (sensitive: document content, explicit grant)",
                schema(&[("needle", "string", true)]),
            ),
            desc(
                "office",
                "slides_replace_all",
                "Replace all occurrences in slide shapes + speaker notes (in-process state, not undoable through the bus)",
                true,
                true,
                schema(&[("needle", "string", true), ("replacement", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "slides_timing",
                "Presenter timing plan per slide from notes word counts (wpm/transition_secs optional); read-only (sensitive: slide titles, explicit grant)",
                schema(&[
                    ("wpm", "integer", false),
                    ("transition_secs", "integer", false),
                ]),
            ),
            desc(
                "office",
                "writer_insert_live_contents",
                "Insert a live table-of-contents field at a block index (clamped, max_level 1..=3; refreshes in place after edits; honest refusal with no headings; in-process state, not undoable)",
                true,
                true,
                schema(&[("at", "integer", false), ("max_level", "integer", false)]),
            ),
            desc(
                "office",
                "writer_refresh_fields",
                "Refresh every live field cache (contents, page number, page count) from current headings and model pagination; honest 0 when fresh (in-process state, not undoable)",
                true,
                true,
                schema(&[]),
            ),
            desc_sensitive(
                "office",
                "writer_print_preview",
                "Print/PDF model preview: page setup (paper letter|a4|legal), model page count, repeated table headers, live-field and WinAnsi replacement counts with honesty lines; writes no file, contacts no printer (sensitive: document content, explicit grant)",
                schema(&[("paper", "string", false)]),
            ),
            desc_sensitive(
                "office",
                "sheets_cf_list",
                "Conditional-formatting rules on one sheet (priority order, live match counts, bounded rows, exact total) (sensitive: document content, explicit grant)",
                schema(&[("sheet", "integer", true)]),
            ),
            desc(
                "office",
                "sheets_cf_apply",
                "Add a conditional-formatting rule over a range from the Data > Conditional prompt spelling (>100 fill:FFC7CE, duplicate, scale:..., time:this-month@2026-12-18; bare time periods refuse, no clock on this surface; in-process state, model one undo step, not bus-undoable)",
                true,
                true,
                schema(&[
                    ("sheet", "integer", true),
                    ("range", "string", true),
                    ("spec", "string", true),
                ]),
            ),
            desc(
                "office",
                "sheets_cf_clear",
                "Remove conditional-formatting rules intersecting a range (empty range clears the sheet; honest 0 when nothing matched; in-process state, model one undo step, not bus-undoable)",
                true,
                true,
                schema(&[("sheet", "integer", true), ("range", "string", false)]),
            ),
            desc_sensitive(
                "office",
                "sheets_dv_list",
                "Data-validation rules on one sheet (error style, blank policy, invalid-cell total, bounded rows) (sensitive: document content, explicit grant)",
                schema(&[("sheet", "integer", true)]),
            ),
            desc(
                "office",
                "sheets_dv_apply",
                "Add a data-validation rule over a range from the Data > Validate prompt spelling (whole between 1 10, list:Red,Green, date >=2026-01-01; existing invalid cells counted, never fixed; in-process state, model one undo step, not bus-undoable)",
                true,
                true,
                schema(&[
                    ("sheet", "integer", true),
                    ("range", "string", true),
                    ("spec", "string", true),
                ]),
            ),
            desc(
                "office",
                "sheets_dv_clear",
                "Remove data-validation rules intersecting a range (empty range clears the sheet; honest 0 when nothing matched; in-process state, model one undo step, not bus-undoable)",
                true,
                true,
                schema(&[("sheet", "integer", true), ("range", "string", false)]),
            ),
            desc_sensitive(
                "office",
                "sheets_chart",
                "Chart analytics read over a sheet rectangle (trendline linear|log|exp|power|poly2|moving:<n>, forecast:<n>, error:fixed|percent|stdev|stderr, labels:value|category|share; summary + bounded points; mutates nothing, writes no editable chart part) (sensitive: document content, explicit grant)",
                schema(&[
                    ("sheet", "integer", true),
                    ("range", "string", true),
                    ("spec", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_mail_merge_preview",
                "Mail-merge preview + merge-to-documents plan: template with {{field}} placeholders, CSV data source, optional field=column mapping; first-record preview, missing values named; mutates, sends, prints and writes nothing (sensitive: document + record content, explicit grant)",
                schema(&[
                    ("template", "string", true),
                    ("source_csv", "string", true),
                    ("mapping", "string", false),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_tracked_changes_preview",
                "Tracked-changes redline preview: current document vs revised text (one block per line) as pending insert/delete/replace changes by author; mutates nothing (sensitive: document content, explicit grant)",
                schema(&[
                    ("author", "string", true),
                    ("revised", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_tracked_changes_apply",
                "Resolve tracked changes (scope all-accept|all-reject|author-accept|author-reject|chg-N:accept|chg-N:reject) and replace document blocks with the final text; pending changes keep original text; confirmation names author + scope (sensitive: document content)",
                schema(&[
                    ("author", "string", true),
                    ("revised", "string", true),
                    ("scope", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_what_if_evaluate",
                "What-if scenario comparison: formula over named variables (vars x=1,y=2) plus scenarios (Name:x=2;Other:y=3); base vs scenario results with deltas; mutates nothing (sensitive: model values, explicit grant)",
                schema(&[
                    ("formula", "string", true),
                    ("vars", "string", true),
                    ("scenarios", "string", false),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_what_if_goal_seek",
                "What-if goal seek: bisect one variable inside stated bounds (goal var:target:lo:hi) to a target result; unbracketed targets refuse, never extrapolates; mutates nothing (sensitive: model values, explicit grant)",
                schema(&[
                    ("formula", "string", true),
                    ("vars", "string", true),
                    ("goal", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_inspector_report",
                "Document inspector report: recorded hidden metadata/comments/revisions findings (category:count:detail;...) plus remove plan for named categories; mutates nothing, source file never rewritten or claimed sanitised (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("findings", "string", true),
                    ("categories", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_inspector_remove",
                "Apply document-inspector remove plan to recorded findings for exact document + categories; confirmation names both; source file unchanged, not a sanitisation proof (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("findings", "string", true),
                    ("categories", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_external_links",
                "External links manager: recorded links (name:kind:state:target;...) plus break plan for a named link; nothing fetched or contacted, credential/token targets refuse (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("links", "string", true),
                    ("name", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_external_link_update",
                "Retarget a recorded external link to an exact new target (marked stale, never verified; confirmation names link + target); source file unchanged, nothing fetched (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("links", "string", true),
                    ("name", "string", true),
                    ("target", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_bibliography",
                "Bibliography / citations manager: recorded sources (key:kind:year:citations:authors:title:locator;...) in apa|mla|chicago plus uncited audit and cite plan for a named key; nothing fetched or verified, credential locators refuse (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("style", "string", true),
                    ("sources", "string", true),
                    ("key", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_bibliography_cite",
                "Record one citation of an exact bibliography key in the recorded model (confirmation names document + key); source file unchanged, nothing fetched (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("style", "string", true),
                    ("sources", "string", true),
                    ("key", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_pdf_options",
                "PDF export options plan: range/metadata/tagged/font-embedding options spec plus export plan naming the exact output; tagged structure and embedded fonts are plans only, exports nothing, passwords refuse (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("options", "string", true),
                    ("output", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_pdf_options_set",
                "Record exact PDF export options for a document + output (confirmation names both); exports nothing, tagged/embedded output stays a labelled plan, passwords refuse (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("options", "string", true),
                    ("output", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_figures_index",
                "Table of figures + index generator: recorded captions (kind:number:page:title;...) and index entries (term:pages:see-also;...) plus numbering/page/cross-reference audit and insert plan for section tof|index|both; nothing scanned or paginated (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("captions", "string", true),
                    ("index_entries", "string", true),
                    ("section", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_figures_index_insert",
                "Record insert of exact section tof|index|both for a document in the recorded model (confirmation names document + section); source file unchanged, nothing scanned (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("captions", "string", true),
                    ("index_entries", "string", true),
                    ("section", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_autocorrect",
                "Autocorrect / autotext manager: recorded entries (trigger>replacement:kind:enabled:uses;...) plus named-change preview over supplied text; preview edits no document, secret material refuses (sensitive: document content, explicit grant)",
                schema(&[
                    ("profile", "string", true),
                    ("options", "string", true),
                    ("entries", "string", true),
                    ("text", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_autocorrect_add",
                "Record one exact autocorrect entry in a profile (confirmation names profile + entry); edits no document, duplicates/conflicts refuse (sensitive: document content)",
                schema(&[
                    ("profile", "string", true),
                    ("options", "string", true),
                    ("entries", "string", true),
                    ("entry", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "writer_readability",
                "Readability + writing goals: recorded goal (words:grade_x10) and snapshots (label:words:sentences:grade_x10;...) plus Flesch ease/grade analysis over supplied text; text measured, never stored, edits no document (sensitive: document content, explicit grant)",
                schema(&[
                    ("document", "string", true),
                    ("goal", "string", true),
                    ("snapshots", "string", true),
                    ("text", "string", false),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_readability_record",
                "Record one exact readability snapshot label measured from supplied text for a document (confirmation names document + label); counts only, text not stored, duplicates refuse (sensitive: document content)",
                schema(&[
                    ("document", "string", true),
                    ("goal", "string", true),
                    ("snapshots", "string", true),
                    ("label", "string", true),
                    ("text", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_subtotals",
                "Subtotals + outline groups: recorded rows (label:group:value;...) and outline groups (group:level:collapsed;...) plus group subtotals, grand total and insert-rows plan; no sheet cells read or rewritten (sensitive: sheet content, explicit grant)",
                schema(&[
                    ("sheet", "string", true),
                    ("function", "string", true),
                    ("rows", "string", true),
                    ("outline", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_subtotals_record",
                "Record one exact outline group (group:level:collapsed) on a sheet in the recorded model (confirmation names sheet + group); duplicates and orphan groups refuse, no rows hidden (sensitive: sheet content)",
                schema(&[
                    ("sheet", "string", true),
                    ("function", "string", true),
                    ("rows", "string", true),
                    ("outline", "string", true),
                    ("group", "string", true),
                ]),
            ),

            desc_sensitive(
                "office",
                "sheets_defined_names",
                "Defined-names manager: recorded names (name|sheet|reference|scope|uses|comment;...) with scope, use counts and unused/overlap/large-range audit; manager model only, no sheet cells or formulas read or rewritten (sensitive: sheet content, explicit grant)",
                schema(&[
                    ("workbook", "string", true),
                    ("entries", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_defined_names_record",
                "Record one exact defined name (name|sheet|reference|scope|uses|comment) in a workbook manager model (confirmation names workbook + entry); duplicates and invalid names/references refuse, no formula rewritten (sensitive: sheet content)",
                schema(&[
                    ("workbook", "string", true),
                    ("entries", "string", true),
                    ("entry", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_consolidation",
                "Data consolidation: recorded source rows (source|label|value;...) combined by label under sum|count|average|min|max plus coverage findings and write-to-target plan; no sheet cells read or written (sensitive: sheet content, explicit grant)",
                schema(&[
                    ("target", "string", true),
                    ("function", "string", true),
                    ("rows", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_consolidation_record",
                "Record one exact source row (source|label|value) for a consolidation target (confirmation names target + row); duplicates refuse, no sheet cells written (sensitive: sheet content)",
                schema(&[
                    ("target", "string", true),
                    ("function", "string", true),
                    ("rows", "string", true),
                    ("row", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "slides_handouts",
                "Slide handouts: recorded layout (per_page:notes_lines:header:footer, per_page 1|2|3|4|6|9) and slides (title|notes_words;...) with preview page plan and readiness findings; nothing rendered, printed or exported (sensitive: deck content, explicit grant)",
                schema(&[
                    ("deck", "string", true),
                    ("layout", "string", true),
                    ("slides", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_handouts_record",
                "Record one exact slide (title|notes_words) in a handout layout model (confirmation names deck + slide); bounds refuse, nothing printed (sensitive: deck content)",
                schema(&[
                    ("deck", "string", true),
                    ("layout", "string", true),
                    ("slides", "string", true),
                    ("slide", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "slides_slide_master",
                "Slide master editor: recorded layouts (name|kind|placeholders|using;...), theme colours/fonts (theme|background|ink|accent|heading|body) with missing-placeholder/contrast audit and apply plan; editor model only, nothing rendered, changed or exported (sensitive: deck content, explicit grant)",
                schema(&[
                    ("deck", "string", true),
                    ("theme", "string", true),
                    ("layouts", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_slide_master_record",
                "Record one exact master layout (name|kind|placeholders|using) in a deck editor model (confirmation names deck + layout); duplicates and invalid placeholders refuse, nothing exported (sensitive: deck content)",
                schema(&[
                    ("deck", "string", true),
                    ("theme", "string", true),
                    ("layouts", "string", true),
                    ("layout", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "sheets_print_titles",
                "Print titles: recorded repeat rows/columns, print area and page setup (orientation|paper|scale|margin|header|footer|rows|cols) with audit and preview page plan; nothing rendered or printed (sensitive: sheet content, explicit grant)",
                schema(&[
                    ("workbook", "string", true),
                    ("titles", "string", true),
                    ("setup", "string", true),
                ]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_print_titles_record",
                "Record one exact print setup change (field=value) in a workbook page model (confirmation names workbook + change); bounds refuse, nothing printed (sensitive: sheet content)",
                schema(&[
                    ("workbook", "string", true),
                    ("titles", "string", true),
                    ("setup", "string", true),
                    ("change", "string", true),
                ]),
            ),
            desc_sensitive(
                "office",
                "slides_theme_variants",
                "Theme variants: recorded colour/font/effects variants (name|kind|background|ink|accent|heading|body|effects, - = missing slot) with missing-slot/contrast audit and apply-theme plan; editor model only, nothing rendered or exported (sensitive: document content, explicit grant)",
                schema(&[("document", "string", true), ("header", "string", true), ("variants", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_theme_variants_record",
                "Record one exact theme variant or apply:<name> in a document editor model (confirmation names document + variant); duplicates and missing-slot applies refuse, nothing exported (sensitive: document content)",
                schema(&[("document", "string", true), ("header", "string", true), ("variants", "string", true), ("variant", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "sheets_cf_manager",
                "Conditional-format manager: recorded rules (name|range|kind|threshold|threshold2|priority|stop|style) in priority order with stop-if-true, range audit and preview over supplied values; manager model only, no cell read or formatted (sensitive: sheet content, explicit grant)",
                schema(&[("workbook", "string", true), ("header", "string", true), ("rules", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_cf_manager_record",
                "Record/reorder one exact conditional-format rule (spec, move:name:priority, toggle-stop:name) in a workbook manager model (confirmation names workbook + rule); duplicates and taken priorities refuse (sensitive: sheet content)",
                schema(&[("workbook", "string", true), ("header", "string", true), ("rules", "string", true), ("rule", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_cross_refs",
                "Cross-references/bookmarks: recorded heading/figure/table/page/bookmark targets and references with dangling/duplicate-label audit and insert-reference plan; source document unchanged (sensitive: document content, explicit grant)",
                schema(&[("document", "string", true), ("targets", "string", true), ("refs", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_cross_refs_record",
                "Record one exact cross-reference target or reference (target|id|kind|label|page or ref|source|target|page) in a document model (confirmation names document + entry); duplicate targets refuse, nothing inserted (sensitive: document content)",
                schema(&[("document", "string", true), ("targets", "string", true), ("refs", "string", true), ("entry", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "slides_slide_animation",
                "Slide animation/triggers: recorded per-object animations (slide|object|effect|trigger|start-ms|duration-ms|order) with timing/order audit and preview timeline plan; nothing played or exported (sensitive: deck content, explicit grant)",
                schema(&[("deck", "string", true), ("header", "string", true), ("animations", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_slide_animation_record",
                "Record/retime one exact slide animation in a deck editor model (confirmation names deck + animation); duplicates and illegal timings refuse, nothing played (sensitive: deck content)",
                schema(&[("deck", "string", true), ("header", "string", true), ("animations", "string", true), ("animation", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "slides_slide_transitions",
                "Slide transitions: recorded per-slide transition kind/duration with on-click or timed advance, sound and loop flags (slide|kind|duration-ms|advance|advance-ms|sound|loop) with coverage/timing audit and show-timing plan; nothing played or exported (sensitive: deck content, explicit grant)",
                schema(&[("deck", "string", true), ("header", "string", true), ("transitions", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_slide_transitions_record",
                "Record/retime one exact slide transition or set its advance in a deck editor model (confirmation names deck + transition); duplicates and illegal timings refuse, nothing played (sensitive: deck content)",
                schema(&[("deck", "string", true), ("header", "string", true), ("transitions", "string", true), ("transition", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_sections",
                "Writer sections/headers-footers: recorded sections (name|start-page|end-page|orientation|paper|header|footer|numbering|columns) with coverage/overlap audit and page-setup plan; source document unchanged (sensitive: document content, explicit grant)",
                schema(&[("document", "string", true), ("header", "string", true), ("sections", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_sections_record",
                "Record one exact writer section or set its header/footer in a document model (confirmation names document + section); duplicates and out-of-range pages refuse, nothing inserted (sensitive: document content)",
                schema(&[("document", "string", true), ("header", "string", true), ("sections", "string", true), ("section", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_footnote_manager",
                "Footnote/endnote manager: recorded notes (id|kind|anchor-page|marker|text|state) with orphan/duplicate-marker/beyond-page audit and numbering plan; source document unchanged (sensitive: document content, explicit grant)",
                schema(&[("document", "string", true), ("header", "string", true), ("notes", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_footnote_manager_record",
                "Record/reanchor/resolve one exact footnote or endnote in a document model (confirmation names document + note); duplicates and illegal state steps refuse, nothing inserted (sensitive: document content)",
                schema(&[("document", "string", true), ("header", "string", true), ("notes", "string", true), ("note", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_doc_properties",
                "Document properties/custom fields: recorded standard/custom properties (name|kind|value|scope|editable) with missing-standard/locked audit and metadata plan; nothing written into any file (sensitive: document content, explicit grant)",
                schema(&[("document", "string", true), ("header", "string", true), ("properties", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_doc_properties_record",
                "Record/set one exact document property in a document model (confirmation names document + property); duplicates, locked fields and mistyped values refuse (sensitive: document content)",
                schema(&[("document", "string", true), ("header", "string", true), ("properties", "string", true), ("property", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "sheets_dv_manager",
                "Sheets DV manager: recorded validation rules in priority order (id|range|kind|operand|priority|prompt|alert|blank) with input-message/error-alert audit and invalid-cell findings over supplied values; no cell read or changed (sensitive: sheet content, explicit grant)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("rules", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_dv_manager_record",
                "Record/reorder one exact DV rule or set its prompt/alert in a sheet model (confirmation names sheet + rule); duplicates and bad ranges refuse, no cell changed (sensitive: sheet content)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("rules", "string", true), ("rule", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "sheets_data_connections",
                "Sheets external data connections: recorded kind/source/refresh/state (name|kind|source|refresh|state|last-day) with stale/broken audit and refresh plan; nothing fetched or contacted, credential-shaped sources refused (sensitive: sheet content, explicit grant)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("connections", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_data_connections_record",
                "Record/refresh one exact data connection or set its state in a sheet model (confirmation names sheet + connection); illegal transitions refuse, nothing fetched (sensitive: sheet content)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("connections", "string", true), ("connection", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "slides_presenter_view",
                "Slides presenter view: recorded notes/next-slide/timer model (slide|notes-words|next|timer-sec|rehearsal-sec|state) with rehearsal audit and show plan; nothing played (sensitive: deck content, explicit grant)",
                schema(&[("deck", "string", true), ("header", "string", true), ("slides", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_presenter_view_record",
                "Record/rehearse one exact presenter slide or set its timer/state in a deck model (confirmation names deck + slide); duplicates refuse, nothing played (sensitive: deck content)",
                schema(&[("deck", "string", true), ("header", "string", true), ("slides", "string", true), ("slide", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "writer_master_document",
                "Writer master document: recorded subdocuments in expand order (name|source|order|pages|words|state) with structure audit and page plan; nothing read, merged or expanded (sensitive: document content, explicit grant)",
                schema(&[("title", "string", true), ("header", "string", true), ("subdocuments", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "writer_master_document_record",
                "Record/set one exact subdocument state or order in a master model (confirmation names title + subdocument); duplicates and locked-exclude refuse, nothing merged (sensitive: document content)",
                schema(&[("title", "string", true), ("header", "string", true), ("subdocuments", "string", true), ("subdocument", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "slides_custom_shows",
                "Slides custom shows: recorded named slide subsets (name|slides|loop|advance|state) with sequence audit and show plan; nothing played (sensitive: deck content, explicit grant)",
                schema(&[("deck", "string", true), ("header", "string", true), ("shows", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "slides_custom_shows_record",
                "Record/add/drop one exact custom-show slide or set its state in a deck model (confirmation names deck + show); duplicates refuse, nothing played (sensitive: deck content)",
                schema(&[("deck", "string", true), ("header", "string", true), ("shows", "string", true), ("show", "string", true)]),
            ),
            desc_sensitive(
                "office",
                "sheets_sparklines",
                "Sheets sparklines manager: recorded in-cell definitions (cell|kind|range|values|markers|state) with min/max/trend audit and render plan over supplied values; no cell read or drawn (sensitive: sheet content, explicit grant)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("sparklines", "string", true)]),
            ),
            desc_sensitive_mutating(
                "office",
                "sheets_sparklines_record",
                "Record/set one exact sparkline values or state in a sheet model (confirmation names sheet + sparkline); duplicates and bad values refuse, no cell changed (sensitive: sheet content)",
                schema(&[("sheet", "string", true), ("header", "string", true), ("sparklines", "string", true), ("sparkline", "string", true)]),
            ),
            desc_sensitive("office", "sheets_solver", "Sheets solver manager: recorded models (name|objective|target|variable|low|high|method|state) with feasibility audit and solve plan; no cell read or optimisation run (sensitive: content, explicit grant)", schema(&[("sheet", "string", true), ("header", "string", true), ("models", "string", true)])),
            desc_sensitive_mutating("office", "sheets_solver_record", "Record/set one exact model state in a recorded model (confirmation names sheet + model); duplicates refuse (sensitive: content)", schema(&[("sheet", "string", true), ("header", "string", true), ("models", "string", true), ("model", "string", true)])),
            desc_sensitive("office", "writer_text_boxes", "Writer text boxes: recorded boxes (name|page|anchor|width|height|wrap|state) with overflow audit and placement plan; no document read or box placed (sensitive: content, explicit grant)", schema(&[("document", "string", true), ("header", "string", true), ("boxes", "string", true)])),
            desc_sensitive_mutating("office", "writer_text_boxes_record", "Record/set one exact box_ state in a recorded model (confirmation names document + box_); duplicates refuse (sensitive: content)", schema(&[("document", "string", true), ("header", "string", true), ("boxes", "string", true), ("box_", "string", true)])),
            desc_sensitive("office", "writer_equations", "Office equations: recorded equations (name|kind|source|numbered|alignment|state) with numbering audit and typeset plan; nothing typeset (sensitive: content, explicit grant)", schema(&[("document", "string", true), ("header", "string", true), ("writer_equations", "string", true)])),
            desc_sensitive_mutating("office", "writer_equations_record", "Record/set one exact equation state in a recorded model (confirmation names document + equation); duplicates refuse (sensitive: content)", schema(&[("document", "string", true), ("header", "string", true), ("writer_equations", "string", true), ("equation", "string", true)])),
            desc_sensitive("office", "sheets_array_formulas", "Sheets array formulas: recorded formulas (cell|formula|rows|cols|spill|state) with spill audit and evaluation plan; no cell read or evaluated (sensitive: content, explicit grant)", schema(&[("sheet", "string", true), ("header", "string", true), ("formulas", "string", true)])),
            desc_sensitive_mutating("office", "sheets_array_formulas_record", "Record/set one exact formula state in a recorded model (confirmation names sheet + formula); duplicates refuse (sensitive: content)", schema(&[("sheet", "string", true), ("header", "string", true), ("formulas", "string", true), ("formula", "string", true)])),
            desc(
                "office",
                "slides_set_notes",
                "Set speaker notes of one slide (in-process state, not undoable)",
                true,
                true,
                schema(&[("slide", "integer", true), ("notes", "string", true)]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        _confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        use crabby_office::OfficeAction as A;
        let idx = |key: &str| -> Result<usize, BusError> {
            usize::try_from(arg_u64(args, key)?).map_err(|_| BusError::InvalidInput {
                reason: format!("{key} index out of range"),
            })
        };
        let action = match action {
            "writer_summary" => A::WriterSummary,
            "writer_find" => A::WriterFind {
                needle: arg_str(args, "needle")?.to_string(),
            },
            "writer_append_paragraph" => A::WriterAppendParagraph {
                text: arg_str(args, "text")?.to_string(),
            },
            "writer_replace_all" => A::WriterReplaceAll {
                needle: arg_str(args, "needle")?.to_string(),
                replacement: arg_str(args, "replacement")?.to_string(),
            },
            "sheets_summary" => A::SheetsSummary,
            "sheets_get_cell" => A::SheetGetCell {
                sheet: idx("sheet")?,
                addr: arg_str(args, "addr")?.to_string(),
            },
            "sheets_set_cell" => A::SheetSetCell {
                sheet: idx("sheet")?,
                addr: arg_str(args, "addr")?.to_string(),
                input: arg_str(args, "input")?.to_string(),
            },
            "slides_summary" => A::SlidesSummary,
            "slides_notes" => A::SlideNotes {
                slide: idx("slide")?,
            },
            "slides_add" => A::SlideAdd {
                title: arg_str(args, "title")?.to_string(),
                body: arg_str(args, "body")?.to_string(),
            },
            "history_plan" => A::HistoryPlan {
                entries_text: arg_str(args, "entries_text")?.to_string(),
                now_unix: opt_u64(args, "now_unix")?.unwrap_or(0),
            },
            "writer_compare_plan" => A::WriterComparePlan {
                other_text: arg_str(args, "other_text")?.to_string(),
            },
            "writer_merge_plan" => A::WriterMergePlan {
                base_text: arg_str(args, "base_text")?.to_string(),
                theirs_text: arg_str(args, "theirs_text")?.to_string(),
            },
            "sheets_pivot" => A::SheetPivot {
                sheet: idx("sheet")?,
                range: arg_str(args, "range")?.to_string(),
                spec: arg_str(args, "spec")?.to_string(),
            },
            "sheets_pivot_materialise" => A::SheetPivotMaterialise {
                sheet: idx("sheet")?,
                range: arg_str(args, "range")?.to_string(),
                spec: arg_str(args, "spec")?.to_string(),
                target_sheet: idx("target_sheet")?,
                target_addr: arg_str(args, "target_addr")?.to_string(),
                confirm: opt_bool(args, "confirm", false)?,
            },
            "lint_plan" => A::LintPlan,
            "sheets_dv_choices" => A::SheetDvChoices {
                sheet: idx("sheet")?,
                addr: arg_str(args, "addr")?.to_string(),
            },
            "sheets_dv_apply_choice" => A::SheetDvApplyChoice {
                sheet: idx("sheet")?,
                addr: arg_str(args, "addr")?.to_string(),
                choice: arg_str(args, "choice")?.to_string(),
            },
            "writer_contents" => A::WriterContents,
            "writer_insert_contents" => A::WriterInsertContents {
                at: opt_u64(args, "at")?.unwrap_or(0) as usize,
            },
            "writer_toc" => A::WriterToc,
            "writer_stats" => A::WriterStats,
            "writer_insert_toc" => A::WriterInsertToc,
            "slides_find" => A::SlidesFind {
                needle: arg_str(args, "needle")?.to_string(),
            },
            "slides_replace_all" => A::SlidesReplaceAll {
                needle: arg_str(args, "needle")?.to_string(),
                replacement: arg_str(args, "replacement")?.to_string(),
            },
            "writer_insert_live_contents" => A::WriterInsertLiveContents {
                at: opt_u64(args, "at")?.unwrap_or(0) as usize,
                max_level: opt_u64(args, "max_level")?.unwrap_or(3).clamp(1, 3) as u8,
            },
            "writer_refresh_fields" => A::WriterRefreshFields,
            "writer_print_preview" => A::WriterPrintPreview {
                paper: opt_str(args, "paper")?.unwrap_or("").to_string(),
            },
            "sheets_cf_list" => A::SheetCfList {
                sheet: idx("sheet")?,
            },
            "sheets_cf_apply" => A::SheetCfApply {
                sheet: idx("sheet")?,
                range: arg_str(args, "range")?.to_string(),
                spec: arg_str(args, "spec")?.to_string(),
            },
            "sheets_cf_clear" => A::SheetCfClear {
                sheet: idx("sheet")?,
                range: opt_str(args, "range")?.unwrap_or("").to_string(),
            },
            "sheets_dv_list" => A::SheetDvList {
                sheet: idx("sheet")?,
            },
            "sheets_dv_apply" => A::SheetDvApply {
                sheet: idx("sheet")?,
                range: arg_str(args, "range")?.to_string(),
                spec: arg_str(args, "spec")?.to_string(),
            },
            "sheets_dv_clear" => A::SheetDvClear {
                sheet: idx("sheet")?,
                range: opt_str(args, "range")?.unwrap_or("").to_string(),
            },
            "sheets_chart" => A::SheetChart {
                sheet: idx("sheet")?,
                range: arg_str(args, "range")?.to_string(),
                spec: arg_str(args, "spec")?.to_string(),
            },
            "writer_mail_merge_preview" => A::MailMergePreview {
                template: arg_str(args, "template")?.to_string(),
                source_csv: arg_str(args, "source_csv")?.to_string(),
                mapping: opt_str(args, "mapping")?.unwrap_or("").to_string(),
            },
            "writer_tracked_changes_preview" => A::TrackedChangesPreview {
                author: arg_str(args, "author")?.to_string(),
                revised: arg_str(args, "revised")?.to_string(),
            },
            "writer_tracked_changes_apply" => A::TrackedChangesApply {
                author: arg_str(args, "author")?.to_string(),
                revised: arg_str(args, "revised")?.to_string(),
                scope: arg_str(args, "scope")?.to_string(),
            },
            "sheets_what_if_evaluate" => A::WhatIfEvaluate {
                formula: arg_str(args, "formula")?.to_string(),
                vars: arg_str(args, "vars")?.to_string(),
                scenarios: opt_str(args, "scenarios")?.unwrap_or("").to_string(),
            },
            "sheets_what_if_goal_seek" => A::WhatIfGoalSeek {
                formula: arg_str(args, "formula")?.to_string(),
                vars: arg_str(args, "vars")?.to_string(),
                goal: arg_str(args, "goal")?.to_string(),
            },
            "writer_inspector_report" => A::InspectorReport {
                document: arg_str(args, "document")?.to_string(),
                findings: arg_str(args, "findings")?.to_string(),
                categories: opt_str(args, "categories")?.unwrap_or("").to_string(),
            },
            "writer_inspector_remove" => A::InspectorRemove {
                document: arg_str(args, "document")?.to_string(),
                findings: arg_str(args, "findings")?.to_string(),
                categories: arg_str(args, "categories")?.to_string(),
            },
            "writer_external_links" => A::ExternalLinksList {
                document: arg_str(args, "document")?.to_string(),
                links: arg_str(args, "links")?.to_string(),
                name: opt_str(args, "name")?.unwrap_or("").to_string(),
            },
            "writer_external_link_update" => A::ExternalLinkUpdate {
                document: arg_str(args, "document")?.to_string(),
                links: arg_str(args, "links")?.to_string(),
                name: arg_str(args, "name")?.to_string(),
                target: arg_str(args, "target")?.to_string(),
            },
            "writer_bibliography" => A::BibliographyList {
                document: arg_str(args, "document")?.to_string(),
                style: arg_str(args, "style")?.to_string(),
                sources: arg_str(args, "sources")?.to_string(),
                key: opt_str(args, "key")?.unwrap_or("").to_string(),
            },
            "writer_bibliography_cite" => A::BibliographyCite {
                document: arg_str(args, "document")?.to_string(),
                style: arg_str(args, "style")?.to_string(),
                sources: arg_str(args, "sources")?.to_string(),
                key: arg_str(args, "key")?.to_string(),
            },
            "writer_pdf_options" => A::PdfOptionsPlan {
                document: arg_str(args, "document")?.to_string(),
                options: arg_str(args, "options")?.to_string(),
                output: arg_str(args, "output")?.to_string(),
            },
            "writer_pdf_options_set" => A::PdfOptionsSet {
                document: arg_str(args, "document")?.to_string(),
                options: arg_str(args, "options")?.to_string(),
                output: arg_str(args, "output")?.to_string(),
            },
            "writer_figures_index" => A::FiguresIndexList {
                document: arg_str(args, "document")?.to_string(),
                captions: arg_str(args, "captions")?.to_string(),
                index_entries: arg_str(args, "index_entries")?.to_string(),
                section: opt_str(args, "section")?.unwrap_or("").to_string(),
            },
            "writer_figures_index_insert" => A::FiguresIndexInsert {
                document: arg_str(args, "document")?.to_string(),
                captions: arg_str(args, "captions")?.to_string(),
                index_entries: arg_str(args, "index_entries")?.to_string(),
                section: arg_str(args, "section")?.to_string(),
            },
            "writer_autocorrect" => A::AutocorrectList {
                profile: arg_str(args, "profile")?.to_string(),
                options: arg_str(args, "options")?.to_string(),
                entries: arg_str(args, "entries")?.to_string(),
                text: opt_str(args, "text")?.unwrap_or("").to_string(),
            },
            "writer_autocorrect_add" => A::AutocorrectAdd {
                profile: arg_str(args, "profile")?.to_string(),
                options: arg_str(args, "options")?.to_string(),
                entries: arg_str(args, "entries")?.to_string(),
                entry: arg_str(args, "entry")?.to_string(),
            },
            "writer_readability" => A::ReadabilityList {
                document: arg_str(args, "document")?.to_string(),
                goal: arg_str(args, "goal")?.to_string(),
                snapshots: arg_str(args, "snapshots")?.to_string(),
                text: opt_str(args, "text")?.unwrap_or("").to_string(),
            },
            "writer_readability_record" => A::ReadabilityRecord {
                document: arg_str(args, "document")?.to_string(),
                goal: arg_str(args, "goal")?.to_string(),
                snapshots: arg_str(args, "snapshots")?.to_string(),
                label: arg_str(args, "label")?.to_string(),
                text: arg_str(args, "text")?.to_string(),
            },
            "sheets_subtotals" => A::SubtotalsList {
                sheet: arg_str(args, "sheet")?.to_string(),
                function: arg_str(args, "function")?.to_string(),
                rows: arg_str(args, "rows")?.to_string(),
                outline: arg_str(args, "outline")?.to_string(),
            },
            "sheets_subtotals_record" => A::SubtotalsRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                function: arg_str(args, "function")?.to_string(),
                rows: arg_str(args, "rows")?.to_string(),
                outline: arg_str(args, "outline")?.to_string(),
                group: arg_str(args, "group")?.to_string(),
            },
            "sheets_defined_names" => A::DefinedNamesList {
                workbook: arg_str(args, "workbook")?.to_string(),
                entries: arg_str(args, "entries")?.to_string(),
            },
            "sheets_defined_names_record" => A::DefinedNamesRecord {
                workbook: arg_str(args, "workbook")?.to_string(),
                entries: arg_str(args, "entries")?.to_string(),
                entry: arg_str(args, "entry")?.to_string(),
            },
            "sheets_consolidation" => A::ConsolidationList {
                target: arg_str(args, "target")?.to_string(),
                function: arg_str(args, "function")?.to_string(),
                rows: arg_str(args, "rows")?.to_string(),
            },
            "sheets_consolidation_record" => A::ConsolidationRecord {
                target: arg_str(args, "target")?.to_string(),
                function: arg_str(args, "function")?.to_string(),
                rows: arg_str(args, "rows")?.to_string(),
                row: arg_str(args, "row")?.to_string(),
            },
            "slides_handouts" => A::HandoutsList {
                deck: arg_str(args, "deck")?.to_string(),
                layout: arg_str(args, "layout")?.to_string(),
                slides: arg_str(args, "slides")?.to_string(),
            },
            "slides_handouts_record" => A::HandoutsRecord {
                deck: arg_str(args, "deck")?.to_string(),
                layout: arg_str(args, "layout")?.to_string(),
                slides: arg_str(args, "slides")?.to_string(),
                slide: arg_str(args, "slide")?.to_string(),
            },
            "slides_slide_master" => A::SlideMasterList {
                deck: arg_str(args, "deck")?.to_string(),
                theme: arg_str(args, "theme")?.to_string(),
                layouts: arg_str(args, "layouts")?.to_string(),
            },
            "slides_slide_master_record" => A::SlideMasterRecord {
                deck: arg_str(args, "deck")?.to_string(),
                theme: arg_str(args, "theme")?.to_string(),
                layouts: arg_str(args, "layouts")?.to_string(),
                layout: arg_str(args, "layout")?.to_string(),
            },
            "sheets_print_titles" => A::PrintTitlesList {
                workbook: arg_str(args, "workbook")?.to_string(),
                titles: arg_str(args, "titles")?.to_string(),
                setup: arg_str(args, "setup")?.to_string(),
            },
            "sheets_print_titles_record" => A::PrintTitlesRecord {
                workbook: arg_str(args, "workbook")?.to_string(),
                titles: arg_str(args, "titles")?.to_string(),
                setup: arg_str(args, "setup")?.to_string(),
                change: arg_str(args, "change")?.to_string(),
            },
            "slides_theme_variants" => A::ThemeVariantsList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                variants: arg_str(args, "variants")?.to_string(),
            },
            "slides_theme_variants_record" => A::ThemeVariantsRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                variants: arg_str(args, "variants")?.to_string(),
                variant: arg_str(args, "variant")?.to_string(),
            },
            "sheets_cf_manager" => A::CfManagerList {
                workbook: arg_str(args, "workbook")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                rules: arg_str(args, "rules")?.to_string(),
            },
            "sheets_cf_manager_record" => A::CfManagerRecord {
                workbook: arg_str(args, "workbook")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                rules: arg_str(args, "rules")?.to_string(),
                rule: arg_str(args, "rule")?.to_string(),
            },
            "writer_cross_refs" => A::CrossRefsList {
                document: arg_str(args, "document")?.to_string(),
                targets: arg_str(args, "targets")?.to_string(),
                refs: arg_str(args, "refs")?.to_string(),
            },
            "writer_cross_refs_record" => A::CrossRefsRecord {
                document: arg_str(args, "document")?.to_string(),
                targets: arg_str(args, "targets")?.to_string(),
                refs: arg_str(args, "refs")?.to_string(),
                entry: arg_str(args, "entry")?.to_string(),
            },
            "slides_slide_animation" => A::SlideAnimationList {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                animations: arg_str(args, "animations")?.to_string(),
            },
            "slides_slide_animation_record" => A::SlideAnimationRecord {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                animations: arg_str(args, "animations")?.to_string(),
                animation: arg_str(args, "animation")?.to_string(),
            },
            "slides_slide_transitions" => A::SlideTransitionsList {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                transitions: arg_str(args, "transitions")?.to_string(),
            },
            "slides_slide_transitions_record" => A::SlideTransitionsRecord {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                transitions: arg_str(args, "transitions")?.to_string(),
                transition: arg_str(args, "transition")?.to_string(),
            },
            "writer_sections" => A::WriterSectionsList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                sections: arg_str(args, "sections")?.to_string(),
            },
            "writer_sections_record" => A::WriterSectionsRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                sections: arg_str(args, "sections")?.to_string(),
                section: arg_str(args, "section")?.to_string(),
            },
            "writer_footnote_manager" => A::FootnoteManagerList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                notes: arg_str(args, "notes")?.to_string(),
            },
            "writer_footnote_manager_record" => A::FootnoteManagerRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                notes: arg_str(args, "notes")?.to_string(),
                note: arg_str(args, "note")?.to_string(),
            },
            "writer_doc_properties" => A::DocPropertiesList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                properties: arg_str(args, "properties")?.to_string(),
            },
            "writer_doc_properties_record" => A::DocPropertiesRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                properties: arg_str(args, "properties")?.to_string(),
                property: arg_str(args, "property")?.to_string(),
            },
            "sheets_dv_manager" => A::DvManagerList {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                rules: arg_str(args, "rules")?.to_string(),
            },
            "sheets_dv_manager_record" => A::DvManagerRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                rules: arg_str(args, "rules")?.to_string(),
                rule: arg_str(args, "rule")?.to_string(),
            },
            "sheets_data_connections" => A::DataConnectionsList {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                connections: arg_str(args, "connections")?.to_string(),
            },
            "sheets_data_connections_record" => A::DataConnectionsRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                connections: arg_str(args, "connections")?.to_string(),
                connection: arg_str(args, "connection")?.to_string(),
            },
            "slides_presenter_view" => A::PresenterViewList {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                slides: arg_str(args, "slides")?.to_string(),
            },
            "slides_presenter_view_record" => A::PresenterViewRecord {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                slides: arg_str(args, "slides")?.to_string(),
                slide: arg_str(args, "slide")?.to_string(),
            },
            "writer_master_document" => A::MasterDocumentList {
                title: arg_str(args, "title")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                subdocuments: arg_str(args, "subdocuments")?.to_string(),
            },
            "writer_master_document_record" => A::MasterDocumentRecord {
                title: arg_str(args, "title")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                subdocuments: arg_str(args, "subdocuments")?.to_string(),
                subdocument: arg_str(args, "subdocument")?.to_string(),
            },
            "slides_custom_shows" => A::CustomShowsList {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                shows: arg_str(args, "shows")?.to_string(),
            },
            "slides_custom_shows_record" => A::CustomShowsRecord {
                deck: arg_str(args, "deck")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                shows: arg_str(args, "shows")?.to_string(),
                show: arg_str(args, "show")?.to_string(),
            },
            "sheets_sparklines" => A::SparklinesList {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                sparklines: arg_str(args, "sparklines")?.to_string(),
            },
            "sheets_sparklines_record" => A::SparklinesRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                sparklines: arg_str(args, "sparklines")?.to_string(),
                sparkline: arg_str(args, "sparkline")?.to_string(),
            },
            "sheets_solver" => A::SolverList {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                models: arg_str(args, "models")?.to_string(),
            },
            "sheets_solver_record" => A::SolverRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                models: arg_str(args, "models")?.to_string(),
                model: arg_str(args, "model")?.to_string(),
            },
            "writer_text_boxes" => A::TextBoxesList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                boxes: arg_str(args, "boxes")?.to_string(),
            },
            "writer_text_boxes_record" => A::TextBoxesRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                boxes: arg_str(args, "boxes")?.to_string(),
                box_: arg_str(args, "box_")?.to_string(),
            },
            "writer_equations" => A::EquationsList {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                equations: arg_str(args, "writer_equations")?.to_string(),
            },
            "writer_equations_record" => A::EquationsRecord {
                document: arg_str(args, "document")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                equations: arg_str(args, "writer_equations")?.to_string(),
                equation: arg_str(args, "equation")?.to_string(),
            },
            "sheets_array_formulas" => A::ArrayFormulasList {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                formulas: arg_str(args, "formulas")?.to_string(),
            },
            "sheets_array_formulas_record" => A::ArrayFormulasRecord {
                sheet: arg_str(args, "sheet")?.to_string(),
                header: arg_str(args, "header")?.to_string(),
                formulas: arg_str(args, "formulas")?.to_string(),
                formula: arg_str(args, "formula")?.to_string(),
            },
            "slides_timing" => A::SlidesTiming {
                wpm: u32::try_from(opt_u64(args, "wpm")?.unwrap_or(130)).map_err(|_| {
                    BusError::InvalidInput {
                        reason: "wpm out of range".into(),
                    }
                })?,
                transition_secs: u32::try_from(opt_u64(args, "transition_secs")?.unwrap_or(5))
                    .map_err(|_| BusError::InvalidInput {
                        reason: "transition_secs out of range".into(),
                    })?,
            },
            "slides_set_notes" => A::SlideSetNotes {
                slide: idx("slide")?,
                notes: arg_str(args, "notes")?.to_string(),
            },
            other => {
                return Err(BusError::InvalidInput {
                    reason: format!("unknown office action {other:?}"),
                })
            }
        };
        self.run(action)
    }
    fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        Err(BusError::InvalidInput {
            reason: "office agent mutations are not undoable through the bus".into(),
        })
    }
}

/// ONE options struct every facade family reads from (files
/// policy/roots, TTEV capabilities, P1 opt-ins), so adding a
/// facade family extends this struct instead of growing
/// `register_suite` parameters. Everything sensitive defaults
/// off in the nested options; bus grants are applied separately
/// by the host and remain deny-by-default.
pub struct SuiteHostOptions {
    /// Actor name recorded by the files facade audit.
    pub actor: String,
    /// Core file policy (granted roots, trash/content grants).
    pub policy: AgentPolicy,
    pub trash_dir: PathBuf,
    /// Confines `paint.export`; `None` refuses exports.
    pub export_root: Option<PathBuf>,
    /// Terminal/task-manager/editor/viewer capabilities.
    pub ttev: crate::ttev::SuiteCapabilities,
    /// Browser/mail/calendar/notes/media/pdf/archive/backup/
    /// store opt-ins.
    pub p1: crate::apps_p1::P1Options,
    /// Host-wired auth/login/lock status provider; `None`
    /// registers those adapters unwired (`*.status` is
    /// `not_available`, never fabricated).
    pub auth_status: Option<crate::auth_status::SharedAuthStatusProvider>,
    /// Host opt-in: let `search.query` enumerate the OS
    /// installed-apps inventory. Default off (software-list
    /// disclosure); file search is always scoped to the
    /// policy roots regardless.
    pub allow_search_installed_apps: bool,
    pub now_unix: i64,
}

/// Convenience: register every suite app with demo/empty state
/// plus files bound to `options.policy`, gated by the nested
/// facade options (all capabilities default off). Hosts that
/// own real app state should register adapters directly instead.
pub fn register_suite(
    registry: &mut crate::bus::Registry,
    options: SuiteHostOptions,
) -> Result<(), BusError> {
    // Derive the search scope before the policy moves into
    // the files facade: search sees exactly the granted roots.
    let search_scope = crate::shell_apps::SearchScope::from_policy(
        &options.policy,
        options.allow_search_installed_apps,
        options.now_unix,
    );
    registry.register(Box::new(FilesApp::new(
        &options.actor,
        options.policy,
        options.trash_dir,
    )?));
    registry.register(Box::new(CalculatorApp::new(
        crabby_calculator::Calculator::new(),
    )));
    registry.register(Box::new(ClockApp::new(Vec::new(), Vec::new(), 0)));
    // One clipboard history shared by the clipboard adapter and
    // the image viewer's copy_to_clipboard. A host-provided
    // shared history (options.ttev.clipboard) wins.
    let shared_clipboard = options.ttev.clipboard.clone().unwrap_or_else(|| {
        std::sync::Arc::new(std::sync::Mutex::new(crabby_clipboard::History::new(200)))
    });
    registry.register(Box::new(
        ClipboardApp::new(crabby_clipboard::History::new(200), false)
            .with_shared(shared_clipboard.clone()),
    ));
    registry.register(Box::new(PaintApp::new(
        crabby_paint::Canvas::new(800, 600, 0xFFFF_FFFF),
        options.export_root,
    )));
    let mut ttev = options.ttev.clone();
    ttev.clipboard = Some(shared_clipboard);
    registry.register(Box::new(OfficeApp::demo()));
    crate::ttev::register_ttev(registry, &ttev);
    crate::apps_p1::register_p1(registry, &options.p1);
    crate::shell_apps::register_shell_suite(registry, &options.actor, &search_scope);
    match options.auth_status {
        Some(provider) => crate::auth_status::register_auth_status(registry, provider),
        None => crate::auth_status::register_auth_status_unavailable(registry),
    }
    let _ = options.now_unix;
    Ok(())
}

/// Read-only files policy helper for hosts/tests.
pub fn read_only_policy(root: PathBuf) -> AgentPolicy {
    AgentPolicy::default().grant(root, Access::ReadOnly)
}

#[cfg(test)]
mod paint_tests {
    use super::*;

    fn paint_app(export_root: Option<PathBuf>) -> PaintApp {
        PaintApp::new(crabby_paint::Canvas::new(4, 3, 0xff10_2030), export_root)
    }

    #[test]
    fn health_shape_counts_flags_only() {
        let mut app = paint_app(None);
        let out = app.call("health", &Json::obj(vec![]), false, 1).unwrap();
        let r = &out.result;
        assert_eq!(r.get("width").and_then(Json::as_u64), Some(4));
        assert_eq!(r.get("height").and_then(Json::as_u64), Some(3));
        assert_eq!(r.get("pixels").and_then(Json::as_u64), Some(12));
        assert_eq!(r.get("undo_depth").and_then(Json::as_u64), Some(0));
        assert_eq!(r.get("redo_depth").and_then(Json::as_u64), Some(0));
        assert_eq!(r.get("audit_entries").and_then(Json::as_u64), Some(0));
        assert_eq!(r.get("audit_dropped").and_then(Json::as_u64), Some(0));
        assert_eq!(r.get("export_granted").and_then(Json::as_bool), Some(false));
        assert_eq!(r.get("can_read").and_then(Json::as_bool), Some(true));
        assert_eq!(r.get("can_control").and_then(Json::as_bool), Some(true));
        assert_eq!(
            r.get("require_confirmation").and_then(Json::as_bool),
            Some(true)
        );
        assert_eq!(r.get("consistent").and_then(Json::as_bool), Some(true));
        // No pixel content, no paths.
        assert!(r.get("color").is_none() && r.get("path").is_none());
        assert!(out.undo.is_none());
        // Descriptor: read, no confirmation.
        let d = app
            .descriptors()
            .into_iter()
            .find(|d| d.id == "paint.health")
            .unwrap();
        assert!(!d.mutates && !d.requires_confirmation && !d.sensitive);
        // Export grant flips only the flag.
        let mut granted = paint_app(Some(PathBuf::from("/tmp")));
        let out = granted
            .call("health", &Json::obj(vec![]), false, 1)
            .unwrap();
        assert_eq!(
            out.result.get("export_granted").and_then(Json::as_bool),
            Some(true)
        );
    }

    #[test]
    fn hostile_args_do_not_truncate() {
        let mut app = paint_app(Some(PathBuf::from("/tmp")));
        // 2^32 would wrap to x=0 under `as i32`.
        for (x, y) in [
            (4294967296.0, 0.0),
            (0.0, -4294967296.0),
            (2147483648.0, 0.0),
        ] {
            let err = app
                .call(
                    "pick",
                    &Json::obj(vec![("x", Json::Num(x)), ("y", Json::Num(y))]),
                    false,
                    1,
                )
                .err()
                .expect("call must fail");
            assert_eq!(err.code(), "invalid_input", "({x},{y})");
        }
        // 2^32 would wrap to colour 0 under `as u32`.
        let err = app
            .call(
                "clear",
                &Json::obj(vec![("color", Json::Num(4294967296.0))]),
                true,
                2,
            )
            .err()
            .expect("call must fail");
        assert_eq!(err.code(), "invalid_input");
        // Oversized filter name / export path refused up front.
        let long = "x".repeat(65);
        let err = app
            .call(
                "apply_filter",
                &Json::obj(vec![("name", Json::s(&long))]),
                true,
                3,
            )
            .err()
            .expect("call must fail");
        assert_eq!(err.code(), "invalid_input");
        let long_path = format!("{}.png", "a".repeat(4096));
        let err = app
            .call(
                "export",
                &Json::obj(vec![("path", Json::s(&long_path))]),
                true,
                4,
            )
            .err()
            .expect("call must fail");
        assert_eq!(err.code(), "invalid_input");
        let err = app
            .call(
                "export",
                &Json::obj(vec![("path", Json::s("bad\nname.png"))]),
                true,
                5,
            )
            .err()
            .expect("call must fail");
        assert_eq!(err.code(), "invalid_input");
        // Nothing mutated by any of the above.
        let out = app.call("health", &Json::obj(vec![]), false, 6).unwrap();
        assert_eq!(out.result.get("undo_depth").and_then(Json::as_u64), Some(0));
    }

    #[test]
    fn pro_tools_reads_dispatch() {
        let mut app = paint_app(None);
        for verb in ["seam_score", "measure", "dither_preview", "path_stats"] {
            let d = app
                .descriptors()
                .into_iter()
                .find(|d| d.id == format!("paint.{verb}"))
                .unwrap_or_else(|| panic!("missing paint.{verb} descriptor"));
            assert!(!d.mutates && !d.requires_confirmation, "{verb}");
        }
        let seam = app
            .call("seam_score", &Json::obj(vec![]), false, 1)
            .unwrap();
        assert_eq!(seam.result.get("overall").and_then(Json::as_f64), Some(0.0));
        let measure = app
            .call(
                "measure",
                &Json::obj(vec![
                    ("x1", Json::Num(0.0)),
                    ("y1", Json::Num(0.0)),
                    ("x2", Json::Num(3.0)),
                    ("y2", Json::Num(4.0)),
                    ("unit", Json::s("px")),
                ]),
                false,
                1,
            )
            .unwrap();
        assert_eq!(
            measure.result.get("distance_px").and_then(Json::as_f64),
            Some(5.0)
        );
        let dither = app
            .call(
                "dither_preview",
                &Json::obj(vec![
                    (
                        "palette",
                        Json::Arr(vec![
                            Json::Num(0xff00_0000u32 as f64),
                            Json::Num(0xffff_ffffu32 as f64),
                        ]),
                    ),
                    ("method", Json::s("atkinson")),
                ]),
                false,
                1,
            )
            .unwrap();
        assert_eq!(
            dither.result.get("opaque_pixels").and_then(Json::as_u64),
            Some(12)
        );
        let path = app
            .call(
                "path_stats",
                &Json::obj(vec![(
                    "points",
                    Json::Arr(vec![
                        Json::Arr(vec![Json::Num(0.0), Json::Num(0.0)]),
                        Json::Arr(vec![Json::Num(3.0), Json::Num(4.0)]),
                    ]),
                )]),
                false,
                1,
            )
            .unwrap();
        assert_eq!(
            path.result.get("length_px").and_then(Json::as_f64),
            Some(5.0)
        );
        // Hostile palette / unit / method are typed errors.
        for (verb, args) in [
            (
                "dither_preview",
                Json::obj(vec![("palette", Json::Arr(vec![Json::Num(-1.0)]))]),
            ),
            (
                "measure",
                Json::obj(vec![
                    ("x1", Json::Num(0.0)),
                    ("y1", Json::Num(0.0)),
                    ("x2", Json::Num(1.0)),
                    ("y2", Json::Num(1.0)),
                    ("unit", Json::s("furlong")),
                ]),
            ),
        ] {
            let err = app.call(verb, &args, false, 1).err().expect("must fail");
            assert_eq!(err.code(), "invalid_input", "{verb}");
        }
    }

    #[test]
    fn noop_clear_issues_no_undo_token() {
        let mut app = paint_app(None);
        let clear = |app: &mut PaintApp, color: f64, now: i64| {
            app.call(
                "clear",
                &Json::obj(vec![("color", Json::Num(color))]),
                true,
                now,
            )
            .unwrap()
        };
        let out = clear(&mut app, 0xffff_ffffu32 as f64, 1);
        assert!(out.undo.is_some());
        // Already white: no token, so bus undo cannot revert
        // the first clear through this call.
        let out = clear(&mut app, 0xffff_ffffu32 as f64, 2);
        assert!(out.undo.is_none());
        assert!(out.note.is_some());
    }
}

#[cfg(test)]
mod calculator_tests {
    use super::*;
    use crate::bus::{CallOptions, Registry};

    fn registry() -> Registry {
        let mut reg = Registry::new();
        reg.register(Box::new(CalculatorApp::new(
            crabby_calculator::Calculator::new(),
        )));
        reg.grant("readonly");
        reg
    }

    fn dispatch(reg: &mut Registry, action: &str, args: Json) -> Result<Json, BusError> {
        reg.call("test", action, &args, CallOptions::default(), 100)
    }

    fn programmer(reg: &mut Registry, args: Vec<(&str, Json)>) -> Result<Json, BusError> {
        dispatch(reg, "calculator.programmer", Json::obj(args))
    }

    #[test]
    fn programmer_64bit_value_is_exact_decimal_string() {
        let mut reg = registry();
        // NOT 0 in 64 bits is u64::MAX; as an f64 JSON number
        // it would round-trip as 18446744073709551616.
        let out = programmer(
            &mut reg,
            vec![
                ("op", Json::s("NOT")),
                ("a", Json::Num(0.0)),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap();
        assert_eq!(
            out.get("value").and_then(Json::as_str),
            Some("18446744073709551615")
        );
        // Full-range string operands: (2^64 - 2) | 1 = u64::MAX.
        let out = programmer(
            &mut reg,
            vec![
                ("op", Json::s("OR")),
                ("a", Json::s("18446744073709551614")),
                ("b", Json::Num(1.0)),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap();
        assert_eq!(
            out.get("value").and_then(Json::as_str),
            Some("18446744073709551615")
        );
        // 2^53 + 1 has no exact f64; as a string it round-trips.
        let out = programmer(
            &mut reg,
            vec![
                ("op", Json::s("XOR")),
                ("a", Json::s("9007199254740993")),
                ("b", Json::s("0")),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap();
        assert_eq!(
            out.get("value").and_then(Json::as_str),
            Some("9007199254740993")
        );
        // Numeric operands at exactly 2^53 are still exact.
        let out = programmer(
            &mut reg,
            vec![
                ("op", Json::s("OR")),
                ("a", Json::Num(9_007_199_254_740_992.0)),
                ("b", Json::Num(0.0)),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap();
        assert_eq!(
            out.get("value").and_then(Json::as_str),
            Some("9007199254740992")
        );
    }

    #[test]
    fn programmer_rejects_inexact_and_invalid_operands() {
        let mut reg = registry();
        // A numeric operand above 2^53 is already corrupted by
        // f64 parsing; refuse it and point at the string form.
        let err = programmer(
            &mut reg,
            vec![
                ("op", Json::s("OR")),
                ("a", Json::Num(9_007_199_254_740_994.0)),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
        assert!(err.to_string().contains("decimal string"), "{err}");
        // Present-but-invalid `b` must error, never default to 0.
        for b in [
            Json::s("x"),
            Json::s("-1"),
            Json::s("18446744073709551616"), // u64::MAX + 1
            Json::Num(-1.0),
            Json::Num(1.5),
            Json::Num(9_007_199_254_740_994.0),
            Json::Null,
            Json::Bool(true),
        ] {
            let err = programmer(
                &mut reg,
                vec![
                    ("op", Json::s("AND")),
                    ("a", Json::Num(255.0)),
                    ("b", b.clone()),
                    ("bits", Json::Num(64.0)),
                ],
            )
            .unwrap_err();
            assert_eq!(err.code(), "invalid_input", "b={b:?}");
        }
        // Same for a present-but-invalid `a`.
        let err = programmer(
            &mut reg,
            vec![
                ("op", Json::s("AND")),
                ("a", Json::s("0xff")),
                ("bits", Json::Num(64.0)),
            ],
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
    }

    #[test]
    fn stats_overflow_is_refused_not_null() {
        let mut reg = registry();
        // Finite dataset, infinite sum.
        let err = dispatch(
            &mut reg,
            "calculator.stats",
            Json::obj(vec![("dataset", Json::s("1e308, 1e308"))]),
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
        assert!(err.to_string().contains("sum"), "{err}");
        // Sum/mean/stdev finite, variance overflows f64.
        let err = dispatch(
            &mut reg,
            "calculator.stats",
            Json::obj(vec![("dataset", Json::s("0, 1e200"))]),
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
        assert!(err.to_string().contains("variance_population"), "{err}");
        // Opposite extremes: range/variance overflow.
        let err = dispatch(
            &mut reg,
            "calculator.stats",
            Json::obj(vec![("dataset", Json::s("-1e308, 1e308"))]),
        )
        .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
        // Ordinary dataset still reports numbers, and a single
        // value keeps its legitimately-absent sample statistics
        // as null (not confused with overflow).
        let out = dispatch(
            &mut reg,
            "calculator.stats",
            Json::obj(vec![("dataset", Json::s("1, 2, 3, 4"))]),
        )
        .unwrap();
        assert_eq!(out.get("sum").and_then(Json::as_f64), Some(10.0));
        assert_eq!(out.get("mean").and_then(Json::as_f64), Some(2.5));
        let out = dispatch(
            &mut reg,
            "calculator.stats",
            Json::obj(vec![("dataset", Json::s("5"))]),
        )
        .unwrap();
        assert_eq!(out.get("variance_sample"), Some(&Json::Null));
        assert_eq!(out.get("sum").and_then(Json::as_f64), Some(5.0));
    }
}

#[cfg(test)]
mod catalog_pin_tests {
    use super::*;

    /// Catalog size pin: adding/removing a verb anywhere in the
    /// suite must update this count in the same change, so the
    /// advertised catalog number can never drift silently.
    /// (Search explain/facets/query_grouped + browser
    /// reading-list verbs landed with this pin.)
    #[test]
    fn full_suite_catalog_count_is_pinned() {
        let mut registry = crate::bus::Registry::new();
        register_suite(
            &mut registry,
            SuiteHostOptions {
                actor: "catalog-pin-test".into(),
                policy: AgentPolicy::default(),
                trash_dir: std::env::temp_dir().join("crabby-agent-catalog-pin-trash"),
                export_root: None,
                ttev: crate::ttev::SuiteCapabilities::default(),
                p1: crate::apps_p1::P1Options::new(),
                auth_status: None,
                allow_search_installed_apps: false,
                now_unix: 1_797_372_330,
            },
        )
        .unwrap();
        let descriptors = registry.descriptors();
        let mut ids: Vec<&str> = descriptors.iter().map(|(d, _, _)| d.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(
            ids.len(),
            descriptors.len(),
            "duplicate verb ids in catalog"
        );
        for verb in [
            "search.explain",
            "search.explain_query",
            "search.facets",
            "search.query_grouped",
            "browser.list_reading_list",
            "browser.save_reading_item",
            "browser.set_reading_item_read",
            "browser.remove_reading_item",
            "browser.clear_read_reading_items",
            // Leap-6 facade verbs wired in the Leap-7 catalog
            // bundle (484 + 16 = 500).
            "browser.update_reading_item",
            "browser.export_reading_list",
            "browser.import_reading_list",
            "browser.forget_history_host",
            "mail.vacation_plan",
            "mail.queue_vacation_reply",
            "calendar.task_occurrences",
            "backup.churn",
            "backup.chain_health",
            "backup.point_in_time",
            "backup.restore_to_time_plan",
            "backup.inspect_bundle",
            "backup.plan_bundle_import",
            "backup.export_bundle",
            "backup.execute_bundle_import",
            "store.resolve_plan",
            // Leap-7 facade verbs wired in the catalog repair
            // (500 + 4 = 504), plus Leap-8 shell.search_overlay.
            "browser.suggestions",
            "mail.run_vacation_trigger",
            "calendar.task_dependencies",
            "store.host_conditions",
            "shell.search_overlay",
            // Leap-8 facade verbs wired in the catalog bundle
            // (505 + 13 = 518).
            "files.checksum_create",
            "files.checksum_verify",
            "mail.sender_authentication",
            "browser.list_tab_groups",
            "browser.create_tab_group",
            "browser.rename_tab_group",
            "browser.set_tab_group_color",
            "browser.toggle_tab_group_collapsed",
            "browser.add_tab_to_group",
            "browser.remove_tab_from_group",
            "browser.ungroup_tabs",
            "browser.group_tabs_by_site",
            "browser.close_tab_group",
            // Leap-9 facade verbs wired in the integration
            // catalog bundle (518 + 18 = 536; browser count
            // includes the never-delegable set_default_permission
            // catalog entry, listed unavailable like
            // set_privacy_settings).
            "files.duplicates_find",
            "browser.list_site_permissions",
            "browser.site_permission",
            "browser.set_site_permission",
            "browser.reset_site_permission",
            "browser.set_default_permission",
            "calendar.find_meeting_slots",
            "calendar.parse_freebusy",
            "calendar.list_tentative_holds",
            "calendar.place_tentative_hold",
            "calendar.release_tentative_hold",
            "backup.diff_snapshots",
            "backup.restore_dry_run",
            "shell.privacy_overview",
            "shell.list_app_permissions",
            "shell.recent_permission_access",
            "shell.revoke_app_permission",
            "shell.set_default_permission_policy",
            // Text Editor + Clock Leap-4 facade verbs, never
            // wired until now (text x4 auto-counted unavailable,
            // clock x8 uncounted): 536 + 4 + 8 = 548.
            "text_editor.diff_tabs",
            "text_editor.spell_check_tab",
            "text_editor.fuzzy_rank_tabs",
            "text_editor.sort_lines_mode",
            "clock.parse_when",
            "clock.sleep_options",
            "clock.daylight_year",
            "clock.dst_year",
            "clock.offset_timeline",
            "clock.alarm_dst_impacts",
            "clock.timer_timeline",
            "clock.pace_plan",
            // Leap-10 facade verbs (548 + 22 = 570).
            "files.storage_analyze",
            "browser.list_session_snapshots",
            "browser.snapshot_session",
            "browser.restore_session_snapshot",
            "browser.discard_session_snapshot",
            "mail.filter_rules_validate",
            "mail.filter_rules_dry_run",
            "mail.filter_rules_apply",
            "mail.filter_rules_export",
            "store.update_plan",
            "store.channel_switch_impact",
            "store.rollback_preview",
            "shell.list_workspace_layouts",
            "shell.diff_workspace_layouts",
            "shell.export_workspace_layouts",
            "shell.save_workspace_layout",
            "shell.rename_workspace_layout",
            "shell.duplicate_workspace_layout",
            "shell.delete_workspace_layout",
            "shell.set_workspace_layout_hotkey",
            "shell.import_workspace_layouts",
            "shell.plan_workspace_layout_restore",
            // Quick Settings depth (8006f73c): 570 + 4 = 574.
            "quicksettings.tray_overflow",
            "quicksettings.set_tray_pinned",
            "quicksettings.schedule_status",
            "quicksettings.accessibility_tree",
            // Leap-11 chief bundles (574 + 27 = 601): explorer
            // batch rename, browser memory saver (enable /
            // remove-exception never delegable), mail deferrals,
            // calendar conflict planner, backup retention dry
            // run, office history plan, shell settings bundle.
            "files.batch_rename_plan",
            "browser.memory_saver_status",
            "browser.plan_tab_discards",
            "browser.list_discard_exceptions",
            "browser.discard_tab",
            "browser.restore_discarded_tab",
            "browser.discard_idle_tabs",
            "browser.protect_site_from_discard",
            "browser.set_memory_saver_idle_threshold",
            "browser.disable_memory_saver",
            "browser.enable_memory_saver",
            "browser.remove_discard_exception",
            "mail.plan_deferral",
            "mail.list_deferrals",
            "mail.schedule_deferral",
            "mail.cancel_deferral",
            "calendar.audit_conflicts",
            "calendar.calendar_day_loads",
            "calendar.suggest_conflict_resolutions",
            "backup.retention_dry_run",
            "office.history_plan",
            "shell.export_settings_bundle",
            "shell.plan_settings_import",
            "shell.plan_profile_migration",
            "shell.apply_settings_import",
            "shell.rollback_settings_import",
            "shell.apply_profile_migration",
            // Remy #446 widgets depth (601 + 7 = 608), merged
            // after the Leap-9/10 catalog wiring.
            "widgets.board_summary",
            "widgets.get_layout",
            "widgets.get_accessibility",
            "widgets.duplicate_widget",
            "widgets.add_todo",
            "widgets.toggle_todo",
            "widgets.clear_done_todos",
            // Remy #457 login/lock depth (608 + 4 = 612).
            "login.accessibility_tree",
            "login.diagnostics",
            "lock.accessibility_tree",
            "lock.diagnostics",
            // Leap-12 chief bundles (612 + 15 Leap-12 + 4 wm
            // depth verbs auto-counted since the 612 pin
            // (wm.accessibility_tree/diagnostics/force_close/
            // kill_window, Remy WM depth, dispatch still owed)
            // = 631): explorer
            // duplicate-detection plan, browser import/export
            // + site-permission planners, mail threading,
            // calendar availability, backup restore-point
            // verify/prune guard, store channel/entitlement,
            // search + shell Start federation/forget planners.
            // All read-only planners, nothing mutated.
            "files.duplicates_detect_plan",
            "browser.plan_bookmark_import",
            "browser.plan_history_import",
            "browser.plan_library_export",
            "browser.plan_site_permission",
            "mail.plan_conversation_threads",
            "calendar.plan_availability",
            "backup.restore_point_verify_plan",
            "backup.restore_point_prune_guard",
            "store.channel_resolution_plan",
            "store.entitlement_update_plan",
            "search.federation_plan",
            "search.plan_history_forget",
            "shell.start_search_federation",
            "shell.plan_start_history_forget",
            // Leap-13 chief bundles (631 + 14 = 645; shell and
            // search facade verbs were auto-counted in
            // descriptors since the 631 pin with placeholder
            // mutates/schema and no dispatch, now wired for
            // real): explorer organize plan, browser download
            // queue, mail retention/storage, calendar
            // transitions, backup coverage, office writer
            // compare/merge, store rollout-wave/promotion,
            // shell session health/restore, search index
            // maintenance/health. Planners only; the shell
            // session-restore plan is control+confirmation in
            // the facade (host executes), the rest read-only.
            "files.organize_plan",
            "browser.plan_download_queue",
            "mail.retention_plan",
            "mail.storage_report",
            "calendar.plan_transitions",
            "backup.restore_coverage_plan",
            "office.writer_compare_plan",
            "office.writer_merge_plan",
            "store.rollout_wave_plan",
            "store.channel_promotion_plan",
            "shell.assess_session_health",
            "shell.plan_session_restore",
            "search.plan_index_maintenance",
            "search.assess_index_health",
            // Leap-14 chief bundles + Paint Leap-5 audit
            // (645 + 18 = 663; p1 x9 and shell/search x5
            // facade verbs were auto-counted in descriptors
            // since the 645 pin -- p1 panicked on missing
            // verb-table rows, shell/search carried
            // placeholder mutates/schema -- now wired for
            // real; files/office/paint x4 are new manual
            // descriptors): explorer transfer plan, browser
            // site-data usage/cleanup/write + clear
            // (never-delegable), mail outbox drain, calendar
            // series split plan/apply (apply confirmation-
            // gated), shell notification digest/validate,
            // search smart-folder evaluate/presets/validate,
            // backup restore-drill, office lint, store
            // offline bundle, paint image stats/wand probe.
            "files.transfer_plan",
            "browser.site_data_usage",
            "browser.plan_site_data_cleanup",
            "browser.plan_site_data_write",
            "browser.clear_site_data",
            "mail.plan_outbox_drain",
            "calendar.plan_series_split",
            "calendar.split_series",
            "shell.plan_notification_digest",
            "shell.validate_digest_policy",
            "search.evaluate_smart_folder",
            "search.list_smart_folder_presets",
            "search.validate_smart_folder",
            "backup.restore_drill_plan",
            "office.lint_plan",
            "store.offline_bundle_plan",
            "paint.image_stats",
            "paint.wand_probe",
            // Paint Leap-6 pro-tools reads (663 + 4 = 667)
            // + Text Editor Leap-5/6 body reads (667 + 7
            // = 674 bundle; + list_redacted + 16 main verbs
            // since bundle base = 693 union pin below),
            // facade verbs wired with real dispatch/schema.
            "paint.seam_score",
            "paint.measure",
            "paint.dither_preview",
            "paint.path_stats",
            "text_editor.unicode_audit_tab",
            "text_editor.conflict_report_tab",
            "text_editor.patch_check_tab",
            "text_editor.column_extract_tab",
            "text_editor.breadcrumbs_tab",
            "text_editor.guides_tab",
            "text_editor.large_file_report_tab",
            "notifications.list_redacted",
            "notifications.list_schedules",
            "browser.list_service_workers",
            "browser.unregister_service_worker",
            "calendar.presence_day_brief",
            "calendar.presence_focus_audit",
            "calendar.presence_ooo_conflicts",
            "calendar.presence_next_up",
            "mail.assess_message_safety",
            // Leap-26 Backup+Office+Store bus wiring
            // (691 + 22 = 713): backup daemon/orchestration/
            // shared-store/repair facade verbs, store remote/
            // batch/on-disk/recovery facade verbs, office
            // pivot read + materialise. All dispatch for real;
            // executors stay confirmation-gated and refuse
            // honestly without host opt-ins (store home,
            // pinned key, verified manifest).
            "backup.daemon_status",
            "backup.orchestration_plan",
            "backup.run_orchestrated_tick",
            "backup.plan_repair",
            "backup.plan_shared_store",
            "backup.plan_shared_gc",
            "backup.execute_repair",
            "backup.execute_shared_store",
            "backup.execute_shared_gc",
            "backup.service_plan",
            "backup.local_next_runs",
            "backup.verify_signatures",
            "store.remote_status",
            "store.uninstall_plan",
            "store.install_batch",
            "store.uninstall_batch",
            "store.install_batch_on_disk",
            "store.recover_install_batch_on_disk",
            "store.uninstall_batch_on_disk",
            "store.recover_uninstalls_on_disk",
            "office.sheets_pivot",
            "office.sheets_pivot_materialise",
            // Swoop fold-in (+9 newly advertised; measured
            // catalog 739 at fold-in -- the old 691 pin was stale by 39
            // against descriptors actually registered): p1/files verbs
            // newly advertised; the four ttev verbs were
            // already counted unavailable and are now wired
            // available (task_manager x3, image_viewer x1).
            "notes.set_recurring_reminder",
            "mail.carddav_sync_preview",
            "archive.edit",
            "backup.rotation_plan",
            "media.import_playlist",
            "media.export_playlist",
            "pdf.split_plan",
            "store.import_preview",
            "files.cleanup_plan",
            // Chief lane 1 folder-customization read (1292 + 1 = 1293).
            "files.folder_customization",
            "task_manager.process_inspector",
            "task_manager.set_efficiency_mode",
            "task_manager.set_affinity",
            "image_viewer.strip_metadata_copy",
            // Integrator landing 2026-12-19 (chief chunks 1-5 +
            // Remy Leap-13): office x6 + process_report +
            // write_metadata_copy wired here; measured 761 pre-Explorer-union (see CATALOG_PIN).
            "office.writer_toc",
            "office.writer_stats",
            "office.writer_insert_toc",
            "office.slides_find",
            "office.slides_replace_all",
            "office.slides_timing",
            "task_manager.process_report",
            "image_viewer.write_metadata_copy",
            // Union with chief/bos-next32 BOS verbs below;
            // duplicate ids (Leap-26/28 overlap and the
            // repeated Leap-47 block) deduped to one entry.
            // Leap-28 BOS agent/bus wiring (730 measured on base + 16 = 746):
            // office DV picker/contents/stats/timing/pivot/
            // deck replace, backup timeline report + daemon/
            // orchestration/repair, store remote/import-preview/
            // uninstall-plan reads. Batch verbs deliberately
            // excluded (Leap-26 collision surface).
            "office.sheets_dv_choices",
            "office.sheets_dv_apply_choice",
            "office.writer_contents",
            "office.writer_insert_contents",
            "backup.timeline_report",
            // Leap-29 BOS shared-store bus wiring
            // (746 measured on chief/bos-next13 + 4 = 750).
            // Leap-30 BOS (750 measured on chief/bos-next14
            // + 5 = 755): office live contents/refresh/print
            // preview, backup orchestration simulate, store
            // updates report. Batch surfaces untouched.
            "office.writer_insert_live_contents",
            "office.writer_refresh_fields",
            "office.writer_print_preview",
            "backup.orchestration_simulate",
            "store.updates_report",
            // Leap-31 BOS (755 measured on chief/bos-next15
            // base dadfb984 + 12 = 767): office CF/DV rules
            // x6, backup signing/service x4, store library
            // audit/reclaim x2. Batch surfaces untouched.
            "office.sheets_cf_list",
            "office.sheets_cf_apply",
            "office.sheets_cf_clear",
            "office.sheets_dv_list",
            "office.sheets_dv_apply",
            "office.sheets_dv_clear",
            "store.library_audit",
            "store.reclaim_library",
            // Leap-32 BOS (767 measured on chief/bos-next16
            // base 4b77e9c1 + 11 = 778): office pivot
            // materialise x1, backup local-due/tick x2,
            // store batch x6 + wishlist x2.
            "backup.local_due",
            "store.wishlist_list",
            "store.wishlist_toggle",
            // Leap-33 BOS (778 measured on chief/bos-next17
            // base 87698291 + 9 = 787): office chart
            // analytics x1, backup verification
            // schedule/history x3, store reviews x3 +
            // download queue x2.
            "office.sheets_chart",
            "backup.verification_schedule",
            "backup.set_verification_schedule",
            "backup.record_verification",
            "store.reviews_list",
            "store.review_submit",
            "store.review_moderate",
            "store.download_queue_list",
            "store.download_queue_apply",
            // Leap-34 BOS: office mail merge x1, backup
            // recovery kit x2, store storage x2 + gift x2.
            "office.writer_mail_merge_preview",
            "backup.recovery_kit_plan",
            "backup.recovery_kit_record",
            "store.storage_usage_list",
            "store.storage_clear_cache_plan",
            // Store live storage measure + safe executor
            // (chief lane 4, 2026-12-22).
            "store.storage_measure",
            "store.storage_clear_cache",
            "store.gift_code_validate",
            "store.gift_redeem_plan",
            // Leap-35 BOS: office tracked changes x2,
            // backup transfer window x2, store sharing
            // x2 + bundles x2.
            "office.writer_tracked_changes_preview",
            "office.writer_tracked_changes_apply",
            "backup.transfer_window_assess",
            "backup.set_transfer_window",
            "store.sharing_list",
            "store.sharing_plan",
            "store.bundle_quote",
            "store.bundle_plan",
            // Leap-36 BOS: backup zone tick x2 + target
            // health x2, office what-if x2, store price
            // history x2.
            "backup.zone_tick_plan",
            "backup.zone_tick_run",
            "backup.target_health_list",
            "backup.target_health_check",
            "office.sheets_what_if_evaluate",
            "office.sheets_what_if_goal_seek",
            "store.price_history_list",
            "store.price_alert_plan",
            // Leap-37 BOS: office inspector x2 + external
            // links x2, backup job templates x2, store app
            // detail media/declarations x2.
            "office.writer_inspector_report",
            "office.writer_inspector_remove",
            "office.writer_external_links",
            "office.writer_external_link_update",
            "backup.job_templates_list",
            "backup.job_template_clone",
            "store.app_detail_list",
            "store.app_detail_declare",
            // Leap-38 BOS: office bibliography x2 + pdf
            // options x2, backup set export/import x2,
            // store compat check/record x2.
            "office.writer_bibliography",
            "office.writer_bibliography_cite",
            "office.writer_pdf_options",
            "office.writer_pdf_options_set",
            "backup.backup_set_export",
            "backup.backup_set_import",
            "store.app_compat_check",
            "store.app_compat_record",
            // Leap-39 BOS: office figures/index x2 +
            // autocorrect x2, backup restore remap x2 +
            // job deps x2, store editorial x2 +
            // parental x2.
            "office.writer_figures_index",
            "office.writer_figures_index_insert",
            "office.writer_autocorrect",
            "office.writer_autocorrect_add",
            "backup.restore_remap_plan",
            "backup.restore_remap_record",
            "backup.job_deps_order",
            "backup.job_deps_record",
            "store.editorial_list",
            "store.editorial_record",
            "store.parental_check",
            "store.parental_approve",
            // Leap-40 BOS: office readability x2 +
            // subtotals x2, backup hooks x2 + media
            // rotation x2, store preorder x2 +
            // addons x2.
            "office.writer_readability",
            "office.writer_readability_record",
            "office.sheets_subtotals",
            "office.sheets_subtotals_record",
            "backup.job_hooks_plan",
            "backup.job_hooks_record",
            "backup.media_rotation_plan",
            "backup.media_rotation_record",
            "store.preorder_list",
            "store.preorder_record",
            "store.addons_list",
            "store.addons_record",
            // Leap-41 BOS: office defined names x2 +
            // consolidation x2 + handouts x2, backup
            // encryption audit x2, store update-notes
            // diff x2 + sandbox grants x2.
            "office.sheets_defined_names",
            "office.sheets_defined_names_record",
            "office.sheets_consolidation",
            "office.sheets_consolidation_record",
            "office.slides_handouts",
            "office.slides_handouts_record",
            "backup.encryption_audit_plan",
            "backup.encryption_audit_record",
            "store.update_notes_diff_list",
            "store.update_notes_diff_record",
            "store.sandbox_grants_list",
            "store.sandbox_grants_record",
            // Leap-42 BOS: office slide master x2 +
            // print titles x2, backup restore tags x2 +
            // job priority x2, store developer
            // responses x2 + search facets x2.
            "office.slides_slide_master",
            "office.slides_slide_master_record",
            "office.sheets_print_titles",
            "office.sheets_print_titles_record",
            "backup.restore_tags_plan",
            "backup.restore_tags_record",
            "backup.job_priority_plan",
            "backup.job_priority_record",
            "store.dev_responses_list",
            "store.dev_responses_record",
            "store.search_facets_list",
            "store.search_facets_record",
            // Leap-43 BOS: office theme variants x2 +
            // cf manager x2 + cross-refs x2 + slide
            // animation x2, store bundle depth x2 +
            // region pricing x2.
            "office.slides_theme_variants",
            "office.slides_theme_variants_record",
            "office.sheets_cf_manager",
            "office.sheets_cf_manager_record",
            "office.writer_cross_refs",
            "office.writer_cross_refs_record",
            "office.slides_slide_animation",
            "office.slides_slide_animation_record",
            "store.bundle_depth_list",
            "store.bundle_depth_record",
            "store.region_pricing_list",
            "store.region_pricing_record",
            // Leap-44 BOS: office slide transitions x2 +
            // writer sections x2 + footnote manager x2 +
            // doc properties x2, backup job health x2,
            // store subscriptions x2.
            "office.slides_slide_transitions",
            "office.slides_slide_transitions_record",
            "office.writer_sections",
            "office.writer_sections_record",
            "office.writer_footnote_manager",
            "office.writer_footnote_manager_record",
            "office.writer_doc_properties",
            "office.writer_doc_properties_record",
            "backup.job_health_plan",
            "backup.job_health_record",
            "store.subscriptions_list",
            "store.subscriptions_record",
            // Leap-45 BOS: office dv manager x2 + data
            // connections x2 + presenter view x2, backup
            // restore compare x2, store update scheduling
            // x2 + family approvals x2.
            "office.sheets_dv_manager",
            "office.sheets_dv_manager_record",
            "office.sheets_data_connections",
            "office.sheets_data_connections_record",
            "office.slides_presenter_view",
            "office.slides_presenter_view_record",
            "backup.restore_compare_plan",
            "backup.restore_compare_record",
            "store.update_scheduling_list",
            "store.update_scheduling_record",
            "store.family_approvals_list",
            "store.family_approvals_record",
            // Leap-46 BOS: office master document x2 +
            // custom shows x2 + sparklines x2, backup
            // notification rules x2, store download
            // history x2 + developer verification x2.
            "office.writer_master_document",
            "office.writer_master_document_record",
            "office.slides_custom_shows",
            "office.slides_custom_shows_record",
            "office.sheets_sparklines",
            "office.sheets_sparklines_record",
            "backup.notification_rules_plan",
            "backup.notification_rules_record",
            "store.download_history_list",
            "store.download_history_record",
            "store.developer_verification_list",
            "store.developer_verification_record",
            "office.sheets_solver",
            "office.sheets_solver_record",
            "office.writer_text_boxes",
            "office.writer_text_boxes_record",
            "office.writer_equations",
            "office.writer_equations_record",
            "office.sheets_array_formulas",
            "office.sheets_array_formulas_record",
            "backup.catalog_search_plan",
            "backup.catalog_search_record",
            "backup.catalog_search_all",
            "store.ratings_histogram_list",
            "store.ratings_histogram_record",
            // Union with chief/shell-next37: 161 shell/settings
            // verbs below added on top of the HEAD list (no
            // overlap with HEAD or the list above; deduped).
            // Catalog pin stays provisional (see CATALOG_PIN);
            // integrator measured recount after full merge.
            // Shell surfaces (shell-next10): Start/tray/
            // notification-center/taskbar-progress wiring
            // (base pin 691 was stale: actual base 704; +8 = 712).
            "shell.start_state",
            "shell.start_apply",
            "shell.tray_state",
            "shell.tray_apply",
            "shell.snooze_notification",
            "shell.notification_groups",
            "shell.taskbar_progress",
            "shell.report_taskbar_progress",
            // Shell-next11 surfaces (712 + 7 = 719; + 2 shell-next12 settings journal undo/redo = 721; + 4 shell-next13 taskbar pins/digest = 725; + 3 shell-next14 layout restore/session = 728; + 8 shell-next15 quick/switcher/idle/policy-audit = 736): desktop
            // icons, lock policy (tighten-only), windows, tray
            // status cluster + calendar agenda.
            "shell.desktop_state",
            "shell.desktop_apply",
            "shell.lock_policy_state",
            "shell.lock_policy_apply",
            "shell.window_state",
            "shell.window_apply",
            "shell.tray_status",
            // Shell-next12 settings journal (719 + 2 = 721).
            "settings.undo_change",
            "settings.redo_change",
            // Shell-next13 taskbar pins + digest (721 + 4 = 725).
            "shell.taskbar_pins",
            "shell.taskbar_pin_apply",
            "shell.digest_state",
            "shell.digest_apply",
            // Shell-next14 workspace layouts + session restore
            // (725 + 3 = 728).
            "shell.layout_restore_apply",
            "shell.session_state",
            "shell.session_apply",
            // Shell-next15 quick/switcher/idle/policy-audit
            // surfaces (728 + 8 = 736).
            "shell.quick_state",
            "shell.quick_apply",
            "shell.switcher_state",
            "shell.switcher_apply",
            "shell.idle_state",
            "shell.idle_apply",
            "shell.policy_audit_state",
            "shell.policy_audit_apply",
            // Shell-next16 family/policy/search/plans surfaces
            // (736 + 7 = 743).
            "shell.family_state",
            "shell.family_apply",
            "shell.policy_state",
            "shell.policy_apply",
            "shell.search_prefs_state",
            "shell.search_prefs_apply",
            "shell.plans_preview",
            // Shell-next17 sound/power/focus/devices surfaces
            // (743 + 8 = 751).
            "shell.sound_state",
            "shell.sound_apply",
            "shell.power_state",
            "shell.power_apply",
            "shell.focus_state",
            "shell.focus_apply",
            "shell.devices_state",
            "shell.devices_apply",
            // Shell-next18 update/apps/display/accounts
            // surfaces (751 + 8 = 759).
            "shell.update_state",
            "shell.update_apply",
            "shell.apps_state",
            "shell.apps_apply",
            "shell.display_state",
            "shell.display_apply",
            "shell.accounts_state",
            "shell.accounts_apply",
            // Shell-next19 personalization/network/
            // time-language/privacy surfaces (759 + 8 = 767).
            "shell.personalization_state",
            "shell.personalization_apply",
            "shell.network_state",
            "shell.network_apply",
            "shell.time_language_state",
            "shell.time_language_apply",
            "shell.privacy_state",
            "shell.privacy_apply",
            // Shell-next20 gaming/accessibility/multitasking/
            // input surfaces (767 + 8 = 775).
            "shell.gaming_state",
            "shell.gaming_apply",
            "shell.accessibility_state",
            "shell.accessibility_apply",
            "shell.multitasking_state",
            "shell.multitasking_apply",
            "shell.input_state",
            "shell.input_apply",
            // Shell-next21 grouped applet/registry surfaces
            // (775 + 12 = 787).
            "shell.fonts_text_state",
            "shell.fonts_text_apply",
            "shell.colour_state",
            "shell.colour_apply",
            "shell.speech_state",
            "shell.speech_apply",
            "shell.remote_state",
            "shell.remote_apply",
            "shell.storage_state",
            "shell.storage_apply",
            "shell.advanced_state",
            "shell.advanced_apply",
            // Shell-next22 non-Settings panels (787 + 8).
            "shell.widgets_state",
            "shell.widgets_apply",
            "shell.clipboard_state",
            "shell.clipboard_apply",
            "shell.emoji_state",
            "shell.emoji_apply",
            "shell.snip_state",
            "shell.snip_apply",
            // Shell-next23 dedicated panels (795 + 8).
            "shell.taskview_state",
            "shell.taskview_apply",
            "shell.quickedit_state",
            "shell.quickedit_apply",
            "shell.share_state",
            "shell.share_apply",
            "shell.greeter_state",
            "shell.greeter_apply",
            // Shell-next24 depth panels (803 + 8).
            "shell.printqueue_state",
            "shell.printqueue_apply",
            "shell.flyout_state",
            "shell.flyout_apply",
            "shell.desktopmenu_state",
            "shell.desktopmenu_apply",
            "shell.oobe_state",
            "shell.oobe_apply",
            // Shell-next25 depth panels (811 + 8).
            "shell.startrecs_state",
            "shell.startrecs_apply",
            "shell.trayoverflow_state",
            "shell.trayoverflow_apply",
            "shell.notifgroups_state",
            "shell.notifgroups_apply",
            "shell.searchproviders_state",
            "shell.searchproviders_apply",
            // Shell-next26 panels (819 + 14).
            "shell.sessionpower_state",
            "shell.sessionpower_apply",
            "shell.windowrules_state",
            "shell.windowrules_apply",
            "shell.inputmethod_state",
            "shell.inputmethod_apply",
            "shell.layoutbackup_state",
            "shell.layoutbackup_apply",
            "shell.kiosk_state",
            "shell.kiosk_apply",
            "shell.shelldiag_state",
            "shell.shelldiag_apply",
            "shell.a11yshortcuts_state",
            "shell.a11yshortcuts_apply",
            // Shell-next27 panels (833 + 12).
            "shell.extensions_state",
            "shell.extensions_apply",
            "shell.hostlegs_state",
            "shell.hostlegs_apply",
            "shell.staterepair_state",
            "shell.staterepair_apply",
            "shell.consistency_state",
            "shell.consistency_apply",
            "shell.perfbudget_state",
            "shell.perfbudget_apply",
            "shell.guestsession_state",
            "shell.guestsession_apply",
            // Shell-next28 host-leg executors (845 + 2).
            "shell.hostexec_state",
            "shell.hostexec_assess",
            // Shell-next29 host legs (847 + 2).
            "shell.hostlegs2_state",
            "shell.hostlegs2_assess",
            // Shell-next30 host-depth legs (849 + 2).
            "shell.hostlegs3_state",
            "shell.hostlegs3_assess",
            // Shell-next31 host next-depth legs (851 + 2).
            "shell.hostlegs4_state",
            "shell.hostlegs4_assess",
            // Shell-next32 host next2-depth legs (853 + 2).
            "shell.hostlegs5_state",
            "shell.hostlegs5_assess",
            // Shell-next33 host next3-depth legs (855 + 2).
            "shell.hostlegs6_state",
            "shell.hostlegs6_assess",
            // Shell-next34 host next4-depth legs (857 + 2).
            "shell.hostlegs7_state",
            "shell.hostlegs7_assess",
            // Shell-next35 host next5-depth legs (859 + 2).
            "shell.hostlegs8_state",
            "shell.hostlegs8_assess",
            // Shell-next36 host next6-depth legs (861 + 2).
            "shell.hostlegs9_state",
            "shell.hostlegs9_assess",
            // Shell-next37 host next7-depth legs (863 + 2).
            "shell.hostlegs10_state",
            "shell.hostlegs10_assess",
        ] {
            assert!(ids.contains(&verb), "missing {verb}");
        }
        assert_eq!(descriptors.len(), CATALOG_PIN);
    }

    const CATALOG_PIN: usize = 1295; // 1292 measured 2026-12-19 +1 search.explain_query (2026-12-22 chief 0411 lane5) +1 files.folder_customization (2026-12-22 chief 0511 lane1) +1 backup.catalog_search_all wired at chief 0611 integration (facade landed 0511 lane4 unwired)
}

#[cfg(test)]
mod wrong_type_arg_tests {
    use super::*;

    #[test]
    fn files_wrong_typed_options_fail_closed() {
        let app = FilesApp::new(
            "agent",
            AgentPolicy::default(),
            std::env::temp_dir().join("crabby-agent-wrong-type-trash"),
        )
        .unwrap();
        for (action, args) in [
            (
                "organize_plan",
                Json::obj(vec![
                    ("path", Json::s(".")),
                    (
                        "rules",
                        Json::Arr(vec![Json::obj(vec![("enabled", Json::s("no"))])]),
                    ),
                ]),
            ),
            (
                "organize_plan",
                Json::obj(vec![("path", Json::s(".")), ("rules", Json::s("all"))]),
            ),
            (
                "transfer_plan",
                Json::obj(vec![
                    ("path", Json::s(".")),
                    ("dest", Json::s(".")),
                    ("conflict", Json::Num(1.0)),
                ]),
            ),
            (
                "list",
                Json::obj(vec![
                    ("path", Json::s(".")),
                    ("include_hidden", Json::s("yes")),
                ]),
            ),
        ] {
            let err = app.request(action, &args).unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{action} {args:?}");
        }
    }
}
