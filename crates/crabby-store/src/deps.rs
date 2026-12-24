//! Dependency / conflict resolution planning (Leap-2; signed
//! manifest lines Leap-8).
//!
//! Relations come from the signature-verified manifest
//! (`depends:` / `conflicts:` lines, see
//! [`relations_from_manifest`]) and may be extended, never
//! weakened, by caller-declared relations (host policy) via
//! [`merge_relations`]. This module is the pure planner over
//! them: given requested apps, declared relations, the
//! offered (manifest) entries and what is installed, it produces
//! a deterministic install order (dependencies first) or the
//! exact blockers. It installs nothing and trusts nothing: the
//! offered entries it sizes from must already have passed
//! signature verification by the caller, exactly like
//! [`crate::plan::build_install_plan`], and a revoked offered
//! version is a blocker here too.
//!
//! Leap-20 unified resolution ([`resolve_install_full`]): the
//! batch resolver now honours signed ranged relations too —
//! required ranges pull their target in and block when the
//! version that would be present falls outside the range,
//! recommended relations are included when they (and their own
//! plain/ranged requirements) resolve cleanly and skipped with
//! a named reason otherwise, optional relations only on caller
//! opt-in, with an optional download budget dropping optional
//! then recommended inclusions. A recommended/optional app
//! whose own requirements cannot be met is dropped, never a
//! blocker for the apps that merely recommended it.
//!
//! Leap-22 adds uninstall planning ([`plan_uninstall`]): the
//! mirror image of resolution. Removing an app that installed
//! dependents require is blocked (or cascades, only when the
//! caller opts in), orphaned dependencies are named and only
//! removed on opt-in, and the removal order is dependents
//! first. Replacement planning still does not exist: a
//! conflict with an installed app blocks, it never proposes
//! removing the installed app. Bounds are hard: an over-large
//! relation graph is refused with a blocker instead of being
//! walked unbounded.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::preflight::{assess_space, SpaceRequirement, SpaceVerdict};
use crate::version_range::{
    plan_optional, OfferedApp, OptionalPolicy, RangedRelation, RelationKind, SkippedApp,
    VersionRange,
};
use crate::{Manifest, ManifestEntry, Version};

pub const MAX_RESOLVE_APPS: usize = 1_024;
pub const MAX_RELATIONS: usize = 4_096;
pub const MAX_DEPS_PER_APP: usize = 64;
pub const MAX_RESOLVE_DEPTH: usize = 64;

/// One declared dependency: `app_id` must be present at
/// `min_version` or newer (any version when `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub app_id: String,
    pub min_version: Option<Version>,
}

/// Declared relations for one app.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRelations {
    pub app_id: String,
    pub depends_on: Vec<Dependency>,
    pub conflicts_with: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveAction {
    Install,
    Update,
    /// Installed build already satisfies every requirement;
    /// nothing downloads for this app.
    AlreadySatisfied,
}

impl ResolveAction {
    pub fn label(self) -> &'static str {
        match self {
            ResolveAction::Install => "Install",
            ResolveAction::Update => "Update",
            ResolveAction::AlreadySatisfied => "Already satisfied",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedApp {
    pub app_id: String,
    /// Version that will be present after the plan (offered for
    /// install/update, installed for already-satisfied).
    pub version: Version,
    pub action: ResolveAction,
    pub download_bytes: u64,
    pub peak_bytes: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionPlan {
    /// Dependencies before dependents; deterministic for a
    /// given input order.
    pub ordered: Vec<ResolvedApp>,
    pub blockers: Vec<String>,
    pub total_download_bytes: u64,
    pub total_peak_bytes: u64,
}

impl ResolutionPlan {
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty() && !self.ordered.is_empty()
    }

    pub fn space_verdict(&self, available_bytes: Option<u64>) -> SpaceVerdict {
        assess_space(self.total_peak_bytes, available_bytes)
    }

    pub fn summary(&self) -> String {
        if !self.blockers.is_empty() {
            return format!(
                "cannot resolve: {} blocker(s); first: {}",
                self.blockers.len(),
                self.blockers[0]
            );
        }
        let installs = self
            .ordered
            .iter()
            .filter(|a| a.action != ResolveAction::AlreadySatisfied)
            .count();
        format!(
            "{} app(s) in order, {} to download ({} bytes, {} peak)",
            self.ordered.len(),
            installs,
            self.total_download_bytes,
            self.total_peak_bytes
        )
    }
}

/// Relations declared by a signature-verified manifest
/// (Leap-8): one row per entry that carries signed
/// `depends:`/`conflicts:` lines, in manifest order. Entries
/// with no signed relations get no row. The caller must have
/// verified the manifest signature first; this only reshapes
/// already-trusted data for the planner.
pub fn relations_from_manifest(manifest: &Manifest) -> Vec<AppRelations> {
    manifest
        .entries
        .iter()
        .filter(|e| !e.depends_on.is_empty() || !e.conflicts_with.is_empty())
        .map(|e| AppRelations {
            app_id: e.app_id.clone(),
            depends_on: e.depends_on.clone(),
            conflicts_with: e.conflicts_with.clone(),
        })
        .collect()
}

/// Merge signed relations with caller-declared ones (Leap-8).
/// The union wins: a caller may add dependencies/conflicts or
/// raise a minimum version, but can never drop or weaken what
/// the publisher signed. Duplicate rows (within either side)
/// fold into one row per app, first-seen order; for a repeated
/// dependency the stricter (higher) minimum is kept, and an
/// absent minimum never overrides a stated one.
pub fn merge_relations(signed: &[AppRelations], caller: &[AppRelations]) -> Vec<AppRelations> {
    let mut merged: Vec<AppRelations> = Vec::new();
    for row in signed.iter().chain(caller.iter()) {
        let idx = match merged.iter().position(|r| r.app_id == row.app_id) {
            Some(i) => i,
            None => {
                merged.push(AppRelations {
                    app_id: row.app_id.clone(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                });
                merged.len() - 1
            }
        };
        for dep in &row.depends_on {
            match merged[idx]
                .depends_on
                .iter_mut()
                .find(|d| d.app_id == dep.app_id)
            {
                Some(existing) => {
                    if let Some(min) = &dep.min_version {
                        if existing.min_version.as_ref().is_none_or(|cur| min > cur) {
                            existing.min_version = Some(min.clone());
                        }
                    }
                }
                None => merged[idx].depends_on.push(dep.clone()),
            }
        }
        for conflict in &row.conflicts_with {
            if !merged[idx].conflicts_with.contains(conflict) {
                merged[idx].conflicts_with.push(conflict.clone());
            }
        }
    }
    merged
}

/// Why installing `entry` right now would violate its signed
/// relations (Leap-8), against the currently installed set:
/// every dependency must already be installed at its minimum
/// or newer, and no conflict may be installed. Empty = clear.
/// This is the single-app install gate; multi-app installs go
/// through [`resolve_install`], which orders dependencies
/// first instead of refusing.
pub fn signed_install_blockers(
    entry: &ManifestEntry,
    installed: &[(String, Version)],
) -> Vec<String> {
    let mut blockers = Vec::new();
    for dep in &entry.depends_on {
        match installed.iter().find(|(id, _)| id == &dep.app_id) {
            None => blockers.push(match &dep.min_version {
                Some(min) => format!(
                    "{} requires {} v{min} or newer, which is not installed; install it first (or resolve the set together)",
                    entry.app_id, dep.app_id
                ),
                None => format!(
                    "{} requires {}, which is not installed; install it first (or resolve the set together)",
                    entry.app_id, dep.app_id
                ),
            }),
            Some((_, have)) => {
                if let Some(min) = &dep.min_version {
                    if have < min {
                        blockers.push(format!(
                            "{} requires {} v{min} or newer, but v{have} is installed; update it first",
                            entry.app_id, dep.app_id
                        ));
                    }
                }
            }
        }
    }
    for conflict in &entry.conflicts_with {
        if installed.iter().any(|(id, _)| id == conflict) {
            blockers.push(format!(
                "{} conflicts with installed {conflict}; uninstall it first (nothing is removed automatically)",
                entry.app_id
            ));
        }
    }
    // Leap-19: signed required ranged relations gate the
    // single-app install the same way.
    blockers.extend(crate::version_range::signed_range_blockers(
        entry, installed,
    ));
    blockers
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= 128
        && !id
            .chars()
            .any(|c| c.is_control() || crate::is_format_char(c))
}

/// Resolve `requested` against declared `relations`, offered
/// manifest `offered` entries, and `installed` versions.
/// Pure: no I/O, no state change.
pub fn resolve_install(
    requested: &[String],
    relations: &[AppRelations],
    offered: &[ManifestEntry],
    installed: &[(String, Version)],
) -> ResolutionPlan {
    let mut plan = ResolutionPlan::default();
    let blocker = |plan: &mut ResolutionPlan, msg: String| {
        if !plan.blockers.contains(&msg) {
            plan.blockers.push(msg);
        }
    };

    if requested.is_empty() {
        blocker(&mut plan, "nothing requested".into());
        return plan;
    }
    if requested.len() > MAX_RESOLVE_APPS
        || relations.len() > MAX_RELATIONS
        || offered.len() > MAX_RESOLVE_APPS
        || installed.len() > MAX_RESOLVE_APPS
    {
        blocker(
            &mut plan,
            format!(
                "resolution input too large (max {MAX_RESOLVE_APPS} apps, {MAX_RELATIONS} relation rows)"
            ),
        );
        return plan;
    }

    // Index inputs, refusing duplicates instead of picking one.
    // Validation blockers are deferred until the closure is
    // known (#823): relations of an app that is neither in
    // the required closure nor installed (a self-dependency
    // declared by some unrelated catalog app, say) must not
    // block an unrelated request. Structural problems
    // (malformed/over-large/duplicate rows) also block for
    // installed apps, whose conflict declarations this
    // planner relies on; self-relations only block inside
    // the closure.
    let mut pending_validation: Vec<(&str, bool, String)> = Vec::new();
    let mut rel_map: HashMap<&str, &AppRelations> = HashMap::new();
    for rel in relations {
        if !id_ok(&rel.app_id)
            || rel.depends_on.len() > MAX_DEPS_PER_APP
            || rel.conflicts_with.len() > MAX_DEPS_PER_APP
        {
            pending_validation.push((
                rel.app_id.as_str(),
                true,
                format!("relations for {:?} are malformed or over-large", rel.app_id),
            ));
            continue;
        }
        if rel_map.insert(rel.app_id.as_str(), rel).is_some() {
            pending_validation.push((
                rel.app_id.as_str(),
                true,
                format!("duplicate relations for {}", rel.app_id),
            ));
        }
        for dep in &rel.depends_on {
            if dep.app_id == rel.app_id {
                pending_validation.push((
                    rel.app_id.as_str(),
                    false,
                    format!("{} depends on itself", rel.app_id),
                ));
            } else if !id_ok(&dep.app_id) {
                pending_validation.push((
                    rel.app_id.as_str(),
                    false,
                    format!("{} has a malformed dependency id", rel.app_id),
                ));
            }
        }
        if rel.conflicts_with.iter().any(|c| c == &rel.app_id) {
            pending_validation.push((
                rel.app_id.as_str(),
                false,
                format!("{} conflicts with itself", rel.app_id),
            ));
        }
    }
    let mut offered_map: HashMap<&str, &ManifestEntry> = HashMap::new();
    for entry in offered {
        if offered_map.insert(entry.app_id.as_str(), entry).is_some() {
            pending_validation.push((
                entry.app_id.as_str(),
                false,
                format!("duplicate offered entry for {}", entry.app_id),
            ));
        }
    }
    // Duplicate installed records (case-insensitively, as in
    // plan_optional) are inconsistent facts, not last-wins: a
    // satisfying duplicate must not mask a too-old record.
    {
        let mut seen: Vec<String> = Vec::new();
        for (id, _) in installed {
            let lower = id.to_ascii_lowercase();
            if seen.contains(&lower) {
                blocker(
                    &mut plan,
                    format!("duplicate installed record for {id}; refusing to guess"),
                );
            } else {
                seen.push(lower);
            }
        }
    }
    let installed_map: BTreeMap<&str, &Version> =
        installed.iter().map(|(id, v)| (id.as_str(), v)).collect();

    let mut requested_set: HashSet<&str> = HashSet::new();
    let mut roots: Vec<&str> = Vec::new();
    for id in requested {
        if !id_ok(id) {
            blocker(&mut plan, format!("malformed requested app id {id:?}"));
        } else if requested_set.insert(id.as_str()) {
            roots.push(id.as_str());
        }
    }

    // Closure + strictest minimum per app, expanding until stable
    // (a later dependent can raise an earlier app's minimum).
    let mut required_min: HashMap<String, Option<Version>> = HashMap::new();
    for root in &roots {
        required_min.entry(root.to_string()).or_insert(None);
    }
    loop {
        let mut changed = false;
        let snapshot: Vec<String> = required_min.keys().cloned().collect();
        if snapshot.len() > MAX_RESOLVE_APPS {
            blocker(
                &mut plan,
                format!("dependency closure exceeds {MAX_RESOLVE_APPS} apps"),
            );
            return plan;
        }
        for app in &snapshot {
            if let Some(rel) = rel_map.get(app.as_str()) {
                for dep in &rel.depends_on {
                    if dep.app_id == *app || !id_ok(&dep.app_id) {
                        continue;
                    }
                    match required_min.get_mut(&dep.app_id) {
                        None => {
                            required_min.insert(dep.app_id.clone(), dep.min_version.clone());
                            changed = true;
                        }
                        Some(slot) => {
                            if let Some(min) = &dep.min_version {
                                if slot.as_ref().is_none_or(|cur| min > cur) {
                                    *slot = Some(min.clone());
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    for (app_id, structural, msg) in pending_validation {
        if required_min.contains_key(app_id) || (structural && installed_map.contains_key(app_id)) {
            blocker(&mut plan, msg);
        }
    }

    // Conflicts: inside the closure, or against an installed app
    // that is not itself being replaced by this plan. Conflicts
    // are symmetric (#823): a declaration by an installed app
    // outside the closure against a planned app blocks exactly
    // like the reverse declaration, even when the installed app
    // has no offered entry to carry the declaration.
    for app in required_min.keys() {
        if let Some(rel) = rel_map.get(app.as_str()) {
            for conflict in &rel.conflicts_with {
                if conflict == app {
                    continue;
                }
                if required_min.contains_key(conflict) {
                    blocker(
                        &mut plan,
                        format!("{app} conflicts with {conflict}, both in this plan"),
                    );
                } else if installed_map.contains_key(conflict.as_str()) {
                    blocker(
                        &mut plan,
                        format!(
                            "{app} conflicts with installed {conflict}; uninstall it first (this planner never removes apps)"
                        ),
                    );
                }
            }
        }
    }
    for (declarer, rel) in &rel_map {
        if required_min.contains_key(*declarer) || !installed_map.contains_key(declarer) {
            continue;
        }
        for conflict in &rel.conflicts_with {
            if required_min.contains_key(conflict) {
                blocker(
                    &mut plan,
                    format!(
                        "{conflict} conflicts with installed {declarer}; uninstall it first (this planner never removes apps)"
                    ),
                );
            }
        }
    }

    // Topological order, dependencies first, cycle-reporting DFS.
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    fn visit<'a>(
        app: &'a str,
        depth: usize,
        rel_map: &HashMap<&str, &'a AppRelations>,
        marks: &mut HashMap<String, Mark>,
        stack: &mut Vec<String>,
        order: &mut Vec<String>,
        blockers: &mut Vec<String>,
    ) {
        if depth > MAX_RESOLVE_DEPTH {
            let msg = format!("dependency chain deeper than {MAX_RESOLVE_DEPTH} at {app}");
            if !blockers.contains(&msg) {
                blockers.push(msg);
            }
            return;
        }
        match marks.get(app) {
            Some(Mark::Done) => return,
            Some(Mark::Visiting) => {
                // One named cycle is the blocker; reporting
                // every back edge would make blocker output
                // quadratic in a dense cyclic graph (#823
                // bounded-output/termination discipline).
                if !blockers.iter().any(|b| b.starts_with("dependency cycle:")) {
                    let start = stack.iter().position(|s| s == app).unwrap_or(0);
                    let mut cycle: Vec<&str> = stack[start..].iter().map(String::as_str).collect();
                    cycle.push(app);
                    blockers.push(format!("dependency cycle: {}", cycle.join(" -> ")));
                }
                return;
            }
            None => {}
        }
        marks.insert(app.to_string(), Mark::Visiting);
        stack.push(app.to_string());
        if let Some(rel) = rel_map.get(app) {
            for dep in &rel.depends_on {
                if dep.app_id != app && id_ok(&dep.app_id) {
                    visit(
                        &dep.app_id,
                        depth + 1,
                        rel_map,
                        marks,
                        stack,
                        order,
                        blockers,
                    );
                }
            }
        }
        stack.pop();
        marks.insert(app.to_string(), Mark::Done);
        order.push(app.to_string());
    }

    let mut marks: HashMap<String, Mark> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut order: Vec<String> = Vec::new();
    let mut dfs_blockers: Vec<String> = Vec::new();
    for root in &roots {
        visit(
            root,
            0,
            &rel_map,
            &mut marks,
            &mut stack,
            &mut order,
            &mut dfs_blockers,
        );
    }
    for msg in dfs_blockers {
        blocker(&mut plan, msg);
    }

    // Evaluate each app in order against offered/installed/minimum.
    for app in &order {
        let min = required_min.get(app).cloned().flatten();
        let installed_v = installed_map.get(app.as_str()).copied();
        let offered_e = offered_map.get(app.as_str()).copied();
        let is_requested = requested_set.contains(app.as_str());

        // A dependency already satisfied by the installed build
        // downloads nothing, so a revoked *offered* build does
        // not block it (#823). The reverse does not hold: an
        // installed build the publisher revoked is not
        // satisfying, however new it is; the plan must move to
        // a clean offered build or block naming the revocation.
        let installed_revoked = match (offered_e, installed_v) {
            (Some(entry), Some(have)) => entry.revocation(have),
            _ => None,
        };
        let satisfied_by_installed = installed_revoked.is_none()
            && installed_v.is_some_and(|v| min.as_ref().is_none_or(|m| v >= m));
        if satisfied_by_installed && !is_requested {
            // A dependency already present at a good version is
            // not force-updated just because a newer build exists.
            plan.ordered.push(ResolvedApp {
                app_id: app.clone(),
                version: installed_v.expect("satisfied implies installed").clone(),
                action: ResolveAction::AlreadySatisfied,
                download_bytes: 0,
                peak_bytes: 0,
                reason: "installed version satisfies the requirement".into(),
            });
            continue;
        }
        let Some(entry) = offered_e else {
            blocker(
                &mut plan,
                match (installed_v, &min) {
                    // Requested and already present, with no
                    // offered build to move to: name that, not
                    // a fictitious absence.
                    (Some(have), _) if satisfied_by_installed => format!(
                        "{app} v{have} is already installed and no newer build is offered (no downgrade/reinstall)"
                    ),
                    (_, Some(m)) => {
                        format!("{app} >= {m} is required but not offered or installed")
                    }
                    (_, None) => format!("{app} is required but not offered or installed"),
                },
            );
            continue;
        };
        if let Some(revoked) = entry.revocation(&entry.version) {
            blocker(
                &mut plan,
                format!(
                    "{app} v{} was revoked by the publisher ({})",
                    entry.version, revoked.reason
                ),
            );
            continue;
        }
        if let Some(m) = &min {
            if entry.version < *m {
                blocker(
                    &mut plan,
                    format!(
                        "{app} offered v{} is below the required minimum {m}",
                        entry.version
                    ),
                );
                continue;
            }
        }
        if let Some(inst) = installed_v {
            if entry.version <= *inst {
                if is_requested {
                    blocker(
                        &mut plan,
                        format!(
                            "{app} offered v{} is not newer than installed {inst} (no downgrade/reinstall)",
                            entry.version
                        ),
                    );
                } else if let Some(revoked) = installed_revoked {
                    // The only builds are a revoked installed
                    // one and an offered one no newer: block
                    // naming the revocation instead of calling
                    // the revoked build satisfied.
                    blocker(
                        &mut plan,
                        format!(
                            "{app} v{inst} was revoked by the publisher ({}), and no newer clean build is offered",
                            revoked.reason
                        ),
                    );
                } else {
                    plan.ordered.push(ResolvedApp {
                        app_id: app.clone(),
                        version: inst.clone(),
                        action: ResolveAction::AlreadySatisfied,
                        download_bytes: 0,
                        peak_bytes: 0,
                        reason: "installed version satisfies the requirement".into(),
                    });
                }
                continue;
            }
        }
        let req = SpaceRequirement::for_entry(entry, None);
        plan.total_download_bytes = plan.total_download_bytes.saturating_add(req.download_bytes);
        plan.total_peak_bytes = plan.total_peak_bytes.saturating_add(req.peak_bytes);
        plan.ordered.push(ResolvedApp {
            app_id: app.clone(),
            version: entry.version.clone(),
            action: if installed_v.is_some() {
                ResolveAction::Update
            } else {
                ResolveAction::Install
            },
            download_bytes: req.download_bytes,
            peak_bytes: req.peak_bytes,
            reason: if is_requested {
                "requested".into()
            } else {
                "required dependency".into()
            },
        });
    }
    plan
}

/// Merge signed ranged relations with caller-declared ones
/// (Leap-20): the union wins, exactly like [`merge_relations`]
/// — a caller may add a ranged relation or tighten one (both
/// spellings then must hold), but can never drop or weaken
/// what the publisher signed. Exact duplicates fold.
pub fn merge_ranged_relations(
    signed: &[RangedRelation],
    caller: &[RangedRelation],
) -> Vec<RangedRelation> {
    let mut merged: Vec<RangedRelation> = Vec::new();
    for rel in signed.iter().chain(caller.iter()) {
        if !merged.contains(rel) {
            merged.push(rel.clone());
        }
    }
    merged
}

/// Result of [`resolve_install_full`]: the batch resolution
/// (dependencies first, conflicts/revocation/peak bytes as in
/// [`resolve_install`]) plus every recommended/optional
/// relation that was not taken, with the reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullResolutionPlan {
    pub plan: ResolutionPlan,
    pub skipped: Vec<SkippedApp>,
    /// Strongest relation kind that pulled each ordered app
    /// in (`Required` for requested and plain dependencies).
    pub kinds: Vec<(String, RelationKind)>,
}

impl FullResolutionPlan {
    pub fn can_proceed(&self) -> bool {
        self.plan.can_proceed()
    }
    pub fn summary(&self) -> String {
        format!(
            "{}; {} recommended/optional skipped",
            self.plan.summary(),
            self.skipped.len()
        )
    }
}

/// Unified batch resolution (Leap-20): plain depends/conflicts
/// plus ranged required/recommended/optional relations in one
/// plan. `ranged` should already be the merged signed+caller
/// set ([`merge_ranged_relations`] over
/// `version_range::ranged_relations_from_manifest`); note that
/// extractor also restates plain `depends:` minimums as
/// required ranges, which is harmless (both must hold).
///
/// Discipline: a required ranged target is pulled in like a
/// plain dependency and the version that would be present
/// (installed-satisfied or offered) must match every required
/// range on it, else the plan blocks naming the range. A
/// recommended target is included when it resolves cleanly —
/// including its own plain and required-ranged requirements —
/// and skipped with a named reason otherwise; dropping it
/// never blocks the app that recommended it. Optional targets
/// need `policy.opt_in`. `policy.max_download_bytes` drops
/// optional then recommended inclusions (largest first);
/// required downloads over budget block. Plan only.
pub fn resolve_install_full(
    requested: &[String],
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    offered: &[ManifestEntry],
    installed: &[(String, Version)],
    policy: &OptionalPolicy,
) -> FullResolutionPlan {
    let offered_apps: Vec<OfferedApp> = offered
        .iter()
        .map(|e| OfferedApp {
            app_id: e.app_id.clone(),
            version: e.version.clone(),
            size_bytes: e.size_bytes,
            revoked: e.revocation(&e.version).is_some(),
            conflicts_with: e.conflicts_with.clone(),
        })
        .collect();
    let requested_set: HashSet<&str> = requested.iter().map(String::as_str).collect();
    // Recommended/optional apps dropped because their own
    // requirements could not be met; excluded from later
    // rounds so the rest of the plan can proceed without them.
    let mut excluded: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut dropped: Vec<SkippedApp> = Vec::new();

    // Each round drops at most one droppable app, so the loop
    // is bounded by the number of included apps.
    for _round in 0..=MAX_RESOLVE_APPS {
        let live_ranged: Vec<RangedRelation> = ranged
            .iter()
            .filter(|r| !excluded.contains(&r.app_id) && !excluded.contains(&r.dependency))
            .cloned()
            .collect();
        // Seed the optional planner with the whole required
        // closure (#823): plain dependencies and required
        // ranged targets of requested apps, transitively.
        // Seeding only the requested apps left a plain-pulled
        // app's own ranged relations unexamined — its required
        // ranges unchecked, its recommended relations never
        // offered, and a cycle mixing plain and ranged edges
        // (app plain-depends on lib, lib range-requires app)
        // invisible to both planners. Seed apps are required
        // by construction, which is the kind they record.
        let mut seed: Vec<String> = Vec::new();
        for id in requested {
            if !seed.contains(id) {
                seed.push(id.clone());
            }
        }
        let mut frontier = 0;
        while frontier < seed.len() && seed.len() <= MAX_RESOLVE_APPS {
            let app = seed[frontier].clone();
            frontier += 1;
            if let Some(row) = relations.iter().find(|r| r.app_id == app) {
                for dep in &row.depends_on {
                    if !seed.contains(&dep.app_id) {
                        seed.push(dep.app_id.clone());
                    }
                }
            }
            for edge in live_ranged
                .iter()
                .filter(|e| e.app_id == app && e.kind == RelationKind::Required)
            {
                if !seed.contains(&edge.dependency) {
                    seed.push(edge.dependency.clone());
                }
            }
        }
        let optional = plan_optional(&seed, &live_ranged, &offered_apps, installed, policy);
        let included: HashMap<&str, RelationKind> = optional
            .included
            .iter()
            .map(|a| (a.app_id.as_str(), a.kind))
            .collect();

        // Synthetic plain edges for every taken ranged edge,
        // so ordering/conflicts/peak bytes come from the one
        // batch resolver instead of a second implementation.
        let mut merged = relations.to_vec();
        for edge in &live_ranged {
            let taken = match edge.kind {
                RelationKind::Required => true,
                RelationKind::Recommended => policy.include_recommended,
                RelationKind::Optional => policy.opt_in.contains(&edge.dependency),
            };
            if !taken
                || !included.contains_key(edge.app_id.as_str())
                || !included.contains_key(edge.dependency.as_str())
            {
                continue;
            }
            let row = match merged.iter_mut().find(|r| r.app_id == edge.app_id) {
                Some(row) => row,
                None => {
                    merged.push(AppRelations {
                        app_id: edge.app_id.clone(),
                        depends_on: Vec::new(),
                        conflicts_with: Vec::new(),
                    });
                    merged.last_mut().expect("just pushed")
                }
            };
            if !row.depends_on.iter().any(|d| d.app_id == edge.dependency) {
                row.depends_on.push(Dependency {
                    app_id: edge.dependency.clone(),
                    min_version: None,
                });
            }
        }
        // An installed build outside a taken range must move
        // to the offered in-range build: the batch resolver
        // alone would call it already-satisfied (it only knows
        // minimums), so such targets are forced like requests
        // (which also makes a would-be downgrade block).
        let mut forced: Vec<String> = requested.to_vec();
        for edge in &live_ranged {
            let taken = match edge.kind {
                RelationKind::Required => true,
                RelationKind::Recommended => policy.include_recommended,
                RelationKind::Optional => policy.opt_in.contains(&edge.dependency),
            };
            if !taken || !included.contains_key(edge.dependency.as_str()) {
                continue;
            }
            if let Some((_, have)) = installed.iter().find(|(id, _)| id == &edge.dependency) {
                if VersionRange::parse(&edge.range).is_some_and(|r| !r.matches(have))
                    && !forced.contains(&edge.dependency)
                {
                    forced.push(edge.dependency.clone());
                }
            }
        }
        let mut plan = resolve_install(&forced, &merged, offered, installed);

        // Range verdicts against the version that would be
        // present. A required range violated for a droppable
        // parent drops the parent; for a required parent it
        // blocks. Recommended/optional ranges on an app that
        // is present for another reason are notes, not blocks.
        let present: HashMap<&str, &Version> = plan
            .ordered
            .iter()
            .map(|a| (a.app_id.as_str(), &a.version))
            .collect();
        let mut range_blockers: Vec<String> = Vec::new();
        let mut droppable_parent: Option<(String, RelationKind, String)> = None;
        for edge in &live_ranged {
            // The parent must actually be in the plan; a
            // plain-pulled parent is present even when the
            // optional planner recorded it under a seed kind.
            if !present.contains_key(edge.app_id.as_str()) {
                continue;
            }
            let Some(version) = present.get(edge.dependency.as_str()) else {
                continue;
            };
            let Some(range) = VersionRange::parse(&edge.range) else {
                continue; // plan_optional already named it
            };
            if range.matches(version) {
                continue;
            }
            let msg = if range.is_empty() {
                format!(
                    "{} requires {} {}, which admits no version at all",
                    edge.app_id,
                    edge.dependency,
                    range.canonical()
                )
            } else {
                format!(
                    "{} requires {} {}, but v{} would be present",
                    edge.app_id,
                    edge.dependency,
                    range.canonical(),
                    version.raw
                )
            };
            match edge.kind {
                RelationKind::Required => {
                    let parent_kind = included
                        .get(edge.app_id.as_str())
                        .copied()
                        .unwrap_or(RelationKind::Required);
                    if parent_kind != RelationKind::Required
                        && !requested_set.contains(edge.app_id.as_str())
                        && droppable_parent.is_none()
                    {
                        droppable_parent = Some((edge.app_id.clone(), parent_kind, msg));
                    } else {
                        range_blockers.push(msg);
                    }
                }
                _ => {}
            }
        }

        // Optional-planner blockers that name a droppable
        // app's own requirement drop that app instead of
        // blocking the whole plan.
        let mut blockers: Vec<String> = Vec::new();
        for blocker in &optional.blockers {
            // A required app conflicting with an earlier
            // recommended/optional inclusion drops the soft
            // inclusion (#823), whichever order the roots were
            // visited in; the soft app never blocks the
            // required set it merely accompanied.
            if droppable_parent.is_none() && blocker.contains(" conflicts with ") {
                if let Some(app) = optional.included.iter().find(|app| {
                    app.kind != RelationKind::Required
                        && !requested_set.contains(app.app_id.as_str())
                        && (blocker.starts_with(&format!("{} conflicts with ", app.app_id))
                            || blocker.ends_with(&format!(" conflicts with {}", app.app_id)))
                }) {
                    droppable_parent = Some((app.app_id.clone(), app.kind, blocker.clone()));
                    continue;
                }
            }
            let parent = live_ranged.iter().find(|edge| {
                edge.kind == RelationKind::Required
                    && included
                        .get(edge.app_id.as_str())
                        .is_some_and(|k| *k != RelationKind::Required)
                    && !requested_set.contains(edge.app_id.as_str())
                    && blocker.contains(&edge.dependency)
            });
            match parent {
                Some(edge) if droppable_parent.is_none() => {
                    droppable_parent = Some((
                        edge.app_id.clone(),
                        included[edge.app_id.as_str()],
                        blocker.clone(),
                    ));
                }
                _ => blockers.push(blocker.clone()),
            }
        }
        // Batch-resolver blockers attributable to a droppable
        // inclusion (its plain dependency missing/conflicting,
        // its own offered build revoked, ...) drop it too.
        if droppable_parent.is_none() && !plan.blockers.is_empty() {
            'outer: for app in &optional.included {
                if app.kind == RelationKind::Required || requested_set.contains(app.app_id.as_str())
                {
                    continue;
                }
                let mut names: Vec<&str> = vec![app.app_id.as_str()];
                if let Some(row) = relations.iter().find(|r| r.app_id == app.app_id) {
                    names.extend(row.depends_on.iter().map(|d| d.app_id.as_str()));
                    names.extend(row.conflicts_with.iter().map(String::as_str));
                }
                for blocker in &plan.blockers {
                    if names.iter().any(|n| blocker.contains(n)) {
                        droppable_parent = Some((app.app_id.clone(), app.kind, blocker.clone()));
                        break 'outer;
                    }
                }
            }
        }

        if let Some((app_id, kind, reason)) = droppable_parent {
            excluded.insert(app_id.clone());
            dropped.push(SkippedApp {
                app_id,
                kind,
                reason: format!("dropped: its own requirement cannot be met ({reason})"),
            });
            continue;
        }

        for blocker in blockers.into_iter().chain(range_blockers) {
            if !plan.blockers.contains(&blocker) {
                plan.blockers.push(blocker);
            }
        }
        // Conflict naming over the whole required closure
        // (#823): a required target that cannot be included
        // at all (revoked, out of range, not offered) never
        // reaches the batch resolver's plain closure, so a
        // conflict between two required apps — or between a
        // required app and an installed app outside the
        // closure — would go unnamed even though it is one
        // of the reasons the set cannot coexist. Name each
        // clashing pair once, from declared relations and
        // from signed offered-entry conflicts alike.
        {
            let seed_set: HashSet<&str> = seed.iter().map(String::as_str).collect();
            let installed_set: HashSet<&str> =
                installed.iter().map(|(id, _)| id.as_str()).collect();
            let mut declared: Vec<(&str, &str)> = Vec::new();
            for row in relations {
                for conflict in &row.conflicts_with {
                    declared.push((row.app_id.as_str(), conflict.as_str()));
                }
            }
            for entry in offered {
                for conflict in &entry.conflicts_with {
                    declared.push((entry.app_id.as_str(), conflict.as_str()));
                }
            }
            for (a, b) in declared {
                if a == b {
                    continue; // self-conflict already named
                }
                let msg = if seed_set.contains(a) && seed_set.contains(b) {
                    format!("{a} conflicts with {b}, both in this plan")
                } else if seed_set.contains(a) && installed_set.contains(b) {
                    format!(
                        "{a} conflicts with installed {b}; uninstall it first (this planner never removes apps)"
                    )
                } else if seed_set.contains(b) && installed_set.contains(a) {
                    format!(
                        "{b} conflicts with installed {a}; uninstall it first (this planner never removes apps)"
                    )
                } else {
                    continue;
                };
                let already_named = plan.blockers.iter().any(|existing| {
                    existing.contains("conflicts with")
                        && existing.contains(a)
                        && existing.contains(b)
                });
                if !already_named && !plan.blockers.contains(&msg) {
                    plan.blockers.push(msg);
                }
            }
        }
        // Structural cycle check over the required closure
        // (#823): a cycle mixing plain and ranged edges, or
        // one whose members cannot even be offered/installed,
        // is invisible to both planners' walks (each stops at
        // its own edge kind or at the missing build), but it
        // still has no dependencies-first order and must be
        // named. Iterative DFS: the closure can be far deeper
        // than a recursive walk should go.
        if !plan.blockers.iter().any(|b| b.contains("cycle")) {
            let seed_set: HashSet<&str> = seed.iter().map(String::as_str).collect();
            let children = |app: &str| -> Vec<String> {
                let mut out: Vec<String> = Vec::new();
                if let Some(row) = relations.iter().find(|r| r.app_id == app) {
                    for dep in &row.depends_on {
                        if seed_set.contains(dep.app_id.as_str()) && !out.contains(&dep.app_id) {
                            out.push(dep.app_id.clone());
                        }
                    }
                }
                for edge in live_ranged
                    .iter()
                    .filter(|e| e.app_id == app && e.kind == RelationKind::Required)
                {
                    if seed_set.contains(edge.dependency.as_str())
                        && !out.contains(&edge.dependency)
                    {
                        out.push(edge.dependency.clone());
                    }
                }
                out
            };
            #[derive(Clone, Copy, PartialEq)]
            enum Mark {
                Visiting,
                Done,
            }
            let mut marks: HashMap<String, Mark> = HashMap::new();
            let mut cycle: Option<Vec<String>> = None;
            'roots: for root in &seed {
                if marks.contains_key(root) {
                    continue;
                }
                let mut path: Vec<String> = vec![root.clone()];
                let mut stack: Vec<(String, Vec<String>, usize)> =
                    vec![(root.clone(), children(root), 0)];
                marks.insert(root.clone(), Mark::Visiting);
                while let Some((app, kids, idx)) = stack.last_mut() {
                    if *idx >= kids.len() {
                        marks.insert(app.clone(), Mark::Done);
                        stack.pop();
                        path.pop();
                        continue;
                    }
                    let child = kids[*idx].clone();
                    *idx += 1;
                    match marks.get(&child) {
                        Some(Mark::Done) => {}
                        Some(Mark::Visiting) => {
                            let start = path.iter().position(|p| p == &child).unwrap_or(0);
                            let mut found = path[start..].to_vec();
                            found.push(child);
                            cycle = Some(found);
                            break 'roots;
                        }
                        None => {
                            marks.insert(child.clone(), Mark::Visiting);
                            path.push(child.clone());
                            let grandkids = children(&child);
                            stack.push((child, grandkids, 0));
                        }
                    }
                }
            }
            if let Some(cycle) = cycle {
                plan.blockers
                    .push(format!("dependency cycle: {}", cycle.join(" -> ")));
            }
        }
        // Kinds for the ordered apps; plain-dependency pulls
        // that plan_optional never saw are Required.
        let kinds = plan
            .ordered
            .iter()
            .map(|a| {
                (
                    a.app_id.clone(),
                    included
                        .get(a.app_id.as_str())
                        .copied()
                        .unwrap_or(RelationKind::Required),
                )
            })
            .collect();
        let mut skipped = optional.skipped;
        skipped.extend(dropped);
        skipped.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.reason.cmp(&b.reason)));
        skipped.dedup();
        return FullResolutionPlan {
            plan,
            skipped,
            kinds,
        };
    }
    FullResolutionPlan {
        plan: ResolutionPlan {
            blockers: vec!["resolution did not converge".into()],
            ..Default::default()
        },
        skipped: dropped,
        kinds: Vec::new(),
    }
}

// ------------------------------------------------------- uninstall (Leap-22)

/// Caller choices for [`plan_uninstall`]. Both default off:
/// the safe plan removes exactly what was requested and
/// blocks when that would break an installed dependent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UninstallPolicy {
    /// Also remove installed apps that (transitively) require
    /// a requested app, instead of blocking.
    pub cascade_dependents: bool,
    /// Also remove dependencies of the removal set that no
    /// remaining installed app requires (orphans), instead of
    /// only naming them in `kept_orphans`. An orphan may have
    /// been installed deliberately, hence opt-in.
    pub remove_orphans: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UninstallReason {
    Requested,
    /// Installed dependent pulled in by cascade; names the
    /// removed app it requires (the first found, sorted).
    DependentOf(String),
    /// Dependency of the removal set that nothing remaining
    /// requires; names a removed app that required it.
    OrphanedBy(String),
}

impl UninstallReason {
    pub fn label(&self) -> String {
        match self {
            Self::Requested => "requested".into(),
            Self::DependentOf(id) => format!("depends on removed {id}"),
            Self::OrphanedBy(id) => format!("orphaned by removal of {id}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedUninstall {
    pub app_id: String,
    pub version: Version,
    pub reason: UninstallReason,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Removal order: dependents before the apps they
    /// require, deterministic (alphabetical tie-break).
    pub ordered: Vec<PlannedUninstall>,
    pub blockers: Vec<String>,
    /// Recommended/optional relations a remaining app holds
    /// on a removed app: removal proceeds, the loss is named.
    pub warnings: Vec<String>,
    /// Orphaned dependencies kept because `remove_orphans`
    /// was off (sorted).
    pub kept_orphans: Vec<String>,
}

impl UninstallPlan {
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty() && !self.ordered.is_empty()
    }
    pub fn summary(&self) -> String {
        if !self.blockers.is_empty() {
            return format!(
                "cannot uninstall: {} blocker(s); first: {}",
                self.blockers.len(),
                self.blockers[0]
            );
        }
        format!(
            "{} app(s) to remove in order, {} warning(s), {} orphan(s) kept",
            self.ordered.len(),
            self.warnings.len(),
            self.kept_orphans.len()
        )
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        for app in &self.ordered {
            out.push_str(&format!(
                "remove: {} v{} ({})\n",
                app.app_id,
                app.version,
                app.reason.label()
            ));
        }
        for orphan in &self.kept_orphans {
            out.push_str(&format!(
                "kept orphan: {orphan} (nothing remaining requires it; remove explicitly or opt in)\n"
            ));
        }
        for warning in &self.warnings {
            out.push_str(&format!("warning: {warning}\n"));
        }
        for blocker in &self.blockers {
            out.push_str(&format!("blocked: {blocker}\n"));
        }
        out.push_str(&format!("uninstall plan: {}\n", self.summary()));
        out
    }
}

/// Plan removing `requested` from the installed set under the
/// declared relations (signed merged with caller, as for
/// resolution; ranged `Required` counts as a requirement,
/// `Recommended`/`Optional` only warn). Pure: removes
/// nothing. A requested app that is not installed, a
/// duplicate request, an over-large graph, a dependency
/// cycle inside the removal set, and (without cascade) any
/// installed dependent of a removed app are blockers.
pub fn plan_uninstall(
    requested: &[String],
    installed: &[(String, Version)],
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    policy: &UninstallPolicy,
) -> UninstallPlan {
    let mut plan = UninstallPlan::default();
    if requested.is_empty() {
        plan.blockers.push("no apps requested for removal".into());
        return plan;
    }
    if requested.len() > MAX_RESOLVE_APPS || installed.len() > MAX_RESOLVE_APPS {
        plan.blockers.push(format!(
            "over the {MAX_RESOLVE_APPS}-app cap ({} requested, {} installed)",
            requested.len(),
            installed.len()
        ));
        return plan;
    }
    let edges: usize = relations.iter().map(|r| r.depends_on.len()).sum::<usize>() + ranged.len();
    if relations.len() > MAX_RELATIONS || edges > MAX_RELATIONS {
        plan.blockers.push(format!(
            "relation graph over the {MAX_RELATIONS} cap ({edges} edges)"
        ));
        return plan;
    }
    let installed_map: BTreeMap<&str, &Version> =
        installed.iter().map(|(id, v)| (id.as_str(), v)).collect();
    if installed_map.len() != installed.len() {
        plan.blockers
            .push("installed set lists an app twice".into());
        return plan;
    }
    // Required edges among installed apps: app -> requirements.
    let mut requires: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut soft: Vec<(String, String, RelationKind)> = Vec::new();
    for row in relations {
        if !installed_map.contains_key(row.app_id.as_str()) {
            continue;
        }
        for dep in &row.depends_on {
            if installed_map.contains_key(dep.app_id.as_str()) {
                requires
                    .entry(row.app_id.clone())
                    .or_default()
                    .insert(dep.app_id.clone());
            }
        }
    }
    for rel in ranged {
        if !installed_map.contains_key(rel.app_id.as_str())
            || !installed_map.contains_key(rel.dependency.as_str())
        {
            continue;
        }
        if rel.kind == RelationKind::Required {
            requires
                .entry(rel.app_id.clone())
                .or_default()
                .insert(rel.dependency.clone());
        } else {
            soft.push((rel.app_id.clone(), rel.dependency.clone(), rel.kind));
        }
    }
    // Reverse edges: app -> installed dependents.
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (app, deps) in &requires {
        for dep in deps {
            dependents
                .entry(dep.clone())
                .or_default()
                .insert(app.clone());
        }
    }

    let mut removal: BTreeMap<String, UninstallReason> = BTreeMap::new();
    for id in requested {
        if removal.contains_key(id) {
            plan.blockers.push(format!("{id} requested twice"));
        } else if !installed_map.contains_key(id.as_str()) {
            plan.blockers.push(format!("{id} is not installed"));
        } else {
            removal.insert(id.clone(), UninstallReason::Requested);
        }
    }
    if !plan.blockers.is_empty() {
        return plan;
    }

    // Dependents closure over the requested set.
    let mut frontier: Vec<String> = removal.keys().cloned().collect();
    let mut dependent_of: BTreeMap<String, String> = BTreeMap::new();
    while let Some(id) = frontier.pop() {
        if let Some(deps) = dependents.get(&id) {
            for dependent in deps {
                if !removal.contains_key(dependent) && !dependent_of.contains_key(dependent) {
                    dependent_of.insert(dependent.clone(), id.clone());
                    frontier.push(dependent.clone());
                }
            }
        }
    }
    if !dependent_of.is_empty() {
        if policy.cascade_dependents {
            for (dependent, of) in &dependent_of {
                removal.insert(dependent.clone(), UninstallReason::DependentOf(of.clone()));
            }
        } else {
            for (dependent, of) in &dependent_of {
                plan.blockers.push(format!(
                    "installed {dependent} requires {of}; remove {dependent} too or opt in to cascade"
                ));
            }
            return plan;
        }
    }

    // Orphans: requirements of the removal set that no
    // remaining installed app requires. Iterated, because
    // removing an orphan can orphan its own requirements.
    loop {
        let mut orphans: BTreeMap<String, String> = BTreeMap::new();
        for removed in removal.keys() {
            if let Some(deps) = requires.get(removed) {
                for dep in deps {
                    if removal.contains_key(dep) {
                        continue;
                    }
                    let still_needed = dependents
                        .get(dep)
                        .is_some_and(|ds| ds.iter().any(|d| !removal.contains_key(d)));
                    if !still_needed {
                        orphans
                            .entry(dep.clone())
                            .or_insert_with(|| removed.clone());
                    }
                }
            }
        }
        if orphans.is_empty() {
            break;
        }
        if policy.remove_orphans {
            for (orphan, by) in orphans {
                removal.insert(orphan, UninstallReason::OrphanedBy(by));
            }
        } else {
            plan.kept_orphans = orphans.keys().cloned().collect();
            break;
        }
    }

    // Soft relations from remaining apps onto removed apps.
    for (app, dep, kind) in &soft {
        if !removal.contains_key(app) && removal.contains_key(dep) {
            plan.warnings.push(format!(
                "{app} {} {dep}, which is being removed",
                match kind {
                    RelationKind::Recommended => "recommends",
                    RelationKind::Optional => "optionally uses",
                    RelationKind::Required => "requires",
                }
            ));
        }
    }
    plan.warnings.sort();
    plan.warnings.dedup();

    // Removal order: dependents first. Kahn over the removal
    // set with alphabetical tie-break; a cycle blocks.
    let mut ordered: Vec<PlannedUninstall> = Vec::new();
    let mut placed: BTreeSet<String> = BTreeSet::new();
    while placed.len() < removal.len() {
        let next = removal
            .keys()
            .filter(|id| !placed.contains(*id))
            .find(|id| {
                // Ready when every dependent inside the removal
                // set is already placed.
                dependents.get(*id).is_none_or(|ds| {
                    ds.iter()
                        .filter(|d| removal.contains_key(*d))
                        .all(|d| placed.contains(d))
                })
            })
            .cloned();
        let Some(id) = next else {
            let stuck: Vec<&str> = removal
                .keys()
                .filter(|id| !placed.contains(*id))
                .map(String::as_str)
                .collect();
            plan.blockers.push(format!(
                "dependency cycle among installed apps: {}",
                stuck.join(", ")
            ));
            return plan;
        };
        placed.insert(id.clone());
        ordered.push(PlannedUninstall {
            version: installed_map[id.as_str()].clone(),
            reason: removal[&id].clone(),
            app_id: id,
        });
    }
    plan.ordered = ordered;
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn entry(id: &str, version: &str, size: u64) -> ManifestEntry {
        ManifestEntry {
            app_id: id.into(),
            version: v(version),
            size_bytes: size,
            sha256_hex: "a".repeat(64),
            url: format!("https://example.invalid/{id}"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn rel(id: &str, deps: &[(&str, Option<&str>)], conflicts: &[&str]) -> AppRelations {
        AppRelations {
            app_id: id.into(),
            depends_on: deps
                .iter()
                .map(|(d, min)| Dependency {
                    app_id: d.to_string(),
                    min_version: min.map(v),
                })
                .collect(),
            conflicts_with: conflicts.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn leap2_chain_and_diamond_order_dependencies_first() {
        let relations = vec![
            rel("app", &[("lib", Some("2.0.0")), ("util", None)], &[]),
            rel("lib", &[("core", None)], &[]),
            rel("util", &[("core", None)], &[]),
        ];
        let offered = vec![
            entry("app", "1.0.0", 100),
            entry("lib", "2.1.0", 200),
            entry("util", "1.0.0", 50),
            entry("core", "3.0.0", 10),
        ];
        let plan = resolve_install(&["app".into()], &relations, &offered, &[]);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["core", "lib", "util", "app"]);
        assert_eq!(plan.total_download_bytes, 360);
        assert!(plan.total_peak_bytes > plan.total_download_bytes);
        assert!(plan.space_verdict(Some(u64::MAX)).needed() == plan.total_peak_bytes);
        assert!(plan.space_verdict(Some(0)).blocks());
        assert!(matches!(
            plan.space_verdict(None),
            SpaceVerdict::Unknown { .. }
        ));
    }

    #[test]
    fn leap2_cycle_missing_and_minimum_block() {
        let relations = vec![rel("a", &[("b", None)], &[]), rel("b", &[("a", None)], &[])];
        let offered = vec![entry("a", "1.0.0", 1), entry("b", "1.0.0", 1)];
        let plan = resolve_install(&["a".into()], &relations, &offered, &[]);
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers.iter().any(|b| b.contains("cycle")),
            "{:?}",
            plan.blockers
        );

        let relations = vec![rel("app", &[("ghost", Some("1.0.0"))], &[])];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &[entry("app", "1.0.0", 1)],
            &[],
        );
        assert!(plan.blockers.iter().any(|b| b.contains("ghost")));

        let relations = vec![rel("app", &[("lib", Some("2.0.0"))], &[])];
        let offered = vec![entry("app", "1.0.0", 1), entry("lib", "1.9.0", 1)];
        let plan = resolve_install(&["app".into()], &relations, &offered, &[]);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("below the required minimum")));
    }

    #[test]
    fn leap2_conflicts_revoked_and_satisfied_dependency() {
        // Conflict with an installed app blocks; never auto-removes.
        let relations = vec![rel("app", &[], &["old"])];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &[entry("app", "1.0.0", 1)],
            &[("old".into(), v("1.0.0"))],
        );
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("conflicts with installed")));

        // Satisfied dependency is not force-updated.
        let relations = vec![rel("app", &[("lib", Some("2.0.0"))], &[])];
        let offered = vec![entry("app", "1.0.0", 10), entry("lib", "3.0.0", 999)];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &offered,
            &[("lib".into(), v("2.5.0"))],
        );
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        assert_eq!(plan.ordered[0].action, ResolveAction::AlreadySatisfied);
        assert_eq!(plan.total_download_bytes, 10);

        // Requested downgrade/reinstall blocks.
        let plan = resolve_install(
            &["app".into()],
            &[],
            &[entry("app", "1.0.0", 1)],
            &[("app".into(), v("1.0.0"))],
        );
        assert!(plan.blockers.iter().any(|b| b.contains("no downgrade")));

        // Revoked offered version blocks.
        let mut e = entry("app", "1.0.0", 1);
        e.revoked.push(crate::RevokedVersion {
            version: v("1.0.0"),
            reason: "bad build".into(),
        });
        let plan = resolve_install(&["app".into()], &[], &[e], &[]);
        assert!(plan.blockers.iter().any(|b| b.contains("revoked")));
    }

    #[test]
    fn leap2_bounds_and_duplicates_refused() {
        let plan = resolve_install(&[], &[], &[], &[]);
        assert!(!plan.can_proceed());
        let dup = vec![entry("app", "1.0.0", 1), entry("app", "2.0.0", 1)];
        let plan = resolve_install(&["app".into()], &[], &dup, &[]);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("duplicate offered")));
        let many: Vec<String> = (0..=MAX_RESOLVE_APPS).map(|i| format!("app{i}")).collect();
        let plan = resolve_install(&many, &[], &[], &[]);
        assert!(plan.blockers.iter().any(|b| b.contains("too large")));
        let self_dep = vec![rel("app", &[("app", None)], &[])];
        let plan = resolve_install(&["app".into()], &self_dep, &[entry("app", "1.0.0", 1)], &[]);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("depends on itself")));
    }

    #[test]
    fn leap8_signed_relations_extract_merge_and_gate_install() {
        // Extraction: only entries carrying signed lines get a
        // row, in manifest order.
        let mut app = entry("app", "1.0.0", 100);
        app.depends_on = vec![Dependency {
            app_id: "lib".into(),
            min_version: Some(v("2.0.0")),
        }];
        app.conflicts_with = vec!["legacy".into()];
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![app.clone(), entry("lib", "2.1.0", 50)],
        };
        let signed = relations_from_manifest(&manifest);
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].app_id, "app");
        assert_eq!(signed[0].depends_on[0].min_version, Some(v("2.0.0")));

        // Merge: caller additions union in, a caller minimum
        // below the signed one never weakens it, a higher one
        // tightens, and signed conflicts survive a caller row
        // that omits them.
        let caller = vec![
            rel("app", &[("lib", Some("1.0.0")), ("util", None)], &[]),
            rel("util", &[("core", None)], &[]),
        ];
        let merged = merge_relations(&signed, &caller);
        let app_row = merged.iter().find(|r| r.app_id == "app").unwrap();
        assert_eq!(app_row.depends_on.len(), 2);
        assert_eq!(
            app_row
                .depends_on
                .iter()
                .find(|d| d.app_id == "lib")
                .unwrap()
                .min_version,
            Some(v("2.0.0")),
            "signed minimum is not weakened by the caller"
        );
        assert_eq!(app_row.conflicts_with, vec!["legacy".to_string()]);
        let tightened = merge_relations(&signed, &[rel("app", &[("lib", Some("2.5.0"))], &[])]);
        assert_eq!(
            tightened[0].depends_on[0].min_version,
            Some(v("2.5.0")),
            "caller may tighten"
        );
        // The merged graph resolves dependencies first.
        let offered = vec![
            entry("app", "1.0.0", 100),
            entry("lib", "2.1.0", 50),
            entry("util", "1.0.0", 10),
            entry("core", "1.0.0", 10),
        ];
        let plan = resolve_install(&["app".into()], &merged, &offered, &[]);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids.last(), Some(&"app"));
        assert!(ids.iter().position(|i| *i == "lib") < ids.iter().position(|i| *i == "app"));

        // Single-app install gate: missing dependency, too-old
        // dependency, and installed conflict each block with a
        // named reason; satisfied set is clear.
        let blockers = signed_install_blockers(&app, &[]);
        assert_eq!(blockers.len(), 1);
        assert!(blockers[0].contains("requires lib v2.0.0"), "{blockers:?}");
        let blockers = signed_install_blockers(&app, &[("lib".into(), v("1.9.0"))]);
        assert!(
            blockers[0].contains("but v1.9.0 is installed"),
            "{blockers:?}"
        );
        let blockers = signed_install_blockers(
            &app,
            &[("lib".into(), v("2.0.0")), ("legacy".into(), v("0.9.0"))],
        );
        assert_eq!(blockers.len(), 1);
        assert!(blockers[0].contains("conflicts with installed legacy"));
        assert!(signed_install_blockers(&app, &[("lib".into(), v("2.1.0"))]).is_empty());
        // No signed relations = never blocked by this gate.
        assert!(signed_install_blockers(&entry("plain", "1.0.0", 1), &[]).is_empty());
    }
    fn ranged(app: &str, dep: &str, kind: RelationKind, range: &str) -> RangedRelation {
        RangedRelation {
            app_id: app.into(),
            dependency: dep.into(),
            kind,
            range: range.into(),
        }
    }

    #[test]
    fn leap20_required_range_pulls_and_blocks_outside_range() {
        let offered = vec![entry("app", "1.0.0", 100), entry("lib", "1.5.0", 50)];
        let rels = vec![ranged("app", "lib", RelationKind::Required, "^1.0.0")];
        let full = resolve_install_full(
            &["app".into()],
            &[],
            &rels,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        let ids: Vec<&str> = full
            .plan
            .ordered
            .iter()
            .map(|a| a.app_id.as_str())
            .collect();
        assert_eq!(ids, ["lib", "app"]);
        assert_eq!(full.plan.total_download_bytes, 150);

        // Offered lib outside the required range blocks, named.
        let offered = vec![entry("app", "1.0.0", 100), entry("lib", "2.0.0", 50)];
        let full = resolve_install_full(
            &["app".into()],
            &[],
            &rels,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(!full.can_proceed());
        assert!(
            full.plan.blockers.iter().any(|b| b.contains("lib")),
            "{:?}",
            full.plan.blockers
        );

        // Installed lib inside the range satisfies; installed
        // outside with an in-range offer updates into range.
        let full = resolve_install_full(
            &["app".into()],
            &[],
            &rels,
            &offered,
            &[("lib".into(), v("1.2.0"))],
            &OptionalPolicy::new(),
        );
        // Offered 2.0.0 is outside ^1; installed 1.2.0 is in
        // range and must not be force-updated out of it.
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        let lib = full
            .plan
            .ordered
            .iter()
            .find(|a| a.app_id == "lib")
            .unwrap();
        assert_eq!(lib.action, ResolveAction::AlreadySatisfied);
        assert_eq!(lib.version, v("1.2.0"));
    }

    #[test]
    fn leap20_recommended_and_optional_discipline() {
        let offered = vec![
            entry("app", "1.0.0", 100),
            entry("spell", "1.0.0", 10),
            entry("themes", "1.0.0", 20),
            entry("broken", "1.0.0", 5),
        ];
        // broken's own plain dependency is missing: as a
        // recommended inclusion it drops with a reason instead
        // of blocking app.
        let relations = vec![rel("broken", &[("ghost", None)], &[])];
        let rels = vec![
            ranged("app", "spell", RelationKind::Recommended, "*"),
            ranged("app", "themes", RelationKind::Optional, "*"),
            ranged("app", "broken", RelationKind::Recommended, "*"),
        ];
        let full = resolve_install_full(
            &["app".into()],
            &relations,
            &rels,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        let ids: Vec<&str> = full
            .plan
            .ordered
            .iter()
            .map(|a| a.app_id.as_str())
            .collect();
        assert!(ids.contains(&"spell") && ids.contains(&"app"));
        assert!(!ids.contains(&"themes") && !ids.contains(&"broken"));
        assert!(full.skipped.iter().any(|s| s.app_id == "themes"));
        assert!(full
            .skipped
            .iter()
            .any(|s| s.app_id == "broken" && s.reason.contains("ghost")));
        // Opt-in pulls themes; budget drops it again.
        let mut policy = OptionalPolicy::new();
        policy.opt_in.insert("themes".into());
        let full = resolve_install_full(&["app".into()], &relations, &rels, &offered, &[], &policy);
        assert!(full.plan.ordered.iter().any(|a| a.app_id == "themes"));
        policy.max_download_bytes = Some(115);
        let full = resolve_install_full(&["app".into()], &relations, &rels, &offered, &[], &policy);
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        assert!(!full.plan.ordered.iter().any(|a| a.app_id == "themes"));
        assert!(full.plan.ordered.iter().any(|a| a.app_id == "spell"));
        // Recommended disabled: spell skipped, app still plans.
        let mut policy = OptionalPolicy::new();
        policy.include_recommended = false;
        let full = resolve_install_full(&["app".into()], &relations, &rels, &offered, &[], &policy);
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        assert!(!full.plan.ordered.iter().any(|a| a.app_id == "spell"));
    }

    #[test]
    fn leap20_merge_ranged_never_drops_signed() {
        let signed = vec![ranged("app", "lib", RelationKind::Required, "^1.0.0")];
        let caller = vec![
            ranged("app", "lib", RelationKind::Optional, "*"),
            ranged("app", "lib", RelationKind::Required, "^1.0.0"),
        ];
        let merged = merge_ranged_relations(&signed, &caller);
        assert_eq!(merged.len(), 2);
        assert!(merged.contains(&signed[0]));
    }

    fn inst(ids: &[&str]) -> Vec<(String, Version)> {
        ids.iter()
            .map(|id| (id.to_string(), Version::parse("1.0.0").unwrap()))
            .collect()
    }
    fn urel(app: &str, deps: &[&str]) -> AppRelations {
        AppRelations {
            app_id: app.into(),
            depends_on: deps
                .iter()
                .map(|d| Dependency {
                    app_id: d.to_string(),
                    min_version: None,
                })
                .collect(),
            conflicts_with: Vec::new(),
        }
    }

    #[test]
    fn uninstall_blocks_on_dependents_and_cascades_in_order() {
        // app -> lib -> runtime; tool -> lib
        let installed = inst(&["app", "lib", "runtime", "tool"]);
        let relations = vec![
            urel("app", &["lib"]),
            urel("lib", &["runtime"]),
            urel("tool", &["lib"]),
        ];
        let plan = plan_uninstall(
            &["lib".into()],
            &installed,
            &relations,
            &[],
            &UninstallPolicy::default(),
        );
        assert!(!plan.can_proceed());
        assert_eq!(plan.blockers.len(), 2, "{:?}", plan.blockers);
        // Cascade: dependents first, lib last; runtime orphan kept.
        let policy = UninstallPolicy {
            cascade_dependents: true,
            remove_orphans: false,
        };
        let plan = plan_uninstall(&["lib".into()], &installed, &relations, &[], &policy);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["app", "tool", "lib"]);
        assert_eq!(plan.kept_orphans, vec!["runtime"]);
        // Orphan removal iterates: runtime goes too, after lib.
        let policy = UninstallPolicy {
            cascade_dependents: true,
            remove_orphans: true,
        };
        let plan = plan_uninstall(&["lib".into()], &installed, &relations, &[], &policy);
        let ids: Vec<&str> = plan.ordered.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["app", "tool", "lib", "runtime"]);
        assert!(matches!(
            plan.ordered[3].reason,
            UninstallReason::OrphanedBy(ref by) if by == "lib"
        ));
    }

    #[test]
    fn uninstall_orphan_kept_when_still_needed_and_soft_relations_warn() {
        let installed = inst(&["app", "lib", "other", "fan"]);
        let relations = vec![urel("app", &["lib"]), urel("other", &["lib"])];
        let ranged = vec![
            RangedRelation {
                app_id: "fan".into(),
                dependency: "app".into(),
                kind: RelationKind::Recommended,
                range: "*".into(),
            },
            RangedRelation {
                app_id: "other".into(),
                dependency: "app".into(),
                kind: RelationKind::Required,
                range: "*".into(),
            },
        ];
        // other requires app (ranged required): blocks.
        let plan = plan_uninstall(
            &["app".into()],
            &installed,
            &relations,
            &ranged,
            &UninstallPolicy::default(),
        );
        assert!(!plan.can_proceed(), "{:?}", plan.blockers);
        // Cascade removes other too; lib still needed by nobody
        // after app+other go, so it orphans; fan warns.
        let policy = UninstallPolicy {
            cascade_dependents: true,
            remove_orphans: false,
        };
        let plan = plan_uninstall(&["app".into()], &installed, &relations, &ranged, &policy);
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        assert_eq!(plan.kept_orphans, vec!["lib"]);
        assert_eq!(plan.warnings.len(), 1);
        assert!(
            plan.warnings[0].contains("fan recommends app"),
            "{:?}",
            plan.warnings
        );
    }

    #[test]
    fn uninstall_refusals() {
        let installed = inst(&["a", "b"]);
        let relations = vec![urel("a", &["b"]), urel("b", &["a"])];
        // Cycle inside removal set blocks.
        let plan = plan_uninstall(
            &["a".into(), "b".into()],
            &installed,
            &relations,
            &[],
            &UninstallPolicy::default(),
        );
        assert!(!plan.can_proceed());
        assert!(plan.blockers[0].contains("cycle"), "{:?}", plan.blockers);
        // Not installed / duplicate / empty.
        assert!(!plan_uninstall(
            &["ghost".into()],
            &installed,
            &[],
            &[],
            &UninstallPolicy::default()
        )
        .can_proceed());
        assert!(!plan_uninstall(
            &["a".into(), "a".into()],
            &installed,
            &[],
            &[],
            &UninstallPolicy::default()
        )
        .can_proceed());
        assert!(
            !plan_uninstall(&[], &installed, &[], &[], &UninstallPolicy::default()).can_proceed()
        );
    }

    // ---- #823: resolver vs brute-force model -------------------
    //
    // Generated catalogs (seeded xorshift, no network/clock):
    // each app has at most one offered build (the manifest
    // shape) and at most one installed build, so a version
    // assignment picks, per closure app, the installed build
    // or the offered build. Relations are per-app (not
    // per-version), so the required closure is fixed by the
    // requested set; brute force enumerates every candidate
    // assignment over that closure and checks plain minimums,
    // required ranges (including an empty range admitting no
    // version), conflicts (either direction, including
    // against installed apps outside the closure and
    // self-conflicts), self-dependencies, revocation of the
    // offered and/or installed build, the no-downgrade rule,
    // the requested-app rule (a request
    // must install/update: offered newer than installed, or
    // offered with nothing installed), and acyclicity (a
    // dependency cycle has no dependencies-first order).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.below(100) < pct
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len() as u64) as usize]
        }
    }

    #[test]
    fn issue823_resolver_matches_brute_force_on_generated_catalogs() {
        const VERSIONS: [&str; 6] = ["0.9.0", "1.0.0", "1.5.0", "2.0.0-beta.1", "2.0.0", "2.5.0"];
        const RANGES: [&str; 9] = [
            "*",
            ">=1.0.0 <2.0.0",
            ">=1.5.0",
            "<2.0.0",
            ">=2.0.0-beta.1 <2.0.0",
            ">=1.0.0 <1.5.0",
            "=1.5.0",
            "^1.0.0",
            // Admits no version at all: brute force must call
            // every catalog carrying it unsatisfiable.
            ">=2.0.0 <1.0.0",
        ];
        let mut rng = Rng(0x8230_2026_1221);
        let (mut sat, mut unsat, mut cycles, mut conflicts, mut prerelease_sat) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        let (mut revoked_installed_cases, mut self_edge_cases) = (0usize, 0usize);
        for case in 0..400usize {
            let n = 2 + rng.below(4) as usize; // 2..=5 apps
            let ids: Vec<String> = (0..n).map(|i| format!("app{i}")).collect();
            // Offered / installed facts per app.
            let mut offered: Vec<ManifestEntry> = Vec::new();
            let mut offered_v: Vec<Option<Version>> = vec![None; n];
            // Versions the offered entry's revocation list
            // names (the only revocation facts the resolver
            // can know; no offered entry = no known revocation).
            let mut revoked: Vec<Vec<Version>> = vec![Vec::new(); n];
            let mut installed: Vec<(String, Version)> = Vec::new();
            let mut installed_v: Vec<Option<Version>> = vec![None; n];
            for i in 0..n {
                if rng.chance(85) {
                    let version = *rng.pick(&VERSIONS);
                    let mut e = entry(&ids[i], version, 10);
                    if rng.chance(8) {
                        revoked[i].push(v(version));
                        e.revoked.push(crate::RevokedVersion {
                            version: v(version),
                            reason: "bad build".into(),
                        });
                    }
                    offered_v[i] = Some(v(version));
                    offered.push(e);
                }
                if rng.chance(45) {
                    let version = *rng.pick(&VERSIONS);
                    installed_v[i] = Some(v(version));
                    installed.push((ids[i].clone(), v(version)));
                    // The installed build itself may be the
                    // revoked one (known via the offered
                    // entry): it must not count as satisfying,
                    // and an offered build equal to it is
                    // revoked too. The model below excludes
                    // both candidates.
                    if offered_v[i].is_some() && rng.chance(12) {
                        if !revoked[i].contains(&v(version)) {
                            revoked[i].push(v(version));
                        }
                        if let Some(e) = offered.iter_mut().find(|e| e.app_id == ids[i]) {
                            if !e.revoked.iter().any(|r| r.version == v(version)) {
                                e.revoked.push(crate::RevokedVersion {
                                    version: v(version),
                                    reason: "bad build".into(),
                                });
                            }
                        }
                    }
                }
            }
            if (0..n).any(|i| {
                installed_v[i]
                    .as_ref()
                    .is_some_and(|have| revoked[i].contains(have))
            }) {
                revoked_installed_cases += 1;
            }
            // Relations: plain deps, required ranges, conflicts.
            let mut relations: Vec<AppRelations> = Vec::new();
            let mut ranged_rels: Vec<RangedRelation> = Vec::new();
            // edges[i] = required targets of i (plain or ranged).
            let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
            let mut mins: Vec<(usize, usize, Option<Version>)> = Vec::new();
            let mut ranges: Vec<(usize, usize, String)> = Vec::new();
            let mut conflict_pairs: Vec<(usize, usize)> = Vec::new();
            for i in 0..n {
                let mut row = AppRelations {
                    app_id: ids[i].clone(),
                    depends_on: Vec::new(),
                    conflicts_with: Vec::new(),
                };
                for j in 0..n {
                    // Self-relations are generated too (rarer):
                    // a plain/ranged self-dependency is a cycle
                    // with no install order, a self-conflict
                    // clashes with itself.
                    let self_edge = i == j;
                    if rng.chance(if self_edge { 4 } else { 18 }) {
                        let min = if rng.chance(50) {
                            Some(v(rng.pick(&VERSIONS)))
                        } else {
                            None
                        };
                        row.depends_on.push(Dependency {
                            app_id: ids[j].clone(),
                            min_version: min.clone(),
                        });
                        mins.push((i, j, min));
                        if !edges[i].contains(&j) {
                            edges[i].push(j);
                        }
                    }
                    if rng.chance(if self_edge { 4 } else { 18 }) {
                        let range = rng.pick(&RANGES).to_string();
                        ranged_rels.push(ranged(&ids[i], &ids[j], RelationKind::Required, &range));
                        ranges.push((i, j, range));
                        if !edges[i].contains(&j) {
                            edges[i].push(j);
                        }
                    }
                    if rng.chance(if self_edge { 3 } else { 7 }) {
                        row.conflicts_with.push(ids[j].clone());
                        conflict_pairs.push((i, j));
                    }
                }
                relations.push(row);
            }
            if mins.iter().any(|&(i, j, _)| i == j)
                || ranges.iter().any(|&(i, j, _)| i == j)
                || conflict_pairs.iter().any(|&(i, j)| i == j)
            {
                self_edge_cases += 1;
            }
            // Signed entries carry the same conflicts, as a real
            // manifest would.
            for e in &mut offered {
                let i = ids.iter().position(|id| id == &e.app_id).unwrap();
                e.conflicts_with = relations[i].conflicts_with.clone();
                e.depends_on = relations[i].depends_on.clone();
            }
            let mut requested_idx = vec![rng.below(n as u64) as usize];
            if rng.chance(35) {
                let second = rng.below(n as u64) as usize;
                if second != requested_idx[0] {
                    requested_idx.push(second);
                }
            }
            let requested: Vec<String> = requested_idx.iter().map(|&i| ids[i].clone()).collect();

            // Brute force over the required closure.
            let mut closure: Vec<usize> = Vec::new();
            let mut stack = requested_idx.clone();
            while let Some(i) = stack.pop() {
                if !closure.contains(&i) {
                    closure.push(i);
                    stack.extend(edges[i].iter().copied());
                }
            }
            closure.sort_unstable();
            // Cycle in the closure?
            fn reaches(
                edges: &[Vec<usize>],
                from: usize,
                to: usize,
                seen: &mut Vec<usize>,
            ) -> bool {
                if from == to {
                    return true;
                }
                if seen.contains(&from) {
                    return false;
                }
                seen.push(from);
                edges[from]
                    .iter()
                    .any(|&next| reaches(edges, next, to, seen))
            }
            let has_cycle = closure.iter().any(|&i| {
                edges[i]
                    .iter()
                    .any(|&j| reaches(&edges, j, i, &mut Vec::new()))
            });
            let clashing: Vec<(usize, usize)> = conflict_pairs
                .iter()
                .copied()
                .filter(|&(i, j)| {
                    (closure.contains(&i) && closure.contains(&j))
                        || (closure.contains(&i)
                            && !closure.contains(&j)
                            && installed_v[j].is_some())
                        || (closure.contains(&j)
                            && !closure.contains(&i)
                            && installed_v[i].is_some())
                })
                .collect();
            let candidates = |i: usize| -> Vec<Version> {
                let mut out = Vec::new();
                if requested_idx.contains(&i) {
                    if let Some(offer) = &offered_v[i] {
                        if !revoked[i].contains(offer)
                            && installed_v[i].as_ref().is_none_or(|have| offer > have)
                        {
                            out.push(offer.clone());
                        }
                    }
                } else {
                    // A known-revoked installed build is never
                    // a satisfying candidate.
                    if let Some(have) = &installed_v[i] {
                        if !revoked[i].contains(have) {
                            out.push(have.clone());
                        }
                    }
                    if let Some(offer) = &offered_v[i] {
                        if !revoked[i].contains(offer)
                            && installed_v[i].as_ref().is_none_or(|have| offer > have)
                        {
                            out.push(offer.clone());
                        }
                    }
                }
                out
            };
            let mut brute_sat = false;
            let mut brute_prerelease = false;
            if !has_cycle && clashing.is_empty() {
                // Enumerate the candidate product.
                let cand: Vec<Vec<Version>> = closure.iter().map(|&i| candidates(i)).collect();
                let total: usize = cand.iter().map(|c| c.len()).product();
                'assignments: for mask in 0..total {
                    let mut rest = mask;
                    let mut chosen: Vec<Option<Version>> = vec![None; n];
                    for (pos, &i) in closure.iter().enumerate() {
                        let pick = rest % cand[pos].len().max(1);
                        rest /= cand[pos].len().max(1);
                        chosen[i] = cand[pos].get(pick).cloned();
                    }
                    if chosen
                        .iter()
                        .enumerate()
                        .any(|(i, c)| closure.contains(&i) && c.is_none())
                    {
                        continue;
                    }
                    for &(i, j, ref min) in &mins {
                        if closure.contains(&i) {
                            if let Some(min) = min {
                                if chosen[j].as_ref().is_none_or(|got| got < min) {
                                    continue 'assignments;
                                }
                            }
                        }
                    }
                    for &(i, j, ref range) in &ranges {
                        if closure.contains(&i) {
                            let parsed = VersionRange::parse(range).unwrap();
                            if chosen[j].as_ref().is_none_or(|got| !parsed.matches(got)) {
                                continue 'assignments;
                            }
                        }
                    }
                    brute_sat = true;
                    brute_prerelease = closure.iter().any(|&i| {
                        chosen[i]
                            .as_ref()
                            .is_some_and(|got| !got.prerelease.is_empty())
                    });
                    break;
                }
            }

            let full = resolve_install_full(
                &requested,
                &relations,
                &ranged_rels,
                &offered,
                &installed,
                &OptionalPolicy::new(),
            );
            let dump = format!(
                "case {case}: requested={requested:?} offered={offered_v:?} \
                 revoked={revoked:?} installed={installed_v:?} mins={mins:?} \
                 ranges={ranges:?} conflicts={conflict_pairs:?} \
                 closure={closure:?} cycle={has_cycle} clashing={clashing:?}"
            );
            assert_eq!(
                full.can_proceed(),
                brute_sat,
                "{dump}\nblockers={:?} ordered={:?}",
                full.plan.blockers,
                full.plan.ordered
            );
            if brute_sat {
                sat += 1;
                if brute_prerelease {
                    prerelease_sat += 1;
                }
                // Chosen set is exactly the closure and every
                // range/minimum holds for the chosen versions.
                let mut got: Vec<&str> = full
                    .plan
                    .ordered
                    .iter()
                    .map(|a| a.app_id.as_str())
                    .collect();
                got.sort_unstable();
                let want: Vec<&str> = closure.iter().map(|&i| ids[i].as_str()).collect();
                assert_eq!(got, want, "{dump}");
                let chosen = |id: &str| {
                    &full
                        .plan
                        .ordered
                        .iter()
                        .find(|a| a.app_id == id)
                        .unwrap()
                        .version
                };
                for &(i, j, ref min) in &mins {
                    if closure.contains(&i) {
                        if let Some(min) = min {
                            assert!(chosen(&ids[j]) >= min, "{dump}");
                        }
                    }
                }
                for &(i, j, ref range) in &ranges {
                    if closure.contains(&i) {
                        assert!(
                            VersionRange::parse(range).unwrap().matches(chosen(&ids[j])),
                            "{dump}"
                        );
                    }
                }
                // Dependencies before dependents.
                let pos = |id: &str| {
                    full.plan
                        .ordered
                        .iter()
                        .position(|a| a.app_id == id)
                        .unwrap()
                };
                for &i in &closure {
                    for &j in &edges[i] {
                        assert!(pos(&ids[j]) < pos(&ids[i]), "{dump}");
                    }
                }
                assert_eq!(
                    full.plan.total_download_bytes,
                    full.plan
                        .ordered
                        .iter()
                        .map(|a| a.download_bytes)
                        .sum::<u64>(),
                    "{dump}"
                );
            } else {
                unsat += 1;
                assert!(!full.plan.blockers.is_empty(), "{dump}");
                if has_cycle {
                    cycles += 1;
                    // A self-dependency is named as such; any
                    // longer cycle is named as a cycle. Either
                    // way a cycle member is named, and blocker
                    // output stays bounded (one cycle report,
                    // not one per back edge).
                    assert!(
                        full.plan
                            .blockers
                            .iter()
                            .any(|b| b.contains("cycle") || b.contains("itself")),
                        "{dump}\nblockers={:?}",
                        full.plan.blockers
                    );
                    assert!(
                        full.plan
                            .blockers
                            .iter()
                            .filter(|b| b.starts_with("dependency cycle:"))
                            .count()
                            <= 1,
                        "{dump}\nblockers={:?}",
                        full.plan.blockers
                    );
                }
                if !clashing.is_empty() {
                    conflicts += 1;
                    assert!(
                        clashing.iter().any(|&(i, j)| full
                            .plan
                            .blockers
                            .iter()
                            .any(|b| b.contains(&ids[i]) && b.contains(&ids[j]))),
                        "{dump}\nblockers={:?}",
                        full.plan.blockers
                    );
                }
            }
        }
        // The sweep must actually exercise each shape, or it
        // proves nothing.
        assert!(sat >= 40, "only {sat} satisfiable catalogs");
        assert!(unsat >= 100, "only {unsat} unsatisfiable catalogs");
        assert!(cycles >= 5, "only {cycles} cyclic catalogs");
        assert!(conflicts >= 5, "only {conflicts} clashing catalogs");
        assert!(prerelease_sat >= 1, "no prerelease satisfier exercised");
        assert!(
            revoked_installed_cases >= 5,
            "only {revoked_installed_cases} revoked-installed catalogs"
        );
        assert!(
            self_edge_cases >= 5,
            "only {self_edge_cases} self-edge catalogs"
        );
    }

    #[test]
    fn issue823_two_ranges_can_force_an_update_past_the_installed_build() {
        // app wants lib in [1,2), tool wants lib >= 1.5: the
        // installed 1.0.0 satisfies the first range only, the
        // offered 1.7.0 satisfies both. Whichever parent is
        // visited first, the resolver must update lib, not
        // block on the installed build it pinned first.
        for requested in [
            vec!["app".to_string(), "tool".to_string()],
            vec!["tool".to_string(), "app".to_string()],
        ] {
            let offered = vec![
                entry("app", "1.0.0", 10),
                entry("tool", "1.0.0", 10),
                entry("lib", "1.7.0", 10),
            ];
            let ranged = vec![
                ranged("app", "lib", RelationKind::Required, ">=1.0.0 <2.0.0"),
                ranged("tool", "lib", RelationKind::Required, ">=1.5.0"),
            ];
            let full = resolve_install_full(
                &requested,
                &[],
                &ranged,
                &offered,
                &[("lib".into(), v("1.0.0"))],
                &OptionalPolicy::new(),
            );
            assert!(
                full.can_proceed(),
                "{requested:?}: {:?}",
                full.plan.blockers
            );
            let lib = full
                .plan
                .ordered
                .iter()
                .find(|a| a.app_id == "lib")
                .unwrap();
            assert_eq!(lib.version, v("1.7.0"));
            assert_eq!(lib.action, ResolveAction::Update);
        }
        // Prerelease-only satisfier: only the offered beta is
        // inside the range; the installed release is not.
        let offered = vec![entry("app", "1.0.0", 10), entry("lib", "2.0.0-beta.1", 10)];
        let ranged = vec![ranged(
            "app",
            "lib",
            RelationKind::Required,
            ">=2.0.0-beta.1 <2.0.0",
        )];
        let full = resolve_install_full(
            &["app".into()],
            &[],
            &ranged,
            &offered,
            &[("lib".into(), v("1.5.0"))],
            &OptionalPolicy::new(),
        );
        assert!(full.can_proceed(), "{:?}", full.plan.blockers);
        assert_eq!(
            full.plan
                .ordered
                .iter()
                .find(|a| a.app_id == "lib")
                .unwrap()
                .version,
            v("2.0.0-beta.1")
        );
    }

    #[test]
    fn issue823_conflict_declared_only_by_installed_app_blocks_and_names_both() {
        // The installed app declares the conflict; the requested
        // app does not, and the installed app has no offered
        // entry to carry the declaration either. Conflicts are
        // symmetric: this must block, naming both packages.
        let relations = vec![rel("legacy", &[], &["app"])];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &[entry("app", "1.0.0", 10)],
            &[("legacy".into(), v("1.0.0"))],
        );
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("app") && b.contains("legacy")),
            "{:?}",
            plan.blockers
        );
        let full = resolve_install_full(
            &["app".into()],
            &relations,
            &[],
            &[entry("app", "1.0.0", 10)],
            &[("legacy".into(), v("1.0.0"))],
            &OptionalPolicy::new(),
        );
        assert!(!full.can_proceed());
        assert!(
            full.plan
                .blockers
                .iter()
                .any(|b| b.contains("app") && b.contains("legacy")),
            "{:?}",
            full.plan.blockers
        );
    }

    #[test]
    fn issue823_revoked_offer_does_not_block_a_satisfied_dependency() {
        // lib is installed at a satisfying version; the offered
        // lib build being revoked must not block app, because
        // nothing would download lib. (Requesting lib itself
        // still blocks: that would install the revoked build.)
        let mut lib = entry("lib", "2.0.0", 10);
        lib.revoked.push(crate::RevokedVersion {
            version: v("2.0.0"),
            reason: "bad build".into(),
        });
        let relations = vec![rel("app", &[("lib", Some("1.0.0"))], &[])];
        let offered = vec![entry("app", "1.0.0", 10), lib];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &offered,
            &[("lib".into(), v("1.5.0"))],
        );
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        assert_eq!(plan.ordered[0].action, ResolveAction::AlreadySatisfied);
        let plan = resolve_install(
            &["lib".into()],
            &[],
            &offered,
            &[("lib".into(), v("1.5.0"))],
        );
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers.iter().any(|b| b.contains("revoked")),
            "{:?}",
            plan.blockers
        );
    }

    #[test]
    fn issue823_duplicate_installed_records_refused() {
        // Two installed records for one app are inconsistent
        // facts, not last-wins (plan_optional already refuses;
        // the batch resolver must too).
        let plan = resolve_install(
            &["app".into()],
            &[rel("app", &[("lib", Some("2.0.0"))], &[])],
            &[entry("app", "1.0.0", 10), entry("lib", "2.5.0", 10)],
            &[("lib".into(), v("1.0.0")), ("lib".into(), v("2.5.0"))],
        );
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("duplicate installed")),
            "{:?}",
            plan.blockers
        );
    }

    #[test]
    fn issue823_unrelated_self_relations_do_not_block_and_clash_is_named() {
        // A self-dependency/self-conflict declared by an app
        // outside the required closure (and not installed) is
        // not this request's problem.
        let relations = vec![
            rel("other", &[("other", None)], &["other"]),
            rel("app", &[], &[]),
        ];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &[entry("app", "1.0.0", 10), entry("other", "1.0.0", 10)],
            &[],
        );
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        // A conflict between two required apps is named even
        // when one of them cannot be included at all (here:
        // its only offered build is revoked and out of the
        // required range), so it never reaches the batch
        // resolver's plain closure.
        let mut lib = entry("lib", "2.5.0", 10);
        lib.revoked.push(crate::RevokedVersion {
            version: v("2.5.0"),
            reason: "bad build".into(),
        });
        let relations = vec![rel("app", &[], &["lib"])];
        let ranged = vec![ranged("app", "lib", RelationKind::Required, "=1.5.0")];
        let full = resolve_install_full(
            &["app".into()],
            &relations,
            &ranged,
            &[entry("app", "1.0.0", 10), lib],
            &[],
            &OptionalPolicy::new(),
        );
        assert!(!full.can_proceed());
        assert!(
            full.plan
                .blockers
                .iter()
                .any(|b| b.contains("app") && b.contains("lib") && b.contains("conflicts")),
            "{:?}",
            full.plan.blockers
        );
    }

    #[test]
    fn issue823_cyclic_and_deep_graphs_terminate_with_named_blockers() {
        // Self-cycle, ring, and diamond-closing cycle through
        // required ranges: each returns (bounded work) with a
        // cycle blocker naming a member.
        let offered: Vec<ManifestEntry> = ["a", "b", "c", "d"]
            .iter()
            .map(|id| entry(id, "1.0.0", 10))
            .collect();
        for ranged in [
            vec![ranged("a", "a", RelationKind::Required, "*")],
            vec![
                ranged("a", "b", RelationKind::Required, "*"),
                ranged("b", "c", RelationKind::Required, "*"),
                ranged("c", "a", RelationKind::Required, "*"),
            ],
            vec![
                ranged("a", "b", RelationKind::Required, "*"),
                ranged("a", "c", RelationKind::Required, "*"),
                ranged("b", "d", RelationKind::Required, "*"),
                ranged("c", "d", RelationKind::Required, "*"),
                ranged("d", "a", RelationKind::Required, "*"),
            ],
        ] {
            let full = resolve_install_full(
                &["a".into()],
                &[],
                &ranged,
                &offered,
                &[],
                &OptionalPolicy::new(),
            );
            assert!(!full.can_proceed());
            assert!(
                full.plan.blockers.iter().any(|b| b.contains("cycle")),
                "{:?}",
                full.plan.blockers
            );
            assert!(full.plan.blockers.len() <= 8, "{:?}", full.plan.blockers);
        }
        // A chain far past the depth cap (and a ring of the
        // same size) must refuse by name, not recurse until
        // the stack gives out.
        let depth = 600usize;
        let ids: Vec<String> = (0..depth).map(|i| format!("app{i}")).collect();
        let offered: Vec<ManifestEntry> = ids.iter().map(|id| entry(id, "1.0.0", 10)).collect();
        for ring in [false, true] {
            let mut ranged_rels: Vec<RangedRelation> = (0..depth - 1)
                .map(|i| ranged(&ids[i], &ids[i + 1], RelationKind::Required, "*"))
                .collect();
            if ring {
                ranged_rels.push(ranged(
                    &ids[depth - 1],
                    &ids[0],
                    RelationKind::Required,
                    "*",
                ));
            }
            let full = resolve_install_full(
                &[ids[0].clone()],
                &[],
                &ranged_rels,
                &offered,
                &[],
                &OptionalPolicy::new(),
            );
            assert!(!full.can_proceed(), "ring={ring}");
            assert!(
                full.plan
                    .blockers
                    .iter()
                    .any(|b| b.contains("deeper") || b.contains("cycle")),
                "ring={ring}: {:?}",
                full.plan.blockers
            );
            // Bounded work, asserted on output size: a
            // 600-app graph yields a handful of blockers and
            // never more ordered apps than exist, however the
            // walk terminates.
            assert!(
                full.plan.blockers.len() <= 8,
                "ring={ring}: {:?}",
                full.plan.blockers
            );
            assert!(full.plan.ordered.len() <= depth, "ring={ring}");
        }
        // Dense cyclic graph: every app plain-depends on
        // every other (16 apps, 240 edges, 120 distinct
        // simple cycles through the DFS tree). Exactly one
        // cycle blocker is reported — blocker output is
        // bounded by a constant, not by the back-edge count.
        let n = 16usize;
        let ids: Vec<String> = (0..n).map(|i| format!("dense{i}")).collect();
        let relations: Vec<AppRelations> = (0..n)
            .map(|i| AppRelations {
                app_id: ids[i].clone(),
                depends_on: (0..n)
                    .filter(|&j| j != i)
                    .map(|j| Dependency {
                        app_id: ids[j].clone(),
                        min_version: None,
                    })
                    .collect(),
                conflicts_with: Vec::new(),
            })
            .collect();
        let offered: Vec<ManifestEntry> = ids.iter().map(|id| entry(id, "1.0.0", 10)).collect();
        let plan = resolve_install(&[ids[0].clone()], &relations, &offered, &[]);
        assert!(!plan.can_proceed());
        assert_eq!(
            plan.blockers
                .iter()
                .filter(|b| b.starts_with("dependency cycle:"))
                .count(),
            1,
            "{:?}",
            plan.blockers
        );
        assert!(plan.blockers.len() <= 2, "{:?}", plan.blockers);
        assert!(plan.ordered.len() <= n);
    }

    #[test]
    fn issue823_recommended_inclusion_yields_to_later_required_conflict() {
        // x recommends bonus; y requires core; core conflicts
        // with bonus (declared only on core's entry). Visiting
        // x first must not let the recommended bonus block the
        // required core: bonus drops with a named reason.
        for requested in [
            vec!["x".to_string(), "y".to_string()],
            vec!["y".to_string(), "x".to_string()],
        ] {
            let mut core = entry("core", "1.0.0", 10);
            core.conflicts_with = vec!["bonus".into()];
            let offered = vec![
                entry("x", "1.0.0", 10),
                entry("y", "1.0.0", 10),
                entry("bonus", "1.0.0", 10),
                core,
            ];
            let ranged = vec![
                ranged("x", "bonus", RelationKind::Recommended, "*"),
                ranged("y", "core", RelationKind::Required, "*"),
            ];
            let full = resolve_install_full(
                &requested,
                &[],
                &ranged,
                &offered,
                &[],
                &OptionalPolicy::new(),
            );
            assert!(
                full.can_proceed(),
                "{requested:?}: {:?}",
                full.plan.blockers
            );
            let ids: Vec<&str> = full
                .plan
                .ordered
                .iter()
                .map(|a| a.app_id.as_str())
                .collect();
            assert!(ids.contains(&"core") && !ids.contains(&"bonus"), "{ids:?}");
            assert!(
                full.skipped
                    .iter()
                    .any(|s| s.app_id == "bonus" && s.reason.contains("core")),
                "{:?}",
                full.skipped
            );
        }
    }

    #[test]
    fn issue823_revoked_installed_build_updates_or_blocks_by_name() {
        // Installed lib 1.5.0 was revoked; offered 2.0.0 is
        // clean: the dependency updates instead of counting
        // the revoked build as satisfied.
        let mut lib = entry("lib", "2.0.0", 10);
        lib.revoked.push(crate::RevokedVersion {
            version: v("1.5.0"),
            reason: "bad build".into(),
        });
        let relations = vec![rel("app", &[("lib", Some("1.0.0"))], &[])];
        let offered = vec![entry("app", "1.0.0", 10), lib.clone()];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &offered,
            &[("lib".into(), v("1.5.0"))],
        );
        assert!(plan.can_proceed(), "{:?}", plan.blockers);
        let lib_plan = plan.ordered.iter().find(|a| a.app_id == "lib").unwrap();
        assert_eq!(lib_plan.action, ResolveAction::Update);
        assert_eq!(lib_plan.version, v("2.0.0"));
        // No newer clean build: block naming the revocation.
        lib.version = v("1.5.0");
        let offered = vec![entry("app", "1.0.0", 10), lib];
        let plan = resolve_install(
            &["app".into()],
            &relations,
            &offered,
            &[("lib".into(), v("1.5.0"))],
        );
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers.iter().any(|b| b.contains("revoked")),
            "{:?}",
            plan.blockers
        );
        // Requested and already installed, nothing offered:
        // the blocker says so instead of claiming absence.
        let plan = resolve_install(&["app".into()], &[], &[], &[("app".into(), v("1.0.0"))]);
        assert!(!plan.can_proceed());
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("already installed")),
            "{:?}",
            plan.blockers
        );
    }
}
