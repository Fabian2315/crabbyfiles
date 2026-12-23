//! Settings gaming-profile import.
//!
//! `crates/crabby-shell/src/settings_gaming.rs` stores Proton/Wine
//! compatibility profiles and per-game assignments as preferences in
//! a plain `key=value` text form. This module is the compat-side
//! adapter: it parses the compat-relevant lines of that text
//! (`compat=`, `game=`, `default_compat_profile_id=`), re-validates
//! them with the same rules the Settings model enforces (a hand-edited
//! or stale file must not smuggle in what the UI would refuse), and
//! converts them into this crate's [`CompatSettings`] /
//! [`ProfileStore`] so a launch plan can actually consume them.
//!
//! Fields the compat layer cannot express are returned as explicit
//! notes, never silently dropped: a `native` runtime (no Wine/Proton
//! launch at all), a runtime version pin (runtime choice here is
//! Proton-only/Wine-only, not version-pinned), and the prefix path
//! (compat settings reference a *managed prefix id*; the path is
//! reported so the caller can register or resolve it).

use crate::profile::{
    validate_profile_store_for_save, validate_settings, AppProfile, CompatSettings, ProfileMatch,
    ProfileRuntime, ProfileStore,
};
use crate::textfmt::{open_store_file, refuse_symlinked_store_parent};
use std::path::{Path, PathBuf};

pub const MAX_GAMING_COMPAT_PROFILES: usize = 32;
pub const MAX_GAMING_GAME_PROFILES: usize = 64;
/// Cap on input size: a settings file, not a data dump.
pub const MAX_GAMING_TEXT_BYTES: usize = 256 * 1024;

// Env keys are validated by the launch builder's allowlist
// (`launch::env_key_allowed`): loader/interpreter families and
// plan-owned keys a Settings profile must not smuggle in are
// refused here too, so parse and plan can never disagree.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamingRuntime {
    Native,
    Proton,
    Wine,
}

impl GamingRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Proton => "proton",
            Self::Wine => "wine",
        }
    }
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "native" => Some(Self::Native),
            "proton" => Some(Self::Proton),
            "wine" => Some(Self::Wine),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamingSync {
    None,
    Esync,
    Fsync,
}

impl GamingSync {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "esync" => Some(Self::Esync),
            "fsync" => Some(Self::Fsync),
            _ => None,
        }
    }
}

/// One Settings compat profile, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GamingCompatProfile {
    pub id: String,
    pub name: String,
    pub runtime: GamingRuntime,
    pub version: String,
    pub dxvk: bool,
    pub vkd3d: bool,
    pub sync: GamingSync,
    /// Relative or `~/...` prefix/compatdata path; empty for native.
    pub prefix: String,
    pub env: Vec<(String, String)>,
    pub launch_args: Vec<String>,
}

/// One Settings per-game assignment (compat-relevant fields only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GamingGameAssignment {
    pub id: String,
    pub title: String,
    /// Executable basename, e.g. `game.exe`.
    pub executable: String,
    /// `None` inherits the default compat profile.
    pub compat_profile_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GamingCompatImport {
    pub profiles: Vec<GamingCompatProfile>,
    pub default_profile_id: Option<String>,
    pub games: Vec<GamingGameAssignment>,
}

impl GamingCompatImport {
    pub fn profile(&self, id: &str) -> Option<&GamingCompatProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    pub fn default_profile(&self) -> Option<&GamingCompatProfile> {
        self.default_profile_id
            .as_deref()
            .and_then(|id| self.profile(id))
    }
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Relative path or `~/...`, never absolute, never escaping via `..`
/// (mirrors the Settings model's `is_safe_rel_path`).
fn is_safe_rel_path(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 256
        || s.contains('\\')
        || s.chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    {
        return false;
    }
    let body = s.strip_prefix("~/").unwrap_or(s);
    !body.is_empty()
        && !body.starts_with('/')
        && body
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn is_basename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains(['/', '\\', '<', '>', ':', '"', '|', '?', '*'])
        && !s
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
}

fn is_valid_env_key(key: &str) -> bool {
    key.len() <= 64 && crate::launch::env_key_allowed(key)
}

fn is_valid_launch_arg(arg: &str) -> bool {
    !arg.is_empty()
        && arg.len() <= 128
        && !arg
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || ";|&$`<>\\\"'".contains(c))
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Parse one `compat=` value:
/// `id|name|runtime|version|dxvk|vkd3d|sync|prefix|env|args`
/// where env is `K=V;K=V` and args are space-separated tokens.
fn parse_compat_line(v: &str) -> Result<GamingCompatProfile, String> {
    let f: Vec<&str> = v.split('|').collect();
    if f.len() != 10 {
        return Err(format!("compat line has {} fields, expected 10", f.len()));
    }
    let runtime = GamingRuntime::from_str(f[2])
        .ok_or_else(|| format!("compat profile {:?}: unknown runtime {:?}", f[0], f[2]))?;
    let sync = GamingSync::from_str(f[6])
        .ok_or_else(|| format!("compat profile {:?}: unknown sync mode {:?}", f[0], f[6]))?;
    let dxvk = parse_bool(f[4])
        .ok_or_else(|| format!("compat profile {:?}: dxvk must be true/false", f[0]))?;
    let vkd3d = parse_bool(f[5])
        .ok_or_else(|| format!("compat profile {:?}: vkd3d must be true/false", f[0]))?;
    let mut env = Vec::new();
    // Empty env segments (`;;`, leading/trailing `;`) are not
    // repaired away: the writer emits exactly `K=V;K=V`.
    if !f[8].is_empty() && f[8].split(';').any(|i| i.is_empty()) {
        return Err(format!("compat profile {:?}: empty env entry", f[0]));
    }
    for item in f[8].split(';').filter(|i| !i.is_empty()) {
        let (k, val) = item
            .split_once('=')
            .ok_or_else(|| format!("compat profile {:?}: env entry {item:?} has no '='", f[0]))?;
        env.push((k.to_string(), val.to_string()));
    }
    // Args are single-ASCII-space separated exactly; tab,
    // NBSP, doubled or edge spaces are not repaired.
    if !f[9].is_empty() && f[9].split(' ').any(|a| a.is_empty()) {
        return Err(format!("compat profile {:?}: malformed launch args", f[0]));
    }
    let launch_args: Vec<String> = if f[9].is_empty() {
        Vec::new()
    } else {
        f[9].split(' ').map(str::to_string).collect()
    };
    let profile = GamingCompatProfile {
        id: f[0].to_string(),
        name: f[1].to_string(),
        runtime,
        version: f[3].to_string(),
        dxvk,
        vkd3d,
        sync,
        prefix: f[7].to_string(),
        env,
        launch_args,
    };
    validate_profile(&profile)?;
    Ok(profile)
}

fn validate_profile(p: &GamingCompatProfile) -> Result<(), String> {
    let at = |msg: &str| format!("compat profile {:?}: {msg}", p.id);
    if !is_slug(&p.id) {
        return Err(at("id must be a lowercase slug (a-z, 0-9, -, _)"));
    }
    if p.name.trim().is_empty()
        || p.name.starts_with(char::is_whitespace)
        || p.name.ends_with(char::is_whitespace)
        || p.name.len() > 64
        || p.name
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    {
        return Err(at("name must be 1..=64 characters, no controls"));
    }
    // A version pin must name something: punctuation-only
    // (`...`, `---`, `+`) contains no digit or letter and
    // can never match a detected runtime.
    let version_ok = p.version.is_empty()
        || (p.version.len() <= 32
            && p.version.bytes().any(|b| b.is_ascii_alphanumeric())
            && p.version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')));
    if !version_ok {
        return Err(at(
            "version: letters, digits, '.', '-', '_', '+' only, max 32",
        ));
    }
    match p.runtime {
        GamingRuntime::Native => {
            if !p.version.is_empty() {
                return Err(at("native profiles have no runtime version"));
            }
            if !p.prefix.is_empty() {
                return Err(at("native profiles have no Wine prefix"));
            }
            if p.dxvk || p.vkd3d || p.sync != GamingSync::None {
                return Err(at("DXVK/VKD3D/esync/fsync do not apply to native"));
            }
        }
        GamingRuntime::Proton | GamingRuntime::Wine => {
            if p.version.is_empty() {
                return Err(at("Proton/Wine profiles need a version"));
            }
            if !is_safe_rel_path(&p.prefix) {
                return Err(at("prefix must be a relative or ~/ path without '..'"));
            }
        }
    }
    if p.env.len() > 32 {
        return Err(at("at most 32 env entries"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for (k, v) in &p.env {
        if !is_valid_env_key(k) {
            return Err(at(
                "env keys must be UPPER_SNAKE and not loader/interpreter/plan-owned overrides",
            ));
        }
        if seen.contains(&k.as_str()) {
            return Err(at("duplicate env key"));
        }
        seen.push(k);
        if v.len() > 256 || v.chars().any(|c| c.is_control() || c == '|' || c == ';') {
            return Err(at("env values max 256 chars, no control/'|'/';'"));
        }
    }
    if p.launch_args.len() > 32 || !p.launch_args.iter().all(|a| is_valid_launch_arg(a)) {
        return Err(at(
            "launch_args: at most 32 tokens, no whitespace or shell metacharacters",
        ));
    }
    Ok(())
}

/// Parse one `game=` value:
/// `id|title|executable|gpu|fps|compat_profile_id|game_mode`.
/// GPU/FPS/game-mode are Settings concerns; only the executable and
/// compat assignment cross into this crate.
fn parse_game_line(v: &str) -> Result<GamingGameAssignment, String> {
    let f: Vec<&str> = v.split('|').collect();
    if f.len() != 7 {
        return Err(format!("game line has {} fields, expected 7", f.len()));
    }
    if !is_slug(f[0]) {
        return Err(format!("game {:?}: id must be a lowercase slug", f[0]));
    }
    if f[1].trim().is_empty()
        || f[1].starts_with(char::is_whitespace)
        || f[1].ends_with(char::is_whitespace)
        || f[1].len() > 96
        || f[1]
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
    {
        return Err(format!("game {:?}: title must be 1..=96 characters", f[0]));
    }
    if !is_basename(f[2]) {
        return Err(format!(
            "game {:?}: executable must be a basename, not a path",
            f[0]
        ));
    }
    let compat_profile_id = if f[5].is_empty() {
        None
    } else if is_slug(f[5]) {
        Some(f[5].to_string())
    } else {
        return Err(format!(
            "game {:?}: compat profile id must be a lowercase slug",
            f[0]
        ));
    };
    Ok(GamingGameAssignment {
        id: f[0].to_string(),
        title: f[1].to_string(),
        executable: f[2].to_string(),
        compat_profile_id,
    })
}

/// Parse the compat-relevant lines of a GamingSettings text file.
/// Unrelated keys are ignored (they belong to other Settings
/// categories); malformed compat/game lines are errors, not skips —
/// a profile the user configured must never vanish silently.
pub fn parse_gaming_compat(text: &str) -> Result<GamingCompatImport, Vec<String>> {
    if text.len() > MAX_GAMING_TEXT_BYTES {
        return Err(vec![format!(
            "gaming settings text is {} bytes, cap is {MAX_GAMING_TEXT_BYTES}",
            text.len()
        )]);
    }
    let mut out = GamingCompatImport::default();
    let mut errors = Vec::new();
    for (lineno, raw) in text.split('\n').enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        // Our keys must be exact: padded/indented keys and CR
        // line endings are errors, not trim-repaired (a padded
        // compat line silently vanishing is the other failure).
        if matches!(key.trim(), "compat" | "game" | "default_compat_profile_id")
            && (key != key.trim() || raw.contains('\r'))
        {
            errors.push(format!("line {}: malformed key line", lineno + 1));
            continue;
        }
        match key {
            "compat" => match parse_compat_line(value) {
                Ok(p) => {
                    if out.profiles.iter().any(|existing| existing.id == p.id) {
                        errors.push(format!(
                            "line {}: duplicate compat profile id {:?}",
                            lineno + 1,
                            p.id
                        ));
                    } else {
                        out.profiles.push(p);
                    }
                }
                Err(e) => errors.push(format!("line {}: {e}", lineno + 1)),
            },
            "game" => match parse_game_line(value) {
                Ok(g) => {
                    if out.games.iter().any(|existing| existing.id == g.id) {
                        errors.push(format!("line {}: duplicate game id {:?}", lineno + 1, g.id));
                    } else {
                        out.games.push(g);
                    }
                }
                Err(e) => errors.push(format!("line {}: {e}", lineno + 1)),
            },
            "default_compat_profile_id" => {
                let id = value;
                if out.default_profile_id.is_some() {
                    // Conflicting defaults must not resolve by
                    // file position (last-wins silently switched
                    // every inheriting game's runtime/prefix).
                    errors.push(format!(
                        "line {}: duplicate default_compat_profile_id",
                        lineno + 1
                    ));
                } else if is_slug(id) {
                    out.default_profile_id = Some(id.to_string());
                } else {
                    errors.push(format!(
                        "line {}: default_compat_profile_id must be a lowercase slug",
                        lineno + 1
                    ));
                }
            }
            _ => {}
        }
    }
    if out.profiles.len() > MAX_GAMING_COMPAT_PROFILES {
        errors.push(format!(
            "{} compat profiles, cap is {MAX_GAMING_COMPAT_PROFILES}",
            out.profiles.len()
        ));
    }
    if out.games.len() > MAX_GAMING_GAME_PROFILES {
        errors.push(format!(
            "{} game profiles, cap is {MAX_GAMING_GAME_PROFILES}",
            out.games.len()
        ));
    }
    if let Some(id) = &out.default_profile_id {
        if !out.profiles.is_empty() && out.profile(id).is_none() {
            errors.push(format!(
                "default_compat_profile_id {id:?} references an unknown compat profile"
            ));
        }
    }
    for g in &out.games {
        if let Some(id) = &g.compat_profile_id {
            if out.profile(id).is_none() {
                errors.push(format!(
                    "game {:?} references unknown compat profile {id:?}",
                    g.id
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// Expand a stored prefix path against `home`. Relative paths are
/// taken relative to `home` (the Settings model stores them that
/// way); the result is a plain join — existence is not claimed.
pub fn expand_prefix_path(prefix: &str, home: &Path) -> PathBuf {
    match prefix.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => home.join(prefix),
    }
}

/// Convert one Settings compat profile to compat settings plus
/// notes for what cannot be expressed. `home` expands the prefix
/// path for the note; the settings themselves carry no prefix id
/// (registering the path as a managed prefix is the caller's step).
pub fn gaming_profile_to_settings(
    p: &GamingCompatProfile,
    home: &Path,
) -> (CompatSettings, Vec<String>) {
    let mut notes = Vec::new();
    let mut settings = CompatSettings::default();
    match p.runtime {
        GamingRuntime::Native => {
            // A native profile's env/args belong to a native
            // launch, which this crate does not perform. They must
            // NOT be carried into compat settings: as a global
            // layer or per-game profile they would leak into
            // Wine/Proton launches of other programs. Note only.
            notes.push(format!(
                "profile {:?} is native: no Wine/Proton launch applies; \
                 compat settings left unset ({} env entr{} and {} launch \
                 arg(s) not carried into the compat layer)",
                p.id,
                p.env.len(),
                if p.env.len() == 1 { "y" } else { "ies" },
                p.launch_args.len()
            ));
            return (settings, notes);
        }
        GamingRuntime::Proton => settings.runtime = Some(ProfileRuntime::ProtonOnly),
        GamingRuntime::Wine => settings.runtime = Some(ProfileRuntime::WineOnly),
    }
    if !p.version.is_empty() {
        notes.push(format!(
            "profile {:?} pins {} version {:?}; compat runtime choice is \
             {}-only, not version-pinned — newest detected wins",
            p.id,
            p.runtime.as_str(),
            p.version,
            p.runtime.as_str()
        ));
    }
    settings.dxvk = Some(p.dxvk);
    settings.vkd3d = Some(p.vkd3d);
    match p.sync {
        GamingSync::Esync => {
            settings.esync = Some(true);
            settings.fsync = Some(false);
        }
        GamingSync::Fsync => {
            settings.esync = Some(false);
            settings.fsync = Some(true);
        }
        GamingSync::None => {
            settings.esync = Some(false);
            settings.fsync = Some(false);
        }
    }
    if !p.prefix.is_empty() {
        notes.push(format!(
            "profile {:?} prefix path {} is not a managed prefix id; \
             register it (prefix registry) before launch",
            p.id,
            expand_prefix_path(&p.prefix, home).display()
        ));
    }
    settings.env = p.env.clone();
    settings.args = p.launch_args.clone();
    (settings, notes)
}

/// Build a [`ProfileStore`] from an import: the default profile
/// becomes the global layer, each game with an explicit compat
/// assignment becomes a file-name profile. Games inheriting the
/// default need no profile entry. Returns the store plus all
/// conversion notes.
pub fn gaming_import_to_store(
    import: &GamingCompatImport,
    home: &Path,
) -> Result<(ProfileStore, Vec<String>), Vec<String>> {
    let mut store = ProfileStore::new();
    let mut notes = Vec::new();
    let mut errors = Vec::new();
    if let Some(default) = import.default_profile() {
        let (settings, mut n) = gaming_profile_to_settings(default, home);
        notes.append(&mut n);
        if default.runtime == GamingRuntime::Native {
            // No compat global layer for a native default: an
            // empty layer here would still claim the global slot
            // (and, in a merge, must never replace a real one).
            notes.push("default compat profile is native; global layer left unset".to_string());
        } else {
            let errs = validate_settings(&settings);
            if errs.is_empty() {
                store.global = settings;
            } else {
                errors.extend(errs);
            }
        }
    } else if import.default_profile_id.is_some() && import.profiles.is_empty() {
        notes.push(
            "default_compat_profile_id set but no compat profiles in file; \
             global layer left unset"
                .to_string(),
        );
    }
    for game in &import.games {
        let Some(profile_id) = &game.compat_profile_id else {
            continue;
        };
        let Some(profile) = import.profile(profile_id) else {
            errors.push(format!(
                "game {:?} references unknown compat profile {profile_id:?}",
                game.id
            ));
            continue;
        };
        // A native assignment is noted per game even when it is
        // also the default: there is no global layer for it to
        // inherit, so the default-skip below must not silence it.
        if profile.runtime != GamingRuntime::Native
            && Some(profile_id.as_str()) == import.default_profile_id.as_deref()
        {
            continue;
        }
        let (settings, mut n) = gaming_profile_to_settings(profile, home);
        notes.append(&mut n);
        if profile.runtime == GamingRuntime::Native {
            // No compat profile for a native assignment: emitting
            // one would apply its env/args to a Wine/Proton launch.
            // The caller must route this game natively; if it is
            // launched through compat anyway, only the global
            // layer applies — say so rather than imply coverage.
            notes.push(format!(
                "game {:?} is assigned native profile {:?}: no compat \
                 profile emitted; route it natively (a compat launch \
                 would see only the global layer)",
                game.id, profile.id
            ));
            continue;
        }
        let app = AppProfile {
            id: format!("gaming-{}", game.id),
            name: game.title.clone(),
            matcher: ProfileMatch::FileName(game.executable.clone()),
            settings,
            notes: format!(
                "imported from Settings gaming profile {:?} ({})",
                profile.id, profile.name
            ),
        };
        if let Err(e) = store.add(app) {
            errors.push(format!("game {:?}: {e}", game.id));
        }
    }
    if errors.is_empty() {
        Ok((store, notes))
    } else {
        Err(errors)
    }
}

/// What a merge of an imported store into an existing store did,
/// by profile id, so the caller can print an honest plan/report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GamingStoreMerge {
    /// Imported profile ids that were not in the existing store.
    pub added: Vec<String>,
    /// Imported profile ids that replaced an existing profile.
    pub replaced: Vec<String>,
    /// Existing profiles the import did not touch.
    pub kept: usize,
    /// The imported global layer replaced the existing one. False
    /// when the import carried no default profile (existing global
    /// layer kept) or it was already identical.
    pub global_replaced: bool,
    /// Why the merge was refused, when it was: every imported
    /// profile (and the imported global layer) is validated
    /// before anything mutates, so a non-empty `failed` means the
    /// existing store — profiles and global layer alike — is
    /// exactly as it was. Callers must surface these, not save
    /// over the store as if the import landed.
    pub failed: Vec<String>,
}

/// Merge an imported store into an existing one. Imported profiles
/// win by id (re-importing updated Settings gaming profiles is the
/// point); existing profiles the import does not mention are kept.
/// The imported global layer replaces the existing one only when
/// the import actually carried a default profile — an import with
/// no default must not wipe a global layer the user set elsewhere.
///
/// The merge is all-or-nothing: the imported global layer and
/// every imported profile are validated first (an imported store
/// built by parsing a file never passed `ProfileStore::add`), and
/// the mutation itself happens on a clone that is only swapped in
/// on success. On any failure the existing store is untouched and
/// `GamingStoreMerge::failed` says why.
pub fn merge_import_into_store(
    existing: &mut ProfileStore,
    imported: ProfileStore,
) -> GamingStoreMerge {
    let mut merge = GamingStoreMerge::default();
    // Validate everything before mutating anything.
    for err in validate_settings(&imported.global) {
        merge.failed.push(format!("imported global layer: {err}"));
    }
    let mut seen_ids: Vec<&str> = Vec::new();
    for profile in imported.profiles() {
        if profile.id.is_empty() {
            merge.failed.push("imported profile id is empty".into());
        } else if seen_ids.contains(&profile.id.as_str()) {
            merge
                .failed
                .push(format!("duplicate imported profile id {:?}", profile.id));
        }
        seen_ids.push(&profile.id);
        for err in validate_settings(&profile.settings) {
            merge
                .failed
                .push(format!("imported profile {:?}: {err}", profile.id));
        }
    }
    if !merge.failed.is_empty() {
        merge.kept = existing.profiles().len();
        return merge;
    }

    let imported_ids: Vec<String> = imported.profiles().iter().map(|p| p.id.clone()).collect();
    merge.kept = existing
        .profiles()
        .iter()
        .filter(|p| !imported_ids.contains(&p.id))
        .count();
    // Mutate a clone; swap in only when every profile landed, so
    // even an unexpected `add` failure cannot leave a half-merge
    // (e.g. an existing profile removed but not replaced).
    let mut merged = existing.clone();
    if imported.global != CompatSettings::default() && imported.global != merged.global {
        merged.global = imported.global.clone();
        merge.global_replaced = true;
    }
    for profile in imported.profiles().iter().cloned() {
        let replaced = merged.remove(&profile.id).is_some();
        let id = profile.id.clone();
        match merged.add(profile) {
            Ok(()) => {
                if replaced {
                    merge.replaced.push(id);
                } else {
                    merge.added.push(id);
                }
            }
            Err(e) => {
                merge.failed.push(format!("imported profile {id:?}: {e}"));
                merge.added.clear();
                merge.replaced.clear();
                merge.global_replaced = false;
                merge.kept = existing.profiles().len();
                return merge;
            }
        }
    }
    *existing = merged;
    merge
}

/// Cap on a profile store file read during a gaming import merge:
/// the same 1 MiB bound the other compat store files use.
pub const MAX_PROFILE_STORE_BYTES: u64 = 1024 * 1024;

/// Load an existing profile store for merging. A missing file is an
/// empty store (`existed == false`); an oversized or non-UTF-8 file
/// is refused rather than partially parsed.
pub fn load_profile_store_for_merge(path: &Path) -> std::io::Result<(ProfileStore, usize, bool)> {
    use std::io::Read;
    // No-follow non-blocking open: a symlinked or fifo
    // store is refused, never followed or blocked on.
    let file = match open_store_file(path, "profile store") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((ProfileStore::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_STORE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE_STORE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "profile store exceeds size cap; refusing to merge into it",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "profile store is not UTF-8",
        )
    })?;
    let (store, skipped) = ProfileStore::parse(&text);
    Ok((store, skipped, true))
}

/// Save a merged profile store atomically (temp file in the same
/// directory + rename, owner-only 0600 on Unix). A symlinked or
/// non-file target is refused: writing through it could clobber an
/// unrelated file.
pub fn save_merged_profile_store(path: &Path, store: &ProfileStore) -> std::io::Result<()> {
    // Same save gate as the profile store itself: a merged
    // store carrying invalid kept profiles must refuse here,
    // not write a file the loader/plan then rejects.
    let text = validate_profile_store_for_save(store)?;
    refuse_symlinked_store_parent(path, "profile store")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write profile store through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "profile store path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "profiles".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it (Remy, #394).
    let mut created = false;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        created = true;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() && created {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SAMPLE: &str = "\
# gaming settings
game_mode.enabled=true
default_compat_profile_id=proton-stable
compat=native|Native|native||false|false|none|||
compat=proton-stable|Proton (stable)|proton|9.0|true|true|fsync|~/.local/share/crabby/compat/proton-stable|PROTON_LOG=1|-novid -windowed
compat=wine-staging|Wine Staging|wine|staging|true|false|esync|.local/share/crabby/compat/wine-staging||
game=example-game|Example Game|game.exe|discrete||wine-staging|
game=other|Other|other.exe|integrated|60||
";

    fn home() -> PathBuf {
        PathBuf::from("/home/tester")
    }

    #[test]
    fn parses_presets_and_games() {
        let import = parse_gaming_compat(SAMPLE).expect("sample parses");
        assert_eq!(import.profiles.len(), 3);
        assert_eq!(import.games.len(), 2);
        let proton = import.profile("proton-stable").unwrap();
        assert_eq!(proton.runtime, GamingRuntime::Proton);
        assert_eq!(proton.sync, GamingSync::Fsync);
        assert_eq!(proton.env, vec![("PROTON_LOG".into(), "1".into())]);
        assert_eq!(proton.launch_args, vec!["-novid", "-windowed"]);
        assert_eq!(import.default_profile().unwrap().id, "proton-stable");
        assert_eq!(
            import.games[0].compat_profile_id.as_deref(),
            Some("wine-staging")
        );
        assert_eq!(import.games[1].compat_profile_id, None);
    }

    #[test]
    fn rejects_what_settings_would_refuse() {
        for (text, needle) in [
            (
                "compat=x|X|proton|9.0|true|true|fsync|../escape||\n",
                "prefix",
            ),
            (
                "compat=x|X|wine|9.0|true|false|none|pfx|LD_PRELOAD=/tmp/evil.so|\n",
                "env keys",
            ),
            (
                "compat=x|X|native|9.0|false|false|none|||\n",
                "native profiles have no runtime version",
            ),
            (
                "compat=x|X|proton||true|true|fsync|pfx||\n",
                "need a version",
            ),
            (
                "compat=x|X|proton|9.0|true|true|fsync|pfx||a;rm\n",
                "launch_args",
            ),
            ("compat=only|three|fields\n", "expected 10"),
            (
                "compat=x|X|proton|9.0|true|true|fsync|pfx||\ncompat=x|Y|wine|9.0|true|false|none|pfx2||\n",
                "duplicate compat profile id",
            ),
            (
                "game=g|G|../game.exe|discrete|||\n",
                "basename",
            ),
            (
                "game=g|G|game.exe|discrete||missing-profile|\n",
                "unknown compat profile",
            ),
            (
                "default_compat_profile_id=missing\ncompat=x|X|native||false|false|none|||\n",
                "unknown compat profile",
            ),
        ] {
            let errors = parse_gaming_compat(text).expect_err("must refuse");
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "{text:?} errors {errors:?} should mention {needle:?}"
            );
        }
    }

    #[test]
    fn converts_to_store_with_notes() {
        let import = parse_gaming_compat(SAMPLE).unwrap();
        let (store, notes) = gaming_import_to_store(&import, &home()).unwrap();
        // Global layer is the proton-stable default.
        assert_eq!(store.global.runtime, Some(ProfileRuntime::ProtonOnly));
        assert_eq!(store.global.dxvk, Some(true));
        assert_eq!(store.global.fsync, Some(true));
        assert_eq!(store.global.esync, Some(false));
        // Version pin + prefix path are notes, not silent drops.
        assert!(
            notes.iter().any(|n| n.contains("version \"9.0\"")),
            "{notes:?}"
        );
        assert!(
            notes.iter().any(|n| n
                .replace('\\', "/")
                .contains("/home/tester/.local/share/crabby/compat/proton-stable")),
            "{notes:?}"
        );
        // Per-game wine assignment resolves over the global layer.
        let resolved = store.resolve(Path::new("/games/game.exe"));
        assert_eq!(resolved.profile_id.as_deref(), Some("gaming-example-game"));
        assert_eq!(resolved.settings.runtime, Some(ProfileRuntime::WineOnly));
        assert_eq!(resolved.settings.esync, Some(true));
        assert_eq!(resolved.settings.fsync, Some(false));
        // Inheriting game gets the global layer only.
        let other = store.resolve(Path::new("/games/other.exe"));
        assert_eq!(other.profile_id, None);
        assert_eq!(other.settings.runtime, Some(ProfileRuntime::ProtonOnly));
    }

    #[test]
    fn native_default_leaves_runtime_unset_with_note() {
        let text = "\
default_compat_profile_id=native
compat=native|Native|native||false|false|none|||
";
        let import = parse_gaming_compat(text).unwrap();
        let (store, notes) = gaming_import_to_store(&import, &home()).unwrap();
        assert_eq!(store.global.runtime, None);
        assert!(notes.iter().any(|n| n.contains("is native")), "{notes:?}");
    }

    #[test]
    fn empty_and_unrelated_text_imports_empty() {
        let import = parse_gaming_compat("overlay.enabled=true\n").unwrap();
        assert!(import.profiles.is_empty());
        let (store, notes) = gaming_import_to_store(&import, &home()).unwrap();
        assert_eq!(store.global, CompatSettings::default());
        assert!(notes.is_empty());
    }

    #[test]
    fn merge_import_replaces_by_id_keeps_others_and_guards_global() {
        let import = parse_gaming_compat(SAMPLE).unwrap();
        let (imported, _) = gaming_import_to_store(&import, &home()).unwrap();

        // Existing store: a stale copy of the imported game profile,
        // an unrelated profile, and a hand-set global layer.
        let mut existing = ProfileStore::new();
        existing.global.dxvk = Some(false);
        existing
            .add(AppProfile {
                id: "gaming-example-game".into(),
                name: "Stale".into(),
                matcher: ProfileMatch::FileName("game.exe".into()),
                settings: CompatSettings::default(),
                notes: String::new(),
            })
            .unwrap();
        existing
            .add(AppProfile {
                id: "mine".into(),
                name: "Mine".into(),
                matcher: ProfileMatch::FileName("mine.exe".into()),
                settings: CompatSettings::default(),
                notes: String::new(),
            })
            .unwrap();

        let merge = merge_import_into_store(&mut existing, imported);
        assert_eq!(merge.replaced, vec!["gaming-example-game".to_string()]);
        assert!(merge.added.is_empty(), "{merge:?}");
        assert_eq!(merge.kept, 1);
        assert!(merge.global_replaced);
        // Imported profile won; unrelated profile kept.
        let resolved = existing.resolve(Path::new("/games/game.exe"));
        assert_eq!(resolved.settings.runtime, Some(ProfileRuntime::WineOnly));
        assert!(existing.profiles().iter().any(|p| p.id == "mine"));

        // An import with no default profile must not wipe the
        // existing global layer.
        let empty = parse_gaming_compat("overlay.enabled=true\n").unwrap();
        let (empty_store, _) = gaming_import_to_store(&empty, &home()).unwrap();
        let before = existing.global.clone();
        let merge = merge_import_into_store(&mut existing, empty_store);
        assert!(!merge.global_replaced);
        assert_eq!(existing.global, before);
        assert_eq!(merge.kept, 2);
    }

    #[test]
    fn merged_store_file_round_trip_and_symlink_refusal() {
        let dir =
            std::env::temp_dir().join(format!("crabby-gaming-merge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.txt");

        // Missing file loads as an empty store.
        let (store, skipped, existed) = load_profile_store_for_merge(&path).unwrap();
        assert!(!existed && skipped == 0 && store.profiles().is_empty());

        let import = parse_gaming_compat(SAMPLE).unwrap();
        let (imported, _) = gaming_import_to_store(&import, &home()).unwrap();
        let mut store = store;
        merge_import_into_store(&mut store, imported);
        save_merged_profile_store(&path, &store).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (loaded, skipped, existed) = load_profile_store_for_merge(&path).unwrap();
        assert!(existed && skipped == 0);
        assert_eq!(loaded.profiles().len(), 1);
        assert_eq!(loaded.global.runtime, Some(ProfileRuntime::ProtonOnly));

        // A symlinked target is refused, never written through.
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(save_merged_profile_store(&link, &loaded).is_err());
            // Load refuses the symlink and a directory too, so a
            // dry-run cannot plan a merge --execute would refuse.
            assert!(load_profile_store_for_merge(&link).is_err());
            assert!(load_profile_store_for_merge(&dir).is_err());
        }
        // Stale temp file is not deleted on create_new refusal.
        let stale = dir.join(format!(".profiles.txt.tmp-{}", std::process::id()));
        std::fs::write(&stale, "not ours").unwrap();
        assert!(save_merged_profile_store(&path, &loaded).is_err());
        assert_eq!(std::fs::read_to_string(&stale).unwrap(), "not ours");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_env_and_args_do_not_leak_into_compat() {
        // Native default carrying env/args: no global layer at all.
        let text = "\
default_compat_profile_id=native
compat=native|Native|native||false|false|none||MANGOHUD=1|-novid
game=g|G|game.exe|discrete||native|
";
        let import = parse_gaming_compat(text).unwrap();
        let (store, notes) = gaming_import_to_store(&import, &home()).unwrap();
        assert_eq!(store.global, CompatSettings::default());
        assert!(store.profiles().is_empty(), "{:?}", store.profiles());
        assert!(notes.iter().any(|n| n.contains("is native")), "{notes:?}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("no compat profile emitted")),
            "{notes:?}"
        );
        // Direct conversion is likewise empty-settings, note only.
        let (settings, _) = gaming_profile_to_settings(import.profile("native").unwrap(), &home());
        assert_eq!(settings, CompatSettings::default());

        // Native per-game assignment under a Proton default: no
        // per-game compat profile is emitted for it either.
        let text = "\
default_compat_profile_id=proton-stable
compat=native|Native|native||false|false|none||MANGOHUD=1|-novid
compat=proton-stable|Proton|proton|9.0|true|true|fsync|pfx||
game=g|G|game.exe|discrete||native|
";
        let import = parse_gaming_compat(text).unwrap();
        let (store, notes) = gaming_import_to_store(&import, &home()).unwrap();
        assert_eq!(store.global.runtime, Some(ProfileRuntime::ProtonOnly));
        assert!(store.global.env.is_empty() && store.global.args.is_empty());
        assert!(store.profiles().is_empty(), "{:?}", store.profiles());
        assert!(
            notes.iter().any(|n| n.contains("route it natively")),
            "{notes:?}"
        );
    }

    #[test]
    fn merge_refuses_invalid_import_without_touching_existing() {
        // Existing store: a profile the import would replace, plus
        // a global layer the import would replace.
        let mut existing = ProfileStore::new();
        existing.global.dxvk = Some(false);
        existing
            .add(AppProfile {
                id: "gaming-game".into(),
                name: "Mine".into(),
                matcher: ProfileMatch::FileName("game.exe".into()),
                settings: CompatSettings {
                    dxvk: Some(true),
                    ..Default::default()
                },
                notes: String::new(),
            })
            .unwrap();
        let before_global = existing.global.clone();
        let before_profiles = existing.profiles().to_vec();

        // Imported store as a hostile parse would produce it
        // (parse bypasses `add` validation): a loader env key in
        // the replacement profile and in the global layer.
        let (imported, skipped) = ProfileStore::parse(
            "# crabby-compat profiles v1\n\
             G\nK\tdxvk\t1\nE\tVK_ICD_FILENAMES\t/tmp/evil.json\n\
             A\tgaming-game\tImported\tname\tgame.exe\t\n\
             E\tLD_PRELOAD\t/tmp/evil.so\n",
        );
        assert_eq!(skipped, 0);
        let merge = merge_import_into_store(&mut existing, imported);
        assert!(!merge.failed.is_empty(), "{merge:?}");
        assert!(merge.added.is_empty() && merge.replaced.is_empty());
        assert!(!merge.global_replaced);
        assert_eq!(merge.kept, 1);
        // Existing profile and global layer exactly unchanged.
        assert_eq!(existing.global, before_global);
        assert_eq!(existing.profiles(), before_profiles.as_slice());
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;

    const PROFILES: &str = "\
compat=proton-stable|Proton (stable)|proton|9.0|true|true|fsync|pfx-proton||\n\
compat=wine-staging|Wine Staging|wine|staging|true|false|esync|pfx-wine||\n";

    #[test]
    fn proof23_duplicate_default_profile_id_is_an_error() {
        // Seeded: profile/game/env identities are duplicate-
        // checked, but a second default_compat_profile_id
        // silently overwrote the first (last-wins), switching
        // every inheriting game's runtime/prefix/env.
        let text = format!(
            "{PROFILES}default_compat_profile_id=proton-stable\n\
             default_compat_profile_id=wine-staging\n"
        );
        let errors = parse_gaming_compat(&text).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("duplicate default")),
            "{errors:?}"
        );
        // Even an identical repeat is conflicting evidence.
        let text = format!(
            "{PROFILES}default_compat_profile_id=proton-stable\n\
             default_compat_profile_id=proton-stable\n"
        );
        assert!(parse_gaming_compat(&text).is_err());
        // A single default still parses.
        let text = format!("{PROFILES}default_compat_profile_id=wine-staging\n");
        assert_eq!(
            parse_gaming_compat(&text)
                .unwrap()
                .default_profile_id
                .as_deref(),
            Some("wine-staging")
        );
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    fn compat(version: &str, name: &str, prefix: &str) -> String {
        format!("compat=p1|{name}|proton|{version}|true|false|esync|{prefix}||\n")
    }
    #[test]
    fn proof89_gaming_version_name_prefix_executable_strictness() {
        for bad in [
            compat("...", "Name", "pfx"),
            compat("---", "Name", "pfx"),
            compat("+", "Name", "pfx"),
            compat("9.0", "Evil\u{202e}Name", "pfx"),
            compat("9.0", "Name", "pfx/\u{2060}evil"),
            compat("9.0", "Name", "pfx/\tevil"),
        ] {
            assert!(parse_gaming_compat(&bad).is_err(), "{bad:?} accepted");
        }
        assert!(parse_gaming_compat(&compat("9.0-4", "Name", "pfx")).is_ok());
        let game = "compat=p1|Name|proton|9.0|true|false|esync|pfx||\n\
                    game=g1|Title|a|b.exe|discrete||p1|\n";
        // '|' splits fields, so use a windows-invalid char that stays in-field:
        let game = game.replace("a|b.exe", "a<b>.exe");
        assert!(
            parse_gaming_compat(&game).is_err(),
            "windows-invalid exe accepted"
        );
        let game2 = "compat=p1|Name|proton|9.0|true|false|esync|pfx||\n\
                     game=g1|Evil\u{2028}Title|game.exe|discrete||p1|\n";
        assert!(
            parse_gaming_compat(game2).is_err(),
            "format-char title accepted"
        );
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    #[test]
    fn proof145_gaming_exact_grammar() {
        for bad in [
            " compat=p1|Name|proton|9.0|true|false|esync|pfx||\n",
            "compat =p1|Name|proton|9.0|true|false|esync|pfx||\n",
            "compat=p1| Name|proton|9.0|true|false|esync|pfx||\n",
            "compat=p1|Name |proton|9.0|true|false|esync|pfx||\n",
            "compat=p1|\u{a0}Name|proton|9.0|true|false|esync|pfx||\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx|MANGOHUD=1;;PROTON_LOG=1|\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx|MANGOHUD=1;|\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx|;MANGOHUD=1|\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||-novid  -windowed\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||-novid\t-windowed\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx|| -novid\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||-novid \n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||\r\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||\ndefault_compat_profile_id= p1\n",
            "compat=p1|Name|proton|9.0|true|false|esync|pfx||\ngame=g1| Title|game.exe|discrete||p1|\n",
        ] {
            assert!(parse_gaming_compat(bad).is_err(), "{bad:?} accepted");
        }
        assert!(parse_gaming_compat("compat=p1|Name|proton|9.0|true|false|esync|pfx|MANGOHUD=1|-novid -windowed\ngame=g1|Title|game.exe|discrete||p1|\ndefault_compat_profile_id=p1\n").is_ok());
    }
}
