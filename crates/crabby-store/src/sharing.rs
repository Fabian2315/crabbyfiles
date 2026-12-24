//! Library / family sharing states (Leap-35): the shared
//! model behind the Store sharing dialog, the `--sharing`
//! CLI and the `sharing_list` / `sharing_plan` agent verbs.
//!
//! Records, per app, whether this library owns it, shares
//! it out to family members, received it shared-in, or
//! borrowed it — plus the share plan (who would gain
//! access, the member cap, what revoking does). Honest
//! scope: there is no store account or family backend, so
//! recording a share changes only this local record;
//! nobody is invited, granted or notified, and every
//! surface says so. Illegal transitions (sharing an app
//! you only borrowed, reviving a revoked share, a seventh
//! member) refuse. Persistence is strict atomic owner-only
//! (0600); symlink / corrupt / oversized files are refused
//! and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const SHARING_FILE: &str = "sharing.txt";
pub const MAX_SHARING_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
pub const MAX_MEMBERS: usize = 6;
pub const MAX_LABEL_CHARS: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareState {
    Owned,
    SharedOut,
    SharedIn,
    Borrowed,
    Revoked,
}

impl ShareState {
    pub fn token(&self) -> &'static str {
        match self {
            ShareState::Owned => "owned",
            ShareState::SharedOut => "shared-out",
            ShareState::SharedIn => "shared-in",
            ShareState::Borrowed => "borrowed",
            ShareState::Revoked => "revoked",
        }
    }
    pub fn parse(text: &str) -> Result<ShareState, String> {
        match text {
            "owned" => Ok(ShareState::Owned),
            "shared-out" => Ok(ShareState::SharedOut),
            "shared-in" => Ok(ShareState::SharedIn),
            "borrowed" => Ok(ShareState::Borrowed),
            "revoked" => Ok(ShareState::Revoked),
            other => Err(format!(
                "unknown share state {other:?} (owned|shared-out|shared-in|borrowed|revoked)"
            )),
        }
    }
    /// Legal next states. Revoked is terminal: a revoked
    /// share is never silently revived.
    pub fn can_move_to(&self, next: ShareState) -> bool {
        use ShareState::*;
        matches!(
            (self, next),
            (Owned, SharedOut)
                | (SharedOut, Owned)
                | (SharedOut, Revoked)
                | (Owned, Revoked)
                | (SharedIn, Revoked)
                | (Borrowed, Revoked)
        )
    }
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("sharing {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "sharing {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("sharing {what} holds control characters"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareEntry {
    pub app_id: String,
    /// Who owns the licence (a label, never credentials).
    pub owner_label: String,
    pub state: ShareState,
    /// Family members with access (shared-out only).
    pub members: Vec<String>,
    pub updated_unix: u64,
}

impl ShareEntry {
    pub fn line(&self) -> String {
        let members = if self.members.is_empty() {
            "-".to_string()
        } else {
            self.members.join(", ")
        };
        format!(
            "{}: {} (owner {}), members {}",
            self.app_id,
            self.state.token(),
            self.owner_label,
            members
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sharing {
    pub entries: Vec<ShareEntry>,
}

impl Sharing {
    pub fn get(&self, app_id: &str) -> Option<&ShareEntry> {
        // App identity is case-insensitive (ids become
        // directory names); a case variant is the same app.
        self.entries
            .iter()
            .find(|e| e.app_id.eq_ignore_ascii_case(app_id))
    }

    /// Record/replace the state of one app. Members are
    /// only meaningful for shared-out; other states refuse
    /// a member list rather than dropping it silently.
    pub fn record(
        &mut self,
        app_id: &str,
        owner_label: &str,
        state: ShareState,
        members: Vec<String>,
        now: u64,
    ) -> Result<String, String> {
        valid_label(app_id, "app id")?;
        if !crate::state::valid_app_id(app_id) {
            return Err(format!("sharing app id {app_id:?} is not a valid app id"));
        }
        valid_label(owner_label, "owner label")?;
        if state != ShareState::SharedOut && !members.is_empty() {
            return Err(format!(
                "members only apply to shared-out, not {}; refusing",
                state.token()
            ));
        }
        if members.len() > MAX_MEMBERS {
            return Err(format!(
                "{} members over the family cap of {MAX_MEMBERS}; refusing",
                members.len()
            ));
        }
        for member in &members {
            valid_label(member, "member label")?;
            if members
                .iter()
                .filter(|m| m.eq_ignore_ascii_case(member))
                .count()
                > 1
            {
                return Err(format!("duplicate family member {member:?}; refusing"));
            }
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.app_id.eq_ignore_ascii_case(app_id))
        {
            if existing.state != state && !existing.state.can_move_to(state) {
                return Err(format!(
                    "sharing {} cannot move {} -> {}; refusing",
                    app_id,
                    existing.state.token(),
                    state.token()
                ));
            }
            // The owner is who the licence belongs to; a state
            // transition must not silently relabel it. There is
            // no transfer operation in this model.
            if !existing.owner_label.eq_ignore_ascii_case(owner_label) {
                return Err(format!(
                    "sharing {app_id} owner is {:?}, not {owner_label:?}; refusing to relabel the owner",
                    existing.owner_label
                ));
            }
            existing.state = state;
            existing.members = members;
            existing.updated_unix = now;
            return Ok(existing.line());
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "sharing already records {MAX_ENTRIES} apps; refusing"
            ));
        }
        let entry = ShareEntry {
            app_id: app_id.to_string(),
            owner_label: owner_label.to_string(),
            state,
            members,
            updated_unix: now,
        };
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }

    /// The share plan for adding one member: exact app,
    /// exact member, resulting member list and the honest
    /// no-backend note. Planning mutates nothing; applying
    /// is `record` after confirmation.
    pub fn share_plan(&self, app_id: &str, member: &str) -> Result<Vec<String>, String> {
        valid_label(member, "member label")?;
        let entry = self
            .get(app_id)
            .ok_or_else(|| format!("no sharing record for {app_id:?}; record ownership first"))?;
        match entry.state {
            ShareState::Owned | ShareState::SharedOut => {}
            other => {
                return Err(format!(
                    "{} is {}; only owned apps can be shared out, refusing",
                    app_id,
                    other.token()
                ))
            }
        }
        if entry.members.iter().any(|m| m.eq_ignore_ascii_case(member)) {
            return Err(format!(
                "{member:?} already has access to {app_id}; refusing"
            ));
        }
        if entry.members.len() >= MAX_MEMBERS {
            return Err(format!(
                "family cap of {MAX_MEMBERS} members reached for {app_id}; refusing"
            ));
        }
        let mut after = entry.members.clone();
        after.push(member.to_string());
        Ok(vec![
            format!(
                "Share plan: give {member:?} access to {} (owner {})",
                entry.app_id, entry.owner_label
            ),
            format!("Members after: {}", after.join(", ")),
            "Local record only: no store account or family backend exists, so nobody is invited, granted access or notified.".into(),
            "Revoking later returns the app to owned/revoked in this record; it cannot claw back copies already installed elsewhere.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        let count = |state: ShareState| self.entries.iter().filter(|e| e.state == state).count();
        format!(
            "sharing: {} owned, {} shared out, {} shared in, {} borrowed, {} revoked",
            count(ShareState::Owned),
            count(ShareState::SharedOut),
            count(ShareState::SharedIn),
            count(ShareState::Borrowed),
            count(ShareState::Revoked)
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.entries.is_empty() {
            lines.push("No sharing records yet.".into());
        }
        for entry in self.entries.iter().take(max) {
            lines.push(entry.line());
        }
        if self.entries.len() > max {
            lines.push(format!("... and {} more app(s)", self.entries.len() - max));
        }
        lines.push(
            "Local records only: no family backend exists, so nothing here grants real access."
                .into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo() -> Sharing {
        let mut sharing = Sharing::default();
        let _ = sharing.record(
            "com.crabbyfiles.notes",
            "You",
            ShareState::SharedOut,
            vec!["Ada".into(), "Bo".into()],
            1_700_000_000,
        );
        let _ = sharing.record(
            "com.crabbyfiles.mail",
            "You",
            ShareState::Owned,
            Vec::new(),
            1_700_000_100,
        );
        let _ = sharing.record(
            "com.example.photo-editor",
            "Ada",
            ShareState::SharedIn,
            Vec::new(),
            1_700_000_200,
        );
        let _ = sharing.record(
            "com.example.game",
            "Bo",
            ShareState::Borrowed,
            Vec::new(),
            1_700_000_300,
        );
        sharing
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-sharing v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "share: {}|{}|{}|{}|{}\n",
                esc(&e.app_id),
                esc(&e.owner_label),
                e.state.token(),
                e.members
                    .iter()
                    .map(|m| esc(m))
                    .collect::<Vec<_>>()
                    .join(","),
                e.updated_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Sharing, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-sharing v1") {
            return Err("sharing file has an unknown header".into());
        }
        let mut sharing = Sharing::default();
        for line in lines {
            let rest = line
                .strip_prefix("share: ")
                .ok_or_else(|| format!("sharing file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(format!("sharing record {line:?} is malformed"));
            }
            let members = if parts[3].is_empty() {
                Vec::new()
            } else {
                parts[3]
                    .split(',')
                    .map(unesc)
                    .collect::<Result<Vec<_>, _>>()?
            };
            // Re-validate every record; duplicates refuse.
            let app_id = unesc(parts[0])?;
            if sharing.get(&app_id).is_some() {
                return Err(format!("sharing file repeats {app_id:?}; refusing"));
            }
            let updated_unix: u64 = parts[4]
                .parse()
                .map_err(|_| format!("sharing record {line:?} has a bad time"))?;
            if updated_unix.to_string() != parts[4] {
                return Err(format!("sharing record {line:?} has a bad time"));
            }
            sharing.record(
                &app_id,
                &unesc(parts[1])?,
                ShareState::parse(parts[2])?,
                members,
                updated_unix,
            )?;
        }
        Ok(sharing)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, true)
}

pub fn sharing_path(home: &Path) -> PathBuf {
    home.join(SHARING_FILE)
}

pub fn load_sharing(home: &Path) -> Result<Option<Sharing>, String> {
    let path = sharing_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "sharing {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_SHARING_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_SHARING_BYTES {
        return Err(format!("sharing file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("sharing file {} is not UTF-8", path.display()))?;
    Sharing::decode(&text).map(Some)
}

pub fn save_sharing(home: &Path, sharing: &Sharing) -> Result<PathBuf, String> {
    let encoded = sharing.encode();
    match Sharing::decode(&encoded) {
        Ok(round_trip) if round_trip == *sharing => {}
        Ok(_) => return Err("sharing does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("sharing is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = sharing_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "sharing {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".sharing.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(home) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_transitions_and_caps() {
        let mut s = Sharing::demo();
        assert!(s.summary().contains("1 shared out"));
        // Borrowed cannot be shared out or become owned.
        assert!(s.share_plan("com.example.game", "Cy").is_err());
        assert!(s
            .record("com.example.game", "Bo", ShareState::Owned, Vec::new(), 1)
            .is_err());
        // Revoked is terminal.
        s.record(
            "com.crabbyfiles.mail",
            "You",
            ShareState::Revoked,
            Vec::new(),
            2,
        )
        .unwrap();
        assert!(s
            .record(
                "com.crabbyfiles.mail",
                "You",
                ShareState::Owned,
                Vec::new(),
                3
            )
            .is_err());
        // Member cap and duplicates refuse.
        let many: Vec<String> = (0..7).map(|i| format!("M{i}")).collect();
        assert!(s
            .record("com.x", "You", ShareState::SharedOut, many, 1)
            .is_err());
        assert!(s
            .record(
                "com.x",
                "You",
                ShareState::SharedOut,
                vec!["Ada".into(), "Ada".into()],
                1
            )
            .is_err());
        assert!(s
            .record("com.x", "You", ShareState::Owned, vec!["Ada".into()], 1)
            .is_err());
    }

    #[test]
    fn proof51_owner_cannot_be_relabelled_and_identity_is_canonical() {
        let mut s = Sharing::default();
        s.record("com.example.app", "You", ShareState::Owned, Vec::new(), 10)
            .unwrap();
        // A legal transition must not silently transfer the
        // recorded owner to someone else.
        assert!(s
            .record(
                "com.example.app",
                "Eve",
                ShareState::SharedOut,
                vec!["Eve".into()],
                11
            )
            .is_err());
        assert_eq!(s.get("com.example.app").unwrap().owner_label, "You");
        // Case-variant app id is the same app, not a second
        // entry with a different owner/state.
        assert!(s
            .record("COM.EXAMPLE.APP", "Eve", ShareState::Owned, Vec::new(), 12)
            .is_err());
        // Members differing only by case or a format char are
        // one member, not two family slots.
        assert!(s
            .record(
                "com.example.app",
                "You",
                ShareState::SharedOut,
                vec!["Ada".into(), "ada".into()],
                13
            )
            .is_err());
        assert!(s
            .record(
                "com.example.app",
                "You",
                ShareState::SharedOut,
                vec!["Ada\u{200b}".into()],
                13
            )
            .is_err());
    }

    #[test]
    fn share_plan_names_exact_targets_and_no_backend() {
        let s = Sharing::demo();
        let plan = s.share_plan("com.crabbyfiles.notes", "Cy").unwrap();
        let text = plan.join("\n");
        assert!(text.contains("Cy") && text.contains("com.crabbyfiles.notes"));
        assert!(text.contains("no store account"));
        assert!(s.share_plan("com.crabbyfiles.notes", "Ada").is_err());
        assert!(s.share_plan("com.missing", "Cy").is_err());
    }

    #[test]
    fn encode_decode_and_corrupt_refused() {
        let s = Sharing::demo();
        assert_eq!(Sharing::decode(&s.encode()).unwrap(), s);
        assert!(Sharing::decode("nope\n").is_err());
        assert!(Sharing::decode(&format!("{}junk\n", s.encode())).is_err());
        let dup = format!("{}{}", s.encode(), s.encode().lines().nth(1).unwrap());
        assert!(Sharing::decode(&format!("{dup}\n")).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-store-sharing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_sharing(&dir).unwrap(), None);
        save_sharing(&dir, &Sharing::demo()).unwrap();
        assert_eq!(load_sharing(&dir).unwrap(), Some(Sharing::demo()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(sharing_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, Sharing::demo().encode()).unwrap();
            fs::remove_file(sharing_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, sharing_path(&dir)).unwrap();
            assert!(load_sharing(&dir).is_err());
            assert!(save_sharing(&dir, &Sharing::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
